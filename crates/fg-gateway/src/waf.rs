use std::{collections::VecDeque, net::IpAddr, sync::Arc, time::Duration};

use fg_waf::{BodyLimitAction, Verdict, WafManager, WafRequest, buffer::check_body_skip};
use http_body_util::BodyExt;
use hyper::{
    Request, StatusCode, Version,
    body::{Bytes, Frame, Incoming},
    header::{CONTENT_ENCODING, CONTENT_LENGTH},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// Bound simultaneous uploads and request-body memory across Web listeners
// and generations. The permit stays with any retained prefix.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const INSPECTION_DEADLINE: Duration = Duration::from_secs(5);

pub struct WafRuntime {
    manager: Arc<WafManager>,
    slots: Arc<Semaphore>,
}

pub(crate) struct InspectedBody {
    pub frames: VecDeque<Frame<Bytes>>,
    pub _permit: OwnedSemaphorePermit,
}

impl WafRuntime {
    pub const MAX_BODY_BYTES: usize = MAX_BODY_BYTES;

    pub fn new(manager: Arc<WafManager>) -> Self {
        Self {
            manager,
            slots: Arc::new(Semaphore::new(8)),
        }
    }

    pub(crate) async fn inspect(
        &self,
        key: &str,
        request: &mut Request<Incoming>,
        host: &str,
        peer: IpAddr,
    ) -> Result<(Verdict, Option<InspectedBody>), StatusCode> {
        let Some(policy) = self.manager.body_policy(key) else {
            return Ok((Verdict::Pass, None));
        };
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let protocol = if request.version() == Version::HTTP_2 {
            "HTTP/2"
        } else {
            "HTTP/1.1"
        };
        let uri = request
            .uri()
            .path_and_query()
            .map_or("/", |target| target.as_str());
        let mut input = WafRequest::new(request.method().as_str(), uri)
            .with_host(host)
            .with_protocol(protocol)
            .with_remote_addr(peer.to_canonical());
        input.headers = request
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        if check_body_skip(&policy, protocol, uri, &input.headers, false).is_some() {
            return Ok((self.manager.check_async(key, &mut input).await, None));
        }
        if request
            .headers()
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let limit = policy.limit_bytes.min(MAX_BODY_BYTES);
        let reject = policy.action == BodyLimitAction::Reject;
        if reject
            && request
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|length| length > limit as u64)
        {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }

        let (bytes, tail) = tokio::time::timeout(
            INSPECTION_DEADLINE,
            read_prefix(request.body_mut(), limit, reject),
        )
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
        input.body = &bytes;
        let verdict = self.manager.check_async(key, &mut input).await;
        let mut frames = VecDeque::new();
        if !bytes.is_empty() {
            frames.push_back(Frame::data(bytes));
        }
        frames.extend(tail);
        let body = (!frames.is_empty()).then_some(InspectedBody {
            frames,
            _permit: permit,
        });
        Ok((verdict, body))
    }
}

async fn read_prefix(
    body: &mut Incoming,
    limit: usize,
    reject: bool,
) -> Result<(Bytes, Option<Frame<Bytes>>), StatusCode> {
    let mut prefix = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        let mut data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => return Ok((Bytes::from(prefix), Some(frame))),
        };
        let remaining = limit - prefix.len();
        if data.len() > remaining {
            if reject {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            prefix.extend_from_slice(&data.split_to(remaining));
            return Ok((Bytes::from(prefix), Some(Frame::data(data))));
        }
        prefix.extend_from_slice(&data);
        if !reject && prefix.len() == limit {
            break;
        }
    }
    Ok((Bytes::from(prefix), None))
}
