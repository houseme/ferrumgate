use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    body::HttpBody,
    extract::{FromRequest, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;

use crate::{
    Localizer, Translation,
    assets::StaticResponse,
    response::{accepts_gzip, transform},
    upload::close_incomplete,
};

const MAX_JSON: usize = 4 << 20;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: &'static str,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub(crate) struct ApiErrorBody {
    error: &'static str,
}

impl ApiError {
    pub const fn new(status: StatusCode, message: &'static str) -> Self {
        Self { status, message }
    }

    pub(crate) const fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "configuration operation failed",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

pub struct ApiJson<T>(pub T);

pub(crate) async fn run_blocking<T: Send + 'static>(
    workers: &Arc<Semaphore>,
    busy: ApiError,
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    let permit = workers.clone().try_acquire_owned().map_err(|_| busy)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|_| ApiError::internal())
}

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let JsonBody(bytes) = JsonBody::from_request(request, state).await?;
        serde_json::from_slice(&bytes)
            .map(Self)
            .map_err(|_| invalid_json())
    }
}

pub(crate) struct JsonBody(pub Vec<u8>);

pub(crate) fn invalid_json() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid JSON request")
}

impl<S: Send + Sync> FromRequest<S> for JsonBody {
    type Rejection = ApiError;

    async fn from_request(request: Request, _: &S) -> Result<Self, Self::Rejection> {
        if !single_header(request.headers(), header::CONTENT_TYPE)
            .flatten()
            .is_some_and(|mime| {
                mime.split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
            })
        {
            return Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected application/json",
            ));
        }
        if request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|length| length.to_str().ok())
            .and_then(|length| length.parse::<u64>().ok())
            .is_some_and(|length| length > MAX_JSON as u64)
        {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "JSON request exceeds 4 MiB",
            ));
        }
        let mut body = request.into_body();
        let timed_out = || ApiError::new(StatusCode::REQUEST_TIMEOUT, "request body timed out");
        let bytes = tokio::time::timeout(Duration::from_secs(60), async {
            let mut bytes = Vec::new();
            while let Some(frame) = tokio::time::timeout(Duration::from_secs(15), body.frame())
                .await
                .map_err(|_| timed_out())?
            {
                let frame = frame.map_err(|_| {
                    ApiError::new(StatusCode::BAD_REQUEST, "could not read request body")
                })?;
                if let Ok(data) = frame.into_data() {
                    if data.len() > MAX_JSON - bytes.len() {
                        return Err(ApiError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "JSON request exceeds 4 MiB",
                        ));
                    }
                    bytes.extend_from_slice(&data);
                }
            }
            Ok(bytes)
        })
        .await
        .map_err(|_| timed_out())??;
        Ok(Self(bytes))
    }
}

#[derive(Clone)]
pub(crate) struct Presentation {
    pub localizer: Option<Localizer>,
    pub budget: Arc<Semaphore>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct RenderPolicy {
    pub restricted: bool,
    pub stream: bool,
    pub translation: Translation,
}

pub(crate) async fn boundary(
    State(presentation): State<Presentation>,
    mut request: Request,
    next: Next,
) -> Response {
    let api = request.uri().path().starts_with("/api/");
    let language = if api {
        presentation
            .localizer
            .as_ref()
            .map(|localizer| localizer.negotiate(request.headers()))
    } else {
        None
    };
    if let Some(language) = &language {
        request.extensions_mut().insert(language.clone());
    }
    let gzip = api && accepts_gzip(request.headers());
    let mut response = if same_origin(&request) {
        next.run(request).await
    } else {
        let mut response =
            ApiError::new(StatusCode::FORBIDDEN, "cross-origin request denied").into_response();
        if !request.body().is_end_stream() {
            close_incomplete(&mut response, request.version());
        }
        response
    };
    let asset = response
        .extensions_mut()
        .remove::<StaticResponse>()
        .is_some();
    let close = response
        .headers()
        .get(header::CONNECTION)
        .is_some_and(|value| value == "close");
    let render = response
        .extensions_mut()
        .remove::<RenderPolicy>()
        .unwrap_or_default();
    if !asset && !render.stream {
        let localized =
            presentation
                .localizer
                .as_ref()
                .zip(language)
                .and_then(|(localizer, language)| {
                    localizer.response(language, render.translation, response.status())
                });
        response = transform(
            response,
            render.restricted,
            gzip,
            presentation.budget,
            localized,
        )
        .await;
    }
    let headers = response.headers_mut();
    if close {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    if !asset {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    if !asset || !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
    if headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/json")
    {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
    }
    response
}

fn same_origin(request: &Request) -> bool {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return true;
    }
    let headers = request.headers();
    if let Some(origin) = single_header(headers, header::ORIGIN) {
        let Some(origin) = origin.and_then(|text| text.parse::<Uri>().ok()) else {
            return false;
        };
        if !matches!(origin.scheme_str(), Some("http" | "https"))
            || origin.path() != "/"
            || origin.query().is_some()
        {
            return false;
        }
        let Some(authority) = origin.authority() else {
            return false;
        };
        let host = single_header(headers, header::HOST).unwrap_or_else(|| {
            request
                .uri()
                .authority()
                .map(|authority| authority.as_str())
        });
        return !authority.as_str().contains('@')
            && host.is_some_and(|host| host.eq_ignore_ascii_case(authority.as_str()));
    }
    single_header(headers, header::HeaderName::from_static("sec-fetch-site"))
        .is_none_or(|site| matches!(site, Some("same-origin" | "none")))
}

/// The confirmation socket runs on the direct, cleartext TCP listener.
/// WebSocket GET requests need their own Origin check before upgrading.
pub(super) fn confirmation_origin_matches(
    headers: &HeaderMap,
    uri: &Uri,
    listener: std::net::SocketAddr,
) -> bool {
    confirmation_authority(headers, uri, listener)
        .is_some_and(|authority| confirmation_origin(headers, &authority))
}

/// The browser's cleartext origin for an otherwise eligible direct GET.
/// Same-origin browser GETs may omit Origin.
pub(super) fn confirmation_page_origin(
    headers: &HeaderMap,
    uri: &Uri,
    listener: std::net::SocketAddr,
) -> Option<String> {
    let authority = confirmation_authority(headers, uri, listener)?;
    if headers.contains_key(header::ORIGIN) && !confirmation_origin(headers, &authority) {
        return None;
    }
    let canonical = authority.strip_suffix(":80").unwrap_or(&authority);
    Some(format!("http://{canonical}"))
}

fn confirmation_authority(
    headers: &HeaderMap,
    uri: &Uri,
    listener: std::net::SocketAddr,
) -> Option<String> {
    if !listener.ip().is_loopback() || listener.port() == 0 {
        return None;
    }
    let explicit = listener.to_string();
    let host = single_header(headers, header::HOST)
        .unwrap_or_else(|| uri.authority().map(|value| value.as_str()));
    (host.is_some_and(|host| matches_confirmation_authority(host, &explicit))
        && uri
            .authority()
            .is_none_or(|value| matches_confirmation_authority(value.as_str(), &explicit))
        && single_header(headers, header::HeaderName::from_static("sec-fetch-site"))
            .is_none_or(|site| site == Some("same-origin")))
    .then_some(explicit)
}

fn confirmation_origin(headers: &HeaderMap, authority: &str) -> bool {
    single_header(headers, header::ORIGIN)
        .flatten()
        .and_then(|value| value.parse::<Uri>().ok())
        .is_some_and(|origin| {
            origin.scheme_str() == Some("http")
                && origin.path() == "/"
                && origin.query().is_none()
                && origin
                    .authority()
                    .is_some_and(|value| matches_confirmation_authority(value.as_str(), authority))
        })
}

fn matches_confirmation_authority(value: &str, explicit: &str) -> bool {
    // A browser may omit the default cleartext port from Host and Origin.
    value == explicit || explicit.strip_suffix(":80") == Some(value)
}

// The outer option distinguishes absence from a duplicate or malformed value.
pub(super) fn single_header(headers: &HeaderMap, name: header::HeaderName) -> Option<Option<&str>> {
    let all = headers.get_all(name);
    let mut fields = all.iter();
    let first = fields.next()?;
    Some(if fields.next().is_some() {
        None
    } else {
        first.to_str().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes};
    use hyper::body::{Body as HttpBody, Frame};
    use std::{
        convert::Infallible,
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::time::{Instant, Sleep, sleep};

    #[test]
    fn confirmation_origin_uses_the_actual_loopback_authority() {
        let path = Uri::from_static("/api/system/confirm/connect");
        for (listener, host, origin, expected) in [
            ("127.0.0.1:80", "127.0.0.1:80", "http://127.0.0.1", true),
            ("[::1]:80", "[::1]", "http://[::1]:80", true),
            ("[::1]:8080", "[::1]:8080", "http://[::1]:8080", true),
            (
                "127.0.0.1:8080",
                "localhost:8080",
                "http://localhost:8080",
                false,
            ),
            ("127.0.0.1:8080", "127.0.0.1", "http://127.0.0.1", false),
            ("0.0.0.0:8080", "0.0.0.0:8080", "http://0.0.0.0:8080", false),
            ("127.0.0.1:0", "127.0.0.1:0", "http://127.0.0.1:0", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, host.parse().unwrap());
            headers.insert(header::ORIGIN, origin.parse().unwrap());
            assert_eq!(
                confirmation_origin_matches(&headers, &path, listener.parse().unwrap()),
                expected,
                "{listener} {host} {origin}"
            );
        }
    }

    #[test]
    fn browser_status_checks_the_direct_authority_when_origin_is_omitted() {
        let listener = "[::1]:80".parse().unwrap();
        let path = Uri::from_static("/api/system/confirm");
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "[::1]:80".parse().unwrap());
        assert_eq!(
            confirmation_page_origin(&headers, &path, listener).as_deref(),
            Some("http://[::1]")
        );
        assert!(!confirmation_origin_matches(&headers, &path, listener));
        headers.insert(header::ORIGIN, "https://[::1]".parse().unwrap());
        assert_eq!(confirmation_page_origin(&headers, &path, listener), None);
        headers.remove(header::ORIGIN);
        headers.append(header::HOST, "[::1]".parse().unwrap());
        assert_eq!(confirmation_page_origin(&headers, &path, listener), None);
    }

    struct Drip {
        timer: Pin<Box<Sleep>>,
        interval: Duration,
    }

    impl HttpBody for Drip {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let deadline = Instant::now() + self.interval;
            self.timer.as_mut().reset(deadline);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b" ")))))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_and_total_json_deadlines_apply_independently() -> anyhow::Result<()> {
        for (interval, budget) in [(30, 15), (10, 60)] {
            let interval = Duration::from_secs(interval);
            let request = Request::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::new(Drip {
                    timer: Box::pin(sleep(interval)),
                    interval,
                }))?;
            let start = Instant::now();
            let result = ApiJson::<serde_json::Value>::from_request(request, &()).await;
            assert!(matches!(
                result,
                Err(ApiError {
                    status: StatusCode::REQUEST_TIMEOUT,
                    ..
                })
            ));
            assert_eq!(start.elapsed(), Duration::from_secs(budget));
        }
        Ok(())
    }
}
