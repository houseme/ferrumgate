use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
};

use futures_util::future::Either;
use hickory_resolver::{
    ConnectionProvider, PoolContext,
    config::{ConnectionConfig, ProtocolConfig},
    net::{
        NetError,
        runtime::TokioRuntimeProvider,
        xfer::{DnsExchange, DnsHandle, DnsResponseStream},
    },
    proto::op::{DnsRequest, DnsResponse, MessageType},
};
use reqwest::{Client, Url, header};
use tokio::sync::Semaphore;

const DNS_MESSAGE: &str = "application/dns-message";
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

/// Keeps Hickory's resolver and connection pool for all DNS server types.
#[derive(Clone, Default)]
pub(super) struct DnsProvider(TokioRuntimeProvider);

impl ConnectionProvider for DnsProvider {
    type Conn = Connection;
    type FutureConn = Pin<Box<dyn Future<Output = Result<Connection, NetError>> + Send>>;
    type RuntimeProvider = TokioRuntimeProvider;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        context: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        if let ProtocolConfig::Https { server_name, path } = &config.protocol
            && ip.is_ipv6()
            && server_name.starts_with('[')
        {
            // Hickory uses a single string for HTTP authority and TLS identity.
            // Reqwest keeps the bracketed URI authority and verifies the bare IP as a SAN.
            let address = SocketAddr::new(ip, config.port);
            let endpoint = Url::parse(&format!("https://{address}{path}"))
                .map_err(|_| NetError::from("invalid IPv6 DoH endpoint"))?;
            let mut tls = context.tls.clone();
            tls.alpn_protocols = vec![b"h2".to_vec()];
            let client = Client::builder()
                .tls_backend_preconfigured(tls)
                .http2_prior_knowledge()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(context.options.timeout)
                .build()
                .map_err(|_| NetError::from("IPv6 DoH client could not be initialized"))?;
            let permits = Arc::new(Semaphore::new(context.options.max_active_requests));
            return Ok(Box::pin(async move {
                Ok(Connection::Ipv6 {
                    client,
                    endpoint,
                    permits,
                })
            }));
        }

        let native = self.0.new_connection(ip, config, context)?;
        Ok(Box::pin(
            async move { native.await.map(Connection::Native) },
        ))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.0
    }
}

#[derive(Clone)]
pub(super) enum Connection {
    Native(DnsExchange<TokioRuntimeProvider>),
    Ipv6 {
        client: Client,
        endpoint: Url,
        permits: Arc<Semaphore>,
    },
}

impl DnsHandle for Connection {
    type Response =
        Either<<DnsExchange<TokioRuntimeProvider> as DnsHandle>::Response, DnsResponseStream>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        match self {
            Self::Native(conn) => Either::Left(conn.send(request)),
            Self::Ipv6 {
                client,
                endpoint,
                permits,
            } => {
                let (client, endpoint, permits) =
                    (client.clone(), endpoint.clone(), permits.clone());
                Either::Right(
                    Box::pin(async move {
                        let _permit = permits
                            .try_acquire()
                            .map_err(|_| NetError::from("IPv6 DoH query limit reached"))?;
                        query(client, endpoint, request).await
                    })
                    .into(),
                )
            }
        }
    }
}

async fn query(
    client: Client,
    endpoint: Url,
    mut request: DnsRequest,
) -> Result<DnsResponse, NetError> {
    // RFC 8484 recommends ID 0 to allow the HTTP cache to reuse answers.
    request.metadata.id = 0;
    let mut response = client
        .post(endpoint)
        .header(header::ACCEPT, DNS_MESSAGE)
        .header(header::CONTENT_TYPE, DNS_MESSAGE)
        .body(request.to_vec()?)
        .send()
        .await
        .map_err(request_error)?;
    if !response.status().is_success()
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            != Some(DNS_MESSAGE)
    {
        return Err(NetError::from("invalid IPv6 DoH HTTP response"));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_DNS_MESSAGE as u64)
    {
        return Err(NetError::from("IPv6 DoH response is too large"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(request_error)? {
        if chunk.len() > MAX_DNS_MESSAGE - body.len() {
            return Err(NetError::from("IPv6 DoH response is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    let reply = DnsResponse::from_buffer(body)?;
    if reply.metadata.message_type != MessageType::Response
        || reply.metadata.id != request.metadata.id
        || reply.metadata.op_code != request.metadata.op_code
        || reply.queries != request.queries
    {
        return Err(NetError::from("IPv6 DoH response does not match the query"));
    }
    Ok(reply)
}

fn request_error(error: reqwest::Error) -> NetError {
    if error.is_timeout() {
        NetError::Timeout
    } else {
        NetError::from("IPv6 DoH request failed")
    }
}
