//! HTTP task execution (WP-62 §3.3): fire the configured request and judge
//! success by status plus optional `successContent` matching.
//!
//! The actual request goes through an injected [`HttpExecutor`]. Directory
//! deployments use [`configured`] for global DNS and outbound restrictions.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use fg_core::settings::Settings;
use hickory_resolver::{
    Resolver, ResolverBuilder,
    config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts},
};
use reqwest::dns::{Name, Resolve, Resolving};
use tokio::sync::{OnceCell, watch};
use tokio_util::sync::CancellationToken;

use super::doh_ipv6::DnsProvider;
use super::{Outcome, truncate_output};
use crate::model::{HttpTask, limits};
use crate::validate::parse_header;

/// The part of an HTTP task a request runner needs, decoupled from the
/// model so future executors can be injected from outside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub timeout: Duration,
    pub insecure_skip_verify: bool,
}

impl HttpRequest {
    /// Extracts the request from the task model (headers already parsed
    /// and validated by `validate`).
    pub fn from_task(task: &HttpTask) -> Self {
        Self {
            url: task.url.clone(),
            method: task.method.clone(),
            headers: task
                .headers
                .iter()
                .filter_map(|h| parse_header(h))
                .collect(),
            body: task.body.clone(),
            timeout: Duration::from_secs(u64::from(task.timeout)),
            insecure_skip_verify: task.insecure_skip_verify,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// A pluggable request runner: the module hands over a fully specified
/// request and receives the response (or an error).
pub type HttpExecutor = Arc<
    dyn Fn(HttpRequest) -> Pin<Box<dyn Future<Output = anyhow::Result<HttpResponse>> + Send>>
        + Send
        + Sync,
>;

/// Uses the active global policy for each run. DNS results and nameserver
/// connections are reused while the configured server list stays the same.
pub fn configured(settings: watch::Receiver<Arc<Settings>>) -> HttpExecutor {
    let resolver: Mutex<Option<CustomDns>> = Mutex::new(None);
    Arc::new(move |request| {
        let settings = settings.borrow().clone();
        let dns = if settings.restrict_outbound || settings.dns_servers.is_empty() {
            None
        } else {
            let mut cache = resolver.lock().expect("cron DNS cache poisoned");
            if let Some(resolver) = &*cache
                && resolver.servers.as_ref() == settings.dns_servers.as_slice()
            {
                Some(resolver.clone())
            } else {
                let resolver = CustomDns {
                    servers: settings.dns_servers.clone().into(),
                    resolver: Arc::new(OnceCell::new()),
                };
                *cache = Some(resolver.clone());
                Some(resolver)
            }
        };
        Box::pin(async move {
            anyhow::ensure!(
                !settings.restrict_outbound,
                "cron HTTP requires unrestricted outbound access"
            );
            execute_with_dns(request, dns).await
        })
    })
}

#[derive(Clone)]
struct CustomDns {
    servers: Arc<[String]>,
    resolver: Arc<OnceCell<Resolver<DnsProvider>>>,
}

impl Resolve for CustomDns {
    fn resolve(&self, name: Name) -> Resolving {
        let dns = self.clone();
        Box::pin(async move {
            let resolver =
                dns.resolver
                    .get_or_try_init(|| async {
                        resolver_builder(&dns.servers).await?.build().map_err(|_| {
                            io::Error::other("cron DNS resolver could not be initialized")
                        })
                    })
                    .await?;
            let lookup = resolver
                .lookup_ip(name.as_str())
                .await
                .map_err(|_| io::Error::other("cron DNS lookup failed"))?;
            let addresses: Vec<_> = lookup.iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

async fn resolver_builder(servers: &[String]) -> io::Result<ResolverBuilder<DnsProvider>> {
    let mut nameservers = Vec::new();
    for server in servers {
        if let Some(address) = dns_address(server) {
            if address.port() == 0 {
                return Err(io::Error::other("invalid cron DNS server port"));
            }
            let mut nameserver = NameServerConfig::udp_and_tcp(address.ip());
            for connection in &mut nameserver.connections {
                connection.port = address.port();
            }
            nameservers.push(nameserver);
        } else {
            nameservers.extend(doh_nameservers(server).await?);
        }
    }
    let mut options = ResolverOpts::default();
    options.use_hosts_file = ResolveHosts::Never;
    Ok(Resolver::builder_with_config(
        ResolverConfig::from_name_servers(nameservers),
        DnsProvider::default(),
    )
    .with_options(options))
}

// System resolution bootstraps a named DoH endpoint only. Query names from
// HTTP tasks go exclusively to the configured resolver pool.
async fn doh_nameservers(server: &str) -> io::Result<Vec<NameServerConfig>> {
    let invalid = || io::Error::other("invalid cron DNS-over-HTTPS endpoint");
    let shorthand = server
        .get(..4)
        .is_some_and(|tag| tag.eq_ignore_ascii_case("doh@"));
    let url = if shorthand {
        reqwest::Url::parse(&format!("https://{}", &server[4..]))
    } else {
        reqwest::Url::parse(server)
    }
    .map_err(|_| invalid())?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(invalid());
    }
    let host = url.host_str().ok_or_else(invalid)?;
    let port = url.port().unwrap_or(443);
    let mut path = if shorthand && url.path() == "/" {
        "/dns-query".to_owned()
    } else {
        url.path().to_owned()
    };
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let path = Arc::<str>::from(path);
    let server_name = Arc::<str>::from(host);
    if host.starts_with('[') {
        let address = dns_address(host).ok_or_else(invalid)?;
        let mut server = NameServerConfig::https(address.ip(), server_name, Some(path));
        server.connections[0].port = port;
        return Ok(vec![server]);
    }
    let addresses = tokio::time::timeout(
        limits::DOH_BOOTSTRAP_TIMEOUT,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| io::Error::other("cron DoH bootstrap timed out"))?
    .map_err(|_| io::Error::other("cron DoH endpoint could not be resolved"))?;
    let mut nameservers: Vec<NameServerConfig> = Vec::new();
    for address in addresses {
        if nameservers.iter().any(|server| server.ip == address.ip()) {
            continue;
        }
        let mut server =
            NameServerConfig::https(address.ip(), server_name.clone(), Some(path.clone()));
        server.connections[0].port = address.port();
        nameservers.push(server);
        if nameservers.len() == limits::DOH_BOOTSTRAP_ADDRESSES {
            break;
        }
    }
    if nameservers.is_empty() {
        return Err(io::Error::other("cron DoH endpoint has no addresses"));
    }
    Ok(nameservers)
}

fn dns_address(server: &str) -> Option<SocketAddr> {
    if let Ok(address) = server.parse::<SocketAddr>() {
        return Some(address);
    }
    let host = server
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(server);
    host.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 53))
}

/// Runs the HTTP task once with the given (or the default) executor.
pub async fn run(
    task: &HttpTask,
    executor: Option<HttpExecutor>,
    cancel: &CancellationToken,
) -> Outcome {
    let request = HttpRequest::from_task(task);
    let executor = executor.unwrap_or_else(|| Arc::new(|request| Box::pin(execute(request))));
    let send = executor(request);
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Outcome {
                success: false,
                output: "任务在模块关闭时被终止".into(),
            };
        }
        result = send => result,
    };
    let response = match result {
        Ok(response) => response,
        Err(error) => {
            return Outcome {
                success: false,
                output: format!("请求失败：{error}"),
            };
        }
    };
    let two_xx = (200..300).contains(&response.status);
    if !two_xx {
        return Outcome {
            success: false,
            output: truncate_output(&format!(
                "HTTP {}（期望 2xx）\n{}",
                response.status,
                excerpt(&response.body)
            )),
        };
    }
    // successContent non-empty: any one entry must appear in the body.
    if !task.success_content.is_empty()
        && !task
            .success_content
            .iter()
            .any(|needle| response.body.contains(needle.as_str()))
    {
        return Outcome {
            success: false,
            output: truncate_output(&format!(
                "HTTP {}：响应未包含 successContent 中的任何一项\n{}",
                response.status,
                excerpt(&response.body)
            )),
        };
    }
    Outcome {
        success: true,
        output: truncate_output(&format!(
            "HTTP {}\n{}",
            response.status,
            excerpt(&response.body)
        )),
    }
}

/// The response body excerpt kept in the summary.
fn excerpt(body: &str) -> String {
    let body = body.trim();
    let mut excerpt: String = body.chars().take(limits::HTTP_BODY_EXCERPT_CHARS).collect();
    if excerpt.chars().count() < body.chars().count() {
        excerpt.push('…');
    }
    excerpt
}

/// Executes a request with the built-in reqwest client. The response body is bounded.
pub async fn execute(request: HttpRequest) -> anyhow::Result<HttpResponse> {
    execute_with_dns(request, None).await
}

async fn execute_with_dns(
    request: HttpRequest,
    dns: Option<CustomDns>,
) -> anyhow::Result<HttpResponse> {
    let method = reqwest::Method::from_bytes(request.method.as_bytes())
        .map_err(|error| anyhow::anyhow!("无效的 HTTP 方法：{error}"))?;
    let mut builder = reqwest::Client::builder().timeout(request.timeout);
    if let Some(dns) = dns {
        builder = builder.dns_resolver(dns);
    }
    if request.insecure_skip_verify {
        builder = builder.danger_accept_invalid_certs(true);
    }
    let client = builder.build()?;
    let mut out = client.request(method, &request.url);
    for (name, value) in &request.headers {
        out = out.header(name, value);
    }
    if !request.body.is_empty() {
        out = out.body(request.body);
    }
    let mut response = out.send().await.map_err(reqwest::Error::without_url)?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        anyhow::ensure!(
            chunk.len() <= limits::HTTP_RESPONSE_MAX_BYTES - body.len(),
            "cron HTTP response is too large"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(HttpResponse {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configured_doh_verifies_tls_and_caches_answers() -> anyhow::Result<()> {
        verify_doh("127.0.0.1".parse()?, "127.0.0.1".parse()?).await
    }

    #[tokio::test]
    async fn ipv6_doh_verifies_ip_san_and_preserves_bracketed_authority() -> anyhow::Result<()> {
        verify_doh("::1".parse()?, "::1".parse()?).await?;
        verify_doh("::1".parse()?, "127.0.0.1".parse()?).await
    }

    async fn verify_doh(address: IpAddr, certificate_ip: IpAddr) -> anyhow::Result<()> {
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use hickory_resolver::proto::{
            op::{Message, MessageType, OpCode},
            rr::{
                RData, Record, RecordType,
                rdata::{A, AAAA},
            },
        };
        use http_body_util::{BodyExt, Full};
        use hyper::{
            Method, Request, Response,
            body::{Bytes, Incoming},
            header,
            service::service_fn,
        };
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use tokio::{net::TcpListener, time::timeout};
        use tokio_rustls::TlsAcceptor;

        let fixture = rcgen::generate_simple_self_signed(vec![certificate_ip.to_string()])?;
        let mut server_tls = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![fixture.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(fixture.signing_key.serialize_der()).into(),
        )?;
        server_tls.alpn_protocols.push(b"h2".to_vec());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(fixture.cert.der().clone())?;
        let trusted_tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let dns = TcpListener::bind(SocketAddr::new(address, 0)).await?;
        let dns_address = dns.local_addr()?;
        let endpoints: Arc<[String]> =
            vec![format!("https://{dns_address}/custom-dns?zone=fixture")].into();
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));
        let queries = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn({
            let queries = queries.clone();
            async move {
                while let Ok((stream, _)) = dns.accept().await {
                    let acceptor = acceptor.clone();
                    let queries = queries.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let service = service_fn(move |request: Request<Incoming>| {
                            let queries = queries.clone();
                            async move {
                                assert_eq!(request.method(), Method::POST);
                                assert_eq!(
                                    request.uri().path_and_query().unwrap().as_str(),
                                    "/custom-dns?zone=fixture"
                                );
                                assert_eq!(
                                    request.headers()[header::CONTENT_TYPE],
                                    "application/dns-message"
                                );
                                if address.is_ipv6() {
                                    assert_eq!(
                                        request.uri().authority().unwrap().as_str(),
                                        dns_address.to_string()
                                    );
                                }
                                let bytes = request.into_body().collect().await?.to_bytes();
                                let input = Message::from_vec(&bytes)?;
                                let question = input.queries.first().expect("fixture DNS query");
                                let hostname = question.name.to_utf8();
                                assert_eq!(input.metadata.id, 0);
                                if hostname == "oversized-doh.fixture.test." {
                                    return Ok::<_, anyhow::Error>(
                                        Response::builder()
                                            .header(header::CONTENT_TYPE, "application/dns-message")
                                            .body(Full::new(Bytes::from(vec![0; 65_536])))?,
                                    );
                                }
                                assert!(matches!(
                                    hostname.as_str(),
                                    "cron-doh.fixture.test."
                                        | "wrong-id-doh.fixture.test."
                                        | "wrong-question-doh.fixture.test."
                                ));
                                let answer = match question.query_type {
                                    RecordType::A => RData::A(A(Ipv4Addr::LOCALHOST)),
                                    RecordType::AAAA => {
                                        RData::AAAA(AAAA(Ipv4Addr::LOCALHOST.to_ipv6_mapped()))
                                    }
                                    _ => anyhow::bail!("unexpected DNS question type"),
                                };
                                let mut message = Message::new(
                                    u16::from(hostname == "wrong-id-doh.fixture.test."),
                                    MessageType::Response,
                                    OpCode::Query,
                                );
                                message.metadata.recursion_available = true;
                                let mut echoed = question.clone();
                                if hostname == "wrong-question-doh.fixture.test." {
                                    echoed.name = "other.fixture.test.".parse()?;
                                }
                                message.add_query(echoed);
                                message.answers.push(Record::from_rdata(
                                    question.name.clone(),
                                    120,
                                    answer,
                                ));
                                queries.fetch_add(1, Ordering::Relaxed);
                                Ok::<_, anyhow::Error>(
                                    Response::builder()
                                        .header(header::CONTENT_TYPE, "application/dns-message")
                                        .body(Full::new(Bytes::from(message.to_vec()?)))?,
                                )
                            }
                        });
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    });
                }
            }
        });
        let untrusted = CustomDns {
            servers: endpoints.clone(),
            resolver: Arc::new(OnceCell::new()),
        };
        let name = || "cron-doh.fixture.test".parse().expect("DNS query name");
        assert!(
            timeout(Duration::from_secs(5), untrusted.resolve(name()))
                .await?
                .is_err()
        );
        assert_eq!(queries.load(Ordering::Relaxed), 0);

        let resolver = resolver_builder(&endpoints)
            .await?
            .with_tls_config(trusted_tls)
            .build()?;
        let trusted = CustomDns {
            servers: endpoints,
            resolver: Arc::new(OnceCell::new_with(Some(resolver))),
        };
        if address != certificate_ip {
            assert!(
                timeout(Duration::from_secs(5), trusted.resolve(name()))
                    .await?
                    .is_err()
            );
            assert_eq!(queries.load(Ordering::Relaxed), 0);
            server.abort();
            return Ok(());
        }
        for _ in 0..2 {
            let addresses = timeout(Duration::from_secs(5), trusted.resolve(name()))
                .await?
                .map_err(anyhow::Error::from_boxed)?
                .collect::<Vec<_>>();
            assert!(addresses.contains(&"127.0.0.1:0".parse()?));
        }
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        if address.is_ipv6() {
            for invalid in [
                "wrong-id-doh.fixture.test",
                "wrong-question-doh.fixture.test",
                "oversized-doh.fixture.test",
            ] {
                assert!(
                    timeout(Duration::from_secs(5), trusted.resolve(invalid.parse()?))
                        .await?
                        .is_err(),
                    "{invalid} was accepted"
                );
            }
        }
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn doh_shorthand_and_unsafe_endpoint_forms() -> anyhow::Result<()> {
        use hickory_resolver::config::ProtocolConfig;

        let endpoints = doh_nameservers("dOh@127.0.0.1:8443").await?;
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].connections[0].port, 8443);
        let ProtocolConfig::Https { server_name, path } = &endpoints[0].connections[0].protocol
        else {
            anyhow::bail!("expected HTTP/2 protocol");
        };
        assert_eq!(server_name.as_ref(), "127.0.0.1");
        assert_eq!(path.as_ref(), "/dns-query");
        let endpoints = doh_nameservers("dOh@[::1]:8443").await?;
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].ip, "::1".parse::<IpAddr>()?);
        assert_eq!(endpoints[0].connections[0].port, 8443);
        let ProtocolConfig::Https { server_name, path } = &endpoints[0].connections[0].protocol
        else {
            anyhow::bail!("expected HTTP/2 protocol");
        };
        assert_eq!(server_name.as_ref(), "[::1]");
        assert_eq!(path.as_ref(), "/dns-query");
        for invalid in [
            "http://127.0.0.1/dns-query",
            "https://user:secret@127.0.0.1/dns-query",
            "https://127.0.0.1/dns-query#fragment",
            "https://127.0.0.1:0/dns-query",
            "https://[::1]:0/dns-query",
            "https://[fe80::1%25lo0]/dns-query",
        ] {
            assert!(doh_nameservers(invalid).await.is_err());
        }
        Ok(())
    }

    #[test]
    fn custom_dns_address_forms() {
        for (input, expected) in [
            ("192.0.2.1", "192.0.2.1:53"),
            ("192.0.2.1:1053", "192.0.2.1:1053"),
            ("2001:db8::1", "[2001:db8::1]:53"),
            ("[2001:db8::1]", "[2001:db8::1]:53"),
            ("[2001:db8::1]:1053", "[2001:db8::1]:1053"),
        ] {
            assert_eq!(dns_address(input), Some(expected.parse().unwrap()));
        }
        for input in ["doh@resolver.test", "https://resolver.test/dns-query"] {
            assert!(dns_address(input).is_none());
        }
    }

    #[test]
    fn request_from_task_parses_headers_and_timeout() {
        let task = HttpTask {
            url: "https://example.com/hook".into(),
            method: "post".into(),
            headers: vec!["X-Token: abc".into(), "broken".into()],
            body: "hello".into(),
            success_content: vec!["done".into()],
            timeout: 15,
            insecure_skip_verify: true,
        };
        let request = HttpRequest::from_task(&task);
        assert_eq!(request.url, "https://example.com/hook");
        assert_eq!(request.method, "post");
        assert_eq!(request.headers, [("X-Token".to_owned(), "abc".to_owned())]);
        assert_eq!(request.timeout, Duration::from_secs(15));
        assert!(request.insecure_skip_verify);
    }
}
