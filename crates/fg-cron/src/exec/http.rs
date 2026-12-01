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
    TokioResolver,
    config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
};
use reqwest::dns::{Name, Resolve, Resolving};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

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
    let resolver: Mutex<Option<(Vec<String>, Arc<CustomDns>)>> = Mutex::new(None);
    Arc::new(move |request| {
        let settings = settings.borrow().clone();
        let dns = if settings.restrict_outbound || settings.dns_servers.is_empty() {
            None
        } else {
            let mut cache = resolver.lock().expect("cron DNS cache poisoned");
            if !cache
                .as_ref()
                .is_some_and(|(servers, _)| servers == &settings.dns_servers)
            {
                *cache = Some((
                    settings.dns_servers.clone(),
                    Arc::new(CustomDns::new(&settings.dns_servers)),
                ));
            }
            cache.as_ref().map(|(_, dns)| dns.clone())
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

struct CustomDns(Result<TokioResolver, &'static str>);

impl CustomDns {
    fn new(servers: &[String]) -> Self {
        let nameservers = servers
            .iter()
            .map(|server| {
                let address = dns_address(server)
                    .filter(|address| address.port() != 0)
                    .ok_or("cron DNS requires nameservers specified as IP addresses or IP:port")?;
                let mut nameserver = NameServerConfig::udp_and_tcp(address.ip());
                for connection in &mut nameserver.connections {
                    connection.port = address.port();
                }
                Ok(nameserver)
            })
            .collect::<Result<Vec<_>, _>>();
        Self(nameservers.and_then(|nameservers| {
            let mut options = ResolverOpts::default();
            options.use_hosts_file = ResolveHosts::Never;
            TokioResolver::builder_with_config(
                ResolverConfig::from_name_servers(nameservers),
                TokioRuntimeProvider::default(),
            )
            .with_options(options)
            .build()
            .map_err(|_| "cron DNS resolver could not be initialized")
        }))
    }
}

impl Resolve for CustomDns {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.0.clone();
        Box::pin(async move {
            let lookup = resolver
                .map_err(io::Error::other)?
                .lookup_ip(name.as_str())
                .await
                .map_err(|_| io::Error::other("cron DNS lookup failed"))?;
            let addresses: Vec<_> = lookup.iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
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
    dns: Option<Arc<CustomDns>>,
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
