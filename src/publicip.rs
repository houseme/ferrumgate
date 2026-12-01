//! Public-address lookup with fixed per-family echo sources.

use std::{
    ffi::OsStr,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::Result;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Uri, body::Bytes, header};
use tokio::sync::watch;

use fg_admin::{
    ClockLookup,
    publicip::{Family, Lookup},
};
use fg_core::settings::Settings;

/// Third-party echo services, mirroring the upstream defaults.
const IPV4_URLS: [&str; 4] = [
    "https://ipv4.ddnspod.com",
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://myip.ipip.net",
];
const IPV6_URLS: [&str; 4] = [
    "https://ipv6.ddnspod.com",
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://v6.ident.me",
];
const MAX_ECHO_BYTES: usize = 1024;
const RESTRICTED_ECHO: &str = "公网地址查询已受出站策略限制";

/// Builds the probe's HEAD lookup, reporting only the status code.
pub fn probe_head() -> Result<fg_admin::probe::HeadLookup> {
    let client = fg_gateway_client(false)?;
    Ok(Arc::new(move |hostport: String, https: bool| {
        let client = client.clone();
        let authority = format!("{}://{hostport}/", if https { "https" } else { "http" });
        Box::pin(async move {
            let uri =
                hyper::Uri::try_from(authority.as_str()).map_err(|error| error.to_string())?;
            let request = hyper::Request::builder()
                .method(hyper::Method::HEAD)
                .uri(uri)
                .body(Full::new(Bytes::new()))
                .map_err(|error| error.to_string())?;
            let response = tokio::time::timeout(Duration::from_secs(10), client.request(request))
                .await
                .map_err(|_| "operation timed out".to_owned())?
                .map_err(|error| error.to_string())?;
            Ok(response.status().as_u16())
        }) as Pin<Box<dyn std::future::Future<Output = Result<u16, String>> + Send>>
    }))
}

/// Builds the management lookup from startup sources and live outbound policy.
pub fn lookup(settings: watch::Receiver<Arc<Settings>>) -> Result<Lookup> {
    let ipv4 = echo_sources("FERRUMGATE_PUBLIC_IPV4_URL", &IPV4_URLS);
    let ipv6 = echo_sources("FERRUMGATE_PUBLIC_IPV6_URL", &IPV6_URLS);
    let allow_plain = ipv4
        .iter()
        .chain(ipv6.iter())
        .any(|uri| uri.scheme_str() == Some("http"));
    let client = fg_gateway_client(allow_plain)?;
    Ok(Arc::new(move |family: Family| {
        let client = client.clone();
        let mut settings = settings.clone();
        let urls = match family {
            Family::Ipv4 => ipv4.clone(),
            Family::Ipv6 => ipv6.clone(),
        };
        Box::pin(async move {
            let mut last_error = "没有启用的查询地址";
            for uri in urls.iter() {
                let outcome = tokio::select! {
                    biased;
                    _ = settings.wait_for(|config| config.restrict_outbound) => return Err(RESTRICTED_ECHO.to_owned()),
                    result = fetch(&client, uri.clone()) => result,
                };
                last_error = match outcome {
                    Ok(address) if matches_family(address, family) => return Ok(address),
                    Ok(_) => "查询服务返回了错误地址族",
                    Err(error) => error,
                };
            }
            Err(last_error.to_owned())
        }) as Pin<Box<dyn std::future::Future<Output = _> + Send>>
    }))
}

fn echo_sources(name: &str, defaults: &[&str]) -> Arc<[Uri]> {
    let value = std::env::var_os(name);
    source_urls(value.as_deref(), defaults).unwrap_or_else(|| {
        tracing::warn!(
            variable = name,
            "invalid public address reference; lookup disabled"
        );
        Arc::from([])
    })
}

fn source_urls(value: Option<&OsStr>, defaults: &[&str]) -> Option<Arc<[Uri]>> {
    match value {
        None => Some(
            defaults
                .iter()
                .map(|url| url.parse().expect("static echo URL"))
                .collect(),
        ),
        Some(value) => match value.to_str()?.trim() {
            "off" => Some(Arc::from([])),
            url => Some(Arc::from([reference_uri(url)?])),
        },
    }
}

/// Optional operator-selected time reference. Configuration never comes
/// from the self-check request, and restricted instances skip the HEAD.
pub fn clock_lookup(settings: watch::Receiver<Arc<Settings>>) -> Result<Option<ClockLookup>> {
    let Some(value) = std::env::var_os("FERRUMGATE_CLOCK_URL") else {
        return Ok(None);
    };
    let Some(uri) = value.to_str().and_then(reference_uri) else {
        tracing::warn!("FERRUMGATE_CLOCK_URL is not a valid clock reference");
        return Ok(None);
    };
    let client = fg_gateway_client(uri.scheme_str() == Some("http"))?;
    Ok(Some(clock_lookup_at(uri, client, settings)))
}

fn reference_uri(value: &str) -> Option<Uri> {
    if value.len() > 2048 || value.contains('#') {
        return None;
    }
    let uri = value.parse::<Uri>().ok()?;
    if uri.authority()?.as_str().contains('@') || uri.query().is_some() {
        return None;
    }
    let host = uri.host()?;
    match uri.scheme_str()? {
        "https" => Some(uri),
        "http"
            if host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()) =>
        {
            Some(uri)
        }
        _ => None,
    }
}

fn clock_lookup_at(
    uri: Uri,
    client: HttpClient,
    settings: watch::Receiver<Arc<Settings>>,
) -> ClockLookup {
    Arc::new(move || {
        let restricted = settings.borrow().restrict_outbound;
        let client = client.clone();
        let uri = uri.clone();
        Box::pin(async move {
            if restricted {
                return None;
            }
            let request = hyper::Request::head(uri)
                .header(header::CACHE_CONTROL, "no-cache")
                .body(Full::new(Bytes::new()))
                .ok()?;
            let response = client.request(request).await.ok()?;
            if !response.status().is_success() || response.headers().contains_key(header::AGE) {
                return None;
            }
            single_http_date(response.headers())
        })
    })
}

fn single_http_date(headers: &hyper::HeaderMap) -> Option<SystemTime> {
    let all = headers.get_all(header::DATE);
    let mut dates = all.iter();
    let date = dates.next()?.to_str().ok()?;
    if dates.next().is_some() {
        return None;
    }
    httpdate::parse_http_date(date).ok()
}

fn matches_family(address: IpAddr, family: Family) -> bool {
    match family {
        Family::Ipv4 => address.is_ipv4(),
        Family::Ipv6 => address.is_ipv6(),
    }
}

type HttpClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

fn fg_gateway_client(allow_plain: bool) -> Result<HttpClient> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls);
    let connector = if allow_plain {
        connector.https_or_http()
    } else {
        connector.https_only()
    };
    let https = connector.enable_http1().build();
    Ok(
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .retry_canceled_requests(false)
            .build(https),
    )
}

async fn fetch(client: &HttpClient, uri: Uri) -> Result<IpAddr, &'static str> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let response = client.get(uri).await.map_err(|_| "查询服务不可达")?;
        if !response.status().is_success() {
            return Err("查询服务返回 HTTP 错误");
        }
        let body = Limited::new(response.into_body(), MAX_ECHO_BYTES)
            .collect()
            .await
            .map_err(|_| "无法读取查询响应或响应超出上限")?
            .to_bytes();
        std::str::from_utf8(&body)
            .ok()
            .and_then(|text| {
                text.split_whitespace()
                    .find_map(|token| token.parse::<IpAddr>().ok())
            })
            .ok_or("响应不含地址")
    })
    .await
    .map_err(|_| "查询超时")?
}

#[cfg(test)]
mod tests {
    use super::{reference_uri, source_urls};
    use std::ffi::OsStr;

    #[test]
    fn clock_reference_requires_tls_or_literal_loopback() {
        for valid in [
            "https://reference.test/time",
            "http://127.0.0.1:123/time",
            "http://[::1]:123/time",
        ] {
            assert!(reference_uri(valid).is_some(), "rejected {valid}");
        }
        for invalid in [
            "/time",
            "http://reference.test/time",
            "http://localhost/time",
            "https://user:secret@reference.test/time",
            "https://reference.test/?secret=1",
            "https://reference.test/#label",
        ] {
            assert!(reference_uri(invalid).is_none(), "accepted {invalid}");
        }
    }

    #[test]
    fn configured_echo_sources_do_not_fall_back_to_public_services() {
        let defaults = ["https://default.test/echo"];
        let configured = |value| source_urls(Some(OsStr::new(value)), &defaults);
        assert_eq!(source_urls(None, &defaults).unwrap()[0], defaults[0]);
        assert_eq!(
            configured("http://127.0.0.1:9999/echo").unwrap()[0],
            "http://127.0.0.1:9999/echo"
        );
        assert!(configured("off").unwrap().is_empty());
        assert!(configured("http://untrusted.test/echo").is_none());
    }
}
