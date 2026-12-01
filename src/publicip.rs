//! Default public-address lookup: try each public echo service for the
//! family until one answers with a parseable address.

use std::{
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::Result;
use http_body_util::{BodyExt, Full};
use hyper::{Uri, body::Bytes, header};

use fg_admin::{
    ClockLookup,
    publicip::{Family, Lookup},
};
use fg_core::settings::Settings;

/// Third-party echo services, mirroring the upstream defaults; users can
/// point these elsewhere once the settings surface them.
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

/// Builds the production lookup used by the management process.
pub fn lookup() -> Result<Lookup> {
    let client = fg_gateway_client(false)?;
    Ok(Arc::new(move |family: Family| {
        let client = client.clone();
        Box::pin(async move {
            let urls = match family {
                Family::Ipv4 => IPV4_URLS,
                Family::Ipv6 => IPV6_URLS,
            };
            let mut last_error = String::from("没有可用的查询地址");
            for url in urls {
                match fetch(&client, url).await {
                    Ok(address) => {
                        if matches_family(address, family) {
                            return Ok(address);
                        }
                        last_error = format!("{url} 返回了错误地址族的地址 {address}");
                    }
                    Err(error) => last_error = format!("{url}: {error}"),
                }
            }
            Err(last_error)
        }) as Pin<Box<dyn std::future::Future<Output = _> + Send>>
    }))
}

/// Optional operator-selected time reference. Configuration never comes
/// from the self-check request, and restricted instances skip the HEAD.
pub fn clock_lookup(
    settings: tokio::sync::watch::Receiver<Arc<Settings>>,
) -> Result<Option<ClockLookup>> {
    let Some(value) = std::env::var_os("FERRUMGATE_CLOCK_URL") else {
        return Ok(None);
    };
    let Some(uri) = value.to_str().and_then(clock_uri) else {
        tracing::warn!("FERRUMGATE_CLOCK_URL is not a valid clock reference");
        return Ok(None);
    };
    let client = fg_gateway_client(uri.scheme_str() == Some("http"))?;
    Ok(Some(clock_lookup_at(uri, client, settings)))
}

fn clock_uri(value: &str) -> Option<Uri> {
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
    settings: tokio::sync::watch::Receiver<Arc<Settings>>,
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

async fn fetch(client: &HttpClient, url: &str) -> Result<IpAddr> {
    let response = tokio::time::timeout(
        Duration::from_secs(10),
        client.get(hyper::Uri::try_from(url)?),
    )
    .await??;
    let status = response.status();
    let body = response.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        anyhow::bail!("HTTP {status}");
    }
    let text = String::from_utf8_lossy(&body);
    // Services answer with the bare address, sometimes with a trailing
    // newline or a sentence; find the address token within.
    let address = text
        .split_whitespace()
        .find_map(|token| token.parse::<IpAddr>().ok())
        .ok_or_else(|| anyhow::anyhow!("响应不含地址"))?;
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::clock_uri;

    #[test]
    fn clock_reference_requires_tls_or_literal_loopback() {
        for valid in [
            "https://reference.test/time",
            "http://127.0.0.1:123/time",
            "http://[::1]:123/time",
        ] {
            assert!(clock_uri(valid).is_some(), "rejected {valid}");
        }
        for invalid in [
            "/time",
            "http://reference.test/time",
            "http://localhost/time",
            "https://user:secret@reference.test/time",
            "https://reference.test/?secret=1",
            "https://reference.test/#label",
        ] {
            assert!(clock_uri(invalid).is_none(), "accepted {invalid}");
        }
    }
}
