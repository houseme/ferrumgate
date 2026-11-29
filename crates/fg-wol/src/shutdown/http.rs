//! HTTP-based remote shutdown executor with auto method/JSON detection and 16 KiB caps.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};

use crate::magic::BoxFuture;
use crate::model::{Action, Device, HttpAction, ShutdownMode, limits};
use crate::shutdown::{ShutdownError, ShutdownOutcome};
use crate::validate::validate_http_action;

/// Prepared outgoing HTTP request passed to an injectable `HttpTransportFn`.
#[derive(Debug, Clone)]
pub struct PreparedHttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub insecure_skip_verify: bool,
    pub timeout: Duration,
}

/// Raw HTTP response returned by an injectable `HttpTransportFn`.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Injectable HTTP transport function for deterministic in-memory tests.
pub type HttpTransportFn = Arc<
    dyn Fn(PreparedHttpRequest) -> BoxFuture<'static, Result<RawHttpResponse, ShutdownError>>
        + Send
        + Sync,
>;

/// Determine the effective HTTP method: POST when body is non-empty and method is auto/empty,
/// otherwise GET.
pub fn resolve_method(action: &HttpAction) -> Result<Method, ShutdownError> {
    let trimmed = action.method.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return Ok(if action.body.is_empty() {
            Method::GET
        } else {
            Method::POST
        });
    }
    Method::from_bytes(trimmed.to_ascii_uppercase().as_bytes())
        .map_err(|e| ShutdownError::HttpInvalid(format!("invalid HTTP method '{trimmed}': {e}")))
}

/// Build the request headers, auto-injecting `Content-Type: application/json` when the body
/// starts with `{` or `[` and no explicit `Content-Type` header is set.
pub fn build_headers(action: &HttpAction) -> Result<HeaderMap, ShutdownError> {
    let mut headers = HeaderMap::new();
    let mut has_content_type = false;

    for raw in &action.headers {
        let Some((name_raw, val_raw)) = raw.split_once(':') else {
            return Err(ShutdownError::HttpInvalid(format!(
                "invalid header format: {raw}"
            )));
        };
        let name = HeaderName::from_bytes(name_raw.trim().as_bytes())
            .map_err(|e| ShutdownError::HttpInvalid(format!("invalid header name: {e}")))?;
        if name == CONTENT_TYPE {
            has_content_type = true;
        }
        let val = HeaderValue::from_str(val_raw.trim())
            .map_err(|e| ShutdownError::HttpInvalid(format!("invalid header value: {e}")))?;
        headers.append(name, val);
    }

    if !has_content_type {
        let trimmed_body = action.body.trim_start();
        if trimmed_body.starts_with('{') || trimmed_body.starts_with('[') {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
    }

    Ok(headers)
}

fn prepare_request(
    http_action: &HttpAction,
    timeout: Duration,
) -> Result<PreparedHttpRequest, ShutdownError> {
    validate_http_action(http_action).map_err(|e| ShutdownError::HttpInvalid(e.to_string()))?;

    if http_action.body.len() > limits::HTTP_BODY_LIMIT {
        return Err(ShutdownError::HttpInvalid(format!(
            "request body exceeds {} bytes",
            limits::HTTP_BODY_LIMIT
        )));
    }

    let method = resolve_method(http_action)?;
    let headers = build_headers(http_action)?;

    Ok(PreparedHttpRequest {
        method,
        url: http_action.url.clone(),
        headers,
        body: http_action.body.as_bytes().to_vec(),
        insecure_skip_verify: http_action.insecure_skip_verify,
        timeout,
    })
}

fn finish_response(
    status_code: u16,
    raw_body: &[u8],
    action: Action,
) -> Result<ShutdownOutcome, ShutdownError> {
    let capped = &raw_body[..raw_body.len().min(limits::HTTP_OUTPUT_LIMIT)];
    let output = String::from_utf8_lossy(capped).into_owned();
    if (200..300).contains(&status_code) {
        Ok(ShutdownOutcome {
            mode: ShutdownMode::Http,
            action,
            started: true,
            status_code: Some(status_code),
            output,
        })
    } else {
        Err(ShutdownError::HttpFailed {
            status: Some(status_code),
            message: if output.is_empty() {
                format!("HTTP {status_code}")
            } else {
                format!("HTTP {status_code}: {output}")
            },
        })
    }
}

pub async fn execute(
    device: &Device,
    action: Action,
    timeout: Duration,
) -> Result<ShutdownOutcome, ShutdownError> {
    let http_action = device.shutdown_http.as_ref().ok_or_else(|| {
        ShutdownError::NotConfigured("HTTP shutdown action is not configured".into())
    })?;
    execute_http_action(http_action, action, timeout).await
}

/// Execute an HTTP shutdown action using an injectable `HttpTransportFn` with bounded timeout
/// and 16 KiB response body truncation.
pub async fn execute_http_action_with(
    http_action: &HttpAction,
    action: Action,
    timeout: Duration,
    transport: &HttpTransportFn,
) -> Result<ShutdownOutcome, ShutdownError> {
    let prepared = prepare_request(http_action, timeout)?;
    let raw = tokio::time::timeout(timeout, transport(prepared))
        .await
        .map_err(|_| ShutdownError::Timeout)??;
    finish_response(raw.status, &raw.body, action)
}

pub async fn execute_http_action(
    http_action: &HttpAction,
    action: Action,
    timeout: Duration,
) -> Result<ShutdownOutcome, ShutdownError> {
    let prepared = prepare_request(http_action, timeout)?;

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(prepared.insecure_skip_verify)
        .timeout(prepared.timeout)
        .build()
        .map_err(|e| ShutdownError::HttpFailed {
            status: None,
            message: format!("failed to build HTTP client: {e}"),
        })?;

    let mut req = client
        .request(prepared.method, &prepared.url)
        .headers(prepared.headers);
    if !prepared.body.is_empty() {
        req = req.body(prepared.body);
    }

    let mut resp = req.send().await.map_err(|e| ShutdownError::HttpFailed {
        status: None,
        message: format!("HTTP request failed: {e}"),
    })?;

    let status = resp.status();
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| ShutdownError::HttpFailed {
        status: Some(status.as_u16()),
        message: format!("failed reading HTTP response: {e}"),
    })? {
        let remaining = limits::HTTP_OUTPUT_LIMIT.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = remaining.min(chunk.len());
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= limits::HTTP_OUTPUT_LIMIT {
            break;
        }
    }

    finish_response(status.as_u16(), &buf, action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_method_and_json_content_type() {
        let get_act = HttpAction {
            method: String::new(),
            url: "http://127.0.0.1/off".into(),
            headers: vec![],
            body: String::new(),
            insecure_skip_verify: false,
        };
        assert_eq!(resolve_method(&get_act).unwrap(), Method::GET);
        assert!(build_headers(&get_act).unwrap().get(CONTENT_TYPE).is_none());

        let post_json = HttpAction {
            method: "auto".into(),
            url: "http://127.0.0.1/off".into(),
            headers: vec![],
            body: r#"{"cmd":"off"}"#.into(),
            insecure_skip_verify: false,
        };
        assert_eq!(resolve_method(&post_json).unwrap(), Method::POST);
        assert_eq!(
            build_headers(&post_json)
                .unwrap()
                .get(CONTENT_TYPE)
                .unwrap(),
            "application/json"
        );

        let custom_ct = HttpAction {
            method: String::new(),
            url: "http://127.0.0.1/off".into(),
            headers: vec!["Content-Type: text/plain".into()],
            body: r#"{"cmd":"off"}"#.into(),
            insecure_skip_verify: false,
        };
        assert_eq!(
            build_headers(&custom_ct)
                .unwrap()
                .get(CONTENT_TYPE)
                .unwrap(),
            "text/plain"
        );
    }

    #[tokio::test]
    async fn shutdown_body_limit_16kib_rejected() {
        let too_large = HttpAction {
            method: "POST".into(),
            url: "http://127.0.0.1:1/off".into(),
            headers: vec![],
            body: "a".repeat(limits::HTTP_BODY_LIMIT + 1),
            insecure_skip_verify: false,
        };
        let err = execute_http_action(&too_large, Action::Shutdown, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(err, ShutdownError::HttpInvalid(_)));
    }
}
