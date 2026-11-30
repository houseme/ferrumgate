//! WP-86 server-side rendered visitor pages (`fg-page`).

#![forbid(unsafe_code)]

pub mod login_style;

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};

/// Whether the request explicitly accepts HTML. Wildcards alone do not select
/// a browser page, and a zero-quality HTML entry declines it.
pub fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| {
            let mut parts = item.split(';');
            parts
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/html"))
                && !parts.any(|param| {
                    param.trim().split_once('=').is_some_and(|(name, value)| {
                        name.trim().eq_ignore_ascii_case("q")
                            && value.trim().parse::<f32>().ok() == Some(0.0)
                    })
                })
        })
}

/// Respond with a rendered visitor page. Dynamic HTML must already be escaped
/// and custom HTML sanitized by its renderer. HEAD responses retain the GET
/// representation length.
pub fn html(
    status: StatusCode,
    markup: impl Into<Bytes>,
    head_only: bool,
    csp: Option<HeaderValue>,
) -> Response {
    html_bytes(status, markup.into(), head_only, csp).map(Body::from)
}

/// Builds the same HTML response for callers with their own body type.
pub fn html_bytes(
    status: StatusCode,
    markup: Bytes,
    head_only: bool,
    csp: Option<HeaderValue>,
) -> Response<Bytes> {
    let length = markup.len();
    let mut response = Response::new(if head_only { Bytes::new() } else { markup });
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Some(csp) = csp {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    response
}

/// Static anonymous 404 for a missing management entry marker.
pub fn management_entry_not_found() -> Response {
    html(
        StatusCode::NOT_FOUND,
        "<!DOCTYPE html><html><head><title>404 Not Found</title>\
         <meta name=\"robots\" content=\"noindex\"></head>\
         <body><h1>404 Not Found</h1></body></html>",
        false,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_html_honors_explicit_types_and_multiple_header_lines() {
        let mut headers = HeaderMap::new();
        assert!(!accepts_html(&headers));
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/*"),
        );
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("text/html;q=0, */*"),
        );
        assert!(!accepts_html(&headers));
        headers.append(header::ACCEPT, HeaderValue::from_static("TEXT/HTML; q=0.8"));
        assert!(accepts_html(&headers));
    }

    #[test]
    fn html_preserves_representation_headers_for_head() {
        let markup = "<h1>服务不可用</h1>";
        let csp = HeaderValue::from_static("sandbox; default-src 'none'");
        let get = html(
            StatusCode::SERVICE_UNAVAILABLE,
            markup,
            false,
            Some(csp.clone()),
        );
        let head = html(
            StatusCode::SERVICE_UNAVAILABLE,
            markup,
            true,
            Some(csp.clone()),
        );
        assert_eq!(get.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(get.status(), head.status());
        assert_eq!(get.headers(), head.headers());
        assert_eq!(
            head.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert_eq!(
            head.headers()[header::CONTENT_LENGTH],
            markup.len().to_string()
        );
        assert_eq!(head.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(head.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(head.headers()[header::CONTENT_SECURITY_POLICY], csp);
    }
}
