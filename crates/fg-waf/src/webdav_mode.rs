//! WebDAV compatibility mode and `Expect: 100-continue` helpers (WP-55 §3.3).
//!
//! By default OWASP CRS restricts HTTP methods to `GET HEAD POST OPTIONS`,
//! rejects `Lock-Token`, `If`, and `Content-Range` headers, and restricts
//! upload `Content-Type` values. Enabling WebDAV compatibility mode lifts these
//! restrictions for WebDAV/file-sync sites.
//!
//! `Expect: 100-continue` is always allowed on every WAF instance regardless of
//! the WebDAV toggle, since FerrumGate handles `100-continue` itself and
//! clients like `curl` and `rclone` routinely send it.

/// Standard HTTP methods permitted by CRS without WebDAV mode.
pub const STANDARD_METHODS: &[&str] = &["GET", "HEAD", "POST", "OPTIONS"];

/// Additional HTTP methods permitted when WebDAV compatibility mode is enabled.
pub const WEBDAV_METHODS: &[&str] = &[
    "PUT",
    "DELETE",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
];

/// Request headers permitted without protocol violation when WebDAV mode is enabled.
pub const WEBDAV_HEADERS: &[&str] = &["lock-token", "if", "content-range"];

/// Standard upload Content-Types allowed when WebDAV mode is disabled.
pub const STANDARD_CONTENT_TYPES: &[&str] = &[
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "multipart/related",
    "text/xml",
    "application/xml",
    "application/soap+xml",
    "application/json",
    "application/cloudevents+json",
    "application/cloudevents-batch+json",
    "text/plain",
];

/// Returns `true` if `method` is permitted under the instance's WebDAV setting.
pub fn is_method_allowed(method: &str, webdav: bool) -> bool {
    let upper = method.to_ascii_uppercase();
    if STANDARD_METHODS.contains(&upper.as_str()) {
        return true;
    }
    webdav && WEBDAV_METHODS.contains(&upper.as_str())
}

/// Returns `true` if `header_name` is a WebDAV header relaxed in WebDAV mode.
pub fn is_webdav_header(header_name: &str) -> bool {
    WEBDAV_HEADERS
        .iter()
        .any(|h| header_name.eq_ignore_ascii_case(h))
}

/// Returns `true` if the header pair is `Expect: 100-continue` (case-insensitive).
pub fn is_expect_100_continue(name: &str, value: &str) -> bool {
    name.eq_ignore_ascii_case("expect") && value.trim().eq_ignore_ascii_case("100-continue")
}

/// Returns `true` if any header in `headers` is `Expect: 100-continue`.
pub fn has_expect_100_continue(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(name, value)| is_expect_100_continue(name, value))
}

/// Returns `true` if `content_type` is allowed under the instance's WebDAV setting.
///
/// When `webdav` is `true`, upload Content-Type restrictions are lifted entirely.
pub fn is_content_type_allowed(content_type: &str, webdav: bool) -> bool {
    if webdav {
        return true;
    }
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type.is_empty() {
        return true;
    }
    STANDARD_CONTENT_TYPES.contains(&media_type.as_str())
}

/// Generates initialization SecLang directives that configure WebDAV variables
/// (`tx.webdav_mode`, `tx.allowed_methods`, `tx.allowed_request_content_type`)
/// inside the `fg_waf_engine` transaction.
pub fn seclang_directives(webdav: bool) -> String {
    let allowed_methods = if webdav {
        "GET HEAD POST OPTIONS PUT DELETE PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK"
    } else {
        "GET HEAD POST OPTIONS"
    };
    let webdav_flag = if webdav { "1" } else { "0" };
    let allowed_ct = if webdav {
        ""
    } else {
        "|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |text/plain|"
    };

    format!(
        "SecAction \"id:900100,phase:1,nolog,pass,t:none,\
         setvar:'tx.webdav_mode={webdav_flag}',\
         setvar:'tx.allowed_methods={allowed_methods}',\
         setvar:'tx.allowed_request_content_type={allowed_ct}'\"\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_vs_webdav_methods() {
        for m in STANDARD_METHODS {
            assert!(is_method_allowed(m, false));
            assert!(is_method_allowed(m, true));
        }
        for m in WEBDAV_METHODS {
            assert!(!is_method_allowed(m, false), "{m} should require webdav");
            assert!(
                is_method_allowed(m, true),
                "{m} should be allowed in webdav"
            );
        }
        assert!(!is_method_allowed("TRACE", false));
        assert!(!is_method_allowed("TRACE", true));
    }

    #[test]
    fn webdav_headers_and_content_type() {
        assert!(is_webdav_header("Lock-Token"));
        assert!(is_webdav_header("IF"));
        assert!(is_webdav_header("Content-Range"));
        assert!(!is_webdav_header("X-Custom"));

        assert!(!is_content_type_allowed("application/octet-stream", false));
        assert!(is_content_type_allowed("application/octet-stream", true));
        assert!(is_content_type_allowed(
            "application/json; charset=utf-8",
            false
        ));
    }

    #[test]
    fn expect_100_continue_detection() {
        let headers = vec![("Expect".to_owned(), "100-Continue".to_owned())];
        assert!(has_expect_100_continue(&headers));
        assert!(!is_expect_100_continue("Expect", "something-else"));
    }
}
