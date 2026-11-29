//! Shared HTML5 document shell, escaping primitives, cryptographic CSP nonces,
//! and strict Content-Security-Policy builders.

use anyhow::{Context, Result, anyhow, bail};
use axum::http::HeaderValue;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::i18n::Locale;

/// Verified HTML fragment that has already been escaped or sanitized.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeHtml(pub(crate) String);

impl SafeHtml {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

/// Verified CSS stylesheet text that cannot break out of `<style>` or load
/// active/external resources.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeCss(pub(crate) String);

impl SafeCss {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

/// Strict sandbox CSP for all default, built-in, and custom error pages.
///
/// Deliberately omits `frame-ancestors` so embedded sites still display clean
/// error states inside parent iframes while remaining isolated in an opaque
/// `sandbox` origin with `form-action 'none'` and `base-uri 'none'`.
pub const ERROR_PAGE_CSP: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; base-uri 'none'; form-action 'none'";

/// Sandbox CSP for login page previews inside admin `srcdoc` iframes.
pub const LOGIN_PREVIEW_CSP: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data: https: http:; font-src 'self' data: https: http:; base-uri 'none'; form-action 'none'";

/// Sandbox CSP for navigation panel previews inside admin `srcdoc` iframes.
pub const PANEL_PREVIEW_CSP: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data: https: http:; base-uri 'none'; form-action 'none'";

/// Escapes arbitrary text for safe insertion into HTML element text content.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes arbitrary text for safe insertion into double- or single-quoted
/// HTML attributes.
pub fn escape_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '`' => out.push_str("&#96;"),
            '\0' => {}
            c if c.is_control() => {
                out.push_str(&format!("&#x{:x};", u32::from(c)));
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a JSON or JS literal for safe embedding inside a `<script>` block.
///
/// Converts `</` to `<\/` (so `</script>` becomes `<\/script>`, remaining valid
/// RFC 8259 JSON and JS) and escapes HTML comment openers and Unicode line
/// separators.
pub fn escape_js_in_script(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes.get(i + 1) == Some(&b'/') {
                out.push_str("<\\/");
                i += 2;
                continue;
            }
            if bytes.get(i + 1..i + 4) == Some(b"!--") {
                out.push_str("\\u003c!--");
                i += 4;
                continue;
            }
        }
        let Some(rest) = raw.get(i..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        match ch {
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
        i += ch.len_utf8();
    }
    out
}

/// Serializes `value` as JSON and escapes `</script>` / `<!--` sequences for
/// safe inline embedding inside `<script type="application/json">` or JS vars.
pub fn serialize_script_json<T: Serialize>(value: &T) -> Result<String> {
    let raw = serde_json::to_string(value).context("failed to serialize bootstrap JSON")?;
    Ok(escape_js_in_script(&raw))
}

/// Generates a 128-bit cryptographic random CSP nonce encoded as 32 lowercase
/// hexadecimal characters.
pub fn generate_csp_nonce() -> Result<String> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).map_err(|err| anyhow!("OS CSPRNG unavailable: {err}"))?;
    Ok(hex::encode(buf))
}

/// Infallible convenience wrapper returning a 32-char hex CSP nonce.
pub fn new_nonce() -> String {
    let mut buf = [0u8; 16];
    let _ = getrandom::fill(&mut buf);
    hex::encode(buf)
}

/// Validates that a caller-supplied CSP nonce consists solely of safe token
/// characters (`[A-Za-z0-9_-]`, length `16..=128`).
pub fn validate_nonce(nonce: &str) -> Result<&str> {
    if !(16..=128).contains(&nonce.len()) {
        bail!("CSP nonce length must be between 16 and 128 characters");
    }
    if !nonce
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("CSP nonce contains invalid characters");
    }
    Ok(nonce)
}

/// Returns the static `HeaderValue` for [`ERROR_PAGE_CSP`].
pub fn error_csp_header() -> HeaderValue {
    HeaderValue::from_static(ERROR_PAGE_CSP)
}

/// Builds the CSP string for interactive SSR login pages using `nonce`.
pub fn login_csp(nonce: &str) -> Result<String> {
    let nonce = validate_nonce(nonce)?;
    Ok(format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'; img-src 'self' data:; font-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ))
}

/// Builds the `HeaderValue` CSP for interactive SSR login pages.
pub fn login_csp_header(nonce: &str) -> Result<HeaderValue> {
    let policy = login_csp(nonce)?;
    HeaderValue::from_str(&policy).context("invalid login CSP header value")
}

/// Builds the CSP string for visitor navigation panel pages using `nonce`.
pub fn panel_csp(nonce: &str) -> Result<String> {
    let nonce = validate_nonce(nonce)?;
    Ok(format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; img-src 'self' data: https: http:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
    ))
}

/// Builds the `HeaderValue` CSP for visitor navigation panel pages.
pub fn panel_csp_header(nonce: &str) -> Result<HeaderValue> {
    let policy = panel_csp(nonce)?;
    HeaderValue::from_str(&policy).context("invalid panel CSP header value")
}

/// Formats an [`OffsetDateTime`] in UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_timestamp(ts: OffsetDateTime) -> String {
    let utc = ts.to_offset(time::UtcOffset::UTC).replace_nanosecond(0);
    let dt = utc.unwrap_or_else(|_| ts.to_offset(time::UtcOffset::UTC));
    dt.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Shared base CSS variables and reset using system UI and monospace font
/// stacks (zero external fonts or CDN URLs).
pub const BASE_SHELL_CSS: &str = r#"
:root {
  color-scheme: light dark;
  --fg-font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  --fg-font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --fg-font-serif: ui-serif, Georgia, Cambria, "Times New Roman", "Songti SC", serif;
  --fg-accent: #10b981;
  --fg-accent-ink: #ffffff;
  --fg-bg: #f8fafc;
  --fg-surface: #ffffff;
  --fg-text: #0f172a;
  --fg-muted: #64748b;
  --fg-border: #e2e8f0;
  --fg-danger: #ef4444;
}
@media (prefers-color-scheme: dark) {
  :root {
    --fg-bg: #090d16;
    --fg-surface: #111827;
    --fg-text: #f1f5f9;
    --fg-muted: #94a3b8;
    --fg-border: #1e293b;
    --fg-danger: #f87171;
  }
}
*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; padding: 0; min-height: 100%; font-family: var(--fg-font-sans); background: var(--fg-bg); color: var(--fg-text); -webkit-font-smoothing: antialiased; }
"#;

/// Parameters for assembling a complete HTML5 visitor document.
#[derive(Clone, Debug)]
pub struct DocumentShell<'a> {
    pub locale: Locale,
    pub title: &'a str,
    pub description: Option<&'a str>,
    pub html_data_theme: Option<&'a str>,
    pub body_class: &'a str,
    pub style_nonce: Option<&'a str>,
    pub styles: &'a [SafeCss],
    pub body: SafeHtml,
    pub scripts: SafeHtml,
}

/// Renders a complete, self-contained HTML5 document shell.
pub fn render_document(doc: &DocumentShell<'_>) -> String {
    let mut out = String::with_capacity(4096 + doc.body.as_str().len());
    out.push_str("<!DOCTYPE html>\n<html lang=\"");
    out.push_str(doc.locale.as_str());
    out.push('"');
    if let Some(theme) = doc.html_data_theme {
        out.push_str(" data-theme=\"");
        out.push_str(&escape_attr(theme));
        out.push('"');
    }
    out.push_str(">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta name=\"robots\" content=\"noindex, nofollow\">\n");
    out.push_str("<meta name=\"color-scheme\" content=\"light dark\">\n");
    if let Some(desc) = doc.description
        && !desc.trim().is_empty()
    {
        out.push_str("<meta name=\"description\" content=\"");
        out.push_str(&escape_attr(desc));
        out.push_str("\">\n");
    }
    out.push_str("<title>");
    out.push_str(&escape_html(doc.title));
    out.push_str("</title>\n");

    let nonce_attr = doc
        .style_nonce
        .map(|n| format!(" nonce=\"{}\"", escape_attr(n)))
        .unwrap_or_default();

    out.push_str("<style");
    out.push_str(&nonce_attr);
    out.push('>');
    out.push_str(BASE_SHELL_CSS);
    for sheet in doc.styles {
        out.push('\n');
        out.push_str(sheet.as_str());
    }
    out.push_str("\n</style>\n</head>\n<body");
    if !doc.body_class.trim().is_empty() {
        out.push_str(" class=\"");
        out.push_str(&escape_attr(doc.body_class.trim()));
        out.push('"');
    }
    out.push_str(">\n");
    out.push_str(doc.body.as_str());
    if !doc.scripts.as_str().is_empty() {
        out.push('\n');
        out.push_str(doc.scripts.as_str());
    }
    out.push_str("\n</body>\n</html>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_json_escapes_closing_script_tag() {
        let payload = serde_json::json!({
            "redirect": "/app",
            "danger": "</script><script>alert(1)</script><!--comment-->"
        });
        let encoded = serialize_script_json(&payload).unwrap();
        assert!(!encoded.contains("</script>"));
        assert!(encoded.contains("<\\/script>"));
        assert!(!encoded.contains("<!--"));
        let roundtrip: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(roundtrip, payload);
    }

    #[test]
    fn csp_nonce_is_32_hex_chars_and_unique() {
        let a = generate_csp_nonce().unwrap();
        let b = generate_csp_nonce().unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
