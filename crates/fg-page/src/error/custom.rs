//! Custom error page HTML/CSS sanitizer, inspection report, and XSS-safe
//! placeholder renderer.

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    error::{ErrorPageModel, ResolvedErrorCopy},
    layout::{SafeCss, SafeHtml, escape_attr},
};

/// Maximum accepted custom error page HTML size (64 KiB).
pub const MAX_CUSTOM_HTML_BYTES: usize = 64 * 1024;

/// Maximum accepted custom CSS size (32 KiB).
pub const MAX_CUSTOM_CSS_BYTES: usize = 32 * 1024;

/// Canonical placeholder tokens expanded during custom error page rendering.
pub const PLACEHOLDERS: [&str; 7] = [
    "{{status}}",
    "{{title}}",
    "{{message}}",
    "{{request_id}}",
    "{{host}}",
    "{{path}}",
    "{{timestamp}}",
];

/// Inspection and sanitization report produced when validating a custom error
/// page template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizeReport {
    pub html: SafeHtml,
    pub size: usize,
    pub page_title: String,
    pub removed: Vec<String>,
    pub warnings: Vec<String>,
    pub placeholders: Vec<String>,
}

fn push_unique(vec: &mut Vec<String>, item: impl Into<String>) {
    let val = item.into();
    if !vec.contains(&val) {
        vec.push(val);
    }
}

/// Decodes HTML numeric and common named character references in an attribute
/// value and strips ASCII whitespace/control characters so obfuscated schemes
/// like `java&#x09;script&#58;` are reliably caught.
pub(crate) fn normalize_uri_for_scheme_check(raw: &str) -> String {
    let mut decoded = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(rel_end) = raw[i..].find(';').filter(|&len| len <= 14)
        {
            let entity = &raw[i + 1..i + rel_end];
            let replacement = if let Some(hex_digits) = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
            {
                u32::from_str_radix(hex_digits, 16)
                    .ok()
                    .and_then(char::from_u32)
            } else if let Some(dec_digits) = entity.strip_prefix('#') {
                dec_digits.parse::<u32>().ok().and_then(char::from_u32)
            } else if entity.eq_ignore_ascii_case("colon") {
                Some(':')
            } else if entity.eq_ignore_ascii_case("tab") || entity.eq_ignore_ascii_case("newline") {
                Some(' ')
            } else if entity.eq_ignore_ascii_case("sol") {
                Some('/')
            } else {
                None
            };
            if let Some(ch) = replacement {
                decoded.push(ch);
                i += rel_end + 1;
                continue;
            }
        }
        let Some(ch) = raw[i..].chars().next() else {
            break;
        };
        decoded.push(ch);
        i += ch.len_utf8();
    }

    decoded
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Returns `true` if `uri` uses an active/executable or HTML-bearing scheme.
pub(crate) fn is_dangerous_uri_scheme(uri: &str) -> bool {
    let norm = normalize_uri_for_scheme_check(uri);
    norm.starts_with("javascript:")
        || norm.starts_with("vbscript:")
        || norm.starts_with("livescript:")
        || norm.starts_with("data:text/html")
        || norm.starts_with("data:application/xhtml")
        || norm.starts_with("data:text/xml")
        || norm.starts_with("data:application/xml")
        || norm.starts_with("data:image/svg+xml")
}

fn is_external_http_uri(uri: &str) -> bool {
    let norm = normalize_uri_for_scheme_check(uri);
    norm.starts_with("http://") || norm.starts_with("https://") || norm.starts_with("//")
}

/// Strips CSS comments (`/* ... */`) and decodes CSS backslash hex escapes
/// (`\65 ` -> `e`) so obfuscated constructs (`expr/**/ession(`, `@\69 mport`)
/// cannot evade detection.
pub(crate) fn decode_css_for_inspection(css: &str) -> String {
    let mut no_comments = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        let Some(ch) = css[i..].chars().next() else {
            break;
        };
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    let mut out = String::with_capacity(no_comments.len());
    let mut chars = no_comments.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let mut hex_buf = String::new();
            while hex_buf.len() < 6 {
                if let Some(&next) = chars.peek()
                    && next.is_ascii_hexdigit()
                {
                    hex_buf.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            if !hex_buf.is_empty() {
                if let Some(&ws) = chars.peek()
                    && ws.is_ascii_whitespace()
                {
                    chars.next();
                }
                if let Some(decoded) = u32::from_str_radix(&hex_buf, 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(decoded);
                }
            } else if let Some(escaped) = chars.next()
                && escaped != '\n'
                && escaped != '\r'
            {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Sanitizes a CSS stylesheet or inline style block, enforcing
/// [`MAX_CUSTOM_CSS_BYTES`] and removing `@import`, `expression(...)`,
/// `behavior:`, `-moz-binding`, dangerous/external `url(...)`, visitor
/// placeholders, and `<` characters.
pub fn sanitize_custom_css(raw_css: &str) -> Result<(SafeCss, Vec<String>)> {
    ensure!(
        raw_css.len() <= MAX_CUSTOM_CSS_BYTES,
        "custom CSS exceeds maximum size of {MAX_CUSTOM_CSS_BYTES} bytes"
    );
    ensure!(!raw_css.contains('\0'), "custom CSS contains NUL bytes");
    let mut removed = Vec::new();
    let cleaned = clean_css_internal(raw_css, &mut removed);
    Ok((SafeCss(cleaned), removed))
}

pub(crate) fn clean_css_internal(raw_css: &str, removed: &mut Vec<String>) -> String {
    // Strip comments first so comment-split tokens (`expr/**/ession`) cannot survive.
    let mut stripped = String::with_capacity(raw_css.len());
    let bytes = raw_css.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'/' && bytes.get(idx + 1) == Some(&b'*') {
            idx += 2;
            while idx < bytes.len() {
                if bytes[idx] == b'*' && bytes.get(idx + 1) == Some(&b'/') {
                    idx += 2;
                    break;
                }
                idx += 1;
            }
            stripped.push(' ');
            continue;
        }
        let Some(ch) = raw_css[idx..].chars().next() else {
            break;
        };
        stripped.push(ch);
        idx += ch.len_utf8();
    }

    // Strip visitor-specific placeholders from CSS to prevent exfiltration.
    for token in [
        "{{host}}",
        "{{path}}",
        "{{request_id}}",
        "{host}",
        "{path}",
        "{request_id}",
    ] {
        if stripped.contains(token) {
            stripped = stripped.replace(token, "");
            push_unique(removed, format!("css placeholder {token}"));
        }
    }

    // Remove `@import` and `@charset` statements and sanitize `url(...)` / dangerous functions.
    let mut stage = String::with_capacity(stripped.len());
    let sbytes = stripped.as_bytes();
    let mut i = 0;
    while i < sbytes.len() {
        if sbytes[i] == b'@' {
            let rest_decoded = decode_css_for_inspection(&stripped[i..]);
            let lower = rest_decoded.to_ascii_lowercase();
            if lower.starts_with("@import") || lower.starts_with("@charset") {
                push_unique(removed, "@import");
                while i < sbytes.len() && sbytes[i] != b';' && sbytes[i] != b'\n' {
                    if sbytes[i] == b'{' {
                        let mut depth = 1usize;
                        i += 1;
                        while i < sbytes.len() && depth > 0 {
                            if sbytes[i] == b'{' {
                                depth += 1;
                            } else if sbytes[i] == b'}' {
                                depth -= 1;
                            }
                            i += 1;
                        }
                        break;
                    }
                    i += 1;
                }
                if i < sbytes.len() && sbytes[i] == b';' {
                    i += 1;
                }
                continue;
            }
        }

        // Check for `url(` or `expression(` at current identifier boundary.
        if sbytes[i].is_ascii_alphabetic() || sbytes[i] == b'\\' || sbytes[i] == b'-' {
            let ident_start = i;
            while i < sbytes.len()
                && (sbytes[i].is_ascii_alphanumeric()
                    || matches!(sbytes[i], b'-' | b'_' | b'\\' | b' ' | b'\t'))
            {
                // Stop if whitespace is not immediately after a backslash escape.
                if matches!(sbytes[i], b' ' | b'\t') {
                    let prev_slash = ident_start < i && sbytes[i - 1] == b'\\';
                    if !prev_slash {
                        break;
                    }
                }
                i += 1;
            }
            let ident_raw = &stripped[ident_start..i];
            let ident_norm = decode_css_for_inspection(ident_raw)
                .trim()
                .to_ascii_lowercase();

            let mut ws = i;
            while ws < sbytes.len() && sbytes[ws].is_ascii_whitespace() {
                ws += 1;
            }

            if ws < sbytes.len() && sbytes[ws] == b'(' {
                if ident_norm == "expression" || ident_norm.ends_with("expression") {
                    push_unique(removed, "css expression()");
                    i = skip_balanced_parens(&stripped, ws);
                    continue;
                }
                if ident_norm == "url" || ident_norm.ends_with("url") {
                    let end_paren = skip_balanced_parens(&stripped, ws);
                    let inner = stripped[ws + 1..end_paren.saturating_sub(1)].trim();
                    let unquoted = inner
                        .trim_matches(|c| c == '"' || c == '\'')
                        .trim();
                    let decoded_target = decode_css_for_inspection(unquoted);
                    if !is_allowed_css_url(&decoded_target) {
                        push_unique(removed, "css url()");
                        i = end_paren;
                        continue;
                    }
                    let safe_slice = escape_css_angle_brackets(&stripped[ident_start..end_paren]);
                    stage.push_str(&safe_slice);
                    i = end_paren;
                    continue;
                }
            }

            if ws < sbytes.len()
                && sbytes[ws] == b':'
                && (ident_norm == "behavior" || ident_norm == "-moz-binding")
            {
                push_unique(removed, format!("css {ident_norm}:"));
                i = skip_css_declaration(&stripped, ws + 1);
                continue;
            }

            stage.push_str(&escape_css_angle_brackets(ident_raw));
            continue;
        }

        let Some(ch) = stripped[i..].chars().next() else {
            break;
        };
        if ch == '<' {
            stage.push_str("\\3c ");
        } else if ch == '>' {
            stage.push_str("\\3e ");
        } else {
            stage.push(ch);
        }
        i += ch.len_utf8();
    }

    // Final sweep on decoded CSS to guarantee obfuscated `javascript:` / `vbscript:` / `expression(` cannot survive.
    let final_check = decode_css_for_inspection(&stage).to_ascii_lowercase();
    if final_check.contains("expression(")
        || final_check.contains("javascript:")
        || final_check.contains("vbscript:")
        || final_check.contains("-moz-binding")
    {
        push_unique(removed, "obfuscated css payload");
        return String::new();
    }

    stage
}

fn is_allowed_css_url(target: &str) -> bool {
    let norm = normalize_uri_for_scheme_check(target);
    if norm.is_empty() || norm.starts_with('#') {
        return true;
    }
    norm.starts_with("data:image/png")
        || norm.starts_with("data:image/jpeg")
        || norm.starts_with("data:image/jpg")
        || norm.starts_with("data:image/webp")
        || norm.starts_with("data:image/gif")
        || norm.starts_with("data:image/avif")
        || norm.starts_with("data:font/")
        || norm.starts_with("data:application/font")
}

fn escape_css_angle_brackets(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '<' => out.push_str("\\3c "),
            '>' => out.push_str("\\3e "),
            _ => out.push(ch),
        }
    }
    out
}

fn skip_balanced_parens(s: &str, open_idx: usize) -> usize {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_css_declaration(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() && bytes[i] != b';' && bytes[i] != b'}' {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b';' {
        i + 1
    } else {
        i
    }
}

/// Validates and sanitizes raw custom error page bytes.
pub fn sanitize_custom_bytes(bytes: &[u8]) -> Result<SanitizeReport> {
    ensure!(!bytes.is_empty(), "custom error page cannot be empty");
    ensure!(
        bytes.len() <= MAX_CUSTOM_HTML_BYTES,
        "custom error page exceeds maximum size of {MAX_CUSTOM_HTML_BYTES} bytes"
    );
    ensure!(
        !bytes.contains(&0),
        "custom error page contains NUL bytes and does not appear to be text"
    );
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("custom error page must be valid UTF-8"))?;
    sanitize_custom_html(text, None)
}

/// Validates and sanitizes custom error page HTML and optional companion CSS.
pub fn sanitize_custom_html(raw_html: &str, extra_css: Option<&str>) -> Result<SanitizeReport> {
    let html = raw_html.strip_prefix('\u{FEFF}').unwrap_or(raw_html);
    ensure!(!html.contains('\0'), "custom error page contains NUL bytes");
    ensure!(
        !html.trim().is_empty(),
        "custom error page content cannot be empty"
    );
    ensure!(
        html.len() <= MAX_CUSTOM_HTML_BYTES,
        "custom error page exceeds maximum size of {MAX_CUSTOM_HTML_BYTES} bytes"
    );
    if let Some(css) = extra_css {
        ensure!(!css.contains('\0'), "custom CSS contains NUL bytes");
        ensure!(
            css.len() <= MAX_CUSTOM_CSS_BYTES,
            "custom CSS exceeds maximum size of {MAX_CUSTOM_CSS_BYTES} bytes"
        );
    }

    let mut removed = Vec::new();
    let mut warnings = Vec::new();
    let mut total_css_bytes = extra_css.map_or(0, str::len);
    let mut saw_element = false;
    let mut saw_viewport = false;
    let mut has_doctype = false;
    let mut visible_text_len = 0usize;
    let mut page_title = String::new();
    let mut in_title = false;

    let mut out = String::with_capacity(html.len() + 128);
    let bytes = html.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // HTML comment: strip comments to prevent conditional comment quirks.
            if bytes.get(i..i + 4) == Some(b"<!--") {
                if let Some(end) = html[i + 4..].find("-->") {
                    i += 4 + end + 3;
                } else {
                    break;
                }
                continue;
            }

            // Doctype declaration.
            if html[i..]
                .get(..9)
                .is_some_and(|p| p.eq_ignore_ascii_case("<!doctype"))
            {
                if let Some(end) = find_tag_close(html, i + 2) {
                    has_doctype = true;
                    out.push_str("<!DOCTYPE html>");
                    i = end + 1;
                    continue;
                }
                break;
            }

            // Other `<!` / `<?` declarations (CDATA, XML PI): strip safely.
            if matches!(bytes.get(i + 1), Some(b'!' | b'?')) {
                if let Some(end) = find_tag_close(html, i + 2) {
                    i = end + 1;
                    continue;
                }
                break;
            }

            let is_closing = bytes.get(i + 1) == Some(&b'/');
            let name_start = if is_closing { i + 2 } else { i + 1 };
            let mut name_end = name_start;
            while name_end < bytes.len()
                && (bytes[name_end].is_ascii_alphanumeric()
                    || matches!(bytes[name_end], b'-' | b':'))
            {
                name_end += 1;
            }

            if name_end == name_start {
                // Stray `<` in text content: escape it!
                out.push_str("&lt;");
                i += 1;
                continue;
            }

            let tag_name = html[name_start..name_end].to_ascii_lowercase();
            let Some(tag_close) = find_tag_close(html, name_end) else {
                out.push_str("&lt;");
                i += 1;
                continue;
            };

            // Paired active/dangerous elements removed along with inner content.
            if matches!(
                tag_name.as_str(),
                "script"
                    | "noscript"
                    | "iframe"
                    | "frame"
                    | "frameset"
                    | "portal"
                    | "object"
                    | "applet"
                    | "math"
                    | "template"
                    | "foreignobject"
            ) {
                push_unique(&mut removed, format!("<{tag_name}>"));
                if is_closing {
                    i = tag_close + 1;
                } else {
                    i = skip_until_closing_tag(html, tag_close + 1, &tag_name);
                }
                continue;
            }

            // Void or standalone dangerous tags.
            if matches!(tag_name.as_str(), "embed" | "base" | "link") {
                push_unique(&mut removed, format!("<{tag_name}>"));
                if tag_name == "link" {
                    push_unique(
                        &mut warnings,
                        "external <link> stylesheets/resources are blocked by sandbox CSP",
                    );
                }
                i = tag_close + 1;
                continue;
            }

            // Unwrap `<form>` tags while keeping inner display elements.
            if tag_name == "form" {
                push_unique(&mut removed, "<form>");
                i = tag_close + 1;
                continue;
            }

            // Handle `<style>...</style>` blocks with CSS sanitization.
            if tag_name == "style" && !is_closing {
                let content_start = tag_close + 1;
                let (content_end, after_close) =
                    find_raw_closing_tag(html, content_start, "style");
                let css_body = &html[content_start..content_end];
                total_css_bytes = total_css_bytes.saturating_add(css_body.len());
                ensure!(
                    total_css_bytes <= MAX_CUSTOM_CSS_BYTES,
                    "embedded CSS exceeds maximum size of {MAX_CUSTOM_CSS_BYTES} bytes"
                );
                let cleaned_css = clean_css_internal(css_body, &mut removed);
                saw_element = true;
                out.push_str("<style>");
                out.push_str(&cleaned_css);
                out.push_str("</style>");
                i = after_close;
                continue;
            }

            if is_closing {
                if tag_name == "title" {
                    in_title = false;
                }
                // Insert extra_css right before `</head>` if present.
                if tag_name == "head"
                    && let Some(extra) = extra_css
                    && !extra.trim().is_empty()
                {
                    let cleaned = clean_css_internal(extra, &mut removed);
                    out.push_str("<style>");
                    out.push_str(&cleaned);
                    out.push_str("</style>");
                }
                out.push_str("</");
                out.push_str(&tag_name);
                out.push('>');
                i = tag_close + 1;
                continue;
            }

            // Parse attributes on opening tag.
            let raw_attr_region = &html[name_end..tag_close];
            let (self_closing, attrs) = parse_attributes(raw_attr_region);

            if tag_name == "meta" {
                let has_http_equiv = attrs
                    .iter()
                    .any(|a| a.name.eq_ignore_ascii_case("http-equiv"));
                if has_http_equiv {
                    push_unique(&mut removed, "<meta http-equiv>");
                    i = tag_close + 1;
                    continue;
                }
                if attrs.iter().any(|a| {
                    a.name.eq_ignore_ascii_case("name")
                        && a.value
                            .as_deref()
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("viewport"))
                }) {
                    saw_viewport = true;
                }
            }

            if tag_name == "title" {
                in_title = true;
            }
            if tag_name == "img" || tag_name == "svg" {
                visible_text_len += 1;
            }

            saw_element = true;
            out.push('<');
            out.push_str(&tag_name);

            for attr in attrs {
                let aname = attr.name.to_ascii_lowercase();
                if aname.starts_with("on") || aname == "srcdoc" || aname == "formaction" {
                    push_unique(&mut removed, format!("attribute {aname}"));
                    continue;
                }
                if aname == "style" {
                    if let Some(val) = attr.value {
                        total_css_bytes = total_css_bytes.saturating_add(val.len());
                        ensure!(
                            total_css_bytes <= MAX_CUSTOM_CSS_BYTES,
                            "inline CSS exceeds maximum size of {MAX_CUSTOM_CSS_BYTES} bytes"
                        );
                        let cleaned = clean_css_internal(&val, &mut removed);
                        if !cleaned.trim().is_empty() {
                            out.push_str(" style=\"");
                            out.push_str(&escape_attr(&cleaned));
                            out.push('"');
                        }
                    }
                    continue;
                }
                if matches!(
                    aname.as_str(),
                    "href"
                        | "src"
                        | "srcset"
                        | "action"
                        | "xlink:href"
                        | "data"
                        | "poster"
                        | "background"
                        | "cite"
                        | "longdesc"
                ) {
                    let val = attr.value.unwrap_or_default();
                    if is_dangerous_uri_scheme(&val) {
                        push_unique(&mut removed, format!("dangerous URI in {aname}"));
                        continue;
                    }
                    if matches!(
                        aname.as_str(),
                        "src" | "srcset" | "poster" | "background" | "data" | "xlink:href"
                    ) && is_external_http_uri(&val)
                    {
                        push_unique(
                            &mut removed,
                            format!("external resource URI in {aname}"),
                        );
                        push_unique(
                            &mut warnings,
                            format!(
                                "external resource in `{aname}` was removed; inline `data:` URIs are required under error page CSP"
                            ),
                        );
                        continue;
                    }
                    out.push(' ');
                    out.push_str(&aname);
                    out.push_str("=\"");
                    out.push_str(&escape_attr(&val));
                    out.push('"');
                    continue;
                }

                out.push(' ');
                out.push_str(&aname);
                if let Some(val) = attr.value {
                    out.push_str("=\"");
                    out.push_str(&escape_attr(&val));
                    out.push('"');
                }
            }

            if self_closing {
                out.push_str(" />");
            } else {
                out.push('>');
            }
            i = tag_close + 1;
            continue;
        }

        // Plain text run up to the next `<`.
        let next_lt = html[i..].find('<').map_or(bytes.len(), |off| i + off);
        let chunk = &html[i..next_lt];
        if in_title {
            for ch in chunk.chars() {
                if page_title.chars().count() < 200 && !ch.is_control() {
                    page_title.push(ch);
                }
            }
        } else if !chunk.trim().is_empty() {
            visible_text_len += chunk.trim().len();
        }
        out.push_str(chunk);
        i = next_lt;
    }

    if !saw_element {
        bail!("content is not an HTML document (no valid HTML elements remain)");
    }
    if visible_text_len == 0 {
        bail!("custom error page has no displayable content after sanitization");
    }

    // If extra_css was supplied and there was no `</head>`, prepend a `<style>` block.
    if let Some(extra) = extra_css
        && !extra.trim().is_empty()
        && !out.to_ascii_lowercase().contains("</head>")
    {
        let cleaned = clean_css_internal(extra, &mut removed);
        out = format!("<style>{cleaned}</style>\n{out}");
    }

    if !has_doctype {
        out = format!("<!DOCTYPE html>\n{out}");
    }

    let placeholders = detect_placeholders(&out);
    if !saw_viewport {
        push_unique(
            &mut warnings,
            "missing `<meta name=\"viewport\">`; mobile layout may appear zoomed out",
        );
    }
    if placeholders.is_empty() {
        push_unique(
            &mut warnings,
            "no status placeholders (`{{status}}`, `{{title}}`, etc.) found; every error will render identical text",
        );
    }

    let size = out.len();
    Ok(SanitizeReport {
        html: SafeHtml(out),
        size,
        page_title: page_title.trim().to_owned(),
        removed,
        warnings,
        placeholders,
    })
}

fn detect_placeholders(html: &str) -> Vec<String> {
    let mut found = Vec::new();
    for &ph in &PLACEHOLDERS {
        if html.contains(ph) {
            push_unique(&mut found, ph);
        }
    }
    for &(single, canonical) in &[
        ("{code}", "{{status}}"),
        ("{status}", "{{status}}"),
        ("{title}", "{{title}}"),
        ("{detail}", "{{message}}"),
        ("{message}", "{{message}}"),
        ("{request_id}", "{{request_id}}"),
        ("{host}", "{{host}}"),
        ("{path}", "{{path}}"),
        ("{time}", "{{timestamp}}"),
        ("{timestamp}", "{{timestamp}}"),
    ] {
        if html.contains(single) {
            push_unique(&mut found, canonical);
        }
    }
    found
}

#[derive(Debug)]
struct ParsedAttr {
    name: String,
    value: Option<String>,
}

fn find_tag_close(html: &str, mut i: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_raw_closing_tag(html: &str, start: usize, tag_lower: &str) -> (usize, usize) {
    let bytes = html.as_bytes();
    let mut i = start;
    while i + 2 + tag_lower.len() <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let candidate_end = i + 2 + tag_lower.len();
            if html
                .get(i + 2..candidate_end)
                .is_some_and(|s| s.eq_ignore_ascii_case(tag_lower))
                && bytes
                    .get(candidate_end)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
                && let Some(close_gt) = find_tag_close(html, candidate_end)
            {
                return (i, close_gt + 1);
            }
        }
        i += 1;
    }
    (bytes.len(), bytes.len())
}

fn skip_until_closing_tag(html: &str, start: usize, tag_lower: &str) -> usize {
    let (_, after) = find_raw_closing_tag(html, start, tag_lower);
    after
}

fn parse_attributes(region: &str) -> (bool, Vec<ParsedAttr>) {
    let mut attrs = Vec::new();
    let bytes = region.as_bytes();
    let mut i = 0;
    let mut self_closing = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'/' {
            self_closing = true;
            i += 1;
            continue;
        }

        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let raw_name = &region[name_start..i];
        let name: String = raw_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | ':'))
            .collect();

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let val = region[v_start..i].to_owned();
                if i < bytes.len() && bytes[i] == q {
                    i += 1;
                }
                Some(val)
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let mut val = region[v_start..i].to_owned();
                if i == bytes.len() && val.ends_with('/') {
                    val.pop();
                    self_closing = true;
                }
                Some(val)
            }
        } else {
            None
        };

        if !name.is_empty() {
            attrs.push(ParsedAttr { name, value });
        }
    }

    (self_closing, attrs)
}

/// Renders a pre-sanitized custom error page template by substituting runtime
/// placeholders (`{{status}}`, `{{title}}`, `{{message}}`, `{{request_id}}`,
/// `{{host}}`, `{{path}}`, `{{timestamp}}` and single-brace aliases) with
/// strictly HTML/attribute-escaped values.
pub fn render_custom_error(sanitized: &SafeHtml, model: &ErrorPageModel) -> String {
    let copy = ResolvedErrorCopy::from_model(model);
    let code_str = copy.status.as_u16().to_string();
    let status_line = match copy.status.canonical_reason() {
        Some(reason) => format!("{} {}", code_str, reason),
        None => code_str.clone(),
    };
    let esc_code = escape_attr(&code_str);
    let esc_status_line = escape_attr(&status_line);
    let esc_title = escape_attr(&copy.title);
    let esc_msg = escape_attr(&copy.message);
    let esc_req_id = escape_attr(copy.request_id.as_deref().unwrap_or_default());
    let esc_host = escape_attr(copy.host.as_deref().unwrap_or_default());
    let esc_path = escape_attr(copy.path.as_deref().unwrap_or_default());
    let esc_ts = escape_attr(copy.timestamp.as_deref().unwrap_or_default());

    // Expand placeholders outside `<style>` blocks so CSS braces stay untouched.
    let src = sanitized.as_str();
    let mut out = String::with_capacity(src.len() + 128);
    let mut cursor = 0;
    while cursor < src.len() {
        if let Some(rel_style) = find_case_insensitive(&src[cursor..], "<style") {
            let style_pos = cursor + rel_style;
            out.push_str(&expand_tokens(
                &src[cursor..style_pos],
                &esc_code,
                &esc_status_line,
                &esc_title,
                &esc_msg,
                &esc_req_id,
                &esc_host,
                &esc_path,
                &esc_ts,
            ));
            let (_, after_style) = find_raw_closing_tag(src, style_pos + 6, "style");
            // Only static status/title/timestamp double-brace tokens can appear in style;
            // visitor tokens were already stripped by `clean_css_internal`.
            out.push_str(&src[style_pos..after_style]);
            cursor = after_style;
        } else {
            out.push_str(&expand_tokens(
                &src[cursor..],
                &esc_code,
                &esc_status_line,
                &esc_title,
                &esc_msg,
                &esc_req_id,
                &esc_host,
                &esc_path,
                &esc_ts,
            ));
            break;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn expand_tokens(
    segment: &str,
    code: &str,
    status_line: &str,
    title: &str,
    message: &str,
    request_id: &str,
    host: &str,
    path: &str,
    timestamp: &str,
) -> String {
    segment
        .replace("{{status}}", code)
        .replace("{{code}}", code)
        .replace("{{status_text}}", status_line)
        .replace("{{title}}", title)
        .replace("{{message}}", message)
        .replace("{{detail}}", message)
        .replace("{{request_id}}", request_id)
        .replace("{{host}}", host)
        .replace("{{path}}", path)
        .replace("{{timestamp}}", timestamp)
        .replace("{{time}}", timestamp)
        .replace("{code}", code)
        .replace("{status}", status_line)
        .replace("{title}", title)
        .replace("{detail}", message)
        .replace("{message}", message)
        .replace("{request_id}", request_id)
        .replace("{host}", host)
        .replace("{path}", path)
        .replace("{timestamp}", timestamp)
        .replace("{time}", timestamp)
}

fn find_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let nlen = needle_lower.len();
    if haystack.len() < nlen {
        return None;
    }
    (0..=haystack.len() - nlen).find(|&i| {
        haystack
            .get(i..i + nlen)
            .is_some_and(|sub| sub.eq_ignore_ascii_case(needle_lower))
    })
}

/// Sanitizes `raw_html` + optional `extra_css` and immediately renders it with
/// `model`.
pub fn sanitize_and_render_custom(
    raw_html: &str,
    extra_css: Option<&str>,
    model: &ErrorPageModel,
) -> Result<String> {
    let report = sanitize_custom_html(raw_html, extra_css)?;
    Ok(render_custom_error(&report.html, model))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn sanitizer_strips_scripts_events_and_obfuscated_css() {
        let dirty = r#"<html><head><title>Custom</title>
        <meta http-equiv="refresh" content="0;url=https://evil.com">
        <base href="https://evil.com/">
        <style>
          @import "https://evil.com/steal.css";
          body { width: expr/**/ession(alert(1)); background: url(https://evil.com/bg.png); content: "{{path}}"; }
        </style>
        </head><body>
        <script>alert('xss')</script>
        <iframe src="https://evil.com"></iframe>
        <img src="data:image/png;base64,AAAA" onerror="alert(1)">
        <a href="java&#x09;script:alert(1)">Click</a>
        <form action="/phish"><p>{{status}} - {{path}}</p></form>
        </body></html>"#;

        let report = sanitize_custom_html(dirty, None).unwrap();
        let html = report.html.as_str();
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.to_ascii_lowercase().contains("<iframe"));
        assert!(!html.to_ascii_lowercase().contains("<base"));
        assert!(!html.to_ascii_lowercase().contains("http-equiv"));
        assert!(!html.to_ascii_lowercase().contains("onerror"));
        assert!(!html.to_ascii_lowercase().contains("javascript:"));
        assert!(!html.to_ascii_lowercase().contains("@import"));
        assert!(!html.to_ascii_lowercase().contains("expression"));
        assert!(!html.to_ascii_lowercase().contains("evil.com"));
        assert!(!html.to_ascii_lowercase().contains("<form"));
        assert!(html.contains("{{status}}"));

        let mut model = ErrorPageModel::new(StatusCode::NOT_FOUND);
        model.path = Some("/<script>alert(1)</script>\" onclick=\"evil()".to_owned());
        let rendered = render_custom_error(&report.html, &model);
        assert!(!rendered.contains("<script>"));
        assert!(rendered.contains("&lt;script&gt;"));
    }
}
