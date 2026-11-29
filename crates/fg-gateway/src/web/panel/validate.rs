//! Pure normalization and validation for navigation panels (WP-29 §3.3 & §3.4).
//!
//! All functions here are pure transformations over plain data (no filesystem
//! or network I/O). Validation errors are returned as [`Problem`] entries with
//! camelCase JSON-style field paths.

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;

use super::model::{
    Panel, PanelAlt, PanelBackground, PanelEngine, PanelGroup, PanelIcon, PanelLink, PanelStyle,
    PanelTheme, inline_data_uri_decoded_len, limits, lookup_builtin_icon,
};
use crate::web::validate::Problem;

/// Validates a collection item key (1..=64 ASCII `[A-Za-z0-9_-]`, excluding
/// reserved batch path suffixes).
pub fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= limits::MAX_KEY_LEN
        && !matches!(
            key,
            "icons"
                | "favicon"
                | "preview"
                | "sunpanel"
                | "import"
                | "batch-delete"
                | "panels-order"
                | "panels-enable"
                | "panels-group"
                | "panels-delete"
        )
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Normalizes a single [`Panel`] in place and returns it:
/// - trims surrounding whitespace on text/URL/key fields;
/// - applies numeric layout defaults when zero (`columns`, `mobileColumns`,
///   `iconSize`, `maxWidth`);
/// - normalizes `theme` and `skin` to lowercase with defaults (`auto`/`default`);
/// - deduplicates `lanCidrs` and `authGroups` preserving order;
/// - stably orders explicit `groups` by their `order` field.
pub fn normalize_panel(mut panel: Panel) -> Panel {
    panel.key = panel.key.trim().to_owned();
    panel.name = panel.name.trim().to_owned();
    panel.group = panel.group.trim().to_owned();
    panel.title = panel.title.trim().to_owned();
    panel.subtitle = panel.subtitle.trim().to_owned();
    panel.icon = panel.icon.trim().to_owned();
    panel.logo = panel.logo.trim().to_owned();
    panel.tab_title = panel.tab_title.trim().to_owned();
    panel.description = panel.description.trim().to_owned();
    panel.footer = panel.footer.trim().to_owned();
    panel.footer_url = panel.footer_url.trim().to_owned();
    panel.remark = panel.remark.trim().to_owned();

    panel.theme = {
        let t = panel.theme.trim().to_ascii_lowercase();
        if t.is_empty() {
            PanelTheme::Auto.as_str().to_owned()
        } else {
            t
        }
    };
    panel.skin = {
        let s = panel.skin.trim().to_ascii_lowercase();
        if s.is_empty() {
            PanelStyle::Default.as_str().to_owned()
        } else {
            s
        }
    };

    if panel.columns == 0 {
        panel.columns = limits::DEFAULT_COLUMNS;
    }
    if panel.mobile_columns == 0 {
        panel.mobile_columns = limits::DEFAULT_MOBILE_COLUMNS;
    }
    if panel.icon_size == 0 {
        panel.icon_size = limits::DEFAULT_ICON_SIZE;
    }
    if panel.max_width == 0 {
        panel.max_width = limits::DEFAULT_MAX_WIDTH;
    }

    if let Some(fav) = &mut panel.favicon {
        fav.image = fav.image.trim().to_owned();
        fav.text = fav.text.trim().to_owned();
        fav.bg_color = fav.bg_color.trim().to_owned();
        if fav.image.is_empty() && fav.text.is_empty() && fav.bg_color.is_empty() && !fav.tile {
            panel.favicon = None;
        }
    }

    if let Some(PanelBackground::Uri(uri)) = &mut panel.background {
        *uri = uri.trim().to_owned();
        if uri.is_empty() {
            panel.background = None;
        }
    }

    panel.lan_cidrs = dedupe_trimmed(&panel.lan_cidrs);
    panel.auth_groups = dedupe_trimmed(&panel.auth_groups);

    for engine in &mut panel.engines {
        engine.name = engine.name.trim().to_owned();
        engine.url = engine.url.trim().to_owned();
    }

    for link in &mut panel.links {
        normalize_link(link);
    }

    for group in &mut panel.groups {
        group.name = group.name.trim().to_owned();
        group.description = group.description.trim().to_owned();
        group.icon = group.icon.trim().to_owned();
        group.auth_groups = dedupe_trimmed(&group.auth_groups);
        for item in &mut group.items {
            normalize_link(item);
            if item.group.is_empty() && !group.name.is_empty() {
                item.group = group.name.clone();
            }
        }
    }
    panel.groups.sort_by_key(|g| g.order);

    panel
}

fn normalize_link(link: &mut PanelLink) {
    link.name = link.name.trim().to_owned();
    link.group = link.group.trim().to_owned();
    link.description = link.description.trim().to_owned();
    link.url = link.url.trim().to_owned();
    link.lan_url = link.lan_url.trim().to_owned();
    link.icon = link.icon.trim().to_owned();
    link.color = link.color.trim().to_owned();
    link.auth_groups = dedupe_trimmed(&link.auth_groups);
    for alt in &mut link.alts {
        alt.name = alt.name.trim().to_owned();
        alt.url = alt.url.trim().to_owned();
    }
}

fn dedupe_trimmed(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_owned()) {
            continue;
        }
        out.push(trimmed.to_owned());
    }
    out
}

/// Normalizes a slice of panels.
pub fn normalize_panels(panels: Vec<Panel>) -> Vec<Panel> {
    panels.into_iter().map(normalize_panel).collect()
}

/// Escapes custom CSS so it can never break out of a `<style>...</style>` tag.
///
/// Every `<` character is replaced with the CSS escape `\3c ` (and any NUL
/// bytes are removed), ensuring `</style>` or `<script>` sequences cannot be
/// injected into the HTML document.
pub fn escape_css_for_style_tag(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    for ch in css.chars() {
        match ch {
            '\0' => {}
            '<' => out.push_str("\\3c "),
            _ => out.push(ch),
        }
    }
    out
}

/// Validates a URL intended for a link, footer, or search engine.
///
/// Rejects control characters, oversized URLs (> 2048 bytes), and dangerous
/// schemes (`javascript:`, `vbscript:`, `data:`, `file:`, `blob:`).
/// Allows `http://`, `https://`, protocol-relative `//`, and (when
/// `allow_relative` is true) same-origin paths starting with `/`.
pub fn validate_safe_url(raw: &str, allow_relative: bool) -> Result<(), String> {
    let url = raw.trim();
    if url.is_empty() {
        return Err("URL must not be empty".to_owned());
    }
    if url.len() > limits::MAX_URL_BYTES {
        return Err(format!(
            "URL exceeds maximum length of {} bytes",
            limits::MAX_URL_BYTES
        ));
    }
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("URL must not contain control characters".to_owned());
    }

    // Check scheme in a whitespace/control-stripped lowercase view to prevent
    // obfuscated `java\tscript:` or `data:text/html` bypasses.
    let compact: String = url
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    for forbidden in ["javascript:", "vbscript:", "data:", "file:", "blob:"] {
        if compact.starts_with(forbidden) {
            return Err(format!("disallowed URL scheme '{forbidden}'"));
        }
    }

    if compact.starts_with("http://") || compact.starts_with("https://") {
        let rest = compact
            .strip_prefix("http://")
            .or_else(|| compact.strip_prefix("https://"))
            .unwrap_or("");
        if rest.is_empty() {
            return Err("URL is missing host".to_owned());
        }
        return Ok(());
    }

    if compact.starts_with("//") {
        if compact.len() <= 2 {
            return Err("protocol-relative URL is missing host".to_owned());
        }
        return Ok(());
    }

    if allow_relative && url.starts_with('/') {
        return Ok(());
    }

    Err("URL must use http://, https://, //, or a same-origin / path".to_owned())
}

/// Validates a `data:image/...` URI and returns its decoded byte size.
///
/// Rejects `data:text/html` and all non-`image/*` MIME types, rejects SVG data
/// URIs containing active scripting markers, and enforces the caller's byte cap.
pub fn validate_data_image_uri(uri: &str, max_bytes: usize) -> Result<usize, String> {
    if uri
        .bytes()
        .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n'))
    {
        return Err("data URI contains control characters".to_owned());
    }
    let Some(rest) = uri.strip_prefix("data:") else {
        return Err("expected data:image/... URI".to_owned());
    };
    let Some((meta, payload)) = rest.split_once(',') else {
        return Err("malformed data URI: missing comma".to_owned());
    };
    let mime = meta
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !mime.starts_with("image/") {
        return Err(format!(
            "disallowed data URI media type '{mime}': only image/* is allowed"
        ));
    }
    let allowed_mime = matches!(
        mime.as_str(),
        "image/png"
            | "image/jpeg"
            | "image/jpg"
            | "image/gif"
            | "image/webp"
            | "image/x-icon"
            | "image/vnd.microsoft.icon"
            | "image/avif"
            | "image/svg+xml"
    );
    if !allowed_mime {
        return Err(format!("unsupported image media type '{mime}'"));
    }

    let decoded_len = inline_data_uri_decoded_len(uri).unwrap_or(payload.len());
    if decoded_len > max_bytes {
        return Err(format!(
            "inline image size {decoded_len} bytes exceeds limit of {max_bytes} bytes"
        ));
    }

    if mime == "image/svg+xml" {
        let lower_payload = decode_svg_data_preview(meta, payload);
        if lower_payload.contains("<script")
            || lower_payload.contains("javascript:")
            || lower_payload.contains("onload=")
            || lower_payload.contains("onerror=")
            || lower_payload.contains("onclick=")
            || lower_payload.contains("<foreignobject")
        {
            return Err("inline SVG icon must not contain scripts or event handlers".to_owned());
        }
    }

    Ok(decoded_len)
}

fn decode_svg_data_preview(meta: &str, payload: &str) -> String {
    let is_base64 = meta
        .split(';')
        .any(|p| p.trim().eq_ignore_ascii_case("base64"));
    if is_base64 {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let compact: String = payload
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(bytes) = STANDARD.decode(compact) {
            return String::from_utf8_lossy(&bytes).to_ascii_lowercase();
        }
    }
    percent_encoding::percent_decode_str(payload)
        .decode_utf8_lossy()
        .to_ascii_lowercase()
}

/// Validates an icon string (built-in icon name, `text:...` monogram,
/// `data:image/...` URI, same-origin `/...` path, or `http(s)://...` URL).
///
/// Returns the inline byte contribution (`> 0` only for `data:image/...`).
pub fn validate_icon_ref(raw: &str) -> Result<usize, String> {
    let icon = raw.trim();
    if icon.is_empty() {
        return Ok(0);
    }

    let lower = icon.to_ascii_lowercase();
    if lower.starts_with("data:") {
        return validate_data_image_uri(icon, limits::MAX_INLINE_ICON_BYTES);
    }
    if let Some(text) = icon
        .strip_prefix("text:")
        .or_else(|| icon.strip_prefix("TEXT:"))
    {
        validate_text_icon(text)?;
        return Ok(0);
    }
    if lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("file:")
        || lower.starts_with("blob:")
    {
        return Err("icon must not use an unsafe URL scheme".to_owned());
    }
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || icon.starts_with('/')
        || icon.starts_with("//")
    {
        validate_safe_url(icon, true)?;
        return Ok(0);
    }

    // Built-in icon name or safe identifier token (e.g. `home`, `mdi:home`).
    if lookup_builtin_icon(icon).is_some() {
        return Ok(0);
    }
    if icon.len() <= 64
        && icon
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
    {
        return Ok(0);
    }

    Err(format!("invalid icon reference '{icon}'"))
}

/// Validates a short text icon (≤ 8 characters and ≤ 32 UTF-8 bytes).
pub fn validate_text_icon(text: &str) -> Result<(), String> {
    let trimmed = text.trim();
    if trimmed.chars().count() > limits::MAX_TEXT_ICON_CHARS {
        return Err(format!(
            "text icon exceeds maximum {} characters",
            limits::MAX_TEXT_ICON_CHARS
        ));
    }
    if trimmed.len() > limits::MAX_TEXT_ICON_BYTES {
        return Err(format!(
            "text icon exceeds maximum {} bytes",
            limits::MAX_TEXT_ICON_BYTES
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("text icon must not contain control characters".to_owned());
    }
    Ok(())
}

/// Validates a CSS color string (`#RGB`, `#RRGGBB`, `#RRGGBBAA`, `rgb(...)`,
/// `rgba(...)`, `hsl(...)`, `hsla(...)`, or safe CSS keyword).
pub fn validate_css_color(raw: &str) -> Result<(), String> {
    let color = raw.trim();
    if color.is_empty() {
        return Ok(());
    }
    if color.len() > 64 {
        return Err("color value exceeds 64 bytes".to_owned());
    }
    if let Some(hex) = color.strip_prefix('#') {
        if matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(());
        }
        return Err(format!("invalid hex color '{color}'"));
    }
    let lower = color.to_ascii_lowercase();
    if (lower.starts_with("rgb(")
        || lower.starts_with("rgba(")
        || lower.starts_with("hsl(")
        || lower.starts_with("hsla("))
        && color.ends_with(')')
        && color.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'(' | b')' | b',' | b'.' | b'%' | b' ' | b'/')
        })
    {
        return Ok(());
    }
    if color.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Ok(());
    }
    Err(format!("invalid CSS color '{color}'"))
}

/// Validates a structured [`PanelIcon`] (such as `favicon`), returning inline
/// byte size if `image` is a `data:image/...` URI.
pub fn validate_panel_icon(icon: &PanelIcon) -> Result<usize, String> {
    let bytes = if icon.image.trim().is_empty() {
        0
    } else {
        validate_icon_ref(&icon.image)?
    };
    if !icon.text.trim().is_empty() {
        validate_text_icon(&icon.text)?;
    }
    if !icon.bg_color.trim().is_empty() {
        validate_css_color(&icon.bg_color)?;
    }
    Ok(bytes)
}

/// Parses one LAN IP or CIDR entry (bare IP is promoted to `/32` or `/128`).
pub fn parse_lan_cidr(raw: &str) -> Result<IpNet, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("LAN CIDR entry must not be empty".to_owned());
    }
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(format!("invalid IP or CIDR '{s}'"))
}

/// Validates custom CSS (size cap and no NUL bytes).
pub fn validate_custom_css(css: &str) -> Result<(), String> {
    if css.len() > limits::MAX_CUSTOM_CSS_BYTES {
        return Err(format!(
            "customCss exceeds maximum size of {} bytes",
            limits::MAX_CUSTOM_CSS_BYTES
        ));
    }
    if css.as_bytes().contains(&0) {
        return Err("customCss must not contain NUL bytes".to_owned());
    }
    Ok(())
}

/// Validates a single [`Panel`], collecting all [`Problem`]s.
pub fn validate_panel(panel: &Panel) -> Vec<Problem> {
    let mut problems = Vec::new();
    validate_panel_with_prefix(panel, "", &mut problems);
    problems
}

/// Validates the full panel library (`panels[]`): total count ceiling (≤ 50),
/// unique keys, and every panel's rules.
pub fn validate_panels(panels: &[Panel]) -> Vec<Problem> {
    let mut problems = Vec::new();
    if panels.len() > limits::MAX_PANELS {
        problems.push(Problem {
            field: "panels".to_owned(),
            reason: format!(
                "panel count {} exceeds maximum {}",
                panels.len(),
                limits::MAX_PANELS
            ),
        });
    }

    let mut seen_keys = HashSet::with_capacity(panels.len());
    for (idx, panel) in panels.iter().enumerate() {
        let prefix = format!("panels[{idx}].");
        if !panel.key.is_empty() && !seen_keys.insert(panel.key.as_str()) {
            problems.push(Problem {
                field: format!("{prefix}key"),
                reason: format!("duplicate panel key '{}'", panel.key),
            });
        }
        validate_panel_with_prefix(panel, &prefix, &mut problems);
    }
    problems
}

fn validate_panel_with_prefix(panel: &Panel, prefix: &str, problems: &mut Vec<Problem>) {
    let field = |name: &str| format!("{prefix}{name}");
    let mut total_inline_bytes: usize = 0;

    if !panel.key.is_empty() && !is_valid_key(&panel.key) {
        problems.push(Problem {
            field: field("key"),
            reason: "key must be 1..=64 ASCII alphanumeric, '_' or '-' characters".to_owned(),
        });
    }

    let trimmed_name = panel.name.trim();
    if trimmed_name.is_empty() {
        problems.push(Problem {
            field: field("name"),
            reason: "panel name is required".to_owned(),
        });
    } else if trimmed_name.chars().count() > limits::MAX_NAME_CHARS {
        problems.push(Problem {
            field: field("name"),
            reason: format!(
                "panel name exceeds maximum {} characters",
                limits::MAX_NAME_CHARS
            ),
        });
    }

    check_char_len(
        &panel.group,
        limits::MAX_GROUP_CHARS,
        &field("group"),
        problems,
    );
    check_char_len(
        &panel.title,
        limits::MAX_TITLE_CHARS,
        &field("title"),
        problems,
    );
    check_char_len(
        &panel.subtitle,
        limits::MAX_TEXT_CHARS,
        &field("subtitle"),
        problems,
    );
    check_char_len(
        &panel.tab_title,
        limits::MAX_TITLE_CHARS,
        &field("tabTitle"),
        problems,
    );
    check_char_len(
        &panel.description,
        limits::MAX_TEXT_CHARS,
        &field("description"),
        problems,
    );
    check_char_len(
        &panel.footer,
        limits::MAX_TEXT_CHARS,
        &field("footer"),
        problems,
    );
    check_char_len(
        &panel.remark,
        limits::MAX_TEXT_CHARS,
        &field("remark"),
        problems,
    );

    if !panel.footer_url.trim().is_empty()
        && let Err(reason) = validate_safe_url(&panel.footer_url, true)
    {
        problems.push(Problem {
            field: field("footerUrl"),
            reason,
        });
    }

    if panel.theme.parse::<PanelTheme>().is_err() {
        problems.push(Problem {
            field: field("theme"),
            reason: format!("unknown panel theme '{}'", panel.theme),
        });
    }
    if panel.skin.parse::<PanelStyle>().is_err() {
        problems.push(Problem {
            field: field("skin"),
            reason: format!("unknown panel skin '{}'", panel.skin),
        });
    }

    if !(limits::MIN_COLUMNS..=limits::MAX_COLUMNS).contains(&panel.columns) {
        problems.push(Problem {
            field: field("columns"),
            reason: format!(
                "columns must be between {} and {}",
                limits::MIN_COLUMNS,
                limits::MAX_COLUMNS
            ),
        });
    }
    if !(limits::MIN_MOBILE_COLUMNS..=limits::MAX_MOBILE_COLUMNS).contains(&panel.mobile_columns) {
        problems.push(Problem {
            field: field("mobileColumns"),
            reason: format!(
                "mobileColumns must be between {} and {}",
                limits::MIN_MOBILE_COLUMNS,
                limits::MAX_MOBILE_COLUMNS
            ),
        });
    }
    if panel.bg_dim > limits::MAX_BG_DIM {
        problems.push(Problem {
            field: field("bgDim"),
            reason: format!("bgDim must be <= {}", limits::MAX_BG_DIM),
        });
    }
    if panel.bg_blur > limits::MAX_BG_BLUR {
        problems.push(Problem {
            field: field("bgBlur"),
            reason: format!("bgBlur must be <= {}", limits::MAX_BG_BLUR),
        });
    }
    if !(limits::MIN_ICON_SIZE..=limits::MAX_ICON_SIZE).contains(&panel.icon_size) {
        problems.push(Problem {
            field: field("iconSize"),
            reason: format!(
                "iconSize must be between {} and {}",
                limits::MIN_ICON_SIZE,
                limits::MAX_ICON_SIZE
            ),
        });
    }
    if panel.gap > limits::MAX_GAP {
        problems.push(Problem {
            field: field("gap"),
            reason: format!("gap must be <= {}", limits::MAX_GAP),
        });
    }
    if !(limits::MIN_MAX_WIDTH..=limits::MAX_MAX_WIDTH).contains(&panel.max_width) {
        problems.push(Problem {
            field: field("maxWidth"),
            reason: format!(
                "maxWidth must be between {} and {}",
                limits::MIN_MAX_WIDTH,
                limits::MAX_MAX_WIDTH
            ),
        });
    }

    // Panel icon, logo, favicon.
    match validate_icon_ref(&panel.icon) {
        Ok(bytes) => total_inline_bytes = total_inline_bytes.saturating_add(bytes),
        Err(reason) => problems.push(Problem {
            field: field("icon"),
            reason,
        }),
    }
    match validate_icon_ref(&panel.logo) {
        Ok(bytes) => total_inline_bytes = total_inline_bytes.saturating_add(bytes),
        Err(reason) => problems.push(Problem {
            field: field("logo"),
            reason,
        }),
    }
    if let Some(fav) = &panel.favicon {
        match validate_panel_icon(fav) {
            Ok(bytes) => total_inline_bytes = total_inline_bytes.saturating_add(bytes),
            Err(reason) => problems.push(Problem {
                field: field("favicon"),
                reason,
            }),
        }
    }

    // Background validation.
    if let Some(bg) = &panel.background {
        match bg {
            PanelBackground::Bytes(bytes) => {
                if bytes.len() > limits::MAX_BACKGROUND_BYTES {
                    problems.push(Problem {
                        field: field("background"),
                        reason: format!(
                            "background size {} bytes exceeds maximum {} bytes",
                            bytes.len(),
                            limits::MAX_BACKGROUND_BYTES
                        ),
                    });
                }
            }
            PanelBackground::Uri(uri) => {
                let lower = uri.trim().to_ascii_lowercase();
                if lower.starts_with("data:") {
                    if let Err(reason) = validate_data_image_uri(uri, limits::MAX_BACKGROUND_BYTES)
                    {
                        problems.push(Problem {
                            field: field("background"),
                            reason,
                        });
                    }
                } else if let Err(reason) = validate_safe_url(uri, true) {
                    problems.push(Problem {
                        field: field("background"),
                        reason,
                    });
                }
            }
        }
    }

    // Custom CSS.
    if let Err(reason) = validate_custom_css(&panel.custom_css) {
        problems.push(Problem {
            field: field("customCss"),
            reason,
        });
    }

    // Search engines.
    if panel.engines.len() > limits::MAX_ENGINES {
        problems.push(Problem {
            field: field("engines"),
            reason: format!(
                "engine count {} exceeds maximum {}",
                panel.engines.len(),
                limits::MAX_ENGINES
            ),
        });
    }
    for (idx, engine) in panel.engines.iter().enumerate() {
        validate_engine(engine, &format!("{prefix}engines[{idx}]."), problems);
    }
    if !panel.engines.is_empty() && panel.default_engine >= panel.engines.len() {
        problems.push(Problem {
            field: field("defaultEngine"),
            reason: format!(
                "defaultEngine {} out of range (engines count: {})",
                panel.default_engine,
                panel.engines.len()
            ),
        });
    }

    // LAN CIDRs.
    if panel.lan_cidrs.len() > limits::MAX_LAN_CIDRS {
        problems.push(Problem {
            field: field("lanCidrs"),
            reason: format!(
                "lanCidrs count {} exceeds maximum {}",
                panel.lan_cidrs.len(),
                limits::MAX_LAN_CIDRS
            ),
        });
    }
    for (idx, cidr) in panel.lan_cidrs.iter().enumerate() {
        if let Err(reason) = parse_lan_cidr(cidr) {
            problems.push(Problem {
                field: format!("{prefix}lanCidrs[{idx}]"),
                reason,
            });
        }
    }

    // Auth groups.
    validate_auth_groups(&panel.auth_groups, &field("authGroups"), problems);

    // Total links across flat `links` and structured `groups`.
    let total_links = panel.total_link_count();
    if total_links > limits::MAX_LINKS_PER_PANEL {
        problems.push(Problem {
            field: field("links"),
            reason: format!(
                "link count {total_links} exceeds maximum {}",
                limits::MAX_LINKS_PER_PANEL
            ),
        });
    }

    if panel.groups.len() > limits::MAX_GROUPS_PER_PANEL {
        problems.push(Problem {
            field: field("groups"),
            reason: format!(
                "group count {} exceeds maximum {}",
                panel.groups.len(),
                limits::MAX_GROUPS_PER_PANEL
            ),
        });
    }

    for (idx, link) in panel.links.iter().enumerate() {
        total_inline_bytes = total_inline_bytes.saturating_add(validate_link(
            link,
            &format!("{prefix}links[{idx}]."),
            problems,
        ));
    }

    for (gidx, group) in panel.groups.iter().enumerate() {
        total_inline_bytes = total_inline_bytes.saturating_add(validate_group(
            group,
            &format!("{prefix}groups[{gidx}]."),
            problems,
        ));
    }

    if total_inline_bytes > limits::MAX_TOTAL_INLINE_ICON_BYTES {
        problems.push(Problem {
            field: field("links"),
            reason: format!(
                "combined inline icons size {total_inline_bytes} bytes exceeds maximum {} bytes",
                limits::MAX_TOTAL_INLINE_ICON_BYTES
            ),
        });
    }
}

fn validate_engine(engine: &PanelEngine, prefix: &str, problems: &mut Vec<Problem>) {
    let name = engine.name.trim();
    if name.is_empty() {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: "search engine name is required".to_owned(),
        });
    } else if name.chars().count() > limits::MAX_ENGINE_NAME_CHARS {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: format!(
                "search engine name exceeds maximum {} characters",
                limits::MAX_ENGINE_NAME_CHARS
            ),
        });
    }
    if let Err(reason) = validate_safe_url(&engine.url, true) {
        problems.push(Problem {
            field: format!("{prefix}url"),
            reason,
        });
    }
}

fn validate_group(group: &PanelGroup, prefix: &str, problems: &mut Vec<Problem>) -> usize {
    let mut inline_bytes: usize = 0;
    let name = group.name.trim();
    if name.is_empty() {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: "group name is required".to_owned(),
        });
    } else if name.chars().count() > limits::MAX_GROUP_CHARS {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: format!(
                "group name exceeds maximum {} characters",
                limits::MAX_GROUP_CHARS
            ),
        });
    }
    check_char_len(
        &group.description,
        limits::MAX_TEXT_CHARS,
        &format!("{prefix}description"),
        problems,
    );
    match validate_icon_ref(&group.icon) {
        Ok(b) => inline_bytes = inline_bytes.saturating_add(b),
        Err(reason) => problems.push(Problem {
            field: format!("{prefix}icon"),
            reason,
        }),
    }
    validate_auth_groups(&group.auth_groups, &format!("{prefix}authGroups"), problems);
    for (iidx, item) in group.items.iter().enumerate() {
        inline_bytes = inline_bytes.saturating_add(validate_link(
            item,
            &format!("{prefix}items[{iidx}]."),
            problems,
        ));
    }
    inline_bytes
}

fn validate_link(link: &PanelLink, prefix: &str, problems: &mut Vec<Problem>) -> usize {
    let mut inline_bytes: usize = 0;
    let name = link.name.trim();
    if name.is_empty() {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: "link name is required".to_owned(),
        });
    } else if name.chars().count() > limits::MAX_NAME_CHARS {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: format!(
                "link name exceeds maximum {} characters",
                limits::MAX_NAME_CHARS
            ),
        });
    }

    check_char_len(
        &link.group,
        limits::MAX_GROUP_CHARS,
        &format!("{prefix}group"),
        problems,
    );
    check_char_len(
        &link.description,
        limits::MAX_TEXT_CHARS,
        &format!("{prefix}description"),
        problems,
    );

    if link.url.trim().is_empty() && link.lan_url.trim().is_empty() {
        problems.push(Problem {
            field: format!("{prefix}url"),
            reason: "link URL or lanUrl is required".to_owned(),
        });
    } else {
        if !link.url.trim().is_empty()
            && let Err(reason) = validate_safe_url(&link.url, true)
        {
            problems.push(Problem {
                field: format!("{prefix}url"),
                reason,
            });
        }
        if !link.lan_url.trim().is_empty()
            && let Err(reason) = validate_safe_url(&link.lan_url, true)
        {
            problems.push(Problem {
                field: format!("{prefix}lanUrl"),
                reason,
            });
        }
    }

    if link.alts.len() > limits::MAX_ALTS_PER_LINK {
        problems.push(Problem {
            field: format!("{prefix}alts"),
            reason: format!(
                "alternate address count {} exceeds maximum {}",
                link.alts.len(),
                limits::MAX_ALTS_PER_LINK
            ),
        });
    }
    for (aidx, alt) in link.alts.iter().enumerate() {
        validate_alt(alt, &format!("{prefix}alts[{aidx}]."), problems);
    }

    match validate_icon_ref(&link.icon) {
        Ok(b) => inline_bytes = inline_bytes.saturating_add(b),
        Err(reason) => problems.push(Problem {
            field: format!("{prefix}icon"),
            reason,
        }),
    }

    if let Err(reason) = validate_css_color(&link.color) {
        problems.push(Problem {
            field: format!("{prefix}color"),
            reason,
        });
    }

    validate_auth_groups(&link.auth_groups, &format!("{prefix}authGroups"), problems);

    inline_bytes
}

fn validate_alt(alt: &PanelAlt, prefix: &str, problems: &mut Vec<Problem>) {
    let name = alt.name.trim();
    if name.is_empty() {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: "alternate address name is required".to_owned(),
        });
    } else if name.chars().count() > limits::MAX_ALT_NAME_CHARS {
        problems.push(Problem {
            field: format!("{prefix}name"),
            reason: format!(
                "alternate address name exceeds maximum {} characters",
                limits::MAX_ALT_NAME_CHARS
            ),
        });
    }
    if let Err(reason) = validate_safe_url(&alt.url, true) {
        problems.push(Problem {
            field: format!("{prefix}url"),
            reason,
        });
    }
}

fn validate_auth_groups(groups: &[String], field: &str, problems: &mut Vec<Problem>) {
    if groups.len() > limits::MAX_AUTH_GROUPS {
        problems.push(Problem {
            field: field.to_owned(),
            reason: format!(
                "authGroups count {} exceeds maximum {}",
                groups.len(),
                limits::MAX_AUTH_GROUPS
            ),
        });
    }
    for (idx, group) in groups.iter().enumerate() {
        let trimmed = group.trim();
        if trimmed.is_empty() {
            problems.push(Problem {
                field: format!("{field}[{idx}]"),
                reason: "auth group must not be empty".to_owned(),
            });
        } else if trimmed.chars().count() > limits::MAX_GROUP_CHARS {
            problems.push(Problem {
                field: format!("{field}[{idx}]"),
                reason: format!(
                    "auth group exceeds maximum {} characters",
                    limits::MAX_GROUP_CHARS
                ),
            });
        }
    }
}

fn check_char_len(value: &str, max_chars: usize, field: &str, problems: &mut Vec<Problem>) {
    if value.trim().chars().count() > max_chars {
        problems.push(Problem {
            field: field.to_owned(),
            reason: format!("exceeds maximum {max_chars} characters"),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_panel(name: &str) -> Panel {
        Panel {
            name: name.into(),
            ..Panel::default()
        }
    }

    #[test]
    fn url_scheme_safety() {
        assert!(validate_safe_url("https://example.com/app", true).is_ok());
        assert!(validate_safe_url("http://192.168.1.1:8080", true).is_ok());
        assert!(validate_safe_url("//cdn.example.com/a", true).is_ok());
        assert!(validate_safe_url("/dashboard", true).is_ok());
        assert!(validate_safe_url("/dashboard", false).is_err());

        for bad in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "java\tscript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "blob:https://example.com/123",
            "https://example.com/\r\nX-Injected: 1",
        ] {
            assert!(
                validate_safe_url(bad, true).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn css_style_tag_escaping() {
        let css = "body { color: red; }</style><script>alert(1)</script>";
        let escaped = escape_css_for_style_tag(css);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains("</style>"));
        assert!(escaped.contains("\\3c /style>"));
    }

    #[test]
    fn icon_validation_rejects_html_data_uri_and_oversize() {
        assert!(validate_icon_ref("home").is_ok());
        assert!(validate_icon_ref("text:FG").is_ok());
        assert!(validate_icon_ref("text:123456789").is_err());
        assert!(validate_icon_ref("data:text/html,<h1>x</h1>").is_err());
        assert!(validate_icon_ref("javascript:alert(1)").is_err());
        assert!(
            validate_icon_ref("data:image/svg+xml,<svg><script>alert(1)</script></svg>").is_err()
        );

        let ok_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, vec![0u8; 1024]);
        assert_eq!(
            validate_icon_ref(&format!("data:image/png;base64,{ok_b64}")).unwrap(),
            1024
        );

        let huge_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            vec![0u8; limits::MAX_INLINE_ICON_BYTES + 1],
        );
        assert!(validate_icon_ref(&format!("data:image/png;base64,{huge_b64}")).is_err());
    }

    #[test]
    fn validate_panel_detects_duplicate_keys_and_limits() {
        let mut p = minimal_panel("Lab");
        p.bg_dim = 91;
        p.bg_blur = 21;
        p.columns = 13;
        p.mobile_columns = 9;
        p.lan_cidrs = vec!["not-a-cidr".into()];
        let probs = validate_panel(&p);
        assert!(probs.iter().any(|p| p.field == "bgDim"));
        assert!(probs.iter().any(|p| p.field == "bgBlur"));
        assert!(probs.iter().any(|p| p.field == "columns"));
        assert!(probs.iter().any(|p| p.field == "mobileColumns"));
        assert!(probs.iter().any(|p| p.field == "lanCidrs[0]"));

        let p1 = Panel {
            key: "dup".into(),
            ..minimal_panel("One")
        };
        let p2 = Panel {
            key: "dup".into(),
            ..minimal_panel("Two")
        };
        let list_probs = validate_panels(&[p1, p2]);
        assert!(list_probs.iter().any(|p| p.field == "panels[1].key"));
    }
}
