//! Server-side HTML rendering, LAN detection, URL variable substitution,
//! language negotiation, and favicon generation for navigation panels (WP-29).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};

use super::model::{
    AltClick, CardStyle, LinkSize, Panel, PanelBackground, PanelIcon, PanelLink, PanelStyle,
    PanelTheme, limits, lookup_builtin_icon,
};
use super::validate::{
    escape_css_for_style_tag, parse_lan_cidr, validate_css_color, validate_safe_url,
};
use crate::web::error_pages::escape_html;
use crate::web::identity::Visitor;
use crate::web::site::redirect::{StunPart, TemplatePart, Var, parse_target};

/// Strict Content-Security-Policy applied to rendered navigation panels.
///
/// Blocks all script execution (inline and external) so the page works purely
/// via progressive HTML/CSS enhancement and cannot execute injected scripts.
pub const PANEL_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data: https: http:; font-src 'self' data:; form-action 'self' https: http:; base-uri 'none'; frame-ancestors 'self'";

/// Visitor UI language negotiated for a navigation panel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PanelLang {
    #[default]
    En,
    Zh,
}

impl PanelLang {
    /// Returns the BCP-47 language tag for `<html lang="...">`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh-CN",
        }
    }

    /// Negotiates language from an HTTP `Accept-Language` header or tag string.
    pub fn from_accept_language(raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return Self::En;
        };
        let mut best_lang = Self::En;
        let mut best_q: f32 = -1.0;

        for item in raw.split(',') {
            let mut parts = item.split(';');
            let tag = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            if tag.is_empty() {
                continue;
            }
            let mut q: f32 = 1.0;
            for param in parts {
                if let Some((k, v)) = param.trim().split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && let Ok(parsed) = v.trim().parse::<f32>()
                {
                    q = parsed.clamp(0.0, 1.0);
                }
            }
            if q <= 0.0 {
                continue;
            }
            let candidate = if tag.starts_with("zh") {
                Some(Self::Zh)
            } else if tag.starts_with("en") {
                Some(Self::En)
            } else {
                None
            };
            if let Some(lang) = candidate
                && q > best_q
            {
                best_q = q;
                best_lang = lang;
            }
        }
        best_lang
    }

    /// Resolves language from an explicit `?lang=` override or `Accept-Language`.
    pub fn from_query_or_header(query_lang: Option<&str>, accept_language: Option<&str>) -> Self {
        if let Some(q) = query_lang {
            let trimmed = q.trim().to_ascii_lowercase();
            if trimmed.starts_with("zh") {
                return Self::Zh;
            }
            if trimmed.starts_with("en") {
                return Self::En;
            }
        }
        Self::from_accept_language(accept_language)
    }
}

/// Returns `true` if `ip` is a built-in LAN/private address or matches any
/// configured CIDR/IP in `extra_cidrs` (WP-29 §3.3 step 1).
///
/// Built-in LAN ranges always considered local:
/// - IPv4 loopback (`127.0.0.0/8`), RFC 1918 (`10/8`, `172.16/12`,
///   `192.168/16`), link-local (`169.254/16`)
/// - IPv6 loopback (`::1`), unique-local (`fc00::/7`), link-local (`fe80::/10`)
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) evaluated as IPv4
pub fn is_lan_ip(ip: IpAddr, extra_cidrs: &[String]) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };

    if is_builtin_lan_ip(canonical) {
        return true;
    }

    for entry in extra_cidrs {
        if let Ok(net) = parse_lan_cidr(entry)
            && (net.contains(&canonical) || net.contains(&ip))
        {
            return true;
        }
    }
    false
}

fn is_builtin_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_builtin_lan_v4(v4),
        IpAddr::V6(v6) => is_builtin_lan_v6(v6),
    }
}

fn is_builtin_lan_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_private() || v4.is_link_local()
}

fn is_builtin_lan_v6(v6: Ipv6Addr) -> bool {
    v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
}

/// Default no-op STUN lookup callback used when STUN is not wired.
pub fn no_stun(_rule: &str, _part: StunPart) -> Option<String> {
    None
}

/// Context passed to [`render_html`] (WP-29 §3.2).
pub struct RenderCtx<'a> {
    pub panel: &'a Panel,
    pub visitor_lan: bool,
    pub authed: bool,
    pub identity: &'a Visitor,
    pub lang: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub args: &'a str,
    pub client_ip: Option<IpAddr>,
    pub remote_ip: Option<IpAddr>,
    pub wildcard_capture: Option<&'a str>,
    pub auto_links: &'a [PanelLink],
    pub stun_lookup: &'a dyn Fn(&str, StunPart) -> Option<String>,
}

impl<'a> RenderCtx<'a> {
    /// Constructs a minimal [`RenderCtx`] with sensible defaults for host/port/STUN.
    pub fn simple(
        panel: &'a Panel,
        visitor_lan: bool,
        authed: bool,
        identity: &'a Visitor,
        lang: &'a str,
    ) -> Self {
        Self {
            panel,
            visitor_lan,
            authed,
            identity,
            lang,
            host: "localhost",
            port: 80,
            path: "/",
            args: "",
            client_ip: None,
            remote_ip: None,
            wildcard_capture: None,
            auto_links: &[],
            stun_lookup: &no_stun,
        }
    }
}

/// Expands redirect/STUN template variables inside a panel link URL (WP-29 §3.3
/// step 3) and ensures the expanded result still uses a safe URL scheme.
pub fn expand_link_url(raw: &str, ctx: &RenderCtx<'_>) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let expanded = if !trimmed.contains('{') {
        trimmed.to_owned()
    } else {
        let parts = match parse_target(trimmed) {
            crate::web::site::redirect::RedirectTarget::Fixed(s) => return s,
            crate::web::site::redirect::RedirectTarget::Template(p) => p,
        };
        let safe_host = if host_is_safe(ctx.host) {
            strip_host_port(ctx.host)
        } else {
            ""
        };
        let mut out = String::with_capacity(trimmed.len() + 32);
        for part in parts {
            match part {
                TemplatePart::Literal(lit) => out.push_str(&lit),
                TemplatePart::Var(var) => match var {
                    Var::Host => out.push_str(safe_host),
                    Var::Port => {
                        let _ = write!(out, "{}", ctx.port);
                    }
                    Var::HostAndPort => {
                        if safe_host.contains(':') {
                            let _ = write!(out, "[{safe_host}]:{}", ctx.port);
                        } else if !safe_host.is_empty() {
                            let _ = write!(out, "{safe_host}:{}", ctx.port);
                        }
                    }
                    Var::Path(leading_slash) => {
                        let p = ctx.path.trim_start_matches('/');
                        if leading_slash {
                            out.push('/');
                        }
                        out.push_str(p);
                    }
                    Var::PathPart => out.push_str(ctx.path.trim_start_matches('/')),
                    Var::Args(leading_q) => {
                        if !ctx.args.is_empty() {
                            if leading_q {
                                out.push('?');
                            }
                            out.push_str(ctx.args);
                        }
                    }
                    Var::ClientIp => {
                        if let Some(ip) = ctx.client_ip {
                            let _ = write!(out, "{ip}");
                        }
                    }
                    Var::RemoteIp => {
                        if let Some(ip) = ctx.remote_ip {
                            let _ = write!(out, "{ip}");
                        }
                    }
                    Var::Time => {}
                    Var::DomainPart(n) => {
                        if n >= 1
                            && let Some(seg) = safe_host
                                .split('.')
                                .filter(|s| !s.is_empty())
                                .nth((n - 1) as usize)
                        {
                            out.push_str(seg);
                        }
                    }
                    Var::PathPartN(n) => {
                        if n >= 1
                            && let Some(seg) = ctx
                                .path
                                .split('/')
                                .filter(|s| !s.is_empty())
                                .nth((n - 1) as usize)
                        {
                            out.push_str(seg);
                        }
                    }
                    Var::WildcardCapture => {
                        if let Some(cap) = ctx.wildcard_capture {
                            out.push_str(cap);
                        }
                    }
                    Var::Stun { rule, part } => {
                        if let Some(val) = (ctx.stun_lookup)(&rule, part) {
                            out.push_str(&val);
                        }
                    }
                },
            }
        }
        out
    };

    if validate_safe_url(&expanded, true).is_ok() {
        expanded
    } else {
        "#".to_owned()
    }
}

fn host_is_safe(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return v6;
        }
        return rest;
    }
    if host.matches(':').count() == 1
        && let Some((h, _)) = host.split_once(':')
    {
        return h;
    }
    host
}

/// Checks whether a visitor's identity belongs to at least one group in `required`.
fn visitor_matches_groups(identity: &Visitor, required: &[String]) -> bool {
    required.iter().any(|req| {
        identity
            .groups
            .iter()
            .any(|g| g.eq_ignore_ascii_case(req.trim()))
    })
}

/// Server-side visibility gate for a link (WP-29 §3.3 step 4).
///
/// Links failing this check MUST NOT appear anywhere in the rendered HTML.
pub fn is_link_visible(
    panel: &Panel,
    link: &PanelLink,
    group_auth_only: bool,
    group_auth_groups: &[String],
    authed: bool,
    identity: &Visitor,
) -> bool {
    if link.hide {
        return false;
    }

    let requires_auth = link.auth_only
        || group_auth_only
        || !link.auth_groups.is_empty()
        || !group_auth_groups.is_empty();

    if requires_auth && !authed {
        return false;
    }

    if !group_auth_groups.is_empty() && !visitor_matches_groups(identity, group_auth_groups) {
        return false;
    }

    if !link.auth_groups.is_empty() {
        return visitor_matches_groups(identity, &link.auth_groups);
    }

    if (link.auth_only || group_auth_only) && !panel.auth_groups.is_empty() {
        return visitor_matches_groups(identity, &panel.auth_groups);
    }

    true
}

/// Localized UI copy for the panel page.
struct Copy {
    search_placeholder: &'static str,
    search_button: &'static str,
    lan_badge: &'static str,
    wan_badge: &'static str,
    external_label: &'static str,
    alts_label: &'static str,
    default_group: &'static str,
    empty_links: &'static str,
    disabled_title: &'static str,
    disabled_body: &'static str,
    not_found_title: &'static str,
    not_found_body: &'static str,
    signed_in_as: &'static str,
    switch_lang_label: &'static str,
    switch_lang_code: &'static str,
}

fn copy_for(lang: PanelLang) -> Copy {
    match lang {
        PanelLang::Zh => Copy {
            search_placeholder: "搜索网页或筛选导航...",
            search_button: "搜索",
            lan_badge: "内网",
            wan_badge: "公网",
            external_label: "公网地址",
            alts_label: "备选地址",
            default_group: "常用导航",
            empty_links: "暂无可见链接",
            disabled_title: "面板已停用",
            disabled_body: "当前站点引用的导航面板处于停用状态，请联系管理员启用。",
            not_found_title: "未找到导航面板",
            not_found_body: "当前站点引用的导航面板不存在或已被删除。",
            signed_in_as: "已登录",
            switch_lang_label: "English",
            switch_lang_code: "en",
        },
        PanelLang::En => Copy {
            search_placeholder: "Search the web or filter links...",
            search_button: "Search",
            lan_badge: "LAN",
            wan_badge: "WAN",
            external_label: "External",
            alts_label: "Alternates",
            default_group: "Navigation",
            empty_links: "No visible links",
            disabled_title: "Panel Disabled",
            disabled_body: "The navigation panel referenced by this site is currently disabled.",
            not_found_title: "Panel Not Found",
            not_found_body: "The navigation panel referenced by this site does not exist.",
            signed_in_as: "Signed in",
            switch_lang_label: "中文",
            switch_lang_code: "zh",
        },
    }
}

/// Generates a fallback [`PanelIcon`] favicon when `panel.favicon` is unset
/// (WP-29 §3.3 & §6 `favicon_generated_from_icon`).
pub fn generate_favicon_from_icon(icon: &str, title: &str, bg_color: &str) -> PanelIcon {
    let trimmed_icon = icon.trim();
    let safe_bg = if !bg_color.trim().is_empty() && validate_css_color(bg_color).is_ok() {
        bg_color.trim().to_owned()
    } else {
        "#2563eb".to_owned()
    };

    if trimmed_icon.to_ascii_lowercase().starts_with("data:image/") {
        return PanelIcon {
            image: trimmed_icon.to_owned(),
            text: String::new(),
            bg_color: safe_bg,
            tile: false,
        };
    }

    let svg = if let Some(builtin) = lookup_builtin_icon(trimmed_icon) {
        let inner = builtin
            .svg
            .trim_start_matches(|c| c != '>')
            .trim_start_matches('>')
            .trim_end_matches("</svg>");
        format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="{bg}"/><g transform="translate(14 14) scale(1.5)" color="#ffffff" stroke="#ffffff" fill="none">{inner}</g></svg>"##,
            bg = escape_html(&safe_bg),
        )
    } else {
        let raw_text = trimmed_icon
            .strip_prefix("text:")
            .or_else(|| trimmed_icon.strip_prefix("TEXT:"))
            .unwrap_or(title);
        let monogram: String = raw_text
            .trim()
            .chars()
            .take(2)
            .collect::<String>()
            .to_uppercase();
        let display = if monogram.is_empty() {
            "FG".to_owned()
        } else {
            monogram
        };
        format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="{bg}"/><text x="32" y="42" text-anchor="middle" font-family="system-ui,sans-serif" font-size="28" font-weight="700" fill="#ffffff">{text}</text></svg>"##,
            bg = escape_html(&safe_bg),
            text = escape_html(&display),
        )
    };

    let b64 = BASE64_STANDARD.encode(svg.as_bytes());
    PanelIcon {
        image: format!("data:image/svg+xml;base64,{b64}"),
        text: title.trim().chars().take(2).collect(),
        bg_color: safe_bg,
        tile: false,
    }
}

/// Candidate favicon discovered from an HTML page (used for offline/API
/// favicon scoring per WP-29 §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaviconCandidate {
    pub url: String,
    pub rel: String,
    pub sizes: String,
    pub mime_type: String,
    pub score: u32,
}

/// Extracts and ranks up to [`limits::MAX_FAVICON_CANDIDATES`] favicon URLs
/// from raw HTML `<link>` tags, falling back to `/favicon.ico`.
pub fn extract_favicon_candidates_from_html(html: &str, base_url: &str) -> Vec<FaviconCandidate> {
    let mut candidates = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0;

    while let Some(rel_pos) = lower[cursor..].find("<link") {
        let start = cursor + rel_pos;
        let Some(end_rel) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..=start + end_rel];
        cursor = start + end_rel + 1;

        let rel = extract_html_attr(tag, "rel")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_icon = rel.split_whitespace().any(|tok| {
            matches!(
                tok,
                "icon"
                    | "shortcut"
                    | "apple-touch-icon"
                    | "apple-touch-icon-precomposed"
                    | "mask-icon"
            )
        });
        if !is_icon {
            continue;
        }
        let Some(href) = extract_html_attr(tag, "href") else {
            continue;
        };
        let resolved = resolve_relative_url(base_url, href.trim());
        if validate_safe_url(&resolved, true).is_err() {
            continue;
        }
        let sizes = extract_html_attr(tag, "sizes").unwrap_or_default();
        let mime_type = extract_html_attr(tag, "type").unwrap_or_default();
        let score = score_favicon_candidate(&rel, &sizes, &mime_type, &resolved);
        candidates.push(FaviconCandidate {
            url: resolved,
            rel,
            sizes,
            mime_type,
            score,
        });
    }

    candidates.sort_by_key(|c| std::cmp::Reverse(c.score));
    candidates.truncate(limits::MAX_FAVICON_CANDIDATES);

    if candidates.is_empty() {
        let fallback = resolve_relative_url(base_url, "/favicon.ico");
        if validate_safe_url(&fallback, true).is_ok() {
            candidates.push(FaviconCandidate {
                url: fallback,
                rel: "icon".to_owned(),
                sizes: String::new(),
                mime_type: "image/x-icon".to_owned(),
                score: 10,
            });
        }
    }

    candidates
}

fn score_favicon_candidate(rel: &str, sizes: &str, mime: &str, url: &str) -> u32 {
    let mut score = 20u32;
    let lower_url = url.to_ascii_lowercase();
    let lower_mime = mime.to_ascii_lowercase();
    if lower_mime.contains("svg") || lower_url.ends_with(".svg") {
        score += 1000;
    } else if lower_mime.contains("png") || lower_url.ends_with(".png") {
        score += 200;
    } else if lower_mime.contains("webp") || lower_url.ends_with(".webp") {
        score += 180;
    }
    if rel.contains("apple-touch-icon") {
        score += 120;
    }
    if sizes.eq_ignore_ascii_case("any") {
        score += 500;
    } else if let Some((w, _)) = sizes.split_once('x').or_else(|| sizes.split_once('X'))
        && let Ok(px) = w.trim().parse::<u32>()
    {
        score += px.min(512);
    }
    score
}

fn extract_html_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut search_from = 0;
    while let Some(pos) = lower[search_from..].find(&needle) {
        let abs = search_from + pos;
        let prev_ok = abs == 0
            || tag.as_bytes()[abs - 1].is_ascii_whitespace()
            || tag.as_bytes()[abs - 1] == b'<';
        search_from = abs + needle.len();
        if !prev_ok {
            continue;
        }
        let rest = tag[search_from..].trim_start();
        if let Some(quoted) = rest.strip_prefix('"') {
            return quoted.split_once('"').map(|(v, _)| v.to_owned());
        }
        if let Some(quoted) = rest.strip_prefix('\'') {
            return quoted.split_once('\'').map(|(v, _)| v.to_owned());
        }
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        return Some(rest[..end].to_owned());
    }
    None
}

fn resolve_relative_url(base: &str, href: &str) -> String {
    if href.starts_with("http://") || href.starts_with("https://") || href.starts_with("data:") {
        return href.to_owned();
    }
    let origin = extract_origin(base);
    if href.starts_with("//") {
        let scheme = base.split_once("://").map(|(s, _)| s).unwrap_or("https");
        return format!("{scheme}:{href}");
    }
    if href.starts_with('/') {
        return format!("{origin}{href}");
    }
    format!("{origin}/{}", href.trim_start_matches("./"))
}

fn extract_origin(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        format!("{scheme}://{authority}")
    } else {
        String::new()
    }
}

/// Renders a disabled-panel notice page (`Site` referencing a disabled panel).
pub fn render_disabled_html(panel: &Panel, lang: PanelLang) -> String {
    let copy = copy_for(lang);
    let title = if !panel.title.trim().is_empty() {
        panel.title.trim()
    } else if !panel.name.trim().is_empty() {
        panel.name.trim()
    } else {
        copy.disabled_title
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="{lang_code}" data-theme="{theme}" data-skin="{skin}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{page_title} - {disabled_title}</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; }}
.notice {{ max-width: 460px; padding: 2rem; border-radius: 16px; background: rgba(30, 41, 59, 0.85); border: 1px solid rgba(148, 163, 184, 0.25); text-align: center; }}
h1 {{ margin: 0 0 0.75rem; font-size: 1.5rem; }}
p {{ margin: 0; color: #94a3b8; line-height: 1.6; }}
</style>
</head>
<body>
<main class="notice" data-panel-status="disabled">
<h1>{disabled_title}</h1>
<p>{page_title}: {disabled_body}</p>
</main>
</body>
</html>
"#,
        lang_code = lang.code(),
        theme = escape_html(panel.parsed_theme().as_str()),
        skin = escape_html(panel.parsed_style().as_str()),
        page_title = escape_html(title),
        disabled_title = escape_html(copy.disabled_title),
        disabled_body = escape_html(copy.disabled_body),
    )
}

/// Renders a missing-panel notice page.
pub fn render_not_found_html(panel_key: &str, lang: PanelLang) -> String {
    let copy = copy_for(lang);
    format!(
        r#"<!DOCTYPE html>
<html lang="{lang_code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; }}
.notice {{ max-width: 460px; padding: 2rem; border-radius: 16px; background: #1e293b; border: 1px solid #334155; text-align: center; }}
</style>
</head>
<body>
<main class="notice" data-panel-status="not-found" data-panel-key="{key}">
<h1>{title}</h1>
<p>{body}</p>
</main>
</body>
</html>
"#,
        lang_code = lang.code(),
        key = escape_html(panel_key),
        title = escape_html(copy.not_found_title),
        body = escape_html(copy.not_found_body),
    )
}

/// Renders a full navigation panel HTML document on the server (WP-29 §3.2 & §3.3).
///
/// Security & UX guarantees:
/// - All links are filtered server-side (`hide`, `authOnly`, `authGroups`).
/// - When `ctx.visitor_lan == false`, `lanUrl` is NEVER emitted anywhere in the
///   HTML output.
/// - Every user-controlled text/URL is HTML-escaped; `customCss` escapes `<` as
///   `\3c ` to prevent `</style>` breakout.
/// - Progressive enhancement: every link, alternate address selector, search
///   engine form, and language toggle works without JavaScript.
pub fn render_html(ctx: &RenderCtx<'_>) -> String {
    let panel = ctx.panel;
    let lang = PanelLang::from_accept_language(Some(ctx.lang));
    let copy = copy_for(lang);
    let theme = panel.parsed_theme();
    let style = panel.parsed_style();

    let display_title = if !panel.title.trim().is_empty() {
        panel.title.trim()
    } else if !panel.name.trim().is_empty() {
        panel.name.trim()
    } else {
        "FerrumGate"
    };
    let tab_title = if !panel.tab_title.trim().is_empty() {
        panel.tab_title.trim()
    } else {
        display_title
    };

    let effective_favicon = panel
        .favicon
        .clone()
        .filter(|f| !f.image.trim().is_empty() || !f.text.trim().is_empty())
        .unwrap_or_else(|| generate_favicon_from_icon(&panel.icon, display_title, ""));
    let favicon_href = if !effective_favicon.image.trim().is_empty() {
        effective_favicon.image.clone()
    } else {
        generate_favicon_from_icon(
            &format!("text:{}", effective_favicon.text),
            display_title,
            &effective_favicon.bg_color,
        )
        .image
    };

    let mut html = String::with_capacity(8192);
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(
        html,
        r#"<html lang="{}" data-theme="{}" data-skin="{}" data-card-style="{}" data-network="{}">"#,
        lang.code(),
        theme.as_str(),
        style.as_str(),
        panel.card_style.as_str(),
        if ctx.visitor_lan { "lan" } else { "wan" }
    );
    html.push_str("<head>\n");
    html.push_str("<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(html, "<title>{}</title>", escape_html(tab_title));
    if !panel.description.trim().is_empty() {
        let _ = writeln!(
            html,
            r#"<meta name="description" content="{}">"#,
            escape_html(panel.description.trim())
        );
    }
    if !favicon_href.is_empty() {
        let _ = writeln!(
            html,
            r#"<link rel="icon" href="{}">"#,
            escape_html(&favicon_href)
        );
    }

    // Core theme + layout CSS.
    html.push_str("<style id=\"panel-base-css\">\n");
    html.push_str(&render_style_css(panel, theme, style));
    html.push_str("</style>\n");

    // Optional user custom CSS with strict `<` escaping.
    if !panel.custom_css.trim().is_empty() {
        html.push_str("<style id=\"panel-custom-css\">\n");
        html.push_str(&escape_css_for_style_tag(&panel.custom_css));
        html.push_str("\n</style>\n");
    }

    html.push_str("</head>\n<body>\n");

    if panel.background.is_some() {
        html.push_str("<div class=\"panel-bg\" aria-hidden=\"true\"></div>\n");
    }

    html.push_str("<div class=\"panel-shell\">\n");

    // Header
    html.push_str("<header class=\"panel-header\">\n");
    html.push_str("<div class=\"panel-brand\">\n");
    let brand_icon = if !panel.logo.trim().is_empty() {
        &panel.logo
    } else {
        &panel.icon
    };
    if !brand_icon.trim().is_empty() {
        html.push_str("<span class=\"panel-logo\" aria-hidden=\"true\">");
        render_icon_html(&mut html, brand_icon, display_title, "");
        html.push_str("</span>");
    }
    html.push_str("<div class=\"panel-titles\">\n");
    if !panel.hide_app_name {
        let _ = writeln!(
            html,
            "<h1 class=\"panel-title\">{}</h1>",
            escape_html(display_title)
        );
    }
    if !panel.subtitle.trim().is_empty() {
        let _ = writeln!(
            html,
            "<p class=\"panel-subtitle\">{}</p>",
            escape_html(panel.subtitle.trim())
        );
    }
    html.push_str("</div>\n</div>\n");

    // Status pills (network mode, authenticated user, optional language menu)
    html.push_str("<div class=\"panel-meta\">\n");
    let _ = writeln!(
        html,
        r#"<span class="pill pill-net" data-net="{}">{}</span>"#,
        if ctx.visitor_lan { "lan" } else { "wan" },
        if ctx.visitor_lan {
            copy.lan_badge
        } else {
            copy.wan_badge
        }
    );
    if ctx.authed && !ctx.identity.user.trim().is_empty() {
        let label = if !ctx.identity.display_name.trim().is_empty() {
            ctx.identity.display_name.trim()
        } else {
            ctx.identity.user.trim()
        };
        let _ = writeln!(
            html,
            r#"<span class="pill pill-user" data-user="{}">{}: {}</span>"#,
            escape_html(ctx.identity.user.trim()),
            copy.signed_in_as,
            escape_html(label)
        );
    }
    if panel.show_lang {
        let _ = writeln!(
            html,
            r#"<nav class="lang-menu" aria-label="Language"><a class="pill pill-lang" href="?lang={code}">{label}</a></nav>"#,
            code = copy.switch_lang_code,
            label = copy.switch_lang_label
        );
    }
    html.push_str("</div>\n</header>\n");

    // Search bar with progressive-enhancement form + metadata for client filtering
    if !panel.engines.is_empty() {
        let default_idx = panel.default_engine.min(panel.engines.len() - 1);
        let default_engine = &panel.engines[default_idx];
        let action_url = search_form_action(&default_engine.url);
        let engines_meta = serde_json::to_string(&panel.engines).unwrap_or_else(|_| "[]".into());
        let _ = writeln!(
            html,
            r#"<section class="panel-search" data-default-engine="{default_idx}" data-engines="{meta}">"#,
            meta = escape_html(&engines_meta)
        );
        let _ = writeln!(
            html,
            r#"<form class="search-form" method="get" action="{action}" target="_blank" rel="noopener noreferrer">"#,
            action = escape_html(&action_url)
        );
        let _ = writeln!(
            html,
            r#"<input type="search" name="q" class="search-input" placeholder="{ph}" aria-label="{ph}">"#,
            ph = escape_html(copy.search_placeholder)
        );
        let _ = writeln!(
            html,
            r#"<button type="submit" class="search-btn">{}</button>"#,
            escape_html(copy.search_button)
        );
        html.push_str("</form>\n");
        if panel.engines.len() > 1 {
            html.push_str("<div class=\"engine-tabs\">\n");
            for (idx, engine) in panel.engines.iter().enumerate() {
                let active = if idx == default_idx { " active" } else { "" };
                let _ = writeln!(
                    html,
                    r#"<a class="engine-tab{active}" href="{url}" target="_blank" rel="noopener noreferrer" data-engine-idx="{idx}">{name}</a>"#,
                    url = escape_html(&search_form_action(&engine.url)),
                    name = escape_html(&engine.name),
                );
            }
            html.push_str("</div>\n");
        }
        html.push_str("</section>\n");
    }

    // Collect visible groups & links in deterministic order.
    let grouped = collect_visible_groups(ctx, copy.default_group);

    html.push_str("<main class=\"panel-main\">\n");
    if grouped.is_empty() {
        let _ = writeln!(
            html,
            r#"<p class="panel-empty">{}</p>"#,
            escape_html(copy.empty_links)
        );
    } else {
        for group in &grouped {
            let _ = writeln!(
                html,
                r#"<section class="link-group" data-group="{}">"#,
                escape_html(&group.name)
            );
            html.push_str("<div class=\"group-head\">\n");
            let _ = write!(
                html,
                "<h2 class=\"group-title\">{}</h2>",
                escape_html(&group.name)
            );
            if panel.group_count {
                let _ = write!(
                    html,
                    r#"<span class="group-count">{}</span>"#,
                    group.links.len()
                );
            }
            html.push_str("\n</div>\n");

            html.push_str("<div class=\"link-grid\">\n");
            for link in &group.links {
                render_link_card(&mut html, ctx, link, &copy);
            }
            html.push_str("</div>\n</section>\n");
        }
    }
    html.push_str("</main>\n");

    // Footer
    if !panel.hide_footer && !panel.footer.trim().is_empty() {
        html.push_str("<footer class=\"panel-footer\">");
        if !panel.footer_url.trim().is_empty() && validate_safe_url(&panel.footer_url, true).is_ok()
        {
            let _ = write!(
                html,
                r#"<a href="{}" target="_blank" rel="noopener noreferrer">{}</a>"#,
                escape_html(panel.footer_url.trim()),
                escape_html(panel.footer.trim())
            );
        } else {
            html.push_str(&escape_html(panel.footer.trim()));
        }
        html.push_str("</footer>\n");
    }

    html.push_str("</div>\n</body>\n</html>\n");
    html
}

struct RenderedGroup<'a> {
    name: String,
    links: Vec<&'a PanelLink>,
}

fn collect_visible_groups<'a>(
    ctx: &'a RenderCtx<'a>,
    default_group: &str,
) -> Vec<RenderedGroup<'a>> {
    let panel = ctx.panel;
    let mut groups: Vec<RenderedGroup<'a>> = Vec::new();

    let mut push_link = |group_name: &str, link: &'a PanelLink| {
        let name = if group_name.trim().is_empty() {
            default_group
        } else {
            group_name.trim()
        };
        if let Some(existing) = groups.iter_mut().find(|g| g.name == name) {
            existing.links.push(link);
        } else {
            groups.push(RenderedGroup {
                name: name.to_owned(),
                links: vec![link],
            });
        }
    };

    // Structured groups first (already ordered by `order` when normalized).
    for group in &panel.groups {
        for item in &group.items {
            if is_link_visible(
                panel,
                item,
                group.auth_only,
                &group.auth_groups,
                ctx.authed,
                ctx.identity,
            ) {
                let gname = if !group.name.trim().is_empty() {
                    group.name.as_str()
                } else {
                    item.group.as_str()
                };
                push_link(gname, item);
            }
        }
    }

    // Flat links.
    for link in &panel.links {
        if is_link_visible(panel, link, false, &[], ctx.authed, ctx.identity) {
            push_link(&link.group, link);
        }
    }

    // Optional auto-discovered site links.
    if panel.auto_sites {
        for link in ctx.auto_links {
            if is_link_visible(panel, link, false, &[], ctx.authed, ctx.identity) {
                push_link(&link.group, link);
            }
        }
    }

    groups
}

fn render_link_card(html: &mut String, ctx: &RenderCtx<'_>, link: &PanelLink, copy: &Copy) {
    let panel = ctx.panel;
    let has_lan = !link.lan_url.trim().is_empty();
    let has_public = !link.url.trim().is_empty();

    // CRITICAL: When visitor is NOT on LAN, `lan_url` is NEVER evaluated or emitted.
    let (primary_href, lan_external_switch) = if ctx.visitor_lan && has_lan {
        let lan = expand_link_url(&link.lan_url, ctx);
        let ext = has_public.then(|| expand_link_url(&link.url, ctx));
        (lan, ext)
    } else if has_public {
        (expand_link_url(&link.url, ctx), None)
    } else {
        ("#".to_owned(), None)
    };

    let size_class = match link.size {
        LinkSize::Normal => "size-normal",
        LinkSize::Small => "size-small",
        LinkSize::Large => "size-large",
        LinkSize::Wide => "size-wide",
    };

    let mut card_style_attr = String::new();
    if !link.color.trim().is_empty() && validate_css_color(&link.color).is_ok() {
        let _ = write!(
            card_style_attr,
            r#" style="--card-accent:{};""#,
            escape_html(link.color.trim())
        );
    }

    let _ = writeln!(
        html,
        r#"<article class="link-card {size_class}" data-name="{}" data-alt-click="{}"{card_style_attr}>"#,
        escape_html(&link.name),
        panel.alt_click.as_str(),
    );

    let target_attr = if link.same_tab {
        ""
    } else {
        r#" target="_blank" rel="noopener noreferrer""#
    };

    let _ = write!(
        html,
        r#"<a class="link-primary" href="{}"{target_attr}>"#,
        escape_html(&primary_href)
    );

    // Icon box
    html.push_str("<span class=\"link-icon\" aria-hidden=\"true\">");
    render_icon_html(html, &link.icon, &link.name, &link.color);
    html.push_str("</span>");

    // Text body
    html.push_str("<span class=\"link-body\">");
    if !link.hide_name {
        let _ = write!(
            html,
            "<span class=\"link-name\">{}</span>",
            escape_html(&link.name)
        );
    }
    if !link.hide_desc && !link.description.trim().is_empty() {
        let _ = write!(
            html,
            "<span class=\"link-desc\">{}</span>",
            escape_html(link.description.trim())
        );
    }
    html.push_str("</span>");

    // Lock indicator for auth-protected links (shown only to authorized viewers)
    if (link.auth_only || !link.auth_groups.is_empty()) && !panel.hide_lock {
        html.push_str(
            r#"<span class="lock-badge" title="Auth only" aria-label="Auth only">&#128274;</span>"#,
        );
    }
    html.push_str("</a>\n");

    // LAN visitor optional external-URL switch (never rendered for non-LAN visitors).
    if let Some(ext_url) = lan_external_switch
        && ext_url != primary_href
    {
        let _ = writeln!(
            html,
            r#"<a class="ext-switch" href="{}"{target_attr} data-url-mode="external">{}</a>"#,
            escape_html(&ext_url),
            escape_html(copy.external_label)
        );
    }

    // Alternate addresses rendered as progressive-enhancement `<details>` selector.
    if !link.alts.is_empty() {
        let open_attr = if panel.alt_click == AltClick::Menu {
            " open"
        } else {
            ""
        };
        let _ = writeln!(html, r#"<details class="alt-selector"{open_attr}>"#);
        if panel.alt_badge {
            let _ = writeln!(
                html,
                r#"<summary class="alt-badge">{} ({})</summary>"#,
                escape_html(copy.alts_label),
                link.alts.len()
            );
        } else {
            let _ = writeln!(
                html,
                r#"<summary class="alt-summary">{}</summary>"#,
                escape_html(copy.alts_label)
            );
        }
        html.push_str("<ul class=\"alt-list\">\n");
        for alt in &link.alts {
            let alt_href = expand_link_url(&alt.url, ctx);
            let _ = writeln!(
                html,
                r#"<li><a class="alt-link" href="{}"{target_attr}>{}</a></li>"#,
                escape_html(&alt_href),
                escape_html(&alt.name)
            );
        }
        html.push_str("</ul>\n</details>\n");
    }

    html.push_str("</article>\n");
}

fn render_icon_html(html: &mut String, icon: &str, fallback_name: &str, color: &str) {
    let trimmed = icon.trim();
    if let Some(builtin) = lookup_builtin_icon(trimmed) {
        html.push_str(builtin.svg);
        return;
    }
    if let Some(text) = trimmed
        .strip_prefix("text:")
        .or_else(|| trimmed.strip_prefix("TEXT:"))
    {
        let _ = write!(
            html,
            r#"<span class="icon-text">{}</span>"#,
            escape_html(text.trim())
        );
        return;
    }
    if !trimmed.is_empty()
        && (trimmed.to_ascii_lowercase().starts_with("data:image/")
            || trimmed.starts_with('/')
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://"))
    {
        let _ = write!(
            html,
            r#"<img src="{}" alt="" loading="lazy" decoding="async">"#,
            escape_html(trimmed)
        );
        return;
    }

    let initial: String = fallback_name
        .trim()
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "#".to_owned());
    let bg_style = if !color.trim().is_empty() && validate_css_color(color).is_ok() {
        format!(r#" style="background:{};""#, escape_html(color.trim()))
    } else {
        String::new()
    };
    let _ = write!(
        html,
        r#"<span class="icon-fallback"{bg_style}>{}</span>"#,
        escape_html(&initial)
    );
}

fn search_form_action(engine_url: &str) -> String {
    let trimmed = engine_url.trim();
    if validate_safe_url(trimmed, true).is_err() {
        return "#".to_owned();
    }
    if let Some((base, _)) = trimmed.split_once('?') {
        base.to_owned()
    } else {
        trimmed.replace("{q}", "").replace("%s", "")
    }
}

fn render_style_css(panel: &Panel, theme: PanelTheme, style: PanelStyle) -> String {
    let cols = panel
        .columns
        .clamp(limits::MIN_COLUMNS, limits::MAX_COLUMNS);
    let mcols = panel
        .mobile_columns
        .clamp(limits::MIN_MOBILE_COLUMNS, limits::MAX_MOBILE_COLUMNS);
    let gap = panel.gap.min(limits::MAX_GAP);
    let icon_px = panel
        .icon_size
        .clamp(limits::MIN_ICON_SIZE, limits::MAX_ICON_SIZE);
    let max_w = panel
        .max_width
        .clamp(limits::MIN_MAX_WIDTH, limits::MAX_MAX_WIDTH);
    let bg_dim = panel.bg_dim.min(limits::MAX_BG_DIM);
    let bg_blur = panel.bg_blur.min(limits::MAX_BG_BLUR);

    let (light_bg, light_card, light_fg, light_muted, light_border, accent) = match style {
        PanelStyle::Default => (
            "#f8fafc", "#ffffff", "#0f172a", "#475569", "#e2e8f0", "#2563eb",
        ),
        PanelStyle::Glass => (
            "linear-gradient(135deg,#e0e7ff,#f0fdfa)",
            "rgba(255,255,255,0.68)",
            "#0f172a",
            "#334155",
            "rgba(255,255,255,0.55)",
            "#4f46e5",
        ),
        PanelStyle::Minimal => (
            "#ffffff", "#fafafa", "#111827", "#6b7280", "#e5e7eb", "#111827",
        ),
        PanelStyle::Bento => (
            "#f1f5f9", "#ffffff", "#0f172a", "#64748b", "#cbd5e1", "#0ea5e9",
        ),
        PanelStyle::Terminal => (
            "#0a0f0d", "#0f1914", "#34d399", "#6ee7b7", "#14532d", "#10b981",
        ),
        PanelStyle::Neon => (
            "#090418", "#140a2e", "#f5f3ff", "#c4b5fd", "#6d28d9", "#ec4899",
        ),
    };

    let (dark_bg, dark_card, dark_fg, dark_muted, dark_border) = match style {
        PanelStyle::Terminal => ("#0a0f0d", "#0f1914", "#34d399", "#6ee7b7", "#14532d"),
        PanelStyle::Neon => ("#090418", "#140a2e", "#f5f3ff", "#c4b5fd", "#6d28d9"),
        PanelStyle::Glass => (
            "linear-gradient(135deg,#0f172a,#1e1b4b)",
            "rgba(30,41,59,0.62)",
            "#f8fafc",
            "#cbd5e1",
            "rgba(148,163,184,0.28)",
        ),
        _ => ("#0b1120", "#111827", "#f8fafc", "#94a3b8", "#1f2937"),
    };

    let (init_bg, init_card, init_fg, init_muted, init_border, color_scheme) = match theme {
        PanelTheme::Dark => (dark_bg, dark_card, dark_fg, dark_muted, dark_border, "dark"),
        PanelTheme::Light => (
            light_bg,
            light_card,
            light_fg,
            light_muted,
            light_border,
            "light",
        ),
        PanelTheme::Auto => (
            light_bg,
            light_card,
            light_fg,
            light_muted,
            light_border,
            "light dark",
        ),
    };

    let font_family = match style {
        PanelStyle::Terminal => r#"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"#,
        _ => r#"system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif"#,
    };

    let mut css = format!(
        r#":root {{
  color-scheme: {color_scheme};
  --bg: {init_bg};
  --card: {init_card};
  --fg: {init_fg};
  --muted: {init_muted};
  --border: {init_border};
  --accent: {accent};
  --cols: {cols};
  --mcols: {mcols};
  --gap: {gap}px;
  --icon-size: {icon_px}px;
  --max-width: {max_w}px;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; min-height: 100vh; font-family: {font_family}; background: var(--bg); color: var(--fg); }}
.panel-shell {{ position: relative; z-index: 1; max-width: var(--max-width); margin: 0 auto; padding: 2rem 1.25rem 3rem; }}
.panel-header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; margin-bottom: 1.5rem; }}
.panel-brand {{ display: flex; align-items: center; gap: 0.875rem; }}
.panel-logo {{ width: 44px; height: 44px; display: inline-flex; align-items: center; justify-content: center; border-radius: 12px; background: var(--card); border: 1px solid var(--border); overflow: hidden; }}
.panel-logo svg, .panel-logo img {{ width: 28px; height: 28px; object-fit: contain; }}
.panel-title {{ margin: 0; font-size: 1.6rem; line-height: 1.2; }}
.panel-subtitle {{ margin: 0.25rem 0 0; color: var(--muted); font-size: 0.95rem; }}
.panel-meta {{ display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }}
.pill {{ display: inline-flex; align-items: center; padding: 0.25rem 0.65rem; border-radius: 999px; font-size: 0.8rem; background: var(--card); border: 1px solid var(--border); color: var(--muted); text-decoration: none; }}
.panel-search {{ margin-bottom: 1.75rem; }}
.search-form {{ display: flex; gap: 0.5rem; }}
.search-input {{ flex: 1; padding: 0.65rem 0.95rem; border-radius: 12px; border: 1px solid var(--border); background: var(--card); color: var(--fg); font-size: 0.95rem; }}
.search-btn {{ padding: 0.65rem 1.15rem; border-radius: 12px; border: 1px solid var(--accent); background: var(--accent); color: #ffffff; cursor: pointer; font-weight: 600; }}
.engine-tabs {{ display: flex; flex-wrap: wrap; gap: 0.4rem; margin-top: 0.5rem; }}
.engine-tab {{ font-size: 0.8rem; color: var(--muted); text-decoration: none; padding: 0.2rem 0.55rem; border-radius: 8px; border: 1px solid var(--border); background: var(--card); }}
.engine-tab.active {{ border-color: var(--accent); color: var(--accent); }}
.link-group {{ margin-bottom: 1.75rem; }}
.group-head {{ display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.75rem; }}
.group-title {{ margin: 0; font-size: 1.05rem; font-weight: 600; }}
.group-count {{ font-size: 0.75rem; padding: 0.1rem 0.45rem; border-radius: 999px; background: var(--card); border: 1px solid var(--border); color: var(--muted); }}
.link-grid {{ display: grid; grid-template-columns: repeat(var(--cols), minmax(0, 1fr)); gap: var(--gap); }}
.link-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 0.85rem; display: flex; flex-direction: column; gap: 0.5rem; transition: border-color 0.15s ease, transform 0.15s ease; }}
.link-card:hover {{ border-color: var(--card-accent, var(--accent)); transform: translateY(-1px); }}
.link-card.size-wide {{ grid-column: span 2; }}
.link-primary {{ display: flex; align-items: center; gap: 0.75rem; text-decoration: none; color: inherit; min-width: 0; }}
.link-icon {{ width: var(--icon-size); height: var(--icon-size); flex-shrink: 0; display: inline-flex; align-items: center; justify-content: center; border-radius: 12px; background: rgba(148,163,184,0.12); overflow: hidden; }}
.link-icon svg, .link-icon img {{ width: 65%; height: 65%; object-fit: contain; }}
.icon-fallback, .icon-text {{ width: 100%; height: 100%; display: inline-flex; align-items: center; justify-content: center; font-weight: 700; font-size: 1rem; color: #ffffff; background: var(--card-accent, var(--accent)); }}
.link-body {{ display: flex; flex-direction: column; min-width: 0; flex: 1; }}
.link-name {{ font-weight: 600; font-size: 0.95rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.link-desc {{ font-size: 0.8rem; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-top: 0.15rem; }}
.lock-badge {{ font-size: 0.8rem; color: var(--muted); }}
.ext-switch {{ align-self: flex-end; font-size: 0.75rem; color: var(--accent); text-decoration: none; }}
.alt-selector {{ border-top: 1px dashed var(--border); padding-top: 0.4rem; font-size: 0.8rem; }}
.alt-badge, .alt-summary {{ cursor: pointer; color: var(--muted); list-style: none; }}
.alt-list {{ margin: 0.35rem 0 0; padding-left: 1rem; display: flex; flex-direction: column; gap: 0.25rem; }}
.alt-link {{ color: var(--accent); text-decoration: none; }}
.panel-footer {{ margin-top: 2rem; text-align: center; font-size: 0.85rem; color: var(--muted); }}
.panel-footer a {{ color: inherit; }}
@media (max-width: 720px) {{
  .link-grid {{ grid-template-columns: repeat(var(--mcols), minmax(0, 1fr)); }}
  .link-card.size-wide {{ grid-column: span 1; }}
}}
"#
    );

    if theme == PanelTheme::Auto {
        let _ = write!(
            css,
            r#"@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: {dark_bg};
    --card: {dark_card};
    --fg: {dark_fg};
    --muted: {dark_muted};
    --border: {dark_border};
  }}
}}
"#
        );
    }

    if style == PanelStyle::Glass {
        css.push_str(".link-card, .search-input, .pill { backdrop-filter: blur(12px); }\n");
    } else if style == PanelStyle::Neon {
        css.push_str(".link-card { box-shadow: 0 0 18px rgba(236, 72, 153, 0.16); }\n");
    } else if style == PanelStyle::Bento {
        css.push_str(".link-card { border-radius: 20px; padding: 1.05rem; }\n");
    }

    if let Some(bg) = &panel.background {
        let url = match bg {
            PanelBackground::Uri(u)
                if validate_safe_url(u, true).is_ok()
                    || u.to_ascii_lowercase().starts_with("data:image/") =>
            {
                Some(u.clone())
            }
            PanelBackground::Bytes(_) => Some(bg.to_data_or_url()),
            PanelBackground::Uri(_) => None,
        };
        if let Some(bg_url) = url {
            let safe_url = escape_css_for_style_tag(&bg_url).replace('"', "%22");
            let dim_alpha = f32::from(bg_dim) / 100.0;
            let _ = writeln!(
                css,
                r#".panel-bg {{ position: fixed; inset: 0; z-index: 0; background-image: linear-gradient(rgba(0,0,0,{dim_alpha:.2}), rgba(0,0,0,{dim_alpha:.2})), url("{safe_url}"); background-size: cover; background-position: center; filter: blur({bg_blur}px); }}"#
            );
        }
    }

    css
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_detection_covers_builtin_and_custom_cidrs() {
        assert!(is_lan_ip("127.0.0.1".parse().unwrap(), &[]));
        assert!(is_lan_ip("10.0.0.5".parse().unwrap(), &[]));
        assert!(is_lan_ip("172.16.5.4".parse().unwrap(), &[]));
        assert!(is_lan_ip("192.168.1.50".parse().unwrap(), &[]));
        assert!(is_lan_ip("169.254.1.2".parse().unwrap(), &[]));
        assert!(is_lan_ip("::1".parse().unwrap(), &[]));
        assert!(is_lan_ip("fd12:3456::1".parse().unwrap(), &[]));
        assert!(is_lan_ip("fe80::1".parse().unwrap(), &[]));
        assert!(is_lan_ip("::ffff:192.168.1.10".parse().unwrap(), &[]));

        let tailscale: IpAddr = "100.64.12.34".parse().unwrap();
        assert!(!is_lan_ip(tailscale, &[]));
        assert!(is_lan_ip(tailscale, &["100.64.0.0/10".into()]));

        let public: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(!is_lan_ip(public, &["100.64.0.0/10".into()]));
    }

    #[test]
    fn favicon_generated_from_builtin_and_text_icons() {
        let from_builtin = generate_favicon_from_icon("home", "My Lab", "#10b981");
        assert!(from_builtin.image.starts_with("data:image/svg+xml;base64,"));
        assert_eq!(from_builtin.bg_color, "#10b981");

        let from_title = generate_favicon_from_icon("", "HomeLab", "");
        assert!(from_title.image.starts_with("data:image/svg+xml;base64,"));
        let raw_b64 = from_title
            .image
            .strip_prefix("data:image/svg+xml;base64,")
            .unwrap();
        let decoded = String::from_utf8(BASE64_STANDARD.decode(raw_b64).unwrap()).unwrap();
        assert!(decoded.contains("HO"));
    }

    #[test]
    fn favicon_html_extraction_ranks_svg_highest_and_falls_back() {
        let html = r#"
        <html><head>
          <link rel="icon" type="image/x-icon" href="/favicon.ico">
          <link rel="apple-touch-icon" sizes="180x180" href="/apple.png">
          <link rel="icon" type="image/svg+xml" href="/brand.svg">
        </head></html>
        "#;
        let candidates = extract_favicon_candidates_from_html(html, "https://app.example.com/home");
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].url, "https://app.example.com/brand.svg");
        assert_eq!(candidates[1].url, "https://app.example.com/apple.png");

        let fallback = extract_favicon_candidates_from_html("<html></html>", "https://demo.test");
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].url, "https://demo.test/favicon.ico");
    }

    #[test]
    fn render_escapes_html_and_custom_css() {
        let mut panel = Panel {
            name: "Lab".into(),
            title: r#"<script>alert("xss")</script>"#.into(),
            custom_css: "body{}</style><script>evil()</script>".into(),
            links: vec![PanelLink {
                name: "<b>Link</b>".into(),
                description: r#"a & "b""#.into(),
                url: "https://example.com/?a=1&b=2".into(),
                ..PanelLink::default()
            }],
            ..Panel::default()
        };
        panel.skin = "neon".into();
        let visitor = Visitor::default();
        let ctx = RenderCtx::simple(&panel, false, false, &visitor, "en");
        let html = render_html(&ctx);

        assert!(!html.contains(r#"<script>alert("xss")</script>"#));
        assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
        assert!(!html.contains("<script>evil()</script>"));
        assert!(html.contains("\\3c /style>\\3c script>evil()\\3c /script>"));
        assert!(html.contains("&lt;b&gt;Link&lt;/b&gt;"));
    }
}
