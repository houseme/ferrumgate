//! SSR visitor navigation panel renderer supporting 6 layout styles × 3 themes,
//! group tabs, live CSP-nonced search filter, LAN/WAN URL selection & toggle,
//! safe URL/SVG/emoji icons, and sandboxed preview mode.

use std::str::FromStr;

use anyhow::Result;
use axum::{
    http::{HeaderValue, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};

use crate::{
    error::custom::{clean_css_internal, is_dangerous_uri_scheme},
    i18n::{Locale, tr},
    layout::{
        DocumentShell, PANEL_PREVIEW_CSP, SafeCss, SafeHtml, escape_attr, escape_html,
        generate_csp_nonce, panel_csp, panel_csp_header, render_document, serialize_script_json,
        validate_nonce,
    },
    login::validate_redirect_target,
};

/// Canonical IDs of the 6 navigation panel layout styles.
pub const PANEL_STYLE_IDS: [&str; 6] = ["card", "app", "compact", "list", "minimal", "bento"];

/// Curated 10-color accent RGB palette for navigation panel skins.
pub const PANEL_PALETTE: [(u8, u8, u8); 10] = [
    (16, 185, 129),  // Emerald
    (14, 165, 233),  // Sky
    (99, 102, 241),  // Indigo
    (139, 92, 246),  // Violet
    (244, 63, 94),   // Rose
    (245, 158, 11),  // Amber
    (249, 115, 22),  // Orange
    (20, 184, 166),  // Teal
    (6, 182, 212),   // Cyan
    (100, 116, 139), // Slate
];

/// Navigation panel link grid layout style (6 built-in styles).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PanelStyle {
    #[default]
    Card,
    App,
    Compact,
    List,
    Minimal,
    Bento,
}

impl PanelStyle {
    /// All 6 built-in panel layout styles.
    pub const ALL: [Self; 6] = [
        Self::Card,
        Self::App,
        Self::Compact,
        Self::List,
        Self::Minimal,
        Self::Bento,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::App => "app",
            Self::Compact => "compact",
            Self::List => "list",
            Self::Minimal => "minimal",
            Self::Bento => "bento",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "card" | "default" => Some(Self::Card),
            "app" | "icon" => Some(Self::App),
            "compact" | "pill" => Some(Self::Compact),
            "list" | "row" => Some(Self::List),
            "minimal" => Some(Self::Minimal),
            "bento" | "grid" | "tile" => Some(Self::Bento),
            _ => None,
        }
    }

    pub fn resolve(id: &str) -> Self {
        Self::from_id(id).unwrap_or_default()
    }
}

impl FromStr for PanelStyle {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().is_empty() {
            return Ok(Self::Card);
        }
        Self::from_id(s).ok_or_else(|| anyhow::anyhow!("unknown panel style: {s}"))
    }
}

/// Visitor color-scheme preference (`auto`, `light`, `dark`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PanelTheme {
    #[default]
    Auto,
    Light,
    Dark,
}

impl PanelTheme {
    /// All 3 supported panel themes.
    pub const ALL: [Self; 3] = [Self::Auto, Self::Light, Self::Dark];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn resolve(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::Auto,
        }
    }
}

/// Quantitative grid layout parameters (clamped to safe integer bounds before
/// entering CSS).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelLayout {
    pub style: PanelStyle,
    pub icon_size: Option<u32>,
    pub columns: Option<u32>,
    pub mobile_columns: Option<u32>,
    pub gap: Option<u32>,
    pub max_width: Option<u32>,
    pub hide_app_name: bool,
}

/// Clamped CSS custom properties and semantic class tokens produced by
/// [`layout_css`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutCss {
    pub css: SafeCss,
    pub classes: Vec<&'static str>,
}

/// Clamps [`PanelLayout`] dimensions to safe integer ranges and builds the
/// corresponding CSS declarations and container class list.
pub fn layout_css(layout: &PanelLayout) -> LayoutCss {
    let mut rules = Vec::new();
    let mut classes = vec![match layout.style {
        PanelStyle::Card => "layout-card",
        PanelStyle::App => "layout-app",
        PanelStyle::Compact => "layout-compact",
        PanelStyle::List => "layout-list",
        PanelStyle::Minimal => "layout-minimal",
        PanelStyle::Bento => "layout-bento",
    }];

    if layout.style == PanelStyle::App {
        classes.push("app");
    }
    if let Some(icon_px) = layout.icon_size {
        let clamped = icon_px.clamp(24, 128);
        rules.push(format!("--fg-panel-icon: {clamped}px;"));
    }
    if let Some(cols) = layout.columns {
        let clamped = cols.clamp(1, 12);
        classes.push("lc");
        rules.push(format!("--fg-panel-cols: {clamped};"));
        rules.push(format!(
            "--fg-panel-grid-desktop: repeat({clamped}, minmax(0, 1fr));"
        ));
    }
    if let Some(mcols) = layout.mobile_columns {
        let clamped = mcols.clamp(1, 6);
        classes.push("lm");
        rules.push(format!("--fg-panel-mcols: {clamped};"));
        rules.push(format!(
            "--fg-panel-grid-mobile: repeat({clamped}, minmax(0, 1fr));"
        ));
    }
    if let Some(gap) = layout.gap {
        let clamped = gap.clamp(4, 48);
        rules.push(format!("--fg-panel-gap: {clamped}px;"));
    }
    if let Some(max_w) = layout.max_width {
        let clamped = max_w.clamp(480, 2400);
        rules.push(format!("--fg-panel-max-w: {clamped}px;"));
    }
    if layout.hide_app_name {
        classes.push("an");
    }

    let css = if rules.is_empty() {
        String::new()
    } else {
        format!(".fg-panel-root {{ {} }}", rules.join(" "))
    };
    LayoutCss {
        css: SafeCss(css),
        classes,
    }
}

/// Icon representation for panel header or individual navigation items.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum PanelIcon {
    #[default]
    None,
    Emoji(String),
    Url(String),
    Svg(String),
}

/// Alternate endpoint badge/choice for multi-route panel items (e.g. IPv6,
/// tunnel, STUN).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelAltUrl {
    pub label: String,
    pub url: String,
}

/// Single link entry in a navigation panel group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelItem {
    pub id: String,
    pub title: String,
    pub description: String,
    pub wan_url: String,
    pub lan_url: Option<String>,
    pub icon: PanelIcon,
    pub alt_urls: Vec<PanelAltUrl>,
    pub open_in_new_tab: bool,
}

/// Named category tab containing navigation links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelGroup {
    pub id: String,
    pub title: String,
    pub icon: PanelIcon,
    pub items: Vec<PanelItem>,
}

/// External search engine entry selectable in the panel search bar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanelSearchEngine {
    pub name: String,
    /// Query URL template containing `{q}` (e.g. `"https://duckduckgo.com/?q={q}"`).
    pub url_template: String,
}

/// Complete view model for rendering the visitor navigation panel.
#[derive(Clone, Debug)]
pub struct PanelView {
    pub title: String,
    pub subtitle: String,
    pub tab_title: Option<String>,
    pub description: Option<String>,
    pub icon: PanelIcon,
    pub locale: Locale,
    pub theme: PanelTheme,
    pub palette_index: Option<usize>,
    pub layout: PanelLayout,
    pub groups: Vec<PanelGroup>,
    pub engines: Vec<PanelSearchEngine>,
    pub default_engine: usize,
    pub lan_mode: bool,
    pub switchable_network: bool,
    pub group_count: bool,
    pub alt_badge: bool,
    pub user: Option<String>,
    pub login_url: Option<String>,
    pub logout_url: Option<String>,
    pub hidden_links_count: usize,
    pub footer_text: Option<String>,
    pub hide_footer: bool,
    pub preview: bool,
}

impl Default for PanelView {
    fn default() -> Self {
        Self {
            title: String::new(),
            subtitle: String::new(),
            tab_title: None,
            description: None,
            icon: PanelIcon::None,
            locale: Locale::EnUs,
            theme: PanelTheme::Auto,
            palette_index: None,
            layout: PanelLayout::default(),
            groups: Vec::new(),
            engines: Vec::new(),
            default_engine: 0,
            lan_mode: false,
            switchable_network: false,
            group_count: true,
            alt_badge: true,
            user: None,
            login_url: None,
            logout_url: None,
            hidden_links_count: 0,
            footer_text: None,
            hide_footer: false,
            preview: false,
        }
    }
}

/// Output of [`render_panel_page`] bundling HTML, nonce, and CSP header text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedPanelPage {
    pub html: String,
    pub nonce: Option<String>,
    pub csp: String,
}

/// Validates a navigation item URL (`http://`, `https://`, or single-slash `/`
/// path). Dangerous schemes (`javascript:`, `vbscript:`, `data:`, `//`) return
/// `None`.
pub fn sanitize_panel_link_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return None;
    }
    if is_dangerous_uri_scheme(trimmed) {
        return None;
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.contains('\\') {
            return None;
        }
        return Some(trimmed.to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        return Some(trimmed.to_owned());
    }
    None
}

/// Selects the active link URL for `item` based on `lan_mode`, falling back to
/// `wan_url` (or `"#"` if neither URL is valid).
pub fn select_item_url(item: &PanelItem, lan_mode: bool) -> String {
    if lan_mode
        && let Some(lan) = item.lan_url.as_deref().and_then(sanitize_panel_link_url)
    {
        return lan;
    }
    sanitize_panel_link_url(&item.wan_url)
        .or_else(|| item.lan_url.as_deref().and_then(sanitize_panel_link_url))
        .unwrap_or_else(|| "#".to_owned())
}

fn sanitize_icon_image_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 * 1024 || trimmed.chars().any(char::is_control) {
        return None;
    }
    if is_dangerous_uri_scheme(trimmed) {
        return None;
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") && !trimmed.contains('\\') {
        return Some(trimmed.to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("data:image/png;")
        || lower.starts_with("data:image/jpeg;")
        || lower.starts_with("data:image/jpg;")
        || lower.starts_with("data:image/webp;")
        || lower.starts_with("data:image/gif;")
        || lower.starts_with("data:image/svg+xml;base64,")
    {
        return Some(trimmed.to_owned());
    }
    None
}

/// Strictly sanitizes an inline `<svg>` icon, stripping `<script>`,
/// `<foreignObject>`, embedded objects, `on*=` attributes, and dangerous URIs.
pub fn sanitize_inline_svg(raw_svg: &str) -> Option<SafeHtml> {
    let trimmed = raw_svg.trim();
    if trimmed.len() > 32 * 1024 || trimmed.contains('\0') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("<svg") || !lower.ends_with("</svg>") {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes.get(i..i + 4) == Some(b"<!--") {
                if let Some(end) = trimmed[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                }
                return None;
            }
            let closing = bytes.get(i + 1) == Some(&b'/');
            let ns = if closing { i + 2 } else { i + 1 };
            let mut ne = ns;
            while ne < bytes.len()
                && (bytes[ne].is_ascii_alphanumeric() || matches!(bytes[ne], b'-' | b':'))
            {
                ne += 1;
            }
            if ne == ns {
                return None;
            }
            let tag = trimmed[ns..ne].to_ascii_lowercase();
            if !matches!(
                tag.as_str(),
                "svg"
                    | "g"
                    | "path"
                    | "circle"
                    | "rect"
                    | "line"
                    | "polyline"
                    | "polygon"
                    | "ellipse"
                    | "defs"
                    | "lineargradient"
                    | "radialgradient"
                    | "stop"
                    | "clippath"
                    | "mask"
                    | "title"
            ) {
                // Skip disallowed SVG child element (including `<script>`, `<foreignObject>`, `<use>`, `<image>`).
                if closing {
                    let close_gt = trimmed[ne..].find('>')?;
                    i = ne + close_gt + 1;
                } else if let Some(rel_end) =
                    lower[ne..].find(&format!("</{tag}>"))
                {
                    i = ne + rel_end + tag.len() + 3;
                } else {
                    let close_gt = trimmed[ne..].find('>')?;
                    i = ne + close_gt + 1;
                }
                continue;
            }

            let close_gt = find_gt_outside_quotes(trimmed, ne)?;
            if closing {
                out.push_str("</");
                out.push_str(&tag);
                out.push('>');
                i = close_gt + 1;
                continue;
            }

            let attr_slice = &trimmed[ne..close_gt];
            let self_close = attr_slice.trim_end().ends_with('/');
            out.push('<');
            out.push_str(&tag);
            for (aname, aval) in parse_simple_svg_attrs(attr_slice) {
                let alower = aname.to_ascii_lowercase();
                if alower.starts_with("on")
                    || matches!(alower.as_str(), "href" | "xlink:href" | "src" | "srcdoc")
                {
                    continue;
                }
                if alower == "style" {
                    let mut rem = Vec::new();
                    let clean = clean_css_internal(&aval, &mut rem);
                    if !clean.trim().is_empty() {
                        out.push_str(" style=\"");
                        out.push_str(&escape_attr(&clean));
                        out.push('"');
                    }
                    continue;
                }
                out.push(' ');
                out.push_str(&alower);
                out.push_str("=\"");
                out.push_str(&escape_attr(&aval));
                out.push('"');
            }
            if self_close {
                out.push_str("/>");
            } else {
                out.push('>');
            }
            i = close_gt + 1;
        } else {
            let next_lt = trimmed[i..].find('<').map_or(bytes.len(), |o| i + o);
            out.push_str(&escape_html(&trimmed[i..next_lt]));
            i = next_lt;
        }
    }
    Some(SafeHtml(out))
}

fn find_gt_outside_quotes(s: &str, mut i: usize) -> Option<usize> {
    let bytes = s.as_bytes();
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

fn parse_simple_svg_attrs(region: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = region.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let ns = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let raw_name = &region[ns..i];
        let name: String = raw_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | ':'))
            .collect();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vs = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let val = region[vs..i].to_owned();
                if i < bytes.len() {
                    i += 1;
                }
                if !name.is_empty() {
                    out.push((name, val));
                }
            } else {
                let vs = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                    i += 1;
                }
                let val = region[vs..i].to_owned();
                if !name.is_empty() {
                    out.push((name, val));
                }
            }
        }
    }
    out
}

fn render_icon_html(icon: &PanelIcon, fallback_label: &str) -> String {
    match icon {
        PanelIcon::Emoji(em) if !em.trim().is_empty() => {
            let short: String = em.trim().chars().filter(|c| !c.is_control()).take(8).collect();
            format!(
                "<span class=\"fg-item-icon fg-item-emoji\" aria-hidden=\"true\">{}</span>",
                escape_html(&short)
            )
        }
        PanelIcon::Url(url) => {
            if let Some(safe) = sanitize_icon_image_url(url) {
                format!(
                    "<span class=\"fg-item-icon\"><img class=\"fg-item-img\" src=\"{}\" alt=\"\" loading=\"lazy\"></span>",
                    escape_attr(&safe)
                )
            } else {
                render_monogram(fallback_label)
            }
        }
        PanelIcon::Svg(svg) => {
            if let Some(safe_svg) = sanitize_inline_svg(svg) {
                format!(
                    "<span class=\"fg-item-icon fg-item-svg\" aria-hidden=\"true\">{}</span>",
                    safe_svg.as_str()
                )
            } else {
                render_monogram(fallback_label)
            }
        }
        _ => render_monogram(fallback_label),
    }
}

fn render_monogram(label: &str) -> String {
    let ch = label
        .trim()
        .chars()
        .next()
        .unwrap_or('•')
        .to_uppercase()
        .collect::<String>();
    format!(
        "<span class=\"fg-item-icon fg-item-monogram\" aria-hidden=\"true\">{}</span>",
        escape_html(&ch)
    )
}

const PANEL_BASE_CSS: &str = r#"
.fg-panel-root {
  --fg-panel-icon: 2.75rem;
  --fg-panel-gap: 1rem;
  --fg-panel-max-w: 75rem;
  --fg-panel-grid-desktop: repeat(4, minmax(0, 1fr));
  --fg-panel-grid-mobile: repeat(2, minmax(0, 1fr));
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}
html[data-theme="light"] {
  color-scheme: light;
  --fg-bg: #f8fafc;
  --fg-surface: #ffffff;
  --fg-text: #0f172a;
  --fg-muted: #64748b;
  --fg-border: #e2e8f0;
}
html[data-theme="dark"] {
  color-scheme: dark;
  --fg-bg: #090d16;
  --fg-surface: #111827;
  --fg-text: #f1f5f9;
  --fg-muted: #94a3b8;
  --fg-border: #1e293b;
}
.fg-panel-preview-banner { background: rgba(245, 158, 11, 0.16); border-bottom: 1px solid rgba(245, 158, 11, 0.4); color: var(--fg-text); text-align: center; padding: 0.45rem 1rem; font-size: 0.8125rem; font-weight: 600; }
.fg-panel-container { width: 100%; max-width: var(--fg-panel-max-w); margin: 0 auto; padding: 2rem 1.25rem 3rem; flex: 1; }
.fg-panel-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.5rem; }
.fg-panel-brand { display: flex; align-items: center; gap: 0.875rem; }
.fg-panel-title { margin: 0; font-size: 1.65rem; font-weight: 700; }
.fg-panel-sub { margin: 0.2rem 0 0; font-size: 0.9rem; color: var(--fg-muted); }
.fg-panel-controls { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
.fg-net-toggle { display: inline-flex; border: 1px solid var(--fg-border); border-radius: 999px; padding: 0.18rem; background: var(--fg-surface); }
.fg-net-btn { padding: 0.3rem 0.75rem; border-radius: 999px; font-size: 0.78rem; font-weight: 600; text-decoration: none; color: var(--fg-muted); border: none; background: transparent; cursor: pointer; }
.fg-net-btn.is-active { background: var(--fg-accent); color: var(--fg-accent-ink); }
.fg-auth-link { padding: 0.4rem 0.85rem; border-radius: 0.5rem; border: 1px solid var(--fg-border); background: var(--fg-surface); color: var(--fg-text); font-size: 0.8125rem; text-decoration: none; font-weight: 600; }
.fg-panel-search-bar { display: flex; gap: 0.5rem; max-width: 36rem; margin-bottom: 1.5rem; }
.fg-panel-engine { padding: 0.6rem 0.75rem; border-radius: 0.6rem; border: 1px solid var(--fg-border); background: var(--fg-surface); color: var(--fg-text); font-size: 0.875rem; }
.fg-panel-search-input { flex: 1; padding: 0.65rem 0.95rem; border-radius: 0.6rem; border: 1px solid var(--fg-border); background: var(--fg-surface); color: var(--fg-text); font-size: 0.925rem; outline: none; }
.fg-panel-search-input:focus { border-color: var(--fg-accent); }
.fg-panel-tabs { display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 1.5rem; }
.fg-tab-btn { padding: 0.42rem 0.9rem; border-radius: 999px; border: 1px solid var(--fg-border); background: var(--fg-surface); color: var(--fg-muted); font-size: 0.84rem; font-weight: 600; cursor: pointer; }
.fg-tab-btn.is-active { background: var(--fg-accent); color: var(--fg-accent-ink); border-color: transparent; }
.fg-tab-count { margin-left: 0.35rem; opacity: 0.8; font-size: 0.75rem; }
.fg-panel-group { margin-bottom: 2rem; }
.fg-group-heading { margin: 0 0 0.85rem; font-size: 1rem; font-weight: 700; color: var(--fg-text); display: flex; align-items: center; gap: 0.5rem; }
.fg-panel-grid { display: grid; grid-template-columns: var(--fg-panel-grid-mobile); gap: var(--fg-panel-gap); }
@media (min-width: 768px) { .fg-panel-grid { grid-template-columns: var(--fg-panel-grid-desktop); } }
.fg-panel-item { display: flex; align-items: center; gap: 0.85rem; padding: 0.95rem 1rem; border-radius: 0.85rem; border: 1px solid var(--fg-border); background: var(--fg-surface); color: var(--fg-text); text-decoration: none; position: relative; transition: transform 0.14s ease, border-color 0.14s ease; }
.fg-panel-item:hover { transform: translateY(-2px); border-color: var(--fg-accent); }
.fg-item-icon { width: var(--fg-panel-icon); height: var(--fg-panel-icon); border-radius: 0.65rem; background: rgba(16, 185, 129, 0.12); color: var(--fg-accent); display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; font-weight: 700; overflow: hidden; }
.fg-item-img, .fg-item-svg svg { width: 100%; height: 100%; object-fit: cover; }
.fg-item-body { min-width: 0; flex: 1; }
.fg-item-title { display: block; font-weight: 600; font-size: 0.95rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.fg-item-desc { display: block; margin-top: 0.2rem; font-size: 0.8rem; color: var(--fg-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.fg-alt-badge { position: absolute; top: 0.5rem; right: 0.55rem; font-size: 0.68rem; font-family: var(--fg-font-mono); padding: 0.1rem 0.4rem; border-radius: 999px; background: rgba(148, 163, 184, 0.16); color: var(--fg-muted); }
/* 6 Layout Style Overrides */
.fg-panel-root.layout-app .fg-panel-item { flex-direction: column; text-align: center; padding: 1.1rem 0.65rem; background: transparent; border-color: transparent; }
.fg-panel-root.layout-app .fg-item-desc { display: none; }
.fg-panel-root.layout-app.an .fg-item-title { display: none; }
.fg-panel-root.layout-compact .fg-panel-item { padding: 0.55rem 0.8rem; border-radius: 999px; }
.fg-panel-root.layout-compact .fg-item-desc { display: none; }
.fg-panel-root.layout-list .fg-panel-grid { grid-template-columns: 1fr; }
.fg-panel-root.layout-minimal .fg-panel-item { background: transparent; border-radius: 0; border-top: none; border-left: none; border-right: none; padding-left: 0.25rem; }
.fg-panel-root.layout-bento .fg-panel-item { flex-direction: column; align-items: flex-start; padding: 1.25rem; border-radius: 1.15rem; }
.fg-panel-empty, .fg-panel-hidden-hint { padding: 2rem 1rem; text-align: center; color: var(--fg-muted); border: 1px dashed var(--fg-border); border-radius: 0.85rem; margin-top: 1rem; }
.fg-is-hidden { display: none !important; }
.fg-panel-footer { text-align: center; padding: 1.25rem; font-size: 0.8rem; color: var(--fg-muted); border-top: 1px solid var(--fg-border); }
"#;

/// Renders the SSR visitor navigation panel with a freshly generated 128-bit
/// hex CSP nonce (or without scripts when `view.preview` is `true`).
pub fn render_panel_page(view: &PanelView) -> Result<RenderedPanelPage> {
    if view.preview {
        return render_panel_inner(view, None);
    }
    let nonce = generate_csp_nonce()?;
    render_panel_with_nonce(view, &nonce)
}

/// Renders the SSR visitor navigation panel using a caller-supplied CSP nonce.
pub fn render_panel_with_nonce(view: &PanelView, nonce: &str) -> Result<RenderedPanelPage> {
    if view.preview {
        return render_panel_inner(view, None);
    }
    let valid_nonce = validate_nonce(nonce)?;
    render_panel_inner(view, Some(valid_nonce))
}

fn render_panel_inner(view: &PanelView, nonce: Option<&str>) -> Result<RenderedPanelPage> {
    let locale = view.locale;
    let lcss = layout_css(&view.layout);
    let display_title = if view.title.trim().is_empty() {
        tr(locale, "导航面板")
    } else {
        view.title.trim().to_owned()
    };
    let tab_title = view
        .tab_title
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&display_title);

    let mut palette_css = String::new();
    if let Some(idx) = view.palette_index
        && let Some(&(r, g, b)) = PANEL_PALETTE.get(idx)
    {
        palette_css = format!(":root {{ --fg-accent: #{r:02x}{g:02x}{b:02x}; }}");
    }

    let any_lan_item = view
        .groups
        .iter()
        .flat_map(|g| &g.items)
        .any(|it| it.lan_url.as_deref().and_then(sanitize_panel_link_url).is_some());
    let show_net_toggle = view.switchable_network || any_lan_item;

    let root_classes = format!("fg-panel-root {}", lcss.classes.join(" "));
    let mut body = String::with_capacity(6144);
    body.push_str("<div class=\"");
    body.push_str(&escape_attr(&root_classes));
    body.push_str("\" data-panel-style=\"");
    body.push_str(view.layout.style.as_str());
    body.push_str("\" data-panel-theme=\"");
    body.push_str(view.theme.as_str());
    body.push_str("\" data-network-mode=\"");
    body.push_str(if view.lan_mode { "lan" } else { "wan" });
    body.push_str("\">\n");

    if view.preview {
        body.push_str("<div class=\"fg-panel-preview-banner\" data-preview=\"true\">");
        body.push_str(&escape_html(&tr(locale, "预览模式（脚本已禁用）")));
        body.push_str("</div>\n");
    }

    body.push_str("<main class=\"fg-panel-container\">\n<header class=\"fg-panel-top\">\n<div class=\"fg-panel-brand\">");
    if !matches!(view.icon, PanelIcon::None) {
        body.push_str(&render_icon_html(&view.icon, &display_title));
    }
    body.push_str("<div><h1 class=\"fg-panel-title\">");
    body.push_str(&escape_html(&display_title));
    body.push_str("</h1>");
    if !view.subtitle.trim().is_empty() {
        body.push_str("<p class=\"fg-panel-sub\">");
        body.push_str(&escape_html(view.subtitle.trim()));
        body.push_str("</p>");
    }
    body.push_str("</div></div>\n<div class=\"fg-panel-controls\">");

    if show_net_toggle {
        let lan_cls = if view.lan_mode { " is-active" } else { "" };
        let wan_cls = if !view.lan_mode { " is-active" } else { "" };
        body.push_str("<div class=\"fg-net-toggle\" role=\"group\">");
        body.push_str("<a class=\"fg-net-btn");
        body.push_str(wan_cls);
        body.push_str("\" data-net-select=\"wan\" href=\"?net=wan\">");
        body.push_str(&escape_html(&tr(locale, "外网")));
        body.push_str("</a>");
        body.push_str("<a class=\"fg-net-btn");
        body.push_str(lan_cls);
        body.push_str("\" data-net-select=\"lan\" href=\"?net=lan\">");
        body.push_str(&escape_html(&tr(locale, "内网")));
        body.push_str("</a></div>");
    }

    if let Some(user) = &view.user
        && !user.trim().is_empty()
    {
        body.push_str("<span class=\"fg-panel-user\">");
        body.push_str(&escape_html(user.trim()));
        body.push_str("</span>");
        if let Some(logout) = view.logout_url.as_deref().and_then(validate_redirect_target) {
            body.push_str("<a class=\"fg-auth-link\" href=\"");
            body.push_str(&escape_attr(logout));
            body.push_str("\">");
            body.push_str(&escape_html(&tr(locale, "退出登录")));
            body.push_str("</a>");
        }
    } else if let Some(login) = view.login_url.as_deref().and_then(validate_redirect_target) {
        body.push_str("<a class=\"fg-auth-link\" href=\"");
        body.push_str(&escape_attr(login));
        body.push_str("\">");
        body.push_str(&escape_html(&tr(locale, "登录")));
        body.push_str("</a>");
    }

    body.push_str("</div>\n</header>\n");

    // Search bar (omitted in preview mode per WP-86 §3.3).
    if !view.preview {
        body.push_str("<div class=\"fg-panel-search-bar\" role=\"search\">");
        if !view.engines.is_empty() {
            body.push_str("<select class=\"fg-panel-engine\" id=\"fg-panel-engine\" aria-label=\"Search Engine\">");
            let local_sel = if view.default_engine == 0 { " selected" } else { "" };
            body.push_str("<option value=\"\"");
            body.push_str(local_sel);
            body.push('>');
            body.push_str(&escape_html(&tr(locale, "本站")));
            body.push_str("</option>");
            for (idx, eng) in view.engines.iter().enumerate() {
                if let Some(safe_tpl) = sanitize_panel_link_url(&eng.url_template) {
                    let sel = if view.default_engine == idx + 1 {
                        " selected"
                    } else {
                        ""
                    };
                    body.push_str("<option value=\"");
                    body.push_str(&escape_attr(&safe_tpl));
                    body.push('"');
                    body.push_str(sel);
                    body.push('>');
                    body.push_str(&escape_html(&eng.name));
                    body.push_str("</option>");
                }
            }
            body.push_str("</select>");
        }
        body.push_str("<input class=\"fg-panel-search-input\" id=\"fg-panel-search\" type=\"search\" autocomplete=\"off\" placeholder=\"");
        body.push_str(&escape_attr(&tr(locale, "搜索链接或输入关键词…")));
        body.push_str("\"></div>\n");
    }

    let total_items: usize = view.groups.iter().map(|g| g.items.len()).sum();

    if view.groups.len() > 1 {
        body.push_str("<nav class=\"fg-panel-tabs\" role=\"tablist\">");
        body.push_str("<button type=\"button\" class=\"fg-tab-btn is-active\" role=\"tab\" data-group-filter=\"all\">");
        body.push_str(&escape_html(&tr(locale, "全部")));
        if view.group_count {
            body.push_str(&format!("<span class=\"fg-tab-count\">{total_items}</span>"));
        }
        body.push_str("</button>");
        for group in &view.groups {
            body.push_str("<button type=\"button\" class=\"fg-tab-btn\" role=\"tab\" data-group-filter=\"");
            body.push_str(&escape_attr(&group.id));
            body.push_str("\">");
            body.push_str(&escape_html(&group.title));
            if view.group_count {
                body.push_str(&format!(
                    "<span class=\"fg-tab-count\">{}</span>",
                    group.items.len()
                ));
            }
            body.push_str("</button>");
        }
        body.push_str("</nav>\n");
    }

    if total_items == 0 {
        body.push_str("<div class=\"fg-panel-empty\">");
        body.push_str(&escape_html(&tr(locale, "暂无可显示的导航链接")));
        body.push_str("</div>\n");
    } else {
        for group in &view.groups {
            if group.items.is_empty() {
                continue;
            }
            body.push_str("<section class=\"fg-panel-group\" data-group-id=\"");
            body.push_str(&escape_attr(&group.id));
            body.push_str("\">\n");
            if !group.title.trim().is_empty() {
                body.push_str("<h2 class=\"fg-group-heading\">");
                body.push_str(&escape_html(&group.title));
                body.push_str("</h2>\n");
            }
            body.push_str("<div class=\"fg-panel-grid\">\n");
            for item in &group.items {
                let active_href = select_item_url(item, view.lan_mode);
                let safe_wan = sanitize_panel_link_url(&item.wan_url).unwrap_or_default();
                let safe_lan = item
                    .lan_url
                    .as_deref()
                    .and_then(sanitize_panel_link_url)
                    .unwrap_or_default();
                let search_haystack =
                    format!("{} {} {}", item.title, item.description, group.title)
                        .to_lowercase();

                body.push_str("<a class=\"fg-panel-item\" href=\"");
                body.push_str(&escape_attr(&active_href));
                body.push_str("\" data-item-id=\"");
                body.push_str(&escape_attr(&item.id));
                body.push_str("\" data-search=\"");
                body.push_str(&escape_attr(&search_haystack));
                body.push('"');
                if !safe_wan.is_empty() {
                    body.push_str(" data-wan-url=\"");
                    body.push_str(&escape_attr(&safe_wan));
                    body.push('"');
                }
                if !safe_lan.is_empty() {
                    body.push_str(" data-lan-url=\"");
                    body.push_str(&escape_attr(&safe_lan));
                    body.push('"');
                }
                if item.open_in_new_tab {
                    body.push_str(" target=\"_blank\" rel=\"noopener noreferrer\"");
                }
                body.push('>');

                body.push_str(&render_icon_html(&item.icon, &item.title));
                body.push_str("<span class=\"fg-item-body\"><span class=\"fg-item-title\">");
                body.push_str(&escape_html(&item.title));
                body.push_str("</span>");
                if !item.description.trim().is_empty() {
                    body.push_str("<span class=\"fg-item-desc\">");
                    body.push_str(&escape_html(&item.description));
                    body.push_str("</span>");
                }
                body.push_str("</span>");

                if view.alt_badge && !item.alt_urls.is_empty() {
                    body.push_str(&format!(
                        "<span class=\"fg-alt-badge\">+{}</span>",
                        item.alt_urls.len()
                    ));
                }
                body.push_str("</a>\n");
            }
            body.push_str("</div>\n</section>\n");
        }

        body.push_str("<div class=\"fg-panel-empty fg-is-hidden\" id=\"fg-panel-no-match\">");
        body.push_str(&escape_html(&tr(locale, "未找到匹配的链接")));
        body.push_str("</div>\n");
    }

    if view.hidden_links_count > 0 {
        body.push_str("<div class=\"fg-panel-hidden-hint\">");
        body.push_str(&escape_html(&tr(locale, "登录后可查看更多链接")));
        body.push_str(&format!(" ({})", view.hidden_links_count));
        body.push_str("</div>\n");
    }

    body.push_str("</main>\n");

    if !view.hide_footer
        && let Some(foot) = &view.footer_text
        && !foot.trim().is_empty()
    {
        body.push_str("<footer class=\"fg-panel-footer\">");
        body.push_str(&escape_html(foot.trim()));
        body.push_str("</footer>\n");
    }
    body.push_str("</div>");

    let mut style_sheets = vec![SafeCss(PANEL_BASE_CSS.to_owned())];
    if !palette_css.is_empty() {
        style_sheets.push(SafeCss(palette_css));
    }
    if !lcss.css.as_str().is_empty() {
        style_sheets.push(lcss.css);
    }

    let (scripts, csp) = if let Some(nonce_val) = nonce {
        let esc_nonce = escape_attr(nonce_val);
        let init_net = serialize_script_json(&(if view.lan_mode { "lan" } else { "wan" }))?;
        let script = format!(
            "<script nonce=\"{esc_nonce}\">\n\
(function(){{\n\
  var activeGroup = 'all';\n\
  var netMode = {init_net};\n\
  var searchInput = document.getElementById('fg-panel-search');\n\
  var engineSel = document.getElementById('fg-panel-engine');\n\
  var noMatch = document.getElementById('fg-panel-no-match');\n\
  var groups = Array.prototype.slice.call(document.querySelectorAll('.fg-panel-group'));\n\
  var tabs = Array.prototype.slice.call(document.querySelectorAll('[data-group-filter]'));\n\
  var netBtns = Array.prototype.slice.call(document.querySelectorAll('[data-net-select]'));\n\
  function applyFilters() {{\n\
    var q = (searchInput && (!engineSel || !engineSel.value)) ? searchInput.value.trim().toLowerCase() : '';\n\
    var visibleTotal = 0;\n\
    groups.forEach(function(sec) {{\n\
      var gid = sec.getAttribute('data-group-id') || '';\n\
      var groupMatch = (activeGroup === 'all' || activeGroup === gid);\n\
      var items = Array.prototype.slice.call(sec.querySelectorAll('.fg-panel-item'));\n\
      var groupVisible = 0;\n\
      items.forEach(function(a) {{\n\
        var hay = a.getAttribute('data-search') || '';\n\
        var show = groupMatch && (!q || hay.indexOf(q) !== -1);\n\
        a.classList.toggle('fg-is-hidden', !show);\n\
        if (show) {{ groupVisible++; visibleTotal++; }}\n\
      }});\n\
      sec.classList.toggle('fg-is-hidden', groupVisible === 0);\n\
    }});\n\
    if (noMatch) noMatch.classList.toggle('fg-is-hidden', visibleTotal > 0);\n\
  }}\n\
  if (searchInput) {{\n\
    searchInput.addEventListener('input', applyFilters);\n\
    searchInput.addEventListener('keydown', function(ev) {{\n\
      if (ev.key === 'Enter' && engineSel && engineSel.value) {{\n\
        var kw = encodeURIComponent(searchInput.value.trim());\n\
        if (kw) window.open(engineSel.value.replace('{{q}}', kw), '_blank', 'noopener,noreferrer');\n\
      }}\n\
    }});\n\
  }}\n\
  tabs.forEach(function(btn) {{\n\
    btn.addEventListener('click', function() {{\n\
      activeGroup = btn.getAttribute('data-group-filter') || 'all';\n\
      tabs.forEach(function(t) {{ t.classList.toggle('is-active', t === btn); }});\n\
      applyFilters();\n\
    }});\n\
  }});\n\
  netBtns.forEach(function(btn) {{\n\
    btn.addEventListener('click', function(ev) {{\n\
      ev.preventDefault();\n\
      netMode = btn.getAttribute('data-net-select') || 'wan';\n\
      netBtns.forEach(function(b) {{ b.classList.toggle('is-active', b === btn); }});\n\
      document.querySelectorAll('.fg-panel-item').forEach(function(a) {{\n\
        var lan = a.getAttribute('data-lan-url');\n\
        var wan = a.getAttribute('data-wan-url');\n\
        if (netMode === 'lan' && lan) a.setAttribute('href', lan);\n\
        else if (wan) a.setAttribute('href', wan);\n\
      }});\n\
    }});\n\
  }});\n\
}})();\n\
</script>"
        );
        (SafeHtml(script), panel_csp(nonce_val)?)
    } else {
        (SafeHtml(String::new()), PANEL_PREVIEW_CSP.to_owned())
    };

    let html_data_theme = match view.theme {
        PanelTheme::Auto => None,
        PanelTheme::Light => Some("light"),
        PanelTheme::Dark => Some("dark"),
    };

    let html = render_document(&DocumentShell {
        locale,
        title: tab_title,
        description: view.description.as_deref(),
        html_data_theme,
        body_class: "fg-panel-body",
        style_nonce: nonce,
        styles: &style_sheets,
        body: SafeHtml(body),
        scripts,
    });

    Ok(RenderedPanelPage {
        html,
        nonce: nonce.map(str::to_owned),
        csp,
    })
}

/// Renders the SSR visitor navigation panel and wraps it in an HTTP [`Response`]
/// with the strict `panel_csp` (or `PANEL_PREVIEW_CSP` in preview mode).
pub fn render_panel_response(view: &PanelView, head_only: bool) -> Result<Response> {
    let rendered = render_panel_page(view)?;
    let csp_header = match &rendered.nonce {
        Some(nonce) => panel_csp_header(nonce)?,
        None => HeaderValue::from_static(PANEL_PREVIEW_CSP),
    };
    Ok(crate::html(
        StatusCode::OK,
        rendered.html,
        head_only,
        Some(csp_header),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_css_clamps_out_of_range_integers() {
        let out = layout_css(&PanelLayout {
            style: PanelStyle::App,
            icon_size: Some(9999),
            columns: Some(99),
            mobile_columns: Some(0),
            gap: Some(500),
            max_width: Some(10),
            hide_app_name: true,
        });
        assert!(out.classes.contains(&"app"));
        assert!(out.classes.contains(&"lc"));
        assert!(out.classes.contains(&"lm"));
        assert!(out.classes.contains(&"an"));
        let css = out.css.as_str();
        assert!(css.contains("--fg-panel-icon: 128px;"));
        assert!(css.contains("repeat(12, minmax(0, 1fr))"));
        assert!(css.contains("repeat(1, minmax(0, 1fr))"));
        assert!(css.contains("--fg-panel-gap: 48px;"));
        assert!(css.contains("--fg-panel-max-w: 480px;"));
    }

    #[test]
    fn svg_sanitizer_strips_script_and_event_handlers() {
        let evil_svg = r#"<svg viewBox="0 0 24 24" onload="alert(1)"><script>alert(1)</script><foreignObject><iframe></iframe></foreignObject><circle cx="12" cy="12" r="10"/></svg>"#;
        let clean = sanitize_inline_svg(evil_svg).unwrap();
        assert!(!clean.as_str().contains("script"));
        assert!(!clean.as_str().contains("onload"));
        assert!(!clean.as_str().contains("foreignObject"));
        assert!(clean.as_str().contains("<circle"));
    }
}
