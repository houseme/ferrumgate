//! 10 built-in responsive error page styles with light/dark `prefers-color-scheme`,
//! zero inline scripts, zero external resources, and zero brand leakage.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{
    error::{ErrorIcon, ResolvedErrorCopy},
    i18n::{Locale, tr},
    layout::{DocumentShell, SafeCss, SafeHtml, escape_attr, escape_html, render_document},
};

/// Canonical IDs of the 10 built-in visitor error page styles.
pub const ERROR_STYLE_IDS: [&str; 10] = [
    "minimal",
    "modern",
    "terminal",
    "glass",
    "cyber",
    "newspaper",
    "blueprint",
    "aurora",
    "retro",
    "corporate",
];

/// Built-in visual theme for visitor error pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorStyle {
    #[default]
    Minimal,
    Modern,
    Terminal,
    Glass,
    Cyber,
    Newspaper,
    Blueprint,
    Aurora,
    Retro,
    Corporate,
}

/// Metadata describing one built-in error style for UI listing APIs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorStyleInfo {
    pub id: &'static str,
    pub style: ErrorStyle,
    pub name_zh: &'static str,
    pub name_en: &'static str,
}

impl ErrorStyle {
    /// All 10 built-in error page styles in canonical order.
    pub const ALL: [Self; 10] = [
        Self::Minimal,
        Self::Modern,
        Self::Terminal,
        Self::Glass,
        Self::Cyber,
        Self::Newspaper,
        Self::Blueprint,
        Self::Aurora,
        Self::Retro,
        Self::Corporate,
    ];

    /// Canonical kebab-case identifier of this style.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Modern => "modern",
            Self::Terminal => "terminal",
            Self::Glass => "glass",
            Self::Cyber => "cyber",
            Self::Newspaper => "newspaper",
            Self::Blueprint => "blueprint",
            Self::Aurora => "aurora",
            Self::Retro => "retro",
            Self::Corporate => "corporate",
        }
    }

    /// Returns localized metadata for this style.
    pub const fn info(self) -> ErrorStyleInfo {
        let (name_zh, name_en) = match self {
            Self::Minimal => ("极简", "Minimal"),
            Self::Modern => ("现代卡片", "Modern"),
            Self::Terminal => ("终端", "Terminal"),
            Self::Glass => ("毛玻璃", "Glass"),
            Self::Cyber => ("赛博霓虹", "Cyber"),
            Self::Newspaper => ("报刊社论", "Newspaper"),
            Self::Blueprint => ("工程蓝图", "Blueprint"),
            Self::Aurora => ("极光流彩", "Aurora"),
            Self::Retro => ("复古像素", "Retro"),
            Self::Corporate => ("企业状态", "Corporate"),
        };
        ErrorStyleInfo {
            id: self.as_str(),
            style: self,
            name_zh,
            name_en,
        }
    }

    /// Lists metadata for all 10 built-in styles.
    pub fn list() -> Vec<ErrorStyleInfo> {
        Self::ALL.into_iter().map(Self::info).collect()
    }

    /// Looks up a built-in style by ID or upstream alias. Returns `None` when
    /// unrecognized.
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "minimal" | "default" => Some(Self::Minimal),
            "modern" => Some(Self::Modern),
            "terminal" => Some(Self::Terminal),
            "glass" => Some(Self::Glass),
            "cyber" | "neon" => Some(Self::Cyber),
            "newspaper" | "paper" | "editorial" => Some(Self::Newspaper),
            "blueprint" => Some(Self::Blueprint),
            "aurora" | "space" | "starfield" => Some(Self::Aurora),
            "retro" | "pixel" | "brutalist" => Some(Self::Retro),
            "corporate" | "status" | "status-chain" => Some(Self::Corporate),
            _ => None,
        }
    }

    /// Resolves a style identifier, falling back to [`ErrorStyle::Minimal`] for
    /// empty or unknown names.
    pub fn resolve(id: &str) -> Self {
        Self::from_id(id).unwrap_or_default()
    }
}

impl FromStr for ErrorStyle {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().is_empty() {
            return Ok(Self::Minimal);
        }
        Self::from_id(s).ok_or_else(|| anyhow::anyhow!("unknown error page style: {s}"))
    }
}

fn icon_svg(icon: ErrorIcon) -> &'static str {
    match icon {
        ErrorIcon::Search => {
            r#"<svg class="err-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/><path d="M8.5 11h5"/></svg>"#
        }
        ErrorIcon::Lock => {
            r#"<svg class="err-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>"#
        }
        ErrorIcon::Unplug => {
            r#"<svg class="err-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m19 5-3 3"/><path d="m2 22 3-3"/><path d="M6.3 20.3a2.4 2.4 0 0 0 3.4 0L12 18l-6-6-2.3 2.3a2.4 2.4 0 0 0 0 3.4Z"/><path d="M7.5 13.5 10 11"/><path d="M10.5 16.5 13 14"/><path d="m12 6 6 6 2.3-2.3a2.4 2.4 0 0 0 0-3.4l-2.6-2.6a2.4 2.4 0 0 0-3.4 0Z"/></svg>"#
        }
        ErrorIcon::Alert => {
            r#"<svg class="err-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v5"/><circle cx="12" cy="16.5" r="0.6" fill="currentColor"/></svg>"#
        }
    }
}

const COMMON_ERROR_CSS: &str = r#"
.err-wrap { min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 2rem 1.25rem; position: relative; overflow: hidden; }
.err-card { width: 100%; max-width: 38rem; position: relative; z-index: 1; }
.err-badge-row { display: flex; align-items: center; gap: 0.75rem; margin-bottom: 1rem; flex-wrap: wrap; }
.err-icon { width: 2.75rem; height: 2.75rem; display: inline-flex; align-items: center; justify-content: center; border-radius: 0.75rem; flex-shrink: 0; }
.err-icon-svg { width: 1.5rem; height: 1.5rem; }
.err-code { font-family: var(--fg-font-mono); font-weight: 700; letter-spacing: 0.04em; }
.err-site { font-size: 0.8125rem; color: var(--fg-muted); font-weight: 500; }
.err-title { margin: 0 0 0.625rem; font-size: clamp(1.5rem, 3.2vw, 2.125rem); line-height: 1.2; font-weight: 700; }
.err-desc { margin: 0 0 1rem; font-size: 1rem; line-height: 1.65; color: var(--fg-muted); }
.err-hint { margin: 0 0 1.5rem; padding: 0.875rem 1rem; border-radius: 0.625rem; font-size: 0.9125rem; line-height: 1.55; border: 1px solid var(--fg-border); background: rgba(148, 163, 184, 0.08); }
.err-actions { display: flex; flex-wrap: wrap; gap: 0.75rem; margin-bottom: 1.5rem; }
.err-btn { display: inline-flex; align-items: center; justify-content: center; padding: 0.6rem 1.15rem; border-radius: 0.5rem; font-size: 0.875rem; font-weight: 600; text-decoration: none; transition: opacity 0.15s ease, transform 0.15s ease; border: 1px solid var(--fg-border); color: var(--fg-text); background: var(--fg-surface); }
.err-btn:hover { opacity: 0.9; transform: translateY(-1px); }
.err-btn-primary { background: var(--fg-accent); color: var(--fg-accent-ink); border-color: transparent; }
.err-meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr)); gap: 0.5rem 1rem; padding-top: 1rem; border-top: 1px solid var(--fg-border); font-size: 0.78rem; color: var(--fg-muted); font-family: var(--fg-font-mono); }
.err-meta-item { overflow-wrap: anywhere; }
.err-meta-label { opacity: 0.75; margin-right: 0.35rem; }
"#;

fn style_specific_css(style: ErrorStyle) -> &'static str {
    match style {
        ErrorStyle::Minimal => {
            r#"
body.err-style-minimal .err-card { max-width: 34rem; }
body.err-style-minimal .err-code { font-size: 0.875rem; padding: 0.2rem 0.6rem; border-radius: 999px; border: 1px solid var(--fg-border); }
body.err-style-minimal .err-icon { background: rgba(16, 185, 129, 0.1); color: var(--fg-accent); }
"#
        }
        ErrorStyle::Modern => {
            r#"
body.err-style-modern { background: radial-gradient(circle at 50% 0%, rgba(16, 185, 129, 0.12), transparent 55%), var(--fg-bg); }
body.err-style-modern .err-card { background: var(--fg-surface); border: 1px solid var(--fg-border); border-radius: 1.25rem; padding: 2.25rem; box-shadow: 0 20px 45px -20px rgba(15, 23, 42, 0.18); }
body.err-style-modern .err-icon { background: rgba(16, 185, 129, 0.14); color: var(--fg-accent); }
body.err-style-modern .err-code { font-size: 1.1rem; color: var(--fg-accent); }
"#
        }
        ErrorStyle::Terminal => {
            r#"
body.err-style-terminal { --fg-bg: #f4f6f8; --fg-surface: #ffffff; --fg-text: #0f172a; --fg-muted: #475569; --fg-border: #cbd5e1; --fg-accent: #059669; font-family: var(--fg-font-mono); }
@media (prefers-color-scheme: dark) {
  body.err-style-terminal { --fg-bg: #05080d; --fg-surface: #0b121c; --fg-text: #d1fae5; --fg-muted: #6ee7b7; --fg-border: #1e3a2f; --fg-accent: #10b981; --fg-accent-ink: #04130d; }
}
body.err-style-terminal .err-card { background: var(--fg-surface); border: 1px solid var(--fg-border); border-radius: 0.625rem; padding: 1.75rem; }
body.err-style-terminal .err-term-bar { display: flex; align-items: center; gap: 0.45rem; padding-bottom: 1rem; margin-bottom: 1.25rem; border-bottom: 1px dashed var(--fg-border); font-size: 0.8rem; color: var(--fg-muted); }
body.err-style-terminal .err-dot { width: 0.65rem; height: 0.65rem; border-radius: 999px; background: var(--fg-border); display: inline-block; }
body.err-style-terminal .err-cursor { display: inline-block; width: 0.55rem; height: 1.05rem; background: var(--fg-accent); vertical-align: text-bottom; animation: fg-blink 1.1s steps(2, start) infinite; }
@keyframes fg-blink { to { visibility: hidden; } }
"#
        }
        ErrorStyle::Glass => {
            r#"
body.err-style-glass .err-orb { position: absolute; border-radius: 999px; filter: blur(55px); opacity: 0.42; pointer-events: none; }
body.err-style-glass .err-orb-a { width: 18rem; height: 18rem; background: #38bdf8; top: -4rem; left: -3rem; }
body.err-style-glass .err-orb-b { width: 20rem; height: 20rem; background: #a855f7; bottom: -5rem; right: -3rem; }
body.err-style-glass .err-card { background: rgba(255, 255, 255, 0.68); backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px); border: 1px solid rgba(255, 255, 255, 0.5); border-radius: 1.5rem; padding: 2.25rem; box-shadow: 0 24px 48px -18px rgba(15, 23, 42, 0.18); }
@media (prefers-color-scheme: dark) {
  body.err-style-glass .err-card { background: rgba(15, 23, 42, 0.62); border-color: rgba(148, 163, 184, 0.22); }
}
"#
        }
        ErrorStyle::Cyber => {
            r#"
body.err-style-cyber { --fg-accent: #06b6d4; --fg-accent-ink: #021318; background-image: linear-gradient(rgba(6, 182, 212, 0.07) 1px, transparent 1px), linear-gradient(90deg, rgba(6, 182, 212, 0.07) 1px, transparent 1px); background-size: 28px 28px; }
@media (prefers-color-scheme: dark) {
  body.err-style-cyber { --fg-bg: #050510; --fg-surface: #0b0d1f; --fg-text: #ecfeff; --fg-muted: #67e8f9; --fg-border: #164e63; --fg-accent: #22d3ee; }
}
body.err-style-cyber .err-card { background: var(--fg-surface); border: 1px solid var(--fg-accent); padding: 2rem; clip-path: polygon(0 0, calc(100% - 18px) 0, 100% 18px, 100% 100%, 18px 100%, 0 calc(100% - 18px)); box-shadow: 0 0 28px rgba(6, 182, 212, 0.18); }
body.err-style-cyber .err-code { font-size: 2.25rem; color: #ec4899; text-shadow: 2px 0 rgba(6, 182, 212, 0.65); }
"#
        }
        ErrorStyle::Newspaper => {
            r#"
body.err-style-newspaper { --fg-bg: #faf7f2; --fg-surface: #faf7f2; --fg-text: #1c1917; --fg-muted: #57534e; --fg-border: #292524; --fg-accent: #1c1917; --fg-accent-ink: #faf7f2; font-family: var(--fg-font-serif); }
@media (prefers-color-scheme: dark) {
  body.err-style-newspaper { --fg-bg: #171412; --fg-surface: #171412; --fg-text: #f5f5f4; --fg-muted: #a8a29e; --fg-border: #78716c; --fg-accent: #f5f5f4; --fg-accent-ink: #171412; }
}
body.err-style-newspaper .err-card { max-width: 44rem; border-top: 4px double var(--fg-border); border-bottom: 4px double var(--fg-border); padding: 1.75rem 0; }
body.err-style-newspaper .err-masthead { text-transform: uppercase; letter-spacing: 0.14em; font-size: 0.75rem; padding-bottom: 0.75rem; margin-bottom: 1.25rem; border-bottom: 1px solid var(--fg-border); display: flex; justify-content: space-between; }
body.err-style-newspaper .err-title { font-family: var(--fg-font-serif); font-size: clamp(1.85rem, 4vw, 2.75rem); }
"#
        }
        ErrorStyle::Blueprint => {
            r#"
body.err-style-blueprint { --fg-bg: #eef5ff; --fg-surface: rgba(255, 255, 255, 0.88); --fg-text: #0f294a; --fg-muted: #3b5b85; --fg-border: #93c5fd; --fg-accent: #1d4ed8; --fg-accent-ink: #ffffff; background-image: linear-gradient(rgba(37, 99, 235, 0.12) 1px, transparent 1px), linear-gradient(90deg, rgba(37, 99, 235, 0.12) 1px, transparent 1px); background-size: 24px 24px; }
@media (prefers-color-scheme: dark) {
  body.err-style-blueprint { --fg-bg: #081a33; --fg-surface: rgba(11, 31, 61, 0.9); --fg-text: #dbeafe; --fg-muted: #93c5fd; --fg-border: #1e40af; --fg-accent: #3b82f6; }
}
body.err-style-blueprint .err-card { background: var(--fg-surface); border: 1.5px solid var(--fg-border); padding: 2rem; font-family: var(--fg-font-mono); }
body.err-style-blueprint .err-spec { font-size: 0.72rem; letter-spacing: 0.1em; text-transform: uppercase; color: var(--fg-muted); margin-bottom: 0.75rem; }
"#
        }
        ErrorStyle::Aurora => {
            r#"
body.err-style-aurora { background: radial-gradient(ellipse at 20% 20%, rgba(16, 185, 129, 0.24), transparent 50%), radial-gradient(ellipse at 80% 30%, rgba(56, 189, 248, 0.22), transparent 50%), radial-gradient(ellipse at 50% 85%, rgba(139, 92, 246, 0.2), transparent 55%), var(--fg-bg); }
body.err-style-aurora .err-card { background: var(--fg-surface); border: 1px solid var(--fg-border); border-radius: 1.35rem; padding: 2.25rem; box-shadow: 0 18px 40px -15px rgba(16, 185, 129, 0.16); }
body.err-style-aurora .err-code { background: linear-gradient(135deg, #10b981, #0ea5e9, #8b5cf6); -webkit-background-clip: text; background-clip: text; color: transparent; font-size: 2.5rem; }
"#
        }
        ErrorStyle::Retro => {
            r#"
body.err-style-retro { --fg-bg: #e2e8f0; --fg-surface: #f8fafc; --fg-text: #0f172a; --fg-muted: #334155; --fg-border: #0f172a; --fg-accent: #f59e0b; --fg-accent-ink: #0f172a; font-family: var(--fg-font-mono); }
@media (prefers-color-scheme: dark) {
  body.err-style-retro { --fg-bg: #18181b; --fg-surface: #27272a; --fg-text: #fafafa; --fg-muted: #d4d4d8; --fg-border: #fafafa; --fg-accent: #fbbf24; --fg-accent-ink: #18181b; }
}
body.err-style-retro .err-card { background: var(--fg-surface); border: 3px solid var(--fg-border); padding: 1.75rem; box-shadow: 6px 6px 0 var(--fg-border); border-radius: 0; }
body.err-style-retro .err-btn { border: 2px solid var(--fg-border); border-radius: 0; box-shadow: 3px 3px 0 var(--fg-border); }
"#
        }
        ErrorStyle::Corporate => {
            r#"
body.err-style-corporate .err-card { max-width: 42rem; background: var(--fg-surface); border: 1px solid var(--fg-border); border-top: 4px solid var(--fg-accent); border-radius: 0.75rem; padding: 2rem 2.25rem; }
body.err-style-corporate .err-pipeline { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.75rem; margin: 1.25rem 0 1.5rem; }
body.err-style-corporate .err-node { border: 1px solid var(--fg-border); border-radius: 0.5rem; padding: 0.75rem; text-align: center; font-size: 0.8125rem; }
body.err-style-corporate .err-node-state { display: block; font-weight: 700; margin-top: 0.25rem; font-size: 0.75rem; }
body.err-style-corporate .err-node-ok { color: #10b981; }
body.err-style-corporate .err-node-err { color: var(--fg-danger); }
"#
        }
    }
}

/// Renders a built-in visitor error page HTML document.
pub(crate) fn render_builtin_html(style: ErrorStyle, copy: &ResolvedErrorCopy) -> String {
    let locale = copy.locale;
    let code_str = copy.status.as_u16().to_string();
    let page_title = match &copy.site_title {
        Some(site) if !site.is_empty() => format!("{} {} — {}", code_str, copy.title, site),
        _ => format!("{} {}", code_str, copy.title),
    };

    let mut body = String::with_capacity(2048);
    body.push_str("<main class=\"err-wrap\" data-error-style=\"");
    body.push_str(style.as_str());
    body.push_str("\">\n");

    if style == ErrorStyle::Glass {
        body.push_str("<div class=\"err-orb err-orb-a\" aria-hidden=\"true\"></div>\n");
        body.push_str("<div class=\"err-orb err-orb-b\" aria-hidden=\"true\"></div>\n");
    }

    body.push_str("<section class=\"err-card\" role=\"alert\">\n");

    match style {
        ErrorStyle::Terminal => {
            body.push_str("<div class=\"err-term-bar\"><span class=\"err-dot\"></span><span class=\"err-dot\"></span><span class=\"err-dot\"></span><span>HTTP/");
            body.push_str(&code_str);
            body.push_str("</span></div>\n");
        }
        ErrorStyle::Newspaper => {
            body.push_str("<div class=\"err-masthead\"><span>HTTP ");
            body.push_str(&code_str);
            body.push_str("</span><span>");
            if let Some(ts) = &copy.timestamp {
                body.push_str(&escape_html(ts));
            }
            body.push_str("</span></div>\n");
        }
        ErrorStyle::Blueprint => {
            body.push_str("<div class=\"err-spec\">SPEC // HTTP-STATUS-");
            body.push_str(&code_str);
            body.push_str("</div>\n");
        }
        _ => {}
    }

    body.push_str("<div class=\"err-badge-row\">");
    body.push_str("<span class=\"err-icon\">");
    body.push_str(icon_svg(copy.icon));
    body.push_str("</span>");
    body.push_str("<span class=\"err-code\">");
    body.push_str(&code_str);
    body.push_str("</span>");
    if let Some(site) = &copy.site_title
        && !site.is_empty()
    {
        body.push_str("<span class=\"err-site\">");
        body.push_str(&escape_html(site));
        body.push_str("</span>");
    }
    body.push_str("</div>\n");

    body.push_str("<h1 class=\"err-title\">");
    body.push_str(&escape_html(&copy.title));
    if style == ErrorStyle::Terminal {
        body.push_str(" <span class=\"err-cursor\" aria-hidden=\"true\"></span>");
    }
    body.push_str("</h1>\n");

    body.push_str("<p class=\"err-desc\">");
    body.push_str(&escape_html(&copy.message));
    body.push_str("</p>\n");

    if style == ErrorStyle::Corporate {
        let is_upstream = matches!(copy.status.as_u16(), 502..=504);
        let lbl_browser = escape_html(&tr(locale, "浏览器"));
        let lbl_gateway = escape_html(&tr(locale, "网关"));
        let lbl_origin = escape_html(&tr(locale, "源站"));
        let lbl_ok = escape_html(&tr(locale, "正常"));
        let lbl_err = escape_html(&tr(locale, "异常"));
        let (gw_cls, gw_txt, or_cls, or_txt) = if is_upstream {
            ("err-node-ok", &lbl_ok, "err-node-err", &lbl_err)
        } else {
            ("err-node-err", &lbl_err, "err-node-ok", &lbl_ok)
        };
        body.push_str("<div class=\"err-pipeline\">");
        body.push_str(&format!(
            "<div class=\"err-node\">{lbl_browser}<span class=\"err-node-state err-node-ok\">{lbl_ok}</span></div>"
        ));
        body.push_str(&format!(
            "<div class=\"err-node\">{lbl_gateway}<span class=\"err-node-state {gw_cls}\">{gw_txt}</span></div>"
        ));
        body.push_str(&format!(
            "<div class=\"err-node\">{lbl_origin}<span class=\"err-node-state {or_cls}\">{or_txt}</span></div>"
        ));
        body.push_str("</div>\n");
    }

    if !copy.hint.is_empty() {
        body.push_str("<div class=\"err-hint\"><strong>");
        body.push_str(&escape_html(&tr(locale, "我该怎么办？")));
        body.push_str("</strong> ");
        body.push_str(&escape_html(&copy.hint));
        body.push_str("</div>\n");
    }

    if copy.show_reload_button || copy.show_home_button || copy.action.is_some() {
        body.push_str("<div class=\"err-actions\">");
        if let Some((href, label)) = &copy.action {
            body.push_str("<a class=\"err-btn err-btn-primary\" href=\"");
            body.push_str(&escape_attr(href));
            body.push_str("\">");
            body.push_str(&escape_html(label));
            body.push_str("</a>");
        }
        if copy.show_reload_button {
            let primary = if copy.action.is_none() {
                " err-btn-primary"
            } else {
                ""
            };
            body.push_str("<a class=\"err-btn");
            body.push_str(primary);
            body.push_str("\" href=\"\">");
            body.push_str(&escape_html(&tr(locale, "重新加载")));
            body.push_str("</a>");
        }
        if copy.show_home_button {
            body.push_str("<a class=\"err-btn\" href=\"/\">");
            body.push_str(&escape_html(&tr(locale, "返回首页")));
            body.push_str("</a>");
        }
        body.push_str("</div>\n");
    }

    body.push_str("<footer class=\"err-meta\">");
    body.push_str("<div class=\"err-meta-item\"><span class=\"err-meta-label\">");
    body.push_str(&escape_html(&tr(locale, "状态码")));
    body.push_str(":</span>");
    body.push_str(&code_str);
    body.push_str("</div>");

    if let Some(host) = &copy.host
        && !host.is_empty()
    {
        body.push_str("<div class=\"err-meta-item\"><span class=\"err-meta-label\">");
        body.push_str(&escape_html(&tr(locale, "主机")));
        body.push_str(":</span>");
        body.push_str(&escape_html(host));
        body.push_str("</div>");
    }

    if let Some(path) = &copy.path
        && !path.is_empty()
    {
        body.push_str("<div class=\"err-meta-item\"><span class=\"err-meta-label\">");
        body.push_str(&escape_html(&tr(locale, "路径")));
        body.push_str(":</span>");
        body.push_str(&escape_html(path));
        body.push_str("</div>");
    }

    if let Some(req_id) = &copy.request_id
        && !req_id.is_empty()
    {
        body.push_str("<div class=\"err-meta-item\"><span class=\"err-meta-label\">");
        body.push_str(&escape_html(&tr(locale, "请求编号")));
        body.push_str(":</span>");
        body.push_str(&escape_html(req_id));
        body.push_str("</div>");
    }

    if let Some(ts) = &copy.timestamp
        && !ts.is_empty()
    {
        body.push_str("<div class=\"err-meta-item\"><span class=\"err-meta-label\">");
        body.push_str(&escape_html(&tr(locale, "时间")));
        body.push_str(":</span><time>");
        body.push_str(&escape_html(ts));
        body.push_str("</time></div>");
    }
    body.push_str("</footer>\n</section>\n</main>");

    let styles = [
        SafeCss(COMMON_ERROR_CSS.to_owned()),
        SafeCss(style_specific_css(style).to_owned()),
    ];
    let body_class = format!("err-style-{}", style.as_str());
    render_document(&DocumentShell {
        locale,
        title: &page_title,
        description: None,
        html_data_theme: None,
        body_class: &body_class,
        style_nonce: None,
        styles: &styles,
        body: SafeHtml(body),
        scripts: SafeHtml(String::new()),
    })
}
