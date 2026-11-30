//! Shared document styles and built-in site login skins.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Canonical IDs of the 9 built-in site login skins.
pub const LOGIN_SKIN_IDS: [&str; 9] = [
    "classic",
    "minimal",
    "glass",
    "split",
    "terminal",
    "aurora",
    "card",
    "noir",
    "editorial",
];

/// Built-in site login skin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoginSkin {
    #[default]
    Classic,
    Minimal,
    Glass,
    Split,
    Terminal,
    Aurora,
    Card,
    Noir,
    Editorial,
}

/// Metadata for a built-in login skin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginSkinInfo {
    pub id: &'static str,
    pub skin: LoginSkin,
    pub name_zh: &'static str,
    pub name_en: &'static str,
}

impl LoginSkin {
    /// All 9 built-in login skins in canonical order.
    pub const ALL: [Self; 9] = [
        Self::Classic,
        Self::Minimal,
        Self::Glass,
        Self::Split,
        Self::Terminal,
        Self::Aurora,
        Self::Card,
        Self::Noir,
        Self::Editorial,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Minimal => "minimal",
            Self::Glass => "glass",
            Self::Split => "split",
            Self::Terminal => "terminal",
            Self::Aurora => "aurora",
            Self::Card => "card",
            Self::Noir => "noir",
            Self::Editorial => "editorial",
        }
    }

    pub const fn info(self) -> LoginSkinInfo {
        let (name_zh, name_en) = match self {
            Self::Classic => ("经典", "Classic"),
            Self::Minimal => ("极简", "Minimal"),
            Self::Glass => ("毛玻璃", "Glass"),
            Self::Split => ("左右分栏", "Split"),
            Self::Terminal => ("终端", "Terminal"),
            Self::Aurora => ("极光", "Aurora"),
            Self::Card => ("悬浮卡片", "Card"),
            Self::Noir => ("暗夜黑金", "Noir"),
            Self::Editorial => ("书刊质感", "Editorial"),
        };
        LoginSkinInfo {
            id: self.as_str(),
            skin: self,
            name_zh,
            name_en,
        }
    }

    pub fn list() -> Vec<LoginSkinInfo> {
        Self::ALL.into_iter().map(Self::info).collect()
    }

    /// Looks up a built-in login skin by canonical ID or upstream alias.
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "classic" | "default" => Some(Self::Classic),
            "minimal" => Some(Self::Minimal),
            "glass" | "lockscreen" => Some(Self::Glass),
            "split" => Some(Self::Split),
            "terminal" | "pixel" => Some(Self::Terminal),
            "aurora" => Some(Self::Aurora),
            "card" | "blueprint" => Some(Self::Card),
            "noir" | "brutal" | "brutalist" => Some(Self::Noir),
            "editorial" | "letter" | "paper" => Some(Self::Editorial),
            _ => None,
        }
    }

    /// Resolves a login skin identifier, falling back to [`LoginSkin::Classic`].
    pub fn resolve(id: &str) -> Self {
        Self::from_id(id).unwrap_or_default()
    }

    /// Appends the shared login stylesheet and this skin's static overrides.
    pub fn append_styles(self, css: &mut String) {
        css.push_str(LOGIN_BASE_CSS);
        css.push('\n');
        css.push_str(login_skin_css(self));
    }
}

impl FromStr for LoginSkin {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().is_empty() {
            return Ok(Self::Classic);
        }
        Self::from_id(s).ok_or_else(|| anyhow::anyhow!("unknown login skin: {s}"))
    }
}

/// Base stylesheet with theme colors, font stacks, and document reset.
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

const LOGIN_BASE_CSS: &str = r#"
.fg-login-shell { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem; position: relative; overflow: hidden; }
.fg-login-bg { position: fixed; inset: 0; background-size: cover; background-position: center; z-index: 0; pointer-events: none; }
.fg-login-overlay { position: fixed; inset: 0; z-index: 0; pointer-events: none; }
.fg-login-frame { width: 100%; max-width: 26.5rem; position: relative; z-index: 1; }
.fg-login-showcase { display: none; }
.fg-login-card { background: var(--fg-surface); border: 1px solid var(--fg-border); border-radius: 1rem; padding: 2rem; box-shadow: 0 18px 40px -18px rgba(15, 23, 42, 0.16); }
.fg-login-header { margin-bottom: 1.5rem; text-align: center; }
.fg-login-logo { display: block; max-height: 3rem; max-width: 11rem; margin: 0 auto 0.875rem; object-fit: contain; }
.fg-login-title { margin: 0 0 0.375rem; font-size: 1.45rem; font-weight: 700; line-height: 1.25; }
.fg-login-subtitle { margin: 0; font-size: 0.9rem; color: var(--fg-muted); line-height: 1.5; }
.fg-login-alert { margin-bottom: 1rem; padding: 0.75rem 0.9rem; border-radius: 0.5rem; border: 1px solid rgba(239, 68, 68, 0.4); background: rgba(239, 68, 68, 0.09); color: var(--fg-danger); font-size: 0.875rem; }
.fg-field { margin-bottom: 1rem; }
.fg-label { display: block; margin-bottom: 0.375rem; font-size: 0.85rem; font-weight: 600; }
.fg-input { width: 100%; padding: 0.65rem 0.85rem; border-radius: 0.5rem; border: 1px solid var(--fg-border); background: var(--fg-bg); color: var(--fg-text); font-size: 0.95rem; outline: none; transition: border-color 0.15s ease, box-shadow 0.15s ease; }
.fg-input:focus { border-color: var(--fg-accent); box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.18); }
.fg-input-totp { font-family: var(--fg-font-mono); font-size: 1.35rem; letter-spacing: 0.35em; text-align: center; }
.fg-check-row { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 1.15rem; font-size: 0.85rem; color: var(--fg-muted); }
.fg-btn { width: 100%; display: inline-flex; align-items: center; justify-content: center; gap: 0.5rem; padding: 0.7rem 1rem; border-radius: 0.55rem; font-size: 0.925rem; font-weight: 600; cursor: pointer; text-decoration: none; border: 1px solid var(--fg-border); background: var(--fg-surface); color: var(--fg-text); transition: opacity 0.15s ease, transform 0.12s ease; }
.fg-btn:hover { opacity: 0.93; }
.fg-btn-primary { background: var(--fg-accent); color: var(--fg-accent-ink); border-color: transparent; }
.fg-btn-secondary { margin-top: 0.65rem; }
.fg-divider { display: flex; align-items: center; gap: 0.75rem; margin: 1.25rem 0; color: var(--fg-muted); font-size: 0.78rem; }
.fg-divider::before, .fg-divider::after { content: ""; flex: 1; height: 1px; background: var(--fg-border); }
.fg-oidc-list { display: flex; flex-direction: column; gap: 0.55rem; }
.fg-login-foot { margin-top: 1.25rem; text-align: center; font-size: 0.78rem; color: var(--fg-muted); font-family: var(--fg-font-mono); }
.fg-passkey-status { margin-top: 0.5rem; font-size: 0.8rem; color: var(--fg-muted); text-align: center; min-height: 1.1rem; }
"#;

fn login_skin_css(skin: LoginSkin) -> &'static str {
    match skin {
        LoginSkin::Classic => {
            r#"
body.skin-classic { background: radial-gradient(circle at 50% -10%, rgba(16, 185, 129, 0.1), transparent 55%), var(--fg-bg); }
"#
        }
        LoginSkin::Minimal => {
            r#"
body.skin-minimal .fg-login-card { background: transparent; border: none; box-shadow: none; padding: 0.5rem 0; }
body.skin-minimal .fg-login-header { text-align: left; }
body.skin-minimal .fg-login-logo { margin-left: 0; }
body.skin-minimal .fg-input { border-radius: 0.375rem; background: var(--fg-surface); }
"#
        }
        LoginSkin::Glass => {
            r#"
body.skin-glass { background: linear-gradient(135deg, rgba(16, 185, 129, 0.18), rgba(56, 189, 248, 0.16), rgba(139, 92, 246, 0.16)), var(--fg-bg); }
body.skin-glass .fg-login-card { background: rgba(255, 255, 255, 0.72); backdrop-filter: blur(22px); -webkit-backdrop-filter: blur(22px); border-color: rgba(255, 255, 255, 0.45); border-radius: 1.35rem; }
@media (prefers-color-scheme: dark) {
  body.skin-glass .fg-login-card { background: rgba(15, 23, 42, 0.66); border-color: rgba(148, 163, 184, 0.22); }
}
"#
        }
        LoginSkin::Split => {
            r#"
@media (min-width: 820px) {
  body.skin-split .fg-login-frame { max-width: 54rem; display: grid; grid-template-columns: 1.05fr 1fr; border-radius: 1.25rem; overflow: hidden; border: 1px solid var(--fg-border); box-shadow: 0 24px 48px -20px rgba(15, 23, 42, 0.2); background: var(--fg-surface); }
  body.skin-split .fg-login-showcase { display: flex; flex-direction: column; justify-content: space-between; padding: 2.5rem; background: linear-gradient(155deg, rgba(16, 185, 129, 0.18), rgba(15, 23, 42, 0.05)); border-right: 1px solid var(--fg-border); }
  body.skin-split .fg-login-card { border: none; border-radius: 0; box-shadow: none; padding: 2.5rem; }
}
"#
        }
        LoginSkin::Terminal => {
            r#"
body.skin-terminal { --fg-bg: #060a10; --fg-surface: #0c131d; --fg-text: #d1fae5; --fg-muted: #6ee7b7; --fg-border: #1e3a2f; --fg-accent: #10b981; --fg-accent-ink: #04130d; font-family: var(--fg-font-mono); }
body.skin-terminal .fg-login-card { border-radius: 0.5rem; border: 1px solid var(--fg-border); }
body.skin-terminal .fg-input, body.skin-terminal .fg-btn { font-family: var(--fg-font-mono); border-radius: 0.3rem; }
"#
        }
        LoginSkin::Aurora => {
            r#"
body.skin-aurora { background: radial-gradient(ellipse at 15% 15%, rgba(16, 185, 129, 0.25), transparent 50%), radial-gradient(ellipse at 85% 25%, rgba(14, 165, 233, 0.22), transparent 50%), radial-gradient(ellipse at 50% 90%, rgba(168, 85, 247, 0.2), transparent 55%), var(--fg-bg); }
body.skin-aurora .fg-login-card { border-radius: 1.35rem; box-shadow: 0 22px 45px -16px rgba(14, 165, 233, 0.18); }
"#
        }
        LoginSkin::Card => {
            r#"
body.skin-card .fg-login-card { border-top: 4px solid var(--fg-accent); border-radius: 0.875rem; padding: 2.25rem; box-shadow: 0 25px 50px -18px rgba(15, 23, 42, 0.22); }
body.skin-card .fg-btn { border-radius: 999px; }
"#
        }
        LoginSkin::Noir => {
            r#"
body.skin-noir { --fg-bg: #09090b; --fg-surface: #121215; --fg-text: #fafafa; --fg-muted: #a1a1aa; --fg-border: #27272a; --fg-accent: #f4f4f5; --fg-accent-ink: #09090b; }
body.skin-noir .fg-login-card { border-radius: 0.5rem; border: 1px solid var(--fg-border); box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65); }
"#
        }
        LoginSkin::Editorial => {
            r#"
body.skin-editorial { --fg-bg: #faf7f2; --fg-surface: #ffffff; --fg-text: #1c1917; --fg-muted: #57534e; --fg-border: #d6d3d1; --fg-accent: #292524; --fg-accent-ink: #faf7f2; }
@media (prefers-color-scheme: dark) {
  body.skin-editorial { --fg-bg: #171412; --fg-surface: #211d1a; --fg-text: #f5f5f4; --fg-muted: #a8a29e; --fg-border: #44403c; --fg-accent: #f5f5f4; --fg-accent-ink: #171412; }
}
body.skin-editorial .fg-login-title { font-family: var(--fg-font-serif); font-size: 1.75rem; }
body.skin-editorial .fg-login-card { border-radius: 0.375rem; border-top: 3px double var(--fg-border); }
"#
        }
    }
}
