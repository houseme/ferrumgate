//! 9 built-in site login skins and sanitized `LookConfig` / `build_look` CSS
//! assembler.

use serde::{Deserialize, Serialize};

use crate::{
    error::custom::{MAX_CUSTOM_CSS_BYTES, clean_css_internal},
    layout::SafeCss,
};

pub use crate::login_style::{LOGIN_SKIN_IDS, LoginSkin, LoginSkinInfo};

/// Maximum blur radius (in pixels) for login page background images.
pub const MAX_BG_BLUR: u8 = 20;

/// Maximum dim overlay opacity percentage (`0..=90`) for login backgrounds.
pub const MAX_BG_OVERLAY: u8 = 90;

/// Maximum logo data-URL or path length (256 KiB).
pub const MAX_LOGO_BYTES: usize = 256 * 1024;

/// Maximum custom login title length (in characters).
pub const MAX_LOGIN_TITLE_CHARS: usize = 60;

/// Maximum custom login subtitle length (in characters).
pub const MAX_LOGIN_SUBTITLE_CHARS: usize = 160;

/// Caller-supplied branding and visual customization for site login pages.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LookConfig {
    pub skin: String,
    pub accent_color: Option<String>,
    pub background_image: Option<String>,
    pub background_blur: u8,
    pub background_overlay: u8,
    pub title: Option<String>,
    pub subtitle: Option<String>,
    pub logo_url: Option<String>,
    pub hide_brand: bool,
    pub custom_css: String,
}

/// Sanitized, ready-to-render visual descriptor produced by [`build_look`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltLook {
    pub skin: LoginSkin,
    pub body_class: String,
    pub accent_color: Option<String>,
    pub background_image: Option<String>,
    pub background_blur: u8,
    pub background_overlay: u8,
    pub title: Option<String>,
    pub subtitle: Option<String>,
    pub logo_url: Option<String>,
    pub hide_brand: bool,
    pub style: SafeCss,
}

/// Validates a CSS accent color (`#RGB`, `#RRGGBB`, or `rgb(r, g, b)`),
/// returning a canonical `#rrggbb` hex string and rejecting any CSS injection.
pub fn validate_accent_color(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(hex_part) = trimmed.strip_prefix('#') {
        if hex_part.len() == 3 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            let mut expanded = String::with_capacity(7);
            expanded.push('#');
            for ch in hex_part.chars() {
                let lower = ch.to_ascii_lowercase();
                expanded.push(lower);
                expanded.push(lower);
            }
            return Some(expanded);
        }
        if hex_part.len() == 6 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(format!("#{}", hex_part.to_ascii_lowercase()));
        }
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("rgb(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() == 3 {
            let r: u8 = parts[0].trim().parse().ok()?;
            let g: u8 = parts[1].trim().parse().ok()?;
            let b: u8 = parts[2].trim().parse().ok()?;
            return Some(format!("#{r:02x}{g:02x}{b:02x}"));
        }
    }
    None
}

/// Validates a logo or background asset reference: allows only safe site-relative
/// paths (`/assets/...`, rejecting `//`, `\`, `..`, quotes, parens, semicolons,
/// whitespace, and control chars) or safe inline `data:image/...` URLs.
pub fn validate_local_or_data_image_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LOGO_BYTES {
        return None;
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '"' | '\'' | '(' | ')' | ';' | '<' | '>' | '\\' | '{' | '}')
    }) {
        return None;
    }

    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.contains("..") {
            return None;
        }
        return Some(trimmed.to_owned());
    }

    let lower = trimmed.to_ascii_lowercase();
    let allowed_data = [
        "data:image/png;base64,",
        "data:image/jpeg;base64,",
        "data:image/jpg;base64,",
        "data:image/webp;base64,",
        "data:image/gif;base64,",
        "data:image/avif;base64,",
        "data:image/svg+xml;base64,",
    ];
    if let Some(prefix) = allowed_data.iter().find(|&&p| lower.starts_with(p)) {
        let payload = &trimmed[prefix.len()..];
        if !payload.is_empty()
            && payload
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn sanitize_short_text(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Cleans custom CSS for login/panel styling: truncates to
/// [`MAX_CUSTOM_CSS_BYTES`], escapes `<` and `>`, and strips `@import`,
/// `expression(...)`, `behavior:`, `-moz-binding`, and external `url(...)`.
pub fn safe_style_text(css: &str) -> SafeCss {
    let capped = if css.len() > MAX_CUSTOM_CSS_BYTES {
        let mut end = MAX_CUSTOM_CSS_BYTES;
        while end > 0 && !css.is_char_boundary(end) {
            end -= 1;
        }
        &css[..end]
    } else {
        css
    };
    let mut removed = Vec::new();
    SafeCss(clean_css_internal(capped, &mut removed))
}

/// Validates and compiles a [`LookConfig`] into a [`BuiltLook`] in deterministic
/// stylesheet cascade order.
pub fn build_look(cfg: &LookConfig) -> BuiltLook {
    let skin = LoginSkin::resolve(&cfg.skin);
    let accent_color = cfg
        .accent_color
        .as_deref()
        .and_then(validate_accent_color);
    let background_image = cfg
        .background_image
        .as_deref()
        .and_then(validate_local_or_data_image_url);
    let background_blur = cfg.background_blur.min(MAX_BG_BLUR);
    let background_overlay = if background_image.is_some() && cfg.background_overlay == 0 {
        0
    } else {
        cfg.background_overlay.min(MAX_BG_OVERLAY)
    };
    let logo_url = cfg
        .logo_url
        .as_deref()
        .and_then(validate_local_or_data_image_url);
    let title = cfg
        .title
        .as_deref()
        .and_then(|t| sanitize_short_text(t, MAX_LOGIN_TITLE_CHARS));
    let subtitle = cfg
        .subtitle
        .as_deref()
        .and_then(|s| sanitize_short_text(s, MAX_LOGIN_SUBTITLE_CHARS));

    let mut body_class = format!("fg-login-body skin-{}", skin.as_str());
    if background_image.is_some() {
        body_class.push_str(" has-bg");
    }

    let mut css = String::with_capacity(4096);
    skin.append_styles(&mut css);

    if let Some(accent) = &accent_color {
        css.push_str("\n:root, body.fg-login-body { --fg-accent: ");
        css.push_str(accent);
        css.push_str("; --fg-accent-ink: #ffffff; }\n");
    }

    if logo_url.is_some() {
        css.push_str("\n.fg-login-logo { display: block; }\n");
    }

    if let Some(bg_url) = &background_image {
        let opacity = f32::from(background_overlay) / 100.0;
        css.push_str("\n.fg-login-bg { background-image: url(\"");
        css.push_str(bg_url);
        css.push_str("\");");
        if background_blur > 0 {
            css.push_str(&format!(
                " filter: blur({background_blur}px); transform: scale(1.04);"
            ));
        }
        css.push_str(" }\n");
        css.push_str(&format!(
            ".fg-login-overlay {{ background: rgba(9, 13, 22, {opacity:.2}); }}\n"
        ));
    }

    if cfg.hide_brand {
        css.push_str("\n.fg-login-brand { display: none !important; }\n");
    }

    if !cfg.custom_css.trim().is_empty() {
        let cleaned = safe_style_text(&cfg.custom_css);
        if !cleaned.as_str().trim().is_empty() {
            css.push_str("\n/* custom */\n");
            css.push_str(cleaned.as_str());
            css.push('\n');
        }
    }

    BuiltLook {
        skin,
        body_class,
        accent_color,
        background_image,
        background_blur,
        background_overlay,
        title,
        subtitle,
        logo_url,
        hide_brand: cfg.hide_brand,
        style: SafeCss(css),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_look_clamps_and_blocks_css_injection() {
        let cfg = LookConfig {
            skin: "glass".to_owned(),
            accent_color: Some("#0ea5e9; } body { display: none".to_owned()),
            background_image: Some("/assets/bg.webp".to_owned()),
            background_blur: 99,
            background_overlay: 250,
            title: Some("Portal".to_owned()),
            subtitle: Some("Welcome".to_owned()),
            logo_url: Some("javascript:alert(1)".to_owned()),
            hide_brand: true,
            custom_css: "</style><script>alert(1)</script>@import 'https://evil.com/x.css'; .fg-login-card { border-radius: 12px; }".to_owned(),
        };
        let built = build_look(&cfg);
        assert_eq!(built.skin, LoginSkin::Glass);
        assert!(built.accent_color.is_none());
        assert_eq!(built.background_blur, MAX_BG_BLUR);
        assert_eq!(built.background_overlay, MAX_BG_OVERLAY);
        assert!(built.logo_url.is_none());
        assert!(built.body_class.contains("skin-glass"));
        assert!(built.body_class.contains("has-bg"));
        let style = built.style.as_str();
        assert!(!style.contains("</style>"));
        assert!(!style.contains("<script>"));
        assert!(!style.contains("@import"));
        assert!(style.contains("/* custom */"));
        assert!(style.contains("border-radius: 12px"));
    }
}
