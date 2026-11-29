//! Navigation panel data model and limits (WP-29 §3.2 & §3.4).
//!
//! Field names follow the upstream camelCase JSON schema so panels serialize
//! cleanly inside `webservice.json` and over the management API.

use std::str::FromStr;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Size, count, and layout ceilings for navigation panels (WP-29 §3.4).
pub mod limits {
    /// Maximum panels stored in the panel library (`maxPanels`).
    pub const MAX_PANELS: usize = 50;
    /// Maximum links per panel (`maxPanelLinks`).
    pub const MAX_LINKS_PER_PANEL: usize = 500;
    /// Maximum explicit groups per panel.
    pub const MAX_GROUPS_PER_PANEL: usize = 100;
    /// Maximum character length for panel/link names.
    pub const MAX_NAME_CHARS: usize = 64;
    /// Maximum character length for group names and auth group entries.
    pub const MAX_GROUP_CHARS: usize = 64;
    /// Maximum character length for panel title and browser tab title.
    pub const MAX_TITLE_CHARS: usize = 100;
    /// Maximum character length for subtitle, description, footer, and remarks.
    pub const MAX_TEXT_CHARS: usize = 200;
    /// Maximum byte length for any URL field.
    pub const MAX_URL_BYTES: usize = 2048;
    /// Maximum decoded/raw byte size for a single inline icon (96 KiB).
    pub const MAX_INLINE_ICON_BYTES: usize = 96 * 1024;
    /// Maximum combined inline icon bytes per panel (3 MiB).
    pub const MAX_TOTAL_INLINE_ICON_BYTES: usize = 3 * 1024 * 1024;
    /// Maximum Unicode scalar values for a text icon.
    pub const MAX_TEXT_ICON_CHARS: usize = 8;
    /// Maximum UTF-8 bytes for a text icon.
    pub const MAX_TEXT_ICON_BYTES: usize = 32;
    /// Maximum alternate addresses per link.
    pub const MAX_ALTS_PER_LINK: usize = 8;
    /// Maximum character length for an alternate address label.
    pub const MAX_ALT_NAME_CHARS: usize = 20;
    /// Maximum search engines per panel.
    pub const MAX_ENGINES: usize = 12;
    /// Maximum character length for a search engine label.
    pub const MAX_ENGINE_NAME_CHARS: usize = 20;
    /// Maximum decoded byte size for a panel background image (1 MiB).
    pub const MAX_BACKGROUND_BYTES: usize = 1024 * 1024;
    /// Maximum background dimming percentage (0..=90).
    pub const MAX_BG_DIM: u8 = 90;
    /// Maximum background blur radius in pixels (0..=20).
    pub const MAX_BG_BLUR: u8 = 20;
    /// Minimum / maximum / default desktop grid columns.
    pub const MIN_COLUMNS: u8 = 1;
    pub const MAX_COLUMNS: u8 = 12;
    pub const DEFAULT_COLUMNS: u8 = 4;
    /// Minimum / maximum / default mobile grid columns.
    pub const MIN_MOBILE_COLUMNS: u8 = 1;
    pub const MAX_MOBILE_COLUMNS: u8 = 8;
    pub const DEFAULT_MOBILE_COLUMNS: u8 = 2;
    /// Icon pixel size bounds and default.
    pub const MIN_ICON_SIZE: u8 = 16;
    pub const MAX_ICON_SIZE: u8 = 128;
    pub const DEFAULT_ICON_SIZE: u8 = 48;
    /// Grid gap pixel bounds and default.
    pub const MAX_GAP: u8 = 64;
    pub const DEFAULT_GAP: u8 = 16;
    /// Page max-width pixel bounds and default.
    pub const MIN_MAX_WIDTH: u16 = 320;
    pub const MAX_MAX_WIDTH: u16 = 3840;
    pub const DEFAULT_MAX_WIDTH: u16 = 1200;
    /// Maximum custom CSS payload size (64 KiB).
    pub const MAX_CUSTOM_CSS_BYTES: usize = 64 * 1024;
    /// Maximum extra LAN CIDR entries per panel.
    pub const MAX_LAN_CIDRS: usize = 64;
    /// Maximum auth group entries per panel or link.
    pub const MAX_AUTH_GROUPS: usize = 64;
    /// Maximum key length for collection identifiers.
    pub const MAX_KEY_LEN: usize = 64;
    /// Maximum keys accepted by batch endpoints.
    pub const MAX_BATCH_KEYS: usize = 500;
    /// Maximum upload size for Sun-Panel / bookmark imports (16 MiB).
    pub const MAX_SUNPANEL_UPLOAD_BYTES: usize = 16 * 1024 * 1024;
    /// Maximum extracted JSON config size from a Sun-Panel archive (4 MiB).
    pub const MAX_SUNPANEL_JSON_BYTES: usize = 4 * 1024 * 1024;
    /// Maximum ZIP entries accepted during Sun-Panel import.
    pub const MAX_SUNPANEL_ZIP_ENTRIES: usize = 4096;
    /// Maximum URLs inspected by a favicon lookup request.
    pub const MAX_FAVICON_TARGETS: usize = 10;
    /// Maximum HTML page size inspected for favicon links (1 MiB).
    pub const MAX_FAVICON_HTML_BYTES: usize = 1024 * 1024;
    /// Maximum Web App Manifest size inspected for icons (256 KiB).
    pub const MAX_FAVICON_MANIFEST_BYTES: usize = 256 * 1024;
    /// Maximum raw favicon image size (1 MiB).
    pub const MAX_FAVICON_IMAGE_BYTES: usize = 1024 * 1024;
    /// Maximum icon candidates considered per target URL.
    pub const MAX_FAVICON_CANDIDATES: usize = 6;
    /// Maximum HTTP redirects allowed during favicon fetching.
    pub const MAX_FAVICON_REDIRECTS: usize = 5;
    /// Total deadline in seconds for one favicon lookup request.
    pub const MAX_FAVICON_TOTAL_SECS: u64 = 20;
    /// Maximum JSON request body size for panel create/update/preview (5 MiB).
    pub const MAX_PANEL_BODY_BYTES: usize = 5 * 1024 * 1024;
}

/// Color mode preference for a navigation panel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PanelTheme {
    #[default]
    Auto,
    Light,
    Dark,
}

impl PanelTheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl FromStr for PanelTheme {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "system" => Ok(Self::Auto),
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            other => Err(format!("unknown panel theme '{other}'")),
        }
    }
}

/// Built-in visual skin/style for server-rendered navigation panel pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PanelStyle {
    #[default]
    Default,
    Glass,
    Minimal,
    Bento,
    Terminal,
    Neon,
}

impl PanelStyle {
    /// All built-in panel styles in display order.
    pub const ALL: [PanelStyle; 6] = [
        Self::Default,
        Self::Glass,
        Self::Minimal,
        Self::Bento,
        Self::Terminal,
        Self::Neon,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Glass => "glass",
            Self::Minimal => "minimal",
            Self::Bento => "bento",
            Self::Terminal => "terminal",
            Self::Neon => "neon",
        }
    }
}

impl FromStr for PanelStyle {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "default" => Ok(Self::Default),
            "glass" => Ok(Self::Glass),
            "minimal" => Ok(Self::Minimal),
            "bento" => Ok(Self::Bento),
            "terminal" => Ok(Self::Terminal),
            "neon" => Ok(Self::Neon),
            other => Err(format!("unknown panel style '{other}'")),
        }
    }
}

/// Visual density / layout of each link card.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CardStyle {
    #[default]
    #[serde(alias = "")]
    Default,
    Compact,
    Detailed,
    IconOnly,
    Glass,
    Minimal,
}

impl CardStyle {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Compact => "compact",
            Self::Detailed => "detailed",
            Self::IconOnly => "icon-only",
            Self::Glass => "glass",
            Self::Minimal => "minimal",
        }
    }
}

/// Behavior when clicking a link that carries alternate addresses (`alts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AltClick {
    /// Primary click opens the resolved URL; badge/details toggles alternates.
    #[default]
    #[serde(alias = "")]
    Direct,
    /// Clicking prioritizes opening the alternate address selector.
    Menu,
    /// Prefer LAN address first when available, showing public URL in alternates.
    LanFirst,
}

impl AltClick {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Menu => "menu",
            Self::LanFirst => "lan-first",
        }
    }
}

/// Relative grid sizing hint for a single link card.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkSize {
    #[default]
    #[serde(alias = "")]
    Normal,
    Small,
    Large,
    Wide,
}

impl LinkSize {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Small => "small",
            Self::Large => "large",
            Self::Wide => "wide",
        }
    }
}

/// Structured icon / favicon specification (WP-29 §3.2): an image reference
/// (`data:image/...`, same-origin path, or built-in icon name), optional short
/// text monogram, background color, and tiling flag.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PanelIcon {
    pub image: String,
    pub text: String,
    pub bg_color: String,
    pub tile: bool,
}

/// Panel background representation supporting both raw bytes (WP-29 §3.2) and
/// `data:image/...` or URL strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanelBackground {
    /// Inline `data:image/...` URI or safe same-origin/HTTP(S) image URL.
    Uri(String),
    /// Raw image bytes (PNG/JPEG/WebP/GIF/SVG).
    Bytes(Vec<u8>),
}

impl PanelBackground {
    /// Returns the effective decoded byte size of the background image.
    pub fn decoded_size(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Uri(uri) => inline_data_uri_decoded_len(uri).unwrap_or(uri.len()),
        }
    }

    /// Converts raw bytes into a `data:image/...;base64,...` URI or returns the
    /// URI string directly for rendering.
    pub fn to_data_or_url(&self) -> String {
        match self {
            Self::Uri(s) => s.clone(),
            Self::Bytes(bytes) => {
                let mime = sniff_image_mime(bytes);
                let b64 = BASE64_STANDARD.encode(bytes);
                format!("data:{mime};base64,{b64}")
            }
        }
    }
}

impl From<String> for PanelBackground {
    fn from(value: String) -> Self {
        Self::Uri(value)
    }
}

impl From<&str> for PanelBackground {
    fn from(value: &str) -> Self {
        Self::Uri(value.to_owned())
    }
}

impl From<Vec<u8>> for PanelBackground {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}

impl Serialize for PanelBackground {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Uri(s) => serializer.serialize_str(s),
            Self::Bytes(b) => b.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for PanelBackground {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Uri(String),
            Bytes(Vec<u8>),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Uri(s) => Ok(Self::Uri(s)),
            Repr::Bytes(b) => Ok(Self::Bytes(b)),
        }
    }
}

/// Estimates the decoded byte length of a `data:...` URI.
pub(crate) fn inline_data_uri_decoded_len(uri: &str) -> Option<usize> {
    let rest = uri.strip_prefix("data:")?;
    let (meta, payload) = rest.split_once(',')?;
    if meta
        .split(';')
        .any(|part| part.trim().eq_ignore_ascii_case("base64"))
    {
        // Decode length ignoring ASCII whitespace; falls back to conservative estimate.
        let clean_len = payload.bytes().filter(|b| !b.is_ascii_whitespace()).count();
        let padding = payload
            .bytes()
            .rev()
            .filter(|b| !b.is_ascii_whitespace())
            .take_while(|&b| b == b'=')
            .count();
        Some((clean_len / 4) * 3 + (clean_len % 4).saturating_sub(1).min(2) - padding.min(2))
    } else {
        Some(payload.len())
    }
}

/// Sniffs common raster/SVG image MIME types from magic bytes.
pub(crate) fn sniff_image_mime(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "image/gif"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        "image/x-icon"
    } else if std::str::from_utf8(bytes)
        .ok()
        .is_some_and(|s| s.trim_start().starts_with("<svg") || s.trim_start().starts_with("<?xml"))
    {
        "image/svg+xml"
    } else {
        "image/png"
    }
}

/// One alternate URL attached to a [`PanelLink`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PanelAlt {
    pub name: String,
    pub url: String,
}

/// One search engine entry shown in the panel search bar.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PanelEngine {
    pub name: String,
    pub url: String,
}

/// One navigation link card in a [`Panel`] (WP-29 §3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PanelLink {
    pub name: String,
    pub group: String,
    pub description: String,
    pub url: String,
    pub lan_url: String,
    pub alts: Vec<PanelAlt>,
    pub icon: String,
    pub color: String,
    pub same_tab: bool,
    pub size: LinkSize,
    pub hide_name: bool,
    pub hide_desc: bool,
    pub auth_only: bool,
    pub hide: bool,
    /// Optional per-link identity group restriction (empty = inherit panel rule).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_groups: Vec<String>,
}

/// Alias for [`PanelLink`] used by callers preferring item/group terminology.
pub type PanelItem = PanelLink;

/// Optional structured group definition carrying explicit display ordering and
/// group-level metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PanelGroup {
    pub name: String,
    pub description: String,
    pub icon: String,
    pub order: i32,
    pub collapsed: bool,
    pub auth_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<PanelLink>,
}

/// One navigation panel entry in `panels[]` (WP-29 §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Panel {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub group: String,
    pub title: String,
    pub subtitle: String,
    pub icon: String,
    pub logo: String,
    pub tab_title: String,
    pub favicon: Option<PanelIcon>,
    pub description: String,
    pub footer: String,
    pub footer_url: String,
    pub hide_footer: bool,
    pub theme: String,
    pub skin: String,
    pub engines: Vec<PanelEngine>,
    pub default_engine: usize,
    pub background: Option<PanelBackground>,
    pub bg_dim: u8,
    pub bg_blur: u8,
    pub custom_css: String,
    pub card_style: CardStyle,
    pub icon_size: u8,
    pub columns: u8,
    pub mobile_columns: u8,
    pub gap: u8,
    pub max_width: u16,
    pub group_count: bool,
    pub alt_badge: bool,
    pub alt_click: AltClick,
    pub hide_app_name: bool,
    pub hide_lock: bool,
    pub show_lang: bool,
    pub hide_skin: bool,
    pub auto_sites: bool,
    pub lan_cidrs: Vec<String>,
    pub auth_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<PanelGroup>,
    pub links: Vec<PanelLink>,
    pub remark: String,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            enable: true,
            group: String::new(),
            title: String::new(),
            subtitle: String::new(),
            icon: String::new(),
            logo: String::new(),
            tab_title: String::new(),
            favicon: None,
            description: String::new(),
            footer: String::new(),
            footer_url: String::new(),
            hide_footer: false,
            theme: PanelTheme::Auto.as_str().to_owned(),
            skin: PanelStyle::Default.as_str().to_owned(),
            engines: Vec::new(),
            default_engine: 0,
            background: None,
            bg_dim: 0,
            bg_blur: 0,
            custom_css: String::new(),
            card_style: CardStyle::Default,
            icon_size: limits::DEFAULT_ICON_SIZE,
            columns: limits::DEFAULT_COLUMNS,
            mobile_columns: limits::DEFAULT_MOBILE_COLUMNS,
            gap: limits::DEFAULT_GAP,
            max_width: limits::DEFAULT_MAX_WIDTH,
            group_count: true,
            alt_badge: true,
            alt_click: AltClick::Direct,
            hide_app_name: false,
            hide_lock: false,
            show_lang: false,
            hide_skin: false,
            auto_sites: false,
            lan_cidrs: Vec::new(),
            auth_groups: Vec::new(),
            groups: Vec::new(),
            links: Vec::new(),
            remark: String::new(),
        }
    }
}

impl Panel {
    /// Returns the parsed [`PanelTheme`], falling back to [`PanelTheme::Auto`].
    pub fn parsed_theme(&self) -> PanelTheme {
        self.theme.parse().unwrap_or(PanelTheme::Auto)
    }

    /// Returns the parsed [`PanelStyle`], falling back to [`PanelStyle::Default`].
    pub fn parsed_style(&self) -> PanelStyle {
        self.skin.parse().unwrap_or(PanelStyle::Default)
    }

    /// Total link count across both flat `links` and nested `groups`.
    pub fn total_link_count(&self) -> usize {
        self.links.len() + self.groups.iter().map(|g| g.items.len()).sum::<usize>()
    }
}

/// Metadata for one compile-time embedded built-in SVG icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinIcon {
    pub name: &'static str,
    pub label: &'static str,
    pub svg: &'static str,
}

/// Minimal compile-time embedded built-in SVG icon catalog (WP-29 §3.3).
pub const BUILTIN_ICONS: &[BuiltinIcon] = &[
    BuiltinIcon {
        name: "home",
        label: "Home",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5L12 3l9 7.5"/><path d="M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5"/></svg>"#,
    },
    BuiltinIcon {
        name: "globe",
        label: "Globe",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18a14 14 0 0 1 0-18z"/></svg>"#,
    },
    BuiltinIcon {
        name: "server",
        label: "Server",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="17" r="1"/></svg>"#,
    },
    BuiltinIcon {
        name: "terminal",
        label: "Terminal",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3"/><path d="M13 15h4"/></svg>"#,
    },
    BuiltinIcon {
        name: "database",
        label: "Database",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.66 3.58 3 8 3s8-1.34 8-3V6"/><path d="M4 12v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6"/></svg>"#,
    },
    BuiltinIcon {
        name: "folder",
        label: "Folder",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/></svg>"#,
    },
    BuiltinIcon {
        name: "shield",
        label: "Shield",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 4v5c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V7l8-4z"/></svg>"#,
    },
    BuiltinIcon {
        name: "lock",
        label: "Lock",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>"#,
    },
    BuiltinIcon {
        name: "cloud",
        label: "Cloud",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18h10a4 4 0 0 0 .8-7.92A6 6 0 0 0 6.2 8.6 3.5 3.5 0 0 0 7 18z"/></svg>"#,
    },
    BuiltinIcon {
        name: "code",
        label: "Code",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 7l-5 5 5 5"/><path d="M16 7l5 5-5 5"/><path d="M14 4l-4 16"/></svg>"#,
    },
    BuiltinIcon {
        name: "chart",
        label: "Chart",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h16"/><rect x="6" y="12" width="3" height="6"/><rect x="11" y="8" width="3" height="10"/><rect x="16" y="5" width="3" height="13"/></svg>"#,
    },
    BuiltinIcon {
        name: "mail",
        label: "Mail",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>"#,
    },
    BuiltinIcon {
        name: "media",
        label: "Media",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polygon points="10,8 16,12 10,16"/></svg>"#,
    },
    BuiltinIcon {
        name: "network",
        label: "Network",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5V13"/><path d="M12 13L6.5 17"/><path d="M12 13L17.5 17"/></svg>"#,
    },
    BuiltinIcon {
        name: "settings",
        label: "Settings",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.93 4.93l2.12 2.12M16.95 16.95l2.12 2.12M2 12h3M19 12h3M4.93 19.07l2.12-2.12M16.95 7.05l2.12-2.12"/></svg>"#,
    },
    BuiltinIcon {
        name: "link",
        label: "Link",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.07 0l2.12-2.12a5 5 0 0 0-7.07-7.07L10.9 5"/><path d="M14 11a5 5 0 0 0-7.07 0L4.8 13.12a5 5 0 0 0 7.07 7.07L13.1 19"/></svg>"#,
    },
    BuiltinIcon {
        name: "bookmark",
        label: "Bookmark",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 4h12a1 1 0 0 1 1 1v16l-7-4-7 4V5a1 1 0 0 1 1-1z"/></svg>"#,
    },
    BuiltinIcon {
        name: "app",
        label: "App",
        svg: r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>"#,
    },
];

/// Looks up a built-in SVG icon by case-insensitive name.
pub fn lookup_builtin_icon(name: &str) -> Option<&'static BuiltinIcon> {
    let key = name.trim().to_ascii_lowercase();
    BUILTIN_ICONS.iter().find(|icon| icon.name == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_serde_roundtrip_and_defaults() {
        let empty: Panel = serde_json::from_str("{}").expect("empty object parses");
        assert!(empty.enable);
        assert_eq!(empty.columns, limits::DEFAULT_COLUMNS);
        assert_eq!(empty.mobile_columns, limits::DEFAULT_MOBILE_COLUMNS);
        assert_eq!(empty.theme, "auto");
        assert_eq!(empty.skin, "default");

        let panel = Panel {
            key: "home01".into(),
            name: "Home".into(),
            title: "My Homelab".into(),
            favicon: Some(PanelIcon {
                image: "home".into(),
                text: "H".into(),
                bg_color: "#2563eb".into(),
                tile: false,
            }),
            background: Some(PanelBackground::Uri(
                "data:image/png;base64,iVBORw0KGgo=".into(),
            )),
            links: vec![PanelLink {
                name: "Router".into(),
                group: "Infra".into(),
                url: "https://router.example.com".into(),
                lan_url: "http://192.168.1.1".into(),
                alts: vec![PanelAlt {
                    name: "Backup".into(),
                    url: "https://router2.example.com".into(),
                }],
                auth_only: true,
                ..PanelLink::default()
            }],
            ..Panel::default()
        };

        let json = serde_json::to_string(&panel).expect("serialize");
        assert!(json.contains(r#""lanUrl":"http://192.168.1.1""#));
        assert!(json.contains(r#""authOnly":true"#));
        let decoded: Panel = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, panel);
    }

    #[test]
    fn panel_rejects_unknown_fields() {
        let err = serde_json::from_str::<Panel>(r#"{"name":"x","unknownField":1}"#)
            .expect_err("must reject unknown field");
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn builtin_icons_are_valid_svg() {
        assert!(BUILTIN_ICONS.len() >= 12);
        for icon in BUILTIN_ICONS {
            assert!(icon.svg.starts_with("<svg "));
            assert!(icon.svg.ends_with("</svg>"));
            assert_eq!(lookup_builtin_icon(icon.name), Some(icon));
        }
    }
}
