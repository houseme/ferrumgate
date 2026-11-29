//! Navigation panel subsystem (WP-29): data model & limits, pure normalization
//! and validation, server-side HTML rendering (multi-theme, LAN switching,
//! server-side auth/group filtering, STUN/redirect variable expansion, CSP,
//! language negotiation), Sun-Panel / HTML bookmarks / auto-site import,
//! `ArcSwap` panel store, Axum management routes, and `SiteType::Panel` serving.
#![forbid(unsafe_code)]

pub mod import;
pub mod model;
pub mod render;
pub mod routes;
pub mod validate;

pub use import::{
    ImportError, ImportReport, build_auto_sites, import_auto_sites, import_html_bookmarks,
    import_sunpanel_bytes, validate_zip_entry_name,
};
pub use model::{
    AltClick, BUILTIN_ICONS, BuiltinIcon, CardStyle, LinkSize, Panel, PanelAlt, PanelBackground,
    PanelEngine, PanelGroup, PanelIcon, PanelItem, PanelLink, PanelStyle, PanelTheme, limits,
    lookup_builtin_icon,
};
pub use render::{
    FaviconCandidate, PANEL_CSP, PanelLang, RenderCtx, expand_link_url,
    extract_favicon_candidates_from_html, generate_favicon_from_icon, is_lan_ip, is_link_visible,
    no_stun, render_disabled_html, render_html, render_not_found_html,
};
pub(crate) use routes::serve_panel_body;
pub use routes::{
    ListenersProviderFn, PanelPersistFn, PanelServeRequest, PanelStore, SiteRefsFn, StunLookupFn,
    mount_panel_routes, query_param, serve_panel,
};
pub use validate::{
    escape_css_for_style_tag, is_valid_key, normalize_panel, normalize_panels, parse_lan_cidr,
    validate_css_color, validate_custom_css, validate_data_image_uri, validate_icon_ref,
    validate_panel, validate_panel_icon, validate_panels, validate_safe_url, validate_text_icon,
};
