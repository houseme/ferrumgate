//! Visitor error page models, built-in style dispatcher, and custom page
//! rendering.

pub mod builtin;
pub mod custom;

use axum::{http::StatusCode, response::Response};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    i18n::{Locale, status_copy},
    layout::{error_csp_header, format_utc_timestamp},
};

pub use builtin::{ERROR_STYLE_IDS, ErrorStyle, ErrorStyleInfo};
pub use custom::{
    MAX_CUSTOM_CSS_BYTES, MAX_CUSTOM_HTML_BYTES, PLACEHOLDERS, SanitizeReport, render_custom_error,
    sanitize_and_render_custom, sanitize_custom_bytes, sanitize_custom_css, sanitize_custom_html,
};

/// Semantic icon category shown on built-in error pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorIcon {
    Search,
    Lock,
    Unplug,
    Alert,
}

impl ErrorIcon {
    /// Chooses the default icon category for an HTTP status code.
    pub const fn for_status(status: u16) -> Self {
        match status {
            404 => Self::Search,
            401 | 403 | 429 => Self::Lock,
            502..=504 => Self::Unplug,
            _ => Self::Alert,
        }
    }
}

/// Maximum displayed host length on visitor error pages.
pub const MAX_SHOWN_HOST_CHARS: usize = 128;

/// Maximum displayed request path length on visitor error pages.
pub const MAX_SHOWN_PATH_CHARS: usize = 160;

/// Sanitizes and clips a `Host` header value for safe display (strips control
/// characters and paths/userinfo, keeping only valid domain / IPv4 / `[IPv6]`
/// with optional `:port`).
pub fn clip_shown_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(MAX_SHOWN_HOST_CHARS)
        .collect();
    clean
}

/// Clips a request path on UTF-8 character boundaries and strips control
/// characters so arbitrary paths remain readable and valid UTF-8.
pub fn clip_shown_path(raw: &str) -> String {
    let filtered: Vec<char> = raw.chars().filter(|c| !c.is_control()).collect();
    if filtered.len() <= MAX_SHOWN_PATH_CHARS {
        return filtered.into_iter().collect();
    }
    let mut clipped: String = filtered
        .into_iter()
        .take(MAX_SHOWN_PATH_CHARS.saturating_sub(1))
        .collect();
    clipped.push('…');
    clipped
}

/// Validates a site-relative action button link (must start with single `/` and
/// contain no backslashes or control characters).
pub fn sanitize_action_href(href: &str) -> Option<String> {
    let trimmed = href.trim();
    if !trimmed.starts_with('/') || trimmed.starts_with("//") || trimmed.contains('\\') {
        return None;
    }
    if trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Complete view model for rendering a visitor error page.
#[derive(Clone, Debug)]
pub struct ErrorPageModel {
    pub status: StatusCode,
    pub locale: Locale,
    pub style: ErrorStyle,
    pub title: Option<String>,
    pub message: Option<String>,
    pub hint: Option<String>,
    pub site_title: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub request_id: Option<String>,
    pub timestamp: Option<OffsetDateTime>,
    pub show_home_button: bool,
    pub show_reload_button: bool,
    pub action: Option<(String, String)>,
}

impl ErrorPageModel {
    /// Creates a model for `status` with sensible defaults (5xx enables Reload;
    /// 404 enables Back to Home; zero brand leakage).
    pub fn new(status: StatusCode) -> Self {
        let code = status.as_u16();
        Self {
            status,
            locale: Locale::EnUs,
            style: ErrorStyle::Minimal,
            title: None,
            message: None,
            hint: None,
            site_title: None,
            host: None,
            path: None,
            request_id: None,
            timestamp: None,
            show_home_button: code == 404,
            show_reload_button: code >= 500 || code == 408 || code == 429,
            action: None,
        }
    }

    pub fn with_locale(mut self, locale: Locale) -> Self {
        self.locale = locale;
        self
    }

    pub fn with_style(mut self, style: ErrorStyle) -> Self {
        self.style = style;
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    pub fn with_timestamp(mut self, ts: OffsetDateTime) -> Self {
        self.timestamp = Some(ts);
        self
    }

    pub fn with_site_title(mut self, site_title: impl Into<String>) -> Self {
        self.site_title = Some(site_title.into());
        self
    }
}

pub(crate) struct ResolvedErrorCopy {
    pub status: StatusCode,
    pub locale: Locale,
    pub icon: ErrorIcon,
    pub title: String,
    pub message: String,
    pub hint: String,
    pub site_title: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub request_id: Option<String>,
    pub timestamp: Option<String>,
    pub show_home_button: bool,
    pub show_reload_button: bool,
    pub action: Option<(String, String)>,
}

impl ResolvedErrorCopy {
    pub(crate) fn from_model(model: &ErrorPageModel) -> Self {
        let defaults = status_copy(model.locale, model.status.as_u16());
        let title = model
            .title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(defaults.title)
            .to_owned();
        let message = model
            .message
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(defaults.description)
            .to_owned();
        let hint = model
            .hint
            .as_deref()
            .unwrap_or(defaults.hint)
            .to_owned();
        let host = model
            .host
            .as_deref()
            .map(clip_shown_host)
            .filter(|s| !s.is_empty());
        let path = model
            .path
            .as_deref()
            .map(clip_shown_path)
            .filter(|s| !s.is_empty());
        let request_id = model
            .request_id
            .as_deref()
            .map(|s| s.chars().filter(|c| !c.is_control()).take(96).collect::<String>())
            .filter(|s| !s.is_empty());
        let timestamp = model.timestamp.map(format_utc_timestamp);
        let action = model.action.as_ref().and_then(|(href, label)| {
            sanitize_action_href(href).map(|safe_href| (safe_href, label.clone()))
        });

        Self {
            status: model.status,
            locale: model.locale,
            icon: ErrorIcon::for_status(model.status.as_u16()),
            title,
            message,
            hint,
            site_title: model.site_title.clone(),
            host,
            path,
            request_id,
            timestamp,
            show_home_button: model.show_home_button,
            show_reload_button: model.show_reload_button,
            action,
        }
    }
}

/// Renders a built-in visitor error page as an HTML string.
pub fn render_error_html(model: &ErrorPageModel) -> String {
    let resolved = ResolvedErrorCopy::from_model(model);
    builtin::render_builtin_html(model.style, &resolved)
}

/// Builds an HTTP [`Response`] containing the rendered built-in error page and
/// [`crate::layout::ERROR_PAGE_CSP`] header.
pub fn render_error_response(model: &ErrorPageModel, head_only: bool) -> Response {
    let body = render_error_html(model);
    crate::html(model.status, body, head_only, Some(error_csp_header()))
}
