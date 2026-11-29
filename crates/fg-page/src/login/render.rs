//! SSR visitor login page renderer with open-redirect prevention, TOTP 2FA,
//! WebAuthn Passkey (`navigator.credentials.get`), OIDC buttons, and CSP nonce
//! bootstrap script.

use anyhow::Result;
use axum::{
    http::{HeaderValue, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};

use crate::{
    error::clip_shown_host,
    i18n::{Locale, oidc_continue_label, tr},
    layout::{
        DocumentShell, LOGIN_PREVIEW_CSP, SafeHtml, escape_attr, escape_html, generate_csp_nonce,
        login_csp, login_csp_header, render_document, serialize_script_json, validate_nonce,
    },
    login::skin::{LoginSkin, LookConfig, build_look},
};

/// Maximum accepted length of a post-login relative redirect target.
pub const MAX_REDIRECT_BYTES: usize = 2048;

/// Validates a post-login `redirect` target against open-redirect attacks.
///
/// Accepts ONLY site-relative paths starting with a single `/` and rejects:
/// - scheme-qualified URLs (`https://evil.com`, `javascript:alert(1)`, `data:...`)
/// - protocol-relative URLs (`//evil.com`)
/// - backslash paths (`\\evil.com`, `/\evil.com`)
/// - percent-encoded leading slashes/backslashes (`/%2fevil.com`, `/%5cevil.com`)
/// - control characters (`\r`, `\n`, `\t`, NUL)
pub fn validate_redirect_target(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_REDIRECT_BYTES {
        return None;
    }
    if !trimmed.starts_with('/') || trimmed.starts_with("//") {
        return None;
    }
    if trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        return None;
    }
    let lower_prefix: String = trimmed.chars().take(4).flat_map(char::to_lowercase).collect();
    if lower_prefix.starts_with("/%2f") || lower_prefix.starts_with("/%5c") {
        return None;
    }
    Some(trimmed)
}

/// Sanitizes an optional redirect parameter, falling back to `"/"` whenever
/// missing or unsafe.
pub fn sanitize_redirect(raw: Option<&str>) -> String {
    raw.and_then(validate_redirect_target)
        .unwrap_or("/")
        .to_owned()
}

fn sanitize_endpoint_path<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    validate_redirect_target(raw).unwrap_or(fallback)
}

/// Authentication step currently rendered on the site login page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LoginStep {
    #[default]
    Password,
    Totp {
        challenge_token: String,
    },
}

impl LoginStep {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp { .. } => "totp",
        }
    }
}

/// Configured OIDC / OAuth2 identity provider button rendered on the login page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcProvider {
    pub id: String,
    pub name: String,
    /// Gateway-relative initiation endpoint (e.g. `"/_auth/oidc/github"`).
    pub login_url: String,
}

/// Complete view model for SSR visitor login pages.
#[derive(Clone, Debug)]
pub struct LoginPageModel {
    pub locale: Locale,
    pub host: String,
    pub look: LookConfig,
    pub step: LoginStep,
    pub form_action: String,
    pub totp_action: String,
    pub redirect: Option<String>,
    pub csrf_token: String,
    pub passkey_enabled: bool,
    pub passkey_challenge_url: String,
    pub passkey_verify_url: String,
    pub oidc_providers: Vec<OidcProvider>,
    pub error_message: Option<String>,
    pub username_prefill: Option<String>,
    pub show_remember_me: bool,
    pub preview: bool,
}

impl Default for LoginPageModel {
    fn default() -> Self {
        Self {
            locale: Locale::EnUs,
            host: String::new(),
            look: LookConfig::default(),
            step: LoginStep::Password,
            form_action: "/_auth/login".to_owned(),
            totp_action: "/_auth/totp".to_owned(),
            redirect: None,
            csrf_token: String::new(),
            passkey_enabled: false,
            passkey_challenge_url: "/_auth/passkey/challenge".to_owned(),
            passkey_verify_url: "/_auth/passkey/verify".to_owned(),
            oidc_providers: Vec::new(),
            error_message: None,
            username_prefill: None,
            show_remember_me: true,
            preview: false,
        }
    }
}

/// Client bootstrap data serialized into `<script id="fg-login-bootstrap" type="application/json">`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginBootstrap {
    pub csrf_token: String,
    pub redirect: String,
    pub step: String,
    pub passkey_enabled: bool,
    pub passkey_challenge_url: String,
    pub passkey_verify_url: String,
    pub locale: String,
    pub title: String,
    pub error_message: Option<String>,
}

/// Output of [`render_login_page`] bundling the HTML document, CSP nonce, and
/// matching `Content-Security-Policy` header string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedLoginPage {
    pub html: String,
    pub nonce: Option<String>,
    pub csp: String,
}

/// Renders the SSR login page with a freshly generated 128-bit hex CSP nonce
/// (or without scripts when `model.preview` is `true`).
pub fn render_login_page(model: &LoginPageModel) -> Result<RenderedLoginPage> {
    if model.preview {
        return render_login_inner(model, None);
    }
    let nonce = generate_csp_nonce()?;
    render_login_with_nonce(model, &nonce)
}

/// Renders the SSR login page with a caller-provided validated CSP nonce.
pub fn render_login_with_nonce(model: &LoginPageModel, nonce: &str) -> Result<RenderedLoginPage> {
    if model.preview {
        return render_login_inner(model, None);
    }
    let valid_nonce = validate_nonce(nonce)?;
    render_login_inner(model, Some(valid_nonce))
}

fn render_login_inner(model: &LoginPageModel, nonce: Option<&str>) -> Result<RenderedLoginPage> {
    let locale = model.locale;
    let built = build_look(&model.look);
    let safe_redirect = sanitize_redirect(model.redirect.as_deref());
    let safe_host = clip_shown_host(&model.host);

    let default_title = match &model.step {
        LoginStep::Password => tr(locale, "登录"),
        LoginStep::Totp { .. } => tr(locale, "两步验证"),
    };
    let display_title = built
        .title
        .clone()
        .unwrap_or_else(|| default_title.clone());
    let default_subtitle = match &model.step {
        LoginStep::Password => tr(locale, "请登录以继续访问此站点"),
        LoginStep::Totp { .. } => tr(locale, "请输入身份验证器中的 6 位动态口令"),
    };
    let display_subtitle = built.subtitle.clone().unwrap_or(default_subtitle);

    let form_action = sanitize_endpoint_path(&model.form_action, "/_auth/login");
    let totp_action = sanitize_endpoint_path(&model.totp_action, "/_auth/totp");
    let passkey_challenge_url =
        sanitize_endpoint_path(&model.passkey_challenge_url, "/_auth/passkey/challenge");
    let passkey_verify_url =
        sanitize_endpoint_path(&model.passkey_verify_url, "/_auth/passkey/verify");

    let mut body = String::with_capacity(4096);
    if built.background_image.is_some() {
        body.push_str("<div class=\"fg-login-bg\" aria-hidden=\"true\"></div>\n");
        body.push_str("<div class=\"fg-login-overlay\" aria-hidden=\"true\"></div>\n");
    }

    body.push_str("<main class=\"fg-login-shell\" data-login-skin=\"");
    body.push_str(built.skin.as_str());
    body.push_str("\">\n<div class=\"fg-login-frame\">\n");

    if built.skin == LoginSkin::Split {
        body.push_str("<aside class=\"fg-login-showcase\">");
        body.push_str("<div><span class=\"fg-showcase-badge\">");
        body.push_str(&escape_html(&tr(locale, "受保护的站点")));
        body.push_str("</span><h2 class=\"fg-showcase-host\">");
        body.push_str(&escape_html(&safe_host));
        body.push_str("</h2></div>");
        body.push_str("<p class=\"fg-login-subtitle\">");
        body.push_str(&escape_html(&display_subtitle));
        body.push_str("</p></aside>\n");
    }

    body.push_str("<section class=\"fg-login-card\">\n<header class=\"fg-login-header\">");
    if let Some(logo) = &built.logo_url {
        body.push_str("<img class=\"fg-login-logo\" src=\"");
        body.push_str(&escape_attr(logo));
        body.push_str("\" alt=\"\">");
    }
    body.push_str("<h1 class=\"fg-login-title\">");
    body.push_str(&escape_html(&display_title));
    body.push_str("</h1>");
    if !display_subtitle.is_empty() {
        body.push_str("<p class=\"fg-login-subtitle\">");
        body.push_str(&escape_html(&display_subtitle));
        body.push_str("</p>");
    }
    body.push_str("</header>\n");

    if let Some(err) = &model.error_message
        && !err.trim().is_empty()
    {
        body.push_str("<div class=\"fg-login-alert\" role=\"alert\">");
        body.push_str(&escape_html(err));
        body.push_str("</div>\n");
    }

    match &model.step {
        LoginStep::Password => {
            body.push_str("<form method=\"post\" action=\"");
            body.push_str(&escape_attr(form_action));
            body.push_str("\" autocomplete=\"on\">\n");
            body.push_str("<input type=\"hidden\" name=\"csrf_token\" value=\"");
            body.push_str(&escape_attr(&model.csrf_token));
            body.push_str("\">\n<input type=\"hidden\" name=\"redirect\" value=\"");
            body.push_str(&escape_attr(&safe_redirect));
            body.push_str("\">\n");

            body.push_str("<div class=\"fg-field\"><label class=\"fg-label\" for=\"fg-username\">");
            body.push_str(&escape_html(&tr(locale, "用户名")));
            body.push_str("</label><input class=\"fg-input\" id=\"fg-username\" name=\"username\" type=\"text\" autocomplete=\"username webauthn\" required placeholder=\"");
            body.push_str(&escape_attr(&tr(locale, "请输入用户名")));
            body.push('"');
            if let Some(prefill) = &model.username_prefill
                && !prefill.is_empty()
            {
                body.push_str(" value=\"");
                body.push_str(&escape_attr(prefill));
                body.push('"');
            }
            body.push_str("></div>\n");

            body.push_str("<div class=\"fg-field\"><label class=\"fg-label\" for=\"fg-password\">");
            body.push_str(&escape_html(&tr(locale, "密码")));
            body.push_str("</label><input class=\"fg-input\" id=\"fg-password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required placeholder=\"");
            body.push_str(&escape_attr(&tr(locale, "请输入密码")));
            body.push_str("\"></div>\n");

            if model.show_remember_me {
                body.push_str("<label class=\"fg-check-row\"><input type=\"checkbox\" name=\"remember\" value=\"1\"><span>");
                body.push_str(&escape_html(&tr(locale, "记住登录状态")));
                body.push_str("</span></label>\n");
            }

            body.push_str("<button class=\"fg-btn fg-btn-primary\" type=\"submit\">");
            body.push_str(&escape_html(&tr(locale, "继续")));
            body.push_str("</button>\n</form>\n");

            if model.passkey_enabled {
                body.push_str("<button class=\"fg-btn fg-btn-secondary\" type=\"button\" id=\"fg-passkey-btn\" data-fg-passkey=\"true\">");
                body.push_str(r#"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="m10.85 12.15 8.65-8.65"/><path d="m18 5 2 2"/><path d="m15 8 2 2"/></svg>"#);
                body.push_str("<span>");
                body.push_str(&escape_html(&tr(locale, "使用通行密钥登录")));
                body.push_str("</span></button>\n");
                body.push_str("<div class=\"fg-passkey-status\" id=\"fg-passkey-status\" aria-live=\"polite\"></div>\n");
            }

            let valid_providers: Vec<(&OidcProvider, &str)> = model
                .oidc_providers
                .iter()
                .filter_map(|p| validate_redirect_target(&p.login_url).map(|url| (p, url)))
                .collect();

            if !valid_providers.is_empty() {
                body.push_str("<div class=\"fg-divider\"><span>");
                body.push_str(&escape_html(&tr(locale, "或通过以下方式继续")));
                body.push_str("</span></div>\n<div class=\"fg-oidc-list\">\n");
                for (provider, safe_url) in valid_providers {
                    let sep = if safe_url.contains('?') { '&' } else { '?' };
                    let full_href = format!(
                        "{safe_url}{sep}redirect={}",
                        percent_encode_query_component(&safe_redirect)
                    );
                    let btn_label = oidc_continue_label(locale, &provider.name);
                    body.push_str("<a class=\"fg-btn fg-oidc-btn\" data-oidc-provider=\"");
                    body.push_str(&escape_attr(&provider.id));
                    body.push_str("\" href=\"");
                    body.push_str(&escape_attr(&full_href));
                    body.push_str("\">");
                    body.push_str(&escape_html(&btn_label));
                    body.push_str("</a>\n");
                }
                body.push_str("</div>\n");
            }
        }
        LoginStep::Totp { challenge_token } => {
            body.push_str("<form method=\"post\" action=\"");
            body.push_str(&escape_attr(totp_action));
            body.push_str("\" autocomplete=\"off\">\n");
            body.push_str("<input type=\"hidden\" name=\"csrf_token\" value=\"");
            body.push_str(&escape_attr(&model.csrf_token));
            body.push_str("\">\n<input type=\"hidden\" name=\"challenge_token\" value=\"");
            body.push_str(&escape_attr(challenge_token));
            body.push_str("\">\n<input type=\"hidden\" name=\"redirect\" value=\"");
            body.push_str(&escape_attr(&safe_redirect));
            body.push_str("\">\n");

            body.push_str("<div class=\"fg-field\"><label class=\"fg-label\" for=\"fg-totp-code\">");
            body.push_str(&escape_html(&tr(locale, "验证码")));
            body.push_str("</label><input class=\"fg-input fg-input-totp\" id=\"fg-totp-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" maxlength=\"6\" autocomplete=\"one-time-code\" required placeholder=\"000000\"></div>\n");

            body.push_str("<button class=\"fg-btn fg-btn-primary\" type=\"submit\">");
            body.push_str(&escape_html(&tr(locale, "验证并登录")));
            body.push_str("</button>\n");
            body.push_str("<a class=\"fg-btn fg-btn-secondary\" href=\"");
            body.push_str(&escape_attr(form_action));
            body.push_str("\">");
            body.push_str(&escape_html(&tr(locale, "返回密码登录")));
            body.push_str("</a>\n</form>\n");
        }
    }

    if !safe_host.is_empty() && !built.hide_brand {
        body.push_str("<footer class=\"fg-login-foot fg-login-brand\">");
        body.push_str(&escape_html(&safe_host));
        body.push_str("</footer>\n");
    }

    body.push_str("</section>\n</div>\n</main>");

    let (scripts, csp) = if let Some(nonce_val) = nonce {
        let bootstrap = LoginBootstrap {
            csrf_token: model.csrf_token.clone(),
            redirect: safe_redirect,
            step: model.step.as_str().to_owned(),
            passkey_enabled: model.passkey_enabled,
            passkey_challenge_url: passkey_challenge_url.to_owned(),
            passkey_verify_url: passkey_verify_url.to_owned(),
            locale: locale.as_str().to_owned(),
            title: display_title.clone(),
            error_message: model.error_message.clone(),
        };
        let json_payload = serialize_script_json(&bootstrap)?;
        let msg_waiting = serialize_script_json(&tr(locale, "正在调用浏览器通行密钥验证…"))?;
        let msg_unsupported = serialize_script_json(&tr(locale, "当前浏览器不支持通行密钥"))?;
        let msg_failed = serialize_script_json(&tr(locale, "通行密钥验证已取消或失败"))?;

        let esc_nonce = escape_attr(nonce_val);
        let script_markup = format!(
            "<script id=\"fg-login-bootstrap\" type=\"application/json\" nonce=\"{esc_nonce}\">{json_payload}</script>\n\
<script nonce=\"{esc_nonce}\">\n\
(function(){{\n\
  var el = document.getElementById('fg-login-bootstrap');\n\
  var cfg = el ? JSON.parse(el.textContent || '{{}}') : {{}};\n\
  var totp = document.getElementById('fg-totp-code');\n\
  if (totp) {{\n\
    totp.addEventListener('input', function() {{\n\
      totp.value = totp.value.replace(/[^0-9]/g, '').slice(0, 6);\n\
    }});\n\
  }}\n\
  var pkBtn = document.getElementById('fg-passkey-btn');\n\
  var pkStatus = document.getElementById('fg-passkey-status');\n\
  if (pkBtn && cfg.passkeyEnabled) {{\n\
    pkBtn.addEventListener('click', async function() {{\n\
      if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {{\n\
        if (pkStatus) pkStatus.textContent = {msg_unsupported};\n\
        return;\n\
      }}\n\
      try {{\n\
        if (pkStatus) pkStatus.textContent = {msg_waiting};\n\
        var chResp = await fetch(cfg.passkeyChallengeUrl, {{\n\
          method: 'POST',\n\
          headers: {{ 'Content-Type': 'application/json', 'X-CSRF-Token': cfg.csrfToken }}\n\
        }});\n\
        if (!chResp.ok) throw new Error('challenge failed');\n\
        var publicKey = await chResp.json();\n\
        var cred = await navigator.credentials.get({{ publicKey: publicKey }});\n\
        if (!cred) throw new Error('empty credential');\n\
        var verResp = await fetch(cfg.passkeyVerifyUrl, {{\n\
          method: 'POST',\n\
          headers: {{ 'Content-Type': 'application/json', 'X-CSRF-Token': cfg.csrfToken }},\n\
          body: JSON.stringify({{ id: cred.id, redirect: cfg.redirect }})\n\
        }});\n\
        if (verResp.ok) {{\n\
          window.location.assign(cfg.redirect || '/');\n\
        }} else {{\n\
          throw new Error('verify failed');\n\
        }}\n\
      }} catch (_e) {{\n\
        if (pkStatus) pkStatus.textContent = {msg_failed};\n\
      }}\n\
    }});\n\
  }}\n\
}})();\n\
</script>"
        );
        (SafeHtml(script_markup), login_csp(nonce_val)?)
    } else {
        (SafeHtml(String::new()), LOGIN_PREVIEW_CSP.to_owned())
    };

    let page_title = if safe_host.is_empty() {
        display_title
    } else {
        format!("{display_title} — {safe_host}")
    };

    let styles = [built.style];
    let html = render_document(&DocumentShell {
        locale,
        title: &page_title,
        description: None,
        html_data_theme: None,
        body_class: &built.body_class,
        style_nonce: None,
        styles: &styles,
        body: SafeHtml(body),
        scripts,
    });

    Ok(RenderedLoginPage {
        html,
        nonce: nonce.map(str::to_owned),
        csp,
    })
}

fn percent_encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Renders the SSR login page and wraps it in an HTTP [`Response`] with the
/// matching `Content-Security-Policy` header.
pub fn render_login_response(
    model: &LoginPageModel,
    status: StatusCode,
    head_only: bool,
) -> Result<Response> {
    let rendered = render_login_page(model)?;
    let csp_header = match &rendered.nonce {
        Some(nonce) => login_csp_header(nonce)?,
        None => HeaderValue::from_static(LOGIN_PREVIEW_CSP),
    };
    Ok(crate::html(status, rendered.html, head_only, Some(csp_header)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_open_redirect_vectors() {
        assert_eq!(validate_redirect_target("/dashboard?x=1"), Some("/dashboard?x=1"));
        assert_eq!(validate_redirect_target("//evil.com"), None);
        assert_eq!(validate_redirect_target("https://evil.com/path"), None);
        assert_eq!(validate_redirect_target("javascript:alert(1)"), None);
        assert_eq!(validate_redirect_target("\\\\evil.com"), None);
        assert_eq!(validate_redirect_target("/\\evil.com"), None);
        assert_eq!(validate_redirect_target("/%2fevil.com"), None);
        assert_eq!(validate_redirect_target("/%5cevil.com"), None);
        assert_eq!(validate_redirect_target("/foo\r\nSet-Cookie: a=b"), None);

        assert_eq!(sanitize_redirect(Some("//evil.com")), "/");
        assert_eq!(sanitize_redirect(Some("https://evil.com")), "/");
    }
}
