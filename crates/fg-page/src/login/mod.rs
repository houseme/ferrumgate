//! Site authentication SSR pages: 9 built-in skins, custom branding/CSS look
//! builder, TOTP 2FA, WebAuthn Passkey, and OIDC sign-in buttons.

pub mod render;
pub mod skin;

pub use render::{
    LoginBootstrap, LoginPageModel, LoginStep, MAX_REDIRECT_BYTES, OidcProvider, RenderedLoginPage,
    render_login_page, render_login_response, render_login_with_nonce, sanitize_redirect,
    validate_redirect_target,
};
pub use skin::{
    BuiltLook, LOGIN_SKIN_IDS, LoginSkin, LoginSkinInfo, LookConfig, MAX_BG_BLUR, MAX_BG_OVERLAY,
    MAX_LOGIN_SUBTITLE_CHARS, MAX_LOGIN_TITLE_CHARS, MAX_LOGO_BYTES, build_look, safe_style_text,
    validate_accent_color, validate_local_or_data_image_url,
};
