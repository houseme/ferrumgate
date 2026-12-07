//! OIDC provider configuration model and constants (WP-56).
//!
//! `OidcSettings` and `OidcClient` map onto `webservice.json`'s `settings.oidc`.
//! Client secrets are stored as bcrypt hashes, masked to `********` on read,
//! and the RSA signing private key is omitted from API responses.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::web::auth::shared::AuthUser;

/// Reserved OIDC endpoint prefix.
pub const OIDC_PATH: &str = "/__gately_oidc";
/// OpenID Connect Discovery 1.0 well-known path.
pub const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
/// Authorization endpoint path.
pub const AUTHORIZE_PATH: &str = "/__gately_oidc/authorize";
/// Token endpoint path.
pub const TOKEN_PATH: &str = "/__gately_oidc/token";
/// Token revocation endpoint path for authenticated confidential clients.
pub const REVOKE_PATH: &str = "/__gately_oidc/revoke";
/// Token introspection endpoint path for authenticated confidential clients.
pub const INTROSPECTION_PATH: &str = "/__gately_oidc/introspect";
/// UserInfo endpoint path.
pub const USERINFO_PATH: &str = "/__gately_oidc/userinfo";
/// JSON Web Key Set endpoint path.
pub const JWKS_PATH: &str = "/__gately_oidc/jwks";
/// RP-Initiated Logout endpoint path.
pub const LOGOUT_PATH: &str = "/__gately_oidc/logout";
/// Virtual-site login endpoint path.
pub const LOGIN_PATH: &str = "/__gately_oidc/login";
/// Shared-user password management path under OIDC virtual site.
pub const PASSWORD_PATH: &str = "/__gately_oidc/password";
/// Shared-user passkey management path under OIDC virtual site.
pub const PASSKEY_PATH: &str = "/__gately_oidc/passkey";

/// Mask placeholder returned by settings read APIs instead of client secrets.
pub const SECRET_MASK: &str = "********";
/// OIDC virtual-site session cookie name (isolated from regular sites).
pub const OIDC_SESSION_COOKIE: &str = "gately_oidc";
/// One-time TOTP step cookie name for the OIDC virtual login site.
pub const OIDC_TOTP_COOKIE: &str = "gately_oidc_totp";
/// Query parameter carrying the signed re-authentication marker.
pub const REAUTH_PARAM: &str = "gately_reauth";

/// Authorization code lifetime (2 minutes, single-use).
pub const CODE_TTL_SECS: u64 = 120;
/// Access token lifetime (1 hour).
pub const ACCESS_TOKEN_TTL_SECS: u64 = 3600;
/// ID token lifetime (1 hour).
pub const ID_TOKEN_TTL_SECS: u64 = 3600;
/// Refresh token fixed lifetime from initial issuance (30 days).
pub const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;
/// Re-authentication marker lifetime (30 minutes).
pub const REAUTH_TTL_SECS: u64 = 30 * 60;
/// Maximum accepted form body size at OIDC endpoints (64 KiB).
pub const MAX_FORM_BYTES: usize = 64 * 1024;
/// Minimum plaintext client secret length for confidential clients.
pub const MIN_CLIENT_SECRET_LEN: usize = 16;
/// Maximum plaintext client secret length (bcrypt's 72-byte limit).
pub const MAX_CLIENT_SECRET_BYTES: usize = 72;
/// Length of a freshly generated random client secret (32 bytes base64url = 43 chars).
pub const GENERATED_SECRET_LEN: usize = 43;

/// Supported OIDC scopes (in canonical order; `openid` is always first).
pub const SUPPORTED_SCOPES: [&str; 5] = ["openid", "profile", "email", "groups", "offline_access"];

/// Top-level OIDC settings (`webservice.json` -> `settings.oidc`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct OidcSettings {
    /// Whether the built-in OIDC provider is enabled.
    pub enable: bool,
    /// Issuer URL containing only scheme, host, and optional port
    /// (e.g. `https://auth.example.com` or `https://auth.example.com:8443`).
    pub issuer: String,
    /// Registered OIDC relying-party clients.
    pub clients: Vec<OidcClient>,
    /// PKCS#8 PEM-encoded 2048-bit RSA private signing key; never returned by APIs.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signing_key: String,
}

/// One registered OIDC client (relying party).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct OidcClient {
    /// Client ID (`[A-Za-z0-9._~-]`).
    pub id: String,
    /// Display name shown on the OIDC login page.
    pub name: String,
    /// Bcrypt hash of the client secret; masked on read, empty for public clients.
    pub secret: String,
    /// Public client (no secret, PKCE S256 mandatory, no refresh tokens).
    pub public: bool,
    /// Replace the refresh token after each successful confidential-client exchange.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rotate_refresh_tokens: bool,
    /// Exact verbatim callback URLs allowed for `redirect_uri`.
    pub redirect_uris: Vec<String>,
    /// Allowed shared users (`<username>` or `group:<groupname>`); empty = all shared users.
    pub allow: Vec<String>,
    /// Optional administrator note.
    pub remark: String,
}

impl OidcSettings {
    /// Returns a copy safe to expose in API responses: `signing_key` is
    /// cleared (omitted from JSON) and confidential client secrets are
    /// replaced with `********`.
    pub fn redacted(&self) -> Self {
        Self {
            enable: self.enable,
            issuer: self.issuer.clone(),
            clients: self.clients.iter().map(OidcClient::redacted).collect(),
            signing_key: String::new(),
        }
    }

    /// Finds a registered client by exact `client_id`.
    pub fn find_client(&self, id: &str) -> Option<&OidcClient> {
        self.clients.iter().find(|client| client.id == id)
    }
}

impl OidcClient {
    /// Returns a copy of the client with its secret masked for API reads.
    pub fn redacted(&self) -> Self {
        let secret = if self.public || self.secret.is_empty() {
            String::new()
        } else {
            SECRET_MASK.to_owned()
        };
        Self {
            id: self.id.clone(),
            name: self.name.clone(),
            secret,
            public: self.public,
            rotate_refresh_tokens: self.rotate_refresh_tokens,
            redirect_uris: self.redirect_uris.clone(),
            allow: self.allow.clone(),
            remark: self.remark.clone(),
        }
    }

    /// Returns whether `user` is permitted to sign in to this client.
    /// An empty allow-list permits all shared users.
    pub fn allows_user(&self, user: &AuthUser) -> bool {
        if self.allow.is_empty() {
            return true;
        }
        self.allow.iter().any(|entry| {
            if let Some(group) = entry.strip_prefix("group:") {
                user.groups.iter().any(|g| g == group)
            } else {
                entry == &user.name
            }
        })
    }

    /// Exact verbatim check against registered `redirect_uris`.
    pub fn has_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris
            .iter()
            .any(|registered| registered == uri)
    }

    /// Checks whether `uri` is permitted as a `post_logout_redirect_uri`:
    /// either an exact match in `redirect_uris` or sharing the same origin
    /// (scheme, case-insensitive host, and effective port) as any registered
    /// redirect URI.
    pub fn allows_post_logout_uri(&self, uri: &str) -> bool {
        if self.has_redirect_uri(uri) {
            return true;
        }
        let Some(target_origin) = uri_origin(uri) else {
            return false;
        };
        self.redirect_uris
            .iter()
            .filter_map(|registered| uri_origin(registered))
            .any(|origin| origin == target_origin)
    }

    /// Verifies a plaintext client secret against this confidential client's
    /// bcrypt hash. Always returns `false` for public clients.
    pub fn verify_secret(&self, plaintext: &str) -> bool {
        if self.public || self.secret.is_empty() || plaintext.is_empty() {
            return false;
        }
        if !self.secret.starts_with("$2") {
            return false;
        }
        matches!(bcrypt::verify(plaintext, &self.secret), Ok(true))
    }
}

/// Generates a cryptographically random 43-character base64url client secret
/// (256 bits of entropy).
pub fn generate_client_secret() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS randomness unavailable");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generates a cryptographically random base64url token with 256 bits of entropy.
pub(crate) fn random_token() -> String {
    generate_client_secret()
}

/// Extracts `(lowercase_scheme, lowercase_host, effective_port)` for same-origin
/// checks on `http://` and `https://` URIs.
pub(crate) fn uri_origin(uri: &str) -> Option<(String, String, u16)> {
    if uri
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let (scheme, rest) = uri.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    if host.is_empty() {
        return None;
    }
    Some((
        scheme_lower,
        host.to_ascii_lowercase(),
        port.unwrap_or(default_port),
    ))
}

/// Splits an authority `host[:port]` (handling bracketed IPv6 literals).
pub(crate) fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let tail = &authority[close + 1..];
        if tail.is_empty() {
            return Some((host, None));
        }
        let port_str = tail.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host, Some(port)));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty()
                || host.contains(':')
                || port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            Some((host, Some(port)))
        }
        None => Some((authority, None)),
    }
}
