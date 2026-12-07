//! Built-in OpenID Connect (OIDC) Single Sign-On Provider (WP-56).
//!
//! Exposes FerrumGate's WP-24 shared users (`authUsers`) as an OpenID Connect
//! Identity Provider for external applications such as Gitea, Grafana, and
//! OpenList.
//!
//! Endpoints served on the configured `issuer` host:
//! - `/.well-known/openid-configuration` — Discovery document (CORS enabled)
//! - `/__gately_oidc/jwks` — Public RSA JWK Set (CORS enabled)
//! - `/__gately_oidc/authorize` — Authorization Code + PKCE S256 endpoint
//! - `/__gately_oidc/token` — Token & Refresh endpoint (CORS enabled, 64 KiB cap)
//! - `/__gately_oidc/revoke` — Confidential client refresh- and access-token revocation over HTTPS
//! - `/__gately_oidc/userinfo` — Bearer RS256 UserInfo endpoint (CORS enabled)
//! - `/__gately_oidc/logout` — RP-Initiated Logout endpoint
//! - `/__gately_oidc/login` — Virtual-site login page for shared users (+ TOTP & SSO)
#![forbid(unsafe_code)]

pub mod authorize;
pub mod discovery;
pub mod jwt;
pub mod keys;
pub mod logout;
pub mod model;
pub mod revocation;
pub mod token;
pub mod userinfo;
pub mod validate;

use std::net::IpAddr;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

/// RFC 3986 unreserved characters (`A-Z a-z 0-9 - . _ ~`) stay unencoded in
/// query parameter names and values.
const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
use serde_json::{Value, json};

use crate::web::access::DenyReason;
use crate::web::auth::login_page::{LoginPage, safe_next};
use crate::web::auth::reserve::Reserve;
use crate::web::auth::session::{self, OneTimeTokens, Scope};
use crate::web::auth::shared::{AuthUser, check_password, cred_fingerprint, sso_for};
use crate::web::auth::totp_step;
use crate::web::auth::{SESSION_TTL, SSO_COOKIE, TOTP_COOKIE_TTL};

use authorize::sign_reauth_token;
use keys::{KeyError, KeyPair};
use model::{
    AUTHORIZE_PATH, DISCOVERY_PATH, INTROSPECTION_PATH, JWKS_PATH, LOGIN_PATH, LOGOUT_PATH,
    MAX_FORM_BYTES, OIDC_PATH, OIDC_SESSION_COOKIE, OIDC_TOTP_COOKIE, OidcSettings, REAUTH_PARAM,
    REVOKE_PATH, TOKEN_PATH, USERINFO_PATH,
};
use revocation::Revocation;
use validate::{ParsedIssuer, parse_issuer};

/// Returns whether `path` is one of the OIDC protocol paths handled on the
/// issuer host (`/.well-known/openid-configuration` or `/__gately_oidc*`).
pub fn is_oidc_protocol_path(path: &str) -> bool {
    path == DISCOVERY_PATH || path == OIDC_PATH || path.starts_with("/__gately_oidc/")
}

/// Incoming HTTP request view for [`OidcProvider::handle`].
#[derive(Clone, Debug)]
pub struct OidcRequest<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
    pub body: &'a [u8],
    pub is_tls: bool,
    pub peer_ip: IpAddr,
    pub from_trusted_proxy: bool,
    pub now: SystemTime,
}

impl<'a> OidcRequest<'a> {
    /// Looks up the first header matching `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    /// Parses all `Cookie` headers into `(name, value)` pairs.
    pub fn cookies(&self) -> Vec<(&'a str, &'a str)> {
        let mut out = Vec::new();
        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            for part in value.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    out.push((k.trim(), v.trim()));
                }
            }
        }
        out
    }

    /// Origin header falling back to Referer (used for login form CSRF checks).
    pub fn origin_or_referer(&self) -> Option<&'a str> {
        self.header("origin").or_else(|| self.header("referer"))
    }
}

/// HTTP response produced by [`OidcProvider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl OidcResponse {
    /// Looks up the first response header matching `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns all `Set-Cookie` header values on this response.
    pub fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Returns the response body decoded as UTF-8 (lossy).
    pub fn body_str(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    /// Parses the response body as JSON.
    pub fn json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }

    /// Converts into a `hyper::Response<Full<Bytes>>`.
    pub fn into_hyper_response(self) -> Response<Full<Bytes>> {
        let mut builder = Response::builder()
            .status(StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
        for (name, value) in self.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&value),
            ) {
                builder = builder.header(hn, hv);
            }
        }
        builder
            .body(Full::new(Bytes::from(self.body)))
            .expect("valid hyper response")
    }

    pub(crate) fn html(status: u16, body: String) -> Self {
        Self {
            status,
            headers: vec![
                (
                    "Content-Type".to_owned(),
                    "text/html; charset=utf-8".to_owned(),
                ),
                ("Cache-Control".to_owned(), "no-store".to_owned()),
            ],
            body: body.into_bytes(),
        }
    }

    pub(crate) fn redirect(location: String, set_cookies: Vec<String>) -> Self {
        let mut headers = vec![
            ("Location".to_owned(), location),
            ("Cache-Control".to_owned(), "no-store".to_owned()),
        ];
        for cookie in set_cookies {
            headers.push(("Set-Cookie".to_owned(), cookie));
        }
        Self {
            status: 302,
            headers,
            body: Vec::new(),
        }
    }

    pub(crate) fn method_not_allowed(allow: &str) -> Self {
        Self {
            status: 405,
            headers: vec![
                ("Allow".to_owned(), allow.to_owned()),
                (
                    "Content-Type".to_owned(),
                    "text/plain; charset=utf-8".to_owned(),
                ),
            ],
            body: b"method not allowed".to_vec(),
        }
    }

    pub(crate) fn not_found() -> Self {
        Self {
            status: 404,
            headers: vec![(
                "Content-Type".to_owned(),
                "text/plain; charset=utf-8".to_owned(),
            )],
            body: b"not found".to_vec(),
        }
    }
}

/// Resolved shared-user login session on the OIDC provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSession {
    pub user: AuthUser,
    pub auth_time: i64,
    pub from_sso: bool,
}

/// Snapshot of mutable OIDC provider configuration & user directory.
pub struct OidcState {
    pub settings: OidcSettings,
    pub parsed_issuer: Option<ParsedIssuer>,
    pub key_pair: Option<Arc<KeyPair>>,
    pub auth_secret: Vec<u8>,
    pub auth_users: Vec<AuthUser>,
    pub sso_domains: Vec<String>,
    pub login_page: LoginPage,
}

/// Built-in OIDC Identity Provider (WP-56).
///
/// Owns configuration state, RSA signing keys, WP-24 shared-user integration,
/// revocation index, login rate-limit reserve, and one-time TOTP step tokens.
pub struct OidcProvider {
    state: RwLock<OidcState>,
    revocation: Arc<Revocation>,
    reserve: Arc<Reserve>,
    totp_tokens: OneTimeTokens,
}

impl OidcProvider {
    /// Creates a new `OidcProvider` from validated [`OidcSettings`] and WP-24
    /// authentication inputs (`auth_secret`, `auth_users`, `sso_domains`).
    ///
    /// If `settings.enable` is true and `settings.signing_key` is empty, a
    /// 2048-bit RSA key pair is generated automatically.
    pub fn new(
        mut settings: OidcSettings,
        auth_secret: Vec<u8>,
        auth_users: Vec<AuthUser>,
        sso_domains: Vec<String>,
    ) -> Result<Self, KeyError> {
        let parsed_issuer = if settings.issuer.trim().is_empty() {
            None
        } else {
            parse_issuer(&settings.issuer).ok()
        };
        let key_pair = load_or_generate_key(&mut settings)?;
        Ok(Self {
            state: RwLock::new(OidcState {
                settings,
                parsed_issuer,
                key_pair,
                auth_secret,
                auth_users,
                sso_domains,
                login_page: LoginPage::default(),
            }),
            revocation: Arc::new(Revocation::new()),
            reserve: Arc::new(Reserve::new()),
            totp_tokens: OneTimeTokens::new(),
        })
    }

    /// Updates OIDC settings, shared users, and SSO domains atomically,
    /// immediately revoking tokens/codes affected by user credential/name
    /// changes, deletions, allow-list removals, or client deletions.
    pub fn update_state(
        &self,
        mut new_settings: OidcSettings,
        new_users: Vec<AuthUser>,
        new_sso_domains: Vec<String>,
        now: SystemTime,
    ) -> Result<(), KeyError> {
        let parsed_issuer = if new_settings.issuer.trim().is_empty() {
            None
        } else {
            parse_issuer(&new_settings.issuer).ok()
        };
        let key_pair = load_or_generate_key(&mut new_settings)?;
        let mut guard = self.write_state();
        self.revocation.sync_config_diff(
            &guard.auth_users,
            &new_users,
            &guard.settings.clients,
            &new_settings.clients,
            &guard.auth_secret,
            unix_seconds(now),
        );
        guard.settings = new_settings;
        guard.parsed_issuer = parsed_issuer;
        guard.key_pair = key_pair;
        guard.auth_users = new_users;
        guard.sso_domains = new_sso_domains;
        Ok(())
    }

    /// Returns the revocation index (shared across handlers and callers).
    pub fn revocation(&self) -> &Arc<Revocation> {
        &self.revocation
    }

    /// Returns the active RSA signing key pair, if loaded.
    pub fn key_pair(&self) -> Option<Arc<KeyPair>> {
        self.read_state().key_pair.clone()
    }

    /// Returns the redacted OIDC settings view safe for API responses.
    pub fn settings_redacted(&self) -> OidcSettings {
        self.read_state().settings.redacted()
    }

    pub(crate) fn matches_configuration(
        &self,
        settings: &OidcSettings,
        auth_secret: &[u8],
        users: &[AuthUser],
    ) -> bool {
        let state = self.read_state();
        &state.settings == settings && state.auth_secret == auth_secret && state.auth_users == users
    }

    pub(crate) fn accepts_tls_port(&self, port: u16) -> bool {
        self.read_state()
            .parsed_issuer
            .as_ref()
            .is_some_and(|issuer| issuer.effective_port() == port)
    }

    /// Returns whether this request targets an OIDC protocol path on the
    /// configured `issuer` host while OIDC is enabled.
    pub fn matches_request(&self, host: &str, path: &str) -> bool {
        let guard = self.read_state();
        if !guard.settings.enable {
            return false;
        }
        let Some(issuer) = guard.parsed_issuer.as_ref() else {
            return false;
        };
        issuer.matches_host_header(host) && is_oidc_protocol_path(path)
    }

    /// Determines whether the request arrived over HTTPS — either directly via
    /// TLS, or via `X-Forwarded-Proto: https` from a local/private peer or a
    /// trusted PROXY-protocol connection. Public peers cannot spoof this header.
    pub fn is_effective_https(req: &OidcRequest<'_>) -> bool {
        if req.is_tls {
            return true;
        }
        let trusted_source = req.from_trusted_proxy || is_local_or_private_ip(req.peer_ip);
        if !trusted_source {
            return false;
        }
        req.header("x-forwarded-proto")
            .and_then(|v| v.split(',').next())
            .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
    }

    /// Listener-level dispatch helper (WP-56 §3.3): when the issuer domain also
    /// matches a configured site, `site_access_check` runs FIRST so site IP
    /// lists, country filtering, bans, or rate limits cannot be bypassed via
    /// OIDC protocol paths.
    pub fn handle_with_site_access<F>(
        &self,
        req: &OidcRequest<'_>,
        site_access_check: F,
    ) -> Option<OidcResponse>
    where
        F: FnOnce() -> Result<(), DenyReason>,
    {
        if !self.matches_request(req.host, req.path) {
            return None;
        }
        if let Err(reason) = site_access_check() {
            let body = format!("access denied ({reason:?})");
            return Some(OidcResponse {
                status: 403,
                headers: vec![(
                    "Content-Type".to_owned(),
                    "text/plain; charset=utf-8".to_owned(),
                )],
                body: body.into_bytes(),
            });
        }
        self.handle(req)
    }

    /// Handles an incoming request if it matches the issuer host and an OIDC
    /// protocol path; returns `None` if the request should continue to normal
    /// site routing.
    pub fn handle(&self, req: &OidcRequest<'_>) -> Option<OidcResponse> {
        let guard = self.read_state();
        if !guard.settings.enable {
            return None;
        }
        let issuer = guard.parsed_issuer.as_ref()?;
        if !issuer.matches_host_header(req.host) || !is_oidc_protocol_path(req.path) {
            return None;
        }

        // HTTPS enforcement when the issuer scheme is `https`.
        if issuer.is_https() && !Self::is_effective_https(req) {
            if matches!(req.method, "GET" | "HEAD") && req.path != INTROSPECTION_PATH {
                let mut target = format!("{}{}", issuer.canonical, req.path);
                if !req.query.is_empty() {
                    target.push('?');
                    target.push_str(req.query);
                }
                return Some(OidcResponse::redirect(target, Vec::new()));
            }
            let body = json!({
                "error": "invalid_request",
                "error_description": "HTTPS is required for OIDC endpoints",
            });
            return Some(OidcResponse {
                status: 403,
                headers: vec![
                    (
                        "Content-Type".to_owned(),
                        "application/json; charset=utf-8".to_owned(),
                    ),
                    ("Cache-Control".to_owned(), "no-store".to_owned()),
                ],
                body: serde_json::to_vec(&body).unwrap_or_default(),
            });
        }

        let Some(key_pair) = guard.key_pair.as_ref() else {
            return Some(OidcResponse {
                status: 500,
                headers: vec![(
                    "Content-Type".to_owned(),
                    "text/plain; charset=utf-8".to_owned(),
                )],
                body: b"OIDC signing key unavailable".to_vec(),
            });
        };

        let response = match req.path {
            DISCOVERY_PATH => discovery::handle_discovery(req, &issuer.canonical),
            JWKS_PATH => discovery::handle_jwks(req, key_pair),
            AUTHORIZE_PATH => {
                let session = resolve_session_from_state(&guard, issuer, req);
                authorize::handle_authorize(req, &guard, &self.revocation, session)
            }
            TOKEN_PATH => {
                token::handle_token(req, &guard, key_pair, &issuer.canonical, &self.revocation)
            }
            REVOKE_PATH if issuer.is_https() => token::handle_revoke(
                req,
                &guard.settings.clients,
                key_pair,
                &issuer.canonical,
                &self.revocation,
            ),
            INTROSPECTION_PATH if issuer.is_https() => {
                let mut response = token::handle_introspection(
                    req,
                    &guard,
                    key_pair,
                    &issuer.canonical,
                    &self.revocation,
                );
                // Introspection uses confidential client credentials over a back channel.
                response
                    .headers
                    .retain(|(name, _)| !name.starts_with("Access-Control-"));
                response
            }
            USERINFO_PATH => userinfo::handle_userinfo(
                req,
                &guard,
                key_pair,
                &issuer.canonical,
                &self.revocation,
            ),
            LOGOUT_PATH => logout::handle_logout(req, &guard, key_pair, issuer),
            LOGIN_PATH => self.handle_login(&guard, issuer, req),
            _ => OidcResponse::not_found(),
        };

        Some(response)
    }

    /// Resolves the active shared-user session for `req` (checking both the
    /// OIDC cookie `gately_oidc` and, when applicable, the parent SSO cookie
    /// `gately_sso`, choosing whichever logged in most recently).
    pub fn resolve_session(&self, req: &OidcRequest<'_>) -> Option<ResolvedSession> {
        let guard = self.read_state();
        let issuer = guard.parsed_issuer.as_ref()?;
        resolve_session_from_state(&guard, issuer, req)
    }

    /// Virtual-site login page (`/__gately_oidc/login`) for shared users only.
    fn handle_login(
        &self,
        state: &OidcState,
        issuer: &ParsedIssuer,
        req: &OidcRequest<'_>,
    ) -> OidcResponse {
        match req.method {
            "GET" => {
                let query = parse_query_params(req.query);
                let get = |k: &str| {
                    query
                        .iter()
                        .find(|(name, _)| name == k)
                        .map_or("", |(_, v)| v.as_str())
                };
                let next = safe_next(get("next"));
                let client_id = get("client_id");
                let reauth = get("reauth") == "1";
                let client_name = state
                    .settings
                    .find_client(client_id)
                    .map(|c| {
                        if c.name.is_empty() {
                            c.id.as_str()
                        } else {
                            c.name.as_str()
                        }
                    })
                    .unwrap_or("");
                let need_code = state.auth_users.iter().any(AuthUser::has_totp);
                let html = render_oidc_login_page(
                    &state.login_page,
                    client_name,
                    client_id,
                    reauth,
                    None,
                    need_code,
                    &issuer.host,
                    next,
                );
                OidcResponse::html(200, html)
            }
            "POST" => self.handle_login_post(state, issuer, req),
            _ => OidcResponse::method_not_allowed("GET, POST"),
        }
    }

    fn handle_login_post(
        &self,
        state: &OidcState,
        issuer: &ParsedIssuer,
        req: &OidcRequest<'_>,
    ) -> OidcResponse {
        if req.body.len() > MAX_FORM_BYTES {
            return OidcResponse::html(413, "请求体过大".to_owned());
        }

        let same_origin = req
            .origin_or_referer()
            .and_then(model::uri_origin)
            .is_some_and(|(scheme, host, port)| {
                scheme == issuer.scheme && host == issuer.host && port == issuer.effective_port()
            });
        if !same_origin {
            let html = render_oidc_login_page(
                &state.login_page,
                "",
                "",
                false,
                Some("跨站提交被拒绝"),
                false,
                &issuer.host,
                "/",
            );
            return OidcResponse::html(403, html);
        }

        let form = parse_form_params(req.body);
        let get = |k: &str| {
            form.iter()
                .find(|(name, _)| name == k)
                .map_or("", |(_, v)| v.as_str())
        };
        let username = get("username");
        let password = get("password");
        let code = get("code");
        let next = safe_next(get("next"));
        let client_id = get("client_id");
        let reauth = get("reauth") == "1";

        let client_name = state
            .settings
            .find_client(client_id)
            .map(|c| {
                if c.name.is_empty() {
                    c.id.as_str()
                } else {
                    c.name.as_str()
                }
            })
            .unwrap_or("");
        let need_code = state.auth_users.iter().any(AuthUser::has_totp);

        // Step 2: TOTP verification when the one-time TOTP cookie is present.
        let cookies = req.cookies();
        let totp_token = cookies
            .iter()
            .find(|(name, _)| *name == OIDC_TOTP_COOKIE)
            .map(|(_, v)| *v);
        if !code.is_empty()
            && let Some(token) = totp_token
        {
            let verified = if self
                .totp_tokens
                .consume(token, username, &issuer.host, req.now)
            {
                state
                    .auth_users
                    .iter()
                    .find(|u| u.name == username)
                    .filter(|u| {
                        u.has_totp()
                            && totp_step::verify_code(
                                &u.totp_secret,
                                code,
                                unix_seconds(req.now).max(0) as u64,
                            )
                    })
            } else {
                None
            };
            return match verified {
                Some(user) => {
                    let mut resp = self
                        .issue_login_success(state, issuer, user, next, client_id, reauth, req.now);
                    let secure = if issuer.is_https() { "; Secure" } else { "" };
                    resp.headers.push((
                        "Set-Cookie".to_owned(),
                        format!(
                            "{OIDC_TOTP_COOKIE}=; Path={LOGIN_PATH}; HttpOnly; Max-Age=0{secure}"
                        ),
                    ));
                    resp
                }
                None => {
                    self.reserve.record_failure(req.peer_ip, Instant::now());
                    let html = render_oidc_login_page(
                        &state.login_page,
                        client_name,
                        client_id,
                        reauth,
                        Some("验证码错误"),
                        true,
                        &issuer.host,
                        next,
                    );
                    OidcResponse::html(401, html)
                }
            };
        }

        // Rate-limit reservation gates before bcrypt work.
        if self.reserve.locked(req.peer_ip, Instant::now()) {
            let html = render_oidc_login_page(
                &state.login_page,
                client_name,
                client_id,
                reauth,
                Some("尝试次数过多，请稍后再试"),
                need_code,
                &issuer.host,
                next,
            );
            return OidcResponse::html(429, html);
        }
        let Some(slot) = self.reserve.try_acquire(req.peer_ip) else {
            return OidcResponse::html(503, "服务繁忙，请稍后再试".to_owned());
        };

        // Shared users ONLY (site-local users never authenticate for OIDC).
        if let Some(user) = check_password(&state.auth_users, username, password) {
            drop(slot);
            return self
                .issue_login_success(state, issuer, &user, next, client_id, reauth, req.now);
        }

        // Check TOTP-enabled shared user password.
        let totp_user = state.auth_users.iter().find(|u| {
            u.name == username
                && u.has_totp()
                && matches!(bcrypt::verify(password, &u.password), Ok(true))
        });
        drop(slot);

        if let Some(user) = totp_user {
            // If the user submitted both password and a valid TOTP code on a single
            // form submission, verify immediately; otherwise move to step 2 with a
            // one-time TOTP cookie.
            if !code.is_empty()
                && totp_step::verify_code(
                    &user.totp_secret,
                    code,
                    unix_seconds(req.now).max(0) as u64,
                )
            {
                return self
                    .issue_login_success(state, issuer, user, next, client_id, reauth, req.now);
            }
            let one_time = self.totp_tokens.issue(&user.name, &issuer.host, req.now);
            let secure = if issuer.is_https() { "; Secure" } else { "" };
            let html = render_oidc_login_page(
                &state.login_page,
                client_name,
                client_id,
                reauth,
                Some("请输入两步验证码"),
                true,
                &issuer.host,
                next,
            );
            let mut resp = OidcResponse::html(200, html);
            resp.headers.push((
                "Set-Cookie".to_owned(),
                format!(
                    "{OIDC_TOTP_COOKIE}={one_time}; Path={LOGIN_PATH}; HttpOnly; Max-Age={TOTP_COOKIE_TTL}{secure}"
                ),
            ));
            return resp;
        }

        self.reserve.record_failure(req.peer_ip, Instant::now());
        let html = render_oidc_login_page(
            &state.login_page,
            client_name,
            client_id,
            reauth,
            Some("用户名或密码错误"),
            need_code,
            &issuer.host,
            next,
        );
        OidcResponse::html(401, html)
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_login_success(
        &self,
        state: &OidcState,
        issuer: &ParsedIssuer,
        user: &AuthUser,
        next: &str,
        client_id: &str,
        reauth: bool,
        now: SystemTime,
    ) -> OidcResponse {
        let now_secs = unix_seconds(now);
        let fp = cred_fingerprint(&state.auth_secret, user);
        let secure_attr = if issuer.is_https() { "; Secure" } else { "" };

        let oidc_cookie_val = session::issue(
            &state.auth_secret,
            &user.name,
            &issuer.host,
            Scope::Site,
            &fp,
            now,
        );
        let mut set_cookies = vec![format!(
            "{OIDC_SESSION_COOKIE}={oidc_cookie_val}; Path=/; HttpOnly; Max-Age={SESSION_TTL}; SameSite=Lax{secure_attr}"
        )];

        // If the issuer host lies inside a configured SSO domain, also issue the
        // parent-domain `gately_sso` cookie so OIDC logins seamlessly cover SSO sites.
        if let Some(sso_domain) = sso_for(&state.sso_domains, &issuer.host) {
            let sso_val = session::issue(
                &state.auth_secret,
                &user.name,
                &issuer.host,
                Scope::Sso(sso_domain.clone()),
                &fp,
                now,
            );
            set_cookies.push(format!(
                "{SSO_COOKIE}={sso_val}; Domain={sso_domain}; Path=/; HttpOnly; Max-Age={SESSION_TTL}; SameSite=Lax{secure_attr}"
            ));
        }

        let target = if reauth && next.starts_with(AUTHORIZE_PATH) {
            let effective_client_id = if !client_id.is_empty() {
                client_id.to_owned()
            } else {
                extract_query_param(next, "client_id").unwrap_or_default()
            };
            if !effective_client_id.is_empty() {
                let marker = sign_reauth_token(
                    &state.auth_secret,
                    &user.id,
                    &effective_client_id,
                    now_secs,
                    now_secs,
                );
                append_query_params(next, &[(REAUTH_PARAM, marker.as_str())])
            } else {
                next.to_owned()
            }
        } else {
            next.to_owned()
        };

        OidcResponse::redirect(target, set_cookies)
    }

    fn read_state(&self) -> RwLockReadGuard<'_, OidcState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, OidcState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn load_or_generate_key(settings: &mut OidcSettings) -> Result<Option<Arc<KeyPair>>, KeyError> {
    let trimmed = settings.signing_key.trim();
    if !trimmed.is_empty() {
        let pair = KeyPair::from_pem(trimmed)?;
        return Ok(Some(Arc::new(pair)));
    }
    if settings.enable {
        let pair = KeyPair::generate()?;
        settings.signing_key = pair.to_pem();
        return Ok(Some(Arc::new(pair)));
    }
    Ok(None)
}

/// Resolves the most recently authenticated valid shared-user session across
/// `gately_oidc` and (when inside an SSO domain) `gately_sso`.
fn resolve_session_from_state(
    state: &OidcState,
    issuer: &ParsedIssuer,
    req: &OidcRequest<'_>,
) -> Option<ResolvedSession> {
    let cookies = req.cookies();
    let sso_domain = sso_for(&state.sso_domains, &issuer.host);

    let mut best: Option<ResolvedSession> = None;

    for (name, value) in cookies {
        let is_oidc = name == OIDC_SESSION_COOKIE;
        let is_sso = name == SSO_COOKIE && sso_domain.is_some();
        if !is_oidc && !is_sso {
            continue;
        }
        let Some(sess) = session::verify(&state.auth_secret, value, &issuer.host, req.now) else {
            continue;
        };
        if is_sso && !matches!(sess.s, Scope::Sso(_)) {
            continue;
        }
        if is_oidc && !matches!(sess.s, Scope::Site) {
            continue;
        }
        let Some(user) = state.auth_users.iter().find(|u| u.name == sess.u) else {
            continue;
        };
        // Credential fingerprint must match (password or TOTP change invalidates session).
        if sess.c != cred_fingerprint(&state.auth_secret, user) {
            continue;
        }
        let auth_time = sess.e.saturating_sub(SESSION_TTL as i64);
        let candidate = ResolvedSession {
            user: user.clone(),
            auth_time,
            from_sso: is_sso,
        };
        if best
            .as_ref()
            .is_none_or(|prev| candidate.auth_time > prev.auth_time)
        {
            best = Some(candidate);
        }
    }

    best
}

#[allow(clippy::too_many_arguments)]
fn render_oidc_login_page(
    page: &LoginPage,
    client_name: &str,
    client_id: &str,
    reauth: bool,
    error: Option<&str>,
    need_code: bool,
    shown_host: &str,
    next: &str,
) -> String {
    let title = if !client_name.is_empty() {
        format!("登录到 {client_name}")
    } else if !page.title.is_empty() {
        page.title.clone()
    } else {
        "请登录".to_owned()
    };
    let description = if !page.description.is_empty() {
        page.description.as_str()
    } else {
        "请使用共享用户账号登录。"
    };
    let mut out = String::with_capacity(2048);
    out.push_str("<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>");
    out.push_str(&html_escape(&title));
    out.push_str("</title>\n</head>\n<body>\n<main>\n<h1>");
    out.push_str(&html_escape(&title));
    out.push_str("</h1>\n<p class=\"desc\">");
    out.push_str(&html_escape(description));
    out.push_str("</p>\n");
    if let Some(msg) = error {
        out.push_str("<p class=\"error\" role=\"alert\">");
        out.push_str(&html_escape(msg));
        out.push_str("</p>\n");
    }
    out.push_str("<form method=\"post\" action=\"");
    out.push_str(LOGIN_PATH);
    out.push_str("\">\n<input type=\"hidden\" name=\"next\" value=\"");
    out.push_str(&html_escape(next));
    out.push_str("\">\n");
    if !client_id.is_empty() {
        out.push_str("<input type=\"hidden\" name=\"client_id\" value=\"");
        out.push_str(&html_escape(client_id));
        out.push_str("\">\n");
    }
    if reauth {
        out.push_str("<input type=\"hidden\" name=\"reauth\" value=\"1\">\n");
    }
    out.push_str(
        "<label>用户名\n<input name=\"username\" autocomplete=\"username\" required></label>\n",
    );
    out.push_str("<label>密码\n<input type=\"password\" name=\"password\" autocomplete=\"current-password\" required></label>\n");
    if need_code {
        out.push_str("<label>验证码\n<input name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\"></label>\n");
    }
    out.push_str("<button type=\"submit\">登录</button>\n</form>\n</main>\n");
    if !page.hide_footer {
        out.push_str("<footer>");
        out.push_str(&html_escape(shown_host));
        out.push_str(" · FerrumGate</footer>\n");
    }
    out.push_str("</body>\n</html>\n");
    out
}

/// Checks whether `ip` is loopback, private (RFC 1918 / ULA), link-local, or CGNAT.
pub(crate) fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback() || (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

pub(crate) fn cors_preflight_response(allow_methods: &str) -> OidcResponse {
    OidcResponse {
        status: 204,
        headers: vec![
            ("Access-Control-Allow-Origin".to_owned(), "*".to_owned()),
            (
                "Access-Control-Allow-Methods".to_owned(),
                allow_methods.to_owned(),
            ),
            (
                "Access-Control-Allow-Headers".to_owned(),
                "Authorization, Content-Type".to_owned(),
            ),
            ("Access-Control-Max-Age".to_owned(), "86400".to_owned()),
        ],
        body: Vec::new(),
    }
}

pub(crate) fn json_response_with_cors(
    status: u16,
    value: &Value,
    allow_methods: &str,
    cache_control: &str,
) -> OidcResponse {
    let body = serde_json::to_vec(value).unwrap_or_default();
    OidcResponse {
        status,
        headers: vec![
            (
                "Content-Type".to_owned(),
                "application/json; charset=utf-8".to_owned(),
            ),
            ("Cache-Control".to_owned(), cache_control.to_owned()),
            ("Access-Control-Allow-Origin".to_owned(), "*".to_owned()),
            (
                "Access-Control-Allow-Methods".to_owned(),
                allow_methods.to_owned(),
            ),
            (
                "Access-Control-Allow-Headers".to_owned(),
                "Authorization, Content-Type".to_owned(),
            ),
        ],
        body,
    }
}

pub(crate) fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

pub(crate) fn parse_query_params(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (decode_form_component(k), decode_form_component(v)),
            None => (decode_form_component(pair), String::new()),
        })
        .collect()
}

pub(crate) fn parse_form_params(body: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(body);
    parse_query_params(&text)
}

pub(crate) fn decode_form_component(input: &str) -> String {
    let replaced = input.replace('+', " ");
    percent_encoding::percent_decode_str(&replaced)
        .decode_utf8_lossy()
        .into_owned()
}

pub(crate) fn percent_encode_query(input: &str) -> String {
    utf8_percent_encode(input, QUERY_ENCODE_SET).to_string()
}

pub(crate) fn append_query_params(base: &str, params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return base.to_owned();
    }
    let mut out = String::from(base);
    let mut sep = if base.contains('?') { '&' } else { '?' };
    for (k, v) in params {
        out.push(sep);
        out.push_str(&percent_encode_query(k));
        out.push('=');
        out.push_str(&percent_encode_query(v));
        sep = '&';
    }
    out
}

fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    parse_query_params(query)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

pub(crate) fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}
