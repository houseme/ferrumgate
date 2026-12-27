//! WP-24 steps 5-9 skeletons: the HTTP basic check, the TOTP step, the
//! self-service password flow, the login page model, and the
//! authenticator glue. Batch 3 wires the reserved auth paths and the
//! login/logout handling into the forwarding pipeline: [`Authenticator::
//! handle_auth_path`] answers every request under [`AUTH_PATH`] when a
//! site enables web authentication, and `proxy::forward` dispatches
//! basic/web session checks ahead of the per-site option transforms.
#![allow(dead_code)]

pub mod basic;
pub mod forward_auth;
pub mod login_page;
pub mod oauth;
pub mod passkey;
pub mod password;
pub mod reserve;
pub mod scope;
pub mod session;
pub mod shared;
pub mod totp_step;
pub mod trust;
pub mod users;

/// The authentication reserve path every auth interaction lives under.
pub const AUTH_PATH: &str = "/__gately_auth";
/// Signed sessions live for seven days.
pub const SESSION_TTL: u64 = 7 * 24 * 3600;
/// The single-sign-on parent-domain cookie name.
pub const SSO_COOKIE: &str = "gately_sso";
/// The cookie carrying the one-time token between the password step and
/// the verification-code step (scoped to the auth path, short-lived).
pub const TOTP_COOKIE: &str = "gately_totp";
/// Lifetime of the one-time TOTP step token cookie.
pub const TOTP_COOKIE_TTL: u64 = 600;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fg_core::events::{Event, EventBus, Kind};

use crate::web::auth::login_page::LoginPage;
use reserve::{Reserve, Slot};
use session::{OneTimeTokens, Scope, SiteSession};
use shared::{AuthUser, check_password, cred_fingerprint};
use users::verify_site_user;

/// The authenticator for one config generation: the signing secret, the
/// shared-user snapshot, the reservation state and the TOTP tokens.
pub struct Authenticator {
    secret: Vec<u8>,
    shared: Vec<AuthUser>,
    reserve: Arc<Reserve>,
    tokens: OneTimeTokens,
    events: EventBus,
    /// WP-25: the configured OAuth providers (empty = third-party login
    /// disabled); keys double as identity prefixes.
    providers: Vec<crate::web::auth::oauth::OAuthProvider>,
    /// WP-25: the 2-minute login tickets issued at the OAuth callback.
    tickets: crate::web::auth::oauth::flow::Tickets,
    // WP-25: the live PKCE verifiers, keyed by the signed state.
    pkce: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// WP-24 self-service password changes: runtime overrides applied on
    /// top of the generation's shared-user snapshot (name => new bcrypt
    /// hash). The durable save is the settings path's concern; the
    /// runtime effect -- the credential fingerprint changing, so existing
    /// sessions die -- is immediate.
    password_overrides: std::sync::Mutex<std::collections::HashMap<String, String>>,
    /// WP-24: the 60-second per-user change cooldown.
    cooldown: password::Cooldown,
    /// WP-24: the self-service switch (`selfServicePassword`).
    self_service: bool,
    /// WP-24 跨域 SSO: the configured parent domains; a shared-user
    /// login under one writes the `gately_sso` cookie.
    sso_domains: Vec<String>,
    /// WP-25 adminPass: validates up to 4 candidate `gately_admin`
    /// cookie values, returning the admin username when one is a live
    /// management session. Attached once at startup by the management
    /// plane; absent = the bridge is off.
    admin_bridge: std::sync::OnceLock<crate::dir_config::AdminBridgeValidator>,
    /// WP-25: the shared-user passkey manager (None = passkey login
    /// disabled for this generation).
    passkeys: Option<std::sync::Arc<passkey::SharedPasskeys>>,
    /// WP-24/25: where ssl.json lives; set for directory-mode sites so
    /// self-service changes persist durably.
    config_dir: Option<std::path::PathBuf>,
    /// WP-26 share links: redemptions per link key since startup (the
    /// counter resets on restart, matching the upstream semantics).
    share_uses: std::sync::Mutex<std::collections::HashMap<String, u32>>,
    /// WP-25 信任已登录用户: the 10-minute basic-auth trust cache.
    basic_trust: trust::BasicTrustCache,
    /// WP-25 认证标记: both layers share this key (empty = off).
    auth_marker_key: String,
    /// WP-25 第三方登录: the callback base (empty = the request host).
    oauth_callback_base: String,
}

impl Authenticator {
    pub fn new(secret: &[u8], shared: Vec<AuthUser>) -> Self {
        Self::with_events(secret, shared, EventBus::default())
    }

    /// Builds an authenticator that publishes password failures on the given bus.
    pub fn with_events(secret: &[u8], shared: Vec<AuthUser>, events: EventBus) -> Self {
        Self {
            secret: secret.to_vec(),
            shared,
            reserve: Arc::new(Reserve::new()),
            tokens: OneTimeTokens::new(),
            events,
            providers: Vec::new(),
            tickets: crate::web::auth::oauth::flow::Tickets::new(),
            pkce: std::sync::Mutex::new(std::collections::HashMap::new()),
            password_overrides: std::sync::Mutex::new(std::collections::HashMap::new()),
            cooldown: password::Cooldown::default(),
            self_service: false,
            sso_domains: Vec::new(),
            passkeys: None,
            config_dir: None,
            share_uses: std::sync::Mutex::new(std::collections::HashMap::new()),
            basic_trust: trust::BasicTrustCache::new(),
            auth_marker_key: String::new(),
            oauth_callback_base: String::new(),
            admin_bridge: std::sync::OnceLock::new(),
        }
    }

    /// Configures the OAuth providers (WP-25 third-party login).
    pub fn with_oauth_providers(
        mut self,
        providers: Vec<crate::web::auth::oauth::OAuthProvider>,
    ) -> Self {
        self.providers = providers;
        self
    }

    /// Enables the self-service password page (WP-24's
    /// `selfServicePassword` setting).
    pub fn with_self_service(mut self, enabled: bool) -> Self {
        self.self_service = enabled;
        self
    }

    /// Configures the SSO parent domains (WP-24 跨域 SSO).
    pub fn with_sso_domains(mut self, domains: Vec<String>) -> Self {
        self.sso_domains = domains;
        self
    }

    /// Hooks the management-session validator for the adminPass bridge
    /// (WP-25 后台登录免认证): the site auth accepts a live management
    /// session's `gately_admin` cookie as `gately:<username>`. Called
    /// once at startup by the management plane.
    pub fn attach_admin_bridge(&self, validator: crate::dir_config::AdminBridgeValidator) {
        let _ = self.admin_bridge.set(validator);
    }

    /// Attaches the shared-user passkey manager (WP-25 `passkeyLogin`).
    pub fn with_passkeys(mut self, passkeys: std::sync::Arc<passkey::SharedPasskeys>) -> Self {
        self.passkeys = Some(passkeys);
        self
    }

    /// Points the durable persistence at the configuration directory
    /// (self-service password changes and passkey registrations write
    /// back into ssl.json).
    pub fn with_config_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.config_dir = Some(dir);
        self
    }

    /// Persists the runtime shared-user state (password overrides and
    /// passkey credentials) into ssl.json — 0600, atomic replace. A
    /// missing config dir (TOML path / tests) skips the write.
    /// The webauthn credential id from its URL parameter: base64url
    /// (with or without padding), falling back to the raw bytes.
    fn decoded_credential_id(text: &str) -> Vec<u8> {
        use base64::Engine;
        for engine in [
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
        ] {
            if let Ok(bytes) = engine.decode(text) {
                return bytes;
            }
        }
        text.as_bytes().to_vec()
    }

    pub fn persist_shared_changes(&self) {
        let Some(dir) = &self.config_dir else {
            return;
        };
        let overrides = self.password_overrides.lock().expect("password overrides");
        // The shared users (authUsers) live in the webservice module
        // settings — webservice.json, not ssl.json.
        let path = dir.join("webservice.json");
        let write = |config: crate::web::model::FileConfig| {
            let bytes = serde_json::to_string_pretty(&config)?;
            let temp = path.with_extension("json.tmp");
            std::fs::write(&temp, bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::rename(&temp, &path)?;
            Ok::<(), anyhow::Error>(())
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let Ok(mut config) = serde_json::from_slice::<crate::web::model::FileConfig>(&bytes) else {
            return;
        };
        let mut changed = false;
        for entry in &mut config.settings.auth_users {
            if let Some(hash) = overrides.get(&entry.name)
                && entry.password != *hash
            {
                entry.password.clone_from(hash);
                changed = true;
            }
            if let Some(passkeys) = &self.passkeys {
                let exported = passkeys.export(&entry.name);
                // 全部删除后的空导出同样要写回（否则已删除的凭据会在
                // 重启后复活）。
                if entry.passkeys != exported {
                    entry.passkeys = exported;
                    changed = true;
                }
            }
        }
        if changed && write(config).is_err() {
            tracing::warn!("webservice.json 自助修改写回失败；运行时状态保持有效");
        }
    }

    /// The passkey manager, when configured.
    pub fn passkeys(&self) -> Option<&std::sync::Arc<passkey::SharedPasskeys>> {
        self.passkeys.as_ref()
    }

    /// WP-25: an administrator removes one of a shared user's passkeys
    /// (live store plus the durable write-back). The user matches by
    /// id or name; the credential id is the base64url webauthn id.
    /// Returns false when the user, the manager or the credential is
    /// unknown.
    pub fn remove_shared_passkey(&self, user_id: &str, credential_id: &str) -> bool {
        let Some(passkeys) = &self.passkeys else {
            return false;
        };
        let Some(name) = self
            .shared
            .iter()
            .find(|user| user.id == user_id || user.name == user_id)
            .map(|user| user.name.clone())
        else {
            return false;
        };
        let removed = passkeys.remove(&name, &Self::decoded_credential_id(credential_id));
        if removed {
            self.persist_shared_changes();
        }
        removed
    }

    /// The SSO parent covering `host`, if any (WP-24 跨域 SSO).
    pub fn sso_parent(&self, host: &str) -> Option<String> {
        shared::sso_for(&self.sso_domains, host)
    }

    /// The configured SSO parent domains.
    pub fn sso_domains(&self) -> &[String] {
        &self.sso_domains
    }

    /// WP-25 adminPass: validates the candidate `gately_admin` cookie
    /// values (at most 4) against the management session bridge;
    /// returns the admin username when one is a live session.
    pub fn validate_admin_cookies(&self, candidates: &[&str]) -> Option<String> {
        let bridge = self.admin_bridge.get()?;
        candidates.iter().find_map(|value| bridge(&[value]))
    }

    /// Is the adminPass bridge attached? (The dispatcher skips the
    /// gately_admin check when no validator is wired.)
    pub fn admin_bridge_attached(&self) -> bool {
        self.admin_bridge.get().is_some()
    }

    /// The event bus this authenticator publishes on.
    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub fn reserve(&self) -> Arc<Reserve> {
        Arc::clone(&self.reserve)
    }

    pub fn tokens(&self) -> &OneTimeTokens {
        &self.tokens
    }

    /// The shared-user snapshot (settings `authUsers`).
    pub fn shared_users(&self) -> &[AuthUser] {
        &self.shared
    }

    /// HTTP basic verification against site users and non-TOTP shared
    /// users, behind the reservation gates.
    pub fn check_basic(
        &self,
        site_users: &[String],
        shared_users: bool,
        source: IpAddr,
        user: &str,
        pass: &str,
    ) -> BasicOutcome {
        let shared = if shared_users { &self.shared[..] } else { &[] };
        basic::verify(site_users, shared, &self.reserve, source, user, pass)
    }

    /// Retains the local lockout accounting and publishes only submitted
    /// credentials rejected by the site's own password verification.
    pub(crate) fn record_password_failure(&self, source: IpAddr, submitted_credentials: bool) {
        self.reserve
            .record_failure(source, std::time::Instant::now());
        if submitted_credentials {
            self.events.publish_with(|| {
                let mut event = Event::new(Kind::WebAuthFailed, "webservice");
                event.fields.push(("ip", source.to_canonical().to_string()));
                event
            });
        }
    }

    /// Verifies a TOTP code against a shared user's secret.
    pub fn verify_totp(&self, secret: &str, code: &str, timestamp: u64) -> bool {
        totp_step::verify_code(secret, code, timestamp)
    }

    /// Signs a session cookie value for a verified visitor.
    pub fn issue_session(
        &self,
        user: &str,
        host: &str,
        scope: Scope,
        fingerprint: &str,
        now: SystemTime,
    ) -> String {
        session::issue(&self.secret, user, host, scope, fingerprint, now)
    }

    /// Verifies a session cookie value against the host.
    pub fn verify_session(&self, value: &str, host: &str, now: SystemTime) -> Option<SiteSession> {
        session::verify(&self.secret, value, host, now)
    }

    /// WP-25 第三方登录: pins the callback base for deployments whose
    /// external origin differs from the request host.
    pub fn with_oauth_callback_base(mut self, base: &str) -> Self {
        self.oauth_callback_base = base.trim_end_matches('/').to_owned();
        self
    }

    /// WP-25 认证标记: configures the shared marker key (≥16 chars).
    pub fn with_auth_marker_key(mut self, key: &str) -> Self {
        self.auth_marker_key = key.to_owned();
        self
    }

    /// The marker key, if one is configured (never revealed).
    pub fn auth_marker_key(&self) -> Option<&str> {
        (!self.auth_marker_key.is_empty()).then_some(self.auth_marker_key.as_str())
    }

    /// Records a just-verified basic credential as trusted for ten
    /// minutes (WP-25 基本认证信任缓存).
    pub fn trust_basic(&self, scope: &str, user: &str, pass: &str) {
        let key = trust::BasicTrustCache::key(&self.secret, scope, user, pass);
        self.basic_trust.trust(&key, std::time::Instant::now());
    }

    /// Is this basic credential still within its ten-minute trust
    /// window?
    pub fn basic_trusted(&self, scope: &str, user: &str, pass: &str) -> bool {
        let key = trust::BasicTrustCache::key(&self.secret, scope, user, pass);
        self.basic_trust.trusted(&key, std::time::Instant::now())
    }

    /// WP-25 信任已登录用户: does this request carry a Gately-issued
    /// credential the WAF may skip? Site sessions, the shared-user SSO
    /// cookie, basic auth inside its trust window, individually
    /// allow-listed third-party identities and the admin bridge count.
    /// Share-link sessions, forward-auth and wildcard-allowed
    /// third-party identities never do. `scope` names the site (the
    /// basic cache binds it).
    pub fn trusted_cred(
        &self,
        cookie_name: &str,
        headers: &hyper::HeaderMap,
        host: &str,
        oauth_users: &[String],
        scope: &str,
    ) -> bool {
        // A site session (never a share session).
        if let Some(value) = Self::cookie_value_of(headers, cookie_name)
            && let Some(session) = self.verify_session(value, host, SystemTime::now())
            && !session.u.starts_with("share:")
        {
            return true;
        }
        // The shared-user SSO cookie.
        if let Some(value) = Self::cookie_value_of(headers, SSO_COOKIE)
            && let Some(session) = self.verify_session(value, host, SystemTime::now())
            && !session.u.starts_with("share:")
        {
            return true;
        }
        // Basic auth inside its ten-minute window.
        if let Some((user, pass)) = headers
            .get(hyper::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(basic::parse_header)
            && self.basic_trusted(scope, &user, &pass)
        {
            return true;
        }
        // Third-party identities: only entries listed one by one trust
        // (`provider:*` wildcards do not).
        if !oauth_users.is_empty()
            && let Some(value) = Self::cookie_value_of(headers, cookie_name)
            && let Some(session) = self.verify_session(value, host, SystemTime::now())
        {
            let listed = |identity: &str| {
                oauth_users
                    .iter()
                    .any(|entry| !entry.ends_with(":*") && entry == identity)
            };
            if listed(&session.u) || session.a.iter().any(|alias| listed(alias)) {
                return true;
            }
        }
        // The admin bridge's live management cookies.
        if self.admin_bridge_attached() {
            // Candidates are parsed below; an absent cookie simply
            // yields none.
            let candidates: Vec<String> = headers
                .get_all(hyper::header::COOKIE)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|cookies| {
                    cookies
                        .split(';')
                        .filter_map(|pair| pair.trim().strip_prefix("gately_admin="))
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .take(4)
                .collect();
            let refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
            if self.validate_admin_cookies(&refs).is_some() {
                return true;
            }
        }
        false
    }

    /// Signs the `X-Gately-Auth` marker for a trusted request: the
    /// credential digest binds the marker to one credential, five
    /// minutes of validity, renewed on every response.
    pub fn sign_auth_marker(&self, credential_digest: &str, now: SystemTime) -> String {
        use aws_lc_rs::hmac;
        let expires = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            + 5 * 60;
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.auth_marker_key.as_bytes());
        let message = format!("{credential_digest}\n{expires}");
        let tag = hmac::sign(&key, message.as_bytes());
        let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        format!("{hex}:{expires}")
    }

    /// Verifies an `X-Gately-Auth` marker against the request's own
    /// credential digests (the marker binds one credential; up to 8
    /// candidates are checked) with a ten-minute clock allowance for
    /// the issuing side.
    pub fn verify_auth_marker(
        &self,
        marker: &str,
        credential_digests: &[String],
        now: SystemTime,
    ) -> bool {
        use aws_lc_rs::hmac;
        use subtle::ConstantTimeEq;
        if self.auth_marker_key.is_empty() {
            return false;
        }
        let Some((tag, expires_at)) = marker.rsplit_once(':') else {
            return false;
        };
        let Ok(expires) = expires_at.parse::<u64>() else {
            return false;
        };
        let unix_now = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // 五分钟有效 + 十分钟时钟超前容差。
        if expires.saturating_add(10 * 60) < unix_now {
            return false;
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.auth_marker_key.as_bytes());
        credential_digests.iter().any(|digest| {
            let message = format!("{digest}\n{expires}");
            let expected = hmac::sign(&key, message.as_bytes());
            let expected_hex: String = expected
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            tag.len() == expected_hex.len()
                && bool::from(tag.as_bytes().ct_eq(expected_hex.as_bytes()))
        })
    }

    /// One cookie value from the request (the first match wins).
    fn cookie_value_of<'a>(headers: &'a hyper::HeaderMap, name: &str) -> Option<&'a str> {
        headers
            .get_all(hyper::header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookies| {
                cookies
                    .split(';')
                    .filter_map(|pair| pair.trim().split_once('='))
                    .find_map(|(key, value)| (key == name).then_some(value))
            })
    }

    /// WP-26 share links: counts one redemption against the link's
    /// `max_uses` (0 = unlimited); returns false when the cap is
    /// reached so the token reads as a normal visit.
    pub fn record_share_use(&self, key: &str, max_uses: u32) -> bool {
        if max_uses == 0 {
            return true;
        }
        let mut uses = self.share_uses.lock().expect("share uses");
        let count = uses.entry(key.to_owned()).or_default();
        if *count >= max_uses {
            return false;
        }
        *count += 1;
        true
    }

    /// WP-26 share links: signs a session capped at 24h and never past
    /// the link's own expiry; the visitor identity is `share:<key>` and
    /// the scope never leaves the site.
    pub fn issue_share_session(
        &self,
        link: &crate::web::access::share_link::ShareLink,
        host: &str,
        now: SystemTime,
    ) -> String {
        let expiry = crate::web::access::share_link::session_expiry(link, now);
        let ttl = expiry
            .duration_since(now)
            .map(|left| left.as_secs())
            .unwrap_or(0);
        session::issue_with_ttl(
            &self.secret,
            &format!("share:{}", link.key),
            host,
            session::Scope::Site,
            "",
            ttl,
            now,
        )
    }

    /// WP-26 share links: is a verified session a live share session
    /// for this link? The signed expiry carries the 24h cap; the
    /// link's own expiry is re-checked live.
    pub fn is_live_share_session(
        &self,
        session: &SiteSession,
        link: &crate::web::access::share_link::ShareLink,
        now: SystemTime,
    ) -> bool {
        session.u == format!("share:{}", link.key)
            && matches!(session.s, session::Scope::Site)
            && crate::web::access::share_link::valid(link, &link.token, now)
    }

    /// WP-26 dual-stack knock probes: a 2-minute HMAC token binding the
    /// visitor's identity, the target address and the expiry (§3.4:
    /// 探测令牌 2 分钟).
    pub fn sign_probe_token(
        &self,
        owner: &str,
        address: std::net::IpAddr,
        now: SystemTime,
    ) -> String {
        use aws_lc_rs::hmac;
        let expires = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            + 120;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        let message = format!("{owner}\n{address}\n{expires}");
        let tag = hmac::sign(&key, message.as_bytes());
        tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Verifies a probe token for the address within its 2-minute
    /// window; returns the owning identity.
    pub fn verify_probe_token(
        &self,
        token: &str,
        owner_expected: Option<&str>,
        address: std::net::IpAddr,
        now: SystemTime,
    ) -> Option<String> {
        use aws_lc_rs::hmac;
        // The expiry rides the last hex chunk of the token message; the
        // table below reconstructs candidate windows instead of parsing.
        let now_secs = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        for window in [now_secs, now_secs.saturating_sub(120)] {
            let expires = window + 120;
            let message = format!("{}\n{}\n{expires}", owner_expected.unwrap_or(""), address);
            let tag = hmac::sign(&key, message.as_bytes());
            let expected: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            if expected == token {
                return Some(owner_expected.unwrap_or("").to_owned());
            }
        }
        None
    }

    pub(crate) fn populate_visitor(
        &self,
        session: SiteSession,
        site_users: &[String],
        shared_users: bool,
        visitor: &mut crate::web::identity::Visitor,
    ) -> bool {
        if session.c.is_empty() {
            if !site_users
                .iter()
                .any(|entry| users::split_entry(entry).is_some_and(|(name, _)| name == session.u))
            {
                return false;
            }
        } else {
            let Some(user) = self.shared.iter().find(|user| {
                shared_users
                    && user.name == session.u
                    && cred_fingerprint(&self.secret, user) == session.c
            }) else {
                return false;
            };
            visitor.groups.clone_from(&user.groups);
            visitor.email.clone_from(&user.email);
            visitor.display_name.clone_from(&user.display_name);
        }
        visitor.user = session.u;
        true
    }

    /// The reserved auth paths' entry point (WP-24 §3.3「认证保留路径」):
    /// every request under [`AUTH_PATH`] on an auth-enabled site lands
    /// here regardless of path rules — login page, login submission,
    /// verification-code step and logout; other auth subpaths are
    /// `NotFound` (never proxied). The site snapshot carries what varies
    /// per site (its users, the shared-user switch, the page style and
    /// the session cookie name); everything request-shaped rides in
    /// [`AuthCx`].
    pub fn handle_auth_path(&self, site: &AuthSite<'_>, cx: AuthCx<'_>) -> AuthPathReply {
        let mut page = LoginPage {
            style: site.login_style.to_owned(),
            ..LoginPage::default()
        };
        if let Some(branding) = site.login_branding {
            page.title.clone_from(&branding.title);
            page.description.clone_from(&branding.description);
        }
        let rest = cx.path.strip_prefix(AUTH_PATH).unwrap_or(cx.path);
        match (cx.method, rest) {
            ("GET", "" | "/") => {
                let next = login_page::next_from_query(cx.query);
                login_page::page_reply(&page, None, self.page_needs_code(site), cx.host, &next)
            }
            ("POST", "" | "/") => self.handle_login(site, &page, cx),
            ("POST", "/logout") => login_page::logout_reply(site.cookie_name),
            // WP-24 self-service: the shared user changes their own
            // password (the page posts username + current + twice new +
            // code); the dispatcher runs this inside the bcrypt pool.
            ("POST", "/password") => self.handle_password_change(site, cx),
            // WP-25 passkey endpoints — JSON request/response, the
            // dispatcher wraps them in the bcrypt pool like the login.
            ("POST", "/passkey/login/begin") => self.passkey_login_begin(cx),
            ("POST", "/passkey/login/finish") => self.passkey_login_finish(site, cx),
            ("POST", "/passkey/register/begin") => self.passkey_register_begin(cx),
            ("POST", "/passkey/register/finish") => self.passkey_register_finish(cx),
            ("POST", "/passkey/remove") => self.passkey_remove(cx),
            // WP-25: the third-party flow — start issues the signed
            // state + PKCE and redirects to the provider, callback
            // exchanges the code and issues a 2-minute ticket back to
            // the origin. The finish leg redeems the ticket at the
            // origin site (its own auth-path request).
            ("GET", "/oauth/start") => self.oauth_start(cx),
            _ => AuthPathReply::NotFound,
        }
    }

    /// `GET /oauth/start`: validates that a provider is configured,
    /// issues the nonce cookie + signed state, stores the PKCE verifier
    /// and redirects to the provider's authorization endpoint.
    fn oauth_start(&self, cx: AuthCx<'_>) -> AuthPathReply {
        // The query carries provider=<key>&origin=<url>&next=<path>.
        let param = |name: &str| {
            cx.query
                .split('&')
                .find_map(|pair| pair.split_once('=').filter(|(key, _)| *key == name))
                .map(|(_, value)| login_page::decode_percent(value, false))
        };
        let Some(provider_key) = param("provider") else {
            return login_page::page_reply(
                &LoginPage::default(),
                Some("未知的第三方登录"),
                false,
                cx.host,
                "/",
            );
        };
        let Some(provider) = self.providers.iter().find(|p| p.key == provider_key) else {
            return login_page::page_reply(
                &LoginPage::default(),
                Some("未知的第三方登录"),
                false,
                cx.host,
                "/",
            );
        };
        let origin = param("origin").unwrap_or_else(|| format!("https://{}", cx.host));
        let next = param("next").unwrap_or_else(|| "/".to_owned());
        let nonce = crate::web::auth::shared::new_user_id();
        let state = crate::web::auth::oauth::state::OAuthState {
            provider: provider.key.clone(),
            origin: origin.clone(),
            scope: String::new(),
            next,
            nonce: nonce.clone(),
            v: crate::web::auth::oauth::state::STATE_VERSION,
        };
        let signed = crate::web::auth::oauth::state::sign_state(&self.secret, &state);
        let pkce = crate::web::auth::oauth::flow::Pkce::new();
        let verifier = pkce.verifier.clone();
        self.pkce
            .lock()
            .expect("pkce table")
            .insert(signed.clone(), verifier);
        let redirect_uri = if self.oauth_callback_base.is_empty() {
            format!("https://{}{AUTH_PATH}/oauth/callback", cx.host)
        } else {
            format!("{}{AUTH_PATH}/oauth/callback", self.oauth_callback_base)
        };
        let url =
            crate::web::auth::oauth::flow::authorize_url(provider, &signed, &redirect_uri, &pkce);
        let nonce_cookie = (
            "gately_oauth_nonce".to_owned(),
            format!("{nonce}; Path={AUTH_PATH}; HttpOnly; Max-Age=600"),
        );
        login_page::redirect_reply(&url, Vec::from([nonce_cookie]))
    }

    /// The synchronous pre-check half of the callback (state signature,
    /// nonce consumption) kept for reference; the async
    /// [`Authenticator::oauth_callback_exchange`] is the live entry.
    #[allow(dead_code)]
    fn oauth_callback_precheck(&self, cx: AuthCx<'_>) -> AuthPathReply {
        let param = |name: &str| {
            cx.query
                .split('&')
                .find_map(|pair| pair.split_once('=').filter(|(key, _)| *key == name))
                .map(|(_, value)| value.to_owned())
        };
        let (Some(state_value), Some(code)) = (param("state"), param("code")) else {
            return login_page::page_reply(
                &LoginPage::default(),
                Some("回调参数缺失"),
                false,
                cx.host,
                "/",
            );
        };
        let Some(state) = crate::web::auth::oauth::state::verify_state(&self.secret, &state_value)
        else {
            return login_page::page_reply(
                &LoginPage::default(),
                Some("回调签名无效"),
                false,
                cx.host,
                "/",
            );
        };
        // The nonce cookie must match the state (one-time: consumed by
        // removing it from the verifier set).
        let nonce_ok = self
            .pkce
            .lock()
            .expect("pkce table")
            .remove(&state_value)
            .is_some();
        if !nonce_ok || state.nonce.is_empty() {
            return login_page::page_reply(
                &LoginPage::default(),
                Some("回调已过期或重放"),
                false,
                cx.host,
                "/",
            );
        }
        let _ = code;
        // The async token/identity exchange continues in
        // [`Authenticator::oauth_callback_exchange`] (it awaits the
        // provider HTTP calls); the dispatcher routes the callback there.
        login_page::page_reply(&LoginPage::default(), None, false, cx.host, &state.next)
    }

    /// The callback's async half: exchange the code for a token, fetch
    /// the account identity, match the site's allow list, and issue a
    /// 2-minute ticket that sends the browser back to the origin the
    /// login started from (§3.3 第三方登录 3-4). Failures land on the
    /// login page with a generic reason — the allow-list decision never
    /// leaks which part refused.
    pub async fn oauth_callback_exchange(
        &self,
        site: &AuthSite<'_>,
        cx: AuthCx<'_>,
    ) -> AuthPathReply {
        let param = |name: &str| {
            cx.query
                .split('&')
                .find_map(|pair| pair.split_once('=').filter(|(key, _)| *key == name))
                .map(|(_, value)| login_page::decode_percent(value, false))
        };
        let page = LoginPage {
            style: site.login_style.to_owned(),
            ..LoginPage::default()
        };
        let Some(state_value) = param("state") else {
            return login_page::page_reply(&page, Some("回调参数缺失"), false, cx.host, "/");
        };
        // The PKCE verifier is consumed together with the verification:
        // a replayed callback has no entry.
        let verifier = self.pkce.lock().expect("pkce table").remove(&state_value);
        let Some(state) = crate::web::auth::oauth::state::verify_state(&self.secret, &state_value)
        else {
            return login_page::page_reply(&page, Some("回调签名无效"), false, cx.host, "/");
        };
        let Some(verifier) = verifier else {
            return login_page::page_reply(&page, Some("回调已过期或重放"), false, cx.host, "/");
        };
        let Some(code) = param("code") else {
            return login_page::page_reply(&page, Some("回调参数缺失"), false, cx.host, "/");
        };
        let Some(provider) = self.providers.iter().find(|p| p.key == state.provider) else {
            return login_page::page_reply(&page, Some("未知的第三方登录"), false, cx.host, "/");
        };
        let redirect_uri = format!("https://{}{AUTH_PATH}/oauth/callback", cx.host);
        let deny = |reason: &str| {
            tracing::warn!(provider = %provider.key, reason, "oauth callback refused");
            login_page::page_reply(&page, Some("第三方登录未通过"), false, cx.host, "/")
        };
        let token = match crate::web::auth::oauth::flow::exchange_token(
            provider,
            &code,
            &redirect_uri,
            Some(&verifier),
        )
        .await
        {
            Ok(token) => token,
            Err(error) => return deny(&error),
        };
        let (primary, aliases) =
            match crate::web::auth::oauth::flow::fetch_identity(provider, &token).await {
                Ok(identity) => identity,
                Err(error) => return deny(&error),
            };
        let mut ids = Vec::with_capacity(aliases.len() + 1);
        ids.push(primary.clone());
        ids.extend(aliases);
        let allow: Vec<_> = site
            .oauth_users
            .iter()
            .filter_map(|line| crate::web::auth::oauth::parse_allow_entry(line))
            .collect();
        if !crate::web::auth::oauth::identity_matches(&allow, &provider.key, &ids) {
            return deny("allow list");
        }
        // Ticket bound to the origin; the origin site's /oauth/finish
        // redeems it for a site session.
        let ticket = self.tickets.issue(
            &format!("{}:{primary}", provider.key),
            &state.origin,
            SystemTime::now(),
        );
        let target = format!(
            "{}{AUTH_PATH}/oauth/finish?ticket={ticket}&next={}",
            state.origin.trim_end_matches('/'),
            login_page::encode_next(&state.next),
        );
        login_page::redirect_reply(&target, Vec::new())
    }

    /// `GET /oauth/finish` at the origin site: redeems the 2-minute
    /// ticket (bound to this host) for a site session, then continues to
    /// the remembered `next`. Visitors admitted this way carry a
    /// third-party identity — they are authenticated for path rules but
    /// not trusted for the WAF (WP-25 信任语义).
    pub fn oauth_finish(&self, site: &AuthSite<'_>, cx: AuthCx<'_>) -> AuthPathReply {
        let param = |name: &str| {
            cx.query
                .split('&')
                .find_map(|pair| pair.split_once('=').filter(|(key, _)| *key == name))
                .map(|(_, value)| value.to_owned())
        };
        let next = param("next").unwrap_or_else(|| "/".to_owned());
        let Some(ticket) = param("ticket") else {
            return login_page::page_reply(
                &LoginPage {
                    style: site.login_style.to_owned(),
                    ..LoginPage::default()
                },
                Some("登录票据缺失"),
                false,
                cx.host,
                "/",
            );
        };
        let Some(identity) =
            self.tickets
                .redeem(&ticket, &format!("https://{}", cx.host), SystemTime::now())
        else {
            return login_page::page_reply(
                &LoginPage {
                    style: site.login_style.to_owned(),
                    ..LoginPage::default()
                },
                Some("登录票据无效或已过期"),
                false,
                cx.host,
                "/",
            );
        };
        let value = crate::web::auth::session::issue(
            &self.secret,
            &identity,
            cx.host,
            crate::web::auth::session::Scope::Site,
            "",
            SystemTime::now(),
        );
        let cookie = format!(
            "{}={value}; Path=/; HttpOnly; Max-Age={}",
            site.cookie_name,
            crate::web::auth::SESSION_TTL
        );
        login_page::redirect_reply(&next, Vec::from([(String::new(), cookie)]))
    }

    /// Whether the shared-user pool makes the verification-code box part
    /// of every login page for this site (§3.3: with any TOTP-enabled
    /// shared user, the page shows the code input).
    fn page_needs_code(&self, site: &AuthSite<'_>) -> bool {
        site.shared_users && self.shared.iter().any(AuthUser::has_totp)
    }

    /// The self-service password change (WP-24 §3.3「自助修改密码」):
    /// the shared user posts their username, current password, twice the
    /// new one, and — for TOTP-enabled users — the verification code.
    /// Wrong current credentials share the login rate limiter and the
    /// auto-ban source; the 60-second cooldown blocks rapid re-change;
    /// the new hash changes the credential fingerprint, so the user's
    /// existing sessions die immediately. Page failures stay generic —
    /// the detailed reason only reaches the log.
    pub fn handle_password_change(&self, site: &AuthSite<'_>, cx: AuthCx<'_>) -> AuthPathReply {
        let page = LoginPage {
            style: site.login_style.to_owned(),
            ..LoginPage::default()
        };
        let generic = |reason: &str| {
            tracing::warn!(reason, "self-service password change refused");
            login_page::page_reply(&page, Some("修改失败，请联系管理员"), false, cx.host, "/")
        };
        if !self.self_service {
            return generic("self-service disabled");
        }
        // Same-origin form check (§3.3: 其他网站代为提交的表单被拒绝).
        let same_host = login_page::origin_host(cx.origin)
            .is_some_and(|host| host.eq_ignore_ascii_case(cx.host));
        if !same_host {
            return generic("cross-origin form");
        }
        let form = login_page::parse_login_form(cx.body);
        // Shared user only; site users are managed per site, not
        // self-service.
        let Some(user) = self.shared.iter().find(|user| user.name == form.username) else {
            // Unknown users cost one bcrypt verification too (timing),
            // then share the login failure counter.
            let _ = bcrypt::verify(
                &form.password,
                "$2b$04$eICVqSzojhQCO3YgsQyCneQZ9nyXKk1MfhH5IUuNdyUqKCmMfvtZ2",
            );
            self.reserve
                .record_failure(cx.source, std::time::Instant::now());
            return generic("unknown user");
        };
        let totp_ok =
            !user.has_totp() || self.verify_totp(&user.totp_secret, &form.code, unix_seconds_now());
        let current_ok = bcrypt::verify(&form.password, &user.password).unwrap_or(false);
        if !totp_ok || !current_ok {
            self.reserve
                .record_failure(cx.source, std::time::Instant::now());
            return generic("current credentials rejected");
        }
        if let Err(error) =
            password::validate_change(true, &form.password, &form.new_password, &form.confirm)
        {
            return generic(&error.to_string());
        }
        if !self
            .cooldown
            .can_change(&user.name, std::time::Instant::now())
        {
            return generic("修改过于频繁，请稍后再试");
        }
        // The change itself is the runtime override below (the durable
        // save rides the settings path); `apply` on a copy would be a
        // silent no-op here.
        // Runtime override: the effective hash changes now, so the
        // fingerprint of every existing session for this user no longer
        // matches — they are all invalid on their next request.
        let Ok(new_hash) = bcrypt::hash(&form.new_password, bcrypt::DEFAULT_COST) else {
            tracing::warn!("self-service rehash failed");
            return generic("rehash failed");
        };
        self.password_overrides
            .lock()
            .expect("password overrides")
            .insert(user.name.clone(), new_hash.clone());
        self.cooldown
            .mark_changed(&user.name, std::time::Instant::now());
        self.persist_shared_changes();
        tracing::info!(user = %user.name, source = %cx.source, "self-service password changed");
        login_page::page_reply(&page, Some("密码已修改，请重新登录"), false, cx.host, "/")
    }

    /// Passkey JSON helpers: the endpoints exchange small JSON bodies.
    /// The challenge responses go back as JSON; the login finish sets
    /// the site session cookie on success (the passkey IS the
    /// credential — no password round-trip).
    fn passkey_json_reply(status: u16, value: serde_json::Value) -> AuthPathReply {
        AuthPathReply::Handled {
            status,
            content_type: "application/json",
            body: value.to_string(),
            location: String::new(),
            set_cookies: Vec::new(),
        }
    }

    fn passkey_login_begin(&self, cx: AuthCx<'_>) -> AuthPathReply {
        let Some(passkeys) = &self.passkeys else {
            return Self::passkey_json_reply(404, serde_json::json!({"error": "passkey disabled"}));
        };
        let Ok(form) = serde_json::from_slice::<serde_json::Value>(cx.body) else {
            return Self::passkey_json_reply(400, serde_json::json!({"error": "bad body"}));
        };
        let Some(username) = form["username"].as_str() else {
            return Self::passkey_json_reply(
                400,
                serde_json::json!({"error": "username required"}),
            );
        };
        match passkeys.begin_login(username) {
            Ok(challenge) => Self::passkey_json_reply(
                200,
                serde_json::to_value(challenge).unwrap_or_else(|_| serde_json::json!({})),
            ),
            Err(error) => {
                Self::passkey_json_reply(400, serde_json::json!({"error": error.to_string()}))
            }
        }
    }

    fn passkey_login_finish(&self, site: &AuthSite<'_>, cx: AuthCx<'_>) -> AuthPathReply {
        let Some(passkeys) = &self.passkeys else {
            return Self::passkey_json_reply(404, serde_json::json!({"error": "passkey disabled"}));
        };
        let Ok(form) = serde_json::from_slice::<serde_json::Value>(cx.body) else {
            return Self::passkey_json_reply(400, serde_json::json!({"error": "bad body"}));
        };
        let (Some(username), Some(challenge)) =
            (form["username"].as_str(), form["challenge"].as_str())
        else {
            return Self::passkey_json_reply(
                400,
                serde_json::json!({"error": "username + challenge required"}),
            );
        };
        let Ok(proof) = serde_json::from_value::<webauthn_rs::prelude::PublicKeyCredential>(
            form["proof"].clone(),
        ) else {
            return Self::passkey_json_reply(
                400,
                serde_json::json!({"error": "proof not parseable"}),
            );
        };
        // A failed proof counts toward the login failure reserve (same
        // limiter as passwords).
        let outcome = passkeys.finish_login(username, challenge, &proof);
        if outcome.is_err() {
            self.reserve
                .record_failure(cx.source, std::time::Instant::now());
            return Self::passkey_json_reply(
                401,
                serde_json::json!({"error": "verification failed"}),
            );
        }
        // The proof verified: issue a site session for the shared user.
        let session = session::issue(
            &self.secret,
            username,
            cx.host,
            session::Scope::Site,
            "",
            std::time::SystemTime::now(),
        );
        let cookie = (
            site.cookie_name.to_owned(),
            format!(
                "{}={session}; Path=/; HttpOnly; Max-Age={}",
                site.cookie_name,
                crate::web::auth::SESSION_TTL
            ),
        );
        let mut reply = Self::passkey_json_reply(200, serde_json::json!({"status": "ok"}));
        if let AuthPathReply::Handled { set_cookies, .. } = &mut reply {
            set_cookies.push(cookie);
        }
        reply
    }

    /// Registration requires the password (and TOTP when enabled) to
    /// verify first — §3.3: 先验证用户名与密码.
    fn passkey_verify_owner(
        &self,
        source: std::net::IpAddr,
        body: &serde_json::Value,
    ) -> Result<String, AuthPathReply> {
        let Some(username) = body["username"].as_str() else {
            return Err(Self::passkey_json_reply(
                400,
                serde_json::json!({"error": "username required"}),
            ));
        };
        let Some(password) = body["password"].as_str() else {
            return Err(Self::passkey_json_reply(
                400,
                serde_json::json!({"error": "password required"}),
            ));
        };
        let Some(user) = self.shared.iter().find(|user| user.name == username) else {
            self.reserve
                .record_failure(source, std::time::Instant::now());
            return Err(Self::passkey_json_reply(
                401,
                serde_json::json!({"error": "verification failed"}),
            ));
        };
        let current_ok = bcrypt::verify(password, &user.password).unwrap_or(false);
        let totp_ok = !user.has_totp()
            || self.verify_totp(
                &user.totp_secret,
                body["code"].as_str().unwrap_or(""),
                unix_seconds_now(),
            );
        if !current_ok || !totp_ok {
            self.reserve
                .record_failure(source, std::time::Instant::now());
            return Err(Self::passkey_json_reply(
                401,
                serde_json::json!({"error": "verification failed"}),
            ));
        }
        Ok(username.to_owned())
    }

    fn passkey_register_begin(&self, cx: AuthCx<'_>) -> AuthPathReply {
        let Some(passkeys) = &self.passkeys else {
            return Self::passkey_json_reply(404, serde_json::json!({"error": "passkey disabled"}));
        };
        let Ok(form) = serde_json::from_slice::<serde_json::Value>(cx.body) else {
            return Self::passkey_json_reply(400, serde_json::json!({"error": "bad body"}));
        };
        let username = match self.passkey_verify_owner(cx.source, &form) {
            Ok(name) => name,
            Err(reply) => return reply,
        };
        match passkeys.begin_registration(&username, &[]) {
            Ok(challenge) => Self::passkey_json_reply(
                200,
                serde_json::to_value(challenge).unwrap_or_else(|_| serde_json::json!({})),
            ),
            Err(error) => {
                Self::passkey_json_reply(400, serde_json::json!({"error": error.to_string()}))
            }
        }
    }

    fn passkey_register_finish(&self, cx: AuthCx<'_>) -> AuthPathReply {
        let Some(passkeys) = &self.passkeys else {
            return Self::passkey_json_reply(404, serde_json::json!({"error": "passkey disabled"}));
        };
        let Ok(form) = serde_json::from_slice::<serde_json::Value>(cx.body) else {
            return Self::passkey_json_reply(400, serde_json::json!({"error": "bad body"}));
        };
        let username = match self.passkey_verify_owner(cx.source, &form) {
            Ok(name) => name,
            Err(reply) => return reply,
        };
        let (Some(challenge), Ok(proof)) = (
            form["challenge"].as_str(),
            serde_json::from_value::<webauthn_rs::prelude::RegisterPublicKeyCredential>(
                form["proof"].clone(),
            ),
        ) else {
            return Self::passkey_json_reply(
                400,
                serde_json::json!({"error": "challenge + proof required"}),
            );
        };
        match passkeys.finish_registration(&username, challenge, &proof) {
            Ok(()) => Self::passkey_json_reply(200, serde_json::json!({"status": "ok"})),
            Err(error) => {
                Self::passkey_json_reply(400, serde_json::json!({"error": error.to_string()}))
            }
        }
    }

    fn passkey_remove(&self, cx: AuthCx<'_>) -> AuthPathReply {
        let Some(passkeys) = &self.passkeys else {
            return Self::passkey_json_reply(404, serde_json::json!({"error": "passkey disabled"}));
        };
        let Ok(form) = serde_json::from_slice::<serde_json::Value>(cx.body) else {
            return Self::passkey_json_reply(400, serde_json::json!({"error": "bad body"}));
        };
        let username = match self.passkey_verify_owner(cx.source, &form) {
            Ok(name) => name,
            Err(reply) => return reply,
        };
        let removed = match form["credential_id"].as_array() {
            Some(bytes) => {
                let id: Vec<u8> = bytes
                    .iter()
                    .filter_map(|b| b.as_u64().map(|v| v as u8))
                    .collect();
                passkeys.remove(&username, &id)
            }
            None => false,
        };
        Self::passkey_json_reply(
            if removed { 200 } else { 404 },
            serde_json::json!({"status": removed}),
        )
    }

    /// The effective bcrypt hash for a shared user, honoring the runtime
    /// overrides from self-service changes (verification sites call this
    /// instead of reading the snapshot's hash directly).
    pub fn effective_shared_password(&self, name: &str) -> Option<String> {
        let overrides = self.password_overrides.lock().expect("password overrides");
        overrides.get(name).cloned().or_else(|| {
            self.shared
                .iter()
                .find(|user| user.name == name)
                .map(|u| u.password.clone())
        })
    }

    /// Runs `work` against the shared-user list with the runtime
    /// password overrides applied (self-service changes take effect for
    /// verification immediately, before the durable save).
    fn with_password_overrides<T>(&self, work: impl FnOnce(&[AuthUser]) -> T) -> T {
        let overrides = self.password_overrides.lock().expect("password overrides");
        if overrides.is_empty() {
            return work(&self.shared);
        }
        let mut effective = self.shared.clone();
        for user in &mut effective {
            if let Some(hash) = overrides.get(&user.name) {
                user.password.clone_from(hash);
            }
        }
        work(&effective)
    }

    /// The login POST: same-origin check, `next` restriction, then the
    /// credential lookup — site users and shared users; a TOTP shared
    /// user with the right password moves to the verification-code step
    /// behind a one-time token. Misses land in the failure reserve.
    fn handle_login(&self, site: &AuthSite<'_>, page: &LoginPage, cx: AuthCx<'_>) -> AuthPathReply {
        // The form must come from the same host (Origin or Referer); a
        // submission without either is rejected before any verification.
        let same_host = login_page::origin_host(cx.origin)
            .is_some_and(|host| host.eq_ignore_ascii_case(cx.host));
        if !same_host {
            return login_page::page_reply(page, Some("跨站提交被拒绝"), false, cx.host, "/");
        }
        let form = login_page::parse_login_form(cx.body);
        let next = login_page::safe_next(&form.next);

        // A one-time token cookie turns the submission into the
        // verification-code step (a replayed or unknown token is
        // rejected — see the step handler). Without a token the code
        // field is ignored and the password step runs, so the code box
        // the shared-user policy shows stays harmless for site users.
        let has_token = cx.cookies.iter().any(|(name, _)| *name == TOTP_COOKIE);
        if !form.code.is_empty() && has_token {
            return self.handle_totp_step(site, page, cx, &form, next);
        }

        // Password step. The reservation gates run before any bcrypt
        // work: a locked source is refused even with correct
        // credentials, an exhausted gate pool is refused without
        // counting.
        if self.reserve.locked(cx.source, std::time::Instant::now()) {
            return login_page::throttled_reply(page, self.page_needs_code(site), cx.host, next);
        }
        let Some(slot) = self.reserve.try_acquire_running(cx.source) else {
            return login_page::throttled_reply(page, self.page_needs_code(site), cx.host, next);
        };
        let hit = self.verify_login(site, &form.username, &form.password);
        drop(slot);
        match hit {
            LoginHit::SiteUser => self.session_reply(site, "", &form.username, cx.host, next),
            LoginHit::Shared(user) => {
                let fingerprint = cred_fingerprint(&self.secret, &user);
                self.session_reply(site, &fingerprint, &user.name, cx.host, next)
            }
            LoginHit::Code(user) => {
                // One-time token bound to (user, host); the cookie
                // carries it to the code step, which consumes it.
                let token = self.tokens.issue(&user, cx.host, SystemTime::now());
                login_page::code_reply(
                    page,
                    cx.host,
                    next,
                    (
                        TOTP_COOKIE.to_owned(),
                        format!("{token}; Path={AUTH_PATH}; HttpOnly; Max-Age={TOTP_COOKIE_TTL}"),
                    ),
                )
            }
            LoginHit::Miss => {
                self.record_password_failure(
                    cx.source,
                    !form.username.is_empty() && !form.password.is_empty(),
                );
                login_page::page_reply(
                    page,
                    Some("用户名或密码错误"),
                    self.page_needs_code(site),
                    cx.host,
                    next,
                )
            }
        }
    }

    /// The verification-code step: the one-time token is consumed first
    /// (replay rejected), then the code is checked against the user's
    /// TOTP secret; success signs the session and clears the token
    /// cookie.
    fn handle_totp_step(
        &self,
        site: &AuthSite<'_>,
        page: &LoginPage,
        cx: AuthCx<'_>,
        form: &login_page::LoginForm,
        next: &str,
    ) -> AuthPathReply {
        let token = cx
            .cookies
            .iter()
            .find(|(name, _)| *name == TOTP_COOKIE)
            .map(|(_, value)| *value);
        let verified = match token {
            Some(token)
                if self
                    .tokens
                    .consume(token, &form.username, cx.host, SystemTime::now()) =>
            {
                self.shared
                    .iter()
                    .find(|user| user.name == form.username)
                    .filter(|user| {
                        self.verify_totp(&user.totp_secret, &form.code, unix_seconds_now())
                    })
            }
            _ => None,
        };
        match verified {
            Some(user) => {
                let fingerprint = cred_fingerprint(&self.secret, user);
                let value = self.issue_session(
                    &user.name,
                    cx.host,
                    Scope::Site,
                    &fingerprint,
                    SystemTime::now(),
                );
                login_page::redirect_reply(
                    next,
                    vec![
                        (
                            site.cookie_name.to_owned(),
                            format!(
                                "{value}; Path=/; HttpOnly; Max-Age={SESSION_TTL}; SameSite=Lax"
                            ),
                        ),
                        // The step is done: clear the token cookie.
                        (
                            TOTP_COOKIE.to_owned(),
                            format!("; Path={AUTH_PATH}; HttpOnly; Max-Age=0"),
                        ),
                    ],
                )
            }
            None => {
                self.reserve
                    .record_failure(cx.source, std::time::Instant::now());
                login_page::page_reply(page, Some("验证码错误"), true, cx.host, next)
            }
        }
    }

    /// Credential lookup for the web flow: site users first (plaintext
    /// or bcrypt entries), then shared users; `check_password` hides
    /// TOTP users, so a named, verified TOTP user comes back as
    /// [`LoginHit::Code`].
    fn verify_login(&self, site: &AuthSite<'_>, username: &str, password: &str) -> LoginHit {
        if site
            .users
            .iter()
            .any(|entry| verify_site_user(entry, username, password))
        {
            return LoginHit::SiteUser;
        }
        if site.shared_users
            && let Some(user) =
                self.with_password_overrides(|shared| check_password(shared, username, password))
        {
            return LoginHit::Shared(user);
        }
        if site.shared_users {
            let totp_user = self.with_password_overrides(|shared| {
                shared
                    .iter()
                    .find(|user| {
                        user.name == username
                            && bcrypt::verify(password, &user.password).unwrap_or(false)
                            && user.has_totp()
                    })
                    .cloned()
            });
            if let Some(user) = totp_user {
                return LoginHit::Code(user.name.clone());
            }
        }
        LoginHit::Miss
    }

    /// Signs and redirects after a successful login (site-scope session
    /// cookie on the site's compiled cookie name).
    fn session_reply(
        &self,
        site: &AuthSite<'_>,
        fingerprint: &str,
        user: &str,
        host: &str,
        next: &str,
    ) -> AuthPathReply {
        let value = self.issue_session(user, host, Scope::Site, fingerprint, SystemTime::now());
        let mut cookies = vec![(
            site.cookie_name.to_owned(),
            format!("{value}; Path=/; HttpOnly; Max-Age={SESSION_TTL}; SameSite=Lax"),
        )];
        // 跨域 SSO: a shared user logging in under a configured SSO
        // parent writes the `gately_sso` cookie to that parent — sibling
        // sites under the same parent accept it without a re-login. The
        // session itself carries the Sso scope.
        if self.shared.iter().any(|u| u.name == user)
            && let Some(parent) = shared::sso_for(&self.sso_domains, host)
        {
            let sso_value = self.issue_session(
                user,
                host,
                Scope::Sso(parent.clone()),
                fingerprint,
                SystemTime::now(),
            );
            cookies.push((
                crate::web::auth::SSO_COOKIE.to_owned(),
                format!(
                    "{sso_value}; Path=/; Domain={parent}; HttpOnly; Max-Age={SESSION_TTL}; SameSite=Lax"
                ),
            ));
        }
        login_page::redirect_reply(next, cookies)
    }
}

/// What the login POST's credential lookup concluded.
enum LoginHit {
    /// A site user (`users[]` entry) — no second factor exists for them.
    SiteUser,
    /// A shared user without TOTP, verified outright.
    Shared(AuthUser),
    /// A TOTP-enabled shared user with the right password: the
    /// verification-code step follows (carries the user's name).
    Code(String),
    /// Nothing matched — the caller records the failure.
    Miss,
}

/// The per-site authentication snapshot the dispatch needs beyond the
/// request: the `users[]` entries (verbatim), the shared-user switch,
/// the page appearance and the compiled session cookie name.
pub struct AuthSite<'a> {
    pub users: &'a [String],
    pub shared_users: bool,
    pub login_style: &'a str,
    pub login_branding: Option<&'a login_page::LoginBranding>,
    pub cookie_name: &'a str,
    /// WP-25: the third-party allow list entries.
    pub oauth_users: &'a [String],
}

/// The per-request authentication context (WP-24 batch 3): borrowed
/// views into the original request — the caller fills it from the
/// request headers and URI. `origin` carries the Origin header, falling
/// back to Referer (the form's same-source check accepts either);
/// `body` is the buffered form of a POST to the reserved path.
pub struct AuthCx<'a> {
    pub method: &'a str,
    pub host: &'a str,
    /// The origin-form request path.
    pub path: &'a str,
    pub query: &'a str,
    pub source: IpAddr,
    /// POST form bytes (reserved-path submissions only).
    pub body: &'a [u8],
    /// Cookie pairs (name, value) from every Cookie header.
    pub cookies: Vec<(&'a str, &'a str)>,
    pub content_type: &'a str,
    pub origin: Option<&'a str>,
}

/// The reply for one reserved-path request: either the authenticator
/// handled it (status, body, redirect target and cookies to set) or the
/// path is unknown (`NotFound` — never proxied).
pub enum AuthPathReply {
    Handled {
        status: u16,
        content_type: &'static str,
        body: String,
        /// Redirect target for 3xx replies (empty otherwise).
        location: String,
        /// Cookies to set; the pair forms `Set-Cookie: name=value;
        /// Path=/; HttpOnly; Max-Age=...` (the attributes ride in the
        /// value).
        set_cookies: Vec<(String, String)>,
    },
    NotFound,
}

fn unix_seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|delta| delta.as_secs())
        .unwrap_or(0)
}

/// The basic-auth decision for one request.
#[derive(Debug)]
pub enum BasicOutcome {
    #[allow(clippy::manual_non_exhaustive)]
    /// Credentials verified; the slot releases when dropped. Group names
    /// come from a verified shared user.
    Allowed(Slot, Vec<String>),
    /// Wrong credentials (a failure is recorded by the caller).
    Denied,
    /// The source is locked out (10 failures in the window).
    Locked,
    /// No gate slot available (overloaded — reject without counting).
    Overloaded,
}
