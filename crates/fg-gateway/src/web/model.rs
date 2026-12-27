//! The webservice.json serde model (WP-20 step 2): listeners carrying
//! sites, settings, and the shared site field groups. Field names follow
//! the upstream model (camelCase).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use rustls::pki_types::{DnsName, ServerName};
use serde::{Deserialize, Serialize};

use super::auth::login_page::LoginBranding;

pub(crate) const MAX_RESPONSE_HEADER_TIMEOUT_MS: u64 = 300_000;

/// webservice.json top level.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct FileConfig {
    pub settings: Settings,
    pub listeners: Vec<Listener>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub panels: Vec<super::panel::Panel>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// Module switch; false stops all listeners.
    pub enable: bool,
    /// Retain bounded, anonymous per-site response statistics in memory.
    pub stats_enabled: bool,
    /// Default response header timeout milliseconds for proxy sites.
    pub response_header_timeout_ms: u64,
    /// WP-24: HMAC key for session cookies; empty = generated at first
    /// startup (redacted in API responses).
    pub auth_secret: String,
    /// WP-24: shared authentication users (`authUsers`).
    pub auth_users: Vec<AuthUserSite>,
    /// WP-26: subscription IP lists — downloaded, cached, and queried by
    /// the access rules through the registry.
    pub ip_lists: Vec<IpListSite>,
    /// WP-24: single-sign-on parent domains.
    pub sso_domains: Vec<String>,
    /// WP-24: automatic ban seconds after repeated auth failures
    /// (0 = rate-limit only).
    pub auto_ban_seconds: u32,
    /// WP-24: the self-service password page (/__gately_auth/password)
    /// is available to shared users.
    pub self_service_password: bool,
    /// WP-25: passkey login is enabled for shared users (the RP origin
    /// derives from the SSO domain or the listener host).
    pub passkey_login: bool,
    /// WP-25 认证标记: both layers share this marker key (at least 16
    /// characters); empty disables the marker entirely.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub auth_marker_key: String,
    /// WP-25 第三方登录: the providers (key doubles as the identity
    /// prefix `github:octocat`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub oauth_providers: Vec<OAuthProviderSite>,
    /// WP-25 第三方登录: the callback base (`https://gate.example.com`)
    /// for deployments behind another origin; empty uses the request
    /// host.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub oauth_callback_base: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc: Option<super::oidc::model::OidcSettings>,
}

/// One subscription IP list (WP-26): downloaded, cached next to the
/// config, refreshed every `refreshHours` (0 = the 24h default).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct IpListSite {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub url: String,
    pub refresh_hours: u32,
    pub remark: String,
}

/// One third-party login provider (WP-25): the key doubles as the
/// identity prefix (`github:octocat`); `kind` is github/google/qq/oidc
/// and `issuer` is the OIDC discovery root (required for oidc).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct OAuthProviderSite {
    pub key: String,
    pub name: String,
    pub kind: String,
    pub client_id: String,
    pub client_secret: String,
    pub issuer: String,
}

/// One temporary share link (WP-26): `?_gs=token` exchanges for a
/// session capped at 24h and the link's own expiry.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareLinkSite {
    pub key: String,
    pub name: String,
    pub token: String,
    pub expires_at: Option<std::time::SystemTime>,
    /// 0 = unlimited.
    pub max_uses: u32,
    /// Non-empty restricts the session to this prefix.
    pub path_prefix: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            stats_enabled: false,
            response_header_timeout_ms: 30_000,
            auth_secret: String::new(),
            auth_users: Vec::new(),
            ip_lists: Vec::new(),
            sso_domains: Vec::new(),
            auto_ban_seconds: 0,
            self_service_password: false,
            passkey_login: false,
            auth_marker_key: String::new(),
            oauth_providers: Vec::new(),
            oauth_callback_base: String::new(),
            oidc: None,
        }
    }
}

impl Settings {
    pub fn redact_oidc(&mut self) {
        if let Some(oidc) = &mut self.oidc {
            *oidc = oidc.redacted();
        }
    }
}

/// One shared authentication user (WP-24): the password is bcrypt (a
/// submitted plaintext is hashed on save; responses show `********`)
/// and the TOTP secret is Base32 (empty = disabled).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthUserSite {
    pub id: String,
    pub name: String,
    pub password: String,
    pub totp_secret: String,
    pub email: String,
    pub display_name: String,
    #[serde(default)]
    pub groups: Vec<String>,
    /// WP-25: serialized WebAuthn credentials (webauthn-rs Passkey JSON)
    /// written back on self-service registration/removal.
    pub passkeys: Vec<serde_json::Value>,
    pub remark: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Listener {
    pub key: String,
    pub name: String,
    pub enable: bool,
    /// Empty or `tcp` uses the configured address family; `tcp4` and `tcp6` constrain it.
    pub network: String,
    /// An empty value selects the IPv6 wildcard for `tcp6`, otherwise the IPv4 wildcard.
    pub listen_ip: String,
    pub port: u16,
    pub tls: bool,
    /// Minimum TLS version. Empty, 1.0 and 1.1 select the 1.2 minimum.
    pub min_tls: String,
    /// Plain HTTP handling on the same port as TLS.
    pub plain_http: PlainHttp,
    /// Extra plaintext HTTP port. Empty or 0 disables it.
    #[serde(deserialize_with = "deserialize_http_port")]
    pub http_port: String,
    /// The extra port redirects by default for a TLS listener; `serve` is opt-in.
    pub http_port_mode: PlainHttpMode,
    pub accept_proxy_protocol: bool,
    /// Access scheme the interface uses to build links: "" | http | https.
    pub access_scheme: String,
    /// Access port for interface links (0 = the listener port).
    pub access_port: u16,
    pub auto_firewall: bool,
    /// HTTP/1 and HTTP/2 transport write idle limit in seconds. Zero disables it.
    #[serde(skip_serializing_if = "skip_zero")]
    pub client_idle_write_secs: u32,
    pub sites: Vec<Site>,
    /// This listener is the default site target.
    pub default: bool,
    pub remark: String,
}

fn skip_zero(secs: &u32) -> bool {
    *secs == 0
}

/// The TCP binding shared by startup, reload comparison and preflight.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct ListenerBind {
    pub address: SocketAddr,
    pub ipv6_only: bool,
}

impl Listener {
    pub(crate) fn transport_write_idle(&self) -> Result<Option<Duration>, &'static str> {
        let seconds = self.client_idle_write_secs;
        if seconds > 3_600 {
            return Err("clientIdleWriteSecs must be in 0..=3600");
        }
        Ok((seconds != 0).then(|| Duration::from_secs(u64::from(seconds))))
    }

    pub fn binding(&self) -> Result<ListenerBind, (&'static str, &'static str)> {
        let ipv6_only = match self.network.as_str() {
            "" | "tcp" | "tcp4" => false,
            "tcp6" => true,
            _ => return Err(("network", "network must be empty, tcp, tcp4 or tcp6")),
        };
        let ip = if self.listen_ip.is_empty() {
            if ipv6_only {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            }
        } else {
            self.listen_ip
                .parse()
                .map_err(|_| ("listenIp", "invalid listener IP address"))?
        };
        if (self.network == "tcp4" && !ip.is_ipv4())
            || (ipv6_only && !matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_none()))
        {
            return Err(("listenIp", "listenIp does not match the configured network"));
        }
        Ok(ListenerBind {
            address: SocketAddr::new(ip, self.port),
            ipv6_only,
        })
    }

    pub fn extra_http_binding(&self) -> Result<Option<ListenerBind>, (&'static str, &'static str)> {
        if self.http_port.is_empty() {
            return Ok(None);
        }
        let port = self.http_port.parse::<u16>().map_err(|_| {
            (
                "httpPort",
                "httpPort must be empty or a TCP port in 0..=65535",
            )
        })?;
        if port == 0 {
            return Ok(None);
        }
        if port == self.port {
            return Err((
                "httpPort",
                "httpPort must differ from the main listener port",
            ));
        }
        let mut binding = self.binding()?;
        binding.address.set_port(port);
        Ok(Some(binding))
    }
}

fn deserialize_http_port<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Port {
        Number(u16),
        String(String),
    }
    Ok(match Port::deserialize(deserializer)? {
        Port::Number(port) => port.to_string(),
        Port::String(port) => port,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PlainHttp {
    Legacy(bool),
    Mode(PlainHttpMode),
}

impl Default for PlainHttp {
    fn default() -> Self {
        Self::Legacy(false)
    }
}

impl PlainHttp {
    pub(crate) fn mode(self) -> PlainHttpMode {
        match self {
            Self::Legacy(false) => PlainHttpMode::Off,
            Self::Legacy(true) => PlainHttpMode::Redirect,
            Self::Mode(mode) => mode,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlainHttpMode {
    #[default]
    #[serde(rename = "")]
    Off,
    Redirect,
    Serve,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Site {
    pub key: String,
    pub name: String,
    /// Upstream semantics: sites default to enabled.
    #[serde(default = "Site::default_true")]
    pub enable: bool,
    pub group: String,
    /// Domain rules; at most one `*` per entry.
    pub domains: Vec<String>,
    /// proxy | redirect | static | text | panel | close.
    #[serde(alias = "type")]
    pub site_type: String,
    /// The navigation panel key (site_type = panel).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub panel: String,
    /// Reverse-proxy fields (site_type = proxy).
    pub targets: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<LocationSite>,
    /// Load policy: "" | round_robin | random | ip_hash | least_conn.
    pub lb_policy: String,
    pub upstream_h2c: bool,
    /// WP-23 transport options (proxy sites).
    pub use_target_host: bool,
    /// Forward X-Forwarded-* / X-Real-IP to the backend (default true).
    #[serde(default = "Site::default_true")]
    pub forwarded_headers: bool,
    pub insecure_skip_verify: bool,
    pub disable_keep_alives: bool,
    /// Send PROXY protocol v2 to the backend.
    pub send_proxy_protocol: bool,
    /// Use the visitor's hostname as SNI (and verify against it) toward
    /// HTTPS backends.
    pub upstream_sni_from_host: bool,
    /// Fixed TLS server identity for this site's HTTPS backends.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_tls_server_name: String,
    /// PEM trust bundle in the private configuration directory.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_ca_file: String,
    pub pass_auth_cookies: bool,
    /// WP-27 内存响应缓存：per-site LRU with path rules (proxy sites
    /// only; the proxy consults it between authentication and the
    /// forward).
    #[serde(default)]
    pub cache: crate::web::cache::CacheConfig,
    /// WP-25 认证范围: authentication applies only to paths whose rule
    /// marks `auth: on` (the reserved auth paths and the knock page
    /// always answer).
    pub auth_optional: bool,
    /// WP-25 认证标记: the outer layer trusts the inner layer's signed
    /// `X-Gately-Auth` marker (only meaningful without site-level
    /// authentication).
    pub trust_backend_auth: bool,
    /// Backend timeouts; 0 = the default (connect/TLS 10s, header
    /// unlimited).
    pub timeouts_connect_secs: u32,
    pub timeouts_tls_secs: u32,
    /// 0 = unlimited.
    pub timeouts_response_secs: u32,
    /// Idle upload reads in seconds; 0 keeps the existing proxy behavior.
    pub client_idle_read_secs: u32,
    /// Upstream response body idle timeout in seconds. Omitted or zero disables it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_idle_read_secs: Option<u32>,
    /// Visitor write idle timeout, reserved for transport integration.
    pub client_idle_write_secs: u32,
    /// WP-23 traffic features.
    pub rewrites: Vec<RewriteSite>,
    /// `Key: Value` lines; an empty value deletes.
    pub request_headers: Vec<String>,
    pub response_headers: Vec<String>,
    /// Opt in to the site's built-in error page and upstream interception.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_page: Option<ErrorPageSite>,
    /// Opt in to gzip for a public proxy, fixed-text or static site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<super::compress::CompressConfig>,
    /// Opt in to per-peer request rate limiting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<super::rate_limit::RateLimitConfig>,
    /// Record selected response metadata for this site in the Web log.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub access_log: bool,
    /// Optional WAF instance key for this proxy site.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub waf: String,
    /// Empty allow list = CORS disabled.
    pub cors: CorsSite,
    /// At most 16 entries.
    pub identity_headers: Vec<IdentitySite>,
    /// Per-user routes (require authentication, WP-24).
    pub user_routes: Vec<UserRouteSite>,
    /// Redirect fields (site_type = redirect).
    pub redirect_to: String,
    pub redirect_code: u16,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub keep_path: bool,
    /// Static-file fields (site_type = static).
    pub root: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub clean_urls: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub not_found_page: String,
    /// Fixed-text fields (site_type = text).
    pub text_body: String,
    pub text_content_type: String,
    /// 0 = the default 200 (upstream statusCode).
    pub text_status_code: u16,
    /// Health check (proxy sites): mode "" | http | tcp.
    pub health_mode: String,
    pub health_path: String,
    pub health_interval_secs: u32,
    pub health_timeout_secs: u32,
    pub health_fails: u32,
    pub health_passes: u32,
    /// Source access lists (WP-36 shape, validated in WP-24/26).
    pub access_allow: Vec<String>,
    pub access_deny: Vec<String>,
    /// WP-24 authentication (site-level).
    pub basic_auth: bool,
    pub web_auth: bool,
    /// `name:password` lines; plaintext is hashed on save.
    pub users: Vec<String>,
    /// Shared users may authenticate here (TOTP users via web flow only).
    pub shared_users: bool,
    /// WP-25 后台登录免认证: a live management session's gately_admin
    /// cookie authenticates the administrator (requires an SSO domain).
    pub admin_pass: bool,
    /// Login page style override (loginStyle).
    pub login_style: String,
    /// WP-25: third-party login allow list `provider:identity` lines
    /// (`provider:*` admits any account of that provider); aliases such as
    /// the GitHub numeric id or the OIDC sub match too.
    pub oauth_users: Vec<String>,
    /// WP-26 country filtering: "" = off, "allow" = the listed countries
    /// may access, "deny" = they may not. ISO codes; private addresses
    /// always pass; deny admits addresses the database cannot resolve.
    pub country_mode: String,
    /// The ISO country codes the mode applies to.
    pub countries: Vec<String>,
    /// WP-26: temporary share links for this site (`?_gs=token`).
    pub share_links: Vec<ShareLinkSite>,
    /// WP-26: the knock rule key this site requires admission from
    /// (empty = no knock). Authenticated visitors can register grants
    /// for it through the entry page.
    pub knock_rule: String,
    /// Optional plain-text heading and description for this site's login form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_branding: Option<LoginBranding>,
    /// WP-25: forward authentication (Authelia-style); mutually
    /// exclusive with basicAuth/webAuth.
    pub forward_auth: Option<ForwardAuthSite>,
    /// WP-25: verified Gately credentials skip the WAF (consumed by
    /// WP-52/55; the credential classes live in auth::trust).
    pub trust_auth_users: bool,
    pub remark: String,
}

/// A segment-boundary prefix with optional backend and request-header overrides.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct LocationSite {
    pub prefix: String,
    pub strip_prefix: bool,
    pub targets: Vec<String>,
    pub request_headers: Vec<String>,
}

/// Forward-auth configuration (WP-25): the bodyless GET goes to `url`;
/// 401 answers either redirect to `loginUrl` or — with
/// `loginFromLocation` — to the Location the auth service itself sent.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ForwardAuthSite {
    pub url: String,
    pub login_url: String,
    pub login_from_location: bool,
    #[serde(default)]
    pub copy_headers: Vec<String>,
}

/// Built-in error page selection and optional upstream status matches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorPageSite {
    /// Built-in style ID. Empty uses the minimal page.
    pub style: String,
    /// Comma-separated codes, ranges and classes such as `404,5xx`.
    pub intercept: String,
}

impl ErrorPageSite {
    pub(crate) fn compile(&self) -> Result<super::error_pages::ErrorPageOptions, String> {
        Ok(super::error_pages::ErrorPageOptions {
            style: self.style.parse()?,
            custom: None,
            intercept: super::error_pages::StatusSpec::parse_list(&self.intercept)?,
        })
    }
}

impl Default for Site {
    /// The upstream semantics the serde defaults express: sites start
    /// enabled with forwarding headers on. A manual impl keeps the Rust
    /// `Site::default()` (used by the migration and the UI) consistent
    /// with what a JSON document without those fields deserializes to.
    fn default() -> Self {
        Self {
            enable: true,
            forwarded_headers: true,
            key: String::new(),
            name: String::new(),
            group: String::new(),
            domains: Vec::new(),
            site_type: String::new(),
            panel: String::new(),
            targets: Vec::new(),
            locations: Vec::new(),
            lb_policy: String::new(),
            upstream_h2c: false,
            use_target_host: false,
            insecure_skip_verify: false,
            disable_keep_alives: false,
            send_proxy_protocol: false,
            upstream_sni_from_host: false,
            upstream_tls_server_name: String::new(),
            upstream_ca_file: String::new(),
            pass_auth_cookies: false,
            cache: crate::web::cache::CacheConfig::default(),
            auth_optional: false,
            trust_backend_auth: false,
            admin_pass: false,
            timeouts_connect_secs: 0,
            timeouts_tls_secs: 0,
            timeouts_response_secs: 0,
            client_idle_read_secs: 0,
            upstream_idle_read_secs: None,
            client_idle_write_secs: 0,
            rewrites: Vec::new(),
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            error_page: None,
            compression: None,
            rate_limit: None,
            access_log: false,
            waf: String::new(),
            cors: Default::default(),
            identity_headers: Vec::new(),
            user_routes: Vec::new(),
            redirect_to: String::new(),
            redirect_code: 0,
            keep_path: false,
            root: String::new(),
            clean_urls: false,
            not_found_page: String::new(),
            text_body: String::new(),
            text_content_type: String::new(),
            text_status_code: 0,
            health_mode: String::new(),
            health_path: String::new(),
            health_interval_secs: 0,
            health_timeout_secs: 0,
            health_fails: 0,
            health_passes: 0,
            access_allow: Vec::new(),
            access_deny: Vec::new(),
            basic_auth: false,
            web_auth: false,
            users: Vec::new(),
            shared_users: false,
            login_style: String::new(),
            oauth_users: Vec::new(),
            country_mode: String::new(),
            countries: Vec::new(),
            share_links: Vec::new(),
            knock_rule: String::new(),
            login_branding: None,
            forward_auth: None,
            trust_auth_users: false,
            remark: String::new(),
        }
    }
}

impl Site {
    /// Serde field default: forwarding headers stay on unless disabled.
    fn default_true() -> bool {
        true
    }

    pub(crate) fn connect_timeout(&self) -> Result<Option<Duration>, &'static str> {
        let seconds = self.timeouts_connect_secs;
        if seconds > 300 {
            return Err("timeoutsConnectSecs 范围是 1..=300（0 表示使用默认值）");
        }
        Ok((seconds != 0).then(|| Duration::from_secs(u64::from(seconds))))
    }

    pub(crate) fn response_header_timeout(&self) -> Result<Option<Duration>, &'static str> {
        let seconds = self.timeouts_response_secs;
        if seconds > 86_400 {
            return Err("timeoutsResponseSecs 范围是 1..=86400（0 表示使用默认值）");
        }
        Ok((seconds != 0).then(|| Duration::from_secs(u64::from(seconds))))
    }

    pub(crate) fn upstream_read_idle_timeout(&self) -> Result<Option<Duration>, &'static str> {
        let seconds = self.upstream_idle_read_secs.unwrap_or_default();
        if seconds > 3_600 {
            return Err("upstreamIdleReadSecs must be in 0..=3600");
        }
        if seconds != 0 && self.site_type.trim() != "proxy" {
            return Err("upstreamIdleReadSecs requires a proxy site");
        }
        Ok((seconds != 0).then(|| Duration::from_secs(u64::from(seconds))))
    }

    pub(crate) fn upstream_tls_name(&self) -> Result<Option<DnsName<'static>>, &'static str> {
        let name = self.upstream_tls_server_name.trim();
        if name.is_empty() {
            return Ok(None);
        }
        if self.site_type.trim() != "proxy" {
            return Err("upstreamTlsServerName requires a proxy site");
        }
        if self.upstream_sni_from_host || self.insecure_skip_verify || self.upstream_h2c {
            return Err(
                "upstreamTlsServerName requires verified TLS and is incompatible with upstreamSniFromHost and upstreamH2c",
            );
        }
        match ServerName::try_from(name.to_ascii_lowercase()) {
            Ok(ServerName::DnsName(name)) => Ok(Some(name)),
            _ => Err("upstreamTlsServerName requires a valid DNS name"),
        }
    }

    pub(crate) fn upstream_ca_file(&self) -> Result<Option<&str>, &'static str> {
        let file = self.upstream_ca_file.trim();
        if file.is_empty() {
            return Ok(None);
        }
        if self.site_type.trim() != "proxy"
            || self.upstream_h2c
            || self.insecure_skip_verify
            || self.upstream_sni_from_host
        {
            return Err("upstreamCaFile requires a verified HTTPS proxy");
        }
        if !file.strip_suffix(".pem").is_some_and(|name| {
            (1..=60).contains(&name.len())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }) {
            return Err(
                "upstreamCaFile requires a single PEM filename in the configuration directory",
            );
        }
        Ok(Some(file))
    }

    /// Validates static-site settings for configuration compilation and migration.
    pub fn validate_static_options(&self) -> Result<(), (&'static str, &'static str)> {
        if self.site_type != "static" {
            if self.clean_urls {
                return Err(("cleanUrls", "cleanUrls requires a static site"));
            }
            if !self.not_found_page.is_empty() {
                return Err(("notFoundPage", "notFoundPage requires a static site"));
            }
        }
        let page = &self.not_found_page;
        if !page.is_empty()
            && (page.len() > 4096
                || page.split('/').any(|segment| {
                    matches!(segment, "" | "." | "..") || segment.contains(['\\', ':', '\0'])
                }))
        {
            return Err((
                "notFoundPage",
                "notFoundPage must be a relative path of at most 4096 bytes inside the static root",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_compression(&self) -> Result<(), &'static str> {
        if self.compression.is_some_and(|config| config.enabled)
            && (!matches!(self.site_type.as_str(), "proxy" | "text" | "static")
                || self.basic_auth
                || self.web_auth
                || self.shared_users
                || self.trust_auth_users
                || self.forward_auth.is_some())
        {
            return Err(
                "compression requires a proxy, fixed-text or static site without authentication",
            );
        }
        Ok(())
    }
}

/// One rewrite rule: internal rewrite (`redirect = false`, `to` starts
/// with `/`) or redirect (`code` 0 = 302).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct RewriteSite {
    pub pattern: String,
    pub to: String,
    pub redirect: bool,
    pub code: u16,
}

/// CORS configuration; empty `allow_origins` disables it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CorsSite {
    pub allow_origins: Vec<String>,
    pub allow_methods: Vec<String>,
    pub allow_headers: Vec<String>,
    pub allow_credentials: bool,
    pub max_age_secs: u32,
}

/// One identity header: `header` + `field` (user/email/name/groups).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentitySite {
    pub header: String,
    pub field: String,
}

/// One per-user route: `users` (names or `provider:id`) to `targets`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct UserRouteSite {
    pub users: Vec<String>,
    pub targets: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A realistic upstream-style webservice.json: two listeners, one site of
    /// each type (proxy / redirect / static / text), all camelCase.
    const WEBSERVICE_JSON: &str = r#"{
        "settings": { "enable": true, "responseHeaderTimeoutMs": 15000 },
        "listeners": [
            {
                "key": "web",
                "name": "Public Web",
                "enable": true,
                "network": "tcp",
                "listenIp": "0.0.0.0",
                "port": 443,
                "tls": true,
                "minTls": "1.2",
                "plainHttp": false,
                "httpPort": "80",
                "acceptProxyProtocol": true,
                "accessScheme": "https",
                "accessPort": 0,
                "autoFirewall": true,
                "default": true,
                "remark": "edge entry",
                "sites": [
                    {
                        "key": "api",
                        "name": "API Gateway",
                        "enable": true,
                        "group": "backend",
                        "domains": ["api.example.com", "*.api.example.com"],
                        "siteType": "proxy",
                        "targets": ["127.0.0.1:8080", "127.0.0.1:8081"],
                        "upstreamH2c": true,
                        "healthMode": "http",
                        "healthPath": "/healthz",
                        "healthIntervalSecs": 10,
                        "healthTimeoutSecs": 3,
                        "healthFails": 3,
                        "healthPasses": 2,
                        "accessAllow": ["10.0.0.0/8", "192.168.1.1"],
                        "accessDeny": ["203.0.113.0/24"],
                        "remark": "reverse proxy"
                    },
                    {
                        "key": "old",
                        "name": "Legacy Redirect",
                        "enable": true,
                        "group": "",
                        "domains": ["old.example.com"],
                        "siteType": "redirect",
                        "redirectTo": "https://example.com/",
                        "redirectCode": 301,
                        "remark": ""
                    },
                    {
                        "key": "docs",
                        "name": "Static Docs",
                        "enable": true,
                        "group": "",
                        "domains": ["docs.example.com"],
                        "siteType": "static",
                        "root": "/var/www/docs",
                        "remark": ""
                    },
                    {
                        "key": "maintenance",
                        "name": "Maintenance Notice",
                        "enable": false,
                        "group": "",
                        "domains": ["status.example.com"],
                        "siteType": "text",
                        "textBody": "Under maintenance",
                        "textContentType": "text/plain",
                        "remark": ""
                    }
                ]
            },
            {
                "key": "admin",
                "name": "Admin Panel",
                "enable": false,
                "network": "tcp",
                "listenIp": "127.0.0.1",
                "port": 8443,
                "tls": true,
                "minTls": "1.3",
                "plainHttp": false,
                "httpPort": "",
                "acceptProxyProtocol": false,
                "accessScheme": "",
                "accessPort": 8443,
                "autoFirewall": false,
                "default": false,
                "remark": "loopback only",
                "sites": []
            }
        ]
    }"#;

    #[test]
    fn deserializes_upstream_style_config() {
        let config: FileConfig = serde_json::from_str(WEBSERVICE_JSON).expect("valid config");

        assert!(config.settings.enable);
        assert_eq!(config.settings.response_header_timeout_ms, 15_000);
        assert_eq!(config.listeners.len(), 2);

        let web = &config.listeners[0];
        assert_eq!(web.key, "web");
        assert_eq!(web.name, "Public Web");
        assert!(web.enable);
        assert_eq!(web.network, "tcp");
        assert_eq!(web.listen_ip, "0.0.0.0");
        assert_eq!(web.port, 443);
        assert!(web.tls);
        assert_eq!(web.min_tls, "1.2");
        assert_eq!(web.plain_http, PlainHttp::Legacy(false));
        assert_eq!(web.http_port, "80");
        assert!(web.accept_proxy_protocol);
        assert_eq!(web.access_scheme, "https");
        assert_eq!(web.access_port, 0);
        assert!(web.auto_firewall);
        assert!(web.default);
        assert_eq!(web.remark, "edge entry");
        assert_eq!(web.sites.len(), 4);

        // proxy site
        let proxy = &web.sites[0];
        assert_eq!(proxy.key, "api");
        assert_eq!(proxy.site_type, "proxy");
        assert_eq!(proxy.domains, vec!["api.example.com", "*.api.example.com"]);
        assert_eq!(proxy.targets, vec!["127.0.0.1:8080", "127.0.0.1:8081"]);
        assert!(proxy.upstream_h2c);
        assert_eq!(proxy.health_mode, "http");
        assert_eq!(proxy.health_path, "/healthz");
        assert_eq!(proxy.health_interval_secs, 10);
        assert_eq!(proxy.health_timeout_secs, 3);
        assert_eq!(proxy.health_fails, 3);
        assert_eq!(proxy.health_passes, 2);

        // redirect site
        let redirect = &web.sites[1];
        assert_eq!(redirect.site_type, "redirect");
        assert_eq!(redirect.redirect_to, "https://example.com/");
        assert_eq!(redirect.redirect_code, 301);

        // static site
        let static_site = &web.sites[2];
        assert_eq!(static_site.site_type, "static");
        assert_eq!(static_site.root, "/var/www/docs");

        // text site
        let text = &web.sites[3];
        assert_eq!(text.site_type, "text");
        assert_eq!(text.text_body, "Under maintenance");
        assert_eq!(text.text_content_type, "text/plain");
        assert!(!text.enable);

        // second listener
        let admin = &config.listeners[1];
        assert_eq!(admin.key, "admin");
        assert_eq!(admin.listen_ip, "127.0.0.1");
        assert_eq!(admin.port, 8443);
        assert_eq!(admin.min_tls, "1.3");
        assert_eq!(admin.access_port, 8443);
        assert!(!admin.default);
        assert!(admin.sites.is_empty());
    }

    #[test]
    fn unknown_fields_rejected() {
        // unknown field on a listener
        let listener = r#"{
            "key": "web",
            "bogusField": 1,
            "sites": []
        }"#;
        let err =
            serde_json::from_str::<Listener>(listener).expect_err("must reject unknown field");
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );

        // unknown field on a site
        let site = r#"{
            "key": "api",
            "siteType": "proxy",
            "bogusField": 1,
            "targets": ["127.0.0.1:8080"]
        }"#;
        let err = serde_json::from_str::<Site>(site).expect_err("must reject unknown field");
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn defaults_applied_on_empty() {
        let config: FileConfig = serde_json::from_str("{}").expect("empty object parses");
        assert_eq!(config, FileConfig::default());
        assert!(!config.settings.enable);
        assert_eq!(config.settings.response_header_timeout_ms, 30_000);
        assert!(config.listeners.is_empty());

        // Partial settings fall back to per-field defaults too.
        let config: FileConfig =
            serde_json::from_str(r#"{ "settings": { "enable": true } }"#).expect("parses");
        assert!(config.settings.enable);
        assert_eq!(config.settings.response_header_timeout_ms, 30_000);
    }

    #[test]
    fn roundtrip_preserves_fields() {
        let original = FileConfig {
            settings: Settings {
                enable: true,
                stats_enabled: true,
                response_header_timeout_ms: 45_000,
                auth_secret: String::new(),
                auth_users: Vec::new(),
                ip_lists: Vec::new(),
                sso_domains: Vec::new(),
                auto_ban_seconds: 0,
                self_service_password: false,
                passkey_login: false,
                auth_marker_key: String::new(),
                oauth_providers: Vec::new(),
                oauth_callback_base: String::new(),
                oidc: None,
            },
            listeners: vec![
                Listener {
                    key: "web".into(),
                    name: "Public Web".into(),
                    enable: true,
                    network: "tcp".into(),
                    listen_ip: "0.0.0.0".into(),
                    port: 443,
                    tls: true,
                    min_tls: "1.2".into(),
                    plain_http: PlainHttp::Legacy(true),
                    http_port: "80".into(),
                    http_port_mode: PlainHttpMode::Off,
                    accept_proxy_protocol: true,
                    access_scheme: "https".into(),
                    access_port: 8443,
                    auto_firewall: true,
                    client_idle_write_secs: 30,
                    sites: vec![Site {
                        key: "api".into(),
                        name: "API Gateway".into(),
                        enable: true,
                        group: "backend".into(),
                        domains: vec!["api.example.com".into()],
                        site_type: "proxy".into(),
                        targets: vec!["127.0.0.1:8080".into()],
                        upstream_h2c: true,
                        health_mode: "tcp".into(),
                        health_interval_secs: 5,
                        health_timeout_secs: 2,
                        health_fails: 2,
                        health_passes: 1,
                        access_allow: vec!["10.0.0.0/8".into()],
                        access_deny: vec!["203.0.113.0/24".into()],
                        remark: "primary api".into(),
                        ..Site::default()
                    }],
                    default: true,
                    remark: "edge".into(),
                },
                Listener::default(),
            ],
            panels: Vec::new(),
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let decoded: FileConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, original);
    }

    #[test]
    fn proxy_protocol_and_access_lists() {
        // Rule-level access lists are Site fields renamed to accessAllow /
        // accessDeny; verify the camelCase JSON roundtrips through them.
        let site: Site = serde_json::from_str(
            r#"{
                "key": "api",
                "siteType": "proxy",
                "accessAllow": ["10.0.0.0/8", "192.168.1.1"],
                "accessDeny": ["203.0.113.0/24"]
            }"#,
        )
        .expect("parses");
        assert_eq!(site.access_allow, vec!["10.0.0.0/8", "192.168.1.1"]);
        assert_eq!(site.access_deny, vec!["203.0.113.0/24"]);

        // And listener-level acceptProxyProtocol keeps its camelCase name.
        let listener: Listener =
            serde_json::from_str(r#"{ "acceptProxyProtocol": true }"#).expect("parses");
        assert!(listener.accept_proxy_protocol);

        // Roundtrip through a full listener keeps the lists intact.
        let listener = Listener {
            key: "web".into(),
            accept_proxy_protocol: true,
            sites: vec![site],
            ..Listener::default()
        };
        let json = serde_json::to_string(&listener).expect("serialize");
        assert!(json.contains(r#""accessAllow":["10.0.0.0/8","192.168.1.1"]"#));
        assert!(json.contains(r#""accessDeny":["203.0.113.0/24"]"#));
        assert!(json.contains(r#""acceptProxyProtocol":true"#));
        let decoded: Listener = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, listener);
    }
}
