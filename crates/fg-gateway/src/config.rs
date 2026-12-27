use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use hyper::http::uri::{Authority, PathAndQuery};
use tokio::{fs, io::AsyncReadExt};

use crate::{
    acme::{AcmeConfig, Managed},
    backend::BackendPool,
    domains,
    forward_ports::MAX_LISTENERS,
    health::HealthCheck,
    l4::portforward::bridge,
    site::SiteResponse,
    tcp_forward::TcpForward,
    tls::{self, Tls},
    udp_forward::UdpForward,
    web::{
        identity::IdentityHeader,
        proxy::{cors::Cors, headers::HeaderEdit, rewrite::Rewrite},
        upstream::Policy,
    },
};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_ROUTES: usize = 1024;
const MAX_BACKENDS: usize = 2048;

// The legacy TOML shapes live in `legacy_config` (WP-39 step 1) so the
// migration tool shares exactly what this loader validated.
use crate::legacy_config::RawConfig;
pub(crate) use crate::legacy_config::Settings;

pub(crate) struct Config {
    pub disabled_modules: Vec<String>,
    pub settings: Settings,
    pub web: Vec<WebConfig>,
    pub oidc: Option<Arc<crate::web::oidc::OidcProvider>>,
    pub acme: Option<AcmeConfig>,
    pub tcp_forward: Vec<TcpForward>,
    pub udp_forward: Vec<UdpForward>,
    /// WP-31 ssl.json certificate state (empty provider when the file is
    /// absent); the renewal scheduler keeps the live generation current.
    pub certs: Arc<crate::certs::SslState>,
    /// WP-26 ipLists: the subscription feeds (the server spawns the
    /// refresh loop into the shared registry).
    pub ip_list_feeds: Vec<fg_net::ip_list_feed::Feed>,
    /// The configuration directory (None on the legacy TOML path); the
    /// ip list caches live next to the config.
    pub config_dir: Option<std::path::PathBuf>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct WebStartup {
    pub key: String,
    pub binding: crate::web::model::ListenerBind,
    pub extra_http: Option<crate::web::model::ListenerBind>,
    pub tls: bool,
    pub auto_firewall: bool,
}

pub(crate) struct WebConfig {
    pub startup: WebStartup,
    pub routes: Routes,
    pub tls: Tls,
    pub authenticator: Option<Arc<crate::web::auth::Authenticator>>,
    pub plain_http: crate::web::model::PlainHttpMode,
    pub client_write_idle: Option<Duration>,
    /// An extra HTTP redirect uses the bound TLS port when this is `Some(0)`.
    pub extra_https_port: Option<u16>,
}

pub(crate) struct Routes {
    // `pub(crate)` so `web::bridge` can assemble the table for the
    // webservice model (WP-20 step 5); `load` remains the other
    // constructor.
    pub(crate) by_host: HashMap<String, Vec<Route>>,
    pub(crate) wildcards: Vec<String>,
    pub(crate) panels: Option<Arc<crate::web::panel::PanelStore>>,
    pub(crate) default_error_page: Option<Arc<crate::web::error_pages::ErrorPageOptions>>,
    pub(crate) observations: Option<Arc<crate::web::obs::ObsHub>>,
    pub(crate) rate_limits: Option<SiteLimiters>,
    pub(crate) access_logs: bool,
}

pub(crate) type SiteLimiters = HashMap<
    (String, String),
    (
        crate::web::rate_limit::RateLimit,
        crate::web::rate_limit::Limiter,
    ),
>;

pub(crate) struct Route {
    pub prefix: String,
    pub action: RouteAction,
    pub error_page: Option<Arc<crate::web::error_pages::ErrorPageOptions>>,
    pub observation: Option<Arc<crate::web::obs::SiteObs>>,
    pub limiter: Option<crate::web::rate_limit::Limiter>,
    pub access_log: Option<Arc<crate::web::obs::access_log::ResponseLog>>,
}

pub(crate) enum RouteAction {
    Proxy(ProxyRoute),
    Response(SiteResponse),
    Panel(Box<PanelRoute>),
    Close,
}

pub(crate) struct PanelRoute {
    pub key: String,
    pub options: SiteProxyOptions,
    pub source: crate::source_policy::SourcePolicy,
}

pub(crate) struct ProxyRoute {
    pub backends: BackendPool,
    pub locations: Box<[ProxyLocation]>,
    pub websocket: bool,
    pub upstream_h2c: bool,
    pub gzip: bool,
    pub health: Option<HealthCheck>,
    /// WP-23 per-site options. The TOML path uses the legacy behavior:
    /// always send the target host, always forward, nothing else.
    pub options: Box<SiteProxyOptions>,
    /// WP-27 内存响应缓存: the site's live LRU when the cache is
    /// enabled (the forward path consults it on GETs).
    pub cache_store: Option<Arc<crate::web::cache::store::ResponseCache>>,
    /// The owning site's key (the management plane keys cache stats
    /// and purges by it).
    pub site_key: String,
}

pub(crate) struct ProxyLocation {
    pub prefix: String,
    pub strip_prefix: bool,
    pub backends: Option<BackendPool>,
    pub request_headers: Vec<HeaderEdit>,
}

/// The WP-23 per-site reverse-proxy options, compiled once per site.
pub(crate) struct SiteProxyOptions {
    #[cfg(feature = "waf")]
    pub waf: String,
    /// Send the target address as `Host` (legacy behavior) instead of
    /// keeping the client's `Host`.
    pub use_target_host: bool,
    /// Write X-Forwarded-* / X-Real-IP to the backend.
    pub forwarded_headers: bool,
    /// Optional override for the upstream TCP connection deadline.
    pub connect_timeout: Option<Duration>,
    /// Optional fixed DNS identity for SNI and certificate verification.
    pub upstream_tls_name: Option<rustls::pki_types::DnsName<'static>>,
    /// Site-specific verification roots. Unset sites use the default client.
    pub upstream_tls: Option<Arc<rustls::ClientConfig>>,
    /// WP-23: drop backend connections instead of keeping them idle
    /// (the plan's disableKeepAlives; insecureSkipVerify is baked into
    /// the site's upstream_tls config by the bridge).
    pub disable_keep_alives: bool,
    /// WP-27 内存响应缓存: the compiled per-site cache settings (the
    /// proxy consults the shared ResponseCache between authentication
    /// and the forward — the hit/miss integration is the next batch).
    #[allow(dead_code)] // wired when the proxy hit/miss lands
    pub cache: crate::web::cache::CacheConfig,
    /// Shared by routes with matching overrides within the generation.
    pub upstream_clients: Option<Arc<crate::proxy::UpstreamClients>>,
    /// Per-site response header deadline; None falls back to the
    /// settings-level timeout.
    pub response_header_timeout: Option<Duration>,
    /// Explicit deadline while waiting for the next upstream response frame.
    pub upstream_read_idle: Option<Duration>,
    /// Explicit timeout while waiting for the visitor's next upload frame.
    pub client_read_idle: Option<Duration>,
    /// Stripped from every request on this site (forgery guard).
    pub identity: Vec<IdentityHeader>,
    pub rewrites: Vec<Rewrite>,
    pub request_headers: Vec<HeaderEdit>,
    pub response_headers: Vec<HeaderEdit>,
    pub cors: Option<Cors>,
    /// Retry the next backend on a connection failure (WP-23). The TOML
    /// path keeps the legacy single-attempt behavior; the webservice
    /// model enables it for multi-backend proxy sites.
    pub retry: bool,
    /// WP-24: HTTP basic authentication on this site. The TOML path
    /// never enables it (no auth users there), keeping legacy behavior.
    pub basic_auth: bool,
    /// WP-24: web authentication (login page + signed session cookie).
    pub web_auth: bool,
    /// WP-24: the site's `name:password` user entries, verbatim (the
    /// auth dispatch verifies against them).
    pub site_users: Arc<[String]>,
    /// WP-24: shared users may authenticate here (TOTP users via the
    /// web flow only).
    pub shared_users: bool,
    /// WP-24: per-site login page style override (`loginStyle`).
    pub login_style: String,
    /// WP-25 后台登录免认证: a live management session's gately_admin
    /// cookie authenticates the administrator (requires an SSO domain).
    pub admin_pass: bool,
    /// WP-26: this site's temporary share links (`?_gs=token`).
    pub share_links: Vec<crate::web::access::share_link::ShareLink>,
    /// WP-26: the signed share-session cookie name for this site.
    pub share_cookie_name: String,
    /// WP-86: plain text for the login form, shared by matched requests.
    pub login_branding: Option<Arc<crate::web::auth::login_page::LoginBranding>>,
    /// WP-24: the signed session cookie name for this site
    /// (`gately_site_<hash>`), compiled by the webservice bridge. Empty
    /// on the TOML path (no web auth there).
    pub cookie_name: String,
    /// WP-25: the third-party login allow list (provider:identity).
    pub oauth_users: Vec<String>,
    /// WP-25: forward authentication — a bodyless sub-request per
    /// authenticated request; the visitor's 401 answers come straight
    /// from the auth service. None = not configured.
    pub forward_auth: Option<crate::web::auth::forward_auth::ForwardAuth>,
    /// WP-25: verified Gately credentials skip the WAF (the credential
    /// classes and the basic-auth cache live in web::auth::trust).
    /// Compiled now; the WAF consumption point arrives with WP-52/55.
    #[allow(dead_code)]
    pub trust_auth_users: bool,
    /// WP-23 出站 PROXY: send a PROXY v2 preamble to the backend
    /// (mutually exclusive with SNI-from-host per the validation).
    /// 已编译待发送路径接线（非池化连接）。
    #[allow(dead_code)] // the send path lands in the dedicated connection batch
    pub send_proxy_protocol: bool,
    /// WP-25 认证范围: only rule-marked `auth: on` paths authenticate.
    pub auth_optional: bool,
    /// WP-25 认证标记: the outer layer admits on the inner layer's
    /// signed marker (site-level auth must be off).
    pub trust_backend_auth: bool,
    /// WP-25 双层 Gately: forward the Gately login cookies to the
    /// backend instead of stripping them (site auth must be off).
    pub pass_auth_cookies: bool,
    /// WP-26: the access decision inputs — deny-list entries and the
    /// IP-list keys (whitelist or blacklist), compiled per site. The
    /// ban table and the list registry are process-wide (the Proxy
    /// carries them).
    pub access: Option<crate::web::access::AccessDecision>,
    /// WP-26: path rules carrying per-prefix list overrides.
    pub path_rules: Vec<crate::web::access::path_rules::PathRule>,
}

impl Default for SiteProxyOptions {
    fn default() -> Self {
        Self {
            #[cfg(feature = "waf")]
            waf: String::new(),
            use_target_host: true,
            forwarded_headers: true,
            connect_timeout: None,
            upstream_tls_name: None,
            upstream_tls: None,
            disable_keep_alives: false,
            cache: crate::web::cache::CacheConfig::default(),
            upstream_clients: None,
            response_header_timeout: None,
            upstream_read_idle: None,
            client_read_idle: None,
            identity: Vec::new(),
            rewrites: Vec::new(),
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            cors: None,
            retry: false,
            basic_auth: false,
            web_auth: false,
            site_users: Arc::default(),
            shared_users: false,
            admin_pass: false,
            share_links: Vec::new(),
            share_cookie_name: String::new(),
            login_style: String::new(),
            login_branding: None,
            cookie_name: String::new(),
            oauth_users: Vec::new(),
            forward_auth: None,
            trust_auth_users: false,
            send_proxy_protocol: false,
            auth_optional: false,
            trust_backend_auth: false,
            pass_auth_cookies: false,
            access: None,
            path_rules: Vec::new(),
        }
    }
}

impl Routes {
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Route)> {
        self.by_host
            .iter()
            .flat_map(|(host, routes)| routes.iter().map(|route| (host.as_str(), route)))
    }

    #[cfg(test)]
    pub fn find(&self, host: &str, path: &str) -> Option<&Route> {
        self.find_with_capture(host, path).map(|(route, _)| route)
    }

    pub fn find_with_capture<'a>(
        &self,
        host: &'a str,
        path: &str,
    ) -> Option<(&Route, Option<&'a str>)> {
        let (routes, capture) = if let Some(routes) = self.by_host.get(host) {
            (routes, None)
        } else {
            let (matching, capture) = self
                .wildcards
                .iter()
                .find_map(|pattern| Some((pattern, domains::wildcard_capture(pattern, host)?)))?;
            (self.by_host.get(matching)?, Some(capture))
        };
        routes.iter().find_map(|route| {
            (route.prefix == "/"
                || path
                    .strip_prefix(&route.prefix)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
            .then_some((route, capture))
        })
    }
}

pub(crate) async fn read_file(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        fs::metadata(path).await.context("inspect file")?.is_file(),
        "expected a regular file"
    );
    let mut bytes = Vec::new();
    fs::File::open(path)
        .await
        .context("open file")?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .context("read file")?;
    ensure!(bytes.len() as u64 <= MAX_CONFIG_BYTES, "file exceeds 1 MiB");
    Ok(bytes)
}

/// Loads an optional `portforward.json` sibling of the TOML configuration
/// and bridges it onto the legacy forward rules. Returns `None` when the
/// file is absent; a present but invalid file propagates the error.
pub(crate) async fn load_portforward_json(
    config_dir: &Path,
) -> Result<Option<(Vec<TcpForward>, Vec<UdpForward>)>> {
    let path = config_dir.join("portforward.json");
    match fs::metadata(&path).await {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => anyhow::bail!("portforward.json must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect portforward.json"),
    }
    let bytes = read_file(&path)
        .await
        .with_context(|| format!("read {path:?}"))?;
    let json = std::str::from_utf8(&bytes).context("portforward.json must be UTF-8")?;
    bridge::compile_from_json(json)
        .with_context(|| format!("invalid {}", path.display()))
        .map(Some)
}

pub(crate) async fn load(path: &Path, managed: Arc<Managed>) -> Result<Config> {
    let bytes = read_file(path).await.context("read configuration")?;
    let input = std::str::from_utf8(&bytes).context("config must be UTF-8")?;
    let dir = path.parent().context("configuration must name a file")?;
    let raw: RawConfig = toml::from_str(input).map_err(|error| {
        let offset = error.span().map_or(0, |span| span.start);
        let line = input.as_bytes()[..offset]
            .iter()
            .filter(|&&byte| byte == b'\n')
            .count()
            + 1;
        anyhow::anyhow!("invalid configuration schema or TOML near line {line}")
    })?;
    ensure!(raw.schema_version == 1, "schema_version must be 1");
    let mut disabled_modules = raw.disabled_modules;
    disabled_modules.sort_unstable();
    disabled_modules.dedup();
    let settings = raw.server;
    ensure!(
        (1..=65_535).contains(&settings.max_connections),
        "max_connections must be in 1..=65535"
    );
    for (field, value, max) in [
        ("header_timeout_ms", settings.header_timeout_ms, 300_000),
        (
            "tls_handshake_timeout_ms",
            settings.tls_handshake_timeout_ms,
            300_000,
        ),
        ("connect_timeout_ms", settings.connect_timeout_ms, 300_000),
        (
            "response_header_timeout_ms",
            settings.response_header_timeout_ms,
            300_000,
        ),
        (
            "connection_lifetime_ms",
            settings.connection_lifetime_ms,
            86_400_000,
        ),
        ("shutdown_timeout_ms", settings.shutdown_timeout_ms, 300_000),
    ] {
        ensure!((1..=max).contains(&value), "{field} must be in 1..={max}");
    }
    // A portforward.json next to the TOML adds forwarding rules (WP-34
    // step 7-10); both sources feed the same listener checks below.
    let (json_tcp, json_udp) = load_portforward_json(dir).await?.unwrap_or_default();
    if settings.http_enabled {
        ensure!(
            (1..=MAX_ROUTES).contains(&raw.routes.len()),
            "routes must contain 1..={MAX_ROUTES} entries"
        );
    } else {
        ensure!(
            raw.routes.is_empty()
                && !settings.tls
                && raw.certificates.is_empty()
                && raw.upstream_ca_file.is_none(),
            "HTTP and TLS route configuration requires server.http_enabled"
        );
        let forwarding_configured = !raw.tcp_forward.is_empty()
            || !raw.udp_forward.is_empty()
            || !json_tcp.is_empty()
            || !json_udp.is_empty();
        ensure!(
            forwarding_configured,
            "enable HTTP or configure TCP/UDP forwarding"
        );
    }
    ensure!(
        raw.tcp_forward.len() <= MAX_LISTENERS,
        "tcp_forward supports up to {MAX_LISTENERS} listeners"
    );
    let mut listens = HashSet::new();
    if settings.http_enabled && settings.listen.port() != 0 {
        listens.insert(settings.listen);
    }
    if let Some(metrics) = settings.metrics_listen {
        ensure!(
            metrics.ip().is_loopback(),
            "server.metrics_listen must use a loopback address"
        );
        ensure!(
            metrics.port() == 0 || listens.insert(metrics),
            "duplicate metrics listener"
        );
    }
    let mut tcp_forward = Vec::with_capacity(raw.tcp_forward.len());
    for (index, raw) in raw.tcp_forward.into_iter().enumerate() {
        let rules =
            TcpForward::compile(raw).with_context(|| format!("invalid tcp_forward[{index}]"))?;
        ensure!(
            tcp_forward.len() + rules.len() <= MAX_LISTENERS,
            "tcp_forward supports up to {MAX_LISTENERS} listeners"
        );
        for rule in rules {
            ensure!(
                rule.listen.port() == 0 || listens.insert(rule.listen),
                "duplicate TCP listener at tcp_forward[{index}]"
            );
            tcp_forward.push(rule);
        }
    }

    ensure!(
        tcp_forward.len() + json_tcp.len() <= MAX_LISTENERS,
        "tcp_forward supports up to {MAX_LISTENERS} listeners"
    );
    for rule in json_tcp {
        ensure!(
            rule.listen.port() == 0 || listens.insert(rule.listen),
            "duplicate TCP listener in portforward.json rule {}",
            rule.listen
        );
        tcp_forward.push(rule);
    }

    ensure!(
        raw.udp_forward.len() <= MAX_LISTENERS,
        "udp_forward supports up to {MAX_LISTENERS} listeners"
    );
    let mut udp_listens = HashSet::new();
    let mut udp_forward = Vec::with_capacity(raw.udp_forward.len());
    let mut udp_sessions = 0;
    for (index, raw) in raw.udp_forward.into_iter().enumerate() {
        let rules =
            UdpForward::compile(raw).with_context(|| format!("invalid udp_forward[{index}]"))?;
        ensure!(
            udp_forward.len() + rules.len() <= MAX_LISTENERS,
            "udp_forward supports up to {MAX_LISTENERS} listeners"
        );
        for rule in rules {
            ensure!(
                rule.listen.port() == 0 || udp_listens.insert(rule.listen),
                "duplicate UDP listener at udp_forward[{index}]"
            );
            udp_sessions += rule.max_sessions;
            ensure!(
                udp_sessions <= 4096,
                "udp_forward supports up to 4096 total sessions"
            );
            udp_forward.push(rule);
        }
    }

    ensure!(
        udp_forward.len() + json_udp.len() <= MAX_LISTENERS,
        "udp_forward supports up to {MAX_LISTENERS} listeners"
    );
    for mut rule in json_udp {
        ensure!(
            rule.listen.port() == 0 || udp_listens.insert(rule.listen),
            "duplicate UDP listener in portforward.json rule {}",
            rule.listen
        );
        udp_sessions += rule.max_sessions;
        ensure!(
            udp_sessions <= 4096,
            "udp_forward supports up to 4096 total sessions"
        );
        // A TOML startup reserves capacity by each listener's limit, even
        // for rules loaded from the sibling JSON file.
        rule.shared_sessions = None;
        rule.limit_listener_sessions = true;
        udp_forward.push(rule);
    }
    let acme = if let Some(acme) = raw.acme {
        ensure!(
            settings.http_enabled && settings.tls,
            "ACME requires the TLS business listener"
        );
        let acme = AcmeConfig::compile(acme, dir).await?;
        ensure!(
            acme.challenge_listen
                .is_none_or(|listen| listen.port() == 0 || listens.insert(listen)),
            "duplicate ACME HTTP challenge listener"
        );
        Some(acme)
    } else {
        None
    };
    let protected: Vec<_> = raw
        .certificates
        .iter()
        .flat_map(|entry| [&entry.cert_file, &entry.key_file])
        .chain(raw.upstream_ca_file.iter())
        .chain(acme.iter().flat_map(AcmeConfig::protected_paths))
        .cloned()
        .collect();
    let mut by_host: HashMap<String, Vec<Route>> = HashMap::new();
    let mut backend_count = 0;
    let mut wildcards = Vec::new();
    for (index, route) in raw.routes.into_iter().enumerate() {
        let host = domains::normalize(&route.host)
            .with_context(|| format!("invalid routes[{index}].host"))?;
        if host.contains('*') && !by_host.contains_key(&host) {
            wildcards.push(host.clone());
        }
        let prefix = route.path_prefix.unwrap_or_else(|| "/".into());
        ensure!(
            prefix.starts_with('/')
                && (prefix == "/" || !prefix.ends_with('/'))
                && prefix
                    .parse::<PathAndQuery>()
                    .is_ok_and(|value| value.path() == prefix),
            "invalid routes[{index}].path_prefix"
        );
        let action = if let Some(response) = route.response {
            ensure!(
                route.upstream.is_none()
                    && route.backends.is_empty()
                    && route.health.is_none()
                    && !route.websocket
                    && !route.upstream_h2c,
                "routes[{index}].response cannot have proxy settings"
            );
            RouteAction::Response(
                SiteResponse::compile(response, dir, &protected)
                    .await
                    .with_context(|| format!("invalid routes[{index}].response"))?,
            )
        } else {
            let health = route
                .health
                .map(HealthCheck::compile)
                .transpose()
                .with_context(|| format!("invalid routes[{index}].health"))?;
            let backends = BackendPool::compile(
                route.upstream,
                route.backends,
                route.upstream_h2c,
                Policy::default(),
            )
            .with_context(|| format!("invalid routes[{index}] backend pool"))?;
            backend_count += backends.len();
            ensure!(
                backend_count <= MAX_BACKENDS,
                "expected at most {MAX_BACKENDS} backends"
            );
            RouteAction::Proxy(ProxyRoute {
                backends,
                locations: Box::default(),
                websocket: route.websocket,
                upstream_h2c: route.upstream_h2c,
                gzip: false,
                health,
                // Legacy behavior: Host is the target authority and the
                // forwarding headers are always written.
                options: Box::default(),
                cache_store: None,
                site_key: String::new(),
            })
        };
        let list = by_host.entry(host).or_default();
        ensure!(
            !list.iter().any(|entry| entry.prefix == prefix),
            "duplicate host and path_prefix at routes[{index}]"
        );
        list.push(Route {
            prefix,
            action,
            error_page: None,
            observation: None,
            limiter: None,
            access_log: None,
        });
    }
    for list in by_host.values_mut() {
        list.sort_unstable_by_key(|route| std::cmp::Reverse(route.prefix.len()));
    }
    wildcards.sort_by_key(|pattern| std::cmp::Reverse(pattern.len()));
    let certs = Arc::new(
        crate::certs::load(dir)
            .await
            .context("prepare certificates (ssl.json)")?,
    );
    let tls = tls::load(
        dir,
        settings.tls.then_some(tls::MinimumVersion::Tls12),
        raw.certificates,
        raw.upstream_ca_file.as_deref(),
        by_host.keys(),
        acme.as_ref().map(|acme| (acme.domains.clone(), managed)),
        Some(certs.provider()),
    )
    .await?;
    Ok(Config {
        disabled_modules,
        oidc: None,
        acme,
        tcp_forward,
        udp_forward,
        ip_list_feeds: Vec::new(),
        config_dir: None,
        web: vec![WebConfig {
            startup: WebStartup {
                key: String::new(),
                binding: crate::web::model::ListenerBind {
                    address: settings.listen,
                    ipv6_only: false,
                },
                extra_http: None,
                tls: settings.tls,
                auto_firewall: false,
            },
            tls,
            routes: Routes {
                by_host,
                wildcards,
                panels: None,
                default_error_page: None,
                observations: None,
                rate_limits: None,
                access_logs: false,
            },
            authenticator: None,
            plain_http: crate::web::model::PlainHttpMode::Off,
            client_write_idle: None,
            extra_https_port: None,
        }],
        settings,
        certs,
    })
}

pub(crate) fn valid_authority(authority: &Authority) -> bool {
    let text = authority.as_str();
    let host = authority.host();
    canonical_host(host).is_some()
        && (text == host
            || text.strip_prefix(host).is_some_and(|port| {
                port.starts_with(':') && authority.port_u16().is_some_and(|port| port != 0)
            }))
}

pub(crate) fn canonical_host(host: &str) -> Option<Cow<'_, str>> {
    if let Some(ipv6) = host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
        let ip = ipv6.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(Cow::Owned(format!("[{ip}]")));
    }
    if let Ok(IpAddr::V6(ip)) = host.parse() {
        return Some(Cow::Owned(format!("[{ip}]")));
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Some(Cow::Owned(host.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(host))
    }
}

pub(crate) fn milliseconds(value: u64) -> Duration {
    Duration::from_millis(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn toml_forwarding_keeps_the_listener_limits_of_sibling_json() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("gateway.toml");
        fs::write(&path, "schema_version = 1\n[server]\nhttp_enabled = false").await?;
        fs::write(
            directory.path().join("portforward.json"),
            r#"{
              "settings": {"max_udp_sessions": 512, "default_max_connections": 4},
              "rules": [{
                "key": "udp", "enable": true, "protocols": ["udp"],
                "listen_address": "127.0.0.1", "listen_ports": "16681",
                "target_addresses": ["127.0.0.1:16682"]
              }]
            }"#,
        )
        .await?;
        let config = load(&path, Arc::default()).await?;
        assert_eq!(config.udp_forward.len(), 1);
        let rule = &config.udp_forward[0];
        assert!(rule.shared_sessions.is_none());
        assert!(rule.limit_listener_sessions);
        assert_eq!(rule.max_sessions, 4);
        Ok(())
    }

    #[test]
    fn normalizes_only_the_routing_hostname() {
        assert_eq!(canonical_host("APP.Test.").as_deref(), Some("app.test"));
        assert_eq!(
            canonical_host("2001:0DB8::1").as_deref(),
            Some("[2001:db8::1]")
        );
        assert_eq!(
            canonical_host("[2001:db8::1]").as_deref(),
            Some("[2001:db8::1]")
        );
        assert!(canonical_host("app.test..").is_none());
        assert!(canonical_host("*.app.test").is_none());
    }

    #[test]
    fn accepts_only_host_and_optional_nonzero_port_as_authority() {
        for input in ["app.test", "app.test:8080", "[2001:db8::1]:8080"] {
            assert!(valid_authority(&input.parse().unwrap()), "{input}");
        }
        for input in ["user@app.test", "app.test:", "app.test:0", "app.test:65536"] {
            assert!(
                !input.parse().is_ok_and(|value| valid_authority(&value)),
                "{input}"
            );
        }
    }
}
