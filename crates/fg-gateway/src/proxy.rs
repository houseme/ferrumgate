use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime},
};

use futures_util::StreamExt;
use http_body_util::{
    BodyExt, BodyStream, Either, Empty, Full, StreamBody, combinators::UnsyncBoxBody,
};
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{
        ACCEPT, ACCEPT_LANGUAGE, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE,
        HOST, HeaderMap, HeaderName, HeaderValue, LOCATION, PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION, SET_COOKIE, TE, TRAILER, TRANSFER_ENCODING, UPGRADE, VIA,
        WWW_AUTHENTICATE,
    },
    http::uri::{Authority, PathAndQuery, Scheme},
};
use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, Error as SendError, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use rustls::pki_types::{DnsName, ServerName};
use tokio::{
    sync::{Semaphore, oneshot},
    task::JoinSet,
    time::{self, Sleep, timeout},
};

use crate::{
    backend::{proxy_v2_header, BackendAttempt},
    config::{self, RouteAction, Routes, Settings, milliseconds},
    static_files::LocalBody,
    tls::ConnectionIdentity,
    web::{
        access::{path_rules, share_link},
        auth::{self, AuthPathReply, AuthSite, Authenticator, BasicOutcome},
        compress,
        error_pages::{self, ErrorPageOptions, RequestMeta},
        identity::{self, Visitor},
        obs::{ObsHub, SiteObs, passive},
        oidc::{OidcProvider, OidcRequest, is_oidc_protocol_path, model as oidc_paths},
        panel::{PanelServeRequest, serve_panel_body},
        proxy::{
            cors, headers,
            rewrite::{self, Outcome},
        },
        rate_limit::Permit,
    },
    websocket::{Handshake, Tunnel},
};

type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// The request bodies the proxy clients accept. Streaming bodies cannot be
/// replayed after a dial failure; only buffered and empty bodies can be reused.
pub(crate) enum RequestBody {
    Data(DataBody),
    Upload(Box<UploadBody>),
    Replay(ReplayBody),
    Empty(Empty<Bytes>),
}

/// Probe requests (health checks) arrive in the legacy `Either` shape;
/// this conversion keeps `probe_http` callers unchanged.
impl From<Either<DataBody, Empty<Bytes>>> for RequestBody {
    fn from(body: Either<DataBody, Empty<Bytes>>) -> Self {
        match body {
            Either::Left(inner) => Self::Data(inner),
            Either::Right(empty) => Self::Empty(empty),
        }
    }
}

type OriginBody = Either<DataBody, UnsyncBoxBody<Bytes, BodyError>>;
type ProxyBody = Either<OriginBody, LocalBody>;
type Reply = Response<ProxyBody>;
type UpgradedTunnel = (Tunnel, Option<Permit>, BackendAttempt);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Disconnect;

/// Attached by a same-port TLS listener to an admitted plaintext request.
#[derive(Clone, Copy)]
pub(crate) struct RedirectPlainHttp {
    pub https_port: Option<u16>,
}

impl std::fmt::Display for Disconnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("site closed the HTTP exchange")
    }
}

impl std::error::Error for Disconnect {}

const DISCONNECT_STATUS: StatusCode = match StatusCode::from_u16(444) {
    Ok(status) => status,
    Err(_) => unreachable!(),
};

pub(crate) struct ResponseBody {
    inner: ProxyBody,
    observation: Option<ResponseBytes>,
    guards: ResponseGuards,
}

#[derive(Default)]
struct ResponseGuards {
    rate_limit: Option<Permit>,
    backend: Option<BackendAttempt>,
}

impl ResponseGuards {
    fn is_empty(&self) -> bool {
        self.rate_limit.is_none() && self.backend.is_none()
    }
}

struct ActiveSite(Arc<SiteObs>);

impl ActiveSite {
    fn new(site: &Arc<SiteObs>) -> Self {
        site.topo.inc_active();
        Self(Arc::clone(site))
    }
}

impl Drop for ActiveSite {
    fn drop(&mut self) {
        self.0.topo.dec_active();
    }
}

struct ObservedRequest<'a> {
    route: &'a config::Route,
    started: Instant,
    active: Option<ActiveSite>,
    /// WP-28 收尾流水线所需的请求侧字段。
    method: Method,
    host: String,
    orig_path: String,
    referer: Option<String>,
    user_agent: Option<String>,
}

struct ResponseBytes {
    active: ActiveSite,
    minute: i64,
    bytes: u64,
}

impl Drop for ResponseBytes {
    fn drop(&mut self) {
        if self.bytes != 0 {
            self.active
                .0
                .cum_response_bytes
                .fetch_add(self.bytes, std::sync::atomic::Ordering::Relaxed);
        }
        self.active
            .0
            .minute_ring
            .add_response_bytes(self.minute, self.bytes);
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = <ProxyBody as Body>::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Some(observation) = &mut self.observation
            && let Some(Ok(frame)) = &frame
            && let Some(data) = frame.data_ref()
        {
            observation.bytes = observation.bytes.saturating_add(data.len() as u64);
        }
        if (self.observation.is_some() || !self.guards.is_empty())
            && (frame.as_ref().is_none_or(Result::is_err) || self.inner.is_end_stream())
        {
            drop(self.observation.take());
            drop(std::mem::take(&mut self.guards));
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Buffer size above which a request body is no longer replayed and the
/// attempt plan collapses to a single backend (WP-23 3b).
const MAX_REPLAY_BYTES: usize = 256 * 1024;
const PROXY_GZIP_BUDGET: Duration = Duration::from_millis(20);
static PROXY_GZIP_WORKERS: Semaphore = Semaphore::const_new(8);

// Shared across listener and configuration generations so reload does not
// add more concurrent password work.
static PASSWORD_WORKERS: Semaphore = Semaphore::const_new(16);

pub(crate) struct UpstreamClients {
    client: Client<HttpsConnector<HttpConnector>, RequestBody>,
    upgrade_client: Client<HttpsConnector<HttpConnector>, RequestBody>,
    h2c_client: Client<HttpConnector, RequestBody>,
}

impl UpstreamClients {
    fn new(
        connect_timeout: Duration,
        tls: &rustls::ClientConfig,
        tls_name: Option<&DnsName<'static>>,
        keep_alives: bool,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_connect_timeout(Some(connect_timeout));
        connector.set_nodelay(true);
        let builder = || {
            let builder = HttpsConnectorBuilder::new()
                .with_tls_config(tls.clone())
                .https_or_http();
            match tls_name {
                Some(name) => builder.with_server_name_resolver(FixedServerNameResolver::new(
                    ServerName::DnsName(name.clone()),
                )),
                None => builder,
            }
        };
        let http1 = builder().enable_http1().wrap_connector(connector.clone());
        let negotiated = builder()
            .enable_http1()
            .enable_http2()
            .wrap_connector(connector.clone());
        connector.enforce_http(true);

        let mut builder = Client::builder(TokioExecutor::new());
        let (idle_timeout, max_idle) = if keep_alives {
            (Duration::from_secs(30), 8)
        } else {
            // 禁用 keep-alives：空连接即刻关闭（不驻留）。
            (Duration::from_secs(1), 0)
        };
        builder
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(idle_timeout)
            .pool_max_idle_per_host(max_idle)
            .retry_canceled_requests(false)
            .http2_initial_stream_window_size(65_535)
            .http2_initial_connection_window_size(1024 * 1024)
            .http2_max_header_list_size(32 * 1024)
            .http2_max_send_buf_size(64 * 1024);

        Self {
            client: builder.build(negotiated),
            upgrade_client: builder.build(http1),
            h2c_client: builder.http2_only(true).build(connector),
        }
    }
}

pub(crate) struct Proxy {
    routes: Routes,
    authenticator: Arc<Authenticator>,
    clients: UpstreamClients,
    response_header_timeout: Duration,
    /// The process-wide table is attached only for opted-in directory Web service.
    ban_table: Option<Arc<fg_net::banlist::BanTable>>,
    list_registry: Arc<fg_net::ip_list::Registry>,
    /// WP-26: the opened GeoIP database the country filter queries;
    /// None (no database) disables the filter entirely.
    /// WP-26 GeoIP: the shared database holder — the management import
    /// swaps it live, every access decision reads a snapshot.
    geoip: Option<Arc<fg_net::geoip::GeoIpHolder>>,
    /// WP-29 STUN 联动: resolves `{STUN_规则名_PORT}` variables in
    /// panel links against the live STUN runtime.
    stun_lookup: Option<Arc<crate::web::panel::routes::StunLookupFn>>,
    /// WP-26: the knock grants registered by authenticated visitors
    /// (entry page / automatic renewal); None admits everyone.
    knock_grants: Option<Arc<crate::web::access::knock::KnockGrants>>,
    oidc: Option<Arc<OidcProvider>>,
    oidc_tls_port: bool,
    #[cfg(feature = "waf")]
    pub waf: Option<Arc<crate::WafRuntime>>,
}

impl Proxy {
    pub fn new(mut routes: Routes, settings: &Settings, tls: rustls::ClientConfig) -> Self {
        let connect_timeout = milliseconds(settings.connect_timeout_ms);
        let clients = UpstreamClients::new(connect_timeout, &tls, None, true);
        let mut overrides = HashMap::new();
        for route in routes.by_host.values_mut().flatten() {
            if let crate::config::RouteAction::Proxy(route) = &mut route.action {
                let timeout = route.options.connect_timeout.unwrap_or(connect_timeout);
                let tls_name = &route.options.upstream_tls_name;
                let site_tls = route.options.upstream_tls.as_ref();
                let keep_alives = !route.options.disable_keep_alives;
                if timeout == connect_timeout
                    && tls_name.is_none()
                    && site_tls.is_none()
                    && keep_alives
                {
                    continue;
                }
                // Compile a pointer into the route so forwarding does not
                // build a client per request or reuse connections verified
                // against a different TLS identity at the same address.
                let clients = overrides
                    .entry((
                        timeout,
                        tls_name.clone(),
                        site_tls.map(Arc::as_ptr),
                        keep_alives,
                    ))
                    .or_insert_with(|| {
                        Arc::new(UpstreamClients::new(
                            timeout,
                            site_tls.map_or(&tls, AsRef::as_ref),
                            tls_name.as_ref(),
                            keep_alives,
                        ))
                    });
                route.options.upstream_clients = Some(Arc::clone(clients));
            }
        }

        Self {
            routes,
            // WP-24: the TOML path carries no auth users — an empty
            // authenticator behind the default options never dispatches,
            // keeping legacy requests byte-for-byte unchanged. The
            // webservice configuration path attaches its
            // settings-derived authenticator via `with_authenticator`.
            authenticator: Arc::new(Authenticator::new(&[], Vec::new())),
            ban_table: None,
            list_registry: Arc::new(fg_net::ip_list::Registry::new()),
            geoip: None,
            stun_lookup: None,
            knock_grants: None,
            oidc: None,
            oidc_tls_port: false,
            #[cfg(feature = "waf")]
            waf: None,
            clients,
            response_header_timeout: milliseconds(settings.response_header_timeout_ms),
        }
    }

    /// Attaches the generation's authenticator (built from the
    /// webservice settings' `authSecret` + `authUsers`).
    /// The site authenticator (the management plane reads the live
    /// passkey stores through the generation snapshot).
    pub(crate) fn authenticator(&self) -> &Arc<Authenticator> {
        &self.authenticator
    }

    pub(crate) fn with_authenticator(mut self, authenticator: Arc<Authenticator>) -> Self {
        self.authenticator = authenticator;
        self
    }

    pub(crate) fn with_oidc(mut self, provider: Option<Arc<OidcProvider>>, port: u16) -> Self {
        self.oidc_tls_port = provider
            .as_ref()
            .is_some_and(|provider| provider.accepts_tls_port(port));
        self.oidc = provider;
        self
    }

    fn banned_peer(&self, peer: IpAddr) -> Option<Reply> {
        self.ban_table
            .as_ref()
            .filter(|table| table.is_banned(peer, table.now()))?;
        let mut response = reply(StatusCode::FORBIDDEN);
        response.headers_mut().insert(
            hyper::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        Some(response)
    }

    pub(crate) fn with_ban_table(
        mut self,
        ban_table: Option<Arc<fg_net::banlist::BanTable>>,
    ) -> Self {
        self.ban_table = ban_table;
        self
    }

    /// Attaches the opened GeoIP database (WP-26 country filtering).
    #[allow(dead_code)]
    pub(crate) fn with_geoip_holder(mut self, geoip: Arc<fg_net::geoip::GeoIpHolder>) -> Self {
        self.geoip = Some(geoip);
        self
    }

    /// Attaches the knock grants table (WP-26 敲门准入).
    #[allow(dead_code)]
    pub(crate) fn with_knock_grants(
        mut self,
        grants: Arc<crate::web::access::knock::KnockGrants>,
    ) -> Self {
        self.knock_grants = Some(grants);
        self
    }

    /// Test-only: attaches the access decision to every proxied route
    /// (the access tests shape decisions without going through the site
    /// model). Consuming self keeps the route table's shared ownership
    /// intact.
    /// WP-29 STUN 联动: attaches the live STUN endpoint lookup for
    /// panel variable substitution.
    pub(crate) fn with_stun_lookup(
        mut self,
        lookup: Arc<crate::web::panel::routes::StunLookupFn>,
    ) -> Self {
        self.stun_lookup = Some(lookup);
        self
    }

    /// WP-26 ipLists: the shared subscription registry (the server's
    /// refresh loop fills it; without one the list checks read empty).
    pub(crate) fn with_list_registry(mut self, registry: Arc<fg_net::ip_list::Registry>) -> Self {
        self.list_registry = registry;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_access(
        mut self,
        decision: crate::web::access::AccessDecision,
        rules: Vec<crate::web::access::path_rules::PathRule>,
    ) -> Self {
        for routes in self.routes.by_host.values_mut() {
            for route in routes {
                if let config::RouteAction::Proxy(proxy_route) = &mut route.action {
                    proxy_route.options.access = Some(decision.clone());
                    proxy_route.options.path_rules = rules.clone();
                }
            }
        }
        self
    }

    pub async fn monitor_health(&self, events: &fg_core::events::EventBus) {
        crate::health::monitor(self, &self.routes, events).await;
    }

    pub async fn probe_http<B>(&self, request: Request<B>, route: &config::ProxyRoute) -> bool
    where
        RequestBody: From<B>,
    {
        let request = request.map(RequestBody::from);
        let response = if route.upstream_h2c {
            self.clients.h2c_client.request(request)
        } else {
            let clients = if route.options.upstream_tls_name.is_some()
                || route.options.upstream_tls.is_some()
                || route.options.disable_keep_alives
            {
                route
                    .options
                    .upstream_clients
                    .as_deref()
                    .unwrap_or(&self.clients)
            } else {
                &self.clients
            };
            clients.client.request(request)
        };
        response
            .await
            .is_ok_and(|response| response.status().as_u16() < 400)
    }

    pub(crate) fn routes(&self) -> &Routes {
        &self.routes
    }

    pub(crate) fn observations(&self) -> Option<&Arc<ObsHub>> {
        self.routes.observations.as_ref()
    }

    pub(crate) fn observation_routes(&self) -> &Routes {
        &self.routes
    }

    pub async fn forward(
        &self,
        request: Request<Incoming>,
        peer: SocketAddr,
        tls_identity: Option<&ConnectionIdentity>,
        tunnel: Option<&OnceLock<UpgradedTunnel>>,
    ) -> Result<Response<ResponseBody>, Disconnect> {
        let observe = self.routes.observations.is_some() || self.routes.access_logs;
        let is_head = request.method() == Method::HEAD;
        let mut observed = None;
        let mut guards = ResponseGuards::default();
        // WP-28: the per-request recorder feeds the finish pipeline
        // (visitor audit, access log, path probes, stats counters).
        let mut recorder = crate::web::obs::Recorder::new();
        let response = self
            .forward_request(
                request,
                peer,
                tls_identity,
                tunnel,
                observe.then_some(&mut observed),
                &mut guards,
                &mut recorder,
            )
            .await;
        let status = response.status();
        let disconnect =
            status == DISCONNECT_STATUS && response.extensions().get::<Disconnect>().is_some();
        let streaming = (observed.is_some() || !guards.is_empty())
            && !disconnect
            && !is_head
            && !response.body().is_end_stream()
            && !matches!(status.as_u16(), 100..=199 | 204 | 304);
        if !streaming {
            drop(std::mem::take(&mut guards));
        }
        let observation = observed.and_then(
            |ObservedRequest {
                 route,
                 started,
                 active,
                 method,
                 host,
                 orig_path,
                 referer,
                 user_agent,
             }| {
                let elapsed = started.elapsed();
                if let Some(log) = &route.access_log {
                    log.record(status, elapsed);
                }
                let active = active?;
                // WP-28: 五步收尾流水线运行时由它负责分钟环与拓扑
                // （passive 不再重复计数）；无 hub 时退回 passive。
                let finish = self.routes.observations.is_some()
                    && route.observation.is_some();
                let minute = if finish {
                    crate::web::obs::unix_minute(SystemTime::now())
                } else {
                    passive::record(&active.0, status.as_u16(), elapsed)
                };
                if finish
                    && let Some(hub) = self.routes.observations.as_ref()
                    && let Some(observation) = route.observation.as_ref()
                {
                    recorder.write_header(status);
                    let access_log_sink = hub
                        .access_log_sink
                        .read()
                        .expect("access log lock")
                        .clone();
                    let path_probe_hook = hub
                        .path_probe_hook
                        .read()
                        .expect("probe hook lock")
                        .clone();
                    let geoip_holder = self.geoip.as_ref().map(Arc::clone);
                    let geoip_lookup: Option<crate::web::obs::GeoIpLookup> =
                        geoip_holder.map(|holder| {
                            Arc::new(move |ip: IpAddr| {
                                holder.get().and_then(|geo| geo.country(ip))
                            }) as crate::web::obs::GeoIpLookup
                        });
                    let addr = crate::web::obs::connections::ResolvedAddr::direct(peer);
                    let cx = crate::web::obs::FinishCtx {
                        recorder: &recorder,
                        site: Some(observation),
                        listener_source: &observation.listener_key,
                        addr: &addr,
                        method: method.as_str(),
                        host: &host,
                        orig_path: &orig_path,
                        proto: if response.version() == hyper::Version::HTTP_2 {
                            "h2"
                        } else {
                            "http/1.1"
                        },
                        referer: referer.as_deref(),
                        user_agent: user_agent.as_deref(),
                        started,
                        finished_at: SystemTime::now(),
                        visitors: Some(&hub.visitors),
                        access_log_sink: access_log_sink.as_ref(),
                        path_probe_hook: path_probe_hook.as_ref(),
                        geoip_lookup: geoip_lookup.as_ref(),
                        step_trace: None,
                    };
                    let _ = crate::web::obs::finish_request(cx);
                }
                streaming.then(move || ResponseBytes {
                    active,
                    minute,
                    bytes: 0,
                })
            },
        );
        if disconnect {
            // Hyper drops an HTTP/1 connection or resets an HTTP/2 stream
            // when the service future fails before returning response headers.
            return Err(Disconnect);
        }
        Ok(response.map(|inner| ResponseBody {
            inner,
            observation,
            guards,
        }))
    }

    #[allow(clippy::too_many_arguments)] // the request template's wiring
    async fn forward_request<'s, 'x, 'a, 'r>(
        &'s self,
        mut request: Request<Incoming>,
        peer: SocketAddr,
        tls_identity: Option<&ConnectionIdentity>,
        tunnel: Option<&OnceLock<UpgradedTunnel>>,
        observed: Option<&'x mut Option<ObservedRequest<'a>>>,
        guards: &mut ResponseGuards,
        // 'r 独立于 'a：borrow 在 .await 完成后即结束，外层随即运行
        // 收尾流水线。
        recorder: &'r mut crate::web::obs::Recorder,
    ) -> Reply
    where
        's: 'a,
    {
        let downstream_version = request.version();
        let downstream_h2 = downstream_version == Version::HTTP_2;
        if downstream_version != Version::HTTP_11 && !downstream_h2 {
            return reply(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
        }
        if request.method() == Method::CONNECT {
            return reply(StatusCode::NOT_IMPLEMENTED);
        }
        let uri = request.uri();
        // Owned so a site rewrite can replace the forwarded path (WP-23).
        let Some(mut target) = uri
            .path_and_query()
            .filter(|target| target.path().starts_with('/'))
            .cloned()
        else {
            return reply(StatusCode::BAD_REQUEST);
        };
        let mut hosts = request.headers().get_all(HOST).iter();
        let host_header = hosts.next();
        if hosts.next().is_some() {
            return reply(StatusCode::BAD_REQUEST);
        }
        let (authority, original_host) = if downstream_h2 {
            let Some(authority) = uri
                .authority()
                .filter(|_| uri.scheme() == Some(&Scheme::HTTPS))
            else {
                return reply(StatusCode::BAD_REQUEST);
            };
            if host_header.is_some_and(|host| {
                !host
                    .as_bytes()
                    .eq_ignore_ascii_case(authority.as_str().as_bytes())
            }) {
                return reply(StatusCode::BAD_REQUEST);
            }
            let Ok(host) = HeaderValue::from_str(authority.as_str()) else {
                return reply(StatusCode::BAD_REQUEST);
            };
            (authority.clone(), host)
        } else {
            if uri.scheme().is_some() || uri.authority().is_some() {
                return reply(StatusCode::BAD_REQUEST);
            }
            let Some(host) = host_header else {
                return reply(StatusCode::BAD_REQUEST);
            };
            let Some(authority) = host
                .to_str()
                .ok()
                .and_then(|value| value.parse::<Authority>().ok())
            else {
                return reply(StatusCode::BAD_REQUEST);
            };
            (authority, host.clone())
        };
        if !config::valid_authority(&authority) {
            return reply(StatusCode::BAD_REQUEST);
        }
        let host = config::canonical_host(authority.host()).expect("validated authority");
        let oidc = self.oidc.as_ref().filter(|provider| {
            is_oidc_protocol_path(target.path())
                && provider.matches_request(authority.as_str(), target.path())
        });
        if oidc.is_some() && tls_identity.is_some() && !self.oidc_tls_port {
            return reply(StatusCode::MISDIRECTED_REQUEST);
        }
        let (
            route,
            pool,
            location_headers,
            mut attempts,
            error_page,
            gzip_enabled,
            gzip_request,
            trusted_request,
            backend_trusted,
            strip_backend_marker,
            marker_for_response,
            forward_login_cookies,
            send_proxy_protocol,
            upstream_connect_timeout,
            upstream_tls_config,
        ) = {
            if tls_identity.is_some_and(|identity| !identity.matches(&host)) {
                return reply(StatusCode::MISDIRECTED_REQUEST);
            }
            let Some((route, wildcard_capture)) =
                self.routes.find_with_capture(&host, target.path())
            else {
                if let Some(provider) = oidc {
                    if let Some(response) = self.banned_peer(peer.ip()) {
                        return response;
                    }
                    return serve_oidc(
                        provider.clone(),
                        request,
                        authority,
                        target,
                        peer.ip(),
                        tls_identity.is_some(),
                    )
                    .await;
                }
                return site_error(
                    self.routes.default_error_page.as_deref(),
                    &request,
                    &host,
                    StatusCode::NOT_FOUND,
                );
            };
            if let Some(slot) = observed
                && (route.observation.is_some() || route.access_log.is_some())
            {
                *slot = Some(ObservedRequest {
                    route,
                    started: Instant::now(),
                    active: route.observation.as_ref().map(ActiveSite::new),
                    method: request.method().clone(),
                    host: host.to_string(),
                    orig_path: target.path().to_owned(),
                    referer: request
                        .headers()
                        .get(hyper::header::REFERER)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                    user_agent: request
                        .headers()
                        .get(hyper::header::USER_AGENT)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                });
            }
            // This listener uses the socket peer. Forwarded identity headers
            // are application input and do not change the guard decision.
            if let Some(response) = self.banned_peer(peer.ip()) {
                return response;
            }
            if matches!(route.action, RouteAction::Close) {
                // The response type carries the recorded status internally.
                // Only an explicit marker requests a disconnect. Configured
                // responses and upstream responses may also carry status 444.
                let mut response = reply(DISCONNECT_STATUS);
                response.extensions_mut().insert(Disconnect);
                return response;
            }
            if let Some(redirect) = request.extensions().get::<RedirectPlainHttp>()
                && oidc.is_none()
            {
                let location = match redirect.https_port {
                    None => format!("https://{authority}{target}"),
                    Some(443) => format!("https://{}{target}", authority.host()),
                    Some(port) => format!("https://{}:{port}{target}", authority.host()),
                };
                let Ok(location) = HeaderValue::from_str(&location) else {
                    return reply(StatusCode::BAD_REQUEST);
                };
                let status = if matches!(*request.method(), Method::GET | Method::HEAD) {
                    StatusCode::MOVED_PERMANENTLY
                } else {
                    StatusCode::PERMANENT_REDIRECT
                };
                let mut response = reply(status);
                response.headers_mut().insert(LOCATION, location);
                return response;
            }
            if let Some(limiter) = &route.limiter {
                let Ok(acquired) = limiter.acquire(peer.ip().to_canonical(), SystemTime::now())
                else {
                    let mut response = reply(StatusCode::TOO_MANY_REQUESTS);
                    response.headers_mut().insert(
                        hyper::header::CACHE_CONTROL,
                        HeaderValue::from_static("no-store"),
                    );
                    return response;
                };
                guards.rate_limit = acquired.into_active();
            }
            let error_page = route.error_page.as_deref();
            let options: &config::SiteProxyOptions = match &route.action {
                RouteAction::Close => unreachable!("handled before site processing"),
                RouteAction::Proxy(route) => &route.options,
                RouteAction::Panel(panel) => {
                    if !panel.source.permits(peer.ip()) {
                        return reply(StatusCode::FORBIDDEN);
                    }
                    &panel.options
                }
                RouteAction::Response(site) => {
                    if let Some(provider) = oidc {
                        return serve_oidc(
                            provider.clone(),
                            request,
                            authority,
                            target,
                            peer.ip(),
                            tls_identity.is_some(),
                        )
                        .await;
                    }
                    if request.headers().contains_key(UPGRADE) {
                        return reply(StatusCode::NOT_IMPLEMENTED);
                    }
                    let default_port = if tls_identity.is_some() { 443 } else { 80 };
                    return match site
                        .serve(
                            request.method(),
                            crate::site::SiteRequestHost {
                                name: &host,
                                port: authority.port_u16().unwrap_or(default_port),
                                peer: peer.ip(),
                                wildcard_capture,
                            },
                            &target,
                            route.prefix.as_str(),
                            request.headers(),
                        )
                        .await
                    {
                        Ok(response) => response.map(Either::Right),
                        Err(status) => site_error(error_page, &request, &host, status),
                    };
                }
            };
            // WP-27: compression acts on the final content (after
            // authentication), so authenticated proxy sites gzip too.
            let gzip_enabled =
                matches!(&route.action, RouteAction::Proxy(proxy) if proxy.gzip);
            let gzip_request = gzip_enabled
                && request.method() == Method::GET
                && compress::accepts_gzip(request.method(), request.headers())
                && !compress::bypass_proxy_gzip(request.headers());
            // WP-23 per-site options. Every step below is a no-op on the
            // TOML path (`SiteProxyOptions::default`), so legacy routes
            // behave byte-for-byte as before.
            let mut visitor = matches!(route.action, RouteAction::Panel(_)).then(Visitor::default);
            let mut authed = false;
            // WP-26: the access decision chain runs before authentication
            // (§3.3 order): deny lists, IP lists (path rules
            // override), knock, country. Rejections answer per the deny
            // mode; sites without compiled access inputs skip the chain.
            if let Some(decision) = &options.access {
                let registry = self.list_registry.clone();
                let contains = move |key: &str, ip: std::net::IpAddr| {
                    registry.get(key).is_some_and(|set| set.contains(ip))
                };
                if let Err(reason) = crate::web::access::decide(
                    peer.ip(),
                    false, // The shared ban table was checked at site entry.
                    decision,
                    &options.path_rules,
                    target.path(),
                    // Knock admission: a site referencing a rule admits
                    // addresses with an unexpired grant; absent tables
                    // admit everyone (§3.3: no gates, no barrier).
                    decision
                        .knock
                        .as_ref()
                        .and_then(|rule| {
                            self.knock_grants.as_ref().map(|grants| {
                                grants.open(rule, peer.ip(), std::time::SystemTime::now())
                            })
                        })
                        .unwrap_or(true),
                    &|ip: std::net::IpAddr| {
                        self.geoip
                            .as_ref()
                            .and_then(|holder| holder.get())
                            .and_then(|geo| geo.country(ip))
                    },
                    &contains,
                ) {
                    tracing::debug!(?reason, %host, "access decision denied");
                    recorder.set_deny_with_detail(
                        match reason {
                            crate::web::access::DenyReason::Ban => crate::web::obs::recorder::DenyKind::Ban,
                            crate::web::access::DenyReason::IpList
                            | crate::web::access::DenyReason::DenyList => crate::web::obs::recorder::DenyKind::IpList,
                            crate::web::access::DenyReason::Knock => crate::web::obs::recorder::DenyKind::None,
                            crate::web::access::DenyReason::Country => crate::web::obs::recorder::DenyKind::Country,
                        },
                        match reason {
                            crate::web::access::DenyReason::Knock => "knock",
                            crate::web::access::DenyReason::DenyList => "denyList",
                            _ => "",
                        },
                    );
                    return match decision.deny_mode {
                        crate::web::access::DenyMode::Close => {
                            // 444 semantics: no body at all — the
                            // visitor's client reads the exchange as
                            // dropped. hyper has no nginx-444, so the
                            // answer is a bare 422 with an empty body
                            // and no content type.
                            let mut response: Reply =
                                Response::new(Either::Right(Either::Left(Full::new(Bytes::new()))));
                            *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
                            response
                        }
                        crate::web::access::DenyMode::Forbid403 => reply(StatusCode::FORBIDDEN),
                    };
                }
            }
            if let Some(provider) = oidc {
                return serve_oidc(
                    provider.clone(),
                    request,
                    authority,
                    target,
                    peer.ip(),
                    tls_identity.is_some(),
                )
                .await;
            }
            // WP-25: forward authentication runs first and exclusively
            // (§3.3 — it cannot combine with basic/web auth, which the
            // bridge validates): the sub-request decides allow/redirect/
            // status before anything else touches the request.
            if let Some(forward) = &options.forward_auth {
                let scheme = if tls_identity.is_some() {
                    "https"
                } else {
                    "http"
                };
                let full_url = format!("{scheme}://{authority}{}", target.as_str());
                let outcome = auth::forward_auth::sub_request(
                    forward,
                    request.headers(),
                    (request.method().as_str(), &full_url, target.as_str()),
                    peer.ip(),
                )
                .await;
                match outcome {
                    auth::forward_auth::SubRequestOutcome::Allowed { identity, .. } => {
                        authed = true;
                        if let Some(visitor) = &mut visitor {
                            for (name, value) in &identity {
                                match name.as_str() {
                                    "remote-user"
                                    | "x-auth-request-user"
                                    | "x-forwarded-user"
                                    | "x-webauth-user" => visitor.user.clone_from(value),
                                    "remote-groups"
                                    | "x-auth-request-groups"
                                    | "x-forwarded-groups" => {
                                        visitor.groups.extend(
                                            value
                                                .split(',')
                                                .map(str::trim)
                                                .filter(|g| !g.is_empty())
                                                .map(str::to_owned),
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                        // The auth service approved: strip any
                        // visitor-supplied copies of the identity headers
                        // first, then write the approved values (they are
                        // the only source the backend can trust).
                        let headers = request.headers_mut();
                        for (name, value) in &identity {
                            headers.remove(name);
                            if let Ok(value) = HeaderValue::from_str(value) {
                                headers.insert(name.clone(), value);
                            }
                        }
                    }
                    auth::forward_auth::SubRequestOutcome::Unreachable => {
                        return site_error(error_page, &request, &host, StatusCode::BAD_GATEWAY);
                    }
                    outcome => return forward_auth_reply(outcome),
                }
            }
            // WP-26 share links: `?_gs=token` exchanges for a share
            // session that bypasses web auth without counting as
            // authenticated (no identity, no WAF trust). An invalid
            // token reads as a normal visit.
            if options.web_auth
                && let Some(token) = query_param(target.query(), share_link::TOKEN_PARAM)
                && let Some(link) = options
                    .share_links
                    .iter()
                    .find(|link| share_link::valid(link, &token, SystemTime::now()))
            {
                let now = SystemTime::now();
                let present = cookie_value(request.headers(), &options.share_cookie_name)
                    .and_then(|value| self.authenticator.verify_session(value, &host, now))
                    .is_some_and(|session| {
                        self.authenticator
                            .is_live_share_session(&session, link, now)
                    });
                if !present
                    && self
                        .authenticator
                        .record_share_use(&link.key, link.max_uses)
                {
                    let value = self.authenticator.issue_share_session(link, &host, now);
                    let max_age = share_link::session_expiry(link, now)
                        .duration_since(now)
                        .map(|left| left.as_secs())
                        .unwrap_or(0);
                    let stripped = strip_query_param(target.as_str(), share_link::TOKEN_PARAM);
                    let mut response = reply(StatusCode::FOUND);
                    response.headers_mut().insert(
                        LOCATION,
                        HeaderValue::from_str(&stripped).expect("static path"),
                    );
                    response.headers_mut().append(
                        SET_COOKIE,
                        HeaderValue::from_str(&format!(
                            "{}={value}; Path=/; HttpOnly; Max-Age={max_age}; SameSite=Lax",
                            options.share_cookie_name
                        ))
                        .expect("cookie value"),
                    );
                    return response;
                }
            }
            // WP-24: authentication dispatch — the reserved auth paths,
            // the web session cookie and the basic authorization all run
            // before any option transform, so the authenticator sees the
            // visitor's original headers. Every auth branch answers with
            // its own response; unconfigured sites never enter here.
            if options.web_auth || options.basic_auth {
                // WP-26: the knock entry page (/__gately_knock) — a
                // logged-in visitor manages the grants for this site's
                // knock rule; unauthenticated visitors redirect to the
                // login. The probe endpoint registers the other address
                // family (a signed 2-minute token).
                if let Some(rule) = options
                    .access
                    .as_ref()
                    .and_then(|decision| decision.knock.clone())
                    .filter(|_| target.path().starts_with("/__gately_knock"))
                {
                    let Some(session) = cookie_value(request.headers(), &options.cookie_name)
                        .and_then(|value| {
                            self.authenticator.verify_session(
                                value,
                                &host,
                                std::time::SystemTime::now(),
                            )
                        })
                    else {
                        let next = auth::login_page::encode_next(target.as_str());
                        return auth_reply(auth::login_page::redirect_reply(
                            &format!("{}?next={next}", auth::AUTH_PATH),
                            Vec::new(),
                        ));
                    };
                    return knock_page(
                        &self.knock_grants,
                        &rule,
                        &session.u,
                        peer.ip(),
                        &host,
                        request.method().as_str(),
                        target.path(),
                        target.query().unwrap_or(""),
                        &self.authenticator,
                    );
                }
                if target.path().starts_with(auth::AUTH_PATH) {
                    let login_post = request.method() == Method::POST
                        && matches!(
                            target.path().strip_prefix(auth::AUTH_PATH),
                            Some(
                                "" | "/"
                                    | "/password"
                                    | "/passkey/login/begin"
                                    | "/passkey/login/finish"
                                    | "/passkey/register/begin"
                                    | "/passkey/register/finish"
                                    | "/passkey/remove"
                            )
                        );
                    let (parts, incoming) = request.into_parts();
                    if login_post {
                        let bytes = auth_form_body(incoming).await;
                        let authenticator = Arc::clone(&self.authenticator);
                        let users = Arc::clone(&options.site_users);
                        let shared_users = options.shared_users;
                        let login_style = options.login_style.clone();
                        let login_branding = options.login_branding.clone();
                        let cookie_name = options.cookie_name.clone();
                        let oauth_users = options.oauth_users.clone();
                        let host = host.into_owned();
                        return match password_job(move || {
                            let site = AuthSite {
                                users: &users,
                                shared_users,
                                login_style: &login_style,
                                login_branding: login_branding.as_deref(),
                                cookie_name: &cookie_name,
                                oauth_users: &oauth_users,
                            };
                            authenticator
                                .handle_auth_path(&site, auth_cx(&parts, &host, peer.ip(), &bytes))
                        })
                        .await
                        {
                            Ok(response) => auth_reply(response),
                            Err(status) => reply(status),
                        };
                    }
                    let site = AuthSite {
                        users: &options.site_users,
                        shared_users: options.shared_users,
                        login_style: &options.login_style,
                        login_branding: options.login_branding.as_deref(),
                        cookie_name: &options.cookie_name,
                        oauth_users: &options.oauth_users,
                    };
                    let cx = auth_cx(&parts, &host, peer.ip(), &[]);
                    // WP-25: the OAuth callback awaits the provider
                    // exchange (token + identity) before any reply; the
                    // finish leg and everything else stay synchronous.
                    if cx.method == "GET" && cx.path.ends_with("/oauth/callback") {
                        return auth_reply(
                            self.authenticator.oauth_callback_exchange(&site, cx).await,
                        );
                    }
                    if cx.method == "GET" && cx.path.ends_with("/oauth/finish") {
                        return auth_reply(self.authenticator.oauth_finish(&site, cx));
                    }
                    return auth_reply(self.authenticator.handle_auth_path(&site, cx));
                }
                // WP-25 认证范围: with `authOptional`, only paths whose
                // rule marks `auth: on` authenticate; rules marked `off`
                // waive it regardless. The reserved auth paths and the
                // knock page answered above are unaffected.
                if path_auth_required(options, target.path()) {
                    if let Some(response) = self
                        .authenticate(
                            options,
                            request.headers(),
                            &host,
                            peer.ip(),
                            &target,
                            visitor.as_mut(),
                        )
                        .await
                    {
                        return response;
                    }
                    authed = true;
                }
            }
            // Forged identity headers go first, before anything reads them.
            identity::strip(request.headers_mut(), &options.identity);
            // Rewrites and redirects; the host parameter is the original
            // `Host` as text (empty when it is not valid UTF-8).
            let original_host_str = original_host.to_str().unwrap_or("");
            match rewrite::apply_all(&options.rewrites, target.as_str(), original_host_str) {
                Outcome::None => {}
                Outcome::Rewritten(rewritten) => {
                    // `to` is validated to start with `/`, so the parse
                    // only fails on pathological config; keep the old path.
                    if let Ok(parsed) = rewritten.parse::<PathAndQuery>() {
                        target = parsed;
                    }
                }
                Outcome::Redirect { target, code } => {
                    if let (Ok(status), Ok(location)) =
                        (StatusCode::from_u16(code), HeaderValue::from_str(&target))
                    {
                        let mut response = reply(status);
                        response.headers_mut().insert(LOCATION, location);
                        return response;
                    }
                    // An unusable target/code falls through to plain proxying.
                }
            }
            // A CORS preflight is answered here and never proxied; a
            // preflight without `Origin` is treated as a plain OPTIONS.
            if let Some(cors) = &options.cors {
                let requested = request
                    .headers()
                    .get("access-control-request-method")
                    .and_then(|value| value.to_str().ok());
                if cors::is_preflight(request.method().as_str(), requested)
                    && let Some(origin) = request
                        .headers()
                        .get("origin")
                        .and_then(|value| value.to_str().ok())
                {
                    let mut response = reply(StatusCode::OK);
                    for (name, value) in cors.preflight_headers(origin) {
                        response.headers_mut().insert(name, value);
                    }
                    return response;
                }
            }
            if let RouteAction::Panel(panel) = &route.action {
                if request.headers().contains_key(UPGRADE) {
                    return reply(StatusCode::NOT_IMPLEMENTED);
                }
                let Some(store) = &self.routes.panels else {
                    return site_error(error_page, &request, &host, StatusCode::NOT_FOUND);
                };
                let req = PanelServeRequest {
                    method: request.method(),
                    uri: &Uri::from(target),
                    headers: request.headers(),
                    host: &host,
                    port: authority.port_u16().unwrap_or(if tls_identity.is_some() {
                        443
                    } else {
                        80
                    }),
                    client_ip: peer.ip(),
                    remote_ip: Some(peer.ip()),
                    authed,
                    identity: &visitor.unwrap_or_default(),
                    wildcard_capture,
                    stun_lookup: self.stun_lookup.as_deref(),
                };
                return serve_panel_body(store, &panel.key, &req)
                    .map(|body| Either::Right(Either::Left(body)));
            }
            let RouteAction::Proxy(route) = &route.action else {
                unreachable!("direct responses return before backend selection")
            };
            let mut pool = &route.backends;
            let mut retry = options.retry;
            let mut location_headers = &[][..];
            if !route.locations.is_empty() {
                use crate::web::site::location::{clean_for_routing, prefix_match_len};

                let Some(cleaned) = clean_for_routing(target.path()) else {
                    return reply(StatusCode::BAD_REQUEST);
                };
                if let Some((location, prefix_len)) = route.locations.iter().find_map(|location| {
                    Some((location, prefix_match_len(&cleaned, &location.prefix)?))
                }) {
                    if let Some(backends) = &location.backends {
                        pool = backends;
                        retry = pool.len() > 1;
                    }
                    location_headers = &location.request_headers;
                    let path = if location.strip_prefix {
                        &cleaned[prefix_len..]
                    } else {
                        &cleaned
                    };
                    let path = if path.is_empty() { "/" } else { path };
                    if path != target.path() {
                        let normalized = match target.query() {
                            Some(query) => format!("{path}?{query}").parse(),
                            None => path.parse(),
                        };
                        let Ok(normalized) = normalized else {
                            return reply(StatusCode::BAD_REQUEST);
                        };
                        target = normalized;
                    }
                }
            }
            // WP-23 3b: retryable sites plan up to three backends, led by
            // the pool policy's pick; `attempts` never comes back empty,
            // so the plan replaces the legacy selection outright (calling
            // `select` too would burn a round-robin ticket per request).
            // The legacy path (`retry = false`) keeps exactly the selected
            // backend and behaves as before.
            let attempts = if retry {
                pool.attempts(route.health.is_some(), peer.ip())
            } else {
                let Some(backend) = pool.select(route.health.is_some()) else {
                    return site_error(
                        error_page,
                        &request,
                        &host,
                        StatusCode::SERVICE_UNAVAILABLE,
                    );
                };
                vec![backend]
            };
            // WP-25 信任已登录用户: Gately-issued credentials skip the
            // WAF. 认证标记: a valid backend marker admits too, and the
            // inner layer signs the response marker for trusted
            // requests (renewed on every response).
            #[cfg_attr(not(feature = "waf"), allow(unused_variables, unused_mut))]
            let trusted_request = options.trust_auth_users
                && self.authenticator.trusted_cred(
                    &options.cookie_name,
                    request.headers(),
                    &host,
                    &options.oauth_users,
                    &host,
                );
            #[cfg_attr(not(feature = "waf"), allow(unused_variables))]
            let strip_backend_marker = options.trust_backend_auth;
            // WP-25 双层 Gately: login cookies ride to the backend only
            // when the site forwards them.
            let forward_login_cookies = options.pass_auth_cookies;
            let backend_trusted = strip_backend_marker && {
                let marker_ok = self.verify_backend_marker(request.headers());
                request.headers_mut().remove("x-gately-auth");
                marker_ok
            };
            let marker_for_response = if options.trust_auth_users
                && trusted_request
                && let Some(key) = self.authenticator.auth_marker_key()
                && let Some(credential) = cookie_value(request.headers(), &options.cookie_name)
            {
                Some(self.authenticator.sign_auth_marker(
                    &auth::trust::credential_digest(key, credential),
                    SystemTime::now(),
                ))
            } else {
                None
            };

            // WP-28 访客审计: the recorder carries the visitor identity
            // and the trusted credential flag (an adminPass identity is
            // recorded as the management admin).
            if authed
                && let Some(visitor) = visitor.as_ref()
                && !visitor.user.is_empty()
            {
                if visitor.user.starts_with("gately:") {
                    recorder.set_admin(visitor.user.clone());
                } else {
                    recorder
                        .set_identity(visitor.user.clone(), trusted_request || backend_trusted);
                }
            }
            (
                route,
                pool,
                location_headers,
                attempts,
                error_page,
                gzip_enabled,
                gzip_request,
                trusted_request,
                backend_trusted,
                strip_backend_marker,
                marker_for_response,
                forward_login_cookies,
                options.send_proxy_protocol,
                options.connect_timeout,
                options.upstream_tls.clone(),
                )
        };

        // WAF-only decisions stay unconsumed without the feature.
        #[cfg(not(feature = "waf"))]
        let _ = (&trusted_request, &backend_trusted);
        #[cfg(not(feature = "waf"))]
        let _ = (&send_proxy_protocol, &upstream_connect_timeout);
        let body_needs_framing =
            !request.body().is_end_stream() && request.body().size_hint().exact().is_none();
        #[cfg(feature = "waf")]
        let inspected = if let Some(waf) = &self.waf
            && !route.options.waf.is_empty()
            && !trusted_request
            && !backend_trusted
        {
            use fg_waf::Verdict;
            match waf
                .inspect(&route.options.waf, &mut request, &host, peer.ip())
                .await
            {
                Ok((verdict @ Verdict::Block { .. }, _)) => {
                    let content_type = verdict.content_type();
                    let Verdict::Block { status, body, .. } = verdict else {
                        unreachable!()
                    };
                    let mut response = Response::new(Either::Right(Either::Left(Full::new(body))));
                    *response.status_mut() =
                        StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
                    response.headers_mut().insert(
                        hyper::header::CACHE_CONTROL,
                        HeaderValue::from_static("no-store"),
                    );
                    return response;
                }
                Ok((_, body)) => body,
                Err(StatusCode::REQUEST_TIMEOUT) => return upload_timeout_reply(downstream_h2),
                Err(status) => return reply(status),
            }
        } else {
            None
        };
        let grpc = is_grpc(request.headers());
        if grpc && !downstream_h2 {
            return reply(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
        }
        // The lead attempt stands in for the legacy single selection.
        if grpc && !route.upstream_h2c && attempts[0].scheme != Scheme::HTTPS {
            return reply(StatusCode::BAD_GATEWAY);
        }
        let error_page = error_page.filter(|_| !grpc && !request.headers().contains_key(UPGRADE));
        // Use the actual visitor's choices for error pages, even if site policy
        // rewrites or strips these headers before forwarding to the backend.
        let error_headers = error_page.map(|_| {
            let mut headers = HeaderMap::new();
            for name in [ACCEPT, ACCEPT_LANGUAGE] {
                for value in request.headers().get_all(&name) {
                    headers.append(name.clone(), value.clone());
                }
            }
            headers
        });
        let (handshake, chunked) = if request.headers().contains_key(UPGRADE) {
            if downstream_h2 {
                return reply(StatusCode::BAD_REQUEST);
            }
            match Handshake::prepare(&mut request, route.websocket) {
                Ok(handshake) => (Some(handshake), false),
                Err(status) => return reply(status),
            }
        } else {
            match strip_hop_headers(request.headers_mut()) {
                Ok(chunked) => (None, chunked),
                Err(()) => return reply(StatusCode::BAD_REQUEST),
            }
        };
        // Upgrade handshakes are bound to the connection that completes
        // them, so they never retry: one backend, one attempt.
        if handshake.is_some() {
            attempts.truncate(1);
        }
        let headers = request.headers_mut();
        let forwarding_headers: Vec<_> = headers
            .keys()
            .filter(|name| is_forwarding_header(name))
            .cloned()
            .collect();
        for name in forwarding_headers {
            headers.remove(name);
        }
        // WP-25 双层 Gately: the login cookies stay with the visitor
        // unless the site explicitly forwards them (the backend is
        // another Gately); the management bridge cookie never reaches
        // a proxied backend.
        strip_gately_cookies(headers, forward_login_cookies);
        // `use_target_host` keeps the legacy backend address as `Host`;
        // otherwise the visitor's original authority is passed through.
        // `original_host` is cloned because X-Forwarded-Host still needs it.
        // The template carries the lead attempt's address; the loop below
        // re-inserts it per attempt.
        headers.insert(
            HOST,
            if route.options.use_target_host {
                attempts[0].host.clone()
            } else {
                original_host.clone()
            },
        );
        if route.options.forwarded_headers {
            headers.insert("x-forwarded-host", original_host);
            headers.insert(
                "x-forwarded-proto",
                HeaderValue::from_static(if tls_identity.is_some() {
                    "https"
                } else {
                    "http"
                }),
            );
            headers.insert(
                "x-forwarded-for",
                HeaderValue::from_str(&peer.ip().to_string())
                    .expect("IP address is a header value"),
            );
        }
        headers.append(
            VIA,
            HeaderValue::from_static(if downstream_h2 {
                "2 ferrumgate"
            } else {
                "1.1 ferrumgate"
            }),
        );
        // Site-requested header edits run after the forwarded set is in
        // place, so they have the final say about what the backend sees.
        headers::apply(headers, &route.options.request_headers);
        headers::apply(headers, location_headers);
        let upstream_h2_required = handshake.is_none() && (route.upstream_h2c || grpc);
        let upstream_trailers = downstream_h2 && upstream_h2_required;
        if upstream_trailers {
            headers.insert(TE, HeaderValue::from_static("trailers"));
        }
        if !upstream_h2_required && (chunked || body_needs_framing) {
            request
                .headers_mut()
                .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        }
        // A matching `Origin` earns CORS headers on every successful
        // response (regular and 101 alike); captured before the body moves.
        let cors_origin = route.options.cors.as_ref().and_then(|cors| {
            let origin = request.headers().get("origin")?;
            let origin = origin.to_str().ok()?;
            if cors.origin_allowed(origin) {
                Some(origin.to_owned())
            } else {
                None
            }
        });
        // The request template is frozen here: method, version and the
        // fully edited headers (strip, forwarding, identity, edits). Each
        // attempt clones it and only swaps the `Host`/target authority.
        let (mut template, body) = request.into_parts();
        let gzip_request = gzip_request && !compress::bypass_proxy_gzip(&template.headers);
        template.version = if upstream_h2_required {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        // WP-27 内存响应缓存: a cacheable GET served from the site's
        // LRU skips the upstream entirely (the Age rides the entry).
        let cache_key = if template.method == Method::GET
            && route.cache_store.is_some()
            && crate::web::cache::key::is_request_cacheable(
                &template.method,
                &template.uri,
                &template.headers,
                &crate::web::cache::key::OwnCookiePolicy::default(),
            )
        {
            let accept_encoding = template
                .headers
                .get(hyper::header::ACCEPT_ENCODING)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            Some(crate::web::cache::key::CacheKey::new(
                &host,
                template.uri.to_string(),
                accept_encoding,
                None,
                Vec::new(),
            ))
        } else {
            None
        };
        if let Some(key) = &cache_key
            && let Some(cache) = route.cache_store.as_ref()
            && let Some((entry, age)) = cache.lookup(key, SystemTime::now())
        {
            let mut builder = Response::builder()
                .version(downstream_version)
                .status(entry.status);
            for (name, value) in &entry.headers {
                builder = builder.header(name, value);
            }
            let built = builder
                .body(Either::Right(Either::Left(Full::new(entry.body.clone()))))
                .expect("static cache hit");
            let mut reply = built;
            crate::web::cache::store::apply_cache_hit_headers(reply.headers_mut(), age);
            return reply;
        }

        // Streaming bodies cannot be resent, so they cap the plan at one
        // attempt; bodyless requests need no replay and small exact-sized
        // bodies are buffered for it.
        let header_timeout = route
            .options
            .response_header_timeout
            .unwrap_or(self.response_header_timeout);
        // Use the existing longer budget as a hard ceiling before the
        // upload completes, even when an origin never polls for body data.
        let upload_timeout = self.response_header_timeout.max(header_timeout);
        #[cfg(feature = "waf")]
        if inspected.is_some() {
            attempts.truncate(1);
        }
        let mut body_plan = if attempts.len() > 1 {
            if body.is_end_stream() {
                BodyPlan::Empty
            } else if body
                .size_hint()
                .exact()
                .is_some_and(|length| length <= MAX_REPLAY_BYTES as u64)
            {
                match timeout(
                    upload_timeout,
                    collect_replay_upload(body, route.options.client_read_idle),
                )
                .await
                {
                    Ok(Ok(collected)) => BodyPlan::Replay(collected),
                    Ok(Err(StatusCode::REQUEST_TIMEOUT)) | Err(_) => {
                        return upload_timeout_reply(downstream_h2);
                    }
                    Ok(Err(status)) => return reply(status),
                }
            } else {
                attempts.truncate(1);
                BodyPlan::Stream(Some(DataBody::new(body, upstream_trailers)))
            }
        } else {
            BodyPlan::Stream(Some(DataBody::new(body, upstream_trailers)))
        };
        #[cfg(feature = "waf")]
        if let BodyPlan::Stream(Some(body)) = &mut body_plan {
            body.inspected = inspected;
        }
        let active = route.health.is_some();
        let clients = route
            .options
            .upstream_clients
            .as_deref()
            .unwrap_or(&self.clients);
        let mut outcome = None;
        for (index, &backend) in attempts.iter().enumerate() {
            let upstream_path = if backend.base_path.is_empty() {
                target.clone()
            } else {
                let Ok(path) =
                    format!("{}{}", backend.base_path, target.as_str()).parse::<PathAndQuery>()
                else {
                    return reply(StatusCode::BAD_REQUEST);
                };
                path
            };
            let attempt = backend.enter();
            let mut parts = template.clone();
            // `use_target_host` keeps the legacy backend address as
            // `Host`, so it follows the attempt; otherwise the visitor's
            // original authority (already in the template) passes through.
            if route.options.use_target_host {
                parts.headers.insert(HOST, backend.host.clone());
            }
            parts.uri = Uri::builder()
                .scheme(backend.scheme.clone())
                .authority(backend.authority.clone())
                .path_and_query(upstream_path)
                .build()
                .expect("validated authority and origin-form target");
            let (body, upload_event) = body_plan.take_body(route.options.client_read_idle);
            let request = Request::from_parts(parts, body);
            // WP-23 出站 PROXY: proxy-protocol sites take the
            // non-pooled one-shot path — the preamble binds one
            // connection to one request, so pooling is bypassed and
            // dial/preamble failures retry like plain connect errors.
            if send_proxy_protocol
                && handshake.is_none()
                && !route.upstream_h2c
            {
                let pending = send_proxy_protocol_request(
                    &backend.authority,
                    peer.ip(),
                    request,
                    upstream_connect_timeout,
                    upstream_tls_config.as_ref(),
                );
                let result = match upload_event {
                    Some(upload_event) => {
                        let upload_deadline = time::Instant::now() + upload_timeout;
                        tokio::pin!(pending);
                        tokio::select! {
                            biased;
                            event = upload_event => match event {
                                Ok(UploadEvent::Complete(at)) if at <= upload_deadline => {
                                    time::timeout_at(at + header_timeout, pending).await
                                }
                                Ok(UploadEvent::Idle) => {
                                    outcome = Some(AttemptOutcome::TimedOut);
                                    break;
                                }
                                _ => time::timeout_at(upload_deadline, pending).await,
                            },
                            result = time::timeout_at(upload_deadline, &mut pending) => result,
                        }
                    }
                    None => timeout(header_timeout, pending).await,
                };
                match result {
                    Ok(Ok(response)) => {
                        pool.connected(backend, active);
                        outcome = Some(AttemptOutcome::Served(response, attempt));
                        break;
                    }
                    Ok(Err(reason)) => {
                        pool.connection_failed(backend);
                        if index + 1 < attempts.len() {
                            continue;
                        }
                        outcome = Some(AttemptOutcome::ProxyFailed(reason));
                        break;
                    }
                    Err(_) => {
                        outcome = Some(AttemptOutcome::TimedOut);
                        break;
                    }
                }
            }
            let pending = if handshake.is_some() {
                clients.upgrade_client.request(request)
            } else if route.upstream_h2c {
                clients.h2c_client.request(request)
            } else {
                clients.client.request(request)
            };
            let result = if let Some(upload_event) = upload_event {
                let upload_deadline = time::Instant::now() + upload_timeout;
                tokio::pin!(pending);
                tokio::select! {
                    biased;
                    event = upload_event => match event {
                        Ok(UploadEvent::Complete(at)) if at <= upload_deadline => {
                            time::timeout_at(at + header_timeout, pending).await
                        }
                        Ok(UploadEvent::Idle) => return upload_timeout_reply(downstream_h2),
                        // A dropped body is not a completed upload. Keep the
                        // original cap while the backend response or error arrives.
                        _ => time::timeout_at(upload_deadline, pending).await,
                    },
                    result = time::timeout_at(upload_deadline, &mut pending) => result,
                }
            } else {
                timeout(header_timeout, pending).await
            };
            match result {
                Ok(Ok(response)) => {
                    pool.connected(backend, active);
                    outcome = Some(AttemptOutcome::Served(response, attempt));
                    break;
                }
                // Only a dial failure switches backends: nothing was sent,
                // so re-issuing is safe even for POST (WP-23 step 5).
                Ok(Err(error)) if error.is_connect() && index + 1 < attempts.len() => {
                    pool.connection_failed(backend);
                    tracing::debug!(
                        backend = %backend.authority,
                        error = %error,
                        "upstream dial failed; retrying the next backend"
                    );
                    continue;
                }
                Ok(Err(error)) => {
                    if error.is_connect() {
                        pool.connection_failed(backend);
                    }
                    outcome = Some(AttemptOutcome::Failed(error));
                    break;
                }
                Err(_) => {
                    outcome = Some(AttemptOutcome::TimedOut);
                    break;
                }
            }
        }
        let outcome =
            outcome.expect("the attempt plan is never empty, so the loop always concludes");
        let page_request = || {
            error_headers.as_ref().map(|headers| RequestMeta {
                method: &template.method,
                headers,
                host: &host,
                path: template.uri.path(),
                now: SystemTime::now(),
            })
        };
        let gateway_error = |status| match (error_page, page_request()) {
            (Some(page), Some(meta)) => page_reply(error_pages::render_error_response(
                page, None, &meta, status,
            )),
            _ => reply(status),
        };

        match outcome {
            AttemptOutcome::Served(mut response, attempt)
                if response.status() == StatusCode::SWITCHING_PROTOCOLS =>
            {
                let (Some(handshake), Some(tunnel)) = (handshake, tunnel) else {
                    return reply(StatusCode::BAD_GATEWAY);
                };
                let Ok(upgraded) = handshake.complete(&mut response) else {
                    return reply(StatusCode::BAD_GATEWAY);
                };
                if tunnel
                    .set((upgraded, guards.rate_limit.take(), attempt))
                    .is_err()
                {
                    return reply(StatusCode::BAD_GATEWAY);
                }
                if let Some(origin) = cors_origin.as_deref()
                    && let Some(cors) = route.options.cors.as_ref()
                {
                    let fields = response.headers_mut();
                    for (name, value) in cors.response_headers(origin) {
                        fields.insert(name, value);
                    }
                }
                apply_auth_marker(
                    &mut response,
                    marker_for_response.as_deref(),
                    strip_backend_marker,
                );
                response.map(|_| Either::Right(Either::Left(Full::default())))
            }
            AttemptOutcome::Served(mut response, attempt)
                if !response.status().is_informational() =>
            {
                apply_auth_marker(
                    &mut response,
                    marker_for_response.as_deref(),
                    strip_backend_marker,
                );
                let trailers = downstream_h2 && response.version() == Version::HTTP_2;
                let gzip_length = if gzip_enabled
                    && matches!(template.method, Method::GET | Method::HEAD)
                    && (trailers
                        || matches!(response.version(), Version::HTTP_10 | Version::HTTP_11))
                {
                    compress::proxy_gzip_length(response.status(), response.headers())
                } else {
                    None
                };
                if strip_hop_headers(response.headers_mut()).is_err() {
                    return gateway_error(StatusCode::BAD_GATEWAY);
                }
                // WP-27 缓存回填: cacheable GET responses are buffered
                // (bounded by the entry cap) and handed to the site's
                // LRU; the reply serves the buffered bytes with
                // `X-Cache: MISS`. Cached responses skip the site
                // compression (they replay as stored).
                if let Some(cache) = route.cache_store.as_ref()
                    .filter(|_| template.method == Method::GET)
                    && response.status() == StatusCode::OK
                    && let Some(key) = &cache_key
                {
                    // The body moves into the collection; the headers and
                    // status are snapshotted first.
                    let stored_headers = response.headers().clone();
                    let stored_status = response.status();
                    let collected = timeout(
                        header_timeout,
                        http_body_util::BodyExt::collect(response.into_body()),
                    )
                    .await;
                    let collected = match collected {
                        Ok(collected) => collected,
                        Err(_) => return gateway_error(StatusCode::GATEWAY_TIMEOUT),
                    };
                    let bytes = match collected {
                        Ok(bytes) => bytes.to_bytes(),
                        Err(_) => return gateway_error(StatusCode::BAD_GATEWAY),
                    };
                    let normalized = crate::web::cache::rule::normalize_path(
                        template.uri.path(),
                    );
                    let rule = crate::web::cache::rule::select_rule(
                        &route.options.cache.rules,
                        &normalized,
                    );
                    let cors_enabled = route.options.cors.is_some();
                    let cacheable = crate::web::cache::key::is_response_cacheable(
                        stored_status,
                        &stored_headers,
                        cors_enabled,
                        rule.is_some_and(|rule| rule.override_),
                    ) && crate::web::cache::key::compute_freshness(
                        &stored_headers,
                        route.options.cache.ttl,
                        rule,
                    )
                    .is_some_and(|freshness| !freshness.is_zero())
                        && bytes.len() <= cache.max_entry_bytes();
                    if cacheable
                        && let Some(freshness) = crate::web::cache::key::compute_freshness(
                            &stored_headers,
                            route.options.cache.ttl,
                            rule,
                        )
                    {
                        let entry = crate::web::cache::store::Entry {
                            status: stored_status,
                            headers: stored_headers.clone(),
                            body: bytes.clone(),
                            stored_at: SystemTime::now(),
                            ttl: freshness,
                            vary_origin: crate::web::cache::key::response_varies_on_origin(
                                &stored_headers,
                            ),
                        };
                        cache.store(key.clone(), entry, SystemTime::now());
                    }
                    let mut builder = Response::builder()
                        .version(downstream_version)
                        .status(stored_status);
                    for (name, value) in &stored_headers {
                        builder = builder.header(name, value);
                    }
                    let mut reply = builder
                        .body(Either::Right(Either::Left(Full::new(bytes))))
                        .expect("static cache backfill");
                    crate::web::cache::store::apply_cache_miss_header(reply.headers_mut());
                    if let Some(origin) = cors_origin.as_deref()
                        && let Some(cors) = route.options.cors.as_ref()
                    {
                        let fields = reply.headers_mut();
                        for (name, value) in cors.response_headers(origin) {
                            fields.insert(name, value);
                        }
                    }
                    return reply;
                }
                let status = response.status();
                let intercepted = error_page
                    .filter(|_| status.is_client_error() || status.is_server_error())
                    .and_then(|page| {
                        error_pages::intercept_backend_error(
                            page,
                            None,
                            &page_request()?,
                            status,
                            response.headers(),
                        )
                    });
                let mut reply = if let Some(page) = intercepted {
                    // Response edits target the upstream representation. The
                    // gateway-generated page owns its body and security headers.
                    page_reply(page)
                } else {
                    headers::apply(response.headers_mut(), &route.options.response_headers);
                    let gzip_length = gzip_length.filter(|length| {
                        compress::proxy_gzip_length(response.status(), response.headers())
                            == Some(*length)
                    });
                    if gzip_length.is_some() {
                        compress::add_proxy_gzip_vary(response.headers_mut());
                    }
                    let response = response.map(|body| DataBody::new(body, trailers));
                    if let Some(length) = gzip_length
                        && gzip_request
                        && response.body().size_hint().exact() == Some(length as u64)
                    {
                        match gzip_proxy_response(response, length, trailers).await {
                            Ok(encoded) => encoded,
                            Err(()) => gateway_error(StatusCode::BAD_GATEWAY),
                        }
                    } else {
                        response.map(|body| Either::Left(Either::Left(body)))
                    }
                };
                if let Some(idle) = route.options.upstream_read_idle {
                    reply = reply.map(|body| match body {
                        Either::Left(body) if !body.is_end_stream() => Either::Left(Either::Right(
                            IdleOriginBody {
                                body: Some(body),
                                idle,
                                timer: None,
                                waiting: false,
                            }
                            .boxed_unsync(),
                        )),
                        other => other,
                    });
                }
                if matches!(reply.body(), Either::Left(_)) {
                    // The reply still owns an upstream body. Local error pages and
                    // fully buffered gzip responses have already left the backend.
                    guards.backend = Some(attempt);
                }
                if let Some(origin) = cors_origin.as_deref()
                    && let Some(cors) = route.options.cors.as_ref()
                {
                    let fields = reply.headers_mut();
                    for (name, value) in cors.response_headers(origin) {
                        fields.insert(name, value);
                    }
                }
                *reply.version_mut() = downstream_version;
                reply
            }
            AttemptOutcome::Served(_, _) => gateway_error(StatusCode::BAD_GATEWAY),
            AttemptOutcome::Failed(error) => {
                tracing::debug!(
                    connect_error = error.is_connect(),
                    "upstream request failed"
                );
                gateway_error(StatusCode::BAD_GATEWAY)
            }
            AttemptOutcome::ProxyFailed(reason) => {
                tracing::debug!(%reason, "proxy-protocol upstream request failed");
                gateway_error(StatusCode::BAD_GATEWAY)
            }
            AttemptOutcome::TimedOut => {
                tracing::debug!("upstream response header deadline expired");
                gateway_error(StatusCode::GATEWAY_TIMEOUT)
            }
        }
    }

    /// WP-25 认证标记 (outer layer): verifies the inner layer's
    /// `X-Gately-Auth` marker against this request's own credential
    /// digests — at most 8 candidates (every cookie value plus the
    /// Authorization header).
    fn verify_backend_marker(&self, headers: &HeaderMap) -> bool {
        let Some(marker_key) = self.authenticator.auth_marker_key() else {
            return false;
        };
        let Some(marker) = headers
            .get("x-gately-auth")
            .and_then(|value| value.to_str().ok())
            .filter(|marker| !marker.is_empty())
        else {
            return false;
        };
        let mut digests = Vec::new();
        for value in headers.get_all(COOKIE) {
            let Ok(cookies) = value.to_str() else {
                continue;
            };
            for pair in cookies.split(';') {
                if let Some((_, credential)) = pair.trim().split_once('=')
                    && digests.len() < 8
                {
                    digests.push(auth::trust::credential_digest(marker_key, credential));
                }
            }
        }
        if let Some(authorization) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
            && digests.len() < 8
        {
            digests.push(auth::trust::credential_digest(marker_key, authorization));
        }
        self.authenticator
            .verify_auth_marker(marker, &digests, SystemTime::now())
    }

    /// WP-24: the session/basic checks for requests outside the reserved
    /// auth paths. A valid web session or basic authorization lets the
    /// request through; browsers (`Accept: text/html`) without a session
    /// are bounced to the login page with the original target riding in
    /// `next`; other clients are refused. With basic and web configured
    /// together the session wins and basic stays the fallback. Basic
    /// failures land in the failure reserve (Denied → 401 with the
    /// challenge, Locked or Overloaded → 429).
    async fn authenticate(
        &self,
        options: &config::SiteProxyOptions,
        headers: &HeaderMap,
        host: &str,
        source: IpAddr,
        target: &PathAndQuery,
        mut visitor: Option<&mut Visitor>,
    ) -> Option<Reply> {
        let authenticator = &self.authenticator;
        let mut authenticated = false;
        if options.web_auth
            && let Some(value) = cookie_value(headers, &options.cookie_name)
            && let Some(session) = authenticator.verify_session(value, host, SystemTime::now())
        {
            authenticated = true;
            if let Some(visitor) = visitor.as_deref_mut() {
                authenticated = authenticator.populate_visitor(
                    session,
                    &options.site_users,
                    options.shared_users,
                    visitor,
                );
            }
        }
        // WP-24 跨域 SSO: a sibling site under the same SSO parent
        // accepts the `gately_sso` cookie issued at the login site.
        if !authenticated
            && options.web_auth
            && authenticator.sso_parent(host).is_some()
            && let Some(value) = cookie_value(headers, crate::web::auth::SSO_COOKIE)
            && authenticator
                .verify_session(value, host, SystemTime::now())
                .filter(|session| matches!(session.s, crate::web::auth::session::Scope::Sso(_)))
                .is_some()
        {
            authenticated = true;
        }
        // WP-26 share links: a live `gately_share_*` cookie admits the
        // visitor without an identity — never a trusted login, never
        // populated into the visitor record. The link's path prefix
        // bounds the access; outside it the request falls through to
        // the normal challenge.
        if !authenticated
            && options.web_auth
            && let Some(value) = cookie_value(headers, &options.share_cookie_name)
            && let Some(session) = authenticator.verify_session(value, host, SystemTime::now())
            && let Some(key) = session.u.strip_prefix("share:")
            && let Some(link) = options.share_links.iter().find(|link| link.key == key)
            && authenticator.is_live_share_session(&session, link, SystemTime::now())
            && (link.path_prefix.is_empty() || target.path().starts_with(&link.path_prefix))
        {
            authenticated = true;
        }
        // WP-25 adminPass: a live management session's gately_admin
        // cookie authenticates the administrator as `gately:<name>`
        // (the cookie is never forwarded; at most 4 candidates are
        // checked).
        if !authenticated && options.admin_pass && authenticator.admin_bridge_attached() {
            let candidates: Vec<String> = headers
                .get_all(COOKIE)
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
            if let Some(admin) = authenticator.validate_admin_cookies(&refs) {
                authenticated = true;
                if let Some(visitor) = visitor.as_deref_mut() {
                    visitor.user = format!("gately:{admin}");
                }
            }
        }
        if !authenticated
            && options.basic_auth
            && let Some((user, pass)) = headers
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(auth::basic::parse_header)
        {
            let authenticator = Arc::clone(authenticator);
            let site_users = Arc::clone(&options.site_users);
            let shared_users = options.shared_users;
            // WP-25 信任已登录用户: the password rides the closure; a
            // copy feeds the trust cache after a successful check.
            let trust_pass = options.trust_auth_users.then(|| pass.clone());
            let result = password_job(move || {
                let outcome =
                    authenticator.check_basic(&site_users, shared_users, source, &user, &pass);
                if matches!(outcome, BasicOutcome::Denied) {
                    authenticator
                        .record_password_failure(source, !user.is_empty() && !pass.is_empty());
                }
                (user, outcome)
            })
            .await;
            let (user, outcome) = match result {
                Ok(result) => result,
                Err(status) => return Some(reply(status)),
            };
            match outcome {
                BasicOutcome::Allowed(slot, groups) => {
                    // The verification is done; the slot releases.
                    drop(slot);
                    authenticated = true;
                    // WP-25 信任已登录用户: a fresh verification earns a
                    // ten-minute trust window.
                    if let Some(trust_pass) = trust_pass {
                        self.authenticator.trust_basic(host, &user, &trust_pass);
                    }
                    if let Some(visitor) = visitor {
                        visitor.user = user;
                        visitor.groups = groups;
                    }
                }
                BasicOutcome::Denied => {
                    return Some(basic_challenge(StatusCode::UNAUTHORIZED));
                }
                BasicOutcome::Locked | BasicOutcome::Overloaded => {
                    return Some(reply(StatusCode::TOO_MANY_REQUESTS));
                }
            }
        }
        if authenticated {
            return None;
        }
        // Browsers get the login page; the original target rides along
        // (encoded, so `&`/`=` inside it cannot break the query).
        if options.web_auth && accepts_html(headers) {
            let next = auth::login_page::encode_next(target.as_str());
            return Some(auth_reply(auth::login_page::redirect_reply(
                &format!("{}?next={next}", auth::AUTH_PATH),
                Vec::new(),
            )));
        }
        // Non-browser refusal; with basic auth configured the challenge
        // doubles as the password prompt.
        Some(if options.basic_auth {
            basic_challenge(StatusCode::UNAUTHORIZED)
        } else {
            reply(StatusCode::UNAUTHORIZED)
        })
    }
}

async fn serve_oidc(
    provider: Arc<OidcProvider>,
    request: Request<Incoming>,
    authority: Authority,
    target: PathAndQuery,
    peer: IpAddr,
    is_tls: bool,
) -> Reply {
    if target.as_str().len() > 8192 {
        return reply(StatusCode::URI_TOO_LONG);
    }
    if is_tls && !provider.accepts_tls_port(authority.port_u16().unwrap_or(443)) {
        return reply(StatusCode::MISDIRECTED_REQUEST);
    }
    let (parts, body) = request.into_parts();
    if ["authorization", "origin", "referer"]
        .into_iter()
        .any(|name| parts.headers.get_all(name).iter().nth(1).is_some())
        || (target.path() == oidc_paths::INTROSPECTION_PATH
            && parts.headers.get_all(CONTENT_TYPE).iter().nth(1).is_some())
    {
        return reply(StatusCode::BAD_REQUEST);
    }
    let body = if is_tls
        && parts.method == Method::POST
        && matches!(
            target.path(),
            oidc_paths::LOGIN_PATH
                | oidc_paths::TOKEN_PATH
                | oidc_paths::REVOKE_PATH
                | oidc_paths::INTROSPECTION_PATH
                | oidc_paths::USERINFO_PATH
                | oidc_paths::LOGOUT_PATH
        ) {
        match timeout(
            Duration::from_secs(10),
            http_body_util::Limited::new(body, oidc_paths::MAX_FORM_BYTES).collect(),
        )
        .await
        {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(error)) if error.is::<http_body_util::LengthLimitError>() => {
                return reply(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Ok(Err(_)) => return reply(StatusCode::BAD_REQUEST),
            Err(_) => return reply(StatusCode::REQUEST_TIMEOUT),
        }
    } else {
        Bytes::new()
    };
    let public_document = matches!(
        target.path(),
        oidc_paths::DISCOVERY_PATH | oidc_paths::JWKS_PATH
    );
    let work = move || {
        // This listener accepts transport security only from the socket.
        let headers = parts
            .headers
            .iter()
            .filter_map(|(name, value)| match name.as_str() {
                "authorization" | "content-type" | "cookie" | "origin" | "referer" => {
                    Some((name.as_str(), value.to_str().ok()?))
                }
                _ => None,
            })
            .collect();
        provider.handle(&OidcRequest {
            method: parts.method.as_str(),
            host: authority.as_str(),
            path: target.path(),
            query: target.query().unwrap_or(""),
            headers,
            body: &body,
            is_tls,
            peer_ip: peer,
            from_trusted_proxy: false,
            now: SystemTime::now(),
        })
    };
    let result = if public_document || !is_tls {
        Ok(work())
    } else {
        password_job(work).await
    };
    match result {
        Ok(Some(response)) => response
            .into_hyper_response()
            .map(|body| Either::Right(Either::Left(body))),
        Ok(None) => reply(StatusCode::NOT_FOUND),
        Err(status) => reply(status),
    }
}

async fn gzip_proxy_response(
    response: Response<DataBody>,
    length: usize,
    trailers: bool,
) -> Result<Reply, ()> {
    let Ok(permit) = PROXY_GZIP_WORKERS.try_acquire() else {
        return Ok(response.map(|body| Either::Left(Either::Left(body))));
    };
    let (mut parts, mut body) = response.into_parts();
    let mut prefix = Vec::with_capacity(length);
    let deadline = tokio::time::Instant::now() + PROXY_GZIP_BUDGET;
    let (complete, trailer) = tokio::time::timeout_at(deadline, async {
        // A fixed-length HTTP/2 response can still carry trailing fields.
        // Observe the end of the stream before changing the representation.
        while prefix.len() < length || trailers {
            if tokio::time::Instant::now() >= deadline {
                return Ok((false, None));
            }
            let Some(frame) = body.frame().await.transpose().map_err(|_| ())? else {
                break;
            };
            let data = match frame.into_data() {
                Ok(data) => data,
                Err(frame) if trailers && frame.is_trailers() && prefix.len() == length => {
                    return Ok((false, Some(frame)));
                }
                Err(_) => return Err(()),
            };
            if data.len() > length - prefix.len() {
                return Err(());
            }
            prefix.extend_from_slice(&data);
        }
        (prefix.len() == length).then_some((true, None)).ok_or(())
    })
    .await
    .unwrap_or(Ok((false, None)))?;

    if !complete {
        if prefix.is_empty() {
            return Ok(Response::from_parts(
                parts,
                Either::Left(Either::Left(body)),
            ));
        }
        // Retain admission until the replay buffer enters Hyper's
        // backpressure path, or until the downstream drops the body.
        let prefix = futures_util::stream::once(async move {
            let _permit = permit;
            Ok(Frame::data(Bytes::from(prefix)))
        });
        let frames = prefix
            .chain(futures_util::stream::iter(trailer.map(Ok)))
            .chain(BodyStream::new(body));
        let body = StreamBody::new(frames).map_err(Into::into).boxed_unsync();
        return Ok(Response::from_parts(
            parts,
            Either::Left(Either::Right(body)),
        ));
    }

    let original = Bytes::from(prefix);
    let input = original.clone();
    let mut worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        compress::gzip_compress(&input)
            .ok()
            .filter(|gzip| gzip.len() < input.len())
    });
    let gzip = match tokio::time::timeout_at(deadline, &mut worker).await {
        Ok(result) => result.ok().flatten(),
        Err(_) => {
            worker.abort();
            None
        }
    };
    let data = if let Some(gzip) = gzip {
        let headers = &mut parts.headers;
        headers.insert(
            hyper::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        headers.insert(CONTENT_LENGTH, HeaderValue::from(gzip.len()));
        headers.remove(hyper::header::ACCEPT_RANGES);
        if let Some(etag) = headers
            .get(hyper::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .and_then(|etag| HeaderValue::from_str(&compress::weaken_etag(etag)).ok())
        {
            headers.insert(hyper::header::ETAG, etag);
        }
        Bytes::from(gzip)
    } else {
        original
    };
    Ok(Response::from_parts(
        parts,
        Either::Right(Either::Left(Full::new(data))),
    ))
}

/// Running bcrypt cannot be interrupted. The job holds its permit until it
/// finishes, and dropping the request aborts any job still awaiting a worker.
async fn password_job<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, StatusCode> {
    let permit = PASSWORD_WORKERS
        .try_acquire()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let mut job = JoinSet::new();
    job.spawn_blocking(move || {
        let _permit = permit;
        work()
    });
    match job.join_next().await {
        Some(Ok(result)) => Ok(result),
        _ => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// Buffers the login-form body, capped (a login form is a few hundred
/// bytes; anything larger — or an aborted body — reads as garbage and
/// fails verification).
async fn auth_form_body(body: Incoming) -> Bytes {
    const MAX_AUTH_FORM_BYTES: usize = 64 * 1024;
    http_body_util::Limited::new(body, MAX_AUTH_FORM_BYTES)
        .collect()
        .await
        .map(|collected| collected.to_bytes())
        .unwrap_or_default()
}

/// Fills the auth context from the original request parts: cookies and
/// the same-source header come from the headers, path/query from the
/// URI. The Origin header wins over Referer for the same-source check.
fn auth_cx<'a>(
    parts: &'a hyper::http::request::Parts,
    host: &'a str,
    source: IpAddr,
    body: &'a [u8],
) -> auth::AuthCx<'a> {
    let headers = &parts.headers;
    let mut cookies = Vec::new();
    for value in headers.get_all(COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for pair in value.split(';') {
            if let Some((name, value)) = pair.trim().split_once('=') {
                cookies.push((name, value));
            }
        }
    }
    let origin = headers
        .get("origin")
        .and_then(|value| value.to_str().ok())
        .or_else(|| headers.get("referer").and_then(|value| value.to_str().ok()));
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    auth::AuthCx {
        method: parts.method.as_str(),
        host,
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or(""),
        source,
        body,
        cookies,
        content_type,
        origin,
    }
}

/// The first `name` cookie across every Cookie header (the value keeps
/// any `=`, so signed cookie values with base64 padding survive).
/// One query-string parameter (percent-decoded; query values keep
/// their `+`, unlike form bodies).
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').find_map(|pair| {
        pair.split_once('=')
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| auth::login_page::decode_percent(value, false))
    })
}

/// WP-25 认证范围 + WP-26 路径规则: does this path need site
/// authentication? A rule marked `auth: on` forces it, `off` waives it,
/// and without a matching rule the site setting applies (whole-site
/// auth unless `authOptional`). The reserved auth paths and the knock
/// page answer before this gate.
fn path_auth_required(options: &config::SiteProxyOptions, path: &str) -> bool {
    if !options.web_auth && !options.basic_auth {
        return false;
    }
    let normalized = normalized_request_path(path);
    match path_rules::select(&options.path_rules, &normalized).map(|rule| &rule.auth) {
        Some(path_rules::AuthRule::On) => true,
        Some(path_rules::AuthRule::Off) => false,
        _ => !options.auth_optional,
    }
}

/// WP-25 认证标记 response handling: the inner layer signs
/// `X-Gately-Auth` for trusted requests; an outer layer strips the
/// marker before the visitor ever sees it.
fn apply_auth_marker<B>(response: &mut hyper::Response<B>, marker: Option<&str>, strip: bool) {
    if strip {
        response.headers_mut().remove("x-gately-auth");
        return;
    }
    if let Some(marker) = marker
        && let Ok(value) = HeaderValue::from_str(marker)
    {
        response.headers_mut().insert("x-gately-auth", value);
    }
}

/// The normalized path (dot segments and duplicate slashes resolved)
/// for rule matching.
fn normalized_request_path(path: &str) -> String {
    path_rules::normalize(path)
}

/// The URL with one query parameter removed; the leftover separator is
/// cleaned up so the redirect stays canonical.
fn strip_query_param(url: &str, name: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((base, query)) => (base, query),
        None => return url.to_owned(),
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| *pair != name && pair.split_once('=').is_none_or(|(key, _)| key != name))
        .collect();
    if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|cookies| {
            cookies
                .split(';')
                .filter_map(|pair| {
                    let (pair_name, pair_value) = pair.trim().split_once('=')?;
                    (pair_name == name).then_some(pair_value)
                })
                .next()
        })
}

/// Does the client present as a browser (HTML-capable Accept)?
fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"))
}

/// A basic-auth challenge response.
fn basic_challenge(status: StatusCode) -> Reply {
    let mut response = reply(status);
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
    response
}

/// Shapes a forward-auth sub-request outcome into the visitor's response
/// (§3.3): allow never reaches here (the pipeline continues), 401
/// redirects carry the auth service's cookies, other statuses answer
/// verbatim, and an unreachable auth service is a 502.
fn forward_auth_reply(outcome: auth::forward_auth::SubRequestOutcome) -> Reply {
    match outcome {
        auth::forward_auth::SubRequestOutcome::Redirect {
            location,
            set_cookies,
        } => {
            // Raw Set-Cookie values from the auth service pass through:
            // shape them as bare cookie pairs for the reply builder.
            let cookies = set_cookies
                .into_iter()
                .map(|value| (String::new(), value))
                .collect();
            auth_reply(auth::login_page::redirect_reply(&location, cookies))
        }
        auth::forward_auth::SubRequestOutcome::Status(status) => {
            reply(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY))
        }
        auth::forward_auth::SubRequestOutcome::Unreachable => reply(StatusCode::BAD_GATEWAY),
        auth::forward_auth::SubRequestOutcome::Allowed { .. } => {
            unreachable!("allow outcomes continue the pipeline")
        }
    }
}

/// Shapes an authenticator reply into a response: unknown reserved-path
/// requests fall back to the plain 404; handled replies carry the
/// status, content type, body, redirect target and every Set-Cookie.
/// The knock entry page (WP-26): shows the visitor's live grants for
/// the site's rule, revokes a bucket or everything, and serves the
/// dual-stack probe endpoint. GET renders; POST with `revoke=probe` /
/// `revoke=all` revokes; GET /probe?address=&token= registers the
/// probed address when the signed token is fresh.
#[allow(clippy::too_many_arguments)]
fn knock_page(
    grants: &Option<Arc<crate::web::access::knock::KnockGrants>>,
    rule: &str,
    owner: &str,
    peer: std::net::IpAddr,
    _host: &str,
    method: &str,
    path: &str,
    query: &str,
    authenticator: &Authenticator,
) -> Reply {
    let Some(grants) = grants else {
        // No table attached (TOML path): admission is open; the entry
        // page has nothing to manage.
        return reply(StatusCode::NOT_FOUND);
    };
    let now = std::time::SystemTime::now();
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.split_once('=').filter(|(key, _)| *key == name))
            .map(|(_, value)| auth::login_page::decode_percent(value, true))
    };
    // Dual-stack probe: a signed 2-minute token registers the probed
    // address for the same owner.
    if path.ends_with("/probe") && method == "GET" {
        let (Some(token), Some(address)) = (param("token"), param("address")) else {
            return reply(StatusCode::BAD_REQUEST);
        };
        let Ok(address) = address.parse::<std::net::IpAddr>() else {
            return reply(StatusCode::BAD_REQUEST);
        };
        if authenticator
            .verify_probe_token(&token, Some(owner), address, now)
            .is_none()
        {
            return reply(StatusCode::FORBIDDEN);
        }
        // 360 minutes, the default; the /64 prefix normalizes v6.
        grants.register(rule, address, owner, 360, 64, now);
        return reply(StatusCode::OK);
    }
    if method == "POST" {
        let revoke = param("revoke");
        match revoke.as_deref() {
            Some("all") => {
                grants.revoke_all_for_user(owner);
            }
            Some("probe") => {
                grants.revoke(rule, peer, owner, 64);
            }
            _ => {}
        }
        return auth_reply(auth::login_page::redirect_reply(
            "/__gately_knock",
            Vec::new(),
        ));
    }
    // The page: the visitor's live grants for this rule + revoke forms.
    let listed = grants.list(rule, Some(owner), now);
    let mut body =
        String::from("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">");
    body.push_str("<title>敲门口</title></head><body><h1>已放行的地址</h1><ul>");
    for grant in &listed {
        body.push_str(&format!(
            "<li>{} /{} — 到期 {}</li>",
            grant.bucket,
            grant.prefix,
            grant
                .expires
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
    }
    if listed.is_empty() {
        body.push_str("<li>暂无</li>");
    }
    body.push_str("</ul>");
    body.push_str(
        r#"<form method="post" action="/__gately_knock">"
            "<button name="revoke" value="probe">撤销当前地址</button>"
            "<button name="revoke" value="all">撤销全部</button>"
            "</form></body></html>"#,
    );
    let mut response: Reply =
        Response::new(Either::Right(Either::Left(Full::new(Bytes::from(body)))));
    *response.status_mut() = StatusCode::OK;
    response
}

fn auth_reply(outcome: AuthPathReply) -> Reply {
    match outcome {
        AuthPathReply::NotFound => reply(StatusCode::NOT_FOUND),
        AuthPathReply::Handled {
            status,
            content_type,
            body,
            location,
            set_cookies,
        } => {
            let Ok(status) = StatusCode::from_u16(status) else {
                return reply(StatusCode::BAD_GATEWAY);
            };
            let mut response = if content_type == auth::login_page::HTML {
                fg_page::html_bytes(
                    status,
                    Bytes::from(body),
                    false,
                    Some(HeaderValue::from_static(auth::login_page::CSP)),
                )
            } else {
                let mut response = Response::new(Bytes::from(body));
                *response.status_mut() = status;
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
                response
            };
            if !location.is_empty()
                && let Ok(value) = HeaderValue::from_str(&location)
            {
                response.headers_mut().insert(LOCATION, value);
            }
            for (name, value) in set_cookies {
                // Forward-auth cookies arrive as complete attribute
                // strings (`token=x; Path=/; HttpOnly`) with an empty
                // name — pass them through verbatim. Authenticator
                // cookies carry `name=value` pairs.
                let cookie = if name.is_empty() {
                    HeaderValue::from_str(&value)
                } else {
                    HeaderValue::from_str(&format!("{name}={value}"))
                };
                if let Ok(cookie) = cookie {
                    response.headers_mut().append(SET_COOKIE, cookie);
                }
            }
            response.map(|body| Either::Right(Either::Left(Full::new(body))))
        }
    }
}

pub(crate) fn strip_hop_headers(headers: &mut HeaderMap) -> Result<bool, ()> {
    // Each HTTP connection is framed independently. Hyper decodes chunked data.
    let mut encodings = headers.get_all(TRANSFER_ENCODING).iter();
    let chunked = match encodings.next() {
        None => false,
        Some(encoding)
            if encoding.as_bytes().eq_ignore_ascii_case(b"chunked")
                && encodings.next().is_none()
                && !headers.contains_key(CONTENT_LENGTH) =>
        {
            true
        }
        Some(_) => return Err(()),
    };

    let mut nominated = Vec::new();
    for value in headers.get_all(CONNECTION) {
        for field in value.to_str().map_err(|_| ())?.split(',') {
            let field = field.trim_matches([' ', '\t']);
            if field.is_empty() {
                continue;
            }
            let name = HeaderName::from_bytes(field.as_bytes()).map_err(|_| ())?;
            if matches!(name, HOST | CONTENT_LENGTH | TRANSFER_ENCODING) {
                return Err(());
            }
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    Ok(chunked)
}

fn reply(status: StatusCode) -> Reply {
    let mut response = Response::new(Either::Right(Either::Left(Full::new(Bytes::from_static(
        status
            .canonical_reason()
            .unwrap_or("Gateway error")
            .as_bytes(),
    )))));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn site_error(
    page: Option<&ErrorPageOptions>,
    request: &Request<Incoming>,
    host: &str,
    status: StatusCode,
) -> Reply {
    if let Some(page) = page
        && (status == StatusCode::NOT_FOUND || status.is_server_error())
        && !request.headers().contains_key(UPGRADE)
        && !is_grpc(request.headers())
    {
        let meta = RequestMeta {
            method: request.method(),
            headers: request.headers(),
            host,
            path: request.uri().path(),
            now: SystemTime::now(),
        };
        return page_reply(error_pages::render_error_response(
            page, None, &meta, status,
        ));
    }
    reply(status)
}

fn page_reply(response: Response<Full<Bytes>>) -> Reply {
    response.map(|body| Either::Right(Either::Left(body)))
}

/// WP-25 双层 Gately: removes the Gately-issued cookies from the
/// forwarded request — the bridge cookie (`gately_admin`) always, the
/// login cookies (`gately_site_*`, `gately_sso`, `gately_totp`) when
/// the site does not forward them (`passAuthCookies`).
fn strip_gately_cookies(headers: &mut HeaderMap, forward_login: bool) {
    let keep = |name: &str| {
        if name == "gately_admin" {
            return false;
        }
        forward_login
            || !(name.starts_with("gately_site_") || name == "gately_sso" || name == "gately_totp")
    };
    let mut rebuilt: Vec<HeaderValue> = Vec::new();
    let mut touched = false;
    for value in headers.get_all(COOKIE) {
        let Ok(cookies) = value.to_str() else {
            continue;
        };
        let kept: Vec<&str> = cookies
            .split(';')
            .map(str::trim)
            .filter(|pair| {
                !pair.is_empty() && pair.split_once('=').is_none_or(|(name, _)| keep(name))
            })
            .collect();
        if kept.len()
            != cookies
                .split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .count()
        {
            touched = true;
        }
        if !kept.is_empty()
            && let Ok(header) = HeaderValue::from_str(&kept.join("; "))
        {
            rebuilt.push(header);
        }
    }
    if !touched {
        return;
    }
    headers.remove(COOKIE);
    for header in rebuilt {
        headers.append(COOKIE, header);
    }
}

fn is_forwarding_header(name: &HeaderName) -> bool {
    matches!(name.as_str(), "forwarded" | "x-real-ip") || name.as_str().starts_with("x-forwarded-")
}

fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let media_type = value.split(';').next().unwrap_or_default().trim();
            let (base, suffix) = media_type.split_once('+').unwrap_or((media_type, ""));
            base.eq_ignore_ascii_case("application/grpc")
                && (media_type == base || !suffix.is_empty())
        })
}

/// How the attempt loop concluded (WP-23 3b). `Served` carries the first
/// response the pool produced and its in-flight guard.
/// WP-23 出站 PROXY: the non-pooled one-shot send for proxy-protocol
/// sites — resolve, dial, write the PROXY v2 preamble, then hand the
/// stream (plain or TLS) to a fresh http1 connection that carries
/// upgrades. One connection per request: the backend reads the
/// preamble exactly once.
async fn send_proxy_protocol_request(
    authority: &Authority,
    peer: IpAddr,
    request: Request<RequestBody>,
    connect_timeout: Option<Duration>,
    upstream_tls: Option<&Arc<rustls::ClientConfig>>,
) -> Result<Response<Incoming>, String> {
    use tokio::io::AsyncWriteExt;
    let host = authority.host().to_owned();
    let port = authority.port_u16().unwrap_or(80);
    let resolved = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|error| format!("解析后端地址失败：{error}"))?
        .next()
        .ok_or("后端地址解析为空")?;
    let mut stream = tokio::time::timeout(
        connect_timeout.unwrap_or(Duration::from_secs(10)),
        tokio::net::TcpStream::connect(resolved),
    )
    .await
    .map_err(|_| "后端连接超时".to_owned())?
    .map_err(|error| format!("后端连接失败：{error}"))?;
    let _ = stream.set_nodelay(true);
    let visitor = std::net::SocketAddr::new(peer, 0);
    stream
        .write_all(&proxy_v2_header(visitor, resolved))
        .await
        .map_err(|error| format!("PROXY 前导写入失败：{error}"))?;
    #[allow(clippy::large_enum_variant)] // the TLS handshake stream lives one request
    enum Stream {
        Plain(tokio::net::TcpStream),
        Tls(tokio_rustls::client::TlsStream<tokio::net::TcpStream>),
    }
    impl tokio::io::AsyncRead for Stream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self {
                Self::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
                Self::Tls(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            }
        }
    }
    impl tokio::io::AsyncWrite for Stream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match &mut *self {
                Self::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
                Self::Tls(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            }
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self {
                Self::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
                Self::Tls(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            }
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self {
                Self::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
                Self::Tls(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            }
        }
    }
    let boxed: Stream = if let Some(config) = upstream_tls {
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|error| format!("后端 SNI 无效：{error}"))?;
        let tls = tokio::time::timeout(
            Duration::from_secs(10),
            connector.connect(name, stream),
        )
        .await
        .map_err(|_| "TLS 握手超时".to_owned())?
        .map_err(|error| format!("TLS 握手失败：{error}"))?;
        Stream::Tls(tls)
    } else {
        Stream::Plain(stream)
    };
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(boxed))
            .await
            .map_err(|error| format!("连接建立失败：{error}"))?;
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "proxy-protocol connection ended");
        }
    });
    sender
        .send_request(request)
        .await
        .map_err(|error| format!("上游请求失败：{error}"))
}

enum AttemptOutcome {
    Served(Response<Incoming>, BackendAttempt),
    Failed(SendError),
    /// WP-23 出站 PROXY: the one-shot path reports its own failures
    /// (dial, preamble, TLS, handshake) as reasons.
    ProxyFailed(String),
    TimedOut,
}

/// One request's upstream body across attempts. A streaming body is
/// single-shot (callers cap the plan at one attempt), an empty body needs
/// nothing, and a small buffered body is replayed per backend.
enum BodyPlan {
    Stream(Option<DataBody>),
    Replay(Bytes),
    Empty,
}

impl BodyPlan {
    /// Builds the body for one attempt. The stream slot is taken at most
    /// once — streaming requests never retry.
    fn take_body(
        &mut self,
        read_idle: Option<Duration>,
    ) -> (RequestBody, Option<oneshot::Receiver<UploadEvent>>) {
        let body = match self {
            Self::Stream(slot) => {
                let body = slot.take().expect("streaming bodies are single-shot");
                if !body.is_end_stream() {
                    let (signal, alarm) = oneshot::channel();
                    return (
                        RequestBody::Upload(Box::new(UploadBody {
                            body,
                            idle: read_idle,
                            signal: Some(signal),
                            timer: None,
                            waiting: false,
                        })),
                        Some(alarm),
                    );
                }
                RequestBody::Data(body)
            }
            // `Bytes` clones are reference-counted, so each attempt gets
            // an independent cursor over the same buffer.
            Self::Replay(bytes) => RequestBody::Replay(ReplayBody::new(bytes.clone())),
            Self::Empty => RequestBody::Empty(Empty::new()),
        };
        (body, None)
    }
}

pub(crate) struct DataBody {
    inner: Incoming,
    trailers: bool,
    #[cfg(feature = "waf")]
    inspected: Option<crate::waf::InspectedBody>,
}

impl DataBody {
    fn new(inner: Incoming, trailers: bool) -> Self {
        Self {
            inner,
            trailers,
            #[cfg(feature = "waf")]
            inspected: None,
        }
    }
}

impl Body for DataBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        loop {
            #[cfg(feature = "waf")]
            let buffered = self
                .inspected
                .as_mut()
                .and_then(|prefix| prefix.frames.pop_front())
                .map(Ok);
            #[cfg(not(feature = "waf"))]
            let buffered = None;
            let frame = if let Some(frame) = buffered {
                Some(frame)
            } else {
                std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx))
            };
            match frame {
                Some(Ok(frame)) if frame.is_trailers() => {
                    if self.trailers {
                        let mut fields = frame.into_trailers().expect("trailer frame");
                        if strip_hop_headers(&mut fields).is_ok() {
                            for name in [
                                HOST,
                                CONTENT_LENGTH,
                                CONTENT_TYPE,
                                hyper::header::AUTHORIZATION,
                                hyper::header::COOKIE,
                                hyper::header::SET_COOKIE,
                                hyper::header::CONTENT_ENCODING,
                            ] {
                                fields.remove(name);
                            }
                            let forwarding: Vec<_> = fields
                                .keys()
                                .filter(|name| is_forwarding_header(name))
                                .cloned()
                                .collect();
                            for name in forwarding {
                                fields.remove(name);
                            }
                            return Poll::Ready(Some(Ok(Frame::trailers(fields))));
                        }
                    }
                }
                frame => return Poll::Ready(frame),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        #[cfg(feature = "waf")]
        if self
            .inspected
            .as_ref()
            .is_some_and(|prefix| !prefix.frames.is_empty())
        {
            return false;
        }
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let hint = self.inner.size_hint();
        #[cfg(feature = "waf")]
        if let Some(prefix) = &self.inspected {
            let queued: u64 = prefix
                .frames
                .iter()
                .filter_map(Frame::data_ref)
                .map(|data| data.len() as u64)
                .sum();
            let mut combined = SizeHint::new();
            combined.set_lower(hint.lower().saturating_add(queued));
            if let Some(upper) = hint.upper().and_then(|upper| upper.checked_add(queued)) {
                combined.set_upper(upper);
            }
            return combined;
        }
        hint
    }
}

async fn collect_replay_upload(
    mut body: Incoming,
    idle: Option<Duration>,
) -> Result<Bytes, StatusCode> {
    let Some(idle) = idle else {
        return body
            .collect()
            .await
            .map(|body| body.to_bytes())
            .map_err(|_| StatusCode::BAD_REQUEST);
    };
    // This path is selected only for exact lengths within MAX_REPLAY_BYTES.
    let expected = body.size_hint().exact().expect("known replay size");
    let mut buffer = Vec::with_capacity(expected as usize);
    while let Some(frame) = timeout(idle, body.frame())
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .transpose()
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        if let Ok(data) = frame.into_data() {
            if data.len() > expected as usize - buffer.len() {
                return Err(StatusCode::BAD_REQUEST);
            }
            buffer.extend_from_slice(&data);
        }
    }
    if buffer.len() != expected as usize {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Bytes::from(buffer))
}

fn upload_timeout_reply(downstream_h2: bool) -> Reply {
    let mut response = reply(StatusCode::REQUEST_TIMEOUT);
    if !downstream_h2 {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// Owns an upstream response only when that site's frame deadline is enabled.
/// Wait for a frame on demand so client backpressure alone never arms a timer.
struct IdleOriginBody {
    body: Option<OriginBody>,
    idle: Duration,
    timer: Option<Pin<Box<Sleep>>>,
    waiting: bool,
}

impl Body for IdleOriginBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let Some(body) = &mut self.body else {
            return Poll::Ready(None);
        };
        let frame = Pin::new(body).poll_frame(cx);
        if frame.is_ready() {
            self.waiting = false;
            return frame;
        }
        if !self.waiting {
            self.waiting = true;
            let deadline = time::Instant::now() + self.idle;
            if let Some(timer) = &mut self.timer {
                timer.as_mut().reset(deadline);
            } else {
                self.timer = Some(Box::pin(time::sleep_until(deadline)));
            }
        }
        let timer = self.timer.as_mut().expect("a pending frame has a timer");
        if timer.as_mut().poll(cx).is_ready() {
            self.body = None;
            tracing::debug!(idle = ?self.idle, "upstream response body idle timeout");
            // Headers may already be delivered. Fail the stream rather than
            // presenting a truncated response as an ordinary end-of-body.
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "idle upstream response body",
            )
            .into())));
        }
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }
}

enum UploadEvent {
    Complete(time::Instant),
    Idle,
}

pub(crate) struct UploadBody {
    body: DataBody,
    idle: Option<Duration>,
    signal: Option<oneshot::Sender<UploadEvent>>,
    timer: Option<Pin<Box<Sleep>>>,
    waiting: bool,
}

impl UploadBody {
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if self.signal.is_none() {
            return Poll::Ready(None);
        }
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(frame) = frame {
            self.waiting = false;
            // Known-length bodies may not be polled again after the last
            // frame. Unknown lengths and retained trailers use the EOF poll.
            if (frame.is_none()
                || (frame.as_ref().is_some_and(Result::is_ok) && self.body.is_end_stream()))
                && let Some(signal) = self.signal.take()
            {
                let _ = signal.send(UploadEvent::Complete(time::Instant::now()));
            }
            return Poll::Ready(frame.map(|result| result.map_err(Into::into)));
        }
        let Some(idle) = self.idle else {
            return Poll::Pending;
        };
        // Arm the timer only while Hyper wants a frame from the visitor.
        // Backend backpressure leaves the application timer unarmed.
        if !self.waiting {
            self.waiting = true;
            let deadline = time::Instant::now() + idle;
            if let Some(timer) = &mut self.timer {
                timer.as_mut().reset(deadline);
            } else {
                self.timer = Some(Box::pin(time::sleep_until(deadline)));
            }
        }
        let timer = self.timer.as_mut().expect("a pending read has a timer");
        if timer.as_mut().poll(cx).is_ready()
            && let Some(signal) = self.signal.take()
        {
            let _ = signal.send(UploadEvent::Idle);
            // Never send a successful end-of-body for a truncated upload.
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "idle downstream upload",
            )
            .into())));
        }
        Poll::Pending
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match &mut *self {
            Self::Data(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map(|frame| frame.map(|result| result.map_err(Into::into))),
            Self::Upload(inner) => inner.poll_frame(cx),
            Self::Replay(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map(|frame| frame.map(|result| result.map_err(Into::into))),
            // `Empty` never fails: its infallible error coerces away.
            Self::Empty(inner) => Pin::new(inner)
                .poll_frame(cx)
                .map(|frame| frame.map(|result| result.map_err(|never| match never {}))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Data(inner) => inner.is_end_stream(),
            Self::Upload(inner) => inner.body.is_end_stream(),
            Self::Replay(inner) => inner.sent,
            Self::Empty(inner) => inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Data(inner) => inner.size_hint(),
            Self::Upload(inner) => inner.body.size_hint(),
            Self::Replay(inner) => inner.size_hint(),
            Self::Empty(inner) => inner.size_hint(),
        }
    }
}

/// A buffered request body (WP-23 3b): the whole payload in the first
/// frame, nothing afterwards. The attempt loop clones the shared `Bytes`
/// per backend, so a dial failure can resend the identical payload.
pub(crate) struct ReplayBody {
    bytes: Bytes,
    sent: bool,
}

impl ReplayBody {
    fn new(bytes: Bytes) -> Self {
        Self { bytes, sent: false }
    }
}

impl Body for ReplayBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.sent {
            return Poll::Ready(None);
        }
        self.sent = true;
        Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut self.bytes)))))
    }

    fn is_end_stream(&self) -> bool {
        self.sent
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(if self.sent {
            0
        } else {
            u64::try_from(self.bytes.len()).expect("body length fits u64")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_password_job_never_uses_a_blocking_worker() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        runtime.block_on(async {
            let (release, released) = mpsc::channel();
            let (started, ready) = tokio::sync::oneshot::channel();
            let holder = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                released.recv().unwrap();
            });
            ready.await.unwrap();

            let observed = Arc::clone(&ran);
            let mut waiting = Box::pin(password_job(move || {
                observed.store(true, Ordering::Relaxed)
            }));
            std::future::poll_fn(|cx| {
                assert!(waiting.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(waiting);
            release.send(()).unwrap();
            holder.await.unwrap();
        });
        drop(runtime);
        assert!(!ran.load(Ordering::Relaxed));
    }

    #[test]
    fn removes_all_connection_values_and_only_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.append(CONNECTION, HeaderValue::from_static("X-A, keep-alive"));
        headers.append(CONNECTION, HeaderValue::from_static("X-B"));
        headers.insert("x-a", HeaderValue::from_static("hop header"));
        headers.insert("x-b", HeaderValue::from_static("hop header"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=3"));
        headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("local credential"),
        );
        headers.insert("x-app", HeaderValue::from_static("end to end"));

        assert_eq!(strip_hop_headers(&mut headers), Ok(false));
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["x-app"], "end to end");
    }

    #[test]
    fn only_accepts_supported_transfer_framing() {
        let mut headers = HeaderMap::new();
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert_eq!(strip_hop_headers(&mut headers), Ok(true));
        assert!(!headers.contains_key(TRANSFER_ENCODING));

        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("gzip, chunked"));
        assert!(strip_hop_headers(&mut headers).is_err());

        headers.clear();
        headers.insert(CONNECTION, HeaderValue::from_static("content-length"));
        assert!(strip_hop_headers(&mut headers).is_err());
    }
}

// WP-23 per-site options are compiled by `web::bridge` (pub(crate)) and
// consumed here, so the end-to-end forwarding tests live in the shared
// workspace harness file `tests/gateway/wp23_options.rs` and are compiled
// into this crate's unit-test binary via `#[path]`.
#[cfg(test)]
#[path = "../../../tests/gateway/wp23_options.rs"]
mod wp23_options;

// WP-23 3b: dial-failure retry and the load policies, exercised the same
// way (`tests/gateway/wp23_retry.rs`, crate-private pipeline).
#[cfg(test)]
#[path = "../../../tests/gateway/wp23_retry.rs"]
mod wp23_retry;

// WP-24 batch 3: the authentication pipeline — reserved paths, login
// flow, session binding, basic auth — driven end-to-end through
// `Proxy::forward` the same way (`tests/gateway/wp24_auth.rs`).
#[cfg(test)]
#[path = "../../../tests/gateway/wp24_auth.rs"]
mod wp24_auth;

// WP-25 batch 2: forward authentication — the mock auth service answers
// the sub-request and the pipeline follows its verdict
// (`tests/gateway/wp25_ext.rs`).
#[cfg(test)]
#[path = "../../../tests/gateway/wp25_ext.rs"]
mod wp25_ext;

// WP-26 batch 2: the access decision chain — bans, deny lists, IP
// lists with path-rule overrides, deny modes — driven end-to-end
// through `Proxy::forward` (`tests/gateway/wp26_access.rs`).
#[cfg(test)]
#[path = "../../../tests/gateway/wp26_access.rs"]
mod wp26_access;

// WP-25 batch 3: the OAuth three-stage flow end-to-end — mock provider,
// signed state + PKCE start, callback exchange with the allow list, and
// the ticket finish leg issuing the site session
// (`tests/gateway/wp25_oauth.rs`).
#[cfg(test)]
#[path = "../../../tests/gateway/wp25_oauth.rs"]
mod wp25_oauth;

// WP-24 tail: the self-service password change — same-origin form,
// validation, the 60-second cooldown, TOTP for enabled users and the
// immediate session invalidation via the changed fingerprint
// (`tests/gateway/wp24_password.rs`).
#[cfg(test)]
#[path = "../../../tests/gateway/wp24_password.rs"]
mod wp24_password;
