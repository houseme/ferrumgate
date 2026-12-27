use std::{fmt, net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use fg_core::{
    events::EventBus,
    module::Module,
    registry::{Enabled, Registry},
};
use fg_net::banlist::BanTable;
use tokio::{
    net::{TcpListener, TcpSocket, UdpSocket},
    sync::{Semaphore, oneshot, watch},
    task::JoinSet,
    time::timeout,
};

use crate::{
    acme::Managed,
    certs::{
        Certificates,
        provider::{CertificateSource, LoadedCert},
    },
    config::{self, Config, Routes, WebStartup, milliseconds},
    l4::L4,
    proxy::Proxy,
    source_policy::SourcePolicy,
    tls::ServerTls,
    udp_forward::UdpForward,
    web::Web,
};

pub const REGISTRY: Registry = Registry::new(&[L4::ID, Certificates::ID, Web::ID]);

/// Data-plane listener configuration awaiting confirmation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GuardedListener {
    Web,
    Portforward,
}

/// Identifies an error applying the selected guarded listener topology.
#[derive(Debug)]
pub struct GuardedListenerStartupError;

impl fmt::Display for GuardedListenerStartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("activate guarded listeners")
    }
}

pub(crate) struct Generation {
    pub(crate) web: Box<[WebGeneration]>,
    web_slots: Vec<Option<usize>>,
    #[cfg(unix)]
    next_web_lease: u64,
    #[cfg(unix)]
    has_site_auth: bool,
    pub forward_sources: Vec<SourcePolicy>,
    pub(crate) tcp_targets: Vec<Arc<[SocketAddr]>>,
    pub(crate) udp_targets: Vec<Arc<[SocketAddr]>>,
    /// Live ssl.json certificate state (the renewal scheduler updates
    /// whichever generation is current).
    pub certs: Arc<crate::certs::SslState>,
    pub(crate) oidc: Option<Arc<crate::web::oidc::OidcProvider>>,
}

pub(crate) struct WebGeneration {
    startup: WebStartup,
    lease: u64,
    pub proxy: Proxy,
    pub tls: Option<ServerTls>,
    pub plain_http: crate::web::model::PlainHttpMode,
    pub client_write_idle: Option<std::time::Duration>,
    pub extra_https_port: Option<u16>,
}

struct PreparedReload {
    generation: Generation,
    web: Vec<(usize, TcpListener, Option<TcpListener>)>,
    udp_append: Option<(UdpForward, UdpSocket)>,
    udp_remove: bool,
}

impl Generation {
    fn new(config: Config, guard: &GuardOptions) -> Self {
        #[cfg(unix)]
        let has_site_auth = config
            .web
            .iter()
            .any(|listener| listener.authenticator.is_some());
        let web: Box<[_]> = config
            .web
            .into_iter()
            .enumerate()
            .map(|(index, listener)| {
                // WP-27: register the generation's live caches (a swap
                // re-registers the whole live set per listener).
                if let Some(registry) = guard.web_caches.as_ref() {
                    registry.clear_listener(&listener.startup.key);
                    for route in listener.routes.by_host.values().flatten() {
                        if let crate::config::RouteAction::Proxy(proxy_route) = &route.action
                            && let Some(cache) = proxy_route.cache_store.as_ref()
                        {
                            registry.register(
                                &listener.startup.key,
                                &proxy_route.site_key,
                                Arc::clone(cache),
                            );
                        }
                    }
                }
                let mut proxy = Proxy::new(listener.routes, &config.settings, listener.tls.client)
                    .with_ban_table(guard.web_bans.clone())
                    .with_oidc(config.oidc.clone(), listener.startup.binding.address.port());
                if let Some(lookup) = guard.panel_stun_lookup.clone() {
                    proxy = proxy.with_stun_lookup(lookup);
                }
                if let Some(registry) = guard.web_ip_lists.clone() {
                    proxy = proxy.with_list_registry(registry);
                }
                if let Some(geoip) = guard.web_geoip.clone() {
                    proxy = proxy.with_geoip_holder(geoip);
                }
                #[cfg(feature = "waf")]
                {
                    proxy.waf = guard.waf.clone();
                }
                if let Some(authenticator) = listener.authenticator {
                    proxy = proxy.with_authenticator(authenticator);
                }
                WebGeneration {
                    startup: listener.startup,
                    lease: index as u64,
                    proxy,
                    tls: listener.tls.server,
                    plain_http: listener.plain_http,
                    client_write_idle: listener.client_write_idle,
                    extra_https_port: listener.extra_https_port,
                }
            })
            .collect();
        Self {
            web_slots: (0..web.len()).map(Some).collect(),
            #[cfg(unix)]
            next_web_lease: web.len() as u64,
            web,
            #[cfg(unix)]
            has_site_auth,
            certs: config.certs,
            oidc: config.oidc,
            tcp_targets: config
                .tcp_forward
                .iter()
                .map(|rule| rule.targets.clone())
                .collect(),
            udp_targets: config
                .udp_forward
                .iter()
                .map(|rule| rule.targets.clone())
                .collect(),
            forward_sources: config
                .tcp_forward
                .into_iter()
                .map(|rule| rule.source)
                .chain(config.udp_forward.into_iter().map(|rule| rule.source))
                .collect(),
        }
    }

    pub(crate) fn web_listener(&self, slot: usize, lease: u64) -> Option<&WebGeneration> {
        self.web_listener_index(slot, lease)
            .map(|index| &self.web[index])
    }

    pub(crate) fn web_listener_index(&self, slot: usize, lease: u64) -> Option<usize> {
        let index = (*self.web_slots.get(slot)?)?;
        (self.web[index].lease == lease).then_some(index)
    }

    // Preserve slots for sockets we can keep accepting on. A fresh lease
    // distinguishes a reused slot from connections draining on its old socket.
    #[cfg(unix)]
    fn retain_web_slots(&mut self, previous: &Self) -> Vec<usize> {
        self.web_slots = vec![None; self.web.len().max(previous.web_slots.len())];
        let mut retained = vec![false; self.web.len()];
        for (slot, old) in previous.web_slots.iter().enumerate() {
            let Some(old) = old.map(|index| &previous.web[index]) else {
                continue;
            };
            if let Some((index, listener)) = self
                .web
                .iter_mut()
                .enumerate()
                .find(|(_, next)| next.startup == old.startup)
            {
                listener.lease = old.lease;
                self.web_slots[slot] = Some(index);
                retained[index] = true;
            }
        }
        self.next_web_lease = previous.next_web_lease;
        let mut new_slots = Vec::new();
        let mut free = self
            .web_slots
            .iter_mut()
            .enumerate()
            .filter(|(_, index)| index.is_none());
        for (index, retained) in retained.into_iter().enumerate() {
            if !retained {
                let (slot, entry) = free.next().expect("a free slot for every new listener");
                self.web[index].lease = self.next_web_lease;
                self.next_web_lease = self
                    .next_web_lease
                    .checked_add(1)
                    .expect("Web listener lease exhausted");
                *entry = Some(index);
                new_slots.push(slot);
            }
        }
        new_slots
    }

    pub(crate) fn observations(&self) -> Option<&crate::web::obs::ObsHub> {
        self.web.first()?.proxy.observations().map(Arc::as_ref)
    }

    pub(crate) fn web_routes(&self, startup: &WebStartup) -> Option<&Routes> {
        self.web
            .iter()
            .find(|entry| entry.startup == *startup)
            .map(|entry| entry.proxy.routes())
    }

    fn observation_routes(&self, key: &str) -> Option<&Routes> {
        self.web
            .iter()
            .find(|entry| entry.startup.key == key)
            .map(|entry| entry.proxy.observation_routes())
    }
}

/// Run the configured data plane until a process shutdown signal arrives.
pub async fn serve(path: PathBuf) -> Result<()> {
    serve_gateway(
        path,
        &[],
        None,
        None,
        None,
        GuardOptions::default(),
        None,
        None,
    )
    .await
}

/// Optional Guard integration for managed directory-mode data-plane listeners.
#[derive(Default)]
pub struct GuardOptions {
    pub portforward_bans: Option<Arc<BanTable>>,
    pub web_bans: Option<Arc<BanTable>>,
    /// WP-26 ipLists: the shared subscription registry every generation
    /// reads; the refresh loop fills it (None = no feeds configured).
    pub web_ip_lists: Option<Arc<fg_net::ip_list::Registry>>,
    /// WP-26 GeoIP: the shared database holder (None = the feature is
    /// off; an absent file simply leaves it empty).
    pub web_geoip: Option<Arc<fg_net::geoip::GeoIpHolder>>,
    /// WP-27: the live per-site response caches the management API's
    /// stats/purge endpoints reach.
    pub web_caches: Option<Arc<CacheAdmin>>,
    /// WP-29 STUN 联动: resolves `{STUN_规则名_PORT}` variables in
    /// panel links against the live STUN runtime.
    pub panel_stun_lookup: Option<Arc<crate::web::panel::routes::StunLookupFn>>,
    pub observe_web_auth_failures: bool,
    #[cfg(feature = "waf")]
    pub waf: Option<Arc<crate::WafRuntime>>,
}

pub struct ManagementReady {
    pub registry: Registry,
    pub enabled: Enabled,
    pub drain: watch::Receiver<bool>,
    pub web_observations: Option<WebObservations>,
    pub directory_certificates: Option<DirectoryCertificates>,
    pub portforward_udp_budget: Option<crate::l4::portforward::SharedSessionBudget>,
    pub portforward_tcp_usage: Option<crate::l4::portforward::TcpRelayUsage>,
    pub portforward_startup_listeners: Option<crate::l4::StartupListenerCounts>,
    pub portforward_bans_active: bool,
    pub web_bans_active: bool,
    /// WP-26 ipLists: the live subscription registry the refresh loops
    /// fill; the management API's manual refresh shares it.
    pub web_ip_lists: Option<Arc<fg_net::ip_list::Registry>>,
    /// WP-26 GeoIP: the live database holder — the import endpoints
    /// swap it and the data plane reads it per request.
    pub web_geoip: Option<Arc<fg_net::geoip::GeoIpHolder>>,
    /// WP-25: the passkey removal channel to the live authenticators.
    pub passkey_admin: Option<Arc<PasskeyAdmin>>,
    /// WP-27: the live per-site response caches for the management
    /// plane.
    pub cache_admin: Option<Arc<CacheAdmin>>,
}

/// WP-27: the live per-site response caches the management API's
/// stats/purge endpoints reach (keyed by listener and site key).
#[derive(Default)]
pub struct CacheAdmin(
    std::sync::Mutex<
        std::collections::HashMap<(String, String), Arc<crate::web::cache::store::ResponseCache>>,
    >,
);

impl CacheAdmin {
    /// 已注册的活体缓存（由代际切换维护；测试直呼验证作用域）。
    #[allow(dead_code)] // registration rides the generation swap
    fn register(
        &self,
        listener: &str,
        site: &str,
        cache: Arc<crate::web::cache::store::ResponseCache>,
    ) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((listener.to_owned(), site.to_owned()), cache);
    }

    /// Drops every registration of one listener (a generation swap
    /// re-registers the live set).
    #[allow(dead_code)] // same
    fn clear_listener(&self, listener: &str) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|key, _| key.0 != listener);
    }

    /// The stats snapshot; None when the site has no live cache.
    pub fn stats(
        &self,
        listener: &str,
        site: &str,
    ) -> Option<crate::web::cache::store::CacheStats> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(listener.to_owned(), site.to_owned()))
            .map(|cache| cache.stats())
    }

    /// Purges the whole site or one path; `None` when the site has no
    /// live cache, otherwise the removed-entry count.
    pub fn purge(&self, listener: &str, site: &str, path: Option<&str>) -> Option<usize> {
        let cache = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(listener.to_owned(), site.to_owned()))
            .cloned()?;
        Some(match path {
            Some(path) => cache.purge_path(path),
            None => cache.purge_all(),
        })
    }
}

/// WP-25: removes a shared user's passkey from the current
/// generation's live authenticators (the durable write-back happens
/// inside the authenticator).
pub struct PasskeyAdmin(Arc<ArcSwap<Generation>>);

impl PasskeyAdmin {
    /// Removes `credential_id` from `user_id` (shared user id or
    /// name); false when no live authenticator knows either.
    pub fn remove(&self, user_id: &str, credential_id: &str) -> bool {
        self.0.load().web.iter().any(|web| {
            web.proxy
                .authenticator()
                .remove_shared_passkey(user_id, credential_id)
        })
    }
}

/// DNS certificate lookup in the current directory configuration generation.
#[derive(Clone)]
pub struct DirectoryCertificates(Arc<ArcSwap<Generation>>);

impl DirectoryCertificates {
    pub fn list(
        &self,
        config: &crate::certs::model::FileConfig,
        now: std::time::SystemTime,
    ) -> serde_json::Value {
        crate::certs::routes::list_view_with_runtime(config, now, self.0.load().certs.as_ref())
    }

    /// WP-32 立即续期: drops the entry's failure backoff and wakes the
    /// issuer loop; the report carries the live issuance state.
    pub fn request_renew(
        &self,
        cert: &crate::certs::model::Cert,
    ) -> Result<crate::certs::RenewReport, crate::certs::RenewRequestError> {
        let state = &self.0.load().certs;
        let (issuer_available, managed) = state.acme_status(cert);
        if !issuer_available {
            return Err(crate::certs::RenewRequestError::IssuerUnavailable);
        }
        if !state.request_renew(&cert.key) {
            return Err(crate::certs::RenewRequestError::NotConfigured);
        }
        let issued_profile = managed
            .as_ref()
            .and_then(|managed| managed.issued_profile.clone());
        let not_after = managed
            .as_ref()
            .and_then(|managed| managed.directory.as_deref())
            .and_then(|loaded| loaded.info.not_after);
        Ok(crate::certs::RenewReport {
            issued_profile,
            not_after,
        })
    }

    /// Queues a recheck of the currently observed ACME local deployment.
    pub fn request_local_deployment(
        &self,
        cert: &crate::certs::model::Cert,
        fingerprint: &str,
    ) -> Result<(), crate::certs::LocalDeploymentRequestError> {
        self.0
            .load()
            .certs
            .request_local_deployment(cert, fingerprint)
    }

    /// Reports whether the current generation can select a time-valid DNS certificate.
    pub fn has_valid_dns_certificate(&self) -> bool {
        let now = std::time::SystemTime::now();
        let generation = self.0.load();
        let provider = generation.certs.provider();
        generation
            .certs
            .valid_domain_names(now)
            .into_iter()
            .any(|name| {
                !name.is_empty()
                    && name != "*"
                    && name.parse::<std::net::IpAddr>().is_err()
                    && select_valid_dns_certificate(provider.as_ref(), &name, now).is_some()
            })
    }

    pub fn select(&self, name: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let provider = self.0.load().certs.provider();
        select_valid_dns_certificate(provider.as_ref(), name, std::time::SystemTime::now())
            .map(|certificate| certificate.tls.clone())
    }
}

fn select_valid_dns_certificate(
    provider: &impl CertificateSource,
    name: &str,
    now: std::time::SystemTime,
) -> Option<Arc<LoadedCert>> {
    provider.select(Some(name), None).filter(|certificate| {
        certificate
            .info
            .not_before
            .is_some_and(|start| start <= now)
            && certificate.not_after.is_some_and(|end| now < end)
    })
}

/// Read access to opt-in site statistics for the currently serving generation.
#[derive(Clone)]
pub struct WebObservations(Arc<ArcSwap<Generation>>);

impl WebObservations {
    /// Renders the site statistics view after the caller authorizes access.
    pub fn stats(&self, uri: axum::http::Uri) -> axum::response::Response {
        let current = self.0.load();
        match current.observations() {
            Some(hub) => crate::web::obs::routes::handle_passive_stats(
                hub,
                |key| current.observation_routes(key),
                uri,
            ),
            None => axum::response::IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND),
        }
    }

    /// Renders the anonymous topology of the currently serving generation.
    pub fn topology(&self) -> axum::response::Response {
        let current = self.0.load();
        match current.observations() {
            Some(hub) => crate::web::obs::routes::handle_passive_topology(hub),
            None => axum::response::IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND),
        }
    }

    /// Renders Prometheus counters populated by the directory proxy.
    pub fn metrics(&self) -> axum::response::Response {
        let current = self.0.load();
        match current.observations() {
            Some(hub) => crate::web::obs::routes::handle_passive_metrics(hub),
            None => axum::response::IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND),
        }
    }
}

impl WebObservations {
    /// Samples anonymous site counters from the currently serving generation.
    pub fn perf_sites(
        &self,
        sampler: &mut crate::web::obs::performance::SitePerfSampler,
    ) -> Vec<crate::web::obs::performance::SiteWindowSnapshot> {
        let current = self.0.load();
        sampler.sample(
            current.observations(),
            |key| current.observation_routes(key),
            std::time::Instant::now(),
        )
    }
}

pub async fn serve_with_ready(
    path: PathBuf,
    ready: oneshot::Sender<ManagementReady>,
) -> Result<()> {
    serve_with_management(path, &[], ready).await
}

pub async fn serve_with_management(
    path: PathBuf,
    disabled: &[String],
    ready: oneshot::Sender<ManagementReady>,
) -> Result<()> {
    serve_gateway(
        path,
        disabled,
        Some(ready),
        None,
        None,
        GuardOptions::default(),
        None,
        None,
    )
    .await
}

/// Runs the data plane using the management process's event bus.
pub async fn serve_with_management_events(
    path: PathBuf,
    disabled: &[String],
    ready: oneshot::Sender<ManagementReady>,
    events: EventBus,
) -> Result<()> {
    serve_gateway(
        path,
        disabled,
        Some(ready),
        Some(events),
        None,
        GuardOptions::default(),
        None,
        None,
    )
    .await
}

/// Coordinates management readiness and shutdown without loading a data plane.
pub async fn serve_management_only(ready: oneshot::Sender<ManagementReady>) -> Result<()> {
    serve_management_only_until(ready, None).await
}

/// Runs the managed service until a process signal or an explicit shutdown request.
/// Omit the configuration path to run management without a data plane.
pub async fn serve_managed(
    path: Option<PathBuf>,
    disabled: &[String],
    ready: oneshot::Sender<ManagementReady>,
    events: EventBus,
    shutdown: oneshot::Receiver<()>,
    guard: GuardOptions,
) -> Result<()> {
    serve_managed_with_confirmation(path, disabled, ready, events, shutdown, guard, None, None)
        .await
}

/// Requires every listener in the selected guarded topology before publishing readiness.
#[allow(clippy::too_many_arguments)] // the directory wiring passes its pieces through
pub async fn serve_managed_with_confirmation(
    path: Option<PathBuf>,
    disabled: &[String],
    ready: oneshot::Sender<ManagementReady>,
    events: EventBus,
    shutdown: oneshot::Receiver<()>,
    guard: GuardOptions,
    confirmation: Option<GuardedListener>,
    admin_bridge: Option<crate::dir_config::AdminBridgeValidator>,
) -> Result<()> {
    match path {
        Some(path) => {
            serve_gateway(
                path,
                disabled,
                Some(ready),
                Some(events),
                Some(shutdown),
                guard,
                confirmation,
                admin_bridge,
            )
            .await
        }
        None => serve_management_only_until(ready, Some(shutdown)).await,
    }
}

async fn serve_management_only_until(
    ready: oneshot::Sender<ManagementReady>,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<()> {
    let shutdown = wait_for_shutdown(shutdown)?;
    #[cfg(unix)]
    let _hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let (drain, drain_rx) = watch::channel(false);
    let disabled = [Web::ID, Certificates::ID, L4::ID].map(str::to_owned);
    if ready
        .send(ManagementReady {
            registry: REGISTRY,
            enabled: REGISTRY.resolve_enabled(&disabled, false),
            drain: drain_rx,
            web_observations: None,
            directory_certificates: None,
            portforward_udp_budget: None,
            portforward_tcp_usage: None,
            portforward_startup_listeners: None,
            portforward_bans_active: false,
            web_bans_active: false,
            web_ip_lists: None,
            web_geoip: None,
            passkey_admin: None,
            cache_admin: None,
        })
        .is_err()
    {
        return Ok(());
    }
    let result = shutdown.await;
    drain.send_replace(true);
    result.context("wait for management shutdown")
}

fn wait_for_shutdown(
    requested: Option<oneshot::Receiver<()>>,
) -> std::io::Result<impl Future<Output = std::io::Result<()>>> {
    #[cfg(unix)]
    let (mut interrupt, mut terminate) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::interrupt())?,
            signal(SignalKind::terminate())?,
        )
    };
    let signal = async move {
        #[cfg(unix)]
        {
            tokio::select! {
                biased;
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
            Ok(())
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    };
    Ok(async move {
        if let Some(requested) = requested {
            tokio::select! {
                biased;
                Ok(()) = requested => Ok(()),
                result = signal => result,
            }
        } else {
            signal.await
        }
    })
}

#[allow(clippy::too_many_arguments)] // mirrors the managed entry above
async fn serve_gateway(
    path: PathBuf,
    disabled: &[String],
    ready: Option<oneshot::Sender<ManagementReady>>,
    events: Option<EventBus>,
    shutdown: Option<oneshot::Receiver<()>>,
    guard: GuardOptions,
    confirmation: Option<GuardedListener>,
    admin_bridge: Option<crate::dir_config::AdminBridgeValidator>,
) -> Result<()> {
    let managed = Arc::new(Managed::default());
    let web_auth_events = events
        .as_ref()
        .filter(|_| guard.observe_web_auth_failures)
        .cloned();
    // WP-39: the path is either the legacy TOML file or the new
    // configuration directory (ferrumgate.json + webservice.json + …).
    let directory_config = path.is_dir();
    let config = if directory_config {
        let bridge_for_load = admin_bridge.clone();
        crate::dir_config::load(
            &path,
            managed.clone(),
            None,
            web_auth_events.as_ref(),
            bridge_for_load,
        )
        .await?
    } else {
        config::load(&path, managed.clone()).await?
    };
    let mut disabled_at_start = config.disabled_modules.clone();
    disabled_at_start.extend_from_slice(disabled);
    let enabled = REGISTRY.resolve_enabled(&disabled_at_start, false);
    for module in &enabled.restored {
        tracing::warn!(module = module.id, required_by = ?module.by, "required module kept enabled");
    }
    let settings = config.settings.clone();
    let guarded_web = confirmation == Some(GuardedListener::Web);
    let guarded_portforward = confirmation == Some(GuardedListener::Portforward);
    let web_enabled = enabled.contains(Web::ID) && settings.http_enabled;
    if guarded_web && !web_enabled {
        return Err(
            anyhow::anyhow!("the Web service is disabled").context(GuardedListenerStartupError)
        );
    }
    if guarded_portforward && !enabled.contains(L4::ID) {
        return Err(
            anyhow::anyhow!("port forwarding is disabled").context(GuardedListenerStartupError)
        );
    }
    let acme_config = config.acme.clone();
    let mut certificates = match &acme_config {
        Some(acme) if !directory_config && enabled.contains(Certificates::ID) => Some(
            Certificates::prepare(acme.clone(), managed.clone())
                .await
                .context("prepare ssl")?,
        ),
        _ => None,
    };

    let shutdown = wait_for_shutdown(shutdown)?;
    tokio::pin!(shutdown);
    #[cfg(unix)]
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    // Bind every enabled listener before starting any task.
    let mut http = Vec::new();
    if web_enabled {
        for listener in &config.web {
            let binding = listener.startup.binding;
            let bound = bind_web_listener(binding)
                .await
                .with_context(|| format!("bind business listener {}", binding.address));
            http.push(if guarded_web {
                bound.context(GuardedListenerStartupError)?
            } else {
                bound?
            });
        }
    }
    let http_addr = http.first().map(TcpListener::local_addr).transpose()?;
    let tcp_rules = config.tcp_forward.clone();
    let udp_rules = config.udp_forward.clone();
    #[cfg(unix)]
    let disabled_modules = config.disabled_modules.clone();
    let portforward_enabled = enabled.contains(L4::ID);

    let mut guard = guard;
    guard.web_bans = guard
        .web_bans
        .filter(|_| directory_config && http_addr.is_some());
    let web_bans_active = guard.web_bans.is_some();
    // WP-26 GeoIP: one holder serves every generation; the file beside
    // the config primes it, the import endpoints swap it.
    let geoip_holder = Arc::new(fg_net::geoip::GeoIpHolder::new());
    if let Some(config_dir) = &config.config_dir
        && geoip_holder.load(&config_dir.join("geoip.mmdb")).is_ok()
    {
        tracing::info!("geoip database loaded");
    }
    guard.web_geoip = Some(geoip_holder);

    // WP-26 ipLists: one shared registry serves every generation; the
    // caches prime it for the restart case, the loop keeps it current.
    if let Some(config_dir) = config.config_dir.clone()
        && config.ip_list_feeds.iter().any(|feed| feed.enable)
    {
        // The bootstrap passes its own registry when the management API
        // shares it (a manual refresh lands in the same table); the
        // standalone path builds one here.
        let registry = guard
            .web_ip_lists
            .clone()
            .unwrap_or_else(|| Arc::new(fg_net::ip_list::Registry::new()));
        for feed in config.ip_list_feeds.iter().filter(|feed| feed.enable) {
            prime_ip_list_cache(&registry, feed, &config_dir);
            spawn_ip_list_feed_refresh(Arc::clone(&registry), feed.clone(), config_dir.clone());
        }
        guard.web_ip_lists = Some(registry);
    }
    let state = Arc::new(ArcSwap::from_pointee(Generation::new(config, &guard)));
    let (publications, generations) = watch::channel(state.load_full());
    let portforward_bans = guard.portforward_bans.take().filter(|_| directory_config);
    let portforward_bans_active = portforward_bans.is_some()
        && portforward_enabled
        && (!tcp_rules.is_empty() || !udp_rules.is_empty());
    let portforward_udp_budget = if directory_config && portforward_enabled && ready.is_some() {
        udp_rules
            .first()
            .and_then(|rule| rule.shared_sessions.clone())
    } else {
        None
    };
    let mut l4 = if portforward_enabled {
        Some(
            L4::prepare(
                &tcp_rules,
                &udp_rules,
                settings.metrics_listen,
                state.clone(),
                portforward_bans.clone(),
                guarded_portforward,
            )
            .await
            .context("prepare portforward")?,
        )
    } else {
        None
    };
    let portforward_tcp_usage = if directory_config && ready.is_some() {
        l4.as_mut().and_then(L4::observe_tcp)
    } else {
        None
    };
    let portforward_startup_listeners = if directory_config && ready.is_some() {
        l4.as_ref().map(L4::startup_listener_counts)
    } else {
        None
    };
    // Optional plaintext ports must never displace a main Web or L4 bind.
    let mut extra_http = Vec::with_capacity(http.len());
    for slot in 0..http.len() {
        let binding = state.load().web[slot].startup.extra_http;
        let socket = if let Some(binding) = binding {
            match bind_web_listener(binding).await {
                Ok(socket) => Some(socket),
                Err(source) if guarded_web => {
                    return Err(anyhow::Error::new(source)
                        .context(format!("bind extra HTTP listener {}", binding.address))
                        .context(GuardedListenerStartupError));
                }
                Err(error) => {
                    tracing::warn!(address = %binding.address, %error, "extra HTTP listener unavailable");
                    None
                }
            }
        } else {
            None
        };
        extra_http.push(socket);
    }
    if let Some(acme) = &acme_config
        && directory_config
        && enabled.contains(Certificates::ID)
    {
        match Certificates::prepare(acme.clone(), managed.clone()).await {
            Ok(runtime) => certificates = Some(runtime),
            Err(error) => tracing::warn!(%error, "directory ACME issuer could not start"),
        }
        managed.register_directory(acme, certificates.is_some());
        state.load().certs.refresh_acme();
    }
    let ready_addr = if let Some(addr) = http_addr {
        Some(addr)
    } else if let Some(l4) = &l4 {
        l4.first_addr()?
    } else {
        None
    };
    let metrics_addr = l4.as_ref().map(L4::metrics_addr).transpose()?.flatten();

    let firewall = std::sync::Mutex::new(None::<Arc<fg_net::fwopen::Group>>);
    let firewall_group = |requested| {
        let mut group = firewall.lock().expect("gateway firewall group");
        if group.is_none() && directory_config {
            match fg_net::fwopen::Group::scoped(&path, "gateway", requested) {
                Ok(scoped) => *group = scoped,
                Err(error) => {
                    tracing::warn!(%error, "could not acquire the gateway firewall opening scope")
                }
            };
        }
        group.clone()
    };
    if directory_config {
        let forwarded = l4
            .as_ref()
            .map(L4::firewall_ports)
            .transpose()?
            .unwrap_or_default();
        if let Some(group) = firewall_group(!forwarded.is_empty()) {
            group.want("forwarding", forwarded);
        }
    }

    // All listeners are bound. Publish readiness before module tasks can emit their first event.
    tracing::info!(
        listen = ready_addr.map(tracing::field::display),
        http = http_addr.is_some(),
        tls = http_addr.is_some() && settings.tls,
        metrics_listen = metrics_addr.map(tracing::field::display),
        "gateway ready"
    );

    let (drain, drain_rx) = watch::channel(false);
    let management_drain = drain_rx.clone();
    let mut modules = JoinSet::new();
    {
        // WP-31: one renewal scheduler for the whole process; it picks up
        // the live generation's certificate state each round, so reloads
        // never strand it on a stale provider. It leaves with the drain
        // so graceful shutdown can join every task.
        let generations = state.clone();
        let certs_dir = path.clone();
        let mut scheduler_drain = drain_rx.clone();
        modules.spawn(async move {
            tokio::select! {
                () = crate::certs::run_scheduler(
                    move || generations.load().certs.clone(),
                    certs_dir,
                    std::time::Duration::from_secs(30),
                    std::time::Duration::from_secs(30 * 60),
                    std::time::Duration::from_secs(6 * 3600),
                ) => {}
                _ = scheduler_drain.changed() => {}
            }
        });
    }
    if let Some(certificates) = certificates {
        if directory_config {
            let generations = state.clone();
            let issuer = managed.clone();
            let mut issuer_drain = drain_rx.clone();
            modules.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = issuer_drain.changed() => break,
                        _ = issuer.identity_changed.notified() => generations.load().certs.refresh_acme(),
                    }
                }
            });
        }
        start(certificates, drain_rx.clone(), &mut modules);
    }
    let events = events.unwrap_or_default();
    let shared_connections = (directory_config && cfg!(unix) || http.len() > 1)
        .then(|| Arc::new(Semaphore::new(settings.max_connections)));
    let start_web = |slot,
                     lease,
                     listener: TcpListener,
                     extra: Option<TcpListener>,
                     modules: &mut JoinSet<()>| {
        let (sender, receiver) = watch::channel(false);
        let firewall = if directory_config
            && state
                .load()
                .web_listener(slot, lease)
                .is_some_and(|web| web.startup.auto_firewall)
        {
            use fg_net::fwopen::{Proto, for_bound};
            let ports: Vec<_> = std::iter::once(&listener)
                .chain(extra.iter())
                .filter_map(|socket| {
                    Some((
                        socket.local_addr().ok()?,
                        socket2::SockRef::from(socket).only_v6().unwrap_or(true),
                    ))
                })
                .flat_map(|(addr, only_v6)| for_bound(Proto::Tcp, addr, only_v6))
                .collect();
            if ports.is_empty() {
                None
            } else {
                firewall_group(true).map(|group| group.open(format!("web:{lease}"), ports))
            }
        } else {
            None
        };
        let web = Web {
            slot,
            lease,
            listener,
            extra,
            firewall,
            settings: settings.clone(),
            state: state.clone(),
            generations: generations.clone(),
            events: events.clone(),
            shared_connections: shared_connections.clone(),
        };
        start(web, receiver, modules);
        Some(sender)
    };
    let mut web_workers: Vec<_> = http
        .into_iter()
        .zip(extra_http)
        .enumerate()
        .map(|(slot, (listener, extra))| {
            start_web(
                slot,
                state.load().web[slot].lease,
                listener,
                extra,
                &mut modules,
            )
        })
        .collect();
    if let Some(l4) = l4 {
        start(l4, drain_rx.clone(), &mut modules);
    }
    if let Some(ready) = ready {
        let directory_certificates = (directory_config && enabled.contains(Certificates::ID))
            .then(|| DirectoryCertificates(state.clone()));
        let _ = ready.send(ManagementReady {
            registry: REGISTRY,
            enabled,
            drain: management_drain,
            web_observations: (http_addr.is_some() && state.load().observations().is_some())
                .then(|| WebObservations(state.clone())),
            directory_certificates,
            portforward_udp_budget,
            portforward_tcp_usage,
            portforward_startup_listeners,
            portforward_bans_active,
            web_bans_active,
            web_ip_lists: guard.web_ip_lists.clone(),
            web_geoip: guard.web_geoip.clone(),
            passkey_admin: Some(Arc::new(PasskeyAdmin(Arc::clone(&state)))),
            cache_admin: guard.web_caches.clone(),
        });
    }

    #[cfg(unix)]
    let mut udp_rules = udp_rules;
    #[cfg(unix)]
    let startup_udp_count = udp_rules.len();
    // Only the hot-added socket has its own stop channel. Keep it through
    // retirement so another append cannot reuse its slot while it still owns sessions.
    let mut hot_udp_worker = None::<watch::Sender<bool>>;
    // A second topology change can wait for the previous retirement wave.
    // At most one generation of retired workers shares the live budget.
    let mut retired = Vec::<watch::Sender<bool>>::new();
    let shutdown_result: std::io::Result<()> = 'serving: loop {
        let reload = async {
            #[cfg(unix)]
            while hangup.recv().await.is_some() {
                let candidate = async {
                    let previous = state.load_full();
                    let mut next = if path.is_dir() {
                        crate::dir_config::load(
                            &path,
                            managed.clone(),
                            Some(&previous),
                            web_auth_events.as_ref(),
                            admin_bridge.clone(),
                        )
                        .await?
                    } else {
                        config::load(&path, managed.clone()).await?
                    };
                    anyhow::ensure!(
                        next.web
                            .first()
                            .and_then(|web| web.routes.observations.as_ref())
                            .is_some()
                            == previous.observations().is_some(),
                        "enabling or disabling Web statistics requires restart"
                    );
                    let topology_changed = !next
                        .web
                        .iter()
                        .map(|web| &web.startup)
                        .eq(previous.web.iter().map(|web| &web.startup));
                    if topology_changed {
                        anyhow::ensure!(
                            directory_config
                                && web_enabled
                                && next.web.first().map(|web| &web.startup)
                                    == previous.web.first().map(|web| &web.startup),
                            "changing the primary or inactive Web listener topology requires restart"
                        );
                        anyhow::ensure!(
                            (next.web.len() > 1) == (previous.web.len() > 1)
                                || (!previous.has_site_auth
                                    && !next.web.iter().any(|web| web.authenticator.is_some())),
                            "changing Web site authentication namespaces requires restart"
                        );
                        anyhow::ensure!(
                            retired.iter().all(watch::Sender::is_closed),
                            "previous Web listeners are still draining"
                        );
                    }
                    if directory_config {
                        // The running listeners retain their original slots even
                        // when the operator reorders rules in the saved file.
                        order_forward_slots(&mut next.tcp_forward, &tcp_rules, |rule| rule.listen);
                        order_forward_slots(&mut next.udp_forward, &udp_rules, |rule| rule.listen);
                    }
                    anyhow::ensure!(
                        next.settings == settings
                            && next.disabled_modules == disabled_modules
                            && next.tcp_forward.len() == tcp_rules.len()
                            && next
                                .tcp_forward
                                .iter()
                                .zip(&tcp_rules)
                                .all(|(next, current)| next.same_startup(current, directory_config))
                            && next
                                .udp_forward
                                .iter()
                                .zip(&udp_rules)
                                .all(|(next, current)| next.same_startup(current, directory_config))
                            && next.acme == acme_config,
                        "server, forwarding, ACME, and module settings require restart"
                    );
                    let (udp_append, udp_remove) = match next
                        .udp_forward
                        .len()
                        .checked_sub(udp_rules.len())
                    {
                        Some(0) => (None, false),
                        Some(1)
                            if directory_config
                                && portforward_enabled
                                && udp_rules.len() == startup_udp_count =>
                        {
                            anyhow::ensure!(
                                hot_udp_worker.as_ref().is_none_or(watch::Sender::is_closed),
                                "previous UDP listener is still draining"
                            );
                            let mut rule = next.udp_forward[udp_rules.len()].clone();
                            anyhow::ensure!(
                                rule.listen.ip().is_loopback() && rule.listen.port() != 0,
                                "adding a non-loopback or dynamic UDP listener requires restart"
                            );
                            let budget = udp_rules
                                .first()
                                .and_then(|rule| rule.shared_sessions.clone())
                                .context("adding the first UDP listener requires restart")?;
                            rule.shared_sessions = Some(budget);
                            let socket = UdpSocket::bind(rule.listen).await.with_context(|| {
                                format!("bind candidate UDP listener {}", rule.listen)
                            })?;
                            (Some((rule, socket)), false)
                        }
                        None if directory_config
                            && portforward_enabled
                            && udp_rules.len() == startup_udp_count + 1
                            && next.udp_forward.len() == startup_udp_count =>
                        {
                            (None, true)
                        }
                        _ => anyhow::bail!("changing the UDP listener topology requires restart"),
                    };
                    let mut next = Generation::new(next, &guard);
                    let new_slots = next.retain_web_slots(&previous);
                    let mut bindings = Vec::with_capacity(new_slots.len());
                    for slot in new_slots {
                        let index = next.web_slots[slot].expect("new slot has a listener");
                        let startup = &next.web[index].startup;
                        let listener =
                            bind_web_listener(startup.binding).await.with_context(|| {
                                format!("bind candidate Web listener {}", startup.binding.address)
                            })?;
                        let extra = match startup.extra_http {
                            Some(binding) => {
                                Some(bind_web_listener(binding).await.with_context(|| {
                                    format!(
                                        "bind candidate extra HTTP listener {}",
                                        binding.address
                                    )
                                })?)
                            }
                            None => None,
                        };
                        bindings.push((slot, listener, extra));
                    }
                    Ok::<_, anyhow::Error>(PreparedReload {
                        generation: next,
                        web: bindings,
                        udp_append,
                        udp_remove,
                    })
                };
                match candidate.await {
                    Ok(next) => return next,
                    Err(error) => tracing::warn!(%error, "configuration reload rejected"),
                }
            }
            std::future::pending::<PreparedReload>().await
        };

        let PreparedReload {
            generation,
            web: bindings,
            udp_append,
            udp_remove,
        } = {
            tokio::pin!(reload);
            loop {
                tokio::select! {
                    biased;
                    result = &mut shutdown => break 'serving result,
                    next = &mut reload => break next,
                    Some(result) = modules.join_next(), if !modules.is_empty() => {
                        if let Err(error) = result {
                            tracing::warn!(%error, "module task failed");
                        }
                    }
                }
            }
        };
        let next = Arc::new(generation);
        next.certs.refresh_acme();
        state.store(next.clone());
        next.certs.refresh_acme();
        publications.send_replace(next.clone());
        retired.retain(|worker| !worker.is_closed());
        for (slot, worker) in web_workers.iter_mut().enumerate() {
            if (next.web_slots.get(slot).is_none_or(Option::is_none)
                || bindings.iter().any(|(new_slot, _, _)| *new_slot == slot))
                && let Some(worker) = worker.take()
            {
                worker.send_replace(true);
                retired.push(worker);
            }
        }
        web_workers.resize_with(next.web_slots.len(), || None);
        for (slot, listener, extra) in bindings {
            let index = next.web_slots[slot].expect("new slot has a listener");
            web_workers[slot] =
                start_web(slot, next.web[index].lease, listener, extra, &mut modules);
        }
        if udp_remove {
            #[cfg(unix)]
            udp_rules.pop();
            hot_udp_worker
                .as_ref()
                .expect("hot-added UDP listener has a worker")
                .send_replace(true);
        }
        if let Some((rule, socket)) = udp_append {
            let index = next.udp_targets.len() - 1;
            #[cfg(unix)]
            udp_rules.push(rule.clone());
            tracing::info!(listen = %rule.listen, "UDP forward ready");
            let (stop, stopped) = watch::channel(false);
            hot_udp_worker = Some(stop);
            modules.spawn(crate::l4::serve_udp(
                rule,
                socket,
                stopped,
                None,
                state.clone(),
                portforward_bans.clone(),
                index,
            ));
        }
        tracing::info!("configuration reloaded");
    };

    drain.send_replace(true);
    if let Some(worker) = hot_udp_worker {
        worker.send_replace(true);
    }
    for worker in web_workers.into_iter().flatten() {
        worker.send_replace(true);
    }
    tracing::info!("gateway draining connections");
    tokio::join!(
        async {
            if timeout(milliseconds(settings.shutdown_timeout_ms), async {
                while modules.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                tracing::warn!("drain deadline expired");
                modules.shutdown().await;
            }
        },
        async {
            if let Some(group) = firewall.into_inner().expect("gateway firewall group") {
                group.shutdown(std::time::Duration::from_secs(2)).await;
            }
        }
    );
    shutdown_result.context("wait for gateway shutdown")
}

pub(crate) async fn bind_web_listener(
    binding: crate::web::model::ListenerBind,
) -> std::io::Result<TcpListener> {
    if !binding.ipv6_only {
        return TcpListener::bind(binding.address).await;
    }

    let socket = TcpSocket::new_v6()?;
    socket2::SockRef::from(&socket).set_only_v6(true)?;
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(binding.address)?;
    socket.listen(1024)
}

#[cfg(unix)]
fn order_forward_slots<T>(next: &mut [T], startup: &[T], listen: impl Fn(&T) -> SocketAddr) {
    let slots: std::collections::HashMap<_, _> = startup
        .iter()
        .enumerate()
        .map(|(slot, rule)| (listen(rule), slot))
        .collect();
    // Unknown addresses sort after the original slots. The startup check
    // rejects any additions, removals, duplicates, or incompatible settings.
    next.sort_unstable_by_key(|rule| slots.get(&listen(rule)).copied().unwrap_or(startup.len()));
}

fn start<M: Module>(module: M, drain: watch::Receiver<bool>, tasks: &mut JoinSet<()>) {
    tasks.spawn(async move {
        if let Err(error) = module.run(drain).await {
            tracing::warn!(module = M::ID, %error, "module failed");
        }
    });
}

/// WP-26 ipLists: serves the last good cached list immediately on
/// restart — the first network pass may take a while or fail outright.
fn prime_ip_list_cache(
    registry: &Arc<fg_net::ip_list::Registry>,
    feed: &fg_net::ip_list_feed::Feed,
    config_dir: &std::path::Path,
) {
    if let Ok(bytes) = std::fs::read(feed.cache_path(config_dir))
        && let Ok(parsed) = fg_net::ip_list::IpSet::parse(&bytes)
    {
        registry.store(&feed.key, Some(Arc::new(parsed.set)));
    }
}

/// WP-26 ipLists: the production refresh loop — download, parse, swap
/// into the registry. A failed pass keeps the last list and retries in
/// one hour (`next_wake`); the interval on success is the feed's
/// clamped `refresh`.
fn spawn_ip_list_feed_refresh(
    registry: Arc<fg_net::ip_list::Registry>,
    feed: fg_net::ip_list_feed::Feed,
    config_dir: std::path::PathBuf,
) {
    let Ok(http) = fg_dns::OutboundHttp::new() else {
        tracing::warn!(list = %feed.key, "ip list refresh disabled: outbound client unavailable");
        return;
    };
    let http = Arc::new(http);
    let handle = tokio::runtime::Handle::current();
    tokio::spawn(async move {
        loop {
            // Re-read the feed entry so URL/interval edits in the
            // settings apply without a restart; a removed or disabled
            // entry ends the loop.
            let live = live_feed(&feed.key, &config_dir).unwrap_or(feed.clone());
            if !live.enable {
                tracing::info!(list = %feed.key, "ip list disabled; refresh loop ends");
                return;
            }
            let outcome = tokio::task::spawn_blocking({
                let registry = registry.clone();
                let feed = live.clone();
                let config_dir = config_dir.clone();
                let handle = handle.clone();
                let http = Arc::clone(&http);
                move || {
                    fg_net::ip_list_feed::refresh_once(
                        &feed,
                        &config_dir,
                        &|url| {
                            handle
                                .block_on(http.send(hyper::Method::GET, url, &[], None))
                                .map(|reply| reply.body.to_vec())
                                .map_err(|fail| fail.detail())
                        },
                        &|key, set| registry.store(key, set),
                    )
                }
            })
            .await
            .unwrap_or_else(|_| fg_net::ip_list_feed::RefreshOutcome::Failed {
                reason: "refresh task failed".to_owned(),
            });
            match &outcome {
                fg_net::ip_list_feed::RefreshOutcome::Updated { entries, .. } => {
                    tracing::info!(list = %live.key, entries, "ip list refreshed");
                }
                fg_net::ip_list_feed::RefreshOutcome::Unparseable { reason } => {
                    tracing::warn!(list = %live.key, %reason, "ip list content unparseable; an empty list is served");
                }
                fg_net::ip_list_feed::RefreshOutcome::Failed { reason } => {
                    tracing::warn!(list = %live.key, %reason, "ip list download failed; the cached list stays");
                }
            }
            tokio::time::sleep(fg_net::ip_list_feed::next_wake(&outcome, &live)).await;
        }
    });
}

/// The feed entry as the settings file currently holds it (the refresh
/// loop re-reads it every pass); None when the file is unreadable —
/// the startup snapshot keeps the loop going.
fn live_feed(key: &str, config_dir: &std::path::Path) -> Option<fg_net::ip_list_feed::Feed> {
    let bytes = std::fs::read(config_dir.join("webservice.json")).ok()?;
    let config: crate::web::model::FileConfig = serde_json::from_slice(&bytes).ok()?;
    config
        .settings
        .ip_lists
        .into_iter()
        .find(|list| list.key == key)
        .map(|list| fg_net::ip_list_feed::Feed {
            key: list.key,
            enable: list.enable,
            url: list.url,
            refresh: std::time::Duration::from_secs(u64::from(list.refresh_hours) * 3600),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpStream,
    };

    #[tokio::test]
    async fn multiple_web_listeners_share_a_single_connection_budget() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first = TcpListener::bind("127.0.0.1:0").await?;
        let second = TcpListener::bind("127.0.0.1:0").await?;
        let addresses = [first.local_addr()?, second.local_addr()?];
        let listeners = addresses.map(|address| {
            serde_json::json!({
                "key":address.port().to_string(), "enable":true,
                "listenIp":address.ip().to_string(), "port":address.port(),
                "sites":[{"domains":["web.test"], "siteType":"text", "textBody":"ready"}]
            })
        });
        std::fs::write(
            directory.path().join("webservice.json"),
            serde_json::to_vec(&serde_json::json!({
                "settings":{"enable":true}, "listeners":listeners,
            }))?,
        )?;
        let config = crate::dir_config::check(directory.path()).await?;
        let settings = config.settings.clone();
        let state = Arc::new(ArcSwap::from_pointee(Generation::new(
            config,
            &GuardOptions::default(),
        )));
        let (_publish, generations) = watch::channel(state.load_full());
        let (drain, shutdown) = watch::channel(false);
        let budget = Arc::new(Semaphore::new(1));
        let mut workers = JoinSet::new();
        for (slot, listener) in [first, second].into_iter().enumerate() {
            let web = Web {
                slot,
                lease: state.load().web[slot].lease,
                listener,
                extra: None,
                firewall: None,
                settings: settings.clone(),
                state: state.clone(),
                generations: generations.clone(),
                events: EventBus::default(),
                shared_connections: Some(budget.clone()),
            };
            let shutdown = shutdown.clone();
            workers.spawn(web.run(shutdown));
        }
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: web.test\r\n\r\n";
        const DEADLINE: Duration = Duration::from_secs(5);
        let mut one = TcpStream::connect(addresses[0]).await?;
        one.write_all(REQUEST).await?;
        let mut prefix = [0; 12];
        timeout(DEADLINE, one.read_exact(&mut prefix)).await??;
        assert_eq!(&prefix, b"HTTP/1.1 200");

        let mut two = TcpStream::connect(addresses[1]).await?;
        two.write_all(REQUEST).await?;
        assert!(
            timeout(Duration::from_millis(100), two.read(&mut [0]))
                .await
                .is_err()
        );
        drop(one);
        timeout(DEADLINE, two.read_exact(&mut prefix)).await??;
        assert_eq!(&prefix, b"HTTP/1.1 200");

        let mut waiting = TcpStream::connect(addresses[0]).await?;
        waiting.write_all(REQUEST).await?;
        assert!(
            timeout(Duration::from_millis(100), waiting.read(&mut [0]))
                .await
                .is_err()
        );
        drain.send_replace(true);
        timeout(DEADLINE, async {
            while let Some(result) = workers.join_next().await {
                result??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert_eq!(budget.available_permits(), 1);
        Ok(())
    }
}

#[cfg(test)]
mod cache_admin_tests {
    use super::*;
    use crate::web::cache::key::CacheKey;
    use crate::web::cache::store::{CacheConfig, Entry, ResponseCache};
    use std::time::{Duration, SystemTime};

    #[test]
    fn cache_admin_scopes_stats_and_purge_by_listener_and_site() {
        let admin = CacheAdmin::default();
        let config = CacheConfig {
            enabled: true,
            ttl: Duration::from_secs(60),
            max_mb: 1,
            rules: Vec::new(),
        };
        let cache = Arc::new(ResponseCache::new(&config));
        admin.register("edge", "app", Arc::clone(&cache));

        // HIT-seeded entry: store one via the store's own API.
        let key = CacheKey::new("app.test", "/x", "", None, Vec::new());
        cache.store(
            key,
            Entry {
                status: hyper::StatusCode::OK,
                headers: Default::default(),
                body: hyper::body::Bytes::from_static(b"body"),
                stored_at: SystemTime::now(),
                ttl: Duration::from_secs(60),
                vary_origin: false,
            },
            SystemTime::now(),
        );
        let stats = admin.stats("edge", "app").expect("stats");
        assert_eq!(stats.entries, 1);
        // 其他站点/监听器不可见。
        assert!(admin.stats("edge", "other").is_none());
        assert!(admin.stats("other", "app").is_none());
        // 按站点清空。
        let removed = admin.purge("edge", "app", None).expect("purge");
        assert_eq!(removed, 1);
        assert_eq!(admin.stats("edge", "app").expect("stats").entries, 0);
        // 未知站点 purge 返回 None。
        assert!(admin.purge("edge", "ghost", None).is_none());
        // clear_listener 清除整组注册。
        admin.register("edge2", "app", Arc::clone(&cache));
        admin.clear_listener("edge");
        assert!(admin.stats("edge", "app").is_none());
        assert!(admin.stats("edge2", "app").is_some());
    }
}
