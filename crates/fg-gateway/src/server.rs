use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use fg_core::{
    events::EventBus,
    module::Module,
    registry::{Enabled, Registry},
};
use fg_net::banlist::BanTable;
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};

use crate::{
    acme::Managed,
    certs::{
        Certificates,
        provider::{CertificateSource, LoadedCert},
    },
    config::{self, Config, milliseconds},
    l4::L4,
    proxy::Proxy,
    source_policy::SourcePolicy,
    tls::ServerTls,
    web::Web,
};

pub const REGISTRY: Registry = Registry::new(&[L4::ID, Certificates::ID, Web::ID]);

pub(crate) struct Generation {
    pub proxy: Proxy,
    pub tls: Option<ServerTls>,
    pub forward_sources: Vec<SourcePolicy>,
    /// Live ssl.json certificate state (the renewal scheduler updates
    /// whichever generation is current).
    pub certs: Arc<crate::certs::SslState>,
}

impl Generation {
    fn new(config: Config, web_bans: Option<Arc<BanTable>>) -> Self {
        let mut proxy =
            Proxy::new(config.routes, &config.settings, config.tls.client).with_ban_table(web_bans);
        if let Some(authenticator) = config.authenticator {
            proxy = proxy.with_authenticator(authenticator);
        }
        Self {
            proxy,
            tls: config.tls.server,
            certs: config.certs,
            forward_sources: config
                .tcp_forward
                .into_iter()
                .map(|rule| rule.source)
                .chain(config.udp_forward.into_iter().map(|rule| rule.source))
                .collect(),
        }
    }
}

/// Run the configured data plane until a process shutdown signal arrives.
pub async fn serve(path: PathBuf) -> Result<()> {
    serve_gateway(path, &[], None, None, None, GuardOptions::default()).await
}

/// Optional Guard integration for managed directory-mode data-plane listeners.
#[derive(Default)]
pub struct GuardOptions {
    pub portforward_bans: Option<Arc<BanTable>>,
    pub web_bans: Option<Arc<BanTable>>,
    pub observe_web_auth_failures: bool,
}

pub struct ManagementReady {
    pub registry: Registry,
    pub enabled: Enabled,
    pub drain: watch::Receiver<bool>,
    pub web_observations: Option<WebObservations>,
    pub directory_certificates: Option<DirectoryCertificates>,
    pub portforward_bans_active: bool,
    pub web_bans_active: bool,
}

/// DNS certificate lookup in the current directory configuration generation.
pub struct DirectoryCertificates(Arc<ArcSwap<Generation>>);

impl DirectoryCertificates {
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
        match current.proxy.observations() {
            Some(hub) => crate::web::obs::routes::handle_passive_stats(
                hub,
                current.proxy.observation_routes(),
                uri,
            ),
            None => axum::response::IntoResponse::into_response(axum::http::StatusCode::NOT_FOUND),
        }
    }

    /// Renders Prometheus counters populated by the directory proxy.
    pub fn metrics(&self) -> axum::response::Response {
        let current = self.0.load();
        match current.proxy.observations() {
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
        let hub = current.proxy.observations().map(Arc::as_ref);
        sampler.sample(
            hub,
            Some(current.proxy.observation_routes()),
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
    match path {
        Some(path) => {
            serve_gateway(
                path,
                disabled,
                Some(ready),
                Some(events),
                Some(shutdown),
                guard,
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
            portforward_bans_active: false,
            web_bans_active: false,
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

async fn serve_gateway(
    path: PathBuf,
    disabled: &[String],
    ready: Option<oneshot::Sender<ManagementReady>>,
    events: Option<EventBus>,
    shutdown: Option<oneshot::Receiver<()>>,
    guard: GuardOptions,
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
        crate::dir_config::load(&path, managed.clone(), None, web_auth_events.as_ref()).await?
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
    let acme_config = config.acme.clone();
    let certificates = match &acme_config {
        Some(acme) if enabled.contains(Certificates::ID) => Some(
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
    let http = if enabled.contains(Web::ID) && settings.http_enabled {
        Some(
            TcpListener::bind(settings.listen)
                .await
                .context("bind business listener")?,
        )
    } else {
        None
    };
    let http_addr = http.as_ref().map(TcpListener::local_addr).transpose()?;
    let tcp_rules = config.tcp_forward.clone();
    let udp_rules = config.udp_forward.clone();
    #[cfg(unix)]
    let disabled_modules = config.disabled_modules.clone();

    let web_bans = guard
        .web_bans
        .filter(|_| directory_config && http_addr.is_some());
    let web_bans_active = web_bans.is_some();
    let state = Arc::new(ArcSwap::from_pointee(Generation::new(
        config,
        web_bans.clone(),
    )));
    let (publications, generations) = watch::channel(state.load_full());
    let portforward_bans = guard.portforward_bans.filter(|_| directory_config);
    let portforward_bans_active = portforward_bans.is_some()
        && enabled.contains(L4::ID)
        && (!tcp_rules.is_empty() || !udp_rules.is_empty());
    let l4 = if enabled.contains(L4::ID) {
        Some(
            L4::prepare(
                &tcp_rules,
                &udp_rules,
                settings.metrics_listen,
                state.clone(),
                portforward_bans,
            )
            .await
            .context("prepare portforward")?,
        )
    } else {
        None
    };
    let ready_addr = if let Some(addr) = http_addr {
        Some(addr)
    } else if let Some(l4) = &l4 {
        l4.first_addr()?
    } else {
        None
    };
    let metrics_addr = l4.as_ref().map(L4::metrics_addr).transpose()?.flatten();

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
        start(certificates, drain_rx.clone(), &mut modules);
    }
    if let Some(listener) = http {
        let web = Web {
            listener,
            settings: settings.clone(),
            state: state.clone(),
            generations,
            events: events.unwrap_or_default(),
        };
        start(web, drain_rx.clone(), &mut modules);
    }
    if let Some(l4) = l4 {
        start(l4, drain_rx, &mut modules);
    }
    if let Some(ready) = ready {
        let directory_certificates = (directory_config && enabled.contains(Certificates::ID))
            .then(|| DirectoryCertificates(state.clone()));
        let _ = ready.send(ManagementReady {
            registry: REGISTRY,
            enabled,
            drain: management_drain,
            web_observations: (http_addr.is_some() && state.load().proxy.observations().is_some())
                .then(|| WebObservations(state.clone())),
            directory_certificates,
            portforward_bans_active,
            web_bans_active,
        });
    }

    let reload = async {
        #[cfg(unix)]
        while hangup.recv().await.is_some() {
            let candidate = async {
                let previous = state.load_full();
                let previous_routes = previous.proxy.routes();
                let next = if path.is_dir() {
                    crate::dir_config::load(
                        &path,
                        managed.clone(),
                        Some(previous_routes),
                        web_auth_events.as_ref(),
                    )
                    .await?
                } else {
                    config::load(&path, managed.clone()).await?
                };
                anyhow::ensure!(
                    next.routes.observations.is_some() == previous_routes.observations.is_some(),
                    "enabling or disabling Web statistics requires restart"
                );
                anyhow::ensure!(
                    next.settings == settings
                        && next.disabled_modules == disabled_modules
                        && next.tcp_forward.len() == tcp_rules.len()
                        && next
                            .tcp_forward
                            .iter()
                            .zip(&tcp_rules)
                            .all(|(next, current)| next.same_startup(current))
                        && next.udp_forward.len() == udp_rules.len()
                        && next
                            .udp_forward
                            .iter()
                            .zip(&udp_rules)
                            .all(|(next, current)| next.same_startup(current))
                        && next.acme == acme_config,
                    "server, forwarding, ACME, and module settings require restart"
                );
                let next = Arc::new(Generation::new(next, web_bans.clone()));
                state.store(next.clone());
                publications.send_replace(next);
                Ok::<_, anyhow::Error>(())
            };
            match candidate.await {
                Ok(()) => tracing::info!("configuration reloaded"),
                Err(error) => tracing::warn!(%error, "configuration reload rejected"),
            }
        }

        // Hold the sender for the module lifetime on platforms without SIGHUP.
        let _publications = &publications;
        std::future::pending::<()>().await;
    };

    let shutdown_result: std::io::Result<()> = {
        tokio::pin!(reload);
        loop {
            tokio::select! {
                biased;
                result = &mut shutdown => break result,
                _ = &mut reload => unreachable!(),
                Some(result) = modules.join_next(), if !modules.is_empty() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "module task failed");
                    }
                }
            }
        }
    };

    drain.send_replace(true);
    tracing::info!("gateway draining connections");
    if timeout(milliseconds(settings.shutdown_timeout_ms), async {
        while modules.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!("drain deadline expired");
        modules.shutdown().await;
    }
    shutdown_result.context("wait for gateway shutdown")
}

fn start<M: Module>(module: M, drain: watch::Receiver<bool>, tasks: &mut JoinSet<()>) {
    tasks.spawn(async move {
        if let Err(error) = module.run(drain).await {
            tracing::warn!(module = M::ID, %error, "module failed");
        }
    });
}
