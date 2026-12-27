use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use axum::Router;
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Request, State},
    http::{HeaderName, Method, StatusCode},
    middleware::{self, Next},
    response::Response,
};
use clap::Args;
use fg_admin::{
    ApiRouter, AuditLog, Category, Localizer, ManagedThirdLogin, SecurityExposure, SettingsState,
    access::{AccessConfig, DenyMode, GuardConfig, sanitize_deny_page},
};
use fg_auth::{AccountManager, LoginLimits, passkey::Url, token::TokenManager};
use fg_config::{
    ConfigStore,
    confirm::{GuardedConfig, GuardedRuntimeDeadline},
};
use fg_core::{
    events::EventBus,
    registry::Enabled,
    settings::{
        DEFAULT_LOCK_MINUTES, DEFAULT_LOGIN_GLOBAL_LIMIT, DEFAULT_MAX_LOGIN_FAILURES, Settings,
        management_bind_address,
    },
};
use fg_gateway::ManagementReady;
use fg_i18n::lang::{BUILT, SOURCE};
use fg_net::{ProxyTrust, client_addr};
use tokio::{
    net::TcpListener,
    sync::{Notify, oneshot, watch},
};

use crate::logging::RuntimeLogs;

use modules::{MANAGEMENT_REGISTRY, ManagementModules};

#[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
mod backup;
mod cert_admin;
#[cfg(feature = "mod-cloudflared")]
mod cloudflared;
#[cfg(feature = "mod-ddns")]
mod ddns;
#[cfg(feature = "mod-easytier")]
mod easytier;
#[cfg(feature = "mod-frp")]
mod frp;
#[cfg(feature = "mod-ftp")]
mod ftp;
#[cfg(feature = "mod-guard")]
mod guard;
#[cfg(feature = "mod-knock")]
mod knock;
mod listener_preflight;
mod lucky_import;
mod management_tls;
mod modules;
#[cfg(feature = "mod-netbird")]
mod netbird;
#[cfg(feature = "mod-nettools")]
mod nettools;
mod nginx_import;
#[cfg(feature = "mod-notify")]
mod notify;
mod portforward_admin;
#[cfg(feature = "mod-protoroute")]
mod protoroute;
#[cfg(feature = "mod-smb")]
mod smb;
#[cfg(feature = "mod-stun")]
mod stun;
#[cfg(feature = "mod-tailscale")]
mod tailscale;
mod update;
#[cfg(feature = "mod-waf")]
mod waf;
mod web_admin;
#[cfg(feature = "mod-webdav")]
mod webdav;
#[cfg(feature = "mod-webterminal")]
mod webterminal;
#[cfg(feature = "mod-wol")]
mod wol;

/// How `bootstrap::serve` finished: a normal drain or a restart request.
pub enum Outcome {
    Exit,
    Restart,
}

/// Shared signal behind `POST /api/system/restart`; the response is written
/// before the trigger fires so the client observes it.
#[derive(Clone, Default)]
struct RestartTrigger(Arc<Notify>);

impl RestartTrigger {
    fn notify(&self) {
        self.0.notify_one();
    }

    fn notify_after_response(&self) {
        let restart = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            restart.notify();
        });
    }

    async fn notified(&self) {
        self.0.notified().await;
    }
}

/// Names that never get history snapshots: credential and runtime state.
const HISTORY_SKIP: [&str; 3] = ["account", "tokens", "login-ips"];

#[derive(Args, Default)]
pub struct AdminOptions {
    /// Enable the management service on a loopback address.
    #[arg(long, requires = "admin_dir")]
    admin_listen: Option<SocketAddr>,
    /// Serve an operator-provided management UI build directory (Unix only).
    #[arg(long, requires = "admin_dir")]
    pub(crate) admin_ui_dir: Option<PathBuf>,
    /// Enable management using this private directory and its configured listener.
    #[arg(long)]
    admin_dir: Option<PathBuf>,
    /// External management origin, used for Passkey and HTTPS cookies.
    #[arg(long, requires = "admin_dir")]
    admin_origin: Option<Url>,
    /// External path prefix removed by the trusted reverse proxy.
    #[arg(long, default_value = "", requires = "admin_dir")]
    admin_prefix: String,
    /// Apply declarative `<name>.json` files from this directory at startup.
    #[arg(long = "apply", env = "FERRUMGATE_APPLY_DIR", requires = "admin_dir")]
    apply_dir: Option<PathBuf>,
    #[arg(skip)]
    pub(crate) expect_apply_plan: Option<String>,
    /// Run in read-only demo mode for visitors.
    #[arg(long)]
    demo: bool,
    /// Also serve the management router over this Unix socket for the fnOS
    /// unified gateway.
    #[arg(long, requires = "admin_dir")]
    gateway_socket: Option<PathBuf>,
    /// External path prefix the unified gateway strips before forwarding.
    #[arg(long, default_value = "", requires = "gateway_socket")]
    gateway_prefix: String,
}

impl AdminOptions {
    pub(crate) fn for_directory(
        directory: PathBuf,
        admin_listen: Option<SocketAddr>,
        admin_origin: Option<Url>,
        apply_dir: Option<PathBuf>,
        gateway_socket: Option<PathBuf>,
        gateway_prefix: String,
        demo: bool,
    ) -> Self {
        Self {
            admin_dir: Some(directory),
            admin_listen,
            admin_origin,
            apply_dir,
            gateway_socket,
            gateway_prefix,
            demo,
            ..Self::default()
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.admin_dir.is_some()
    }
}

pub async fn serve(
    config: PathBuf,
    mut options: AdminOptions,
    logs: &RuntimeLogs,
    control: Option<&fg_service::ServiceController>,
) -> Result<Outcome> {
    let demo = fg_admin::demo::from_environment_with(options.demo, |name| std::env::var(name).ok());
    let Some(directory) = options.admin_dir.take() else {
        ensure!(
            !demo,
            "demo mode requires a management configuration directory"
        );
        return fg_gateway::serve(config).await.map(|()| Outcome::Exit);
    };
    ensure!(
        options
            .admin_listen
            .is_none_or(|address| address.ip().is_loopback()),
        "management listener must bind to loopback"
    );
    #[cfg(not(unix))]
    ensure!(
        options.gateway_socket.is_none(),
        "--gateway-socket requires a Unix platform"
    );
    let events = EventBus::default();
    let _auth_log = events.subscribe(|event| {
        tracing::info!(target: "fg_core::auth", kind = event.kind.info().name, "administrator authentication event");
        std::future::ready(())
    })?;
    let origin = options.admin_origin.clone();
    let setup_events = events.clone();
    let apply_dir = options.apply_dir.take();
    let expect_apply_plan = options.expect_apply_plan.take();
    let guarded_http_listener =
        cfg!(unix) && !demo && options.admin_listen.is_none() && apply_dir.is_none();
    let data_config = config.clone();
    let (accounts, tokens, settings, store, shared_config_dir, modules, update_cache, guarded_deadline) = tokio::task::spawn_blocking(move || {
        let store = ConfigStore::open(&directory)?;
        let shared_config_dir = data_config.canonicalize().is_ok_and(|path| path == store.dir());
        let tightened = store.tighten_startup().context("secure configuration permissions")?;
        if tightened != 0 {
            tracing::info!(target: "fgate::bootstrap", tightened, "private configuration permissions tightened");
        }
        // Snapshot every configuration change except credential and
        // runtime state, so offline rollback requests have versions to use.
        store.enable_history(30, &HISTORY_SKIP);
        // Roll back an unconfirmed save before any configuration is read:
        // this is WP-04's recover step, so modules never start on doomed
        // configuration.
        let guarded_deadline = match fg_config::confirm::recover(store.dir(), SystemTime::now()) {
            Ok(recovery) => {
                ensure!(
                    !recovery.guarded_runtime_deadline.as_ref().is_some_and(|deadline|
                        deadline.config != GuardedConfig::Settings
                        && !(guarded_http_listener && shared_config_dir)
                    ),
                    "a staged data-plane listener needs the shared directory and its configured management listener"
                );
                if !recovery.rolled_back.is_empty() {
                    tracing::warn!(
                        target: "fgate::bootstrap",
                        reason = recovery.reason.map(|reason| reason.as_str()).unwrap_or(""),
                        configs = ?recovery.rolled_back,
                        errors = ?recovery.errors,
                        "unconfirmed save rolled back on startup"
                    );
                } else if let Some(pending) = &recovery.resume {
                    tracing::info!(
                        target: "fgate::bootstrap",
                        deadline = ?pending.deadline,
                        "pending confirmation resumed on startup"
                    );
                }
                if cfg!(unix) && !demo {
                    recovery.guarded_runtime_deadline
                } else {
                    None
                }
            }
            // A partial rollback retries on the next boot; refuse a half-
            // restored directory rather than serve mixed configuration.
            Err(error) => {
                let _ = error;
                anyhow::bail!("pending-confirm rollback is incomplete; startup refuses to continue until it succeeds");
            }
        };
        // Declarative files state the operator's intent: apply them before
        // any configuration, account or settings is read.
        if let Some(apply_dir) = &apply_dir {
            let report = match expect_apply_plan.as_deref() {
                Some(expected) => fg_config::apply::apply_config_dir_with_plan(&store, apply_dir, expected),
                None => fg_config::apply::apply_config_dir(&store, apply_dir),
            }.context("apply declarative configuration")?;
            tracing::info!(
                target: "fgate::bootstrap",
                applied = report.applied,
                skipped = report.skipped,
                names = ?report.names,
                "declarative configuration applied"
            );
        }
        fg_admin::mark_fresh_install(&store).context("initialize first-run onboarding")?;
        let initial = std::env::var("FERRUMGATE_INITIAL_PASSWORD");
        let initial = match &initial {
            Ok(password) => Some(password.as_str()),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => anyhow::bail!("initial password must be UTF-8"),
        };
        let (manager, generated) = AccountManager::open(store.clone(), initial)?;
        if let Some(password) = generated {
            eprintln!("Initial administrator password: {password}");
        }
        let manager = manager.with_login_events(setup_events.clone());
        manager.apply_pending_reset()?;
        let tokens = TokenManager::open(store.clone(), [], Instant::now())?;
        if tokens.migrate_legacy_settings("ferrumgate", time::OffsetDateTime::now_utc())? {
            tracing::info!(target: "fg_core::auth", "legacy API token migrated");
        }
        let settings =
            SettingsState::open_with_origin(store.clone(), MANAGEMENT_REGISTRY, origin)?
                .with_guarded_http_listener(guarded_http_listener);
        let modules = ManagementModules::prepare(&store, &settings, &setup_events, demo)?;
        let update_cache = fg_admin::update::load_cache(store.dir());
        Ok::<_, anyhow::Error>((
            Arc::new(manager),
            Arc::new(tokens),
            Arc::new(settings),
            store,
            shared_config_dir,
            modules,
            update_cache,
            guarded_deadline,
        ))
    })
    .await??;
    let guarded_data_plane = guarded_http_listener && shared_config_dir;
    let listener_deadline = guarded_deadline
        .as_ref()
        .filter(|deadline| deadline.config != GuardedConfig::Settings)
        .cloned();
    let started = settings.snapshot();
    accounts.configure_login_limits(login_limits(&started))?;
    logs.set_level(&started.log_level)?;
    logs.configure(logs.options(&started, settings.directory()))
        .await
        .context("configure runtime logging")?;
    let assets = if let Some(directory) = options.admin_ui_dir.take() {
        let data_config = config.clone();
        let prefix = options.admin_prefix.clone();
        let gateway_prefix = options
            .gateway_socket
            .as_ref()
            .map(|_| options.gateway_prefix.clone());
        Some(
            tokio::task::spawn_blocking(move || {
                fg_admin::AdminAssets::from_directory(
                    &directory,
                    &data_config,
                    &prefix,
                    gateway_prefix.as_deref(),
                )
            })
            .await?
            .context("load management UI assets")?,
        )
    } else {
        None
    };
    let address = match options.admin_listen {
        Some(address) => address,
        None => management_bind_address(&started.listen)
            .context("invalid management listener address")?,
    };
    ensure!(
        address.ip().is_loopback(),
        "management listener must bind to loopback"
    );
    let listener = match TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            if guarded_http_listener && let Some(deadline) = guarded_deadline.clone() {
                let rollback_store = store.clone();
                let scheduled = retry_startup_rollback(move || {
                    rollback_store.schedule_guarded_listener_rollback(&deadline, address)
                })
                .await
                .context("record guarded management listener rollback")?;
                if scheduled {
                    tracing::warn!(%error, "guarded management listener could not bind; restarting to restore settings");
                    return Ok(Outcome::Restart);
                }
            }
            return Err(error).context("bind management listener");
        }
    };
    if demo {
        fg_admin::demo::enable();
        tracing::info!(target: "fgate::bootstrap", "demo mode enabled: read-only visitor tour");
    }
    let restart = RestartTrigger::default();
    let process_start = (SystemTime::now(), Instant::now());
    let result: Result<Outcome> = async {
        let (ready, waiting) = oneshot::channel();
        let (request_shutdown, shutdown) = oneshot::channel();
        let gateway_events = events.clone();
        let mut gateway_guard = modules.gateway_guard_options();
        // WP-29 STUN 联动: panel `{STUN_规则名_PORT}` variables resolve
        // against the live STUN runtime.
        gateway_guard.panel_stun_lookup = modules.panel_stun_lookup();
        let guarded_listener = listener_deadline.as_ref().and_then(|deadline| match deadline.config {
            GuardedConfig::Webservice => Some(fg_gateway::GuardedListener::Web),
            GuardedConfig::Portforward => Some(fg_gateway::GuardedListener::Portforward),
            GuardedConfig::Settings | GuardedConfig::Protoroute => None,
        });
        let listener_rollback_store = store.clone();
        let protoroute_deadline = listener_deadline.as_ref()
            .filter(|deadline| deadline.config == GuardedConfig::Protoroute).cloned();
        // WP-25 adminPass: the site auth validates the gately_admin
        // cookie candidates against live management sessions — only
        // administrators without a pending password change pass.
        let accounts_for_bridge = accounts.clone();
        let admin_bridge: fg_gateway::AdminBridgeValidator = Arc::new(
            move |candidates: &[&str]| {
                candidates.iter().find_map(|token| {
                    let identity = accounts_for_bridge.identify(token)?;
                    (identity.role == fg_auth::Role::Admin && !identity.must_change_password)
                        .then(|| format!("gately:{}", identity.username))
                })
            },
        );
        let gateway = async move {
            fg_gateway::serve_managed_with_confirmation(
                (!demo).then_some(config),
                &started.disabled_modules,
                ready,
                gateway_events,
                shutdown,
                gateway_guard,
                guarded_listener,
                Some(admin_bridge),
            )
            .await
        };
        let restarted = restart.clone();
        let automatic = guarded_deadline.map(|deadline| (store.clone(), deadline));
        let request_exit = async move {
            let stop = async {
                if let Some(control) = control {
                    control.token().cancelled_owned().await;
                } else {
                    std::future::pending().await
                }
            };
            let outcome = tokio::select! {
                biased;
                () = stop => Outcome::Exit,
                () = restarted.notified() => Outcome::Restart,
                () = wait_for_guarded_rollback(automatic) => Outcome::Restart,
            };
            let _ = request_shutdown.send(());
            outcome
        };
        let management = async {
            let Ok(ready) = waiting.await else {
                return Ok(Outcome::Exit);
            };
            let mut modules = modules;
            if let Some(deadline) = protoroute_deadline
                && let Err(error) = modules.start_guarded_protoroute().await
            {
                let rollback_store = store.clone();
                if retry_startup_rollback(move || {
                    rollback_store.schedule_guarded_data_plane_rollback(&deadline)
                }).await.context("record guarded protocol routing rollback")? {
                    tracing::warn!(%error, "guarded protocol routing could not activate; restarting to restore configuration");
                    return Ok(Outcome::Restart);
                }
                return Err(error);
            }
            ManagementService {
                listener,
                assets,
                options,
                accounts,
                tokens: tokens.clone(),
                settings,
                store,
                shared_config_dir,
                guarded_data_plane,
                modules,
                update_cache,
                events,
                restart,
                process_start,
            }
            .run(ready, logs, control)
            .await
        };
        tokio::pin!(gateway, management, request_exit);
        let mut requested = None;
        let management_result = loop {
            tokio::select! {
                biased;
                outcome = &mut request_exit, if requested.is_none() => requested = Some(outcome),
                result = &mut gateway => {
                    if let Err(error) = result {
                        if error.is::<fg_gateway::GuardedListenerStartupError>()
                            && let Some(deadline) = listener_deadline
                            && retry_startup_rollback(move || {
                                listener_rollback_store.schedule_guarded_data_plane_rollback(&deadline)
                            }).await.context("record guarded data-plane listener rollback")?
                        {
                            tracing::warn!(%error, "guarded listener could not activate; restarting to restore configuration");
                            return Ok(Outcome::Restart);
                        }
                        return Err(error);
                    }
                    // Leave time for management cleanup after the connection
                    // drain window has elapsed.
                    break tokio::time::timeout(crate::listen::DRAIN_WINDOW + Duration::from_secs(1), management).await
                        .context("management drain deadline expired")
                        .and_then(std::convert::identity);
                }
                result = &mut management => {
                    if matches!(result, Ok(Outcome::Restart)) {
                        return result;
                    }
                    if requested.is_some() || result.is_ok() {
                        gateway.await?;
                    }
                    break result;
                }
            }
        };
        if matches!(requested, Some(Outcome::Restart)) {
            if let Err(error) = management_result {
                tracing::warn!(%error, "management drain did not complete before restart");
            }
            Ok(Outcome::Restart)
        } else {
            management_result
        }
    }
    .await;
    let outcome = result?;
    let flushed = tokio::task::spawn_blocking(move || tokens.flush_usage_on_shutdown())
        .await
        .context("join API token shutdown flush")
        .and_then(|saved| saved.context("flush API token usage on shutdown"));
    flushed?;
    Ok(outcome)
}

async fn retry_startup_rollback(
    operation: impl Fn() -> Result<bool> + Send + 'static,
) -> Result<bool> {
    tokio::task::spawn_blocking(move || {
        for _ in 0..3 {
            match operation() {
                Ok(scheduled) => return Ok(scheduled),
                Err(_) => std::thread::sleep(Duration::from_millis(250)),
            }
        }
        operation()
    })
    .await?
}

/// Completes only after recording a durable rollback for the startup generation.
async fn wait_for_guarded_rollback(armed: Option<(Arc<ConfigStore>, GuardedRuntimeDeadline)>) {
    const REQUEST_POLL: Duration = Duration::from_secs(2);
    const RETRY_DELAY: Duration = Duration::from_millis(250);
    const MAX_ATTEMPTS: u8 = 4;
    if let Some((store, mut deadline)) = armed {
        let mut failures = 0;
        loop {
            if !deadline.has_unsynced_rollback()
                && let Ok(remaining) = deadline.deadline.duration_since(SystemTime::now())
                && !remaining.is_zero()
            {
                tokio::time::sleep(remaining.min(REQUEST_POLL)).await;
            }
            let attempt_store = store.clone();
            let mut expected = deadline.clone();
            let result = tokio::task::spawn_blocking(move || {
                let result = if expected.has_unsynced_rollback() {
                    attempt_store
                        .latch_guarded_expiry(&mut expected, SystemTime::now)
                        .map(Some)
                } else {
                    match attempt_store.sync_guarded_restart_request(&expected) {
                        Ok(true) => Ok(Some(true)),
                        _ if SystemTime::now() < expected.deadline => Ok(None),
                        request => request.and_then(|_| {
                            attempt_store
                                .latch_guarded_expiry(&mut expected, SystemTime::now)
                                .map(Some)
                        }),
                    }
                };
                (expected, result)
            })
            .await;
            let result = match result {
                Ok((expected, result)) => {
                    deadline = expected;
                    result
                }
                Err(error) => Err(error.into()),
            };
            match result {
                Ok(Some(true)) => {
                    tracing::warn!("guarded rollback recorded; restarting to restore settings");
                    return;
                }
                Ok(None) => continue,
                Ok(Some(false))
                    if !deadline.has_unsynced_rollback()
                        && SystemTime::now() < deadline.deadline =>
                {
                    continue;
                }
                Ok(Some(false)) => break,
                Err(_) => {
                    failures += 1;
                    if failures >= MAX_ATTEMPTS {
                        tracing::error!("guarded rollback could not be recorded");
                        break;
                    }
                    tokio::time::sleep(RETRY_DELAY).await;
                }
            }
        }
    }
    std::future::pending::<()>().await;
}

struct ManagementService {
    listener: TcpListener,
    assets: Option<fg_admin::AdminAssets>,
    options: AdminOptions,
    accounts: Arc<AccountManager>,
    tokens: Arc<TokenManager>,
    settings: Arc<SettingsState>,
    store: Arc<ConfigStore>,
    shared_config_dir: bool,
    guarded_data_plane: bool,
    modules: ManagementModules,
    update_cache: fg_admin::update::UpdateCache,
    events: EventBus,
    restart: RestartTrigger,
    process_start: (SystemTime, Instant),
}

#[allow(clippy::too_many_arguments)] // the directory wiring passes its pieces through
fn mount_directory_routes(
    router: ApiRouter,
    store: &Arc<ConfigStore>,
    certificates: Option<fg_gateway::DirectoryCertificates>,
    preview_key: Option<[u8; 32]>,
    guarded_data_plane: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
    direct_admin: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
    portforward_readings: portforward_admin::RuntimeReadings,
    ip_lists: Option<std::sync::Arc<fg_net::ip_list::Registry>>,
    geoip: Option<std::sync::Arc<fg_net::geoip::GeoIpHolder>>,
    passkey_admin: Option<std::sync::Arc<fg_gateway::PasskeyAdmin>>,
    cache_admin: Option<std::sync::Arc<fg_gateway::CacheAdmin>>,
) -> ApiRouter {
    let router = nginx_import::mount(router, store.clone());
    let router = lucky_import::mount(router, store.clone());
    let router = web_admin::mount(
        router,
        store.clone(),
        preview_key,
        guarded_data_plane.clone(),
        cache_admin,
    );
    // WP-26 GeoIP: status/upload/download/delete plus the public
    // lookup; the holder is the gateway's live one so an import takes
    // effect immediately.
    let geoip_admin = std::sync::Arc::new(fg_gateway::web::access::geoip::GeoIpAdminState {
        config_dir: store.dir().to_path_buf(),
        holder: geoip,
    });
    let (geoip_status, geoip_remove, geoip_upload, geoip_download, geoip_lookup) = (
        geoip_admin.clone(),
        geoip_admin.clone(),
        geoip_admin.clone(),
        geoip_admin.clone(),
        geoip_admin,
    );
    let router = router
        .route(
            Method::GET,
            "/api/webservice/geoip",
            "Show the imported GeoIP database state",
            move || async move { fg_gateway::web::access::geoip::geoip_status(geoip_status).await },
        )
        .route(
            Method::DELETE,
            "/api/webservice/geoip",
            "Remove the imported GeoIP database",
            move || async move { fg_gateway::web::access::geoip::geoip_remove(geoip_remove).await },
        )
        .route(
            Method::POST,
            "/api/webservice/geoip/download",
            "Import a GeoIP database from a URL",
            move |body: Bytes| async move {
                fg_gateway::web::access::geoip::geoip_download(geoip_download, body).await
            },
        )
        .route(
            Method::GET,
            "/api/geoip/lookup",
            "Look an IP up in the local GeoIP database",
            move |request: axum::extract::Request| async move {
                let query = request.uri().query().map(str::to_owned);
                fg_gateway::web::access::geoip::geoip_lookup(geoip_lookup, query).await
            },
        );
    let router = router.upload_route(
        Method::POST,
        "/api/webservice/geoip/upload",
        "Import a GeoIP database (.mmdb, .gz, .tar.gz)",
        fg_gateway::web::access::geoip::MAX_UPLOAD_BYTES as u64,
        move |request: axum::extract::Request| async move {
            let bytes = http_body_util::BodyExt::collect(request.into_body()).await;
            match bytes {
                Ok(collected) => {
                    fg_gateway::web::access::geoip::geoip_upload(geoip_upload, collected.to_bytes())
                        .await
                }
                Err(_) => axum::response::IntoResponse::into_response((
                    StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({"error": "上传内容读取失败"})),
                )),
            }
        },
    );

    // WP-25: the administrator removes a shared user's passkey in the
    // gateway's live store (the authenticator persists the removal).
    let router = router.route(
        Method::DELETE,
        "/api/webservice/users/{id}/passkeys/{cred}",
        "Delete a shared user's passkey",
        move |path: axum::extract::Path<String>| {
            let passkey_admin = passkey_admin.clone();
            async move {
                let (user_id, credential_id) = match path.split_once('/') {
                    Some(parts) => parts,
                    None => {
                        return axum::response::IntoResponse::into_response((
                            StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({"error": "路径参数无效"})),
                        ));
                    }
                };
                let removed = passkey_admin
                    .as_ref()
                    .is_some_and(|admin| admin.remove(user_id, credential_id));
                if removed {
                    axum::response::IntoResponse::into_response((
                        StatusCode::OK,
                        axum::Json(serde_json::json!({"ok": true})),
                    ))
                } else {
                    axum::response::IntoResponse::into_response((
                        StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({"error": "用户或凭据不存在"})),
                    ))
                }
            }
        },
    );

    // WP-26 access management: the ip-list and share-link CRUD; the
    // registry is the gateway's live one so a manual refresh lands
    // immediately. The routes go through ApiRouter::route so the API's
    // authentication wraps them.
    let access_admin = std::sync::Arc::new(fg_gateway::web::access::admin::AccessAdminState {
        config_dir: store.dir().to_path_buf(),
        list_registry: ip_lists,
    });
    let (lists_all, lists_create, lists_replace, lists_remove, lists_refresh) = (
        access_admin.clone(),
        access_admin.clone(),
        access_admin.clone(),
        access_admin.clone(),
        access_admin.clone(),
    );
    let (lists_enable, lists_copy, lists_order, lists_batch_enable, lists_batch_delete) = (
        access_admin.clone(),
        access_admin.clone(),
        access_admin.clone(),
        access_admin.clone(),
        access_admin.clone(),
    );
    let (links_all, links_create, links_replace, links_remove) = (
        access_admin.clone(),
        access_admin.clone(),
        access_admin.clone(),
        access_admin,
    );
    let router = router
        .route(
            Method::GET,
            "/api/webservice/iplists",
            "List the subscription ip lists",
            move || async move { fg_gateway::web::access::admin::lists_all(lists_all).await },
        )
        .route(
            Method::POST,
            "/api/webservice/iplists",
            "Create a subscription ip list",
            move |body: Bytes| async move {
                fg_gateway::web::access::admin::lists_create(lists_create, body).await
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/iplists/{key}",
            "Replace a subscription ip list",
            move |path: axum::extract::Path<String>, body: Bytes| async move {
                fg_gateway::web::access::admin::lists_replace(lists_replace, path, body).await
            },
        )
        .route(
            Method::DELETE,
            "/api/webservice/iplists/{key}",
            "Remove a subscription ip list",
            move |path: axum::extract::Path<String>| async move {
                fg_gateway::web::access::admin::lists_remove(lists_remove, path).await
            },
        )
        .route(
            Method::POST,
            "/api/webservice/iplists/{key}/refresh",
            "Download one subscription ip list immediately",
            move |path: axum::extract::Path<String>| async move {
                fg_gateway::web::access::admin::lists_refresh(lists_refresh, path).await
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/iplists/{key}/enable",
            "Stage a subscription ip list activation",
            move |path: axum::extract::Path<String>, body: Bytes| async move {
                fg_gateway::web::access::admin::lists_enable(lists_enable, path, body).await
            },
        )
        .route(
            Method::POST,
            "/api/webservice/iplists/{key}/copy",
            "Copy a subscription ip list as a disabled entry",
            move |path: axum::extract::Path<String>| async move {
                fg_gateway::web::access::admin::lists_copy(lists_copy, path).await
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/iplists-order",
            "Order subscription ip list entries",
            move |body: Bytes| async move {
                fg_gateway::web::access::admin::lists_order(lists_order, body).await
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/iplists-enable",
            "Stage subscription ip list activation in bulk",
            move |body: Bytes| async move {
                fg_gateway::web::access::admin::lists_batch_enable(lists_batch_enable, body).await
            },
        )
        .route(
            Method::POST,
            "/api/webservice/iplists-delete",
            "Delete subscription ip lists in bulk",
            move |body: Bytes| async move {
                fg_gateway::web::access::admin::lists_batch_delete(lists_batch_delete, body).await
            },
        )
        .route(
            Method::GET,
            "/api/webservice/share-links",
            "List the site's share links",
            move || async move { fg_gateway::web::access::admin::links_all(links_all).await },
        )
        .route(
            Method::POST,
            "/api/webservice/share-links",
            "Create a share link",
            move |body: Bytes| async move {
                fg_gateway::web::access::admin::links_create(links_create, body).await
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/share-links/{key}",
            "Replace a share link",
            move |path: axum::extract::Path<String>, body: Bytes| async move {
                fg_gateway::web::access::admin::links_replace(links_replace, path, body).await
            },
        )
        .route(
            Method::DELETE,
            "/api/webservice/share-links/{key}",
            "Remove a share link",
            move |path: axum::extract::Path<String>| async move {
                fg_gateway::web::access::admin::links_remove(links_remove, path).await
            },
        );
    let router = portforward_admin::mount(
        router,
        store.clone(),
        preview_key,
        guarded_data_plane,
        portforward_readings,
    );
    cert_admin::mount(router, store.clone(), certificates, direct_admin)
}

fn mount_restart_route(router: ApiRouter, restart: RestartTrigger) -> ApiRouter {
    router.route(
        Method::POST,
        "/api/system/restart",
        "Restart the service",
        move || {
            let restart = restart.clone();
            async move {
                restart.notify_after_response();
                axum::Json(serde_json::json!({"ok": true}))
            }
        },
    )
}

pub(crate) const API_DOCS_MODULES: [&str; 24] = [
    "backup",
    "cloudflared",
    "cron",
    "ddns",
    "docker",
    "easytier",
    "filebrowser",
    "frp",
    "ftp",
    "guard",
    "knock",
    "netbird",
    "nettools",
    "notify",
    "perf",
    "protoroute",
    "smb",
    "storage",
    "stun",
    "tailscale",
    "waf",
    "webdav",
    "webterminal",
    "wol",
];

fn check_api_docs_module(enabled: &Enabled, id: &str) -> Result<()> {
    ensure!(
        enabled.contains(id),
        "API documentation module {id} is not built"
    );
    ensure!(
        cfg!(unix) || id != "docker",
        "Docker API documentation requires Unix socket support"
    );
    Ok(())
}

pub(crate) fn list_api_docs_modules() -> Result<()> {
    let enabled = MANAGEMENT_REGISTRY.resolve_enabled(&[], false);
    let modules = API_DOCS_MODULES.map(|id| {
        serde_json::json!({
            "id": id,
            "available": check_api_docs_module(&enabled, id).is_ok(),
        })
    });
    println!("{}", serde_json::to_string(&modules)?);
    Ok(())
}

pub(crate) fn export_api_docs(
    directory: &Path,
    modules: &[String],
    all_modules: bool,
    check: bool,
) -> Result<()> {
    let selected;
    let modules = if all_modules {
        let built = MANAGEMENT_REGISTRY.resolve_enabled(&[], false);
        selected = API_DOCS_MODULES
            .iter()
            .copied()
            .filter(|id| check_api_docs_module(&built, id).is_ok())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        selected.as_slice()
    } else {
        modules
    };
    let disabled = if modules.is_empty() {
        Vec::new()
    } else {
        fg_core::registry::CATALOG
            .iter()
            .filter(|module| !module.core && !modules.iter().any(|id| id == module.id))
            .map(|module| module.id.to_owned())
            .collect()
    };
    let enabled = MANAGEMENT_REGISTRY.resolve_enabled(&disabled, false);
    for id in modules {
        check_api_docs_module(&enabled, id)?;
    }
    // Handler state is built against a disposable store. Exporting the
    // catalogue never opens the operator's config or starts any listener.
    let fixture = tempfile::tempdir().context("create an API documentation fixture")?;
    let store = ConfigStore::open(fixture.path())?;
    let (accounts, _) = AccountManager::open(store.clone(), None)?;
    let accounts = Arc::new(accounts);
    let tokens = Arc::new(TokenManager::open(store.clone(), [], Instant::now())?);
    let settings = Arc::new(SettingsState::open(store.clone(), MANAGEMENT_REGISTRY)?);
    let logs = fg_logging::Logs::start(fg_logging::Options::default(), std::io::sink())?;
    let router = ApiRouter::default()
        .with_modules(MANAGEMENT_REGISTRY, enabled.clone())
        .with_token_authentication(tokens.clone())
        .with_audit(AuditLog::open(store.dir())?)
        .with_accounts(accounts.clone(), "", false)?
        .with_logs(logs.handle())
        .with_token_management(tokens)
        .with_security_status(
            accounts.clone(),
            SecurityExposure {
                exposed: false,
                secure: false,
                protected_entry: false,
                passkey_rp: None,
            },
        )
        .with_settings(settings.clone(), accounts.clone(), None);
    let router = mount_restart_route(router, RestartTrigger::default());
    let router = mount_directory_routes(
        router,
        &store,
        None,
        None,
        None,
        None,
        Default::default(),
        None,
        None,
        None,
        None,
    );
    let router = mount_api_docs_modules(router, &store, &settings, modules)?;
    let router = fg_admin::update::mount_cached_state(
        router,
        fg_admin::update::UpdateCache::default(),
        env!("CARGO_PKG_VERSION"),
    );
    let router = fg_admin::update::upgrade::mount_checksums_preflight(router);
    let catalogue = fg_admin::SystemRoutes {
        config_dir: store.dir().to_owned(),
        modules: Arc::new((MANAGEMENT_REGISTRY, enabled)),
        started_at: std::time::SystemTime::now(),
        settings: settings.snapshot(),
        public_ip: Arc::new(|_| Box::pin(async { Err("offline catalog".to_owned()) })),
        probe_head: Arc::new(|_, _| Box::pin(async { Err("offline catalog".to_owned()) })),
        clock: None,
        module_selfchecks: None,
        onboarding_store: store,
        hold: Arc::new(fg_core::apply_hold::ApplyHold::new()),
        admin_listen: (Ipv4Addr::LOCALHOST, 0).into(),
        external_admin_origin: false,
        hops: Arc::new(fg_core::access_path::HopRegistry::default()),
        signing_key: Arc::new(vec![0; 32]),
        accounts,
    }
    .register(router)
    .into_catalogue();
    if check {
        catalogue.check_export(directory)
    } else {
        catalogue.export(directory)
    }
}

fn mount_api_docs_modules(
    router: ApiRouter,
    store: &Arc<ConfigStore>,
    settings: &SettingsState,
    modules: &[String],
) -> Result<ApiRouter> {
    // Mount production routes without launching schedulers or contacting external hosts.
    let _ = (store, settings, modules);
    #[cfg(feature = "mod-waf")]
    let router = if modules.iter().any(|id| id == fg_waf::CONFIG_NAME) {
        store.save(fg_waf::CONFIG_NAME, &fg_waf::FileConfig::default())?;
        let inventory = waf::prepare(store, settings, false, EventBus::default())?
            .context("prepare WAF documentation fixture")?;
        waf::mount(router, &inventory)
    } else {
        router
    };
    #[cfg(feature = "mod-webterminal")]
    let router = if modules.iter().any(|id| id == fg_webterminal::CONFIG_NAME) {
        store.save(
            fg_webterminal::CONFIG_NAME,
            &fg_webterminal::model::FileConfig::default(),
        )?;
        let inventory = webterminal::prepare(store, settings, false)?
            .context("prepare Web Terminal documentation fixture")?;
        webterminal::mount(router, &inventory)
    } else {
        router
    };
    #[cfg(all(feature = "mod-backup", feature = "mod-storage"))]
    let router = if modules.iter().any(|id| id == fg_backup::CONFIG_NAME) {
        store.save(fg_backup::CONFIG_NAME, &fg_backup::FileConfig::default())?;
        let module = backup::prepare(store.clone(), settings, EventBus::default(), false)?
            .context("prepare backup documentation fixture")?;
        backup::mount(router, &module)
    } else {
        router
    };
    #[cfg(feature = "mod-notify")]
    let router = if modules.iter().any(|id| id == fg_notify::CONFIG_NAME) {
        store.save(fg_notify::CONFIG_NAME, &fg_notify::FileConfig::default())?;
        notify::prepare(store.clone(), EventBus::default(), settings)?
            .context("prepare notification documentation fixture")?
            .mount_admin(router)
    } else {
        router
    };
    #[cfg(feature = "mod-nettools")]
    let router = if modules.iter().any(|id| id == fg_nettools::CONFIG_NAME) {
        store.save(
            fg_nettools::CONFIG_NAME,
            &serde_json::json!({"settings": {
                "dnsServer": "127.0.0.1:9",
                "loopbackPing": true,
                "localInterfaces": true
            }}),
        )?;
        let module = nettools::prepare(store.clone(), settings, false)?
            .context("prepare NetTools documentation fixture")?;
        nettools::mount(router, &module)
    } else {
        router
    };
    #[cfg(feature = "mod-wol")]
    let router = if modules.iter().any(|id| id == fg_wol::model::CONFIG_NAME) {
        store.save(
            fg_wol::model::CONFIG_NAME,
            &serde_json::json!({"settings": {"enable": true}, "devices": []}),
        )?;
        let module = wol::prepare(store, settings, false)?
            .context("prepare Wake-on-LAN documentation fixture")?;
        wol::mount(router, &module)
    } else {
        router
    };
    #[cfg(feature = "mod-ddns")]
    let router = if modules.iter().any(|id| id == "ddns") {
        store.save("ddns", &serde_json::json!({"tasks": []}))?;
        fg_ddns::Module::configured(store.clone(), fg_ddns::Deps::default())?
            .context("prepare DDNS documentation fixture")?
            .mount_admin(router)
    } else {
        router
    };
    #[cfg(feature = "mod-docker")]
    let router = if modules.iter().any(|id| id == "docker") {
        store.save(
            "docker",
            &serde_json::json!({
                "host": "unix:///nonexistent-catalog-fixture.sock",
                "startAllowedContainerIds": ["0".repeat(64)],
                "stopAllowedContainerIds": ["0".repeat(64)],
                "restartAllowedContainerIds": ["0".repeat(64)]
            }),
        )?;
        fg_docker::Inventory::configured(store)?
            .context("prepare Docker documentation fixture")?
            .mount_admin(router)
    } else {
        router
    };
    #[cfg(feature = "mod-storage")]
    let router = if modules.iter().any(|id| id == "storage") {
        store.save("storage", &serde_json::json!({"mounts": []}))?;
        fg_storage::Module::configured(store.clone())?
            .context("prepare storage documentation fixture")?
            .mount_admin(router)
    } else {
        router
    };
    #[cfg(feature = "mod-frp")]
    let router = if modules.iter().any(|id| id == fg_frp::CONFIG_NAME) {
        store.save(fg_frp::CONFIG_NAME, &fg_frp::FileConfig::default())?;
        let inventory = fg_frp::FrpInventory::configured(store)?
            .context("prepare FRP documentation fixture")?;
        frp::mount(router, &inventory, None)
    } else {
        router
    };
    #[cfg(feature = "mod-cloudflared")]
    let router = if modules.iter().any(|id| id == fg_cloudflared::CONFIG_NAME) {
        store.save(
            fg_cloudflared::CONFIG_NAME,
            &fg_cloudflared::FileConfig::default(),
        )?;
        let inventory = fg_cloudflared::CloudflaredInventory::configured(store)?
            .context("prepare Cloudflare Tunnel documentation fixture")?;
        cloudflared::mount(router, &inventory, None, None)
    } else {
        router
    };
    #[cfg(feature = "mod-cron")]
    let router = if modules.iter().any(|id| id == fg_cron::CONFIG_NAME) {
        fg_cron::Module::new(store.clone(), fg_cron::Deps::default())?.mount_admin(router)
    } else {
        router
    };
    #[cfg(feature = "mod-perf")]
    let router = if modules.iter().any(|id| id == fg_perf::CONFIG_NAME) {
        fg_perf::Module::new(store.clone(), EventBus::default(), fg_perf::Deps::default())?
            .mount_admin(router)
    } else {
        router
    };
    #[cfg(feature = "mod-tailscale")]
    let router = if modules.iter().any(|id| id == fg_tailscale::MODULE_ID) {
        store.save(
            fg_tailscale::CONFIG_NAME,
            &fg_tailscale::FileConfig::default(),
        )?;
        let inventory = fg_tailscale::TailscaleInventory::configured(store)?
            .context("prepare Tailscale documentation fixture")?;
        tailscale::mount(router, &inventory, None, None)
    } else {
        router
    };
    #[cfg(feature = "mod-netbird")]
    let router = if modules.iter().any(|id| id == fg_netbird::MODULE_ID) {
        store.save(fg_netbird::CONFIG_NAME, &fg_netbird::FileConfig::default())?;
        let inventory = fg_netbird::NetBirdInventory::configured(store)?
            .context("prepare NetBird documentation fixture")?;
        netbird::mount(router, &inventory, None, None)
    } else {
        router
    };
    #[cfg(feature = "mod-easytier")]
    let router = if modules.iter().any(|id| id == fg_easytier::MODULE_ID) {
        store.save(
            fg_easytier::CONFIG_NAME,
            &fg_easytier::FileConfig::default(),
        )?;
        let inventory = fg_easytier::EasyTierInventory::configured(store)?
            .context("prepare EasyTier documentation fixture")?;
        easytier::mount(router, &inventory, None, None)
    } else {
        router
    };
    #[cfg(feature = "mod-filebrowser")]
    let router = if modules.iter().any(|id| id == fg_filebrowser::CONFIG_NAME) {
        store.save(
            fg_filebrowser::CONFIG_NAME,
            &fg_filebrowser::FileConfig::default(),
        )?;
        fg_filebrowser::Module::configured(store.clone())?
            .context("prepare File Browser documentation fixture")?
            .mount_admin(router)
    } else {
        router
    };
    #[cfg(feature = "mod-webdav")]
    let router = if modules.iter().any(|id| id == fg_webdav::CONFIG_NAME) {
        store.save(fg_webdav::CONFIG_NAME, &fg_webdav::Settings::default())?;
        let module = fg_webdav::Module::configured_for_gateway(store.clone(), EventBus::default())?
            .context("prepare WebDAV documentation fixture")?;
        let users = webdav::prepare_fileusers(store.clone(), Some(&module), false);
        webdav::mount(router, Some(&module), users.as_ref())
    } else {
        router
    };
    #[cfg(feature = "mod-ftp")]
    let router = if modules.iter().any(|id| id == fg_ftp::CONFIG_NAME) {
        store.save(fg_ftp::CONFIG_NAME, &fg_ftp::Settings::default())?;
        let module = fg_ftp::Module::configured(store.clone(), EventBus::default())?
            .context("prepare FTP documentation fixture")?;
        ftp::mount(router, &module)
    } else {
        router
    };
    #[cfg(feature = "mod-smb")]
    let router = if modules.iter().any(|id| id == fg_smb::CONFIG_NAME) {
        store.save(fg_smb::CONFIG_NAME, &fg_smb::Settings::default())?;
        let module = fg_smb::Module::configured(store.clone(), EventBus::default())?
            .context("prepare SMB documentation fixture")?;
        smb::mount(router, &module)
    } else {
        router
    };
    #[cfg(feature = "mod-protoroute")]
    let router = if modules
        .iter()
        .any(|id| id == fg_protoroute::routes::CONFIG_NAME)
    {
        store.save(
            fg_protoroute::routes::CONFIG_NAME,
            &fg_protoroute::model::FileConfig::default(),
        )?;
        let module = protoroute::prepare(
            store.clone(),
            settings,
            false,
            fg_protoroute::Deps::default(),
        )?
        .context("prepare protocol routing documentation fixture")?;
        protoroute::mount(router, &module, None, None)
    } else {
        router
    };
    #[cfg(feature = "mod-stun")]
    let router = if modules.iter().any(|id| id == fg_stun::CONFIG_NAME) {
        store.save(fg_stun::CONFIG_NAME, &fg_stun::FileConfig::default())?;
        let module = stun::prepare(store.clone(), settings, EventBus::default(), false)?
            .context("prepare STUN documentation fixture")?;
        stun::mount(router, &module)
    } else {
        router
    };
    #[cfg(feature = "mod-guard")]
    let router = if modules.iter().any(|id| id == fg_guard::model::FILE_NAME) {
        store.save(
            fg_guard::model::FILE_NAME,
            &fg_guard::model::FileConfig {
                settings: fg_guard::model::Settings {
                    enable: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        )?;
        let module = guard::prepare(store, settings, EventBus::default(), false)?
            .context("prepare guard documentation fixture")?;
        guard::mount(
            router,
            &module,
            false,
            false,
            false,
            &settings.snapshot().trusted_proxies,
        )
    } else {
        router
    };
    #[cfg(feature = "mod-knock")]
    let router = if modules.iter().any(|id| id == fg_knock::CONFIG_NAME) {
        store.save(fg_knock::CONFIG_NAME, &fg_knock::FileConfig::default())?;
        let inventory = knock::prepare(store, settings, false, EventBus::default(), None)?
            .context("prepare port authorization documentation fixture")?;
        knock::mount(router, &inventory)
    } else {
        router
    };
    Ok(router)
}

impl ManagementService {
    async fn run(
        self,
        ready: ManagementReady,
        logs: &RuntimeLogs,
        control: Option<&fg_service::ServiceController>,
    ) -> Result<Outcome> {
        let Self {
            listener,
            assets,
            options,
            accounts,
            tokens,
            settings,
            store,
            shared_config_dir,
            guarded_data_plane,
            modules,
            update_cache,
            events,
            restart,
            process_start,
        } = self;
        let started = settings.snapshot();
        let origin = options.admin_origin.as_ref();
        let https = if started.https_listen.is_empty() {
            None
        } else {
            let certificates = ready
                .directory_certificates
                .clone()
                .filter(|_| shared_config_dir);
            match management_tls::ManagementTls::bind(&started.https_listen, origin, certificates)
                .await
            {
                Ok(listener) => Some(listener),
                Err(error) => {
                    tracing::warn!(%error, "management HTTPS is unavailable");
                    None
                }
            }
        };
        #[cfg(any(feature = "mod-webdav", feature = "mod-ftp"))]
        if shared_config_dir && let Some(certificates) = ready.directory_certificates.clone() {
            modules.attach_directory_tls(certificates);
        }
        let updates = settings.subscribe();
        let directory = settings.directory().to_owned();
        let audit = AuditLog::open(&directory).context("open the audit log")?;
        {
            let events = events.clone();
            audit.set_hook(Box::new(move |entry| {
                let kind = match entry.category {
                    Category::Change => fg_core::events::Kind::AuditChange,
                    Category::Access => fg_core::events::Kind::AuditAccess,
                    Category::Login => return,
                };
                events.publish_with(|| {
                    let mut event = fg_core::events::Event::new(kind, "audit");
                    event.fields.push(("actor", entry.actor.clone()));
                    event
                        .fields
                        .push(("ip", entry.ip.to_canonical().to_string()));
                    if !entry.module.is_empty() {
                        event.fields.push(("module", entry.module.clone()));
                    }
                    event.fields.push(("method", entry.method.clone()));
                    event.fields.push(("path", entry.path.clone()));
                    event
                });
            }));
        }
        #[cfg(feature = "mod-perf")]
        if let Some(observations) = &ready.web_observations {
            modules.attach_perf_sites(observations.clone());
        }
        let enabled = modules.enabled(&ready.enabled);
        let module_status = Arc::new((MANAGEMENT_REGISTRY, enabled.clone()));
        let router = ApiRouter::default()
            .with_modules(MANAGEMENT_REGISTRY, enabled)
            .with_token_authentication(tokens.clone())
            .with_audit(audit.clone());
        let router = match assets {
            Some(assets) => router.with_assets(assets),
            None => router,
        };
        let router = if let Some(origin) = origin {
            router.with_passkey_accounts(accounts.clone(), &options.admin_prefix, origin)?
        } else {
            router.with_accounts(accounts.clone(), &options.admin_prefix, false)?
        };
        let exposure = SecurityExposure {
            exposed: origin.is_some_and(|url| url.domain() != Some("localhost")),
            secure: origin.is_some_and(|url| url.scheme() == "https"),
            protected_entry: false,
            passkey_rp: origin.and_then(Url::domain).map(str::to_owned),
        };
        let third_login = Arc::new(ManagedThirdLogin::new(
            settings.subscribe_third_login(),
            accounts.clone(),
            &options.admin_prefix,
            Some(audit.clone()),
        )?);
        let server_language =
            fg_i18n::lang::server_language(&started.language, &started.ui_language, |name| {
                std::env::var(name).ok()
            });
        let localizer = Localizer::new(SOURCE, server_language, BUILT, |language, text| {
            let translated = fg_i18n::tr(language, text);
            (translated != text).then_some(translated)
        })?;
        let restart_guarded = restart.clone();
        let on_guarded_restart = cfg!(unix).then(|| {
            Arc::new(move || restart_guarded.notify_after_response()) as Arc<dyn Fn() + Send + Sync>
        });
        let router = router
            .with_localizer(localizer)
            .with_logs(logs.handle())
            .with_security_status(accounts.clone(), exposure)
            .with_token_management(tokens.clone())
            .with_managed_third_login(third_login.clone())
            .with_settings(settings.clone(), accounts.clone(), on_guarded_restart);
        let router = mount_restart_route(router, restart.clone());
        // A process restart invalidates the path and listener previews issued by it.
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).context("generate path signing key")?;
        let signing_key = Arc::new(key.to_vec());
        let router = if shared_config_dir {
            mount_directory_routes(
                router,
                &store,
                ready.directory_certificates,
                Some(key),
                guarded_data_plane.then(|| (settings.clone(), accounts.clone())),
                Some((settings.clone(), accounts.clone())),
                portforward_admin::RuntimeReadings {
                    udp_budget: ready.portforward_udp_budget,
                    tcp_usage: ready.portforward_tcp_usage,
                    startup_listeners: ready.portforward_startup_listeners,
                },
                ready.web_ip_lists.clone(),
                ready.web_geoip.clone(),
                ready.passkey_admin.clone(),
                ready.cache_admin.clone(),
            )
        } else {
            router
        };
        let router = modules.mount(
            router,
            ready.portforward_bans_active,
            ready.web_bans_active,
            &started.trusted_proxies,
            key,
            guarded_data_plane.then(|| (settings.clone(), accounts.clone())),
        );
        let (router, update_scheduler) =
            update::mount(router, update_cache, &store, &settings, ready.drain.clone());
        let router = match ready.web_observations {
            Some(observations) => {
                let metrics = observations.clone();
                let topology = observations.clone();
                router
                    .route(
                        Method::GET,
                        "/api/webservice/stats",
                        "Read site traffic statistics",
                        move |uri: axum::http::Uri| async move { observations.stats(uri) },
                    )
                    .route(
                        Method::GET,
                        "/api/webservice/topology",
                        "Read anonymous Web listener and site topology",
                        move || async move { topology.topology() },
                    )
                    .modeled_route(
                        Method::GET,
                        "/api/webservice/metrics",
                        "Export site traffic metrics",
                        fg_admin::RouteModels::default().stream(
                            fg_admin::StreamPolicy::ReadOnlySafe,
                            &["text/plain; version=0.0.4; charset=utf-8"],
                        ),
                        move || async move { metrics.metrics() },
                    )
            }
            None => router,
        };
        let settings_snapshot = started.clone();
        let hold = Arc::new(fg_core::apply_hold::ApplyHold::new());
        let hops = Arc::new(fg_core::access_path::HopRegistry::default());
        let admin_listen = listener.local_addr()?;
        // fnOS unified-gateway prefix, normalized once and shared by the
        // fnOS login route and the gateway middlewares below.
        let gateway_prefix = match options.gateway_socket.as_ref() {
            Some(_) => Some(
                fg_admin::gateway::normalize_prefix(&options.gateway_prefix)
                    .context("gateway socket prefix is invalid")?,
            ),
            None => None,
        };
        // fnOS unified gateway: mount the trusted-gateway login while the
        // routes are still open. The route refuses requests without the
        // gateway marker, so the TCP port is unaffected. Cookies carry the
        // gateway prefix — the path the browser actually sees — and are
        // Secure only for an HTTPS external origin; `gateway_sso` reads the
        // live setting on every login, so toggling gatewaySSO needs no
        // restart.
        let router = match gateway_prefix.as_ref() {
            Some(prefix) => {
                let secure = options
                    .admin_origin
                    .as_ref()
                    .is_some_and(|url| url.scheme() == "https");
                let cookies = fg_admin::SessionCookies::new(prefix, secure)?;
                let settings = Arc::clone(&settings);
                let gateway_sso: Arc<dyn Fn() -> bool + Send + Sync> =
                    Arc::new(move || settings.snapshot().gateway_sso);
                fg_admin::mount_fnos_login(router, accounts.clone(), cookies, gateway_sso)
            }
            None => router,
        };
        let listener_batch_checks = fg_admin::ListenerBatchChecks {
            portforward: (shared_config_dir && module_status.1.contains("portforward")).then_some(
                portforward_admin::check_listener_candidate as fg_admin::PortforwardListenerCheck,
            ),
            webservice: (shared_config_dir && module_status.1.contains("webservice"))
                .then_some(web_admin::check_batch_listeners as fg_admin::ListenerBatchCheck),
            combined: (shared_config_dir
                && module_status.1.contains("webservice")
                && module_status.1.contains("portforward"))
            .then_some(listener_preflight::check_combined as fg_admin::CombinedListenerCheck),
        };
        let web_geoip = ready.web_geoip.clone();
        let admin = fg_admin::SystemRoutes {
            config_dir: directory.clone(),
            modules: module_status,
            started_at: process_start.0,
            settings: settings_snapshot,
            public_ip: crate::publicip::lookup(settings.subscribe())?,
            probe_head: crate::publicip::probe_head()?,
            clock: if fg_admin::demo::enabled() {
                None
            } else {
                crate::publicip::clock_lookup(settings.subscribe())?
            },
            module_selfchecks: modules.module_selfchecks().map(|module_checks| {
                // WP-17: the GeoIP database state rides the self-check
                // (loaded/missing from the shared holder, size included).
                let geoip = web_geoip.clone();
                Arc::new(move || {
                    let module_checks = module_checks.clone();
                    let geoip = geoip.clone();
                    let fut: std::pin::Pin<
                        Box<dyn std::future::Future<Output = Vec<fg_core::check::CheckResult>> + Send>,
                    > = Box::pin(async move {
                        let mut results = module_checks().await;
                        let mut result = fg_core::check::CheckResult::info("geoip.database");
                        let mut params = std::collections::BTreeMap::new();
                        match geoip.as_ref().and_then(|holder| holder.get()) {
                            Some(geo) => {
                                result.status = fg_core::check::Status::Ok;
                                params.insert("state", "loaded".to_owned());
                                params.insert("database", format!("{}", geo.database_bytes()));
                            }
                            None => {
                                result.status = fg_core::check::Status::Info;
                                params.insert("state", "not-loaded".to_owned());
                            }
                        }
                        result.params = params;
                        results.push(result);
                        results
                    });
                    fut
                }) as fg_admin::ModuleSelfchecks
            }),
            onboarding_store: store.clone(),
            hold,
            admin_listen,
            external_admin_origin: origin.is_some(),
            hops,
            signing_key,
            accounts: accounts.clone(),
        }
        .register_from_start_with_metrics(
            router,
            process_start.1,
            listener_batch_checks,
            modules.metric_samples(),
        )
        .finish();
        // WP-14 management-entry access control: resolve the posture once
        // from the startup settings snapshot and gate the whole router.
        let safe_path = (!started.safe_path.is_empty()).then(|| started.safe_path.clone());
        let deny_mode = match started.deny_mode.as_str() {
            "" => DenyMode::Default,
            "notfound" => DenyMode::NotFound,
            "blank" => DenyMode::Blank,
            "close" => DenyMode::Close,
            "drop" => DenyMode::Drop,
            "custom" => DenyMode::Custom,
            other => {
                tracing::warn!(
                    target: "fgate::bootstrap",
                    mode = %other,
                    "unknown deny mode in settings; falling back to the default deny presentation"
                );
                DenyMode::Default
            }
        };
        let deny_status = StatusCode::from_u16(started.deny_status.clamp(0, 65535) as u16)
            .unwrap_or(StatusCode::NOT_FOUND);
        // Sanitize again at startup, independently of the settings API: a
        // page edited out-of-band must never reach clients with active
        // content. On any removal the page is discarded entirely.
        let deny_page = sanitize_deny_page(&started.deny_page).unwrap_or_else(|removals| {
            tracing::warn!(
                target: "fgate::bootstrap",
                removals = ?removals,
                "custom deny page contained removable content; serving an empty deny page"
            );
            String::new()
        });
        let access_config = AccessConfig {
            safe_path,
            lan_only: started.lan_only,
            deny_mode,
            deny_status,
            deny_page,
        };
        // The marker-signing key derives from the account file, so session
        // key rotations also invalidate planted entry markers.
        let marker_key = Arc::new(accounts.entry_marker_key().to_vec());
        // Forwarded headers are believed only from trusted proxies; loopback
        // stays trusted inside fg_net itself.
        let mut unparseable_proxies = Vec::new();
        let trust = ProxyTrust {
            enabled: !started.disable_proxy_headers,
            local: Vec::new(),
            extra: started
                .trusted_proxies
                .iter()
                .filter_map(|cidr| match cidr.parse() {
                    Ok(range) => Some(range),
                    Err(_) => {
                        unparseable_proxies.push(cidr.clone());
                        None
                    }
                })
                .collect(),
        };
        if !unparseable_proxies.is_empty() {
            tracing::warn!(
                target: "fgate::bootstrap",
                entries = ?unparseable_proxies,
                "trustedProxies entries that are not CIDR ranges were ignored"
            );
        }
        tracing::info!(
            target: "fgate::bootstrap",
            entry_gate = access_config.safe_path.is_some(),
            lan_only = access_config.lan_only,
            deny_mode = ?access_config.deny_mode,
            proxy_headers = trust.enabled,
            force_https = started.force_https && !started.https_listen.is_empty(),
            https_ready = https.is_some(),
            "management access posture"
        );
        // Layering, outermost first on the request path: force-HTTPS (when
        // enabled), the access guard, client-address resolution, then the
        // boundary/demo layers applied in `finish()`. The guard sits outside
        // everything because it is the access gate; client-address
        // resolution runs one step inside it so the guard reads the
        // resolved address.
        let mut serving = admin
            .router
            .clone()
            .layer(middleware::from_fn_with_state(
                GuardConfig(access_config, marker_key),
                fg_admin::access::guard,
            ))
            .layer(middleware::from_fn_with_state(trust, client_addr_layer));
        let https_serving = https.as_ref().map(|tls| {
            serving.clone().layer(middleware::from_fn_with_state(
                tls.identity.clone(),
                management_tls::enforce_identity,
            ))
        });
        if started.force_https && !started.https_listen.is_empty() {
            serving = serving.layer(middleware::from_fn_with_state(
                https.as_ref().map(|tls| tls.identity.clone()),
                management_tls::force_https,
            ));
        }
        // fnOS unified-gateway socket (optional): the same router behind the
        // gateway middlewares instead of the access gate. Gateway access
        // skips the entry gate, LAN-only and force-HTTPS — the fnOS gateway
        // has already authenticated the browser session and the origin guard
        // takes their place. `restore` strips the path prefix, so it must
        // wrap the whole router (a plain layer would run after route
        // matching and never see the prefix); `origin_guard` runs one step
        // inside it and `rewrite_response` rewrites exits (Location,
        // Set-Cookie paths, the index page). Confirmed origins are loaded
        // from the configuration store and shared with the guard.
        #[cfg(unix)]
        let gateway_serving = match options.gateway_socket.as_ref() {
            Some(path) => {
                let normalized = gateway_prefix
                    .clone()
                    .context("gateway prefix missing with gateway socket set")?;
                let confirmed = Arc::new(std::sync::Mutex::new(
                    fg_admin::gateway::ConfirmedOrigins::load(&store),
                ));
                let guard_state = fg_admin::gateway::OriginGuardState {
                    confirmed,
                    store: store.clone(),
                    accounts: accounts.clone(),
                };
                let inner = admin
                    .router
                    .clone()
                    .layer(middleware::from_fn_with_state(
                        Arc::new(normalized.clone()),
                        fg_admin::gateway::rewrite_response,
                    ))
                    .layer(middleware::from_fn_with_state(
                        guard_state,
                        fg_admin::gateway::origin_guard,
                    ));
                let gateway =
                    Router::new()
                        .fallback_service(inner)
                        .layer(middleware::from_fn_with_state(
                            Arc::new(normalized.clone()),
                            fg_admin::gateway::restore,
                        ));
                let socket = fg_admin::gateway::listen_unix(path)
                    .await
                    .with_context(|| format!("listen gateway socket {}", path.display()))?;
                tracing::info!(
                    socket = %path.display(),
                    prefix = %normalized,
                    "gateway socket ready"
                );
                Some((socket, gateway.into_make_service()))
            }
            None => None,
        };
        if let Some(tls) = &https {
            tracing::info!(listen = %tls.listener.local_addr()?, "management HTTPS ready");
        }
        if let Some(control) = control {
            control.report_ready()?;
        }
        tracing::info!(listen = %listener.local_addr()?, "management ready");
        let drain = ready.drain;
        let run_modules = modules.run(drain.clone());
        // The gateway socket needs no accept-time filtering: it is a
        // root-group-only Unix socket behind an already-authenticated
        // gateway. It drains with the same signal as the TCP loop.
        #[cfg(unix)]
        let gateway_task = gateway_serving.map(|(socket, service)| {
            let mut gateway_drain = drain.clone();
            tokio::spawn(async move {
                if let Err(error) = axum::serve(socket, service)
                    .with_graceful_shutdown(async move {
                        let _ = gateway_drain.wait_for(|&draining| draining).await;
                    })
                    .await
                {
                    tracing::warn!(%error, "gateway socket server stopped");
                }
            })
        });
        let maintenance = poll_auth_maintenance(accounts.clone(), tokens, store, drain.clone());
        let runtime = apply_settings_updates(updates, started.clone(), &accounts, logs, &directory);
        // Accept-time access filtering happens in the custom loop below:
        // Close/Drop deny modes never let a hostile connection reach the
        // HTTP stack.
        let serve_options = crate::listen::ServeOptions {
            lan_only: started.lan_only,
            deny_mode,
        };
        let server = async {
            let plain = crate::listen::serve_tcp(listener, serving, serve_options, drain.clone());
            let tls = async {
                if let Some((tls, router)) = https.zip(https_serving) {
                    crate::listen::serve_tls(
                        tls.listener,
                        router,
                        serve_options,
                        drain,
                        tls.acceptor,
                    )
                    .await?;
                }
                Ok::<(), anyhow::Error>(())
            };
            tokio::try_join!(plain, tls).map(|((), ())| ())
        };
        let serve = async {
            tokio::pin!(server);
            tokio::select! {
                result = &mut server => result.context("serve management"),
                () = maintenance => server.await.context("drain management"),
                () = runtime => server.await.context("serve management after settings watcher closed"),
                () = third_login.run(), if !fg_admin::demo::enabled() => server.await.context("serve management after OAuth settings watcher closed"),
            }
        };
        let run_updates = async {
            update_scheduler.await;
            Ok(())
        };
        let served = tokio::try_join!(serve, run_modules, run_updates).map(|((), (), ())| ());
        #[cfg(unix)]
        if let Some(task) = gateway_task {
            task.abort();
        }
        audit.flush();
        served.map(|()| Outcome::Exit)
    }
}

fn login_limits(settings: &Settings) -> LoginLimits {
    LoginLimits {
        max_failures: if settings.max_login_failures == 0 {
            DEFAULT_MAX_LOGIN_FAILURES
        } else {
            settings.max_login_failures as u32
        },
        lock_duration: Duration::from_secs(
            if settings.lock_minutes == 0 {
                DEFAULT_LOCK_MINUTES
            } else {
                settings.lock_minutes as u64
            } * 60,
        ),
        unknown_failures: match settings.login_global_limit {
            limit if limit < 0 => None,
            0 => Some(DEFAULT_LOGIN_GLOBAL_LIMIT),
            limit => Some(limit as u32),
        },
    }
}

async fn apply_settings_updates(
    mut updates: watch::Receiver<Arc<Settings>>,
    mut previous: Arc<Settings>,
    accounts: &AccountManager,
    logs: &RuntimeLogs,
    directory: &Path,
) {
    let mut applied = logs.options(&previous, directory);
    let mut retry: Option<Duration> = None;
    loop {
        tokio::select! {
            biased;
            changed = updates.changed() => {
                if changed.is_err() {
                    return;
                }
                retry = None;
            }
            _ = tokio::time::sleep(retry.unwrap_or_default()), if retry.is_some() => {},
        }
        let current = updates.borrow_and_update().clone();
        let limits = login_limits(&current);
        if limits != login_limits(&previous) && accounts.configure_login_limits(limits).is_err() {
            tracing::error!(target: "fg_core::settings", "login limits could not be applied");
        }
        if current.log_level != previous.log_level && logs.set_level(&current.log_level).is_err() {
            tracing::error!(target: "fg_core::settings", "log level could not be applied");
        }
        let options = logs.options(&current, directory);
        if options == applied {
            retry = None;
        } else {
            match logs.configure(options.clone()).await {
                Ok(()) => {
                    applied = options;
                    retry = None;
                    tracing::info!(target: "fg_core::settings", "runtime logging options applied");
                }
                Err(_) => {
                    if retry.is_none() {
                        tracing::error!(target: "fg_core::settings", "runtime logging options could not be applied");
                    }
                    retry = Some(retry.map_or(Duration::from_secs(2), |delay| {
                        (delay * 2).min(Duration::from_secs(60))
                    }));
                }
            }
        }
        previous = current;
    }
}

async fn poll_auth_maintenance(
    accounts: Arc<AccountManager>,
    tokens: Arc<TokenManager>,
    store: Arc<ConfigStore>,
    mut drain: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = drain.wait_for(|&draining| draining) => return,
            _ = interval.tick() => {},
        }
        let accounts = accounts.clone();
        let tokens = tokens.clone();
        let rollback = store.clone();
        let work = tokio::task::spawn_blocking(move || {
            if accounts.apply_pending_reset().is_err() {
                tracing::error!(target: "fg_core::auth", "administrator reset could not be applied");
            }
            if tokens.flush_usage(Instant::now()).is_err() {
                tracing::error!(target: "fg_core::auth", "API token usage could not be persisted");
            }
            // Offline rollback requests are claimed in the configuration
            // directory and applied while the service keeps running.
            match fg_config::rollback::take_request(rollback.dir()) {
                Ok(Some(request)) => match fg_config::rollback::apply_offline(&rollback, request) {
                    Ok(summary) => {
                        tracing::info!(target: "fg_config::rollback", summary = %summary, "offline rollback applied");
                    }
                    Err(error) => {
                        tracing::error!(target: "fg_config::rollback", %error, "offline rollback failed");
                    }
                },
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(target: "fg_config::rollback", %error, "rollback request could not be read");
                }
            }
        })
        .await;
        if let Err(error) = work {
            tracing::error!(target: "fg_core::auth", %error, "authentication maintenance failed");
        }
    }
}

/// The `X-Forwarded-For` and `X-Real-IP` header names (not standard
/// constants in the `http` crate).
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// Resolves the real client address from trusted-proxy headers and
/// publishes it as the request's `ClientAddr` extension (keeping the raw
/// peer address too). Runs one step inside the access guard so the guard
/// decides on the resolved address, never on a raw forwarded claim.
async fn client_addr_layer(
    State(trust): State<ProxyTrust>,
    mut request: Request,
    next: Next,
) -> Response {
    // The make service puts `ConnectInfo<SocketAddr>` in the extensions;
    // `Option<ConnectInfo<_>>` is not an extractor in axum 0.8, so read the
    // extension instead of extracting it.
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0)
        .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let resolved = {
        let headers = request.headers();
        let forwarded_for = headers
            .get_all(X_FORWARDED_FOR)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        let forwarded_for = (!forwarded_for.is_empty()).then_some(forwarded_for);
        let real_ip = headers.get(X_REAL_IP).and_then(|value| value.to_str().ok());
        // `resolve` believes forwarded headers only when the peer itself is
        // a trusted proxy, walking the chain right to left.
        client_addr::resolve(peer, forwarded_for.as_deref(), real_ip, &trust)
    };
    request.extensions_mut().insert(peer);
    request.extensions_mut().insert(resolved);
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn service_control_stops_the_ready_managed_gateway() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().to_path_buf();
        let admin = |listen| {
            AdminOptions::for_directory(
                path.clone(),
                Some(listen),
                None,
                None,
                None,
                String::new(),
                false,
            )
        };
        let logs = RuntimeLogs::start(None, None, true)?;
        let control = fg_service::ServiceController::new();
        let occupied = TcpListener::bind("127.0.0.1:0").await?;
        let blocked = serve(
            path.clone(),
            admin(occupied.local_addr()?),
            &logs,
            Some(&control),
        )
        .await;
        assert!(
            blocked
                .err()
                .is_some_and(|error| error.to_string() == "bind management listener")
        );
        assert!(
            control.states().is_empty(),
            "bind failure must precede service readiness"
        );
        drop(occupied);

        let elapsed = Duration::from_secs(12);
        let outcome = {
            let run = serve(
                path.clone(),
                admin("127.0.0.1:0".parse()?),
                &logs,
                Some(&control),
            );
            tokio::pin!(run);
            let readiness = async {
                while control.states().is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                result = &mut run => {
                    result?;
                    anyhow::bail!("gateway exited before reporting service readiness");
                }
                ready = tokio::time::timeout(elapsed, readiness) => ready.context("wait for service readiness")?,
            }
            assert_eq!(control.states(), [fg_service::ServiceState::Running]);

            control.request_stop();
            tokio::time::timeout(elapsed, run)
                .await
                .context("drain service")??
        };
        logs.shutdown().await;
        assert!(matches!(outcome, Outcome::Exit));
        Ok(())
    }

    #[tokio::test]
    async fn auth_maintenance_flushes_due_token_usage() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture$Password-23"))?;
        let raw = "fixture-legacy-for-periodic-flush";
        let now = time::OffsetDateTime::now_utc();
        store.save("ferrumgate", &serde_json::json!({"apiToken": raw}))?;
        let tokens = TokenManager::open(store.clone(), [], Instant::now())?;
        assert!(tokens.migrate_legacy_settings("ferrumgate", now)?);
        drop(tokens);

        let tokens = Arc::new(TokenManager::open(
            store.clone(),
            [],
            Instant::now() - Duration::from_secs(60),
        )?);
        tokens.authenticate(raw, now, Some("127.0.0.1".parse()?))?;
        let (shutdown, drain) = watch::channel(false);
        let maintenance = tokio::spawn(poll_auth_maintenance(
            Arc::new(accounts),
            tokens,
            store.clone(),
            drain,
        ));
        let saved = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let data = store.load_raw("tokens")?.context("persisted tokens")?;
                let data: serde_json::Value = serde_json::from_slice(&data)?;
                if data["tokens"][0]["lastUsedIP"] == "127.0.0.1" {
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        shutdown.send_replace(true);
        maintenance.await?;
        saved??;
        Ok(())
    }
}
