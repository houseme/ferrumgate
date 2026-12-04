//! WP-65 SMB file sharing service module (`fg-smb`, Cargo feature `smb`).
//!
//! Implements Decision D5 Path 2 (Managed Samba `smbd`):
//! - Pure-Rust config, user, and share layout model (`model`, `validate`, `shares`)
//! - Injection-resistant, deterministic `smb.conf` renderer & atomic `0600` writer (`smbconf`)
//! - Pure-Rust DNS-SD / mDNS responder advertising `_smb._tcp.local.` (`mdns`)
//! - `fg-proc` process supervision, selective password-change handling, `OpenPorts`
//!   registration, shared `Throttle` / `FailureReporter`, and graceful drain (`runtime`)
//! - Axum management API routes (`/api/smb/*`, `routes`)

#![forbid(unsafe_code)]

mod managed;
pub mod mdns;
pub mod model;
pub mod routes;
pub mod runtime;
pub mod shares;
pub mod smbconf;
pub mod validate;

use std::{
    collections::HashSet,
    net::Ipv4Addr,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use fg_config::{ConfigStore, Loaded};
use fg_core::events::EventBus;
use fg_files::{FailureReporter, FileUsersStore, ServiceKind, ServiceUsage, Throttle};
use fg_net::openports::OpenPorts;
use fg_proc::Proc;
use tokio::sync::{RwLock, watch};

pub use mdns::{MdnsConfig, MdnsEncodeError, MdnsResponder, encode_announcement, encode_goodbye};
pub use model::{
    LocalUser, PreAuthPermit, PreAuthPolicy, PreAuthRejection, PreAuthTracker, Settings, limits,
};
pub use routes::{PersistFn, RoutesState, mount};
pub use runtime::{
    ApplyOutcome, DisconnectUserFn, PasswordSyncFn, RestartError, RuntimeStatus, SharedUsersAction,
    SmbRuntime,
};
pub use shares::{
    ConnectionAddresses, ShareSpec, ShareView, build_shares, compute_veto_files,
    connection_addresses, has_colliding_share_names, shares_for_account, shares_for_local_user,
};
pub use smbconf::{
    ConfError, RenderedBundle, render_bundle, render_smb_conf, write_atomic_0600, write_bundle,
};
pub use validate::{
    AccountSource, EffectiveAccount, Problem, ResolvedAccounts, SharedUserIssue, advisory_notes,
    check_shared_user_compatibility, mask_settings, merge_passwords, normalize_settings,
    resolve_accounts, valid_name, validate_settings,
};

/// Configuration file stem (`smb.json`).
pub const CONFIG_NAME: &str = "smb";

/// External capabilities injected by the assembler (conventions §3.4).
#[derive(Clone)]
pub struct Deps {
    /// Shared file-service users store (reused by WebDAV, FTP, SMB).
    pub shared_users: Arc<FileUsersStore>,
    /// Managed process supervisor & binary resolver (`fg-proc`).
    pub proc: Arc<Proc>,
    /// Open-port registry so intrusion protection recognizes the SMB TCP port.
    pub open_ports: Option<Arc<OpenPorts>>,
    /// Optional password-sync hook (defaults to `smbpasswd -c <smb.conf> -s -a <user>`).
    pub password_sync: Option<PasswordSyncFn>,
    /// Optional user-disconnect hook for password-only updates without restarting `smbd`.
    pub disconnect_user: Option<DisconnectUserFn>,
    /// Optional host/IP hint shown in `GET /api/smb/shares` connection addresses
    /// when `listenIp` is unset.
    pub host_hint: Option<String>,
}

impl Deps {
    /// Builds default dependencies around an existing `FileUsersStore` and `Proc`.
    pub fn new(shared_users: Arc<FileUsersStore>, proc: Arc<Proc>) -> Self {
        Self {
            shared_users,
            proc,
            open_ports: None,
            password_sync: None,
            disconnect_user: None,
            host_hint: None,
        }
    }
}

/// The SMB file sharing module: owns loaded settings, managed `smbd` runtime,
/// and management routes.
pub struct Module {
    runtime: Arc<SmbRuntime>,
    state: Arc<RoutesState>,
    managed: bool,
}

impl Module {
    /// Loads `smb.json`, registers SMB usage with `deps.shared_users`, and
    /// prepares the runtime and management route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let mut settings = match store.load::<Settings>(CONFIG_NAME)? {
            Loaded::Found(s) => s,
            Loaded::Missing => Settings::default(),
        };
        validate::normalize_settings(&mut settings);
        ensure!(
            settings.smbd_sha256.is_none(),
            "smbdSha256 requires startup-managed SMB"
        );
        let runtime = SmbRuntime::new(
            settings.clone(),
            deps.shared_users.clone(),
            deps.proc,
            store.data_dir(limits::DATA_DIR_NAME)?,
            vec![store.dir().to_path_buf()],
            deps.open_ports,
            deps.password_sync,
            deps.disconnect_user,
        );
        Ok(Self::from_settings(
            store,
            settings,
            deps.shared_users,
            runtime,
            deps.host_hint,
            false,
        ))
    }

    /// Prepares an explicitly configured loopback Samba daemon. The administrator
    /// provides trusted binaries and SMB-compatible local or shared credentials.
    pub fn configured(store: Arc<ConfigStore>, events: EventBus) -> Result<Option<Self>> {
        let Loaded::Found(mut settings) = store.load::<Settings>(CONFIG_NAME)? else {
            return Ok(None);
        };

        validate::normalize_settings(&mut settings);
        #[cfg(not(unix))]
        ensure!(!settings.enable, "managed SMB currently requires Unix");
        let listen_ip = settings.listen_ip.get_or_insert(Ipv4Addr::LOCALHOST.into());
        ensure!(
            listen_ip.is_loopback(),
            "managed SMB listener must bind to loopback"
        );
        ensure!(
            !settings.mdns,
            "managed SMB does not support mDNS advertisement"
        );

        let shared_users = FileUsersStore::load_with_options(
            store.clone(),
            Arc::new(Throttle::new()),
            Arc::new(FailureReporter::new(Some(events))),
            limits::DEFAULT_BCRYPT_COST,
            Arc::new(SystemTime::now),
        )
        .or_else(|error| {
            ensure!(
                !(settings.enable && settings.shared_users),
                "invalid shared users configuration for SMB"
            );
            Ok::<_, anyhow::Error>(error.store)
        })?;

        let problems = validate::validate_settings(&settings, &shared_users.snapshot().users, true);
        ensure!(
            problems.is_empty(),
            "invalid SMB configuration fields: {}",
            problems
                .iter()
                .map(|problem| problem.field.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );

        let (helper, startup_pin) = if settings.enable {
            let smbd = settings
                .smbd_path
                .as_deref()
                .context("managed SMB requires smbdPath")?;
            let executable = managed::trusted_executable(Path::new(smbd), store.dir())?;
            let helper_path = settings.smbpasswd_path.as_deref().map_or_else(
                || executable.with_file_name("smbpasswd"),
                std::path::PathBuf::from,
            );
            let helper = managed::trusted_executable(&helper_path, store.dir())
                .context("configure a trusted smbpasswdPath or install it beside smbd")?;
            let canonical = executable
                .to_str()
                .context("Samba program path must be UTF-8")?;
            let startup_pin = settings
                .smbd_sha256
                .as_ref()
                .map(|sha256| {
                    fg_proc::PinnedExecutable::prepare(Path::new(smbd), store.dir(), "smbd", sha256)
                        .map(|executable| runtime::StartupPin {
                            path: canonical.to_owned(),
                            sha256: sha256.clone(),
                            executable,
                        })
                })
                .transpose()
                .context("verify configured smbdSha256")?;
            settings.smbd_path = Some(canonical.to_owned());
            (Some(helper), startup_pin)
        } else {
            (None, None)
        };

        let runtime = SmbRuntime::with_password_helper(
            settings.clone(),
            shared_users.clone(),
            None,
            store.data_dir(limits::DATA_DIR_NAME)?,
            vec![store.dir().to_path_buf()],
            None,
            None,
            None,
            helper,
            startup_pin,
        );
        Ok(Some(Self::from_settings(
            store,
            settings,
            shared_users,
            runtime,
            None,
            true,
        )))
    }

    fn from_settings(
        store: Arc<ConfigStore>,
        settings: Settings,
        shared_users: Arc<FileUsersStore>,
        runtime: Arc<SmbRuntime>,
        host_hint: Option<String>,
        managed: bool,
    ) -> Self {
        let settings_lock = Arc::new(RwLock::new(settings));
        let usage_runtime = Arc::downgrade(&runtime);
        shared_users.register_service(Arc::new(move || {
            let Some(runtime) = usage_runtime.upgrade() else {
                return ServiceUsage {
                    kind: ServiceKind::Smb,
                    enabled: false,
                    shared_users: false,
                    local_user_count: 0,
                    local_usernames: HashSet::new(),
                };
            };
            let snap = runtime.snapshot();
            let local_usernames: HashSet<String> =
                snap.users.iter().map(|u| u.name.to_lowercase()).collect();
            ServiceUsage {
                kind: ServiceKind::Smb,
                enabled: snap.enable,
                shared_users: snap.shared_users,
                local_user_count: snap.users.len(),
                local_usernames,
            }
        }));

        let persist_store = Arc::clone(&store);
        let persist: PersistFn = Arc::new(move |cfg: &Settings| {
            persist_store
                .save(CONFIG_NAME, cfg)
                .map(|_| ())
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        });

        let state = Arc::new(RoutesState {
            store,
            settings: settings_lock,
            shared_users,
            runtime: Arc::clone(&runtime),
            persist,
            host_hint,
        });

        Self {
            runtime,
            state,
            managed,
        }
    }

    /// Mounts `/api/smb/*` routes onto the management router.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Returns the SMB runtime handle (status, `apply`, `on_shared_users_changed`, tests).
    pub fn runtime(&self) -> Arc<SmbRuntime> {
        Arc::clone(&self.runtime)
    }

    /// Returns the shared management route state (for tests).
    pub fn routes_state(&self) -> Arc<RoutesState> {
        Arc::clone(&self.state)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "smb";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let initial = self.state.settings.read().await.clone();
        if self.managed {
            if initial.enable {
                let completed = tokio::select! {
                    biased;
                    _ = drain.wait_for(|stopping| *stopping) => false,
                    result = tokio::time::timeout(Duration::from_secs(15), self.runtime.apply(initial)) => {
                        if !matches!(result, Ok(Ok(_))) {
                            self.runtime.mark_start_failed();
                            tracing::warn!("managed SMB startup failed");
                        }
                        true
                    }
                };
                if completed {
                    let _ = drain.wait_for(|stopping| *stopping).await;
                }
            } else {
                let _ = drain.wait_for(|stopping| *stopping).await;
            }
            self.runtime.begin_drain();
            // The stop future owns the supervisor after removing active state.
            // Dropping it on timeout triggers the supervisor's kill-on-drop guard.
            let _ = tokio::time::timeout(Duration::from_secs(2), self.runtime.stop()).await;
            return Ok(());
        }
        if initial.enable
            && let Err(err) = self.runtime.apply(initial).await
        {
            tracing::warn!(%err, "SMB failed to start on module launch");
        }
        tokio::select! {
            () = std::future::pending::<()>() => {}
            _ = drain.changed() => {
                self.runtime.stop().await;
            }
        }
        Ok(())
    }
}
