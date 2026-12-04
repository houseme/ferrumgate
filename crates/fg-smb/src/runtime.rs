//! SMB runtime (Decision D5 Path 2): `ArcSwap<Settings>`, `fg-proc` `smbd`
//! supervision (`smbd -F --no-process-group -s <smb.conf>`), selective
//! password-change handling vs full restart, mDNS responder lifecycle,
//! `OpenPorts` registration, `Throttle` / `FailureReporter` auth hooks,
//! and graceful `CancellationToken` drain (WP-65).

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use anyhow::{Context, Result, anyhow};
use arc_swap::ArcSwap;
use fg_files::{FailureReporter, FileUsersStore, SharedUser, Throttle};
use fg_net::openports::{OpenPort, OpenPorts, Proto};
use fg_proc::{LogHandle, Owner, PinnedExecutable, Proc, Spec as ProcSpec, Supervisor};
use serde::Serialize;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

use crate::{
    mdns::{MdnsConfig, MdnsResponder},
    model::{PreAuthTracker, Settings, limits},
    shares::{ShareSpec, build_shares},
    smbconf::{render_bundle, write_bundle},
    validate::{EffectiveAccount, SharedUserIssue, advisory_notes, resolve_accounts},
};

/// Callback invoked to synchronize one user's plaintext password into Samba's
/// passdb (`(username, plaintext_password, smb_conf_path)`).
pub type PasswordSyncFn = Arc<dyn Fn(&str, &str, &Path) -> Result<()> + Send + Sync>;

/// Callback invoked to disconnect an active SMB user's sessions after a
/// password change without restarting `smbd` (`(username, smb_conf_path)`).
pub type DisconnectUserFn = Arc<dyn Fn(&str, &Path) -> Result<()> + Send + Sync>;

/// Public runtime status returned by `GET /api/smb/status`.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Exact UTC start time for the PID in this status snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    pub restarts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    pub port: u16,
    pub require_encryption: bool,
    pub mdns_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mdns_error: Option<String>,
    pub active_users: usize,
    pub active_shares: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_shared_users: Vec<SharedUserIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub program_pin_configured: bool,
    pub running_program_verified: bool,
}

/// Rejection or failure of an observed Samba restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartError {
    /// A runtime operation is already in progress, or shutdown has begun.
    Unavailable,
    /// The verified running daemon does not match the observation.
    Stale,
    /// The supervisor could not finish the restart.
    Failed,
}

/// Outcome returned by [`SmbRuntime::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Service is disabled; stopped if previously running.
    Stopped,
    /// Structural config & credentials unchanged; `smbd` kept running.
    Unchanged,
    /// Only passwords changed: synced & disconnected those users without restarting `smbd`.
    UpdatedPasswords(Vec<String>),
    /// Re-rendered `smb.conf` and started/restarted supervised `smbd`.
    Restarted,
}

/// Outcome returned by [`SmbRuntime::on_shared_users_changed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharedUsersAction {
    /// SMB disabled, `sharedUsers` is false, or no SMB-relevant shared user changed.
    Noop,
    /// Only passwords of active SMB shared users changed: updated & disconnected without restart.
    UpdatedPasswords(Vec<String>),
    /// Structural shared-user change (added/removed/root/mounts/readOnly/compatibility): restarted `smbd`.
    Restarted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StructuralFingerprint {
    listen_ip: Option<IpAddr>,
    port: u16,
    require_encryption: bool,
    smbd_path: Option<String>,
    shares: Vec<ShareSpec>,
    usernames: Vec<String>,
}

struct ActiveState {
    supervisor: Arc<Supervisor>,
    conf_path: PathBuf,
    fingerprint: StructuralFingerprint,
    passwords: HashMap<String, String>,
    mdns: Option<MdnsResponder>,
    mdns_enabled: bool,
    cancel: CancellationToken,
    _published_roots: Vec<Arc<Path>>,
}

struct MetaSnapshot {
    active_users: usize,
    active_shares: usize,
    skipped_shared_users: Vec<SharedUserIssue>,
    last_error: Option<String>,
}

pub(crate) struct StartupPin {
    pub(crate) path: String,
    pub(crate) sha256: String,
    pub(crate) executable: PinnedExecutable,
}

/// Manages the supervised `smbd` process, `smb.conf` generation, Bonjour mDNS
/// responder, `OpenPorts` registration, and shared auth throttling/reporting.
pub struct SmbRuntime {
    snapshot: Arc<ArcSwap<Settings>>,
    shared_users: Arc<FileUsersStore>,
    proc: Option<Arc<Proc>>,
    logs: LogHandle,
    data_dir: PathBuf,
    protected_dirs: Vec<PathBuf>,
    open_ports: Option<Arc<OpenPorts>>,
    password_sync: Option<PasswordSyncFn>,
    password_helper: Option<PathBuf>,
    disconnect_user: Option<DisconnectUserFn>,
    pre_auth: Arc<PreAuthTracker>,
    op_lock: AsyncMutex<()>,
    active: Mutex<Option<ActiveState>>,
    meta: Mutex<MetaSnapshot>,
    startup_pin: Option<StartupPin>,
    draining: CancellationToken,
}

impl SmbRuntime {
    /// Creates a new SMB runtime anchored at `data_dir` (inside `ConfigStore`).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        initial: Settings,
        shared_users: Arc<FileUsersStore>,
        proc: Arc<Proc>,
        data_dir: PathBuf,
        protected_dirs: Vec<PathBuf>,
        open_ports: Option<Arc<OpenPorts>>,
        password_sync: Option<PasswordSyncFn>,
        disconnect_user: Option<DisconnectUserFn>,
    ) -> Arc<Self> {
        Self::with_password_helper(
            initial,
            shared_users,
            Some(proc),
            data_dir,
            protected_dirs,
            open_ports,
            password_sync,
            disconnect_user,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_password_helper(
        initial: Settings,
        shared_users: Arc<FileUsersStore>,
        proc: Option<Arc<Proc>>,
        data_dir: PathBuf,
        protected_dirs: Vec<PathBuf>,
        open_ports: Option<Arc<OpenPorts>>,
        password_sync: Option<PasswordSyncFn>,
        disconnect_user: Option<DisconnectUserFn>,
        password_helper: Option<PathBuf>,
        startup_pin: Option<StartupPin>,
    ) -> Arc<Self> {
        Arc::new(Self {
            snapshot: Arc::new(ArcSwap::from_pointee(initial)),
            shared_users,
            proc,
            logs: LogHandle::tracing(),
            data_dir,
            protected_dirs,
            open_ports,
            password_sync,
            password_helper,
            disconnect_user,
            pre_auth: Arc::new(PreAuthTracker::new()),
            op_lock: AsyncMutex::new(()),
            active: Mutex::new(None),
            meta: Mutex::new(MetaSnapshot {
                active_users: 0,
                active_shares: 0,
                skipped_shared_users: Vec::new(),
                last_error: None,
            }),
            startup_pin,
            draining: CancellationToken::new(),
        })
    }

    /// Returns the latest immutable settings snapshot (lock-free).
    pub fn snapshot(&self) -> Arc<Settings> {
        self.snapshot.load_full()
    }

    /// Returns the module data directory (`<config>/smb`).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the protected directories list considered for `veto files`.
    pub fn protected_dirs(&self) -> &[PathBuf] {
        &self.protected_dirs
    }

    /// Returns the shared login failure throttle (`fg-files`).
    pub fn throttle(&self) -> &Arc<Throttle> {
        self.shared_users.throttle()
    }

    /// Returns the shared `fileauth.failed` event reporter (`fg-files`).
    pub fn reporter(&self) -> &Arc<FailureReporter> {
        self.shared_users.reporter()
    }

    /// Returns the pre-auth connection limiter (WP-65 §3.4).
    pub fn pre_auth(&self) -> &Arc<PreAuthTracker> {
        &self.pre_auth
    }

    /// Checks whether `peer_ip` is currently permitted to attempt SMB login
    /// under the shared 15-minute / 10-failure throttle.
    pub fn allows_auth(&self, peer_ip: IpAddr) -> bool {
        self.shared_users.throttle().allows_now(peer_ip)
    }

    /// Records a failed SMB login attempt for `peer_ip` and reports a
    /// `fileauth.failed` (`service = "smb"`) event (rate-limited by cooldown).
    ///
    /// Returns `true` if `peer_ip` is now throttled.
    pub fn record_auth_failure(&self, peer_ip: IpAddr, username: Option<&str>) -> bool {
        let throttled = self.shared_users.throttle().record_failure_now(peer_ip);
        let _ = self
            .shared_users
            .reporter()
            .report_now("smb", peer_ip, username);
        throttled
    }

    /// Resolves effective accounts and shares for the current settings and
    /// shared users store.
    pub fn resolve_shares(
        &self,
        settings: &Settings,
    ) -> (Vec<EffectiveAccount>, Vec<ShareSpec>, Vec<SharedUserIssue>) {
        let shared = self.shared_users.snapshot();
        let resolved = resolve_accounts(settings, &shared.users, true);
        let shares = build_shares(&resolved.accounts, &self.protected_dirs);
        (resolved.accounts, shares, resolved.warnings)
    }

    /// Applies updated settings to the runtime:
    /// - Disabled -> stops `smbd`, mDNS, and revokes `OpenPorts`.
    /// - Running with identical structural config & shares -> updates only
    ///   changed passwords and toggles mDNS without restarting `smbd`.
    /// - Otherwise -> regenerates `smb.conf`, syncs accounts, and starts/restarts
    ///   supervised `smbd` + mDNS + `OpenPorts`.
    pub async fn apply(&self, next: Settings) -> Result<ApplyOutcome> {
        let _op = self.op_lock.lock().await;
        self.pinned_daemon(&next)?;
        self.snapshot.store(Arc::new(next.clone()));
        self.apply_locked(next, false).await
    }

    /// Unconditionally restarts the managed `smbd` process and mDNS responder
    /// using the current settings snapshot.
    pub async fn restart(&self) -> Result<()> {
        let _op = self.op_lock.lock().await;
        let current = self.snapshot.load_full().as_ref().clone();
        if !current.enable {
            self.stop_locked().await;
            return Ok(());
        }
        self.apply_locked(current, true).await.map(|_| ())
    }

    /// Restarts the observed startup-pinned daemon using its current rendered configuration.
    ///
    /// # Errors
    /// Returns an error when the observation is stale, the runtime is busy or draining,
    /// or the supervisor fails to stop or spawn the daemon.
    pub async fn restart_observed(
        &self,
        pid: NonZeroU32,
        since: SystemTime,
    ) -> Result<(), RestartError> {
        let _op = self
            .op_lock
            .try_lock()
            .map_err(|_| RestartError::Unavailable)?;
        let supervisor = self
            .active
            .lock()
            .expect("smb active lock poisoned")
            .as_ref()
            .filter(|_| self.startup_pin.is_some())
            .map(|state| Arc::clone(&state.supervisor))
            .ok_or(RestartError::Stale)?;
        tokio::select! {
            biased;
            _ = self.draining.cancelled() => Err(RestartError::Unavailable),
            result = supervisor.restart_if_current(pid, since) => match result {
                Ok(true) => Ok(()),
                Ok(false) => Err(RestartError::Stale),
                Err(_) => Err(RestartError::Failed),
            },
        }
    }

    pub(crate) fn begin_drain(&self) {
        self.draining.cancel();
    }

    /// Gracefully stops mDNS (sending TTL=0 goodbye), stops supervised `smbd`,
    /// and clears `OpenPorts`.
    pub async fn stop(&self) {
        let _op = self.op_lock.lock().await;
        self.stop_locked().await;
    }

    /// Reacts to a `fileusers.json` change per WP-65 §3.3:
    /// - If SMB is disabled or `sharedUsers` is false -> `Noop`.
    /// - If only passwords of active (non-shadowed, SMB-compatible) shared
    ///   users changed -> updates only those passwords & disconnects only
    ///   those users WITHOUT restarting `smbd`.
    /// - If active SMB-compatible shared users were added/removed or changed
    ///   directories/mounts/readOnly/compatibility -> regenerates `smb.conf`
    ///   and restarts `smbd`.
    pub async fn on_shared_users_changed(
        &self,
        previous: &[SharedUser],
        updated: &[SharedUser],
    ) -> Result<SharedUsersAction> {
        let _op = self.op_lock.lock().await;
        let settings = self.snapshot.load_full().as_ref().clone();
        if !settings.enable || !settings.shared_users {
            return Ok(SharedUsersAction::Noop);
        }

        let prev_resolved = resolve_accounts(&settings, previous, true);
        let next_resolved = resolve_accounts(&settings, updated, true);

        let prev_shares = build_shares(&prev_resolved.accounts, &self.protected_dirs);
        let next_shares = build_shares(&next_resolved.accounts, &self.protected_dirs);

        let prev_fp = build_fingerprint(&settings, &prev_resolved.accounts, prev_shares);
        let next_fp = build_fingerprint(&settings, &next_resolved.accounts, next_shares.clone());

        if prev_fp != next_fp {
            self.apply_locked_with_resolved(
                settings,
                next_resolved.accounts,
                next_shares,
                next_resolved.warnings,
                true,
            )
            .await?;
            return Ok(SharedUsersAction::Restarted);
        }

        // Structural layout is identical; detect password-only changes.
        let prev_pw: HashMap<String, &str> = prev_resolved
            .accounts
            .iter()
            .map(|a| (a.name.to_lowercase(), a.password.as_str()))
            .collect();

        let mut changed = Vec::new();
        for acc in &next_resolved.accounts {
            if let Some(old_pw) = prev_pw.get(&acc.name.to_lowercase())
                && *old_pw != acc.password
            {
                changed.push(acc.clone());
            }
        }

        if changed.is_empty() {
            let mut meta = self.meta.lock().expect("smb meta lock poisoned");
            meta.skipped_shared_users = next_resolved.warnings;
            return Ok(SharedUsersAction::Noop);
        }

        let conf_path = {
            let active = self.active.lock().expect("smb active lock poisoned");
            active.as_ref().map(|a| a.conf_path.clone())
        };

        if let Some(conf_path) = conf_path {
            let mut updated_names = Vec::with_capacity(changed.len());
            for acc in &changed {
                self.sync_user_password(&acc.name, &acc.password, &conf_path)
                    .await?;
                self.disconnect_single_user(&acc.name, &conf_path);
                updated_names.push(acc.name.clone());
            }
            if let Some(active) = self
                .active
                .lock()
                .expect("smb active lock poisoned")
                .as_mut()
            {
                for acc in &changed {
                    active
                        .passwords
                        .insert(acc.name.to_lowercase(), acc.password.clone());
                }
            }
            let mut meta = self.meta.lock().expect("smb meta lock poisoned");
            meta.skipped_shared_users = next_resolved.warnings;
            return Ok(SharedUsersAction::UpdatedPasswords(updated_names));
        }

        // Not currently active even though enabled: start fresh.
        self.apply_locked_with_resolved(
            settings,
            next_resolved.accounts,
            next_shares,
            next_resolved.warnings,
            true,
        )
        .await?;
        Ok(SharedUsersAction::Restarted)
    }

    /// Returns a live status snapshot (`running` reflects the supervised `smbd`
    /// loop state rather than only whether startup succeeded).
    pub fn status(&self) -> RuntimeStatus {
        let settings = self.snapshot.load();
        let meta = self.meta.lock().expect("smb meta lock poisoned");
        let active = self.active.lock().expect("smb active lock poisoned");

        let (running, pid, since, restarts, mdns_active, mdns_error, sup_failed) =
            if let Some(st) = active.as_ref() {
                let proc_state = st.supervisor.state();
                let (m_act, m_err) = match &st.mdns {
                    Some(m) => (m.is_active(), m.error().map(ToString::to_string)),
                    None => (false, None),
                };
                (
                    proc_state.running,
                    proc_state.pid,
                    proc_state.since.and_then(|since| {
                        time::OffsetDateTime::from(since)
                            .format(&time::format_description::well_known::Rfc3339)
                            .ok()
                    }),
                    proc_state.restarts,
                    m_act,
                    m_err,
                    proc_state.failed,
                )
            } else {
                (false, None, None, 0, false, None, None)
            };

        let listen = if running {
            let host = settings.listen_ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
            Some(SocketAddr::new(host, settings.port).to_string())
        } else {
            None
        };

        let mut warnings = advisory_notes(&settings);
        for issue in &meta.skipped_shared_users {
            warnings.push(format!(
                "skipped shared user {:?}: {}",
                issue.username,
                issue.reasons.join("; ")
            ));
        }

        let last_error = sup_failed.or_else(|| meta.last_error.clone());

        RuntimeStatus {
            running,
            pid,
            since,
            restarts,
            listen,
            port: settings.port,
            require_encryption: settings.require_encryption,
            mdns_active,
            mdns_error,
            active_users: meta.active_users,
            active_shares: meta.active_shares,
            warnings,
            skipped_shared_users: meta.skipped_shared_users.clone(),
            last_error,
            program_pin_configured: settings.smbd_sha256.is_some(),
            running_program_verified: self.startup_pin.is_some() && running && pid.is_some(),
        }
    }

    async fn apply_locked(&self, next: Settings, force_restart: bool) -> Result<ApplyOutcome> {
        if !next.enable {
            self.stop_locked().await;
            return Ok(ApplyOutcome::Stopped);
        }
        let (accounts, shares, skipped) = self.resolve_shares(&next);
        self.apply_locked_with_resolved(next, accounts, shares, skipped, force_restart)
            .await
    }

    async fn apply_locked_with_resolved(
        &self,
        next: Settings,
        accounts: Vec<EffectiveAccount>,
        shares: Vec<ShareSpec>,
        skipped: Vec<SharedUserIssue>,
        force_restart: bool,
    ) -> Result<ApplyOutcome> {
        if accounts.is_empty() {
            self.stop_locked().await;
            let err_msg = "SMB cannot start: no SMB-compatible local or shared users are available"
                .to_string();
            let mut meta = self.meta.lock().expect("smb meta lock poisoned");
            meta.skipped_shared_users = skipped;
            meta.last_error = Some(err_msg.clone());
            return Err(anyhow!(err_msg));
        }

        let next_fp = build_fingerprint(&next, &accounts, shares.clone());

        // Check if we can avoid restarting `smbd` (only passwords and/or mdns changed).
        if !force_restart {
            let can_keep = {
                let active = self.active.lock().expect("smb active lock poisoned");
                if let Some(st) = active.as_ref() {
                    st.supervisor.state().running && st.fingerprint == next_fp
                } else {
                    false
                }
            };

            if can_keep {
                let (conf_path, changed_accounts, old_mdns, cancel, mdns_toggled) = {
                    let mut active = self.active.lock().expect("smb active lock poisoned");
                    let st = active.as_mut().expect("active checked");
                    let mut changed = Vec::new();
                    for acc in &accounts {
                        let lower = acc.name.to_lowercase();
                        if st.passwords.get(&lower).map(String::as_str)
                            != Some(acc.password.as_str())
                        {
                            changed.push(acc.clone());
                        }
                    }
                    let mdns_toggled = st.mdns_enabled != next.mdns;
                    let old_mdns = if mdns_toggled { st.mdns.take() } else { None };
                    (
                        st.conf_path.clone(),
                        changed,
                        old_mdns,
                        st.cancel.clone(),
                        mdns_toggled,
                    )
                };

                if let Some(m) = old_mdns {
                    m.stop().await;
                }
                if mdns_toggled && next.mdns {
                    let new_mdns = start_mdns(&next, cancel);
                    if let Some(st) = self
                        .active
                        .lock()
                        .expect("smb active lock poisoned")
                        .as_mut()
                    {
                        st.mdns = Some(new_mdns);
                        st.mdns_enabled = true;
                    }
                } else if mdns_toggled
                    && let Some(st) = self
                        .active
                        .lock()
                        .expect("smb active lock poisoned")
                        .as_mut()
                {
                    st.mdns_enabled = false;
                }

                let mut changed_names = Vec::new();
                for acc in &changed_accounts {
                    self.sync_user_password(&acc.name, &acc.password, &conf_path)
                        .await?;
                    self.disconnect_single_user(&acc.name, &conf_path);
                    changed_names.push(acc.name.clone());
                }

                if let Some(st) = self
                    .active
                    .lock()
                    .expect("smb active lock poisoned")
                    .as_mut()
                {
                    for acc in &changed_accounts {
                        st.passwords
                            .insert(acc.name.to_lowercase(), acc.password.clone());
                    }
                }

                {
                    let mut meta = self.meta.lock().expect("smb meta lock poisoned");
                    meta.active_users = accounts.len();
                    meta.active_shares = shares.len();
                    meta.skipped_shared_users = skipped;
                    meta.last_error = None;
                }

                return if changed_names.is_empty() {
                    Ok(ApplyOutcome::Unchanged)
                } else {
                    Ok(ApplyOutcome::UpdatedPasswords(changed_names))
                };
            }
        }

        // Full start or restart path.
        self.stop_locked().await;

        let exe = match self.resolve_smbd_binary(&next) {
            Ok(p) => p,
            Err(err) => {
                let mut meta = self.meta.lock().expect("smb meta lock poisoned");
                meta.skipped_shared_users = skipped;
                meta.last_error = Some(err.to_string());
                return Err(err);
            }
        };

        let (conf_path, published_roots) = if self.password_helper.is_some() {
            let (settings, accounts, mut shares, data_dir) = (
                next.clone(),
                accounts.clone(),
                shares.clone(),
                self.data_dir.clone(),
            );
            tokio::task::spawn_blocking(move || {
                crate::managed::prepare_bundle(&settings, &accounts, &mut shares, &data_dir)
            })
            .await
            .context("prepare managed Samba configuration")??
        } else {
            let bundle = render_bundle(&next, &shares, &self.data_dir, limits::DEFAULT_WORKGROUP)
                .context("render smb.conf")?;
            (write_bundle(&self.data_dir, &bundle)?, Vec::new())
        };

        for acc in &accounts {
            if let Err(err) = self
                .sync_user_password(&acc.name, &acc.password, &conf_path)
                .await
            {
                let mut meta = self.meta.lock().expect("smb meta lock poisoned");
                meta.skipped_shared_users = skipped;
                meta.last_error = Some(err.to_string());
                return Err(err);
            }
        }

        let owner = Owner::new("smb", "smbd");
        let mut spec = ProcSpec::new(owner, exe);
        spec.args.push("-F".into());
        spec.args.push("--no-process-group".into());
        spec.args.push("-s".into());
        spec.args.push(conf_path.clone().into());
        if self.password_helper.is_none()
            && std::env::var("FERRUMGATE_SMB_DEBUG").ok().as_deref() == Some("1")
        {
            spec.args.push("--debuglevel=3".into());
        }
        spec.cwd = Some(self.data_dir.clone());

        let supervisor = Supervisor::new(spec, self.logs.clone());
        if let Err(err) = supervisor.start().await {
            let msg = format!("failed to start smbd: {err}");
            let mut meta = self.meta.lock().expect("smb meta lock poisoned");
            meta.skipped_shared_users = skipped;
            meta.last_error = Some(msg.clone());
            return Err(anyhow!(msg));
        }

        let cancel = CancellationToken::new();
        let mdns = if next.mdns {
            Some(start_mdns(&next, cancel.clone()))
        } else {
            None
        };

        if let Some(open_ports) = &self.open_ports {
            open_ports.set(
                "smb",
                &[OpenPort {
                    proto: Proto::Tcp,
                    port: next.port,
                }],
            );
        }

        let passwords: HashMap<String, String> = accounts
            .iter()
            .map(|a| (a.name.to_lowercase(), a.password.clone()))
            .collect();

        *self.active.lock().expect("smb active lock poisoned") = Some(ActiveState {
            supervisor,
            conf_path,
            fingerprint: next_fp,
            passwords,
            mdns,
            mdns_enabled: next.mdns,
            cancel,
            _published_roots: published_roots,
        });

        {
            let mut meta = self.meta.lock().expect("smb meta lock poisoned");
            meta.active_users = accounts.len();
            meta.active_shares = shares.len();
            meta.skipped_shared_users = skipped;
            meta.last_error = None;
        }

        Ok(ApplyOutcome::Restarted)
    }

    async fn stop_locked(&self) {
        let prev = self.active.lock().expect("smb active lock poisoned").take();
        if let Some(mut st) = prev {
            st.cancel.cancel();
            if let Some(mdns) = st.mdns.take() {
                mdns.stop().await;
            }
            let _ = st.supervisor.stop().await;
        }
        if let Some(open_ports) = &self.open_ports {
            open_ports.set("smb", &[]);
        }
        let mut meta = self.meta.lock().expect("smb meta lock poisoned");
        meta.active_users = 0;
        meta.active_shares = 0;
    }

    fn resolve_smbd_binary(&self, settings: &Settings) -> Result<PathBuf> {
        if let Some(path) = self.pinned_daemon(settings)? {
            return Ok(path.to_path_buf());
        }
        if let Some(explicit) = settings.smbd_path.as_deref() {
            let path = PathBuf::from(explicit);
            if !is_executable_file(&path) {
                return Err(anyhow!(
                    "configured smbdPath {:?} does not exist or is not executable",
                    explicit
                ));
            }
            return Ok(path.canonicalize().unwrap_or(path));
        }

        self.proc
            .as_ref()
            .and_then(|proc| proc.resolve(None, "smbd"))
            .map(|(_, path)| path)
            .ok_or_else(|| {
                anyhow!(
                    "smbd binary not found in config bin/ or PATH; install Samba or set smbdPath"
                )
            })
    }

    fn pinned_daemon(&self, settings: &Settings) -> Result<Option<&Path>> {
        match (&self.startup_pin, &settings.smbd_sha256) {
            (None, None) => Ok(None),
            (Some(pin), Some(sha256))
                if pin.sha256 == *sha256 && settings.smbd_path.as_ref() == Some(&pin.path) =>
            {
                Ok(Some(pin.executable.path()))
            }
            _ => Err(anyhow!(
                "changing SMB program pinning requires startup configuration"
            )),
        }
    }

    async fn sync_user_password(
        &self,
        username: &str,
        password: &str,
        conf_path: &Path,
    ) -> Result<()> {
        if let Some(helper) = &self.password_helper {
            return crate::managed::sync_password(helper, username, password, conf_path).await;
        }
        if let Some(hook) = &self.password_sync {
            return hook(username, password, conf_path);
        }
        default_smbpasswd_sync(username, password, conf_path)
    }

    pub(crate) fn mark_start_failed(&self) {
        self.meta.lock().expect("smb meta lock poisoned").last_error =
            Some("managed SMB startup failed".to_owned());
    }

    fn disconnect_single_user(&self, username: &str, conf_path: &Path) {
        if self.password_helper.is_some() {
            return;
        }
        if let Some(hook) = &self.disconnect_user {
            if let Err(err) = hook(username, conf_path) {
                tracing::warn!(%err, user = %username, "SMB user disconnect hook failed");
            }
            return;
        }
        // Best-effort Samba reload/disconnect signal when real smbcontrol is installed.
        let _ = std::process::Command::new("smbcontrol")
            .args(["-s", &conf_path.to_string_lossy(), "smbd", "reload-config"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

fn build_fingerprint(
    settings: &Settings,
    accounts: &[EffectiveAccount],
    mut shares: Vec<ShareSpec>,
) -> StructuralFingerprint {
    shares.sort_by(|a, b| {
        a.share_name
            .to_lowercase()
            .cmp(&b.share_name.to_lowercase())
            .then_with(|| a.owner.to_lowercase().cmp(&b.owner.to_lowercase()))
    });
    let mut usernames: Vec<String> = accounts.iter().map(|a| a.name.to_lowercase()).collect();
    usernames.sort();
    StructuralFingerprint {
        listen_ip: settings.listen_ip,
        port: settings.port,
        require_encryption: settings.require_encryption,
        smbd_path: settings.smbd_path.clone(),
        shares,
        usernames,
    }
}

fn start_mdns(settings: &Settings, cancel: CancellationToken) -> MdnsResponder {
    let (v4, v6) = match settings.listen_ip {
        Some(IpAddr::V4(ip)) => (vec![ip], Vec::new()),
        Some(IpAddr::V6(ip)) => (Vec::new(), vec![ip]),
        None => (vec![Ipv4Addr::LOCALHOST], Vec::<Ipv6Addr>::new()),
    };
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "ferrumgate".to_string());
    let cfg = MdnsConfig::new("FerrumGate", hostname, settings.port, v4, v6);
    MdnsResponder::start(cfg, cancel)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Best-effort Samba `smbpasswd -c <smb.conf> -s -a <username>` synchronization.
///
/// Feeds the password exclusively via stdin (never CLI arguments or logs).
/// If `smbpasswd` is not installed on the host, logs a warning and succeeds so
/// custom/mock `smbd` binaries can run cleanly.
fn default_smbpasswd_sync(username: &str, password: &str, conf_path: &Path) -> Result<()> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut child = match Command::new("smbpasswd")
        .arg("-c")
        .arg(conf_path)
        .arg("-s")
        .arg("-a")
        .arg(username)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(
                user = %username,
                "smbpasswd binary not found in PATH; skipping Samba passdb sync"
            );
            return Ok(());
        }
        Err(err) => return Err(anyhow!("spawn smbpasswd: {err}")),
    };

    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{password}")?;
        writeln!(stdin, "{password}")?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(
            user = %username,
            status = %output.status,
            stderr = %stderr.trim(),
            "smbpasswd failed while syncing user"
        );
    }
    Ok(())
}
