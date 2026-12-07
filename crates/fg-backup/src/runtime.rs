//! Backup runtime manager, storage dispatch, EventBus notifications, and scheduled background loop.

use std::{
    collections::{HashMap, VecDeque},
    fmt, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use fg_config::{ConfigStore, Loaded};
use fg_core::{
    events::{Event, EventBus, Kind},
    fsperm,
};
use fg_storage::{FsError, StorageManager};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, Semaphore, watch};
#[cfg(unix)]
use tokio::{sync::OwnedSemaphorePermit, time::Instant};
use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use crate::model::ArchiveVerificationReceipt;

use crate::{
    archive,
    crypto::{self, KdfParams},
    model::{
        ActiveBackupRun, BackupEntry, BackupRunResult, BackupStatus, BackupTarget, BackupTrigger,
        CONFIG_NAME, FileConfig, LocalSettingsUpdate, RestoreOptions, RestoreReport, Settings,
        SettingsSecrets, limits,
    },
    restore::{self, DiscardPendingFn, RestoreError},
    retention::{self, RetentionCandidate, RetentionPolicy},
    validate::{self, Problem},
};
#[cfg(unix)]
use crate::{
    candidate::{CandidateSlot, RestoreCandidate},
    model::{
        LocalAutomaticBackupPolicy, LocalAutomaticBackupPolicyPreview, LocalBackupPolicy,
        LocalBackupPolicyPreview,
    },
    run_history,
};

/// Injectable UTC clock for deterministic tests.
pub type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// External capabilities injected into [`BackupManager`] / [`crate::Module`] (conventions §3.4).
#[derive(Clone, Default)]
pub struct Deps {
    /// Optional `fg-storage` manager used when `settings.target == BackupTarget::Mount`.
    pub storage: Option<Arc<StorageManager>>,
    /// Optional `fg-core` event bus for emitting `backup.done` / `backup.failed`.
    pub events: Option<EventBus>,
    /// Optional callback invoked when a restore discards pending confirmation state (WP-04).
    pub discard_pending_confirm: Option<Arc<DiscardPendingFn>>,
    /// Optional clock override (defaults to `OffsetDateTime::now_utc`).
    pub clock: Option<ClockFn>,
    /// Optional scrypt parameter override (defaults to strong production parameters).
    pub kdf_params: Option<KdfParams>,
}

/// Errors returned by [`BackupManager`] operations.
#[derive(Clone, Debug)]
pub enum ManagerError {
    Validation(Vec<Problem>),
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    ArchiveSizeChanged,
    ArchiveRevisionChanged,
    Forbidden(String),
    StorageUnavailable(String),
    Io(String),
    Restore(RestoreError),
    UploadTimedOut,
}

impl fmt::Display for ManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(problems) => {
                let joined = problems
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                write!(f, "validation failed: {joined}")
            }
            Self::BadRequest(msg) => write!(f, "{msg}"),
            Self::NotFound(msg) => write!(f, "{msg}"),
            Self::Conflict(msg) => write!(f, "{msg}"),
            Self::ArchiveSizeChanged => f.write_str("backup archive size changed"),
            Self::ArchiveRevisionChanged => f.write_str("backup archive revision changed"),
            Self::Forbidden(msg) => write!(f, "{msg}"),
            Self::StorageUnavailable(msg) => write!(f, "{msg}"),
            Self::Io(msg) => write!(f, "{msg}"),
            Self::Restore(err) => write!(f, "{err}"),
            Self::UploadTimedOut => f.write_str("backup preflight upload timed out"),
        }
    }
}

impl std::error::Error for ManagerError {}

impl From<RestoreError> for ManagerError {
    fn from(value: RestoreError) -> Self {
        Self::Restore(value)
    }
}

#[cfg(unix)]
impl From<archive::ArchiveError> for ManagerError {
    fn from(value: archive::ArchiveError) -> Self {
        Self::Restore(value.into())
    }
}

/// Manages backup configuration (`ArcSwap<Settings>`), execution, retention, listing, and restore.
pub struct BackupManager {
    store: Arc<ConfigStore>,
    #[cfg(unix)]
    pub(crate) downloads: crate::download::LocalDownloads,
    #[cfg(unix)]
    export_slot: Arc<Semaphore>,
    #[cfg(unix)]
    upload_preflight_slot: Arc<Semaphore>,
    #[cfg(unix)]
    candidate: CandidateSlot,
    settings: Arc<ArcSwap<Settings>>,
    storage: Option<Arc<StorageManager>>,
    events: Option<EventBus>,
    discard_pending_confirm: Option<Arc<DiscardPendingFn>>,
    clock: ClockFn,
    kdf_params: KdfParams,
    config_lock: AsyncMutex<()>,
    local_config_workers: Arc<Semaphore>,
    run_lock: Arc<AsyncMutex<()>>,
    metadata_slots: Arc<Semaphore>,
    runs: Arc<StdMutex<BackupRuns>>,
    scheduler_deadline: StdMutex<SchedulerDeadline>,
    digest_cache: StdMutex<HashMap<String, String>>,
    cancel: CancellationToken,
}

enum SchedulerDeadline {
    Forecast,
    Unarmed,
    Armed { spec: String, at: OffsetDateTime },
}

struct SchedulerDeadlineGuard<'a>(&'a StdMutex<SchedulerDeadline>);

impl SchedulerDeadlineGuard<'_> {
    fn publish(&self, deadline: Option<(&str, OffsetDateTime)>) {
        *self.0.lock().expect("scheduler deadline lock poisoned") = match deadline {
            Some((spec, at)) => SchedulerDeadline::Armed {
                spec: spec.to_owned(),
                at,
            },
            None => SchedulerDeadline::Unarmed,
        };
    }
}

impl Drop for SchedulerDeadlineGuard<'_> {
    fn drop(&mut self) {
        self.publish(None);
    }
}

struct RunningGuard {
    runs: Arc<StdMutex<BackupRuns>>,
    observation: ActiveBackupRun,
    started: OffsetDateTime,
    settings: Arc<Settings>,
    _lock: OwnedMutexGuard<()>,
}

#[derive(Default)]
struct BackupRuns {
    active: Option<ActiveBackupRun>,
    recent: VecDeque<BackupRunResult>,
}

impl BackupRuns {
    fn record(&mut self, result: BackupRunResult) {
        self.recent.push_front(result);
        self.recent.truncate(limits::MAX_RECENT_RUNS);
    }

    fn recent(&self) -> Vec<BackupRunResult> {
        self.recent.iter().cloned().collect()
    }
}

#[cfg(unix)]
enum UploadPreflightMode {
    Check,
    Compare,
    Recheck,
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub enum LocalBackupFields {
    Retention,
    Schedule,
    ScheduleAndRetention,
    AutomaticPolicy,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.runs.lock().expect("backup runs lock poisoned").active = None;
    }
}

#[cfg(unix)]
pub(crate) struct ExportedArchive {
    bytes: Vec<u8>,
    // Keep the bounded output slot until the response body releases the bytes.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

#[cfg(unix)]
impl AsRef<[u8]> for ExportedArchive {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl BackupManager {
    /// Loads `backup.json` from `store` (or initializes defaults if missing).
    pub fn load(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let mut settings = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(cfg) => cfg.settings,
            Loaded::Missing => Settings::default(),
        };
        validate::normalize_settings(&mut settings);
        Self::from_settings(store, deps, settings, SchedulerDeadline::Forecast)
    }

    pub(crate) fn configured(store: Arc<ConfigStore>, events: EventBus) -> Result<Option<Self>> {
        let Loaded::Found(FileConfig { mut settings }) = store.load::<FileConfig>(CONFIG_NAME)?
        else {
            return Ok(None);
        };
        validate::normalize_settings(&mut settings);
        let problems = validate::validate_settings(&settings);
        ensure!(
            problems.is_empty(),
            "invalid backup.json ({} validation problems)",
            problems.len()
        );
        ensure!(
            settings.target == BackupTarget::Local,
            "only local backup targets are configured"
        );
        ensure!(
            !settings.include_history,
            "including configuration history is not supported"
        );
        check_local_backup_dir(&store.dir().join(limits::LOCAL_BACKUP_DIR))
            .map_err(anyhow::Error::msg)?;
        Self::from_settings(
            store,
            Deps {
                events: Some(events),
                ..Deps::default()
            },
            settings,
            SchedulerDeadline::Unarmed,
        )
        .map(Some)
    }

    fn from_settings(
        store: Arc<ConfigStore>,
        deps: Deps,
        settings: Settings,
        scheduler_deadline: SchedulerDeadline,
    ) -> Result<Self> {
        #[cfg(unix)]
        let downloads = crate::download::LocalDownloads::open(store.dir())?;
        #[cfg(unix)]
        let runs = BackupRuns {
            active: None,
            recent: run_history::load(downloads.config_dir()).unwrap_or_else(|error| {
                tracing::warn!(%error, "could not load backup run history");
                VecDeque::new()
            }),
        };
        #[cfg(not(unix))]
        let runs = BackupRuns::default();

        Ok(Self {
            #[cfg(unix)]
            downloads,
            #[cfg(unix)]
            export_slot: Arc::new(Semaphore::new(1)),
            #[cfg(unix)]
            upload_preflight_slot: Arc::new(Semaphore::new(1)),
            #[cfg(unix)]
            candidate: CandidateSlot::default(),
            store,
            settings: Arc::new(ArcSwap::from_pointee(settings)),
            storage: deps.storage,
            events: deps.events,
            discard_pending_confirm: deps.discard_pending_confirm,
            clock: deps
                .clock
                .unwrap_or_else(|| Arc::new(OffsetDateTime::now_utc)),
            kdf_params: deps.kdf_params.unwrap_or_default(),
            config_lock: AsyncMutex::new(()),
            local_config_workers: Arc::new(Semaphore::new(2)),
            run_lock: Arc::new(AsyncMutex::new(())),
            metadata_slots: Arc::new(Semaphore::new(2)),
            runs: Arc::new(StdMutex::new(runs)),
            scheduler_deadline: StdMutex::new(scheduler_deadline),
            digest_cache: StdMutex::new(HashMap::new()),
            cancel: CancellationToken::new(),
        })
    }

    /// Returns a lock-free snapshot of the active [`Settings`].
    pub fn settings(&self) -> Arc<Settings> {
        self.settings.load_full()
    }

    /// Returns the active [`Settings`] with any password masked as `********`.
    pub fn settings_masked(&self) -> Settings {
        validate::mask_settings(&self.settings())
    }

    /// Reads staged local settings without disclosing credentials or destination details.
    pub async fn staged_local_settings(&self) -> std::result::Result<Settings, ManagerError> {
        self.local_config(None).await.map(|(settings, _)| settings)
    }

    /// Persists scheduling and retention changes for the next process start.
    pub async fn stage_local_settings(
        &self,
        update: LocalSettingsUpdate,
    ) -> std::result::Result<(Settings, bool), ManagerError> {
        self.local_config(Some(update)).await
    }

    async fn local_config(
        &self,
        update: Option<LocalSettingsUpdate>,
    ) -> std::result::Result<(Settings, bool), ManagerError> {
        let Ok(permit) = self.local_config_workers.clone().try_acquire_owned() else {
            return Err(ManagerError::Conflict(
                "backup settings workers are busy".into(),
            ));
        };
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let raw = store
                .load_raw(CONFIG_NAME)
                .map_err(|err| ManagerError::Io(err.to_string()))?
                .ok_or_else(|| ManagerError::NotFound("backup configuration is missing".into()))?;
            let mut file: FileConfig = serde_json::from_slice(&raw)
                .map_err(|_| ManagerError::Io("invalid backup configuration".into()))?;
            let mut staged = file.settings.clone();
            validate::normalize_settings(&mut staged);

            let mut changed = false;
            if let Some(update) = update {
                let before = staged.clone();
                apply_local_settings(&mut staged, update)?;
                if staged != before {
                    file.settings.enable = staged.enable;
                    file.settings.schedule.clone_from(&staged.schedule);
                    file.settings.keep_count = staged.keep_count;
                    file.settings.keep_days = staged.keep_days;
                    changed = store
                        .save_if_unchanged(CONFIG_NAME, Some(&raw), &file)
                        .map_err(|err| ManagerError::Io(err.to_string()))?
                        .ok_or_else(|| {
                            ManagerError::Conflict("backup configuration has changed".into())
                        })?
                        .changed;
                }
            }

            let mut view = validate::mask_settings(&staged);
            view.mount_key.clear();
            view.remote_dir.clear();
            Ok((view, changed))
        })
        .await
        .map_err(|err| ManagerError::Io(format!("config task failed: {err}")))?
    }

    /// Returns the unmasked encryption secrets for `/api/backup/settings/secrets`.
    pub fn secrets(&self) -> SettingsSecrets {
        let s = self.settings();
        SettingsSecrets {
            encrypt: s.encrypt,
            password: s.password.clone(),
        }
    }

    /// Returns the shared [`CancellationToken`] controlling the background scheduler.
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Returns the local backup directory (`<config_dir>/backups`).
    pub fn local_backup_dir(&self) -> PathBuf {
        self.store.dir().join(limits::LOCAL_BACKUP_DIR)
    }

    /// Updates `backup.json` atomically after merging masked secrets and validating all fields.
    pub async fn update_settings(
        &self,
        mut incoming: Settings,
    ) -> std::result::Result<Settings, ManagerError> {
        let _guard = self.config_lock.lock().await;
        let current = self.settings.load_full();

        validate::merge_settings_secrets(&mut incoming, &current);
        validate::normalize_settings(&mut incoming);

        let problems = validate::validate_settings(&incoming);
        if !problems.is_empty() {
            return Err(ManagerError::Validation(problems));
        }

        let file_cfg = FileConfig {
            settings: incoming.clone(),
        };
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            store
                .save(CONFIG_NAME, &file_cfg)
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        })
        .await
        .map_err(|err| ManagerError::Io(format!("config save task failed: {err}")))?
        .map_err(|err| ManagerError::Io(err.to_string()))?;

        let masked = validate::mask_settings(&incoming);
        self.settings.store(Arc::new(incoming));
        Ok(masked)
    }

    /// Returns the current backup status, next scheduled run and recent outcomes.
    pub fn status(&self) -> BackupStatus {
        let s = self.settings();
        let next_run = if s.enable && !self.cancel.is_cancelled() {
            let deadline = self
                .scheduler_deadline
                .lock()
                .expect("scheduler deadline lock poisoned");
            match &*deadline {
                SchedulerDeadline::Armed { spec, at } if spec == &s.schedule => Some(*at),
                SchedulerDeadline::Forecast => {
                    drop(deadline);
                    validate::parse_schedule(&s.schedule)
                        .ok()
                        .and_then(|sched| sched.next_after((self.clock)()))
                }
                _ => None,
            }
        } else {
            None
        };
        let runs = self.runs.lock().expect("backup runs lock poisoned");
        BackupStatus {
            enabled: s.enable,
            running: runs.active.is_some(),
            active_run: runs.active.clone(),
            target: s.target,
            schedule: s.schedule.clone(),
            next_run_at: next_run.and_then(|at| at.format(&Rfc3339).ok()),
            last_run: runs.recent.front().cloned(),
            recent_runs: runs.recent(),
        }
    }

    /// Triggers an immediate manual backup.
    pub async fn run_backup_now(&self) -> std::result::Result<BackupRunResult, ManagerError> {
        self.run_backup(BackupTrigger::Manual).await
    }

    /// Starts a manual backup that keeps running if its HTTP client disconnects.
    /// A concurrent run or draining manager rejects the request before starting a task.
    pub fn start_manual_backup(self: &Arc<Self>) -> Result<ActiveBackupRun, ManagerError> {
        let (observation, _job) = self.spawn_manual_backup()?;
        Ok(observation)
    }

    /// Awaits an owned manual backup without tying its completion to the caller's lifetime.
    pub async fn run_managed_backup(self: &Arc<Self>) -> Result<BackupRunResult, ManagerError> {
        let (_, job) = self.spawn_manual_backup()?;
        job.await
            .map_err(|_| ManagerError::Io("manual backup task failed".into()))?
    }

    fn spawn_manual_backup(
        self: &Arc<Self>,
    ) -> Result<
        (
            ActiveBackupRun,
            tokio::task::JoinHandle<Result<BackupRunResult, ManagerError>>,
        ),
        ManagerError,
    > {
        let guard = self.admit_backup(BackupTrigger::Manual)?;
        let observation = guard.observation.clone();
        let manager = self.clone();
        let job = tokio::spawn(async move { manager.execute_admitted_backup(guard).await });
        Ok((observation, job))
    }

    /// Packs the current root configuration for download without publishing a backup.
    #[cfg(unix)]
    pub(crate) async fn export_config(
        &self,
    ) -> std::result::Result<(String, ExportedArchive), ManagerError> {
        let permit =
            self.export_slot.clone().try_acquire_owned().map_err(|_| {
                ManagerError::Conflict("a configuration export is in progress".into())
            })?;
        let lock = self
            .run_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| ManagerError::Conflict("a backup operation is in progress".into()))?;
        let cancel = self.cancel.clone();
        let downloads = self.downloads.clone();
        let now = (self.clock)();
        tokio::task::spawn_blocking(move || {
            let _lock = lock;
            if cancel.is_cancelled() {
                return Err(ManagerError::Conflict("backup runtime is draining".into()));
            }
            let bytes = downloads.pack_current_config(now)?;
            if cancel.is_cancelled() {
                return Err(ManagerError::Conflict("backup runtime is draining".into()));
            }
            let name = archive::format_backup_filename(now, false);
            Ok((
                name,
                ExportedArchive {
                    bytes,
                    _permit: permit,
                },
            ))
        })
        .await
        .map_err(|_| ManagerError::Io("backup export failed".into()))?
    }

    /// Executes a backup run (packing, optional encryption, writing to target, pruning old backups,
    /// recording status, and publishing `backup.done` / `backup.failed` on `EventBus`).
    pub async fn run_backup(
        &self,
        trigger: BackupTrigger,
    ) -> std::result::Result<BackupRunResult, ManagerError> {
        let guard = self.admit_backup(trigger)?;
        self.execute_admitted_backup(guard).await
    }

    fn admit_backup(&self, trigger: BackupTrigger) -> Result<Arc<RunningGuard>, ManagerError> {
        let Ok(lock) = self.run_lock.clone().try_lock_owned() else {
            return Err(ManagerError::Conflict(
                "a backup is already in progress".to_string(),
            ));
        };

        if self.cancel.is_cancelled() {
            return Err(ManagerError::Conflict(
                "backup runtime is draining".to_string(),
            ));
        }

        let mut id = [0; 16];
        getrandom::fill(&mut id)
            .map_err(|_| ManagerError::Io("backup run identity unavailable".into()))?;
        let started = (self.clock)();
        let observation = ActiveBackupRun {
            run_id: format!("{:032x}", u128::from_be_bytes(id)),
            trigger,
            started_at: format_rfc3339(started),
        };
        self.runs.lock().expect("backup runs lock poisoned").active = Some(observation.clone());
        Ok(Arc::new(RunningGuard {
            runs: self.runs.clone(),
            observation,
            started,
            settings: self.settings.load_full(),
            _lock: lock,
        }))
    }

    async fn execute_admitted_backup(
        &self,
        guard: Arc<RunningGuard>,
    ) -> Result<BackupRunResult, ManagerError> {
        let ActiveBackupRun {
            run_id,
            trigger,
            started_at,
        } = &guard.observation;
        match self
            .execute_backup_inner(&guard.settings, guard.started, &guard)
            .await
        {
            Ok((entry, pruned)) => {
                let finished_at = format_rfc3339((self.clock)());
                let result = BackupRunResult {
                    run_id: Some(run_id.clone()),
                    ok: true,
                    trigger: *trigger,
                    started_at: started_at.clone(),
                    finished_at,
                    entry: Some(entry.clone()),
                    pruned,
                    error: None,
                };
                self.record_completed_run(&guard, result.clone()).await;
                self.emit_done_event(&entry, pruned, *trigger);
                Ok(result)
            }
            Err(err) => {
                let err_msg = err.to_string();
                let finished_at = format_rfc3339((self.clock)());
                let result = BackupRunResult {
                    run_id: Some(run_id.clone()),
                    ok: false,
                    trigger: *trigger,
                    started_at: started_at.clone(),
                    finished_at,
                    entry: None,
                    pruned: 0,
                    error: None,
                };
                self.record_completed_run(&guard, result).await;
                self.emit_failed_event(guard.settings.target, *trigger, &err_msg);
                Err(err)
            }
        }
    }

    async fn record_completed_run(&self, guard: &Arc<RunningGuard>, result: BackupRunResult) {
        let result = result.redact_error();
        #[cfg(unix)]
        {
            let mut recent = guard
                .runs
                .lock()
                .expect("backup runs lock poisoned")
                .recent();
            recent.truncate(limits::MAX_RECENT_RUNS - 1);
            recent.insert(0, result.clone());
            let guard = guard.clone();
            let downloads = self.downloads.clone();
            let store = self.store.clone();
            let saved = tokio::task::spawn_blocking(move || {
                let saved = (|| -> Result<()> {
                    downloads.ensure_live_config_dir(store.dir())?;
                    run_history::persist(downloads.config_dir(), recent)
                })();
                // Complete the live observation even when writing the history failed.
                // The worker keeps the execution slot if its caller was cancelled.
                guard
                    .runs
                    .lock()
                    .expect("backup runs lock poisoned")
                    .record(result);
                saved
            })
            .await
            .context("backup history worker failed")
            .and_then(std::convert::identity);
            if let Err(error) = saved {
                tracing::warn!(%error, "could not persist backup run history");
            }
        }
        #[cfg(not(unix))]
        guard
            .runs
            .lock()
            .expect("backup runs lock poisoned")
            .record(result);
    }

    async fn execute_backup_inner(
        &self,
        settings: &Settings,
        now: OffsetDateTime,
        guard: &Arc<RunningGuard>,
    ) -> std::result::Result<(BackupEntry, usize), ManagerError> {
        if settings.encrypt && settings.password.is_empty() {
            return Err(ManagerError::BadRequest(
                "encryption is enabled but no password is configured".to_string(),
            ));
        }

        // Pack configuration directory (and optionally encrypt) on a blocking thread.
        let store = self.store.clone();
        let encrypt = settings.encrypt;
        let password = settings.password.clone();
        let kdf_params = self.kdf_params;
        let worker_guard = guard.clone();
        let cancel = self.cancel.clone();

        let (payload, sha256) = tokio::task::spawn_blocking(
            move || -> std::result::Result<(Vec<u8>, String), String> {
                let _guard = worker_guard;
                if cancel.is_cancelled() {
                    return Err("backup runtime is draining".to_string());
                }
                let zip_bytes =
                    archive::pack_config_store(&store, now).map_err(|err| err.to_string())?;
                let payload = if encrypt {
                    crypto::encrypt_with_params(&zip_bytes, &password, kdf_params)
                        .map_err(|err| err.to_string())?
                } else {
                    zip_bytes
                };
                let sha256 = archive::sha256_hex(&payload);
                Ok((payload, sha256))
            },
        )
        .await
        .map_err(|err| ManagerError::Io(format!("backup worker panicked: {err}")))?
        .map_err(ManagerError::Io)?;

        if self.cancel.is_cancelled() {
            return Err(ManagerError::Conflict(
                "backup runtime is draining".to_string(),
            ));
        }

        let name = archive::format_backup_filename(now, settings.encrypt);
        let size = payload.len() as u64;
        let created_at = format_rfc3339(now);

        let policy = RetentionPolicy {
            keep_count: settings.keep_count,
            keep_days: settings.keep_days,
        };

        let pruned = match settings.target {
            BackupTarget::Local => {
                let backup_dir = self.local_backup_dir();
                let filename = name.clone();
                let bytes = payload;
                let worker_guard = guard.clone();
                let cancel = self.cancel.clone();
                tokio::task::spawn_blocking(move || -> std::result::Result<usize, String> {
                    let _guard = worker_guard;
                    if cancel.is_cancelled() {
                        return Err("backup runtime is draining".to_string());
                    }
                    write_local_backup_atomic(&backup_dir, &filename, &bytes, &cancel)?;
                    prune_local_backups(&backup_dir, policy, now)
                })
                .await
                .map_err(|err| ManagerError::Io(format!("local backup task failed: {err}")))?
                .map_err(ManagerError::Io)?
            }
            BackupTarget::Mount => {
                let storage = self.storage.as_ref().ok_or_else(|| {
                    ManagerError::StorageUnavailable(
                        "storage module is not configured for mount backups".to_string(),
                    )
                })?;
                if settings.mount_key.is_empty() {
                    return Err(ManagerError::BadRequest(
                        "mountKey is not configured for mount target".to_string(),
                    ));
                }
                storage
                    .write_backup_file(&settings.mount_key, &settings.remote_dir, &name, payload)
                    .await
                    .map_err(map_fs_error)?;

                self.prune_mount_backups(
                    storage,
                    &settings.mount_key,
                    &settings.remote_dir,
                    policy,
                    now,
                )
                .await?
            }
        };

        self.digest_cache
            .lock()
            .expect("digest cache poisoned")
            .insert(name.clone(), sha256.clone());

        let entry = BackupEntry {
            name,
            size,
            created_at,
            encrypted: settings.encrypt,
            sha256,
            target: settings.target,
            archive_revision: None,
        };
        Ok((entry, pruned))
    }

    async fn prune_mount_backups(
        &self,
        storage: &StorageManager,
        mount_key: &str,
        remote_dir: &str,
        policy: RetentionPolicy,
        now: OffsetDateTime,
    ) -> std::result::Result<usize, ManagerError> {
        let files = storage
            .list_backup_files(mount_key, remote_dir)
            .await
            .map_err(map_fs_error)?;
        let candidates: Vec<RetentionCandidate> = files
            .into_iter()
            .map(|f| {
                let created_at = retention::parse_backup_timestamp(&f.name)
                    .or_else(|| f.modified.map(OffsetDateTime::from))
                    .unwrap_or(now);
                RetentionCandidate {
                    name: f.name,
                    created_at,
                }
            })
            .collect();

        let to_prune = retention::select_to_prune(&candidates, policy, now);
        let mut pruned = 0usize;
        for old_name in to_prune {
            storage
                .delete_backup_file(mount_key, remote_dir, &old_name)
                .await
                .map_err(map_fs_error)?;
            self.digest_cache
                .lock()
                .expect("digest cache poisoned")
                .remove(&old_name);
            pruned += 1;
        }
        Ok(pruned)
    }

    /// Lists available backup entries from the active target (newest first).
    pub async fn list_backups(&self) -> std::result::Result<Vec<BackupEntry>, ManagerError> {
        let settings = self.settings.load_full();
        match settings.target {
            BackupTarget::Local => {
                let dir = self.local_backup_dir();
                tokio::task::spawn_blocking(move || list_local_backups(&dir, true))
                    .await
                    .map_err(|err| ManagerError::Io(format!("list backups task failed: {err}")))?
                    .map_err(ManagerError::Io)
            }
            BackupTarget::Mount => {
                let storage = self.storage.as_ref().ok_or_else(|| {
                    ManagerError::StorageUnavailable(
                        "storage module is not configured for mount backups".to_string(),
                    )
                })?;
                if settings.mount_key.is_empty() {
                    return Err(ManagerError::BadRequest(
                        "mountKey is not configured for mount target".to_string(),
                    ));
                }
                let files = match storage
                    .list_backup_files(&settings.mount_key, &settings.remote_dir)
                    .await
                {
                    Ok(files) => files,
                    Err(FsError::NotFound(_)) => return Ok(Vec::new()),
                    Err(err) => return Err(map_fs_error(err)),
                };

                let mut entries = Vec::new();
                for f in files {
                    if !validate::is_valid_backup_filename(&f.name) {
                        continue;
                    }
                    let created_dt = retention::parse_backup_timestamp(&f.name)
                        .or_else(|| f.modified.map(OffsetDateTime::from))
                        .unwrap_or_else(&*self.clock);
                    let cached_sha = self
                        .digest_cache
                        .lock()
                        .expect("digest cache poisoned")
                        .get(&f.name)
                        .cloned();
                    let sha256 = match cached_sha {
                        Some(s) => s,
                        None if f.size <= 4 * 1024 * 1024 => {
                            if let Ok(bytes) = storage
                                .read_backup_file(
                                    &settings.mount_key,
                                    &settings.remote_dir,
                                    &f.name,
                                )
                                .await
                            {
                                let digest = archive::sha256_hex(&bytes);
                                self.digest_cache
                                    .lock()
                                    .expect("digest cache poisoned")
                                    .insert(f.name.clone(), digest.clone());
                                digest
                            } else {
                                String::new()
                            }
                        }
                        None => String::new(),
                    };
                    entries.push(BackupEntry {
                        encrypted: f.name.ends_with(".enc"),
                        name: f.name,
                        size: f.size,
                        created_at: format_rfc3339(created_dt),
                        sha256,
                        target: BackupTarget::Mount,
                        archive_revision: None,
                    });
                }
                entries.sort_by(|a, b| {
                    b.created_at
                        .cmp(&a.created_at)
                        .then_with(|| b.name.cmp(&a.name))
                });
                Ok(entries)
            }
        }
    }

    /// Lists local backup metadata without opening or reading any archived configuration.
    pub async fn local_metadata(&self) -> std::result::Result<Vec<BackupEntry>, ManagerError> {
        let permit = self
            .metadata_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagerError::Conflict("backup metadata readers are busy".to_string()))?;
        #[cfg(unix)]
        let downloads = self.downloads.clone();
        #[cfg(not(unix))]
        let dir = self.local_backup_dir();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(unix)]
            {
                downloads.local_metadata()
            }
            #[cfg(not(unix))]
            {
                list_local_backups(&dir, false).map_err(ManagerError::Io)
            }
        })
        .await
        .map_err(|err| ManagerError::Io(format!("list backup metadata task failed: {err}")))?
    }

    /// Checks a local archive against the restore parser without changing live settings.
    #[cfg(unix)]
    pub async fn local_restore_preflight(
        &self,
        name: String,
        options: RestoreOptions,
    ) -> std::result::Result<restore::RestorePreflight, ManagerError> {
        self.check_local_restore(name, options, false).await
    }

    /// Revalidates the named archive and live target revision under the pending-state
    /// transaction lock. The result is a point-in-time check of the restore plan.
    #[cfg(unix)]
    pub async fn recheck_local_restore(
        &self,
        name: String,
        options: RestoreOptions,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> std::result::Result<bool, ManagerError> {
        let preview = self.check_local_restore(name, options, true).await?;
        Ok(preview.archive_sha256.eq_ignore_ascii_case(archive_sha256)
            && preview
                .configuration_revision
                .eq_ignore_ascii_case(configuration_revision))
    }

    #[cfg(unix)]
    async fn check_local_restore(
        &self,
        name: String,
        options: RestoreOptions,
        lock_configuration: bool,
    ) -> std::result::Result<restore::RestorePreflight, ManagerError> {
        if let Some(password) = &options.password {
            check_preflight_password(password)?;
        }
        let lock = self
            .run_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| ManagerError::Conflict("a backup operation is in progress".into()))?;
        let downloads = self.downloads.clone();
        let store = lock_configuration.then(|| self.store.clone());
        let cancel = self.cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        tokio::task::spawn_blocking(move || {
            let _lock = lock;
            let _transaction = store
                .as_ref()
                .map(|store| lock_preflight_targets(&downloads, store.dir()))
                .transpose()?;
            let preview = downloads.preflight_archive(
                &name,
                options.password.as_deref(),
                options.keep_account,
                &cancel,
            )?;
            if let Some(store) = &store {
                downloads.ensure_live_config_dir(store.dir())?;
            }
            Ok(preview)
        })
        .await
        .map_err(|_| ManagerError::Io("backup preflight failed".into()))?
    }

    /// Checks the exact local archive bytes against an expected SHA-256 digest.
    #[cfg(unix)]
    pub async fn verify_local_archive(
        &self,
        name: String,
        digest: [u8; 32],
        expected_bytes: Option<u64>,
        expected_revision: Option<String>,
    ) -> std::result::Result<ArchiveVerificationReceipt, ManagerError> {
        let (matches, bytes, archive_revision) = self
            .downloads
            .verify_archive(
                name,
                digest,
                expected_bytes,
                expected_revision,
                &self.cancel,
            )
            .await?;
        Ok(ArchiveVerificationReceipt {
            matches,
            bytes,
            archive_revision,
            checked_at: (self.clock)()
                .to_offset(time::UtcOffset::UTC)
                .format(&Rfc3339)
                .ok(),
        })
    }

    /// Reads and checks one administrator's backup upload without staging it.
    /// The input slot covers both upload and validation, even if the client disconnects
    /// while the blocking validator is running.
    #[cfg(unix)]
    pub async fn uploaded_restore_preflight(
        &self,
        body: axum::body::Body,
        compare: bool,
        options: RestoreOptions,
    ) -> std::result::Result<restore::UploadedRestorePreflight, ManagerError> {
        let mode = if compare {
            UploadPreflightMode::Compare
        } else {
            UploadPreflightMode::Check
        };
        self.check_uploaded_restore(body, options, mode).await
    }

    /// Checks a resubmitted archive against its preview under the pending-state
    /// transaction lock without staging the upload or applying the archive.
    #[cfg(unix)]
    pub async fn recheck_uploaded_restore(
        &self,
        body: axum::body::Body,
        options: RestoreOptions,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> std::result::Result<bool, ManagerError> {
        let preview = self
            .check_uploaded_restore(body, options, UploadPreflightMode::Recheck)
            .await?;
        Ok(preview.matches(archive_sha256, configuration_revision))
    }

    #[cfg(unix)]
    async fn check_uploaded_restore(
        &self,
        body: axum::body::Body,
        options: RestoreOptions,
        mode: UploadPreflightMode,
    ) -> std::result::Result<restore::UploadedRestorePreflight, ManagerError> {
        if let Some(password) = &options.password {
            check_preflight_password(password)?;
        }
        let permit = self.restore_upload_permit()?;
        let bytes = self
            .read_restore_upload(body, limits::MAX_UPLOAD_BYTES)
            .await?;
        self.check_restore_bytes(bytes, options, mode, permit, self.cancel.child_token())
            .await
    }

    /// Holds one validated original archive in memory for up to five minutes.
    #[cfg(unix)]
    pub async fn stage_uploaded_restore(
        &self,
        body: axum::body::Body,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<RestoreCandidate, ManagerError> {
        let permit = self.restore_candidate_permit(password.as_deref())?;
        let bytes = self
            .read_restore_upload(body, limits::MAX_RESTORE_CANDIDATE_BYTES)
            .await?;
        self.stage_restore_bytes(
            bytes,
            password,
            archive_sha256,
            configuration_revision,
            permit,
        )
        .await
    }

    /// Stages the exact observed local archive after rechecking its keep-account preview.
    #[cfg(unix)]
    pub async fn stage_local_restore(
        &self,
        name: String,
        archive_revision: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<RestoreCandidate, ManagerError> {
        let permit = self.restore_candidate_permit(password.as_deref())?;
        let downloads = self.downloads.clone();
        let cancel = self.cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        let worker = tokio::task::spawn_blocking(move || {
            let bytes = downloads.read_restore_candidate(&name, &archive_revision, &cancel)?;
            Ok::<_, ManagerError>((bytes, permit))
        });
        let (bytes, permit) = tokio::time::timeout(Duration::from_secs(30), worker)
            .await
            .map_err(|_| ManagerError::Io("local restore candidate read timed out".into()))?
            .map_err(|_| ManagerError::Io("could not read local restore candidate".into()))??;
        self.stage_restore_bytes(
            bytes.into(),
            password,
            archive_sha256,
            configuration_revision,
            permit,
        )
        .await
    }

    #[cfg(unix)]
    fn restore_candidate_permit(
        &self,
        password: Option<&str>,
    ) -> Result<OwnedSemaphorePermit, ManagerError> {
        if let Some(password) = password {
            check_preflight_password(password)?;
        }
        let permit = self.restore_upload_permit()?;
        if self.candidate.receipt().is_some() {
            return Err(ManagerError::Conflict(
                "a restore candidate is already staged".into(),
            ));
        }
        Ok(permit)
    }

    #[cfg(unix)]
    async fn stage_restore_bytes(
        &self,
        bytes: axum::body::Bytes,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
        permit: OwnedSemaphorePermit,
    ) -> Result<RestoreCandidate, ManagerError> {
        let preview = self
            .check_restore_bytes(
                bytes.clone(),
                RestoreOptions {
                    password,
                    keep_account: true,
                },
                UploadPreflightMode::Recheck,
                permit,
                self.cancel.child_token(),
            )
            .await?;
        if !preview.matches(archive_sha256, configuration_revision) {
            return Err(ManagerError::Conflict("restore preview has changed".into()));
        }
        let compared = preview
            .into_comparison()
            .ok_or_else(|| ManagerError::Io("restore candidate comparison unavailable".into()))?;
        self.candidate.retain(
            bytes,
            compared,
            Instant::now() + Duration::from_secs(300),
            self.cancel.child_token(),
        )
    }

    /// Returns redacted metadata for the active volatile restore candidate.
    #[cfg(unix)]
    pub fn restore_candidate(&self) -> Result<RestoreCandidate, ManagerError> {
        self.candidate.receipt().ok_or_else(candidate_unavailable)
    }

    /// Drops the candidate selected by its opaque identity, if it is still active.
    #[cfg(unix)]
    pub fn discard_restore_candidate(&self, candidate_id: &str) -> Result<(), ManagerError> {
        if !self.candidate.discard(candidate_id) {
            return Err(candidate_unavailable());
        }
        Ok(())
    }

    /// Rechecks the retained original archive against the current restore targets.
    #[cfg(unix)]
    pub async fn recheck_restore_candidate(
        &self,
        candidate_id: &str,
        password: Option<String>,
    ) -> Result<bool, ManagerError> {
        if let Some(password) = &password {
            check_preflight_password(password)?;
        }
        let permit = self.restore_upload_permit()?;
        let (bytes, preview, cancel) = self
            .candidate
            .archive(candidate_id)
            .ok_or_else(candidate_unavailable)?;
        let compared = self
            .check_restore_bytes(
                bytes,
                RestoreOptions {
                    password,
                    keep_account: true,
                },
                UploadPreflightMode::Recheck,
                permit,
                cancel.child_token(),
            )
            .await?;
        if !self.candidate.contains(candidate_id) {
            return Err(candidate_unavailable());
        }
        Ok(compared.matches(&preview.archive_sha256, &preview.configuration_revision))
    }

    /// Restores just the local retention fields in the existing backup configuration.
    /// The saved policy takes effect when the process next starts.
    #[cfg(unix)]
    pub async fn restore_candidate_retention(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<bool, ManagerError> {
        self.restore_candidate_local_policy(
            candidate_id,
            password,
            archive_sha256,
            configuration_revision,
            LocalBackupFields::Retention,
            false,
        )
        .await
        .map(|(changed, _)| changed)
    }

    /// Restores an explicit schedule in the existing local backup configuration.
    /// It takes effect at the next startup without changing the enable setting.
    #[cfg(unix)]
    pub async fn restore_candidate_schedule(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<bool, ManagerError> {
        self.restore_candidate_local_policy(
            candidate_id,
            password,
            archive_sha256,
            configuration_revision,
            LocalBackupFields::Schedule,
            false,
        )
        .await
        .map(|(changed, _)| changed)
    }

    /// Restores the explicit local schedule and both retention fields together.
    /// The saved policy takes effect when the process next starts.
    #[cfg(unix)]
    pub async fn restore_candidate_schedule_and_retention(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<bool, ManagerError> {
        self.restore_candidate_local_policy(
            candidate_id,
            password,
            archive_sha256,
            configuration_revision,
            LocalBackupFields::ScheduleAndRetention,
            false,
        )
        .await
        .map(|(changed, _)| changed)
    }

    /// Revalidates a candidate and returns only its restorable local backup fields.
    #[cfg(unix)]
    pub async fn preview_candidate_schedule_and_retention(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<LocalBackupPolicyPreview, ManagerError> {
        self.preview_candidate_local_policy(
            candidate_id,
            password,
            archive_sha256,
            configuration_revision,
            LocalBackupFields::ScheduleAndRetention,
        )
        .await
    }

    /// Compares the saved and archived policy using the selected restore's validation.
    #[cfg(unix)]
    pub async fn preview_candidate_local_policy(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
        fields: LocalBackupFields,
    ) -> Result<LocalBackupPolicyPreview, ManagerError> {
        self.restore_candidate_local_policy(
            candidate_id,
            password,
            archive_sha256,
            configuration_revision,
            fields,
            true,
        )
        .await
        .map(|(_, preview)| LocalBackupPolicyPreview {
            current: preview.current.policy,
            archived: preview.archived.policy,
        })
    }

    /// Previews enablement, schedule and retention for a local automatic backup.
    #[cfg(unix)]
    pub async fn preview_candidate_automatic_policy(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<LocalAutomaticBackupPolicyPreview, ManagerError> {
        self.restore_candidate_local_policy(
            candidate_id,
            password,
            archive_sha256,
            configuration_revision,
            LocalBackupFields::AutomaticPolicy,
            true,
        )
        .await
        .map(|(_, preview)| preview)
    }

    /// Saves the candidate's local automatic backup policy for the next startup.
    #[cfg(unix)]
    pub async fn restore_candidate_automatic_policy(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
    ) -> Result<bool, ManagerError> {
        self.restore_candidate_local_policy(
            candidate_id,
            password,
            archive_sha256,
            configuration_revision,
            LocalBackupFields::AutomaticPolicy,
            false,
        )
        .await
        .map(|(changed, _)| changed)
    }

    #[cfg(unix)]
    async fn restore_candidate_local_policy(
        self: &Arc<Self>,
        candidate_id: String,
        password: Option<String>,
        archive_sha256: &str,
        configuration_revision: &str,
        fields: LocalBackupFields,
        preview_only: bool,
    ) -> Result<(bool, LocalAutomaticBackupPolicyPreview), ManagerError> {
        if let Some(password) = &password {
            check_preflight_password(password)?;
        }
        let permit = self.restore_upload_permit()?;
        let (bytes, preview, cancel) = self
            .candidate
            .archive(&candidate_id)
            .ok_or_else(candidate_unavailable)?;
        if !preview.archive_sha256.eq_ignore_ascii_case(archive_sha256)
            || !preview
                .configuration_revision
                .eq_ignore_ascii_case(configuration_revision)
        {
            return Err(ManagerError::Conflict("restore preview has changed".into()));
        }
        let lock = self
            .run_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| ManagerError::Conflict("a backup operation is in progress".into()))?;
        let cancel = cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        let manager = self.clone();
        tokio::task::spawn_blocking(move || {
            let (_permit, _lock) = (permit, lock);
            let restore_schedule = !matches!(fields, LocalBackupFields::Retention);
            let restore_retention = !matches!(fields, LocalBackupFields::Schedule);
            let restore_enable = matches!(fields, LocalBackupFields::AutomaticPolicy);
            let digest = crate::download::preflight_archive_digest(&bytes, &cancel)?;
            let zip = restore::preflight_zip(bytes, password.as_deref())?;
            let store = &manager.store;
            let downloads = &manager.downloads;
            let _transaction = lock_preflight_targets(downloads, store.dir())?;
            if fg_config::confirm::read_status(store.dir())
                .map_err(|_| {
                    ManagerError::Conflict("configuration transaction unavailable".into())
                })?
                .is_some()
            {
                return Err(ManagerError::Conflict(
                    "a configuration confirmation is pending".into(),
                ));
            }
            // Read the exact bytes that will be compared and swapped before rechecking
            // the archive revision. A later ordinary settings save still loses the CAS.
            let raw = store
                .load_raw(CONFIG_NAME)
                .map_err(|_| ManagerError::Io("could not read backup settings".into()))?
                .ok_or_else(|| {
                    ManagerError::BadRequest("backup configuration is missing".into())
                })?;
            let mut archived = None;
            let compared =
                downloads.compare_restore_archive(&zip, digest, true, &cancel, |entry| {
                    if entry.name == "backup.json" {
                        if restore_schedule {
                            let original: serde_json::Value = serde_json::from_slice(&entry.data)
                                .map_err(|_| ManagerError::BadRequest("invalid backup settings".into()))?;
                            let settings = &original["settings"];
                            if !settings["schedule"]
                                .as_str()
                                .is_some_and(|schedule| !schedule.trim().is_empty())
                            {
                                return Err(ManagerError::BadRequest(
                                    "backup schedule restore requires an explicit archived schedule".into(),
                                ));
                            }
                            if restore_retention
                                && (!settings["keepCount"].is_u64() || !settings["keepDays"].is_u64())
                            {
                                return Err(ManagerError::BadRequest(
                                    "combined backup restore requires explicit archived keepCount and keepDays".into(),
                                ));
                            }
                            if restore_enable && !settings["enable"].is_boolean() {
                                return Err(ManagerError::BadRequest(
                                    "automatic backup restore requires explicit archived enablement".into(),
                                ));
                            }
                        }
                        archived = Some(local_restore_settings(&entry.data)?);
                    }
                    Ok(())
                })?;
            if compared.configuration_revision != preview.configuration_revision
                || compared.archive_sha256 != preview.archive_sha256
            {
                return Err(ManagerError::Conflict("restore preview has changed".into()));
            }
            let archived = archived.ok_or_else(|| {
                ManagerError::BadRequest("restore archive does not contain backup settings".into())
            })?;
            let current = local_restore_settings(&raw)?;
            let preview = LocalAutomaticBackupPolicyPreview { current, archived };
            let LocalAutomaticBackupPolicyPreview { current, archived } = &preview;
            if preview_only {
                downloads.ensure_live_config_dir(store.dir())?;
                check_local_policy_snapshot(store, &raw)?;
                if cancel.is_cancelled() || !manager.candidate.contains(&candidate_id) {
                    return Err(candidate_unavailable());
                }
                return Ok((false, preview));
            }
            let retention_changed = restore_retention
                && (current.policy.keep_count, current.policy.keep_days)
                    != (archived.policy.keep_count, archived.policy.keep_days);
            let schedule_changed = restore_schedule && current.policy.schedule != archived.policy.schedule;
            let enable_changed = restore_enable && current.enable != archived.enable;
            let changed = retention_changed || schedule_changed || enable_changed;
            let mut document: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|_| ManagerError::BadRequest("invalid backup settings".into()))?;
            if changed {
                let settings = document
                    .as_object_mut()
                    .ok_or_else(|| ManagerError::BadRequest("invalid backup settings".into()))?
                    .entry("settings")
                    .or_insert_with(|| serde_json::json!({}));
                if retention_changed {
                    settings["keepCount"] = archived.policy.keep_count.into();
                    settings["keepDays"] = archived.policy.keep_days.into();
                }
                if schedule_changed {
                    settings["schedule"] = archived.policy.schedule.clone().into();
                }
                if enable_changed {
                    settings["enable"] = archived.enable.into();
                }
            }
            downloads.ensure_live_config_dir(store.dir())?;
            if cancel.is_cancelled() || !manager.candidate.discard(&candidate_id) {
                return Err(candidate_unavailable());
            }
            // Consuming the candidate is the one-shot commit point. No candidate
            // slot lock is held across the configuration store's filesystem I/O.
            if changed {
                return store
                    .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
                    .map_err(|_| ManagerError::Io("could not save restored backup policy".into()))?
                    .map(|saved| (saved.changed, preview))
                    .ok_or_else(|| ManagerError::Conflict("backup settings have changed".into()));
            }
            check_local_policy_snapshot(store, &raw)?;
            Ok((false, preview))
        })
        .await
        .map_err(|_| ManagerError::Io("backup policy restore failed".into()))?
    }

    #[cfg(unix)]
    fn restore_upload_permit(&self) -> Result<OwnedSemaphorePermit, ManagerError> {
        self.upload_preflight_slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagerError::Conflict("a backup preflight upload is in progress".into()))
    }

    #[cfg(unix)]
    async fn read_restore_upload(
        &self,
        body: axum::body::Body,
        max_bytes: usize,
    ) -> Result<axum::body::Bytes, ManagerError> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                Err(ManagerError::Conflict("backup runtime is draining".into()))
            }
            result = tokio::time::timeout(
                Duration::from_secs(120),
                axum::body::to_bytes(body, max_bytes),
            ) => result.map_err(|_| ManagerError::UploadTimedOut)?
                .map_err(|_| ManagerError::BadRequest("could not read backup upload".into())),
        }
    }

    #[cfg(unix)]
    async fn check_restore_bytes(
        &self,
        bytes: axum::body::Bytes,
        options: RestoreOptions,
        mode: UploadPreflightMode,
        permit: OwnedSemaphorePermit,
        cancel: CancellationToken,
    ) -> std::result::Result<restore::UploadedRestorePreflight, ManagerError> {
        let lock = self
            .run_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| ManagerError::Conflict("a backup operation is in progress".into()))?;
        let _cancel = cancel.clone().drop_guard();
        let downloads =
            (!matches!(mode, UploadPreflightMode::Check)).then(|| self.downloads.clone());
        let store = matches!(mode, UploadPreflightMode::Recheck).then(|| self.store.clone());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _lock = lock;
            if cancel.is_cancelled() {
                return Err(ManagerError::Conflict(
                    "backup preflight was canceled".into(),
                ));
            }
            let archive_sha256 = crate::download::preflight_archive_digest(&bytes, &cancel)?;
            let zip = restore::preflight_zip(bytes, options.password.as_deref())?;
            let keep_account = options.keep_account;
            if let Some(downloads) = downloads {
                let _transaction = store
                    .as_ref()
                    .map(|store| lock_preflight_targets(&downloads, store.dir()))
                    .transpose()?;
                let compared = downloads.compare_restore_archive(
                    &zip,
                    archive_sha256,
                    keep_account,
                    &cancel,
                    |_| Ok(()),
                )?;
                if let Some(store) = &store {
                    downloads.ensure_live_config_dir(store.dir())?;
                }
                return Ok(restore::UploadedRestorePreflight {
                    entry_count: compared.entry_count,
                    has_account: compared.has_account,
                    keep_account,
                    archive_sha256: compared.archive_sha256,
                    changes: Some(compared.changes),
                    configuration_revision: Some(compared.configuration_revision),
                });
            }
            let mut result = restore::UploadedRestorePreflight {
                archive_sha256,
                keep_account,
                ..restore::UploadedRestorePreflight::default()
            };
            archive::visit_validated_entries(&zip, |entry| {
                if cancel.is_cancelled() {
                    return Err(ManagerError::Conflict(
                        "backup preflight was canceled".into(),
                    ));
                }
                result.entry_count += 1;
                result.has_account |= entry.name == "account.json";
                Ok(())
            })?;
            restore::validate_account_policy(keep_account, result.has_account)?;
            Ok(result)
        })
        .await
        .map_err(|_| ManagerError::Io("backup preflight failed".into()))?
    }

    /// Previews the active local retention policy without reading or removing archives.
    #[cfg(unix)]
    pub async fn local_retention_preview(
        &self,
    ) -> std::result::Result<crate::model::RetentionPreview, ManagerError> {
        self.preview_retention(None, false).await
    }

    /// Includes the metadata and matched limits of each active local retention candidate.
    #[cfg(unix)]
    pub async fn detailed_local_retention_preview(
        &self,
    ) -> std::result::Result<crate::model::RetentionPreview, ManagerError> {
        self.preview_retention(None, true).await
    }

    /// Applies a proposed retention policy to existing local archive metadata without saving it.
    #[cfg(unix)]
    pub async fn proposed_local_retention_preview(
        &self,
        policy: RetentionPolicy,
    ) -> std::result::Result<crate::model::RetentionPreview, ManagerError> {
        self.preview_proposed_retention(policy, false).await
    }

    /// Includes metadata and matched limits for candidates under the proposed local policy.
    #[cfg(unix)]
    pub async fn detailed_proposed_local_retention_preview(
        &self,
        policy: RetentionPolicy,
    ) -> std::result::Result<crate::model::RetentionPreview, ManagerError> {
        self.preview_proposed_retention(policy, true).await
    }

    #[cfg(unix)]
    async fn preview_proposed_retention(
        &self,
        mut policy: RetentionPolicy,
        include_details: bool,
    ) -> std::result::Result<crate::model::RetentionPreview, ManagerError> {
        if policy.keep_count == 0 {
            policy.keep_count = limits::DEFAULT_KEEP_COUNT;
        }
        let mut problems = Vec::new();
        validate::validate_retention(policy.keep_count, policy.keep_days, &mut problems);
        if !problems.is_empty() {
            return Err(ManagerError::Validation(problems));
        }
        self.preview_retention(Some(policy), include_details).await
    }

    #[cfg(unix)]
    async fn preview_retention(
        &self,
        proposed: Option<RetentionPolicy>,
        include_details: bool,
    ) -> std::result::Result<crate::model::RetentionPreview, ManagerError> {
        let settings = self.settings();
        if settings.target != BackupTarget::Local {
            return Err(ManagerError::Forbidden(
                "retention preview requires local backups".into(),
            ));
        }
        let policy = proposed.unwrap_or(RetentionPolicy {
            keep_count: settings.keep_count,
            keep_days: settings.keep_days,
        });
        let permit = self
            .metadata_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagerError::Conflict("backup metadata readers are busy".into()))?;
        let lock = self
            .run_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| ManagerError::Conflict("a backup operation is in progress".into()))?;
        let clock = self.clock.clone();
        let downloads = self.downloads.clone();
        tokio::task::spawn_blocking(move || {
            let (_permit, _lock) = (permit, lock);
            let now = (clock)();
            let existing = downloads.retention_candidates()?;
            let mut candidate_bytes = Some(0_u64);
            let mut candidate_details = include_details.then(Vec::new);
            let candidates = retention::select_prune_entries(
                existing.iter().map(|(entry, size)| (entry, *size)),
                policy,
                now,
                |candidate, size, over_count, over_age| {
                    candidate_bytes = candidate_bytes
                        .zip(size)
                        .and_then(|(total, size)| total.checked_add(size));
                    if let Some(details) = &mut candidate_details {
                        details.push(crate::model::RetentionCandidateDetails {
                            name: candidate.name.clone(),
                            created_at: format_rfc3339(candidate.created_at),
                            size,
                            over_count,
                            over_age,
                        });
                    }
                },
            );
            if let Some(details) = &mut candidate_details {
                details.reverse();
            }
            Ok(crate::model::RetentionPreview {
                evaluated_at: format_rfc3339(now),
                keep_count: policy.keep_count,
                keep_days: policy.keep_days,
                candidates,
                candidate_bytes,
                candidate_details,
            })
        })
        .await
        .map_err(|_| ManagerError::Io("backup retention preview failed".into()))?
    }

    /// Reads raw bytes of a named backup from the active target.
    pub async fn read_backup(&self, name: &str) -> std::result::Result<Vec<u8>, ManagerError> {
        if !validate::is_valid_backup_filename(name) {
            return Err(ManagerError::BadRequest(format!(
                "invalid backup filename: {name}"
            )));
        }
        let settings = self.settings.load_full();
        match settings.target {
            BackupTarget::Local => {
                let path = self.local_backup_dir().join(name);
                let name_owned = name.to_string();
                tokio::task::spawn_blocking(move || read_local_backup(&path, &name_owned))
                    .await
                    .map_err(|err| ManagerError::Io(format!("read backup task failed: {err}")))?
            }
            BackupTarget::Mount => {
                let storage = self.storage.as_ref().ok_or_else(|| {
                    ManagerError::StorageUnavailable(
                        "storage module is not configured for mount backups".to_string(),
                    )
                })?;
                storage
                    .read_backup_file(&settings.mount_key, &settings.remote_dir, name)
                    .await
                    .map_err(map_fs_error)
            }
        }
    }

    /// Deletes a named backup from the active target.
    pub async fn delete_backup(&self, name: &str) -> std::result::Result<(), ManagerError> {
        if !validate::is_valid_backup_filename(name) {
            return Err(ManagerError::BadRequest(format!(
                "invalid backup filename: {name}"
            )));
        }
        let settings = self.settings.load_full();
        match settings.target {
            BackupTarget::Local => {
                let path = self.local_backup_dir().join(name);
                let name_owned = name.to_string();
                tokio::task::spawn_blocking(move || delete_local_backup(&path, &name_owned))
                    .await
                    .map_err(|err| {
                        ManagerError::Io(format!("delete backup task failed: {err}"))
                    })??;
            }
            BackupTarget::Mount => {
                let storage = self.storage.as_ref().ok_or_else(|| {
                    ManagerError::StorageUnavailable(
                        "storage module is not configured for mount backups".to_string(),
                    )
                })?;
                storage
                    .delete_backup_file(&settings.mount_key, &settings.remote_dir, name)
                    .await
                    .map_err(map_fs_error)?;
            }
        }
        self.digest_cache
            .lock()
            .expect("digest cache poisoned")
            .remove(name);
        Ok(())
    }

    /// Restores configuration from raw backup bytes (`.zip` or `.zip.enc`).
    pub async fn restore_from_bytes(
        &self,
        bytes: Vec<u8>,
        options: RestoreOptions,
    ) -> std::result::Result<RestoreReport, ManagerError> {
        let store = Arc::clone(&self.store);
        let now = (self.clock)();
        let discard = self.discard_pending_confirm.clone();

        tokio::task::spawn_blocking(move || {
            restore::restore_from_bytes(&store, &bytes, options, now, discard.as_deref())
        })
        .await
        .map_err(|err| ManagerError::Io(format!("restore task failed: {err}")))?
        .map_err(ManagerError::Restore)
    }

    /// Reads a stored backup by filename from the active target and restores it.
    pub async fn restore_by_name(
        &self,
        name: &str,
        options: RestoreOptions,
    ) -> std::result::Result<RestoreReport, ManagerError> {
        let bytes = self.read_backup(name).await?;
        self.restore_from_bytes(bytes, options).await
    }

    /// Runs the background scheduled backup loop until `drain` signals `true`
    /// or [`Self::cancellation_token`] is cancelled.
    pub async fn run_scheduler(self: Arc<Self>, mut drain: watch::Receiver<bool>) {
        let _cancel_on_drop = self.cancel.clone().drop_guard();
        let deadline = SchedulerDeadlineGuard(&self.scheduler_deadline);
        deadline.publish(None);
        let mut last_spec = String::new();
        let mut next_due: Option<OffsetDateTime> = None;

        loop {
            if *drain.borrow() || self.cancel.is_cancelled() {
                break;
            }

            let settings = self.settings.load_full();
            let now = (self.clock)();

            if settings.enable {
                if last_spec != settings.schedule || next_due.is_none() {
                    last_spec = settings.schedule.clone();
                    next_due = validate::parse_schedule(&settings.schedule)
                        .ok()
                        .and_then(|sched| sched.next_after(now));
                    deadline.publish(next_due.map(|at| (last_spec.as_str(), at)));
                }

                if let Some(due) = next_due
                    && now >= due
                {
                    deadline.publish(None);
                    if let Err(err) = self.run_backup(BackupTrigger::Scheduled).await {
                        tracing::warn!(error = %err, "scheduled backup failed");
                    }
                    let after_run = (self.clock)();
                    next_due = validate::parse_schedule(&settings.schedule)
                        .ok()
                        .and_then(|sched| sched.next_after(after_run));
                    deadline.publish(next_due.map(|at| (last_spec.as_str(), at)));
                    continue;
                }
            } else if !last_spec.is_empty() {
                last_spec.clear();
                next_due = None;
                deadline.publish(None);
            }

            let wait_dur = match next_due {
                Some(due) if settings.enable => {
                    let delta = due - now;
                    if delta.is_negative() {
                        Duration::from_millis(50)
                    } else {
                        let secs = delta.whole_seconds().max(0) as u64;
                        let nanos = delta.subsec_nanoseconds().max(0) as u32;
                        Duration::new(secs, nanos).min(limits::SCHEDULER_TICK)
                    }
                }
                _ => limits::SCHEDULER_TICK,
            };

            tokio::select! {
                _ = self.cancel.cancelled() => break,
                changed = drain.changed() => {
                    if changed.is_err() || *drain.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(wait_dur) => {}
            }
        }

        self.cancel.cancel();
        let _guard = self.run_lock.lock().await;
    }

    fn emit_done_event(&self, entry: &BackupEntry, pruned: usize, trigger: BackupTrigger) {
        let Some(bus) = &self.events else {
            return;
        };
        let filename = entry.name.clone();
        let target = entry.target.as_str().to_string();
        let size = entry.size.to_string();
        let encrypted = entry.encrypted.to_string();
        let pruned_s = pruned.to_string();
        let trigger_s = trigger.as_str().to_string();

        bus.publish_with(move || {
            let mut ev = Event::new(Kind::BackupDone, "backup");
            ev.args = vec![("filename", filename.clone()), ("target", target.clone())];
            ev.fields = vec![
                ("filename", filename),
                ("target", target),
                ("size", size),
                ("encrypted", encrypted),
                ("pruned", pruned_s),
                ("trigger", trigger_s),
            ];
            ev
        });
    }

    fn emit_failed_event(&self, target: BackupTarget, trigger: BackupTrigger, error: &str) {
        let Some(bus) = &self.events else {
            return;
        };
        let target_s = target.as_str().to_string();
        let trigger_s = trigger.as_str().to_string();
        let err_s = error.to_string();

        bus.publish_with(move || {
            let mut ev = Event::new(Kind::BackupFailed, "backup");
            ev.args = vec![("target", target_s.clone()), ("error", err_s.clone())];
            ev.fields = vec![
                ("target", target_s),
                ("trigger", trigger_s),
                ("error", err_s),
            ];
            ev
        });
    }
}

fn apply_local_settings(
    settings: &mut Settings,
    update: LocalSettingsUpdate,
) -> std::result::Result<(), ManagerError> {
    if settings.target != BackupTarget::Local || settings.include_history {
        return Err(ManagerError::Conflict(
            "backup configuration no longer uses the supported local mode".into(),
        ));
    }
    if update
        .target
        .is_some_and(|target| target != BackupTarget::Local)
        || update.include_history == Some(true)
        || update
            .encrypt
            .is_some_and(|encrypt| encrypt != settings.encrypt)
        || update.password.is_some_and(|password| {
            !password.is_empty()
                && (password != limits::SECRET_MASK || settings.password.is_empty())
        })
        || update.mount_key.is_some_and(|key| !key.is_empty())
        || update.remote_dir.is_some_and(|dir| !dir.is_empty())
    {
        return Err(ManagerError::BadRequest(
            "backup encryption and destination must be managed separately".into(),
        ));
    }

    settings.enable = update.enable.unwrap_or(settings.enable);
    if let Some(schedule) = update.schedule {
        settings.schedule = schedule;
    }
    settings.keep_count = update.keep_count.unwrap_or(settings.keep_count);
    settings.keep_days = update.keep_days.unwrap_or(settings.keep_days);
    validate::normalize_settings(settings);
    let problems = validate::validate_settings(settings);
    if !problems.is_empty() {
        return Err(ManagerError::Validation(problems));
    }
    Ok(())
}

pub(crate) fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(unix)]
fn candidate_unavailable() -> ManagerError {
    ManagerError::NotFound("restore candidate is unavailable".into())
}

#[cfg(unix)]
fn local_restore_settings(bytes: &[u8]) -> Result<LocalAutomaticBackupPolicy, ManagerError> {
    let mut config: FileConfig = serde_json::from_slice(bytes)
        .map_err(|_| ManagerError::BadRequest("invalid backup settings".into()))?;
    validate::normalize_settings(&mut config.settings);
    if config.settings.target != BackupTarget::Local
        || !validate::validate_settings(&config.settings).is_empty()
    {
        return Err(ManagerError::BadRequest(
            "restore requires valid local backup settings".into(),
        ));
    }
    Ok(LocalAutomaticBackupPolicy {
        enable: config.settings.enable,
        policy: LocalBackupPolicy {
            schedule: config.settings.schedule,
            keep_count: config.settings.keep_count,
            keep_days: config.settings.keep_days,
        },
    })
}

#[cfg(unix)]
fn check_local_policy_snapshot(store: &ConfigStore, raw: &[u8]) -> Result<(), ManagerError> {
    if !store
        .raw_matches(CONFIG_NAME, Some(raw))
        .map_err(|_| ManagerError::Io("could not check restored backup policy".into()))?
    {
        return Err(ManagerError::Conflict(
            "backup settings have changed".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn lock_preflight_targets<'a>(
    downloads: &crate::download::LocalDownloads,
    path: &'a Path,
) -> Result<fg_config::confirm::RestoreGuard<'a>, ManagerError> {
    downloads.ensure_live_config_dir(path)?;
    let guard = fg_config::confirm::lock_for_restore(path)
        .map_err(|_| ManagerError::Conflict("configuration transaction unavailable".into()))?;
    downloads.ensure_live_config_dir(path)?;
    Ok(guard)
}

#[cfg(unix)]
fn check_preflight_password(password: &str) -> Result<(), ManagerError> {
    if password.is_empty() {
        return Err(RestoreError::PasswordRequired.into());
    }
    if password.len() > limits::MAX_PASSWORD_LEN {
        return Err(ManagerError::BadRequest(
            "backup password exceeds preflight size limit".into(),
        ));
    }
    Ok(())
}

fn map_fs_error(err: FsError) -> ManagerError {
    match err {
        FsError::NotFound(msg) => ManagerError::NotFound(msg),
        FsError::ReadOnly => ManagerError::Forbidden(
            "target storage mount is read-only and cannot accept backups".to_string(),
        ),
        FsError::Disabled(key) => {
            ManagerError::Forbidden(format!("target storage mount '{key}' is disabled"))
        }
        FsError::PathTraversal(msg) => ManagerError::BadRequest(msg),
        other => ManagerError::Io(other.to_string()),
    }
}

fn write_local_backup_atomic(
    backup_dir: &Path,
    filename: &str,
    data: &[u8],
    cancel: &CancellationToken,
) -> std::result::Result<(), String> {
    check_local_backup_dir(backup_dir)?;
    fsperm::mkdir_all(backup_dir, 0o700).map_err(|err| format!("create backups dir: {err}"))?;

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|err| format!("generate temp suffix: {err}"))?;
    let suffix = u64::from_be_bytes(rand_bytes);
    let tmp_path = backup_dir.join(format!(".{filename}.{suffix:016x}.tmp"));
    let final_path = backup_dir.join(filename);

    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|err| format!("stage local backup: {err}"))?;
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        if cancel.is_cancelled() {
            return Err(std::io::Error::other("backup runtime is draining"));
        }
        // The timestamp is only second-granular. Publishing must not replace
        // a completed backup when two runs finish under the same name.
        fs::hard_link(&tmp_path, &final_path)?;
        Ok(())
    })();
    let _ = fs::remove_file(&tmp_path);

    if let Err(err) = write_res {
        return Err(format!("write local backup '{filename}': {err}"));
    }
    Ok(())
}

fn prune_local_backups(
    backup_dir: &Path,
    policy: RetentionPolicy,
    now: OffsetDateTime,
) -> std::result::Result<usize, String> {
    check_local_backup_dir(backup_dir)?;
    let read_dir = match fs::read_dir(backup_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(format!("read backups dir for pruning: {err}")),
    };

    let mut candidates = Vec::new();
    for (index, item) in read_dir.enumerate() {
        if index >= limits::MAX_LOCAL_DIRECTORY_ENTRIES {
            return Err("backup directory has too many entries".to_string());
        }
        let entry = item.map_err(|err| format!("read backup entry: {err}"))?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if retention::parse_backup_timestamp(name).is_none() {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let created_at = retention::parse_backup_timestamp(name)
            .or_else(|| meta.modified().ok().map(OffsetDateTime::from))
            .unwrap_or(now);
        candidates.push(RetentionCandidate {
            name: name.to_string(),
            created_at,
        });
    }

    let to_prune = retention::select_to_prune(&candidates, policy, now);
    let mut pruned = 0usize;
    for old_name in to_prune {
        let path = backup_dir.join(&old_name);
        match fs::remove_file(&path) {
            Ok(()) => pruned += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("prune old backup '{old_name}': {err}")),
        }
    }
    Ok(pruned)
}

fn check_local_backup_dir(backup_dir: &Path) -> std::result::Result<(), String> {
    match fs::symlink_metadata(backup_dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err("backups must be a regular directory".to_string()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("inspect backups dir: {err}")),
    }
}

fn list_local_backups(
    backup_dir: &Path,
    include_digest: bool,
) -> std::result::Result<Vec<BackupEntry>, String> {
    check_local_backup_dir(backup_dir)?;
    let read_dir = match fs::read_dir(backup_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("read local backups dir: {err}")),
    };

    let mut entries = Vec::new();
    for (index, item) in read_dir.enumerate() {
        if index >= limits::MAX_LOCAL_DIRECTORY_ENTRIES {
            return Err("backup directory has too many entries".to_string());
        }
        let entry = item.map_err(|err| format!("read backup dir entry: {err}"))?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if !validate::is_valid_backup_filename(name) {
            continue;
        }
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|err| format!("stat backup '{name}': {err}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let sha256 = if include_digest {
            let bytes = fs::read(&path).map_err(|err| format!("read backup '{name}': {err}"))?;
            archive::sha256_hex(&bytes)
        } else {
            String::new()
        };
        let created_dt = retention::parse_backup_timestamp(name)
            .or_else(|| meta.modified().ok().map(OffsetDateTime::from))
            .unwrap_or_else(OffsetDateTime::now_utc);
        entries.push(BackupEntry {
            encrypted: name.ends_with(".enc"),
            name: name.to_string(),
            size: meta.len(),
            created_at: format_rfc3339(created_dt),
            sha256,
            target: BackupTarget::Local,
            archive_revision: None,
        });
    }

    entries.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.name.cmp(&a.name))
    });
    Ok(entries)
}

fn read_local_backup(path: &Path, name: &str) -> std::result::Result<Vec<u8>, ManagerError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ManagerError::NotFound(format!("backup '{name}' not found")));
        }
        Err(err) => return Err(ManagerError::Io(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ManagerError::BadRequest(format!(
            "backup '{name}' is not a regular file"
        )));
    }
    fs::read(path).map_err(|err| ManagerError::Io(err.to_string()))
}

fn delete_local_backup(path: &Path, name: &str) -> std::result::Result<(), ManagerError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ManagerError::NotFound(format!("backup '{name}' not found")));
        }
        Err(err) => return Err(ManagerError::Io(err.to_string())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ManagerError::BadRequest(format!(
            "backup '{name}' is not a regular file"
        )));
    }
    fs::remove_file(path).map_err(|err| ManagerError::Io(err.to_string()))
}
