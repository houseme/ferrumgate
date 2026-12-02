//! Save confirmation: after an administrator saves a configuration that
//! could cut off their own access, the change must be confirmed over a new
//! connection within a window, or it is rolled back to the archived
//! pre-save contents. The state file uses the upstream field names so the
//! same on-disk shape round-trips.

use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File, OpenOptions},
    hash::{BuildHasher, RandomState},
    io::{self, BufReader, Read, Seek, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail};
use fg_core::settings::{Settings, management_bind_address};
use hmac::{KeyInit, Mac, SimpleHmac};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};
use sha2::{Digest, Sha256};

use crate::{
    ConfigStore, MAX_BYTES, Saved, check_size, open_config, read_limited, same_contents, stage,
    sync_directory, validate_name,
};

/// The status file; it has no `.json` suffix so backups, history and the
/// declarative directory never pick it up.
pub(super) const STATE_FILE: &str = "pending-confirm.state";
/// Persistent lock identity must not change when a state file is replaced or removed.
const LOCK_FILE: &str = ".pending-confirm.lock";
const SETTINGS: &str = "ferrumgate";
const WEB: &str = "webservice";

/// Configurations eligible for guarded publication on the next restart.
#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GuardedConfig {
    #[default]
    Settings,
    Webservice,
    Portforward,
    Protoroute,
}

impl GuardedConfig {
    /// The guarded configuration name without its file extension.
    pub fn name(self) -> &'static str {
        match self {
            Self::Settings => SETTINGS,
            Self::Webservice => WEB,
            Self::Portforward => "portforward",
            Self::Protoroute => "protoroute",
        }
    }

    fn is_settings(&self) -> bool {
        *self == Self::Settings
    }
}
/// Confirmation window when the caller passes zero.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(90);
/// Minimum remaining window after a restart.
pub const BOOT_GRACE: Duration = Duration::from_secs(45);
/// Registrations that survived this many boots roll back unconditionally.
pub const MAX_BOOTS: u32 = 3;
/// A fresh management connection has at most this long to submit confirmation.
pub const CONFIRM_WINDOW: Duration = Duration::from_secs(10);

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_time(value: &SystemTime) -> bool {
    *value == SystemTime::UNIX_EPOCH
}

fn default_applied() -> SystemTime {
    SystemTime::UNIX_EPOCH
}

/// The persisted pending state; field names match the upstream file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingConfirm {
    pub id: String,
    pub created: SystemTime,
    pub deadline: SystemTime,
    /// The registered window in seconds; restarts re-time from it.
    pub timeout: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub wait_restart: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub rollback: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub hold: bool,
    #[serde(default = "default_applied", skip_serializing_if = "is_zero_time")]
    pub applied: SystemTime,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(default)]
    pub boots: u32,
    /// Configuration name → pre-save contents; `None` means the file did
    /// not exist before.
    pub files: BTreeMap<String, Option<String>>,
}

impl PendingConfirm {
    /// Keep an active window with at least `BOOT_GRACE` remaining.
    pub fn resumed_deadline(&self, now: SystemTime) -> SystemTime {
        self.deadline.max(now + BOOT_GRACE)
    }

    /// Whether the deadline has passed.
    pub fn expired(&self, now: SystemTime) -> bool {
        now >= self.deadline
    }
}

/// The result of a confirmation attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmResult {
    Confirmed,
    None,
    WaitRestart,
    RollingBack,
    Hold,
    Applying,
    Expired,
    Stale,
}

/// Outcome of cancelling a guarded save before its restart has taken effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardedRollback {
    None,
    Restored,
    Conflict,
}

/// Lifecycle phase of a current independent guarded candidate.
pub enum GuardedRollbackPhase {
    AwaitingRestart,
    AwaitingConfirmation,
    Expired,
}

/// Read-only projection for listing a guarded candidate.
pub struct GuardedRollbackSummary {
    pub config: GuardedConfig,
    pub phase: GuardedRollbackPhase,
    pub scheduled: bool,
    /// A restart was requested in the recorded state, regardless of daemon availability.
    pub restart_requested: bool,
}

impl ConfirmResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::None => "none",
            Self::WaitRestart => "waitRestart",
            Self::RollingBack => "rollingBack",
            Self::Hold => "hold",
            Self::Applying => "applying",
            Self::Expired => "expired",
            Self::Stale => "stale",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackReason {
    Timeout,
    Manual,
    Boots,
    ListenerBind,
}

impl RollbackReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Manual => "manual",
            Self::Boots => "boots",
            Self::ListenerBind => "listenerBind",
        }
    }
}

/// The startup verdict: files to restore (or delete for `None`), plus why.
pub struct Recovery {
    /// Configuration name → pre-save contents; `None` deletes the file.
    pub restore: BTreeMap<String, Option<String>>,
    pub rolled_back: Vec<String>,
    pub reason: Option<RollbackReason>,
    pub errors: Vec<String>,
    /// A pending state worth resuming after a successful start.
    pub resume: Option<PendingConfirm>,
    /// The deadline bound to the guarded state published by this recovery.
    pub guarded_runtime_deadline: Option<GuardedRuntimeDeadline>,
}

/// Reads a bounded, regular pending state file. A missing or unreadable
/// file is no pending change for callers of this best-effort reader.
pub fn read_state(dir: &Path) -> Option<PendingConfirm> {
    read_state_checked(dir)
        .ok()
        .flatten()
        .map(|state| state.pending)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredConfirm {
    #[serde(flatten)]
    pending: PendingConfirm,
    /// Exact bytes of a guarded save. A different on-disk value means
    /// the candidate was never published or has since been superseded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    guarded_settings: Option<String>,
    // Existing records omit this field and always guard ferrumgate.json.
    #[serde(default, skip_serializing_if = "GuardedConfig::is_settings")]
    guarded_config: GuardedConfig,
    #[serde(default, skip_serializing_if = "is_false")]
    manual_rollback: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    restart_requested: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    boot_limit_rollback: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    listener_bind_rollback: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuardedRollbackTrigger {
    Manual,
    RestartRequested,
    ListenerBindFailed,
}

fn read_state_checked(dir: &Path) -> Result<Option<StoredConfirm>> {
    let Some(file) = open_state(dir).context("open pending confirmation state")? else {
        return Ok(None);
    };
    let bytes = read_limited(file, MAX_BYTES).context("read pending confirmation state")?;
    parse_pending(&bytes).map(Some)
}

fn parse_pending(bytes: &[u8]) -> Result<StoredConfirm> {
    let stored: StoredConfirm = serde_json::from_slice(bytes).map_err(|error| {
        anyhow::anyhow!(
            "parse pending confirmation state at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    anyhow::ensure!(
        match stored.guarded_settings {
            None => stored.guarded_config.is_settings(),
            Some(_) =>
                stored.pending.files.len() == 1
                    && stored
                        .pending
                        .files
                        .contains_key(stored.guarded_config.name()),
        },
        "invalid guarded configuration registration"
    );
    Ok(stored)
}

fn matches_guarded(dir: &Path, config: GuardedConfig, expected: Option<&[u8]>) -> Result<bool> {
    let filename = match config {
        GuardedConfig::Settings => "ferrumgate.json",
        GuardedConfig::Webservice => "webservice.json",
        GuardedConfig::Portforward => "portforward.json",
        GuardedConfig::Protoroute => "protoroute.json",
    };
    match (open_config(&dir.join(filename))?, expected) {
        (Some(mut current), Some(bytes)) => {
            Ok(current.metadata()?.len() == bytes.len() as u64
                && same_contents(&mut current, bytes)?)
        }
        (None, None) => Ok(true),
        _ => Ok(false),
    }
}

/// The exact pending state observed when a confirmation connection begins.
/// Archived configuration is kept private to the store.
pub struct PendingGeneration {
    directory: PathBuf,
    bytes: Vec<u8>,
}

/// A deadline for one activated guarded settings generation.
#[derive(Clone)]
pub struct GuardedRuntimeDeadline {
    pub deadline: SystemTime,
    pub config: GuardedConfig,
    directory: Arc<Path>,
    digest: [u8; 32],
    state_size: u64,
    // Only the timer that published a rollback can retry its directory sync.
    unsynced_rollback: Option<[u8; 32]>,
}

impl GuardedRuntimeDeadline {
    /// The rollback was published at expiry and still needs a directory sync.
    pub fn has_unsynced_rollback(&self) -> bool {
        self.unsynced_rollback.is_some()
    }
}

impl PartialEq for GuardedRuntimeDeadline {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline
            && self.config == other.config
            && self.directory == other.directory
            && self.digest == other.digest
    }
}

impl Eq for GuardedRuntimeDeadline {}

impl PendingGeneration {
    fn authenticator(&self, key: &[u8]) -> SimpleHmac<sha2::Sha256> {
        let mut mac = SimpleHmac::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(b"ferrumgate-confirm-v1\0");
        mac.update(&self.bytes);
        mac
    }

    /// Derives an opaque, session-bound proof without publishing state bytes.
    pub fn proof(&self, key: &[u8]) -> [u8; 32] {
        self.authenticator(key).finalize().into_bytes().into()
    }

    pub fn matches_proof(&self, key: &[u8], proof: &[u8]) -> bool {
        self.authenticator(key).verify_slice(proof).is_ok()
    }

    fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }
}

impl ConfigStore {
    /// Archives the exact old settings before publishing an opt-in, restart-only
    /// candidate. Conflicting versions or a current pending change return `None`.
    /// An ordinary save can supersede a guarded candidate before another
    /// guarded save archives the new current settings.
    pub fn save_settings_wait_restart(
        &self,
        expected: Option<&[u8]>,
        replacement: &[u8],
        timeout: Duration,
    ) -> Result<Option<Saved>> {
        self.save_guarded_wait_restart(GuardedConfig::Settings, expected, replacement, timeout)
    }

    /// Registers and publishes an exact Web candidate under both writer locks.
    pub fn save_web_wait_restart(
        &self,
        expected: Option<&[u8]>,
        value: &impl Serialize,
        timeout: Duration,
    ) -> Result<Option<Saved>> {
        self.save_listener_wait_restart(GuardedConfig::Webservice, expected, value, timeout)
    }

    /// Records and publishes a restart-only listener candidate.
    pub fn save_listener_wait_restart(
        &self,
        config: GuardedConfig,
        expected: Option<&[u8]>,
        value: &impl Serialize,
        timeout: Duration,
    ) -> Result<Option<Saved>> {
        anyhow::ensure!(!config.is_settings(), "expected a listener configuration");
        let replacement = crate::serialize_config(config.name(), value)?;
        self.save_guarded_wait_restart(config, expected, &replacement, timeout)
    }

    fn save_guarded_wait_restart(
        &self,
        config: GuardedConfig,
        expected: Option<&[u8]>,
        replacement: &[u8],
        timeout: Duration,
    ) -> Result<Option<Saved>> {
        let name = config.name();
        check_size(name, replacement.len())?;
        // Always take the pending-state lock before the store lock. The
        // latter is the same lock used by normal settings writers.
        let _transaction = lock_state(self.dir(), true)?;
        let mut history = self.lock.lock().expect("config store lock poisoned");
        if !matches_guarded(self.dir(), config, expected)? {
            return Ok(None);
        }
        // Retain rollback intents for retries. Other guarded intents can
        // be compared with the exact persisted bytes checked above.
        if let Some(previous) = read_state_checked(self.dir())? {
            match previous.guarded_settings {
                Some(candidate)
                    if !previous.pending.rollback
                        && !matches_guarded(
                            self.dir(),
                            previous.guarded_config,
                            Some(candidate.as_bytes()),
                        )? => {}
                _ => return Ok(None),
            }
        }
        if expected == Some(replacement) {
            return Ok(Some(Saved { changed: false }));
        }
        let candidate =
            std::str::from_utf8(replacement).context("invalid configuration encoding")?;
        let original = expected
            .map(std::str::from_utf8)
            .transpose()
            .context("invalid previous configuration encoding")?;
        let mut pending = new_pending(
            BTreeMap::from([(name.to_owned(), original.map(str::to_owned))]),
            timeout,
            SystemTime::now(),
            true,
            None,
        )?;
        // A new guarded write must have a distinct id even when the clock
        // repeats. The token contains no bytes from the settings or archives.
        let nonce = RandomState::new().hash_one(&pending.id);
        pending.id.push_str(&format!("{nonce:016x}"));
        let state = StoredConfirm {
            pending,
            guarded_settings: Some(candidate.to_owned()),
            guarded_config: config,
            manual_rollback: false,
            restart_requested: false,
            boot_limit_rollback: false,
            listener_bind_rollback: false,
        };
        write_state_locked(self.dir(), &state)?;
        let result = self.write_locked(name, &self.path(name)?, replacement, &mut history);
        // A sync/prune error can happen after rename. Keep that registration
        // (or an indeterminate one) for the next startup to reconcile.
        if result.is_err()
            && matches_guarded(self.dir(), config, expected).is_ok_and(|matches| matches)
        {
            fs::remove_file(self.dir().join(STATE_FILE))
                .context("discard unpublished configuration")?;
            sync_directory(self.dir())?;
        }
        result.map(Some)
    }

    /// Restores a guarded settings save which has not yet taken effect.
    /// `publish` updates the caller's memory after the restored files are
    /// durable, before the pending record is removed. It must not use the store.
    pub fn rollback_settings_wait_restart(
        &self,
        expected_id: Option<&str>,
        publish: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> Result<GuardedRollback> {
        self.rollback_guarded_wait_restart(
            expected_id,
            Some(GuardedConfig::Settings),
            |_, saved| publish(saved),
        )
    }

    /// Cancels a staged write and publishes any affected in-memory settings.
    pub fn rollback_guarded_wait_restart(
        &self,
        expected_id: Option<&str>,
        expected_config: Option<GuardedConfig>,
        publish: impl FnOnce(GuardedConfig, Option<&str>) -> Result<()>,
    ) -> Result<GuardedRollback> {
        let dir = self.dir();
        let Some(_transaction) = lock_state(dir, false)? else {
            return Ok(if open_state(dir)?.is_none() {
                GuardedRollback::None
            } else {
                GuardedRollback::Conflict
            });
        };
        let Some(mut stored) = read_state_checked(dir)? else {
            return Ok(GuardedRollback::None);
        };
        if expected_id.is_some_and(|expected| expected != stored.pending.id) {
            return Ok(GuardedRollback::Conflict);
        }
        let Some(candidate) = stored.guarded_settings.as_deref() else {
            return Ok(GuardedRollback::Conflict);
        };
        let config = stored.guarded_config;
        if expected_config.is_some_and(|expected| expected != config)
            || !stored.pending.wait_restart
            || stored.pending.hold
            || stored.pending.applied != SystemTime::UNIX_EPOCH
        {
            return Ok(GuardedRollback::Conflict);
        }
        // Use the same lock order as registration and confirmation. Normal
        // settings writes cannot race the comparison, restore, or publication.
        let _settings = self.lock.lock().expect("config store lock poisoned");
        let name = config.name();
        let original = stored.pending.files[name].as_deref();
        let candidate_matches = matches_guarded(dir, config, Some(candidate.as_bytes()))?;
        if !candidate_matches
            && !(stored.pending.rollback
                && matches_guarded(dir, config, original.map(str::as_bytes))?)
        {
            return Ok(GuardedRollback::Conflict);
        }
        if !stored.pending.rollback {
            stored.pending.rollback = true;
            stored.manual_rollback = true;
            write_state_locked(dir, &stored).context("persist staged rollback")?;
        }
        if candidate_matches {
            let path = self.path(name)?;
            match original {
                Some(contents) => {
                    check_size(name, contents.len())?;
                    let staged = stage(dir, name, |file| file.write_all(contents.as_bytes()))?;
                    staged
                        .persist(&path)
                        .context("restore guarded configuration")?;
                }
                None => fs::remove_file(path).context("remove guarded configuration")?,
            }
        }
        sync_directory(dir).context("sync restored guarded configuration")?;
        publish(config, original)?;
        fs::remove_file(dir.join(STATE_FILE)).context("remove guarded state")?;
        sync_directory(dir).context("sync guarded state removal")?;
        Ok(GuardedRollback::Restored)
    }

    /// Captures the present generation from a bounded, regular state file.
    pub fn pending_generation(&self) -> Result<Option<PendingGeneration>> {
        open_state(self.dir())?
            .map(|file| {
                read_limited(file, MAX_BYTES).map(|bytes| PendingGeneration {
                    directory: self.dir().to_owned(),
                    bytes,
                })
            })
            .transpose()
            .context("read pending confirmation generation")
    }

    /// Schedules the observed independent guarded save for startup recovery.
    /// The CLI and a running service may use different store instances, so
    /// this only publishes intent. Recovery rechecks the candidate bytes.
    pub fn schedule_guarded_rollback(&self, expected: &PendingGeneration) -> Result<bool> {
        self.schedule_guarded_rollback_inner(
            expected,
            GuardedRollbackTrigger::Manual,
            SystemTime::now,
        )
    }

    /// Schedules rollback and asks a running Unix daemon to restart if it
    /// activated this exact independent guarded generation.
    pub fn schedule_guarded_restart(&self, expected: &PendingGeneration) -> Result<bool> {
        self.schedule_guarded_rollback_inner(
            expected,
            GuardedRollbackTrigger::RestartRequested,
            SystemTime::now,
        )
    }

    /// Latches recovery for the exact startup generation whose changed HTTP
    /// listener just failed to bind. Other guarded settings remain staged.
    pub fn schedule_guarded_listener_rollback(
        &self,
        expected: &GuardedRuntimeDeadline,
        failed_address: SocketAddr,
    ) -> Result<bool> {
        let Some((generation, stored)) =
            self.listener_rollback_generation(expected, GuardedConfig::Settings)?
        else {
            return Ok(false);
        };
        let candidate = stored
            .guarded_settings
            .as_deref()
            .expect("guarded candidate");
        let mut candidate: Settings = serde_json::from_str(candidate)
            .map_err(|_| anyhow::anyhow!("invalid guarded settings candidate"))?;
        let mut original: Settings = stored.pending.files[SETTINGS]
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| anyhow::anyhow!("invalid archived guarded settings"))?
            .unwrap_or_default();
        candidate.normalize();
        original.normalize();
        let current = management_bind_address(&candidate.listen).ok();
        let old = management_bind_address(&original.listen).ok();
        candidate.listen.clone_from(&original.listen);
        if current != Some(failed_address)
            || !failed_address.ip().is_loopback()
            || failed_address.port() == 0
            || candidate != original
            || !old.is_some_and(|old| {
                old != failed_address && old.ip().is_loopback() && old.port() != 0
            })
        {
            return Ok(false);
        }
        self.schedule_guarded_rollback_inner(
            &generation,
            GuardedRollbackTrigger::ListenerBindFailed,
            SystemTime::now,
        )
    }

    /// Records startup rollback for the exact data-plane generation that failed to bind.
    pub fn schedule_guarded_data_plane_rollback(
        &self,
        expected: &GuardedRuntimeDeadline,
    ) -> Result<bool> {
        if expected.config.is_settings() {
            return Ok(false);
        }
        let Some((generation, _)) = self.listener_rollback_generation(expected, expected.config)?
        else {
            return Ok(false);
        };
        self.schedule_guarded_rollback_inner(
            &generation,
            GuardedRollbackTrigger::ListenerBindFailed,
            SystemTime::now,
        )
    }

    fn listener_rollback_generation(
        &self,
        expected: &GuardedRuntimeDeadline,
        config: GuardedConfig,
    ) -> Result<Option<(PendingGeneration, StoredConfirm)>> {
        if expected.config != config || expected.directory.as_ref() != self.dir() {
            return Ok(None);
        }
        let Some(generation) = self.pending_generation()? else {
            return Ok(None);
        };
        let mut stored = parse_pending(&generation.bytes)?;
        if generation.digest() != expected.digest {
            // A retry can finish syncing its own rollback marker.
            if !stored.pending.rollback || !stored.listener_bind_rollback {
                return Ok(None);
            }
            stored.pending.rollback = false;
            stored.listener_bind_rollback = false;
            let original_digest: [u8; 32] =
                Sha256::digest(serde_json::to_vec_pretty(&stored)?).into();
            if original_digest != expected.digest {
                return Ok(None);
            }
        }
        Ok(guarded_runtime_candidate(&stored)
            .is_some()
            .then_some((generation, stored)))
    }

    fn schedule_guarded_rollback_inner(
        &self,
        expected: &PendingGeneration,
        trigger: GuardedRollbackTrigger,
        now: impl FnOnce() -> SystemTime,
    ) -> Result<bool> {
        let restart = trigger == GuardedRollbackTrigger::RestartRequested;
        let dir = self.dir();
        if expected.directory != dir {
            return Ok(false);
        }
        let Some(_transaction) = lock_state(dir, false)? else {
            return Ok(false);
        };
        let Some(mut file) = open_state(dir)? else {
            return Ok(false);
        };
        if file.metadata()?.len() != expected.bytes.len() as u64
            || !same_contents(&mut file, &expected.bytes)?
        {
            return Ok(false);
        }
        let mut stored = parse_pending(&expected.bytes)?;
        let Some(candidate) = stored.guarded_settings.as_deref() else {
            return Ok(false);
        };
        if stored.pending.hold || !valid_guarded_id(&stored.pending.id) {
            return Ok(false);
        }
        if restart
            && (guarded_runtime_candidate(&stored).is_none()
                || (stored.pending.rollback && !stored.manual_rollback))
        {
            return Ok(false);
        }
        let _settings = self.lock.lock().expect("config store lock poisoned");
        if !matches_guarded(dir, stored.guarded_config, Some(candidate.as_bytes()))? {
            return Ok(false);
        }
        // The write-lock wait and exact file comparison can cross the
        // deadline. A new online request must still be in its window now.
        if restart && !stored.restart_requested && stored.pending.expired(now()) {
            return Ok(false);
        }
        if !stored.pending.rollback || (restart && !stored.restart_requested) {
            stored.pending.rollback = true;
            stored.listener_bind_rollback = trigger == GuardedRollbackTrigger::ListenerBindFailed;
            stored.manual_rollback = !stored.listener_bind_rollback;
            stored.restart_requested = restart;
            publish_state_locked(dir, &stored, Some(file))
                .context("publish guarded rollback request")?;
        }
        sync_directory(dir).context("sync guarded rollback request")?;
        Ok(true)
    }

    /// Revalidates and syncs the CLI's restart request for the generation this
    /// process actually applied. The unmodified state needs only a stat.
    pub fn sync_guarded_restart_request(&self, expected: &GuardedRuntimeDeadline) -> Result<bool> {
        let dir = self.dir();
        if dir != expected.directory.as_ref() {
            return Ok(false);
        }
        // Setting the restart flag always lengthens the canonical state.
        match fs::symlink_metadata(dir.join(STATE_FILE)) {
            Ok(metadata) if metadata.is_file() && metadata.len() > expected.state_size => {}
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        let Some(_transaction) = lock_state(dir, false)? else {
            return Ok(false);
        };
        let Some(file) = open_state(dir)? else {
            return Ok(false);
        };
        let requested = read_limited(file, MAX_BYTES)?;
        let mut stored = parse_pending(&requested)?;
        if !stored.pending.rollback || !stored.manual_rollback || !stored.restart_requested {
            return Ok(false);
        }
        if serde_json::to_vec_pretty(&stored)? != requested {
            return Ok(false);
        }
        // Recovery published canonical bytes under the transaction lock.
        // Remove the request fields to check every other field against the
        // original startup generation, including the archived contents.
        stored.pending.rollback = false;
        stored.manual_rollback = false;
        stored.restart_requested = false;
        let digest: [u8; 32] = Sha256::digest(serde_json::to_vec_pretty(&stored)?).into();
        let Some(candidate) = guarded_runtime_candidate(&stored) else {
            return Ok(false);
        };
        if digest != expected.digest {
            return Ok(false);
        }
        let _settings = self.lock.lock().expect("config store lock poisoned");
        if !matches_guarded(dir, stored.guarded_config, Some(candidate))? {
            return Ok(false);
        }
        sync_directory(dir).context("sync guarded restart request")?;
        Ok(true)
    }

    /// Schedules a previously activated guarded settings save for startup
    /// recovery. The generation must still match at the time of publication.
    pub fn schedule_active_guarded_rollback(&self, expected_version: &str) -> Result<bool> {
        let Some(generation) = self.pending_generation()? else {
            return Ok(false);
        };
        let status: PendingStatus = serde_json::from_slice(&generation.bytes)?;
        if status.guarded_active_version().as_deref() != Some(expected_version) {
            return Ok(false);
        }
        self.schedule_guarded_rollback(&generation)
    }

    /// Captures offer metadata and the exact generation from the same read.
    pub fn pending_confirmation_offer(
        &self,
        now: SystemTime,
    ) -> Result<Option<(PendingStatus, PendingGeneration)>> {
        let Some(generation) = self.pending_generation()? else {
            return Ok(None);
        };
        let mut status: PendingStatus = serde_json::from_slice(&generation.bytes)?;
        if !status.is_applying(now)
            || (status.guarded_settings.is_some() && !status.is_standalone_guarded())
        {
            return Ok(None);
        }
        if status.guarded_settings.is_some() {
            let candidate: GuardedValue = serde_json::from_slice(&generation.bytes)?;
            let _settings = self.lock.lock().expect("config store lock poisoned");
            if !matches_guarded(
                self.dir(),
                candidate.guarded_config,
                Some(candidate.guarded_settings.as_bytes()),
            )? {
                return Ok(None);
            }
            status.guarded_candidate_matches = true;
        }
        Ok(Some((status, generation)))
    }

    /// Captures an exact deadline for the activated guarded settings session.
    /// The candidate must still be current, including when the deadline is due.
    pub fn guarded_runtime_deadline(&self) -> Result<Option<GuardedRuntimeDeadline>> {
        let dir = self.dir();
        let Some(_transaction) = lock_state(dir, false)? else {
            return Ok(None);
        };
        let Some(generation) = self.pending_generation()? else {
            return Ok(None);
        };
        let stored = parse_pending(&generation.bytes)?;
        if stored.pending.rollback {
            return Ok(None);
        }
        let Some(candidate) = guarded_runtime_candidate(&stored) else {
            return Ok(None);
        };
        let digest = generation.digest();
        let _settings = self.lock.lock().expect("config store lock poisoned");
        if !matches_guarded(dir, stored.guarded_config, Some(candidate))? {
            return Ok(None);
        }
        Ok(Some(GuardedRuntimeDeadline {
            deadline: stored.pending.deadline,
            config: stored.guarded_config,
            directory: generation.directory.into(),
            digest,
            state_size: generation.bytes.len() as u64,
            unsynced_rollback: None,
        }))
    }

    /// Durably latches rollback when the exact guarded generation expired.
    /// Startup recovery restores the archived contents on the next start.
    pub fn latch_guarded_expiry(
        &self,
        expected: &mut GuardedRuntimeDeadline,
        now: impl FnOnce() -> SystemTime,
    ) -> Result<bool> {
        self.latch_guarded_expiry_with_sync(expected, now, sync_directory)
    }

    fn latch_guarded_expiry_with_sync(
        &self,
        expected: &mut GuardedRuntimeDeadline,
        now: impl FnOnce() -> SystemTime,
        sync: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<bool> {
        let dir = self.dir();
        if dir != expected.directory.as_ref() {
            return Ok(false);
        }
        let Some(_transaction) = lock_state(dir, false)? else {
            return Ok(false);
        };
        let Some(generation) = self.pending_generation()? else {
            return Ok(false);
        };
        let digest = generation.digest();
        let retry = expected.unsynced_rollback == Some(digest);
        if digest != expected.digest && !retry {
            return Ok(false);
        }
        let mut stored = parse_pending(&generation.bytes)?;
        let Some(candidate) = guarded_runtime_candidate(&stored) else {
            return Ok(false);
        };
        if stored.pending.deadline != expected.deadline || stored.pending.rollback != retry {
            return Ok(false);
        }
        // Serialize with normal settings writes from the byte check through
        // the durable update, taking the pending transaction lock first.
        let _settings = self.lock.lock().expect("config store lock poisoned");
        if !matches_guarded(dir, stored.guarded_config, Some(candidate))?
            || (!retry && !stored.pending.expired(now()))
        {
            return Ok(false);
        }
        let published = if retry {
            None
        } else {
            stored.pending.rollback = true;
            Some(
                publish_state_locked(dir, &stored, None)
                    .context("publish expired guarded settings rollback")?,
            )
        };
        if let Err(error) = sync(dir) {
            if let Some(published) = published {
                expected.unsynced_rollback = Some(Sha256::digest(&published).into());
            }
            return Err(error).context("sync expired guarded settings rollback");
        }
        expected.unsynced_rollback = None;
        Ok(true)
    }

    /// Confirms only the captured generation using the server's socket accept time.
    pub fn confirm_pending(
        &self,
        expected: &PendingGeneration,
        accepted_at: SystemTime,
    ) -> Result<ConfirmResult> {
        self.confirm_pending_at(expected, accepted_at, SystemTime::now)
    }

    fn confirm_pending_at(
        &self,
        expected: &PendingGeneration,
        accepted_at: SystemTime,
        now: impl FnOnce() -> SystemTime,
    ) -> Result<ConfirmResult> {
        if expected.directory != self.dir() {
            return Ok(ConfirmResult::Stale);
        }
        // Confirmation never creates a lock or state file, even for a
        // legacy pending state left by a writer that did not use locking.
        let Some(_transaction) = lock_state(self.dir(), false)? else {
            return Ok(ConfirmResult::Stale);
        };
        let Some(mut file) = open_state(self.dir())? else {
            return Ok(ConfirmResult::None);
        };
        if file.metadata()?.len() != expected.bytes.len() as u64
            || !same_contents(&mut file, &expected.bytes)?
        {
            return Ok(ConfirmResult::Stale);
        }
        let stored = parse_pending(&expected.bytes)?;
        let _settings = if let Some(candidate) = stored.guarded_settings.as_deref() {
            let lock = self.lock.lock().expect("config store lock poisoned");
            if !matches_guarded(
                self.dir(),
                stored.guarded_config,
                Some(candidate.as_bytes()),
            )? {
                return Ok(ConfirmResult::Stale);
            }
            Some(lock)
        } else {
            None
        };
        let pending = stored.pending;
        if pending.rollback {
            return Ok(ConfirmResult::RollingBack);
        }
        if pending.hold {
            return Ok(ConfirmResult::Hold);
        }
        if pending.wait_restart {
            return Ok(ConfirmResult::WaitRestart);
        }
        // Sample the clock after comparison, even if a concurrent writer or
        // blocking worker delayed this attempt.
        let now = now();
        if pending.expired(now) {
            return Ok(ConfirmResult::Expired);
        }
        if pending.applied == SystemTime::UNIX_EPOCH
            || pending.applied < pending.created
            || accepted_at <= pending.applied
            || now
                .duration_since(accepted_at)
                .map_or(true, |age| age >= CONFIRM_WINDOW)
        {
            return Ok(ConfirmResult::Applying);
        }
        drop(file);
        fs::remove_file(self.dir().join(STATE_FILE)).context("remove confirmed state")?;
        sync_directory(self.dir()).context("sync confirmed state removal")?;
        Ok(ConfirmResult::Confirmed)
    }
}

fn guarded_runtime_candidate(stored: &StoredConfirm) -> Option<&[u8]> {
    let pending = &stored.pending;
    let candidate = stored.guarded_settings.as_deref()?;
    // parse_pending already requires exactly the matching archive.
    (!pending.wait_restart
        && !pending.hold
        && valid_guarded_id(&pending.id)
        && !is_zero_time(&pending.applied)
        && pending.applied >= pending.created
        && pending.applied < pending.deadline)
        .then_some(candidate.as_bytes())
}

/// Only the lifecycle fields needed by the management status response.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingStatus {
    #[serde(default)]
    id: String,
    created: Option<SystemTime>,
    pub deadline: SystemTime,
    #[serde(default)]
    pub wait_restart: bool,
    #[serde(default)]
    pub rollback: bool,
    #[serde(default)]
    manual_rollback: bool,
    #[serde(default)]
    restart_requested: bool,
    #[serde(default)]
    pub hold: bool,
    #[serde(default = "default_applied")]
    applied: SystemTime,
    #[serde(default)]
    boots: u32,
    guarded_settings: Option<IgnoredAny>,
    #[serde(default)]
    guarded_config: GuardedConfig,
    #[serde(skip)]
    guarded_candidate_matches: bool,
    files: StatusFiles,
}

impl PendingStatus {
    /// An applied generation within its current confirmation window.
    pub fn is_applying(&self, now: SystemTime) -> bool {
        !self.wait_restart
            && !self.rollback
            && !self.hold
            && !is_zero_time(&self.applied)
            && self.created.is_some_and(|created| self.applied >= created)
            && self.applied < now
            && now < self.deadline
    }

    /// Whether the observed generation can advertise a confirmation offer.
    pub fn can_offer_confirmation(&self, now: SystemTime) -> bool {
        self.is_applying(now) && (self.guarded_settings.is_none() || self.guarded_candidate_matches)
    }

    /// The version of a guarded change awaiting first activation.
    pub fn guarded_restart_id(&self) -> Option<&str> {
        (self.wait_restart
            && !self.rollback
            && is_zero_time(&self.applied)
            && self.is_standalone_guarded())
        .then_some(self.id.as_str())
    }

    fn guarded_active_id(&self) -> Option<&str> {
        (!self.wait_restart
            && !is_zero_time(&self.applied)
            && self.created.is_some_and(|created| self.applied >= created)
            && self.applied < self.deadline
            && self.is_standalone_guarded())
        .then_some(self.id.as_str())
    }

    fn guarded_active_version(&self) -> Option<String> {
        let id = self.guarded_active_id()?;
        // The save ID survives re-arming. Bind this version to the active
        // window and boot count, keeping retries after a rollback latch valid.
        let mut digest = Sha256::new();
        digest.update(b"ferrumgate-active-rollback-v1\0");
        digest.update(id.as_bytes());
        digest.update(self.boots.to_be_bytes());
        for time in [self.applied, self.deadline] {
            digest.update(
                time.duration_since(SystemTime::UNIX_EPOCH)
                    .ok()?
                    .as_nanos()
                    .to_be_bytes(),
            );
        }
        let mut version = [0; 16];
        version.copy_from_slice(&digest.finalize()[..16]);
        Some(format!("{:032x}", u128::from_be_bytes(version)))
    }

    /// The activated candidate can be rolled back while its exact configuration
    /// remains current, even after its confirmation deadline has elapsed.
    pub fn active_rollback_id(&self) -> Option<String> {
        if !self.guarded_candidate_matches {
            return None;
        }
        self.guarded_active_version()
    }

    fn is_standalone_guarded(&self) -> bool {
        !self.hold
            && self.guarded_settings.is_some()
            && !self.files.has_other
            && self.modules().eq([self.guarded_config.name()])
            && valid_guarded_id(&self.id)
    }

    pub fn modules(&self) -> impl Iterator<Item = &'static str> {
        [
            ("ferrumgate", self.files.ferrumgate),
            ("portforward", self.files.portforward),
            ("protoroute", self.files.protoroute),
            ("webservice", self.files.webservice),
        ]
        .into_iter()
        .filter_map(|(name, present)| present.then_some(name))
    }
}

/// Validates a generated guarded version, including precondition-less saves
/// written by earlier versions of the daemon.
pub fn valid_guarded_id(id: &str) -> bool {
    (16..=48).contains(&id.len())
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Default)]
struct StatusFiles {
    ferrumgate: bool,
    portforward: bool,
    protoroute: bool,
    webservice: bool,
    has_other: bool,
}

impl<'de> Deserialize<'de> for StatusFiles {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Ferrumgate,
            Portforward,
            Protoroute,
            Webservice,
            #[serde(other)]
            Unknown,
        }

        struct FilesVisitor;

        impl<'de> Visitor<'de> for FilesVisitor {
            type Value = StatusFiles;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("archived configuration files")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut files = StatusFiles::default();
                while let Some((file, _)) = map.next_entry::<Field, IgnoredAny>()? {
                    let (name, present) = match file {
                        Field::Ferrumgate => (SETTINGS, &mut files.ferrumgate),
                        Field::Portforward => ("portforward", &mut files.portforward),
                        Field::Protoroute => ("protoroute", &mut files.protoroute),
                        Field::Webservice => ("webservice", &mut files.webservice),
                        Field::Unknown => {
                            files.has_other = true;
                            continue;
                        }
                    };
                    if std::mem::replace(present, true) {
                        return Err(de::Error::duplicate_field(name));
                    }
                }
                Ok(files)
            }
        }

        deserializer.deserialize_map(FilesVisitor)
    }
}

/// Reads only bounded, regular pending-state files and skips archived
/// configuration contents during decoding.
pub fn read_status(dir: &Path) -> Result<Option<PendingStatus>> {
    open_state(dir)?.map(decode_status).transpose()
}

impl ConfigStore {
    /// Observes a current guarded candidate without acquiring the pending-state
    /// transaction lock or opening any file for writing.
    pub fn guarded_rollback_summary(
        &self,
        now: SystemTime,
    ) -> Result<Option<GuardedRollbackSummary>> {
        let Some(mut file) = open_state(self.dir())? else {
            return Ok(None);
        };
        let status: PendingStatus = decode_status(&mut file)?;
        if !status.is_standalone_guarded() {
            return Ok(None);
        }
        let active = status.guarded_active_id().is_some();
        let phase = if status.wait_restart && is_zero_time(&status.applied) {
            GuardedRollbackPhase::AwaitingRestart
        } else if active {
            if now >= status.deadline {
                GuardedRollbackPhase::Expired
            } else {
                GuardedRollbackPhase::AwaitingConfirmation
            }
        } else {
            return Ok(None);
        };
        Ok(self
            .guarded_candidate_matches(file)?
            .then_some(GuardedRollbackSummary {
                config: status.guarded_config,
                phase,
                scheduled: status.rollback,
                restart_requested: cfg!(unix)
                    && active
                    && status.rollback
                    && status.manual_rollback
                    && status.restart_requested,
            }))
    }

    /// Reads the current management status. A superseded, unactivated
    /// guarded candidate is inactive. An activated candidate keeps its
    /// lifecycle status and requires a current settings match to confirm.
    pub fn confirmation_status(&self) -> Result<Option<PendingStatus>> {
        let Some(mut file) = open_state(self.dir())? else {
            return Ok(None);
        };
        let mut status: PendingStatus = decode_status(&mut file)?;
        let awaiting_restart = status.guarded_restart_id().is_some();
        if awaiting_restart || status.guarded_active_id().is_some() {
            let matches = self.guarded_candidate_matches(file)?;
            if awaiting_restart && !matches {
                return Ok(None);
            }
            status.guarded_candidate_matches = matches;
        }
        Ok(Some(status))
    }

    fn guarded_candidate_matches(&self, mut file: File) -> Result<bool> {
        // Decode the candidate from the very same state file generation,
        // without decoding any archived configuration.
        file.rewind()?;
        let candidate: GuardedValue = decode_status(file)?;
        let _settings = self.lock.lock().expect("config store lock poisoned");
        matches_guarded(
            self.dir(),
            candidate.guarded_config,
            Some(candidate.guarded_settings.as_bytes()),
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GuardedValue {
    guarded_settings: String,
    #[serde(default)]
    guarded_config: GuardedConfig,
}

fn decode_status<T: DeserializeOwned>(file: impl Read) -> Result<T> {
    let mut reader = BufReader::new(file.take(MAX_BYTES as u64 + 1));
    let status = serde_json::from_reader(&mut reader)?;
    if reader.get_ref().limit() == 0 {
        bail!("pending state exceeds the status size limit");
    }
    Ok(status)
}

fn open_state(dir: &Path) -> Result<Option<File>> {
    let path = dir.join(STATE_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => bail!("expected a regular pending state file"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES as u64 {
        bail!("invalid pending state file");
    }
    Ok(Some(file))
}

fn lock_state(dir: &Path, create: bool) -> Result<Option<File>> {
    let path = dir.join(LOCK_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => bail!("expected a regular pending-state lock file"),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let lock = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = lock.metadata()?;
    anyhow::ensure!(metadata.is_file(), "invalid pending-state lock file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        anyhow::ensure!(
            metadata.nlink() == 1 && metadata.mode() & 0o077 == 0,
            "pending-state lock must be a private regular file"
        );
    }
    lock.try_lock().context("pending-state transaction busy")?;
    Ok(Some(lock))
}

/// Writes the state atomically through the same directory as the store's
/// saves, keeping the file out of `.json` globbing.
pub fn write_state(dir: &Path, state: &PendingConfirm) -> Result<()> {
    let _transaction = lock_state(dir, true)?;
    write_state_locked(dir, state).map(drop)
}

fn write_state_locked(dir: &Path, state: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = publish_state_locked(dir, state, None)?;
    sync_directory(dir)?;
    Ok(bytes)
}

fn publish_state_locked(
    dir: &Path,
    state: &impl Serialize,
    preserve_owner: Option<File>,
) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec_pretty(state)?;
    let path = dir.join(STATE_FILE);
    anyhow::ensure!(
        bytes.len() <= MAX_BYTES,
        "pending state exceeds the size limit"
    );
    let temp = stage(dir, "pending-confirm", |file| {
        file.write_all(&bytes)?;
        #[cfg(unix)]
        if let Some(previous) = &preserve_owner {
            use rustix::{
                fs::{fchown, fstat},
                process::{Gid, Uid},
            };
            let previous = fstat(previous)?;
            let staged = fstat(&*file)?;
            if (previous.st_uid, previous.st_gid) != (staged.st_uid, staged.st_gid) {
                fchown(
                    file,
                    Some(Uid::from_raw(previous.st_uid)),
                    Some(Gid::from_raw(previous.st_gid)),
                )?;
            }
        }
        Ok(())
    })?;
    drop(preserve_owner);
    temp.persist(path).context("publish pending state")?;
    Ok(bytes)
}

fn remove_state(dir: &Path) -> Result<bool> {
    match fs::remove_file(dir.join(STATE_FILE)) {
        Ok(()) => {
            sync_directory(dir).context("sync discarded pending state")?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("remove discarded pending state"),
    }
}

/// Runs at startup before any configuration is loaded. `rollback` set, an
/// expired active deadline, or `boots` reaching the cap each restore the
/// archived contents. A deferred window starts on this boot.
pub fn recover(dir: &Path, now: SystemTime) -> Result<Recovery> {
    recover_with_sync(dir, now, sync_directory)
}

fn recover_with_sync(
    dir: &Path,
    now: SystemTime,
    sync: impl Fn(&Path) -> io::Result<()>,
) -> Result<Recovery> {
    let _transaction = lock_state(dir, true)?;
    let empty = || Recovery {
        restore: BTreeMap::new(),
        rolled_back: Vec::new(),
        reason: None,
        errors: Vec::new(),
        resume: None,
        guarded_runtime_deadline: None,
    };
    let Some(mut stored) = read_state_checked(dir)? else {
        return Ok(empty());
    };
    let guarded_already_restored = if let Some(candidate) = stored.guarded_settings.as_deref()
        && !matches_guarded(dir, stored.guarded_config, Some(candidate.as_bytes()))?
    {
        // A previous recovery may have restored the exact archive before
        // syncing the directory. Keep the rollback record until that is durable.
        let original = stored.pending.files[stored.guarded_config.name()]
            .as_deref()
            .map(str::as_bytes);
        if !stored.pending.rollback || !matches_guarded(dir, stored.guarded_config, original)? {
            fs::remove_file(dir.join(STATE_FILE))
                .context("discard superseded guarded configuration")?;
            sync_directory(dir)?;
            return Ok(empty());
        }
        true
    } else {
        false
    };
    let pending = &mut stored.pending;
    let deferred = pending.wait_restart || pending.hold;
    let activation = if pending.wait_restart {
        now
    } else {
        pending.applied
    };
    // A guarded activation earlier than registration can neither be
    // confirmed nor arm a running deadline. Recover before loading it.
    let unusable_guarded_window =
        stored.guarded_settings.is_some() && !pending.hold && activation < pending.created;
    let reason = if pending.rollback && stored.manual_rollback {
        Some(RollbackReason::Manual)
    } else if pending.rollback && stored.boot_limit_rollback {
        Some(RollbackReason::Boots)
    } else if pending.rollback && stored.listener_bind_rollback {
        Some(RollbackReason::ListenerBind)
    } else if pending.rollback || unusable_guarded_window || (!deferred && pending.expired(now)) {
        Some(RollbackReason::Timeout)
    } else if pending.boots >= MAX_BOOTS - 1 {
        Some(RollbackReason::Boots)
    } else {
        None
    };
    let Some(reason) = reason else {
        pending.boots += 1;
        if deferred {
            pending.wait_restart = false;
            pending.hold = false;
            pending.applied = now;
            if pending.timeout == 0 {
                pending.timeout = DEFAULT_TIMEOUT.as_secs();
            }
            pending.deadline = now
                .checked_add(Duration::from_secs(pending.timeout))
                .context("pending confirmation timeout exceeds supported time range")?;
        } else {
            pending.deadline = pending.resumed_deadline(now);
        }
        let bytes = write_state_locked(dir, &stored)?;
        // Arm the timer from the exact published generation without releasing
        // and reacquiring the pending-state lock.
        let guarded_runtime_deadline =
            guarded_runtime_candidate(&stored).map(|_| GuardedRuntimeDeadline {
                deadline: stored.pending.deadline,
                config: stored.guarded_config,
                directory: Arc::from(dir),
                digest: Sha256::digest(&bytes).into(),
                state_size: bytes.len() as u64,
                unsynced_rollback: None,
            });
        return Ok(Recovery {
            restore: BTreeMap::new(),
            rolled_back: Vec::new(),
            reason: None,
            errors: Vec::new(),
            resume: Some(stored.pending),
            guarded_runtime_deadline,
        });
    };
    for name in pending.files.keys() {
        validate_name(name).context("validate pending rollback configuration name")?;
    }
    if !pending.rollback {
        // Publish the decision before touching any config so a retry
        // keeps the original cause after a partial restore.
        pending.rollback = true;
        stored.boot_limit_rollback = reason == RollbackReason::Boots;
        write_state_locked(dir, &stored).context("persist startup confirmation rollback")?;
    }
    let pending = stored.pending;
    if !guarded_already_restored {
        for (name, contents) in &pending.files {
            let path = dir.join(format!("{name}.json"));
            match contents {
                Some(contents) => {
                    check_size(name, contents.len())?;
                    let staged = stage(dir, name, |file| file.write_all(contents.as_bytes()))
                        .with_context(|| format!("stage rollback configuration {name}"))?;
                    staged
                        .persist(&path)
                        .with_context(|| format!("restore configuration {name}"))?;
                }
                None => {
                    if let Err(error) = fs::remove_file(&path)
                        && error.kind() != io::ErrorKind::NotFound
                    {
                        return Err(error).with_context(|| format!("remove configuration {name}"));
                    }
                }
            }
        }
    }
    // Keep the rollback state until all per-file replacements and deletions
    // are durable. A failed recovery can safely repeat them on the next boot.
    sync(dir).context("sync recovered configuration files")?;
    fs::remove_file(dir.join(STATE_FILE)).context("remove recovered pending state")?;
    sync(dir).context("sync recovered pending state removal")?;
    Ok(Recovery {
        restore: BTreeMap::new(),
        rolled_back: pending.files.into_keys().collect(),
        reason: Some(reason),
        errors: pending.errors,
        resume: None,
        guarded_runtime_deadline: None,
    })
}

/// Discards the pending change: the caller restored configuration from a
/// backup or history version, which is an explicit user choice.
pub fn discard(dir: &Path) {
    if let Ok(Some(_transaction)) = lock_state(dir, true) {
        let _ = remove_state(dir);
    }
}

/// Serializes an explicit restore with pending state updates. Keep the guard
/// during the restore and discard the old state only after the writes succeed.
pub struct RestoreGuard<'a> {
    dir: &'a Path,
    _transaction: File,
}

/// Acquires the pending-state transaction before creating a restore snapshot.
/// Checks the file envelope without parsing or allocating its archived content.
pub fn lock_for_restore(dir: &Path) -> Result<RestoreGuard<'_>> {
    let transaction = lock_state(dir, true)?.context("missing pending-state transaction")?;
    open_state(dir).context("inspect pending state before restore")?;
    Ok(RestoreGuard {
        dir,
        _transaction: transaction,
    })
}

impl RestoreGuard<'_> {
    /// Durably removes the previous pending state before releasing the lock.
    pub fn discard(self) -> Result<bool> {
        remove_state(self.dir)
    }
}

/// Marks the state for rollback on the next start; `errors` records what
/// went wrong while the change was live.
pub fn request_rollback(dir: &Path, errors: Vec<String>) -> Result<()> {
    anyhow::ensure!(
        request_rollback_matching(dir, errors, |_| true)?,
        "没有待确认的变更"
    );
    Ok(())
}

/// Latches rollback only for a pending batch, preserving unrelated saves
/// and any previous rollback decision.
pub fn request_hold_rollback(dir: &Path) -> Result<bool> {
    request_rollback_matching(dir, Vec::new(), |state| {
        state.pending.hold && !state.pending.rollback && state.guarded_settings.is_none()
    })
}

fn request_rollback_matching(
    dir: &Path,
    errors: Vec<String>,
    eligible: impl FnOnce(&StoredConfirm) -> bool,
) -> Result<bool> {
    let _transaction = lock_state(dir, true)?;
    let Some(mut stored) = read_state_checked(dir)? else {
        return Ok(false);
    };
    if !eligible(&stored) {
        return Ok(false);
    }
    stored.pending.rollback = true;
    stored.pending.errors = errors;
    write_state_locked(dir, &stored)?;
    Ok(true)
}

/// Registers a new pending change or merges into the running one; merging
/// keeps the first pre-save contents and restarts the window after any
/// pending restart requirement is satisfied.
pub fn begin(
    dir: &Path,
    files: BTreeMap<String, Option<String>>,
    timeout: Duration,
    now: SystemTime,
) -> Result<PendingConfirm> {
    register(dir, files, timeout, now, false)
}

/// Registers the restart-required settings path, merging with any existing
/// pending change and starting the window on the next boot.
pub fn begin_wait_restart(
    dir: &Path,
    files: BTreeMap<String, Option<String>>,
    timeout: Duration,
    now: SystemTime,
) -> Result<()> {
    register(dir, files, timeout, now, true).map(|_| ())
}

fn register(
    dir: &Path,
    files: BTreeMap<String, Option<String>>,
    timeout: Duration,
    now: SystemTime,
    wait_restart: bool,
) -> Result<PendingConfirm> {
    let _transaction = lock_state(dir, true)?;
    let previous = read_state_checked(dir)?;
    anyhow::ensure!(
        !previous
            .as_ref()
            .is_some_and(|state| state.guarded_settings.is_some()),
        "guarded settings confirmation already pending"
    );
    let pending = new_pending(
        files,
        timeout,
        now,
        wait_restart,
        previous.map(|state| state.pending),
    )?;
    write_state_locked(dir, &pending)?;
    Ok(pending)
}

fn new_pending(
    files: BTreeMap<String, Option<String>>,
    timeout: Duration,
    now: SystemTime,
    wait_restart: bool,
    previous: Option<PendingConfirm>,
) -> Result<PendingConfirm> {
    anyhow::ensure!(
        !previous.as_ref().is_some_and(|state| state.rollback),
        "pending confirmation rollback in progress"
    );
    let wait_restart = wait_restart || previous.as_ref().is_some_and(|state| state.wait_restart);
    let timeout = if timeout.is_zero() {
        DEFAULT_TIMEOUT
    } else {
        timeout
    };
    let (deadline, applied) = if wait_restart {
        (now, SystemTime::UNIX_EPOCH)
    } else {
        (
            now.checked_add(timeout)
                .context("pending confirmation timeout exceeds supported time range")?,
            now,
        )
    };
    Ok(match previous {
        Some(mut previous) => {
            // Retain the original archived contents, even across a reboot.
            for (name, contents) in files {
                previous.files.entry(name).or_insert(contents);
            }
            PendingConfirm {
                deadline,
                timeout: timeout.as_secs(),
                wait_restart,
                hold: false,
                applied,
                ..previous
            }
        }
        None => PendingConfirm {
            id: format!(
                "{:016x}",
                now.duration_since(SystemTime::UNIX_EPOCH)?.as_nanos()
            ),
            created: now,
            deadline,
            timeout: timeout.as_secs(),
            wait_restart,
            rollback: false,
            hold: false,
            applied,
            errors: Vec::new(),
            boots: 0,
            files,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_proofs_bind_the_exact_generation_and_session() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let now = SystemTime::now();
        let created = now - Duration::from_secs(2);
        let mut pending = begin(
            dir.path(),
            [(String::from("webservice"), None)].into_iter().collect(),
            DEFAULT_TIMEOUT,
            created,
        )?;
        pending.applied = SystemTime::UNIX_EPOCH;
        write_state(dir.path(), &pending)?;
        assert!(store.pending_confirmation_offer(now)?.is_none());
        pending.applied = created + Duration::from_secs(1);
        write_state(dir.path(), &pending)?;
        let (_, original) = store.pending_confirmation_offer(now)?.context("offer")?;
        let proof = original.proof(b"first session");
        assert!(original.matches_proof(b"first session", &proof));
        assert!(!original.matches_proof(b"second session", &proof));

        pending.deadline += Duration::from_secs(1);
        write_state(dir.path(), &pending)?;
        let (_, changed) = store
            .pending_confirmation_offer(now)?
            .context("changed offer")?;
        assert!(!changed.matches_proof(b"first session", &proof));
        assert!(
            store
                .pending_confirmation_offer(pending.deadline)?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn mixed_guarded_archive_does_not_advertise_confirmation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let dir = directory.path();
        let store = ConfigStore::open(dir)?;
        let candidate = "{\"disabledModules\":[\"ddns\"]}\n";
        store.write_raw(SETTINGS, candidate.as_bytes())?;
        let now = SystemTime::now();
        let pending = new_pending(
            BTreeMap::from([(SETTINGS.to_owned(), None), ("webservice".to_owned(), None)]),
            DEFAULT_TIMEOUT,
            now - Duration::from_secs(2),
            false,
            None,
        )?;
        let mut stored = StoredConfirm {
            pending,
            guarded_settings: Some(candidate.to_owned()),
            guarded_config: GuardedConfig::Settings,
            manual_rollback: false,
            restart_requested: false,
            boot_limit_rollback: false,
            listener_bind_rollback: false,
        };

        for allowed in [false, true] {
            if allowed {
                stored.guarded_settings = None;
            }
            {
                let _transaction = lock_state(dir, true)?;
                write_state_locked(dir, &stored)?;
            }
            let before = fs::read(dir.join(STATE_FILE))?;
            let status = store.confirmation_status()?.context("lifecycle status")?;
            assert!(status.is_applying(now));
            assert_eq!(status.can_offer_confirmation(now), allowed);
            assert_eq!(store.pending_confirmation_offer(now)?.is_some(), allowed);
            assert_eq!(fs::read(dir.join(STATE_FILE))?, before);
            assert_eq!(
                store.load_raw(SETTINGS)?.as_deref(),
                Some(candidate.as_bytes())
            );
        }
        Ok(())
    }

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    #[test]
    fn expired_guarded_listener_restore_is_bound_to_the_published_bytes() -> Result<()> {
        for (config, superseded) in [
            (GuardedConfig::Webservice, false),
            (GuardedConfig::Webservice, true),
            (GuardedConfig::Portforward, false),
            (GuardedConfig::Portforward, true),
            (GuardedConfig::Protoroute, false),
            (GuardedConfig::Protoroute, true),
        ] {
            let name = config.name();
            let directory = tempfile::tempdir()?;
            let store = ConfigStore::open(directory.path())?;
            let dir = store.dir();
            let original = b"{ \"listeners\": [] }\n";
            let replacement = serde_json::json!({"listeners":[{"key":"candidate"}]});
            let newer = b"{ \"listeners\": [{\"key\":\"newer\"}] }\n";
            store.write_raw(SETTINGS, b"{}\n")?;
            store.write_raw(name, original)?;
            assert!(
                store
                    .save_listener_wait_restart(
                        config,
                        Some(original),
                        &replacement,
                        DEFAULT_TIMEOUT
                    )?
                    .context("guarded candidate write was rejected")?
                    .changed
            );
            let staged = store
                .confirmation_status()?
                .context("staged listener status")?;
            assert!(staged.guarded_restart_id().is_some());
            assert_eq!(staged.modules().collect::<Vec<_>>(), [name]);
            let mut armed = recover(dir, SystemTime::now() + Duration::from_secs(1))?
                .guarded_runtime_deadline
                .context("listener activation did not arm confirmation")?;
            assert!(armed.config == config);
            if superseded {
                store.write_raw(name, newer)?;
            }
            let deadline = armed.deadline;
            assert_eq!(
                store.latch_guarded_expiry(&mut armed, || deadline)?,
                !superseded
            );
            let recovered = recover(dir, deadline)?;
            let expected = if superseded {
                assert!(recovered.reason.is_none());
                newer.as_slice()
            } else {
                assert_eq!(recovered.reason, Some(RollbackReason::Timeout));
                assert_eq!(recovered.rolled_back, [name]);
                original.as_slice()
            };
            assert_eq!(store.load_raw(name)?.as_deref(), Some(expected));
            assert_eq!(
                store.load_raw(SETTINGS)?.as_deref(),
                Some(b"{}\n".as_slice())
            );
            assert!(read_state(dir).is_none());
        }
        Ok(())
    }

    fn files() -> BTreeMap<String, Option<String>> {
        BTreeMap::from([("ddns".to_owned(), Some("{\"previous\":true}\n".to_owned()))])
    }

    #[test]
    fn scheduled_guarded_rollback_checks_the_exact_state_and_settings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{\"language\":\"en\"}\n";
        let first = b"{\"language\":\"zh\"}\n";
        let newer = b"{\"language\":\"de\"}\n";
        store.write_raw(SETTINGS, original)?;
        store
            .save_settings_wait_restart(Some(original), first, DEFAULT_TIMEOUT)?
            .context("register first candidate")?;
        let selected = store.pending_generation()?.context("first generation")?;

        store.write_raw(SETTINGS, newer)?;
        assert!(!store.schedule_guarded_rollback(&selected)?);
        assert_eq!(fs::read(dir.path().join(STATE_FILE))?, selected.bytes);

        store
            .save_settings_wait_restart(Some(newer), first, DEFAULT_TIMEOUT)?
            .context("register the same candidate against the newer original")?;
        let current = store.pending_generation()?.context("new generation")?;
        assert!(!store.schedule_guarded_rollback(&selected)?);
        assert_eq!(fs::read(dir.path().join(STATE_FILE))?, current.bytes);

        assert!(store.schedule_guarded_rollback(&current)?);
        let latched = store.pending_generation()?.context("latched generation")?;
        assert!(store.schedule_guarded_rollback(&latched)?);
        assert_eq!(fs::read(dir.path().join(STATE_FILE))?, latched.bytes);
        assert_eq!(store.load_raw(SETTINGS)?.as_deref(), Some(first.as_slice()));
        let recovery = recover(dir.path(), SystemTime::now())?;
        assert_eq!(recovery.rolled_back, [SETTINGS]);
        assert_eq!(recovery.reason, Some(RollbackReason::Manual));
        assert_eq!(store.load_raw(SETTINGS)?.as_deref(), Some(newer.as_slice()));
        Ok(())
    }

    #[test]
    fn active_rollback_version_changes_on_recovery_and_keeps_same_boot_retries() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let original = b"{\"disabledModules\":[]}\n";
        let candidate = b"{\"disabledModules\":[\"ddns\"]}\n";
        store.write_raw(SETTINGS, original)?;
        store.save_settings_wait_restart(Some(original), candidate, DEFAULT_TIMEOUT)?;
        let staged = read_state(store.dir()).context("staged guarded settings")?;
        let first = recover(store.dir(), staged.created)?
            .resume
            .context("activated guarded settings")?;
        let first_version = store
            .confirmation_status()?
            .and_then(|status| status.active_rollback_id())
            .context("first active rollback version")?;

        let second = recover(store.dir(), first.applied + Duration::from_secs(1))?
            .resume
            .context("re-armed guarded settings")?;
        assert_eq!(first.id, second.id);
        assert_eq!(first.applied, second.applied);
        assert_eq!(first.deadline, second.deadline);
        let current_version = store
            .confirmation_status()?
            .and_then(|status| status.active_rollback_id())
            .context("current active rollback version")?;
        assert_ne!(first_version, current_version);
        assert!(valid_guarded_id(&current_version));

        let before = fs::read(store.dir().join(STATE_FILE))?;
        assert!(!store.schedule_active_guarded_rollback(&first_version)?);
        assert_eq!(fs::read(store.dir().join(STATE_FILE))?, before);
        assert!(store.schedule_active_guarded_rollback(&current_version)?);
        let latched = fs::read(store.dir().join(STATE_FILE))?;
        assert!(store.schedule_active_guarded_rollback(&current_version)?);
        assert_eq!(fs::read(store.dir().join(STATE_FILE))?, latched);
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(candidate.as_slice())
        );
        Ok(())
    }

    #[test]
    fn guarded_listener_rollback_requires_the_failed_address_and_startup_generation() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{ \"listen\" : \"127.0.0.1:16680\" }\n";
        let candidate = b"{\"listen\":\"127.0.0.1:16681\"}\n";
        let old_address = "127.0.0.1:16680".parse()?;
        let candidate_address = "127.0.0.1:16681".parse()?;
        store.write_raw(SETTINGS, original)?;
        store
            .save_settings_wait_restart(Some(original), candidate, DEFAULT_TIMEOUT)?
            .context("stage listener")?;
        let first = recover(store.dir(), SystemTime::now())?
            .guarded_runtime_deadline
            .context("first startup generation")?;
        let next = recover(store.dir(), SystemTime::now())?
            .guarded_runtime_deadline
            .context("second startup generation")?;
        assert!(!store.schedule_guarded_listener_rollback(&first, candidate_address)?);
        assert!(!store.schedule_guarded_listener_rollback(&next, old_address)?);
        assert!(store.schedule_guarded_listener_rollback(&next, candidate_address)?);
        assert!(store.schedule_guarded_listener_rollback(&next, candidate_address)?);
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(candidate.as_slice())
        );
        let restored = recover(store.dir(), SystemTime::now())?;
        assert_eq!(restored.reason, Some(RollbackReason::ListenerBind));
        assert_eq!(restored.rolled_back, [SETTINGS]);
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(original.as_slice())
        );
        Ok(())
    }

    #[test]
    fn guarded_restart_checks_deadline_after_locking_the_current_settings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{\"disabledModules\":[]}\n";
        let candidate = b"{\"disabledModules\":[\"webservice\"]}\n";
        store.write_raw(SETTINGS, original)?;
        store
            .save_settings_wait_restart(Some(original), candidate, DEFAULT_TIMEOUT)?
            .context("register guarded save")?;
        let running = recover(store.dir(), SystemTime::now())?
            .resume
            .context("activate guarded settings")?;
        let observed = store.pending_generation()?.context("active generation")?;
        let trigger = GuardedRollbackTrigger::RestartRequested;
        assert!(
            !store.schedule_guarded_rollback_inner(&observed, trigger, || {
                assert!(matches!(
                    store.lock.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                running.deadline
            })?
        );
        assert_eq!(fs::read(store.dir().join(STATE_FILE))?, observed.bytes);
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(candidate.as_slice())
        );

        assert!(
            store.schedule_guarded_rollback_inner(&observed, trigger, || {
                running.deadline - Duration::from_nanos(1)
            })?
        );
        let scheduled = store.pending_generation()?.context("latched restart")?;
        assert!(
            store.schedule_guarded_rollback_inner(&scheduled, trigger, || {
                running.deadline + Duration::from_secs(1)
            })?
        );
        assert_eq!(fs::read(store.dir().join(STATE_FILE))?, scheduled.bytes);
        Ok(())
    }

    #[test]
    fn guarded_restart_requires_the_startup_generation_and_current_settings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{ \"disabledModules\" : [] }\n";
        let candidate = b"{\"disabledModules\":[\"webservice\"]}\n";
        store.write_raw(SETTINGS, original)?;
        store
            .save_settings_wait_restart(Some(original), candidate, DEFAULT_TIMEOUT)?
            .context("register guarded settings")?;
        let staged = store.pending_generation()?.context("staged generation")?;
        assert!(!store.schedule_guarded_restart(&staged)?);

        let first = recover(store.dir(), SystemTime::now())?
            .guarded_runtime_deadline
            .context("first activated generation")?;
        let active = recover(store.dir(), SystemTime::now())?
            .guarded_runtime_deadline
            .context("current activated generation")?;
        assert!(!store.schedule_guarded_restart(&staged)?);
        assert!(!store.sync_guarded_restart_request(&active)?);
        let observed = store.pending_generation()?.context("active generation")?;
        assert!(store.schedule_guarded_rollback(&observed)?);
        assert!(!store.sync_guarded_restart_request(&active)?);
        let scheduled = store.pending_generation()?.context("scheduled rollback")?;
        assert!(store.schedule_guarded_restart(&scheduled)?);
        assert!(!store.sync_guarded_restart_request(&first)?);
        assert!(store.sync_guarded_restart_request(&active)?);
        let requested = store.pending_generation()?.context("scheduled restart")?;
        assert!(store.schedule_guarded_restart(&requested)?);
        assert_eq!(
            store
                .pending_generation()?
                .context("retried restart")?
                .bytes,
            requested.bytes
        );

        // The daemon only accepts the exact canonical request written by the
        // scheduler. Unmodeled fields or formatting changes fail closed.
        let mut altered = requested.bytes.clone();
        altered.push(b'\n');
        fs::write(dir.path().join(STATE_FILE), altered)?;
        assert!(!store.sync_guarded_restart_request(&active)?);
        fs::write(dir.path().join(STATE_FILE), &requested.bytes)?;

        let newer = b"{\"language\":\"en\"}\n";
        store.write_raw(SETTINGS, newer)?;
        assert!(!store.sync_guarded_restart_request(&active)?);
        let recovery = recover(store.dir(), SystemTime::now())?;
        assert!(recovery.rolled_back.is_empty());
        assert_eq!(store.load_raw(SETTINGS)?.as_deref(), Some(newer.as_slice()));
        Ok(())
    }

    #[test]
    fn guarded_startup_retries_restored_archive_sync_before_removing_state() -> Result<()> {
        let replaced = b"{\"language\":\"en\"}\n";
        let candidate = b"{\"language\":\"zh\"}\n";
        for original in [Some(replaced.as_slice()), None] {
            let dir = tempfile::tempdir()?;
            let store = ConfigStore::open(dir.path())?;
            if let Some(bytes) = original {
                store.write_raw(SETTINGS, bytes)?;
            }
            store
                .save_settings_wait_restart(original, candidate, DEFAULT_TIMEOUT)?
                .context("guarded settings save")?;
            let observed = store.pending_generation()?.context("guarded candidate")?;
            assert!(store.schedule_guarded_rollback(&observed)?);
            let state = dir.path().join(STATE_FILE);
            let latched = fs::read(&state)?;

            let error = recover_with_sync(store.dir(), SystemTime::now(), |_| {
                assert_eq!(
                    store
                        .load_raw(SETTINGS)
                        .expect("read restored archive")
                        .as_deref(),
                    original
                );
                Err(io::Error::other("injected directory sync failure"))
            })
            .err()
            .context("restore should await a successful directory sync")?;
            assert_eq!(error.to_string(), "sync recovered configuration files");
            assert_eq!(fs::read(&state)?, latched);

            let syncs = std::cell::Cell::new(0);
            let recovered = recover_with_sync(store.dir(), SystemTime::now(), |dir| {
                match syncs.get() {
                    0 => assert_eq!(fs::read(&state)?, latched),
                    1 => assert!(!state.exists()),
                    _ => panic!("unexpected additional directory sync"),
                }
                syncs.set(syncs.get() + 1);
                sync_directory(dir)
            })?;
            assert_eq!(syncs.get(), 2);
            assert_eq!(recovered.reason, Some(RollbackReason::Manual));
            assert_eq!(recovered.rolled_back, [SETTINGS]);
            assert_eq!(store.load_raw(SETTINGS)?.as_deref(), original);
            assert!(!state.exists());
        }
        Ok(())
    }

    #[test]
    fn guarded_settings_register_exact_bytes_and_rollback_after_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{ \"disabledModules\" : [] }\n";
        let proposal = b"{\"disabledModules\":[\"ddns\"]}\n";
        store.write_raw(SETTINGS, original)?;
        assert!(
            store
                .save_settings_wait_restart(None, proposal, DEFAULT_TIMEOUT)?
                .is_none()
        );
        assert!(read_state(dir.path()).is_none());
        assert!(
            store
                .save_settings_wait_restart(Some(original), proposal, DEFAULT_TIMEOUT)?
                .is_some_and(|save| save.changed)
        );
        assert!(
            store
                .save_settings_wait_restart(Some(proposal), original, DEFAULT_TIMEOUT)?
                .is_none()
        );
        let armed = read_state(dir.path()).expect("guarded registration");
        assert!(armed.wait_restart);
        assert_eq!(
            read_status(dir.path())?
                .as_ref()
                .and_then(PendingStatus::guarded_restart_id),
            Some(armed.id.as_str())
        );
        assert_eq!(
            armed.files[SETTINGS].as_deref().map(str::as_bytes),
            Some(original.as_slice())
        );
        let running = recover(dir.path(), armed.created)?
            .resume
            .expect("armed after restart");
        assert!(!running.wait_restart);
        assert!(
            read_status(dir.path())?
                .as_ref()
                .and_then(PendingStatus::guarded_restart_id)
                .is_none()
        );
        assert_eq!(
            store.rollback_settings_wait_restart(Some(&armed.id), |_| {
                panic!("activated settings must stay")
            })?,
            GuardedRollback::Conflict
        );
        let rolled_back = recover(dir.path(), running.deadline)?;
        assert_eq!(rolled_back.rolled_back, [SETTINGS]);
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(original.as_slice())
        );
        assert!(read_state(dir.path()).is_none());
        Ok(())
    }

    #[test]
    fn guarded_recovery_rejects_activation_before_registration() -> Result<()> {
        const ORIGINAL: &[u8] = b"{ \"disabledModules\" : [] }\n";
        const CANDIDATE: &[u8] = b"{\"disabledModules\":[\"ddns\"]}\n";

        for already_activated in [false, true] {
            let directory = tempfile::tempdir()?;
            let dir = directory.path();
            let store = ConfigStore::open(dir)?;
            store.write_raw(SETTINGS, ORIGINAL)?;
            assert!(
                store
                    .save_settings_wait_restart(Some(ORIGINAL), CANDIDATE, DEFAULT_TIMEOUT)?
                    .is_some_and(|save| save.changed)
            );
            let mut stored = read_state_checked(dir)?.context("guarded registration")?;
            let registered = stored.pending.created;
            let earlier = registered - Duration::from_secs(1);
            if already_activated {
                // Older processes could publish an activation from a clock
                // set earlier than the save, but never confirm or arm it.
                stored.pending.wait_restart = false;
                stored.pending.applied = earlier;
                stored.pending.deadline = earlier + DEFAULT_TIMEOUT;
                stored.pending.boots = 1;
                let _transaction = lock_state(dir, true)?;
                write_state_locked(dir, &stored)?;
            }

            let boot = if already_activated {
                registered
            } else {
                earlier
            };
            let recovery = recover(dir, boot)?;
            assert_eq!(recovery.reason, Some(RollbackReason::Timeout));
            assert_eq!(recovery.rolled_back, [SETTINGS]);
            assert!(recovery.resume.is_none());
            assert_eq!(store.load_raw(SETTINGS)?.as_deref(), Some(ORIGINAL));
            assert!(read_state_checked(dir)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn guarded_runtime_expiry_latches_only_the_observed_generation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        assert!(store.guarded_runtime_deadline()?.is_none());
        assert!(!dir.path().join(LOCK_FILE).exists());
        let original = b"{ \"disabledModules\" : [] }\n";
        let proposal = b"{\"disabledModules\":[\"ddns\"]}\n";
        store.write_raw(SETTINGS, original)?;
        store.save_settings_wait_restart(Some(original), proposal, DEFAULT_TIMEOUT)?;
        let deferred = read_state(dir.path()).context("waiting restart")?;
        assert!(store.guarded_runtime_deadline()?.is_none());

        let recovered = recover(store.dir(), deferred.created)?;
        let started = recovered.resume.context("activated guarded settings")?;
        let mut expected = recovered
            .guarded_runtime_deadline
            .context("armed deadline")?;
        assert_eq!(expected.deadline, started.deadline);
        {
            let _transaction = lock_state(store.dir(), false)?.context("pending-state lock")?;
            let busy = store
                .guarded_runtime_deadline()
                .err()
                .context("a second deadline lookup cannot reacquire the lock")?;
            assert!(matches!(
                busy.downcast_ref::<std::fs::TryLockError>(),
                Some(std::fs::TryLockError::WouldBlock)
            ));
        }
        assert!(!store.latch_guarded_expiry(&mut expected, || {
            started.deadline - Duration::from_secs(1)
        })?);
        assert_eq!(read_state(dir.path()), Some(started.clone()));

        // Re-arming on another boot keeps the ID and deadline, but changes
        // the persisted generation, so the old timer must not latch it.
        let recovered = recover(store.dir(), started.applied + Duration::from_secs(1))?;
        let resumed = recovered.resume.context("later guarded generation")?;
        assert_eq!(resumed.id, started.id);
        assert_eq!(resumed.deadline, started.deadline);
        assert!(!store.latch_guarded_expiry(&mut expected, || resumed.deadline)?);
        assert_eq!(read_state(dir.path()), Some(resumed.clone()));

        let mut active = recovered
            .guarded_runtime_deadline
            .context("resumed deadline")?;
        let deadline = active.deadline;
        assert!(store.latch_guarded_expiry(&mut active, || deadline)?);
        let mut latched = resumed;
        latched.rollback = true;
        assert_eq!(read_state(dir.path()), Some(latched));
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(proposal.as_slice())
        );
        assert!(store.guarded_runtime_deadline()?.is_none());
        assert!(!store.latch_guarded_expiry(&mut active, || deadline)?);
        let rollback = recover(dir.path(), deadline - Duration::from_secs(1))?;
        assert_eq!(rollback.reason, Some(RollbackReason::Timeout));
        assert!(rollback.guarded_runtime_deadline.is_none());
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(original.as_slice())
        );
        assert!(read_state(dir.path()).is_none());
        Ok(())
    }

    #[test]
    fn guarded_runtime_expiry_retries_only_its_unsynced_rollback() -> Result<()> {
        enum Change {
            None,
            Settings,
            State,
        }

        for change in [Change::None, Change::Settings, Change::State] {
            let directory = tempfile::tempdir()?;
            let dir = directory.path();
            let store = ConfigStore::open(dir)?;
            let original = b"{\"disabledModules\":[]}\n";
            let candidate = b"{\"disabledModules\":[\"ddns\"]}\n";
            store.write_raw(SETTINGS, original)?;
            store.save_settings_wait_restart(Some(original), candidate, DEFAULT_TIMEOUT)?;
            let deferred = read_state(dir).context("waiting restart")?;
            let active = recover(dir, deferred.created)?
                .resume
                .context("activated guarded settings")?;
            let generation = store.pending_generation()?.context("active generation")?;
            let mut expected = store
                .guarded_runtime_deadline()?
                .context("armed deadline")?;
            let mut attempt = expected.clone();

            let error = store
                .latch_guarded_expiry_with_sync(
                    &mut attempt,
                    || active.deadline,
                    |_| Err(io::Error::other("fixture directory sync failure")),
                )
                .expect_err("the directory sync was interrupted after publishing");
            assert_eq!(error.to_string(), "sync expired guarded settings rollback");
            let mut stored = read_state_checked(dir)?.context("published rollback")?;
            assert!(stored.pending.rollback);
            assert!(attempt.has_unsynced_rollback());

            let fresh = active.applied + Duration::from_secs(1);
            assert!(fresh < active.deadline);
            assert_eq!(
                store.confirm_pending_at(&generation, fresh, || fresh)?,
                ConfirmResult::Stale
            );
            let latched = store.pending_generation()?.context("latched generation")?;
            assert_eq!(
                store.confirm_pending_at(&latched, fresh, || fresh)?,
                ConfirmResult::RollingBack
            );
            assert!(!store.latch_guarded_expiry(&mut expected, || active.deadline)?);

            match change {
                Change::None => {}
                Change::Settings => {
                    store.write_raw(SETTINGS, original)?;
                }
                Change::State => {
                    stored.pending.boots += 1;
                    let _transaction = lock_state(dir, false)?.context("guarded lock")?;
                    write_state_locked(dir, &stored)?;
                }
            }

            // A clock correction after publishing must not delay the sync.
            let completed = store.latch_guarded_expiry(&mut attempt, || fresh)?;
            assert_eq!(completed, matches!(change, Change::None));
            assert!(!store.latch_guarded_expiry(&mut attempt, || active.deadline)?);
            if completed {
                assert!(!attempt.has_unsynced_rollback());
                assert_eq!(recover(dir, active.deadline)?.rolled_back, [SETTINGS]);
                assert_eq!(
                    store.load_raw(SETTINGS)?.as_deref(),
                    Some(original.as_slice())
                );
            }
        }
        Ok(())
    }

    #[test]
    fn guarded_runtime_expiry_ignores_a_confirmed_generation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let proposal = b"{\"disabledModules\":[\"ddns\"]}\n";
        store.save_settings_wait_restart(None, proposal, DEFAULT_TIMEOUT)?;
        let deferred = read_state(dir.path()).context("waiting restart")?;
        let started = recover(dir.path(), deferred.created)?
            .resume
            .context("activated guarded settings")?;
        let mut expected = store
            .guarded_runtime_deadline()?
            .context("armed deadline")?;
        let pending = store.pending_generation()?.context("observed generation")?;
        let fresh = started.applied + Duration::from_secs(1);
        assert_eq!(
            store.confirm_pending_at(&pending, fresh, || fresh)?,
            ConfirmResult::Confirmed
        );
        assert!(!store.latch_guarded_expiry(&mut expected, || started.deadline)?);
        assert!(read_state(dir.path()).is_none());
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(proposal.as_slice())
        );
        Ok(())
    }

    #[test]
    fn guarded_rollback_retries_after_restored_bytes_and_preserves_a_newer_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{ \"disabledModules\" : [] }\n";
        let candidate = b"{\"disabledModules\":[\"ddns\"]}\n";
        store.write_raw(SETTINGS, original)?;
        store.save_settings_wait_restart(Some(original), candidate, DEFAULT_TIMEOUT)?;
        let newer = b"{\"language\":\"zh\"}\n";
        store.write_raw(SETTINGS, newer)?;
        assert_eq!(
            store.rollback_settings_wait_restart(None, |_| panic!("a newer file must stay"))?,
            GuardedRollback::Conflict
        );
        assert_eq!(store.load_raw(SETTINGS)?.as_deref(), Some(newer.as_slice()));
        assert!(!read_state(dir.path()).unwrap().rollback);
        store.write_raw(SETTINGS, candidate)?;
        assert!(
            store
                .rollback_settings_wait_restart(None, |_| bail!("synthetic publication failure"))
                .is_err()
        );
        assert!(read_state(dir.path()).unwrap().rollback);
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(original.as_slice())
        );
        assert!(
            store
                .save_settings_wait_restart(Some(original), newer, DEFAULT_TIMEOUT)?
                .is_none(),
            "the rollback must remain available for publication retry"
        );
        assert_eq!(
            store.rollback_settings_wait_restart(None, |contents| {
                assert_eq!(contents.map(str::as_bytes), Some(original.as_slice()));
                Ok(())
            })?,
            GuardedRollback::Restored
        );
        assert!(read_state(dir.path()).is_none());
        assert_eq!(
            store.rollback_settings_wait_restart(None, |_| panic!("nothing was pending"))?,
            GuardedRollback::None
        );
        Ok(())
    }

    #[test]
    fn guarded_startup_recovery_resyncs_restored_bytes() -> Result<()> {
        for original in [Some(b"{ \"disabledModules\" : [] }\n".as_slice()), None] {
            let dir = tempfile::tempdir()?;
            let store = ConfigStore::open(dir.path())?;
            let candidate = b"{\"disabledModules\":[\"ddns\"]}\n";
            if let Some(original) = original {
                store.write_raw(SETTINGS, original)?;
            }
            store
                .save_settings_wait_restart(original, candidate, DEFAULT_TIMEOUT)?
                .context("guarded settings staged")?;
            let staged = read_state(dir.path()).context("guarded settings staged")?;
            let active = recover(dir.path(), staged.created)?
                .resume
                .context("activated guarded settings")?;
            assert!(!active.wait_restart);
            let generation = store.pending_generation()?.context("active generation")?;
            assert!(store.schedule_guarded_rollback(&generation)?);
            let state = dir.path().join(STATE_FILE);
            let bytes = fs::read(&state)?;

            // The first attempt restores the archive. The second starts with those
            // bytes already visible. Neither can remove the unsynced rollback record.
            for _ in 0..2 {
                let result = recover_with_sync(dir.path(), SystemTime::now(), |directory| {
                    assert_eq!(fs::read(&state)?, bytes);
                    assert_eq!(
                        fs::read(directory.join("ferrumgate.json")).ok().as_deref(),
                        original
                    );
                    Err(io::Error::other("injected recovery sync failure"))
                });
                assert!(result.is_err());
                assert_eq!(fs::read(&state)?, bytes);
            }

            let recovered = recover(dir.path(), SystemTime::now())?;
            assert_eq!(recovered.reason, Some(RollbackReason::Manual));
            assert_eq!(recovered.rolled_back, [SETTINGS]);
            assert_eq!(store.load_raw(SETTINGS)?.as_deref(), original);
            assert!(!state.exists());
        }
        Ok(())
    }

    #[test]
    fn guarded_startup_recovery_keeps_cancel_reason() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let candidate = b"{\"disabledModules\":[\"ddns\"]}\n";
        store
            .save_settings_wait_restart(None, candidate, DEFAULT_TIMEOUT)?
            .context("guarded settings staged")?;
        let pending = read_state_checked(dir.path())?.context("staged settings state")?;
        assert!(
            store
                .rollback_settings_wait_restart(Some(&pending.pending.id), |_| {
                    bail!("injected in-memory publication failure")
                })
                .is_err()
        );
        let recovery = recover(dir.path(), SystemTime::now())?;
        assert_eq!(recovery.reason, Some(RollbackReason::Manual));
        assert_eq!(recovery.rolled_back, [SETTINGS]);
        assert!(store.load_raw(SETTINGS)?.is_none());
        assert!(read_state_checked(dir.path())?.is_none());
        Ok(())
    }

    #[test]
    fn guarded_startup_recovery_preserves_a_different_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{ }\n";
        let candidate = b"{\"disabledModules\":[\"ddns\"]}\n";
        store.write_raw(SETTINGS, original)?;
        store
            .save_settings_wait_restart(Some(original), candidate, DEFAULT_TIMEOUT)?
            .context("guarded settings staged")?;
        let generation = store.pending_generation()?.context("staged generation")?;
        assert!(store.schedule_guarded_rollback(&generation)?);
        let replacement = b"{}\n";
        store.write_raw(SETTINGS, replacement)?;

        let outcome = recover(dir.path(), SystemTime::now())?;
        assert!(outcome.rolled_back.is_empty());
        assert!(outcome.reason.is_none());
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(replacement.as_slice())
        );
        assert!(read_state_checked(dir.path())?.is_none());
        Ok(())
    }

    #[test]
    fn guarded_settings_never_restore_over_superseding_writes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let proposal = b"{\"disabledModules\":[\"ddns\"]}\n";
        store.save_settings_wait_restart(None, proposal, DEFAULT_TIMEOUT)?;
        let armed = read_state(dir.path()).expect("guarded registration");
        let running = recover(dir.path(), armed.created)?
            .resume
            .expect("armed after restart");
        let mut expiry = store
            .guarded_runtime_deadline()?
            .context("armed deadline")?;
        let captured = store.pending_generation()?.expect("captured generation");
        // An ordinary save is deliberately allowed to supersede a guarded save.
        let replacement = b"{\"language\":\"zh\"}\n";
        store.write_raw(SETTINGS, replacement)?;
        let fresh = running.applied + Duration::from_secs(1);
        let status = store.confirmation_status()?.context("activated status")?;
        assert!(status.is_applying(fresh));
        assert!(!status.can_offer_confirmation(fresh));
        assert!(store.guarded_runtime_deadline()?.is_none());
        assert!(!store.latch_guarded_expiry(&mut expiry, || running.deadline)?);
        assert_eq!(read_state(dir.path()).as_ref(), Some(&running));
        assert_eq!(
            store.confirm_pending_at(&captured, fresh, || fresh)?,
            ConfirmResult::Stale
        );
        assert!(
            recover(dir.path(), running.deadline)?
                .rolled_back
                .is_empty()
        );
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(replacement.as_slice())
        );
        assert!(read_state(dir.path()).is_none());
        Ok(())
    }

    #[test]
    fn guarded_settings_can_register_after_being_superseded() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let proposal = b"{\"disabledModules\":[\"ddns\"]}\n";
        let replacement = b"{ \"language\":\"zh\" }\n";
        let next_proposal = b"{\"language\":\"zh\",\"disabledModules\":[\"ddns\"]}\n";
        store.save_settings_wait_restart(None, proposal, DEFAULT_TIMEOUT)?;
        let first_id = read_state(dir.path()).expect("first registration").id;
        store.write_raw(SETTINGS, replacement)?;

        let state_path = dir.path().join(STATE_FILE);
        let superseded = fs::read(&state_path)?;
        assert!(
            store
                .save_settings_wait_restart(Some(proposal), next_proposal, DEFAULT_TIMEOUT)?
                .is_none()
        );
        assert_eq!(fs::read(&state_path)?, superseded);

        assert!(
            store
                .save_settings_wait_restart(Some(replacement), next_proposal, DEFAULT_TIMEOUT)?
                .is_some_and(|save| save.changed)
        );
        let armed = read_state(dir.path()).expect("new registration");
        assert!(armed.wait_restart);
        assert_ne!(armed.id, first_id);
        assert_eq!(
            store.rollback_settings_wait_restart(Some(&first_id), |_| {
                panic!("an older view must not restore a new registration")
            })?,
            GuardedRollback::Conflict
        );
        assert_eq!(read_state(dir.path()).as_ref(), Some(&armed));
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(next_proposal.as_slice())
        );
        assert_eq!(
            armed.files[SETTINGS].as_deref().map(str::as_bytes),
            Some(replacement.as_slice())
        );
        let running = recover(dir.path(), armed.created)?
            .resume
            .expect("armed after restart");
        assert_eq!(
            recover(dir.path(), running.deadline)?.rolled_back,
            [SETTINGS]
        );
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(replacement.as_slice())
        );
        Ok(())
    }

    #[test]
    fn guarded_settings_drops_intent_when_no_candidate_was_published() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let original = b"{}\n";
        store.write_raw(SETTINGS, original)?;
        let pending = new_pending(
            BTreeMap::from([(SETTINGS.to_owned(), Some("{}\n".to_owned()))]),
            DEFAULT_TIMEOUT,
            now(),
            true,
            None,
        )?;
        write_state_locked(
            dir.path(),
            &StoredConfirm {
                pending,
                guarded_settings: Some("{\"disabledModules\":[\"ddns\"]}\n".to_owned()),
                guarded_config: GuardedConfig::Settings,
                manual_rollback: false,
                restart_requested: false,
                boot_limit_rollback: false,
                listener_bind_rollback: false,
            },
        )?;
        assert!(recover(dir.path(), now())?.resume.is_none());
        assert!(read_state(dir.path()).is_none());
        assert_eq!(
            store.load_raw(SETTINGS)?.as_deref(),
            Some(original.as_slice())
        );
        Ok(())
    }

    #[test]
    fn state_file_roundtrip_matches_upstream_shape() {
        let dir = tempfile::tempdir().unwrap();
        begin(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
        let raw = std::fs::read_to_string(dir.path().join(STATE_FILE)).unwrap();
        assert!(raw.contains("\"id\""));
        assert!(raw.contains("\"created\""));
        assert!(raw.contains("\"deadline\""));
        assert!(raw.contains("\"timeout\""));
        assert!(raw.contains("\"files\""));
        // Omitted zero fields.
        assert!(!raw.contains("waitRestart"));
        assert!(!raw.contains("rollback"));
        assert!(!raw.contains("\"hold\""));
        let pending = read_state(dir.path()).unwrap();
        assert_eq!(pending.boots, 0);
        assert_eq!(pending.files, files());
    }

    #[test]
    fn begin_merges_and_retimes_keeping_first_contents() {
        let dir = tempfile::tempdir().unwrap();
        begin(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
        let later = now() + Duration::from_secs(30);
        let second = BTreeMap::from([
            ("ddns".to_owned(), Some("{\"changed\":1}".to_owned())),
            ("extra".to_owned(), None),
        ]);
        begin(dir.path(), second, Duration::from_secs(300), later).unwrap();
        let pending = read_state(dir.path()).unwrap();
        // First pre-save contents win.
        assert_eq!(
            pending.files["ddns"].as_deref(),
            Some("{\"previous\":true}\n")
        );
        assert_eq!(pending.files.get("extra"), Some(&None));
        assert_eq!(pending.deadline, later + Duration::from_secs(300));
    }

    #[test]
    fn restart_registration_keeps_first_archives_and_boot_count() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = begin(dir.path(), files(), DEFAULT_TIMEOUT, now())?;
        let running = recover(dir.path(), now())?.resume.unwrap();
        let later = now() + Duration::from_secs(1);
        let second = BTreeMap::from([
            ("ddns".to_owned(), Some("{\"changed\":1}".to_owned())),
            ("extra".to_owned(), None),
        ]);
        begin_wait_restart(dir.path(), second, DEFAULT_TIMEOUT, later)?;

        let pending = read_state(dir.path()).context("read restart registration")?;
        assert_eq!(pending.id, first.id);
        assert_eq!(pending.created, first.created);
        assert_eq!(pending.boots, running.boots);
        assert_eq!(pending.files["ddns"], first.files["ddns"]);
        assert_eq!(pending.files["extra"], None);
        assert!(pending.wait_restart);
        assert_eq!(pending.applied, SystemTime::UNIX_EPOCH);
        assert_eq!(pending.deadline, later);

        let merged = begin(dir.path(), files(), DEFAULT_TIMEOUT, later)?;
        assert_eq!(merged, pending);
        Ok(())
    }

    #[test]
    fn new_registrations_cannot_replace_a_latched_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        begin(dir.path(), files(), DEFAULT_TIMEOUT, now())?;
        request_rollback(dir.path(), Vec::new())?;
        let path = dir.path().join(STATE_FILE);
        let saved = fs::read(&path)?;

        assert!(begin(dir.path(), BTreeMap::new(), DEFAULT_TIMEOUT, now()).is_err());
        assert!(begin_wait_restart(dir.path(), BTreeMap::new(), DEFAULT_TIMEOUT, now()).is_err());
        assert_eq!(fs::read(path)?, saved);
        Ok(())
    }

    #[test]
    fn malformed_state_blocks_recovery_and_registration_without_exposing_contents() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut pending =
            serde_json::to_value(begin(dir.path(), files(), DEFAULT_TIMEOUT, now())?)?;
        pending["timeout"] = serde_json::json!("private-configuration-value");
        let raw = serde_json::to_vec(&pending)?;
        let state = dir.path().join(STATE_FILE);
        let config = dir.path().join("ddns.json");
        fs::write(&state, &raw)?;
        fs::write(&config, b"{}\n")?;

        let error = recover(dir.path(), now())
            .err()
            .context("reject corrupt state")?;
        assert!(
            error
                .to_string()
                .contains("parse pending confirmation state")
        );
        assert!(!format!("{error:#}").contains("private-configuration-value"));
        assert!(begin(dir.path(), files(), DEFAULT_TIMEOUT, now()).is_err());
        assert!(begin_wait_restart(dir.path(), files(), DEFAULT_TIMEOUT, now()).is_err());
        assert!(request_rollback(dir.path(), Vec::new()).is_err());
        assert_eq!(fs::read(state)?, raw);
        assert_eq!(fs::read(config)?, b"{}\n");
        Ok(())
    }

    #[test]
    fn recover_restores_files_for_rollback_flag_and_expiry() {
        for prepare in [
            |dir: &Path, at: SystemTime| {
                let mut pending = begin(dir, files(), DEFAULT_TIMEOUT, at).unwrap();
                pending.rollback = true;
                write_state(dir, &pending).unwrap();
            },
            |dir: &Path, at: SystemTime| {
                // Expired: deadline in the past.
                let mut pending = begin(dir, files(), DEFAULT_TIMEOUT, at).unwrap();
                pending.deadline = at - Duration::from_secs(1);
                write_state(dir, &pending).unwrap();
            },
        ] {
            let dir = tempfile::tempdir().unwrap();
            let contents = "{\"previous\":true}\n";
            std::fs::write(dir.path().join("ddns.json"), "{\"live\":1}").unwrap();
            prepare(dir.path(), now());
            let recovery = recover(dir.path(), now()).unwrap();
            assert_eq!(recovery.rolled_back, ["ddns"]);
            assert_eq!(
                std::fs::read_to_string(dir.path().join("ddns.json")).unwrap(),
                contents
            );
            assert!(
                read_state(dir.path()).is_none(),
                "state removed after rollback"
            );
            assert_eq!(recovery.reason, Some(RollbackReason::Timeout));
        }
    }

    #[test]
    fn recover_rolls_back_after_three_boots() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ddns.json"), "{\"live\":1}").unwrap();
        begin(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
        for _ in 0..2 {
            let recovery = recover(dir.path(), now()).unwrap();
            assert!(recovery.resume.is_some(), "still waiting");
        }
        assert_eq!(read_state(dir.path()).unwrap().boots, 2);
        let recovery = recover(dir.path(), now()).unwrap();
        assert_eq!(recovery.reason, Some(RollbackReason::Boots));
        assert_eq!(recovery.rolled_back, ["ddns"]);
    }

    #[test]
    fn recover_keeps_the_boot_grace_floor() {
        let dir = tempfile::tempdir().unwrap();
        let mut pending = begin(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
        let resumed = recover(dir.path(), now()).unwrap().resume.unwrap();
        assert_eq!(resumed.deadline, pending.deadline);
        // Nearly expired: a restart must not resume an already-dead timer.
        pending.deadline = now() + Duration::from_secs(10);
        write_state(dir.path(), &pending).unwrap();
        let recovery = recover(dir.path(), now()).unwrap();
        let resumed = recovery.resume.unwrap();
        assert_eq!(resumed.deadline, now() + BOOT_GRACE);
    }

    #[test]
    fn deferred_states_start_once_on_the_next_boot() {
        for hold in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("ddns.json"), "{\"live\":1}").unwrap();
            begin_wait_restart(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
            if hold {
                let mut pending = read_state(dir.path()).unwrap();
                pending.wait_restart = false;
                pending.hold = true;
                write_state(dir.path(), &pending).unwrap();
            }
            let at_boot = now() + Duration::from_secs(120);
            let recovery = recover(dir.path(), at_boot).unwrap();
            assert!(recovery.rolled_back.is_empty());
            assert!(recovery.guarded_runtime_deadline.is_none());
            let started = recovery.resume.unwrap();
            assert_eq!(started.applied, at_boot);
            assert_eq!(started.deadline, at_boot + DEFAULT_TIMEOUT);
            assert!(!started.wait_restart && !started.hold);
            assert_eq!(started.boots, 1);
            assert_eq!(read_state(dir.path()), Some(started.clone()));

            let recovery = recover(dir.path(), started.deadline).unwrap();
            assert_eq!(recovery.reason, Some(RollbackReason::Timeout));
            assert_eq!(recovery.rolled_back, ["ddns"]);
            assert!(read_state(dir.path()).is_none());
        }
    }

    #[test]
    fn deferred_states_still_honor_rollback_and_boot_cap() {
        for (rollback, boots, reason) in [
            (true, 0, RollbackReason::Timeout),
            (false, MAX_BOOTS - 1, RollbackReason::Boots),
            (false, u32::MAX, RollbackReason::Boots),
        ] {
            let dir = tempfile::tempdir().unwrap();
            begin_wait_restart(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
            let mut pending = read_state(dir.path()).unwrap();
            pending.rollback = rollback;
            pending.boots = boots;
            write_state(dir.path(), &pending).unwrap();
            let recovery = recover(dir.path(), now()).unwrap();
            assert_eq!(recovery.reason, Some(reason));
            assert_eq!(recovery.rolled_back, ["ddns"]);
            assert!(read_state(dir.path()).is_none());
        }
    }

    #[test]
    fn discard_removes_the_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        begin(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
        let pending = store.pending_generation().unwrap().unwrap();
        discard(dir.path());
        assert!(read_state(dir.path()).is_none());
        // Confirming after discard reports none.
        assert_eq!(
            store.confirm_pending_at(&pending, now(), now).unwrap(),
            ConfirmResult::None
        );
    }

    #[test]
    fn exact_snapshot_detects_changes_with_unchanged_lifecycle_fields() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let mut state = begin(dir.path(), files(), DEFAULT_TIMEOUT, now())?;
        let expected = store.pending_generation()?.unwrap();
        // Even identical IDs, clocks, and byte lengths cannot hide a change
        // to the archived files.
        state
            .files
            .insert("ddns".into(), Some("{\"previous\":null}\n".into()));
        write_state(dir.path(), &state)?;
        let saved = fs::read(dir.path().join(STATE_FILE))?;
        let accepted = now() + Duration::from_secs(1);
        assert_eq!(
            store.confirm_pending_at(&expected, accepted, || accepted)?,
            ConfirmResult::Stale
        );
        assert_eq!(fs::read(dir.path().join(STATE_FILE))?, saved);

        let other = tempfile::tempdir()?;
        let other_store = ConfigStore::open(other.path())?;
        write_state(other.path(), &state)?;
        let generation = store.pending_generation()?.unwrap();
        assert_eq!(
            other_store.confirm_pending_at(&generation, accepted, || accepted)?,
            ConfirmResult::Stale
        );
        assert_eq!(fs::read(other.path().join(STATE_FILE))?, saved);
        Ok(())
    }

    #[test]
    fn confirmation_rejects_inactive_expired_and_invalid_accept_times_without_writing() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let base = begin(dir.path(), files(), DEFAULT_TIMEOUT, now())?;
        let accepted = now() + Duration::from_secs(1);
        for (rollback, hold, wait_restart, expected) in [
            (true, true, true, ConfirmResult::RollingBack),
            (false, true, true, ConfirmResult::Hold),
            (false, false, true, ConfirmResult::WaitRestart),
        ] {
            let state = PendingConfirm {
                rollback,
                hold,
                wait_restart,
                ..base.clone()
            };
            write_state(dir.path(), &state)?;
            let generation = store.pending_generation()?.unwrap();
            let before = fs::read(dir.path().join(STATE_FILE))?;
            assert_eq!(
                store.confirm_pending_at(&generation, accepted, || base.deadline)?,
                expected
            );
            assert_eq!(fs::read(dir.path().join(STATE_FILE))?, before);
        }
        write_state(dir.path(), &base)?;
        let generation = store.pending_generation()?.unwrap();
        let before = fs::read(dir.path().join(STATE_FILE))?;
        for (arrived, commit, expected) in [
            (accepted, base.deadline, ConfirmResult::Expired),
            (now(), accepted, ConfirmResult::Applying),
            (accepted, now(), ConfirmResult::Applying),
            (accepted, accepted + CONFIRM_WINDOW, ConfirmResult::Applying),
        ] {
            assert_eq!(
                store.confirm_pending_at(&generation, arrived, || commit)?,
                expected
            );
            assert_eq!(fs::read(dir.path().join(STATE_FILE))?, before);
        }
        write_state(
            dir.path(),
            &PendingConfirm {
                applied: SystemTime::UNIX_EPOCH,
                ..base
            },
        )?;
        let generation = store.pending_generation()?.unwrap();
        let before = fs::read(dir.path().join(STATE_FILE))?;
        assert_eq!(
            store.confirm_pending_at(&generation, accepted, || accepted)?,
            ConfirmResult::Applying
        );
        assert_eq!(fs::read(dir.path().join(STATE_FILE))?, before);
        Ok(())
    }

    #[test]
    fn concurrent_confirmation_removes_the_captured_state_once() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let second = ConfigStore::open(dir.path())?;
        begin(dir.path(), files(), DEFAULT_TIMEOUT, now())?;
        let generation = store.pending_generation()?.unwrap();
        let accepted = now() + Duration::from_secs(1);
        let contenders = std::sync::Barrier::new(2);
        let [first, second] = std::thread::scope(|scope| {
            [store, second]
                .map(|store| {
                    let contenders = &contenders;
                    let generation = &generation;
                    scope.spawn(move || {
                        contenders.wait();
                        store.confirm_pending_at(generation, accepted, || accepted)
                    })
                })
                .map(|handle| handle.join().unwrap())
        });
        let (winner, loser) = if matches!(first, Ok(ConfirmResult::Confirmed)) {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(winner?, ConfirmResult::Confirmed);
        match loser {
            Ok(result) => assert_eq!(result, ConfirmResult::None),
            Err(error) => assert_eq!(error.to_string(), "pending-state transaction busy"),
        }
        assert!(read_state(dir.path()).is_none());
        Ok(())
    }

    #[test]
    fn confirmation_does_not_prepare_a_legacy_state_for_writing() -> Result<()> {
        let previous = tempfile::tempdir()?;
        begin(previous.path(), files(), DEFAULT_TIMEOUT, now())?;
        let bytes = fs::read(previous.path().join(STATE_FILE))?;
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        fs::write(dir.path().join(STATE_FILE), &bytes)?;
        let generation = store.pending_generation()?.unwrap();
        let accepted = now() + Duration::from_secs(1);
        assert_eq!(
            store.confirm_pending_at(&generation, accepted, || accepted)?,
            ConfirmResult::Stale
        );
        assert!(!dir.path().join(LOCK_FILE).exists());
        assert_eq!(fs::read(dir.path().join(STATE_FILE))?, bytes);
        Ok(())
    }

    #[test]
    fn rollback_request_requires_a_pending_state() {
        let dir = tempfile::tempdir().unwrap();
        assert!(request_rollback(dir.path(), vec![]).is_err());
        begin(dir.path(), files(), DEFAULT_TIMEOUT, now()).unwrap();
        request_rollback(dir.path(), vec!["listen failed".to_owned()]).unwrap();
        let pending = read_state(dir.path()).unwrap();
        assert!(pending.rollback);
        assert_eq!(pending.errors, ["listen failed"]);
    }

    #[test]
    fn failed_partial_rollback_keeps_the_state_for_retry() {
        for archived in [Some("old".to_owned()), None] {
            let dir = tempfile::tempdir().unwrap();
            let mut files = files();
            files.insert("locked".to_owned(), archived);
            begin(dir.path(), files, DEFAULT_TIMEOUT, now()).unwrap();
            request_rollback(dir.path(), Vec::new()).unwrap();
            let state = fs::read(dir.path().join(STATE_FILE)).unwrap();
            // The second file cannot be replaced or removed while it is a directory.
            fs::create_dir(dir.path().join("locked.json")).unwrap();
            assert!(recover(dir.path(), now()).is_err());
            assert_eq!(fs::read(dir.path().join(STATE_FILE)).unwrap(), state);

            fs::remove_dir(dir.path().join("locked.json")).unwrap();
            let recovery = recover(dir.path(), now()).unwrap();
            assert_eq!(recovery.rolled_back, ["ddns", "locked"]);
            assert!(read_state(dir.path()).is_none());
        }
    }

    #[test]
    fn expired_partial_rollback_stays_decided_after_the_clock_moves_back() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut archived = files();
        archived.insert("locked".to_owned(), None);
        let pending = begin(dir.path(), archived, DEFAULT_TIMEOUT, now())?;
        fs::write(dir.path().join("ddns.json"), "{\"live\":1}")?;
        fs::create_dir(dir.path().join("locked.json"))?;

        assert!(recover(dir.path(), pending.deadline).is_err());
        let saved = read_state(dir.path()).context("retain pending rollback")?;
        assert!(saved.rollback);
        assert_eq!(saved.files, pending.files);
        assert_eq!(
            fs::read_to_string(dir.path().join("ddns.json"))?,
            "{\"previous\":true}\n"
        );

        fs::remove_dir(dir.path().join("locked.json"))?;
        let retry = recover(dir.path(), now() + Duration::from_secs(1))?;
        assert_eq!(retry.reason, Some(RollbackReason::Timeout));
        assert_eq!(retry.rolled_back, ["ddns", "locked"]);
        assert!(read_state(dir.path()).is_none());
        Ok(())
    }

    #[test]
    fn boot_limit_rollback_keeps_its_cause_after_partial_recovery() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let dir = directory.path();
        let live = dir.join("ddns.json");
        let blocked = dir.join("locked.json");
        let mut archived = files();
        archived.insert("locked".to_owned(), None);
        let pending = begin(dir, archived, DEFAULT_TIMEOUT, now())?;
        fs::write(&live, "{\"live\":1}")?;
        fs::create_dir(&blocked)?;

        for boot in 1..MAX_BOOTS {
            let recovery = recover(dir, now())?;
            assert_eq!(
                recovery.resume.context("awaiting confirmation")?.boots,
                boot
            );
        }
        assert!(recover(dir, now()).is_err());
        let stored = read_state_checked(dir)?.context("retain partial boot-limit rollback")?;
        assert!(stored.pending.rollback);
        assert!(stored.boot_limit_rollback);
        assert_eq!(stored.pending.files, pending.files);
        assert_eq!(fs::read_to_string(&live)?, "{\"previous\":true}\n");

        fs::remove_dir(blocked)?;
        let recovery = recover(dir, pending.deadline)?;
        assert_eq!(recovery.reason, Some(RollbackReason::Boots));
        assert_eq!(recovery.rolled_back, ["ddns", "locked"]);
        assert!(recovery.guarded_runtime_deadline.is_none());
        assert!(read_state_checked(dir)?.is_none());
        Ok(())
    }

    #[test]
    fn invalid_archived_name_blocks_recovery_before_any_config_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut files = files();
        files.insert("invalid.name".to_owned(), None);
        begin(dir.path(), files, DEFAULT_TIMEOUT, now()).unwrap();
        request_rollback(dir.path(), Vec::new()).unwrap();
        let path = dir.path().join("ddns.json");
        fs::write(&path, "{\"live\":1}").unwrap();
        assert!(recover(dir.path(), now()).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "{\"live\":1}");
        assert!(read_state(dir.path()).is_some());
    }
}
