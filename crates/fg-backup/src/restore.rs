//! Atomic configuration restore workflow for WP-70.
//!
//! Guarantees:
//! 1. Decryption (when encrypted) and full archive + JSON validation complete in memory
//!    BEFORE any file in the live configuration directory is created or modified.
//! 2. Existing top-level `*.json` configs are snapshotted into
//!    `<config_dir>/backup-YYYYMMDD-HHMMSS/` (`0700` dir, `0600` files) before writing.
//! 3. `keep_account = true` (default) preserves `account.json` and `tokens.json`;
//!    `keep_account = false` restores them from the archive (requiring `account.json` to exist).
//! 4. The pending confirmation lock is held across the snapshot and restore writes.
//!    The state is discarded after all writes via [`ConfigStore::write_raw`] succeed.

use std::{fmt, fs, path::Path};

use fg_config::ConfigStore;
use fg_core::fsperm;
use time::OffsetDateTime;

use crate::{
    archive::{self, ArchiveError},
    crypto::{self, CryptoError},
    model::{RestoreOptions, RestoreReport, limits},
};

/// Account-related config files preserved when [`RestoreOptions::keep_account`] is `true`.
pub const ACCOUNT_FILES: &[&str] = &["account.json", "tokens.json"];

/// Errors returned by the restore workflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreError {
    PayloadTooLarge { max: usize },
    PasswordRequired,
    DecryptionFailed(String),
    Archive(ArchiveError),
    MissingAccountConfig,
    SnapshotFailed(String),
    ApplyFailed(String),
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { max } => {
                write!(f, "backup upload exceeds maximum size ({max} bytes)")
            }
            Self::PasswordRequired => {
                write!(f, "backup is encrypted; a decryption password is required")
            }
            Self::DecryptionFailed(msg) => write!(f, "{msg}"),
            Self::Archive(err) => write!(f, "{err}"),
            Self::MissingAccountConfig => {
                write!(
                    f,
                    "backup archive does not contain account.json; enable keepAccount to restore without replacing accounts"
                )
            }
            Self::SnapshotFailed(msg) => {
                write!(f, "failed to create pre-restore snapshot: {msg}")
            }
            Self::ApplyFailed(msg) => write!(f, "failed to write restored configuration: {msg}"),
        }
    }
}

impl std::error::Error for RestoreError {}

impl From<ArchiveError> for RestoreError {
    fn from(value: ArchiveError) -> Self {
        Self::Archive(value)
    }
}

impl From<CryptoError> for RestoreError {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::EmptyPassword => Self::PasswordRequired,
            other => Self::DecryptionFailed(other.to_string()),
        }
    }
}

/// Callback invoked after restored files have been written and the pending state discarded.
pub type DiscardPendingFn = dyn Fn() + Send + Sync;

/// The result of validating the backup's archive and JSON without applying it.
#[cfg(unix)]
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestorePreflight {
    pub entry_count: usize,
    pub has_account: bool,
    /// Whether account and token files are excluded from the restore targets.
    pub keep_account: bool,
    pub changes: RestoreChanges,
    /// SHA-256 of the original archive bytes, before any decryption.
    pub archive_sha256: String,
    /// Opaque identity of the observed non-preserved configuration targets.
    pub configuration_revision: String,
}

/// Observed file changes under the chosen account preservation policy.
#[cfg(unix)]
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct RestoreChanges {
    pub added: Vec<String>,
    pub replaced: Vec<String>,
    pub unchanged: Vec<String>,
    pub preserved: Vec<String>,
}

/// Summary for a supplied archive, with differences when requested.
#[cfg(unix)]
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadedRestorePreflight {
    pub entry_count: usize,
    pub has_account: bool,
    /// The account preservation policy used to validate the upload.
    pub keep_account: bool,
    /// SHA-256 of the original upload, before any decryption.
    pub archive_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<RestoreChanges>,
    /// Present when the archive was compared with the current configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration_revision: Option<String>,
}

#[cfg(unix)]
impl UploadedRestorePreflight {
    pub(crate) fn matches(&self, digest: &str, revision: &str) -> bool {
        self.archive_sha256.eq_ignore_ascii_case(digest)
            && self
                .configuration_revision
                .as_deref()
                .is_some_and(|observed| observed.eq_ignore_ascii_case(revision))
    }

    pub(crate) fn into_comparison(self) -> Option<RestorePreflight> {
        Some(RestorePreflight {
            entry_count: self.entry_count,
            has_account: self.has_account,
            keep_account: self.keep_account,
            changes: self.changes?,
            archive_sha256: self.archive_sha256,
            configuration_revision: self.configuration_revision?,
        })
    }
}

#[cfg(unix)]
pub(crate) fn preflight_zip(
    raw_bytes: axum::body::Bytes,
    password: Option<&str>,
) -> Result<axum::body::Bytes, RestoreError> {
    check_payload_size(&raw_bytes)?;
    match password {
        Some(password) => Ok(crypto::decrypt_with_default_budget(&raw_bytes, password)?.into()),
        None if crypto::is_encrypted(&raw_bytes) => Err(RestoreError::PasswordRequired),
        None => Ok(raw_bytes),
    }
}

fn check_payload_size(raw_bytes: &[u8]) -> Result<(), RestoreError> {
    if raw_bytes.len() > limits::MAX_UPLOAD_BYTES {
        return Err(RestoreError::PayloadTooLarge {
            max: limits::MAX_UPLOAD_BYTES,
        });
    }
    Ok(())
}

pub(crate) fn validate_account_policy(
    keep_account: bool,
    has_account: bool,
) -> Result<(), RestoreError> {
    if keep_account || has_account {
        Ok(())
    } else {
        Err(RestoreError::MissingAccountConfig)
    }
}

/// Performs an atomic, validated restore of `raw_bytes` (plain `.zip` or encrypted `.zip.enc`)
/// into `store`.
pub fn restore_from_bytes(
    store: &ConfigStore,
    raw_bytes: &[u8],
    options: RestoreOptions,
    now: OffsetDateTime,
    on_discard_pending: Option<&DiscardPendingFn>,
) -> Result<RestoreReport, RestoreError> {
    check_payload_size(raw_bytes)?;

    // 1. Decrypt (if encrypted) and fully validate every archive entry in memory first.
    let decrypted_owned: Vec<u8>;
    let zip_bytes: &[u8] = if crypto::is_encrypted(raw_bytes) {
        let password = options
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or(RestoreError::PasswordRequired)?;
        decrypted_owned = crypto::decrypt(raw_bytes, password)?;
        &decrypted_owned
    } else {
        raw_bytes
    };

    let extracted = archive::unpack_and_validate(zip_bytes)?;

    validate_account_policy(
        options.keep_account,
        extracted
            .entries
            .iter()
            .any(|entry| entry.name == "account.json"),
    )?;

    // 2. Lock pending confirmation before any writes, including the fallback snapshot.
    let confirmation = fg_config::confirm::lock_for_restore(store.dir())
        .map_err(|error| RestoreError::ApplyFailed(format!("pending confirmation: {error:#}")))?;
    let snapshot_dir = create_pre_restore_snapshot(store.dir(), now)?;

    // 3. Atomically replace each restored file, retaining the pending state on apply errors.
    let mut restored_files = Vec::new();
    let mut preserved_files = Vec::new();
    let mut account_restored = false;

    for entry in extracted.entries {
        if options.keep_account && ACCOUNT_FILES.contains(&entry.name.as_str()) {
            preserved_files.push(entry.name);
            continue;
        }
        let stem = entry
            .stem()
            .ok_or_else(|| RestoreError::ApplyFailed(format!("invalid entry {}", entry.name)))?;
        store
            .write_raw(stem, &entry.data)
            .map_err(|err| RestoreError::ApplyFailed(format!("{}: {err}", entry.name)))?;
        if entry.name == "account.json" {
            account_restored = true;
        }
        restored_files.push(entry.name);
    }

    // Record existing account files that were preserved even if the archive didn't include them.
    if options.keep_account {
        for &acct_file in ACCOUNT_FILES {
            if !preserved_files.iter().any(|f| f == acct_file)
                && store.dir().join(acct_file).is_file()
            {
                preserved_files.push(acct_file.to_string());
            }
        }
        preserved_files.sort();
    }

    // 4. Commit the restore's choice to replace the prior pending configuration.
    let had_pending = confirmation
        .discard()
        .map_err(|error| RestoreError::ApplyFailed(format!("pending confirmation: {error:#}")))?;
    if let Some(callback) = on_discard_pending {
        callback();
    }

    Ok(RestoreReport {
        snapshot_dir,
        restored_files,
        preserved_files,
        account_restored,
        pending_confirm_discarded: had_pending || on_discard_pending.is_some(),
    })
}

/// Copies top-level regular `*.json` files from `config_dir` into
/// `<config_dir>/backup-YYYYMMDD-HHMMSS/` with `0700` directory and `0600` file permissions.
pub fn create_pre_restore_snapshot(
    config_dir: &Path,
    now: OffsetDateTime,
) -> Result<String, RestoreError> {
    let utc = now.to_offset(time::UtcOffset::UTC);
    let base_name = format!(
        "backup-{:04}{:02}{:02}-{:02}{:02}{:02}",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    );

    let mut snap_name = base_name.clone();
    let mut snap_path = config_dir.join(&snap_name);
    let mut suffix = 1u32;
    while snap_path.exists() {
        snap_name = format!("{base_name}-{suffix}");
        snap_path = config_dir.join(&snap_name);
        suffix = suffix.saturating_add(1);
    }

    fsperm::mkdir_all(&snap_path, 0o700)
        .map_err(|err| RestoreError::SnapshotFailed(err.to_string()))?;

    let read_dir =
        fs::read_dir(config_dir).map_err(|err| RestoreError::SnapshotFailed(err.to_string()))?;
    for item in read_dir {
        let dir_entry = item.map_err(|err| RestoreError::SnapshotFailed(err.to_string()))?;
        let file_name_os = dir_entry.file_name();
        let Some(name) = file_name_os.to_str() else {
            continue;
        };
        if !archive::is_valid_config_filename(name) {
            continue;
        }
        let src = dir_entry.path();
        let meta = fs::symlink_metadata(&src)
            .map_err(|err| RestoreError::SnapshotFailed(err.to_string()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let dst = snap_path.join(name);
        fs::copy(&src, &dst).map_err(|err| RestoreError::SnapshotFailed(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600))
                .map_err(|err| RestoreError::SnapshotFailed(err.to_string()))?;
        }
    }

    Ok(snap_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::ArchiveEntry;
    use time::{Date, Month, Time};

    fn ts() -> OffsetDateTime {
        OffsetDateTime::new_utc(
            Date::from_calendar_date(2026, Month::November, 29).unwrap(),
            Time::from_hms(10, 0, 0).unwrap(),
        )
    }

    #[test]
    fn restore_rejects_oversized_payload_without_touching_disk() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        store.write_raw("ferrumgate", br#"{"ok":true}"#).unwrap();

        let huge = vec![0u8; limits::MAX_UPLOAD_BYTES + 1];
        let err =
            restore_from_bytes(&store, &huge, RestoreOptions::default(), ts(), None).unwrap_err();
        assert_eq!(
            err,
            RestoreError::PayloadTooLarge {
                max: limits::MAX_UPLOAD_BYTES
            }
        );
        // No snapshot directory created.
        assert!(!dir.path().join("backup-20261129-100000").exists());
    }

    #[test]
    fn restore_rejects_missing_account_when_keep_account_false() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        store.write_raw("account", br#"{"user":"admin"}"#).unwrap();

        let zip = archive::pack_entries(
            &[ArchiveEntry {
                name: "ferrumgate.json".into(),
                data: br#"{"port":9090}"#.to_vec(),
            }],
            ts(),
        )
        .unwrap();

        let opts = RestoreOptions {
            password: None,
            keep_account: false,
        };
        let err = restore_from_bytes(&store, &zip, opts, ts(), None).unwrap_err();
        assert_eq!(err, RestoreError::MissingAccountConfig);
    }

    #[test]
    fn restore_preserves_pending_state_until_all_files_are_written() -> anyhow::Result<()> {
        use std::{
            collections::BTreeMap,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            time::{Duration, SystemTime},
        };

        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let previous = br#"{"port":8080}"#;
        store.write_raw("ferrumgate", previous)?;
        fg_config::confirm::begin(
            store.dir(),
            BTreeMap::from([("ferrumgate".to_owned(), Some("{}".to_owned()))]),
            Duration::from_secs(90),
            SystemTime::now(),
        )?;
        let pending_path = store.dir().join("pending-confirm.state");
        let pending = fs::read(&pending_path)?;
        let zip = archive::pack_entries(
            &[
                ArchiveEntry {
                    name: "ferrumgate.json".into(),
                    data: br#"{"port":9090}"#.to_vec(),
                },
                ArchiveEntry {
                    name: "zz-blocked.json".into(),
                    data: br#"{}"#.to_vec(),
                },
            ],
            ts(),
        )?;
        let callbacks = Arc::new(AtomicUsize::new(0));
        let discarded = {
            let callbacks = Arc::clone(&callbacks);
            move || {
                callbacks.fetch_add(1, Ordering::SeqCst);
            }
        };
        let restore = || {
            restore_from_bytes(
                &store,
                &zip,
                RestoreOptions::default(),
                ts(),
                Some(&discarded),
            )
        };

        let held = fg_config::confirm::lock_for_restore(store.dir())?;
        let blocked = restore().unwrap_err();
        assert!(
            blocked
                .to_string()
                .contains("pending-state transaction busy")
        );
        assert!(!store.dir().join("backup-20261129-100000").exists());
        assert_eq!(
            store.load_raw("ferrumgate")?.as_deref(),
            Some(&previous[..])
        );
        assert_eq!(fs::read(&pending_path)?, pending);
        drop(held);

        let obstacle = store.dir().join("zz-blocked.json");
        fs::create_dir(&obstacle)?;
        assert!(restore().is_err());
        assert_eq!(fs::read(&pending_path)?, pending);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);

        fs::remove_dir(obstacle)?;
        let report = restore()?;
        assert!(report.pending_confirm_discarded);
        assert!(!pending_path.exists());
        assert_eq!(callbacks.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
