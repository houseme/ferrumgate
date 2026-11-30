//! Atomic configuration restore workflow for WP-70.
//!
//! Guarantees:
//! 1. Decryption (when encrypted) and full archive + JSON validation complete in memory
//!    BEFORE any file in the live configuration directory is created or modified.
//! 2. Existing top-level `*.json` configs are snapshotted into
//!    `<config_dir>/backup-YYYYMMDD-HHMMSS/` (`0700` dir, `0600` files) before writing.
//! 3. `keep_account = true` (default) preserves `account.json` and `tokens.json`;
//!    `keep_account = false` restores them from the archive (requiring `account.json` to exist).
//! 4. Pending save-confirmation state (`pending-confirm.state`, WP-04) is discarded before
//!    restored configs are written via [`ConfigStore::write_raw`].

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

/// Callback invoked before writing restored files to discard any WP-04 pending confirmation.
pub type DiscardPendingFn = dyn Fn() + Send + Sync;

/// The result of validating the backup's archive and JSON without applying it.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestorePreflight {
    pub entry_count: usize,
    pub has_account: bool,
}

#[cfg(unix)]
pub(crate) fn preflight_from_bytes(
    raw_bytes: Vec<u8>,
    password: Option<&str>,
) -> Result<RestorePreflight, RestoreError> {
    check_payload_size(&raw_bytes)?;
    let zip = match password {
        Some(password) => {
            let zip = crypto::decrypt_for_preflight(&raw_bytes, password)?;
            drop(raw_bytes);
            zip
        }
        None if crypto::is_encrypted(&raw_bytes) => return Err(RestoreError::PasswordRequired),
        None => raw_bytes,
    };
    let mut result = RestorePreflight {
        entry_count: 0,
        has_account: false,
    };
    archive::visit_validated_entries(&zip, |entry| {
        result.entry_count += 1;
        result.has_account |= entry.name == "account.json";
    })?;
    Ok(result)
}

fn check_payload_size(raw_bytes: &[u8]) -> Result<(), RestoreError> {
    if raw_bytes.len() > limits::MAX_UPLOAD_BYTES {
        return Err(RestoreError::PayloadTooLarge {
            max: limits::MAX_UPLOAD_BYTES,
        });
    }
    Ok(())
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

    if !options.keep_account && !extracted.entries.iter().any(|e| e.name == "account.json") {
        return Err(RestoreError::MissingAccountConfig);
    }

    // 2. Snapshot current live top-level `*.json` configs into `<config_dir>/backup-<ts>/`.
    let snapshot_dir = create_pre_restore_snapshot(store.dir(), now)?;

    // 3. Discard any pending save-confirmation state (WP-04) so restart will not revert restore.
    let had_pending = fg_config::confirm::read_state(store.dir()).is_some();
    fg_config::confirm::discard(store.dir());
    if let Some(callback) = on_discard_pending {
        callback();
    }
    let pending_confirm_discarded = had_pending || on_discard_pending.is_some();

    // 4. Atomically write restored configs via ConfigStore::write_raw.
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

    Ok(RestoreReport {
        snapshot_dir,
        restored_files,
        preserved_files,
        account_restored,
        pending_confirm_discarded,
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
}
