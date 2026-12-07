//! WP-70 encrypted configuration backup & restore crate (`fg-backup`, Cargo feature `backup`).
//!
//! Packs top-level `*.json` configuration files into deterministic pure-Rust zip archives
//! with optional `scrypt` + AES-256-GCM encryption (`"FGBK\x01"`), writes to local
//! `<config_dir>/backups/` or writable `fg-storage` mounts, enforces count/age retention,
//! emits `backup.done` / `backup.failed` events, and provides atomic validated restores
//! with pre-restore snapshots and `keep_account` preservation.

#![forbid(unsafe_code)]

pub mod archive;
#[cfg(unix)]
mod candidate;
pub mod crypto;
#[cfg(unix)]
mod download;
pub mod model;
pub mod restore;
pub mod retention;
pub mod routes;
#[cfg(unix)]
mod run_history;
pub mod runtime;
pub mod validate;

use std::sync::Arc;

use anyhow::Result;
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use tokio::sync::watch;

pub use archive::{
    ArchiveEntry, ArchiveError, ArchiveManifest, ExtractedArchive, ManifestFile,
    collect_config_entries, format_backup_filename, is_own_backup_name, pack_config_dir,
    pack_entries, sha256_hex, unpack_and_validate,
};
#[cfg(unix)]
pub use candidate::RestoreCandidate;
pub use crypto::{
    CryptoError, KdfParams, LEGACY_GATELY_MAGIC, MAGIC, decrypt, derive_key, encrypt,
    encrypt_with_params, is_encrypted,
};
pub use model::{
    BackupEntry, BackupRunResult, BackupStatus, BackupTarget, BackupTrigger, CONFIG_NAME,
    FileConfig, RestoreOptions, RestoreReport, Settings, SettingsSecrets, limits,
};
pub use restore::{ACCOUNT_FILES, DiscardPendingFn, RestoreError, restore_from_bytes};
pub use retention::{RetentionCandidate, RetentionPolicy, parse_backup_timestamp, select_to_prune};
pub use runtime::{BackupManager, ClockFn, Deps, ManagerError};
pub use validate::{Problem, Schedule, ScheduleError, parse_schedule};

/// The configuration backup & restore module (`ID = "backup"`).
pub struct Module {
    manager: Arc<BackupManager>,
}

impl Module {
    /// Loads `backup.json` from `store` and prepares the backup runtime manager.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let manager = BackupManager::load(store, deps)?;
        Ok(Self {
            manager: Arc::new(manager),
        })
    }

    /// Prepares the local backup runtime only for an explicit `backup.json`.
    pub fn configured(store: Arc<ConfigStore>, events: EventBus) -> Result<Option<Self>> {
        Ok(
            BackupManager::configured(store, events)?.map(|manager| Self {
                manager: Arc::new(manager),
            }),
        )
    }

    /// Mounts all `/api/backup/*` management API routes onto `router`.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.manager))
    }

    /// Returns a shared handle to the underlying [`BackupManager`].
    pub fn manager(&self) -> Arc<BackupManager> {
        Arc::clone(&self.manager)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "backup";

    async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        self.manager.run_scheduler(drain).await;
        Ok(())
    }
}
