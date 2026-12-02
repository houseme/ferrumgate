//! WP-67 storage mounts & online file manager crate (`fg-storage`, Cargo feature `storage`).
//!
//! Provides unified mount management and online file operations across local confined
//! directories (`cap-std` + `fg-core::fsperm`), remote WebDAV servers, and pluggable
//! SMB 2/3 shares, plus backup target helpers consumed by WP-70 (`fg-backup`).

#![forbid(unsafe_code)]

pub mod fs;
pub mod manager;
pub mod model;
pub mod routes;
pub mod validate;

use std::sync::Arc;

use anyhow::Result;
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use tokio::sync::watch;

pub use fs::{
    BoxFuture, ByteRange, FileEntry, FsError, ReadStream, StorageFs,
    local::LocalFs,
    smb::{SmbClientFactory, SmbFs},
    webdav::WebDavFs,
};
pub use manager::{ManagerError, MountTestResult, StorageManager};
pub use model::{CONFIG_NAME, FileConfig, Mount, MountKind, SmbTarget, generate_key, limits};
pub use validate::Problem;

/// External capabilities injected by the host assembler (conventions §3.4).
#[derive(Clone, Default)]
pub struct Deps {
    /// Optional SMB 2/3 client factory. When `None`, SMB mounts report [`FsError::Unsupported`].
    pub smb_factory: Option<Arc<dyn SmbClientFactory>>,
}

/// The storage mounts module (`ID = "storage"`).
pub struct Module {
    manager: Arc<StorageManager>,
    outbound: Option<watch::Receiver<Arc<Settings>>>,
}

impl Module {
    /// Loads `storage.json` from `store` and prepares the storage manager.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let mut manager = StorageManager::load(store)?;
        if let Some(factory) = deps.smb_factory {
            manager = manager.with_smb_factory(factory);
        }
        Ok(Self {
            manager: Arc::new(manager),
            outbound: None,
        })
    }

    /// Prepares the production local storage module from an explicit `storage.json`.
    pub fn configured(store: Arc<ConfigStore>) -> Result<Option<Self>> {
        Ok(
            StorageManager::configured_local(store)?.map(|manager| Self {
                manager: Arc::new(manager),
                outbound: None,
            }),
        )
    }

    /// Supplies live outbound policy for the fixed WebDAV root check.
    pub fn with_outbound_policy(mut self, outbound: watch::Receiver<Arc<Settings>>) -> Self {
        self.outbound = Some(outbound);
        self
    }

    /// Registers the authenticated inventory and supported local file operations.
    pub fn mount_admin(&self, router: fg_admin::ApiRouter) -> fg_admin::ApiRouter {
        routes::mount_admin(router, self.manager(), self.outbound.clone())
    }

    /// Mounts all `/api/storage/*` management and online file manager routes onto `router`.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.manager))
    }

    /// Returns the shared [`StorageManager`] handle (for WP-70 backup integration and tests).
    pub fn manager(&self) -> Arc<StorageManager> {
        Arc::clone(&self.manager)
    }

    /// Opens an enabled mount by `key`.
    pub fn open_mount(&self, key: &str) -> std::result::Result<Arc<dyn StorageFs>, FsError> {
        self.manager.open_mount(key)
    }

    /// Opens an enabled, writable mount by `key` for backup targets (WP-70).
    pub fn open_mount_for_backup(
        &self,
        key: &str,
    ) -> std::result::Result<Arc<dyn StorageFs>, FsError> {
        self.manager.open_mount_for_backup(key)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "storage";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        // Storage mounts are purely config-driven with no background daemon process;
        // hold resources until the host signals drain.
        while !*drain.borrow() {
            if drain.changed().await.is_err() {
                break;
            }
        }
        Ok(())
    }
}
