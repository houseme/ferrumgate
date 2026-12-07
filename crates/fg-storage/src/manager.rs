//! Storage mount manager (`ArcSwap<FileConfig>` + `ConfigStore`, WP-67).
//!
//! Provides lock-free configuration reads, atomic validated mutations persisted to
//! `storage.json`, mount opening (`open_mount` / `open_mount_for_backup`),
//! connectivity testing (`test_mount`), and high-level backup file helpers consumed
//! by WP-70 (`fg-backup`).

#[cfg(unix)]
use std::collections::HashSet;
use std::{io::Cursor, sync::Arc};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
#[cfg(unix)]
use axum::http::StatusCode;
#[cfg(unix)]
use fg_admin::ApiError;
use fg_config::{ConfigStore, Loaded};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::Mutex,
};

use crate::{
    fs::{
        FileEntry, FsError, ReadStream, StorageFs, join_segments,
        local::LocalFs,
        normalize_rel_path,
        smb::{SmbClientFactory, SmbFs},
        webdav::WebDavFs,
    },
    model::{CONFIG_NAME, FileConfig, Mount, MountKind},
    validate::{self, Problem},
};

/// Result returned by [`StorageManager::test_mount`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountTestResult {
    pub ok: bool,
    pub kind: MountKind,
    pub read_only: bool,
    pub entry_count: usize,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedLocalMountMetadata {
    key: String,
    name: String,
    group: String,
    remark: String,
    enable: bool,
    read_only: bool,
}

#[cfg(unix)]
impl From<Mount> for SavedLocalMountMetadata {
    fn from(mount: Mount) -> Self {
        Self {
            key: mount.key,
            name: mount.name,
            group: mount.group,
            remark: mount.remark,
            enable: mount.enable,
            read_only: mount.read_only,
        }
    }
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedLocalMountEntry {
    #[serde(flatten)]
    mount: SavedLocalMountMetadata,
    active_local: bool,
}

#[cfg(unix)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedLocalMountChanges {
    name: bool,
    group: bool,
    remark: bool,
    enable: bool,
    read_only: bool,
    path: bool,
}

/// Errors returned by configuration mutations on [`StorageManager`].
#[derive(Clone, Debug)]
pub enum ManagerError {
    NotFound(String),
    BadRequest(String),
    Validation(Vec<Problem>),
    Persist(String),
}

/// Manages configured storage mounts, their live `ArcSwap` snapshot, and backend instantiation.
pub struct StorageManager {
    config: Arc<ArcSwap<FileConfig>>,
    store: Option<Arc<ConfigStore>>,
    write_lock: Mutex<()>,
    smb_factory: ArcSwap<Option<Arc<dyn SmbClientFactory>>>,
    local_only: bool,
}

impl StorageManager {
    /// Loads `storage.json` from `store` (or starts empty if missing).
    pub fn load(store: Arc<ConfigStore>) -> Result<Self> {
        let cfg = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(cfg) => cfg,
            Loaded::Missing => FileConfig::default(),
        };
        Ok(Self::backed(store, cfg, false))
    }

    pub(crate) fn configured_local(store: Arc<ConfigStore>) -> Result<Option<Self>> {
        let Loaded::Found(cfg) = store.load::<FileConfig>(CONFIG_NAME)? else {
            return Ok(None);
        };
        let manager = Self::backed(store, cfg, true);
        let problems = validate::validate_config(&manager.snapshot(), true);
        anyhow::ensure!(
            problems.is_empty(),
            "invalid storage configuration fields: {}",
            problems
                .into_iter()
                .map(|problem| problem.field)
                .collect::<Vec<_>>()
                .join(", ")
        );
        Ok(Some(manager))
    }

    fn backed(store: Arc<ConfigStore>, mut cfg: FileConfig, local_only: bool) -> Self {
        validate::normalize_config(&mut cfg);
        Self {
            config: Arc::new(ArcSwap::from_pointee(cfg)),
            store: Some(store),
            write_lock: Mutex::new(()),
            smb_factory: ArcSwap::from_pointee(None),
            local_only,
        }
    }

    /// Creates an in-memory manager without disk persistence (useful for unit tests).
    pub fn in_memory(mut config: FileConfig) -> Self {
        validate::normalize_config(&mut config);
        Self {
            config: Arc::new(ArcSwap::from_pointee(config)),
            store: None,
            write_lock: Mutex::new(()),
            smb_factory: ArcSwap::from_pointee(None),
            local_only: false,
        }
    }

    /// Attaches an SMB client factory before wrapping in `Arc`.
    pub fn with_smb_factory(self, factory: Arc<dyn SmbClientFactory>) -> Self {
        self.smb_factory.store(Arc::new(Some(factory)));
        self
    }

    /// Attaches or replaces the SMB client factory at runtime.
    pub fn set_smb_factory(&self, factory: Option<Arc<dyn SmbClientFactory>>) {
        self.smb_factory.store(Arc::new(factory));
    }

    /// Lock-free snapshot of the current `storage.json` configuration.
    pub fn snapshot(&self) -> Arc<FileConfig> {
        self.config.load_full()
    }

    pub(crate) fn managed_webdav_mount(&self, key: &str) -> Result<(Mount, usize), FsError> {
        let config = self.snapshot();
        let mount = enabled_mount(&config, key)?;
        if mount.kind != MountKind::Webdav || !mount.read_only || mount.skip_verify {
            return Err(FsError::Unsupported(
                "WebDAV check requires an enabled read-only mount with TLS verification".into(),
            ));
        }
        Ok((mount.clone(), config.effective_max_list_entries()))
    }

    /// Returns a copy of a mount by `key`, if present.
    pub fn get_mount(&self, key: &str) -> Option<Mount> {
        self.snapshot()
            .mounts
            .iter()
            .find(|m| m.key == key)
            .cloned()
    }

    /// Returns all configured mounts with password fields masked (`********`).
    pub fn list_mounts_masked(&self) -> Vec<Mount> {
        self.snapshot()
            .mounts
            .iter()
            .map(validate::mask_mount)
            .collect()
    }

    /// Serializes writers, applies `change` to a cloned candidate config, validates,
    /// persists to `storage.json` (when backed by a [`ConfigStore`]), and atomically
    /// publishes the new snapshot to `ArcSwap`.
    pub async fn mutate<T>(
        &self,
        check_local_exists: bool,
        change: impl FnOnce(&mut FileConfig) -> std::result::Result<(T, bool), ManagerError>,
    ) -> std::result::Result<T, ManagerError> {
        let _guard = self.write_lock.lock().await;
        let current = self.config.load_full();
        let mut candidate = (*current).clone();

        let (value, changed) = change(&mut candidate)?;
        if !changed {
            return Ok(value);
        }

        validate::normalize_config(&mut candidate);
        let problems = validate::validate_config(&candidate, check_local_exists);
        if !problems.is_empty() {
            return Err(ManagerError::Validation(problems));
        }

        if let Some(store) = self.store.as_ref().map(Arc::clone) {
            let to_save = candidate.clone();
            tokio::task::spawn_blocking(move || {
                store
                    .save(CONFIG_NAME, &to_save)
                    .with_context(|| format!("save {CONFIG_NAME}.json"))
            })
            .await
            .map_err(|err| ManagerError::Persist(format!("config save task failed: {err}")))?
            .map_err(|err| ManagerError::Persist(err.to_string()))?;
        }

        self.config.store(Arc::new(candidate));
        Ok(value)
    }

    /// Opens an enabled mount by `key` for file browsing or operations.
    ///
    /// Returns [`FsError::NotFound`] if the key does not exist and [`FsError::Disabled`]
    /// if the mount is disabled. Read-only mounts can be opened here; write operations
    /// on them return [`FsError::ReadOnly`].
    pub fn open_mount(&self, key: &str) -> std::result::Result<Arc<dyn StorageFs>, FsError> {
        let cfg = self.snapshot();
        let mount = enabled_mount(&cfg, key)?;
        self.open_mount_spec(mount, cfg.effective_max_list_entries())
    }

    #[cfg(unix)]
    pub(crate) fn stat_local(&self, key: &str, path: &str) -> Result<(FileEntry, bool), FsError> {
        use crate::fs::{guess_mime, local::map_dir_error};

        let config = self.snapshot();
        let mount = enabled_local_mount(&config, key)?;
        let root =
            fg_files::ConfinedRoot::open(&mount.path).map_err(|err| map_dir_error(err, key))?;
        let info = root
            .stat_no_follow(path)
            .map_err(|err| map_dir_error(err, path))?;
        let mime = (!info.is_dir).then(|| guess_mime(&info.name));
        let entry = FileEntry {
            name: info.name,
            path: path.to_owned(),
            is_dir: info.is_dir,
            size: info.size,
            modified: info.modified,
            mime,
        };
        Ok((entry, mount.read_only))
    }

    #[cfg(unix)]
    pub(crate) fn test_local_mount(&self, key: &str) -> Result<MountTestResult, FsError> {
        use crate::fs::local::map_dir_error;

        let config = self.snapshot();
        let mount = enabled_local_mount(&config, key)?;
        let root =
            fg_files::ConfinedRoot::open(&mount.path).map_err(|err| map_dir_error(err, key))?;
        let limit = config
            .effective_max_list_entries()
            .min(crate::limits::MAX_LIST_ENTRIES);
        let entries = root
            .list_dir_bounded("", limit)
            .map_err(|err| map_dir_error(err, key))?;

        Ok(MountTestResult {
            ok: true,
            kind: mount.kind,
            read_only: mount.read_only,
            entry_count: entries.len(),
        })
    }

    #[cfg(unix)]
    pub(crate) fn saved_local_mount(&self, key: &str) -> Result<SavedLocalMountMetadata, ApiError> {
        let mount = self.load_saved_local_mount(key)?;
        if !validate::validate_mount(&mount, "", false).is_empty() {
            return Err(invalid_saved_config());
        }
        Ok(mount.into())
    }

    #[cfg(unix)]
    pub(crate) fn list_saved_local_mounts(&self) -> Result<Vec<SavedLocalMountEntry>, ApiError> {
        let candidate = self.load_saved_config()?;
        let mut keys = HashSet::with_capacity(candidate.mounts.len());
        for key in candidate
            .mounts
            .iter()
            .map(|mount| mount.key.trim())
            .filter(|key| !key.is_empty())
        {
            if !keys.insert(key) {
                return Err(ambiguous_mount_key());
            }
        }

        let active = self.snapshot();
        let active_local_keys: HashSet<&str> = active
            .mounts
            .iter()
            .filter(|mount| mount.kind == MountKind::Local)
            .map(|mount| mount.key.as_str())
            .collect();
        candidate
            .mounts
            .into_iter()
            // Legacy entries without a stable key cannot be addressed in saved configuration.
            .filter(|mount| mount.kind == MountKind::Local && !mount.key.trim().is_empty())
            .map(|mut mount| {
                validate::normalize_mount(&mut mount);
                if !validate::validate_mount_metadata(&mount, str::to_owned).is_empty() {
                    return Err(invalid_saved_config());
                }
                let active_local = active_local_keys.contains(mount.key.as_str());
                Ok(SavedLocalMountEntry {
                    mount: mount.into(),
                    active_local,
                })
            })
            .collect()
    }

    #[cfg(unix)]
    pub(crate) fn compare_saved_local_mount(
        &self,
        key: &str,
    ) -> Result<Option<SavedLocalMountChanges>, ApiError> {
        let saved = self.load_saved_local_mount(key)?;
        let active = self.snapshot();
        Ok(active
            .mounts
            .iter()
            .find(|mount| mount.key == key && mount.kind == MountKind::Local)
            .map(|mount| SavedLocalMountChanges {
                name: mount.name != saved.name,
                group: mount.group != saved.group,
                remark: mount.remark != saved.remark,
                enable: mount.enable != saved.enable,
                read_only: mount.read_only != saved.read_only,
                path: mount.path.as_os_str() != saved.path.as_os_str(),
            }))
    }

    #[cfg(unix)]
    fn load_saved_local_mount(&self, key: &str) -> Result<Mount, ApiError> {
        let mut candidate = self.load_saved_config()?;
        let (index, _) = local_saved_mount(&mut candidate.mounts, key)?;
        let mut mount = candidate.mounts.swap_remove(index);
        validate::normalize_mount(&mut mount);
        Ok(mount)
    }

    #[cfg(unix)]
    fn load_saved_config(&self) -> Result<FileConfig, ApiError> {
        let (_, raw) = self.saved_config_bytes()?;
        let candidate: FileConfig =
            serde_json::from_slice(&raw).map_err(|_| invalid_saved_config())?;
        if candidate.mounts.len() > crate::limits::MAX_MOUNTS {
            return Err(invalid_saved_config());
        }
        Ok(candidate)
    }

    #[cfg(unix)]
    pub(crate) fn stage_local_mount(&self, mut mount: Mount) -> Result<String, ApiError> {
        self.edit_saved_mounts(|entries, candidate| {
            validate::normalize_mount(&mut mount);
            if candidate
                .mounts
                .iter()
                .any(|current| current.key == mount.key)
            {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "mount key is already configured",
                ));
            }
            validate::validate_local_path(&mount.path, true).map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "local mount path is unavailable or protected",
                )
            })?;
            let key = mount.key.clone();
            entries.push(serde_json::to_value(&mount).map_err(|_| invalid_saved_config())?);
            candidate.mounts.push(mount);
            Ok((key, true))
        })
    }

    #[cfg(unix)]
    pub(crate) fn stage_local_mount_enable(
        &self,
        key: &str,
        enable: bool,
    ) -> Result<bool, ApiError> {
        self.stage_local_mount_flag(key, "enable", enable, enable, |mount| &mut mount.enable)
    }

    #[cfg(unix)]
    pub(crate) fn stage_local_mount_read_only(
        &self,
        key: &str,
        read_only: bool,
    ) -> Result<bool, ApiError> {
        self.stage_local_mount_flag(key, "readOnly", read_only, !read_only, |mount| {
            &mut mount.read_only
        })
    }

    #[cfg(unix)]
    fn stage_local_mount_flag(
        &self,
        key: &str,
        field: &str,
        value: bool,
        check_root: bool,
        select: impl FnOnce(&mut Mount) -> &mut bool,
    ) -> Result<bool, ApiError> {
        self.edit_saved_mounts(|entries, candidate| {
            let (index, mount) = local_saved_mount(&mut candidate.mounts, key)?;
            if check_root {
                // Apply the same root and protected-path checks as the runtime.
                fg_files::ConfinedRoot::open(&mount.path).map_err(|_| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "local mount path is unavailable or protected",
                    )
                })?;
            }
            let previous = select(mount);
            if *previous == value {
                return Ok((false, false));
            }
            *previous = value;
            entries
                .get_mut(index)
                .and_then(Value::as_object_mut)
                .ok_or_else(invalid_saved_config)?
                .insert(field.to_owned(), Value::Bool(value));
            Ok((true, true))
        })
    }

    #[cfg(unix)]
    pub(crate) fn stage_local_mount_remark(
        &self,
        key: &str,
        remark: &str,
    ) -> Result<bool, ApiError> {
        let trimmed = remark.trim();
        if trimmed.len() > crate::limits::MAX_REMARK_LEN || remark.chars().any(char::is_control) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid mount remark",
            ));
        }

        self.stage_local_mount_text(key, "remark", trimmed, |mount| &mut mount.remark)
    }

    #[cfg(unix)]
    pub(crate) fn stage_local_mount_name(&self, key: &str, name: &str) -> Result<bool, ApiError> {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.len() > crate::limits::MAX_NAME_LEN
            || name.chars().any(char::is_control)
        {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid mount name"));
        }

        self.stage_local_mount_text(key, "name", trimmed, |mount| &mut mount.name)
    }

    #[cfg(unix)]
    pub(crate) fn stage_local_mount_group(&self, key: &str, group: &str) -> Result<bool, ApiError> {
        let trimmed = group.trim();
        if trimmed.len() > crate::limits::MAX_GROUP_LEN || group.chars().any(char::is_control) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid mount group",
            ));
        }

        self.stage_local_mount_text(key, "group", trimmed, |mount| &mut mount.group)
    }

    #[cfg(unix)]
    fn stage_local_mount_text(
        &self,
        key: &str,
        field: &str,
        value: &str,
        select: impl FnOnce(&mut Mount) -> &mut String,
    ) -> Result<bool, ApiError> {
        self.edit_saved_mounts(|entries, candidate| {
            let (index, mount) = local_saved_mount(&mut candidate.mounts, key)?;
            let previous = select(mount);
            if previous.as_str() == value {
                return Ok((false, false));
            }
            *previous = value.to_owned();
            entries
                .get_mut(index)
                .and_then(Value::as_object_mut)
                .ok_or_else(invalid_saved_config)?
                .insert(field.to_owned(), Value::String(previous.clone()));
            Ok((true, true))
        })
    }

    #[cfg(unix)]
    fn edit_saved_mounts<T>(
        &self,
        edit: impl FnOnce(&mut Vec<Value>, &mut FileConfig) -> Result<(T, bool), ApiError>,
    ) -> Result<T, ApiError> {
        let (store, raw) = self.saved_config_bytes()?;
        let mut document: Value =
            serde_json::from_slice(&raw).map_err(|_| invalid_saved_config())?;
        let mut candidate =
            FileConfig::deserialize(&document).map_err(|_| invalid_saved_config())?;
        validate::normalize_config(&mut candidate);
        let entries = document
            .as_object_mut()
            .ok_or_else(invalid_saved_config)?
            .entry("mounts")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(invalid_saved_config)?;
        let (value, changed) = edit(entries, &mut candidate)?;
        if !changed {
            return Ok(value);
        }
        if !validate::validate_config(&candidate, false).is_empty() {
            return Err(invalid_saved_config());
        }
        if store
            .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not save storage configuration",
                )
            })?
            .is_none()
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "storage configuration changed",
            ));
        }
        Ok(value)
    }

    #[cfg(unix)]
    fn saved_config_bytes(&self) -> Result<(&ConfigStore, Vec<u8>), ApiError> {
        let store = self.store.as_deref().ok_or_else(invalid_saved_config)?;
        let raw = store
            .load_raw(CONFIG_NAME)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not read storage configuration",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "storage configuration is missing")
            })?;
        Ok((store, raw))
    }

    #[cfg(unix)]
    pub(crate) fn create_local_directory(&self, key: &str, path: &str) -> Result<(), FsError> {
        self.open_writable_local_root(key)?
            .create_dir_no_follow(path)
            .map_err(|error| crate::fs::local::map_dir_error(error, path))
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    pub(crate) fn rename_local_entry(
        &self,
        key: &str,
        from: &str,
        to: &str,
    ) -> Result<(), FsError> {
        self.open_writable_local_root(key)?
            .rename_no_replace(from, to)
            .map_err(|error| crate::fs::local::map_dir_error(error, "rename path"))
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    pub(crate) fn sha256_local_file(
        &self,
        key: &str,
        path: &str,
        cancelled: &tokio_util::sync::CancellationToken,
    ) -> Result<(u64, String), FsError> {
        use std::{io::Read, os::unix::fs::MetadataExt};

        use sha2::{Digest, Sha256};

        use crate::{fs::local::map_dir_error, model::limits};

        let check_cancelled = || {
            if cancelled.is_cancelled() {
                return Err(FsError::Backend("checksum cancelled".into()));
            }
            Ok(())
        };
        let io_error = |error: std::io::Error| FsError::Backend(error.to_string());
        check_cancelled()?;
        let config = self.snapshot();
        let mount = enabled_local_mount(&config, key)?;
        let root =
            fg_files::ConfinedRoot::open(&mount.path).map_err(|err| map_dir_error(err, key))?;
        let source = root
            .open_read_no_follow(path)
            .map_err(|error| map_dir_error(error, "checksum source"))?
            .into_std();
        let initial = source.metadata().map_err(io_error)?;
        if initial.nlink() != 1 {
            return Err(FsError::PathTraversal(
                "checksum source must have exactly one link".into(),
            ));
        }
        let limit = limits::MAX_MANAGED_DIGEST_BYTES;
        if initial.len() > limit {
            return Err(FsError::TooLarge { limit });
        }
        let mut source = source.take(initial.len() + 1);
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; limits::STREAM_CHUNK_BYTES];
        let mut size = 0;
        loop {
            check_cancelled()?;
            let count = source.read(&mut buffer).map_err(io_error)?;
            if count == 0 {
                break;
            }
            size += count as u64;
            if size > initial.len() {
                return Err(FsError::SourceChanged);
            }
            hasher.update(&buffer[..count]);
        }
        check_cancelled()?;
        let current = root
            .open_read_no_follow(path)
            .map_err(|error| match error {
                fg_files::DirError::NotFound | fg_files::DirError::Forbidden => {
                    FsError::SourceChanged
                }
                other => map_dir_error(other, "checksum source"),
            })?
            .into_std()
            .metadata()
            .map_err(io_error)?;
        if size != initial.len() || local_file_revision(&current) != local_file_revision(&initial) {
            return Err(FsError::SourceChanged);
        }
        Ok((size, encode_sha256(&hasher.finalize())))
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    pub(crate) fn copy_local_file(
        &self,
        key: &str,
        from: &str,
        to: &str,
        expected_sha256: Option<&str>,
        cancelled: &tokio_util::sync::CancellationToken,
    ) -> Result<u64, FsError> {
        use std::{io::Read, os::unix::fs::MetadataExt, time::Instant};

        use sha2::{Digest, Sha256};

        use crate::{fs::local::map_dir_error, model::limits};

        let io_error = |error: std::io::Error| FsError::Backend(error.to_string());
        let deadline =
            expected_sha256.map(|_| Instant::now() + limits::MANAGED_VERIFIED_COPY_DEADLINE);
        let check_progress = || {
            if cancelled.is_cancelled() {
                return Err(FsError::Backend("copy cancelled".into()));
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(FsError::CopyTimedOut);
            }
            Ok(())
        };
        check_progress()?;
        let root = self.open_writable_local_root(key)?;
        let store = self
            .store
            .as_deref()
            .ok_or_else(|| FsError::Backend("private copy staging unavailable".into()))?;
        let mut source = root
            .open_read_no_follow(from)
            .map_err(|error| map_dir_error(error, "copy source"))?
            .into_std();
        let initial = source.metadata().map_err(io_error)?;
        if initial.nlink() != 1 {
            return Err(FsError::PathTraversal(
                "copy source must have exactly one link".into(),
            ));
        }
        let limit = self.snapshot().effective_max_upload_bytes();
        if initial.len() > limit {
            return Err(FsError::TooLarge { limit });
        }

        let mut staged = root
            .stage_upload(to, store.dir())
            .map_err(local_upload_error)?;
        let mut buffer = vec![0; limits::STREAM_CHUNK_BYTES];
        let mut size = 0;
        let mut verification = expected_sha256.map(|expected| (expected, Sha256::new()));
        loop {
            check_progress()?;
            let count = source.read(&mut buffer).map_err(io_error)?;
            if count == 0 {
                break;
            }
            size += count as u64;
            if size > limit {
                return Err(FsError::TooLarge { limit });
            }
            if size > initial.len() {
                return Err(FsError::SourceChanged);
            }
            staged.write_all(&buffer[..count]).map_err(io_error)?;
            if let Some((_, hasher)) = &mut verification {
                hasher.update(&buffer[..count]);
            }
        }

        // Reopen the source path after copying to detect replacement as well as
        // changes made through an already-open handle.
        let current = root
            .open_read_no_follow(from)
            .map_err(|error| match error {
                fg_files::DirError::NotFound | fg_files::DirError::Forbidden => {
                    FsError::SourceChanged
                }
                other => map_dir_error(other, "copy source"),
            })?
            .into_std()
            .metadata()
            .map_err(io_error)?;
        if size != initial.len()
            || local_file_revision(&current) != local_file_revision(&initial)
            || verification
                .is_some_and(|(expected, hasher)| expected != encode_sha256(&hasher.finalize()))
        {
            return Err(FsError::SourceChanged);
        }
        check_progress()?;
        staged.publish().map_err(local_upload_error)?;
        Ok(size)
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    pub(crate) fn stage_local_upload(
        &self,
        key: &str,
        path: &str,
    ) -> Result<fg_files::root::StagedUpload, FsError> {
        let store = self
            .store
            .as_deref()
            .ok_or_else(|| FsError::Backend("private upload staging unavailable".into()))?;
        self.open_writable_local_root(key)?
            .stage_upload(path, store.dir())
            .map_err(local_upload_error)
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    pub(crate) fn root_upload_max_bytes(&self, key: &str) -> Option<u64> {
        let store = self.store.as_deref()?;
        let root = self.open_writable_local_root(key).ok()?;
        root.root_upload_supported(store.dir())
            .then(|| self.snapshot().effective_max_upload_bytes())
    }

    #[cfg(unix)]
    fn open_writable_local_root(&self, key: &str) -> Result<fg_files::ConfinedRoot, FsError> {
        use crate::fs::local::map_dir_error;

        let config = self.snapshot();
        let mount = enabled_local_mount(&config, key)?;
        if mount.read_only {
            return Err(FsError::ReadOnly);
        }
        fg_files::ConfinedRoot::open(&mount.path).map_err(|err| map_dir_error(err, key))
    }

    /// Opens an enabled, **writable** mount by `key` for WP-70 (`fg-backup`).
    ///
    /// Rejects disabled mounts ([`FsError::Disabled`]) and read-only mounts ([`FsError::ReadOnly`]).
    pub fn open_mount_for_backup(
        &self,
        key: &str,
    ) -> std::result::Result<Arc<dyn StorageFs>, FsError> {
        let fs = self.open_mount(key)?;
        if fs.read_only() {
            return Err(FsError::ReadOnly);
        }
        Ok(fs)
    }

    /// Instantiates a [`StorageFs`] directly from a [`Mount`] specification.
    pub fn open_mount_spec(
        &self,
        mount: &Mount,
        max_list_entries: usize,
    ) -> std::result::Result<Arc<dyn StorageFs>, FsError> {
        if self.local_only && mount.kind != MountKind::Local {
            return Err(FsError::Unsupported(
                "remote storage mounts are unavailable in this runtime".into(),
            ));
        }
        match mount.kind {
            MountKind::Local => {
                let max_list_entries = if self.local_only {
                    max_list_entries.min(crate::limits::MAX_LIST_ENTRIES)
                } else {
                    max_list_entries
                };
                let local = LocalFs::open(&mount.path, mount.read_only, max_list_entries)?;
                let local = if self.local_only {
                    local.with_bounded_listing()
                } else {
                    local
                };
                Ok(Arc::new(local))
            }
            MountKind::Webdav => {
                let dav = WebDavFs::open(mount, max_list_entries)?;
                Ok(Arc::new(dav))
            }
            MountKind::Smb => {
                let factory = self.smb_factory.load_full();
                let smb = SmbFs::open(mount, factory.as_ref().as_ref(), max_list_entries)?;
                Ok(Arc::new(smb))
            }
        }
    }

    /// Validates and tests live connectivity to a mount by opening it and listing its root.
    pub async fn test_mount(&self, mount: &Mount) -> std::result::Result<MountTestResult, FsError> {
        let problems = validate::validate_mount(mount, "", true);
        if let Some(first) = problems.first() {
            return Err(FsError::Backend(format!(
                "{}: {}",
                first.field, first.reason
            )));
        }
        let max_entries = self.snapshot().effective_max_list_entries();
        let fs = self.open_mount_spec(mount, max_entries)?;
        let entries = fs.list("").await?;
        Ok(MountTestResult {
            ok: true,
            kind: mount.kind,
            read_only: fs.read_only(),
            entry_count: entries.len(),
        })
    }

    /// Writes a backup artifact into `dir/filename` on an enabled, writable mount (WP-70 helper).
    ///
    /// Automatically creates missing subdirectories along `dir`.
    pub async fn write_backup_file(
        &self,
        mount_key: &str,
        dir: &str,
        filename: &str,
        data: Vec<u8>,
    ) -> std::result::Result<u64, FsError> {
        let len = data.len() as u64;
        self.write_backup_stream(
            mount_key,
            dir,
            filename,
            Box::new(Cursor::new(data)),
            Some(len),
        )
        .await
    }

    /// Streams a backup artifact into `dir/filename` on an enabled, writable mount (WP-70 helper).
    pub async fn write_backup_stream(
        &self,
        mount_key: &str,
        dir: &str,
        filename: &str,
        reader: Box<dyn AsyncRead + Send + Unpin>,
        content_len: Option<u64>,
    ) -> std::result::Result<u64, FsError> {
        let cfg = self.snapshot();
        let fs = self.open_mount_for_backup(mount_key)?;
        let dir_segs = normalize_rel_path(dir)?;
        let file_segs = validate_backup_filename(filename)?;

        ensure_dir_chain(fs.as_ref(), &dir_segs).await?;

        let mut target_segs = dir_segs;
        target_segs.extend(file_segs);
        let target = join_segments(&target_segs);
        let max_upload = cfg.effective_max_upload_bytes();
        fs.write_stream(&target, reader, content_len, Some(max_upload))
            .await
    }

    /// Lists backup files (non-directory entries) stored in `dir` on an enabled mount (WP-70 helper).
    pub async fn list_backup_files(
        &self,
        mount_key: &str,
        dir: &str,
    ) -> std::result::Result<Vec<FileEntry>, FsError> {
        let fs = self.open_mount(mount_key)?;
        let dir_clean = join_segments(&normalize_rel_path(dir)?);
        let entries = fs.list(&dir_clean).await?;
        Ok(entries.into_iter().filter(|e| !e.is_dir).collect())
    }

    /// Reads a backup file from `dir/filename` into memory on an enabled mount (WP-70 helper).
    pub async fn read_backup_file(
        &self,
        mount_key: &str,
        dir: &str,
        filename: &str,
    ) -> std::result::Result<Vec<u8>, FsError> {
        let mut stream = self.read_backup_stream(mount_key, dir, filename).await?;
        let mut out = Vec::new();
        stream
            .reader
            .read_to_end(&mut out)
            .await
            .map_err(|err| FsError::Backend(format!("failed to read backup file: {err}")))?;
        Ok(out)
    }

    /// Opens a streaming reader for a backup file at `dir/filename` (WP-70 helper).
    pub async fn read_backup_stream(
        &self,
        mount_key: &str,
        dir: &str,
        filename: &str,
    ) -> std::result::Result<ReadStream, FsError> {
        let fs = self.open_mount(mount_key)?;
        let target = backup_target_path(dir, filename)?;
        fs.read_stream(&target, None).await
    }

    /// Deletes a backup file at `dir/filename` on an enabled, writable mount (WP-70 helper).
    pub async fn delete_backup_file(
        &self,
        mount_key: &str,
        dir: &str,
        filename: &str,
    ) -> std::result::Result<(), FsError> {
        let fs = self.open_mount_for_backup(mount_key)?;
        let target = backup_target_path(dir, filename)?;
        fs.remove(&target, false).await
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) fn local_upload_error(error: fg_files::DirError) -> FsError {
    match error {
        fg_files::DirError::CrossMount => FsError::Unsupported(
            "local upload requires the destination and configuration directory to share a filesystem"
                .into(),
        ),
        other => crate::fs::local::map_dir_error(other, "upload path"),
    }
}

#[cfg(unix)]
fn invalid_saved_config() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid storage configuration")
}

#[cfg(unix)]
fn ambiguous_mount_key() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "mount key is ambiguous")
}

#[cfg(unix)]
fn local_saved_mount<'a>(
    mounts: &'a mut [Mount],
    key: &str,
) -> Result<(usize, &'a mut Mount), ApiError> {
    let mut matches = mounts
        .iter_mut()
        .enumerate()
        .filter(|(_, mount)| mount.key.trim() == key);
    let (index, mount) = matches
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "storage mount not found"))?;
    if matches.next().is_some() {
        return Err(ambiguous_mount_key());
    }
    if mount.kind != MountKind::Local {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "only local storage mounts can be staged",
        ));
    }
    Ok((index, mount))
}

fn enabled_mount<'a>(config: &'a FileConfig, key: &str) -> Result<&'a Mount, FsError> {
    let mount = config
        .mounts
        .iter()
        .find(|mount| mount.key == key)
        .ok_or_else(|| FsError::NotFound(format!("mount {key:?}")))?;
    if !mount.enable {
        return Err(FsError::Disabled(key.to_owned()));
    }
    Ok(mount)
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn local_file_revision(meta: &std::fs::Metadata) -> (u64, u64, u64, u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;

    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.nlink(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) fn encode_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(64);
    for byte in bytes {
        write!(encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

#[cfg(unix)]
fn enabled_local_mount<'a>(config: &'a FileConfig, key: &str) -> Result<&'a Mount, FsError> {
    let mount = enabled_mount(config, key)?;
    if mount.kind != MountKind::Local {
        return Err(FsError::Unsupported(
            "remote storage mounts are unavailable in this runtime".into(),
        ));
    }
    Ok(mount)
}

fn validate_backup_filename(filename: &str) -> std::result::Result<Vec<String>, FsError> {
    let segs = normalize_rel_path(filename)?;
    if segs.len() != 1 {
        return Err(FsError::PathTraversal(
            "backup filename must be a single path segment".to_string(),
        ));
    }
    Ok(segs)
}

fn backup_target_path(dir: &str, filename: &str) -> std::result::Result<String, FsError> {
    let mut segs = normalize_rel_path(dir)?;
    segs.extend(validate_backup_filename(filename)?);
    Ok(join_segments(&segs))
}

async fn ensure_dir_chain(
    fs: &dyn StorageFs,
    dir_segs: &[String],
) -> std::result::Result<(), FsError> {
    let mut cur = Vec::with_capacity(dir_segs.len());
    for seg in dir_segs {
        cur.push(seg.clone());
        let path = join_segments(&cur);
        match fs.mkdir(&path).await {
            Ok(()) | Err(FsError::AlreadyExists(_)) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn saved_local_mount_inventory_requires_stable_keys_and_bounded_metadata() -> Result<()> {
        use serde_json::json;

        let root = tempfile::tempdir()?;
        let store = ConfigStore::open(root.path())?;
        let manager = StorageManager::load(store.clone())?;
        store.save(
            CONFIG_NAME,
            &json!({"mounts":[
                {"name":"Legacy mount"}, {"key":" stable ","name":" Local mount "}
            ]}),
        )?;
        let saved = manager.list_saved_local_mounts().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].mount.key, "stable");
        assert_eq!(saved[0].mount.name, "Local mount");
        assert!(!saved[0].active_local);

        for (mounts, status) in [
            (
                json!([{"key":"stable","name":"Local"},{"key":" stable ","kind":"webdav"}]),
                StatusCode::CONFLICT,
            ),
            (
                json!([{"key":"invalid/key","name":"Local"}]),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!([{"key":"stable","name":"Local","remark":"x".repeat(crate::limits::MAX_REMARK_LEN + 1)}]),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!(vec![json!({}); crate::limits::MAX_MOUNTS + 1]),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            store.save(CONFIG_NAME, &json!({"mounts":mounts}))?;
            assert_eq!(
                manager
                    .list_saved_local_mounts()
                    .err()
                    .map(|error| error.status),
                Some(status)
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn saved_mount_comparison_detects_path_changes_without_resolving_them() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = ConfigStore::open(&root.path().join("config"))?;
        let mut config = FileConfig {
            mounts: vec![Mount {
                key: "local".into(),
                name: "Local".into(),
                path: root.path().join("active"),
                ..Default::default()
            }],
            ..Default::default()
        };
        store.save(CONFIG_NAME, &config)?;
        let manager = StorageManager::load(store.clone())?;
        config.mounts[0].path = store.dir().join("missing");
        store.save(CONFIG_NAME, &config)?;

        let comparison = manager.compare_saved_local_mount("local").unwrap().unwrap();
        assert!(comparison.path);
        assert!(manager.saved_local_mount("local").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn local_directory_creation_refuses_parent_links_and_preserves_existing_entries() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("parent")).unwrap();
        symlink("parent", root.path().join("link")).unwrap();
        let manager = StorageManager::in_memory(FileConfig {
            mounts: vec![Mount {
                key: "local".into(),
                name: "Local".into(),
                enable: true,
                kind: MountKind::Local,
                path: root.path().into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(
            manager
                .create_local_directory("local", "link/refused")
                .is_err()
        );
        assert!(!root.path().join("parent/refused").exists());
        assert!(matches!(
            manager.create_local_directory("local", "link"),
            Err(FsError::AlreadyExists(_))
        ));
        assert!(root.path().join("link").is_symlink());
        manager
            .create_local_directory("local", "parent/fresh")
            .unwrap();
        let created = root.path().join("parent/fresh").metadata().unwrap();
        assert!(created.is_dir());
        assert_eq!(created.permissions().mode() & 0o077, 0);
    }

    #[tokio::test]
    async fn open_mount_for_backup_rejects_read_only_and_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FileConfig {
            mounts: vec![
                Mount {
                    key: "writable0001".into(),
                    name: "Writable".into(),
                    enable: true,
                    kind: MountKind::Local,
                    path: PathBuf::from(tmp.path()),
                    read_only: false,
                    ..Default::default()
                },
                Mount {
                    key: "readonly0002".into(),
                    name: "ReadOnly".into(),
                    enable: true,
                    kind: MountKind::Local,
                    path: PathBuf::from(tmp.path()),
                    read_only: true,
                    ..Default::default()
                },
                Mount {
                    key: "disabled0003".into(),
                    name: "Disabled".into(),
                    enable: false,
                    kind: MountKind::Local,
                    path: PathBuf::from(tmp.path()),
                    read_only: false,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mgr = StorageManager::in_memory(cfg);
        assert!(mgr.open_mount_for_backup("writable0001").is_ok());
        assert_eq!(
            mgr.open_mount_for_backup("readonly0002").err(),
            Some(FsError::ReadOnly)
        );
        assert!(matches!(
            mgr.open_mount_for_backup("disabled0003"),
            Err(FsError::Disabled(_))
        ));
        assert!(matches!(
            mgr.open_mount_for_backup("missing00000"),
            Err(FsError::NotFound(_))
        ));

        // Backup write / list / read / delete roundtrip.
        let written = mgr
            .write_backup_file(
                "writable0001",
                "backups/daily",
                "snap-1.zip",
                b"zipdata".to_vec(),
            )
            .await
            .unwrap();
        assert_eq!(written, 7);

        let files = mgr
            .list_backup_files("writable0001", "backups/daily")
            .await
            .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "snap-1.zip");

        let data = mgr
            .read_backup_file("writable0001", "backups/daily", "snap-1.zip")
            .await
            .unwrap();
        assert_eq!(data, b"zipdata");

        // Read-only mount rejects backup writes and deletes.
        assert_eq!(
            mgr.write_backup_file("readonly0002", "backups/daily", "snap-2.zip", b"x".to_vec())
                .await,
            Err(FsError::ReadOnly)
        );
        assert_eq!(
            mgr.delete_backup_file("readonly0002", "backups/daily", "snap-1.zip")
                .await,
            Err(FsError::ReadOnly)
        );

        mgr.delete_backup_file("writable0001", "backups/daily", "snap-1.zip")
            .await
            .unwrap();
        assert!(
            mgr.list_backup_files("writable0001", "backups/daily")
                .await
                .unwrap()
                .is_empty()
        );
    }
}
