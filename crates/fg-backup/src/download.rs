use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use rustix::{
    fs::{AtFlags, Dir, FileType, Mode, OFlags, open, openat, statat},
    io::Errno,
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf, Take},
    sync::{OwnedSemaphorePermit, Semaphore},
};

use crate::{
    archive::{self, ArchiveEntry},
    model::limits,
    restore::{self, RestoreError, RestorePreflight},
    retention::{RetentionCandidate, parse_backup_timestamp},
    runtime::ManagerError,
};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW);
const MAX_DOWNLOADS: usize = 2;

#[derive(Clone)]
pub(crate) struct LocalDownloads {
    config_dir: Arc<File>,
    slots: Arc<Semaphore>,
}

impl LocalDownloads {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let dir = open(path, DIRECTORY_FLAGS, Mode::empty()).map_err(io::Error::from)?;
        Ok(Self {
            config_dir: Arc::new(File::from(dir)),
            slots: Arc::new(Semaphore::new(MAX_DOWNLOADS)),
        })
    }

    pub(crate) async fn open_archive(
        &self,
        name: &str,
    ) -> Result<(impl AsyncRead + Send + Unpin + use<>, u64), ManagerError> {
        if parse_backup_timestamp(name).is_none() {
            return Err(ManagerError::BadRequest("invalid backup filename".into()));
        }
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagerError::Conflict("backup downloads are busy".into()))?;
        let config_dir = self.config_dir.clone();
        let name = name.to_owned();
        let (file, size, permit) = tokio::task::spawn_blocking(move || {
            let (file, size) = open_archive(&config_dir, &name)?;
            Ok::<_, ManagerError>((file, size, permit))
        })
        .await
        .map_err(|_| ManagerError::Io("backup download failed".into()))??;
        Ok((
            ArchiveReader {
                file: tokio::fs::File::from_std(file).take(size),
                _permit: permit,
            },
            size,
        ))
    }

    /// Packs private top-level JSON files from the pinned configuration directory.
    pub(crate) fn pack_current_config(&self, now: OffsetDateTime) -> Result<Vec<u8>, ManagerError> {
        let owner = self.config_dir.metadata().map_err(io_error)?.uid();
        let mut entries = Vec::new();
        let mut remaining = limits::MAX_ARCHIVE_BYTES;
        let names = Dir::read_from(self.config_dir.as_ref()).map_err(open_error)?;
        for (index, entry) in names.enumerate() {
            if index >= limits::MAX_LOCAL_DIRECTORY_ENTRIES + 2 {
                return Err(export_invalid());
            }
            let entry = entry.map_err(open_error)?;
            let name = entry.file_name();
            let Ok(basename) = name.to_str() else {
                continue;
            };
            if !archive::is_valid_config_filename(basename) {
                continue;
            }
            let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
            let file = match openat(self.config_dir.as_ref(), name, flags, Mode::empty()) {
                Ok(file) => File::from(file),
                Err(Errno::NOENT | Errno::LOOP) => continue,
                Err(error) => return Err(open_error(error)),
            };
            let meta = file.metadata().map_err(io_error)?;
            if !meta.is_file() {
                continue;
            }
            if meta.uid() != owner || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
                return Err(ManagerError::Forbidden(
                    "configuration file is not private".into(),
                ));
            }
            let limit = remaining.min(limits::MAX_SINGLE_FILE_BYTES);
            if entries.len() == limits::MAX_ARCHIVE_ENTRIES || meta.len() > limit as u64 {
                return Err(export_invalid());
            }
            let mut data = Vec::with_capacity(meta.len() as usize);
            file.take(limit as u64 + 1)
                .read_to_end(&mut data)
                .map_err(io_error)?;
            if data.len() > limit {
                return Err(export_invalid());
            }
            let json = std::str::from_utf8(&data).map_err(|_| export_invalid())?;
            serde_json::from_str::<serde::de::IgnoredAny>(json).map_err(|_| export_invalid())?;
            remaining -= data.len();
            entries.push(ArchiveEntry {
                name: basename.into(),
                data,
            });
        }
        if entries.is_empty() {
            return Err(export_invalid());
        }
        let archive = archive::pack_entries(&entries, now).map_err(|_| export_invalid())?;
        if archive.len() as u64 > limits::MAX_LOCAL_DOWNLOAD_BYTES {
            return Err(export_invalid());
        }
        Ok(archive)
    }

    /// Preflights a pinned local archive without opening any live settings.
    pub(crate) fn preflight_archive(
        &self,
        name: &str,
        password: Option<&str>,
    ) -> Result<RestorePreflight, ManagerError> {
        if parse_backup_timestamp(name).is_none() {
            return Err(ManagerError::BadRequest("invalid backup filename".into()));
        }
        let (file, size) = open_archive(&self.config_dir, name)?;
        let limit = limits::MAX_UPLOAD_BYTES;
        if size > limit as u64 {
            return Err(RestoreError::PayloadTooLarge { max: limit }.into());
        }
        let mut data = Vec::with_capacity(size as usize);
        file.take(limit as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|_| ManagerError::Io("backup preflight failed".into()))?;
        restore::preflight_from_bytes(data, password).map_err(Into::into)
    }

    /// Reads directory entries and metadata without opening archive files.
    pub(crate) fn retention_candidates(&self) -> Result<Vec<RetentionCandidate>, ManagerError> {
        let owner = self.config_dir.metadata().map_err(io_error)?.uid();
        let Some(directory) = open_local_directory(&self.config_dir, owner)? else {
            return Ok(Vec::new());
        };
        let entries = Dir::read_from(&directory).map_err(open_error)?;
        let mut candidates = Vec::new();
        let mut scanned = 0;
        for entry in entries {
            let entry = entry.map_err(open_error)?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            scanned += 1;
            if scanned > limits::MAX_LOCAL_DIRECTORY_ENTRIES {
                return Err(ManagerError::BadRequest(
                    "backup directory has too many entries".into(),
                ));
            }
            let Ok(basename) = name.to_str() else {
                continue;
            };
            let Some(created_at) = parse_backup_timestamp(basename) else {
                continue;
            };
            let stat = match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => continue,
                Err(error) => return Err(open_error(error)),
            };
            if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
                candidates.push(RetentionCandidate {
                    name: basename.into(),
                    created_at,
                });
            }
        }
        Ok(candidates)
    }
}

fn open_local_directory(config_dir: &File, owner: u32) -> Result<Option<File>, ManagerError> {
    let directory = match openat(
        config_dir,
        limits::LOCAL_BACKUP_DIR,
        DIRECTORY_FLAGS,
        Mode::empty(),
    ) {
        Ok(directory) => File::from(directory),
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(open_error(error)),
    };
    let dir_meta = directory.metadata().map_err(io_error)?;
    if dir_meta.uid() != owner || dir_meta.mode() & 0o077 != 0 {
        return Err(ManagerError::Forbidden(
            "backup directory is not private".into(),
        ));
    }
    Ok(Some(directory))
}

fn open_archive(config_dir: &File, name: &str) -> Result<(File, u64), ManagerError> {
    let owner = config_dir.metadata().map_err(io_error)?.uid();
    let directory = open_local_directory(config_dir, owner)?
        .ok_or_else(|| ManagerError::NotFound("backup not found".into()))?;

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = openat(&directory, name, flags, Mode::empty())
        .map(File::from)
        .map_err(open_error)?;
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(ManagerError::NotFound("backup not found".into()));
    }
    if meta.uid() != owner || meta.mode() & 0o077 != 0 {
        return Err(ManagerError::Forbidden("backup file is not private".into()));
    }
    if meta.len() > limits::MAX_LOCAL_DOWNLOAD_BYTES {
        return Err(ManagerError::BadRequest(
            "backup exceeds download size limit".into(),
        ));
    }
    Ok((file, meta.len()))
}

fn open_error(error: Errno) -> ManagerError {
    match error {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP => {
            ManagerError::NotFound("backup not found".into())
        }
        Errno::ACCESS | Errno::PERM => ManagerError::Forbidden("backup not accessible".into()),
        _ => io_error(io::Error::from(error)),
    }
}

fn io_error(_: io::Error) -> ManagerError {
    ManagerError::Io("backup download failed".into())
}

fn export_invalid() -> ManagerError {
    ManagerError::Io("cannot export current configuration".into())
}

/// A download retains its slot and original file until the response body is dropped.
struct ArchiveReader {
    file: Take<tokio::fs::File>,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for ArchiveReader {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_read(context, buffer)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, DirBuilder, OpenOptions},
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink},
    };

    use super::*;

    const NAME: &str = "ferrumgate-backup-20261129-000000.zip";

    fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?
            .write_all(bytes)
    }

    #[tokio::test]
    async fn archive_readers_hold_slots_and_keep_the_open_file_after_pruning() -> anyhow::Result<()>
    {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let path = directory.join(NAME);
        write_private(&path, b"first archive")?;
        let downloads = LocalDownloads::open(config.path())?;

        let (mut held, length) = downloads.open_archive(NAME).await?;
        assert_eq!(length, 13);
        let (second, _) = downloads.open_archive(NAME).await?;
        assert!(matches!(
            downloads.open_archive(NAME).await,
            Err(ManagerError::Conflict(_))
        ));
        drop(second);
        fs::remove_file(&path)?;
        write_private(&path, b"replacement")?;
        let (mut current, _) = downloads.open_archive(NAME).await?;
        let mut original = Vec::new();
        held.read_to_end(&mut original).await?;
        let mut replaced = Vec::new();
        current.read_to_end(&mut replaced).await?;
        assert_eq!(original, b"first archive");
        assert_eq!(replaced, b"replacement");
        Ok(())
    }

    #[tokio::test]
    async fn archive_reader_rejects_file_symlinks_hardlinks_and_replaced_directory()
    -> anyhow::Result<()> {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        let outside = tempfile::tempdir()?;
        DirBuilder::new().mode(0o700).create(&directory)?;
        let path = directory.join(NAME);
        let target = outside.path().join(NAME);
        write_private(&target, b"not a backup")?;
        let downloads = LocalDownloads::open(config.path())?;

        symlink(&target, &path)?;
        assert!(matches!(
            downloads.open_archive(NAME).await,
            Err(ManagerError::NotFound(_))
        ));
        fs::remove_file(&path)?;
        fs::hard_link(&target, &path)?;
        assert!(matches!(
            downloads.open_archive(NAME).await,
            Err(ManagerError::NotFound(_))
        ));
        fs::remove_dir_all(&directory)?;
        symlink(outside.path(), &directory)?;
        assert!(matches!(
            downloads.open_archive(NAME).await,
            Err(ManagerError::NotFound(_))
        ));
        Ok(())
    }

    #[test]
    fn retention_inspects_metadata_and_refuses_a_partial_scan() -> anyhow::Result<()> {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        let downloads = LocalDownloads::open(config.path())?;
        assert!(downloads.retention_candidates()?.is_empty());
        DirBuilder::new().mode(0o700).create(&directory)?;
        let archive = directory.join(NAME);
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o000)
            .open(&archive)?;
        let candidates = downloads.retention_candidates()?;
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, NAME);

        for index in 0..limits::MAX_LOCAL_DIRECTORY_ENTRIES {
            File::create(directory.join(format!("foreign-{index}")))?;
        }
        assert!(matches!(
            downloads.retention_candidates(),
            Err(ManagerError::BadRequest(_))
        ));
        assert!(archive.is_file());
        Ok(())
    }

    #[tokio::test]
    async fn current_export_body_holds_its_slot_without_blocking_drain() -> anyhow::Result<()> {
        use crate::{
            routes::current_download,
            runtime::{BackupManager, Deps},
        };

        let root = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(root.path())?;
        store.save("fixture", &serde_json::json!({"value": 1}))?;
        let manager = Arc::new(BackupManager::load(store, Deps::default())?);
        let first = current_download(&manager).await?;
        assert!(matches!(
            current_download(&manager).await,
            Err(ManagerError::Conflict(_))
        ));
        drop(first);
        let second = current_download(&manager).await?;
        let (_drain, rx) = tokio::sync::watch::channel(true);
        tokio::time::timeout(std::time::Duration::from_secs(1), manager.run_scheduler(rx)).await?;
        drop(second);
        Ok(())
    }

    #[test]
    fn current_export_uses_private_json_from_the_pinned_directory() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("config");
        let pinned = parent.path().join("pinned");
        let outside = parent.path().join("external.json");
        fs::create_dir(&root)?;
        write_private(&root.join("fixture.json"), br#"{"value":1}"#)?;
        write_private(&outside, br#"{"value":2}"#)?;
        symlink(&outside, root.join("link.json"))?;
        let downloads = LocalDownloads::open(&root)?;
        fs::rename(&root, &pinned)?;
        fs::create_dir(&root)?;
        fs::hard_link(&outside, root.join("replacement.json"))?;

        let now = OffsetDateTime::UNIX_EPOCH;
        let archive = archive::unpack_and_validate(&downloads.pack_current_config(now)?)?;
        assert_eq!(archive.entries.len(), 1);
        assert_eq!(archive.entries[0].name, "fixture.json");
        assert_eq!(archive.entries[0].data, br#"{"value":1}"#);

        let hardlink = pinned.join("hardlink.json");
        fs::hard_link(&outside, &hardlink)?;
        assert!(matches!(
            downloads.pack_current_config(now),
            Err(ManagerError::Forbidden(_))
        ));
        fs::remove_file(&hardlink)?;
        write_private(&pinned.join("invalid.json"), b"not valid JSON")?;
        assert!(matches!(
            downloads.pack_current_config(now),
            Err(ManagerError::Io(_))
        ));
        Ok(())
    }

    #[test]
    fn preflight_checks_plain_archive_and_restore_limits() -> anyhow::Result<()> {
        use crate::{
            archive::{ArchiveEntry, pack_entries},
            crypto,
        };

        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let downloads = LocalDownloads::open(config.path())?;
        let bytes = pack_entries(
            &[ArchiveEntry {
                name: "fixture.json".into(),
                data: br#"{"setting":true}"#.to_vec(),
            }],
            time::OffsetDateTime::UNIX_EPOCH,
        )?;
        let archive = directory.join(NAME);
        write_private(&archive, &bytes)?;
        assert_eq!(
            downloads.preflight_archive(NAME, None)?,
            RestorePreflight {
                entry_count: 1,
                has_account: false,
            }
        );
        assert_eq!(fs::read(archive)?, bytes);

        let invalid = "ferrumgate-backup-20261129-000001.zip";
        write_private(&directory.join(invalid), b"not a zip")?;
        assert!(matches!(
            downloads.preflight_archive(invalid, None),
            Err(ManagerError::Restore(RestoreError::Archive(_)))
        ));

        let encrypted = "ferrumgate-backup-20261129-000002.zip.enc";
        write_private(&directory.join(encrypted), crypto::MAGIC)?;
        assert!(matches!(
            downloads.preflight_archive(encrypted, None),
            Err(ManagerError::Restore(RestoreError::PasswordRequired))
        ));

        let large = "ferrumgate-backup-20261129-000003.zip";
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(directory.join(large))?
            .set_len(limits::MAX_UPLOAD_BYTES as u64 + 1)?;
        assert!(matches!(
            downloads.preflight_archive(large, None),
            Err(ManagerError::Restore(RestoreError::PayloadTooLarge { .. }))
        ));
        Ok(())
    }
}
