use std::{
    fs::{File, Metadata},
    future::Future,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use rustix::{
    fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, open, openat, statat},
    io::Errno,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf, Take},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_util::sync::CancellationToken;

use crate::{
    archive::{self, ArchiveEntry},
    model::{BackupEntry, BackupTarget, limits},
    restore::{self, ACCOUNT_FILES, RestoreError, RestorePreflight},
    retention::{RetentionCandidate, parse_backup_timestamp},
    runtime::{ManagerError, format_rfc3339},
    validate,
};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW);
const MAX_DOWNLOADS: usize = 2;
const ARCHIVE_READ_CHUNK: usize = 64 * 1024;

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

    pub(crate) fn config_dir(&self) -> &File {
        &self.config_dir
    }

    pub(crate) fn ensure_live_config_dir(&self, path: &Path) -> Result<(), ManagerError> {
        let current = open(path, DIRECTORY_FLAGS, Mode::empty())
            .map(File::from)
            .map_err(|_| configuration_changed())?;
        let current = current.metadata().map_err(io_error)?;
        let pinned = self.config_dir.metadata().map_err(io_error)?;
        if (pinned.dev(), pinned.ino()) != (current.dev(), current.ino()) {
            return Err(configuration_changed());
        }
        Ok(())
    }

    fn try_slot(&self) -> Result<OwnedSemaphorePermit, ManagerError> {
        self.slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ManagerError::Conflict("backup downloads are busy".into()))
    }

    pub(crate) async fn open_archive(
        &self,
        name: &str,
        expected_revision: Option<String>,
    ) -> Result<(impl AsyncRead + Send + Unpin + use<>, u64), ManagerError> {
        if parse_backup_timestamp(name).is_none() {
            return Err(ManagerError::BadRequest("invalid backup filename".into()));
        }
        let permit = self.try_slot()?;
        let config_dir = self.config_dir.clone();
        let name = name.to_owned();
        let (file, before, permit) = tokio::task::spawn_blocking(move || {
            let (file, before) = open_download_archive(&config_dir, &name, None)?;
            if expected_revision.is_some_and(|revision| before.archive_revision(&name) != revision)
            {
                return Err(ManagerError::ArchiveRevisionChanged);
            }
            Ok::<_, ManagerError>((file, before, permit))
        })
        .await
        .map_err(|_| ManagerError::Io("backup download failed".into()))??;
        let size = before.size;
        let state = if size == 0 {
            ArchiveRead::Done
        } else {
            ArchiveRead::Prefix {
                file: tokio::fs::File::from_std(file).take(size - 1),
                before,
            }
        };
        Ok((
            ArchiveReader {
                state,
                _permit: permit,
            },
            size,
        ))
    }

    pub(crate) async fn verify_archive(
        &self,
        name: String,
        expected: [u8; 32],
        expected_bytes: Option<u64>,
        expected_revision: Option<String>,
        cancel: &CancellationToken,
    ) -> Result<(bool, u64, String), ManagerError> {
        if parse_backup_timestamp(&name).is_none() {
            return Err(ManagerError::BadRequest("invalid backup filename".into()));
        }
        let permit = self.try_slot()?;
        let config_dir = self.config_dir.clone();
        let cancel = cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if cancel.is_cancelled() {
                return Err(verification_canceled());
            }
            let (mut file, before) = open_download_archive(&config_dir, &name, expected_bytes)?;
            let archive_revision = before.archive_revision(&name);
            if expected_revision.is_some_and(|revision| revision != archive_revision) {
                return Err(ManagerError::ArchiveRevisionChanged);
            }
            let mut hash = Sha256::new();
            let mut buffer = [0; ARCHIVE_READ_CHUNK];
            let mut remaining = before.size;
            while remaining != 0 {
                if cancel.is_cancelled() {
                    return Err(verification_canceled());
                }
                let len = remaining.min(buffer.len() as u64) as usize;
                file.read_exact(&mut buffer[..len]).map_err(|error| {
                    if error.kind() == io::ErrorKind::UnexpectedEof {
                        verification_changed()
                    } else {
                        io_error(error)
                    }
                })?;
                hash.update(&buffer[..len]);
                remaining -= len as u64;
            }
            if !metadata_matches(&file, &before)? {
                return Err(verification_changed());
            }
            if cancel.is_cancelled() {
                return Err(verification_canceled());
            }
            let actual: [u8; 32] = hash.finalize().into();
            Ok((actual == expected, before.size, archive_revision))
        });
        tokio::time::timeout(Duration::from_secs(30), worker)
            .await
            .map_err(|_| ManagerError::Io("backup verification timed out".into()))?
            .map_err(|_| ManagerError::Io("backup verification failed".into()))?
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

    /// Validates a pinned archive and compares the restore targets with the observed bytes.
    pub(crate) fn preflight_archive(
        &self,
        name: &str,
        password: Option<&str>,
        keep_account: bool,
        cancel: &CancellationToken,
    ) -> Result<RestorePreflight, ManagerError> {
        ensure_preflight_running(cancel)?;
        if parse_backup_timestamp(name).is_none() {
            return Err(ManagerError::BadRequest("invalid backup filename".into()));
        }
        let (mut file, before) = open_archive(&self.config_dir, name)?;
        let data = read_preflight_snapshot(&mut file, &before, limits::MAX_UPLOAD_BYTES, cancel)?;
        let archive_sha256 = preflight_archive_digest(&data, cancel)?;
        let zip = restore::preflight_zip(data.into(), password)?;
        let preview =
            self.compare_restore_archive(&zip, archive_sha256, keep_account, cancel, |_| Ok(()))?;
        // Check the named archive again after comparing the configuration.
        // The original descriptor alone would still refer to a renamed file.
        self.ensure_named_archive_snapshot(name, &before)?;
        Ok(preview)
    }

    pub(crate) fn read_restore_candidate(
        &self,
        name: &str,
        expected_revision: &str,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, ManagerError> {
        ensure_preflight_running(cancel)?;
        if parse_backup_timestamp(name).is_none() {
            return Err(ManagerError::BadRequest("invalid backup filename".into()));
        }
        let (mut file, before) = open_archive(&self.config_dir, name)?;
        if before.archive_revision(name) != expected_revision {
            return Err(ManagerError::ArchiveRevisionChanged);
        }
        let data = read_preflight_snapshot(
            &mut file,
            &before,
            limits::MAX_RESTORE_CANDIDATE_BYTES,
            cancel,
        )?;
        self.ensure_named_archive_snapshot(name, &before)?;
        Ok(data)
    }

    fn ensure_named_archive_snapshot(
        &self,
        name: &str,
        before: &FileSnapshot,
    ) -> Result<(), ManagerError> {
        let (_, after) = open_archive(&self.config_dir, name).map_err(|error| match error {
            ManagerError::NotFound(_) | ManagerError::Forbidden(_) => preflight_changed(),
            other => other,
        })?;
        if &after != before {
            return Err(preflight_changed());
        }
        Ok(())
    }

    pub(crate) fn compare_restore_archive(
        &self,
        zip: &[u8],
        archive_sha256: String,
        keep_account: bool,
        cancel: &CancellationToken,
        mut observe: impl FnMut(&ArchiveEntry) -> Result<(), ManagerError>,
    ) -> Result<RestorePreflight, ManagerError> {
        ensure_preflight_running(cancel)?;
        let directory = self.config_dir.metadata().map_err(io_error)?;
        let owner = directory.uid();
        let mut result = RestorePreflight {
            archive_sha256,
            keep_account,
            ..RestorePreflight::default()
        };
        let mut targets = Vec::new();
        archive::visit_validated_entries(zip, |entry| {
            ensure_preflight_running(cancel)?;
            observe(&entry)?;
            result.entry_count += 1;
            result.has_account |= entry.name == "account.json";
            let changes = &mut result.changes;
            let bucket = if keep_account && ACCOUNT_FILES.contains(&entry.name.as_str()) {
                &mut changes.preserved
            } else {
                let current = if let Some((mut file, snapshot)) =
                    open_restore_target(&self.config_dir, owner, &entry.name)?
                {
                    let unchanged =
                        compare_current_snapshot(&mut file, &snapshot, &entry.data, cancel)?;
                    Some((snapshot, unchanged))
                } else {
                    None
                };
                let unchanged = current.as_ref().map(|(_, unchanged)| *unchanged);
                targets.push((entry.name.clone(), current.map(|(snapshot, _)| snapshot)));
                match unchanged {
                    None => &mut changes.added,
                    Some(true) => &mut changes.unchanged,
                    Some(false) => &mut changes.replaced,
                }
            };
            bucket.push(entry.name);
            Ok::<_, ManagerError>(())
        })?;
        ensure_preflight_running(cancel)?;
        restore::validate_account_policy(keep_account, result.has_account)?;
        targets.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let mut revision = Sha256::new();
        revision.update(b"ferrumgate-backup-config-v2\0");
        revision.update([u8::from(keep_account)]);
        revision.update(directory.dev().to_be_bytes());
        revision.update(directory.ino().to_be_bytes());
        for (name, observed) in targets {
            ensure_preflight_running(cancel)?;
            let current =
                open_restore_target(&self.config_dir, owner, &name)?.map(|(_, snapshot)| snapshot);
            if current != observed {
                return Err(configuration_changed());
            }
            revision.update((name.len() as u64).to_be_bytes());
            revision.update(name.as_bytes());
            if let Some(observed) = observed {
                revision.update([1]);
                observed.update_revision(&mut revision);
            } else {
                revision.update([0]);
            }
        }
        result.configuration_revision = archive::encode_hex(&revision.finalize());
        let changes = &mut result.changes;
        changes.added.sort_unstable();
        changes.replaced.sort_unstable();
        changes.unchanged.sort_unstable();
        changes.preserved.sort_unstable();
        Ok(result)
    }

    /// Lists archive metadata from the pinned directory without opening archive files.
    pub(crate) fn local_metadata(&self) -> Result<Vec<BackupEntry>, ManagerError> {
        let mut entries = self.scan_local_archives(
            |name| validate::is_valid_backup_filename(name).then(|| parse_backup_timestamp(name)),
            |name, timestamp, stat, owner| {
                let archive_revision = if timestamp.is_some()
                    && stat.st_uid == owner
                    && stat.st_nlink == 1
                    && stat.st_mode & 0o077 == 0
                {
                    FileSnapshot::from_stat(&stat).map(|snapshot| snapshot.archive_revision(name))
                } else {
                    None
                };
                let created_at = timestamp
                    .or_else(|| {
                        OffsetDateTime::from_unix_timestamp_nanos(
                            i128::from(stat.st_mtime) * 1_000_000_000
                                + i128::from(stat.st_mtime_nsec),
                        )
                        .ok()
                    })
                    .unwrap_or_else(OffsetDateTime::now_utc);
                BackupEntry {
                    name: name.into(),
                    size: u64::try_from(stat.st_size).unwrap_or_default(),
                    created_at: format_rfc3339(created_at),
                    encrypted: name.ends_with(".enc"),
                    sha256: String::new(),
                    target: BackupTarget::Local,
                    archive_revision,
                }
            },
        )?;
        entries.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.name.cmp(&a.name))
        });
        Ok(entries)
    }

    /// Reads directory entries and metadata without opening archive files.
    pub(crate) fn retention_candidates(
        &self,
    ) -> Result<Vec<(RetentionCandidate, Option<u64>)>, ManagerError> {
        self.scan_local_archives(parse_backup_timestamp, |name, created_at, stat, _| {
            (
                RetentionCandidate {
                    name: name.into(),
                    created_at,
                },
                u64::try_from(stat.st_size).ok(),
            )
        })
    }

    fn scan_local_archives<K, T>(
        &self,
        select: impl Fn(&str) -> Option<K>,
        project: impl Fn(&str, K, Stat, u32) -> T,
    ) -> Result<Vec<T>, ManagerError> {
        let owner = self.config_dir.metadata().map_err(io_error)?.uid();
        let Some(directory) = open_local_directory(&self.config_dir, owner)? else {
            return Ok(Vec::new());
        };
        let entries = Dir::read_from(&directory).map_err(open_error)?;
        let mut archives = Vec::new();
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
            let Some(key) = select(basename) else {
                continue;
            };
            let stat = match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => continue,
                Err(error) => return Err(open_error(error)),
            };
            if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
                archives.push(project(basename, key, stat, owner));
            }
        }
        Ok(archives)
    }
}

fn ensure_preflight_running(cancel: &CancellationToken) -> Result<(), ManagerError> {
    if cancel.is_cancelled() {
        return Err(ManagerError::Conflict(
            "backup preflight was canceled".into(),
        ));
    }
    Ok(())
}

pub(crate) fn preflight_archive_digest(
    data: &[u8],
    cancel: &CancellationToken,
) -> Result<String, ManagerError> {
    let mut hash = Sha256::new();
    for chunk in data.chunks(ARCHIVE_READ_CHUNK) {
        ensure_preflight_running(cancel)?;
        hash.update(chunk);
    }
    ensure_preflight_running(cancel)?;
    Ok(archive::encode_hex(&hash.finalize()))
}

fn read_preflight_snapshot(
    file: &mut File,
    before: &FileSnapshot,
    limit: usize,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ManagerError> {
    ensure_preflight_running(cancel)?;
    if before.size > limit as u64 {
        return Err(RestoreError::PayloadTooLarge { max: limit }.into());
    }
    let mut data = vec![0; before.size as usize];
    for chunk in data.chunks_mut(ARCHIVE_READ_CHUNK) {
        ensure_preflight_running(cancel)?;
        file.read_exact(chunk).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                preflight_changed()
            } else {
                io_error(error)
            }
        })?;
    }
    ensure_preflight_running(cancel)?;
    if !metadata_matches(file, before)? {
        return Err(preflight_changed());
    }
    Ok(data)
}

fn metadata_matches(file: &File, before: &FileSnapshot) -> Result<bool, ManagerError> {
    let after = file.metadata().map_err(io_error)?;
    Ok(before.matches(&after, false))
}

#[derive(PartialEq, Eq)]
struct FileSnapshot {
    device: u64,
    inode: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileSnapshot {
    fn capture(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }

    #[allow(
        clippy::useless_conversion,
        reason = "rustix Stat field widths vary across Unix targets"
    )]
    fn from_stat(stat: &Stat) -> Option<Self> {
        Some(Self {
            device: stat.st_dev.try_into().ok()?,
            inode: stat.st_ino.try_into().ok()?,
            size: stat.st_size.try_into().ok()?,
            mtime: (
                stat.st_mtime.try_into().ok()?,
                stat.st_mtime_nsec.try_into().ok()?,
            ),
            ctime: (
                stat.st_ctime.try_into().ok()?,
                stat.st_ctime_nsec.try_into().ok()?,
            ),
        })
    }

    fn matches(&self, after: &Metadata, allow_unlinked: bool) -> bool {
        self.device == after.dev()
            && self.inode == after.ino()
            && self.size == after.len()
            && self.mtime == (after.mtime(), after.mtime_nsec())
            // A stream may finish reading a pinned archive pruned after it opened.
            && ((allow_unlinked && after.nlink() == 0)
                || (after.nlink() == 1 && self.ctime == (after.ctime(), after.ctime_nsec())))
    }

    fn update_revision(&self, revision: &mut Sha256) {
        revision.update(self.device.to_be_bytes());
        revision.update(self.inode.to_be_bytes());
        revision.update(self.size.to_be_bytes());
        revision.update(self.mtime.0.to_be_bytes());
        revision.update(self.mtime.1.to_be_bytes());
        revision.update(self.ctime.0.to_be_bytes());
        revision.update(self.ctime.1.to_be_bytes());
    }

    fn archive_revision(&self, name: &str) -> String {
        let mut revision = Sha256::new();
        revision.update(b"ferrumgate-local-backup-archive-v1\0");
        self.update_revision(&mut revision);
        revision.update(name.as_bytes());
        archive::encode_hex(&revision.finalize())
    }
}

fn open_restore_target(
    directory: &File,
    owner: u32,
    name: &str,
) -> Result<Option<(File, FileSnapshot)>, ManagerError> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = match openat(directory, name, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::ACCESS | Errno::PERM | Errno::LOOP) => {
            return Err(ManagerError::Forbidden(
                "restore target is not a private configuration file".into(),
            ));
        }
        Err(error) => return Err(io_error(error.into())),
    };
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != owner || meta.mode() & 0o077 != 0 {
        return Err(ManagerError::Forbidden(
            "restore target is not a private configuration file".into(),
        ));
    }
    Ok(Some((file, FileSnapshot::capture(&meta))))
}

fn compare_current_snapshot(
    file: &mut File,
    before: &FileSnapshot,
    data: &[u8],
    cancel: &CancellationToken,
) -> Result<bool, ManagerError> {
    ensure_preflight_running(cancel)?;
    let mut unchanged = before.size == data.len() as u64;
    if unchanged {
        let mut buffer = [0; 8192];
        for expected in data.chunks(buffer.len()) {
            ensure_preflight_running(cancel)?;
            let actual = &mut buffer[..expected.len()];
            unchanged = match file.read_exact(actual) {
                Ok(()) => actual == expected,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => false,
                Err(error) => return Err(io_error(error)),
            };
            if !unchanged {
                break;
            }
        }
    }
    ensure_preflight_running(cancel)?;
    if !metadata_matches(file, before)? {
        return Err(configuration_changed());
    }
    Ok(unchanged)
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

fn open_archive(config_dir: &File, name: &str) -> Result<(File, FileSnapshot), ManagerError> {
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
    Ok((file, FileSnapshot::capture(&meta)))
}

fn open_download_archive(
    config_dir: &File,
    name: &str,
    expected_bytes: Option<u64>,
) -> Result<(File, FileSnapshot), ManagerError> {
    let (file, before) = open_archive(config_dir, name)?;
    if expected_bytes.is_some_and(|size| size != before.size) {
        return Err(ManagerError::ArchiveSizeChanged);
    }
    if before.size > limits::MAX_LOCAL_DOWNLOAD_BYTES {
        return Err(ManagerError::BadRequest(
            "backup exceeds download size limit".into(),
        ));
    }
    Ok((file, before))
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

fn verification_canceled() -> ManagerError {
    ManagerError::Conflict("backup verification was canceled".into())
}

fn verification_changed() -> ManagerError {
    ManagerError::Conflict("backup archive changed during verification".into())
}

fn preflight_changed() -> ManagerError {
    ManagerError::Conflict("backup archive changed during preflight".into())
}

fn configuration_changed() -> ManagerError {
    ManagerError::Conflict("configuration changed during backup preflight".into())
}

fn export_invalid() -> ManagerError {
    ManagerError::Io("cannot export current configuration".into())
}

/// A download retains its slot and original file until the response body is dropped.
struct ArchiveReader {
    state: ArchiveRead,
    _permit: OwnedSemaphorePermit,
}

enum ArchiveRead {
    Prefix {
        file: Take<tokio::fs::File>,
        before: FileSnapshot,
    },
    LastByte(Pin<Box<dyn Future<Output = io::Result<u8>> + Send>>),
    Done,
}

async fn checked_last_byte(mut file: tokio::fs::File, before: FileSnapshot) -> io::Result<u8> {
    let mut byte = [0];
    file.read_exact(&mut byte).await?;
    let after = file.metadata().await?;
    if !before.matches(&after, true) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup archive changed during download",
        ));
    }
    Ok(byte[0])
}

impl AsyncRead for ArchiveReader {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let state = &mut self.get_mut().state;
        loop {
            match state {
                ArchiveRead::Prefix { file, .. } if file.limit() > 0 => {
                    let filled = buffer.filled().len();
                    std::task::ready!(Pin::new(file).poll_read(context, buffer))?;
                    if buffer.filled().len() == filled {
                        *state = ArchiveRead::Done;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "backup archive ended before its declared length",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                ArchiveRead::Prefix { .. } => {
                    let ArchiveRead::Prefix { file, before } =
                        std::mem::replace(state, ArchiveRead::Done)
                    else {
                        unreachable!("only the download prefix reaches this branch")
                    };
                    // HTTP may stop polling after Content-Length bytes. Verify
                    // the opened file before yielding the last byte.
                    *state = ArchiveRead::LastByte(Box::pin(checked_last_byte(
                        file.into_inner(),
                        before,
                    )));
                }
                ArchiveRead::LastByte(check) => {
                    let result = std::task::ready!(check.as_mut().poll(context));
                    *state = ArchiveRead::Done;
                    buffer.put_slice(&[result?]);
                    return Poll::Ready(Ok(()));
                }
                ArchiveRead::Done => return Poll::Ready(Ok(())),
            }
        }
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

        let (mut held, length) = downloads.open_archive(NAME, None).await?;
        assert_eq!(length, 13);
        let (second, _) = downloads.open_archive(NAME, None).await?;
        assert!(matches!(
            downloads.open_archive(NAME, None).await,
            Err(ManagerError::Conflict(_))
        ));
        assert!(matches!(
            downloads
                .verify_archive(NAME.into(), [0; 32], None, None, &CancellationToken::new())
                .await,
            Err(ManagerError::Conflict(_))
        ));
        drop(second);
        fs::remove_file(&path)?;
        write_private(&path, b"replacement")?;
        let (mut current, _) = downloads.open_archive(NAME, None).await?;
        let mut original = Vec::new();
        held.read_to_end(&mut original).await?;
        let mut replaced = Vec::new();
        current.read_to_end(&mut replaced).await?;
        assert_eq!(original, b"first archive");
        assert_eq!(replaced, b"replacement");
        Ok(())
    }

    #[tokio::test]
    async fn archive_download_withholds_completion_on_changes_or_short_reads() -> anyhow::Result<()>
    {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let path = directory.join(NAME);
        write_private(&path, b"first archive")?;
        let downloads = LocalDownloads::open(config.path())?;

        let (mut reader, size) = downloads.open_archive(NAME, None).await?;
        let mut prefix = vec![0; size as usize - 1];
        reader.read_exact(&mut prefix).await?;
        assert_eq!(prefix, b"first archiv");
        let mut writer = OpenOptions::new().write(true).open(path)?;
        writer.write_all(b"other archive")?;
        writer.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(900))?;
        let mut last = [0];
        assert_eq!(
            reader.read_exact(&mut last).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(last, [0]);
        drop(reader);

        let (mut reader, size) = downloads.open_archive(NAME, None).await?;
        writer.set_len(3)?;
        let mut bytes = Vec::new();
        assert_eq!(
            reader.read_to_end(&mut bytes).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(bytes, b"oth");
        assert!(bytes.len() < size as usize);
        Ok(())
    }

    #[tokio::test]
    async fn verification_checks_cancellation_and_archive_size() -> anyhow::Result<()> {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(directory.join(NAME))?;
        file.set_len(limits::MAX_LOCAL_DOWNLOAD_BYTES + 1)?;
        let downloads = LocalDownloads::open(config.path())?;

        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(matches!(
            downloads
                .verify_archive(NAME.into(), [0; 32], None, None, &cancel)
                .await,
            Err(ManagerError::Conflict(_))
        ));
        assert!(matches!(
            downloads
                .verify_archive(NAME.into(), [0; 32], None, None, &CancellationToken::new())
                .await,
            Err(ManagerError::BadRequest(_))
        ));
        assert!(matches!(
            downloads
                .verify_archive(
                    NAME.into(),
                    [0; 32],
                    Some(0),
                    None,
                    &CancellationToken::new()
                )
                .await,
            Err(ManagerError::ArchiveSizeChanged)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn verification_rejects_a_same_size_same_mtime_replacement() -> anyhow::Result<()> {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let path = directory.join(NAME);
        let modified = std::time::UNIX_EPOCH + Duration::from_secs(900);
        write_private(&path, b"first")?;
        File::open(&path)?.set_modified(modified)?;
        let downloads = LocalDownloads::open(config.path())?;
        let revision = downloads
            .local_metadata()?
            .remove(0)
            .archive_revision
            .unwrap();
        let expected: [u8; 32] = Sha256::digest(b"first").into();
        let cancel = CancellationToken::new();
        assert_eq!(
            downloads
                .verify_archive(
                    NAME.into(),
                    expected,
                    Some(5),
                    Some(revision.clone()),
                    &cancel
                )
                .await?,
            (true, 5, revision.clone())
        );

        // Keep the original inode allocated so the replacement cannot reuse it.
        fs::rename(&path, directory.join(".previous"))?;
        write_private(&path, b"other")?;
        File::open(&path)?.set_modified(modified)?;
        assert!(matches!(
            downloads
                .verify_archive(
                    NAME.into(),
                    expected,
                    Some(5),
                    Some(revision.clone()),
                    &cancel
                )
                .await,
            Err(ManagerError::ArchiveRevisionChanged)
        ));
        let (matches, bytes, checked_revision) = downloads
            .verify_archive(NAME.into(), expected, Some(5), None, &cancel)
            .await?;
        assert_eq!((matches, bytes), (false, 5));
        assert_ne!(checked_revision, revision);
        assert_eq!(
            downloads.local_metadata()?[0].archive_revision.as_deref(),
            Some(checked_revision.as_str())
        );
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
            downloads.open_archive(NAME, None).await,
            Err(ManagerError::NotFound(_))
        ));
        fs::remove_file(&path)?;
        fs::hard_link(&target, &path)?;
        assert!(matches!(
            downloads.open_archive(NAME, None).await,
            Err(ManagerError::NotFound(_))
        ));
        fs::remove_dir_all(&directory)?;
        symlink(outside.path(), &directory)?;
        assert!(matches!(
            downloads.open_archive(NAME, None).await,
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
        assert_eq!(candidates[0].0.name, NAME);
        assert_eq!(candidates[0].1, Some(0));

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

    #[test]
    fn metadata_stays_bound_to_the_configuration_directory() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("config");
        let backups = root.join(limits::LOCAL_BACKUP_DIR);
        fs::create_dir(&root)?;
        DirBuilder::new().mode(0o700).create(&backups)?;
        write_private(&backups.join(NAME), b"backup")?;
        let legacy = backups.join("legacy.zip.enc");
        write_private(&legacy, b"encrypted")?;
        let modified = std::time::UNIX_EPOCH + Duration::from_secs(900);
        File::open(&legacy)?.set_modified(modified)?;
        let downloads = LocalDownloads::open(&root)?;
        downloads.ensure_live_config_dir(&root)?;

        fs::rename(&root, parent.path().join("original"))?;
        fs::create_dir(&root)?;
        DirBuilder::new().mode(0o700).create(&backups)?;
        write_private(&backups.join("other.zip"), b"unrelated")?;
        assert!(matches!(
            downloads.ensure_live_config_dir(&root),
            Err(ManagerError::Conflict(_))
        ));

        let metadata = downloads.local_metadata()?;
        assert_eq!(metadata.len(), 2);
        assert_eq!(metadata[0].name, NAME);
        assert_eq!(metadata[1].name, "legacy.zip.enc");
        assert_eq!(metadata[1].size, 9);
        assert_eq!(metadata[1].created_at, "1970-01-01T00:15:00Z");
        assert!(metadata[1].encrypted);
        assert!(metadata[1].sha256.is_empty());
        let retention = downloads.retention_candidates()?;
        assert_eq!(retention.len(), 1);
        assert_eq!(retention[0].0.name, NAME);
        assert_eq!(retention[0].1, Some(6));
        Ok(())
    }

    #[test]
    fn preflight_snapshot_rejects_in_place_changes_and_cancellation() -> anyhow::Result<()> {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let archive = directory.join(NAME);
        write_private(&archive, b"before")?;
        let downloads = LocalDownloads::open(config.path())?;
        let cancel = CancellationToken::new();

        let (mut file, before) = open_archive(&downloads.config_dir, NAME)?;
        assert!(matches!(
            read_preflight_snapshot(&mut file, &before, 5, &cancel),
            Err(ManagerError::Restore(RestoreError::PayloadTooLarge {
                max: 5
            }))
        ));
        let mut writer = OpenOptions::new().write(true).open(&archive)?;
        writer.write_all(b"edited")?;
        writer.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(900))?;
        assert!(matches!(
            read_preflight_snapshot(&mut file, &before, limits::MAX_UPLOAD_BYTES, &cancel),
            Err(ManagerError::Conflict(reason)) if reason == "backup archive changed during preflight"
        ));

        let (mut file, before) = open_archive(&downloads.config_dir, NAME)?;
        writer.set_len(3)?;
        assert!(matches!(
            read_preflight_snapshot(&mut file, &before, limits::MAX_UPLOAD_BYTES, &cancel),
            Err(ManagerError::Conflict(reason)) if reason == "backup archive changed during preflight"
        ));

        let (mut file, before) = open_archive(&downloads.config_dir, NAME)?;
        cancel.cancel();
        assert!(matches!(
            read_preflight_snapshot(&mut file, &before, limits::MAX_UPLOAD_BYTES, &cancel),
            Err(ManagerError::Conflict(reason)) if reason == "backup preflight was canceled"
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
        let cancel = CancellationToken::new();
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
            downloads
                .preflight_archive(NAME, None, true, &cancel)?
                .changes
                .added,
            ["fixture.json"]
        );
        assert_eq!(fs::read(archive)?, bytes);

        let invalid = "ferrumgate-backup-20261129-000001.zip";
        write_private(&directory.join(invalid), b"not a zip")?;
        assert!(matches!(
            downloads.preflight_archive(invalid, None, true, &cancel),
            Err(ManagerError::Restore(RestoreError::Archive(_)))
        ));

        let encrypted = "ferrumgate-backup-20261129-000002.zip.enc";
        write_private(&directory.join(encrypted), crypto::MAGIC)?;
        assert!(matches!(
            downloads.preflight_archive(encrypted, None, true, &cancel),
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
            downloads.preflight_archive(large, None, true, &cancel),
            Err(ManagerError::Restore(RestoreError::PayloadTooLarge { .. }))
        ));

        let many = "ferrumgate-backup-20261129-000004.zip";
        let mut writer = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        for index in 0..limits::MAX_ARCHIVE_ENTRIES + 2 {
            writer.start_file(
                format!("fixture-{index}.json"),
                zip::write::SimpleFileOptions::default(),
            )?;
            writer.write_all(b"{}")?;
        }
        write_private(&directory.join(many), &writer.finish()?.into_inner())?;
        assert!(matches!(
            downloads.preflight_archive(many, None, true, &cancel),
            Err(ManagerError::Restore(RestoreError::Archive(
                archive::ArchiveError::EntryCountExceeded { .. }
            )))
        ));
        Ok(())
    }

    #[test]
    fn restore_comparison_rejects_modified_or_replaced_targets_and_cancellation()
    -> anyhow::Result<()> {
        let config = tempfile::tempdir()?;
        let path = config.path().join("fixture.json");
        write_private(&path, br#"{"value":1}"#)?;
        let mut file = File::open(&path)?;
        let before = FileSnapshot::capture(&file.metadata()?);
        let replacement = br#"{"value":2}"#;
        let mut writer = OpenOptions::new().write(true).open(&path)?;
        writer.write_all(replacement)?;
        writer.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(900))?;
        let cancel = CancellationToken::new();
        assert!(matches!(
            compare_current_snapshot(&mut file, &before, replacement, &cancel),
            Err(ManagerError::Conflict(reason)) if reason == "configuration changed during backup preflight"
        ));

        let mut file = File::open(&path)?;
        let before = FileSnapshot::capture(&file.metadata()?);
        let staged = config.path().join("staged.json");
        write_private(&staged, replacement)?;
        fs::rename(&staged, &path)?;
        assert!(matches!(
            compare_current_snapshot(&mut file, &before, replacement, &cancel),
            Err(ManagerError::Conflict(reason)) if reason == "configuration changed during backup preflight"
        ));

        let mut file = File::open(&path)?;
        let before = FileSnapshot::capture(&file.metadata()?);
        cancel.cancel();
        assert!(matches!(
            compare_current_snapshot(&mut file, &before, replacement, &cancel),
            Err(ManagerError::Conflict(reason)) if reason == "backup preflight was canceled"
        ));
        Ok(())
    }

    #[test]
    fn restore_preflight_compares_private_targets_without_following_links() -> anyhow::Result<()> {
        let config = tempfile::tempdir()?;
        let directory = config.path().join(limits::LOCAL_BACKUP_DIR);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let downloads = LocalDownloads::open(config.path())?;
        let targets = [
            "added.json",
            "account.json",
            "unchanged.json",
            "replaced.json",
        ];
        let entries: Vec<_> = targets
            .iter()
            .map(|name| ArchiveEntry {
                name: (*name).into(),
                data: br#"{"value":1}"#.to_vec(),
            })
            .collect();
        let bytes = archive::pack_entries(&entries, OffsetDateTime::UNIX_EPOCH)?;
        let archived = directory.join(NAME);
        write_private(&archived, &bytes)?;
        write_private(&config.path().join("unchanged.json"), &entries[2].data)?;
        let replaced = config.path().join("replaced.json");
        let current = br#"{"value":2}"#;
        write_private(&replaced, current)?;

        let cancel = CancellationToken::new();
        let preview = downloads.preflight_archive(NAME, None, true, &cancel)?;
        assert_eq!(preview.archive_sha256, archive::sha256_hex(&bytes));
        assert_eq!(preview.entry_count, targets.len());
        assert!(preview.has_account);
        assert_eq!(preview.changes.added, ["added.json"]);
        assert_eq!(preview.changes.replaced, ["replaced.json"]);
        assert_eq!(preview.changes.unchanged, ["unchanged.json"]);
        assert_eq!(preview.changes.preserved, ["account.json"]);
        assert!(!config.path().join("added.json").exists());
        assert!(!config.path().join("account.json").exists());
        assert_eq!(fs::read(&replaced)?, current);
        assert_eq!(fs::read(archived)?, bytes);

        let repeated = downloads.preflight_archive(NAME, None, true, &cancel)?;
        assert_eq!(
            repeated.configuration_revision,
            preview.configuration_revision
        );

        let staged = config.path().join("staged.json");
        write_private(&staged, current)?;
        fs::rename(staged, &replaced)?;
        let changed = downloads.preflight_archive(NAME, None, true, &cancel)?;
        assert_eq!(changed.changes, preview.changes);
        assert_eq!(changed.archive_sha256, preview.archive_sha256);
        assert_ne!(
            changed.configuration_revision,
            preview.configuration_revision
        );

        symlink(&replaced, config.path().join("added.json"))?;
        assert!(matches!(
            downloads.preflight_archive(NAME, None, true, &cancel),
            Err(ManagerError::Forbidden(_))
        ));
        cancel.cancel();
        assert!(matches!(
            downloads.preflight_archive(NAME, None, true, &cancel),
            Err(ManagerError::Conflict(_))
        ));
        Ok(())
    }
}
