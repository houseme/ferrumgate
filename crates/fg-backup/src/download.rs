use std::{
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use rustix::{
    fs::{Mode, OFlags, open, openat},
    io::Errno,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf, Take},
    sync::{OwnedSemaphorePermit, Semaphore},
};

use crate::{model::limits, retention::parse_backup_timestamp, runtime::ManagerError};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW);
const MAX_DOWNLOADS: usize = 2;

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
}

fn open_archive(config_dir: &File, name: &str) -> Result<(File, u64), ManagerError> {
    let owner = config_dir.metadata().map_err(io_error)?.uid();
    let directory = openat(
        config_dir,
        limits::LOCAL_BACKUP_DIR,
        DIRECTORY_FLAGS,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(open_error)?;
    let dir_meta = directory.metadata().map_err(io_error)?;
    if dir_meta.uid() != owner || dir_meta.mode() & 0o077 != 0 {
        return Err(ManagerError::Forbidden(
            "backup directory is not private".into(),
        ));
    }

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
}
