//! Local filesystem storage backend built strictly on [`fg_files::root::ConfinedRoot`]
//! (`cap-std` + `fg_core::fsperm`, WP-67).
//!
//! Security & performance invariants:
//! - Protected configuration directories can never be opened as a mount root.
//! - Protected configuration directories inside a parent mount are hidden from
//!   listings and inaccessible.
//! - Symlinks pointing outside the mount root or into protected directories are rejected.
//! - Reads and writes stream through bounded 64 KiB chunks (constant memory regardless of file size).

use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Arc,
};

use fg_files::{ConfinedRoot, DirError};
use hyper::body::Bytes;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc,
};

use crate::{
    fs::{
        BoxFuture, ByteRange, ChannelAsyncReader, FileEntry, FsError, ReadStream, StorageFs,
        guess_mime, join_segments, normalize_rel_path, resolve_byte_range, suffix_range,
    },
    model::limits,
};

/// Confined local directory storage backend.
#[derive(Clone, Debug)]
pub struct LocalFs {
    root: Arc<ConfinedRoot>,
    read_only: bool,
    max_list_entries: usize,
    bounded_listing: bool,
}

enum LocalRange {
    FromStart(ByteRange),
    Suffix(u64),
}

impl LocalFs {
    /// Opens a confined local storage root after verifying it does not lie inside a
    /// protected configuration directory.
    pub fn open(path: &Path, read_only: bool, max_list_entries: usize) -> Result<Self, FsError> {
        let root =
            ConfinedRoot::open(path).map_err(|err| map_dir_error(err, &path.to_string_lossy()))?;
        Ok(Self {
            root: Arc::new(root),
            read_only,
            max_list_entries: max_list_entries.max(1),
            bounded_listing: false,
        })
    }

    pub(crate) fn with_bounded_listing(mut self) -> Self {
        self.bounded_listing = true;
        self
    }

    pub fn canonical_root(&self) -> &Path {
        self.root.canonical_root()
    }

    fn read_local<'a>(
        &'a self,
        rel: &'a str,
        range: Option<LocalRange>,
    ) -> BoxFuture<'a, Result<ReadStream, FsError>> {
        Box::pin(async move {
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::IsADirectory("/".to_string()));
            }
            let clean = join_segments(&segments);
            let filename = segments.last().cloned().unwrap_or_default();
            let root = Arc::clone(&self.root);
            let clean_for_task = clean.clone();

            let (mut file, total_size) = tokio::task::spawn_blocking(move || {
                // Distinguish directory from escaping symlink/forbidden access.
                let info = root.stat(&clean_for_task)?;
                if info.is_dir {
                    return Err(DirError::NotADirectory);
                }
                let (file, meta) = root.open_read(&clean_for_task)?;
                Ok((file, meta.len()))
            })
            .await
            .map_err(|err| FsError::Backend(format!("blocking open_read task failed: {err}")))?
            .map_err(|err| match err {
                DirError::NotADirectory => FsError::IsADirectory(clean.clone()),
                other => map_dir_error(other, &clean),
            })?;

            let (offset, len, resolved_range) = match range {
                Some(range) => {
                    let range = match range {
                        LocalRange::FromStart(range) => range,
                        LocalRange::Suffix(length) => suffix_range(total_size, length)?,
                    };
                    let (start, end) = resolve_byte_range(range, total_size)?;
                    (start, end - start + 1, Some((start, end)))
                }
                None => (0, total_size, None),
            };

            let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(limits::STREAM_CHANNEL_CAPACITY);
            tokio::task::spawn_blocking(move || {
                if offset != 0
                    && let Err(err) = file.seek(SeekFrom::Start(offset))
                {
                    let _ = tx.blocking_send(Err(err));
                    return;
                }
                let mut remaining = len;
                let mut buf = vec![0u8; limits::STREAM_CHUNK_BYTES];
                while remaining > 0 {
                    let want = (buf.len() as u64).min(remaining) as usize;
                    match file.read(&mut buf[..want]) {
                        Ok(0) => break,
                        Ok(n) => {
                            remaining -= n as u64;
                            if tx
                                .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = tx.blocking_send(Err(err));
                            break;
                        }
                    }
                }
            });

            Ok(ReadStream {
                reader: Box::new(ChannelAsyncReader::new(rx)),
                total_size: Some(total_size),
                content_length: Some(len),
                range: resolved_range,
                content_type: Some(guess_mime(&filename)),
            })
        })
    }
}

impl StorageFs for LocalFs {
    fn read_only(&self) -> bool {
        self.read_only
    }

    fn list<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, FsError>> {
        Box::pin(async move {
            let segments = normalize_rel_path(rel)?;
            let clean = join_segments(&segments);
            let root = Arc::clone(&self.root);
            let limit = self.max_list_entries;
            let clean_for_task = clean.clone();

            let bounded = self.bounded_listing;
            let raw_entries = tokio::task::spawn_blocking(move || {
                if bounded {
                    root.list_dir_bounded(&clean_for_task, limit)
                } else {
                    root.list_dir(&clean_for_task)
                }
            })
            .await
            .map_err(|err| FsError::Backend(format!("blocking list task failed: {err}")))?
            .map_err(|err| map_dir_error(err, &clean))?;

            let mut entries = Vec::with_capacity(raw_entries.len().min(limit));
            for info in raw_entries.into_iter().take(limit) {
                let entry_path = if clean.is_empty() {
                    info.name.clone()
                } else {
                    format!("{clean}/{}", info.name)
                };
                let mime = if info.is_dir {
                    None
                } else {
                    Some(guess_mime(&info.name))
                };
                entries.push(FileEntry {
                    name: info.name,
                    path: entry_path,
                    is_dir: info.is_dir,
                    size: info.size,
                    modified: info.modified,
                    mime,
                });
            }
            Ok(entries)
        })
    }

    fn stat<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<FileEntry, FsError>> {
        Box::pin(async move {
            let segments = normalize_rel_path(rel)?;
            let clean = join_segments(&segments);
            let root = Arc::clone(&self.root);
            let clean_for_task = clean.clone();

            let info = tokio::task::spawn_blocking(move || root.stat(&clean_for_task))
                .await
                .map_err(|err| FsError::Backend(format!("blocking stat task failed: {err}")))?
                .map_err(|err| map_dir_error(err, &clean))?;

            let mime = if info.is_dir {
                None
            } else {
                Some(guess_mime(&info.name))
            };
            Ok(FileEntry {
                name: info.name,
                path: clean,
                is_dir: info.is_dir,
                size: info.size,
                modified: info.modified,
                mime,
            })
        })
    }

    fn read_stream<'a>(
        &'a self,
        rel: &'a str,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<ReadStream, FsError>> {
        self.read_local(rel, range.map(LocalRange::FromStart))
    }

    fn read_suffix_stream<'a>(
        &'a self,
        rel: &'a str,
        length: u64,
    ) -> BoxFuture<'a, Result<ReadStream, FsError>> {
        self.read_local(rel, Some(LocalRange::Suffix(length)))
    }

    fn write_stream<'a>(
        &'a self,
        rel: &'a str,
        mut reader: Box<dyn AsyncRead + Send + Unpin>,
        content_len: Option<u64>,
        max_bytes: Option<u64>,
    ) -> BoxFuture<'a, Result<u64, FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::IsADirectory("/".to_string()));
            }
            if let (Some(cl), Some(limit)) = (content_len, max_bytes)
                && cl > limit
            {
                return Err(FsError::TooLarge { limit });
            }

            let clean = join_segments(&segments);
            let root = Arc::clone(&self.root);
            let open_rel = clean.clone();

            let (mut file, existed) =
                tokio::task::spawn_blocking(move || root.open_write(&open_rel))
                    .await
                    .map_err(|err| {
                        FsError::Backend(format!("blocking open_write task failed: {err}"))
                    })?
                    .map_err(|err| map_dir_error(err, &clean))?;

            let (tx, mut rx) = mpsc::channel::<Bytes>(limits::STREAM_CHANNEL_CAPACITY);
            let writer_handle = tokio::task::spawn_blocking(move || -> io::Result<()> {
                while let Some(chunk) = rx.blocking_recv() {
                    file.write_all(&chunk)?;
                }
                file.flush()?;
                Ok(())
            });

            let mut buf = vec![0u8; limits::STREAM_CHUNK_BYTES];
            let mut total: u64 = 0;
            let mut stream_err: Option<FsError> = None;

            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let next_total = total.saturating_add(n as u64);
                        if let Some(limit) = max_bytes
                            && next_total > limit
                        {
                            stream_err = Some(FsError::TooLarge { limit });
                            break;
                        }
                        if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            break;
                        }
                        total = next_total;
                    }
                    Err(err) => {
                        stream_err = Some(FsError::Backend(format!(
                            "upload stream read failed: {err}"
                        )));
                        break;
                    }
                }
            }

            drop(tx);
            let write_res = writer_handle
                .await
                .map_err(|err| FsError::Backend(format!("blocking write task failed: {err}")))?;

            if let Some(err) = stream_err {
                if !existed {
                    let cleanup_root = Arc::clone(&self.root);
                    let cleanup_rel = clean.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = cleanup_root.remove_entry(&cleanup_rel);
                    })
                    .await;
                }
                return Err(err);
            }

            write_res
                .map_err(|err| FsError::Backend(format!("write failed for {clean}: {err}")))?;
            Ok(total)
        })
    }

    fn mkdir<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::AlreadyExists("/".to_string()));
            }
            let clean = join_segments(&segments);
            let root = Arc::clone(&self.root);
            let task_rel = clean.clone();

            tokio::task::spawn_blocking(move || root.create_dir(&task_rel))
                .await
                .map_err(|err| FsError::Backend(format!("blocking mkdir task failed: {err}")))?
                .map_err(|err| map_dir_error(err, &clean))
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let from_segs = normalize_rel_path(from)?;
            let to_segs = normalize_rel_path(to)?;
            if from_segs.is_empty() || to_segs.is_empty() {
                return Err(FsError::PathTraversal(
                    "cannot rename mount root".to_string(),
                ));
            }
            let clean_from = join_segments(&from_segs);
            let clean_to = join_segments(&to_segs);
            let root = Arc::clone(&self.root);
            let f = clean_from.clone();
            let t = clean_to.clone();

            tokio::task::spawn_blocking(move || root.rename(&f, &t, true))
                .await
                .map_err(|err| FsError::Backend(format!("blocking rename task failed: {err}")))?
                .map(|_| ())
                .map_err(|err| map_dir_error(err, &clean_from))
        })
    }

    fn remove<'a>(&'a self, rel: &'a str, recursive: bool) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::PathTraversal(
                    "cannot remove mount root".to_string(),
                ));
            }
            let clean = join_segments(&segments);
            let root = Arc::clone(&self.root);
            let task_rel = clean.clone();

            tokio::task::spawn_blocking(move || -> Result<(), FsError> {
                if !recursive {
                    let info = root
                        .stat(&task_rel)
                        .map_err(|err| map_dir_error(err, &task_rel))?;
                    if info.is_dir {
                        let children = root
                            .list_dir(&task_rel)
                            .map_err(|err| map_dir_error(err, &task_rel))?;
                        if !children.is_empty() {
                            return Err(FsError::Backend(format!(
                                "directory {task_rel:?} is not empty"
                            )));
                        }
                    }
                }
                root.remove_entry(&task_rel)
                    .map_err(|err| map_dir_error(err, &task_rel))
            })
            .await
            .map_err(|err| FsError::Backend(format!("blocking remove task failed: {err}")))?
        })
    }
}

pub(crate) fn map_dir_error(err: DirError, path: &str) -> FsError {
    match err {
        DirError::NotFound => FsError::NotFound(path.to_string()),
        DirError::Protected => FsError::Protected,
        DirError::ReadOnly => FsError::ReadOnly,
        DirError::Forbidden | DirError::InvalidPath | DirError::TooManySymlinks => {
            FsError::PathTraversal(format!("{path}: {err}"))
        }
        DirError::AlreadyExists => FsError::AlreadyExists(path.to_string()),
        DirError::NotADirectory => FsError::NotADirectory(path.to_string()),
        DirError::CrossMount => FsError::Backend(err.to_string()),
        DirError::Io(msg) => FsError::Backend(msg),
    }
}
