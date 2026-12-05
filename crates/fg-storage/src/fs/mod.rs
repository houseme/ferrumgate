//! Unified asynchronous storage filesystem abstraction (`StorageFs`, WP-67).
//!
//! Implemented by three backends:
//! - [`local::LocalFs`]: confined host directory via `fg_files::root::ConfinedRoot` (`cap-std`).
//! - [`webdav::WebDavFs`]: pure-Rust WebDAV HTTP/HTTPS client (`PROPFIND`/`GET`/`PUT`/`MKCOL`/`MOVE`/`DELETE`).
//! - [`smb::SmbFs`]: pluggable SMB 2/3 client via injectable [`smb::SmbClientFactory`].
//!
//! Also consumed by WP-70 (`fg-backup`) as backup target storage.

pub mod local;
pub mod smb;
pub mod webdav;

use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::SystemTime,
};

use hyper::body::Bytes;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, ReadBuf},
    sync::mpsc,
};

/// Object-safe boxed future used by [`StorageFs`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Byte range requested for partial downloads (`Range: bytes=start-end`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    /// Zero-based inclusive start offset.
    pub start: u64,
    /// Optional zero-based inclusive end offset (`None` means through EOF).
    pub end: Option<u64>,
}

/// Streaming read handle returned by [`StorageFs::read_stream`].
pub struct ReadStream {
    /// Chunked asynchronous byte stream.
    pub reader: Box<dyn AsyncRead + Send + Unpin>,
    /// Total file size in bytes, if known.
    pub total_size: Option<u64>,
    /// Number of bytes yielded by this stream (full file or requested range), if known.
    pub content_length: Option<u64>,
    /// Resolved inclusive byte range `(start, end)` when serving a partial `206` response.
    pub range: Option<(u64, u64)>,
    /// Optional MIME content type supplied by the backend.
    pub content_type: Option<String>,
}

impl fmt::Debug for ReadStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadStream")
            .field("total_size", &self.total_size)
            .field("content_length", &self.content_length)
            .field("range", &self.range)
            .field("content_type", &self.content_type)
            .finish()
    }
}

/// Metadata for a single file or directory entry returned by [`StorageFs::list`] and [`StorageFs::stat`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    /// Base filename (empty for the mount root itself).
    pub name: String,
    /// Clean slash-separated path relative to the mount root.
    pub path: String,
    /// `true` for directories, `false` for regular files.
    pub is_dir: bool,
    /// Size in bytes (`0` for directories).
    pub size: u64,
    /// Last-modified timestamp (serialized as UTC RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "rfc3339_opt")]
    pub modified: Option<SystemTime>,
    /// Optional MIME type for files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
}

/// Errors produced by storage mount backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    /// Target file, directory, or mount was not found.
    NotFound(String),
    /// Write operation was rejected because the mount is read-only.
    ReadOnly,
    /// Path resolves to or inside a protected configuration directory.
    Protected,
    /// Path attempted directory traversal (`..`, encoded variants) or symlink escape.
    PathTraversal(String),
    /// Destination path already exists (e.g., `mkdir` or non-overwriting `rename`).
    AlreadyExists(String),
    /// The source changed before or during a guarded operation.
    SourceChanged,
    /// A guarded copy exceeded its deadline before publication.
    CopyTimedOut,
    /// Expected a directory, found a regular file.
    NotADirectory(String),
    /// Expected a regular file, found a directory.
    IsADirectory(String),
    /// Upload exceeded the configured size ceiling.
    TooLarge { limit: u64 },
    /// Byte range cannot be satisfied against the file size.
    RangeNotSatisfiable { total_size: u64 },
    /// Mount exists in configuration but is currently disabled.
    Disabled(String),
    /// Operation or backend is not supported (e.g., SMB without an attached client backend).
    Unsupported(String),
    /// Underlying local I/O or remote protocol failure.
    Backend(String),
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::ReadOnly => write!(f, "mount is read-only"),
            Self::Protected => write!(f, "access to protected configuration directory is denied"),
            Self::PathTraversal(msg) => write!(f, "invalid or escaping path: {msg}"),
            Self::AlreadyExists(msg) => write!(f, "already exists: {msg}"),
            Self::SourceChanged => write!(f, "copy source changed"),
            Self::CopyTimedOut => write!(f, "verified copy timed out"),
            Self::NotADirectory(msg) => write!(f, "not a directory: {msg}"),
            Self::IsADirectory(msg) => write!(f, "is a directory: {msg}"),
            Self::TooLarge { limit } => {
                write!(f, "payload exceeds maximum upload size of {limit} bytes")
            }
            Self::RangeNotSatisfiable { total_size } => {
                write!(f, "range not satisfiable (total size {total_size} bytes)")
            }
            Self::Disabled(key) => write!(f, "mount {key:?} is disabled"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Self::Backend(msg) => write!(f, "storage backend error: {msg}"),
        }
    }
}

impl std::error::Error for FsError {}

/// Unified asynchronous storage backend trait implemented by Local, WebDAV, and SMB mounts.
pub trait StorageFs: Send + Sync {
    /// Returns `true` if this mount forbids all write operations.
    fn read_only(&self) -> bool;

    /// Lists direct children of directory `rel` (relative to mount root; `""` lists root).
    fn list<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, FsError>>;

    /// Returns metadata for the entry at `rel`.
    fn stat<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<FileEntry, FsError>>;

    /// Opens a streaming reader for file `rel`, optionally serving a byte `range`.
    fn read_stream<'a>(
        &'a self,
        rel: &'a str,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<ReadStream, FsError>>;

    /// Streams up to `length` bytes from EOF. Backends with stable handles may
    /// resolve the suffix using metadata on the same handle used for reads.
    fn read_suffix_stream<'a>(
        &'a self,
        rel: &'a str,
        length: u64,
    ) -> BoxFuture<'a, Result<ReadStream, FsError>> {
        Box::pin(async move {
            let total = self.stat(rel).await?.size;
            self.read_stream(rel, Some(suffix_range(total, length)?))
                .await
        })
    }

    /// Streams bytes from `reader` into file `rel` without buffering the full payload in memory.
    ///
    /// Enforces `max_bytes` if provided, returning [`FsError::TooLarge`] when exceeded.
    /// Returns the total number of bytes written.
    fn write_stream<'a>(
        &'a self,
        rel: &'a str,
        reader: Box<dyn AsyncRead + Send + Unpin>,
        content_len: Option<u64>,
        max_bytes: Option<u64>,
    ) -> BoxFuture<'a, Result<u64, FsError>>;

    /// Creates a new directory at `rel`.
    fn mkdir<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<(), FsError>>;

    /// Renames or moves an entry from `from` to `to` within the same mount.
    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>>;

    /// Removes the file or directory at `rel`.
    ///
    /// When `recursive` is `false`, removing a non-empty directory fails.
    fn remove<'a>(&'a self, rel: &'a str, recursive: bool) -> BoxFuture<'a, Result<(), FsError>>;
}

pub(crate) fn suffix_range(total_size: u64, length: u64) -> Result<ByteRange, FsError> {
    if total_size == 0 || length == 0 {
        return Err(FsError::RangeNotSatisfiable { total_size });
    }
    Ok(ByteRange {
        start: total_size.saturating_sub(length),
        end: Some(total_size - 1),
    })
}

/// Validates and normalizes a caller-supplied path relative to a mount root.
///
/// Rejects NUL bytes, backslashes, ASCII control characters, `..` traversal segments,
/// and percent-encoded variants (`%2e%2e`, `..%2f`, `%252e%252e`, etc.).
/// Returns clean path segments (empty vector represents the mount root).
pub fn normalize_rel_path(raw: &str) -> Result<Vec<String>, FsError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(FsError::PathTraversal(
            "path contains control characters or backslashes".to_string(),
        ));
    }

    // Also inspect percent-decoded raw string for encoded path separators or traversal.
    let decoded_once = percent_decode_str(raw).decode_utf8_lossy();
    if decoded_once.contains('\0') || decoded_once.contains('\\') {
        return Err(FsError::PathTraversal(
            "path contains encoded NUL or backslash".to_string(),
        ));
    }

    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(FsError::PathTraversal(
                "parent directory traversal '..' is not allowed".to_string(),
            ));
        }

        // Check single and double percent-decoded forms of the segment for hidden traversal.
        let once = percent_decode_str(seg).decode_utf8_lossy();
        let twice = percent_decode_str(&once).decode_utf8_lossy();
        for variant in [once.as_ref(), twice.as_ref()] {
            if variant == ".."
                || variant == "."
                || variant.contains('/')
                || variant.contains('\\')
                || variant.contains('\0')
            {
                return Err(FsError::PathTraversal(format!(
                    "encoded traversal segment rejected: {seg:?}"
                )));
            }
        }

        segments.push(seg.to_string());
    }
    Ok(segments)
}

/// Joins normalized segments into a clean slash-separated relative path string.
pub fn join_segments(segments: &[String]) -> String {
    segments.join("/")
}

/// Guesses a MIME content type from a filename, falling back to `application/octet-stream`.
pub fn guess_mime(filename: &str) -> String {
    mime_guess::from_path(filename)
        .first_raw()
        .unwrap_or("application/octet-stream")
        .to_string()
}

/// Constant-memory [`AsyncRead`] adapter over a bounded `mpsc::Receiver<io::Result<Bytes>>`.
pub struct ChannelAsyncReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    current: Bytes,
}

impl ChannelAsyncReader {
    pub fn new(rx: mpsc::Receiver<io::Result<Bytes>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
        }
    }
}

impl AsyncRead for ChannelAsyncReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.current.is_empty() {
                let n = self.current.len().min(buf.remaining());
                let slice = self.current.split_to(n);
                buf.put_slice(&slice);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        self.current = chunk;
                    }
                }
            }
        }
    }
}

/// Helper to resolve a [`ByteRange`] against a known `total_size`.
pub fn resolve_byte_range(range: ByteRange, total_size: u64) -> Result<(u64, u64), FsError> {
    if total_size == 0 || range.start >= total_size {
        return Err(FsError::RangeNotSatisfiable { total_size });
    }
    let end = range.end.unwrap_or(total_size - 1).min(total_size - 1);
    if end < range.start {
        return Err(FsError::RangeNotSatisfiable { total_size });
    }
    Ok((range.start, end))
}

mod rfc3339_opt {
    use std::time::SystemTime;

    use serde::{Deserialize, Deserializer, Serializer};
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};

    pub fn serialize<S>(value: &Option<SystemTime>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(st) => {
                let dt = OffsetDateTime::from(*st);
                let formatted = dt.format(&Rfc3339).map_err(serde::ser::Error::custom)?;
                serializer.serialize_some(&formatted)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SystemTime>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(s) => {
                let dt = OffsetDateTime::parse(&s, &Rfc3339).map_err(serde::de::Error::custom)?;
                Ok(Some(SystemTime::from(dt)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_rel_path_blocks_traversal_and_encoded_variants() {
        assert_eq!(normalize_rel_path("").unwrap(), Vec::<String>::new());
        assert_eq!(normalize_rel_path("/").unwrap(), Vec::<String>::new());
        assert_eq!(
            normalize_rel_path("/docs/./report.pdf").unwrap(),
            vec!["docs", "report.pdf"]
        );

        for bad in [
            "..",
            "../etc/passwd",
            "a/../../b",
            "a/%2e%2e/b",
            "a/%2E%2E/b",
            "a/%252e%252e/b",
            "a/..%2fb",
            "a\\b",
            "a/%5cb",
            "a\0b",
            "a/%00b",
        ] {
            assert!(
                matches!(normalize_rel_path(bad), Err(FsError::PathTraversal(_))),
                "expected PathTraversal for {bad:?}"
            );
        }
    }
}
