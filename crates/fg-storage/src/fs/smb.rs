//! Pluggable SMB 2/3 client storage backend via injectable [`SmbClientFactory`] (WP-67).
//!
//! When no SMB client implementation is attached to the host binary, opening an SMB mount
//! returns a clear [`FsError::Unsupported`] error. In production builds with an SMB client
//! adapter or in integration tests, attaching a custom [`SmbClientFactory`] enables full
//! 3-backend matrix coverage while preserving path normalization and `readOnly` enforcement.

use std::sync::Arc;

use tokio::io::AsyncRead;

use crate::{
    fs::{
        BoxFuture, ByteRange, FileEntry, FsError, ReadStream, StorageFs, join_segments,
        normalize_rel_path,
    },
    model::{Mount, SmbTarget},
    validate,
};

/// Factory hook that constructs a concrete SMB [`StorageFs`] client for a validated [`SmbTarget`].
pub trait SmbClientFactory: Send + Sync {
    fn connect(
        &self,
        target: &SmbTarget,
        read_only: bool,
        max_list_entries: usize,
    ) -> Result<Arc<dyn StorageFs>, FsError>;
}

/// Wrapper enforcing path traversal guards and `readOnly` semantics around any attached SMB backend.
pub struct SmbFs {
    inner: Arc<dyn StorageFs>,
    read_only: bool,
}

impl SmbFs {
    /// Opens an SMB mount using the optional [`SmbClientFactory`].
    ///
    /// Returns [`FsError::Unsupported`] when `factory` is `None`.
    pub fn open(
        mount: &Mount,
        factory: Option<&Arc<dyn SmbClientFactory>>,
        max_list_entries: usize,
    ) -> Result<Self, FsError> {
        let target = validate::parse_smb_target(mount).map_err(FsError::Backend)?;
        let Some(factory) = factory else {
            return Err(FsError::Unsupported(format!(
                "SMB client backend is not attached (target: smb://{}:{}/{})",
                target.host, target.port, target.share
            )));
        };
        let inner = factory.connect(&target, mount.read_only, max_list_entries)?;
        let read_only = mount.read_only || inner.read_only();
        Ok(Self { inner, read_only })
    }
}

impl StorageFs for SmbFs {
    fn read_only(&self) -> bool {
        self.read_only
    }

    fn list<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, FsError>> {
        Box::pin(async move {
            let clean = join_segments(&normalize_rel_path(rel)?);
            self.inner.list(&clean).await
        })
    }

    fn stat<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<FileEntry, FsError>> {
        Box::pin(async move {
            let clean = join_segments(&normalize_rel_path(rel)?);
            self.inner.stat(&clean).await
        })
    }

    fn read_stream<'a>(
        &'a self,
        rel: &'a str,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<ReadStream, FsError>> {
        Box::pin(async move {
            let clean = join_segments(&normalize_rel_path(rel)?);
            self.inner.read_stream(&clean, range).await
        })
    }

    fn write_stream<'a>(
        &'a self,
        rel: &'a str,
        reader: Box<dyn AsyncRead + Send + Unpin>,
        content_len: Option<u64>,
        max_bytes: Option<u64>,
    ) -> BoxFuture<'a, Result<u64, FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let clean = join_segments(&normalize_rel_path(rel)?);
            self.inner
                .write_stream(&clean, reader, content_len, max_bytes)
                .await
        })
    }

    fn mkdir<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let clean = join_segments(&normalize_rel_path(rel)?);
            self.inner.mkdir(&clean).await
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let clean_from = join_segments(&normalize_rel_path(from)?);
            let clean_to = join_segments(&normalize_rel_path(to)?);
            self.inner.rename(&clean_from, &clean_to).await
        })
    }

    fn remove<'a>(&'a self, rel: &'a str, recursive: bool) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let clean = join_segments(&normalize_rel_path(rel)?);
            self.inner.remove(&clean, recursive).await
        })
    }
}
