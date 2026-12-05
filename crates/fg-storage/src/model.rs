//! Data models and limits for storage mounts (`storage.json`, WP-67).

use std::{fmt, path::PathBuf};

use serde::{Deserialize, Serialize};

/// Configuration file stem (`storage.json`).
pub const CONFIG_NAME: &str = "storage";

/// Hard upper bounds and defaults for the storage module (conventions §2, WP-67 §3.4).
pub mod limits {
    /// Maximum number of configured storage mounts.
    pub const MAX_MOUNTS: usize = 256;
    /// Maximum number of keys accepted by batch endpoints (`00-conventions.md` §3.3).
    pub const MAX_BATCH_KEYS: usize = 500;
    /// Maximum length of a mount display name (in UTF-8 bytes).
    pub const MAX_NAME_LEN: usize = 128;
    /// Maximum length of a mount group label (in UTF-8 bytes).
    pub const MAX_GROUP_LEN: usize = 64;
    /// Maximum length of a mount remark (in UTF-8 bytes).
    pub const MAX_REMARK_LEN: usize = 512;
    /// Maximum length of a remote mount URL (in UTF-8 bytes).
    pub const MAX_URL_LEN: usize = 2048;
    /// Maximum length of a mount key (in ASCII characters).
    pub const MAX_KEY_LEN: usize = 64;
    /// Maximum number of directory entries returned by a single `list` call.
    pub const MAX_LIST_ENTRIES: usize = 10_000;
    /// Concurrent management reads including active download streams.
    pub const MAX_MANAGED_READS: usize = 8;
    /// Concurrent management filesystem mutations.
    pub const MAX_MANAGED_FILE_WRITES: usize = 4;
    /// Maximum length of an unnormalized management directory path.
    pub const MAX_MANAGED_MKDIR_PATH_BYTES: usize = 4096;
    /// Maximum length of an unnormalized management metadata path.
    pub const MAX_MANAGED_STAT_PATH_BYTES: usize = 4096;
    /// Maximum size of a regular file accepted by the local checksum endpoint.
    pub const MAX_MANAGED_DIGEST_BYTES: u64 = 64 * 1024 * 1024;
    /// Maximum length of either unnormalized management rename or copy path.
    pub const MAX_MANAGED_RENAME_PATH_BYTES: usize = 4096;
    /// Maximum JSON body size for a management rename or copy.
    pub const MAX_MANAGED_RENAME_BODY_BYTES: u64 = 16 * 1024;
    /// Maximum time between starting a verified copy and beginning publication.
    pub const MANAGED_VERIFIED_COPY_DEADLINE: std::time::Duration =
        std::time::Duration::from_secs(30);
    /// Concurrent blocking upload or copy writers, separate from short mutations.
    pub const MAX_MANAGED_UPLOADS: usize = 2;
    /// Maximum length of an unnormalized management upload path.
    pub const MAX_MANAGED_UPLOAD_PATH_BYTES: usize = 4096;
    /// Default upload size limit (10 GiB) enforced during streaming uploads.
    pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 10 * 1024 * 1024 * 1024;
    /// Fixed chunk buffer size (64 KiB) for constant-memory streaming reads and writes.
    pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;
    /// Bounded channel depth for async streaming pipelines (4 * 64 KiB = 256 KiB in-flight).
    pub const STREAM_CHANNEL_CAPACITY: usize = 4;
    /// Default connect timeout in seconds for remote WebDAV/SMB mounts.
    pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
    /// Default request/IO timeout in seconds for remote WebDAV operations.
    pub const DEFAULT_REMOTE_TIMEOUT_SECS: u64 = 300;
    /// Default SMB TCP port.
    pub const DEFAULT_SMB_PORT: u16 = 445;
    /// Placeholder returned in place of stored passwords in management API responses.
    pub const SECRET_MASK: &str = "********";
}

/// Supported storage mount backend types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MountKind {
    #[default]
    Local,
    Webdav,
    Smb,
}

impl MountKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Webdav => "webdav",
            Self::Smb => "smb",
        }
    }
}

impl fmt::Display for MountKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single configured storage mount entry inside `storage.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Mount {
    /// Stable 12-character hex identifier (generated on creation when omitted).
    pub key: String,
    /// Human-readable display name.
    pub name: String,
    /// Optional UI group name.
    pub group: String,
    /// Optional operator remark.
    pub remark: String,
    /// Whether this mount is enabled for file management and backups.
    pub enable: bool,
    /// Backend type (`local`, `webdav`, `smb`). Accepts upstream `"type"` alias on input.
    #[serde(alias = "type")]
    pub kind: MountKind,
    /// Absolute host directory path (`local` mounts).
    pub path: PathBuf,
    /// Remote endpoint URL (`webdav`: `http(s)://...`, `smb`: `smb://host[:port][/share[/subdir]]`).
    pub url: String,
    /// Authentication username (`webdav`, `smb`; empty on SMB selects guest access).
    pub username: String,
    /// Authentication password (`webdav`, `smb`; masked as `********` in API output).
    pub password: String,
    /// Skip TLS certificate verification (`webdav` over HTTPS with self-signed certificates).
    pub skip_verify: bool,
    /// Explicit trusted CA that opts this mount into the managed HTTPS root check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_check_ca_pem: Option<String>,
    /// Windows domain or workgroup (`smb`, optional).
    pub domain: String,
    /// Explicit SMB share name (`smb`, optional when encoded in `url` path).
    pub share: String,
    /// When `true`, all write operations (upload, mkdir, rename, delete, backup target) are rejected.
    pub read_only: bool,
}

/// Top-level `storage.json` document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileConfig {
    /// Configured storage mounts in display order.
    pub mounts: Vec<Mount>,
    /// Optional override for maximum upload size in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_upload_bytes: Option<u64>,
    /// Optional override for maximum directory listing entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_list_entries: Option<usize>,
}

impl FileConfig {
    /// Effective per-upload size ceiling in bytes.
    pub fn effective_max_upload_bytes(&self) -> u64 {
        self.max_upload_bytes
            .filter(|&v| v > 0)
            .unwrap_or(limits::DEFAULT_MAX_UPLOAD_BYTES)
    }

    /// Effective directory listing entry ceiling.
    pub fn effective_max_list_entries(&self) -> usize {
        self.max_list_entries
            .filter(|&v| v > 0)
            .unwrap_or(limits::MAX_LIST_ENTRIES)
    }
}

/// Parsed SMB connection target derived from a [`Mount`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmbTarget {
    pub host: String,
    pub port: u16,
    pub share: String,
    /// Normalized relative subpath inside the share (empty when mounting share root).
    pub subpath: String,
    pub username: String,
    pub password: String,
    pub domain: String,
    /// `true` when `username` is empty (guest access).
    pub guest: bool,
}

/// Generates a random 12-character lowercase hexadecimal mount key (6 OS random bytes).
pub fn generate_key() -> String {
    let mut raw = [0u8; 6];
    getrandom::fill(&mut raw).expect("OS randomness unavailable");
    let mut out = String::with_capacity(12);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_deserializes_both_kind_and_type_alias() {
        let from_kind: Mount = serde_json::from_str(
            r#"{"key":"abcdef012345","name":"NAS","kind":"webdav","url":"https://dav.local/files","skipVerify":true,"readOnly":true}"#,
        )
        .unwrap();
        assert_eq!(from_kind.kind, MountKind::Webdav);
        assert!(from_kind.skip_verify);
        assert!(from_kind.read_only);

        let from_type: Mount = serde_json::from_str(
            r#"{"key":"abcdef012345","name":"Share","type":"smb","url":"smb://nas.local/media","domain":"WORKGROUP","share":"media"}"#,
        )
        .unwrap();
        assert_eq!(from_type.kind, MountKind::Smb);
        assert_eq!(from_type.domain, "WORKGROUP");
        assert_eq!(from_type.share, "media");
    }

    #[test]
    fn generate_key_produces_twelve_lowercase_hex_chars() {
        let k1 = generate_key();
        let k2 = generate_key();
        assert_eq!(k1.len(), 12);
        assert!(
            k1.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(k1, k2);
    }
}
