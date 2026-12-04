//! Configuration models, defaults, and resource limits for FTP & FTPS (`ftp.json`, WP-64).

use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use fg_files::Mount;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Resource limits and protocol defaults (WP-64 §3.4).
pub mod limits {
    use std::time::Duration;

    /// Default FTP control port (upstream default).
    pub const DEFAULT_PORT: u16 = 2121;
    /// Default idle timeout on control and established data connections (15 minutes).
    pub const DEFAULT_IDLE_TIMEOUT_SECS: u32 = 900;
    /// Default data / auth connection timeout in seconds (upstream default).
    pub const DEFAULT_CONNECTION_TIMEOUT_SECS: u32 = 30;
    /// Password mask returned by management read APIs.
    pub const SECRET_MASK: &str = "********";
    /// Maximum length of a single FTP control command line (including CRLF).
    pub const MAX_COMMAND_LINE_BYTES: usize = 4096;
    /// Default and maximum concurrent control connections per listener.
    pub const MAX_CONNECTIONS: usize = 512;
    /// Maximum number of ports in a new managed passive range.
    pub const MAX_MANAGED_PASSIVE_PORTS: u32 = 512;
    /// Maximum concurrent blocking password checks and login root opens.
    pub const MAX_AUTH_CONCURRENCY: usize = 16;
    /// Streaming chunk size for RETR / STOR / APPE file transfers.
    pub const TRANSFER_CHUNK_BYTES: usize = 64 * 1024;
    /// Graceful listener drain deadline on stop/reload.
    pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(2);
    /// Short timeout for sending a final 421/221 goodbye reply during drain.
    pub const GOODBYE_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
    /// Default bcrypt hashing cost for newly submitted local user passwords.
    pub const DEFAULT_BCRYPT_COST: u32 = 10;
}

/// FTPS encryption policy (`tlsMode` in `ftp.json`).
///
/// Serialized as integer `0`, `1`, or `2` to match upstream `ftp.json`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TlsMode {
    /// `0`: plain FTP and optional explicit FTPS (`AUTH TLS`).
    #[default]
    Optional = 0,
    /// `1`: explicit FTPS (`AUTH TLS`) mandatory before authentication.
    MandatoryExplicit = 1,
    /// `2`: implicit FTPS (TLS handshake immediately on TCP accept).
    Implicit = 2,
}

impl TlsMode {
    /// Numeric representation (`0`, `1`, or `2`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` if TLS is mandatory (mode 1 or 2) and therefore requires
    /// a certificate resolver.
    pub const fn requires_tls(self) -> bool {
        matches!(self, Self::MandatoryExplicit | Self::Implicit)
    }
}

impl TryFrom<u8> for TlsMode {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Optional),
            1 => Ok(Self::MandatoryExplicit),
            2 => Ok(Self::Implicit),
            other => Err(format!(
                "invalid tlsMode {other}: expected 0 (optional), 1 (explicit FTPS), or 2 (implicit FTPS)"
            )),
        }
    }
}

impl Serialize for TlsMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for TlsMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        TlsMode::try_from(raw).map_err(serde::de::Error::custom)
    }
}

/// Optional runtime timeout overrides (defaults use `Settings::effective_*_timeout`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeTimeouts {
    pub idle_override: Option<Duration>,
    pub connection_override: Option<Duration>,
}

impl RuntimeTimeouts {
    /// Effective control and established data idle timeout for a session.
    pub fn idle(&self, settings: &Settings) -> Duration {
        self.idle_override
            .unwrap_or_else(|| settings.effective_idle_timeout())
    }

    /// Effective auth / handshake / data-connection timeout for a session.
    pub fn connection(&self, settings: &Settings) -> Duration {
        self.connection_override
            .unwrap_or_else(|| settings.effective_connection_timeout())
    }
}

/// Serialized layout of `ftp.json` (WP-64 §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Settings {
    pub enable: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_opt_ip",
        serialize_with = "serialize_opt_ip"
    )]
    pub listen_ip: Option<IpAddr>,
    pub port: u16,
    pub passive_start: u16,
    pub passive_end: u16,
    #[serde(
        default,
        deserialize_with = "deserialize_opt_ip",
        serialize_with = "serialize_opt_ip"
    )]
    pub public_host: Option<IpAddr>,
    pub tls_mode: TlsMode,
    pub idle_timeout: u32,
    pub connection_timeout: u32,
    pub max_connections: usize,
    pub disable_active_mode: bool,
    pub users: Vec<LocalUser>,
    pub shared_users: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            listen_ip: None,
            port: limits::DEFAULT_PORT,
            passive_start: 0,
            passive_end: 0,
            public_host: None,
            tls_mode: TlsMode::Optional,
            idle_timeout: limits::DEFAULT_IDLE_TIMEOUT_SECS,
            connection_timeout: limits::DEFAULT_CONNECTION_TIMEOUT_SECS,
            max_connections: limits::MAX_CONNECTIONS,
            disable_active_mode: false,
            users: Vec::new(),
            shared_users: false,
        }
    }
}

impl Settings {
    pub(crate) fn effective_max_connections(&self) -> usize {
        self.max_connections.clamp(1, limits::MAX_CONNECTIONS)
    }

    /// The loopback default of an enabled directory-mode control listener.
    pub fn managed_listen_ip(&self) -> Option<IpAddr> {
        self.listen_ip
            .or_else(|| self.enable.then_some(Ipv4Addr::LOCALHOST.into()))
    }

    /// Returns the effective idle timeout (`0` falls back to 900s).
    pub fn effective_idle_timeout(&self) -> Duration {
        let secs = if self.idle_timeout == 0 {
            limits::DEFAULT_IDLE_TIMEOUT_SECS
        } else {
            self.idle_timeout
        };
        Duration::from_secs(u64::from(secs))
    }

    /// Returns the effective connection/data timeout (`0` falls back to 30s).
    pub fn effective_connection_timeout(&self) -> Duration {
        let secs = if self.connection_timeout == 0 {
            limits::DEFAULT_CONNECTION_TIMEOUT_SECS
        } else {
            self.connection_timeout
        };
        Duration::from_secs(u64::from(secs))
    }

    /// Returns the configured passive port range if explicitly set (non-zero).
    pub fn passive_range(&self) -> Option<(u16, u16)> {
        if self.passive_start > 0 && self.passive_end >= self.passive_start {
            Some((self.passive_start, self.passive_end))
        } else {
            None
        }
    }
}

/// An FTP-local user account (shadows same-named shared users).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct LocalUser {
    pub name: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<Mount>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remark: String,
}

impl LocalUser {
    /// Opens this local user's confined virtual root (single root or multi-mount).
    pub fn open_multi_root(&self) -> Result<fg_files::MultiRoot, fg_files::DirError> {
        if self.mounts.is_empty() {
            fg_files::MultiRoot::open_single(std::path::Path::new(&self.root), self.read_only)
        } else {
            let specs: Vec<(String, std::path::PathBuf, bool)> = self
                .mounts
                .iter()
                .map(|m| (m.name.clone(), m.path.clone(), m.read_only))
                .collect();
            fg_files::MultiRoot::open_mounts(&specs)
        }
    }
}

fn deserialize_opt_ip<'de, D>(deserializer: D) -> Result<Option<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    match raw {
        None => Ok(None),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<IpAddr>()
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
    }
}

fn serialize_opt_ip<S>(ip: &Option<IpAddr>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match ip {
        Some(addr) => serializer.serialize_str(&addr.to_string()),
        None => serializer.serialize_str(""),
    }
}
