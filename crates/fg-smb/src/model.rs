//! Configuration models, defaults, resource limits, and pre-auth connection
//! tracking for SMB (`smb.json`, WP-65).

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use fg_files::{Clock, IpNet, Mount, normalize_source};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Resource limits, protocol defaults, and pre-auth bounds (WP-65 §3.4).
pub mod limits {
    use std::{net::Ipv4Addr, time::Duration};

    /// Default SMB TCP port (Windows SMB clients can only connect to port 445).
    pub const DEFAULT_PORT: u16 = 445;
    pub(crate) const DEFAULT_BCRYPT_COST: u32 = 12;
    /// Password mask returned by management read APIs.
    pub const SECRET_MASK: &str = "********";
    /// Characters forbidden in SMB usernames and share names (WP-65 §3.2).
    pub const INVALID_NAME_CHARS: &str = "\"/\\[]:;|=,+*?<>";
    /// Maximum length in bytes of an SMB share name.
    pub const MAX_SHARE_NAME_LEN: usize = 80;
    /// Pre-auth idle timeout: disconnect if no next request arrives within 30s.
    pub const PRE_AUTH_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
    /// Pre-auth overall deadline: disconnect if login is not completed within 60s.
    pub const PRE_AUTH_DEADLINE: Duration = Duration::from_secs(60);
    /// Pre-auth maximum single NetBIOS/SMB request frame size (128 KiB).
    pub const PRE_AUTH_MAX_FRAME_BYTES: usize = 128 * 1024;
    /// Maximum concurrent unauthenticated connections across all clients.
    pub const PRE_AUTH_MAX_CONNS: usize = 256;
    /// Maximum concurrent unauthenticated connections per source (IPv6 /64).
    pub const PRE_AUTH_MAX_CONNS_PER_SOURCE: usize = 32;
    /// Graceful drain deadline on stop/reload.
    pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);
    /// Default Samba workgroup name.
    pub const DEFAULT_WORKGROUP: &str = "WORKGROUP";
    /// Module data directory name under `ConfigStore::data_dir`.
    pub const DATA_DIR_NAME: &str = "smb";
    /// Generated Samba config filename inside the module data directory.
    pub const SMB_CONF_FILENAME: &str = "smb.conf";
    /// mDNS IPv4 multicast address (RFC 6762).
    pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
    /// mDNS UDP port (RFC 6762).
    pub const MDNS_PORT: u16 = 5353;
    /// Bonjour / DNS-SD service type for SMB.
    pub const MDNS_SERVICE_TYPE: &str = "_smb._tcp.local.";
    /// Default mDNS DNS-SD record TTL (seconds).
    pub const MDNS_TTL_SECS: u32 = 120;
    /// Maximum SMB daemon worker processes configured in `smb.conf`.
    pub const MAX_SMBD_PROCESSES: u32 = 256;
    /// Idle disconnect deadtime in minutes for Samba (`deadtime`).
    pub const SMBD_DEADTIME_MINS: u32 = 15;
}

/// Serialized layout of `smb.json` (WP-65 §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Settings {
    /// Enable SMB file sharing service (requires >= 1 SMB-compatible user).
    pub enable: bool,
    /// Optional bind IP address (`None` = listen on all interfaces).
    #[serde(
        default,
        deserialize_with = "deserialize_opt_ip",
        serialize_with = "serialize_opt_ip"
    )]
    pub listen_ip: Option<IpAddr>,
    /// TCP port (default 445; Windows clients only connect to 445).
    pub port: u16,
    /// Require SMB 3 transport encryption for all connections (`smb encrypt = required`).
    pub require_encryption: bool,
    /// Advertise `_smb._tcp.local.` via Bonjour / mDNS multicast.
    pub mdns: bool,
    /// Local SMB users (plaintext passwords required for NTLM/Samba; shadow shared users).
    pub users: Vec<LocalUser>,
    /// Allow shared file-service users (`fileusers.json`) that are SMB-compatible.
    pub shared_users: bool,
    /// Optional explicit path override for the `smbd` binary (Decision D5 Path 2).
    #[serde(
        default,
        deserialize_with = "deserialize_opt_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub smbd_path: Option<String>,
    /// Optional SHA-256 pin for the explicit daemon in directory mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smbd_sha256: Option<String>,
    /// Optional absolute password helper path for the managed entry point.
    /// Defaults to a trusted `smbpasswd` beside the resolved `smbd`.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub smbpasswd_path: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            listen_ip: None,
            port: limits::DEFAULT_PORT,
            require_encryption: false,
            mdns: false,
            users: Vec::new(),
            shared_users: false,
            smbd_path: None,
            smbd_sha256: None,
            smbpasswd_path: None,
        }
    }
}

/// An SMB-local user account (shadows same-named shared users).
///
/// NTLM authentication and Samba passdb require plaintext passwords (or NT
/// hashes derived from plaintext); bcrypt hashes cannot be used for SMB.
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

/// Reason a pre-auth connection or request was rejected/disconnected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreAuthRejection {
    /// Total unauthenticated connections reached `PRE_AUTH_MAX_CONNS` (256).
    GlobalLimit,
    /// Per-source unauthenticated connections reached `PRE_AUTH_MAX_CONNS_PER_SOURCE` (32, IPv6 /64).
    PerSourceLimit,
    /// Request frame exceeded `PRE_AUTH_MAX_FRAME_BYTES` (128 KiB).
    FrameTooLarge,
    /// No next request received within `PRE_AUTH_IDLE_TIMEOUT` (30s).
    IdleTimeout,
    /// Login did not complete within `PRE_AUTH_DEADLINE` (60s).
    DeadlineExceeded,
}

/// Configuration for [`PreAuthTracker`], defaulting to WP-65 §3.4 constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreAuthPolicy {
    pub idle_timeout: Duration,
    pub deadline: Duration,
    pub max_frame_bytes: usize,
    pub max_conns: usize,
    pub max_conns_per_source: usize,
}

impl Default for PreAuthPolicy {
    fn default() -> Self {
        Self {
            idle_timeout: limits::PRE_AUTH_IDLE_TIMEOUT,
            deadline: limits::PRE_AUTH_DEADLINE,
            max_frame_bytes: limits::PRE_AUTH_MAX_FRAME_BYTES,
            max_conns: limits::PRE_AUTH_MAX_CONNS,
            max_conns_per_source: limits::PRE_AUTH_MAX_CONNS_PER_SOURCE,
        }
    }
}

#[derive(Default)]
struct PreAuthState {
    total: usize,
    by_source: HashMap<IpNet, usize>,
}

/// Enforces WP-65 pre-auth connection limits (256 total, 32 per source with
/// IPv6 `/64` grouping, 128 KiB max frame, 30s idle timeout, 60s handshake
/// deadline) using an injectable clock for deterministic tests.
pub struct PreAuthTracker {
    policy: PreAuthPolicy,
    clock: Clock,
    state: Arc<Mutex<PreAuthState>>,
}

impl Default for PreAuthTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PreAuthTracker {
    /// Creates a tracker with WP-65 §3.4 defaults and the system clock.
    pub fn new() -> Self {
        Self::with_policy(PreAuthPolicy::default(), Arc::new(SystemTime::now))
    }

    /// Creates a tracker with custom policy and injectable clock.
    pub fn with_policy(policy: PreAuthPolicy, clock: Clock) -> Self {
        Self {
            policy,
            clock,
            state: Arc::new(Mutex::new(PreAuthState::default())),
        }
    }

    pub fn policy(&self) -> PreAuthPolicy {
        self.policy
    }

    /// Attempts to register a new unauthenticated connection from `peer_ip`.
    /// Returns a [`PreAuthPermit`] that releases its slot on drop (or when
    /// authenticated), or rejects if global (256) or per-source (32, IPv6 /64)
    /// limits are reached.
    pub fn try_acquire(&self, peer_ip: IpAddr) -> Result<PreAuthPermit, PreAuthRejection> {
        let key = normalize_source(peer_ip);
        let mut guard = self.state.lock().expect("pre-auth state lock poisoned");
        if guard.total >= self.policy.max_conns {
            return Err(PreAuthRejection::GlobalLimit);
        }
        let per_src = guard.by_source.get(&key).copied().unwrap_or(0);
        if per_src >= self.policy.max_conns_per_source {
            return Err(PreAuthRejection::PerSourceLimit);
        }
        guard.total += 1;
        *guard.by_source.entry(key).or_insert(0) += 1;
        let now = (self.clock)();
        Ok(PreAuthPermit {
            state: Arc::clone(&self.state),
            key,
            policy: self.policy,
            clock: Arc::clone(&self.clock),
            connected_at: now,
            last_activity: now,
            released: false,
        })
    }

    /// Current total active unauthenticated connections.
    pub fn active_total(&self) -> usize {
        self.state
            .lock()
            .expect("pre-auth state lock poisoned")
            .total
    }

    /// Current active unauthenticated connections for `peer_ip`'s normalized source.
    pub fn active_for(&self, peer_ip: IpAddr) -> usize {
        let key = normalize_source(peer_ip);
        self.state
            .lock()
            .expect("pre-auth state lock poisoned")
            .by_source
            .get(&key)
            .copied()
            .unwrap_or(0)
    }
}

/// Active pre-auth slot guard. Dropping it (or calling [`Self::authenticated`])
/// releases the unauthenticated connection count.
pub struct PreAuthPermit {
    state: Arc<Mutex<PreAuthState>>,
    key: IpNet,
    policy: PreAuthPolicy,
    clock: Clock,
    connected_at: SystemTime,
    last_activity: SystemTime,
    released: bool,
}

impl PreAuthPermit {
    /// Checks whether the connection has exceeded its 30s idle timeout or 60s
    /// handshake deadline at the current clock time.
    pub fn check_timeouts(&self) -> Result<(), PreAuthRejection> {
        let now = (self.clock)();
        let elapsed_total = now
            .duration_since(self.connected_at)
            .unwrap_or(Duration::ZERO);
        if elapsed_total >= self.policy.deadline {
            return Err(PreAuthRejection::DeadlineExceeded);
        }
        let elapsed_idle = now
            .duration_since(self.last_activity)
            .unwrap_or(Duration::ZERO);
        if elapsed_idle >= self.policy.idle_timeout {
            return Err(PreAuthRejection::IdleTimeout);
        }
        Ok(())
    }

    /// Validates an incoming pre-auth request frame size (<= 128 KiB) and
    /// checks idle/deadline timers; advances `last_activity` on success.
    pub fn record_request(&mut self, frame_len: usize) -> Result<(), PreAuthRejection> {
        self.check_timeouts()?;
        if frame_len > self.policy.max_frame_bytes {
            return Err(PreAuthRejection::FrameTooLarge);
        }
        self.last_activity = (self.clock)();
        Ok(())
    }

    /// Marks the connection as authenticated and immediately releases its
    /// pre-auth slot.
    pub fn authenticated(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut guard = self.state.lock().expect("pre-auth state lock poisoned");
        guard.total = guard.total.saturating_sub(1);
        if let Some(count) = guard.by_source.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.by_source.remove(&self.key);
            }
        }
    }
}

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        self.release_inner();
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

fn deserialize_opt_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn settings_defaults_match_wp65() {
        let s = Settings::default();
        assert!(!s.enable);
        assert_eq!(s.listen_ip, None);
        assert_eq!(s.port, 445);
        assert!(!s.require_encryption);
        assert!(!s.mdns);
        assert!(s.users.is_empty());
        assert!(!s.shared_users);
        assert_eq!(s.smbd_path, None);
    }

    #[test]
    fn settings_json_roundtrip_and_deny_unknown_fields() {
        let raw = r#"{
            "enable": true,
            "listenIp": "192.168.1.20",
            "port": 4445,
            "requireEncryption": true,
            "mdns": true,
            "sharedUsers": true,
            "smbdPath": "/usr/local/sbin/smbd",
            "users": [
                {
                    "name": "alice",
                    "password": "plain-password",
                    "root": "/srv/alice",
                    "readOnly": true
                }
            ]
        }"#;
        let parsed: Settings = serde_json::from_str(raw).expect("valid smb.json");
        assert!(parsed.enable);
        assert_eq!(
            parsed.listen_ip,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)))
        );
        assert_eq!(parsed.port, 4445);
        assert!(parsed.require_encryption);
        assert!(parsed.mdns);
        assert!(parsed.shared_users);
        assert_eq!(parsed.smbd_path.as_deref(), Some("/usr/local/sbin/smbd"));
        assert_eq!(parsed.users.len(), 1);
        assert_eq!(parsed.users[0].name, "alice");
        assert!(parsed.users[0].read_only);

        // Empty listenIp / smbdPath normalize to None.
        let empty_opt: Settings =
            serde_json::from_str(r#"{"listenIp": "", "smbdPath": "  "}"#).expect("empty opt");
        assert_eq!(empty_opt.listen_ip, None);
        assert_eq!(empty_opt.smbd_path, None);

        // Unknown fields are rejected.
        assert!(serde_json::from_str::<Settings>(r#"{"unknownField": 1}"#).is_err());
    }

    #[test]
    fn preauth_idle_30s_deadline_60s() {
        let now = Arc::new(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1000),
        ));
        let clock_now = Arc::clone(&now);
        let clock: Clock = Arc::new(move || *clock_now.lock().unwrap());
        let tracker = PreAuthTracker::with_policy(PreAuthPolicy::default(), clock);

        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut permit = tracker.try_acquire(ip).expect("permit");

        // At +25s: still within 30s idle timeout.
        *now.lock().unwrap() += Duration::from_secs(25);
        assert!(permit.record_request(1024).is_ok());

        // At +50s total (+25s since last activity): still within both 30s idle and 60s deadline.
        *now.lock().unwrap() += Duration::from_secs(25);
        assert!(permit.record_request(1024).is_ok());

        // At +60s total (+10s since last activity): hits 60s overall deadline!
        *now.lock().unwrap() += Duration::from_secs(10);
        assert_eq!(
            permit.check_timeouts(),
            Err(PreAuthRejection::DeadlineExceeded)
        );

        drop(permit);
        assert_eq!(tracker.active_total(), 0);

        // Fresh connection: 30s with no request hits idle timeout.
        let permit2 = tracker.try_acquire(ip).expect("permit2");
        *now.lock().unwrap() += Duration::from_secs(30);
        assert_eq!(permit2.check_timeouts(), Err(PreAuthRejection::IdleTimeout));
    }

    #[test]
    fn preauth_frame_128kib_conns_256_and_32_per_source() {
        let tracker = PreAuthTracker::new();

        // Frame size limit: 128 KiB allowed, 128 KiB + 1 rejected.
        let mut p = tracker
            .try_acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            .expect("first permit");
        assert!(p.record_request(limits::PRE_AUTH_MAX_FRAME_BYTES).is_ok());
        assert_eq!(
            p.record_request(limits::PRE_AUTH_MAX_FRAME_BYTES + 1),
            Err(PreAuthRejection::FrameTooLarge)
        );
        p.authenticated();
        assert_eq!(tracker.active_total(), 0);

        // Per-source IPv6 /64 grouping: 32 different host IDs in the same /64 fill the 32 limit.
        let mut v6_permits = Vec::new();
        for host in 1u16..=32 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, host));
            v6_permits.push(tracker.try_acquire(ip).expect("within per-source limit"));
        }
        let ip_33 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 999));
        assert_eq!(
            tracker.try_acquire(ip_33).err(),
            Some(PreAuthRejection::PerSourceLimit)
        );
        assert_eq!(tracker.active_for(ip_33), 32);

        // Global cap: fill up to 256 across distinct IPv4 sources.
        let mut v4_permits = Vec::new();
        for i in 0..(limits::PRE_AUTH_MAX_CONNS - 32) {
            let octet3 = (i / 32) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, octet3, 1));
            v4_permits.push(tracker.try_acquire(ip).expect("within global limit"));
        }
        assert_eq!(tracker.active_total(), 256);

        let brand_new_src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
        assert_eq!(
            tracker.try_acquire(brand_new_src).err(),
            Some(PreAuthRejection::GlobalLimit)
        );

        drop(v4_permits);
        drop(v6_permits);
        assert_eq!(tracker.active_total(), 0);
    }
}
