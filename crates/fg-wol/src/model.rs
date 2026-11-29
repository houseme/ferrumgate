//! Data models, limits, defaults, and secret masking for Wake-on-LAN (`wol.json`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Configuration store name (`wol.json`).
pub const CONFIG_NAME: &str = "wol";

/// Placeholder returned in place of secret values on read endpoints.
pub const MASKED_SECRET: &str = "********";

/// Operational limits and default parameters matching WP-72.
pub mod limits {
    use std::time::Duration;

    pub const DEFAULT_PORT: u16 = 9;
    pub const DEFAULT_REPEAT: u8 = 3;
    pub const MAX_REPEAT: u8 = 20;
    pub const MAX_BATCH_KEYS: usize = 500;

    pub const AGENT_POLL_WAIT: Duration = Duration::from_secs(25);
    pub const AGENT_ONLINE_GRACE: Duration = Duration::from_secs(10);
    pub const AGENT_ACK_WAIT: Duration = Duration::from_secs(10);
    pub const AGENT_CMD_TTL: Duration = Duration::from_secs(10);
    pub const AGENT_RECONNECT_MIN: Duration = Duration::from_secs(5);
    pub const AGENT_RECONNECT_MAX: Duration = Duration::from_secs(60);

    pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
    pub const HTTP_BODY_LIMIT: usize = 16 * 1024;
    pub const HTTP_OUTPUT_LIMIT: usize = 16 * 1024;

    pub const ONLINE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

    pub const BEMFA_HOST: &str = "bemfa.com";
    pub const BEMFA_PORT: u16 = 9503;
    pub const BEMFA_KEEPALIVE: Duration = Duration::from_secs(60);
    pub const BEMFA_RECONNECT_MIN: Duration = Duration::from_secs(5);
    pub const BEMFA_RECONNECT_MAX: Duration = Duration::from_secs(300);
    pub const BEMFA_DEBOUNCE: Duration = Duration::from_secs(10);
    pub const BEMFA_REPLAY_GRACE: Duration = Duration::from_secs(3);

    pub const KEY_BYTES: usize = 6;
    pub const AGENT_TOKEN_BYTES: usize = 32;
    pub const CMD_ID_BYTES: usize = 8;
}

const fn default_true() -> bool {
    true
}

const fn default_port() -> u16 {
    limits::DEFAULT_PORT
}

const fn default_repeat() -> u8 {
    limits::DEFAULT_REPEAT
}

/// Top-level `wol.json` configuration document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileConfig {
    pub settings: Settings,
    pub devices: Vec<Device>,
}

impl FileConfig {
    /// Return a copy with all secret fields masked (`********`).
    pub fn masked(&self) -> Self {
        Self {
            settings: self.settings.masked(),
            devices: self.devices.iter().map(Device::masked).collect(),
        }
    }
}

/// Module-level settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "default_true")]
    pub enable: bool,
    pub bemfa: BemfaSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: true,
            bemfa: BemfaSettings::default(),
        }
    }
}

impl Settings {
    pub fn masked(&self) -> Self {
        Self {
            enable: self.enable,
            bemfa: self.bemfa.masked(),
        }
    }

    pub fn merge_secrets(&mut self, existing: &Self) {
        self.bemfa.merge_secrets(&existing.bemfa);
    }
}

/// Bemfa Cloud MQTT voice-control settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BemfaSettings {
    pub enable: bool,
    pub uid: String,
}

impl BemfaSettings {
    pub fn masked(&self) -> Self {
        Self {
            enable: self.enable,
            uid: mask_secret(&self.uid),
        }
    }

    pub fn merge_secrets(&mut self, existing: &Self) {
        if is_secret_placeholder(&self.uid) {
            self.uid = existing.uid.clone();
        }
    }
}

/// Remote shutdown method for a managed device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ShutdownMode {
    #[default]
    #[serde(rename = "none", alias = "")]
    None,
    Agent,
    Ssh,
    Http,
}

impl ShutdownMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Agent => "agent",
            Self::Ssh => "ssh",
            Self::Http => "http",
        }
    }
}

impl fmt::Display for ShutdownMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported power actions for remote shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Shutdown,
    Reboot,
    Sleep,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Reboot => "reboot",
            Self::Sleep => "sleep",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Action {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "shutdown" => Ok(Self::Shutdown),
            "reboot" => Ok(Self::Reboot),
            "sleep" => Ok(Self::Sleep),
            other => Err(format!("unsupported action: {other}")),
        }
    }
}

/// HTTP shutdown action configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct HttpAction {
    pub method: String,
    pub url: String,
    pub headers: Vec<String>,
    pub body: String,
    pub insecure_skip_verify: bool,
}

/// A managed Wake-on-LAN device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Device {
    pub key: String,
    pub name: String,
    pub group: String,
    #[serde(default = "default_true")]
    pub enable: bool,
    pub macs: Vec<String>,
    pub broadcast_ips: Vec<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_repeat")]
    pub repeat: u8,
    pub check_addr: String,
    pub shutdown_mode: ShutdownMode,
    pub shutdown_conn: String,
    pub shutdown_command: String,
    pub agent_token: String,
    pub shutdown_http: Option<HttpAction>,
    pub bemfa_topic: String,
    pub remark: String,
}

impl Default for Device {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            group: String::new(),
            enable: true,
            macs: Vec::new(),
            broadcast_ips: Vec::new(),
            port: limits::DEFAULT_PORT,
            repeat: limits::DEFAULT_REPEAT,
            check_addr: String::new(),
            shutdown_mode: ShutdownMode::None,
            shutdown_conn: String::new(),
            shutdown_command: String::new(),
            agent_token: String::new(),
            shutdown_http: None,
            bemfa_topic: String::new(),
            remark: String::new(),
        }
    }
}

impl Device {
    /// Return a copy with `agent_token` masked (`********`) when non-empty.
    pub fn masked(&self) -> Self {
        let mut copy = self.clone();
        copy.agent_token = mask_secret(&copy.agent_token);
        copy
    }

    /// Merge masked or empty secret fields from `existing`.
    pub fn merge_secrets(&mut self, existing: &Self) {
        if is_secret_placeholder(&self.agent_token) {
            self.agent_token = existing.agent_token.clone();
        }
    }
}

/// Online status summary for a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatus {
    pub key: String,
    pub online: bool,
    pub agent_online: bool,
    pub method: String,
}

/// Live Bemfa MQTT runtime status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BemfaStatus {
    pub enabled: bool,
    pub connected: bool,
    pub last_error: Option<String>,
    pub subscribed_topics: Vec<String>,
}

/// Mask a secret string for API output.
pub fn mask_secret(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        MASKED_SECRET.to_string()
    }
}

/// True when an incoming secret value indicates "keep existing value".
pub fn is_secret_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed == MASKED_SECRET
}

/// Constant-time comparison for tokens and secrets using `subtle`.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Generate a 12-character lowercase hex device key from OS randomness.
pub fn generate_key() -> String {
    random_hex(limits::KEY_BYTES)
}

/// Generate a 64-character lowercase hex agent token from OS randomness.
pub fn generate_agent_token() -> String {
    random_hex(limits::AGENT_TOKEN_BYTES)
}

/// Generate a 16-character lowercase hex command ID from OS randomness.
pub fn generate_cmd_id() -> String {
    random_hex(limits::CMD_ID_BYTES)
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    if let Err(err) = getrandom::fill(&mut buf) {
        panic!("OS randomness unavailable: {err}");
    }
    encode_hex(&buf)
}

/// Lowercase hexadecimal encoder.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_defaults_and_masking() {
        let mut dev = Device {
            key: generate_key(),
            name: "workstation".into(),
            agent_token: generate_agent_token(),
            ..Default::default()
        };
        assert_eq!(dev.key.len(), 12);
        assert_eq!(dev.agent_token.len(), 64);
        assert_eq!(dev.port, 9);
        assert_eq!(dev.repeat, 3);
        assert!(dev.enable);

        let masked = dev.masked();
        assert_eq!(masked.agent_token, MASKED_SECRET);

        let mut incoming = masked.clone();
        incoming.merge_secrets(&dev);
        assert_eq!(incoming.agent_token, dev.agent_token);

        dev.agent_token.clear();
        assert_eq!(dev.masked().agent_token, "");
    }

    #[test]
    fn shutdown_mode_accepts_empty_and_none() {
        let from_empty: Device =
            serde_json::from_str(r#"{"name":"a","shutdownMode":""}"#).expect("empty mode");
        assert_eq!(from_empty.shutdown_mode, ShutdownMode::None);

        let from_none: Device =
            serde_json::from_str(r#"{"name":"a","shutdownMode":"none"}"#).expect("none mode");
        assert_eq!(from_none.shutdown_mode, ShutdownMode::None);

        let from_default: Device = serde_json::from_str(r#"{"name":"a"}"#).expect("default mode");
        assert_eq!(from_default.shutdown_mode, ShutdownMode::None);
    }

    #[test]
    fn constant_time_eq_checks_length_and_bytes() {
        assert!(constant_time_eq("secret-token", "secret-token"));
        assert!(!constant_time_eq("secret-token", "secret-tokeN"));
        assert!(!constant_time_eq("secret-token", "short"));
    }
}
