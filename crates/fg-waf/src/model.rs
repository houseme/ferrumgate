//! WAF instance configuration model (`waf.json`) and limits (WP-55 §3.2 & §3.4).

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Limits, bounds, and defaults for the WAF integration layer.
pub mod limits {
    /// Default request body inspection limit: 12.5 MiB (13,107,200 bytes).
    pub const DEFAULT_BODY_LIMIT_BYTES: usize = 12 * 1024 * 1024 + 512 * 1024;
    /// Maximum configurable request body inspection limit in MiB.
    pub const MAX_BODY_LIMIT_MB: u32 = 1024;

    /// Minimum OWASP CRS paranoia level.
    pub const MIN_PARANOIA: u8 = 1;
    /// Maximum OWASP CRS paranoia level.
    pub const MAX_PARANOIA: u8 = 4;
    /// Default OWASP CRS paranoia level.
    pub const DEFAULT_PARANOIA: u8 = 1;

    /// Default inbound anomaly score threshold (OWASP CRS default).
    pub const DEFAULT_INBOUND_THRESHOLD: i32 = 5;
    /// Default outbound anomaly score threshold (OWASP CRS default).
    pub const DEFAULT_OUTBOUND_THRESHOLD: i32 = 4;

    /// Default SafeLine inspection timeout in milliseconds.
    pub const DEFAULT_SAFELINE_TIMEOUT_MS: u32 = 1000;
    /// Maximum SafeLine inspection timeout in milliseconds.
    pub const MAX_SAFELINE_TIMEOUT_MS: u32 = 30_000;

    /// Default SafeLine request body inspection limit in KiB (1 MiB).
    pub const DEFAULT_SAFELINE_BODY_LIMIT_KB: u32 = 1024;
    /// Maximum SafeLine request body inspection limit in KiB (64 MiB).
    pub const MAX_SAFELINE_BODY_LIMIT_KB: u32 = 65_536;

    /// Maximum number of keys allowed in a batch API request.
    pub const MAX_BATCH_KEYS: usize = 500;
    /// Maximum length of an instance key.
    pub const MAX_KEY_LEN: usize = 64;
    /// Generated hex key length (6 random bytes -> 12 lowercase hex chars).
    pub const GENERATED_KEY_BYTES: usize = 6;

    /// Maximum number of recent WAF hit log entries retained in memory.
    pub const MAX_HIT_LOGS: usize = 1024;
    /// Maximum management API JSON request body size (4 MiB).
    pub const MAX_ADMIN_BODY_BYTES: usize = 4 * 1024 * 1024;
}

/// Top-level `waf.json` file schema.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct FileConfig {
    pub instances: Vec<Instance>,
}

/// Enforcement mode of a WAF instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    /// Block matching requests (default).
    #[default]
    Block,
    /// Detection-only: record hits and log, but allow the request through.
    Detect,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Detect => "detect",
        }
    }
}

/// Action taken when a request body exceeds `body_limit_mb`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BodyLimitAction {
    /// Reject with 413 Payload Too Large (default).
    #[default]
    Reject,
    /// Inspect only the prefix up to the limit and forward the remainder untouched.
    Partial,
}

/// Kind of rule set entry inside an [`Instance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuleSetKind {
    /// Built-in OWASP Core Rule Set v4 rule file(s).
    #[default]
    Crs,
    /// Inline custom SecLang directives.
    Custom,
}

/// One ordered rule-set entry inside an [`Instance`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct RuleSet {
    pub enable: bool,
    pub remark: String,
    pub kind: RuleSetKind,
    /// For `crs`: optional CRS filename(s) (newline/comma separated; empty or `*` loads all built-in CRS files).
    /// For `custom`: inline SecLang source text.
    pub param: String,
}

/// Optional SafeLine (Chaitin t1k) external detector configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SafeLine {
    pub enable: bool,
    /// `host:port` or `unix:/abs/path`.
    pub addr: String,
    /// Detection timeout in milliseconds (`0` -> default 1000 ms, max 30000 ms).
    pub timeout_ms: u32,
    /// Request body cap sent to SafeLine in KiB (`0` -> default 1024 KiB, max 65536 KiB).
    pub body_limit_kb: u32,
    /// When `true`, SafeLine unavailability returns 503 instead of failing open.
    pub fail_closed: bool,
}

impl SafeLine {
    /// Effective detection timeout (0 -> 1000 ms).
    pub fn effective_timeout(&self) -> Duration {
        let ms = if self.timeout_ms == 0 {
            limits::DEFAULT_SAFELINE_TIMEOUT_MS
        } else {
            self.timeout_ms
        };
        Duration::from_millis(u64::from(ms))
    }

    /// Effective body size limit in bytes sent to SafeLine (0 -> 1024 KiB).
    pub fn effective_body_limit_bytes(&self) -> usize {
        let kb = if self.body_limit_kb == 0 {
            limits::DEFAULT_SAFELINE_BODY_LIMIT_KB
        } else {
            self.body_limit_kb
        };
        (kb as usize).saturating_mul(1024)
    }
}

/// One configured WAF instance referenced by sites via `Site.waf = key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Instance {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub mode: Mode,
    /// OWASP CRS paranoia level (`1..=4`).
    pub paranoia: u8,
    /// Inbound anomaly score blocking threshold.
    pub inbound_threshold: i32,
    /// Outbound anomaly score blocking threshold.
    pub outbound_threshold: i32,
    pub rule_sets: Vec<RuleSet>,
    /// Request body inspection cap in MiB (`0` -> default 12.5 MiB, max 1024 MiB).
    pub body_limit_mb: u32,
    pub body_limit_action: BodyLimitAction,
    /// One URL path prefix per line whose request bodies skip inspection.
    pub skip_body_paths: String,
    /// WebDAV compatibility mode.
    pub webdav: bool,
    /// Literal keyword prefilter before `@rx` evaluation (`None` -> enabled).
    pub regex_prefilter: Option<bool>,
    pub safeline: SafeLine,
    pub remark: String,
}

impl Default for Instance {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            group: String::new(),
            enable: false,
            mode: Mode::Block,
            paranoia: limits::DEFAULT_PARANOIA,
            inbound_threshold: limits::DEFAULT_INBOUND_THRESHOLD,
            outbound_threshold: limits::DEFAULT_OUTBOUND_THRESHOLD,
            rule_sets: Vec::new(),
            body_limit_mb: 0,
            body_limit_action: BodyLimitAction::Reject,
            skip_body_paths: String::new(),
            webdav: false,
            regex_prefilter: None,
            safeline: SafeLine::default(),
            remark: String::new(),
        }
    }
}

impl Instance {
    /// Effective request body inspection limit in bytes (`0` -> 12.5 MiB).
    pub fn effective_body_limit_bytes(&self) -> usize {
        if self.body_limit_mb == 0 {
            limits::DEFAULT_BODY_LIMIT_BYTES
        } else {
            (self.body_limit_mb as usize).saturating_mul(1024 * 1024)
        }
    }

    /// Effective regex prefilter flag (`None` -> `true`).
    pub fn effective_regex_prefilter(&self) -> bool {
        self.regex_prefilter.unwrap_or(true)
    }

    /// Effective inbound anomaly threshold (`0` -> default 5).
    pub fn effective_inbound_threshold(&self) -> i32 {
        if self.inbound_threshold == 0 {
            limits::DEFAULT_INBOUND_THRESHOLD
        } else {
            self.inbound_threshold
        }
    }

    /// Effective outbound anomaly threshold (`0` -> default 4).
    pub fn effective_outbound_threshold(&self) -> i32 {
        if self.outbound_threshold == 0 {
            limits::DEFAULT_OUTBOUND_THRESHOLD
        } else {
            self.outbound_threshold
        }
    }

    /// Parsed non-empty path prefixes from `skip_body_paths`.
    pub fn parsed_skip_body_paths(&self) -> Vec<String> {
        self.skip_body_paths
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(ToOwned::to_owned)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_wp55_spec() {
        let inst = Instance::default();
        assert_eq!(inst.mode, Mode::Block);
        assert_eq!(inst.paranoia, 1);
        assert_eq!(inst.inbound_threshold, 5);
        assert_eq!(inst.outbound_threshold, 4);
        assert_eq!(inst.body_limit_mb, 0);
        assert_eq!(inst.effective_body_limit_bytes(), 13_107_200);
        assert_eq!(inst.body_limit_action, BodyLimitAction::Reject);
        assert!(inst.effective_regex_prefilter());
        assert_eq!(inst.safeline.effective_timeout(), Duration::from_secs(1));
        assert_eq!(inst.safeline.effective_body_limit_bytes(), 1024 * 1024);
    }

    #[test]
    fn json_round_trip_uses_camel_case_and_denies_unknown_fields() {
        let raw = r#"{
            "instances": [{
                "key": "abc123def456",
                "name": "Main",
                "enable": true,
                "mode": "detect",
                "paranoia": 2,
                "inboundThreshold": 7,
                "outboundThreshold": 6,
                "bodyLimitMb": 64,
                "bodyLimitAction": "partial",
                "skipBodyPaths": "/api/upload\n/dav/",
                "webdav": true,
                "regexPrefilter": false,
                "safeline": {
                    "enable": true,
                    "addr": "127.0.0.1:8000",
                    "timeoutMs": 2500,
                    "bodyLimitKb": 2048,
                    "failClosed": true
                }
            }]
        }"#;
        let cfg: FileConfig = serde_json::from_str(raw).expect("valid config json");
        assert_eq!(cfg.instances.len(), 1);
        let inst = &cfg.instances[0];
        assert_eq!(inst.mode, Mode::Detect);
        assert_eq!(inst.paranoia, 2);
        assert_eq!(inst.effective_body_limit_bytes(), 64 * 1024 * 1024);
        assert!(!inst.effective_regex_prefilter());
        assert!(inst.safeline.fail_closed);

        let unknown = r#"{"instances":[{"unknownField":1}]}"#;
        assert!(serde_json::from_str::<FileConfig>(unknown).is_err());
    }
}
