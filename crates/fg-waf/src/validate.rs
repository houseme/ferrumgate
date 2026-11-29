//! Pure normalization and validation for `waf.json` (WP-55 §3.4 & §6).

use std::{collections::HashSet, path::PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::{FileConfig, Instance, RuleSetKind, SafeLine, limits};

/// One validation error tied to a JSON field path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub field: String,
    pub reason: String,
}

impl Problem {
    pub fn new(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
        }
    }
}

/// Parsed SafeLine detector address (`host:port` or `unix:/abs/path`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafeLineAddr {
    Tcp { host: String, port: u16 },
    Unix(PathBuf),
}

impl SafeLineAddr {
    /// Parses and validates a SafeLine address string.
    ///
    /// Accepted forms:
    /// - `host:port` (IPv4, hostname, or bracketed IPv6 `[::1]:8000`) with port `1..=65535`
    /// - `unix:/abs/path` (absolute Unix domain socket path, not bare `/`)
    pub fn parse(raw: &str) -> Result<Self, String> {
        let addr = raw.trim();
        if addr.is_empty() {
            return Err("safeline address must not be empty".to_owned());
        }
        if addr.bytes().any(|b| b.is_ascii_control() || b == b'\0') {
            return Err("safeline address contains control characters".to_owned());
        }
        if let Some(rest) = addr.strip_prefix("unix:") {
            if !rest.starts_with('/') {
                return Err("unix socket address must use an absolute path (unix:/...)".to_owned());
            }
            if rest == "/" || rest.contains(char::is_whitespace) {
                return Err("invalid unix socket path".to_owned());
            }
            return Ok(Self::Unix(PathBuf::from(rest)));
        }

        if addr.contains("://") || addr.contains('/') || addr.contains(char::is_whitespace) {
            return Err("safeline address must be host:port or unix:/abs/path".to_owned());
        }

        let (host, port_str) = if let Some(rest) = addr.strip_prefix('[') {
            let Some((h, after)) = rest.split_once("]:") else {
                return Err("IPv6 safeline address must be in [host]:port format".to_owned());
            };
            (h, after)
        } else {
            // Reject unbracketed IPv6 (more than one colon).
            let mut parts = addr.rsplitn(2, ':');
            let Some(p) = parts.next() else {
                return Err("safeline address must be host:port or unix:/abs/path".to_owned());
            };
            let Some(h) = parts.next() else {
                return Err("safeline address must include :port".to_owned());
            };
            if h.contains(':') {
                return Err("IPv6 safeline address must be bracketed as [host]:port".to_owned());
            }
            (h, p)
        };

        if host.is_empty() {
            return Err("safeline host must not be empty".to_owned());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid safeline port {port_str:?}"))?;
        if port == 0 {
            return Err("safeline port must be between 1 and 65535".to_owned());
        }

        Ok(Self::Tcp {
            host: host.to_owned(),
            port,
        })
    }
}

/// Validates an instance key against the collection key contract.
pub fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= limits::MAX_KEY_LEN
        && key != "batch-delete"
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Generates a fresh 12-character lowercase hexadecimal key using OS randomness.
pub fn generate_key() -> String {
    let mut buf = [0u8; limits::GENERATED_KEY_BYTES];
    getrandom::fill(&mut buf).expect("OS RNG unavailable");
    let mut out = String::with_capacity(limits::GENERATED_KEY_BYTES * 2);
    for byte in buf {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Normalizes a whole [`FileConfig`] without clamping out-of-range numeric
/// fields so subsequent [`validate`] calls still catch invalid bounds.
pub fn normalize(mut config: FileConfig) -> FileConfig {
    for inst in &mut config.instances {
        *inst = normalize_instance(std::mem::take(inst));
    }
    config
}

/// Normalizes one [`Instance`].
pub fn normalize_instance(mut inst: Instance) -> Instance {
    inst.key = inst.key.trim().to_owned();
    inst.name = inst.name.trim().to_owned();
    inst.group = inst.group.trim().to_owned();
    inst.remark = inst.remark.trim().to_owned();
    inst.safeline.addr = inst.safeline.addr.trim().to_owned();

    let paths: Vec<&str> = inst
        .skip_body_paths
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    inst.skip_body_paths = paths.join("\n");

    for rs in &mut inst.rule_sets {
        rs.remark = rs.remark.trim().to_owned();
        if rs.kind == RuleSetKind::Crs {
            rs.param = rs.param.trim().to_owned();
        }
    }

    inst
}

/// Validates a [`SafeLine`] configuration block and appends problems under `prefix`.
pub fn validate_safeline(safeline: &SafeLine, prefix: &str, problems: &mut Vec<Problem>) {
    if safeline.timeout_ms > limits::MAX_SAFELINE_TIMEOUT_MS {
        problems.push(Problem::new(
            format!("{prefix}.timeoutMs"),
            format!(
                "timeoutMs must be 0 (default {}) or at most {} ms",
                limits::DEFAULT_SAFELINE_TIMEOUT_MS,
                limits::MAX_SAFELINE_TIMEOUT_MS
            ),
        ));
    }

    if safeline.body_limit_kb > limits::MAX_SAFELINE_BODY_LIMIT_KB {
        problems.push(Problem::new(
            format!("{prefix}.bodyLimitKb"),
            format!(
                "bodyLimitKb must be 0 (default {}) or at most {} KiB",
                limits::DEFAULT_SAFELINE_BODY_LIMIT_KB,
                limits::MAX_SAFELINE_BODY_LIMIT_KB
            ),
        ));
    }

    let addr = safeline.addr.trim();
    if safeline.enable {
        if let Err(reason) = SafeLineAddr::parse(addr) {
            problems.push(Problem::new(format!("{prefix}.addr"), reason));
        }
    } else if !addr.is_empty()
        && let Err(reason) = SafeLineAddr::parse(addr)
    {
        problems.push(Problem::new(format!("{prefix}.addr"), reason));
    }
}

/// Validates one [`Instance`] and appends problems under `prefix`.
pub fn validate_instance(inst: &Instance, prefix: &str, problems: &mut Vec<Problem>) {
    if !is_valid_key(&inst.key) {
        problems.push(Problem::new(
            format!("{prefix}.key"),
            "key must be 1..=64 ASCII alphanumeric, '-', or '_' characters",
        ));
    }

    if !(limits::MIN_PARANOIA..=limits::MAX_PARANOIA).contains(&inst.paranoia) {
        problems.push(Problem::new(
            format!("{prefix}.paranoia"),
            format!(
                "paranoia must be between {} and {}",
                limits::MIN_PARANOIA,
                limits::MAX_PARANOIA
            ),
        ));
    }

    if inst.inbound_threshold < 0 {
        problems.push(Problem::new(
            format!("{prefix}.inboundThreshold"),
            "inboundThreshold must not be negative",
        ));
    }

    if inst.outbound_threshold < 0 {
        problems.push(Problem::new(
            format!("{prefix}.outboundThreshold"),
            "outboundThreshold must not be negative",
        ));
    }

    if inst.body_limit_mb > limits::MAX_BODY_LIMIT_MB {
        problems.push(Problem::new(
            format!("{prefix}.bodyLimitMb"),
            format!(
                "bodyLimitMb must be 0 (default 12.5 MiB) or at most {} MiB",
                limits::MAX_BODY_LIMIT_MB
            ),
        ));
    }

    for (line_idx, raw_line) in inst.skip_body_paths.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with('/') {
            problems.push(Problem::new(
                format!("{prefix}.skipBodyPaths"),
                format!(
                    "line {}: path prefix {line:?} must start with '/'",
                    line_idx + 1
                ),
            ));
        } else if line.bytes().any(|b| b.is_ascii_control()) {
            problems.push(Problem::new(
                format!("{prefix}.skipBodyPaths"),
                format!(
                    "line {}: path prefix contains control characters",
                    line_idx + 1
                ),
            ));
        }
    }

    validate_safeline(&inst.safeline, &format!("{prefix}.safeline"), problems);
}

/// Validates an entire [`FileConfig`], checking per-instance rules and duplicate keys.
pub fn validate(config: &FileConfig) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut seen_keys = HashSet::new();

    for (idx, inst) in config.instances.iter().enumerate() {
        let prefix = format!("instances[{idx}]");
        validate_instance(inst, &prefix, &mut problems);
        if !inst.key.is_empty() && !seen_keys.insert(inst.key.as_str()) {
            problems.push(Problem::new(
                format!("{prefix}.key"),
                format!("duplicate instance key {:?}", inst.key),
            ));
        }
    }

    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_instance(key: &str) -> Instance {
        Instance {
            key: key.to_owned(),
            name: "Default".to_owned(),
            enable: true,
            ..Instance::default()
        }
    }

    #[test]
    fn instance_validation() {
        // Valid default instance passes.
        let cfg = FileConfig {
            instances: vec![valid_instance("inst-1")],
        };
        assert!(validate(&cfg).is_empty());

        // Paranoia bounds: 0 and 5 rejected; 1..=4 accepted.
        for pl in 1..=4 {
            let mut inst = valid_instance("ok");
            inst.paranoia = pl;
            assert!(
                validate(&FileConfig {
                    instances: vec![inst]
                })
                .is_empty()
            );
        }
        for bad_pl in [0u8, 5, 255] {
            let mut inst = valid_instance("bad");
            inst.paranoia = bad_pl;
            let probs = validate(&FileConfig {
                instances: vec![inst],
            });
            assert!(
                probs.iter().any(|p| p.field.ends_with(".paranoia")),
                "paranoia={bad_pl} should fail: {probs:?}"
            );
        }

        // Body limit bounds: 0 and 1024 accepted; 1025 rejected.
        let mut ok_max = valid_instance("max-body");
        ok_max.body_limit_mb = 1024;
        assert!(
            validate(&FileConfig {
                instances: vec![ok_max]
            })
            .is_empty()
        );

        let mut bad_body = valid_instance("bad-body");
        bad_body.body_limit_mb = 1025;
        let probs = validate(&FileConfig {
            instances: vec![bad_body],
        });
        assert!(probs.iter().any(|p| p.field.ends_with(".bodyLimitMb")));

        // SafeLine timeout and body_limit_kb bounds.
        let mut bad_sl = valid_instance("bad-sl");
        bad_sl.safeline = SafeLine {
            enable: true,
            addr: "127.0.0.1:8000".to_owned(),
            timeout_ms: 30_001,
            body_limit_kb: 65_537,
            fail_closed: false,
        };
        let probs = validate(&FileConfig {
            instances: vec![bad_sl],
        });
        assert!(
            probs
                .iter()
                .any(|p| p.field.ends_with(".safeline.timeoutMs"))
        );
        assert!(
            probs
                .iter()
                .any(|p| p.field.ends_with(".safeline.bodyLimitKb"))
        );

        // Duplicate keys rejected.
        let dup = FileConfig {
            instances: vec![valid_instance("same"), valid_instance("same")],
        };
        let probs = validate(&dup);
        assert!(
            probs
                .iter()
                .any(|p| p.field == "instances[1].key" && p.reason.contains("duplicate"))
        );

        // Negative thresholds rejected.
        let mut neg = valid_instance("neg");
        neg.inbound_threshold = -1;
        neg.outbound_threshold = -2;
        let probs = validate(&FileConfig {
            instances: vec![neg],
        });
        assert!(probs.iter().any(|p| p.field.ends_with(".inboundThreshold")));
        assert!(
            probs
                .iter()
                .any(|p| p.field.ends_with(".outboundThreshold"))
        );
    }

    #[test]
    fn safeline_addr_unix_or_tcp() {
        assert_eq!(
            SafeLineAddr::parse("127.0.0.1:8000"),
            Ok(SafeLineAddr::Tcp {
                host: "127.0.0.1".to_owned(),
                port: 8000,
            })
        );
        assert_eq!(
            SafeLineAddr::parse("[::1]:8000"),
            Ok(SafeLineAddr::Tcp {
                host: "::1".to_owned(),
                port: 8000,
            })
        );
        assert_eq!(
            SafeLineAddr::parse("detector.internal:9001"),
            Ok(SafeLineAddr::Tcp {
                host: "detector.internal".to_owned(),
                port: 9001,
            })
        );
        assert_eq!(
            SafeLineAddr::parse("unix:/var/run/safeline/snserver.sock"),
            Ok(SafeLineAddr::Unix(PathBuf::from(
                "/var/run/safeline/snserver.sock"
            )))
        );

        for invalid in [
            "",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            ":8000",
            "::1:8000",
            "http://127.0.0.1:8000",
            "unix:",
            "unix:relative/path.sock",
            "unix:/",
            "unix:/tmp/with space.sock",
            "127.0.0.1:8000/extra",
        ] {
            assert!(
                SafeLineAddr::parse(invalid).is_err(),
                "expected {invalid:?} to fail address parsing"
            );
        }
    }

    #[test]
    fn safeline_body_limit() {
        let default_sl = SafeLine::default();
        assert_eq!(default_sl.effective_body_limit_bytes(), 1024 * 1024);

        let custom_sl = SafeLine {
            body_limit_kb: 2048,
            ..SafeLine::default()
        };
        assert_eq!(custom_sl.effective_body_limit_bytes(), 2 * 1024 * 1024);

        let max_sl = SafeLine {
            body_limit_kb: 65_536,
            ..SafeLine::default()
        };
        assert_eq!(max_sl.effective_body_limit_bytes(), 64 * 1024 * 1024);
    }
}
