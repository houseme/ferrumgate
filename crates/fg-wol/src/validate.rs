//! Pure normalization and validation functions for Wake-on-LAN configuration.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::magic::parse_mac;
use crate::model::{BemfaSettings, Device, FileConfig, HttpAction, Settings, ShutdownMode, limits};

/// Structured validation error identifying the offending field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub field: String,
    pub message: String,
}

impl ValidationError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ValidationError {}

/// Normalize a single device in-place, filling missing defaults and trimming whitespace.
pub fn normalize_device(device: &mut Device) {
    device.key = device.key.trim().to_string();
    device.name = device.name.trim().to_string();
    device.group = device.group.trim().to_string();
    // Per WP-72 §4, WoL devices remain enabled on save.
    device.enable = true;

    device.macs = device
        .macs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| match parse_mac(s) {
            Ok(mac) => mac.to_string(),
            Err(_) => s.to_string(),
        })
        .collect();

    device.broadcast_ips = device
        .broadcast_ips
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    if device.port == 0 {
        device.port = limits::DEFAULT_PORT;
    }
    if device.repeat == 0 {
        device.repeat = limits::DEFAULT_REPEAT;
    }

    device.check_addr = device.check_addr.trim().to_string();
    device.shutdown_conn = device.shutdown_conn.trim().to_string();
    device.shutdown_command = device.shutdown_command.trim().to_string();
    device.agent_token = device.agent_token.trim().to_string();
    device.bemfa_topic = device.bemfa_topic.trim().to_string();
    device.remark = device.remark.trim().to_string();

    if let Some(http) = device.shutdown_http.as_mut() {
        normalize_http_action(http);
    }
}

/// Normalize an `HttpAction`.
pub fn normalize_http_action(action: &mut HttpAction) {
    let m = action.method.trim().to_ascii_uppercase();
    action.method = if m == "AUTO" { String::new() } else { m };
    action.url = action.url.trim().to_string();
    action.headers = action
        .headers
        .iter()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .map(ToString::to_string)
        .collect();
}

/// Normalize `Settings`.
pub fn normalize_settings(settings: &mut Settings) {
    normalize_bemfa(&mut settings.bemfa);
}

/// Normalize `BemfaSettings`.
pub fn normalize_bemfa(bemfa: &mut BemfaSettings) {
    bemfa.uid = bemfa.uid.trim().to_string();
}

/// Normalize a full `FileConfig`.
pub fn normalize_file_config(cfg: &mut FileConfig) {
    normalize_settings(&mut cfg.settings);
    for dev in &mut cfg.devices {
        normalize_device(dev);
    }
}

/// Validate a single device (excluding cross-device uniqueness checks).
pub fn validate_device(device: &Device) -> Result<(), ValidationError> {
    if device.name.trim().is_empty() {
        return Err(ValidationError::new("name", "device name is required"));
    }

    if device.macs.is_empty() {
        return Err(ValidationError::new(
            "macs",
            "at least one MAC address is required",
        ));
    }
    for (idx, raw) in device.macs.iter().enumerate() {
        parse_mac(raw).map_err(|_| {
            ValidationError::new(
                format!("macs[{idx}]"),
                format!("invalid MAC address: {raw}"),
            )
        })?;
    }

    for (idx, raw) in device.broadcast_ips.iter().enumerate() {
        let trimmed = raw.trim();
        let valid = trimmed.parse::<IpAddr>().is_ok() || trimmed.parse::<SocketAddr>().is_ok();
        if !valid {
            return Err(ValidationError::new(
                format!("broadcastIps[{idx}]"),
                format!("invalid IP or socket address: {trimmed}"),
            ));
        }
    }

    if device.port == 0 {
        return Err(ValidationError::new(
            "port",
            "port must be between 1 and 65535",
        ));
    }

    if device.repeat == 0 || device.repeat > limits::MAX_REPEAT {
        return Err(ValidationError::new(
            "repeat",
            format!("repeat must be between 1 and {}", limits::MAX_REPEAT),
        ));
    }

    if !device.check_addr.is_empty() {
        validate_host_port(&device.check_addr)
            .map_err(|msg| ValidationError::new("checkAddr", msg))?;
    }

    match device.shutdown_mode {
        ShutdownMode::None => {}
        ShutdownMode::Agent => {
            // Agent mode only relies on its auto-generated token; no extra fields required.
        }
        ShutdownMode::Ssh => {
            if device.shutdown_conn.trim().is_empty() {
                return Err(ValidationError::new(
                    "shutdownConn",
                    "SSH connection key is required for ssh shutdown mode",
                ));
            }
            if device.shutdown_command.trim().is_empty() {
                return Err(ValidationError::new(
                    "shutdownCommand",
                    "shutdown command is required for ssh shutdown mode",
                ));
            }
            if device.shutdown_command.contains('\n') || device.shutdown_command.contains('\r') {
                return Err(ValidationError::new(
                    "shutdownCommand",
                    "shutdown command must be a single line",
                ));
            }
        }
        ShutdownMode::Http => {
            let http = device.shutdown_http.as_ref().ok_or_else(|| {
                ValidationError::new(
                    "shutdownHttp",
                    "HTTP action configuration is required for http shutdown mode",
                )
            })?;
            validate_http_action(http)?;
        }
    }

    if !device.bemfa_topic.is_empty() {
        validate_bemfa_topic(&device.bemfa_topic)?;
    }

    Ok(())
}

/// Validate an HTTP shutdown action.
pub fn validate_http_action(action: &HttpAction) -> Result<(), ValidationError> {
    let url = action.url.trim();
    if url.is_empty() {
        return Err(ValidationError::new("shutdownHttp.url", "URL is required"));
    }
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| ValidationError::new("shutdownHttp.url", format!("invalid URL: {e}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(ValidationError::new(
                "shutdownHttp.url",
                format!("URL scheme must be http or https, got {other}"),
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err(ValidationError::new(
            "shutdownHttp.url",
            "URL must include a host",
        ));
    }

    let method = action.method.trim().to_ascii_uppercase();
    if !method.is_empty()
        && !matches!(
            method.as_str(),
            "AUTO" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
        )
    {
        return Err(ValidationError::new(
            "shutdownHttp.method",
            format!("unsupported HTTP method: {method}"),
        ));
    }

    if action.body.len() > limits::HTTP_BODY_LIMIT {
        return Err(ValidationError::new(
            "shutdownHttp.body",
            format!(
                "request body exceeds limit of {} bytes",
                limits::HTTP_BODY_LIMIT
            ),
        ));
    }

    for (idx, line) in action.headers.iter().enumerate() {
        if line.contains('\r') || line.contains('\n') {
            return Err(ValidationError::new(
                format!("shutdownHttp.headers[{idx}]"),
                "header must not contain CR/LF",
            ));
        }
        let Some((name, _val)) = line.split_once(':') else {
            return Err(ValidationError::new(
                format!("shutdownHttp.headers[{idx}]"),
                "header must be in 'Name: Value' format",
            ));
        };
        let name = name.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ValidationError::new(
                format!("shutdownHttp.headers[{idx}]"),
                format!("invalid header name: {name}"),
            ));
        }
    }

    Ok(())
}

/// Validate a Bemfa topic name (alphanumeric/underscore/hyphen, no MQTT wildcards or spaces).
pub fn validate_bemfa_topic(topic: &str) -> Result<(), ValidationError> {
    let trimmed = topic.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 128 {
        return Err(ValidationError::new(
            "bemfaTopic",
            "Bemfa topic must be at most 128 characters",
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ValidationError::new(
            "bemfaTopic",
            "Bemfa topic must contain only ASCII letters, digits, '_' or '-'",
        ));
    }
    Ok(())
}

/// Validate `Settings`.
pub fn validate_settings(settings: &Settings) -> Result<(), ValidationError> {
    validate_bemfa_settings(&settings.bemfa)
}

/// Validate `BemfaSettings`.
pub fn validate_bemfa_settings(bemfa: &BemfaSettings) -> Result<(), ValidationError> {
    if bemfa.enable && bemfa.uid.trim().is_empty() {
        return Err(ValidationError::new(
            "bemfa.uid",
            "Bemfa private key (uid) is required when Bemfa is enabled",
        ));
    }
    if !bemfa.uid.is_empty() && (bemfa.uid.contains(char::is_whitespace) || bemfa.uid.len() > 128) {
        return Err(ValidationError::new(
            "bemfa.uid",
            "Bemfa private key (uid) must not contain whitespace or exceed 128 characters",
        ));
    }
    Ok(())
}

/// Validate a full `FileConfig`, including unique device keys and unique `bemfaTopic`.
pub fn validate_file_config(cfg: &FileConfig) -> Result<(), ValidationError> {
    validate_settings(&cfg.settings)?;
    let mut keys = HashSet::new();
    let mut topics: HashMap<&str, &str> = HashMap::new();

    for (idx, device) in cfg.devices.iter().enumerate() {
        validate_device(device)
            .map_err(|e| ValidationError::new(format!("devices[{idx}].{}", e.field), e.message))?;
        if !device.key.is_empty() && !keys.insert(device.key.as_str()) {
            return Err(ValidationError::new(
                format!("devices[{idx}].key"),
                format!("duplicate device key: {}", device.key),
            ));
        }
        if !device.bemfa_topic.is_empty() {
            if let Some(prev_name) =
                topics.insert(device.bemfa_topic.as_str(), device.name.as_str())
            {
                return Err(ValidationError::new(
                    format!("devices[{idx}].bemfaTopic"),
                    format!(
                        "bemfaTopic '{}' is already used by device '{}'",
                        device.bemfa_topic, prev_name
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Validate that a candidate `bemfa_topic` does not collide with any other device.
pub fn validate_unique_bemfa_topic(
    devices: &[Device],
    exclude_key: Option<&str>,
    topic: &str,
) -> Result<(), ValidationError> {
    let trimmed = topic.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    for dev in devices {
        if exclude_key.is_some_and(|k| k == dev.key) {
            continue;
        }
        if dev.bemfa_topic.eq_ignore_ascii_case(trimmed) {
            return Err(ValidationError::new(
                "bemfaTopic",
                format!(
                    "bemfaTopic '{}' is already used by device '{}'",
                    trimmed, dev.name
                ),
            ));
        }
    }
    Ok(())
}

/// Validate a `host:port` string (supporting IPv4, `[IPv6]:port`, and DNS hostnames).
pub fn validate_host_port(addr: &str) -> Result<(String, u16), String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err("address must not be empty".into());
    }
    if trimmed.contains(char::is_whitespace) {
        return Err("address must not contain whitespace".into());
    }

    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| "IPv6 address must be in [host]:port format".to_string())?;
        (h, p)
    } else {
        let (h, p) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| "address must be in host:port format".to_string())?;
        if h.contains(':') {
            return Err("IPv6 address must be enclosed in brackets: [addr]:port".into());
        }
        (h, p)
    };

    if host.is_empty() {
        return Err("host must not be empty".into());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port: {port_str}"))?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_device(name: &str) -> Device {
        Device {
            key: "aabbccddeeff".into(),
            name: name.into(),
            macs: vec!["aa-bb-cc-dd-ee-ff".into()],
            ..Default::default()
        }
    }

    #[test]
    fn validate_mac_and_ports() {
        let mut dev = sample_device("nas");
        normalize_device(&mut dev);
        assert_eq!(dev.macs, vec!["AA:BB:CC:DD:EE:FF"]);
        assert_eq!(dev.port, 9);
        assert_eq!(dev.repeat, 3);
        assert!(validate_device(&dev).is_ok());

        let mut bad_mac = dev.clone();
        bad_mac.macs = vec!["not-a-mac".into()];
        assert!(validate_device(&bad_mac).is_err());

        let mut bad_port = dev.clone();
        bad_port.port = 0;
        assert!(validate_device(&bad_port).is_err());

        let mut bad_repeat = dev.clone();
        bad_repeat.repeat = 21;
        assert!(validate_device(&bad_repeat).is_err());

        let mut bad_check = dev.clone();
        bad_check.check_addr = "192.168.1.10".into();
        assert!(validate_device(&bad_check).is_err());

        let mut good_v6_check = dev.clone();
        good_v6_check.check_addr = "[::1]:22".into();
        assert!(validate_device(&good_v6_check).is_ok());
    }

    #[test]
    fn validate_shutdown_mode_fields() {
        // Agent mode requires no extra fields.
        let mut agent_dev = sample_device("pc-agent");
        agent_dev.shutdown_mode = ShutdownMode::Agent;
        assert!(validate_device(&agent_dev).is_ok());

        // SSH mode requires conn + single-line command.
        let mut ssh_dev = sample_device("pc-ssh");
        ssh_dev.shutdown_mode = ShutdownMode::Ssh;
        assert!(validate_device(&ssh_dev).is_err());

        ssh_dev.shutdown_conn = "ssh-conn-1".into();
        assert!(validate_device(&ssh_dev).is_err());

        ssh_dev.shutdown_command = "sudo poweroff\nrm -rf /".into();
        assert!(validate_device(&ssh_dev).is_err());

        ssh_dev.shutdown_command = "sudo poweroff".into();
        assert!(validate_device(&ssh_dev).is_ok());

        // HTTP mode requires valid URL and body <= 16 KiB.
        let mut http_dev = sample_device("pc-http");
        http_dev.shutdown_mode = ShutdownMode::Http;
        assert!(validate_device(&http_dev).is_err());

        http_dev.shutdown_http = Some(HttpAction {
            url: "ftp://example.com/off".into(),
            ..Default::default()
        });
        assert!(validate_device(&http_dev).is_err());

        http_dev.shutdown_http = Some(HttpAction {
            method: "".into(),
            url: "https://example.com/off".into(),
            headers: vec!["X-Token: abc".into()],
            body: r#"{"action":"shutdown"}"#.into(),
            insecure_skip_verify: false,
        });
        assert!(validate_device(&http_dev).is_ok());

        http_dev.shutdown_http.as_mut().unwrap().body = "x".repeat(limits::HTTP_BODY_LIMIT + 1);
        assert!(validate_device(&http_dev).is_err());
    }

    #[test]
    fn validate_bemfa_topic_unique() {
        let mut d1 = sample_device("pc1");
        d1.key = "111111111111".into();
        d1.bemfa_topic = "pc001".into();

        let mut d2 = sample_device("pc2");
        d2.key = "222222222222".into();
        d2.bemfa_topic = "pc001".into();

        let cfg = FileConfig {
            settings: Settings::default(),
            devices: vec![d1.clone(), d2.clone()],
        };
        let err = validate_file_config(&cfg).unwrap_err();
        assert!(err.field.contains("bemfaTopic"));

        d2.bemfa_topic = "pc002".into();
        let cfg_ok = FileConfig {
            settings: Settings::default(),
            devices: vec![d1, d2],
        };
        assert!(validate_file_config(&cfg_ok).is_ok());
    }

    #[test]
    fn validate_bemfa_settings_requires_uid_when_enabled() {
        let bad = BemfaSettings {
            enable: true,
            uid: String::new(),
        };
        assert!(validate_bemfa_settings(&bad).is_err());

        let good = BemfaSettings {
            enable: true,
            uid: "abcdef123456".into(),
        };
        assert!(validate_bemfa_settings(&good).is_ok());
    }
}
