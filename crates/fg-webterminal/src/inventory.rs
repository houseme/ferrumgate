use std::net::IpAddr;

use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{
    CONFIG_NAME,
    model::{AuthKind, ConnKind, Connection, FileConfig, Preset, Settings, limits},
    validate::{is_secret_placeholder, normalize_settings, valid_fingerprint},
};

const MAX_INVENTORY_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_INVENTORY_ENTRIES: usize = 500;

/// Static Web Terminal configuration projections for the read-only API.
/// This type neither retains credentials nor prepares terminal resources.
#[derive(Clone)]
pub struct WebTerminalInventory {
    pub connections: Vec<ConnectionEntry>,
    pub credentials: Vec<CredentialEntry>,
    pub settings: Settings,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEntry {
    key: String,
    name: String,
    kind: ConnKind,
    group: String,
    enable: bool,
    host: Option<String>,
    port: Option<u16>,
    auth_kind: AuthKind,
    trusted: bool,
    ssh_prerequisites: SshPrerequisites,
}

/// The first unmet offline prerequisite for the configured SSH target.
/// Configured means only that the required settings are present.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum SshPrerequisites {
    Configured,
    Disabled,
    UnsupportedProtocol,
    InvalidTarget,
    InvalidProxy,
    MissingHostKey,
    InvalidHostKey,
    InvalidPreset,
    MissingUsername,
    IncompleteCredential,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialEntry {
    key: String,
    name: String,
    kind: AuthKind,
}

impl WebTerminalInventory {
    /// Loads an explicit startup inventory and rejects configurations larger
    /// than 1 MiB or collections above 500 entries.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        ensure!(
            bytes.len() <= MAX_INVENTORY_CONFIG_BYTES,
            "webterminal.json exceeds the 1 MiB inventory limit"
        );
        let FileConfig {
            mut settings,
            connections,
            credentials,
            ..
        } = serde_json::from_slice(&bytes).map_err(|error| {
            anyhow!(
                "invalid webterminal.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        ensure!(
            connections.len() <= MAX_INVENTORY_ENTRIES
                && credentials.len() <= MAX_INVENTORY_ENTRIES,
            "webterminal.json exceeds the 500-entry per-collection inventory limit"
        );
        normalize_settings(&mut settings);
        settings.allow_local_shell = false;
        Ok(Some(Self {
            connections: connections
                .iter()
                .map(|connection| ConnectionEntry::new(connection, &credentials))
                .collect(),
            credentials: credentials
                .iter()
                .map(|preset| CredentialEntry {
                    key: label(&preset.key, limits::NAME_MAX_CHARS),
                    name: label(&preset.name, limits::NAME_MAX_CHARS),
                    kind: preset.kind,
                })
                .collect(),
            settings,
        }))
    }
}

impl ConnectionEntry {
    fn new(connection: &Connection, presets: &[Preset]) -> Self {
        let host = connection.host.trim();
        let host_is_address = !host.is_empty()
            && host.len() <= limits::HOST_MAX_CHARS
            && (host.parse::<IpAddr>().is_ok()
                || host.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                }));
        Self {
            key: label(&connection.key, limits::NAME_MAX_CHARS),
            name: label(&connection.name, limits::NAME_MAX_CHARS),
            kind: connection.kind,
            group: label(&connection.group, limits::GROUP_MAX_CHARS),
            enable: connection.enable,
            host: (connection.uses_host() && host_is_address).then(|| host.to_owned()),
            port: connection.effective_port(),
            auth_kind: connection.auth.kind,
            trusted: connection.kind == ConnKind::Ssh
                && connection
                    .host_key
                    .as_ref()
                    .is_some_and(|key| valid_fingerprint(&key.fingerprint)),
            ssh_prerequisites: SshPrerequisites::of(connection, presets),
        }
    }
}

impl SshPrerequisites {
    fn of(connection: &Connection, presets: &[Preset]) -> Self {
        if !connection.enable {
            return Self::Disabled;
        }
        if connection.kind != ConnKind::Ssh {
            return Self::UnsupportedProtocol;
        }
        if !valid_ssh_host(&connection.host) {
            return Self::InvalidTarget;
        }
        if connection
            .proxy
            .as_ref()
            .is_some_and(|proxy| !valid_ssh_host(&proxy.host))
        {
            return Self::InvalidProxy;
        }
        let Some(key) = &connection.host_key else {
            return Self::MissingHostKey;
        };
        let mut decoded = [0; 32];
        // The SSH transport compares the canonical, unpadded fingerprint.
        if !key
            .fingerprint
            .strip_prefix("SHA256:")
            .is_some_and(|digest| {
                digest.len() == 43 && STANDARD_NO_PAD.decode_slice(digest, &mut decoded) == Ok(32)
            })
        {
            return Self::InvalidHostKey;
        }

        let auth = &connection.auth;
        let mut username = connection.username.trim();
        let credential_configured = match auth.kind {
            AuthKind::Password => !is_secret_placeholder(&auth.password),
            AuthKind::Key if auth.pasted.trim().is_empty() => {
                !is_secret_placeholder(auth.key_file.trim())
            }
            AuthKind::Key => configured_pasted_key(&auth.pasted),
            AuthKind::Preset => {
                let mut matched = presets.iter().filter(|preset| preset.key == auth.preset);
                let Some(preset) = matched.next() else {
                    return Self::InvalidPreset;
                };
                if auth.preset.is_empty() || matched.next().is_some() {
                    return Self::InvalidPreset;
                }
                if username.is_empty() {
                    username = preset.username.trim();
                }
                match preset.kind {
                    AuthKind::Password => !is_secret_placeholder(&preset.password),
                    AuthKind::Key => configured_pasted_key(&preset.pasted),
                    AuthKind::Preset => return Self::InvalidPreset,
                }
            }
        };
        if username.is_empty() {
            Self::MissingUsername
        } else if !credential_configured {
            Self::IncompleteCredential
        } else {
            Self::Configured
        }
    }
}

fn configured_pasted_key(key: &str) -> bool {
    key.len() <= limits::PASTED_KEY_MAX_BYTES && !is_secret_placeholder(key.trim())
}

fn valid_ssh_host(host: &str) -> bool {
    let host = host.trim();
    if host.len() > limits::HOST_MAX_CHARS {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.strip_suffix('.')
        .unwrap_or(host)
        .split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
}

fn label(value: &str, limit: usize) -> String {
    value.trim().chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inventory_requires_explicit_bounded_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(WebTerminalInventory::configured(&store)?.is_none());
        store.write_raw(CONFIG_NAME, b"{")?;
        assert!(WebTerminalInventory::configured(&store).is_err());
        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_INVENTORY_CONFIG_BYTES + 1])?;
        assert!(WebTerminalInventory::configured(&store).is_err());
        store.save(
            CONFIG_NAME,
            &json!({"connections": vec![json!({}); MAX_INVENTORY_ENTRIES + 1]}),
        )?;
        assert!(WebTerminalInventory::configured(&store).is_err());
        Ok(())
    }

    #[test]
    fn inventory_only_retains_allowlisted_fields() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let config = json!({
            "settings": {"allowLocalShell":true, "maxSessions":0},
            "connections": [{
                "key":"lab",
                "name":"Example",
                "kind":"ssh",
                "host":"example.test",
                "auth":{"password":"fixture-secret"},
                "env":[["TOKEN","fixture-secret"]],
                "shortcuts":[{"name":"fixture","command":"fixture-secret"}],
                "hostKey":{"fingerprint":"fixture-secret"}
            }, {"host":"user:fixture-secret@example.test"}],
            "credentials":[{"key":"a", "name":"Fixture", "password":"fixture-secret"}],
            "security":{"twoFaSecret":"fixture-secret"}
        });
        store.save(CONFIG_NAME, &config)?;
        let inventory = WebTerminalInventory::configured(&store)?
            .ok_or_else(|| anyhow!("inventory should be configured"))?;
        let connections = serde_json::to_value(&inventory.connections)?;
        assert_eq!(connections[0]["name"], "Example");
        assert_eq!(connections[0]["host"], "example.test");
        assert_eq!(connections[0]["port"], 22);
        assert_eq!(connections[0]["trusted"], false);
        assert_eq!(connections[0]["sshPrerequisites"], "invalidHostKey");
        assert!(connections[1]["host"].is_null());
        assert_eq!(connections[1]["sshPrerequisites"], "invalidTarget");
        assert!(!connections.to_string().contains("fixture-secret"));
        assert!(!serde_json::to_string(&inventory.credentials)?.contains("fixture-secret"));
        assert!(!inventory.settings.allow_local_shell);
        assert_eq!(
            inventory.settings.max_sessions,
            limits::MAX_SESSIONS_DEFAULT
        );
        assert_eq!(
            store.load_raw(CONFIG_NAME)?.as_deref(),
            Some(format!("{}\n", serde_json::to_string_pretty(&config)?).as_bytes())
        );
        Ok(())
    }

    #[test]
    fn ssh_prerequisites_require_a_proxy_address_and_usable_credentials() {
        let mut connection = Connection {
            host: "fe80::1".into(),
            host_key: Some(crate::model::HostKey {
                fingerprint: format!("SHA256:{}", "A".repeat(43)),
                ..Default::default()
            }),
            proxy: Some(crate::model::Proxy::default()),
            ..Connection::default()
        };
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::InvalidProxy
        );
        connection.proxy = None;
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::MissingUsername
        );
        connection.username = "fixture-user".into();
        connection.auth.password = limits::SECRET_MASK.into();
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::IncompleteCredential
        );
        connection.auth.password = "fixture-password".into();
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::Configured
        );
    }
}
