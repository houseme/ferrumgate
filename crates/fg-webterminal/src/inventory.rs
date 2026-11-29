use std::net::IpAddr;

use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{
    CONFIG_NAME,
    model::{AuthKind, ConnKind, Connection, FileConfig, Settings, limits},
    validate::{normalize_settings, valid_fingerprint},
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
            connections: connections.iter().map(ConnectionEntry::from).collect(),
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

impl From<&Connection> for ConnectionEntry {
    fn from(connection: &Connection) -> Self {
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
        }
    }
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
        assert!(connections[1]["host"].is_null());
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
}
