//! Startup snapshot for the read-only frp administration entry point.

use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{CONFIG_NAME, FileConfig, ManagedClients, Protocol, ProxyType, limits};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 500;

/// Allowlisted configuration metadata for the frp administration API.
#[derive(Clone)]
pub struct FrpInventory {
    pub clients: Vec<ClientEntry>,
    pub servers: Vec<InstanceEntry>,
    pub proxies: Vec<ProxyEntry>,
    pub settings: SettingsView,
}

/// Display identity and requested configuration state of one entry.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceEntry {
    key: String,
    name: String,
    group: String,
    enable: bool,
}

/// Client metadata with its configured transport protocol.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientEntry {
    #[serde(flatten)]
    entry: InstanceEntry,
    protocol: Protocol,
}

/// Proxy metadata with its type and owning client key.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEntry {
    #[serde(flatten)]
    entry: InstanceEntry,
    #[serde(rename = "type")]
    kind: ProxyType,
    client: String,
}

/// Presence of explicit program paths, without retaining their values.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    frpc_path_configured: bool,
    frps_path_configured: bool,
}

impl FrpInventory {
    /// Loads explicit `frp.json` with a 1 MiB parse cap and a limit of 500
    /// clients, 500 servers and 500 proxies.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        Ok(load_config(store)?.as_ref().map(Self::from_config))
    }

    /// Loads a single startup snapshot and prepares an explicitly enabled runtime.
    pub fn prepare(store: &ConfigStore) -> Result<Option<(Self, Option<ManagedClients>)>> {
        let Some(config) = load_config(store)? else {
            return Ok(None);
        };
        let inventory = Self::from_config(&config);
        let managed = if config.manage_clients || config.manage_servers {
            Some(ManagedClients::new(store, config)?)
        } else {
            None
        };
        Ok(Some((inventory, managed)))
    }

    /// Decodes saved configuration with the same limits used at startup.
    pub fn decode_config(bytes: &[u8]) -> Result<FileConfig> {
        decode_config(bytes)
    }

    fn from_config(config: &FileConfig) -> Self {
        let FileConfig {
            settings,
            clients,
            servers,
            proxies,
            ..
        } = config;
        Self {
            clients: clients
                .iter()
                .map(|client| ClientEntry {
                    entry: InstanceEntry::new(
                        &client.key,
                        &client.name,
                        &client.group,
                        client.enable,
                    ),
                    protocol: client.protocol,
                })
                .collect(),
            servers: servers
                .iter()
                .map(|server| {
                    InstanceEntry::new(&server.key, &server.name, &server.group, server.enable)
                })
                .collect(),
            proxies: proxies
                .iter()
                .map(|proxy| ProxyEntry {
                    entry: InstanceEntry::new(&proxy.key, &proxy.name, &proxy.group, proxy.enable),
                    kind: proxy.typ,
                    client: label(&proxy.client, limits::NAME_MAX_CHARS),
                })
                .collect(),
            settings: SettingsView {
                frpc_path_configured: !settings.frpc_path.trim().is_empty(),
                frps_path_configured: !settings.frps_path.trim().is_empty(),
            },
        }
    }
}

fn load_config(store: &ConfigStore) -> Result<Option<FileConfig>> {
    let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
        return Ok(None);
    };
    decode_config(&bytes).map(Some)
}

fn decode_config(bytes: &[u8]) -> Result<FileConfig> {
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "frp.json exceeds the 1 MiB inventory limit"
    );
    let config: FileConfig = serde_json::from_slice(bytes).map_err(|error| {
        anyhow!(
            "invalid frp.json at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    ensure!(
        config.clients.len() <= MAX_ENTRIES
            && config.servers.len() <= MAX_ENTRIES
            && config.proxies.len() <= MAX_ENTRIES,
        "frp.json exceeds the 500-entry per-collection inventory limit"
    );

    Ok(config)
}

impl InstanceEntry {
    fn new(key: &str, name: &str, group: &str, enable: bool) -> Self {
        Self {
            key: label(key, limits::NAME_MAX_CHARS),
            name: label(name, limits::NAME_MAX_CHARS),
            group: label(group, limits::GROUP_MAX_CHARS),
            enable,
        }
    }
}

fn label(text: &str, limit: usize) -> String {
    text.trim().chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inventory_requires_explicit_bounded_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(FrpInventory::configured(&store)?.is_none());
        store.write_raw(CONFIG_NAME, b"{")?;
        assert!(FrpInventory::configured(&store).is_err());
        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_CONFIG_BYTES + 1])?;
        assert!(FrpInventory::configured(&store).is_err());
        for collection in ["clients", "servers", "proxies"] {
            store.save(
                CONFIG_NAME,
                &json!({(collection): vec![json!({}); MAX_ENTRIES + 1]}),
            )?;
            let Err(error) = FrpInventory::configured(&store) else {
                panic!("{collection} exceeded the inventory limit");
            };
            assert!(error.to_string().contains("500-entry"), "{error}");
        }
        Ok(())
    }

    #[test]
    fn inventory_retains_only_allowlisted_metadata() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(
            CONFIG_NAME,
            &json!({
                "settings": {"frpcPath":"/fixture-secret/frpc", "frpsPath":"  "},
                "install": {"proxy":"http://fixture-secret@example.test"},
                "clients":[{
                    "key":"abcdef012345","name":"Fixture","group":"Lab","enable":true,
                    "protocol":"quic","token":"fixture-secret","user":"fixture-secret",
                    "serverAddr":"https://fixture-secret@example.test","serverPort":7000,
                    "access":{"subdomainHost":"fixture-secret.example.test"},
                    "remark":"fixture-secret"
                }],
                "servers":[{
                    "key":"012345abcdef","name":"Fixture server","token":"fixture-secret",
                    "dashboardPwd":"fixture-secret","ipList":["fixture-secret"]
                }],
                "proxies":[{
                    "name":"Fixture proxy","type":"stcp","client":"abcdef012345",
                    "secretKey":"fixture-secret","localIp":"fixture-secret",
                    "customDomains":["fixture-secret.example.test"]
                }]
            }),
        )?;
        let before = store.load_raw(CONFIG_NAME)?;
        let inventory = FrpInventory::configured(&store)?
            .ok_or_else(|| anyhow!("expected configured inventory"))?;
        assert_eq!(
            serde_json::to_value(&inventory.clients)?,
            json!([{"key":"abcdef012345","name":"Fixture","group":"Lab","enable":true,"protocol":"quic"}])
        );
        assert_eq!(
            serde_json::to_value(&inventory.proxies)?,
            json!([{"key":"","name":"Fixture proxy","group":"","enable":false,"type":"stcp","client":"abcdef012345"}])
        );
        assert_eq!(
            serde_json::to_value(&inventory.servers)?,
            json!([{"key":"012345abcdef","name":"Fixture server","group":"","enable":false}])
        );
        assert_eq!(
            serde_json::to_value(&inventory.settings)?,
            json!({"frpcPathConfigured":true, "frpsPathConfigured":false})
        );
        assert_eq!(before, store.load_raw(CONFIG_NAME)?);
        assert!(!store.data_dir(CONFIG_NAME)?.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn managed_clients_reject_untrusted_program_before_creating_data_directories() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let program = directory.path().join("frpc");
        std::fs::write(&program, b"fixture")?;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o777))?;
        store.save(
            CONFIG_NAME,
            &json!({"manageClients": true, "settings": {"frpcPath": program}}),
        )?;
        let Err(error) = FrpInventory::prepare(&store) else {
            panic!("managed frpc accepted a writable executable");
        };
        assert!(format!("{error:#}").contains("trusted execution"));
        assert!(!store.data_dir(CONFIG_NAME)?.exists());
        assert!(!store.data_dir("bin")?.exists());
        Ok(())
    }
}
