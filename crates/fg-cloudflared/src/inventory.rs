use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{CONFIG_NAME, FileConfig, ManagedConnector, TunnelKind, model::limits};

const MAX_INVENTORY_CONFIG_BYTES: usize = 1024 * 1024;

/// Read-only metadata from an explicit Cloudflare Tunnel configuration.
#[derive(Clone)]
pub struct CloudflaredInventory {
    pub tunnels: Vec<TunnelEntry>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelEntry {
    key: String,
    name: String,
    group: String,
    enable: bool,
    mode: TunnelKind,
}

impl CloudflaredInventory {
    /// Loads the inventory without preparing any processes or external clients.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        Ok(load_config(store)?.as_ref().map(Self::from_config))
    }

    /// Prepares an explicitly requested connector from the same snapshot as its inventory.
    pub fn prepare(store: &ConfigStore) -> Result<Option<(Self, Option<ManagedConnector>)>> {
        let Some(config) = load_config(store)? else {
            return Ok(None);
        };
        let inventory = Self::from_config(&config);
        let managed = if config.manage_tunnel {
            Some(ManagedConnector::new(store, config)?)
        } else {
            None
        };
        Ok(Some((inventory, managed)))
    }

    /// Decodes one explicit configuration using the same limits as startup.
    pub fn decode_config(bytes: &[u8]) -> Result<FileConfig> {
        ensure!(
            bytes.len() <= MAX_INVENTORY_CONFIG_BYTES,
            "cloudflared.json exceeds the 1 MiB inventory limit"
        );
        let config: FileConfig = serde_json::from_slice(bytes).map_err(|error| {
            anyhow!(
                "invalid cloudflared.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        ensure!(
            config.tunnels.len() <= limits::TUNNELS_MAX,
            "cloudflared.json exceeds the {}-tunnel inventory limit",
            limits::TUNNELS_MAX
        );
        Ok(config)
    }

    fn from_config(config: &FileConfig) -> Self {
        Self {
            tunnels: config
                .tunnels
                .iter()
                .map(|tunnel| TunnelEntry {
                    key: label(&tunnel.key, limits::NAME_MAX_CHARS),
                    name: label(&tunnel.name, limits::NAME_MAX_CHARS),
                    group: label(&tunnel.group, limits::GROUP_MAX_CHARS),
                    enable: tunnel.enable,
                    mode: tunnel.kind,
                })
                .collect(),
        }
    }
}

fn load_config(store: &ConfigStore) -> Result<Option<FileConfig>> {
    let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
        return Ok(None);
    };
    CloudflaredInventory::decode_config(&bytes).map(Some)
}

fn label(value: &str, limit: usize) -> String {
    value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inventory_requires_explicit_bounded_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(CloudflaredInventory::configured(&store)?.is_none());

        store.save(CONFIG_NAME, &json!({}))?;
        let inventory = CloudflaredInventory::configured(&store)?.expect("explicit configuration");
        assert!(inventory.tunnels.is_empty());

        store.save(
            CONFIG_NAME,
            &json!({"tunnels": vec![json!({}); limits::TUNNELS_MAX + 1]}),
        )?;
        assert!(CloudflaredInventory::configured(&store).is_err());

        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_INVENTORY_CONFIG_BYTES + 1])?;
        assert!(CloudflaredInventory::configured(&store).is_err());
        Ok(())
    }
}
