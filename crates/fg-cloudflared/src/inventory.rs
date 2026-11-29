use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{CONFIG_NAME, FileConfig, TunnelKind, model::limits};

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
        let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        ensure!(
            bytes.len() <= MAX_INVENTORY_CONFIG_BYTES,
            "cloudflared.json exceeds the 1 MiB inventory limit"
        );
        let FileConfig { tunnels, .. } = serde_json::from_slice(&bytes).map_err(|error| {
            anyhow!(
                "invalid cloudflared.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        ensure!(
            tunnels.len() <= limits::TUNNELS_MAX,
            "cloudflared.json exceeds the {}-tunnel inventory limit",
            limits::TUNNELS_MAX
        );
        Ok(Some(Self {
            tunnels: tunnels
                .into_iter()
                .map(|tunnel| TunnelEntry {
                    key: label(&tunnel.key, limits::NAME_MAX_CHARS),
                    name: label(&tunnel.name, limits::NAME_MAX_CHARS),
                    group: label(&tunnel.group, limits::GROUP_MAX_CHARS),
                    enable: tunnel.enable,
                    mode: tunnel.kind,
                })
                .collect(),
        }))
    }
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
