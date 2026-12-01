use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{
    CONFIG_NAME, ManagedInstance,
    model::{FileConfig, Instance, limits},
};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Startup inventory containing only metadata safe for the management API.
#[derive(Clone)]
pub struct TailscaleInventory {
    instances: Vec<InstanceEntry>,
    enabled_count: usize,
}

/// Metadata from configured instances. `enable` describes desired state.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceEntry {
    key: String,
    name: String,
    group: String,
    enable: bool,
    managed: bool,
    userspace: bool,
    exit_node: crate::ExitNodeRole,
}

impl TailscaleInventory {
    /// Loads an explicit inventory, bounded to a 1 MiB document and 64 instances.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        Ok(load_config(store)?.as_ref().map(Self::from_config))
    }

    /// Prepares an explicitly requested daemon from the inventory snapshot.
    pub fn prepare(store: &ConfigStore) -> Result<Option<(Self, Option<ManagedInstance>)>> {
        let Some(config) = load_config(store)? else {
            return Ok(None);
        };
        let inventory = Self::from_config(&config);
        let managed = if config.manage_instance {
            Some(ManagedInstance::prepare(store, config)?)
        } else {
            None
        };
        Ok(Some((inventory, managed)))
    }

    fn from_config(config: &FileConfig) -> Self {
        let enabled_count = config
            .instances
            .iter()
            .filter(|instance| instance.enable)
            .count();
        Self {
            instances: config.instances.iter().map(InstanceEntry::from).collect(),
            enabled_count,
        }
    }

    /// Returns the configured instances' public metadata.
    pub fn instances(&self) -> &[InstanceEntry] {
        &self.instances
    }

    /// Counts instances marked as enabled in the configuration.
    pub fn enabled_count(&self) -> usize {
        self.enabled_count
    }
}

fn load_config(store: &ConfigStore) -> Result<Option<FileConfig>> {
    let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
        return Ok(None);
    };
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "tailscale.json exceeds the 1 MiB inventory limit"
    );
    let config: FileConfig = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow!(
            "invalid tailscale.json at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    ensure!(
        config.instances.len() <= limits::INSTANCES_MAX,
        "tailscale.json exceeds the {}-instance inventory limit",
        limits::INSTANCES_MAX
    );
    Ok(Some(config))
}

impl From<&Instance> for InstanceEntry {
    fn from(instance: &Instance) -> Self {
        Self {
            key: label(&instance.key, limits::NAME_MAX_CHARS),
            name: label(&instance.name, limits::NAME_MAX_CHARS),
            group: label(&instance.group, limits::GROUP_MAX_CHARS),
            enable: instance.enable,
            managed: instance.managed,
            userspace: instance.userspace,
            exit_node: instance.exit_node,
        }
    }
}

fn label(input: &str, limit: usize) -> String {
    input.trim().chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn configured_inventory_checks_size_count_and_json() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(TailscaleInventory::configured(&store)?.is_none());
        store.write_raw(CONFIG_NAME, b"{")?;
        assert!(TailscaleInventory::configured(&store).is_err());
        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_CONFIG_BYTES + 1])?;
        assert!(TailscaleInventory::configured(&store).is_err());
        store.save(
            CONFIG_NAME,
            &json!({ "instances": vec![json!({}); limits::INSTANCES_MAX + 1] }),
        )?;
        assert!(TailscaleInventory::configured(&store).is_err());
        Ok(())
    }

    #[test]
    fn inventory_retains_only_public_instance_metadata() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(
            CONFIG_NAME,
            &json!({
                "settings": {
                    "programPath": "/fixture-secret-program",
                    "downloadProxy": "http://fixture-secret:pass@example.test",
                },
                "instances": [{
                    "key": "aabbccddeeff",
                    "name": " Fixture ",
                    "group": "Tests",
                    "enable": true,
                    "managed": true,
                    "userspace": false,
                    "exitNode": "use",
                    "exitNodeTarget": "fixture-secret-target",
                    "loginServer": "https://fixture-secret:pass@example.test",
                    "authKey": "fixture-secret-key",
                    "remark": "fixture-secret-remark",
                    "socks5": "fixture-secret-address",
                    "stateDir": "/fixture-secret-state",
                    "socket": "/fixture-secret-socket",
                    "advertiseRoutes": ["fixture-secret-route"],
                    "extraArgs": ["fixture-secret-arg"],
                    "extraEnv": [{"name": "TOKEN", "value": "fixture-secret-env"}]
                }, {"enable": false}]
            }),
        )?;
        let before = store.load_raw(CONFIG_NAME)?;
        let inventory = TailscaleInventory::configured(&store)?
            .ok_or_else(|| anyhow!("expected configured inventory"))?;
        assert_eq!(inventory.enabled_count(), 1);
        let public = serde_json::to_value(inventory.instances())?;
        assert_eq!(
            public[0],
            json!({
                "key": "aabbccddeeff",
                "name": "Fixture",
                "group": "Tests",
                "enable": true,
                "managed": true,
                "userspace": false,
                "exitNode": "use",
            }),
        );
        assert!(!public.to_string().contains("fixture-secret"));
        assert_eq!(store.load_raw(CONFIG_NAME)?, before);
        Ok(())
    }
}
