//! Read-only inventory built from explicit NetBird startup configuration.

use std::sync::Arc;

use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{CONFIG_NAME, FileConfig, Instance, ManagedInstance, model::limits};

const CONFIG_BYTES: usize = 1024 * 1024;

/// Immutable configuration metadata for the management API.
#[derive(Clone)]
pub struct NetBirdInventory {
    instances: Arc<[InstanceMetadata]>,
}

/// Display metadata and configured mode for a NetBird instance.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceMetadata {
    key: String,
    name: String,
    group: String,
    enable: bool,
    managed: bool,
    userspace: bool,
}

/// Inventory status for the configured module.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryStatus {
    configured: bool,
    read_only: bool,
    pub runtime_available: bool,
    instance_count: usize,
    enabled_count: usize,
}

impl NetBirdInventory {
    /// Loads explicit configuration through the protected store, accepting
    /// at most 1 MiB of JSON and the existing 64-instance limit.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        Ok(Self::load(store)?.as_ref().map(Self::from_config))
    }

    pub fn prepare(store: &ConfigStore) -> Result<Option<(Self, Option<ManagedInstance>)>> {
        let Some(config) = Self::load(store)? else {
            return Ok(None);
        };
        let inventory = Self::from_config(&config);
        let managed = config
            .manage_instance
            .then(|| crate::managed::prepare(store, config))
            .transpose()?;
        Ok(Some((inventory, managed)))
    }

    fn load(store: &ConfigStore) -> Result<Option<FileConfig>> {
        let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        ensure!(
            bytes.len() <= CONFIG_BYTES,
            "netbird.json exceeds the 1 MiB inventory limit"
        );
        let config: FileConfig = serde_json::from_slice(&bytes).map_err(|error| {
            anyhow!(
                "invalid netbird.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        ensure!(
            config.instances.len() <= limits::INSTANCES_MAX,
            "netbird.json exceeds the {}-instance inventory limit",
            limits::INSTANCES_MAX
        );
        Ok(Some(config))
    }

    fn from_config(config: &FileConfig) -> Self {
        Self {
            instances: config
                .instances
                .iter()
                .map(InstanceMetadata::from)
                .collect(),
        }
    }

    /// Configured instances projected onto management metadata.
    pub fn instances(&self) -> &[InstanceMetadata] {
        &self.instances
    }

    /// Counts startup configuration entries and reports capability availability.
    pub fn status(&self) -> InventoryStatus {
        InventoryStatus {
            configured: true,
            read_only: true,
            runtime_available: false,
            instance_count: self.instances.len(),
            enabled_count: self.instances.iter().filter(|entry| entry.enable).count(),
        }
    }
}

impl From<&Instance> for InstanceMetadata {
    fn from(instance: &Instance) -> Self {
        Self {
            key: label(&instance.key, limits::NAME_MAX_CHARS),
            name: label(&instance.name, limits::NAME_MAX_CHARS),
            group: label(&instance.group, limits::GROUP_MAX_CHARS),
            enable: instance.enable,
            managed: instance.managed,
            userspace: instance.userspace,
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
    fn inventory_respects_explicit_configuration_and_bounds() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(NetBirdInventory::configured(&store)?.is_none());
        store.write_raw(
            CONFIG_NAME,
            br#"{"instances":[{"setupKey":"fixture-secret"}],}"#,
        )?;
        let error = NetBirdInventory::configured(&store)
            .err()
            .expect("bad JSON");
        assert!(!error.to_string().contains("fixture-secret"));
        store.write_raw(CONFIG_NAME, &vec![b' '; CONFIG_BYTES + 1])?;
        assert!(NetBirdInventory::configured(&store).is_err());
        store.save(
            CONFIG_NAME,
            &json!({"instances": vec![json!({}); limits::INSTANCES_MAX + 1]}),
        )?;
        assert!(NetBirdInventory::configured(&store).is_err());
        Ok(())
    }

    #[test]
    fn inventory_projects_metadata_and_counts_only() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(
            CONFIG_NAME,
            &json!({
                "settings": {"programPath":"/fixture/hidden", "downloadProxy":"https://fixture:hidden@proxy.test"},
                "instances": [{
                    "key":"012345abcdef","name":" Demo ","group":" example ","enable":true,
                    "managed":false,"userspace":false,"managementUrl":"https://fixture:hidden@manager.test",
                    "setupKey":"fixture-secret","stateDir":"/fixture/hidden","controlAddr":"/fixture/hidden.sock",
                    "socks5":"127.0.0.1:1080","extraArgs":["fixture-secret"],"remark":"fixture-secret",
                    "extraEnv":[{"name":"FIXTURE","value":"fixture-secret"}]
                }, {"key":"fedcba543210","name":"other"}]
            }),
        )?;
        let inventory =
            NetBirdInventory::configured(&store)?.ok_or_else(|| anyhow!("configured"))?;
        assert_eq!(
            serde_json::to_value(&inventory.instances()[0])?,
            json!({"key":"012345abcdef","name":"Demo","group":"example","enable":true,"managed":false,"userspace":false})
        );
        assert_eq!(
            serde_json::to_value(inventory.status())?,
            json!({"configured":true,"readOnly":true,"runtimeAvailable":false,"instanceCount":2,"enabledCount":1})
        );
        Ok(())
    }
}
