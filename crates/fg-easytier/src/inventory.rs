use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{CONFIG_NAME, FileConfig, Instance, ManagedInstance, managed, model::limits};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Holds only display metadata from explicit EasyTier configuration.
#[derive(Clone)]
pub struct EasyTierInventory {
    instances: Vec<InstanceView>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceView {
    key: String,
    name: String,
    group: String,
    enable: bool,
}

impl EasyTierInventory {
    /// Loads the inventory at startup, accepting at most 1 MiB and 64 instances.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        Ok(load_config(store)?.as_ref().map(Self::from_config))
    }

    /// Prepares an explicitly requested managed instance from the inventory snapshot.
    pub fn prepare(store: &ConfigStore) -> Result<Option<(Self, Option<ManagedInstance>)>> {
        let Some(config) = load_config(store)? else {
            return Ok(None);
        };
        let inventory = Self::from_config(&config);
        let managed = if config.manage_instance {
            Some(managed::prepare(store, config)?)
        } else {
            None
        };
        Ok(Some((inventory, managed)))
    }

    fn from_config(config: &FileConfig) -> Self {
        Self {
            instances: config.instances.iter().map(InstanceView::from).collect(),
        }
    }

    pub fn instances(&self) -> &[InstanceView] {
        &self.instances
    }

    pub fn enabled_count(&self) -> usize {
        self.instances.iter().filter(|entry| entry.enable).count()
    }
}

fn load_config(store: &ConfigStore) -> Result<Option<FileConfig>> {
    let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
        return Ok(None);
    };
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "easytier.json exceeds the 1 MiB inventory limit"
    );
    let config: FileConfig = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow!(
            "invalid easytier.json at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    ensure!(
        config.instances.len() <= limits::INSTANCES_MAX,
        "easytier.json exceeds the {}-instance inventory limit",
        limits::INSTANCES_MAX
    );
    Ok(Some(config))
}

impl From<&Instance> for InstanceView {
    fn from(instance: &Instance) -> Self {
        fn label(value: &str, limit: usize) -> String {
            value.trim().chars().take(limit).collect()
        }
        Self {
            key: label(&instance.key, limits::NAME_MAX_CHARS),
            name: label(&instance.name, limits::NAME_MAX_CHARS),
            group: label(&instance.group, limits::GROUP_MAX_CHARS),
            enable: instance.enable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    use serde_json::json;

    #[test]
    fn requires_explicit_bounded_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(EasyTierInventory::configured(&store)?.is_none());
        store.write_raw(CONFIG_NAME, b"{")?;
        assert!(EasyTierInventory::configured(&store).is_err());
        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_CONFIG_BYTES + 1])?;
        assert!(EasyTierInventory::configured(&store).is_err());
        store.save(
            CONFIG_NAME,
            &json!({"instances": vec![json!({}); limits::INSTANCES_MAX + 1]}),
        )?;
        assert!(EasyTierInventory::configured(&store).is_err());
        Ok(())
    }

    #[test]
    fn exposes_only_instance_display_metadata() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(
            CONFIG_NAME,
            &json!({
                "settings": {
                    "programPath": "/fixture-secret/core",
                    "downloadProxy": "https://fixture-secret.example.test",
                },
                "instances": [{
                    "key": "012345abcdef",
                    "name": " fixture ",
                    "group": " test ",
                    "enable": true,
                    "remark": "fixture-secret-note",
                    "networkName": "fixture-secret-network",
                    "networkSecret": "fixture-secret",
                    "peers": ["tcp://fixture-secret.test:11010"],
                    "listeners": ["tcp://127.0.0.1:11010"],
                    "virtualIp": "192.0.2.1",
                    "extraEnv": [{"name": "KEY", "value": "fixture-secret-env"}],
                    "extraArgs": ["fixture-secret-argument"],
                }],
            }),
        )?;
        let saved = store.load_raw(CONFIG_NAME)?;
        let view = EasyTierInventory::configured(&store)?.context("configured inventory")?;
        assert_eq!(
            serde_json::to_value(view.instances())?,
            json!([{"key":"012345abcdef","name":"fixture","group":"test","enable":true}])
        );
        assert_eq!(store.load_raw(CONFIG_NAME)?, saved);
        Ok(())
    }
}
