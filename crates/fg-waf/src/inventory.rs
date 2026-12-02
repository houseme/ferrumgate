//! Startup inventory for the read-only WAF management API.

use std::collections::HashSet;

use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{CONFIG_NAME, FileConfig, Instance, Mode, is_valid_key};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_INSTANCES: usize = 500;
const MAX_LABEL_CHARS: usize = 128;

/// Configuration metadata for a process that does not inspect requests.
#[derive(Clone)]
pub struct WafInventory {
    pub instances: Vec<InstanceEntry>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceEntry {
    key: String,
    name: String,
    group: String,
    enable: bool,
    mode: Mode,
    paranoia: u8,
    enabled_rule_sets: usize,
    safeline_configured: bool,
    active: bool,
}

impl WafInventory {
    /// Loads an explicit `waf.json`. Parsing is limited to 1 MiB and 500
    /// instances. Only display metadata survives into the snapshot.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        Ok(Self::load(store)?.map(|(inventory, _)| inventory))
    }

    pub fn load(store: &ConfigStore) -> Result<Option<(Self, FileConfig)>> {
        let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        let config = Self::decode_config(&bytes)?;
        let instances = config
            .instances
            .iter()
            .map(|instance| InstanceEntry::new(instance, instance.key.trim()))
            .collect();
        Ok(Some((Self { instances }, config)))
    }

    /// Checks the bounded saved document and its inventory identities.
    pub fn decode_config(bytes: &[u8]) -> Result<FileConfig> {
        ensure!(
            bytes.len() <= MAX_CONFIG_BYTES,
            "waf.json exceeds the 1 MiB inventory limit"
        );
        let config: FileConfig = serde_json::from_slice(bytes).map_err(|error| {
            anyhow!(
                "invalid waf.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        let instances = &config.instances;
        ensure!(
            instances.len() <= MAX_INSTANCES,
            "waf.json exceeds the 500-instance inventory limit"
        );

        let mut seen = HashSet::with_capacity(instances.len());
        for (index, instance) in instances.iter().enumerate() {
            let key = instance.key.trim();
            ensure!(
                is_valid_key(key),
                "invalid waf.json instance key at index {index}"
            );
            ensure!(
                seen.insert(key),
                "duplicate waf.json instance key at index {index}"
            );
        }
        Ok(config)
    }
}

impl InstanceEntry {
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    fn new(instance: &Instance, key: &str) -> Self {
        Self {
            key: key.to_owned(),
            name: display_label(&instance.name),
            group: display_label(&instance.group),
            enable: instance.enable,
            mode: instance.mode,
            paranoia: instance.paranoia,
            enabled_rule_sets: instance.rule_sets.iter().filter(|rule| rule.enable).count(),
            safeline_configured: instance.safeline.enable,
            active: false,
        }
    }
}

fn display_label(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_LABEL_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    use serde_json::json;

    #[test]
    fn requires_explicit_configuration_with_valid_unique_keys() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(WafInventory::configured(&store)?.is_none());
        store.write_raw(CONFIG_NAME, b"{")?;
        assert!(WafInventory::configured(&store).is_err());
        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_CONFIG_BYTES + 1])?;
        assert!(WafInventory::configured(&store).is_err());
        let mut instances = vec![json!({"key":"duplicate"}); MAX_INSTANCES + 1];
        store.save(CONFIG_NAME, &json!({"instances": instances}))?;
        assert!(WafInventory::configured(&store).is_err());
        instances.truncate(2);
        store.save(CONFIG_NAME, &json!({"instances": instances}))?;
        let Err(error) = WafInventory::configured(&store) else {
            panic!("duplicate keys must be rejected");
        };
        assert!(!error.to_string().contains("\"duplicate\""));
        Ok(())
    }

    #[test]
    fn exposes_metadata_without_rules_or_external_endpoints() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(
            CONFIG_NAME,
            &json!({"instances": [{
                "key": "local",
                "enable": true,
                "mode": "detect",
                "name": " Fixture ",
                "remark": "fixture-secret-remark",
                "skipBodyPaths": "/fixture-secret-path",
                "ruleSets": [{"enable": true, "kind": "custom", "param": "# fixture-secret-rule"}],
                "safeline": {"enable": true, "addr": "unix:/fixture-secret-provider.sock"}
            }]}),
        )?;
        let original = store.load_raw(CONFIG_NAME)?;
        let inventory =
            WafInventory::configured(&store)?.context("WAF inventory should be configured")?;
        let entries = serde_json::to_value(inventory.instances)?;
        assert_eq!(entries[0]["key"], "local");
        assert_eq!(entries[0]["name"], "Fixture");
        assert_eq!(entries[0]["mode"], "detect");
        assert_eq!(entries[0]["enable"], true);
        assert_eq!(entries[0]["active"], false);
        assert_eq!(entries[0]["enabledRuleSets"], 1);
        assert_eq!(entries[0]["safelineConfigured"], true);
        assert!(!entries.to_string().contains("fixture-secret"));
        assert_eq!(store.load_raw(CONFIG_NAME)?, original);
        Ok(())
    }
}
