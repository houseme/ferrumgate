//! Read-only configuration views for the management entry point.

use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use serde::Serialize;

use crate::{Access, CONFIG_NAME, FileConfig, Settings, model::limits, normalize};

const MAX_INVENTORY_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_INVENTORY_RULES: usize = 500;

/// Startup snapshot of metadata permitted in the management API.
#[derive(Clone)]
pub struct KnockInventory {
    pub settings: SettingsView,
    pub rules: Vec<RuleView>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    port: u16,
    auto_firewall: bool,
    allow_lan: bool,
    allow_list_count: usize,
    max_age: u32,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleView {
    key: String,
    name: String,
    group: String,
    pub enable: bool,
    ports: Vec<Access>,
    firewall: bool,
    timeout: u32,
    max_timeout: u32,
    require_addr: bool,
    shared_key_off: bool,
    single_addr: bool,
    identity_count: usize,
}

impl KnockInventory {
    /// Loads an explicit configuration and keeps a bounded projection.
    pub fn configured(store: &ConfigStore) -> Result<Option<Self>> {
        Ok(Self::load(store)?.map(|(inventory, _)| inventory))
    }

    pub fn load(store: &ConfigStore) -> Result<Option<(Self, FileConfig)>> {
        let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        ensure!(
            bytes.len() <= MAX_INVENTORY_CONFIG_BYTES,
            "knock.json exceeds the 1 MiB inventory limit"
        );
        let config: FileConfig = serde_json::from_slice(&bytes).map_err(|error| {
            anyhow!(
                "invalid knock.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        ensure!(
            config.rules.len() <= MAX_INVENTORY_RULES,
            "knock.json exceeds the 500-rule inventory limit"
        );
        let config = normalize(config);
        let Settings {
            port,
            auto_firewall,
            allow_lan,
            allow_list,
            max_age,
            ..
        } = &config.settings;
        Ok(Some((
            Self {
                settings: SettingsView {
                    port: *port,
                    auto_firewall: *auto_firewall,
                    allow_lan: *allow_lan,
                    allow_list_count: allow_list.len(),
                    max_age: *max_age,
                },
                rules: config
                    .rules
                    .iter()
                    .map(|rule| RuleView {
                        key: rule.key.chars().take(limits::NAME_MAX_CHARS).collect(),
                        name: rule.name.chars().take(limits::NAME_MAX_CHARS).collect(),
                        group: rule.group.chars().take(limits::GROUP_MAX_CHARS).collect(),
                        enable: rule.enable,
                        ports: rule
                            .ports
                            .iter()
                            .take(limits::RULE_PORTS_MAX)
                            .copied()
                            .collect(),
                        firewall: rule.firewall,
                        timeout: rule.timeout,
                        max_timeout: rule.max_timeout,
                        require_addr: rule.require_addr,
                        shared_key_off: rule.shared_key_off,
                        single_addr: rule.single_addr,
                        identity_count: rule.identities.len(),
                    })
                    .collect(),
            },
            config,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inventory_requires_explicit_bounded_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(KnockInventory::configured(&store)?.is_none());

        store.write_raw(CONFIG_NAME, b"{")?;
        assert!(KnockInventory::configured(&store).is_err());

        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_INVENTORY_CONFIG_BYTES + 1])?;
        assert!(KnockInventory::configured(&store).is_err());

        store.save(
            CONFIG_NAME,
            &json!({"rules": vec![json!({}); MAX_INVENTORY_RULES + 1]}),
        )?;
        assert!(KnockInventory::configured(&store).is_err());
        Ok(())
    }

    #[test]
    fn inventory_projects_rules_without_credentials_or_bound_accounts() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(
            CONFIG_NAME,
            &json!({
                "settings": {"port": 0, "maxAge": 0, "allowList": ["192.0.2.1"]},
                "rules": [{
                    "key": "fixture-rule", "name": "Example", "enable": true,
                    "ports": [{"proto":"tcp", "port": 1234}],
                    "encKey": "fixture-excluded-rule-encryption",
                    "hmacKey": "fixture-excluded-rule-hmac",
                    "user": "fixture-excluded-user",
                    "remark": "fixture-excluded-remark",
                    "identities": [{
                        "id": "fixture-excluded-id",
                        "name": "fixture-excluded-identity",
                        "encKey": "fixture-excluded-identity-encryption",
                        "hmacKey": "fixture-excluded-identity-hmac"
                    }]
                }]
            }),
        )?;
        let inventory = KnockInventory::configured(&store)?.expect("explicit configuration");
        let public = json!({"settings": inventory.settings, "rules": inventory.rules});
        assert_eq!(public["settings"]["port"], 0);
        assert_eq!(public["settings"]["maxAge"], limits::MAX_AGE_DEFAULT);
        assert_eq!(public["settings"]["allowListCount"], 1);
        assert_eq!(
            public["rules"][0]["ports"],
            json!([{"proto":"tcp", "port":1234}])
        );
        assert_eq!(public["rules"][0]["identityCount"], 1);
        let rendered = public.to_string();
        assert!(!rendered.contains("fixture-excluded"));
        assert!(!rendered.contains("192.0.2.1"));
        assert!(!rendered.contains("encKey"));
        assert!(!rendered.contains("hmacKey"));
        Ok(())
    }
}
