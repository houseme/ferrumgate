//! A bounded static inventory, manual wake and fixed-endpoint reachability checks.

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use axum::http::StatusCode;
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use serde::Serialize;
use serde_json::Value;
use tokio::{
    net::TcpStream,
    sync::{Semaphore, watch},
};

use crate::{
    magic::{Mac, UdpBroadcastSender, WakeResult, parse_mac, wake_with_sender},
    model::{CONFIG_NAME, Device, FileConfig, limits},
    routes::{ApiError, validate_batch_keys},
};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_DEVICES: usize = 500;
const MAX_MACS: usize = 4;
const MAX_TARGETS: usize = 4;
const REMARK_MAX_CHARS: usize = 512;
const WAKE_DEADLINE: Duration = Duration::from_secs(2);
const STATUS_DEADLINE: Duration = Duration::from_secs(2);
const REACHABILITY_FRESHNESS: Duration = Duration::from_secs(30);

/// WoL management for static metadata, explicit unicast wake and reachability checks.
#[derive(Clone)]
pub struct ManagedWol(Arc<State>);

struct State {
    store: Arc<ConfigStore>,
    config_write: Arc<Semaphore>,
    devices: Vec<ManagedDevice>,
    policy: watch::Receiver<Arc<Settings>>,
    sender: UdpBroadcastSender,
    outbound_slot: Semaphore,
}

/// Public device metadata. The parsed wake parameters are kept out of the inventory.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedDevice {
    key: String,
    name: String,
    group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    remark: String,
    enable: bool,
    wake_available: bool,
    #[serde(skip)]
    plan: Option<WakePlan>,
    #[serde(skip)]
    check_endpoint: Option<SocketAddr>,
    #[serde(skip)]
    last_reachability: Mutex<Option<ReachabilityObservation>>,
}

struct WakePlan {
    targets: Vec<SocketAddr>,
    macs: Vec<Mac>,
    repeat: u8,
}

#[derive(Debug)]
pub enum ManagedWakeError {
    Missing,
    Unavailable,
    Restricted,
    Busy,
    TimedOut,
    SendFailed,
}

#[derive(Clone, Copy, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
enum Reachability {
    Reachable,
    Unreachable,
    Unknown { reason: UnknownReason },
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
enum UnknownReason {
    Disabled,
    NoEligibleEndpoint,
    OutboundRestricted,
    TimedOut,
}

struct ReachabilityObservation {
    outcome: Reachability,
    observed: Instant,
    policy: Weak<Settings>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecentReachability {
    #[serde(flatten)]
    outcome: Reachability,
    age_seconds: u64,
}

impl ReachabilityObservation {
    fn recent(&self, now: Instant, policy: &Arc<Settings>) -> Option<RecentReachability> {
        let age = now.checked_duration_since(self.observed)?;
        (age < REACHABILITY_FRESHNESS && self.policy.ptr_eq(&Arc::downgrade(policy))).then_some(
            RecentReachability {
                outcome: self.outcome,
                age_seconds: age.as_secs(),
            },
        )
    }
}

/// Result of staging presentation changes in the startup configuration.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupChange {
    pub updated: usize,
    #[serde(skip)]
    pub changed: bool,
}

impl ManagedWol {
    /// Loads an explicitly enabled WoL configuration once at startup.
    pub fn configured(
        store: Arc<ConfigStore>,
        policy: watch::Receiver<Arc<Settings>>,
    ) -> Result<Option<Self>> {
        let Some(data) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        let config = parse_config(&data)?;
        if !config.settings.enable {
            return Ok(None);
        }

        let mut devices = Vec::with_capacity(config.devices.len());
        for device in &config.devices {
            let key = device.key.trim();
            let key_usable = usable_key(key);
            let plan = if device.enable && key_usable {
                WakePlan::from_device(device)
            } else {
                None
            };
            devices.push(ManagedDevice {
                key: if key_usable {
                    key.to_owned()
                } else {
                    String::new()
                },
                name: label(&device.name, 128),
                group: label(&device.group, 128),
                remark: label(&device.remark, REMARK_MAX_CHARS),
                enable: device.enable,
                wake_available: plan.is_some(),
                plan,
                check_endpoint: if device.enable && key_usable {
                    local_check_endpoint(&device.check_addr)
                } else {
                    None
                },
                last_reachability: Mutex::new(None),
            });
        }

        Ok(Some(Self(Arc::new(State {
            store,
            config_write: Arc::new(Semaphore::new(1)),
            devices,
            policy,
            sender: UdpBroadcastSender::unicast(),
            outbound_slot: Semaphore::new(1),
        }))))
    }

    pub fn devices(&self) -> &[ManagedDevice] {
        &self.0.devices
    }

    pub fn outbound_restricted(&self) -> bool {
        self.0.policy.has_changed().is_err() || self.0.policy.borrow().restrict_outbound
    }

    /// Reports wake eligibility and, if fresh, the last explicit TCP check without probing.
    pub fn wake_readiness(&self, key: &str) -> Result<impl Serialize, ManagedWakeError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Readiness {
            enable: bool,
            wake_available: bool,
            outbound_restricted: bool,
            ready: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            last_reachability: Option<RecentReachability>,
        }

        let device = self.device(key)?;
        let policy = self.0.policy.borrow();
        let outbound_restricted = self.0.policy.has_changed().is_err() || policy.restrict_outbound;
        let last_reachability = if outbound_restricted {
            None
        } else {
            device
                .last_reachability
                .lock()
                .ok()
                .and_then(|recent| recent.as_ref()?.recent(Instant::now(), &policy))
        };
        Ok(Readiness {
            enable: device.enable,
            wake_available: device.wake_available,
            outbound_restricted,
            ready: device.wake_available && !outbound_restricted,
            last_reachability,
        })
    }

    /// Checks only the startup-configured local endpoint. No application traffic is sent.
    pub async fn check_reachability(&self, key: &str) -> Result<impl Serialize, ManagedWakeError> {
        let device = self.device(key)?;
        let unknown = |reason| Ok(Reachability::Unknown { reason });
        if !device.enable {
            return unknown(UnknownReason::Disabled);
        }
        let Some(endpoint) = device.check_endpoint else {
            return unknown(UnknownReason::NoEligibleEndpoint);
        };
        if self.outbound_restricted() {
            return unknown(UnknownReason::OutboundRestricted);
        }
        let _permit = self
            .0
            .outbound_slot
            .try_acquire()
            .map_err(|_| ManagedWakeError::Busy)?;
        let mut policy = self.0.policy.clone();
        let snapshot = policy.borrow_and_update().clone();
        if snapshot.restrict_outbound || policy.has_changed().is_err() {
            return unknown(UnknownReason::OutboundRestricted);
        }
        let outcome = tokio::select! {
            biased;
            _ = policy.wait_for(|settings| settings.restrict_outbound) => return unknown(UnknownReason::OutboundRestricted),
            result = tokio::time::timeout(STATUS_DEADLINE, TcpStream::connect(endpoint)) => match result {
                Ok(Ok(_)) => Reachability::Reachable,
                Ok(Err(_)) => Reachability::Unreachable,
                Err(_) => Reachability::Unknown { reason: UnknownReason::TimedOut },
            },
        };
        if let Ok(mut last_reachability) = device.last_reachability.lock() {
            *last_reachability = match outcome {
                Reachability::Reachable | Reachability::Unreachable => {
                    Some(ReachabilityObservation {
                        outcome,
                        observed: Instant::now(),
                        policy: Arc::downgrade(&snapshot),
                    })
                }
                Reachability::Unknown { .. } => None,
            };
        }
        Ok(outcome)
    }

    /// Stages group changes for explicitly selected devices and leaves active wake plans intact.
    pub async fn group_devices(
        &self,
        keys: Vec<String>,
        group: String,
    ) -> Result<GroupChange, ApiError> {
        self.stage_edit(move |store, raw| group_and_save(store, raw, &keys, &group))
            .await
    }

    /// Stages a display name without changing the running device inventory.
    pub async fn rename_device(&self, key: String, name: String) -> Result<bool, ApiError> {
        self.stage_edit(move |store, raw| rename_and_save(store, raw, &key, &name))
            .await
    }

    /// Stages a display remark without changing the running device inventory.
    pub async fn remark_device(&self, key: String, remark: String) -> Result<bool, ApiError> {
        self.stage_edit(move |store, raw| remark_and_save(store, raw, &key, &remark))
            .await
    }

    async fn stage_edit<T: Send + 'static>(
        &self,
        edit: impl FnOnce(&ConfigStore, &[u8]) -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let permit = self
            .0
            .config_write
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "WoL configuration is busy")
            })?;
        let store = self.0.store.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let raw = store
                .load_raw(CONFIG_NAME)
                .map_err(|_| ApiError::internal("could not read WoL configuration"))?
                .ok_or_else(|| ApiError::not_found("WoL configuration is missing"))?;
            edit(&store, &raw)
        })
        .await
        .map_err(|_| ApiError::internal("could not save WoL configuration"))?
    }

    /// Wakes the device using only the parameters resolved from its startup configuration.
    pub async fn wake(&self, key: &str) -> Result<WakeResult, ManagedWakeError> {
        if self.outbound_restricted() {
            return Err(ManagedWakeError::Restricted);
        }
        let device = self.device(key)?;
        let plan = device.plan.as_ref().ok_or(ManagedWakeError::Unavailable)?;
        let _permit = self
            .0
            .outbound_slot
            .try_acquire()
            .map_err(|_| ManagedWakeError::Busy)?;
        let mut policy = self.0.policy.clone();
        let send = wake_with_sender(&self.0.sender, &plan.macs, &plan.targets, plan.repeat);
        tokio::select! {
            biased;
            _ = policy.wait_for(|settings| settings.restrict_outbound) => Err(ManagedWakeError::Restricted),
            result = tokio::time::timeout(WAKE_DEADLINE, send) => {
                result.map_err(|_| ManagedWakeError::TimedOut)?
                    .map_err(|_| ManagedWakeError::SendFailed)
            }
        }
    }

    fn device(&self, key: &str) -> Result<&ManagedDevice, ManagedWakeError> {
        self.0
            .devices
            .iter()
            .find(|device| device.key == key)
            .ok_or(ManagedWakeError::Missing)
    }
}

fn parse_config(data: &[u8]) -> Result<FileConfig> {
    ensure!(
        data.len() <= MAX_CONFIG_BYTES,
        "wol.json exceeds the 1 MiB management limit"
    );
    let config: FileConfig = serde_json::from_slice(data).map_err(|error| {
        anyhow!(
            "invalid wol.json at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    ensure!(
        config.devices.len() <= MAX_DEVICES,
        "wol.json exceeds the {MAX_DEVICES}-device limit"
    );
    let mut keys = HashSet::new();
    for device in &config.devices {
        let key = device.key.trim();
        ensure!(
            key.is_empty() || keys.insert(key),
            "wol.json contains duplicate device keys"
        );
    }
    Ok(config)
}

fn usable_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn group_and_save(
    store: &ConfigStore,
    raw: &[u8],
    keys: &[String],
    group: &str,
) -> Result<GroupChange, ApiError> {
    let group = group.trim();
    if group.chars().count() > 128 || group.chars().any(char::is_control) {
        return Err(ApiError::bad_request("invalid WoL device group"));
    }
    if keys.iter().any(|key| !usable_key(key)) {
        return Err(ApiError::bad_request("invalid WoL device key"));
    }

    let mut config =
        parse_config(raw).map_err(|_| ApiError::internal("invalid saved WoL configuration"))?;
    let targets = validate_batch_keys(keys, config.devices.iter().map(|device| device.key.trim()))?;
    let mut changed = false;
    for device in &mut config.devices {
        if targets.contains(device.key.trim()) && device.group != group {
            device.group = group.to_owned();
            changed = true;
        }
    }
    if changed {
        save_config(store, raw, &config)?;
    }
    Ok(GroupChange {
        updated: targets.len(),
        changed,
    })
}

fn rename_and_save(
    store: &ConfigStore,
    raw: &[u8],
    key: &str,
    name: &str,
) -> Result<bool, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request("invalid WoL device name"));
    }
    if !usable_key(key) {
        return Err(ApiError::bad_request("invalid WoL device key"));
    }
    let mut config =
        parse_config(raw).map_err(|_| ApiError::internal("invalid saved WoL configuration"))?;
    let device = config
        .devices
        .iter_mut()
        .find(|device| device.key.trim() == key)
        .ok_or_else(|| ApiError::not_found("WoL device not found"))?;
    if device.name == name {
        return Ok(false);
    }
    device.name = name.to_owned();
    save_config(store, raw, &config)?;
    Ok(true)
}

fn remark_and_save(
    store: &ConfigStore,
    raw: &[u8],
    key: &str,
    remark: &str,
) -> Result<bool, ApiError> {
    let remark = remark.trim();
    if remark.chars().count() > REMARK_MAX_CHARS || remark.chars().any(char::is_control) {
        return Err(ApiError::bad_request("invalid WoL device remark"));
    }
    if !usable_key(key) {
        return Err(ApiError::bad_request("invalid WoL device key"));
    }
    let invalid = || ApiError::internal("invalid saved WoL configuration");
    let config = parse_config(raw).map_err(|_| invalid())?;
    let (index, device) = config
        .devices
        .iter()
        .enumerate()
        .find(|(_, device)| device.key.trim() == key)
        .ok_or_else(|| ApiError::not_found("WoL device not found"))?;
    if device.remark == remark {
        return Ok(false);
    }

    // Preserve omitted settings and all unrelated values in the saved document.
    let mut document: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
    let entry = document
        .get_mut("devices")
        .and_then(|devices| devices.get_mut(index))
        .and_then(Value::as_object_mut)
        .ok_or_else(invalid)?;
    entry.insert("remark".into(), Value::String(remark.into()));
    save_config(store, raw, &document)?;
    Ok(true)
}

fn save_config(store: &ConfigStore, raw: &[u8], config: &impl Serialize) -> Result<(), ApiError> {
    let json = serde_json::to_vec_pretty(config)
        .map_err(|_| ApiError::internal("could not serialize WoL configuration"))?;
    if json.len() >= MAX_CONFIG_BYTES {
        return Err(ApiError::bad_request(
            "updated WoL configuration exceeds 1 MiB",
        ));
    }
    if store
        .save_if_unchanged(CONFIG_NAME, Some(raw), config)
        .map_err(|_| ApiError::internal("could not save WoL configuration"))?
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "WoL configuration changed; read it and retry",
        ));
    }
    Ok(())
}

impl WakePlan {
    fn from_device(device: &Device) -> Option<Self> {
        if device.macs.is_empty()
            || device.macs.len() > MAX_MACS
            || device.broadcast_ips.is_empty()
            || device.broadcast_ips.len() > MAX_TARGETS
        {
            return None;
        }
        let repeat = if device.repeat == 0 {
            limits::DEFAULT_REPEAT
        } else {
            device.repeat
        };
        if repeat > limits::MAX_REPEAT {
            return None;
        }
        let port = if device.port == 0 {
            limits::DEFAULT_PORT
        } else {
            device.port
        };
        let macs = device
            .macs
            .iter()
            .map(|raw| {
                let mac = parse_mac(raw).ok()?;
                let bytes = mac.bytes();
                (bytes != [0; 6] && bytes[0] & 1 == 0).then_some(mac)
            })
            .collect::<Option<Vec<_>>>()?;
        let targets = device
            .broadcast_ips
            .iter()
            .map(|raw| unicast_target(raw, port))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            targets,
            macs,
            repeat,
        })
    }
}

fn label(value: &str, max_chars: usize) -> String {
    value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect()
}

fn unicast_target(raw: &str, port: u16) -> Option<SocketAddr> {
    let raw = raw.trim();
    let address = raw.parse::<SocketAddr>().ok().or_else(|| {
        raw.parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port))
    })?;
    let ip = address.ip().to_canonical();
    if address.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return None;
    }
    if ip == address.ip() {
        Some(address)
    } else {
        Some(SocketAddr::new(ip, address.port()))
    }
}

fn local_check_endpoint(raw: &str) -> Option<SocketAddr> {
    // Port zero rejects the bare-IP fallback so only explicit socket addresses qualify.
    let address = unicast_target(raw, 0)?;
    let local = match address.ip() {
        IpAddr::V4(ip) => (ip.is_loopback() || ip.is_private()) && ip.octets()[3] != u8::MAX,
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    };
    local.then_some(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tcp_observation_expires_and_is_bound_to_its_policy_snapshot() {
        let settings = Arc::new(Settings::default());
        let observed = Instant::now();
        let observation = ReachabilityObservation {
            outcome: Reachability::Reachable,
            observed,
            policy: Arc::downgrade(&settings),
        };
        let recent = observation
            .recent(observed + Duration::from_secs(29), &settings)
            .expect("observation is still fresh");
        assert_eq!(
            serde_json::to_value(recent).expect("observation can be serialized"),
            serde_json::json!({"status":"reachable","ageSeconds":29})
        );
        assert!(
            observation
                .recent(observed + REACHABILITY_FRESHNESS, &settings)
                .is_none()
        );
        assert!(
            observation
                .recent(observed, &Arc::new(Settings::default()))
                .is_none()
        );
    }

    #[test]
    fn checks_require_one_explicit_private_or_loopback_endpoint() {
        for target in [
            "127.0.0.1:80",
            "192.168.2.3:445",
            "[::1]:22",
            "[fd00::1]:443",
        ] {
            assert!(local_check_endpoint(target).is_some(), "{target}");
        }
        for target in [
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:80,127.0.0.1:81",
            "localhost:80",
            "0.0.0.0:80",
            "169.254.169.254:80",
            "198.51.100.1:80",
            "8.8.8.8:80",
            "192.168.2.255:80",
            "255.255.255.255:80",
            "224.0.0.1:80",
            "[ff02::1]:80",
            "[::ffff:8.8.8.8]:80",
        ] {
            assert!(local_check_endpoint(target).is_none(), "{target}");
        }
        assert_eq!(
            local_check_endpoint("[::ffff:127.0.0.1]:80"),
            Some("127.0.0.1:80".parse().unwrap())
        );
    }

    #[test]
    fn staged_group_change_rejects_a_stale_configuration_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(directory.path()).unwrap();
        let mut config = FileConfig {
            devices: vec![Device {
                key: " 012345abcdef ".into(),
                group: "before".into(),
                enable: false,
                agent_token: "fixture-only-token".into(),
                ..Device::default()
            }],
            ..FileConfig::default()
        };
        store.save(CONFIG_NAME, &config).unwrap();
        let stale = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        config.devices[0].group = "external".to_owned();
        store.save(CONFIG_NAME, &config).unwrap();
        let current = store.load_raw(CONFIG_NAME).unwrap().unwrap();

        let keys = ["012345abcdef".to_owned()];
        let error = group_and_save(&store, &stale, &keys, "staged")
            .err()
            .unwrap();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG_NAME).unwrap().unwrap(), current);

        let change = group_and_save(&store, &current, &keys, "external").unwrap();
        assert!(!change.changed);
        assert_eq!(store.load_raw(CONFIG_NAME).unwrap().unwrap(), current);

        let change = group_and_save(&store, &current, &keys, "  staged  ").unwrap();
        assert!(change.changed);
        assert_eq!(change.updated, 1);
        let saved = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        config.devices[0].group = "staged".to_owned();
        assert_eq!(parse_config(&saved).unwrap(), config);
    }

    #[test]
    fn staged_name_rejects_stale_and_duplicate_keys() {
        let directory = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(directory.path()).unwrap();
        let key = "012345abcdef";
        let mut config = FileConfig {
            devices: vec![Device {
                key: format!(" {key} "),
                name: "before".into(),
                ..Device::default()
            }],
            ..FileConfig::default()
        };
        store.save(CONFIG_NAME, &config).unwrap();
        let stale = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        config.devices[0].remark = "external edit".into();
        store.save(CONFIG_NAME, &config).unwrap();
        let current = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        let error = rename_and_save(&store, &stale, key, "staged").unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG_NAME).unwrap().unwrap(), current);

        let mut duplicate = config.devices[0].clone();
        duplicate.key = key.to_owned();
        config.devices.push(duplicate);
        store.save(CONFIG_NAME, &config).unwrap();
        let invalid = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        let error = rename_and_save(&store, &invalid, key, "staged").unwrap_err();
        assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(store.load_raw(CONFIG_NAME).unwrap().unwrap(), invalid);
    }

    #[test]
    fn staged_remark_preserves_sparse_configuration_and_rejects_stale_writes() {
        let directory = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(directory.path()).unwrap();
        let key = "012345abcdef";
        let mut expected = serde_json::json!({
            "devices": [{
                "key": format!(" {key} "),
                "name": "display name",
                "agentToken": "fixture-only-token",
            }],
        });
        store.save(CONFIG_NAME, &expected).unwrap();
        let prior = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        assert!(!remark_and_save(&store, &prior, key, " ").unwrap());
        assert_eq!(store.load_raw(CONFIG_NAME).unwrap().unwrap(), prior);

        assert!(remark_and_save(&store, &prior, key, "  故障观察  ").unwrap());
        expected["devices"][0]["remark"] = "故障观察".into();
        let saved = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&saved).unwrap(), expected);
        let error = remark_and_save(&store, &prior, key, "another remark").unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG_NAME).unwrap().unwrap(), saved);

        assert!(remark_and_save(&store, &saved, key, " ").unwrap());
        expected["devices"][0]["remark"] = "".into();
        let cleared = store.load_raw(CONFIG_NAME).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&cleared).unwrap(), expected);
    }

    #[test]
    fn managed_targets_require_explicit_numeric_unicast() {
        assert_eq!(
            unicast_target("127.0.0.1", 9),
            Some("127.0.0.1:9".parse().unwrap())
        );
        for raw in [
            "",
            "host.test",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "[::ffff:255.255.255.255]:9",
            "127.0.0.1:0",
        ] {
            assert_eq!(unicast_target(raw, 9), None, "{raw}");
        }
    }
}
