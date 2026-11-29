//! A bounded static inventory and a request-owned manual wake operation.

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, ensure};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use serde::Serialize;
use tokio::sync::{Semaphore, watch};

use crate::{
    magic::{Mac, UdpBroadcastSender, WakeResult, parse_mac, wake_with_sender},
    model::{CONFIG_NAME, Device, FileConfig, limits},
};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_DEVICES: usize = 500;
const MAX_MACS: usize = 4;
const MAX_TARGETS: usize = 4;
const WAKE_DEADLINE: Duration = Duration::from_secs(2);

/// WoL management limited to static metadata and explicit unicast wake requests.
#[derive(Clone)]
pub struct ManagedWol(Arc<State>);

struct State {
    devices: Vec<ManagedDevice>,
    policy: watch::Receiver<Arc<Settings>>,
    sender: UdpBroadcastSender,
    one_wake: Semaphore,
}

/// Public device metadata. The parsed wake parameters are kept out of the inventory.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedDevice {
    key: String,
    name: String,
    group: String,
    enable: bool,
    wake_available: bool,
    #[serde(skip)]
    plan: Option<WakePlan>,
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

impl ManagedWol {
    /// Loads an explicitly enabled WoL configuration once at startup.
    pub fn configured(
        store: &ConfigStore,
        policy: watch::Receiver<Arc<Settings>>,
    ) -> Result<Option<Self>> {
        let Some(data) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        ensure!(
            data.len() <= MAX_CONFIG_BYTES,
            "wol.json exceeds the 1 MiB management limit"
        );
        let config: FileConfig = serde_json::from_slice(&data).map_err(|error| {
            anyhow!(
                "invalid wol.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        if !config.settings.enable {
            return Ok(None);
        }
        ensure!(
            config.devices.len() <= MAX_DEVICES,
            "wol.json exceeds the {MAX_DEVICES}-device limit"
        );

        let mut keys = HashSet::new();
        let mut devices = Vec::with_capacity(config.devices.len());
        for device in &config.devices {
            let key = device.key.trim();
            ensure!(
                key.is_empty() || keys.insert(key),
                "wol.json contains duplicate device keys"
            );
            let key_usable = !key.is_empty()
                && key.len() <= 128
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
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
                name: label(&device.name),
                group: label(&device.group),
                enable: device.enable,
                wake_available: plan.is_some(),
                plan,
            });
        }

        Ok(Some(Self(Arc::new(State {
            devices,
            policy,
            sender: UdpBroadcastSender::unicast(),
            one_wake: Semaphore::new(1),
        }))))
    }

    pub fn devices(&self) -> &[ManagedDevice] {
        &self.0.devices
    }

    pub fn outbound_restricted(&self) -> bool {
        self.0.policy.has_changed().is_err() || self.0.policy.borrow().restrict_outbound
    }

    /// Wakes the device using only the parameters resolved from its startup configuration.
    pub async fn wake(&self, key: &str) -> Result<WakeResult, ManagedWakeError> {
        if self.outbound_restricted() {
            return Err(ManagedWakeError::Restricted);
        }
        let device = self
            .0
            .devices
            .iter()
            .find(|device| device.key == key)
            .ok_or(ManagedWakeError::Missing)?;
        let plan = device.plan.as_ref().ok_or(ManagedWakeError::Unavailable)?;
        let _permit = self
            .0
            .one_wake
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

fn label(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(128)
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

#[cfg(test)]
mod tests {
    use super::*;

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
