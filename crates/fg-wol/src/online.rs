//! Device online detection via TCP connect probe or agent heartbeat.

use std::time::{Duration, SystemTime};

use tokio::net::TcpStream;

use crate::agent::hub::AgentHub;
use crate::model::{Device, DeviceStatus, ShutdownMode, limits};

/// Probe whether `addr` (`host:port`) accepts a TCP connection within `timeout`.
pub async fn probe_tcp(addr: &str, timeout: Duration) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect(trimmed)).await,
        Ok(Ok(_))
    )
}

/// Compute a device's online status according to WP-72:
/// - `agent` mode uses the agent hub's 10-second heartbeat window;
/// - other modes use a bounded TCP connect probe on `check_addr` (if configured).
pub async fn check_device_status(
    device: &Device,
    hub: &AgentHub,
    probe_timeout: Duration,
) -> DeviceStatus {
    let now = SystemTime::now();
    let agent_online = hub.online(&device.key, now);

    if device.shutdown_mode == ShutdownMode::Agent {
        return DeviceStatus {
            key: device.key.clone(),
            online: agent_online,
            agent_online,
            method: "agent".into(),
        };
    }

    if device.check_addr.trim().is_empty() {
        return DeviceStatus {
            key: device.key.clone(),
            online: false,
            agent_online,
            method: "none".into(),
        };
    }

    let timeout = if probe_timeout.is_zero() {
        limits::ONLINE_PROBE_TIMEOUT
    } else {
        probe_timeout
    };
    let tcp_up = probe_tcp(&device.check_addr, timeout).await;
    DeviceStatus {
        key: device.key.clone(),
        online: tcp_up,
        agent_online,
        method: "tcp".into(),
    }
}
