//! Device online detection via TCP connect probe or agent heartbeat.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::net::TcpStream;

use crate::agent::hub::AgentHub;
use crate::magic::BoxFuture;
use crate::model::{Device, DeviceStatus, ShutdownMode, limits};

/// Default common TCP ports probed when `check_addr` specifies a host without `:port`.
pub const DEFAULT_PROBE_PORTS: &[u16] = &[22, 80, 443, 445, 3389];

/// Injectable async TCP reachability prober (`(addr, timeout) -> reachable`).
pub type TcpProbeFn = Arc<dyn Fn(String, Duration) -> BoxFuture<'static, bool> + Send + Sync>;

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

/// Default `TcpProbeFn` backed by `tokio::net::TcpStream::connect`.
pub fn default_tcp_prober() -> TcpProbeFn {
    Arc::new(|addr, timeout| Box::pin(async move { probe_tcp(&addr, timeout).await }))
}

/// Probe `addr` using an injectable `TcpProbeFn` while enforcing `timeout`.
pub async fn probe_tcp_with(addr: &str, timeout: Duration, prober: &TcpProbeFn) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    let effective = if timeout.is_zero() {
        limits::ONLINE_PROBE_TIMEOUT
    } else {
        timeout
    };
    matches!(
        tokio::time::timeout(effective, prober(trimmed.to_string(), effective)).await,
        Ok(true)
    )
}

/// Expand `check_addr` into concrete `host:port` TCP probe endpoints:
/// - Empty or hostless input yields an empty list (`unknown` / `"none"`).
/// - `host:port` or `[ipv6]:port` yields that exact custom endpoint.
/// - Comma-separated entries (e.g. `10.0.0.5:22,10.0.0.5:445`) are probed in order.
/// - Bare host without `:port` expands to `DEFAULT_PROBE_PORTS`.
pub fn resolve_probe_targets(check_addr: &str) -> Vec<String> {
    let trimmed = check_addr.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut targets = Vec::new();
    for raw_part in trimmed.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }

        if let Some(rest) = part.strip_prefix('[') {
            if let Some((host_inner, port_str)) = rest.split_once("]:") {
                let host_inner = host_inner.trim();
                if !host_inner.is_empty()
                    && let Ok(port) = port_str.trim().parse::<u16>()
                    && port > 0
                {
                    targets.push(format!("[{host_inner}]:{port}"));
                }
            } else if let Some(host_inner) = rest.strip_suffix(']') {
                let host_inner = host_inner.trim();
                if !host_inner.is_empty() {
                    for &port in DEFAULT_PROBE_PORTS {
                        targets.push(format!("[{host_inner}]:{port}"));
                    }
                }
            }
            continue;
        }

        if let Some((host, port_str)) = part.rsplit_once(':') {
            if !host.contains(':') {
                let host = host.trim();
                if !host.is_empty()
                    && let Ok(port) = port_str.trim().parse::<u16>()
                    && port > 0
                {
                    targets.push(format!("{host}:{port}"));
                }
            } else {
                // Unbracketed IPv6 literal without port.
                for &port in DEFAULT_PROBE_PORTS {
                    targets.push(format!("[{part}]:{port}"));
                }
            }
        } else {
            for &port in DEFAULT_PROBE_PORTS {
                targets.push(format!("{part}:{port}"));
            }
        }
    }

    targets
}

/// Compute a device's online status according to WP-72 using the default TCP prober:
/// - `agent` mode uses the agent hub's 10-second heartbeat window;
/// - other modes use a bounded TCP connect probe on `check_addr` (if configured).
pub async fn check_device_status(
    device: &Device,
    hub: &AgentHub,
    probe_timeout: Duration,
) -> DeviceStatus {
    let prober = default_tcp_prober();
    check_device_status_with_prober(device, hub, probe_timeout, &prober).await
}

/// Compute a device's online status using an injectable `TcpProbeFn`.
pub async fn check_device_status_with_prober(
    device: &Device,
    hub: &AgentHub,
    probe_timeout: Duration,
    prober: &TcpProbeFn,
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

    let targets = resolve_probe_targets(&device.check_addr);
    if targets.is_empty() {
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

    let mut tcp_up = false;
    for target in &targets {
        if probe_tcp_with(target, timeout, prober).await {
            tcp_up = true;
            break;
        }
    }

    DeviceStatus {
        key: device.key.clone(),
        online: tcp_up,
        agent_online,
        method: "tcp".into(),
    }
}
