//! Per-device single-flight remote shutdown orchestrator (30s timeout).

pub mod agent;
pub mod http;
pub mod ssh;

use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::agent::hub::AgentHub;
use crate::model::{Action, Device, ShutdownMode, limits};
use crate::shutdown::ssh::SshExecFn;

/// Result of a successful shutdown dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShutdownOutcome {
    pub mode: ShutdownMode,
    pub action: Action,
    pub started: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub output: String,
}

/// Errors produced by remote shutdown orchestration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownError {
    NotConfigured(String),
    Busy,
    Timeout,
    AgentOffline,
    AgentAckTimeout,
    AgentRevoked,
    SshUnavailable,
    SshFailed(String),
    HttpInvalid(String),
    HttpFailed {
        status: Option<u16>,
        message: String,
    },
}

impl fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured(msg) => write!(f, "remote shutdown not configured: {msg}"),
            Self::Busy => write!(
                f,
                "a shutdown operation is already in progress for this device"
            ),
            Self::Timeout => write!(f, "remote shutdown timed out"),
            Self::AgentOffline => write!(f, "device agent is offline"),
            Self::AgentAckTimeout => write!(f, "device agent did not acknowledge within 10s"),
            Self::AgentRevoked => write!(f, "device agent credentials were revoked"),
            Self::SshUnavailable => {
                write!(f, "webterminal SSH module is not available in this build")
            }
            Self::SshFailed(msg) => write!(f, "SSH shutdown failed: {msg}"),
            Self::HttpInvalid(msg) => write!(f, "invalid HTTP shutdown configuration: {msg}"),
            Self::HttpFailed { message, .. } => write!(f, "HTTP shutdown failed: {message}"),
        }
    }
}

impl std::error::Error for ShutdownError {}

/// Coordinates single-flight execution and bounded 30-second timeouts per device.
pub struct ShutdownManager {
    in_flight: Arc<Mutex<HashSet<String>>>,
    timeout: Duration,
}

impl Default for ShutdownManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownManager {
    pub fn new() -> Self {
        Self::with_timeout(limits::SHUTDOWN_TIMEOUT)
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            timeout,
        }
    }

    /// Execute remote shutdown for `device` with single-flight protection and bounded timeout.
    pub async fn execute(
        &self,
        device: &Device,
        action: Action,
        hub: &AgentHub,
        ssh_exec: Option<&SshExecFn>,
    ) -> Result<ShutdownOutcome, ShutdownError> {
        if device.shutdown_mode == ShutdownMode::None {
            return Err(ShutdownError::NotConfigured(
                "device shutdownMode is none".into(),
            ));
        }

        // Acquire per-device single-flight lock without blocking concurrent callers.
        let _guard = self.acquire(&device.key)?;

        let fut = async {
            match device.shutdown_mode {
                ShutdownMode::None => Err(ShutdownError::NotConfigured(
                    "device shutdownMode is none".into(),
                )),
                ShutdownMode::Agent => agent::execute(hub, device, action).await,
                ShutdownMode::Ssh => ssh::execute(ssh_exec, device, action).await,
                ShutdownMode::Http => http::execute(device, action, self.timeout).await,
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| ShutdownError::Timeout)?
    }

    /// Returns true if a shutdown operation is currently running for `device_key`.
    pub fn is_busy(&self, device_key: &str) -> bool {
        self.in_flight
            .lock()
            .expect("shutdown lock poisoned")
            .contains(device_key)
    }

    fn acquire(&self, device_key: &str) -> Result<FlightGuard, ShutdownError> {
        let mut set = self.in_flight.lock().expect("shutdown lock poisoned");
        if !set.insert(device_key.to_string()) {
            return Err(ShutdownError::Busy);
        }
        Ok(FlightGuard {
            in_flight: Arc::clone(&self.in_flight),
            key: device_key.to_string(),
        })
    }
}

struct FlightGuard {
    in_flight: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.in_flight.lock() {
            set.remove(&self.key);
        }
    }
}

/// Truncate a UTF-8 string cleanly at `max_bytes`.
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shutdown::ssh::SshExecResult;

    #[tokio::test]
    async fn shutdown_mutex_per_device_30s() {
        let mgr = Arc::new(ShutdownManager::with_timeout(Duration::from_millis(120)));
        let hub = Arc::new(AgentHub::new());
        let dev = Device {
            key: "dev1".into(),
            name: "srv".into(),
            macs: vec!["AA:BB:CC:DD:EE:FF".into()],
            shutdown_mode: ShutdownMode::Ssh,
            shutdown_conn: "conn1".into(),
            shutdown_command: "poweroff".into(),
            ..Default::default()
        };

        let slow_exec: SshExecFn = Arc::new(|_req| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(SshExecResult {
                    exit_code: Some(0),
                    output: String::new(),
                    disconnected_after_send: false,
                })
            })
        });

        let mgr1 = Arc::clone(&mgr);
        let hub1 = Arc::clone(&hub);
        let dev1 = dev.clone();
        let exec1 = Arc::clone(&slow_exec);
        let first = tokio::spawn(async move {
            mgr1.execute(&dev1, Action::Shutdown, &hub1, Some(&exec1))
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        // Second concurrent call on the same device must fail immediately with Busy.
        let second = mgr
            .execute(&dev, Action::Shutdown, &hub, Some(&slow_exec))
            .await;
        assert_eq!(second, Err(ShutdownError::Busy));

        // First call hits the bounded timeout and releases the lock.
        let first_res = first.await.unwrap();
        assert_eq!(first_res, Err(ShutdownError::Timeout));
        assert!(!mgr.is_busy("dev1"));
    }
}
