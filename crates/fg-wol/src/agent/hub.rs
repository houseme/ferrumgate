//! Long-polling agent command hub with 10-second command TTL, ack-before-exec,
//! duplicate client rejection, and immediate token revocation.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::oneshot;

use crate::model::{Action, constant_time_eq, generate_cmd_id, limits};

/// Injectable clock for deterministic unit tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
}

/// Real wall clock backed by `SystemTime::now()`.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Result returned from a long-poll request (`POST /api/wol/public/agent/poll`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollResult {
    Noop,
    Command { id: String, action: Action },
}

impl PollResult {
    /// Format as the wire plain-text response (`noop` or `cmd <id> <action>`).
    pub fn to_wire_text(&self) -> String {
        match self {
            Self::Noop => "noop".to_string(),
            Self::Command { id, action } => format!("cmd {id} {action}"),
        }
    }
}

/// Errors returned by `AgentHub::poll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollError {
    /// Another machine is actively polling with the same device token.
    DuplicateClient,
    /// The device token was regenerated or shutdown mode was changed away from `agent`.
    Revoked,
}

impl fmt::Display for PollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateClient => {
                write!(
                    f,
                    "another agent client is already connected for this device"
                )
            }
            Self::Revoked => write!(f, "agent credentials revoked"),
        }
    }
}

impl std::error::Error for PollError {}

/// Errors returned by `AgentHub::send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// Agent is offline; commands are never queued for future boot.
    Offline,
    /// Another command is already awaiting acknowledgment for this device.
    Busy,
    /// Agent did not acknowledge the command within the 10-second validity window.
    AckTimeout,
    /// Device credentials were revoked while awaiting acknowledgment.
    Revoked,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offline => write!(f, "agent is offline"),
            Self::Busy => write!(f, "another command is already pending for this device"),
            Self::AckTimeout => write!(f, "agent did not acknowledge command within timeout"),
            Self::Revoked => write!(f, "agent credentials were revoked"),
        }
    }
}

impl std::error::Error for SendError {}

/// Live status snapshot of a device's agent connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    pub online: bool,
    pub connected: bool,
    pub client_id: Option<String>,
    pub last_seen: Option<String>,
}

struct ActivePoller {
    poll_id: u64,
    tx: oneshot::Sender<Result<PollResult, PollError>>,
}

struct PendingCommand {
    id: String,
    action: Action,
    expires_at: SystemTime,
    delivered: bool,
    ack_tx: Option<oneshot::Sender<Result<(), SendError>>>,
}

#[derive(Default)]
struct DeviceState {
    generation: u64,
    active_client_id: Option<String>,
    active_poller: Option<ActivePoller>,
    last_seen: Option<SystemTime>,
    pending_cmd: Option<PendingCommand>,
}

struct HubInner {
    next_poll_id: u64,
    devices: HashMap<String, DeviceState>,
}

/// Configurable timing parameters for `AgentHub`.
#[derive(Debug, Clone, Copy)]
pub struct AgentHubConfig {
    pub online_grace: Duration,
    pub ack_wait: Duration,
    pub cmd_ttl: Duration,
}

impl Default for AgentHubConfig {
    fn default() -> Self {
        Self {
            online_grace: limits::AGENT_ONLINE_GRACE,
            ack_wait: limits::AGENT_ACK_WAIT,
            cmd_ttl: limits::AGENT_CMD_TTL,
        }
    }
}

/// Central coordinator for WoL agent long-polling and power command dispatch.
pub struct AgentHub {
    inner: Arc<Mutex<HubInner>>,
    clock: Arc<dyn Clock>,
    config: AgentHubConfig,
}

impl Default for AgentHub {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentHub {
    pub fn new() -> Self {
        Self::with_clock_and_config(Arc::new(SystemClock), AgentHubConfig::default())
    }

    pub fn with_clock_and_config(clock: Arc<dyn Clock>, config: AgentHubConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HubInner {
                next_poll_id: 1,
                devices: HashMap::new(),
            })),
            clock,
            config,
        }
    }

    /// Return the current revocation generation for `device`.
    pub fn generation(&self, device: &str) -> u64 {
        let guard = self.inner.lock().expect("agent hub mutex poisoned");
        guard.devices.get(device).map(|d| d.generation).unwrap_or(0)
    }

    /// Long-poll for commands for `device` from `client_id` for up to `wait` (default 25s).
    pub async fn poll(
        &self,
        device: &str,
        client_id: &str,
        wait: Duration,
    ) -> Result<PollResult, PollError> {
        let generation = self.generation(device);
        self.poll_with_generation(device, client_id, wait, generation)
            .await
    }

    /// Long-poll while verifying that `device` has not been revoked since `expected_generation`.
    pub async fn poll_with_generation(
        &self,
        device: &str,
        client_id: &str,
        wait: Duration,
        expected_generation: u64,
    ) -> Result<PollResult, PollError> {
        let client_id = if client_id.trim().is_empty() {
            "default"
        } else {
            client_id.trim()
        };
        let now = self.clock.now();

        let (poll_id, rx) = {
            let mut guard = self.inner.lock().expect("agent hub mutex poisoned");
            let next_id = guard.next_poll_id;
            guard.next_poll_id = guard.next_poll_id.wrapping_add(1).max(1);

            let state = guard.devices.entry(device.to_string()).or_default();

            if state.generation != expected_generation {
                return Err(PollError::Revoked);
            }

            // Enforce single-device token exclusivity.
            if let Some(existing) = state.active_client_id.as_deref() {
                if existing != client_id {
                    let conflict = state.active_poller.is_some()
                        || Self::within_grace(state.last_seen, now, self.config.online_grace);
                    if conflict {
                        tracing::warn!(
                            device = %device,
                            existing_client = %existing,
                            incoming_client = %client_id,
                            "rejected concurrent WoL agent connection using the same token"
                        );
                        return Err(PollError::DuplicateClient);
                    }
                }
            }

            // Replace any stale active poller from the same client cleanly.
            if let Some(prev) = state.active_poller.take() {
                let _ = prev.tx.send(Ok(PollResult::Noop));
            }

            state.active_client_id = Some(client_id.to_string());
            state.last_seen = Some(now);

            // Check if a command was dispatched during the brief gap between polls.
            if let Some(pending) = state.pending_cmd.as_mut() {
                if now > pending.expires_at {
                    if let Some(expired) = state.pending_cmd.take() {
                        if let Some(ack_tx) = expired.ack_tx {
                            let _ = ack_tx.send(Err(SendError::AckTimeout));
                        }
                    }
                } else if !pending.delivered {
                    pending.delivered = true;
                    return Ok(PollResult::Command {
                        id: pending.id.clone(),
                        action: pending.action,
                    });
                }
            }

            let (tx, rx) = oneshot::channel();
            state.active_poller = Some(ActivePoller {
                poll_id: next_id,
                tx,
            });
            (next_id, rx)
        };

        // Ensure abrupt cancellation (e.g. HTTP client disconnect) clears active_poller.
        let mut drop_guard = PollDropGuard {
            inner: Arc::clone(&self.inner),
            device: device.to_string(),
            poll_id,
            armed: true,
        };

        let result = match tokio::time::timeout(wait, rx).await {
            Ok(Ok(res)) => {
                drop_guard.armed = false;
                let mut guard = self.inner.lock().expect("agent hub mutex poisoned");
                if let Some(state) = guard.devices.get_mut(device) {
                    if state.generation != expected_generation {
                        return Err(PollError::Revoked);
                    }
                    if state
                        .active_poller
                        .as_ref()
                        .is_some_and(|p| p.poll_id == poll_id)
                    {
                        state.active_poller = None;
                    }
                    if res.is_ok() {
                        state.last_seen = Some(self.clock.now());
                    }
                }
                res
            }
            Ok(Err(_)) | Err(_) => {
                drop_guard.armed = false;
                let mut guard = self.inner.lock().expect("agent hub mutex poisoned");
                if let Some(state) = guard.devices.get_mut(device) {
                    if state
                        .active_poller
                        .as_ref()
                        .is_some_and(|p| p.poll_id == poll_id)
                    {
                        state.active_poller = None;
                        state.last_seen = Some(self.clock.now());
                    }
                }
                Ok(PollResult::Noop)
            }
        };

        result
    }

    /// Acknowledge a pending command. Returns `true` only if `cmd_id` matches the active
    /// pending command and has not exceeded its 10-second TTL.
    pub async fn ack(&self, device: &str, cmd_id: &str) -> bool {
        self.ack_with_generation(device, cmd_id, self.generation(device))
    }

    /// Acknowledge using the revocation generation observed during authentication.
    pub fn ack_with_generation(&self, device: &str, cmd_id: &str, generation: u64) -> bool {
        let now = self.clock.now();
        let mut guard = self.inner.lock().expect("agent hub mutex poisoned");
        let Some(state) = guard.devices.get_mut(device) else {
            return false;
        };
        if state.generation != generation {
            return false;
        }

        let Some(pending) = state.pending_cmd.as_ref() else {
            return false;
        };

        if !constant_time_eq(&pending.id, cmd_id.trim()) {
            return false;
        }

        if now > pending.expires_at {
            if let Some(expired) = state.pending_cmd.take() {
                if let Some(ack_tx) = expired.ack_tx {
                    let _ = ack_tx.send(Err(SendError::AckTimeout));
                }
            }
            return false;
        }

        if let Some(acked) = state.pending_cmd.take()
            && let Some(ack_tx) = acked.ack_tx
            && ack_tx.send(Ok(())).is_ok()
        {
            state.last_seen = Some(now);
            return true;
        }
        false
    }

    /// Dispatch a power action to an online agent and wait up to 10 seconds for ack.
    /// Fails immediately with `SendError::Offline` if the agent is offline (never queues).
    pub async fn send(&self, device: &str, action: Action) -> Result<(), SendError> {
        let now = self.clock.now();
        let cmd_id = generate_cmd_id();

        let ack_rx = {
            let mut guard = self.inner.lock().expect("agent hub mutex poisoned");
            let Some(state) = guard.devices.get_mut(device) else {
                return Err(SendError::Offline);
            };

            // Purge expired pending command if any.
            if let Some(pending) = state.pending_cmd.as_ref() {
                if now > pending.expires_at {
                    if let Some(expired) = state.pending_cmd.take() {
                        if let Some(ack_tx) = expired.ack_tx {
                            let _ = ack_tx.send(Err(SendError::AckTimeout));
                        }
                    }
                } else {
                    return Err(SendError::Busy);
                }
            }

            let is_online = state.active_poller.is_some()
                || Self::within_grace(state.last_seen, now, self.config.online_grace);
            if !is_online {
                return Err(SendError::Offline);
            }

            let (ack_tx, ack_rx) = oneshot::channel();
            let expires_at = now
                .checked_add(self.config.cmd_ttl)
                .unwrap_or(SystemTime::UNIX_EPOCH);

            let mut delivered = false;
            if let Some(poller) = state.active_poller.take() {
                match poller.tx.send(Ok(PollResult::Command {
                    id: cmd_id.clone(),
                    action,
                })) {
                    Ok(()) => {
                        delivered = true;
                        state.last_seen = Some(now);
                    }
                    Err(_) => {
                        // Poller vanished; only remain online if within grace.
                        if !Self::within_grace(state.last_seen, now, self.config.online_grace) {
                            return Err(SendError::Offline);
                        }
                    }
                }
            }

            state.pending_cmd = Some(PendingCommand {
                id: cmd_id.clone(),
                action,
                expires_at,
                delivered,
                ack_tx: Some(ack_tx),
            });

            ack_rx
        };

        let result = match tokio::time::timeout(self.config.ack_wait, ack_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) | Err(_) => Err(SendError::AckTimeout),
        };

        if result.is_err() {
            let mut guard = self.inner.lock().expect("agent hub mutex poisoned");
            if let Some(state) = guard.devices.get_mut(device) {
                if state.pending_cmd.as_ref().is_some_and(|p| p.id == cmd_id) {
                    state.pending_cmd = None;
                }
            }
        }

        result
    }

    /// Return true if `device` has an active poller or polled within the 10-second grace window.
    pub fn online(&self, device: &str, now: SystemTime) -> bool {
        let guard = self.inner.lock().expect("agent hub mutex poisoned");
        let Some(state) = guard.devices.get(device) else {
            return false;
        };
        state.active_poller.is_some()
            || Self::within_grace(state.last_seen, now, self.config.online_grace)
    }

    /// Immediately disconnect any active agent and cancel pending commands for `device`.
    pub fn revoke_device(&self, device: &str) {
        let mut guard = self.inner.lock().expect("agent hub mutex poisoned");
        let state = guard.devices.entry(device.to_string()).or_default();
        state.generation = state.generation.wrapping_add(1);
        state.active_client_id = None;
        state.last_seen = None;
        if let Some(poller) = state.active_poller.take() {
            let _ = poller.tx.send(Err(PollError::Revoked));
        }
        if let Some(pending) = state.pending_cmd.take() {
            if let Some(ack_tx) = pending.ack_tx {
                let _ = ack_tx.send(Err(SendError::Revoked));
            }
        }
    }

    /// Snapshot status for a single device.
    pub fn status(&self, device: &str, now: SystemTime) -> AgentStatus {
        let guard = self.inner.lock().expect("agent hub mutex poisoned");
        let Some(state) = guard.devices.get(device) else {
            return AgentStatus {
                online: false,
                connected: false,
                client_id: None,
                last_seen: None,
            };
        };
        let connected = state.active_poller.is_some();
        let online =
            connected || Self::within_grace(state.last_seen, now, self.config.online_grace);
        let last_seen = state
            .last_seen
            .and_then(|t| OffsetDateTime::from(t).format(&Rfc3339).ok());
        AgentStatus {
            online,
            connected,
            client_id: state.active_client_id.clone(),
            last_seen,
        }
    }

    /// Snapshot statuses for a list of device keys.
    pub fn all_statuses<'a>(
        &self,
        device_keys: impl IntoIterator<Item = &'a str>,
        now: SystemTime,
    ) -> BTreeMap<String, AgentStatus> {
        device_keys
            .into_iter()
            .map(|k| (k.to_string(), self.status(k, now)))
            .collect()
    }

    fn within_grace(last_seen: Option<SystemTime>, now: SystemTime, grace: Duration) -> bool {
        let Some(last) = last_seen else {
            return false;
        };
        match now.duration_since(last) {
            Ok(elapsed) => elapsed <= grace,
            // Small backwards clock skew still counts as within grace.
            Err(_) => true,
        }
    }
}

struct PollDropGuard {
    inner: Arc<Mutex<HubInner>>,
    device: String,
    poll_id: u64,
    armed: bool,
}

impl Drop for PollDropGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(state) = guard.devices.get_mut(&self.device) {
                if state
                    .active_poller
                    .as_ref()
                    .is_some_and(|p| p.poll_id == self.poll_id)
                {
                    state.active_poller = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestClock {
        base: SystemTime,
        offset_ms: AtomicU64,
    }

    impl TestClock {
        fn new() -> Self {
            Self {
                base: SystemTime::now(),
                offset_ms: AtomicU64::new(0),
            }
        }

        fn advance(&self, dur: Duration) {
            self.offset_ms
                .fetch_add(dur.as_millis() as u64, Ordering::SeqCst);
        }
    }

    impl Clock for TestClock {
        fn now(&self) -> SystemTime {
            self.base + Duration::from_millis(self.offset_ms.load(Ordering::SeqCst))
        }
    }

    #[tokio::test]
    async fn hub_poll_noop_then_command() {
        let hub = Arc::new(AgentHub::new());
        // Short poll returns noop when no command arrives.
        let res = hub
            .poll("dev1", "host-a", Duration::from_millis(30))
            .await
            .unwrap();
        assert_eq!(res, PollResult::Noop);
        assert!(hub.online("dev1", SystemTime::now()));

        // Start a long-poll, then send a command and ack it.
        let hub_poll = Arc::clone(&hub);
        let poller = tokio::spawn(async move {
            hub_poll
                .poll("dev1", "host-a", Duration::from_secs(5))
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;

        let hub_send = Arc::clone(&hub);
        let sender = tokio::spawn(async move { hub_send.send("dev1", Action::Reboot).await });

        let poll_out = poller.await.unwrap().unwrap();
        let cmd_id = match poll_out {
            PollResult::Command { id, action } => {
                assert_eq!(action, Action::Reboot);
                id
            }
            PollResult::Noop => panic!("expected command"),
        };

        assert!(hub.ack("dev1", &cmd_id).await);
        sender.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn hub_command_requires_ack_within_10s() {
        let clock = Arc::new(TestClock::new());
        let hub = Arc::new(AgentHub::with_clock_and_config(
            clock.clone(),
            AgentHubConfig {
                online_grace: Duration::from_secs(10),
                ack_wait: Duration::from_millis(80),
                cmd_ttl: Duration::from_secs(10),
            },
        ));

        let hub_poll = Arc::clone(&hub);
        let poller = tokio::spawn(async move {
            hub_poll
                .poll("dev1", "host-a", Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        let hub_send = Arc::clone(&hub);
        let sender = tokio::spawn(async move { hub_send.send("dev1", Action::Shutdown).await });

        let cmd_id = match poller.await.unwrap().unwrap() {
            PollResult::Command { id, .. } => id,
            _ => panic!("expected command"),
        };

        // Advance clock beyond 10s TTL without acking.
        clock.advance(Duration::from_secs(11));
        assert!(!hub.ack("dev1", &cmd_id).await);
        assert_eq!(sender.await.unwrap(), Err(SendError::AckTimeout));
    }

    #[tokio::test]
    async fn hub_offline_send_fails_without_queueing() {
        let clock = Arc::new(TestClock::new());
        let hub = AgentHub::with_clock_and_config(clock.clone(), AgentHubConfig::default());

        // Never polled -> offline.
        assert_eq!(
            hub.send("dev1", Action::Shutdown).await,
            Err(SendError::Offline)
        );

        // Poll once, then let 11s pass so grace expires.
        let _ = hub.poll("dev1", "host-a", Duration::from_millis(10)).await;
        clock.advance(Duration::from_secs(11));
        assert!(!hub.online("dev1", clock.now()));
        assert_eq!(
            hub.send("dev1", Action::Shutdown).await,
            Err(SendError::Offline)
        );

        // When client comes back online later, it must NOT receive the failed command!
        let next = hub
            .poll("dev1", "host-a", Duration::from_millis(20))
            .await
            .unwrap();
        assert_eq!(next, PollResult::Noop);
    }

    #[tokio::test]
    async fn hub_same_token_second_machine_rejected() {
        let hub = Arc::new(AgentHub::new());
        let hub_a = Arc::clone(&hub);
        let poller_a = tokio::spawn(async move {
            hub_a
                .poll("dev1", "machine-a", Duration::from_millis(150))
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let err = hub
            .poll("dev1", "machine-b", Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err, PollError::DuplicateClient);

        assert_eq!(poller_a.await.unwrap().unwrap(), PollResult::Noop);
    }

    #[tokio::test]
    async fn hub_token_regenerate_disconnects_old() {
        let hub = Arc::new(AgentHub::new());
        let old_generation = hub.generation("dev1");
        let hub_poll = Arc::clone(&hub);
        let poller = tokio::spawn(async move {
            hub_poll
                .poll("dev1", "machine-a", Duration::from_secs(10))
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        hub.revoke_device("dev1");

        let res = poller.await.unwrap();
        assert_eq!(res, Err(PollError::Revoked));
        assert!(!hub.online("dev1", SystemTime::now()));

        let generation = hub.generation("dev1");
        let ((), result) = tokio::join!(
            biased;
            async {
                let command = hub
                    .poll_with_generation("dev1", "machine-b", Duration::from_secs(1), generation)
                    .await
                    .unwrap();
                let PollResult::Command { id, .. } = command else {
                    panic!("expected command for the new agent");
                };
                assert!(!hub.ack_with_generation("dev1", &id, old_generation));
                assert!(hub.ack_with_generation("dev1", &id, generation));
            },
            hub.send("dev1", Action::Shutdown),
        );
        assert_eq!(result, Ok(()));
    }
}
