//! Agent-based remote shutdown executor.

use crate::agent::hub::{AgentHub, SendError};
use crate::model::{Action, Device, ShutdownMode};
use crate::shutdown::{ShutdownError, ShutdownOutcome};

pub async fn execute(
    hub: &AgentHub,
    device: &Device,
    action: Action,
) -> Result<ShutdownOutcome, ShutdownError> {
    hub.send(&device.key, action)
        .await
        .map(|()| ShutdownOutcome {
            mode: ShutdownMode::Agent,
            action,
            started: true,
            status_code: None,
            output: String::new(),
        })
        .map_err(|err| match err {
            SendError::Offline => ShutdownError::AgentOffline,
            SendError::Busy => ShutdownError::Busy,
            SendError::AckTimeout => ShutdownError::AgentAckTimeout,
            SendError::Revoked => ShutdownError::AgentRevoked,
        })
}
