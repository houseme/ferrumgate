//! SSH-based remote shutdown executor backed by `Deps.ssh_exec`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::magic::BoxFuture;
use crate::model::{Action, Device, ShutdownMode, limits};
use crate::shutdown::{ShutdownError, ShutdownOutcome, truncate_utf8};

/// Request passed to the Web Terminal SSH provider (`Deps.ssh_exec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshExecRequest {
    pub conn_key: String,
    pub command: String,
}

/// Outcome reported by `Deps.ssh_exec`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshExecResult {
    pub exit_code: Option<i32>,
    pub output: String,
    /// True when the remote SSH transport closed after the command was sent
    /// (typical when a host powers off or reboots immediately).
    pub disconnected_after_send: bool,
}

/// Injectable SSH execution function supplied via `Deps`.
pub type SshExecFn =
    Arc<dyn Fn(SshExecRequest) -> BoxFuture<'static, anyhow::Result<SshExecResult>> + Send + Sync>;

/// Summary of an SSH connection offered by Web Terminal for `GET /api/wol/ssh-targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshTarget {
    pub key: String,
    pub name: String,
    pub host: String,
    pub port: u16,
}

/// Injectable SSH target lister supplied via `Deps`.
pub type ListSshTargetsFn =
    Arc<dyn Fn() -> BoxFuture<'static, anyhow::Result<Vec<SshTarget>>> + Send + Sync>;

pub async fn execute(
    ssh_exec: Option<&SshExecFn>,
    device: &Device,
    action: Action,
) -> Result<ShutdownOutcome, ShutdownError> {
    let exec = ssh_exec.ok_or(ShutdownError::SshUnavailable)?;
    if device.shutdown_conn.trim().is_empty() || device.shutdown_command.trim().is_empty() {
        return Err(ShutdownError::NotConfigured(
            "SSH connection and command must be configured".into(),
        ));
    }

    let req = SshExecRequest {
        conn_key: device.shutdown_conn.clone(),
        command: device.shutdown_command.clone(),
    };

    // Every invocation calls `exec` directly, creating a fresh SSH session per WP-72.
    let res = exec(req)
        .await
        .map_err(|err| ShutdownError::SshFailed(err.to_string()))?;

    let output = truncate_utf8(&res.output, limits::HTTP_OUTPUT_LIMIT);

    // Mid-shutdown disconnect after sending the command counts as shutdown initiated.
    if res.disconnected_after_send || res.exit_code == Some(0) {
        return Ok(ShutdownOutcome {
            mode: ShutdownMode::Ssh,
            action,
            started: true,
            status_code: None,
            output,
        });
    }

    let code_desc = res
        .exit_code
        .map(|c| format!("exit status {c}"))
        .unwrap_or_else(|| "unknown exit status".into());
    let detail = if output.is_empty() {
        code_desc
    } else {
        format!("{code_desc}: {output}")
    };
    Err(ShutdownError::SshFailed(detail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn ssh_device() -> Device {
        Device {
            key: "dev1".into(),
            name: "srv".into(),
            macs: vec!["AA:BB:CC:DD:EE:FF".into()],
            shutdown_mode: ShutdownMode::Ssh,
            shutdown_conn: "conn-1".into(),
            shutdown_command: "sudo poweroff".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn shutdown_ssh_exec_per_call() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let exec: SshExecFn = Arc::new(move |req| {
            let calls_ref = Arc::clone(&calls_ref);
            Box::pin(async move {
                assert_eq!(req.conn_key, "conn-1");
                assert_eq!(req.command, "sudo poweroff");
                calls_ref.fetch_add(1, Ordering::SeqCst);
                Ok(SshExecResult {
                    exit_code: Some(0),
                    output: "shutting down".into(),
                    disconnected_after_send: false,
                })
            })
        });

        let dev = ssh_device();
        let r1 = execute(Some(&exec), &dev, Action::Shutdown).await.unwrap();
        let r2 = execute(Some(&exec), &dev, Action::Shutdown).await.unwrap();
        assert!(r1.started && r2.started);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn shutdown_ssh_disconnect_before_exit_counts_as_started() {
        let exec: SshExecFn = Arc::new(|_req| {
            Box::pin(async move {
                Ok(SshExecResult {
                    exit_code: None,
                    output: "Connection closed by remote host".into(),
                    disconnected_after_send: true,
                })
            })
        });

        let dev = ssh_device();
        let outcome = execute(Some(&exec), &dev, Action::Shutdown).await.unwrap();
        assert!(outcome.started);
        assert_eq!(outcome.mode, ShutdownMode::Ssh);
    }

    #[tokio::test]
    async fn shutdown_ssh_without_provider_fails() {
        let dev = ssh_device();
        let err = execute(None, &dev, Action::Shutdown).await.unwrap_err();
        assert_eq!(err, ShutdownError::SshUnavailable);
    }
}
