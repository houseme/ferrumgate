//! Command execution (WP-62 §3.3): run the task's shell command through
//! `sh -c` (a temporary `.bat` through `cmd /C` on Windows) with the task
//! name injected into the environment, a fixed timeout and a merged output
//! summary truncated to `limits::OUTPUT_MAX_CHARS`.
//!
//! The command string is user configuration and executed verbatim; access
//! to this module's write scope is the authorization boundary (WP-62 §8).

use std::io;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Child;
use tokio_util::sync::CancellationToken;

use crate::model::limits;

use super::{Outcome, truncate_output};

// This many bytes is enough to determine the retained character prefix even
// when every character takes four bytes or the input contains invalid UTF-8.
const OUTPUT_PREFIX_BYTES: usize = limits::OUTPUT_MAX_CHARS * 4;

/// Environment injected into every command run: the literal `taskName`
/// plus its uppercase form with the FerrumGate prefix (upstream used
/// `GATELY_`; migration notes live in `docs/EXECUTION.md`).
pub fn env_pairs(task_name: &str) -> [(&'static str, &str); 2] {
    [("taskName", task_name), ("FERRUMGATE_TASKNAME", task_name)]
}

/// Runs `command` via `sh -c` with the task environment, aborting after
/// `timeout` or when `cancel` fires. Both pipes are drained concurrently with
/// bounded capture. Dropping the run kills the child and, on Unix, its group.
pub async fn run(
    command: &str,
    task_name: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Outcome {
    let canceled = || Outcome {
        success: false,
        output: "任务在模块关闭时被终止".into(),
    };
    if cancel.is_cancelled() {
        return canceled();
    }
    let mut process = match spawn(command, task_name).await {
        Ok(child) => CommandChild(child),
        Err(error) => {
            return Outcome {
                success: false,
                output: format!("启动命令失败：{error}"),
            };
        }
    };
    let stdout = process.0.stdout.take().expect("piped command stdout");
    let stderr = process.0.stderr.take().expect("piped command stderr");
    let waited = tokio::time::timeout(timeout, async {
        let (stdout, stderr) = tokio::try_join!(drain_output(stdout), drain_output(stderr))?;
        // Keep the PID reserved while a descendant still holds either pipe.
        let status = process.0.wait().await?;
        Ok::<_, io::Error>((status, stdout, stderr))
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            #[cfg(unix)]
            {
                process.kill_group();
                let _ = tokio::time::timeout(Duration::from_secs(2), process.0.wait()).await;
            }
            canceled()
        },
        result = waited => match result {
            Ok(Ok((status, stdout, stderr))) => Outcome {
                success: status.success(),
                output: truncate_output(&merged_output(&stdout, &stderr)),
            },
            Ok(Err(error)) => Outcome {
                success: false,
                output: format!("等待命令退出失败：{error}"),
            },
            Err(_) => Outcome {
                success: false,
                output: format!("命令超时（超过 {} 秒），已终止", timeout.as_secs().max(1)),
            },
        },
    }
}

async fn drain_output(mut pipe: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut prefix = Vec::new();
    (&mut pipe)
        .take(OUTPUT_PREFIX_BYTES as u64)
        .read_to_end(&mut prefix)
        .await?;
    tokio::io::copy(&mut pipe, &mut tokio::io::sink()).await?;
    Ok(prefix)
}

struct CommandChild(Child);

#[cfg(unix)]
impl CommandChild {
    fn kill_group(&self) {
        use rustix::process::{Pid, Signal, kill_process_group};

        // Child::id returns None after wait has reaped it. Signal the group
        // only while the direct child still reserves the process-group ID.
        if let Some(pid) = self
            .0
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
        {
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }
}

#[cfg(unix)]
impl Drop for CommandChild {
    fn drop(&mut self) {
        self.kill_group();
    }
}

fn merged_output(stdout: &[u8], stderr: &[u8]) -> String {
    let mut merged = String::from_utf8_lossy(stdout).into_owned();
    let stderr = String::from_utf8_lossy(stderr);
    if !stderr.is_empty() {
        if !merged.is_empty() && !merged.ends_with('\n') {
            merged.push('\n');
        }
        merged.push_str(&stderr);
    }
    merged
}

#[cfg(unix)]
async fn spawn(command: &str, task_name: &str) -> std::io::Result<tokio::process::Child> {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg(command).process_group(0);
    apply_env(&mut cmd, task_name);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd.spawn()
}

#[cfg(windows)]
async fn spawn(command: &str, task_name: &str) -> std::io::Result<tokio::process::Child> {
    // Upstream runs commands through a temporary .bat on Windows; the
    // script is removed again once the child handle exists.
    let path = std::env::temp_dir().join(format!("ferrumgate-cron-{}.bat", std::process::id()));
    std::fs::write(&path, format!("@echo off\r\n{command}\r\n"))?;
    let mut cmd = tokio::process::Command::new("cmd");
    cmd.arg("/C").arg(&path);
    apply_env(&mut cmd, task_name);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let spawned = cmd.spawn();
    let _ = std::fs::remove_file(&path);
    spawned
}

fn apply_env(cmd: &mut tokio::process::Command, task_name: &str) {
    for (name, value) in env_pairs(task_name) {
        cmd.env(name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn command_capture_retains_only_the_byte_prefix() {
        let output = "😀".repeat(limits::OUTPUT_MAX_CHARS + 50_000);
        let mut pipe = output.as_bytes();
        let prefix = drain_output(&mut pipe).await.unwrap();
        assert_eq!(prefix.len(), OUTPUT_PREFIX_BYTES);
        assert!(pipe.is_empty());
        assert_eq!(
            truncate_output(&String::from_utf8_lossy(&prefix)),
            "😀".repeat(limits::OUTPUT_MAX_CHARS)
        );
    }

    #[test]
    fn command_output_truncated_4000() {
        let long = "x".repeat(limits::OUTPUT_MAX_CHARS + 500);
        let truncated = truncate_output(&long);
        assert_eq!(truncated.chars().count(), limits::OUTPUT_MAX_CHARS);
        assert_eq!(truncate_output("short"), "short");
        // Multi-byte characters are cut at char boundaries.
        let wide = "汉".repeat(limits::OUTPUT_MAX_CHARS + 10);
        let truncated = truncate_output(&wide);
        assert_eq!(truncated.chars().count(), limits::OUTPUT_MAX_CHARS);
        assert!(truncated.ends_with('汉'));
    }

    #[test]
    fn command_env_has_task_name_pairs() {
        let pairs = env_pairs("备份");
        assert_eq!(pairs[0], ("taskName", "备份"));
        assert_eq!(pairs[1], ("FERRUMGATE_TASKNAME", "备份"));
    }
}
