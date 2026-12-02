//! The `journal` source (WP-52 §3.3): follows systemd units with
//! `journalctl -f -u <unit>` (one process per jail, units as argv — no
//! shell involved), feeding standard output into the engine. The reader
//! restarts with the same backoff as the command source; unavailable
//! journald (containers) keeps retrying in the background.

use std::{path::Path, process::Stdio, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt},
    process::Command,
    task::AbortHandle,
};

use super::{JailEngine, command_source};

/// Spawns a reader with the production backoff; `units` is the
/// newline-joined target of a journal jail.
pub fn spawn(engine: Arc<JailEngine>, jail_key: &str, units: &str) -> AbortHandle {
    spawn_with(
        engine,
        jail_key,
        units,
        command_source::RETRY_BACKOFF,
        command_source::MAX_BACKOFF,
    )
}

/// Spawns a reader with explicit backoff knobs (tests).
pub fn spawn_with(
    engine: Arc<JailEngine>,
    jail_key: &str,
    units: &str,
    base: Duration,
    max: Duration,
) -> AbortHandle {
    tokio::spawn(run(
        engine,
        jail_key.to_owned(),
        super::split_lines(units),
        base,
        max,
    ))
    .abort_handle()
}

pub(crate) async fn run(
    engine: Arc<JailEngine>,
    jail_key: String,
    units: Vec<String>,
    base: Duration,
    max: Duration,
) {
    let mut attempt = 0u32;
    loop {
        let started = std::time::Instant::now();
        if let Err(error) = run_once(Path::new("journalctl"), &jail_key, &units, &engine).await {
            tracing::warn!(module = "guard", jail = %jail_key, %error, "journalctl exited");
        }
        if started.elapsed() >= max {
            attempt = 0;
        }
        attempt = attempt.saturating_add(1);
        tokio::time::sleep(command_source::retry_backoff(attempt, base, max)).await;
    }
}

/// One `journalctl -f -n 0 -u …` run until it exits; `-n 0` means only
/// entries written after the attach (no history replay).
async fn run_once(
    program: &Path,
    jail_key: &str,
    units: &[String],
    engine: &JailEngine,
) -> anyhow::Result<()> {
    if units.is_empty() {
        anyhow::bail!("journal jail without units");
    }
    let mut command = Command::new(program);
    command.arg("-f").arg("-n").arg("0");
    for unit in units {
        command.arg("-u").arg(unit);
    }
    let mut child = command
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| anyhow::anyhow!("spawning journalctl failed: {error}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("journalctl has no stdout"))?;
    let mut reader = tokio::io::BufReader::new(stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut reader)
            .take((super::tail::MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
            .await?;
        if read == 0 {
            break;
        }
        anyhow::ensure!(
            read <= super::tail::MAX_LINE_BYTES,
            "journal record exceeds the size limit"
        );
        let line = String::from_utf8_lossy(&line);
        engine.on_line(jail_key, line.trim_end_matches(['\r', '\n']));
    }
    let status = child.wait().await?;
    anyhow::bail!("journalctl exited with status {status}")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::bans::GuardService;
    use crate::jail::JailEngine;
    use crate::jail::validate::normalize_jail;
    use crate::jail::{Jail, JailSource};
    use crate::model::{FileConfig, Settings};
    use fg_core::events::EventBus;
    use fg_net::banlist::system_clock;

    #[tokio::test]
    async fn journal_reader_passes_units_as_arguments_and_counts_new_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("journalctl");
        std::fs::write(
            &fake,
            "#!/bin/sh\n[ \"$*\" = '-f -n 0 -u ssh.service' ] || exit 2\nprintf 'Failed password for root from 203.0.113.80\\n'\nexit 0\n",
        )
        .expect("write fake journalctl");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let service = GuardService::open_memory(&Settings::default(), EventBus::default());
        let engine = Arc::new(JailEngine::new(service, system_clock()));
        let jail = normalize_jail(Jail {
            key: "bbaaccddeeff".to_owned(),
            name: "sshj".to_owned(),
            enable: true,
            source: JailSource::Journal,
            target: "ssh.service".to_owned(),
            filter: "Failed password .* from <HOST>".to_owned(),
            max_retry: 1,
            ..Jail::default()
        });
        engine
            .reload(&FileConfig {
                settings: Settings::default(),
                jails: vec![jail],
            })
            .expect("reload");
        let error = run_once(&fake, "bbaaccddeeff", &["ssh.service".into()], &engine)
            .await
            .expect_err("a finite fixture exits");
        assert!(error.to_string().contains("exit status: 0"));
        assert!(engine.service().is_banned("203.0.113.80".parse().unwrap()));
    }
}
