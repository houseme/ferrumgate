use std::{net::SocketAddr, path::Path, sync::Arc};

use anyhow::{Context as _, Result, ensure};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_proc::{ManagedProcess, Owner, ProcessStatus, Spec, resolve::trusted_executable};
use tokio::sync::watch;

use crate::{FileConfig, MODULE_ID, args, model::limits};

/// The startup-configured userspace peer and its process-local pause intent.
pub struct ManagedInstance {
    process: ManagedProcess,
    paused: watch::Sender<bool>,
}

impl ManagedInstance {
    /// Current supervisor state, including the actual child PID when running.
    pub fn status(&self) -> ProcessStatus {
        self.process.status()
    }

    /// Requested pause state for this FerrumGate process.
    pub fn paused(&self) -> bool {
        *self.paused.borrow()
    }

    /// Set pause intent without overriding the live outbound restriction.
    pub fn set_paused(&self, paused: bool) {
        self.paused.send_if_modified(|current| {
            if *current == paused {
                return false;
            }
            *current = paused;
            true
        });
    }

    /// Run the existing supervisor while combining pause intent and outbound policy.
    pub async fn run(
        &self,
        mut outbound: watch::Receiver<Arc<Settings>>,
        drain: watch::Receiver<bool>,
    ) -> Result<()> {
        if outbound.has_changed().is_err() {
            return Ok(());
        }
        let mut paused = self.paused.subscribe();
        let initial = effective_outbound(
            outbound.borrow_and_update().clone(),
            *paused.borrow_and_update(),
        );
        let (effective, process_outbound) = watch::channel(initial);
        let process = self.process.run(process_outbound, drain);
        tokio::pin!(process);
        loop {
            let changed = tokio::select! {
                result = &mut process => return result.map_err(Into::into),
                changed = outbound.changed() => changed,
                changed = paused.changed() => changed,
            };
            if changed.is_err() {
                // Close the supervisor's policy channel so it stops fail-closed.
                drop(effective);
                return process.await.map_err(Into::into);
            }
            let settings = outbound.borrow_and_update().clone();
            let paused = *paused.borrow_and_update();
            effective.send_replace(effective_outbound(settings, paused));
        }
    }
}

fn effective_outbound(mut settings: Arc<Settings>, paused: bool) -> Arc<Settings> {
    if paused && !settings.restrict_outbound {
        Arc::make_mut(&mut settings).restrict_outbound = true;
    }
    settings
}

pub(crate) fn prepare(store: &ConfigStore, config: FileConfig) -> Result<ManagedInstance> {
    let mut enabled = config
        .instances
        .into_iter()
        .filter(|instance| instance.enable);
    let instance = enabled
        .next()
        .context("managed NetBird requires one enabled peer")?;
    ensure!(
        enabled.next().is_none()
            && instance.managed
            && instance.userspace
            && !instance.accept_routes
            && !instance.routing_peer
            && instance.extra_args.is_empty()
            && instance.extra_env.is_empty()
            && instance.state_dir.is_empty()
            && instance.control_addr.is_empty(),
        "managed NetBird requires one userspace peer with isolated state and fixed arguments",
    );
    ensure!(
        !instance.key.is_empty()
            && instance.key.len() <= limits::NAME_MAX_CHARS
            && instance
                .key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "invalid managed NetBird peer key",
    );
    ensure!(
        !instance.setup_key.is_empty()
            && instance.setup_key != crate::model::MASK
            && instance.setup_key.len() <= 1024
            && instance
                .setup_key
                .bytes()
                .all(|byte| byte.is_ascii_graphic()),
        "managed NetBird requires a setup key",
    );
    ensure!(
        instance.socks5.is_empty()
            || instance
                .socks5
                .parse::<SocketAddr>()
                .is_ok_and(|address| address.ip().is_loopback() && address.port() != 0),
        "managed NetBird SOCKS5 requires an explicit loopback address",
    );

    let management_url = if instance.management_url.is_empty() {
        None
    } else {
        let url = url::Url::parse(&instance.management_url)
            .map_err(|_| anyhow::anyhow!("invalid managed NetBird management URL"))?;
        ensure!(
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none(),
            "managed NetBird requires an HTTPS management origin",
        );
        Some(url)
    };
    let executable =
        trusted_executable(Path::new(config.settings.program_path.trim()), store.dir())
            .context("validate managed NetBird programPath")?;
    let base = store.data_dir(MODULE_ID)?;
    let state = base.join(&instance.key);
    for directory in [&base, &state] {
        match std::fs::symlink_metadata(directory) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "managed NetBird state path must be a directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("check managed NetBird state directory"),
        }
        fg_core::fsperm::mkdir_all(directory, 0o700)
            .context("create managed NetBird state directory")?;
    }

    // Foreground mode owns login and reconnection in the same supervised process.
    let mut spec = Spec::new(Owner::new(MODULE_ID, &instance.key), executable);
    spec.clear_env = true;
    spec.cwd = Some(state.clone());
    spec.args = [
        "up",
        "--foreground-mode",
        "--log-file",
        "console",
        "--config",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    spec.args.push(state.join("default.json").into_os_string());
    spec.args.extend(
        [
            "--disable-dns",
            "--disable-client-routes",
            "--disable-server-routes",
            "--block-inbound",
        ]
        .into_iter()
        .map(std::ffi::OsString::from),
    );
    if let Some(url) = management_url {
        spec.args.push(format!("--management-url={url}").into());
    }
    spec.env = args::daemon_env(&instance, &state);
    spec.env.extend(args::up_env(&instance));
    if instance.socks5.is_empty() {
        spec.env
            .push(("NB_NETSTACK_SKIP_PROXY".into(), "true".into()));
    }
    Ok(ManagedInstance {
        process: ManagedProcess::new(spec),
        paused: watch::channel(false).0,
    })
}
