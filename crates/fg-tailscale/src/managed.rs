use std::{num::NonZeroU32, sync::Arc, time::SystemTime};

use anyhow::Result;
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_proc::{ManagedProcess, ObservedRestartError, PinnedExecutable, ProcessStatus};
use tokio::sync::watch;

use crate::FileConfig;

/// A trusted, startup-configured daemon using private, persistent local state.
pub struct ManagedInstance {
    process: ManagedProcess,
    paused: watch::Sender<bool>,
    program_snapshot: Option<PinnedExecutable>,
    #[cfg(unix)]
    _state_lease: std::fs::File,
}

impl ManagedInstance {
    #[cfg(unix)]
    pub(crate) fn prepare(store: &ConfigStore, config: FileConfig) -> Result<Self> {
        use std::{
            fs,
            os::unix::fs::{FileTypeExt as _, MetadataExt as _},
            path::Path,
        };

        use anyhow::{Context as _, ensure};
        use fg_proc::{Owner, Spec, resolve::trusted_executable};

        use crate::{ExitNodeRole, MODULE_ID, args, model::limits};

        let mut enabled = config
            .instances
            .into_iter()
            .filter(|instance| instance.enable);
        let instance = enabled
            .next()
            .context("managed Tailscale requires one enabled instance")?;
        ensure!(
            enabled.next().is_none(),
            "managed Tailscale supports one enabled instance"
        );
        ensure!(
            instance.managed
                && instance.userspace
                && instance.auth_key.is_empty()
                && instance.login_server.is_empty()
                && instance.advertise_routes.is_empty()
                && instance.exit_node == ExitNodeRole::None
                && instance.exit_node_target.is_empty()
                && instance.socks5.is_empty()
                && instance.fixed_port.is_none()
                && instance.socket.is_empty()
                && instance.state_dir.is_empty()
                && instance.extra_args.is_empty()
                && instance.extra_env.is_empty(),
            "managed Tailscale requires userspace daemon settings without login or forwarding options",
        );
        ensure!(
            !instance.key.is_empty()
                && instance.key.len() <= limits::NAME_MAX_CHARS
                && instance
                    .key
                    .bytes()
                    .all(|byte| { byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') }),
            "invalid managed Tailscale instance key",
        );
        let configured = Path::new(config.settings.program_path.trim());
        let program_snapshot = config
            .settings
            .program_sha256
            .as_deref()
            .map(|digest| PinnedExecutable::prepare(configured, store.dir(), "tailscaled", digest))
            .transpose()?;
        let executable = match &program_snapshot {
            Some(snapshot) => snapshot.path().to_path_buf(),
            None => trusted_executable(configured, store.dir())
                .context("validate managed Tailscale programPath")?,
        };
        let owner = store.dir().metadata()?.uid();
        let base = store.data_dir(MODULE_ID)?;
        let state_dir = base.join(&instance.key);
        for directory in [&base, &state_dir] {
            match fs::symlink_metadata(directory) {
                Ok(metadata) => ensure!(
                    metadata.is_dir() && metadata.uid() == owner,
                    "managed Tailscale state path must be an owned directory",
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("check managed Tailscale directory"),
            }
            fg_core::fsperm::mkdir_all(directory, 0o700)
                .context("secure managed Tailscale directory")?;
        }
        let lease = fs::File::open(&state_dir).context("open managed Tailscale state directory")?;
        lease
            .try_lock()
            .context("managed Tailscale state is already in use")?;
        for file in [args::STATE_FILE, args::SOCKET_FILE] {
            match fs::symlink_metadata(state_dir.join(file)) {
                Ok(metadata) if file == args::STATE_FILE => ensure!(
                    metadata.is_file()
                        && metadata.uid() == owner
                        && metadata.nlink() == 1
                        && metadata.mode() & 0o077 == 0,
                    "managed Tailscale requires a private state file",
                ),
                Ok(metadata) => ensure!(
                    metadata.file_type().is_socket() && metadata.uid() == owner,
                    "managed Tailscale requires an owned Unix control socket",
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("check managed Tailscale state"),
            }
        }

        let mut spec = Spec::new(Owner::new(MODULE_ID, &instance.key), executable);
        // Relative socket and state names also work in long private directory paths.
        spec.args = args::daemon_args(&instance, Path::new("."));
        spec.args.push("--no-logs-no-support".into());
        spec.cwd = Some(state_dir);
        spec.clear_env = true;
        Ok(Self {
            process: ManagedProcess::new(spec),
            paused: watch::channel(false).0,
            program_snapshot,
            _state_lease: lease,
        })
    }

    #[cfg(not(unix))]
    pub(crate) fn prepare(_store: &ConfigStore, _config: FileConfig) -> Result<Self> {
        anyhow::bail!("managed Tailscale requires a Unix control socket");
    }

    pub fn status(&self) -> ProcessStatus {
        self.process.status()
    }

    /// Returns process metadata and its matching start time from one supervisor snapshot.
    pub fn observed_status(&self) -> (ProcessStatus, Option<SystemTime>) {
        self.process.observed_status()
    }

    /// Restarts the observed daemon from its verified program and loaded settings.
    ///
    /// # Errors
    /// Returns an error for a stale observation, an unpinned program, blocked outbound,
    /// a paused or draining supervisor, or a failed restart.
    pub async fn restart_observed(
        &self,
        pid: NonZeroU32,
        since: SystemTime,
        mut outbound: watch::Receiver<Arc<Settings>>,
    ) -> Result<(), ObservedRestartError> {
        if self.program_snapshot.is_none() {
            return Err(ObservedRestartError::Stale);
        }
        let mut paused = self.paused.subscribe();
        // The effective supervisor policy may still be catching up to these channels.
        tokio::select! {
            biased;
            _ = outbound.wait_for(|settings| settings.restrict_outbound) => Err(ObservedRestartError::Unavailable),
            _ = paused.wait_for(|paused| *paused) => Err(ObservedRestartError::Unavailable),
            result = self.process.restart_observed(pid, since) => result,
        }
    }

    /// Whether this process retains a verified copy for the startup program pin.
    pub fn program_pin_configured(&self) -> bool {
        self.program_snapshot.is_some()
    }

    /// Reports the requested pause state for the current fgate process.
    pub fn paused(&self) -> bool {
        *self.paused.borrow()
    }

    /// Requests a pause or resume. This never overrides global outbound policy.
    pub fn set_paused(&self, paused: bool) {
        self.paused.send_if_modified(|current| {
            if *current == paused {
                return false;
            }
            *current = paused;
            true
        });
    }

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
                result = &mut process => {
                    result?;
                    return Ok(());
                }
                changed = outbound.changed() => changed,
                changed = paused.changed() => changed,
            };
            if changed.is_err() {
                // Closing the source has the same fail-closed behavior as
                // passing it directly to ManagedProcess.
                drop(effective);
                process.await?;
                return Ok(());
            }
            let paused = *paused.borrow_and_update();
            let settings = outbound.borrow_and_update().clone();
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

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt as _, symlink},
    };

    use super::*;
    use crate::{CONFIG_NAME, TailscaleInventory, args::STATE_FILE};

    #[tokio::test]
    async fn managed_program_pin_rejects_mismatch_before_creating_state() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let program = store.dir().join("tailscaled");
        fs::write(&program, b"fixture")?;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
        let mut config: FileConfig = serde_json::from_value(serde_json::json!({
            "manageInstance": true,
            "settings": {"programPath": program, "programSha256": "0".repeat(64)},
            "instances": [{"key": "fixture", "enable": true}],
        }))?;
        let Err(error) = ManagedInstance::prepare(&store, config.clone()) else {
            panic!("accepted a Tailscale executable with a different digest");
        };
        assert!(error.to_string().contains("does not match programSha256"));
        assert!(!store.dir().join(CONFIG_NAME).exists());
        assert_eq!(fs::read_dir(store.dir())?.count(), 1);

        config.settings.program_sha256 = None;
        let unpinned = ManagedInstance::prepare(&store, config)?;
        assert!(!unpinned.program_pin_configured());
        let (_outbound, subscription) = watch::channel(Arc::new(Settings::default()));
        assert_eq!(
            unpinned
                .restart_observed(NonZeroU32::MIN, SystemTime::UNIX_EPOCH, subscription)
                .await,
            Err(ObservedRestartError::Stale)
        );
        Ok(())
    }

    #[test]
    fn managed_state_rejects_concurrent_and_linked_access() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let program = directory.path().join("tailscaled");
        fs::write(&program, b"fixture")?;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
        store.save(
            CONFIG_NAME,
            &serde_json::json!({
                "manageInstance": true,
                "settings": {"programPath": program},
                "instances": [{"key": "012345abcdef", "name": "fixture", "enable": true}],
            }),
        )?;
        let first = TailscaleInventory::prepare(&store)?;
        assert!(first.as_ref().is_some_and(|(_, runtime)| runtime.is_some()));
        let Err(error) = TailscaleInventory::prepare(&store) else {
            panic!("accepted a second runtime for the same state directory");
        };
        assert!(error.to_string().contains("already in use"));
        drop(first);
        let target = directory.path().join("unrelated-state");
        fs::write(&target, b"original bytes")?;
        let state = store
            .data_dir(CONFIG_NAME)?
            .join("012345abcdef")
            .join(STATE_FILE);
        symlink(&target, &state)?;
        let Err(error) = TailscaleInventory::prepare(&store) else {
            panic!("accepted a symlink as managed Tailscale state");
        };
        assert!(error.to_string().contains("private state file"));
        assert_eq!(fs::read(&target)?, b"original bytes");
        Ok(())
    }
}
