use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Context as _, Result, ensure};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_proc::{
    ManagedProcess, ObservedRestartError, Owner, PinnedExecutable, ProcessStatus, Spec,
    resolve::trusted_executable,
};
use tokio::sync::watch;

use crate::{
    ExitNodeRole, FileConfig, MODULE_ID, VipMode, args::PORTAL_WHITELIST, model,
    runtime::CORE_PROGRAM,
};

/// The startup-configured userspace peer and its process-local pause intent.
pub struct ManagedInstance {
    process: ManagedProcess,
    paused: watch::Sender<bool>,
    program_snapshot: Option<PinnedExecutable>,
}

impl ManagedInstance {
    /// Current supervisor state, including the actual child PID when running.
    pub fn status(&self) -> ProcessStatus {
        self.process.status()
    }

    /// Returns process metadata and the matching start time from a single snapshot.
    pub fn observed_status(&self) -> (ProcessStatus, Option<SystemTime>) {
        self.process.observed_status()
    }

    /// Restarts the observed process from its verified program and loaded settings.
    ///
    /// # Errors
    /// Returns an error for stale identity, an unpinned executable, blocked outbound,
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

    /// Requested pause state for the current FerrumGate process.
    pub fn paused(&self) -> bool {
        *self.paused.borrow()
    }

    /// Sets pause intent without overriding the live outbound restriction.
    pub fn set_paused(&self, paused: bool) {
        self.paused.send_if_modified(|current| {
            if *current == paused {
                return false;
            }
            *current = paused;
            true
        });
    }

    /// Runs the existing supervisor with both operator pause and outbound policy.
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
                // Close the supervisor's policy channel to stop fail-closed.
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
        .context("managed EasyTier requires one enabled instance")?;
    ensure!(
        enabled.next().is_none(),
        "managed EasyTier supports one enabled instance"
    );
    ensure!(
        !instance.tun
            && instance.virtual_ip == VipMode::None
            && instance.listeners.is_empty()
            && instance.port_forwards.is_empty()
            && instance.proxy_networks.is_empty()
            && instance.exit_node == ExitNodeRole::None
            && instance.exit_nodes.is_empty()
            && !instance.latency_first
            && !instance.kcp_proxy
            && !instance.quic_proxy
            && instance.dev_name.is_empty()
            && instance.extra_args.is_empty()
            && instance.extra_env.is_empty(),
        "managed EasyTier requires outbound-only userspace settings and virtualIp set to none",
    );
    ensure!(
        !instance.key.is_empty()
            && instance.key.len() <= model::limits::NAME_MAX_CHARS
            && instance
                .key
                .bytes()
                .all(|byte| { byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') }),
        "invalid managed EasyTier instance key",
    );
    let name = instance.network_name.trim();
    let secret = instance.network_secret.trim();
    ensure!(
        !name.is_empty()
            && name.chars().count() <= model::limits::NETWORK_NAME_MAX_CHARS
            && !name.chars().any(char::is_control)
            && !secret.is_empty()
            && secret != model::MASK
            && secret.chars().count() <= model::limits::NETWORK_SECRET_MAX_CHARS
            && !secret.chars().any(char::is_control),
        "managed EasyTier requires a valid network name and secret",
    );
    ensure!(
        !instance.peers.is_empty() && instance.peers.len() <= model::limits::PEERS_MAX,
        "managed EasyTier requires at least one explicit TCP peer",
    );
    let peers = instance
        .peers
        .iter()
        .map(|peer| {
            local_peer(peer).context(
                "managed EasyTier peers must use explicit private or loopback TCP addresses",
            )
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let configured = Path::new(config.settings.program_path.trim());
    let program_snapshot = config
        .settings
        .program_sha256
        .as_deref()
        .map(|digest| PinnedExecutable::prepare(configured, store.dir(), CORE_PROGRAM, digest))
        .transpose()?;
    let exe = match &program_snapshot {
        Some(snapshot) => snapshot.path().to_path_buf(),
        None => trusted_executable(configured, store.dir())
            .context("validate managed EasyTier programPath")?,
    };
    let base = store.data_dir(MODULE_ID)?;
    let state_dir = base.join(&instance.key);
    for directory in [&base, &state_dir] {
        match std::fs::symlink_metadata(directory) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "managed EasyTier state path must be a directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("check managed EasyTier state directory"),
        }
        fg_core::fsperm::mkdir_all(directory, 0o700)
            .context("create managed EasyTier state directory")?;
    }

    // Use the official v2.6.4 CLI for the production subset. A zero-value
    // list explicitly disables the built-in relay and STUN defaults.
    let mut spec = Spec::new(Owner::new(MODULE_ID, instance.key), exe);
    spec.clear_env = true;
    spec.cwd = Some(state_dir);
    spec.env = vec![
        ("ET_NETWORK_NAME".into(), name.into()),
        ("ET_NETWORK_SECRET".into(), secret.into()),
    ];
    spec.args = [
        "--no-tun",
        "--no-listener",
        "--private-mode=true",
        "--disable-p2p",
        "--disable-udp-hole-punching",
        "--disable-tcp-hole-punching",
        "--disable-upnp",
        "--accept-dns=false",
        "--rpc-portal=127.0.0.1:0",
        "--rpc-portal-whitelist",
        PORTAL_WHITELIST,
        "--relay-network-whitelist",
        "--stun-servers",
        "--stun-servers-v6",
        "--peers",
    ]
    .into_iter()
    .map(Into::into)
    .chain(peers.into_iter().map(|peer| format!("tcp://{peer}").into()))
    .collect();
    Ok(ManagedInstance {
        process: ManagedProcess::new(spec),
        paused: watch::channel(false).0,
        program_snapshot,
    })
}

fn local_peer(peer: &str) -> Option<SocketAddr> {
    let peer = peer
        .trim()
        .strip_prefix("tcp://")?
        .parse::<SocketAddr>()
        .ok()?;
    let ip = peer.ip().to_canonical();
    let local = match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    };
    (local && peer.port() != 0 && !matches!(peer, SocketAddr::V6(v6) if v6.scope_id() != 0))
        .then(|| SocketAddr::new(ip, peer.port()))
}

#[cfg(test)]
mod tests {
    use super::local_peer;

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_program_pin_rejects_bad_digest_and_unpinned_restart() -> anyhow::Result<()> {
        use std::{
            fs, num::NonZeroU32, os::unix::fs::PermissionsExt as _, sync::Arc, time::SystemTime,
        };

        use fg_config::ConfigStore;
        use fg_core::settings::Settings;
        use fg_proc::ObservedRestartError;

        use crate::{FileConfig, Instance, ProgramSettings, VipMode};

        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let binary = directory.path().join("fixture");
        fs::write(&binary, b"fixture program")?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
        let mut configuration = FileConfig {
            manage_instance: true,
            settings: ProgramSettings {
                program_path: binary.to_string_lossy().into_owned(),
                program_sha256: Some("0".repeat(64)),
                ..ProgramSettings::default()
            },
            instances: vec![Instance {
                key: "fixture".into(),
                enable: true,
                virtual_ip: VipMode::None,
                network_name: "fixture-mesh".into(),
                network_secret: "fixture-mesh-secret".into(),
                peers: vec!["tcp://127.0.0.1:11010".into()],
                ..Instance::default()
            }],
        };
        let Err(error) = super::prepare(&store, configuration.clone()) else {
            anyhow::bail!("unexpected success for a mismatched EasyTier pin");
        };
        assert!(error.to_string().contains("does not match programSha256"));
        configuration.settings.program_sha256 = None;
        let unpinned = super::prepare(&store, configuration)?;
        assert!(!unpinned.program_pin_configured());
        let (_policy, outbound) = tokio::sync::watch::channel(Arc::new(Settings::default()));
        assert_eq!(
            unpinned
                .restart_observed(NonZeroU32::MIN, SystemTime::now(), outbound)
                .await,
            Err(ObservedRestartError::Stale)
        );
        Ok(())
    }

    #[test]
    fn managed_peers_accept_only_local_tcp_socket_addresses() {
        for peer in [
            "tcp://127.0.0.1:11010",
            "tcp://10.1.2.3:11010",
            "tcp://[fd00::1]:11010",
        ] {
            assert!(local_peer(peer).is_some(), "{peer}");
        }
        for peer in [
            "tcp://example.test:11010",
            "tcp://203.0.113.10:11010",
            "tcp://0.0.0.0:11010",
            "tcp://127.0.0.1:0",
            "tcp://127.0.0.1:11010,192.0.2.1:11010",
            "udp://127.0.0.1:11010",
        ] {
            assert!(local_peer(peer).is_none(), "{peer}");
        }
    }
}
