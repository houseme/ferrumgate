use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context as _, Result, ensure};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_proc::{ManagedProcess, Owner, ProcessStatus, Spec, resolve::trusted_executable};
use tokio::sync::watch;

use crate::{FileConfig, MODULE_ID, args, model::limits};

#[cfg(unix)]
const PROGRAM_SNAPSHOT_MAX_BYTES: u64 = 128 * 1024 * 1024;

/// The startup-configured userspace peer and its process-local pause intent.
pub struct ManagedInstance {
    process: ManagedProcess,
    paused: watch::Sender<bool>,
    // Retain the verified executable for every supervisor restart in this process.
    program_snapshot: Option<tempfile::TempDir>,
}

impl ManagedInstance {
    /// Current supervisor state, including the actual child PID when running.
    pub fn status(&self) -> ProcessStatus {
        self.process.status()
    }

    /// Whether this supervisor loaded a program pin and retained the verified copy.
    pub fn program_pin_configured(&self) -> bool {
        self.program_snapshot.is_some()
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
    let configured = Path::new(config.settings.program_path.trim());
    let executable = trusted_executable(configured, store.dir())
        .context("validate managed NetBird programPath")?;
    let (executable, program_snapshot) = match config.settings.program_sha256.as_deref() {
        Some(digest) => {
            let digest = fg_proc::install::verify::parse_digest(digest)
                .filter(|_| digest.len() == 64)
                .context("managed NetBird programSha256 must be 64 hexadecimal characters")?;
            let (executable, snapshot) =
                snapshot_program(configured, &executable, store.dir(), digest)?;
            (executable, Some(snapshot))
        }
        None => (executable, None),
    };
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
        program_snapshot,
    })
}

#[cfg(unix)]
fn snapshot_program(
    configured: &Path,
    executable: &Path,
    config_dir: &Path,
    expected: [u8; 32],
) -> Result<(PathBuf, tempfile::TempDir)> {
    use std::{
        fs,
        io::Read as _,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    };

    let entry = fs::symlink_metadata(configured).context("inspect pinned NetBird programPath")?;
    ensure!(
        entry.is_file(),
        "managed NetBird programSha256 requires a regular programPath without a symlink"
    );
    let source = fs::File::open(executable).context("open pinned NetBird program")?;
    let metadata = source
        .metadata()
        .context("inspect pinned NetBird program")?;
    ensure!(
        entry.dev() == metadata.dev() && entry.ino() == metadata.ino(),
        "managed NetBird pinned program changed while opening"
    );
    ensure!(
        metadata.is_file() && (1..=PROGRAM_SNAPSHOT_MAX_BYTES).contains(&metadata.len()),
        "managed NetBird pinned program must be a nonempty regular file of at most 128 MiB"
    );

    let directory = tempfile::Builder::new()
        .prefix(".netbird-program-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(config_dir)
        .context("create private NetBird program directory")?;
    let path = directory.path().join("netbird");
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .context("create private NetBird program snapshot")?;
    let copied = std::io::copy(
        &mut source.take(PROGRAM_SNAPSHOT_MAX_BYTES + 1),
        &mut output,
    )
    .context("copy pinned NetBird program")?;
    ensure!(
        copied == metadata.len(),
        "managed NetBird pinned program size changed while copying"
    );
    output
        .set_permissions(fs::Permissions::from_mode(0o500))
        .context("secure NetBird program snapshot")?;
    drop(output);
    let resolved =
        trusted_executable(&path, config_dir).context("validate private NetBird program path")?;
    ensure!(resolved == path, "private NetBird program path changed");
    let actual =
        fg_proc::install::verify::sha256_file(&path).context("hash NetBird program snapshot")?;
    ensure!(
        actual == expected,
        "managed NetBird program SHA-256 does not match programSha256"
    );
    Ok((path, directory))
}

#[cfg(not(unix))]
fn snapshot_program(
    _configured: &Path,
    _executable: &Path,
    _config_dir: &Path,
    _expected: [u8; 32],
) -> Result<(PathBuf, tempfile::TempDir)> {
    anyhow::bail!("managed NetBird programSha256 requires Unix")
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt as _, symlink},
    };

    use super::*;

    #[test]
    fn pin_is_optional_and_requires_bare_hex_when_set() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let source = store.dir().join("source");
        fs::write(&source, b"fixture")?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o700))?;
        let mut config: FileConfig = serde_json::from_value(serde_json::json!({
            "manageInstance": true,
            "settings": {"programPath": source},
            "instances": [{"key": "fixture", "enable": true, "setupKey": "fixture-key"}],
        }))?;
        assert!(!prepare(&store, config.clone())?.program_pin_configured());
        for malformed in [
            " ".into(),
            "g".repeat(64),
            format!("sha256:{}", "f".repeat(64)),
        ] {
            config.settings.program_sha256 = Some(malformed);
            let error = prepare(&store, config.clone())
                .err()
                .context("invalid digest accepted")?;
            assert!(
                error
                    .to_string()
                    .contains("must be 64 hexadecimal characters")
            );
        }
        Ok(())
    }

    #[test]
    fn snapshot_rejects_untrusted_programs_and_cleans_up_on_failure() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let canonical = directory.path().canonicalize()?;
        let parent = canonical.as_path();
        let source = parent.join("source");
        let alias = parent.join("alias");
        fs::write(&source, b"original")?;
        symlink(&source, &alias)?;
        let digest = fg_proc::install::verify::sha256_file(&source)?;

        let error = snapshot_program(&alias, &source, parent, digest).unwrap_err();
        assert!(error.to_string().contains("without a symlink"));
        let error = snapshot_program(&source, &source, parent, [0; 32]).unwrap_err();
        assert!(error.to_string().contains("does not match programSha256"));
        let error = snapshot_program(parent, parent, parent, digest).unwrap_err();
        assert!(error.to_string().contains("regular programPath"));
        let file = fs::File::create(&source)?;
        for len in [0, PROGRAM_SNAPSHOT_MAX_BYTES + 1] {
            file.set_len(len)?;
            let error = snapshot_program(&source, &source, parent, digest).unwrap_err();
            assert!(error.to_string().contains("at most 128 MiB"));
        }
        assert_eq!(fs::read_dir(parent)?.count(), 2);
        Ok(())
    }

    #[test]
    fn snapshot_rejects_a_writable_config_ancestor() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = directory.path().canonicalize()?;
        let shared = parent.join("shared");
        fs::create_dir(&shared)?;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777))?;
        let store = ConfigStore::open(&shared.join("store"))?;
        let source = parent.join("source");
        fs::write(&source, b"original")?;
        let digest = fg_proc::install::verify::sha256_file(&source)?;
        let error = snapshot_program(&source, &source, store.dir(), digest).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("validate private NetBird program path")
        );
        assert_eq!(fs::read_dir(store.dir())?.count(), 0);
        Ok(())
    }
}
