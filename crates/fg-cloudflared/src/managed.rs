use std::{ffi::OsString, io::Write as _, path::Path, sync::Arc};

use anyhow::{Context as _, Result, ensure};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_proc::{ManagedProcess, Owner, ProcessStatus, Spec, resolve::trusted_executable};
use tokio::sync::watch;

use crate::{FileConfig, MODULE_ID, TunnelKind, model::limits, token::connector_token};

/// A startup-configured Cloudflare connector with an isolated child environment.
pub struct ManagedConnector {
    process: ManagedProcess,
    _config: tempfile::NamedTempFile,
}

impl ManagedConnector {
    pub(crate) fn new(store: &ConfigStore, config: FileConfig) -> Result<Self> {
        let mut enabled = config.tunnels.into_iter().filter(|tunnel| tunnel.enable);
        let tunnel = enabled
            .next()
            .context("managed cloudflared requires one enabled token tunnel")?;
        ensure!(
            enabled.next().is_none() && tunnel.kind == TunnelKind::Token,
            "managed cloudflared supports one enabled token tunnel",
        );
        ensure!(
            tunnel.extra_args.is_empty()
                && tunnel.extra_env.is_empty()
                && tunnel.quick_url.is_none(),
            "managed cloudflared requires the fixed token connector settings",
        );
        ensure!(
            tunnel.token.len() <= limits::MANAGED_TOKEN_MAX_BYTES,
            "invalid managed cloudflared token",
        );
        let token = connector_token(&tunnel.token).context("invalid managed cloudflared token")?;
        ensure!(
            !tunnel.key.is_empty()
                && tunnel.key.len() <= limits::NAME_MAX_CHARS
                && tunnel
                    .key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "invalid managed cloudflared tunnel key",
        );
        let executable =
            trusted_executable(Path::new(config.settings.program_path.trim()), store.dir())
                .context("validate managed cloudflared binPath")?;

        // Explicit empty YAML suppresses the executable's default configuration
        // discovery. The token stays outside the argument vector and this file.
        let mut empty_config = tempfile::Builder::new()
            .prefix(".cloudflared-")
            .suffix(".yml")
            .tempfile_in(store.dir())?;
        empty_config.write_all(b"{}\n")?;
        let mut spec = Spec::new(Owner::new(MODULE_ID, tunnel.key), executable);
        spec.clear_env = true;
        spec.args = vec![
            "tunnel".into(),
            "--config".into(),
            empty_config.path().as_os_str().to_owned(),
            "--no-autoupdate".into(),
            "--metrics".into(),
            "127.0.0.1:0".into(),
            "run".into(),
        ];
        spec.env = vec![(OsString::from(limits::TOKEN_ENV), token.into())];
        Ok(Self {
            process: ManagedProcess::new(spec),
            _config: empty_config,
        })
    }

    pub fn status(&self) -> ProcessStatus {
        self.process.status()
    }

    pub async fn run(
        &self,
        outbound: watch::Receiver<Arc<Settings>>,
        drain: watch::Receiver<bool>,
    ) -> Result<()> {
        self.process.run(outbound, drain).await?;
        Ok(())
    }
}
