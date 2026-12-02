use std::{
    ffi::OsString,
    io::Write as _,
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::{Context as _, Result, ensure};
use fg_config::ConfigStore;
use fg_core::settings::Settings;
use fg_proc::{LogHandle, ManagedProcess, Owner, ProcessStatus, Spec, resolve::trusted_executable};
use tokio::sync::watch;

use crate::{FileConfig, MODULE_ID, TunnelKind, model::limits, token::connector_token};

/// A startup-configured Cloudflare connector with an isolated child environment.
pub struct ManagedConnector {
    process: ManagedProcess,
    _config: tempfile::NamedTempFile,
    observation: Arc<Mutex<Observation>>,
}

#[derive(Default)]
struct Observation {
    pid: Option<u32>,
    quick_url: Option<String>,
    edge_registered: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorStatus {
    #[serde(flatten)]
    pub process: ProcessStatus,
    pub edge_registered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quick_url: Option<String>,
}

impl ManagedConnector {
    pub(crate) fn new(store: &ConfigStore, config: FileConfig) -> Result<Self> {
        let mut enabled = config.tunnels.into_iter().filter(|tunnel| tunnel.enable);
        let tunnel = enabled
            .next()
            .context("managed cloudflared requires one enabled tunnel")?;
        ensure!(
            enabled.next().is_none(),
            "managed cloudflared supports one enabled tunnel",
        );
        ensure!(
            tunnel.extra_args.is_empty() && tunnel.extra_env.is_empty(),
            "managed cloudflared requires the fixed connector settings",
        );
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
        let mut spec = Spec::new(Owner::new(MODULE_ID, &tunnel.key), executable);
        spec.clear_env = true;
        spec.args = vec![
            "tunnel".into(),
            "--config".into(),
            empty_config.path().as_os_str().to_owned(),
            "--no-autoupdate".into(),
            "--metrics".into(),
            "127.0.0.1:0".into(),
        ];
        let quick = tunnel.kind == TunnelKind::Quick;
        match tunnel.kind {
            TunnelKind::Token => {
                ensure!(
                    tunnel.quick_url.is_none()
                        && tunnel.token.len() <= limits::MANAGED_TOKEN_MAX_BYTES,
                    "invalid managed cloudflared token settings",
                );
                let token =
                    connector_token(&tunnel.token).context("invalid managed cloudflared token")?;
                spec.args.push("run".into());
                spec.env = vec![(OsString::from(limits::TOKEN_ENV), token.into())];
            }
            TunnelKind::Quick => {
                ensure!(
                    tunnel.token.is_empty(),
                    "Quick Tunnel does not accept a connector token"
                );
                let raw = tunnel
                    .quick_url
                    .as_deref()
                    .context("Quick Tunnel requires an explicit loopback HTTP origin")?;
                let url = url::Url::parse(raw)
                    .map_err(|_| anyhow::anyhow!("invalid Quick Tunnel origin"))?;
                ensure!(
                    matches!(url.scheme(), "http" | "https")
                        && url.host().is_some_and(|host| match host {
                            url::Host::Ipv4(ip) => IpAddr::V4(ip).is_loopback(),
                            url::Host::Ipv6(ip) => IpAddr::V6(ip).is_loopback(),
                            url::Host::Domain(_) => false,
                        })
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.path() == "/"
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && url.port_or_known_default().is_some_and(|port| port != 0),
                    "Quick Tunnel requires an explicit loopback HTTP origin",
                );
                spec.args.extend(["--url".into(), url.to_string().into()]);
            }
        }

        let observation = Arc::new(Mutex::new(Observation::default()));
        let for_line = observation.clone();
        let for_start = observation.clone();
        let logs = LogHandle::new(move |_, line| {
            let mut current = for_line.lock().expect("cloudflared observation");
            if quick && current.quick_url.is_none() {
                current.quick_url = crate::tunnel::parse_quick_url(line);
            }
            current.edge_registered |= crate::tunnel::is_registered_connection(line);
        })
        .with_start_notice(move |pid| {
            *for_start.lock().expect("cloudflared observation") = Observation {
                pid,
                ..Observation::default()
            };
        });
        Ok(Self {
            process: ManagedProcess::with_observer(spec, logs),
            _config: empty_config,
            observation,
        })
    }

    pub fn status(&self) -> ConnectorStatus {
        let process = self.process.status();
        let observation = self.observation.lock().expect("cloudflared observation");
        let current = process.running && process.pid.is_some() && observation.pid == process.pid;
        ConnectorStatus {
            process,
            quick_url: current.then(|| observation.quick_url.clone()).flatten(),
            edge_registered: current && observation.edge_registered,
        }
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
