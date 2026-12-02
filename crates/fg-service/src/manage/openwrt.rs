//! Read-only status for the single instance registered by the packaged procd init script.

use std::io::Write;
#[cfg(unix)]
use std::path::Path;

use anyhow::{Result, anyhow, bail, ensure};
use serde::Deserialize;

use crate::{Action, runner::CommandRunner};

pub(crate) const UBUS: &str = "/bin/ubus";
const STATUS_ARGS: &[&str] = &[
    "-t",
    "3",
    "call",
    "service",
    "list",
    r#"{"name":"ferrumgate"}"#,
];

#[cfg(unix)]
pub(crate) fn check_registration(path: Option<&Path>, out: &mut dyn Write) -> Result<()> {
    let path = path.unwrap_or_else(|| Path::new("/etc/init.d/ferrumgate"));
    let expected = include_bytes!("../../../../deploy/openwrt/ferrumgate.init");
    let status = super::registration_status(path, expected)?;
    writeln!(out, "{status}")?;
    Ok(())
}

#[derive(Deserialize)]
struct ServiceList {
    ferrumgate: Option<Service>,
}

#[derive(Deserialize)]
struct Service {
    instances: Option<Instances>,
}

#[derive(Deserialize)]
struct Instances {
    ferrumgate: Option<Instance>,
}

#[derive(Deserialize)]
struct Instance {
    running: bool,
}

pub(crate) fn run(runner: &impl CommandRunner, action: Action, out: &mut dyn Write) -> Result<()> {
    if action != Action::Status {
        bail!("on OpenWrt, manage FerrumGate with the package manager and /etc/init.d/ferrumgate");
    }
    ensure!(
        runner.has_command(UBUS),
        "OpenWrt service status requires {UBUS}"
    );
    let output = runner.run(UBUS, STATUS_ARGS)?;
    ensure!(
        output.success(),
        "OpenWrt procd status query failed (exit status {})",
        output.status_code
    );
    // The raw reply can contain process arguments and environment variables.
    let services: ServiceList = serde_json::from_str(&output.stdout)
        .map_err(|_| anyhow!("invalid OpenWrt procd status response"))?;
    let instance = services
        .ferrumgate
        .and_then(|service| service.instances)
        .and_then(|instances| instances.ferrumgate);
    let state = match instance {
        Some(Instance { running: true }) => "running",
        Some(Instance { running: false }) => "stopped",
        None => "inactive",
    };
    writeln!(out, "{state}")?;
    Ok(())
}
