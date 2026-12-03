//! Read-only status for the single instance registered by the packaged procd init script.

use std::io::Write;
#[cfg(unix)]
use std::path::Path;
use std::time::Duration;

use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{Action, runner::CommandRunner};

pub(crate) const UBUS: &str = "/bin/ubus";
const STATUS_MAX_BYTES: usize = 64 * 1024;
const STATUS_DEADLINE: Duration = Duration::from_secs(5);
const STATUS_ARGS: &[&str] = &[
    "-t",
    "3",
    "call",
    "service",
    "list",
    r#"{"name":"ferrumgate"}"#,
];

#[cfg(unix)]
pub(crate) fn check_registration(
    path: Option<&Path>,
    json: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let path = path.unwrap_or_else(|| Path::new("/etc/init.d/ferrumgate"));
    let expected = include_bytes!("../../../../deploy/openwrt/ferrumgate.init");
    super::check_registration_file(path, expected, json, out)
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
    #[serde(default, deserialize_with = "optional_u32")]
    respawn_count: Option<u32>,
    #[serde(default, deserialize_with = "optional_u32")]
    exit_code: Option<u32>,
}

fn optional_u32<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<Option<u32>, D::Error> {
    let value = serde_json::Value::deserialize(input)?;
    Ok(value.as_u64().and_then(|number| u32::try_from(number).ok()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    state: &'static str,
    /// The resettable retry counter reported by the current procd instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    respawn_count: Option<u32>,
    /// The exit code reported by procd for a stopped instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<u32>,
}

pub(crate) fn run(runner: &impl CommandRunner, action: Action, out: &mut dyn Write) -> Result<()> {
    if action != Action::Status {
        bail!("on OpenWrt, manage FerrumGate with the package manager and /etc/init.d/ferrumgate");
    }
    status(runner, false, out)
}

pub(crate) fn status(runner: &impl CommandRunner, json: bool, out: &mut dyn Write) -> Result<()> {
    ensure!(
        runner.has_command(UBUS),
        "OpenWrt service status requires {UBUS}"
    );
    let output = runner.run_bounded(UBUS, STATUS_ARGS, STATUS_MAX_BYTES, STATUS_DEADLINE)?;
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
    let (state, respawn_count, exit_code) = match instance {
        Some(Instance {
            running: true,
            respawn_count,
            ..
        }) => ("running", respawn_count, None),
        Some(Instance {
            running: false,
            respawn_count,
            exit_code,
        }) => ("stopped", respawn_count, exit_code),
        None => ("inactive", None, None),
    };
    if json {
        let status = Status {
            state,
            respawn_count,
            exit_code,
        };
        serde_json::to_writer(&mut *out, &status)?;
        writeln!(out)?;
    } else {
        writeln!(out, "{state}")?;
    }
    Ok(())
}
