use std::{io::Write, path::Path, time::Duration};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    Action, resolve_spec,
    runner::CommandRunner,
    safety::check_install_safety,
    unit::{NAME, ensure_config_dir, systemd_unit},
};

use super::{checked, remove_registration, report_install, write_registration};

/// Primary `systemctl` binary path on modern Linux distributions.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
const LEGACY_SYSTEMCTL: &str = "/bin/systemctl";
const UNIT: &str = "ferrumgate.service";
const STATUS_MAX_BYTES: usize = 64 * 1024;
const STATUS_DEADLINE: Duration = Duration::from_secs(5);
const STATUS_PROPERTIES: &str = "--property=LoadState,ActiveState,SubState,Result,NRestarts";
#[cfg(any(target_os = "linux", all(test, unix)))]
const REGISTRATION_PROPERTIES: &str =
    "--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload";

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Status<'a> {
    load_state: &'a str,
    active_state: &'a str,
    sub_state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<&'a str>,
    /// The resettable automatic restart counter reported by systemd.
    #[serde(skip_serializing_if = "Option::is_none")]
    restart_count: Option<u32>,
}

fn systemctl(runner: &impl CommandRunner) -> Result<&'static str> {
    [SYSTEMCTL, LEGACY_SYSTEMCTL]
        .into_iter()
        .find(|binary| runner.has_command(binary))
        .context(
            "systemctl is unavailable; use your system's service manager or see deploy/systemd/ferrumgate.service",
        )
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) fn check_loaded_registration(
    runner: &impl CommandRunner,
    unit: &Path,
    expected: &[u8],
    json: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let before = super::registration_status(unit, expected)?;
    let output = runner.run_bounded(
        systemctl(runner)?,
        &[
            "show",
            "--no-pager",
            "--no-ask-password",
            "--all",
            REGISTRATION_PROPERTIES,
            UNIT,
        ],
        STATUS_MAX_BYTES,
        STATUS_DEADLINE,
    )?;
    ensure!(
        output.success(),
        "systemd registration query failed (exit status {})",
        output.status_code
    );

    const INVALID: &str = "invalid systemd registration response";
    let mut properties = [None; 4];
    for line in output.stdout.lines() {
        let (name, value) = line.split_once('=').context(INVALID)?;
        let slot = match name {
            "LoadState" => &mut properties[0],
            "FragmentPath" => &mut properties[1],
            "DropInPaths" => &mut properties[2],
            "NeedDaemonReload" => &mut properties[3],
            _ => bail!("{INVALID}"),
        };
        ensure!(slot.replace(value).is_none(), "{INVALID}");
    }
    let [
        Some(load_state),
        Some(fragment),
        Some(drop_ins),
        Some(reload),
    ] = properties
    else {
        bail!("{INVALID}");
    };
    ensure!(
        (1..=64).contains(&load_state.len())
            && load_state
                .bytes()
                .all(|byte| { byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' })
            && matches!(reload, "yes" | "no"),
        "{INVALID}"
    );

    // Check again after the manager read so an observed descriptor change
    // cannot late-match the expected install plan.
    let after = super::registration_status(unit, expected)?;
    if before == "missing"
        && after == "missing"
        && load_state == "not-found"
        && fragment.is_empty()
        && drop_ins.is_empty()
        && reload == "no"
    {
        return super::write_registration_check(out, "missing", &[], json);
    }

    let mut drift = Vec::with_capacity(5);
    if before != "current" || after != "current" {
        drift.push("descriptor");
    }
    if load_state != "loaded" {
        drift.push("loadState");
    }
    if (load_state == "loaded" || !fragment.is_empty())
        && std::ffi::OsStr::new(fragment) != unit.as_os_str()
    {
        drift.push("fragmentPath");
    }
    if !drop_ins.is_empty() {
        drift.push("dropInPaths");
    }
    if reload == "yes" {
        drift.push("needDaemonReload");
    }
    let state = if drift.is_empty() {
        "current"
    } else {
        "drifted"
    };
    super::write_registration_check(out, state, &drift, json)
}

pub(crate) fn status_json(runner: &impl CommandRunner, out: &mut dyn Write) -> Result<()> {
    let output = runner.run_bounded(
        systemctl(runner)?,
        &["show", "--no-pager", STATUS_PROPERTIES, UNIT],
        STATUS_MAX_BYTES,
        STATUS_DEADLINE,
    )?;
    ensure!(
        output.success(),
        "systemd service status query failed (exit status {})",
        output.status_code
    );

    const INVALID: &str = "invalid systemd service status response";
    let mut properties = [None; 5];
    for line in output.stdout.lines() {
        let (name, value) = line.split_once('=').context(INVALID)?;
        let slot = match name {
            "LoadState" => &mut properties[0],
            "ActiveState" => &mut properties[1],
            "SubState" => &mut properties[2],
            "Result" => &mut properties[3],
            "NRestarts" => &mut properties[4],
            _ => bail!("{INVALID}"),
        };
        ensure!(slot.is_none(), "{INVALID}");
        *slot = Some(value);
    }
    let [
        Some(load_state),
        Some(active_state),
        Some(sub_state),
        result,
        restart_count,
    ] = properties
    else {
        bail!("{INVALID}");
    };
    // systemd may add states in newer versions. Accept state tokens only.
    ensure!(
        [load_state, active_state, sub_state].iter().all(|state| {
            (1..=64).contains(&state.len())
                && state
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }),
        "{INVALID}"
    );
    // An unloaded unit can report default result and restart properties.
    let (result, restart_count) = if load_state == "loaded" {
        let result = result.filter(|value| {
            matches!(
                *value,
                "success"
                    | "resources"
                    | "protocol"
                    | "timeout"
                    | "exit-code"
                    | "signal"
                    | "core-dump"
                    | "watchdog"
                    | "start-limit-hit"
                    | "oom-kill"
                    | "exec-condition"
            )
        });
        let restart_count = restart_count
            .filter(|value| {
                (1..=10).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
            })
            .and_then(|value| value.parse::<u32>().ok());
        (result, restart_count)
    } else {
        (None, None)
    };
    let status = Status {
        load_state,
        active_state,
        sub_state,
        result,
        restart_count,
    };
    serde_json::to_writer(&mut *out, &status)?;
    writeln!(out)?;
    Ok(())
}

/// Execute a Linux `systemd` service operation against `unit` using `runner`.
pub fn run(
    runner: &impl CommandRunner,
    unit: &Path,
    action: Action,
    out: &mut dyn Write,
) -> Result<()> {
    let systemctl = systemctl(runner)?;
    ensure!(
        matches!(action, Action::Status) || runner.is_root(),
        "system service changes require root privileges"
    );

    match action {
        Action::Install {
            config_dir,
            listen,
            no_start,
        } => {
            let spec = resolve_spec(config_dir, listen, no_start, false)?;
            check_install_safety(&spec, out);
            ensure_config_dir(&spec.config_dir)
                .context("create service configuration directory")?;
            write_registration(unit, &systemd_unit(&spec))?;
            checked(runner, systemctl, &["daemon-reload"])?;
            let enable = ["enable", UNIT];
            let enable_now = ["enable", "--now", UNIT];
            checked(
                runner,
                systemctl,
                if no_start {
                    &enable[..]
                } else {
                    &enable_now[..]
                },
            )?;
            report_install(&spec, NAME, out)
        }
        Action::Uninstall => {
            if unit.try_exists()? {
                checked(runner, systemctl, &["disable", "--now", UNIT])?;
                remove_registration(unit)?;
            }
            checked(runner, systemctl, &["daemon-reload"])?;
            writeln!(
                out,
                "Removed {NAME}. The configuration directory is retained."
            )?;
            Ok(())
        }
        Action::Start => checked(runner, systemctl, &["start", UNIT]),
        Action::Stop => checked(runner, systemctl, &["stop", UNIT]),
        Action::Restart => checked(runner, systemctl, &["restart", UNIT]),
        Action::Status => {
            let output = runner.run(systemctl, &["status", UNIT, "--no-pager"])?;
            // systemctl uses 3 for an inactive unit and 4 for an unknown unit.
            ensure!(
                matches!(output.status_code, 0 | 3 | 4),
                "systemctl status {UNIT}: {}",
                output.detail()
            );
            let report = if output.stdout.trim().is_empty() {
                output.stderr
            } else {
                output.stdout
            };
            writeln!(out, "{}", report.trim_end())?;
            Ok(())
        }
    }
}
