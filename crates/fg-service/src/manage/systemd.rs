use std::{io::Write, path::Path};

use anyhow::{Context, Result, ensure};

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

/// Execute a Linux `systemd` service operation against `unit` using `runner`.
pub fn run(
    runner: &impl CommandRunner,
    unit: &Path,
    action: Action,
    out: &mut dyn Write,
) -> Result<()> {
    let systemctl = [SYSTEMCTL, LEGACY_SYSTEMCTL]
        .into_iter()
        .find(|binary| runner.has_command(binary))
        .context(
            "systemctl is unavailable; use your system's service manager or see deploy/systemd/ferrumgate.service",
        )?;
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
