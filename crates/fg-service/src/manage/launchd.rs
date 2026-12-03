use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};

use crate::{
    Action, resolve_spec,
    runner::{CommandOutput, CommandRunner},
    safety::check_install_safety,
    unit::{LABEL, ensure_config_dir, launchd_plist},
};

use super::{checked, remove_registration, report_install, write_registration};

/// `launchctl` binary path on macOS.
pub const LAUNCHCTL: &str = "/bin/launchctl";
pub(crate) const SYSTEM_PLIST: &str = "/Library/LaunchDaemons/cn.ferrumgate.ferrumgate.plist";
const USER_PLIST: &str = "Library/LaunchAgents/cn.ferrumgate.ferrumgate.plist";
const NO_DOMAIN: i32 = 112;
const NO_SERVICE: i32 = 113;

#[cfg(any(target_os = "macos", test))]
pub(crate) fn status_json(
    runner: &impl CommandRunner,
    user_uid: Option<u32>,
    out: &mut dyn Write,
) -> Result<()> {
    const STATUS_MAX_BYTES: usize = 64 * 1024;
    const STATUS_DEADLINE: Duration = Duration::from_secs(5);

    ensure!(runner.has_command(LAUNCHCTL), "launchctl is unavailable");
    let domain = user_uid.map_or_else(|| "system".to_owned(), |uid| format!("gui/{uid}"));
    let target = format!("{domain}/{LABEL}");
    let output = runner.run_bounded(
        LAUNCHCTL,
        &["print", &target],
        STATUS_MAX_BYTES,
        STATUS_DEADLINE,
    )?;
    // Registration comes from the exit status. Treat print's unstable text
    // as optional runtime evidence for the fixed target only.
    let state = match output.status_code {
        0 => serde_json::json!({
            "state": "loaded",
            "runState": service_run_state(&output.stdout, &target),
        }),
        NO_SERVICE => serde_json::json!({ "state": "inactive" }),
        NO_DOMAIN if user_uid.is_some() => serde_json::json!({ "state": "inactive" }),
        code => anyhow::bail!("launchctl service status failed with exit status {code}"),
    };
    writeln!(out, "{state}")?;
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn service_run_state(stdout: &str, target: &str) -> &'static str {
    let mut lines = stdout.lines();
    if lines.next().and_then(|line| line.strip_suffix(" = {")) != Some(target)
        || lines.next_back() != Some("}")
    {
        return "unknown";
    }

    let mut state = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let Some(field) = line.strip_prefix('\t') else {
            return "unknown";
        };
        // Exactly one tab identifies a direct field rather than a nested state.
        if let Some(value) = field.strip_prefix("state = ")
            && state.replace(value).is_some()
        {
            return "unknown";
        }
    }

    match state {
        Some("running") => "running",
        Some("not running") => "stopped",
        _ => "unknown",
    }
}

pub(crate) fn user_plist() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .map(|home| home.join(USER_PLIST))
}

/// Execute a macOS `launchd` service operation using standard system/user plist locations.
#[cfg(target_os = "macos")]
pub fn run(
    runner: &impl CommandRunner,
    action: Action,
    user: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let system_plist = Path::new(SYSTEM_PLIST);
    let user_plist = user_plist();
    let user = user
        || (!matches!(action, Action::Install { .. })
            && !system_plist.try_exists()?
            && user_plist.as_ref().is_some_and(|path| path.exists()));
    if user {
        let plist = user_plist.context("an absolute HOME is required for the user launch agent")?;
        let uid = crate::runner::current_euid().context("determine the current user's ID")?;
        run_in(runner, action, &plist, &format!("gui/{uid}"), true, out)
    } else {
        run_in(runner, action, system_plist, "system", false, out)
    }
}

/// Execute a macOS `launchd` service operation against an explicit `plist` and `domain`.
pub fn run_in(
    runner: &impl CommandRunner,
    action: Action,
    plist: &Path,
    domain: &str,
    user: bool,
    out: &mut dyn Write,
) -> Result<()> {
    ensure!(runner.has_command(LAUNCHCTL), "launchctl is unavailable");
    ensure!(
        user || matches!(action, Action::Status) || runner.is_root(),
        "system service changes require root privileges; use --user for a login agent"
    );
    let target = format!("{domain}/{LABEL}");

    match action {
        Action::Install {
            config_dir,
            listen,
            no_start,
        } => {
            let spec = resolve_spec(config_dir, listen, no_start, user)?;
            check_install_safety(&spec, out);
            ensure_config_dir(&spec.config_dir)
                .context("create service configuration directory")?;
            let log = spec.config_dir.join("launchd.log");
            prepare_log(&log)?;
            unload(runner, &target, user)?;
            write_registration(plist, &launchd_plist(&spec, &log))?;
            if !no_start {
                bootstrap(runner, domain, plist)?;
            }
            report_install(&spec, LABEL, out)?;
            writeln!(out, "Startup log: {}", log.display())?;
        }
        Action::Uninstall => {
            unload(runner, &target, user)?;
            remove_registration(plist)?;
            writeln!(
                out,
                "Removed {LABEL}. The configuration directory is retained."
            )?;
        }
        Action::Start => {
            ensure!(
                plist.try_exists()?,
                "service is not installed; run `fgate service install`"
            );
            if status(runner, &target, user)?.is_some() {
                checked(runner, LAUNCHCTL, &["kickstart", &target])?;
            } else {
                bootstrap(runner, domain, plist)?;
            }
        }
        Action::Stop => unload(runner, &target, user)?,
        Action::Restart => {
            ensure!(
                status(runner, &target, user)?.is_some(),
                "service is not loaded; run `fgate service start`"
            );
            checked(runner, LAUNCHCTL, &["kickstart", "-k", &target])?;
        }
        Action::Status => {
            if let Some(output) = status(runner, &target, user)? {
                for field in ["state =", "pid =", "last exit code ="] {
                    if let Some(line) = output
                        .stdout
                        .lines()
                        .map(str::trim)
                        .find(|line| line.starts_with(field))
                    {
                        writeln!(out, "{line}")?;
                    }
                }
            } else {
                writeln!(out, "Service is not loaded.")?;
            }
        }
    }
    Ok(())
}

fn prepare_log(path: &Path) -> Result<()> {
    use std::{
        fs::OpenOptions,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("open private launchd log")?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o077 == 0,
        "launchd log must be a private regular file: {}",
        path.display()
    );
    Ok(())
}

fn bootstrap(runner: &impl CommandRunner, domain: &str, plist: &Path) -> Result<()> {
    let plist = plist.to_str().context("plist path must be UTF-8")?;
    checked(runner, LAUNCHCTL, &["bootstrap", domain, plist])
}

fn status(runner: &impl CommandRunner, target: &str, user: bool) -> Result<Option<CommandOutput>> {
    let output = runner.run(LAUNCHCTL, &["print", target])?;
    if output.status_code == NO_SERVICE || (user && output.status_code == NO_DOMAIN) {
        return Ok(None);
    }
    ensure!(
        output.success(),
        "launchctl print {target}: {}",
        output.detail()
    );
    Ok(Some(output))
}

fn unload(runner: &impl CommandRunner, target: &str, user: bool) -> Result<()> {
    if status(runner, target, user)?.is_none() {
        return Ok(());
    }
    checked(runner, LAUNCHCTL, &["bootout", target])?;
    for _ in 0..75 {
        if status(runner, target, user)?.is_none() {
            return Ok(());
        }
        runner.sleep(Duration::from_millis(200));
    }
    ensure!(
        status(runner, target, user)?.is_none(),
        "launchd service remained loaded after 15 seconds"
    );
    Ok(())
}
