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
fn bounded_status(
    runner: &impl CommandRunner,
    target: &str,
    user: bool,
) -> Result<Option<CommandOutput>> {
    const STATUS_MAX_BYTES: usize = 64 * 1024;
    const STATUS_DEADLINE: Duration = Duration::from_secs(5);

    ensure!(runner.has_command(LAUNCHCTL), "launchctl is unavailable");
    let output = runner.run_bounded(
        LAUNCHCTL,
        &["print", target],
        STATUS_MAX_BYTES,
        STATUS_DEADLINE,
    )?;
    match output.status_code {
        0 => Ok(Some(output)),
        NO_SERVICE => Ok(None),
        NO_DOMAIN if user => Ok(None),
        code => anyhow::bail!("launchctl service status failed with exit status {code}"),
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn status_json(
    runner: &impl CommandRunner,
    user_uid: Option<u32>,
    out: &mut dyn Write,
) -> Result<()> {
    let domain = user_uid.map_or_else(|| "system".to_owned(), |uid| format!("gui/{uid}"));
    let target = format!("{domain}/{LABEL}");
    // Registration comes from the exit status. Treat print's unstable text
    // as optional runtime evidence for the fixed target only.
    let state = match bounded_status(runner, &target, user_uid.is_some())? {
        Some(output) => serde_json::json!({
            "state": "loaded",
            "runState": service_run_state(&output.stdout, &target),
        }),
        None => serde_json::json!({ "state": "inactive" }),
    };
    writeln!(out, "{state}")?;
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn service_fields<'a>(stdout: &'a str, target: &str) -> Option<std::str::Lines<'a>> {
    let mut lines = stdout.lines();
    (lines.next().and_then(|line| line.strip_suffix(" = {")) == Some(target)
        && lines.next_back() == Some("}"))
    .then_some(lines)
}

#[cfg(any(target_os = "macos", test))]
fn service_run_state(stdout: &str, target: &str) -> &'static str {
    let Some(lines) = service_fields(stdout, target) else {
        return "unknown";
    };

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

#[cfg(any(target_os = "macos", test))]
pub(crate) fn check_loaded_registration(
    runner: &impl CommandRunner,
    plist: &Path,
    user_uid: Option<u32>,
    spec: &crate::unit::Spec,
    json: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let descriptor = launchd_plist(spec, &spec.config_dir.join("launchd.log"));
    let disk_status = || super::registration_status(plist, descriptor.as_bytes());
    let before = disk_status()?;
    let domain = user_uid.map_or_else(|| "system".to_owned(), |uid| format!("gui/{uid}"));
    let target = format!("{domain}/{LABEL}");
    let loaded = bounded_status(runner, &target, user_uid.is_some())?;
    let after = disk_status()?;
    if before == "missing" && after == "missing" && loaded.is_none() {
        return super::write_registration_check(out, "missing", &[], json);
    }

    let mut drift = Vec::with_capacity(4);
    if before != "current" || after != "current" {
        drift.push("descriptor");
    }
    if let Some(output) = loaded {
        compare_loaded_registration(&output.stdout, &target, plist, spec, &mut drift)?;
    } else {
        drift.push("loadState");
    }
    let state = if drift.is_empty() {
        "current"
    } else {
        "drifted"
    };
    super::write_registration_check(out, state, &drift, json)
}

#[cfg(any(target_os = "macos", test))]
fn compare_loaded_registration(
    stdout: &str,
    target: &str,
    plist: &Path,
    spec: &crate::unit::Spec,
    drift: &mut Vec<&'static str>,
) -> Result<()> {
    const INVALID: &str = "invalid launchd registration response";
    let mut fields = service_fields(stdout, target).context(INVALID)?;
    let mut path = None;
    let mut program = None;
    let mut arguments_match = None;
    while let Some(line) = fields.next() {
        if line.is_empty() {
            continue;
        }
        let field = line.strip_prefix('\t').context(INVALID)?;
        if let Some(value) = field.strip_prefix("path = ") {
            ensure!(path.replace(Path::new(value)).is_none(), "{INVALID}");
        } else if let Some(value) = field.strip_prefix("program = ") {
            ensure!(program.replace(Path::new(value)).is_none(), "{INVALID}");
        } else if field == "arguments = {" {
            ensure!(arguments_match.is_none(), "{INVALID}");
            let mut expected =
                std::iter::once(spec.exe.to_string_lossy().into_owned()).chain(spec.args());
            let mut matches = true;
            loop {
                let argument = fields.next().context(INVALID)?;
                if argument == "\t}" {
                    break;
                }
                let argument = argument.strip_prefix("\t\t").context(INVALID)?;
                matches &= expected.next().as_deref() == Some(argument);
            }
            arguments_match = Some(matches && expected.next().is_none());
        }
    }

    if path != Some(plist) {
        drift.push("plistPath");
    }
    if program != Some(spec.exe.as_path()) {
        drift.push("program");
    }
    if arguments_match != Some(true) {
        drift.push("programArguments");
    }
    Ok(())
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
