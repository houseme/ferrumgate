//! Windows Service Control Manager (`sc.exe`) and configuration directory ACL (`icacls`)
//! service lifecycle implementation.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Error, Result, anyhow, bail, ensure};

#[cfg(windows)]
use windows_service::{
    service::{
        Service, ServiceAccess, ServiceExitCode, ServiceStartType, ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use crate::{
    Action, resolve_spec,
    runner::{CommandOutput, CommandRunner},
    safety::windows_install_safety_advisory,
    unit::{
        DESCRIPTION, DISPLAY_NAME, NAME, PROTECTED_DIR_SDDL, Spec, validate_spec, windows_bin_path,
    },
};

use super::report_install;

/// Windows Service Control Manager CLI utility.
pub const SC: &str = "sc.exe";

/// Windows filesystem ACL management utility.
pub const ICACLS: &str = "icacls";

/// Failure counter reset window in seconds (24 hours).
pub const FAILURE_RESET_SECONDS: &str = "86400";

/// SCM failure recovery schedule: restart after 3s, 3s, then 10s on subsequent failures.
pub const FAILURE_ACTIONS: &str = "restart/3000/restart/3000/restart/10000";

/// LocalSystem (`SY`) object+container-inherit full-control ACE for `icacls`.
pub const SYSTEM_ACE: &str = "*S-1-5-18:(OI)(CI)F";

/// Built-in Administrators (`BA`) object+container-inherit full-control ACE for `icacls`.
pub const ADMINS_ACE: &str = "*S-1-5-32-544:(OI)(CI)F";

/// Win32 `ERROR_ACCESS_DENIED`.
pub const ERROR_ACCESS_DENIED: i32 = 5;

/// Win32 `ERROR_SERVICE_ALREADY_RUNNING`.
pub const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;

/// Win32 `ERROR_SERVICE_DOES_NOT_EXIST`.
pub const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

/// Win32 `ERROR_SERVICE_NOT_ACTIVE`.
pub const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

const ADMIN_REQUIRED_MSG: &str =
    "administrator privileges are required; please run the terminal as Administrator";
const START_TYPE: &str = "delayed-auto";
const FAILURE_FLAG: &str = "1";

#[cfg(windows)]
pub(crate) fn status_json(out: &mut dyn Write) -> Result<()> {
    let report = query_scm(ServiceAccess::QUERY_STATUS, |service| {
        let status = service
            .query_status()
            .context("read FerrumGate service status")?;
        let state = match status.current_state {
            ServiceState::Stopped => "stopped",
            ServiceState::StartPending => "start-pending",
            ServiceState::StopPending => "stop-pending",
            ServiceState::Running => "running",
            ServiceState::ContinuePending => "continue-pending",
            ServiceState::PausePending => "pause-pending",
            ServiceState::Paused => "paused",
        };
        let exit_code = match status.exit_code {
            ServiceExitCode::Win32(code) => ("win32", code),
            ServiceExitCode::ServiceSpecific(code) => ("service-specific", code),
        };
        Ok(status_report(
            state,
            status.checkpoint,
            status.wait_hint,
            exit_code,
        ))
    })?
    .unwrap_or_else(|| serde_json::json!({ "state": "not-installed" }));
    writeln!(out, "{report}")?;
    Ok(())
}

#[cfg(any(windows, test))]
fn status_report(
    state: &str,
    checkpoint: u32,
    wait_hint: Duration,
    (exit_code_kind, exit_code): (&str, u32),
) -> serde_json::Value {
    if matches!(
        state,
        "start-pending" | "stop-pending" | "continue-pending" | "pause-pending"
    ) && let Ok(wait_hint_ms) = u32::try_from(wait_hint.as_millis())
    {
        serde_json::json!({
            "state": state,
            "checkpoint": checkpoint,
            "waitHintMs": wait_hint_ms,
        })
    } else if state == "stopped" && exit_code != 0 {
        serde_json::json!({
            "state": state,
            "exitCodeKind": exit_code_kind,
            "exitCode": exit_code,
        })
    } else {
        serde_json::json!({ "state": state })
    }
}

#[cfg(windows)]
pub(crate) fn check_registration(spec: &Spec, json: bool, out: &mut dyn Write) -> Result<()> {
    let expected = windows_bin_path(spec);
    let drift = query_scm(ServiceAccess::QUERY_CONFIG, move |service| {
        let config = service
            .query_config()
            .context("read FerrumGate service registration")?;
        Ok(registration_drift(
            &expected,
            config.executable_path.as_os_str(),
            config.service_type == ServiceType::OWN_PROCESS,
            config.start_type == ServiceStartType::AutoStart,
        ))
    })?;
    write_registration(drift.as_deref(), json, out)
}

#[cfg(any(windows, test))]
fn registration_drift(
    expected: &str,
    image_path: &std::ffi::OsStr,
    own_process: bool,
    automatic: bool,
) -> Vec<&'static str> {
    // The SCM field includes command-line arguments. Compare the install
    // string as stored without path normalization or argument interpretation.
    [
        (image_path == std::ffi::OsStr::new(expected), "image-path"),
        (own_process, "service-type"),
        (automatic, "startup-mode"),
    ]
    .into_iter()
    .filter_map(|(matches, field)| (!matches).then_some(field))
    .collect()
}

#[cfg(any(windows, test))]
fn write_registration(drift: Option<&[&str]>, json: bool, out: &mut dyn Write) -> Result<()> {
    let state = match drift {
        None => "missing",
        Some([]) => "current",
        Some(_) => "drifted",
    };
    super::write_registration_check(out, state, drift.unwrap_or_default(), json)
}

#[cfg(windows)]
fn query_scm<T: Send + 'static>(
    access: ServiceAccess,
    query: impl FnOnce(&Service) -> Result<T> + Send + 'static,
) -> Result<Option<T>> {
    use std::{
        sync::{Mutex, mpsc},
        thread,
        time::Instant,
    };

    const TIMEOUT: Duration = Duration::from_secs(5);
    static QUERY: Mutex<()> = Mutex::new(());

    // SCM calls are synchronous. If one outlives the CLI wait, it still owns
    // the query slot until the OS returns. Later callers cannot pile up.
    let deadline = Instant::now() + TIMEOUT;
    let (send, receive) = mpsc::sync_channel(1);
    thread::Builder::new()
        .spawn(move || {
            let result = (|| {
                let _query = QUERY
                    .try_lock()
                    .map_err(|_| anyhow!("Windows service query is busy"))?;
                ensure!(Instant::now() < deadline, "Windows service query timed out");
                let manager =
                    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                        .context("open the Windows Service Control Manager")?;
                let service = match manager.open_service(NAME, access) {
                    Err(windows_service::Error::Winapi(error))
                        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
                    {
                        return Ok(None);
                    }
                    result => result.context("open FerrumGate service for query")?,
                };
                query(&service).map(Some)
            })();
            let _ = send.send(result);
        })
        .context("start Windows service query")?;
    receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => anyhow!("Windows service query timed out"),
            mpsc::RecvTimeoutError::Disconnected => {
                anyhow!("Windows service query worker stopped")
            }
        })?
}

/// Execute a Windows SCM operation using `runner`.
pub fn run(runner: &impl CommandRunner, action: Action, out: &mut dyn Write) -> Result<()> {
    ensure!(runner.has_command(SC), "{SC} is unavailable on this system");
    ensure!(
        matches!(action, Action::Status) || runner.is_root(),
        "{ADMIN_REQUIRED_MSG}"
    );

    match action {
        Action::Install {
            config_dir,
            listen,
            no_start,
        } => {
            let spec = resolve_spec(config_dir, listen, no_start, false)?;
            install_spec(runner, &spec, out)
        }
        Action::Uninstall => uninstall(runner, out),
        Action::Start => start(runner),
        Action::Stop => stop_and_wait(runner),
        Action::Restart => {
            stop_and_wait(runner)?;
            start(runner)
        }
        Action::Status => status(runner, out),
    }
}

/// Install and optionally start the Windows service from an explicit [`Spec`].
///
/// Exposed so callers and cross-platform tests can supply deterministic Windows paths
/// alongside a mock [`CommandRunner`].
pub fn install_spec(runner: &impl CommandRunner, spec: &Spec, out: &mut dyn Write) -> Result<()> {
    ensure!(runner.has_command(SC), "{SC} is unavailable on this system");
    ensure!(
        runner.has_command(ICACLS),
        "{ICACLS} is unavailable on this system"
    );
    ensure!(runner.is_root(), "{ADMIN_REQUIRED_MSG}");

    validate_spec(spec)?;
    windows_install_safety_advisory(spec, out);

    let query = runner.run(SC, &["query", NAME])?;
    if query.success() {
        bail!("service '{NAME}' is already installed; run `fgate service uninstall` first");
    }
    if !is_not_installed(&query) {
        return Err(format_win_error(SC, &["query", NAME], &query));
    }

    protect_config_dir(runner, &spec.config_dir)?;

    let bin_path = windows_bin_path(spec);
    run_checked_win(
        runner,
        SC,
        &[
            "create",
            NAME,
            "binPath=",
            &bin_path,
            "start=",
            START_TYPE,
            "DisplayName=",
            DISPLAY_NAME,
        ],
    )?;
    run_checked_win(runner, SC, &["description", NAME, DESCRIPTION])?;
    run_checked_win(
        runner,
        SC,
        &[
            "failure",
            NAME,
            "reset=",
            FAILURE_RESET_SECONDS,
            "actions=",
            FAILURE_ACTIONS,
        ],
    )?;
    run_checked_win(runner, SC, &["failureflag", NAME, FAILURE_FLAG])?;

    if !spec.no_start {
        run_checked_win(runner, SC, &["start", NAME])?;
    }

    report_install(spec, NAME, out)
}

/// Writes the same registration settings without querying the SCM or touching the configuration.
pub(crate) fn preview_spec(spec: &Spec, out: &mut dyn Write) -> Result<()> {
    validate_spec(spec)?;
    writeln!(out, "ServiceName: {NAME}")?;
    writeln!(out, "DisplayName: {DISPLAY_NAME}")?;
    writeln!(out, "Description: {DESCRIPTION}")?;
    writeln!(out, "ImagePath: {}", windows_bin_path(spec))?;
    writeln!(out, "StartType: {START_TYPE}")?;
    writeln!(out, "ConfigurationDirectory: {}", spec.config_dir.display())?;
    writeln!(out, "ConfigurationDirectoryDacl: {PROTECTED_DIR_SDDL}")?;
    writeln!(out, "FailureResetSeconds: {FAILURE_RESET_SECONDS}")?;
    writeln!(out, "FailureActions: {FAILURE_ACTIONS}")?;
    writeln!(out, "FailureFlag: {FAILURE_FLAG}")?;
    Ok(())
}

/// Create `dir` and lock down its DACL via `icacls` to match [`PROTECTED_DIR_SDDL`]
/// (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` — inheritance disabled, full access only for
/// `LocalSystem` and `Administrators`).
pub fn protect_config_dir(runner: &impl CommandRunner, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("create service configuration directory {}", dir.display()))?;
    let dir_str = dir
        .to_str()
        .context("configuration directory path must be valid UTF-8")?;
    run_checked_win(
        runner,
        ICACLS,
        &[
            dir_str,
            "/inheritance:r",
            "/grant:r",
            SYSTEM_ACE,
            ADMINS_ACE,
        ],
    )
    .with_context(|| {
        format!(
            "restrict configuration directory '{}' permissions ({PROTECTED_DIR_SDDL})",
            dir.display()
        )
    })
}

fn uninstall(runner: &impl CommandRunner, out: &mut dyn Write) -> Result<()> {
    let query = runner.run(SC, &["query", NAME])?;
    if !is_not_installed(&query) {
        if !query.success() {
            return Err(format_win_error(SC, &["query", NAME], &query));
        }
        if !is_stopped_state(&query.stdout) {
            stop_and_wait(runner)?;
        }
        run_checked_win(runner, SC, &["delete", NAME])?;
    }

    writeln!(
        out,
        "Removed {NAME}. The configuration directory is retained."
    )?;
    Ok(())
}

fn start(runner: &impl CommandRunner) -> Result<()> {
    let output = runner.run(SC, &["start", NAME])?;
    if output.success() || output.status_code == ERROR_SERVICE_ALREADY_RUNNING {
        return Ok(());
    }
    if is_not_installed(&output) {
        bail!("service '{NAME}' is not installed; run `fgate service install`");
    }
    Err(format_win_error(SC, &["start", NAME], &output))
}

fn stop_and_wait(runner: &impl CommandRunner) -> Result<()> {
    let output = runner.run(SC, &["stop", NAME])?;
    if output.status_code == ERROR_SERVICE_NOT_ACTIVE {
        return Ok(());
    }
    if is_not_installed(&output) {
        bail!("service '{NAME}' is not installed; run `fgate service install`");
    }
    if !output.success() {
        return Err(format_win_error(SC, &["stop", NAME], &output));
    }

    if !needs_stop_poll(&output.stdout) {
        return Ok(());
    }

    for _ in 0..75 {
        let query = runner.run(SC, &["query", NAME])?;
        if is_not_installed(&query) || (query.success() && is_stopped_state(&query.stdout)) {
            return Ok(());
        }
        runner.sleep(Duration::from_millis(200));
    }

    let final_query = runner.run(SC, &["query", NAME])?;
    ensure!(
        is_not_installed(&final_query)
            || (final_query.success() && is_stopped_state(&final_query.stdout)),
        "Windows service '{NAME}' remained active after 15 seconds"
    );
    Ok(())
}

fn status(runner: &impl CommandRunner, out: &mut dyn Write) -> Result<()> {
    let output = runner.run(SC, &["query", NAME])?;
    if is_not_installed(&output) {
        writeln!(out, "Service is not installed.")?;
        return Ok(());
    }
    if !output.success() {
        return Err(format_win_error(SC, &["query", NAME], &output));
    }
    let report = if output.stdout.trim().is_empty() {
        &output.stderr
    } else {
        &output.stdout
    };
    writeln!(out, "{}", report.trim_end())?;
    Ok(())
}

fn run_checked_win(runner: &impl CommandRunner, program: &str, args: &[&str]) -> Result<()> {
    let output = runner.run(program, args)?;
    if output.success() {
        return Ok(());
    }
    Err(format_win_error(program, args, &output))
}

fn format_win_error(program: &str, args: &[&str], output: &CommandOutput) -> Error {
    let detail = output.detail();
    if is_access_denied(output) {
        anyhow!(
            "{program} {}: {detail} ({ADMIN_REQUIRED_MSG})",
            args.join(" ")
        )
    } else {
        anyhow!("{program} {}: {detail}", args.join(" "))
    }
}

fn is_access_denied(output: &CommandOutput) -> bool {
    if output.status_code == ERROR_ACCESS_DENIED {
        return true;
    }
    let combined = format!("{}\n{}", output.stdout, output.stderr).to_ascii_lowercase();
    combined.contains("access is denied") || combined.contains("failed 5:")
}

fn is_not_installed(output: &CommandOutput) -> bool {
    if output.status_code == ERROR_SERVICE_DOES_NOT_EXIST {
        return true;
    }
    let combined = format!("{}\n{}", output.stdout, output.stderr).to_ascii_lowercase();
    combined.contains("1060") || combined.contains("does not exist as an installed service")
}

fn is_stopped_state(stdout: &str) -> bool {
    stdout.contains("STOPPED")
}

fn needs_stop_poll(stdout: &str) -> bool {
    stdout.contains("STOP_PENDING") || stdout.contains("RUNNING")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reports_checkpoint_and_wait_hint_only_during_transitions() {
        for state in [
            "start-pending",
            "stop-pending",
            "continue-pending",
            "pause-pending",
        ] {
            assert_eq!(
                status_report(state, 2, Duration::from_millis(1500), ("win32", 5)),
                serde_json::json!({"state": state, "checkpoint": 2, "waitHintMs": 1500})
            );
        }
        for state in ["running", "stopped", "paused", "not-installed"] {
            assert_eq!(
                status_report(state, 2, Duration::from_millis(1500), ("win32", 0)),
                serde_json::json!({"state": state})
            );
        }

        assert_eq!(
            status_report("start-pending", 0, Duration::ZERO, ("win32", 0)),
            serde_json::json!({"state": "start-pending", "checkpoint": 0, "waitHintMs": 0})
        );
        let max_wait_ms = u64::from(u32::MAX);
        assert_eq!(
            status_report(
                "stop-pending",
                u32::MAX,
                Duration::from_millis(max_wait_ms),
                ("win32", 0)
            ),
            serde_json::json!({
                "state": "stop-pending",
                "checkpoint": u32::MAX,
                "waitHintMs": u32::MAX,
            })
        );
        assert_eq!(
            status_report(
                "stop-pending",
                2,
                Duration::from_millis(max_wait_ms + 1),
                ("win32", 0)
            ),
            serde_json::json!({"state": "stop-pending"})
        );
    }

    #[test]
    fn status_reports_nonzero_stopped_exit_codes_with_their_native_kind() {
        for (kind, code) in [("win32", 5), ("service-specific", u32::MAX)] {
            assert_eq!(
                status_report("stopped", 0, Duration::ZERO, (kind, code)),
                serde_json::json!({"state": "stopped", "exitCodeKind": kind, "exitCode": code})
            );
            assert_eq!(
                status_report("stopped", 0, Duration::ZERO, (kind, 0)),
                serde_json::json!({"state": "stopped"})
            );
            for state in ["running", "paused", "not-installed"] {
                assert_eq!(
                    status_report(state, 0, Duration::ZERO, (kind, code)),
                    serde_json::json!({"state": state})
                );
            }
        }
    }

    #[test]
    fn registration_matches_exact_install_image_and_service_modes() {
        use std::ffi::OsStr;

        let spec = Spec {
            exe: r"C:\Program Files\FerrumGate\fgate.exe".into(),
            config_dir: r"C:\Program Data\FerrumGate".into(),
            listen: Some("127.0.0.1:16680".into()),
            user: false,
            no_start: false,
        };
        let expected = windows_bin_path(&spec);
        let image_path = OsStr::new(&expected);
        assert!(registration_drift(&expected, image_path, true, true).is_empty());
        assert_eq!(
            registration_drift(&expected, image_path, false, true),
            ["service-type"]
        );
        assert_eq!(
            registration_drift(&expected, image_path, true, false),
            ["startup-mode"]
        );

        let different_config = Spec {
            config_dir: r"C:\Program Data\Other".into(),
            ..spec.clone()
        };
        let different_listener = Spec {
            listen: None,
            ..spec
        };
        for changed in [
            windows_bin_path(&different_config),
            windows_bin_path(&different_listener),
            format!("{expected} --extra-argument=sensitive-value"),
            expected.trim_start_matches('"').to_owned(),
        ] {
            assert_eq!(
                registration_drift(&expected, OsStr::new(&changed), true, true),
                ["image-path"]
            );
        }
    }

    #[test]
    fn registration_reports_only_state_and_drift_fields() -> Result<()> {
        let drift = registration_drift(
            "expected command",
            std::ffi::OsStr::new("actual sensitive command"),
            false,
            false,
        );
        for (observed, state, fields) in [
            (None, "missing", serde_json::json!([])),
            (Some([].as_slice()), "current", serde_json::json!([])),
            (
                Some(drift.as_slice()),
                "drifted",
                serde_json::json!(["image-path", "service-type", "startup-mode"]),
            ),
        ] {
            let mut text = Vec::new();
            write_registration(observed, false, &mut text)?;
            assert_eq!(text, format!("{state}\n").as_bytes());
            let mut json = Vec::new();
            write_registration(observed, true, &mut json)?;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&json)?,
                serde_json::json!({ "state": state, "drift": fields })
            );
            assert_eq!(json.last(), Some(&b'\n'));
        }
        Ok(())
    }

    #[test]
    fn preview_reports_registration_settings_without_writing_configuration() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let spec = Spec {
            exe: r"C:\Program Files\FerrumGate\fgate.exe".into(),
            config_dir: fixture.path().join("not created"),
            listen: Some("127.0.0.1:16680".into()),
            user: false,
            no_start: false,
        };
        let mut output = Vec::new();
        preview_spec(&spec, &mut output)?;
        let report = String::from_utf8(output)?;
        assert!(report.contains(r#"ImagePath: "C:\Program Files\FerrumGate\fgate.exe" run -c "#));
        for expected in [
            format!("StartType: {START_TYPE}"),
            format!("ConfigurationDirectoryDacl: {PROTECTED_DIR_SDDL}"),
            format!("FailureResetSeconds: {FAILURE_RESET_SECONDS}"),
            format!("FailureActions: {FAILURE_ACTIONS}"),
            format!("FailureFlag: {FAILURE_FLAG}"),
        ] {
            assert!(report.lines().any(|line| line == expected));
        }
        assert!(fixture.path().read_dir()?.next().is_none());

        let invalid = Spec {
            exe: "bad\npath.exe".into(),
            ..spec
        };
        let mut output = Vec::new();
        assert!(preview_spec(&invalid, &mut output).is_err());
        assert!(output.is_empty());
        Ok(())
    }
}
