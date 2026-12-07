//! WP-95 system service registration & install safety checks crate.

#![forbid(unsafe_code)]

use std::{
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

use anyhow::{Context, Result, ensure};
use fg_core as _;
pub use tokio_util::sync::CancellationToken;

pub mod manage;
pub mod runner;
pub mod safety;
pub mod unit;
#[cfg(windows)]
mod windows_host;

#[cfg(windows)]
pub use windows_host::dispatch_windows_service;

use unit::{Platform, Spec, default_config_dir, validate_spec};

/// A system service operation requested by the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Install {
        config_dir: Option<PathBuf>,
        listen: Option<SocketAddr>,
        no_start: bool,
    },
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
}

/// Control events delivered by a service control manager (such as Windows SCM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceControlEvent {
    /// Service manager requested a graceful stop (`SERVICE_CONTROL_STOP`).
    Stop,
    /// Host operating system is shutting down (`SERVICE_CONTROL_SHUTDOWN`).
    Shutdown,
}

/// Lifecycle states reported back to a service control manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    StartPending,
    Running,
    StopPending,
    Stopped { exit_code: i32 },
}

#[derive(Debug, Default)]
struct ControlState {
    states: Vec<ServiceState>,
    last_event: Option<ServiceControlEvent>,
    stopped: bool,
}

/// Thread-safe handle bridging service manager stop/shutdown control events to a
/// [`CancellationToken`] observed by the running FerrumGate server loop.
#[derive(Debug, Clone, Default)]
pub struct ServiceController {
    token: CancellationToken,
    inner: Arc<Mutex<ControlState>>,
    #[cfg(windows)]
    native: Option<windows_host::Control>,
}

impl ServiceController {
    /// Create a fresh service lifecycle controller with an uncancelled [`CancellationToken`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a clone of the [`CancellationToken`] cancelled when stop/shutdown is requested.
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Reports that the application has finished opening its listeners.
    ///
    /// # Errors
    /// Returns a Windows SCM error if reporting readiness fails.
    pub fn report_ready(&self) -> Result<()> {
        #[cfg(windows)]
        if let Some(control) = &self.native {
            return control.report_ready();
        }
        self.record_state(ServiceState::Running);
        Ok(())
    }

    /// Dispatch a [`ServiceControlEvent`] (`Stop` or `Shutdown`), transitioning the service
    /// to [`ServiceState::StopPending`] and cancelling the [`CancellationToken`].
    pub fn handle_event(&self, event: ServiceControlEvent) {
        {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.last_event = Some(event);
            if !guard.stopped {
                guard.states.push(ServiceState::StopPending);
            }
        }
        self.token.cancel();
    }

    /// Request a graceful service stop (`SERVICE_CONTROL_STOP`).
    pub fn request_stop(&self) {
        self.handle_event(ServiceControlEvent::Stop);
    }

    /// Notify the service of an operating system shutdown (`SERVICE_CONTROL_SHUTDOWN`).
    pub fn request_shutdown(&self) {
        self.handle_event(ServiceControlEvent::Shutdown);
    }

    /// Snapshot all [`ServiceState`] transitions recorded so far.
    #[must_use]
    pub fn states(&self) -> Vec<ServiceState> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .states
            .clone()
    }

    /// Return the most recent [`ServiceControlEvent`] delivered to this controller, if any.
    #[must_use]
    pub fn last_event(&self) -> Option<ServiceControlEvent> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_event
    }

    fn record_state(&self, state: ServiceState) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(state, ServiceState::Stopped { .. }) {
            guard.stopped = true;
        }
        guard.states.push(state);
    }
}

/// Detect whether the current process is running under the Windows Service Control Manager.
///
/// Always returns `false` on non-Windows targets.
#[must_use]
pub fn is_windows_service() -> bool {
    #[cfg(windows)]
    {
        if std::env::var_os("FERRUMGATE_WINDOWS_SERVICE")
            .is_some_and(|val| val == "1" || val.eq_ignore_ascii_case("true"))
        {
            return true;
        }
        std::env::var("SESSIONNAME")
            .is_ok_and(|session| session.is_empty() || session.eq_ignore_ascii_case("services"))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Run a service workload controlled by `controller`, recording SCM lifecycle transitions
/// (`StartPending` -> `Running` -> [`ServiceState::StopPending`] -> `Stopped`) and returning its exit code.
pub fn run_service_loop(
    controller: &ServiceController,
    run_fn: impl FnOnce(CancellationToken) -> i32,
) -> i32 {
    controller.record_state(ServiceState::StartPending);
    let token = controller.token();
    controller.record_state(ServiceState::Running);
    let exit_code = run_fn(token);
    controller.record_state(ServiceState::Stopped { exit_code });
    exit_code
}

/// Execute `run_fn` as a Windows service workload with a [`CancellationToken`] that is
/// cancelled upon SCM stop or shutdown requests.
pub fn run_as_windows_service(run_fn: impl FnOnce(CancellationToken)) -> i32 {
    let controller = ServiceController::new();
    run_service_loop(&controller, |token| {
        run_fn(token);
        0
    })
}

/// Execute the requested operation against the current platform's service manager.
pub fn run(action: Action, user: bool, out: &mut dyn Write) -> Result<()> {
    run_for_platform(Platform::detect(), action, user, out)
}

/// Write the service manager's status as a JSON object on Linux, macOS, Windows or OpenWrt.
pub fn status_json(user: bool, out: &mut dyn Write) -> Result<()> {
    let platform = Platform::detect();
    ensure!(
        !user || platform == Platform::Darwin,
        "--user requires macOS"
    );
    match platform {
        Platform::OpenWrt => manage::openwrt::status(&runner::SystemRunner, true, out),
        Platform::Linux => manage::systemd::status_json(&runner::SystemRunner, out),
        #[cfg(target_os = "macos")]
        Platform::Darwin => {
            let user_uid = user
                .then(|| runner::current_euid().context("determine the current user's ID"))
                .transpose()?;
            manage::launchd::status_json(&runner::SystemRunner, user_uid, out)
        }
        #[cfg(windows)]
        Platform::Windows => manage::windows::status_json(out),
        _ => anyhow::bail!(
            "JSON service status is unavailable on {}",
            platform.as_str()
        ),
    }
}

/// Execute the requested operation for an explicit [`Platform`].
///
/// Exposed alongside [`run`] so unsupported-platform fallback (`Platform::Other`) and
/// cross-platform validation rules can be verified deterministically on any host OS.
pub fn run_for_platform(
    platform: Platform,
    action: Action,
    user: bool,
    out: &mut dyn Write,
) -> Result<()> {
    ensure!(
        !user || platform == Platform::Darwin,
        "--user requires macOS"
    );
    if let Action::Install { listen, .. } = &action {
        validate_listen(*listen)?;
    }

    match platform {
        Platform::OpenWrt => manage::openwrt::run(&runner::SystemRunner, action, out),
        #[cfg(target_os = "linux")]
        Platform::Linux => manage::systemd::run(
            &runner::SystemRunner,
            std::path::Path::new(unit::SYSTEMD_UNIT_PATH),
            action,
            out,
        ),
        #[cfg(target_os = "macos")]
        Platform::Darwin => manage::launchd::run(&runner::SystemRunner, action, user, out),
        #[cfg(target_os = "windows")]
        Platform::Windows => manage::windows::run(&runner::SystemRunner, action, out),
        _ => manage::other::run(platform, &action, out),
    }
}

/// Write the registration descriptor that would be used by an install.
///
/// Resolves and validates the same executable, listener, and configuration
/// paths as install. No service manager or configuration files are touched.
pub fn preview_install(
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    user: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let platform = Platform::detect();
    ensure!(
        matches!(
            platform,
            Platform::Linux | Platform::Darwin | Platform::Windows
        ),
        "service install preview is unavailable on {}",
        platform.as_str()
    );
    let spec = resolve_preview_spec(platform, config_dir, listen, user)?;
    if platform == Platform::Windows {
        return manage::windows::preview_spec(&spec, out);
    }
    let descriptor = unix_descriptor(platform, &spec);
    out.write_all(descriptor.as_bytes())?;
    Ok(())
}

/// Compare a saved service registration with the install plan or packaged OpenWrt script.
///
/// On Windows, compare the SCM image path and arguments, own-process type, and
/// automatic start mode. Writes only `current`, `drifted` or `missing`.
pub fn check_registration(
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    user: bool,
    registration: Option<PathBuf>,
    out: &mut dyn Write,
) -> Result<()> {
    check_registration_with_format(config_dir, listen, user, registration, false, out)
}

/// Compare the saved service registration and write its state and drift fields as JSON.
pub fn check_registration_json(
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    user: bool,
    registration: Option<PathBuf>,
    out: &mut dyn Write,
) -> Result<()> {
    check_registration_with_format(config_dir, listen, user, registration, true, out)
}

/// Compare the installed Linux or macOS descriptor and loaded registration with the install plan.
///
/// Linux checks the unit source, drop-ins and pending daemon reload. macOS checks the plist
/// source, executable and arguments in the selected system or user domain.
/// # Errors
/// Returns an error on unsupported platforms, invalid install arguments, or a failed read-only query.
pub fn check_loaded_registration(
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    user: bool,
    json: bool,
    out: &mut dyn Write,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let platform = Platform::detect();
        ensure!(
            platform == Platform::Linux,
            "--loaded requires Linux systemd or macOS launchd"
        );
        let spec = resolve_preview_spec(platform, config_dir, listen, user)?;
        manage::systemd::check_loaded_registration(
            &runner::SystemRunner,
            std::path::Path::new(unit::SYSTEMD_UNIT_PATH),
            unit::systemd_unit(&spec).as_bytes(),
            json,
            out,
        )
    }
    #[cfg(target_os = "macos")]
    {
        let spec = resolve_preview_spec(Platform::Darwin, config_dir, listen, user)?;
        let (plist, uid) = if user {
            let plist = manage::launchd::user_plist()
                .context("an absolute HOME is required for the user launch agent")?;
            let uid = runner::current_euid().context("determine the current user's ID")?;
            (plist, Some(uid))
        } else {
            (PathBuf::from(manage::launchd::SYSTEM_PLIST), None)
        };
        manage::launchd::check_loaded_registration(
            &runner::SystemRunner,
            &plist,
            uid,
            &spec,
            json,
            out,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (config_dir, listen, user, json, out);
        anyhow::bail!("--loaded requires Linux systemd or macOS launchd")
    }
}

fn check_registration_with_format(
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    user: bool,
    registration: Option<PathBuf>,
    json: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let platform = Platform::detect();
    #[cfg(windows)]
    if platform == Platform::Windows {
        ensure!(
            registration.is_none(),
            "--registration is unavailable on Windows; SCM checks the installed FerrumGate service"
        );
        let spec = resolve_preview_spec(platform, config_dir, listen, user)?;
        return manage::windows::check_registration(&spec, json, out);
    }
    #[cfg(unix)]
    if platform == Platform::OpenWrt {
        ensure!(!user, "--user requires macOS");
        ensure!(
            config_dir.is_none() && listen.is_none(),
            "OpenWrt checks the packaged init script; omit --config-dir and --listen"
        );
        return manage::openwrt::check_registration(registration.as_deref(), json, out);
    }
    #[cfg(unix)]
    if matches!(platform, Platform::Linux | Platform::Darwin) {
        let spec = resolve_preview_spec(platform, config_dir, listen, user)?;
        let path = match (registration, platform, user) {
            (Some(path), _, _) => path,
            (None, Platform::Linux, _) => PathBuf::from(unit::SYSTEMD_UNIT_PATH),
            (None, Platform::Darwin, true) => manage::launchd::user_plist()
                .context("an absolute HOME is required for the user launch agent")?,
            (None, Platform::Darwin, false) => PathBuf::from(manage::launchd::SYSTEM_PLIST),
            _ => unreachable!("platform checked above"),
        };
        let descriptor = unix_descriptor(platform, &spec);
        return manage::check_registration_file(&path, descriptor.as_bytes(), json, out);
    }
    #[cfg(not(unix))]
    let _ = (config_dir, listen, user, registration, out);
    ensure!(
        !json,
        "JSON service registration check is unavailable on {}",
        platform.as_str()
    );
    anyhow::bail!(
        "service registration check is unavailable on {}",
        platform.as_str()
    )
}

fn unix_descriptor(platform: Platform, spec: &Spec) -> String {
    match platform {
        Platform::Linux => unit::systemd_unit(spec),
        Platform::Darwin => unit::launchd_plist(spec, &spec.config_dir.join("launchd.log")),
        _ => unreachable!("expected a Unix registration descriptor"),
    }
}

fn resolve_preview_spec(
    platform: Platform,
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    user: bool,
) -> Result<Spec> {
    ensure!(
        !user || platform == Platform::Darwin,
        "--user requires macOS"
    );
    validate_listen(listen)?;
    if user {
        ensure!(
            std::env::var_os("HOME").is_some_and(|home| PathBuf::from(home).is_absolute()),
            "an absolute HOME is required for the user launch agent"
        );
    }
    resolve_spec(config_dir, listen, false, user)
}

fn validate_listen(listen: Option<SocketAddr>) -> Result<()> {
    ensure!(
        listen.is_none_or(|address| address.ip().is_loopback()),
        "management listener must bind to loopback"
    );
    Ok(())
}

pub(crate) fn resolve_spec(
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    no_start: bool,
    user: bool,
) -> Result<Spec> {
    let exe = std::env::current_exe()?
        .canonicalize()
        .context("resolve final fgate executable")?;
    let config_dir = config_dir.unwrap_or_else(|| default_config_dir(user));
    let config_dir = std::path::absolute(config_dir).context("resolve configuration directory")?;
    let spec = Spec {
        exe,
        config_dir,
        listen: listen.map(|address| address.to_string()),
        user,
        no_start,
    };
    validate_spec(&spec)?;
    Ok(spec)
}
