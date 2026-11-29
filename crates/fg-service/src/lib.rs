//! WP-95 system service registration & install safety checks crate.

#![forbid(unsafe_code)]

use std::{io::Write, net::SocketAddr, path::PathBuf};

use anyhow::{Result, bail, ensure};

pub mod runner;
pub mod safety;
pub mod unit;

#[cfg(any(target_os = "linux", target_os = "macos", all(unix, test)))]
mod manage;

use unit::Platform;

/// A system service operation requested by the CLI.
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

/// Execute the requested operation against the target platform's service manager.
pub fn run(action: Action, user: bool, out: &mut dyn Write) -> Result<()> {
    let platform = Platform::current();
    ensure!(
        !user || platform == Platform::Darwin,
        "--user requires macOS"
    );
    if let Action::Install { listen, .. } = &action {
        ensure!(
            listen.is_none_or(|address| address.ip().is_loopback()),
            "management listener must bind to loopback"
        );
    }

    match platform {
        #[cfg(target_os = "linux")]
        Platform::Linux => manage::systemd::run(
            &runner::SystemRunner,
            std::path::Path::new(unit::SYSTEMD_UNIT_PATH),
            action,
            out,
        ),
        #[cfg(target_os = "macos")]
        Platform::Darwin => manage::launchd::run(&runner::SystemRunner, action, user, out),
        _ => {
            let _ = (action, out);
            bail!(
                "service registration is unavailable on {}; run `fgate run -c <directory>` with the platform's service manager",
                platform.as_str()
            )
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", all(unix, test)))]
fn resolve_spec(
    config_dir: Option<PathBuf>,
    listen: Option<SocketAddr>,
    no_start: bool,
    user: bool,
) -> Result<unit::Spec> {
    use anyhow::Context;
    use unit::{Spec, default_config_dir, validate_spec};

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
