use std::{io, net::SocketAddr, path::PathBuf};

use anyhow::Result;
use clap::{Args, Subcommand};
use fg_service::Action;

#[derive(Args)]
pub(crate) struct ServiceArgs {
    /// Manage the current user's login agent on macOS.
    #[arg(long, global = true)]
    user: bool,
    #[command(subcommand)]
    action: ServiceAction,
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Register the service and start it.
    Install {
        /// Configuration directory (defaults to the platform location).
        #[arg(short = 'c', long)]
        config_dir: Option<PathBuf>,
        /// Override the loopback management listener.
        #[arg(long = "listen", value_parser = fg_core::settings::management_bind_address)]
        listen: Option<SocketAddr>,
        /// Register automatic startup without starting immediately.
        #[arg(long)]
        no_start: bool,
        /// Print the registration descriptor without installing (Linux, macOS, Windows).
        #[arg(long)]
        dry_run: bool,
    },
    /// Check the saved registration for drift (Linux, macOS, Windows or OpenWrt).
    CheckRegistration {
        /// Expected configuration directory (Linux, macOS or Windows).
        #[arg(short = 'c', long)]
        config_dir: Option<PathBuf>,
        /// Expected loopback management listener override (Linux, macOS or Windows).
        #[arg(long = "listen", value_parser = fg_core::settings::management_bind_address)]
        listen: Option<SocketAddr>,
        /// Check a specified descriptor instead of the installed file (Unix only).
        #[arg(long)]
        registration: Option<PathBuf>,
        /// Also check the registration loaded by Linux systemd or macOS launchd.
        #[arg(long, conflicts_with = "registration")]
        loaded: bool,
        /// Print registration state and drift fields as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Stop and unregister the service, keeping the configuration directory.
    Uninstall,
    /// Start a registered service.
    Start,
    /// Stop the service.
    Stop,
    /// Restart the service.
    Restart,
    /// Show the service status.
    Status {
        /// Print a JSON status object (Linux systemd, macOS launchd, Windows SCM or OpenWrt).
        ///
        /// On macOS, query the system service by default or the login agent with --user.
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn run(args: ServiceArgs) -> Result<()> {
    let action = match args.action {
        ServiceAction::Install {
            config_dir,
            listen,
            dry_run: true,
            ..
        } => {
            return fg_service::preview_install(
                config_dir,
                listen,
                args.user,
                &mut io::stdout().lock(),
            );
        }
        ServiceAction::Install {
            config_dir,
            listen,
            no_start,
            dry_run: false,
        } => Action::Install {
            config_dir,
            listen,
            no_start,
        },
        ServiceAction::CheckRegistration {
            config_dir,
            listen,
            registration,
            loaded,
            json,
        } => {
            if loaded {
                return fg_service::check_loaded_registration(
                    config_dir,
                    listen,
                    args.user,
                    json,
                    &mut io::stdout().lock(),
                );
            }
            let check = if json {
                fg_service::check_registration_json
            } else {
                fg_service::check_registration
            };
            return check(
                config_dir,
                listen,
                args.user,
                registration,
                &mut io::stdout().lock(),
            );
        }
        ServiceAction::Uninstall => Action::Uninstall,
        ServiceAction::Start => Action::Start,
        ServiceAction::Stop => Action::Stop,
        ServiceAction::Restart => Action::Restart,
        ServiceAction::Status { json: true } => {
            return fg_service::status_json(args.user, &mut io::stdout().lock());
        }
        ServiceAction::Status { json: false } => Action::Status,
    };
    fg_service::run(action, args.user, &mut io::stdout().lock())
}
