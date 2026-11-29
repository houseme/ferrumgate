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
        #[arg(long = "listen", value_parser = parse_listen)]
        listen: Option<SocketAddr>,
        /// Register automatic startup without starting immediately.
        #[arg(long)]
        no_start: bool,
        /// Print the registration descriptor without installing (Linux and macOS).
        #[arg(long)]
        dry_run: bool,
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
    Status,
}

fn parse_listen(raw: &str) -> Result<SocketAddr, std::net::AddrParseError> {
    if raw.starts_with(':') {
        return format!("127.0.0.1{raw}").parse();
    }
    raw.parse()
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
        ServiceAction::Uninstall => Action::Uninstall,
        ServiceAction::Start => Action::Start,
        ServiceAction::Stop => Action::Stop,
        ServiceAction::Restart => Action::Restart,
        ServiceAction::Status => Action::Status,
    };
    fg_service::run(action, args.user, &mut io::stdout().lock())
}
