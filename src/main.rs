#![forbid(unsafe_code)]

#[cfg(all(feature = "mod-backup", any(target_os = "linux", target_os = "macos")))]
mod backup_restore;
mod bootstrap;
#[cfg(feature = "mod-cron")]
mod cron;
mod ctl;
#[cfg(all(
    feature = "mod-filebrowser",
    any(target_os = "linux", target_os = "macos")
))]
mod filebrowser_prepare;
mod listen;
mod logging;
mod mcp;
use ferrumgate::migrate_toml;

mod offline;
mod publicip;
mod release_verify;
mod restart;
mod service;

use std::{
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "fgate",
    version,
    about = "FerrumGate reverse proxy",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(flatten)]
    run: RunOptions,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args)]
struct RunOptions {
    /// Configuration directory (FERRUMGATE_CONFIG_DIR or ./data by default).
    #[arg(short = 'c', long)]
    config_dir: Option<PathBuf>,
    /// Override the loopback management listener.
    #[arg(long, alias = "listen")]
    admin_listen: Option<SocketAddr>,
    /// Serve an operator-provided management UI build directory (Unix only).
    #[arg(long)]
    admin_ui_dir: Option<PathBuf>,
    /// External management origin for Passkey and OAuth callbacks.
    #[arg(long)]
    admin_origin: Option<fg_auth::passkey::Url>,
    /// Apply declarative configuration (defaults to FERRUMGATE_APPLY_DIR).
    #[arg(long)]
    apply: Option<PathBuf>,
    /// Require the SHA-256 reported by `plan-apply` before applying declarative files.
    #[arg(long, value_name = "SHA256")]
    expect_apply_plan: Option<String>,
    /// Also serve management over this Unix socket for the fnOS gateway.
    #[arg(long)]
    gateway_socket: Option<PathBuf>,
    /// External path prefix used by the unified gateway.
    #[arg(long, requires = "gateway_socket", value_parser = fg_admin::gateway::normalize_prefix)]
    gateway_prefix: Option<String>,
    /// Enable read-only management demo mode.
    #[arg(long)]
    demo: bool,
    /// Override the runtime log level.
    #[arg(long)]
    log_level: Option<tracing::Level>,
}

#[derive(Subcommand)]
enum Command {
    /// Export management API documentation without starting a listener.
    ApiDocs {
        #[arg(required_unless_present = "list_modules")]
        directory: Option<PathBuf>,
        /// Include an optional module using a local fixture. This flag can be repeated.
        #[arg(long = "module", value_parser = bootstrap::API_DOCS_MODULES)]
        modules: Vec<String>,
        /// Include every optional management module available in this build and on this platform.
        #[arg(long, conflicts_with = "modules")]
        all_modules: bool,
        /// List optional module IDs and build availability as JSON.
        #[arg(long, conflicts_with_all = ["directory", "modules", "all_modules", "check"])]
        list_modules: bool,
        /// Verify both existing documents against the selected catalogue without rewriting them.
        #[arg(long)]
        check: bool,
    },
    /// Validate and compile the configuration without opening listeners.
    Check {
        #[arg(long, required_unless_present = "dir", conflicts_with = "dir")]
        config: Option<PathBuf>,
        /// Validate a configuration directory.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Validate a management UI build directory without serving it (Unix only).
        #[arg(long, requires = "dir")]
        admin_ui_dir: Option<PathBuf>,
        /// Also validate the management UI entry page under this gateway prefix.
        #[arg(long, requires = "admin_ui_dir", value_parser = fg_admin::gateway::normalize_prefix)]
        gateway_prefix: Option<String>,
    },
    /// Preview declarative configuration changes as JSON without writing either directory.
    PlanApply {
        /// Destination configuration directory to compare against.
        #[arg(short = 'c', long)]
        config_dir: PathBuf,
        /// Directory containing the proposed declarative JSON files.
        #[arg(long)]
        apply: PathBuf,
    },
    /// Verify a local release artifact against a signed checksum manifest.
    VerifyRelease(release_verify::VerifyReleaseArgs),
    /// Prepare a private File Browser executable from a local artifact and its trusted digest.
    #[cfg(all(
        feature = "mod-filebrowser",
        any(target_os = "linux", target_os = "macos")
    ))]
    PrepareFileBrowser(filebrowser_prepare::PrepareFileBrowserArgs),
    /// Recover a backup into a new private configuration directory.
    #[cfg(all(feature = "mod-backup", any(target_os = "linux", target_os = "macos")))]
    RestoreBackup(backup_restore::RestoreBackupArgs),
    /// Run the gateway and management API from a configuration directory.
    Run(RunOptions),
    /// Manage the system service.
    Service {
        #[command(flatten)]
        args: service::ServiceArgs,
    },
    /// Convert a legacy TOML configuration into the new configuration
    /// directory (webservice.json + ssl.json + portforward.json).
    Migrate {
        /// The legacy schema_version = 1 TOML file (read-only).
        #[arg(long)]
        config: PathBuf,
        /// The target configuration directory; must be new or empty
        /// unless --force (existing documents move to `backup-<timestamp>`).
        #[arg(long)]
        dir: PathBuf,
        /// Back up and replace existing documents in the target directory.
        #[arg(long)]
        force: bool,
        /// Write the migration report as JSON instead of stdout.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Import configuration from another Gately instance.
    Import {
        #[command(subcommand)]
        source: ImportSource,
    },
    /// Run the gateway.
    Serve {
        /// The legacy TOML configuration file, or (WP-39) a configuration
        /// directory containing ferrumgate.json + webservice.json.
        #[arg(long)]
        config: PathBuf,
        /// Override the runtime log level.
        #[arg(long)]
        log_level: Option<tracing::Level>,
        /// Persist runtime logs to an absolute directory.
        #[arg(long)]
        log_dir: Option<PathBuf>,
        #[command(flatten)]
        admin: Box<bootstrap::AdminOptions>,
    },
    /// Reset the administrator password using the private configuration directory.
    ResetPassword {
        #[arg(long)]
        admin_dir: PathBuf,
        #[arg(long)]
        disable_totp: bool,
    },
    /// Disable administrator TOTP using the private configuration directory.
    ResetTotp {
        #[arg(long)]
        admin_dir: PathBuf,
    },
    /// Roll back a configuration change using the private configuration directory.
    Rollback {
        /// Private configuration directory (defaults to ./data).
        #[arg(
            short = 'c',
            long = "admin-dir",
            alias = "config-dir",
            default_value = "./data"
        )]
        admin_dir: PathBuf,
        /// List rollback candidates without changing anything.
        #[arg(long)]
        list: bool,
        /// List the newest retained versions of one configuration.
        #[arg(
            long,
            value_name = "CONFIG",
            conflicts_with_all = ["list", "last", "pending", "restart", "config", "version", "yes"]
        )]
        list_config: Option<String>,
        /// Undo the most recent configuration save.
        #[arg(long)]
        last: bool,
        /// Roll back the pending unconfirmed change.
        #[arg(long)]
        pending: bool,
        /// Ask the Unix daemon to restart for an already applied guarded change.
        #[arg(long, requires = "pending", conflicts_with_all = ["list", "last", "config", "version"])]
        restart: bool,
        /// Target configuration name (requires --version).
        #[arg(long, requires = "version")]
        config: Option<String>,
        /// Target history version (requires --config).
        #[arg(long, requires = "config")]
        version: Option<String>,
        /// Skip the interactive confirmation.
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Call the management API of a running instance with an API token.
    Ctl {
        /// Instance base URL (defaults to the saved config, then http://127.0.0.1:16680).
        #[arg(long, short = 'u')]
        url: Option<String>,
        /// API token (defaults to the saved config or FERRUMGATE_TOKEN).
        #[arg(long, short = 't')]
        token: Option<String>,
        /// Skip TLS certificate verification.
        #[arg(long)]
        insecure: bool,
        /// Print the response body verbatim instead of formatted JSON.
        #[arg(long)]
        raw: bool,
        #[command(subcommand)]
        verb: CtlVerb,
    },
    /// Serve the management API as MCP tools over standard input/output.
    Mcp {
        #[command(flatten)]
        args: McpArgs,
    },
}

#[derive(Subcommand)]
enum ImportSource {
    /// Import a Gately configuration directory into FerrumGate.
    Gately {
        /// Source Gately configuration directory (read-only).
        #[arg(long)]
        dir: PathBuf,
        /// Target FerrumGate configuration directory (defaults to ./data).
        #[arg(long, default_value = "./data")]
        target: PathBuf,
        /// Only import the listed module IDs (repeatable or comma-separated).
        #[arg(long, value_delimiter = ',')]
        include: Vec<String>,
        /// Handling of account.json and tokens.json: skip (default) or import.
        #[arg(long, value_enum, default_value_t = ferrumgate::import_gately::AccountPolicy::Skip)]
        accounts: ferrumgate::import_gately::AccountPolicy,
        /// Write converted configurations to the target directory (default is dry-run).
        #[arg(long)]
        apply: bool,
        /// Allow overwriting a non-empty target directory (backs up overwritten files first).
        #[arg(long)]
        force: bool,
        /// Write the structured JSON report to this file.
        #[arg(long)]
        report: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CtlVerb {
    /// List operations the token may call, optionally filtered by keyword.
    Ls { filter: Option<String> },
    /// GET an API path.
    Get { path: String },
    /// POST an API path with a JSON body (literal, @file or -).
    Post { path: String, body: Option<String> },
    /// PUT an API path with a JSON body (literal, @file or -).
    Put { path: String, body: Option<String> },
    /// DELETE an API path.
    Delete { path: String },
    /// PATCH an API path with a JSON body (literal, @file or -).
    Patch { path: String, body: Option<String> },
    /// Verify a token against an instance and save the connection.
    Login { url: String, token: String },
}

/// `fgate mcp`: expose the management API as MCP tools over stdio.
#[derive(Args)]
struct McpArgs {
    /// Instance base URL (defaults to the saved config, then FERRUMGATE_URL).
    #[arg(long, short = 'u')]
    url: Option<String>,
    /// API token (defaults to the saved config or FERRUMGATE_TOKEN).
    #[arg(long, short = 't')]
    token: Option<String>,
    /// Also expose write operations (GET/HEAD only by default).
    #[arg(long)]
    write: bool,
    /// Skip TLS certificate verification.
    #[arg(long)]
    insecure: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(windows)]
    if matches!(&cli.command, None | Some(Command::Run(_))) {
        return fg_service::dispatch_windows_service(move |control| run_cli(cli, control));
    }
    run_cli(cli, None)
}

#[tokio::main]
async fn run_cli(
    Cli { run, command }: Cli,
    control: Option<fg_service::ServiceController>,
) -> Result<()> {
    match command.unwrap_or(Command::Run(run)) {
        Command::ApiDocs {
            directory,
            modules,
            all_modules,
            list_modules,
            check,
        } => {
            if list_modules {
                bootstrap::list_api_docs_modules()
            } else {
                let directory =
                    directory.context("API documentation requires an output directory")?;
                bootstrap::export_api_docs(&directory, &modules, all_modules, check)
            }
        }
        Command::PlanApply { config_dir, apply } => {
            let plan = tokio::task::spawn_blocking(move || {
                fg_config::apply::plan_config_dir(&config_dir, &apply)
            })
            .await??;
            println!("{}", serde_json::to_string_pretty(&plan)?);
            Ok(())
        }
        Command::Check {
            config,
            dir,
            admin_ui_dir,
            gateway_prefix,
        } => {
            if let Some(dir) = &dir {
                ensure!(
                    dir.is_dir(),
                    "{} is not a configuration directory",
                    dir.display()
                );
            }
            let config = config
                .or(dir)
                .ok_or_else(|| anyhow::anyhow!("missing configuration path"))?;
            fg_gateway::check_config(&config).await?;
            if let Some(directory) = admin_ui_dir {
                tokio::task::spawn_blocking(move || {
                    fg_admin::AdminAssets::from_directory(
                        &directory,
                        &config,
                        "",
                        gateway_prefix.as_deref(),
                    )
                })
                .await?
                .context("validate management UI assets")?;
            }
            println!("configuration is valid");
            Ok(())
        }
        Command::VerifyRelease(args) => release_verify::run(args),
        #[cfg(all(
            feature = "mod-filebrowser",
            any(target_os = "linux", target_os = "macos")
        ))]
        Command::PrepareFileBrowser(args) => filebrowser_prepare::run(args),
        #[cfg(all(feature = "mod-backup", any(target_os = "linux", target_os = "macos")))]
        Command::RestoreBackup(args) => backup_restore::run(args).await,
        Command::Migrate {
            config,
            dir,
            force,
            report,
        } => crate::migrate_toml::run(&crate::migrate_toml::MigrateOptions {
            config,
            dir,
            force,
            report,
        }),
        Command::Import { source } => match source {
            ImportSource::Gately {
                dir,
                target,
                include,
                accounts,
                apply,
                force,
                report,
            } => {
                let options = ferrumgate::import_gately::ImportOptions {
                    source_dir: dir,
                    target_dir: target,
                    dry_run: !apply,
                    force,
                    include,
                    accounts,
                    report_file: report,
                };
                let result = ferrumgate::import_gately::run_import(&options)?;
                print!("{}", result.format_human(&options.target_dir));
                ensure!(
                    !result.has_failures(),
                    "Gately import completed with {} failed module(s)",
                    result.summary.failed + result.summary.unsupported_version
                );
                Ok(())
            }
        },
        Command::ResetPassword {
            admin_dir,
            disable_totp,
        } => {
            confirm_reset()?;
            let password = rpassword::prompt_password("New administrator password: ")?;
            let again = rpassword::prompt_password("Repeat administrator password: ")?;
            ensure!(password == again, "passwords do not match");
            submit_reset(
                admin_dir,
                fg_auth::ResetRequest::password(&password, disable_totp)?,
            )
        }
        Command::ResetTotp { admin_dir } => {
            confirm_reset()?;
            submit_reset(admin_dir, fg_auth::ResetRequest::totp()?)
        }
        Command::Ctl {
            url,
            token,
            insecure,
            raw,
            verb,
        } => {
            let command = match verb {
                CtlVerb::Ls { filter } => ctl::commands::Command::Ls { filter },
                CtlVerb::Get { path } => ctl::commands::Command::Get { path },
                CtlVerb::Post { path, body } => ctl::commands::Command::Call {
                    method: hyper::Method::POST,
                    path,
                    body,
                },
                CtlVerb::Put { path, body } => ctl::commands::Command::Call {
                    method: hyper::Method::PUT,
                    path,
                    body,
                },
                CtlVerb::Delete { path } => ctl::commands::Command::Call {
                    method: hyper::Method::DELETE,
                    path,
                    body: None,
                },
                CtlVerb::Patch { path, body } => ctl::commands::Command::Call {
                    method: hyper::Method::PATCH,
                    path,
                    body,
                },
                CtlVerb::Login { url, token } => ctl::commands::Command::Login { url, token },
            };
            // Usage problems exit with 2; transport errors abort with 1.
            match ctl::run(
                ctl::CtlOptions {
                    url,
                    token,
                    insecure,
                    raw,
                },
                command,
            )
            .await
            {
                Err(error) => {
                    eprintln!("Error: {error:#}");
                    std::process::exit(2);
                }
                Ok(code) if code != 0 => std::process::exit(code),
                Ok(_) => Ok(()),
            }
        }
        Command::Mcp { args } => {
            let McpArgs {
                url,
                token,
                write,
                insecure,
            } = args;
            let environment = match (
                std::env::var("FERRUMGATE_URL"),
                std::env::var("FERRUMGATE_TOKEN"),
            ) {
                (Ok(url), Ok(token)) => Some((url, token)),
                (Ok(url), Err(_)) => Some((url, String::new())),
                (Err(_), Ok(token)) => Some((String::new(), token)),
                (Err(_), Err(_)) => None,
            };
            let config = ctl::config::CtlConfig::resolve(
                ctl::config::CtlConfig::load(),
                environment,
                ctl::config::Overrides {
                    url,
                    token,
                    insecure,
                },
            );
            mcp::run(mcp::McpOptions {
                url: config.url,
                token: config.token,
                insecure: config.insecure,
                write,
            })
            .await
        }
        Command::Rollback {
            admin_dir,
            list,
            list_config,
            pending,
            restart,
            last,
            config,
            version,
            yes,
        } => match offline::run(offline::RollbackOptions {
            config_dir: admin_dir,
            list,
            list_config,
            pending,
            restart,
            last,
            config,
            version,
            yes,
        }) {
            Ok(code) => {
                std::process::exit(code);
            }
            Err(error) => {
                eprintln!("Error: {error:#}");
                std::process::exit(1);
            }
        },
        Command::Serve {
            config,
            log_level,
            log_dir,
            admin,
        } => serve(config, log_level, log_dir, *admin, None).await,
        Command::Run(options) => {
            let directory = options
                .config_dir
                .or_else(|| std::env::var_os("FERRUMGATE_CONFIG_DIR").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("./data"));
            ensure!(
                !directory.as_os_str().is_empty(),
                "configuration directory is empty"
            );
            let directory = std::path::absolute(directory)?;
            let apply_dir = options
                .apply
                .or_else(|| std::env::var_os("FERRUMGATE_APPLY_DIR").map(PathBuf::from));
            if let Some(expected) = &options.expect_apply_plan {
                ensure!(
                    apply_dir.is_some(),
                    "--expect-apply-plan requires --apply or FERRUMGATE_APPLY_DIR"
                );
                ensure!(
                    expected.len() == 64 && expected.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "--expect-apply-plan must be a 64-digit hexadecimal SHA-256"
                );
            }
            let mut admin = bootstrap::AdminOptions::for_directory(
                directory.clone(),
                options.admin_listen,
                options.admin_origin,
                apply_dir,
                options.gateway_socket,
                options.gateway_prefix.unwrap_or_default(),
                options.demo,
            );
            admin.admin_ui_dir = options.admin_ui_dir;
            admin.expect_apply_plan = options.expect_apply_plan;
            serve(directory, options.log_level, None, admin, control).await
        }
        Command::Service { args } => service::run(args),
    }
}

async fn serve(
    config: PathBuf,
    log_level: Option<tracing::Level>,
    log_dir: Option<PathBuf>,
    admin: bootstrap::AdminOptions,
    control: Option<fg_service::ServiceController>,
) -> Result<()> {
    let logs = logging::RuntimeLogs::start(log_level, log_dir, admin.enabled())?;
    let outcome = bootstrap::serve(config, admin, &logs, control.as_ref()).await;
    logs.shutdown().await;
    match (outcome?, control) {
        (bootstrap::Outcome::Exit, _) => Ok(()),
        (bootstrap::Outcome::Restart, Some(control)) => {
            // An explicit SCM stop takes precedence over an in-flight management restart.
            ensure!(
                control.token().is_cancelled(),
                "Windows service restart requested"
            );
            Ok(())
        }
        (bootstrap::Outcome::Restart, None) => restart::exec_self(
            std::env::current_exe()?,
            std::env::args_os().skip(1).collect(),
        ),
    }
}

fn confirm_reset() -> Result<()> {
    eprint!("Type yes to reset the administrator credentials: ");
    io::stderr().flush()?;
    let mut response = String::new();
    io::stdin().read_line(&mut response)?;
    ensure!(response.trim() == "yes", "reset cancelled");
    Ok(())
}

fn submit_reset(directory: PathBuf, request: fg_auth::ResetRequest) -> Result<()> {
    match fg_auth::submit_reset(fg_config::ConfigStore::open(&directory)?, request)? {
        fg_auth::ResetStatus::Applied => println!("Administrator reset applied"),
        fg_auth::ResetStatus::Pending => {
            println!("Administrator reset queued for the running service")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_rejects_a_relative_gateway_prefix_or_no_socket() {
        assert!(
            Cli::try_parse_from([
                "fgate",
                "run",
                "--gateway-socket",
                "gateway.sock",
                "--gateway-prefix",
                "relative",
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["fgate", "--gateway-prefix", "/app"]).is_err());
    }
}
