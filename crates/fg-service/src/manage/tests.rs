use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};

use anyhow::Result;

use crate::{
    Action,
    runner::{CommandOutput, CommandRunner},
    unit::LABEL,
};

use super::{launchd, systemd};

struct Runner {
    command: &'static str,
    root: bool,
    responses: RefCell<VecDeque<CommandOutput>>,
    calls: RefCell<Vec<Vec<String>>>,
    sleeps: Cell<usize>,
}

impl Runner {
    fn new(command: &'static str, responses: impl IntoIterator<Item = CommandOutput>) -> Self {
        Self {
            command,
            root: true,
            responses: RefCell::new(responses.into_iter().collect()),
            calls: RefCell::default(),
            sleeps: Cell::default(),
        }
    }
}

impl CommandRunner for Runner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        assert_eq!(program, self.command);
        self.calls
            .borrow_mut()
            .push(args.iter().map(|arg| (*arg).to_owned()).collect());
        Ok(self
            .responses
            .borrow_mut()
            .pop_front()
            .expect("unexpected service-manager call"))
    }

    fn has_command(&self, program: &str) -> bool {
        program == self.command
    }

    fn is_root(&self) -> bool {
        self.root
    }

    fn sleep(&self, duration: Duration) {
        assert_eq!(duration, Duration::from_millis(200));
        self.sleeps.set(self.sleeps.get() + 1);
    }
}

fn install(config: &Path, no_start: bool) -> Action {
    Action::Install {
        config_dir: Some(config.to_owned()),
        listen: Some("127.0.0.1:16681".parse().unwrap()),
        no_start,
    }
}

#[test]
fn systemd_registers_restarts_and_uninstalls_without_removing_config() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let unit = dir.path().join("units/ferrumgate.service");
    let config = dir.path().join("config");
    let runner = Runner::new(systemd::SYSTEMCTL, [""; 5].map(CommandOutput::ok));
    let mut out = Vec::new();

    systemd::run(&runner, &unit, install(&config, true), &mut out)?;
    let contents = fs::read_to_string(&unit)?;
    assert!(contents.contains("run -c "));
    assert!(contents.contains("--admin-listen 127.0.0.1:16681"));
    assert_eq!(fs::metadata(&config)?.permissions().mode() & 0o777, 0o700);
    fs::write(config.join("saved.json"), b"{}")?;
    systemd::run(&runner, &unit, Action::Restart, &mut out)?;
    systemd::run(&runner, &unit, Action::Uninstall, &mut out)?;

    assert_eq!(fs::read(config.join("saved.json"))?, b"{}");
    assert!(!unit.exists());
    assert_eq!(
        runner.calls.into_inner(),
        [
            vec!["daemon-reload"],
            vec!["enable", "ferrumgate.service"],
            vec!["restart", "ferrumgate.service"],
            vec!["disable", "--now", "ferrumgate.service"],
            vec!["daemon-reload"],
        ]
    );
    Ok(())
}

#[test]
fn systemd_failed_disable_preserves_registration_for_retry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let unit = dir.path().join("ferrumgate.service");
    fs::write(&unit, "registered")?;
    let runner = Runner::new(systemd::SYSTEMCTL, [CommandOutput::err(1, "manager error")]);
    let error = systemd::run(&runner, &unit, Action::Uninstall, &mut Vec::new())
        .expect_err("service-manager errors must be reported");
    assert!(error.to_string().contains("manager error"));
    assert_eq!(fs::read_to_string(unit)?, "registered");
    Ok(())
}

#[test]
fn systemd_status_reports_inactivity_without_privileges() -> Result<()> {
    let mut runner = Runner::new(systemd::SYSTEMCTL, [CommandOutput::err(3, "inactive")]);
    runner.root = false;
    let unit = Path::new("unused-for-status");
    let mut out = Vec::new();
    systemd::run(&runner, unit, Action::Status, &mut out)?;
    assert_eq!(out, b"inactive\n");
    assert!(systemd::run(&runner, unit, Action::Start, &mut out).is_err());
    Ok(())
}

#[test]
fn launchd_reinstall_waits_until_unloaded_before_bootstrap() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let plist = dir.path().join("agent.plist");
    let config = dir.path().join("config");
    let service = format!("gui/501/{LABEL}");
    let runner = Runner::new(
        launchd::LAUNCHCTL,
        [
            CommandOutput::ok("state = running"),
            CommandOutput::ok(""),
            CommandOutput::ok("state = stopping"),
            CommandOutput::err(113, "not loaded"),
            CommandOutput::ok(""),
        ],
    );
    let mut out = Vec::new();
    launchd::run_in(
        &runner,
        install(&config, false),
        &plist,
        "gui/501",
        true,
        &mut out,
    )?;
    assert!(fs::read_to_string(&plist)?.contains("<string>run</string>"));
    assert_eq!(
        fs::metadata(config.join("launchd.log"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(runner.sleeps.get(), 1);
    assert_eq!(
        runner.calls.into_inner(),
        [
            vec!["print", &service],
            vec!["bootout", &service],
            vec!["print", &service],
            vec!["print", &service],
            vec!["bootstrap", "gui/501", plist.to_str().unwrap()],
        ]
    );
    Ok(())
}

#[test]
fn launchd_reinstall_leaves_previous_plist_when_unload_times_out() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let plist = dir.path().join("agent.plist");
    fs::write(&plist, "previous")?;
    let runner = Runner::new(
        launchd::LAUNCHCTL,
        std::iter::repeat_n(CommandOutput::ok("state = running"), 78),
    );
    let error = launchd::run_in(
        &runner,
        install(&dir.path().join("config"), false),
        &plist,
        "gui/501",
        true,
        &mut Vec::new(),
    )
    .expect_err("a running service must not be replaced");
    assert!(error.to_string().contains("remained loaded"));
    assert_eq!(fs::read_to_string(plist)?, "previous");
    assert_eq!(runner.sleeps.get(), 75);
    Ok(())
}
