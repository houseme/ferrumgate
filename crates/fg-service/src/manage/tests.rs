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
    unit::{LABEL, Spec, launchd_plist},
};

use super::{launchd, openwrt, systemd};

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
fn systemd_loaded_registration_checks_disk_and_manager_without_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let unit = dir.path().join("ferrumgate.service");
    let want = b"expected descriptor";
    let path = unit.to_str().unwrap();
    let cases = [
        (
            Some(want.as_slice()),
            "loaded",
            path,
            "",
            "no",
            "current",
            &[][..],
        ),
        (
            Some(want.as_slice()),
            "loaded",
            path,
            "/private/override.conf",
            "yes",
            "drifted",
            &["dropInPaths", "needDaemonReload"][..],
        ),
        (
            Some(b"changed".as_slice()),
            "loaded",
            "/private/other.service",
            "",
            "no",
            "drifted",
            &["descriptor", "fragmentPath"][..],
        ),
        (
            Some(want.as_slice()),
            "not-found",
            "",
            "",
            "no",
            "drifted",
            &["loadState"][..],
        ),
        (None, "not-found", "", "", "no", "missing", &[][..]),
        (
            None,
            "loaded",
            path,
            "",
            "yes",
            "drifted",
            &["descriptor", "needDaemonReload"][..],
        ),
    ];
    for (contents, load, fragment, drop_ins, reload, state, drift) in cases {
        if let Some(contents) = contents {
            fs::write(&unit, contents)?;
        } else if unit.exists() {
            fs::remove_file(&unit)?;
        }
        let reply = format!(
            "FragmentPath={fragment}\nDropInPaths={drop_ins}\nNeedDaemonReload={reload}\nLoadState={load}\n"
        );
        let mut runner = Runner::new(systemd::SYSTEMCTL, [CommandOutput::ok(reply)]);
        runner.root = false;
        let mut out = Vec::new();
        systemd::check_loaded_registration(&runner, &unit, want, true, &mut out)?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out)?,
            serde_json::json!({"state":state, "drift":drift})
        );
        assert_eq!(fs::read(&unit).ok().as_deref(), contents);
        assert_eq!(
            runner.calls.into_inner(),
            [[
                "show",
                "--no-pager",
                "--no-ask-password",
                "--all",
                "--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload",
                "ferrumgate.service"
            ]]
        );
    }
    Ok(())
}

#[test]
fn systemd_loaded_registration_rejects_incomplete_or_ambiguous_manager_output() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let unit = dir.path().join("ferrumgate.service");
    fs::write(&unit, b"expected descriptor")?;
    for reply in [
        CommandOutput::ok(
            "LoadState=loaded\nFragmentPath=/private/other.service\nNeedDaemonReload=no\n",
        ),
        CommandOutput::ok(
            "LoadState=loaded\nLoadState=not-found\nFragmentPath=\nDropInPaths=\nNeedDaemonReload=no\n",
        ),
        CommandOutput::ok(
            "LoadState=loaded\nFragmentPath=\nDropInPaths=\nNeedDaemonReload=/private/value\n",
        ),
        CommandOutput::ok("a".repeat(64 * 1024 + 1)),
        CommandOutput::err(1, "/private/manager-error"),
    ] {
        let runner = Runner::new(systemd::SYSTEMCTL, [reply]);
        let mut out = Vec::new();
        let error = systemd::check_loaded_registration(
            &runner,
            &unit,
            b"expected descriptor",
            true,
            &mut out,
        )
        .expect_err("cannot certify incomplete manager observations");
        assert!(out.is_empty());
        assert!(!error.to_string().contains("/private/"));
    }
    Ok(())
}

#[test]
fn systemd_json_projects_only_fixed_unit_states_without_root() -> Result<()> {
    let cases = [
        (
            "SubState=running\nLoadState=loaded\nActiveState=active\n",
            ("loaded", "active", "running"),
        ),
        (
            "LoadState=not-found\nActiveState=inactive\nSubState=dead\n",
            ("not-found", "inactive", "dead"),
        ),
        (
            "LoadState=loaded\nActiveState=activating\nSubState=auto-restart-queued\n",
            ("loaded", "activating", "auto-restart-queued"),
        ),
    ];
    let mut runner = Runner::new(
        "/bin/systemctl",
        cases.map(|(text, _)| CommandOutput::ok(text)),
    );
    runner.root = false;
    for (_, (load, active, sub)) in cases {
        let mut out = Vec::new();
        systemd::status_json(&runner, &mut out)?;
        assert!(out.ends_with(b"\n"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out)?,
            serde_json::json!({"loadState": load, "activeState": active, "subState": sub})
        );
    }
    let calls = runner.calls.into_inner();
    assert_eq!(calls.len(), cases.len());
    assert!(calls.iter().all(|args| {
        args == &[
            "show",
            "--no-pager",
            "--property=LoadState,ActiveState,SubState,Result,NRestarts",
            "ferrumgate.service",
        ]
    }));
    Ok(())
}

#[test]
fn systemd_json_projects_only_known_results_and_decimal_restart_counts() -> Result<()> {
    let cases = [
        (
            "loaded",
            "NRestarts=0\nResult=success\n",
            Some("success"),
            Some(0),
        ),
        (
            "loaded",
            "Result=start-limit-hit\nNRestarts=4294967295\n",
            Some("start-limit-hit"),
            Some(u32::MAX),
        ),
        (
            "loaded",
            "Result=exit-code\nNRestarts=4294967296\n",
            Some("exit-code"),
            None,
        ),
        (
            "loaded",
            "Result=/private/fixture\nNRestarts=17\n",
            None,
            Some(17),
        ),
        (
            "loaded",
            "Result=unknown-future-result\nNRestarts=+1\n",
            None,
            None,
        ),
        ("loaded", "Result=\nNRestarts=\n", None, None),
        (
            "loaded",
            "Result=timeout\nNRestarts=-1\n",
            Some("timeout"),
            None,
        ),
        ("loaded", "NRestarts=00000000001\n", None, None),
        ("not-found", "Result=success\nNRestarts=0\n", None, None),
        ("masked", "Result=success\nNRestarts=0\n", None, None),
    ];
    for (load_state, diagnostics, result, restart_count) in cases {
        let reply = CommandOutput::ok(format!(
            "LoadState={load_state}\n{diagnostics}ActiveState=inactive\nSubState=dead\n"
        ));
        let runner = Runner::new(systemd::SYSTEMCTL, [reply]);
        let mut out = Vec::new();
        systemd::status_json(&runner, &mut out)?;
        let mut expected = serde_json::json!({
            "loadState": load_state,
            "activeState": "inactive",
            "subState": "dead"
        });
        if let Some(result) = result {
            expected["result"] = serde_json::json!(result);
        }
        if let Some(restart_count) = restart_count {
            expected["restartCount"] = serde_json::json!(restart_count);
        }
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&out)?, expected);
    }
    Ok(())
}

#[test]
fn systemd_json_rejects_unbounded_or_malformed_data_and_hides_manager_errors() {
    let active = "LoadState=loaded\nActiveState=active\nSubState=running\n";
    let cases = [
        (CommandOutput::err(7, "fixture-private"), "exit status 7"),
        (CommandOutput::ok("x".repeat(64 * 1024 + 1)), "size limit"),
        (
            CommandOutput::ok(format!("{active}Environment=fixture-private\n")),
            "invalid systemd service status response",
        ),
        (
            CommandOutput::ok(format!("{active}ActiveState=failed\n")),
            "invalid systemd service status response",
        ),
        (
            CommandOutput::ok(format!("{active}Result=fixture-private\nResult=success\n")),
            "invalid systemd service status response",
        ),
        (
            CommandOutput::ok(format!("{active}NRestarts=0\nNRestarts=0\n")),
            "invalid systemd service status response",
        ),
        (
            CommandOutput::ok("LoadState=loaded\nActiveState=active\n"),
            "invalid systemd service status response",
        ),
        (
            CommandOutput::ok("LoadState=loaded\nActiveState=active\nSubState=\u{1b}[31m\n"),
            "invalid systemd service status response",
        ),
    ];
    for (reply, expected) in cases {
        let runner = Runner::new(systemd::SYSTEMCTL, [reply]);
        let mut out = Vec::new();
        let error = systemd::status_json(&runner, &mut out)
            .unwrap_err()
            .to_string();
        assert!(out.is_empty());
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("fixture-private"));
    }
}

#[test]
fn launchd_json_reports_load_state_for_fixed_targets_without_root() -> Result<()> {
    let cases = [
        (None, "system", r#"{"state":"loaded","runState":"running"}"#),
        (
            Some(501),
            "gui/501",
            r#"{"state":"loaded","runState":"stopped"}"#,
        ),
        (Some(501), "gui/501", r#"{"state":"inactive"}"#),
        (None, "system", r#"{"state":"inactive"}"#),
    ];
    let mut runner = Runner::new(
        launchd::LAUNCHCTL,
        [
            CommandOutput::ok(format!(
                "system/{LABEL} = {{\n\tactive count = 1\n\tstate = running\n\tpid = 321\n\tenvironment = {{\n\t\tSECRET => fixture\n\t\tstate = not running\n\t}}\n}}\n"
            )),
            CommandOutput::ok(format!("gui/501/{LABEL} = {{\n\tstate = not running\n}}\n")),
            CommandOutput::err(112, "fixture-private"),
            CommandOutput::err(113, "fixture-private"),
        ],
    );
    runner.root = false;
    for (uid, _, expected) in cases {
        let mut out = Vec::new();
        launchd::status_json(&runner, uid, &mut out)?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out)?,
            serde_json::from_str::<serde_json::Value>(expected)?,
        );
    }
    assert_eq!(
        runner.calls.into_inner(),
        cases.map(|(_, domain, _)| vec!["print".to_owned(), format!("{domain}/{LABEL}")])
    );
    Ok(())
}

#[test]
fn launchd_json_reports_unknown_for_unrecognized_process_evidence() -> Result<()> {
    let target = format!("system/{LABEL}");
    let cases = [
        format!("{target} = {{\n\testado = running\n}}\n"),
        format!("{target} = {{\n\tstate = démarrage\n}}\n"),
        format!("{target} = {{\n\tstate = spawn scheduled\n}}\n"),
        format!("{target} = {{\n\tenvironment = {{\n\t\tstate = running\n\t}}\n}}\n"),
        format!("{target} = {{\n\tstate = running\n\tstate = not running\n}}\n"),
        format!("{target} = {{\n\tstate = running\n"),
        format!("{target} = {{\nstate = running\n}}\n"),
        "system/other-service = {\n\tstate = running\n}\n".to_owned(),
    ];
    let count = cases.len();
    let runner = Runner::new(launchd::LAUNCHCTL, cases.map(CommandOutput::ok));
    for _ in 0..count {
        let mut out = Vec::new();
        launchd::status_json(&runner, None, &mut out)?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out)?,
            serde_json::json!({"state": "loaded", "runState": "unknown"}),
        );
    }
    Ok(())
}

#[test]
fn launchd_loaded_registration_compares_effective_program_and_arguments() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let plist = dir
        .path()
        .join("Launch Agents")
        .join(format!("{LABEL}.plist"));
    let spec = Spec {
        exe: dir.path().join("FerrumGate Binary/fgate"),
        config_dir: dir.path().join("Application Support/FerrumGate"),
        listen: Some("127.0.0.1:16681".into()),
        user: true,
        no_start: false,
    };
    let descriptor = launchd_plist(&spec, &spec.config_dir.join("launchd.log"));
    let launch = |path: &Path, program: &Path, args: &[String]| {
        let mut stdout = format!(
            "gui/501/{LABEL} = {{\n\tpath = {}\n\tprogram = {}\n\targuments = {{\n",
            path.display(),
            program.display(),
        );
        for arg in args {
            use std::fmt::Write as _;
            writeln!(stdout, "\t\t{arg}").unwrap();
        }
        stdout.push_str("\t}\n\tenvironment = {\n\t\tpath = fixture-private\n\t}\n}\n");
        CommandOutput::ok(stdout)
    };
    let args: Vec<_> = std::iter::once(spec.exe.to_str().unwrap().to_owned())
        .chain(spec.args())
        .collect();
    let mut stale_args = args.clone();
    *stale_args.last_mut().unwrap() = "127.0.0.1:19999".into();
    let mut runner = Runner::new(
        launchd::LAUNCHCTL,
        [
            CommandOutput::err(112, "fixture-private"),
            launch(&plist, &spec.exe, &args),
            launch(Path::new("/fixture-private.plist"), &spec.exe, &args),
            launch(&plist, Path::new("/fixture-private"), &args),
            launch(&plist, &spec.exe, &stale_args),
            CommandOutput::err(113, "fixture-private"),
        ],
    );
    runner.root = false;
    let check = |state, drift: &[&str]| -> Result<()> {
        let mut out = Vec::new();
        launchd::check_loaded_registration(&runner, &plist, Some(501), &spec, true, &mut out)?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out)?,
            serde_json::json!({"state": state, "drift": drift}),
        );
        Ok(())
    };
    check("missing", &[])?;
    assert!(!plist.exists());
    fs::create_dir(plist.parent().unwrap())?;
    fs::write(&plist, &descriptor)?;
    check("current", &[])?;
    check("drifted", &["plistPath"])?;
    check("drifted", &["program"])?;
    check("drifted", &["programArguments"])?;
    check("drifted", &["loadState"])?;
    assert_eq!(fs::read_to_string(plist)?, descriptor);
    assert!(!spec.config_dir.exists());
    assert_eq!(
        runner.calls.into_inner(),
        vec![vec!["print".to_owned(), format!("gui/501/{LABEL}")]; 6]
    );
    Ok(())
}

#[test]
fn launchd_loaded_registration_rejects_untrusted_manager_structure() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let plist = dir.path().join(format!("{LABEL}.plist"));
    let spec = Spec {
        exe: dir.path().join("fgate"),
        config_dir: dir.path().join("config"),
        listen: None,
        user: false,
        no_start: false,
    };
    let cases = [
        (
            CommandOutput::ok("system/fixture-private = {\n}\n"),
            "invalid launchd registration response",
        ),
        (
            CommandOutput::ok(format!(
                "system/{LABEL} = {{\n\tpath = /correct.plist\n\tpath = /fixture-private\n}}\n"
            )),
            "invalid launchd registration response",
        ),
        (
            CommandOutput::ok(format!(
                "system/{LABEL} = {{\n\targuments = {{\n\t\tfixture-private\n}}\n"
            )),
            "invalid launchd registration response",
        ),
        (
            CommandOutput::err(112, "fixture-private"),
            "exit status 112",
        ),
        (CommandOutput::ok("x".repeat(64 * 1024 + 1)), "size limit"),
    ];
    for (reply, diagnostic) in cases {
        let runner = Runner::new(launchd::LAUNCHCTL, [reply]);
        let mut out = Vec::new();
        let error =
            launchd::check_loaded_registration(&runner, &plist, None, &spec, true, &mut out)
                .unwrap_err()
                .to_string();
        assert!(error.contains(diagnostic), "{error}");
        assert!(!error.contains("fixture-private"));
        assert!(out.is_empty());
    }
    assert!(!plist.exists());
    Ok(())
}

#[test]
fn launchd_json_enforces_output_limit_and_hides_manager_errors() {
    let cases = [
        (
            CommandOutput::err(112, "fixture-private"),
            "exit status 112",
        ),
        (CommandOutput::err(7, "fixture-private"), "exit status 7"),
        (CommandOutput::ok("x".repeat(64 * 1024 + 1)), "size limit"),
    ];
    for (reply, expected) in cases {
        let runner = Runner::new(launchd::LAUNCHCTL, [reply]);
        let mut out = Vec::new();
        let error = launchd::status_json(&runner, None, &mut out)
            .unwrap_err()
            .to_string();
        assert!(out.is_empty());
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("fixture-private"));
    }
}

#[test]
fn openwrt_checks_the_packaged_init_script_without_executing_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ferrumgate");
    let check = |json| -> Result<Vec<u8>> {
        let mut out = Vec::new();
        openwrt::check_registration(Some(&path), json, &mut out)?;
        Ok(out)
    };

    assert_eq!(check(false)?, b"missing\n");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&check(true)?)?,
        serde_json::json!({"state": "missing", "drift": []}),
    );
    let packaged = include_bytes!("../../../../deploy/openwrt/ferrumgate.init");
    std::fs::write(&path, packaged)?;
    assert_eq!(check(false)?, b"current\n");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&check(true)?)?,
        serde_json::json!({"state": "current", "drift": []}),
    );
    assert_eq!(std::fs::read(&path)?, packaged);

    let modified = b"#!/bin/sh\necho modified\n";
    std::fs::write(&path, modified)?;
    assert_eq!(check(false)?, b"drifted\n");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&check(true)?)?,
        serde_json::json!({"state": "drifted", "drift": ["descriptor"]}),
    );
    assert_eq!(std::fs::read(&path)?, modified);
    Ok(())
}

#[test]
fn openwrt_reads_only_the_packaged_instance_status_without_privileges() -> Result<()> {
    let cases = [
        (
            r#"{"ferrumgate":{"instances":{"ferrumgate":{"running":true,"env":{"TOKEN":"fixture-private"}}}}}"#,
            "running\n",
            r#"{"state":"running"}"#,
        ),
        (
            r#"{"ferrumgate":{"instances":{"ferrumgate":{"running":false}}}}"#,
            "stopped\n",
            r#"{"state":"stopped"}"#,
        ),
        (
            r#"{"ferrumgate":{"instances":{"ferrumgate":{"running":true,"pid":42,"respawn_count":0,"exit_code":7,"command":["fixture-private"]}}}}"#,
            "running\n",
            r#"{"state":"running","respawnCount":0}"#,
        ),
        (
            r#"{"ferrumgate":{"instances":{"ferrumgate":{"running":false,"respawn_count":3,"exit_code":7,"errors":["fixture-private"]}}}}"#,
            "stopped\n",
            r#"{"state":"stopped","respawnCount":3,"exitCode":7}"#,
        ),
        (
            r#"{"ferrumgate":{"instances":{"ferrumgate":{"running":false,"respawn_count":4294967296,"exit_code":"fixture-private"}}}}"#,
            "stopped\n",
            r#"{"state":"stopped"}"#,
        ),
        (
            r#"{"ferrumgate":{}}"#,
            "inactive\n",
            r#"{"state":"inactive"}"#,
        ),
        (
            r#"{"ferrumgate":{"instances":{"other":{"running":true,"respawn_count":9}}}}"#,
            "inactive\n",
            r#"{"state":"inactive"}"#,
        ),
        ("{}", "inactive\n", r#"{"state":"inactive"}"#),
    ];
    for json in [false, true] {
        let mut runner = Runner::new(
            openwrt::UBUS,
            cases.map(|(reply, ..)| CommandOutput::ok(reply)),
        );
        runner.root = false;
        for (_, expected_plain, expected_json) in cases {
            let mut out = Vec::new();
            if json {
                openwrt::status(&runner, true, &mut out)?;
                let actual: serde_json::Value = serde_json::from_slice(&out)?;
                let expected: serde_json::Value = serde_json::from_str(expected_json)?;
                assert_eq!(actual, expected);
            } else {
                openwrt::run(&runner, Action::Status, &mut out)?;
                assert_eq!(out, expected_plain.as_bytes());
            }
        }
        let calls = runner.calls.into_inner();
        assert_eq!(calls.len(), cases.len());
        assert!(calls.iter().all(|args| {
            args == &[
                "-t",
                "3",
                "call",
                "service",
                "list",
                r#"{"name":"ferrumgate"}"#,
            ]
        }));
    }
    Ok(())
}

#[test]
fn bounded_service_query_checks_output_limit_and_deadline() -> Result<()> {
    use std::time::Instant;

    let runner = crate::runner::SystemRunner;
    let timeout = Duration::from_secs(5);
    let command = "/usr/bin/printf";
    let output = runner.run_bounded(command, &["%s", "fixture"], 7, timeout)?;
    assert_eq!(output, CommandOutput::ok("fixture"));
    let large = runner
        .run_bounded(command, &["%s", "oversized"], 4, timeout)
        .unwrap_err();
    assert!(large.to_string().contains("response exceeds size limit"));
    assert!(!large.to_string().contains("oversized"));

    let start = Instant::now();
    let late = runner
        .run_bounded("/bin/sleep", &["10"], 16, Duration::from_millis(100))
        .unwrap_err();
    assert!(late.to_string().contains("query timed out"));
    assert!(start.elapsed() < timeout);
    Ok(())
}

#[test]
fn openwrt_reports_rpc_errors_and_rejects_writes_without_running_commands() {
    let runner = Runner::new(
        openwrt::UBUS,
        [
            CommandOutput::err(7, "fixture-private diagnostic"),
            CommandOutput::ok(
                r#"{"ferrumgate":{"instances":{"ferrumgate":{"running":"fixture-private"}}}}"#,
            ),
        ],
    );
    let mut out = Vec::new();
    for action in [
        Action::Start,
        Action::Stop,
        Action::Restart,
        Action::Uninstall,
    ] {
        let error = openwrt::run(&runner, action, &mut out).unwrap_err();
        assert!(error.to_string().contains("/etc/init.d/ferrumgate"));
    }
    assert!(runner.calls.borrow().is_empty());
    for expected in ["exit status 7", "invalid OpenWrt procd status response"] {
        let error = openwrt::run(&runner, Action::Status, &mut out).unwrap_err();
        assert!(error.to_string().contains(expected));
        assert!(!format!("{error:#}").contains("fixture-private"));
    }
    assert!(out.is_empty());
    assert_eq!(runner.calls.into_inner().len(), 2);

    let missing = Runner::new("unavailable", []);
    let error = openwrt::run(&missing, Action::Status, &mut out).unwrap_err();
    assert!(error.to_string().contains("/bin/ubus"));
    assert!(missing.calls.into_inner().is_empty());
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
