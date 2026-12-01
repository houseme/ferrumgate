//! WP-95 integration & cross-platform specification tests for `fg-service`.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::Duration,
};

use anyhow::Result;
#[cfg(unix)]
use fg_service::safety::{check_install_safety, unsafe_for_root};
use fg_service::{
    Action, ServiceControlEvent, ServiceController, ServiceState, is_windows_service,
    manage::{other, systemd, windows},
    run_as_windows_service, run_for_platform, run_service_loop,
    runner::{CommandOutput, CommandRunner},
    safety::{MACOS_ADMIN_GID, mode_unsafe_reason, windows_install_safety_advisory},
    unit::{
        DESCRIPTION, DISPLAY_NAME, LABEL, NAME, PROTECTED_DIR_SDDL, Platform, Spec,
        default_config_dir_for, launchd_plist, systemd_quote, systemd_unit, validate_spec,
        windows_bin_path, windows_quote,
    },
};

#[derive(Default)]
struct MockRunner {
    allowed_commands: Vec<&'static str>,
    root: bool,
    responses: RefCell<VecDeque<CommandOutput>>,
    calls: RefCell<Vec<(String, Vec<String>)>>,
    sleeps: Cell<usize>,
}

impl MockRunner {
    fn new(
        allowed_commands: impl Into<Vec<&'static str>>,
        responses: impl IntoIterator<Item = CommandOutput>,
    ) -> Self {
        Self {
            allowed_commands: allowed_commands.into(),
            root: true,
            responses: RefCell::new(responses.into_iter().collect()),
            calls: RefCell::default(),
            sleeps: Cell::default(),
        }
    }

    fn take_calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.take()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        assert!(
            self.allowed_commands.contains(&program),
            "unexpected program `{program}` (allowed: {:?})",
            self.allowed_commands
        );
        self.calls.borrow_mut().push((
            program.to_owned(),
            args.iter().map(|arg| (*arg).to_owned()).collect(),
        ));
        Ok(self
            .responses
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| panic!("unexpected extra call: {program} {}", args.join(" "))))
    }

    fn has_command(&self, program: &str) -> bool {
        self.allowed_commands.contains(&program)
    }

    fn is_root(&self) -> bool {
        self.root
    }

    fn sleep(&self, _dur: Duration) {
        self.sleeps.set(self.sleeps.get() + 1);
    }
}

fn base_spec() -> Spec {
    Spec {
        exe: PathBuf::from("/usr/local/bin/fgate"),
        config_dir: PathBuf::from("/etc/ferrumgate"),
        listen: None,
        user: false,
        no_start: false,
    }
}

#[test]
fn systemd_unit_snapshot() {
    let rendered = systemd_unit(&base_spec());
    let deployed = include_str!("../../../deploy/systemd/ferrumgate.service");
    assert_eq!(rendered, deployed);
}

#[test]
fn launchd_plist_snapshot() {
    let sp = Spec {
        exe: PathBuf::from("/usr/local/bin/fgate"),
        config_dir: PathBuf::from("/usr/local/etc/ferrumgate"),
        listen: Some("127.0.0.1:16680".to_owned()),
        user: false,
        no_start: false,
    };
    let plist = launchd_plist(&sp, Path::new("/usr/local/etc/ferrumgate/launchd.log"));
    let expected = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
        "<plist version=\"1.0\">\n",
        "<dict>\n",
        "\t<key>Label</key>\n",
        "\t<string>cn.ferrumgate.ferrumgate</string>\n",
        "\t<key>ProgramArguments</key>\n",
        "\t<array>\n",
        "\t\t<string>/usr/local/bin/fgate</string>\n",
        "\t\t<string>run</string>\n",
        "\t\t<string>-c</string>\n",
        "\t\t<string>/usr/local/etc/ferrumgate</string>\n",
        "\t\t<string>--admin-listen</string>\n",
        "\t\t<string>127.0.0.1:16680</string>\n",
        "\t</array>\n",
        "\t<key>RunAtLoad</key>\n",
        "\t<true/>\n",
        "\t<key>KeepAlive</key>\n",
        "\t<dict>\n",
        "\t\t<key>SuccessfulExit</key>\n",
        "\t\t<false/>\n",
        "\t</dict>\n",
        "\t<key>ThrottleInterval</key>\n",
        "\t<integer>3</integer>\n",
        "\t<key>StandardOutPath</key>\n",
        "\t<string>/usr/local/etc/ferrumgate/launchd.log</string>\n",
        "\t<key>StandardErrorPath</key>\n",
        "\t<string>/usr/local/etc/ferrumgate/launchd.log</string>\n",
        "</dict>\n",
        "</plist>\n",
    );
    assert_eq!(plist, expected);
    assert!(plist.contains(&format!("<string>{LABEL}</string>")));
    assert!(plist.contains("<key>SuccessfulExit</key>\n\t\t<false/>"));
    assert!(plist.contains("<key>ThrottleInterval</key>\n\t<integer>3</integer>"));
}

#[test]
fn run_args_config_dir_and_listen() {
    let mut sp = base_spec();
    assert_eq!(sp.args(), vec!["run", "-c", "/etc/ferrumgate"]);

    sp.listen = Some(String::new());
    assert_eq!(sp.args(), vec!["run", "-c", "/etc/ferrumgate"]);

    sp.listen = Some("127.0.0.1:16680".to_owned());
    assert_eq!(
        sp.args(),
        vec![
            "run",
            "-c",
            "/etc/ferrumgate",
            "--admin-listen",
            "127.0.0.1:16680"
        ]
    );
}

#[test]
fn systemd_quote_escapes_percent_dollar_space_quotes_backslash() {
    assert_eq!(systemd_quote(""), "\"\"");
    assert_eq!(
        systemd_quote("/usr/local/bin/fgate"),
        "/usr/local/bin/fgate"
    );
    assert_eq!(systemd_quote("/opt/%u/$USER"), "/opt/%%u/$$USER");
    assert_eq!(
        systemd_quote("/opt/Ferrum Gate/fgate"),
        "\"/opt/Ferrum Gate/fgate\""
    );
    assert_eq!(
        systemd_quote(r#"/opt/a"b'c\d%e$f"#),
        r#""/opt/a\"b'c\\d%%e$$f""#
    );

    let sp = Spec {
        exe: PathBuf::from("/opt/My App/fgate%1"),
        config_dir: PathBuf::from(r#"/srv/$ENV/conf"dir\sub"#),
        listen: Some("127.0.0.1:16680".to_owned()),
        user: false,
        no_start: false,
    };
    let unit = systemd_unit(&sp);
    assert!(unit.contains(
        r#"ExecStart="/opt/My App/fgate%%1" run -c "/srv/$$ENV/conf\"dir\\sub" --admin-listen 127.0.0.1:16680"#
    ));
}

#[test]
fn validate_spec_rejects_control_chars() {
    assert!(validate_spec(&base_spec()).is_ok());

    for ctrl in ['\n', '\r', '\t', '\0', '\x01', '\x1f', '\x7f'] {
        let bad_exe = Spec {
            exe: PathBuf::from(format!("/usr/local/bin/fgate{ctrl}ExecStartPost=/bin/sh")),
            ..base_spec()
        };
        assert!(
            validate_spec(&bad_exe).is_err(),
            "expected control char {ctrl:?} in exe to fail"
        );

        let bad_cfg = Spec {
            config_dir: PathBuf::from(format!("/etc/ferrumgate{ctrl}injected")),
            ..base_spec()
        };
        assert!(
            validate_spec(&bad_cfg).is_err(),
            "expected control char {ctrl:?} in config_dir to fail"
        );

        let bad_listen = Spec {
            listen: Some(format!("127.0.0.1:16680{ctrl}")),
            ..base_spec()
        };
        assert!(
            validate_spec(&bad_listen).is_err(),
            "expected control char {ctrl:?} in listen to fail"
        );
    }

    assert!(
        validate_spec(&Spec {
            exe: PathBuf::new(),
            ..base_spec()
        })
        .is_err()
    );
    assert!(
        validate_spec(&Spec {
            config_dir: PathBuf::new(),
            ..base_spec()
        })
        .is_err()
    );
}

#[test]
fn check_install_safety_warns_user_writable() -> Result<()> {
    // Homebrew /usr/local group-writable semantics: macOS admin (gid 80) is privileged on macOS,
    // whereas regular non-root groups (e.g. gid 1000 or gid 80 on Linux) trigger a warning.
    assert_eq!(
        mode_unsafe_reason(0, MACOS_ADMIN_GID, 0o775, true, true),
        None
    );
    assert!(mode_unsafe_reason(0, MACOS_ADMIN_GID, 0o775, true, false).is_some());
    assert!(mode_unsafe_reason(0, 1000, 0o775, true, true).is_some());
    assert!(mode_unsafe_reason(501, 20, 0o755, true, true).is_some());

    // Windows advisory always highlights LocalSystem and PROTECTED_DIR_SDDL.
    let win_spec = Spec {
        exe: PathBuf::from(r"C:\Users\Alice\Downloads\fgate.exe"),
        config_dir: PathBuf::from(r"C:\ProgramData\FerrumGate"),
        listen: None,
        user: false,
        no_start: false,
    };
    let mut win_out = Vec::new();
    windows_install_safety_advisory(&win_spec, &mut win_out);
    let win_msg = String::from_utf8(win_out)?;
    assert!(win_msg.contains("LocalSystem"));
    assert!(win_msg.contains(PROTECTED_DIR_SDDL));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let downloads = temp.path().join("Downloads");
        fs::create_dir_all(&downloads)?;
        fs::set_permissions(&downloads, fs::Permissions::from_mode(0o777))?;
        let exe = downloads.join("fgate");
        fs::write(&exe, b"binary")?;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))?;

        let mut sp = Spec {
            exe,
            config_dir: temp.path().join("etc/ferrumgate"),
            listen: None,
            user: false,
            no_start: true,
        };

        let mut out = Vec::new();
        check_install_safety(&sp, &mut out);
        let warning_text = String::from_utf8(out)?;
        assert!(warning_text.contains("WARNING:"));
        assert!(warning_text.contains("Downloads"));
        assert!(warning_text.contains("HINT:"));

        // LaunchAgent (`--user`) runs as the current user, so root-escalation warnings do not apply.
        sp.user = true;
        let mut user_out = Vec::new();
        check_install_safety(&sp, &mut user_out);
        assert!(user_out.is_empty());
    }

    Ok(())
}

#[test]
fn unsafe_for_root_system_paths() -> Result<()> {
    // Sticky world-writable directory (like /tmp 01777) is safe; non-sticky 0777 is unsafe.
    assert_eq!(mode_unsafe_reason(0, 0, 0o1777, true, false), None);
    assert!(mode_unsafe_reason(0, 0, 0o0777, true, false).is_some());
    // Sticky bit on a regular file does not protect against world-write.
    assert!(mode_unsafe_reason(0, 0, 0o1666, false, false).is_some());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        for system_path in ["/", "/etc", "/usr/bin", "/tmp"] {
            let p = Path::new(system_path);
            if p.exists() {
                assert!(
                    !unsafe_for_root(p),
                    "expected standard system path `{system_path}` to be safe for root"
                );
            }
        }

        let temp = tempfile::tempdir()?;
        let writable_dir = temp.path().join("world-writable");
        fs::create_dir_all(&writable_dir)?;
        fs::set_permissions(&writable_dir, fs::Permissions::from_mode(0o777))?;
        assert!(unsafe_for_root(&writable_dir));
    }

    Ok(())
}

#[test]
fn default_config_dir_per_platform() {
    assert_eq!(
        default_config_dir_for(Platform::Linux, false, None, None),
        PathBuf::from("/etc/ferrumgate")
    );
    assert_eq!(
        default_config_dir_for(Platform::Other, false, None, None),
        PathBuf::from("/etc/ferrumgate")
    );
    assert_eq!(
        default_config_dir_for(Platform::Darwin, false, Some(Path::new("/Users/bob")), None),
        PathBuf::from("/usr/local/etc/ferrumgate")
    );
    assert_eq!(
        default_config_dir_for(Platform::Darwin, true, Some(Path::new("/Users/bob")), None),
        PathBuf::from("/Users/bob/Library/Application Support/FerrumGate")
    );
    assert_eq!(
        default_config_dir_for(Platform::Windows, false, None, Some(r"D:\ProgramData")),
        PathBuf::from(r"D:\ProgramData\FerrumGate")
    );
    assert_eq!(
        default_config_dir_for(Platform::Windows, false, None, Some(r"C:\ProgramData\")),
        PathBuf::from(r"C:\ProgramData\FerrumGate")
    );
    assert_eq!(
        default_config_dir_for(Platform::Windows, false, None, None),
        PathBuf::from(r"C:\ProgramData\FerrumGate")
    );
    assert_eq!(
        default_config_dir_for(Platform::Windows, false, None, Some("   ")),
        PathBuf::from(r"C:\ProgramData\FerrumGate")
    );
}

#[test]
fn windows_install_protects_config_dir() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let cfg_dir = temp.path().join("ProgramData").join("FerrumGate");
    let sp = Spec {
        exe: PathBuf::from(r"C:\Program Files\FerrumGate\fgate.exe"),
        config_dir: cfg_dir.clone(),
        listen: None,
        user: false,
        no_start: true,
    };

    let runner = MockRunner::new(
        [windows::SC, windows::ICACLS],
        [
            CommandOutput::err(
                windows::ERROR_SERVICE_DOES_NOT_EXIST,
                "The specified service does not exist as an installed service.",
            ),
            CommandOutput::ok("processed 1 files"),
            CommandOutput::ok("[SC] CreateService SUCCESS"),
            CommandOutput::ok("[SC] ChangeServiceConfig2 SUCCESS"),
            CommandOutput::ok("[SC] ChangeServiceConfig2 SUCCESS"),
            CommandOutput::ok("[SC] ChangeServiceConfig2 SUCCESS"),
        ],
    );

    let mut out = Vec::new();
    windows::install_spec(&runner, &sp, &mut out)?;
    assert!(cfg_dir.is_dir(), "config directory must be created on disk");

    let calls = runner.take_calls();
    assert_eq!(calls[0].0, windows::SC);
    assert_eq!(calls[0].1, vec!["query", NAME]);

    // Config directory DACL must be tightened BEFORE sc.exe create registers the service.
    assert_eq!(calls[1].0, windows::ICACLS);
    assert_eq!(
        calls[1].1,
        vec![
            cfg_dir.to_str().unwrap(),
            "/inheritance:r",
            "/grant:r",
            windows::SYSTEM_ACE,
            windows::ADMINS_ACE,
        ]
    );

    let output_text = String::from_utf8(out)?;
    assert!(output_text.contains(PROTECTED_DIR_SDDL));
    assert!(output_text.contains("Registered ferrumgate"));
    assert!(output_text.contains("fgate reset-password"));
    Ok(())
}

#[test]
fn windows_recovery_actions_and_delayed_start() -> Result<()> {
    assert_eq!(windows_quote(""), "\"\"");
    assert_eq!(
        windows_quote(r"C:\Program Files\FerrumGate\fgate.exe"),
        r#""C:\Program Files\FerrumGate\fgate.exe""#
    );
    assert_eq!(
        windows_quote(r"C:\ProgramData\Dir With Space\"),
        r#""C:\ProgramData\Dir With Space\\""#
    );

    let temp = tempfile::tempdir()?;
    let cfg_dir = temp.path().join("FerrumGate Config");
    let sp = Spec {
        exe: PathBuf::from(r"C:\Program Files\FerrumGate\fgate.exe"),
        config_dir: cfg_dir.clone(),
        listen: Some("127.0.0.1:16680".to_owned()),
        user: false,
        no_start: false,
    };

    let expected_bin_path = windows_bin_path(&sp);
    assert!(expected_bin_path.starts_with(r#""C:\Program Files\FerrumGate\fgate.exe" run -c "#));
    assert!(expected_bin_path.ends_with("--admin-listen 127.0.0.1:16680"));

    let runner = MockRunner::new(
        [windows::SC, windows::ICACLS],
        [
            CommandOutput::err(windows::ERROR_SERVICE_DOES_NOT_EXIST, "1060"),
            CommandOutput::ok("ok"),
            CommandOutput::ok("[SC] CreateService SUCCESS"),
            CommandOutput::ok("[SC] ChangeServiceConfig2 SUCCESS"),
            CommandOutput::ok("[SC] ChangeServiceConfig2 SUCCESS"),
            CommandOutput::ok("[SC] ChangeServiceConfig2 SUCCESS"),
            CommandOutput::ok("[SC] StartService SUCCESS"),
        ],
    );

    let mut out = Vec::new();
    windows::install_spec(&runner, &sp, &mut out)?;

    let calls = runner.take_calls();
    assert_eq!(
        calls[2],
        (
            windows::SC.to_owned(),
            vec![
                "create".to_owned(),
                NAME.to_owned(),
                "binPath=".to_owned(),
                expected_bin_path,
                "start=".to_owned(),
                "delayed-auto".to_owned(),
                "DisplayName=".to_owned(),
                DISPLAY_NAME.to_owned(),
            ]
        )
    );
    assert_eq!(
        calls[3],
        (
            windows::SC.to_owned(),
            vec![
                "description".to_owned(),
                NAME.to_owned(),
                DESCRIPTION.to_owned()
            ]
        )
    );
    assert_eq!(
        calls[4],
        (
            windows::SC.to_owned(),
            vec![
                "failure".to_owned(),
                NAME.to_owned(),
                "reset=".to_owned(),
                "86400".to_owned(),
                "actions=".to_owned(),
                "restart/3000/restart/3000/restart/10000".to_owned(),
            ]
        )
    );
    assert_eq!(
        calls[5],
        (
            windows::SC.to_owned(),
            vec!["failureflag".to_owned(), NAME.to_owned(), "1".to_owned()]
        )
    );
    assert_eq!(
        calls[6],
        (
            windows::SC.to_owned(),
            vec!["start".to_owned(), NAME.to_owned()]
        )
    );

    let output_text = String::from_utf8(out)?;
    assert!(output_text.contains("Installed and started ferrumgate"));
    Ok(())
}

#[test]
fn windows_reinstall_requires_uninstall_first() {
    let temp = tempfile::tempdir().unwrap();
    let cfg_dir = temp.path().join("FerrumGate");
    let sp = Spec {
        exe: PathBuf::from(r"C:\Program Files\FerrumGate\fgate.exe"),
        config_dir: cfg_dir.clone(),
        listen: None,
        user: false,
        no_start: false,
    };

    let runner = MockRunner::new(
        [windows::SC, windows::ICACLS],
        [CommandOutput::ok("STATE              : 4  RUNNING")],
    );

    let mut out = Vec::new();
    let err = windows::install_spec(&runner, &sp, &mut out)
        .expect_err("reinstalling an existing Windows service must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("already installed") && msg.contains("fgate service uninstall"),
        "unexpected error message: {msg}"
    );
    assert_eq!(runner.take_calls().len(), 1);
    assert!(!cfg_dir.exists());
}

#[test]
fn windows_uninstall_keeps_config_dir_and_handles_privileges() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let cfg_dir = temp.path().join("FerrumGate");
    fs::create_dir_all(&cfg_dir)?;
    let secret = cfg_dir.join("key.pem");
    fs::write(&secret, b"private-key")?;

    // Uninstall stops a running service, waits for STOPPED, deletes it, and keeps config_dir.
    let runner = MockRunner::new(
        [windows::SC, windows::ICACLS],
        [
            CommandOutput::ok("STATE              : 4  RUNNING"),
            CommandOutput::ok("STATE              : 3  STOP_PENDING"),
            CommandOutput::ok("STATE              : 3  STOP_PENDING"),
            CommandOutput::ok("STATE              : 1  STOPPED"),
            CommandOutput::ok("[SC] DeleteService SUCCESS"),
        ],
    );
    let mut out = Vec::new();
    windows::run(&runner, Action::Uninstall, &mut out)?;
    assert_eq!(fs::read(&secret)?, b"private-key");
    assert_eq!(runner.sleeps.get(), 1);
    assert!(String::from_utf8(out)?.contains("The configuration directory is retained."));

    // Restart stops (polling until STOPPED) then starts.
    let restart_runner = MockRunner::new(
        [windows::SC],
        [
            CommandOutput::ok("STATE              : 3  STOP_PENDING"),
            CommandOutput::ok("STATE              : 1  STOPPED"),
            CommandOutput::ok("[SC] StartService SUCCESS"),
        ],
    );
    windows::run(&restart_runner, Action::Restart, &mut Vec::new())?;
    assert_eq!(
        restart_runner.take_calls(),
        vec![
            (
                windows::SC.to_owned(),
                vec!["stop".to_owned(), NAME.to_owned()]
            ),
            (
                windows::SC.to_owned(),
                vec!["query".to_owned(), NAME.to_owned()]
            ),
            (
                windows::SC.to_owned(),
                vec!["start".to_owned(), NAME.to_owned()]
            ),
        ]
    );

    // Status works without administrator privileges, while Start requires Administrator.
    let mut unpriv_runner = MockRunner::new(
        [windows::SC],
        [CommandOutput::err(
            windows::ERROR_SERVICE_DOES_NOT_EXIST,
            "1060",
        )],
    );
    unpriv_runner.root = false;
    let mut status_out = Vec::new();
    windows::run(&unpriv_runner, Action::Status, &mut status_out)?;
    assert_eq!(
        String::from_utf8(status_out)?,
        "Service is not installed.\n"
    );

    let priv_err = windows::run(&unpriv_runner, Action::Start, &mut Vec::new())
        .expect_err("non-admin start must fail");
    assert!(priv_err.to_string().contains("Administrator"));

    // Access denied from sc.exe also includes the Administrator hint.
    let denied_runner = MockRunner::new(
        [windows::SC],
        [CommandOutput::err(
            windows::ERROR_ACCESS_DENIED,
            "[SC] OpenSCManager FAILED 5: Access is denied.",
        )],
    );
    let denied_err = windows::run(&denied_runner, Action::Start, &mut Vec::new())
        .expect_err("access denied must fail");
    assert!(denied_err.to_string().contains("Administrator"));
    Ok(())
}

#[test]
fn windows_service_stop_request_cancels_run() {
    assert!(!cfg!(not(windows)) || !is_windows_service());

    // 1. Verify stop request cancels the CancellationToken and records SCM states.
    let controller = ServiceController::new();
    let stop_handle = controller.clone();
    let (started_tx, started_rx) = mpsc::channel();

    let stopper = thread::spawn(move || {
        started_rx.recv().expect("service loop should start");
        stop_handle.request_stop();
    });

    let exit_code = run_service_loop(&controller, |token| {
        assert!(!token.is_cancelled());
        started_tx.send(()).expect("notify stopper thread");
        while !token.is_cancelled() {
            thread::sleep(Duration::from_millis(5));
        }
        0
    });
    stopper.join().expect("stopper thread panicked");

    assert_eq!(exit_code, 0);
    assert_eq!(controller.last_event(), Some(ServiceControlEvent::Stop));
    assert_eq!(
        controller.states(),
        vec![
            ServiceState::StartPending,
            ServiceState::Running,
            ServiceState::StopPending,
            ServiceState::Stopped { exit_code: 0 },
        ]
    );

    // 2. Verify OS shutdown event also cancels the CancellationToken cleanly.
    let shutdown_controller = ServiceController::new();
    let shutdown_handle = shutdown_controller.clone();
    let code = run_service_loop(&shutdown_controller, |token| {
        shutdown_handle.request_shutdown();
        assert!(token.is_cancelled());
        0
    });
    assert_eq!(code, 0);
    assert_eq!(
        shutdown_controller.last_event(),
        Some(ServiceControlEvent::Shutdown)
    );

    // 3. Verify convenience `run_as_windows_service` entry point passes a live token.
    let code = run_as_windows_service(|token| {
        assert!(!token.is_cancelled());
        token.cancel();
        assert!(token.is_cancelled());
    });
    assert_eq!(code, 0);
}

#[test]
fn linux_uninstall_keeps_config_dir() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let unit_path = temp.path().join("systemd/ferrumgate.service");
    let cfg_dir = temp.path().join("etc/ferrumgate");

    let runner = MockRunner::new(
        [systemd::SYSTEMCTL],
        [
            CommandOutput::ok(""),
            CommandOutput::ok(""),
            CommandOutput::ok(""),
            CommandOutput::ok(""),
        ],
    );

    let mut out = Vec::new();
    systemd::run(
        &runner,
        &unit_path,
        Action::Install {
            config_dir: Some(cfg_dir.clone()),
            listen: None,
            no_start: false,
        },
        &mut out,
    )?;
    assert!(unit_path.is_file());
    let marker = cfg_dir.join("cert.pem");
    fs::write(&marker, b"certificate")?;

    systemd::run(&runner, &unit_path, Action::Uninstall, &mut out)?;
    assert!(!unit_path.exists());
    assert_eq!(fs::read(&marker)?, b"certificate");
    Ok(())
}

#[test]
fn unsupported_platform_suggests_manual_way() {
    let mut out = Vec::new();
    let err = run_for_platform(
        Platform::Other,
        Action::Install {
            config_dir: Some(PathBuf::from("/etc/config/ferrumgate")),
            listen: Some("127.0.0.1:16680".parse().unwrap()),
            no_start: false,
        },
        false,
        &mut out,
    )
    .expect_err("Platform::Other must report manual instructions");

    let msg = err.to_string();
    assert!(msg.contains("fgate run -c /etc/config/ferrumgate"));
    assert!(msg.contains("procd"));
    assert!(msg.contains("container"));

    let status_err = other::run(Platform::Other, &Action::Status, &mut out)
        .expect_err("Platform::Other status must report manual instructions");
    assert!(
        status_err
            .to_string()
            .contains("fgate run -c /etc/ferrumgate")
    );

    // Cross-platform flag validation in `run_for_platform`:
    let user_err = run_for_platform(Platform::Linux, Action::Status, true, &mut out)
        .expect_err("--user must be rejected outside macOS");
    assert!(user_err.to_string().contains("--user requires macOS"));

    let non_loopback_err = run_for_platform(
        Platform::Other,
        Action::Install {
            config_dir: None,
            listen: Some("0.0.0.0:16680".parse().unwrap()),
            no_start: true,
        },
        false,
        &mut out,
    )
    .expect_err("non-loopback management listener must be rejected");
    assert!(non_loopback_err.to_string().contains("loopback"));
}
