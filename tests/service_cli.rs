use std::process::Command;

#[test]
fn service_cli_help_and_invalid_usage_are_available_without_side_effects() {
    let executable = env!("CARGO_BIN_EXE_fgate");
    let help = Command::new(executable)
        .args(["service", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success(), "{help:?}");
    let text = String::from_utf8_lossy(&help.stdout);
    for command in [
        "install",
        "check-registration",
        "uninstall",
        "start",
        "stop",
        "restart",
        "status",
    ] {
        assert!(text.contains(command), "missing {command} in {text}");
    }
    for invalid in [
        vec!["service", "unknown"],
        vec!["service", "start", "extra"],
        vec!["service", "start", "--json"],
    ] {
        let result = Command::new(executable).args(invalid).output().unwrap();
        assert_eq!(result.status.code(), Some(2), "{result:?}");
    }
}

#[test]
fn service_cli_documents_registration_json() -> anyhow::Result<()> {
    let executable = env!("CARGO_BIN_EXE_fgate");
    let result = Command::new(executable)
        .args(["service", "check-registration", "--help"])
        .output()?;
    assert!(result.status.success(), "{result:?}");
    let help = String::from_utf8(result.stdout)?;
    assert!(help.contains("--json"));
    assert!(help.contains("Print registration state and drift fields as JSON"));

    if fg_service::unit::Platform::detect() == fg_service::unit::Platform::Other {
        let fixture = tempfile::tempdir()?;
        let registration = fixture.path().join("not read");
        let result = Command::new(executable)
            .args(["service", "check-registration", "--json", "--registration"])
            .arg(&registration)
            .output()?;
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains("JSON service registration check is unavailable")
        );
        assert!(!registration.exists());
    }
    Ok(())
}

#[test]
fn service_cli_loaded_registration_rejects_custom_descriptors_and_unsupported_hosts()
-> anyhow::Result<()> {
    let executable = env!("CARGO_BIN_EXE_fgate");
    let dir = tempfile::tempdir()?;
    let registration = dir.path().join("no-reads");
    let result = Command::new(executable)
        .args([
            "service",
            "check-registration",
            "--loaded",
            "--registration",
        ])
        .arg(&registration)
        .output()?;
    assert_eq!(result.status.code(), Some(2), "{result:?}");
    assert!(result.stdout.is_empty());
    assert!(!registration.exists());

    use fg_service::unit::Platform;
    if !matches!(Platform::detect(), Platform::Linux | Platform::Darwin) {
        let result = Command::new(executable)
            .args(["service", "check-registration", "--loaded", "--json"])
            .output()?;
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8(result.stderr)?
                .contains("--loaded requires Linux systemd or macOS launchd")
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn service_cli_checks_loaded_user_registration_without_writing() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let result = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .env("HOME", home.path())
        .args([
            "service",
            "check-registration",
            "--loaded",
            "--user",
            "--json",
        ])
        .output()?;
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    let output: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    if output["state"] == "missing" {
        assert_eq!(output, serde_json::json!({"state": "missing", "drift": []}));
    } else {
        assert_eq!(output["state"], "drifted");
        assert_eq!(output["drift"][0], "descriptor");
    }
    assert_eq!(std::fs::read_dir(home.path())?.count(), 0);
    Ok(())
}

#[test]
fn service_cli_json_status_is_available_on_supported_service_managers() -> anyhow::Result<()> {
    let executable = env!("CARGO_BIN_EXE_fgate");
    let help = Command::new(executable)
        .args(["service", "status", "--help"])
        .output()?;
    assert!(help.status.success(), "{help:?}");
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("--json"));
    assert!(help.contains("Linux systemd, macOS launchd, Windows SCM or OpenWrt"));

    use fg_service::unit::Platform;
    let platform = Platform::detect();
    if matches!(
        platform,
        Platform::Linux | Platform::OpenWrt | Platform::Windows
    ) {
        let result = Command::new(executable)
            .args(["service", "status", "--json", "--user"])
            .output()?;
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("--user requires macOS"));
    }
    if platform == Platform::Darwin {
        for user in [false, true] {
            let mut command = Command::new(executable);
            command.args(["service", "status", "--json"]);
            if user {
                command.arg("--user");
            }
            let result = command.output()?;
            assert!(result.status.success(), "{result:?}");
            assert!(result.stderr.is_empty(), "{result:?}");
            let status: serde_json::Value = serde_json::from_slice(&result.stdout)?;
            match status["state"].as_str() {
                Some("loaded") => {
                    let run_state = status["runState"].as_str().unwrap_or_default();
                    assert!(matches!(run_state, "running" | "stopped" | "unknown"));
                    assert_eq!(
                        status,
                        serde_json::json!({"state": "loaded", "runState": run_state})
                    );
                }
                _ => assert_eq!(status, serde_json::json!({"state": "inactive"})),
            }
        }
    } else if platform == Platform::Windows {
        let result = Command::new(executable)
            .args(["service", "status", "--json"])
            .output()?;
        assert!(result.status.success(), "{result:?}");
        assert!(result.stderr.is_empty(), "{result:?}");
        let status: serde_json::Value = serde_json::from_slice(&result.stdout)?;
        let state = status["state"].as_str().unwrap_or_default();
        assert!(matches!(
            state,
            "stopped"
                | "start-pending"
                | "stop-pending"
                | "running"
                | "continue-pending"
                | "pause-pending"
                | "paused"
                | "not-installed"
        ));
        if state.ends_with("-pending") {
            let checkpoint = status["checkpoint"]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .expect("SCM checkpoint");
            let wait_hint_ms = status["waitHintMs"]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .expect("SCM wait hint in milliseconds");
            assert_eq!(
                status,
                serde_json::json!({"state": state, "checkpoint": checkpoint, "waitHintMs": wait_hint_ms})
            );
        } else if state == "stopped"
            && let Some(code) = status["exitCode"].as_u64()
        {
            assert!((1..=u64::from(u32::MAX)).contains(&code), "{status}");
            let kind = status["exitCodeKind"].as_str().unwrap_or_default();
            assert!(matches!(kind, "win32" | "service-specific"), "{status}");
            assert_eq!(
                status,
                serde_json::json!({"state": state, "exitCodeKind": kind, "exitCode": code})
            );
        } else {
            assert_eq!(status, serde_json::json!({"state": state}));
        }
    } else if platform == Platform::Other {
        let result = Command::new(executable)
            .args(["service", "status", "--json"])
            .output()?;
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(&format!(
            "JSON service status is unavailable on {}",
            platform.as_str()
        )));
    }
    Ok(())
}

#[test]
fn service_cli_rejects_non_loopback_listener_before_install() {
    let dir = tempfile::tempdir().unwrap();
    let config_dir = dir.path().join("not-created");
    let result = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["service", "install", "--listen", "0.0.0.0:16680", "-c"])
        .arg(&config_dir)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("management listener"));
    assert!(!config_dir.exists());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn service_cli_previews_registration_without_creating_files() -> anyhow::Result<()> {
    use std::path::PathBuf;

    use fg_service::unit::{Platform, Spec};

    let executable = PathBuf::from(env!("CARGO_BIN_EXE_fgate")).canonicalize()?;
    let fixture = tempfile::tempdir()?;
    let working = fixture.path().canonicalize()?;
    let config = "test config & $HOME %i";
    let command = |config: &str, listen: &str| {
        Command::new(&executable)
            .current_dir(&working)
            .args([
                "service",
                "install",
                "--dry-run",
                "--listen",
                listen,
                "-c",
                config,
            ])
            .output()
    };
    let result = command(config, ":16680")?;
    if Platform::detect() == Platform::OpenWrt {
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("preview is unavailable on openwrt")
        );
        assert!(working.read_dir()?.next().is_none());
        return Ok(());
    }
    assert!(result.status.success(), "{result:?}");
    let spec = Spec {
        exe: executable.clone(),
        config_dir: working.join(config),
        listen: Some("127.0.0.1:16680".into()),
        user: false,
        no_start: false,
    };
    let descriptor = match Platform::current() {
        Platform::Linux => fg_service::unit::systemd_unit(&spec),
        Platform::Darwin => {
            fg_service::unit::launchd_plist(&spec, &spec.config_dir.join("launchd.log"))
        }
        _ => unreachable!(),
    };
    assert_eq!(result.stdout, descriptor.as_bytes());

    for (config, listen, error) in [
        ("bad\nname", ":16680", "forbidden control characters"),
        (config, "0.0.0.0:16680", "management listener"),
    ] {
        let result = command(config, listen)?;
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(error));
    }
    assert!(working.read_dir()?.next().is_none());
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn service_cli_checks_registration_drift_without_service_changes() -> anyhow::Result<()> {
    check_unix_registration(false)?;
    check_unix_registration(true)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_unix_registration(json: bool) -> anyhow::Result<()> {
    use std::{fs, os::unix::fs::symlink};

    let executable = env!("CARGO_BIN_EXE_fgate");
    let fixture = tempfile::tempdir()?;
    let config = fixture.path().join("configuration");
    let registration = fixture.path().join("registration");
    let check = |listen: Option<&str>| {
        let mut command = Command::new(executable);
        command
            .args(["service", "check-registration"])
            .arg("--registration")
            .arg(&registration);
        if let Some(listen) = listen {
            command.args(["--listen", listen, "-c"]).arg(&config);
        }
        if json {
            command.arg("--json");
        }
        command.output()
    };
    let assert_state = |result: std::process::Output, state: &str| {
        assert!(result.status.success(), "{result:?}");
        assert!(result.stderr.is_empty(), "{result:?}");
        if json {
            let report: serde_json::Value = serde_json::from_slice(&result.stdout)?;
            let drift: &[&str] = if state == "drifted" {
                &["descriptor"]
            } else {
                &[]
            };
            assert_eq!(
                report,
                serde_json::json!({ "state": state, "drift": drift })
            );
        } else {
            assert_eq!(result.stdout, format!("{state}\n").as_bytes());
        }
        Ok::<_, anyhow::Error>(())
    };
    let missing = check(Some(":16680"))?;
    if fg_service::unit::Platform::detect() == fg_service::unit::Platform::OpenWrt {
        assert_eq!(missing.status.code(), Some(1), "{missing:?}");
        assert!(missing.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&missing.stderr).contains("omit --config-dir and --listen")
        );
        assert_state(check(None)?, "missing")?;

        let packaged = include_bytes!("../deploy/openwrt/ferrumgate.init");
        fs::write(&registration, packaged)?;
        assert_state(check(None)?, "current")?;
        assert_eq!(fs::read(&registration)?, packaged);

        let edited = b"fixture edit\n";
        fs::write(&registration, edited)?;
        assert_state(check(None)?, "drifted")?;
        assert_eq!(fs::read(&registration)?, edited);

        let target = fixture.path().join("target");
        fs::rename(&registration, &target)?;
        symlink(&target, &registration)?;
        let linked = check(None)?;
        assert_eq!(linked.status.code(), Some(1), "{linked:?}");
        assert!(linked.stdout.is_empty());
        assert!(String::from_utf8_lossy(&linked.stderr).contains("must be a regular file"));
        assert_eq!(fs::read(target)?, edited);
        assert!(!config.exists());
        return Ok(());
    }
    assert_state(missing, "missing")?;
    assert!(!registration.exists());

    let preview = Command::new(executable)
        .args([
            "service",
            "install",
            "--dry-run",
            "--listen",
            ":16680",
            "-c",
        ])
        .arg(&config)
        .output()?;
    assert!(preview.status.success(), "{preview:?}");
    assert!(!preview.stdout.is_empty());
    fs::write(&registration, &preview.stdout)?;
    for (listen, state) in [(":16680", "current"), (":16681", "drifted")] {
        assert_state(check(Some(listen))?, state)?;
        assert_eq!(fs::read(&registration)?, preview.stdout);
    }

    let oversized = vec![b'a'; 64 * 1024 + 1];
    fs::write(&registration, &oversized)?;
    let result = check(Some(":16680"))?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("exceeds 64 KiB"));
    assert_eq!(fs::read(&registration)?, oversized);

    let target = fixture.path().join("target");
    fs::rename(&registration, &target)?;
    symlink(&target, &registration)?;
    let result = check(Some(":16680"))?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("must be a regular file"));
    assert_eq!(fs::read_link(&registration)?, target);
    assert_eq!(fs::read(target)?, oversized);
    assert!(!config.exists());
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_run_outside_scm_preserves_console_configuration_errors() -> anyhow::Result<()> {
    let fixture = tempfile::tempdir()?;
    let config = fixture.path().join("not created");
    let result = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--gateway-socket"])
        .arg(fixture.path().join("unused socket"))
        .arg("-c")
        .arg(&config)
        .output()?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("--gateway-socket requires a Unix platform"),
        "{result:?}"
    );
    assert!(!config.exists());
    Ok(())
}

#[cfg(windows)]
#[test]
fn service_cli_previews_windows_registration_without_creating_files() -> anyhow::Result<()> {
    use std::path::PathBuf;

    let executable = PathBuf::from(env!("CARGO_BIN_EXE_fgate")).canonicalize()?;
    let fixture = tempfile::tempdir()?;
    let directory = fixture.path().canonicalize()?.join("not created");
    let result = Command::new(&executable)
        .args([
            "service",
            "install",
            "--dry-run",
            "--listen",
            ":16680",
            "-c",
        ])
        .arg(&directory)
        .output()?;
    assert!(result.status.success(), "{result:?}");
    let spec = fg_service::unit::Spec {
        exe: executable,
        config_dir: directory.clone(),
        listen: Some("127.0.0.1:16680".into()),
        user: false,
        no_start: false,
    };
    let text = std::str::from_utf8(&result.stdout)?;
    let image_path = format!("ImagePath: {}", fg_service::unit::windows_bin_path(&spec));
    assert!(text.lines().any(|line| line == image_path));
    assert!(text.lines().any(|line| line == "StartType: delayed-auto"));
    assert!(!directory.exists());
    assert!(fixture.path().read_dir()?.next().is_none());
    Ok(())
}

#[cfg(windows)]
#[test]
fn service_cli_checks_windows_registration_without_creating_files() -> anyhow::Result<()> {
    let executable = env!("CARGO_BIN_EXE_fgate");
    let fixture = tempfile::tempdir()?;
    let config = fixture.path().join("not created");
    let descriptor = fixture.path().join("unread fixture");
    let run = |extra: &[&str]| {
        Command::new(executable)
            .args(["service", "check-registration", "--listen", ":16680", "-c"])
            .arg(&config)
            .args(extra)
            .output()
    };

    let result = run(&[])?;
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    assert!(
        matches!(result.stdout.as_slice(), b"missing\n" | b"drifted\n"),
        "{result:?}"
    );
    let json = run(&["--json"])?;
    assert!(json.status.success(), "{json:?}");
    assert!(json.stderr.is_empty(), "{json:?}");
    let report: serde_json::Value = serde_json::from_slice(&json.stdout)?;
    match report["state"].as_str() {
        Some("missing") => assert_eq!(
            report,
            serde_json::json!({ "state": "missing", "drift": [] })
        ),
        Some("drifted") => assert!(
            [
                serde_json::json!(["image-path"]),
                serde_json::json!(["image-path", "service-type"]),
                serde_json::json!(["image-path", "startup-mode"]),
                serde_json::json!(["image-path", "service-type", "startup-mode"]),
            ]
            .into_iter()
            .any(|fields| report
                == serde_json::json!({
                    "state": "drifted",
                    "drift": fields,
                })),
            "{report}"
        ),
        _ => panic!("unexpected registration check: {report}"),
    }

    let result = run(&["--json", "--user"])?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("--user requires macOS"));
    let result = Command::new(executable)
        .args(["service", "check-registration", "--json", "--registration"])
        .arg(&descriptor)
        .output()?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("--registration is unavailable"));
    assert!(fixture.path().read_dir()?.next().is_none());
    Ok(())
}
