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
    for command in ["install", "uninstall", "start", "stop", "restart", "status"] {
        assert!(text.contains(command), "missing {command} in {text}");
    }
    for invalid in [
        vec!["service", "unknown"],
        vec!["service", "start", "extra"],
    ] {
        let result = Command::new(executable).args(invalid).output().unwrap();
        assert_eq!(result.status.code(), Some(2), "{result:?}");
    }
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
