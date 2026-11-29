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
