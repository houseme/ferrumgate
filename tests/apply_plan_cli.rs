use std::{fs, time::Duration};

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::{process::Command, time::timeout};

#[tokio::test]
async fn plan_apply_is_read_only_and_run_refuses_candidate_drift() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("proposal");
    let target = temporary.path().join("config");
    fs::create_dir(&source)?;
    let document = source.join("webservice.json");
    fs::write(&document, r#"{"fixture":"preview-marker"}"#)?;

    let output = timeout(
        Duration::from_secs(10),
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .kill_on_drop(true)
            .arg("plan-apply")
            .arg("--config-dir")
            .arg(&target)
            .arg("--apply")
            .arg(&source)
            .output(),
    )
    .await??;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        report["files"],
        json!([{"name":"webservice", "action":"create"}])
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("preview-marker"));
    assert!(!target.exists());
    let digest = report["planSha256"].as_str().context("plan digest")?;
    assert_eq!(digest.len(), 64);

    fs::write(&document, r#"{"fixture":"changed-marker"}"#)?;
    let output = timeout(
        Duration::from_secs(10),
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .kill_on_drop(true)
            .arg("run")
            .arg("--config-dir")
            .arg(&target)
            .arg("--apply")
            .arg(&source)
            .arg("--expect-apply-plan")
            .arg(digest)
            .output(),
    )
    .await??;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("apply plan changed since preview"));
    assert!(!target.join("webservice.json").exists());
    assert!(!target.join("account.json").exists());
    Ok(())
}
