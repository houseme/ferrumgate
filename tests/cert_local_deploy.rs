#![cfg(unix)]
#![forbid(unsafe_code)]

use std::{os::unix::fs::PermissionsExt, time::Duration};

use anyhow::Result;
use serde_json::{Value, json};
use tokio::{process::Command, time::timeout};

#[tokio::test]
async fn directory_local_certificate_deploy_preflight_checks_without_publishing() -> Result<()> {
    let configuration = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let key = rcgen::KeyPair::generate()?;
    let certificate =
        rcgen::CertificateParams::new(vec!["fixture.test".into()])?.self_signed(&key)?;
    let local = json!({
        "key": "local", "enable": true, "type": "local",
        "dir": destination.path(), "certName": "fullchain.pem", "keyName": "privkey.pem"
    });
    let check = async |deploys: Value| -> Result<(bool, String)> {
        let ssl = json!({"settings":{"enable":false},"certs":[{
            "key":"certificate", "remark":"certificate", "enable":true, "source":"upload",
            "certPem":certificate.pem(), "keyPem":key.serialize_pem(), "deploys":deploys
        }]});
        std::fs::write(
            configuration.path().join("ssl.json"),
            serde_json::to_vec(&ssl)?,
        )?;
        let output = timeout(
            Duration::from_secs(10),
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["check", "--dir"])
                .arg(configuration.path())
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        Ok((output.status.success(), String::from_utf8(output.stderr)?))
    };

    let legacy = json!({"key": "legacy", "enable": true});
    let (ok, stderr) = check(json!([legacy, local.clone()])).await?;
    assert!(ok, "{stderr}");
    assert!(stderr.contains("directory local certificate deployment is unavailable"));
    assert_eq!(destination.path().read_dir()?.count(), 0);

    let alias = configuration.path().join("link");
    std::os::unix::fs::symlink(destination.path(), &alias)?;
    for (field, value, reason) in [
        (
            "type",
            Value::Null,
            "local deployment requires type = local",
        ),
        ("dir", json!("relative"), "dir must be absolute"),
        (
            "dir",
            json!(configuration.path()),
            "overlaps the configuration directory",
        ),
        ("dir", json!(alias), "deployment needs a real directory"),
        (
            "certName",
            json!(""),
            "must be distinct simple names and supplied together",
        ),
        (
            "certName",
            json!("../private.pem"),
            "must be distinct simple names and supplied together",
        ),
        (
            "certName",
            json!("privkey.pem"),
            "must be distinct simple names and supplied together",
        ),
    ] {
        let mut invalid = local.clone();
        invalid[field] = value;
        let (ok, stderr) = check(json!([invalid])).await?;
        assert!(!ok);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!stderr.contains("-----BEGIN"));
    }

    std::fs::set_permissions(destination.path(), std::fs::Permissions::from_mode(0o777))?;
    let (ok, stderr) = check(json!([local.clone()])).await?;
    assert!(!ok);
    assert!(
        stderr.contains("must not be writable by group or others"),
        "{stderr}"
    );
    std::fs::set_permissions(destination.path(), std::fs::Permissions::from_mode(0o700))?;
    let (ok, stderr) = check(json!([local.clone(), local.clone()])).await?;
    assert!(!ok);
    assert!(
        stderr.contains("deployment directories must be separate"),
        "{stderr}"
    );

    std::fs::write(
        configuration.path().join("webservice.json"),
        serde_json::to_vec(&json!({"settings":{"enable":true},"listeners":[{
            "enable":true, "listenIp":"127.0.0.1", "port":0, "sites":[{
                "enable":true, "domains":["fixture.test"], "siteType":"static",
                "root":destination.path()
            }]
        }]}))?,
    )?;
    let (ok, stderr) = check(json!([local])).await?;
    assert!(!ok);
    assert!(
        stderr.contains("overlaps a configured static site"),
        "{stderr}"
    );
    assert_eq!(destination.path().read_dir()?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn migration_preserves_local_targets_as_disabled_drafts() -> Result<()> {
    let source = tempfile::tempdir()?;
    let target = tempfile::tempdir()?;
    let source_file = source.path().join("legacy.toml");
    let local_dir = source.path().join("installed");
    std::fs::create_dir(&local_dir)?;
    let marker = local_dir.join("deployed");
    std::fs::write(&marker, b"legacy deployment")?;
    let legacy = r#"
schema_version = 1
[server]
listen = "127.0.0.1:18443"
tls = true
[acme]
domains = ["migration.example.test"]
email = "operator@example.test"
accept_terms = true
state_dir = "state"
challenge_listen = "127.0.0.1:18080"
[[acme.deploy]]
directory = "installed"
fullchain_name = "chain.crt"
key_name = "identity.key"
[[acme.deploy]]
directory = "pending"
"#;
    std::fs::write(&source_file, legacy)?;
    let migrate = async |report: &std::path::Path| -> Result<std::process::Output> {
        Ok(timeout(
            Duration::from_secs(10),
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["migrate", "--config"])
                .arg(&source_file)
                .arg("--dir")
                .arg(target.path())
                .arg("--report")
                .arg(report)
                .kill_on_drop(true)
                .output(),
        )
        .await??)
    };

    let rejected = migrate(&marker).await?;
    assert!(!rejected.status.success());
    assert_eq!(std::fs::read(&marker)?, b"legacy deployment");
    assert_eq!(target.path().read_dir()?.count(), 0);

    let report = source.path().join("report.json");
    let migration = migrate(&report).await?;
    assert!(
        migration.status.success(),
        "{}",
        String::from_utf8_lossy(&migration.stderr)
    );
    let config: Value = serde_json::from_slice(&std::fs::read(target.path().join("ssl.json"))?)?;
    assert_eq!(
        config["certs"][0]["deploys"],
        json!([
            {"key": "legacy-local-1", "type": "local", "enable": false, "dir": local_dir,
             "certName": "chain.crt", "keyName": "identity.key"},
            {"key": "legacy-local-2", "type": "local", "enable": false, "dir": source.path().join("pending"),
             "certName": "fullchain.pem", "keyName": "privkey.pem"}
        ])
    );
    let report: Value = serde_json::from_slice(&std::fs::read(&report)?)?;
    assert!(
        report["mapped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["from"] == "acme.deploy")
    );
    assert!(
        !report["dropped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["field"] == "acme.deploy")
    );
    assert_eq!(std::fs::read_to_string(&source_file)?, legacy);
    assert_eq!(std::fs::read(&marker)?, b"legacy deployment");
    assert_eq!(local_dir.read_dir()?.count(), 1);
    assert!(!source.path().join("pending").exists());

    let check = timeout(
        Duration::from_secs(10),
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["check", "--dir"])
            .arg(target.path())
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    Ok(())
}
