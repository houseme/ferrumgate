use std::{net::SocketAddr, os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use http_body_util::BodyExt;
use hyper::{Method, Response, body::Incoming};
use rustls::{
    ClientConfig, RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use tokio::sync::{Mutex, Notify};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, UdpSocket},
    process::{Child, Command},
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;

use super::common::*;

const EAB_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[tokio::test]
async fn migrates_legacy_http01_into_directory_acme_preflight() -> Result<()> {
    let source = tempfile::tempdir()?;
    Ca::new()?.write(source.path())?;
    let source_path = source.path().join("legacy.toml");
    let target = source.path().join("config");
    let report_path = source.path().join("report.json");
    let live = r#"
schema_version = 1
[server]
listen = "127.0.0.1:18443"
tls = true
[acme]
domains = ["migration.example.test"]
email = "operator@example.test"
accept_terms = true
state_dir = "fixture-private-state"
challenge_listen = "127.0.0.1:18080"
renew_before_hours = 50
ca_file = "ca.pem"
"#;
    let migrate = async || -> Result<std::process::Output> {
        Ok(timeout(
            DEADLINE,
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["migrate", "--config"])
                .arg(&source_path)
                .arg("--dir")
                .arg(&target)
                .arg("--report")
                .arg(&report_path)
                .kill_on_drop(true)
                .output(),
        )
        .await??)
    };

    for (replacement, reason) in [
        ("0", "acme.challenge_listen"),
        ("18443", "httpPort must be separate"),
    ] {
        let invalid = live.replace("18080", replacement);
        std::fs::write(&source_path, &invalid)?;
        let rejected = migrate().await?;
        assert!(!rejected.status.success());
        assert!(!target.exists() && !report_path.exists());
        let stderr = String::from_utf8(rejected.stderr)?;
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!stderr.contains("fixture-private-state"));
        assert_eq!(std::fs::read_to_string(&source_path)?, invalid);
    }

    std::fs::write(&source_path, live)?;
    let migrated = migrate().await?;
    assert!(
        migrated.status.success(),
        "{}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    assert_eq!(std::fs::read_to_string(source_path)?, live);
    let ssl_bytes = std::fs::read(target.join("ssl.json"))?;
    let ssl: Value = serde_json::from_slice(&ssl_bytes)?;
    let config = &ssl["certs"][0]["acme"];
    assert_eq!(config["challenge"], "http");
    assert_eq!(config["httpPort"], 18080);
    assert_eq!(config["ca"], "letsencrypt-staging");
    assert_eq!(config["caFile"], json!(source.path().join("ca.pem")));
    assert!(config.get("acceptTerms").is_none());
    assert!(config.get("credentials").is_none() && config.get("provider").is_none());
    assert_eq!(ssl["settings"]["renewBeforeDays"], 3);
    let report = std::fs::read_to_string(report_path)?;
    let warning: Value = serde_json::from_str(&report)?;
    let renewal_change = warning["defaultsChanged"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["field"] == "acme.renew_before_hours")
        .context("missing renewal threshold conversion")?;
    assert_eq!(renewal_change["oldEffective"], "50h");
    assert_eq!(renewal_change["newEffective"], "72h");
    assert!(
        warning["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["field"] == "acme")
    );
    for output in [
        report.as_str(),
        std::str::from_utf8(&ssl_bytes)?,
        std::str::from_utf8(&migrated.stdout)?,
    ] {
        assert!(!output.contains("fixture-private-state"));
    }

    let checked = timeout(
        DEADLINE,
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["check", "--dir"])
            .arg(target)
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert!(
        String::from_utf8_lossy(&checked.stderr).contains("directory ACME issuance is unavailable")
    );
    Ok(())
}

#[tokio::test]
async fn migrates_private_acme_identity_and_serves_it_in_directory_mode() -> Result<()> {
    let source = tempfile::tempdir()?;
    let target = tempfile::tempdir()?;
    let source_path = source.path().join("legacy.toml");
    let state_path = source.path().join("state");
    std::fs::create_dir(&state_path)?;
    std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o700))?;
    let identity_path = state_path.join("identity.pem");
    let account_path = state_path.join("account.json");
    let account = "fixture-private-account";
    std::fs::write(&account_path, account)?;
    let config = r#"
schema_version = 1
[server]
listen = "127.0.0.1:0"
tls = true
[acme]
domains = ["migrate.test"]
email = "operator@example.test"
profile = "shortlived"
accept_terms = true
state_dir = "state"
challenge_listen = "127.0.0.1:18080"
"#;
    std::fs::write(&source_path, config)?;
    let ca = Ca::new()?;
    let identity = ca.identity("migrate.test")?;
    let wrong_key = ca.identity("migrate.test")?;
    let bundle = |key: &Identity| {
        format!(
            "# ferrumgate-acme-profile=shortlived\n{}\n{}",
            identity.cert.pem(),
            key.key.serialize_pem(),
        )
    };
    let correct = bundle(&identity);
    let mismatched = bundle(&wrong_key);
    let extra_key = rcgen::KeyPair::generate()?;
    let extra_cert =
        rcgen::CertificateParams::new(vec!["migrate.test".into(), "extra.test".into()])?
            .self_signed(&extra_key)?;
    let extra_identifiers = format!("{}\n{}", extra_cert.pem(), extra_key.serialize_pem());
    let report_path = source.path().join("report.json");
    let migrate = async |report: &Path| -> Result<std::process::Output> {
        Ok(timeout(
            DEADLINE,
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["migrate", "--config"])
                .arg(&source_path)
                .arg("--dir")
                .arg(target.path())
                .arg("--report")
                .arg(report)
                .kill_on_drop(true)
                .output(),
        )
        .await??)
    };
    for (source, mode, reason) in [
        (correct.as_str(), 0o644, "identity must be private"),
        (mismatched.as_str(), 0o600, "identity is invalid"),
        (
            extra_identifiers.as_str(),
            0o600,
            "identifiers outside the configured selection",
        ),
    ] {
        std::fs::write(&identity_path, source)?;
        std::fs::set_permissions(&identity_path, std::fs::Permissions::from_mode(mode))?;
        let rejected = migrate(&report_path).await?;
        assert!(!rejected.status.success());
        let stderr = String::from_utf8(rejected.stderr)?;
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!stderr.contains("-----BEGIN"));
        assert_eq!(std::fs::read_dir(target.path())?.count(), 0);
        assert!(!report_path.exists());
    }

    std::fs::write(&identity_path, &correct)?;
    let rejected = migrate(&account_path).await?;
    assert!(!rejected.status.success());
    assert_eq!(std::fs::read_dir(target.path())?.count(), 0);
    assert_eq!(std::fs::read_to_string(&account_path)?, account);
    let migrated = migrate(&report_path).await?;
    assert!(
        migrated.status.success(),
        "{}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    assert_eq!(std::fs::read_to_string(source_path)?, config);
    assert_eq!(std::fs::read_to_string(identity_path)?, correct);
    assert_eq!(std::fs::read_to_string(account_path)?, account);
    let report = std::fs::read_to_string(report_path)?;
    assert!(report.contains("acme.state_dir/identity.pem"));
    for output in [
        report.as_str(),
        std::str::from_utf8(&migrated.stdout)?,
        std::str::from_utf8(&migrated.stderr)?,
    ] {
        assert!(!output.contains("-----BEGIN"));
        assert!(!output.contains(account));
    }
    let ssl_path = target.path().join("ssl.json");
    assert_eq!(
        std::fs::metadata(&ssl_path)?.permissions().mode() & 0o777,
        0o600
    );
    let ssl: Value = serde_json::from_slice(&std::fs::read(ssl_path)?)?;
    assert_eq!(ssl["certs"][0]["issuedProfile"], "shortlived");
    assert!(ssl.get("accounts").is_none() || ssl["accounts"] == json!({}));

    let gateway = Gateway::spawn_directory(target).await?;
    let stream = ca
        .connect(gateway.addr, "migrate.test", b"http/1.1")
        .await?;
    assert_eq!(
        stream.get_ref().1.peer_certificates().unwrap()[0],
        *identity.cert.der()
    );
    Ok(())
}

#[tokio::test]
async fn directory_http01_preflight_rejects_invalid_prerequisites_without_secrets() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let web = json!({"settings":{"enable":true},"listeners":[{
        "tls":true, "enable":true, "listenIp":"127.0.0.1", "port":18443
    }]});
    let write_web = |config: &Value| -> Result<()> {
        std::fs::write(
            directory.path().join("webservice.json"),
            serde_json::to_vec(config)?,
        )?;
        Ok(())
    };
    write_web(&web)?;
    let valid = json!({
        "domains":["acme.example.test"], "challenge":"http",
        "ca":"custom", "directoryUrl":"https://ca.example.test/directory",
        "httpPort":18080
    });
    let mut ssl = json!({"certs":[{
        "key":"enabled", "remark":"enabled", "source":"acme", "enable":true,
        "acme":valid
    }]});
    let check = async |config: &Value| -> Result<std::process::Output> {
        std::fs::write(
            directory.path().join("ssl.json"),
            serde_json::to_vec(config)?,
        )?;
        Ok(timeout(
            DEADLINE,
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["check", "--dir"])
                .arg(directory.path())
                .kill_on_drop(true)
                .output(),
        )
        .await??)
    };
    let output = check(&ssl).await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("directory ACME issuance is unavailable")
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("ca.example.test"));
    assert_eq!(std::fs::read_dir(directory.path())?.count(), 2);

    for (field, value, expected) in [
        (
            "ca",
            json!("fixture-secret-ca"),
            "ca must be a known issuer or custom",
        ),
        (
            "challenge",
            json!("fixture-secret-challenge"),
            "challenge must be dns or http",
        ),
        ("directoryUrl", json!(""), "custom ca requires directoryUrl"),
        (
            "directoryUrl",
            json!("http://ca.example.test/fixture-secret"),
            "directoryUrl must be a valid HTTPS URL",
        ),
        (
            "directoryUrl",
            json!("https://fixture:fixture-secret@ca.example.test/directory"),
            "directoryUrl must be a valid HTTPS URL",
        ),
        ("httpPort", json!(0), "httpPort must be a TCP port"),
        ("httpPort", json!(18443), "httpPort must be separate"),
        ("domains", json!(["*.example.test"]), "without wildcards"),
        ("domains", json!([]), "HTTP-01 requires 1..=20 identifiers"),
        (
            "domains",
            json!(["example.test", "EXAMPLE.TEST"]),
            "duplicate HTTP-01 identifier",
        ),
        ("domains", json!(["127.0.0.1"]), "profile = shortlived"),
    ] {
        ssl["certs"][0]["acme"] = valid.clone();
        ssl["certs"][0]["acme"][field] = value;
        let output = check(&ssl).await?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("fixture-secret"));
    }

    let state = directory.path().join("issuer");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let mut active = valid.clone();
    active["acceptTerms"] = true.into();
    active["email"] = "operator@example.test".into();
    active["stateDir"] = "issuer".into();
    active["eabKid"] = "fixture-secret-kid".into();
    ssl["certs"][0]["acme"] = active.clone();
    let output = check(&ssl).await?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success());
    assert!(stderr.contains("eabKid requires eabHmac"), "{stderr}");
    assert!(!stderr.contains("fixture-secret-kid"));

    active["eabHmac"] = EAB_KEY.into();
    ssl["certs"][0]["acme"] = active;
    let output = check(&ssl).await?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("directory ACME issuance is unavailable"));
    assert!(!stderr.contains("fixture-secret-kid") && !stderr.contains(EAB_KEY));
    assert!(std::fs::read_dir(&state)?.next().is_none());

    ssl["certs"][0]["acme"] = valid.clone();
    let mut plain = web;
    plain["listeners"][0]["tls"] = json!(false);
    write_web(&plain)?;
    let output = check(&ssl).await?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("enabled HTTPS business listener"));
    ssl["settings"] = json!({"enable":false});
    let output = check(&ssl).await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("directory ACME issuance"));
    Ok(())
}

#[tokio::test]
async fn directory_dns01_preflight_checks_challenge_and_credentials_offline() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let unopened_ca = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let valid = json!({
        "challenge": "dns",
        "domains": ["example.test", "*.EXAMPLE.TEST.", "api.example.test"],
        "ca": "custom",
        "directoryUrl": format!("https://{}/directory", unopened_ca.local_addr()?),
        "profile": "shortlived",
        "email": "operator@example.test",
        "eabKid": "fixture-private-kid",
        "eabHmac": EAB_KEY,
        "provider": "cloudflare",
        "credentials": {"Secret": "fixture-private-credential"},
        "network": "tcp4",
        "zone": "example.test",
        "resolvers": ["127.0.0.1:53"],
        "propagationTimeout": 120,
        "disableCname": false
    });
    let check = async |acme: &Value| -> Result<std::process::Output> {
        std::fs::write(
            directory.path().join("ssl.json"),
            serde_json::to_vec(&json!({
                "certs": [{"key":"dns","remark":"dns","source":"acme","enable":true,"acme":acme}]
            }))?,
        )?;
        Ok(timeout(
            DEADLINE,
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["check", "--dir"])
                .arg(directory.path())
                .kill_on_drop(true)
                .output(),
        )
        .await??)
    };
    let mut pending = valid.clone();
    pending.as_object_mut().unwrap().remove("eabHmac");
    pending["credentials"] = Value::Null;
    for candidate in [&valid, &pending] {
        let output = check(candidate).await?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains("directory ACME issuance is unavailable"));
        assert!(!stderr.contains("fixture-private-"));
    }

    for (field, value, expected) in [
        ("domains", json!([]), "DNS-01 requires 1..=20 identifiers"),
        (
            "domains",
            json!(["192.0.2.10"]),
            "DNS-01 domains cannot contain IP identifiers",
        ),
        (
            "domains",
            json!(["*.EXAMPLE.TEST", "*.example.test."]),
            "duplicate DNS-01 identifier",
        ),
        (
            "domains",
            json!(["*.localhost"]),
            "DNS-01 requires a qualified DNS name",
        ),
        (
            "zone",
            json!("127.0.0.1"),
            "zone must be a qualified DNS name",
        ),
        (
            "profile",
            json!("fixture-private-invalid profile"),
            "invalid ACME profile name",
        ),
        (
            "email",
            json!("fixture-private-invalid"),
            "ACME email must be a valid mail address",
        ),
        (
            "network",
            json!("fixture-private-network"),
            "network must be tcp4 or tcp6",
        ),
        ("eabKid", json!(""), "eabHmac requires eabKid"),
        (
            "eabHmac",
            json!("fixture-private-invalid-key"),
            "invalid ACME eabHmac",
        ),
        ("provider", json!(""), "credentials require a DNS provider"),
        (
            "credentials",
            json!("fixture-private-credential"),
            "credentials must be an object",
        ),
        (
            "credentials",
            json!({"Secret":["fixture-private-credential"]}),
            "credentials id and secret must be strings",
        ),
        (
            "resolvers",
            json!([" "]),
            "resolvers must be an array of nonempty strings",
        ),
        (
            "propagationTimeout",
            json!(-1),
            "propagationTimeout must be an unsigned",
        ),
        (
            "disableCname",
            json!("fixture-private-flag"),
            "disableCname must be a boolean",
        ),
    ] {
        let mut candidate = valid.clone();
        candidate[field] = value;
        let output = check(&candidate).await?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!output.status.success(), "{field}: {stderr}");
        assert!(stderr.contains(expected), "{field}: {stderr}");
        assert!(!stderr.contains("fixture-private-") && !stderr.contains(EAB_KEY));
    }
    assert!(
        timeout(Duration::from_millis(40), unopened_ca.accept())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);
    Ok(())
}

#[tokio::test]
async fn directory_acme_diagnostic_retains_uploaded_tls_on_reload() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let key = rcgen::KeyPair::generate()?;
    let existing =
        rcgen::CertificateParams::new(vec!["acme.example.test".into()])?.self_signed(&key)?;
    std::fs::write(
        directory.path().join("ssl.json"),
        serde_json::to_vec(&json!({"certs":[
            {"key":"stored","remark":"stored","enable":true,"source":"upload",
             "certPem":existing.pem(),"keyPem":key.serialize_pem()},
            {"key":"issuer","remark":"issuer","enable":true,"source":"acme",
             "acme":{"ca":"custom","directoryUrl":"http://ca.example.test/fixture-secret",
                     "challenge":"http","domains":["acme.example.test"]}}
        ]}))?,
    )?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({"settings":{"enable":true},"listeners":[{
            "tls":true, "enable":true, "listenIp":"127.0.0.1", "port":0, "sites":[{
                "enable":true, "domains":["acme.example.test"], "siteType":"text", "textBody":"secured"
            }]
        }]}))?,
    )?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    assert_eq!(
        presented_certificate(gateway.addr, existing.der().clone()).await?,
        *existing.der()
    );
    gateway.signal("-HUP").await?;
    let warning = gateway
        .wait_log("invalid directory ACME prerequisites")
        .await?;
    assert!(warning.contains("directoryUrl must be a valid HTTPS URL"));
    assert!(!warning.contains("fixture-secret"));
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(
        presented_certificate(gateway.addr, existing.der().clone()).await?,
        *existing.der()
    );
    Ok(())
}

#[tokio::test]
async fn directory_rotates_active_file_certificate_with_acme_renewal_disabled() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let original = ca.identity("rotation.test")?;
    let rotated = ca.identity("rotation.test")?;
    let staged = ca.identity("rotation.test")?;
    original.write(directory.path(), "active")?;
    staged.write(directory.path(), "staged")?;
    let mut ssl = json!({
        "settings": {"enable": false},
        "certs": [{
            "key": "active", "remark": "active", "source": "file", "enable": true,
            "certFile": "active.pem", "keyFile": "active.key"
        }]
    });
    let write_ssl = |path: &Path, ssl: &Value| -> Result<()> {
        std::fs::write(path.join("ssl.json"), serde_json::to_vec(ssl)?)?;
        Ok(())
    };
    write_ssl(directory.path(), &ssl)?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings": {"enable": true},
            "listeners": [{
                "enable": true, "tls": true, "listenIp": "127.0.0.1", "port": 0
            }]
        }))?,
    )?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let address = gateway.addr;
    let connect = || ca.connect(address, "rotation.test", b"http/1.1");
    let stream = connect().await?;
    assert_eq!(
        stream.get_ref().1.peer_certificates().unwrap()[0],
        *original.cert.der()
    );
    drop(stream);

    // The saved paths are a staged configuration change. Only replacing
    // bytes at the already active paths takes effect during this round.
    ssl["certs"][0]["certFile"] = "staged.pem".into();
    ssl["certs"][0]["keyFile"] = "staged.key".into();
    write_ssl(gateway.dir.path(), &ssl)?;
    rotated.write(gateway.dir.path(), "active")?;
    timeout(Duration::from_secs(45), async {
        sleep(Duration::from_secs(29)).await;
        loop {
            let stream = connect().await?;
            let remote = &stream.get_ref().1.peer_certificates().unwrap()[0];
            if remote == rotated.cert.der() {
                return Ok::<_, anyhow::Error>(());
            }
            assert_eq!(remote, original.cert.der());
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .context("active file certificate did not rotate on the first scheduler round")??;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    let stream = connect().await?;
    assert_eq!(
        stream.get_ref().1.peer_certificates().unwrap()[0],
        *staged.cert.der(),
    );
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_acme_settings_at_config_check() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let state = directory.path().join("private");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let valid = format!(
        r#"
[acme]
domains = ["app.test"]
email = "ops@app.test"
accept_terms = true
state_dir = "{}"
challenge_listen = "127.0.0.1:0"
"#,
        state.display()
    );
    let routes = route("app.test", "127.0.0.1:8000".parse()?, "/");
    assert!(Gateway::check(directory.path(), &config(&routes, "tls = true", &valid)).await?);
    for rejected in [
        valid.replace("app.test", "*.app.test"),
        valid.replace("accept_terms = true", "accept_terms = false"),
        valid.replace("127.0.0.1:0", "127.0.0.1:8080"),
        format!("{valid}\ndirectory = \"http://ca.test/directory\"\n"),
        format!("{valid}\nprofile = \"invalid name\"\n"),
    ] {
        let text = config(&routes, "tls = true", &rejected).replace(
            "\nlisten = \"127.0.0.1:0\"",
            "\nlisten = \"127.0.0.1:8080\"",
        );
        assert!(!Gateway::check(directory.path(), &text).await?);
    }
    assert!(!Gateway::check(directory.path(), &config(&routes, "", &valid)).await?);
    Ok(())
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_http01_issues_restores_and_renews() -> Result<()> {
    directory_http01_lifecycle(false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_http01_registers_with_eab_and_renews_without_it() -> Result<()> {
    directory_http01_lifecycle(true).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_http01_resumes_an_unfinished_order() -> Result<()> {
    directory_http01_recovery(false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_http01_replaces_an_unfinished_order_after_leaf_curve_change() -> Result<()>
{
    directory_http01_recovery(true).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_http01_reuses_saved_csr_and_key_after_restart() -> Result<()> {
    for issued in [false, true] {
        let gate = Arc::new(DnsValidationGate::default());
        let ca = pebble_with_dns_gate(false, Some(gate.clone())).await?;
        let (directory, mut ssl) = directory_http01_fixture(&ca)?;
        let state = directory.path().join("issuer");
        let ssl_file = directory.path().join("ssl.json");
        if issued {
            ssl["certs"][0]["acme"]["keyType"] = json!("P384");
            std::fs::write(&ssl_file, serde_json::to_vec(&ssl)?)?;
        }
        let mut gateway = Gateway::spawn_directory(directory).await?;
        timeout(DEADLINE, gate.observed.notified()).await?;
        let account = std::fs::read(state.join("account.json"))?;

        // Let the active challenge succeed, but prevent the old process from
        // advancing the ready order to finalization.
        ssl["settings"]["enable"] = json!(false);
        std::fs::write(&ssl_file, serde_json::to_vec(&ssl)?)?;
        gate.release.notify_one();
        gateway
            .wait_log("ACME configuration changed before finalization")
            .await?;
        gateway.signal("-TERM").await?;
        gateway.wait_exit().await?;

        let journal = "http-order.json";
        let private_key = prepare_order_finalization(&ca, &state, journal, issued).await?;
        assert!(!state.join("identity.pem").exists());
        ssl["settings"]["enable"] = json!(true);
        std::fs::write(&ssl_file, serde_json::to_vec(&ssl)?)?;
        let mut restarted = Gateway::spawn_directory(gateway.dir).await?;
        restarted
            .wait_log("ACME HTTP-01 finalization resumed")
            .await?;
        restarted.wait_log("ACME certificate installed").await?;
        let certificate = wait_for_directory_certificate(restarted.addr, ca.root.clone()).await?;
        assert_eq!(
            certificate_curve(&certificate)?,
            if issued {
                "1.3.132.0.34"
            } else {
                "1.2.840.10045.3.1.7"
            }
        );
        let installed = std::fs::read(state.join("identity.pem"))?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&installed)?;
        let expected = rustls::pki_types::PrivateKeyDer::from_pem_slice(private_key.as_bytes())?;
        assert!(
            key.secret_der() == expected.secret_der(),
            "must install the checkpoint's key"
        );
        assert!(std::fs::read(state.join("account.json"))? == account);
        let path = state.join(journal);
        assert_eq!(
            serde_json::from_slice::<Value>(&std::fs::read(&path)?)?,
            Value::Null
        );
        assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
        restarted.signal("-TERM").await?;
        restarted.wait_exit().await?;
    }
    Ok(())
}

fn directory_http01_fixture(ca: &Pebble) -> Result<(tempfile::TempDir, Value)> {
    let directory = tempfile::tempdir()?;
    let state = directory.path().join("issuer");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings":{"enable":true},
            "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1","port":0,"tls":true,
                "sites":[{"key":"app","enable":true,"domains":["acme.example.test"],
                          "siteType":"text","textBody":"secured"}]}]
        }))?,
    )?;
    let ssl = json!({
        "settings":{"enable":true},
        "certs":[{"key":"issuer","remark":"issuer","enable":true,"source":"acme",
            "acme":{"domains":["acme.example.test"],"challenge":"http","acceptTerms":true,
                "email":"ops@example.test","stateDir":"issuer","network":"tcp4","httpPort":ca.challenge.port(),
                "ca":"custom","directoryUrl":format!("https://localhost:{}/dir",ca.api.port()),
                "caFile":ca.files.path().join("ca.pem")}}]
    });
    std::fs::write(directory.path().join("ssl.json"), serde_json::to_vec(&ssl)?)?;
    Ok((directory, ssl))
}

async fn directory_http01_recovery(switch_curve: bool) -> Result<()> {
    let gate = Arc::new(DnsValidationGate::default());
    let ca = pebble_with_dns_gate(false, Some(gate.clone())).await?;
    let (directory, mut ssl) = directory_http01_fixture(&ca)?;
    let state = directory.path().join("issuer");
    let mut gateway = Gateway::spawn_directory(directory).await?;
    timeout(DEADLINE, gate.observed.notified())
        .await
        .context("Pebble did not start HTTP-01 validation")?;
    let journal = state.join("http-order.json");
    let saved = std::fs::read(&journal)?;
    let order: Value = serde_json::from_slice(&saved)?;
    assert!(order["url"].as_str().unwrap().contains("/my-order/"));
    assert_eq!(order["domains"], json!(["acme.example.test"]));
    assert!(
        order.get("leaf_key").is_none(),
        "the default journal retains its old shape"
    );
    assert_eq!(
        std::fs::metadata(&journal)?.permissions().mode() & 0o777,
        0o600
    );
    assert!(!state.join("identity.pem").exists());
    gateway.signal("-TERM").await?;
    gateway.wait_exit().await?;

    if switch_curve {
        ssl["certs"][0]["acme"]["keyType"] = "P384".into();
        std::fs::write(
            gateway.dir.path().join("ssl.json"),
            serde_json::to_vec(&ssl)?,
        )?;
    }
    let mut restarted = Gateway::spawn_directory(gateway.dir).await?;
    if switch_curve {
        timeout(DEADLINE, async {
            loop {
                let next: Value = serde_json::from_slice(&std::fs::read(&journal)?)?;
                if next["leaf_key"] == "P384" {
                    assert_ne!(next["url"], order["url"]);
                    break Ok::<_, anyhow::Error>(());
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("expected a new order bound to the requested P384 key")??;
    } else {
        restarted.wait_log("ACME HTTP-01 order resumed").await?;
        assert_eq!(std::fs::read(&journal)?, saved);
    }
    gate.release.notify_one();
    restarted.wait_log("ACME certificate installed").await?;
    let certificate = wait_for_directory_certificate(restarted.addr, ca.root.clone()).await?;
    assert_eq!(
        certificate_curve(&certificate)?,
        if switch_curve {
            "1.3.132.0.34"
        } else {
            "1.2.840.10045.3.1.7"
        }
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(&journal)?)?,
        Value::Null
    );
    restarted.signal("-TERM").await?;
    restarted.wait_exit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_http01_rotates_a_healthy_leaf_curve_with_the_same_account() -> Result<()>
{
    let ca = pebble(false).await?;
    let (directory, mut ssl) = directory_http01_fixture(&ca)?;
    let state = directory.path().join("issuer");
    let identity = state.join("identity.pem");
    let account = state.join("account.json");
    let mut issuing = Gateway::spawn_directory(directory).await?;
    issuing.wait_log("ACME certificate installed").await?;
    let initial = wait_for_directory_certificate(issuing.addr, ca.root.clone()).await?;
    assert_eq!(certificate_curve(&initial)?, "1.2.840.10045.3.1.7");
    let installed = std::fs::read(&identity)?;
    let original_account = std::fs::read(&account)?;
    issuing.signal("-TERM").await?;
    issuing.wait_exit().await?;

    ssl["certs"][0]["acme"]["keyType"] = "P384".into();
    ssl["settings"]["enable"] = false.into();
    std::fs::write(
        issuing.dir.path().join("ssl.json"),
        serde_json::to_vec(&ssl)?,
    )?;
    let mut paused = Gateway::spawn_directory(issuing.dir).await?;
    assert_eq!(
        presented_certificate(paused.addr, ca.root.clone()).await?,
        initial
    );
    assert!(
        std::fs::read(&identity)? == installed,
        "paused issuance changed the installed identity"
    );
    paused.signal("-TERM").await?;
    paused.wait_exit().await?;

    ssl["settings"]["enable"] = true.into();
    std::fs::write(
        paused.dir.path().join("ssl.json"),
        serde_json::to_vec(&ssl)?,
    )?;
    let mut rotating = Gateway::spawn_directory(paused.dir).await?;
    rotating.wait_log("ACME certificate installed").await?;
    let rotated = wait_for_directory_certificate(rotating.addr, ca.root.clone()).await?;
    assert_ne!(rotated, initial);
    assert_eq!(certificate_curve(&rotated)?, "1.3.132.0.34");
    assert!(
        std::fs::read(&account)? == original_account,
        "leaf rotation changed the ACME account"
    );
    rotating.signal("-TERM").await?;
    rotating.wait_exit().await?;

    let mut restored = Gateway::spawn_directory(rotating.dir).await?;
    assert_eq!(
        presented_certificate(restored.addr, ca.root.clone()).await?,
        rotated
    );
    restored.signal("-TERM").await?;
    restored.wait_exit().await?;
    Ok(())
}

fn certificate_curve(certificate: &CertificateDer<'_>) -> Result<String> {
    use x509_parser::prelude::{FromDer, X509Certificate};

    let (_, certificate) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|_| anyhow::anyhow!("parse issued leaf certificate"))?;
    let curve = certificate
        .public_key()
        .algorithm
        .parameters()
        .context("missing leaf curve")?
        .as_oid()
        .context("invalid leaf curve identifier")?;
    Ok(curve.to_id_string())
}

async fn directory_http01_lifecycle(require_eab: bool) -> Result<()> {
    let ca = pebble(require_eab).await?;
    let directory = tempfile::tempdir()?;
    let deployment = tempfile::tempdir()?;
    let state = directory.path().join("issuer");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let web = json!({
        "settings":{"enable":true},
        "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1","port":0,"tls":true,
            "sites":[{"key":"app","enable":true,"domains":["acme.example.test"],
                      "siteType":"text","textBody":"secured"}]}]
    });
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&web)?,
    )?;
    let mut ssl = json!({
        "settings":{"enable":true},
        "certs":[{"key":"issuer","remark":"issuer","enable":true,"source":"acme",
          "deploys":[{"key":"local","enable":true,"type":"local","dir":deployment.path()}],
          "acme":{"domains":["acme.example.test"],"challenge":"http","acceptTerms":true,
            "email":"ops@example.test","stateDir":"issuer","network":"tcp4","httpPort":ca.challenge.port(),
            "ca":"custom","directoryUrl":format!("https://localhost:{}/dir",ca.api.port()),
            "caFile":ca.files.path().join("ca.pem")}}]
    });
    if require_eab {
        ssl["certs"][0]["acme"]["eabKid"] = "fixture".into();
        ssl["certs"][0]["acme"]["eabHmac"] = EAB_KEY.into();
    }
    std::fs::write(directory.path().join("ssl.json"), serde_json::to_vec(&ssl)?)?;
    let output = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["check", "--dir"])
        .arg(directory.path())
        .output()
        .await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(std::fs::read_dir(&state)?.next().is_none());

    let directory = if require_eab {
        let mut rejected_config = ssl.clone();
        rejected_config["certs"][0]["acme"]["eabKid"] = "fixture-unknown-kid".into();
        std::fs::write(
            directory.path().join("ssl.json"),
            serde_json::to_vec(&rejected_config)?,
        )?;
        let mut rejected = Gateway::spawn_directory(directory).await?;
        let line = rejected
            .wait_log("ACME external account registration failed")
            .await?;
        assert!(!line.contains("fixture-unknown-kid") && !line.contains(EAB_KEY));
        assert!(!state.join("account.json").exists());
        rejected.signal("-TERM").await?;
        rejected.wait_exit().await?;
        std::fs::write(
            rejected.dir.path().join("ssl.json"),
            serde_json::to_vec(&ssl)?,
        )?;
        rejected.dir
    } else {
        directory
    };

    let mut gateway = Gateway::spawn_directory(directory).await?;
    gateway.wait_log("ACME certificate installed").await?;
    let certificate = wait_for_directory_certificate(gateway.addr, ca.root.clone()).await?;
    let deployed_path = deployment.path().join("current/fullchain.pem");
    let deployed = timeout(DEADLINE, async {
        loop {
            match std::fs::read(&deployed_path) {
                Ok(pem) => return Ok::<_, std::io::Error>(pem),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    sleep(Duration::from_millis(20)).await
                }
                Err(error) => return Err(error),
            }
        }
    })
    .await??;
    assert_eq!(CertificateDer::from_pem_slice(&deployed)?, certificate);
    let deployed_key_path = deployment.path().join("current/privkey.pem");
    let deployed_key = std::fs::read(&deployed_key_path)?;
    assert_eq!(
        std::fs::metadata(&deployed_key_path)?.permissions().mode() & 0o777,
        0o600
    );
    let account = std::fs::read(state.join("account.json"))?;
    assert!(!String::from_utf8_lossy(&account).contains(EAB_KEY));
    gateway.signal("-TERM").await?;
    gateway.wait_exit().await?;

    if require_eab {
        let params = ssl["certs"][0]["acme"].as_object_mut().unwrap();
        params.remove("eabKid");
        params.remove("eabHmac");
        std::fs::write(
            gateway.dir.path().join("ssl.json"),
            serde_json::to_vec(&ssl)?,
        )?;
    }
    let mut restored = Gateway::spawn_directory(gateway.dir).await?;
    assert_eq!(
        presented_certificate(restored.addr, ca.root.clone()).await?,
        certificate
    );
    restored.signal("-TERM").await?;
    restored.wait_exit().await?;

    std::fs::write(
        deployment.path().join(".fgate-acme/owner"),
        b"fixture-other-owner",
    )?;
    install_near_expiry_fixture(&state.join("identity.pem"))?;
    let mut renewed = Gateway::spawn_directory(restored.dir).await?;
    renewed
        .wait_log("deployment directory belongs to another ACME state directory")
        .await?;
    let next = wait_for_directory_certificate(renewed.addr, ca.root.clone()).await?;
    assert_ne!(next, certificate);
    assert_eq!(std::fs::read(&deployed_path)?, deployed);
    assert!(
        std::fs::read(&deployed_key_path)? == deployed_key,
        "a rejected deployment changed the published key"
    );
    assert_eq!(std::fs::read(state.join("account.json"))?, account);
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(renewed.dir.path().join("ssl.json"))?)?,
        ssl
    );
    renewed.signal("-TERM").await?;
    renewed.wait_exit().await?;

    let mut paused = ssl;
    paused["settings"]["enable"] = false.into();
    std::fs::write(
        renewed.dir.path().join("ssl.json"),
        serde_json::to_vec(&paused)?,
    )?;
    let mut paused = Gateway::spawn_directory(renewed.dir).await?;
    assert_eq!(
        presented_certificate(paused.addr, ca.root.clone()).await?,
        next
    );
    assert!(TcpStream::connect(ca.challenge).await.is_err());
    paused.signal("-TERM").await?;
    paused.wait_exit().await?;
    Ok(())
}

async fn wait_for_directory_certificate(
    address: SocketAddr,
    root: CertificateDer<'static>,
) -> Result<CertificateDer<'static>> {
    timeout(DEADLINE, async {
        loop {
            if let Ok(certificate) = presented_certificate(address, root.clone()).await {
                return certificate;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("directory ACME certificate did not reach live SNI")
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_validates_http01_issues_restores_and_renews() -> Result<()> {
    pebble_lifecycle(false, false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_requires_eab_then_reuses_the_account() -> Result<()> {
    pebble_lifecycle(true, false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_switches_from_default_to_short_lived_profile() -> Result<()> {
    pebble_lifecycle(false, true).await
}

async fn pebble_lifecycle(eab: bool, switch_profile: bool) -> Result<()> {
    let Pebble {
        files,
        api,
        challenge,
        root,
        eab_key_file,
        _pebble,
        _dns_server,
        ..
    } = pebble(eab).await?;

    let state = files.path().join("state");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let origin = Origin::http("secured").await?;
    let routes = route("acme.example.test", origin.addr, "/");
    let settings = config(
        &routes,
        "tls = true",
        &format!(
            r#"
[acme]
domains = ["acme.example.test"]
email = "ops@example.test"
accept_terms = true
state_dir = "{}"
directory = "https://localhost:{}/dir"
ca_file = "{}"
challenge_listen = "{challenge}"
"#,
            state.display(),
            api.port(),
            files.path().join("ca.pem").display()
        ),
    );
    let with_binding = if eab {
        let table = format!(
            "\n[acme.eab]\nkey_id = \"fixture\"\nhmac_key_file = \"{}\"\n",
            eab_key_file.display()
        );
        settings.replacen("\n[server]", &(table + "\n[server]"), 1)
    } else {
        settings.clone()
    };
    let mut gateway = Gateway::spawn(&with_binding).await?;
    gateway.wait_log("ACME certificate installed").await?;
    let initial = presented_certificate(gateway.addr, root.clone()).await?;
    assert_eq!(certificate_curve(&initial)?, "1.2.840.10045.3.1.7");
    let account = std::fs::read(state.join("account.json"))?;
    if eab {
        assert!(!String::from_utf8_lossy(&account).contains(EAB_KEY));
    }
    assert!(
        !Gateway::spawn(&settings).await.is_ok(),
        "shared state directory must be locked"
    );
    let (status, _) = get(
        &mut http_client(connect(challenge).await?).await?,
        "acme.example.test",
        "/.well-known/acme-challenge/not-an-active-token",
    )
    .await?;
    assert_eq!(status, 404);
    gateway.signal("-TERM").await?;
    gateway.wait_exit().await?;

    if eab {
        std::fs::remove_file(&eab_key_file)?;
    }
    let mut restored = Gateway::spawn(&settings).await?;
    assert_eq!(
        presented_certificate(restored.addr, root.clone()).await?,
        initial
    );
    restored.signal("-TERM").await?;
    restored.wait_exit().await?;
    let renewed_settings = if switch_profile {
        settings.replacen("\n[acme]\n", "\n[acme]\nprofile = \"shortlived\"\n", 1)
    } else {
        install_near_expiry_fixture(&state.join("identity.pem"))?;
        settings
    };

    let mut renewed = Gateway::spawn(&renewed_settings).await?;
    renewed.wait_log("ACME certificate installed").await?;
    let updated = presented_certificate(renewed.addr, root.clone()).await?;
    assert_ne!(updated, initial);
    assert_eq!(certificate_curve(&updated)?, "1.2.840.10045.3.1.7");
    assert_eq!(std::fs::read(state.join("account.json"))?, account);
    if switch_profile {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let (_, leaf) = X509Certificate::from_der(updated.as_ref())
            .map_err(|_| anyhow::anyhow!("read short-lived certificate"))?;
        let lifetime =
            leaf.validity().not_after.timestamp() - leaf.validity().not_before.timestamp();
        assert!(
            lifetime.abs_diff(6 * 24 * 3600) <= 2,
            "expected a six-day certificate, got {lifetime} seconds"
        );
        renewed.signal("-TERM").await?;
        renewed.wait_exit().await?;
        let gateway = Gateway::spawn(&renewed_settings).await?;
        assert_eq!(presented_certificate(gateway.addr, root).await?, updated);
    }
    Ok(())
}

struct Pebble {
    files: tempfile::TempDir,
    api: SocketAddr,
    dns: SocketAddr,
    dns_admin: SocketAddr,
    challenge: SocketAddr,
    root: CertificateDer<'static>,
    eab_key_file: std::path::PathBuf,
    _pebble: tokio::process::Child,
    _dns_server: tokio::process::Child,
}

#[derive(Default)]
struct DnsValidationGate {
    observed: Notify,
    release: Notify,
    validated: Notify,
}

async fn pebble(eab: bool) -> Result<Pebble> {
    pebble_with_dns_gate(eab, None).await
}

async fn pebble_with_dns_gate(eab: bool, gate: Option<Arc<DnsValidationGate>>) -> Result<Pebble> {
    let files = tempfile::tempdir()?;
    let (mut dns_server, dns, dns_admin) = start_pebble_dns().await?;
    let api = free_tcp()?;
    let management = free_tcp()?;
    let challenge = free_tcp()?;
    let ca = Ca::new()?;
    ca.write(files.path())?;
    ca.identity("localhost")?.write(files.path(), "api")?;
    let pebble_file = files.path().join("pebble.json");
    let eab_key_file = files.path().join("binding.key");
    let eab_registration = if eab {
        std::fs::write(&eab_key_file, format!("{EAB_KEY}\n"))?;
        std::fs::set_permissions(&eab_key_file, std::fs::Permissions::from_mode(0o600))?;
        format!(
            ",\"externalAccountBindingRequired\": true, \"externalAccountMACKeys\": {{\"fixture\": \"{EAB_KEY}\"}}"
        )
    } else {
        String::new()
    };
    std::fs::write(
        &pebble_file,
        format!(
            r#"{{"pebble": {{
        "listenAddress": "{api}",
        "managementListenAddress": "{management}",
        "certificate": "{}",
        "privateKey": "{}",
        "httpPort": {},
        "tlsPort": 5001,
        "profiles": {{
            "default": {{"description":"standard", "validityPeriod":7776000}},
            "shortlived": {{"description":"short-lived", "validityPeriod":518400}}
        }}{eab_registration}
    }}}}"#,
            files.path().join("api.pem").display(),
            files.path().join("api.key").display(),
            challenge.port()
        ),
    )?;
    let validation_dns = match &gate {
        Some(gate) => gate_dns(dns, gate.clone()).await?,
        None => dns,
    };
    let mut pebble = Command::new(std::env::var_os("FGATE_PEBBLE").unwrap_or("pebble".into()))
        .arg("-config")
        .arg(&pebble_file)
        .arg("-dnsserver")
        .arg(validation_dns.to_string())
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .env("PEBBLE_AUTHZREUSE", "0")
        .env_remove("PEBBLE_VA_ALWAYS_VALID")
        .stdout(if gate.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::inherit()
        })
        .kill_on_drop(true)
        .spawn()?;
    if let Some(gate) = gate {
        let stdout = pebble.stdout.take().context("Pebble stdout")?;
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("set VALID by completed challenge") {
                    gate.validated.notify_one();
                }
                eprintln!("{line}");
            }
        });
    }
    wait_listener(management).await?;
    ensure!(
        pebble.try_wait()?.is_none() && dns_server.try_wait()?.is_none(),
        "Pebble processes must remain alive"
    );

    let api_ca = CertificateDer::from_pem_file(files.path().join("ca.pem"))?;
    let trust = connect_tls(management, "localhost", api_ca).await?;
    let (status, bytes) = get(&mut http_client(trust).await?, "localhost", "/roots/0").await?;
    assert_eq!(status, 200);
    let root = CertificateDer::from_pem_slice(&bytes)?;

    Ok(Pebble {
        files,
        api,
        dns,
        dns_admin,
        challenge,
        root,
        eab_key_file,
        _pebble: pebble,
        _dns_server: dns_server,
    })
}

async fn start_pebble_dns() -> Result<(Child, SocketAddr, SocketAddr)> {
    'attempt: for _ in 0..4 {
        // Pebble validates over TCP while the gateway checks propagation over UDP.
        let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
        let dns = tcp.local_addr()?;
        let udp = match std::net::UdpSocket::bind(dns) {
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            result => result?,
        };
        let management = std::net::TcpListener::bind("127.0.0.1:0")?;
        let admin = management.local_addr()?;
        let mut command = Command::new(
            std::env::var_os("FGATE_PEBBLE_DNS").unwrap_or("pebble-challtestsrv".into()),
        );
        command
            .args([
                "-defaultIPv6=",
                "-http01=",
                "-https01=",
                "-tlsalpn01=",
                "-doh=",
            ])
            .arg("-dnsserver")
            .arg(dns.to_string())
            .arg("-management")
            .arg(admin.to_string())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true);
        drop((tcp, udp, management));
        let mut child = command.spawn()?;
        let stdout = child
            .stdout
            .take()
            .context("Pebble challenge service stdout")?;
        let mut lines = BufReader::new(stdout).lines();
        let ready = timeout(DEADLINE, verify_pebble_dns(dns, admin));
        tokio::pin!(ready);
        loop {
            tokio::select! {
                biased;
                line = lines.next_line() => {
                    let line = line?.context("Pebble challenge service closed stdout during startup")?;
                    eprintln!("{line}");
                    // The ports must be released before spawning the external fixtures.
                    if line.contains("bind: address already in use") {
                        child.kill().await?;
                        continue 'attempt;
                    }
                }
                result = &mut ready => {
                    result.context("Pebble challenge service DNS readiness")??;
                    tokio::spawn(async move {
                        while let Ok(Some(line)) = lines.next_line().await {
                            eprintln!("{line}");
                        }
                    });
                    return Ok((child, dns, admin));
                }
            }
        }
    }
    anyhow::bail!("could not bind both TCP and UDP for the Pebble challenge service")
}

async fn verify_pebble_dns(dns: SocketAddr, admin: SocketAddr) -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, RecordType},
    };

    const VALUE: &str = "fixture-ready";
    // A fixture-specific TXT reply proves that an unrelated listener cannot pass readiness.
    let host = format!("ready-{}.fixture.test.", admin.port());
    let name = Name::from_ascii(&host)?;
    let mut request = Message::new(0, MessageType::Query, OpCode::Query);
    request
        .queries
        .push(Query::query(name.clone(), RecordType::TXT));
    let request = request.to_vec()?;
    let verify_reply = |packet: &[u8]| -> Result<()> {
        let reply = Message::from_vec(packet)?;
        ensure!(
            reply.metadata.message_type == MessageType::Response
                && reply.metadata.id == 0
                && reply.metadata.response_code == ResponseCode::NoError
                && reply.answers.iter().any(|record| {
                    record.name == name
                        && matches!(&record.data, RData::TXT(txt) if
                        txt.txt_data.len() == 1 && txt.txt_data[0].as_ref() == VALUE.as_bytes())
                }),
            "the Pebble challenge service did not return its readiness record"
        );
        Ok(())
    };
    wait_listener(admin).await?;
    dns_admin(admin, "/set-txt", json!({"host": host, "value": VALUE})).await?;
    let mut answer = [0; 4096];
    wait_listener(dns).await?;
    let mut tcp = TcpStream::connect(dns).await?;
    tcp.write_u16(request.len().try_into()?).await?;
    tcp.write_all(&request).await?;
    let len = usize::from(tcp.read_u16().await?);
    let packet = answer
        .get_mut(..len)
        .context("invalid TCP DNS reply size")?;
    tcp.read_exact(packet).await?;
    verify_reply(packet)?;

    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(dns).await?;
    let len = loop {
        let receive = async {
            udp.send(&request).await?;
            udp.recv(&mut answer).await
        };
        match timeout(Duration::from_millis(100), receive).await {
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                sleep(Duration::from_millis(25)).await;
            }
            Ok(received) => break received?,
            Err(_) => continue,
        }
    };
    verify_reply(&answer[..len])?;
    dns_admin(admin, "/clear-txt", json!({"host": host})).await
}

async fn gate_dns(resolver: SocketAddr, gate: Arc<DnsValidationGate>) -> Result<SocketAddr> {
    // Pebble uses TCP for its explicitly configured validation resolver.
    let incoming = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = incoming.local_addr()?;
    tokio::spawn(async move {
        let mut paused = true;
        while let Ok((mut stream, _)) = incoming.accept().await {
            if paused {
                gate.observed.notify_one();
                gate.release.notified().await;
                paused = false;
            }
            tokio::spawn(async move {
                if let Ok(mut upstream) = TcpStream::connect(resolver).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                }
            });
        }
    });
    Ok(address)
}

fn free_tcp() -> Result<SocketAddr> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?)
}

async fn wait_listener(addr: SocketAddr) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            if TcpStream::connect(addr).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("Pebble listener readiness")?;
    Ok(())
}

async fn connect_tls(
    addr: SocketAddr,
    name: &'static str,
    root: CertificateDer<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(root)?;
    let client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(timeout(
        DEADLINE,
        TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from(name)?, connect(addr).await?),
    )
    .await??)
}

async fn presented_certificate(
    addr: SocketAddr,
    root: CertificateDer<'static>,
) -> Result<CertificateDer<'static>> {
    let stream = connect_tls(addr, "acme.example.test", root).await?;
    let certificate = stream.get_ref().1.peer_certificates().unwrap()[0].clone();
    assert_eq!(
        get(&mut http_client(stream).await?, "acme.example.test", "/")
            .await?
            .1,
        "secured"
    );
    Ok(certificate)
}

fn install_near_expiry_fixture(path: &Path) -> Result<()> {
    install_near_expiry_fixture_for(path, "acme.example.test")
}

fn install_near_expiry_fixture_for(path: &Path, domain: &str) -> Result<()> {
    let now = time::OffsetDateTime::now_utc();
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])?;
    params.not_before = now - time::Duration::days(2);
    params.not_after = now + time::Duration::hours(1);
    // Exercise expiry without also triggering renewal for a curve change.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    std::fs::write(path, format!("{}\n{}", cert.pem(), key.serialize_pem()))?;
    Ok(())
}

#[tokio::test]
async fn validates_private_eab_key_file_before_binding() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let secret = dir.path().join("binding.key");
    let routes = route("app.test", "127.0.0.1:9000".parse()?, "/");
    let settings = config(
        &routes,
        "tls = true",
        &format!(
            r#"
[acme]
domains = ["app.test"]
email = "ops@app.test"
accept_terms = true
state_dir = "{}"

[acme.eab]
key_id = "test"
hmac_key_file = "{}"
"#,
            dir.path().display(),
            secret.display()
        ),
    );
    assert!(!Gateway::check(dir.path(), &settings).await?);
    std::fs::write(&secret, EAB_KEY)?;
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644))?;
    assert!(!Gateway::check(dir.path(), &settings).await?);
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600))?;
    assert!(Gateway::check(dir.path(), &settings).await?);
    std::fs::write(&secret, "short")?;
    assert!(!Gateway::check(dir.path(), &settings).await?);
    Ok(())
}

const CF_ZONE: &str = "11111111111111111111111111111111";
const ACTUAL_RECORD: &str = "22222222222222222222222222222222";
const ORPHAN_RECORD: &str = "33333333333333333333333333333333";
const FOREIGN_RECORD: &str = "44444444444444444444444444444444";
const TENCENT_ZONE: &str = "42";
const TENCENT_ACTUAL: &str = "101";
const TENCENT_ORPHAN: &str = "102";
const TENCENT_FOREIGN: &str = "103";
const DNS_HOST: &str = "_acme-challenge.example.test";
const ORPHAN_TAG: &str = "ferrumgate-AAAAAAAAAAAAAAAAAAAAAA";
static TOKEN: &str = "cloudflare-fixture";

struct CloudflareFixture {
    records: Mutex<Vec<Value>>,
    refuse_delete: AtomicBool,
    retired_new_record: Notify,
    dns_admin: SocketAddr,
    owner: &'static str,
    zone_name: &'static str,
    actual_record: &'static str,
    zone_reads: AtomicUsize,
    publishes: AtomicUsize,
    publication_gates: Vec<Arc<DnsValidationGate>>,
}

impl CloudflareFixture {
    async fn handle(&self, request: hyper::Request<Incoming>) -> Result<Response<TestBody>> {
        let (head, body) = request.into_parts();
        assert_eq!(head.headers["authorization"], format!("Bearer {TOKEN}"));
        if head.method == Method::GET && head.uri.path() == "/client/v4/zones" {
            assert_eq!(
                head.uri.query(),
                Some(format!("name={}&status=active&per_page=50", self.zone_name).as_str())
            );
            self.zone_reads.fetch_add(1, Relaxed);
            return Ok(cf_response(
                200,
                json!([{"id": CF_ZONE, "name": self.zone_name, "status": "active"}]),
            ));
        }
        let expected = format!("/client/v4/zones/{CF_ZONE}/dns_records");
        let suffix = head
            .uri
            .path()
            .strip_prefix(&expected)
            .expect("provider endpoint");
        match (head.method, suffix) {
            (Method::POST, "") => {
                let bytes = body.collect().await?.to_bytes();
                let mut record: Value = serde_json::from_slice(&bytes)?;
                assert_eq!(record["type"], "TXT");
                assert_eq!(record["name"], self.owner);
                assert!(
                    record["comment"]
                        .as_str()
                        .unwrap()
                        .starts_with("ferrumgate-")
                );
                record["id"] = Value::String(ACTUAL_RECORD.into());
                self.publish(&record).await?;
                Ok(cf_response(200, record))
            }
            (Method::GET, "") => {
                let query = head.uri.query().context("record list query")?;
                assert!(query.contains(&format!("name.exact={}", self.owner)));
                assert!(query.contains("comment.exact=ferrumgate-"));
                Ok(cf_response(
                    200,
                    Value::Array(self.records.lock().await.clone()),
                ))
            }
            (Method::GET, suffix) => {
                let id = suffix.strip_prefix('/').context("read record ID")?;
                let records = self.records.lock().await;
                let record = records.iter().find(|record| record["id"] == id);
                Ok(match record {
                    Some(record) => cf_response(200, record.clone()),
                    None => cf_response(404, Value::Null),
                })
            }
            (Method::DELETE, suffix) => {
                let id = suffix.strip_prefix('/').context("delete record ID")?;
                if !self.remove(id).await? {
                    return Ok(cf_response(502, Value::Null));
                }
                Ok(cf_response(200, json!({"id": id})))
            }
            _ => Ok(cf_response(400, Value::Null)),
        }
    }

    async fn handle_tencent(
        &self,
        request: hyper::Request<Incoming>,
    ) -> Result<Response<TestBody>> {
        let (head, body) = request.into_parts();
        assert_eq!(head.method, Method::POST);
        assert_eq!(head.uri.path(), "/");
        assert_eq!(head.headers["x-tc-version"], "2021-03-23");
        assert!(
            head.headers["authorization"]
                .to_str()?
                .starts_with("TC3-HMAC-SHA256 Credential=fixture/")
        );
        let request: Value = serde_json::from_slice(&body.collect().await?.to_bytes())?;
        assert_eq!(request["Domain"], self.zone_name);
        let action = head.headers["x-tc-action"].to_str()?;
        if action != "DescribeDomain" {
            assert_eq!(request["DomainId"], 42);
        } else {
            assert!(request.get("DomainId").is_none());
        }
        let subdomain = self
            .owner
            .strip_suffix(".example.test")
            .context("fixture subdomain")?;
        let result = match action {
            "DescribeDomain" => json!({"DomainInfo":{"Domain": self.zone_name, "DomainId":42}}),
            "CreateRecord" => {
                assert_eq!(request["SubDomain"], subdomain);
                assert_eq!(request["RecordType"], "TXT");
                assert_eq!(request["RecordLineId"], "0");
                assert!(
                    request["Remark"]
                        .as_str()
                        .unwrap()
                        .starts_with("ferrumgate-")
                );
                self.publish(&json!({
                    "id": TENCENT_ACTUAL, "type": "TXT", "name": self.owner,
                    "comment": request["Remark"], "content": request["Value"],
                }))
                .await?;
                json!({"RecordId":101})
            }
            "DescribeRecordList" => {
                assert_eq!(request["SubDomain"], subdomain);
                assert_eq!(request["RecordType"], "TXT");
                let records = self.records.lock().await;
                let list = records
                    .iter()
                    .map(|item| {
                        json!({
                            "RecordId": item["id"].as_str().unwrap().parse::<u64>().unwrap(),
                            "Name": subdomain, "Type": item["type"], "LineId":"0",
                            "Value": item["content"], "Remark": item["comment"],
                        })
                    })
                    .collect::<Vec<_>>();
                json!({"RecordList":list,"RecordCountInfo":{"ListCount":list.len()}})
            }
            "DescribeRecord" => {
                let id = request["RecordId"].as_u64().context("record ID")?;
                let key = id.to_string();
                let records = self.records.lock().await;
                if let Some(item) = records.iter().find(|item| item["id"] == key) {
                    json!({"RecordInfo":{
                        "Id": id, "DomainId":42, "SubDomain":subdomain,
                        "RecordType":item["type"], "RecordLineId":"0",
                        "Value":item["content"], "Remark":item["comment"],
                    }})
                } else {
                    json!({"Error":{"Code":"InvalidParameter.RecordIdInvalid"}})
                }
            }
            "DeleteRecord" => {
                let id = request["RecordId"]
                    .as_u64()
                    .context("record ID")?
                    .to_string();
                if self.remove(&id).await? {
                    json!({})
                } else {
                    json!({"Error":{"Code":"InternalError","Message":"sensitive fixture marker"}})
                }
            }
            _ => anyhow::bail!("unexpected DNSPod fixture action"),
        };
        let mut result = result;
        result["RequestId"] = json!("fixture");
        Ok(Response::new(full(json!({"Response":result}).to_string())))
    }

    async fn publish(&self, record: &Value) -> Result<()> {
        dns_admin(
            self.dns_admin,
            "/set-txt",
            json!({"host": format!("{}.", self.owner), "value": record["content"]}),
        )
        .await?;
        self.records.lock().await.push(record.clone());
        if let Some(gate) = self
            .publication_gates
            .get(self.publishes.fetch_add(1, Relaxed))
        {
            gate.observed.notify_one();
            gate.release.notified().await;
        }
        Ok(())
    }

    async fn remove(&self, id: &str) -> Result<bool> {
        assert!(
            !matches!(id, FOREIGN_RECORD | TENCENT_FOREIGN),
            "only owned records may be removed"
        );
        if id == self.actual_record && self.refuse_delete.swap(false, Relaxed) {
            return Ok(false);
        }
        dns_admin(
            self.dns_admin,
            "/clear-txt",
            json!({"host": format!("{}.", self.owner)}),
        )
        .await?;
        self.records
            .lock()
            .await
            .retain(|record| record["id"] != id);
        if id == self.actual_record {
            self.retired_new_record.notify_one();
        }
        Ok(true)
    }
}

fn cf_response(status: u16, data: Value) -> Response<TestBody> {
    Response::builder()
        .status(status)
        .body(full(
            json!({"success": status == 200, "result": data}).to_string(),
        ))
        .unwrap()
}

#[tokio::test]
async fn cloudflare_dns_cleanup_requires_complete_readback_before_retiring_the_journal()
-> Result<()> {
    use std::collections::VecDeque;

    let files = tempfile::tempdir()?;
    let state = files.path().join("state");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let ca = Ca::new()?;
    ca.write(files.path())?;
    let certificate = ca.identity("*.example.test")?;
    certificate.write(files.path(), "identity")?;
    let identity = state.join("identity.pem");
    let cert = std::fs::read_to_string(files.path().join("identity.pem"))?;
    let key = std::fs::read_to_string(files.path().join("identity.key"))?;
    std::fs::write(&identity, format!("{cert}\n{key}"))?;
    std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600))?;
    let token = files.path().join("token");
    std::fs::write(&token, TOKEN)?;
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
    let journal = state.join("dns-cleanup.json");
    let acceptor = ca.identity("localhost")?.acceptor(b"http/1.1")?;
    let steps = Arc::new(Mutex::new(VecDeque::<(Method, String, u16, Value)>::new()));
    let unexpected = Arc::new(AtomicUsize::new(0));
    let cloudflare = Origin::spawn({
        let steps = Arc::clone(&steps);
        let unexpected = Arc::clone(&unexpected);
        move |socket| {
            let (steps, acceptor) = (Arc::clone(&steps), acceptor.clone());
            let unexpected = Arc::clone(&unexpected);
            async move {
                serve_http(acceptor.accept(socket).await?, move |request| {
                    let steps = Arc::clone(&steps);
                    let unexpected = Arc::clone(&unexpected);
                    async move {
                        let next = steps.lock().await.pop_front();
                        let Some((_, _, status, reply)) = next.filter(|(method, path, _, _)| {
                            request.headers().get("authorization").is_some_and(|token| {
                                token.as_bytes() == format!("Bearer {TOKEN}").as_bytes()
                            }) && request.method() == method
                                && request
                                    .uri()
                                    .path_and_query()
                                    .is_some_and(|actual| actual.as_str() == path.as_str())
                        }) else {
                            unexpected.fetch_add(1, Relaxed);
                            return cf_response(500, Value::Null);
                        };
                        Response::builder()
                            .status(status)
                            .body(full(reply.to_string()))
                            .unwrap()
                    }
                })
                .await
            }
        }
    })
    .await?;
    let api_base = format!("https://localhost:{}/client/v4", cloudflare.addr.port());
    let cfg = config(
        &route("acme.example.test", "127.0.0.1:9".parse()?, "/"),
        "tls = true",
        &format!(
            r#"
[acme]
domains = ["*.example.test"]
email = "ops@example.test"
accept_terms = true
state_dir = "{}"
directory = "https://localhost:{}/unplanned-acme"
ca_file = "{}"

[acme.dns01]
zone = "example.test"
zone_id = "{CF_ZONE}"
token_file = "{}"
api_base = "{api_base}"
api_ca_file = "{}"
resolver = "127.0.0.1:9"
"#,
            state.display(),
            cloudflare.addr.port(),
            files.path().join("ca.pem").display(),
            token.display(),
            files.path().join("ca.pem").display(),
        ),
    );

    let path = format!("/client/v4/zones/{CF_ZONE}/dns_records");
    let record_path = format!("{path}/{ORPHAN_RECORD}");
    let owned = json!({"id": ORPHAN_RECORD, "type":"TXT", "name":DNS_HOST,
        "content":"previous-proof", "comment":ORPHAN_TAG});
    let mut foreign = owned.clone();
    foreign["id"] = json!(FOREIGN_RECORD);
    foreign["comment"] = json!("external");
    let envelope = |result| json!({"success": true, "result": result});
    let page = |number, per_page, total, rows: Vec<Value>| {
        let count = rows.len();
        let path = format!(
            "{path}?type=TXT&name.exact={DNS_HOST}&comment.exact={ORPHAN_TAG}&per_page=100&page={number}"
        );
        (
            Method::GET,
            path,
            200,
            json!({"success": true, "result": rows, "result_info": {
                "page": number, "per_page": per_page, "count": count, "total_count": total
            }}),
        )
    };
    let get_record = || {
        (
            Method::GET,
            record_path.clone(),
            200,
            envelope(owned.clone()),
        )
    };
    let missing = || (Method::GET, record_path.clone(), 404, Value::Null);
    let delete = |response_id| {
        (
            Method::DELETE,
            record_path.clone(),
            200,
            envelope(json!({"id": response_id})),
        )
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let full_legacy_page = {
        let mut rows = vec![owned.clone()];
        for index in 0..99 {
            let mut row = foreign.clone();
            row["id"] = json!(format!("{index:032x}"));
            rows.push(row);
        }
        let (method, path, status, _) = page(1, 100, 100, Vec::new());
        (method, path, status, envelope(json!(rows)))
    };
    for (id, created, known, completed, script) in [
        ("full legacy page", 1, false, false, vec![full_legacy_page]),
        (
            "incomplete",
            1,
            false,
            false,
            vec![page(1, 100, 2, vec![owned.clone()])],
        ),
        (
            "changed total",
            1,
            false,
            false,
            vec![
                page(1, 1, 2, vec![owned.clone()]),
                page(2, 1, 3, vec![foreign.clone()]),
            ],
        ),
        (
            "duplicate across pages",
            1,
            false,
            false,
            vec![
                page(1, 1, 2, vec![owned.clone()]),
                page(2, 1, 2, vec![owned.clone()]),
            ],
        ),
        (
            "complete",
            1,
            false,
            true,
            vec![
                page(1, 1, 2, vec![foreign.clone()]),
                page(2, 1, 2, vec![owned.clone()]),
                get_record(),
                delete(ORPHAN_RECORD),
            ],
        ),
        ("recent missing ID", now, true, false, vec![missing()]),
        ("confirmed disappearance", 1, true, true, vec![missing()]),
        (
            "unconfirmed deletion",
            1,
            true,
            false,
            vec![get_record(), delete(FOREIGN_RECORD)],
        ),
    ] {
        let saved = serde_json::to_vec(&json!({
            "zone_id": CF_ZONE, "api_base": api_base,
            "records": [{"name": DNS_HOST, "content":"previous-proof", "comment": ORPHAN_TAG,
                "record_id": known.then_some(ORPHAN_RECORD), "created_at": created}],
        }))?;
        std::fs::write(&journal, &saved)?;
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600))?;
        *steps.lock().await = script.into();
        let mut gateway = Gateway::spawn_toml(&cfg).await?;
        if completed {
            timeout(DEADLINE, async {
                loop {
                    let content: Value = serde_json::from_slice(&std::fs::read(&journal)?)?;
                    if content["records"] == json!([]) {
                        break Ok::<_, anyhow::Error>(());
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .with_context(|| format!("journal was not retired after {id}"))??;
        } else {
            gateway.wait_log("ACME DNS cleanup will retry").await?;
            assert_eq!(std::fs::read(&journal)?, saved, "{id}");
        }
        assert!(
            steps.lock().await.is_empty(),
            "provider requests missing after {id}"
        );
        gateway.signal("-TERM").await?;
        gateway.wait_exit().await?;
        assert_eq!(
            unexpected.load(Relaxed),
            0,
            "unexpected provider request after {id}"
        );
    }
    Ok(())
}

async fn dns_admin(address: SocketAddr, path: &str, payload: Value) -> Result<()> {
    let mut client = http_client(connect(address).await?).await?;
    let result = send(
        &mut client,
        request(Method::POST, path, "localhost", full(payload.to_string())),
    )
    .await?;
    ensure!(
        result.status().is_success(),
        "Pebble challenge service request failed"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_dns01_issues_a_wildcard_and_recovers_failed_provider_cleanup() -> Result<()> {
    pebble_dns01_lifecycle(false, false, false, None, false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_dns01_follows_cross_zone_cname_and_cleans_the_original_target() -> Result<()> {
    pebble_dns01_lifecycle(true, false, false, None, false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_dns01_discovers_the_soa_zone_after_cname() -> Result<()> {
    pebble_dns01_lifecycle(true, true, false, None, false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_dns01_discovers_and_cleans_a_wildcard_challenge() -> Result<()> {
    pebble_dns01_lifecycle(true, true, true, None, false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_dns01_resumes_before_submitting_the_challenge() -> Result<()> {
    pebble_dns01_lifecycle(false, false, true, Some(DnsRestart::Resume), false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_dns01_resumes_a_ready_order_before_submitting_the_csr() -> Result<()> {
    pebble_dns01_lifecycle(false, false, true, Some(DnsRestart::Ready), false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_dns01_reuses_saved_csr_and_key_after_restart() -> Result<()> {
    for issued in [false, true] {
        pebble_dns01_lifecycle(
            false,
            false,
            true,
            Some(DnsRestart::Finalization { issued }),
            false,
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_dns01_replaces_a_notified_order_still_validating() -> Result<()> {
    pebble_dns01_lifecycle(false, false, true, Some(DnsRestart::Validating), false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_dns01_orders_again_after_configuration_drift() -> Result<()> {
    pebble_dns01_lifecycle(false, false, true, Some(DnsRestart::Drift), false).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_directory_dns01_tencentcloud_resumes_and_cleans_only_owned_txt() -> Result<()> {
    pebble_dns01_lifecycle(false, false, true, Some(DnsRestart::Resume), true).await
}

enum DnsRestart {
    Resume,
    Ready,
    Finalization { issued: bool },
    Validating,
    Drift,
}

// Reconstruct interruption immediately before submission or after the CA
// accepts the saved CSR but before the gateway has installed the certificate.
async fn prepare_order_finalization(
    pebble: &Pebble,
    state: &Path,
    journal: &str,
    issued: bool,
) -> Result<String> {
    use instant_acme::{Account, OrderStatus, RetryPolicy};

    let checkpoint = state.join(journal);
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&checkpoint)?)?;
    let account: Value = serde_json::from_slice(&std::fs::read(state.join("account.json"))?)?;
    let account = Account::builder_with_root(pebble.files.path().join("ca.pem"))?
        .from_credentials(serde_json::from_value(account["credentials"].clone())?)
        .await?;
    let mut order = account
        .order(
            saved["url"]
                .as_str()
                .context("missing saved order URL")?
                .to_owned(),
        )
        .await?;
    let policy = RetryPolicy::new().timeout(DEADLINE);
    assert_eq!(order.poll_ready(&policy).await?, OrderStatus::Ready);

    let key = if saved["leaf_key"] == "P384" {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?
    } else {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?
    };
    let domains: Vec<String> = serde_json::from_value(saved["domains"].clone())?;
    let mut params = rcgen::CertificateParams::new(domains)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key)?;
    let private_key = key.serialize_pem();
    saved["finalization"] = json!({
        "csr": data_encoding::BASE64URL_NOPAD.encode(csr.der()),
        "private_key": private_key,
    });
    std::fs::write(&checkpoint, serde_json::to_vec(&saved)?)?;
    if issued {
        order.finalize_csr(csr.der()).await?;
        order.poll_certificate(&policy).await?;
        assert_eq!(order.state().status, OrderStatus::Valid);
    }
    Ok(private_key)
}

async fn pebble_dns01_lifecycle(
    delegated: bool,
    automatic: bool,
    directory_mode: bool,
    restart: Option<DnsRestart>,
    tencent: bool,
) -> Result<()> {
    let validation_gate = restart
        .as_ref()
        .map(|_| Arc::new(DnsValidationGate::default()));
    let pebble = pebble_with_dns_gate(false, validation_gate.clone()).await?;
    let (zone, owner) = match (delegated, automatic) {
        (true, true) => ("sub.validation.test", "proof.sub.validation.test"),
        (true, false) => ("validation.test", "proof.validation.test"),
        _ => ("example.test", DNS_HOST),
    };
    if delegated {
        dns_admin(
            pebble.dns_admin,
            "/set-cname",
            json!({
                "host": format!("{DNS_HOST}."), "target": format!("{owner}."),
            }),
        )
        .await?;
    }
    let resolver = if automatic {
        dns_with_soa(pebble.dns, zone).await?
    } else {
        pebble.dns
    };
    let ca = Ca::new()?;
    let acceptor = ca.identity("localhost")?.acceptor(b"http/1.1")?;
    let cf_ca = pebble.files.path().join("provider");
    std::fs::create_dir(&cf_ca)?;
    ca.write(&cf_ca)?;
    let (provider_name, zone_id, actual_record, orphan_record, foreign_record) = if tencent {
        (
            "tencentcloud",
            TENCENT_ZONE,
            TENCENT_ACTUAL,
            TENCENT_ORPHAN,
            TENCENT_FOREIGN,
        )
    } else {
        (
            "cloudflare",
            CF_ZONE,
            ACTUAL_RECORD,
            ORPHAN_RECORD,
            FOREIGN_RECORD,
        )
    };
    let foreign = json!({
        "id": foreign_record, "type": "TXT", "name": owner,
        "content": "previous-proof", "comment": "external",
    });
    let orphan = json!({
        "id": orphan_record, "type": "TXT", "name": owner,
        "content": "previous-proof", "comment": ORPHAN_TAG,
    });
    let provider = Arc::new(CloudflareFixture {
        records: Mutex::new(vec![foreign, orphan]),
        refuse_delete: AtomicBool::new(restart.is_none()),
        retired_new_record: Notify::new(),
        dns_admin: pebble.dns_admin,
        owner,
        zone_name: zone,
        actual_record,
        zone_reads: AtomicUsize::new(0),
        publishes: AtomicUsize::new(0),
        publication_gates: if restart.is_some() {
            (0..2)
                .map(|_| Arc::new(DnsValidationGate::default()))
                .collect()
        } else {
            Vec::new()
        },
    });
    let cloudflare = Origin::spawn({
        let provider = provider.clone();
        move |socket| {
            let (provider, acceptor) = (provider.clone(), acceptor.clone());
            async move {
                let socket = acceptor.accept(socket).await?;
                serve_http(socket, move |request| {
                    let provider = provider.clone();
                    async move {
                        if tencent {
                            provider.handle_tencent(request).await
                        } else {
                            provider.handle(request).await
                        }
                        .expect("DNS provider fixture request")
                    }
                })
                .await
            }
        }
    })
    .await?;
    let path = if tencent { "" } else { "/client/v4" };
    let api_base = format!("https://localhost:{}{path}", cloudflare.addr.port());

    let directory = tempfile::tempdir()?;
    let state = if directory_mode {
        directory.path()
    } else {
        pebble.files.path()
    }
    .join("state");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let journal = state.join("dns-cleanup.json");
    let order_journal = state.join("dns-order.json");
    let identity = state.join("identity.pem");
    let previous_identity = if restart.is_some() {
        install_near_expiry_fixture_for(&identity, "*.example.test")?;
        std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600))?;
        Some(std::fs::read(&identity)?)
    } else {
        None
    };
    let mut pending = json!({
        "zone_id": zone_id, "api_base": api_base,
        "records": [{"name": owner, "content": "previous-proof", "comment": ORPHAN_TAG,
            "record_id": null, "created_at": 1,
            "zone": (automatic || tencent).then(|| json!({"id": zone_id, "name": zone}))}],
    });
    if tencent {
        pending["provider"] = json!(provider_name);
    }
    std::fs::write(&journal, serde_json::to_vec(&pending)?)?;
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600))?;

    let token_file = cf_ca.join("token");
    let token = if tencent {
        r#"{"SecretId":"fixture","SecretKey":"dns-only-test-key"}"#
    } else {
        TOKEN
    };
    std::fs::write(&token_file, token)?;
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600))?;
    let origin = Origin::http("secured").await?;
    let zone_fields = if automatic {
        String::new()
    } else {
        format!("zone = \"{zone}\"\nzone_id = \"{CF_ZONE}\"")
    };
    let settings = config(
        &route("acme.example.test", origin.addr, "/"),
        "tls = true",
        &format!(
            r#"
[acme]
domains = ["*.example.test"]
email = "ops@example.test"
accept_terms = true
state_dir = "{}"
directory = "https://localhost:{}/dir"
ca_file = "{}"

[acme.dns01]
{zone_fields}
token_file = "{}"
api_base = "{api_base}"
api_ca_file = "{}"
resolver = "{}"
propagation_timeout_secs = 10
"#,
            state.display(),
            pebble.api.port(),
            pebble.files.path().join("ca.pem").display(),
            token_file.display(),
            cf_ca.join("ca.pem").display(),
            resolver
        ),
    );
    if !automatic && !tencent {
        let missing_id = settings.replace(&format!("zone_id = \"{CF_ZONE}\""), "");
        assert!(!Gateway::check(pebble.files.path(), &missing_id).await?);
        let legacy_to_auto = settings.replace(&zone_fields, "");
        assert!(!Gateway::check(pebble.files.path(), &legacy_to_auto).await?);
    }
    if delegated && !automatic {
        let overridden = settings.replace("[acme.dns01]", "[acme.dns01]\nfollow_cname = false");
        assert!(!Gateway::check(pebble.files.path(), &overridden).await?);
    }
    let mut gateway = if directory_mode {
        let config = json!({
            "settings": {"enable": true},
            "listeners": [{"key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":0, "tls":true,
                "sites":[{"domains":["acme.example.test"], "siteType":"text", "textBody":"secured"}]}]
        });
        std::fs::write(
            directory.path().join("webservice.json"),
            serde_json::to_vec(&config)?,
        )?;
        let mut params = json!({
            "challenge":"dns", "domains":["*.example.test"], "email":"ops@example.test",
            "acceptTerms":true, "stateDir":"state", "ca":"custom",
            "directoryUrl":format!("https://localhost:{}/dir", pebble.api.port()),
            "caFile":pebble.files.path().join("ca.pem"), "provider":provider_name,
            "tokenFile": token_file, "apiBase":api_base, "apiCaFile":cf_ca.join("ca.pem"),
            "resolvers":[resolver], "propagationTimeout":10
        });
        if !automatic {
            params["zone"] = json!(zone);
            params["zoneId"] = json!(zone_id);
        }
        if matches!(restart, Some(DnsRestart::Finalization { issued: true })) {
            params["keyType"] = json!("P384");
        }
        let ssl_file = directory.path().join("ssl.json");
        let mut ssl = json!({
            "settings":{"enable":true},
            "certs":[{"key":"issuer", "remark":"issuer", "enable":true, "source":"acme", "acme":params}]
        });
        if tencent {
            let mut changed = ssl.clone();
            changed["certs"][0]["acme"]["provider"] = json!("cloudflare");
            changed["certs"][0]["acme"]["zoneId"] = json!(CF_ZONE);
            std::fs::write(&ssl_file, serde_json::to_vec(&changed)?)?;
            let error = fg_gateway::check_config(directory.path())
                .await
                .expect_err("a pending DNSPod journal cannot be reused by Cloudflare");
            assert!(
                format!("{error:#}")
                    .contains("pending DNS-01 records require the original API settings")
            );
        }
        ssl["certs"][0]["acme"]["resolvers"] = json!([resolver, resolver]);
        std::fs::write(&ssl_file, serde_json::to_vec(&ssl)?)?;
        let invalid = match fg_gateway::check_config(directory.path()).await {
            Err(error) => error,
            Ok(()) => anyhow::bail!("directory DNS-01 accepted multiple resolvers"),
        };
        assert!(format!("{invalid:#}").contains("one resolver address"));
        ssl["certs"][0]["acme"]["resolvers"] = json!([resolver]);
        std::fs::write(&ssl_file, serde_json::to_vec(&ssl)?)?;
        fg_gateway::check_config(directory.path()).await?;
        assert!(!state.join("account.json").exists());
        assert_eq!(provider.records.lock().await.len(), 2);
        Gateway::spawn_directory(directory).await?
    } else {
        Gateway::spawn(&settings).await?
    };
    if let Some((restart, previous_identity)) = restart.zip(previous_identity) {
        let [first, second] = provider.publication_gates.as_slice() else {
            anyhow::bail!("expected two publication gates");
        };
        timeout(DEADLINE, first.observed.notified()).await?;
        let saved = std::fs::read(&order_journal)?;
        let order: Value = serde_json::from_slice(&saved)?;
        assert_eq!(order["domains"], json!(["*.example.test"]));
        assert!(order["url"].as_str().unwrap().contains("/my-order/"));
        assert_eq!(
            std::fs::metadata(&order_journal)?.permissions().mode() & 0o777,
            0o600
        );
        let cleanup: Value = serde_json::from_slice(&std::fs::read(&journal)?)?;
        assert_eq!(cleanup["records"][0]["record_id"], Value::Null);
        assert_eq!(std::fs::read(&identity)?, previous_identity);

        let gate = validation_gate.context("missing CA validation gate")?;
        let ready = matches!(restart, DnsRestart::Ready | DnsRestart::Finalization { .. });
        let validating = matches!(restart, DnsRestart::Validating);
        let saved_before_pause = if ready || validating {
            first.release.notify_one();
            timeout(DEADLINE, gate.observed.notified()).await?;
            let saved = std::fs::read(&order_journal)?;
            let submitted: Value = serde_json::from_slice(&saved)?;
            assert_eq!(submitted["url"], order["url"]);
            assert_eq!(submitted["dns_validation_started"], true);
            saved
        } else {
            saved.clone()
        };

        let policy = gateway.dir.path().join("ferrumgate.json");
        let restricted = tempfile::NamedTempFile::new_in(gateway.dir.path())?;
        std::fs::write(restricted.path(), r#"{"restrictOutbound":true}"#)?;
        restricted.persist(&policy)?;
        gateway
            .wait_log("ACME DNS-01 issuance paused by configuration")
            .await?;
        assert_eq!(std::fs::read(&order_journal)?, saved_before_pause);
        assert_eq!(std::fs::read(&identity)?, previous_identity);
        assert_eq!(provider.publishes.load(Relaxed), 1);
        gateway.signal("-TERM").await?;
        gateway.wait_exit().await?;
        if ready {
            gate.release.notify_one();
            timeout(DEADLINE, gate.validated.notified())
                .await
                .context("Pebble did not complete the authorization after gateway shutdown")?;
        } else if !validating {
            first.release.notify_one();
        }

        std::fs::remove_file(&policy)?;
        if matches!(restart, DnsRestart::Drift) {
            let ssl_file = gateway.dir.path().join("ssl.json");
            let mut ssl: Value = serde_json::from_slice(&std::fs::read(&ssl_file)?)?;
            ssl["certs"][0]["acme"]["propagationTimeout"] = json!(11);
            std::fs::write(&ssl_file, serde_json::to_vec(&ssl)?)?;
        }
        let recovered_key = if let DnsRestart::Finalization { issued } = restart {
            Some(prepare_order_finalization(&pebble, &state, "dns-order.json", issued).await?)
        } else {
            None
        };
        gateway = Gateway::spawn_directory(gateway.dir).await?;
        if ready {
            if recovered_key.is_some() {
                gateway.wait_log("ACME DNS-01 finalization resumed").await?;
            } else {
                gateway.wait_log("ACME DNS-01 ready order resumed").await?;
            }
            gateway.wait_log("ACME certificate installed").await?;
            wait_for_directory_certificate(gateway.addr, pebble.root.clone()).await?;
            let installed = std::fs::read(&identity)?;
            assert_ne!(installed, previous_identity);
            if let Some(expected) = recovered_key {
                let actual = rustls::pki_types::PrivateKeyDer::from_pem_slice(&installed)?;
                let expected =
                    rustls::pki_types::PrivateKeyDer::from_pem_slice(expected.as_bytes())?;
                assert!(
                    actual.secret_der() == expected.secret_der(),
                    "recovered private key must match the issued identity"
                );
            }
            assert_eq!(provider.publishes.load(Relaxed), 1);
            assert_eq!(
                serde_json::from_slice::<Value>(&std::fs::read(&order_journal)?)?,
                Value::Null
            );
            let records = provider.records.lock().await;
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["id"], foreign_record);
            drop(records);
            gateway.signal("-TERM").await?;
            gateway.wait_exit().await?;
            return Ok(());
        }
        if matches!(restart, DnsRestart::Resume) {
            gateway.wait_log("ACME DNS-01 order resumed").await?;
        }
        timeout(DEADLINE, second.observed.notified()).await?;
        assert_eq!(std::fs::read(&identity)?, previous_identity);
        let records = provider.records.lock().await;
        assert_eq!(
            records.len(),
            2,
            "orphan TXT must be retired before publishing again"
        );
        let proof = records
            .iter()
            .find(|record| record["id"] == actual_record)
            .unwrap();
        match restart {
            DnsRestart::Resume => {
                assert_eq!(std::fs::read(&order_journal)?, saved);
                assert_eq!(proof["content"], cleanup["records"][0]["content"]);
            }
            DnsRestart::Drift => {
                let fresh: Value = serde_json::from_slice(&std::fs::read(&order_journal)?)?;
                assert_ne!(fresh["url"], order["url"]);
                assert_ne!(fresh["dns_configuration"], order["dns_configuration"]);
                assert_eq!(fresh["account"], order["account"]);
            }
            DnsRestart::Validating => {
                let fresh: Value = serde_json::from_slice(&std::fs::read(&order_journal)?)?;
                assert_ne!(fresh["url"], order["url"]);
                assert_eq!(fresh["dns_configuration"], order["dns_configuration"]);
                assert_eq!(fresh["account"], order["account"]);
                assert!(fresh.get("dns_validation_started").is_none());
            }
            DnsRestart::Ready | DnsRestart::Finalization { .. } => unreachable!(),
        }
        assert_ne!(proof["comment"], cleanup["records"][0]["comment"]);
        drop(records);
        provider.refuse_delete.store(true, Relaxed);
        second.release.notify_one();
        if !validating {
            timeout(DEADLINE, gate.observed.notified()).await?;
        }
        let submitted = timeout(DEADLINE, async {
            loop {
                let state: Value = serde_json::from_slice(&std::fs::read(&order_journal)?)?;
                if state["dns_validation_started"] == true {
                    break Ok::<_, anyhow::Error>(state);
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await??;
        if matches!(restart, DnsRestart::Resume) {
            assert_eq!(submitted["url"], order["url"]);
        } else {
            assert_ne!(submitted["url"], order["url"]);
        }
        assert_eq!(std::fs::read(&identity)?, previous_identity);
        gate.release.notify_one();
    }
    gateway.wait_log("ACME certificate installed").await?;
    if directory_mode {
        assert_eq!(
            serde_json::from_slice::<Value>(&std::fs::read(&order_journal)?)?,
            Value::Null
        );
    }
    let issued = wait_for_directory_certificate(gateway.addr, pebble.root.clone()).await?;
    gateway.wait_log("ACME DNS cleanup will retry").await?;
    assert!(
        !provider
            .records
            .lock()
            .await
            .iter()
            .any(|record| record["id"] == orphan_record)
    );
    assert!(std::fs::read_to_string(&journal)?.contains(actual_record));
    gateway.signal("-TERM").await?;
    gateway.wait_exit().await?;

    if delegated {
        dns_admin(
            pebble.dns_admin,
            "/set-cname",
            json!({"host": format!("{DNS_HOST}."), "target": "moved.validation.test."}),
        )
        .await?;
    }
    let mut restored = if directory_mode {
        Gateway::spawn_directory(gateway.dir).await?
    } else {
        Gateway::spawn(&settings).await?
    };
    assert_eq!(
        presented_certificate(restored.addr, pebble.root.clone()).await?,
        issued
    );
    timeout(DEADLINE, provider.retired_new_record.notified()).await?;
    timeout(DEADLINE, async {
        loop {
            let current: Value = serde_json::from_slice(&std::fs::read(&journal)?)?;
            if current["records"] == json!([]) {
                break Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    restored.signal("-TERM").await?;
    restored.wait_exit().await?;
    let files = std::fs::read(&journal)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&files)?["records"],
        json!([])
    );
    let records = provider.records.lock().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], foreign_record);
    assert_eq!(provider.zone_reads.load(Relaxed), usize::from(automatic));
    Ok(())
}

async fn dns_with_soa(upstream: SocketAddr, zone: &str) -> Result<SocketAddr> {
    use hickory_proto::{
        op::{Message, OpCode},
        rr::{Name, RData, Record, RecordType, rdata::SOA},
    };
    let incoming = UdpSocket::bind("127.0.0.1:0").await?;
    let address = incoming.local_addr()?;
    let outgoing = UdpSocket::bind("127.0.0.1:0").await?;
    outgoing.connect(upstream).await?;
    let zone = Name::from_ascii(format!("{zone}."))?;
    tokio::spawn(async move {
        let mut request = [0; 4096];
        let mut answer = [0; 4096];
        while let Ok((length, peer)) = incoming.recv_from(&mut request).await {
            let message = Message::from_vec(&request[..length])?;
            if message.queries[0].query_type == RecordType::SOA {
                let mut response = Message::response(message.metadata.id, OpCode::Query);
                response.metadata.recursion_available = true;
                response.metadata.authoritative = true;
                response.queries = message.queries;
                response.authorities.push(Record::from_rdata(
                    zone.clone(),
                    10,
                    RData::SOA(SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 10)),
                ));
                incoming.send_to(&response.to_vec()?, peer).await?;
            } else {
                outgoing.send(&request[..length]).await?;
                let length = timeout(DEADLINE, outgoing.recv(&mut answer)).await??;
                incoming.send_to(&answer[..length], peer).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    });
    Ok(address)
}

#[tokio::test]
async fn acme_ip_configuration_requires_shortlived_http01() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let routes = route("::1", "127.0.0.1:9000".parse()?, "/");
    let globals = format!(
        r#"
[acme]
domains = ["::1"]
email = "ops@example.test"
accept_terms = true
state_dir = "{}"
challenge_listen = "127.0.0.1:0"
"#,
        dir.path().display()
    );
    assert!(!Gateway::check(dir.path(), &config(&routes, "tls = true", &globals)).await?);
    let shortlived = format!("{globals}\nprofile = \"shortlived\"\n");
    assert!(Gateway::check(dir.path(), &config(&routes, "tls = true", &shortlived)).await?);
    for invalid in [
        shortlived.replace("\"::1\"", "\"::\""),
        shortlived.replace("\"::1\"", "\"::ffff:127.0.0.1\""),
        format!(
            "{shortlived}\n[acme.dns01]\nzone = \"example.test\"\nzone_id = \"{CF_ZONE}\"\ntoken_file = \"unused\"\nresolver = \"127.0.0.1:53\"\n"
        ),
    ] {
        assert!(!Gateway::check(dir.path(), &config(&routes, "tls = true", &invalid)).await?);
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_issues_and_serves_mixed_dns_and_ipv4_certificates() -> Result<()> {
    pebble_ip_lifecycle("127.0.0.1", true).await
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries and IPv6 loopback"]
async fn pebble_issues_and_serves_ipv6_certificates() -> Result<()> {
    pebble_ip_lifecycle("::1", false).await
}

async fn pebble_ip_lifecycle(ip: &'static str, mixed_dns: bool) -> Result<()> {
    let pebble = pebble(false).await?;
    let state = pebble.files.path().join("state-ip");
    std::fs::create_dir(&state)?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
    let origin = Origin::http("IP certificate").await?;
    let mut routes = route(ip, origin.addr, "/");
    let mut identifiers = vec![ip];
    if mixed_dns {
        identifiers.push("acme.example.test");
        routes.push_str(&route("acme.example.test", origin.addr, "/"));
    }
    let address = SocketAddr::new(ip.parse()?, pebble.challenge.port());
    let settings = config(
        &routes,
        "tls = true",
        &format!(
            r#"
[acme]
domains = {}
email = "ops@example.test"
accept_terms = true
profile = "shortlived"
state_dir = "{}"
directory = "https://localhost:{}/dir"
ca_file = "{}"
challenge_listen = "{address}"
"#,
            json!(identifiers),
            state.display(),
            pebble.api.port(),
            pebble.files.path().join("ca.pem").display()
        ),
    );
    let mut gateway = Gateway::spawn(&settings).await?;
    gateway.wait_log("ACME certificate installed").await?;

    let tls = connect_tls(gateway.addr, ip, pebble.root.clone()).await?;
    let identity = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
    let host = if ip.contains(':') {
        format!("[{ip}]")
    } else {
        ip.to_owned()
    };
    let mut client = http_client(tls).await?;
    assert_eq!(get(&mut client, &host, "/").await?.1, "IP certificate");
    assert_eq!(get(&mut client, "acme.example.test", "/").await?.0, 421);

    if mixed_dns {
        let dns = connect_tls(gateway.addr, "acme.example.test", pebble.root.clone()).await?;
        assert_eq!(dns.get_ref().1.peer_certificates().unwrap()[0], identity);
        assert_eq!(
            get(&mut http_client(dns).await?, "acme.example.test", "/")
                .await?
                .1,
            "IP certificate"
        );
    }
    gateway.signal("-TERM").await?;
    gateway.wait_exit().await?;
    let restored = Gateway::spawn(&settings).await?;
    let after = connect_tls(restored.addr, ip, pebble.root.clone()).await?;
    assert_eq!(after.get_ref().1.peer_certificates().unwrap()[0], identity);
    Ok(())
}

#[tokio::test]
#[ignore = "requires the Pebble and pebble-challtestsrv binaries"]
async fn pebble_deploys_a_key_pair_atomically_and_repairs_missing_files() -> Result<()> {
    let pebble = pebble(false).await?;
    let state = pebble.files.path().join("deploy-state");
    let deployed = pebble.files.path().join("deployed");
    for directory in [&state, &deployed] {
        std::fs::create_dir(directory)?;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    let origin = Origin::http("secured").await?;
    let settings = config(
        &route("acme.example.test", origin.addr, "/"),
        "tls = true",
        &format!(
            r#"
[acme]
domains = ["acme.example.test"]
email = "ops@example.test"
accept_terms = true
state_dir = "{}"
directory = "https://localhost:{}/dir"
ca_file = "{}"
challenge_listen = "{}"

[[acme.deploy]]
directory = "{}"
fullchain_name = "chain.pem"
key_name = "private.pem"
"#,
            state.display(),
            pebble.api.port(),
            pebble.files.path().join("ca.pem").display(),
            pebble.challenge,
            deployed.display()
        ),
    );
    let forbidden = settings.replace("private.pem", "../private.pem");
    assert!(!Gateway::check(pebble.files.path(), &forbidden).await?);

    let current = deployed.join("current");
    std::fs::write(&current, "external ownership")?;
    let mut issuing = Gateway::spawn(&settings).await?;
    issuing.wait_log("ACME certificate installed").await?;
    let issued = presented_certificate(issuing.addr, pebble.root.clone()).await?;
    issuing
        .wait_log("ACME certificate deployment will retry")
        .await?;
    assert_eq!(std::fs::read_to_string(&current)?, "external ownership");
    issuing.signal("-TERM").await?;
    issuing.wait_exit().await?;
    std::fs::remove_file(&current)?;

    let mut first = Gateway::spawn(&settings).await?;
    first.wait_log("ACME certificate deployed").await?;
    let first_path = std::fs::canonicalize(&current)?;
    assert_deployed_pair(&current, &issued)?;
    first.signal("-TERM").await?;
    first.wait_exit().await?;

    std::fs::remove_file(first_path.join("chain.pem"))?;
    let mut repaired = Gateway::spawn(&settings).await?;
    repaired.wait_log("ACME certificate deployed").await?;
    let repaired_path = std::fs::canonicalize(&current)?;
    assert_ne!(repaired_path, first_path);
    assert!(
        first_path.is_dir(),
        "previous generation must remain available"
    );
    assert_deployed_pair(&current, &issued)?;
    repaired.signal("-TERM").await?;
    repaired.wait_exit().await?;
    install_near_expiry_fixture(&state.join("identity.pem"))?;

    let mut renewed = Gateway::spawn(&settings).await?;
    renewed.wait_log("ACME certificate installed").await?;
    let rotated = presented_certificate(renewed.addr, pebble.root.clone()).await?;
    assert_ne!(rotated, issued);
    // The export worker can briefly publish the restored near-expiry identity first.
    timeout(DEADLINE, async {
        loop {
            if assert_deployed_pair(&current, &rotated).is_ok() {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;
    assert_ne!(std::fs::canonicalize(&current)?, repaired_path);
    Ok(())
}

fn assert_deployed_pair(current: &Path, expected: &CertificateDer<'_>) -> Result<()> {
    use rustls::{pki_types::PrivateKeyDer, sign::CertifiedKey};
    let pinned = std::fs::canonicalize(current)?;
    let chain = CertificateDer::pem_file_iter(pinned.join("chain.pem"))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        chain.first().is_some_and(|leaf| leaf == expected),
        "deployed certificate has not switched"
    );
    let key_file = pinned.join("private.pem");
    let key = PrivateKeyDer::from_pem_file(&key_file)?;
    assert_eq!(key_file.metadata()?.permissions().mode() & 0o777, 0o600);
    CertifiedKey::from_der(chain, key, &aws_lc_rs::default_provider())?.keys_match()?;
    Ok(())
}
