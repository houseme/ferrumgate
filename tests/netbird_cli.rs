#![cfg(feature = "mod-netbird")]

#[path = "support/mesh_inventory.rs"]
mod mesh_inventory;

use anyhow::Result;
use fg_auth::{AccountManager, token::TokenManager};
use fg_config::ConfigStore;
use hyper::{Method, StatusCode};
use mesh_inventory::{request, start, token};
use serde_json::json;

const INSTANCES: &str = "/api/netbird/instances";
const PAUSE: &str = "/api/netbird/instance/pause";
const RESTART: &str = "/api/netbird/instance/restart";
const STATUS: &str = "/api/netbird/status";

#[tokio::test]
async fn netbird_inventory_is_opt_in_scoped_and_excludes_runtime_configuration() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-netbird$123"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["netbird".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "netbird-reader", "netbird:read")?;
    let write = token(&tokens, "netbird-writer", "netbird:write")?;
    let other = token(&tokens, "status-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi["paths"][INSTANCES].is_null());
    assert!(openapi["paths"][PAUSE].is_null());
    assert!(openapi["paths"][RESTART].is_null());
    child.kill().await?;

    store.save(
        "netbird",
        &json!({
            "settings":{"programPath":"/fixture/hidden/program","downloadProxy":"https://fixture:hidden@proxy.test"},
            "instances":[{
                "key":"012345abcdef","name":"Fixture","group":"Demo","enable":true,
                "managed":true,"userspace":true,"setupKey":"fixture-secret",
                "managementUrl":"https://fixture:hidden@manager.test",
                "controlAddr":"/fixture/hidden/control","stateDir":"/fixture/hidden/state",
                "extraArgs":["fixture-secret"],"extraEnv":[{"name":"FIXTURE","value":"fixture-secret"}]
            }]
        }),
    )?;
    let original = store.load_raw("netbird")?;
    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, INSTANCES, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, INSTANCES, Some(&other))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    for bearer in [&read, &write] {
        let (status, instances) = request(admin, Method::GET, INSTANCES, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            instances,
            json!([{"key":"012345abcdef","name":"Fixture","group":"Demo","enable":true,"managed":true,"userspace":true}])
        );
    }
    let (status, module) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        module,
        json!({"configured":true,"readOnly":true,"runtimeAvailable":false,"instanceCount":1,"enabledCount":1})
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][INSTANCES]["get"].is_object());
    assert!(openapi["paths"][INSTANCES]["post"].is_null());
    assert!(openapi["paths"]["/api/netbird/settings"].is_null());
    assert_eq!(
        openapi["paths"][PAUSE]["put"]["x-required-scope"],
        "netbird:write"
    );
    assert_eq!(
        openapi["paths"][RESTART]["post"]["x-required-scope"],
        "!denied"
    );
    assert_eq!(openapi["paths"][RESTART]["post"]["x-token-allowed"], false);
    assert_eq!(
        mesh_inventory::request_with_credentials(
            admin,
            Method::PUT,
            PAUSE,
            Some((hyper::header::AUTHORIZATION, format!("Bearer {write}"))),
            Some(json!({"paused": true})),
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(store.load_raw("netbird")?, original);
    assert!(!store.dir().join("netbird").exists());
    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn managed_netbird_supervises_one_private_userspace_peer() -> Result<()> {
    use anyhow::Context as _;
    use hyper::header;
    use sha2::{Digest, Sha256};
    use std::{fs, os::unix::fs::PermissionsExt as _, process::Stdio, time::Duration};
    use tokio::{process::Command, time::timeout};
    const DEADLINE: Duration = Duration::from_secs(10);
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let binary = store.dir().join("trusted-netbird");
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/netbird_managed.rs");
    assert!(
        Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2024", "-o"])
            .arg(&binary)
            .arg(fixture)
            .status()
            .await?
            .success()
    );
    let digest = hex::encode(Sha256::digest(fs::read(&binary)?));

    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-netbird$123"))?;
    accounts.change_credentials("Fixture-netbird$123", "operator", "Managed-NetBird$321")?;
    let session = accounts
        .login("operator", "Managed-NetBird$321")?
        .context("login")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let tokens = TokenManager::open(store.clone(), ["netbird".into()], std::time::Instant::now())?;
    let read = token(&tokens, "managed-netbird-reader", "netbird:read")?;
    let write = token(&tokens, "managed-netbird-writer", "netbird:write")?;
    drop(tokens);
    store.save("ferrumgate", &json!({"restrictOutbound":true}))?;
    store.save("netbird", &json!({
        "manageInstance":true,
        "settings":{"programPath":binary,"programSha256":digest},
        "instances":[{"key":"012345abcdef","enable":true,"setupKey":"fixture-netbird-setup-key"}],
    }))?;
    let original = store.load_raw("netbird")?;
    let ready = store.dir().join("netbird/012345abcdef/fixture-ready");
    let (mut child, admin) = start(&store).await?;
    let snapshot = fs::read_dir(store.dir())?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".netbird-program-")
        })
        .context("verified NetBird executable snapshot")?
        .path();
    assert_eq!(fs::metadata(&snapshot)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(snapshot.join("netbird"))?.permissions().mode() & 0o777,
        0o500
    );
    let (code, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(status["runtimeAvailable"], true);
    assert_eq!(status["readOnly"], true);
    assert_eq!(status["instance"]["running"], false);
    assert_eq!(status["instance"]["paused"], false);
    assert_eq!(status["instance"]["programPinConfigured"], true);
    assert_eq!(status["instance"]["runningProgramVerified"], false);
    assert!(!ready.exists());

    let pause = |credentials, body| {
        mesh_inventory::request_with_credentials(admin, Method::PUT, PAUSE, credentials, Some(body))
    };
    let restart = |credentials, body| {
        mesh_inventory::request_with_credentials(
            admin,
            Method::POST,
            RESTART,
            credentials,
            Some(body),
        )
    };
    let writer = || Some((header::AUTHORIZATION, format!("Bearer {write}")));
    let administrator = || Some((header::COOKIE, cookie.clone()));
    let stale = json!({"expectedPid": 1, "expectedSince": "2026-01-01T00:00:00Z"});
    assert_eq!(
        restart(None, stale.clone()).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        restart(writer(), stale.clone()).await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        restart(administrator(), stale.clone()).await?.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        pause(None, json!({"paused": true})).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        pause(
            Some((header::AUTHORIZATION, format!("Bearer {read}"))),
            json!({"paused": true}),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        pause(writer(), json!({"paused": true, "key": "unconfigured"}))
            .await?
            .0,
        StatusCode::BAD_REQUEST
    );

    let policy = |restricted| {
        let cookie = cookie.clone();
        async move {
            let (code, body) = mesh_inventory::request_with_credentials(
                admin,
                Method::PUT,
                "/api/system/settings",
                Some((header::COOKIE, cookie)),
                Some(json!({"restrictOutbound":restricted})),
            )
            .await?;
            assert_eq!(code, StatusCode::OK, "{body}");
            Ok::<_, anyhow::Error>(())
        }
    };
    let running_pid = |admin, pinned| {
        let (read, ready, digest, root) = (&read, &ready, &digest, store.dir());
        async move {
            loop {
                let (code, status) = request(admin, Method::GET, STATUS, Some(read)).await?;
                assert_eq!(code, StatusCode::OK);
                let published = status.to_string();
                assert!(!published.contains("fixture-netbird-setup-key"));
                assert!(!published.contains(digest));
                assert!(!published.contains(root.to_string_lossy().as_ref()));
                assert_eq!(status["instance"]["programPinConfigured"], pinned);
                if let Some(pid) = status["instance"]["pid"].as_u64()
                    && ready.exists()
                {
                    assert_eq!(status["instance"]["running"], true);
                    assert_eq!(status["instance"]["paused"], false);
                    assert_eq!(status["instance"]["runningProgramVerified"], pinned);
                    assert!(status["instance"]["since"].as_str().is_some());
                    return Ok::<_, anyhow::Error>(pid.to_string());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    let wait_stopped = |pid: String| async move {
        while Command::new("kill")
            .args(["-0", &pid])
            .stderr(Stdio::null())
            .status()
            .await?
            .success()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, anyhow::Error>(())
    };
    let shutdown = async |child: &mut tokio::process::Child| -> Result<()> {
        assert!(
            Command::new("kill")
                .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
                .status()
                .await?
                .success()
        );
        assert!(timeout(DEADLINE, child.wait()).await??.success());
        Ok(())
    };

    policy(false).await?;
    let pid = timeout(DEADLINE, running_pid(admin, true)).await??;
    fs::rename(&binary, store.dir().join("previous-trusted-netbird"))?;
    fs::write(&binary, b"replacement fixture without configured digest")?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
    fs::remove_file(&ready)?;
    assert!(
        Command::new("kill")
            .args(["-KILL", &pid])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, wait_stopped(pid.clone())).await??;
    let restarted = timeout(DEADLINE, running_pid(admin, true)).await??;
    assert_ne!(pid, restarted);
    let (code, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(status["instance"]["pid"], restarted.parse::<u32>()?);
    let observation = json!({
        "expectedPid": status["instance"]["pid"],
        "expectedSince": status["instance"]["since"],
    });
    let wrong_since = json!({
        "expectedPid": status["instance"]["pid"],
        "expectedSince": stale["expectedSince"],
    });
    assert_eq!(
        restart(administrator(), wrong_since).await?.0,
        StatusCode::CONFLICT
    );

    fs::remove_file(&ready)?;
    let (code, body) = restart(administrator(), observation.clone()).await?;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"ok": true}));
    timeout(DEADLINE, wait_stopped(restarted.clone())).await??;
    let pid = timeout(DEADLINE, running_pid(admin, true)).await??;
    assert_ne!(pid, restarted);
    assert_eq!(
        restart(administrator(), observation.clone()).await?.0,
        StatusCode::CONFLICT
    );

    for _ in 0..2 {
        assert_eq!(
            pause(writer(), json!({"paused": true})).await?,
            (StatusCode::OK, json!({"paused": true}))
        );
    }
    timeout(DEADLINE, wait_stopped(pid.clone())).await??;
    assert_eq!(
        restart(administrator(), observation).await?.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    std::fs::remove_file(&ready)?;
    let assert_stopped = async |paused| {
        let (code, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(status["instance"]["paused"], paused);
        assert_eq!(status["instance"]["running"], false);
        assert_eq!(status["instance"]["programPinConfigured"], true);
        assert_eq!(status["instance"]["runningProgramVerified"], false);
        assert!(status["instance"]["pid"].is_null());
        assert!(!ready.exists());
        Ok::<_, anyhow::Error>(())
    };
    assert_stopped(true).await?;
    policy(true).await?;
    policy(false).await?;
    assert_stopped(true).await?;
    policy(true).await?;
    assert_eq!(
        pause(writer(), json!({"paused": false})).await?,
        (StatusCode::OK, json!({"paused": false}))
    );
    assert_stopped(false).await?;
    assert!(
        timeout(Duration::from_millis(200), running_pid(admin, true))
            .await
            .is_err()
    );

    policy(false).await?;
    let resumed = timeout(DEADLINE, running_pid(admin, true)).await??;
    assert_ne!(pid, resumed);
    assert_eq!(store.load_raw("netbird")?, original);
    policy(true).await?;
    timeout(DEADLINE, wait_stopped(resumed)).await??;
    assert!(ready.exists());
    shutdown(&mut child).await?;
    assert!(!snapshot.exists());
    assert!(start(&store).await.is_err());
    for entry in fs::read_dir(store.dir())? {
        assert!(
            !entry?
                .file_name()
                .to_string_lossy()
                .starts_with(".netbird-program-")
        );
    }

    store.save("ferrumgate", &json!({"restrictOutbound":false}))?;
    store.save(
        "netbird",
        &json!({
            "manageInstance":true,
            "settings":{"programPath":store.dir().join("previous-trusted-netbird")},
            "instances":[{"key":"012345abcdef","enable":true,"setupKey":"fixture-netbird-setup-key"}],
        }),
    )?;
    fs::remove_file(&ready)?;
    let (mut child, admin) = start(&store).await?;
    let unpinned = timeout(DEADLINE, running_pid(admin, false)).await??;
    let (_, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(
        mesh_inventory::request_with_credentials(
            admin,
            Method::POST,
            RESTART,
            administrator(),
            Some(json!({
                "expectedPid": status["instance"]["pid"],
                "expectedSince": status["instance"]["since"],
            })),
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    shutdown(&mut child).await?;
    timeout(DEADLINE, wait_stopped(unpinned)).await??;
    Ok(())
}
