#![cfg(feature = "mod-easytier")]

use anyhow::Result;
use fg_auth::{AccountManager, token::TokenManager};
use fg_config::ConfigStore;
use hyper::{Method, StatusCode, header};
use serde_json::json;

#[path = "support/mesh_inventory.rs"]
mod mesh_inventory;

use mesh_inventory::{request, request_with_credentials, start, token};

const INSTANCES: &str = "/api/easytier/instances";
const PAUSE: &str = "/api/easytier/instance/pause";
const RESTART: &str = "/api/easytier/instance/restart";
const STATUS: &str = "/api/easytier/status";

#[tokio::test]
async fn explicit_easytier_inventory_is_scoped_readonly_and_filtered() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-easytier$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["easytier".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "easytier-reader", "easytier:read")?;
    let write = token(&tokens, "easytier-writer", "easytier:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi["paths"][INSTANCES].is_null());
    assert!(openapi["paths"][PAUSE].is_null());
    assert!(openapi["paths"][RESTART].is_null());
    child.kill().await?;

    store.save(
        "easytier",
        &json!({
            "settings": {
                "programPath": "/fixture-secret/core",
                "downloadProxy": "https://fixture-secret.test"
            },
            "instances": [{
                "key": "012345abcdef",
                "name": "Fixture instance",
                "group": "fixture",
                "enable": true,
                "remark": "fixture-secret-note",
                "networkName": "fixture-secret-network",
                "networkSecret": "fixture-secret-key",
                "peers": ["tcp://fixture-secret.test:11010"],
                "listeners": ["tcp://127.0.0.1:11010"],
                "extraEnv": [{"name": "KEY", "value": "fixture-secret-env"}],
                "extraArgs": ["fixture-secret-argument"]
            }]
        }),
    )?;
    let original = store.load_raw("easytier")?;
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
        let (status, inventory) = request(admin, Method::GET, INSTANCES, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            inventory,
            json!([{"key":"012345abcdef","name":"Fixture instance","group":"fixture","enable":true}])
        );
    }
    let (status, support) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        support,
        json!({"configured":true,"readOnly":true,"runtimeAvailable":false,"instanceCount":1,"enabledCount":1})
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][INSTANCES]["get"].is_object());
    assert!(openapi["paths"][INSTANCES]["post"].is_null());
    assert!(openapi["paths"]["/api/easytier/install"].is_null());
    assert_eq!(
        openapi["paths"][PAUSE]["put"]["x-required-scope"],
        "easytier:write"
    );
    assert_eq!(openapi["paths"][RESTART]["post"]["x-token-allowed"], false);
    assert_eq!(
        request_with_credentials(
            admin,
            Method::PUT,
            PAUSE,
            Some((header::AUTHORIZATION, format!("Bearer {write}"))),
            Some(json!({"paused": true})),
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    assert!(
        request(admin, Method::POST, INSTANCES, Some(&write))
            .await?
            .0
            .is_client_error()
    );
    assert_eq!(store.load_raw("easytier")?, original);
    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn managed_easytier_pauses_and_drains_local_peer_under_outbound_policy() -> Result<()> {
    use std::{os::unix::fs::PermissionsExt as _, process::Stdio, time::Duration};

    use anyhow::Context as _;
    use sha2::{Digest, Sha256};
    use tokio::{io::AsyncReadExt as _, net::TcpListener, process::Command, time::timeout};

    const DEADLINE: Duration = Duration::from_secs(10);
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let binary = directory.path().join("easytier-fixture");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/easytier_managed.rs");
    assert!(
        Command::new(rustc)
            .args(["--edition=2024", "-o"])
            .arg(&binary)
            .arg(fixture)
            .status()
            .await?
            .success()
    );
    let digest = hex::encode(Sha256::digest(std::fs::read(&binary)?));
    let peer = TcpListener::bind("127.0.0.1:0").await?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-easytier$321"))?;
    accounts.change_credentials("Fixture-easytier$321", "operator", "Managed-EasyTier$321")?;
    let session = accounts
        .login("operator", "Managed-EasyTier$321")?
        .context("fixture admin session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let tokens = TokenManager::open(
        store.clone(),
        ["easytier".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "easytier-reader", "easytier:read")?;
    let write = token(&tokens, "easytier-writer", "easytier:write")?;
    drop(tokens);
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    store.save(
        "easytier",
        &json!({
            "manageInstance": true,
            "settings": {"programPath": binary, "programSha256": digest},
            "instances": [{
                "key": "012345abcdef", "name": "fixture", "enable": true, "virtualIp": "none",
                "networkName": "fixture-mesh", "networkSecret": "fixture-mesh-secret",
                "peers": [format!("tcp://{}", peer.local_addr()?)]
            }]
        }),
    )?;
    let original = store.load_raw("easytier")?;

    let (mut child, admin) = start(&store).await?;
    let snapshot = std::fs::read_dir(store.dir())?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".easytier-core-program-")
        })
        .context("verified EasyTier executable snapshot")?
        .path();
    let snapshot_program = snapshot.join("easytier-core");
    assert_eq!(snapshot.metadata()?.permissions().mode() & 0o777, 0o700);
    assert_eq!(
        snapshot_program.metadata()?.permissions().mode() & 0o777,
        0o500
    );
    assert_eq!(
        hex::encode(Sha256::digest(std::fs::read(&snapshot_program)?)),
        digest
    );
    let (code, restricted) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(restricted["runtimeAvailable"], true);
    assert_eq!(restricted["instance"]["running"], false);
    assert_eq!(restricted["instance"]["paused"], false);
    assert_eq!(restricted["instance"]["programPinConfigured"], true);
    assert_eq!(restricted["instance"]["runningProgramVerified"], false);
    assert!(
        timeout(Duration::from_millis(100), peer.accept())
            .await
            .is_err()
    );

    let pause = |credentials, body| {
        request_with_credentials(admin, Method::PUT, PAUSE, credentials, Some(body))
    };
    let restart = |credentials, body| {
        request_with_credentials(admin, Method::POST, RESTART, credentials, Some(body))
    };
    let writer = || Some((header::AUTHORIZATION, format!("Bearer {write}")));
    let administrator = || Some((header::COOKIE, cookie.clone()));
    let stale = json!({"expectedPid": 1, "expectedSince": "2000-01-01T00:00:00Z"});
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
        pause(writer(), json!({"paused": true, "key": "unknown"}))
            .await?
            .0,
        StatusCode::BAD_REQUEST
    );

    let policy = async |restricted| {
        let (code, body) = request_with_credentials(
            admin,
            Method::PUT,
            "/api/system/settings",
            Some((header::COOKIE, cookie.clone())),
            Some(json!({"restrictOutbound": restricted})),
        )
        .await?;
        assert_eq!(code, StatusCode::OK, "{body}");
        Ok::<_, anyhow::Error>(())
    };
    policy(false).await?;
    let (mut socket, _) = timeout(DEADLINE, peer.accept()).await??;
    let mut ready = [0; 5];
    timeout(DEADLINE, socket.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"ready");
    let (code, running) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(running["instance"]["running"], true);
    assert_eq!(running["instance"]["programPinConfigured"], true);
    assert_eq!(running["instance"]["runningProgramVerified"], true);
    assert!(!running.to_string().contains("fixture-mesh-secret"));
    assert!(!running.to_string().contains(&digest));
    assert!(!running.to_string().contains(".easytier-core-program-"));
    let observation = json!({
        "expectedPid": running["instance"]["pid"],
        "expectedSince": running["instance"]["since"].as_str().context("process start time")?,
    });
    let wrong_time =
        json!({"expectedPid": observation["expectedPid"], "expectedSince": stale["expectedSince"]});
    assert_eq!(
        restart(administrator(), wrong_time).await?.0,
        StatusCode::CONFLICT
    );

    let original_program = directory.path().join("trusted-fixture");
    std::fs::rename(&binary, &original_program)?;
    std::fs::write(&binary, b"replaced startup executable")?;
    assert_eq!(
        restart(administrator(), observation.clone()).await?,
        (StatusCode::OK, json!({"ok": true}))
    );
    assert_eq!(timeout(DEADLINE, socket.read(&mut ready)).await??, 0);
    let (mut socket, _) = timeout(DEADLINE, peer.accept()).await??;
    timeout(DEADLINE, socket.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"ready");
    let (code, running) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_ne!(running["instance"]["pid"], observation["expectedPid"]);
    assert_eq!(running["instance"]["runningProgramVerified"], true);
    assert_eq!(
        restart(administrator(), observation.clone()).await?.0,
        StatusCode::CONFLICT
    );
    let pid = running["instance"]["pid"]
        .as_u64()
        .context("managed EasyTier pid")?;
    let state_dir = store.data_dir("easytier")?.join("012345abcdef");
    assert_eq!(state_dir.metadata()?.permissions().mode() & 0o777, 0o700);

    for _ in 0..2 {
        assert_eq!(
            pause(writer(), json!({"paused": true})).await?,
            (StatusCode::OK, json!({"paused": true}))
        );
    }
    assert_eq!(
        restart(administrator(), observation).await?.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(timeout(DEADLINE, socket.read(&mut ready)).await??, 0);
    timeout(DEADLINE, async {
        loop {
            let (code, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
            assert_eq!(code, StatusCode::OK);
            assert_eq!(status["instance"]["paused"], true);
            if status["instance"]["pid"].is_null() {
                assert_eq!(status["instance"]["running"], false);
                assert_eq!(status["instance"]["runningProgramVerified"], false);
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert!(
        timeout(Duration::from_millis(200), peer.accept())
            .await
            .is_err()
    );

    policy(true).await?;
    assert_eq!(
        pause(writer(), json!({"paused": false})).await?,
        (StatusCode::OK, json!({"paused": false}))
    );
    let (code, restricted) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(restricted["instance"]["running"], false);
    assert_eq!(restricted["instance"]["paused"], false);
    assert!(
        timeout(Duration::from_millis(200), peer.accept())
            .await
            .is_err()
    );

    policy(false).await?;
    let (mut socket, _) = timeout(DEADLINE, peer.accept()).await??;
    timeout(DEADLINE, socket.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"ready");
    let (code, resumed) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(resumed["instance"]["running"], true);
    assert_eq!(resumed["instance"]["paused"], false);
    assert_eq!(resumed["instance"]["runningProgramVerified"], true);
    let resumed_pid = resumed["instance"]["pid"]
        .as_u64()
        .context("resumed EasyTier pid")?;
    assert_ne!(pid, resumed_pid);
    assert_eq!(store.load_raw("easytier")?, original);

    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    assert!(!snapshot.exists());
    assert_eq!(timeout(DEADLINE, socket.read(&mut ready)).await??, 0);
    assert!(
        !Command::new("kill")
            .args(["-0", &resumed_pid.to_string()])
            .stderr(Stdio::null())
            .status()
            .await?
            .success()
    );
    Ok(())
}
