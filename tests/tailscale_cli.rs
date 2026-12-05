#![cfg(feature = "mod-tailscale")]

#[path = "support/mesh_inventory.rs"]
mod mesh_inventory;

use anyhow::Result;
use fg_auth::{AccountManager, token::TokenManager};
use fg_config::ConfigStore;
use hyper::{Method, StatusCode};
use serde_json::json;

use mesh_inventory::{request, start, token};

const INSTANCES: &str = "/api/tailscale/instances";
const STATUS: &str = "/api/tailscale/status";
const PAUSE: &str = "/api/tailscale/instance/pause";
const RESTART: &str = "/api/tailscale/instance/restart";

#[tokio::test]
async fn tailscale_inventory_is_opt_in_scoped_and_secret_free() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-inventory$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["tailscale".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "tailscale-reader", "tailscale:read")?;
    let write = token(&tokens, "tailscale-writer", "tailscale:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert!(openapi["paths"][INSTANCES].is_null());
    assert!(openapi["paths"][RESTART].is_null());
    child.kill().await?;

    store.save(
        "tailscale",
        &json!({
            "settings": {
                "programPath": "/fixture-secret-program",
                "downloadProxy": "http://fixture-secret:password@proxy.example.test",
            },
            "instances": [{
                "key": "012345abcdef",
                "name": "Fixture node",
                "enable": true,
                "authKey": "fixture-secret-auth",
                "loginServer": "https://fixture-secret:password@example.test",
                "stateDir": "/fixture-secret-state",
                "socket": "/fixture-secret-socket",
                "extraArgs": ["fixture-secret-arg"],
                "extraEnv": [{"name": "TOKEN", "value": "fixture-secret-env"}]
            }],
        }),
    )?;
    let before = store.load_raw("tailscale")?;
    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, INSTANCES, None).await?.0,
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(
        request(admin, Method::GET, INSTANCES, Some(&other))
            .await?
            .0,
        StatusCode::FORBIDDEN,
    );
    for bearer in [&read, &write] {
        let (status, response) = request(admin, Method::GET, INSTANCES, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response[0]["name"], "Fixture node");
        assert_eq!(response[0]["enable"], true);
        assert!(!response.to_string().contains("fixture-secret"));

        let (status, view) = request(admin, Method::GET, STATUS, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(view["runtimeAvailable"], false);
        assert_eq!(view["instanceCount"], 1);
        assert_eq!(view["enabledCount"], 1);
        assert!(!view.to_string().contains("fixture-secret"));
    }

    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][INSTANCES]["get"].is_object());
    assert!(openapi["paths"][INSTANCES]["post"].is_null());
    assert!(openapi["paths"]["/api/tailscale/instances/{key}/secrets"].is_null());
    assert_eq!(
        openapi["paths"][PAUSE]["put"]["x-required-scope"],
        "tailscale:write"
    );
    let restart = &openapi["paths"][RESTART]["post"];
    assert_eq!(restart["x-token-allowed"], false);
    assert_eq!(restart["x-upload-max-bytes"], 1024);
    assert_eq!(
        mesh_inventory::request_with_credentials(
            admin,
            Method::PUT,
            PAUSE,
            Some((hyper::header::AUTHORIZATION, format!("Bearer {write}"))),
            Some(json!({"paused":true})),
        )
        .await?
        .0,
        StatusCode::NOT_FOUND,
    );
    assert_eq!(store.load_raw("tailscale")?, before);
    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn managed_tailscale_runs_userspace_and_preserves_private_state() -> Result<()> {
    use std::{os::unix::fs::PermissionsExt as _, process::Stdio, time::Duration};

    use anyhow::Context as _;
    use hyper::header;
    use sha2::{Digest, Sha256};
    use tokio::{io::AsyncReadExt as _, net::UnixStream, process::Command, time::timeout};

    const DEADLINE: Duration = Duration::from_secs(10);
    let directory = tempfile::tempdir_in("/tmp")?;
    let store = ConfigStore::open(directory.path())?;
    let binary = directory.path().join("tailscaled-fixture");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tailscale_managed.rs");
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
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-tailscale$321"))?;
    accounts.change_credentials("Fixture-tailscale$321", "operator", "Managed-Tailscale$321")?;
    let session = accounts
        .login("operator", "Managed-Tailscale$321")?
        .context("fixture admin session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let tokens = TokenManager::open(
        store.clone(),
        ["tailscale".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "tailscale-reader", "tailscale:read")?;
    let write = token(&tokens, "tailscale-writer", "tailscale:write")?;
    drop(tokens);
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    store.save(
        "tailscale",
        &json!({
            "manageInstance": true,
            "settings": {"programPath": binary, "programSha256": digest},
            "instances": [{
                "key": "012345abcdef", "name": "fixture", "enable": true
            }]
        }),
    )?;
    let state_dir = store.data_dir("tailscale")?.join("012345abcdef");
    std::fs::create_dir_all(&state_dir)?;
    let state = state_dir.join("tailscaled.state");
    std::fs::write(&state, b"fixture-private-state")?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600))?;
    let socket = state_dir.join("tailscaled.sock");

    let (mut child, admin) = start(&store).await?;
    let snapshot = std::fs::read_dir(store.dir())?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".tailscaled-program-")
        })
        .context("verified Tailscale executable snapshot")?
        .path();
    let snapshot_program = snapshot.join("tailscaled");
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
    assert!(!socket.exists());

    let pause = |bearer, body| {
        mesh_inventory::request_with_credentials(admin, Method::PUT, PAUSE, bearer, Some(body))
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
    let administrator = || Some((header::COOKIE, cookie.clone()));
    let set_outbound = |restricted| {
        mesh_inventory::request_with_credentials(
            admin,
            Method::PUT,
            "/api/system/settings",
            Some((header::COOKIE, cookie.clone())),
            Some(json!({"restrictOutbound": restricted})),
        )
    };
    let writer = || Some((header::AUTHORIZATION, format!("Bearer {write}")));
    let stale = json!({"expectedPid":1,"expectedSince":"2000-01-01T00:00:00Z"});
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
        pause(None, json!({"paused":true})).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        pause(
            Some((header::AUTHORIZATION, format!("Bearer {read}"))),
            json!({"paused":true}),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        pause(writer(), json!({"paused":true,"unknown":true}))
            .await?
            .0,
        StatusCode::BAD_REQUEST
    );
    let (code, body) = set_outbound(false).await?;
    assert_eq!(code, StatusCode::OK, "{body}");
    let connect = || async {
        loop {
            match UnixStream::connect(&socket).await {
                Ok(connection) => return connection,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    };
    let mut connection = timeout(DEADLINE, connect()).await?;
    let mut ready = [0; 5];
    timeout(DEADLINE, connection.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"ready");
    let (code, running) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(running["instance"]["running"], true);
    assert_eq!(running["instance"]["programPinConfigured"], true);
    assert_eq!(running["instance"]["runningProgramVerified"], true);
    assert!(!running.to_string().contains("fixture-private-state"));
    assert!(!running.to_string().contains(&digest));
    assert!(!running.to_string().contains(".tailscaled-program-"));
    let pid = running["instance"]["pid"]
        .as_u64()
        .context("managed tailscaled pid")?;
    assert_eq!(state_dir.metadata()?.permissions().mode() & 0o777, 0o700);
    let before = store.load_raw("tailscale")?;
    let observation = json!({
        "expectedPid":pid,
        "expectedSince":running["instance"]["since"].as_str().context("daemon start time")?,
    });
    let wrong_since = json!({"expectedPid":pid, "expectedSince":stale["expectedSince"]});
    assert_eq!(
        restart(administrator(), wrong_since).await?.0,
        StatusCode::CONFLICT
    );

    std::fs::rename(&binary, directory.path().join("original-fixture"))?;
    std::fs::write(&binary, b"replaced startup executable")?;
    assert_eq!(
        restart(administrator(), observation.clone()).await?,
        (StatusCode::OK, json!({"ok":true}))
    );
    assert_eq!(timeout(DEADLINE, connection.read(&mut ready)).await??, 0);
    let mut connection = timeout(DEADLINE, connect()).await?;
    timeout(DEADLINE, connection.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"ready");
    let competing_lease = std::fs::File::open(&state_dir)?;
    assert!(
        matches!(
            competing_lease.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ),
        "restart must retain the original state directory lease"
    );
    let (code, replacement) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(replacement["instance"]["runningProgramVerified"], true);
    let replacement_pid = replacement["instance"]["pid"]
        .as_u64()
        .context("replacement tailscaled pid")?;
    assert_ne!(replacement_pid, pid);
    assert_eq!(
        restart(administrator(), observation.clone()).await?.0,
        StatusCode::CONFLICT
    );

    assert_eq!(
        pause(writer(), json!({"paused":true})).await?,
        (StatusCode::OK, json!({"paused":true})),
    );
    assert_eq!(
        restart(administrator(), observation).await?.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(timeout(DEADLINE, connection.read(&mut ready)).await??, 0);
    timeout(DEADLINE, async {
        loop {
            let (code, paused) = request(admin, Method::GET, STATUS, Some(&read)).await?;
            assert_eq!(code, StatusCode::OK);
            assert_eq!(paused["instance"]["paused"], true);
            if paused["instance"]["running"] == false {
                assert_eq!(paused["instance"]["runningProgramVerified"], false);
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert_eq!(store.load_raw("tailscale")?, before);
    assert_eq!(set_outbound(true).await?.0, StatusCode::OK);
    assert_eq!(
        pause(writer(), json!({"paused":false})).await?,
        (StatusCode::OK, json!({"paused":false})),
    );
    let (code, restricted) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(restricted["instance"]["paused"], false);
    assert_eq!(restricted["instance"]["running"], false);
    assert!(
        timeout(Duration::from_millis(200), connect())
            .await
            .is_err()
    );

    let (code, body) = set_outbound(false).await?;
    assert_eq!(code, StatusCode::OK, "{body}");
    let mut connection = timeout(DEADLINE, connect()).await?;
    timeout(DEADLINE, connection.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"ready");
    assert_eq!(store.load_raw("tailscale")?, before);
    let (code, restarted) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(restarted["instance"]["paused"], false);
    assert_eq!(restarted["instance"]["running"], true);
    assert_eq!(restarted["instance"]["runningProgramVerified"], true);
    let restarted_pid = restarted["instance"]["pid"]
        .as_u64()
        .context("resumed tailscaled pid")?;
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    competing_lease.try_lock()?;
    assert!(!snapshot.exists());
    assert_eq!(timeout(DEADLINE, connection.read(&mut ready)).await??, 0);
    assert_eq!(std::fs::read(&state)?, b"fixture-private-state");
    for pid in [pid, replacement_pid, restarted_pid] {
        assert!(
            !Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stderr(Stdio::null())
                .status()
                .await?
                .success()
        );
    }
    Ok(())
}
