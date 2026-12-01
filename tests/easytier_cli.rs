#![cfg(feature = "mod-easytier")]

use anyhow::Result;
use fg_auth::{AccountManager, token::TokenManager};
use fg_config::ConfigStore;
use hyper::{Method, StatusCode};
use serde_json::json;

#[path = "support/mesh_inventory.rs"]
mod mesh_inventory;

use mesh_inventory::{request, start, token};

const INSTANCES: &str = "/api/easytier/instances";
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
async fn managed_easytier_isolates_credentials_and_drains_local_peer() -> Result<()> {
    use std::{os::unix::fs::PermissionsExt as _, process::Stdio, time::Duration};

    use anyhow::Context as _;
    use hyper::header;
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
    drop(tokens);
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    store.save(
        "easytier",
        &json!({
            "manageInstance": true,
            "settings": {"programPath": binary},
            "instances": [{
                "key": "012345abcdef", "name": "fixture", "enable": true, "virtualIp": "none",
                "networkName": "fixture-mesh", "networkSecret": "fixture-mesh-secret",
                "peers": [format!("tcp://{}", peer.local_addr()?)]
            }]
        }),
    )?;

    let (mut child, admin) = start(&store).await?;
    let (code, restricted) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(restricted["runtimeAvailable"], true);
    assert_eq!(restricted["instance"]["running"], false);
    assert!(
        timeout(Duration::from_millis(100), peer.accept())
            .await
            .is_err()
    );

    let (code, body) = mesh_inventory::request_with_credentials(
        admin,
        Method::PUT,
        "/api/system/settings",
        Some((header::COOKIE, cookie)),
        Some(json!({"restrictOutbound": false})),
    )
    .await?;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (mut socket, _) = timeout(DEADLINE, peer.accept()).await??;
    let mut ready = [0; 5];
    timeout(DEADLINE, socket.read_exact(&mut ready)).await??;
    assert_eq!(&ready, b"ready");
    let (code, running) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(running["instance"]["running"], true);
    assert!(!running.to_string().contains("fixture-mesh-secret"));
    let pid = running["instance"]["pid"]
        .as_u64()
        .context("managed EasyTier pid")?;
    let state_dir = store.data_dir("easytier")?.join("012345abcdef");
    assert_eq!(state_dir.metadata()?.permissions().mode() & 0o777, 0o700);
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    assert_eq!(timeout(DEADLINE, socket.read(&mut ready)).await??, 0);
    assert!(
        !Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(Stdio::null())
            .status()
            .await?
            .success()
    );
    Ok(())
}
