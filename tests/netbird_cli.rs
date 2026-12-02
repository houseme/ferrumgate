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
    let (status, module) = request(admin, Method::GET, "/api/netbird/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        module,
        json!({"configured":true,"readOnly":true,"runtimeAvailable":false,"instanceCount":1,"enabledCount":1})
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][INSTANCES]["get"].is_object());
    assert!(openapi["paths"][INSTANCES]["post"].is_null());
    assert!(openapi["paths"]["/api/netbird/settings"].is_null());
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
    use std::{process::Stdio, time::Duration};
    use tokio::{process::Command, time::timeout};
    const STATUS: &str = "/api/netbird/status";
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

    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-netbird$123"))?;
    accounts.change_credentials("Fixture-netbird$123", "operator", "Managed-NetBird$321")?;
    let session = accounts
        .login("operator", "Managed-NetBird$321")?
        .context("login")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let tokens = TokenManager::open(store.clone(), ["netbird".into()], std::time::Instant::now())?;
    let read = token(&tokens, "managed-netbird-reader", "netbird:read")?;
    drop(tokens);
    store.save("ferrumgate", &json!({"restrictOutbound":true}))?;
    store.save("netbird", &json!({
        "manageInstance":true,
        "settings":{"programPath":binary},
        "instances":[{"key":"012345abcdef","enable":true,"setupKey":"fixture-netbird-setup-key"}],
    }))?;
    let ready = store.dir().join("netbird/012345abcdef/fixture-ready");
    let (mut child, admin) = start(&store).await?;
    let (_, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(status["runtimeAvailable"], true);
    assert_eq!(status["instance"]["running"], false);
    assert!(!ready.exists());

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
    policy(false).await?;
    let pid = timeout(Duration::from_secs(10), async {
        loop {
            let (_, status) = request(admin, Method::GET, STATUS, Some(&read)).await?;
            assert!(!status.to_string().contains("fixture-netbird-setup-key"));
            if let Some(pid) = status["instance"]["pid"].as_u64()
                && ready.exists()
            {
                return Ok::<_, anyhow::Error>(pid.to_string());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    policy(true).await?;
    timeout(Duration::from_secs(10), async {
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
    })
    .await??;
    assert!(ready.exists());
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(
        timeout(Duration::from_secs(10), child.wait())
            .await??
            .success()
    );
    Ok(())
}
