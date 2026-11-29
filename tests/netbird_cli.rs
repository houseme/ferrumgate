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
