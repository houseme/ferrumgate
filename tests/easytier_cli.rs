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
