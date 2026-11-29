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
    assert_eq!(store.load_raw("tailscale")?, before);
    child.kill().await?;
    Ok(())
}
