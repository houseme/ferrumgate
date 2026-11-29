#![cfg(unix)]

use std::{net::SocketAddr, process::Stdio, time::Instant};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, body::Bytes, client::conn::http1::SendRequest, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::timeout,
};

#[allow(dead_code)]
#[path = "gateway/common.rs"]
mod common;

use common::{DEADLINE, TestBody, connect, free_tcp_ports, full, get, http_client, request, send};

const LISTENERS: &str = "/api/webservice/listeners";
const SETTINGS: &str = "/api/webservice/settings";
const ACTIVATION: &str = "x-ferrumgate-activation";

fn token(tokens: &TokenManager, level: &str) -> Result<String> {
    let (_, token) = tokens.create(
        TokenInput {
            name: format!("web-{level}"),
            scopes: vec![format!("webservice:{level}")],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    Ok(token)
}

async fn api(
    admin: &mut SendRequest<TestBody>,
    method: Method,
    path: &str,
    token: Option<&str>,
    json: Value,
) -> Result<(StatusCode, bool, Value)> {
    let mut req = request(method, path, "localhost", full(json.to_string()));
    req.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    if let Some(token) = token {
        req.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    }
    let response = send(admin, req).await?;
    let status = response.status();
    let activation = response
        .headers()
        .get(ACTIVATION)
        .is_some_and(|value| value == "reload-or-restart");
    let data = response.into_body().collect().await?.to_bytes();
    Ok((status, activation, serde_json::from_slice(&data)?))
}

#[tokio::test]
async fn web_listener_admin_checks_permissions_persists_and_serves_after_reload() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let ports = free_tcp_ports(2)?;
    let active = json!({
        "key": "edge", "name": "Existing", "enable": true,
        "listenIp": "127.0.0.1", "port": ports[0],
        "sites": [
            {"key": "base", "domains": ["base.test"], "siteType": "text", "textBody": "before"},
            {"key": "off", "enable": false, "domains": ["off.test"], "siteType": "text", "textBody": "after"}
        ]
    });
    let staged = json!({
        "key": "staged", "name": "Staged", "listenIp": "127.0.0.1", "port": ports[1],
    });
    store.save("webservice", &json!({
        "settings": {
            "enable": true,
            "authSecret": "fixture-web-secret",
            "authUsers": [{"id": "fixture", "name": "fixture", "password": "fixture", "totpSecret": "fixture"}]
        },
        "listeners": [active]
    }))?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-web-listener-42!")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(address) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    let mut admin = http_client(connect(address).await?).await?;
    let address = SocketAddr::from(([127, 0, 0, 1], ports[0]));
    let mut web = http_client(connect(address).await?).await?;
    assert_eq!(
        get(&mut web, "base.test", "/").await?,
        (200, Bytes::from_static(b"before"))
    );

    let before = store.load_raw("webservice")?;
    let (status, _, _) = api(&mut admin, Method::GET, LISTENERS, None, Value::Null).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = api(
        &mut admin,
        Method::POST,
        LISTENERS,
        Some(&read),
        staged.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(store.load_raw("webservice")?, before);

    let (status, _, settings) =
        api(&mut admin, Method::GET, SETTINGS, Some(&write), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["authSecret"], fg_admin::SECRET_MASK);
    assert_eq!(settings["authUsers"][0]["password"], fg_admin::SECRET_MASK);
    assert_eq!(
        settings["authUsers"][0]["totpSecret"],
        fg_admin::SECRET_MASK
    );
    let (status, _, listeners) =
        api(&mut admin, Method::GET, LISTENERS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listeners[0]["key"], "edge");
    assert_eq!(listeners[0]["sites"], json!([]));

    let (status, activation, created) =
        api(&mut admin, Method::POST, LISTENERS, Some(&write), staged).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(created["key"], "staged");
    let saved = store.load_raw("webservice")?;
    for path in [
        "/api/webservice/listeners/staged/enable",
        "/api/webservice/listeners/edge/enable",
    ] {
        let enable = path.contains("staged");
        let (status, activation, _) = api(
            &mut admin,
            Method::PUT,
            path,
            Some(&write),
            json!({"enable": enable}),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!activation);
        assert_eq!(store.load_raw("webservice")?, saved);
    }
    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners/edge",
        Some(&write),
        active.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!activation);
    assert_eq!(store.load_raw("webservice")?, saved);

    let mut updated = active;
    updated.as_object_mut().context("listener")?.remove("sites");
    updated["name"] = "Updated".into();
    let (status, activation, changed) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners/edge",
        Some(&write),
        updated,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(changed["name"], "Updated");
    assert_eq!(changed["sites"], json!([]));
    let stored: Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("saved file")?)?;
    assert_eq!(stored["listeners"][0]["sites"][1]["textBody"], "after");
    assert_eq!(stored["listeners"][0]["sites"][1]["enable"], false);
    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners/edge/enable",
        Some(&write),
        json!({"enable": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(get(&mut web, "off.test", "/").await?.0, 404);
    let pid = child.id().context("fgate pid")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await??;
    assert_eq!(
        get(&mut web, "off.test", "/").await?,
        (200, Bytes::from_static(b"after"))
    );
    Ok(())
}
