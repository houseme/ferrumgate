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
    process::{Child, ChildStderr, Command},
    time::timeout,
};

#[allow(dead_code)]
#[path = "gateway/common.rs"]
mod common;

use common::{DEADLINE, TestBody, connect, free_tcp_ports, full, get, http_client, request, send};

const LISTENERS: &str = "/api/webservice/listeners";
const SETTINGS: &str = "/api/webservice/settings";
const ACTIVATION: &str = "x-ferrumgate-activation";
const STATS: &str = "/api/webservice/stats";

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

async fn start(
    directory: &std::path::Path,
) -> Result<(Child, tokio::io::Lines<BufReader<ChildStderr>>, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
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
    Ok((child, lines, address))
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
    let (child, mut lines, address) = start(directory.path()).await?;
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

#[tokio::test]
async fn site_statistics_are_opt_in_and_count_anonymous_responses() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(
        store.clone(),
        ["webservice".into(), "status".into()],
        Instant::now(),
    )?;
    let read = token(&tokens, "read")?;
    let unrelated = tokens
        .create(
            TokenInput {
                name: "unrelated".into(),
                scopes: vec!["status:read".into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?
        .1;
    drop(tokens);

    let port = free_tcp_ports(1)?[0];
    let origin = common::Origin::spawn(|stream| {
        common::serve_http(stream, |request| async move {
            let status = if request.uri().path() == "/missing" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            };
            hyper::Response::builder()
                .status(status)
                .body(full("fixture"))
                .unwrap()
        })
    })
    .await?;
    let mut config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp":"127.0.0.1", "port": port,
            "sites": [{
                "key": "site", "siteType":"proxy", "domains":["one.test", "alias.test"],
                "targets":[format!("http://{}", origin.addr)]
            }]
        }]
    });
    store.save("webservice", &config)?;
    let (mut child, _lines, addr) = start(directory.path()).await?;
    let mut admin = http_client(connect(addr).await?).await?;
    let (status, _, spec) = api(
        &mut admin,
        Method::GET,
        "/api/openapi.json",
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(spec["paths"].is_object());
    assert!(spec["paths"].get(STATS).is_none());
    drop(admin);
    child.kill().await?;

    config["settings"]["statsEnabled"] = true.into();
    store.save("webservice", &config)?;
    let (child, mut lines, addr) = start(directory.path()).await?;
    let mut admin = http_client(connect(addr).await?).await?;
    let (status, _, spec) = api(
        &mut admin,
        Method::GET,
        "/api/openapi.json",
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        spec["paths"][STATS]["get"]["x-required-scope"],
        "webservice:read"
    );
    let path = format!("{STATS}?listener=edge&site=site&range=6h");
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(unrelated.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            api(&mut admin, Method::GET, &path, token, Value::Null)
                .await?
                .0,
            expected
        );
    }
    assert_eq!(
        api(&mut admin, Method::GET, STATS, Some(&read), Value::Null)
            .await?
            .0,
        StatusCode::BAD_REQUEST
    );

    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    assert_eq!(get(&mut web, "one.test", "/").await?.0, 200);
    assert_eq!(
        get(&mut web, "alias.test", "/missing?fixture=secret-probe")
            .await?
            .0,
        404
    );
    assert_eq!(get(&mut web, "unmatched.test", "/").await?.0, 404);
    let (status, _, stats) = api(&mut admin, Method::GET, &path, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stats["range"], "6h");
    assert_eq!(stats["summary"]["requests"], 2);
    assert_eq!(stats["summary"]["errors4xx"], 1);
    assert!(stats["summary"]["overallP95Ms"].is_number());
    assert_eq!(stats["summary"]["topIps"], json!([]));
    assert!(!stats.to_string().contains("secret-probe"));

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
    let (_, _, stats) = api(&mut admin, Method::GET, &path, Some(&read), Value::Null).await?;
    assert_eq!(stats["summary"]["requests"], 2);
    Ok(())
}
