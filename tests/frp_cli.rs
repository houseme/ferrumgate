#![cfg(feature = "mod-frp")]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const CLIENTS: &str = "/api/frp/clients";
const IMPORT: &str = "/api/frp/import";

async fn start(store: &ConfigStore) -> Result<(Child, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(store.dir())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(value) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(value.parse::<SocketAddr>()?);
            }
            if line.starts_with("Error:") {
                anyhow::bail!("fgate startup failed: {line}");
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((child, address))
}

async fn request(
    admin: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Value)> {
    request_json(admin, method, path, token, None).await
}

async fn request_json(
    admin: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async move {
        let stream = TcpStream::connect(admin).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let bytes = if let Some(body) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(&body)?)
        } else {
            Bytes::new()
        };
        let response = sender.send_request(builder.body(Full::new(bytes))?).await?;
        let status = response.status();
        let bytes = response.into_body().collect().await?.to_bytes();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok((status, json))
    })
    .await?
}

fn token(manager: &TokenManager, name: &str, scope: &str) -> Result<String> {
    Ok(manager
        .create(
            TokenInput {
                name: name.into(),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?
        .1)
}

#[tokio::test]
async fn frp_inventory_is_opt_in_scoped_and_keeps_processes_stopped() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-frp$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["frp".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "frp-reader", "frp:read")?;
    let write = token(&tokens, "frp-writer", "frp:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, spec) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(spec["paths"][CLIENTS].is_null());
    assert!(spec["paths"][IMPORT].is_null());
    child.kill().await?;

    store.save(
        "frp",
        &json!({
            "settings": {"frpcPath": "/missing-fixture/frpc", "frpsPath": "/missing-fixture/frps"},
            "install": {"proxy":"https://fixture-secret@example.test", "autoCheck":true},
            "clients": [{
                "key":"012345abcdef", "name":"Fixture client", "enable":true, "protocol":"tcp",
                "serverAddr":"fixture-secret.example.test", "token":"fixture-secret"
            }],
            "servers": [{
                "key":"abcdef012345", "name":"Fixture server", "enable":true,
                "autoFirewall":true, "dashboardPwd":"fixture-secret", "token":"fixture-secret"
            }],
            "proxies": [{
                "key":"aabbccddeeff", "name":"Fixture proxy", "enable":true, "type":"stcp",
                "client":"012345abcdef", "secretKey":"fixture-secret"
            }]
        }),
    )?;
    let before = store.load_raw("frp")?;
    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, CLIENTS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, CLIENTS, Some(&other)).await?.0,
        StatusCode::FORBIDDEN
    );
    for (path, expected) in [
        (CLIENTS, "Fixture client"),
        ("/api/frp/servers", "Fixture server"),
        ("/api/frp/proxies", "Fixture proxy"),
    ] {
        let (status, body) = request(admin, Method::GET, path, Some(&write)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body[0]["name"], expected);
        assert_eq!(body[0]["enable"], true);
        assert!(!body.to_string().contains("fixture-secret"));
    }
    let (status, settings) = request(admin, Method::GET, "/api/frp/settings", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        settings,
        json!({"frpcPathConfigured":true, "frpsPathConfigured":true})
    );
    let (status, inventory) = request(admin, Method::GET, "/api/frp/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inventory["runtimeAvailable"], false);
    let (_, spec) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(spec["paths"][CLIENTS]["get"].is_object());
    assert!(spec["paths"][CLIENTS]["post"].is_null());
    assert!(spec["paths"]["/api/frp/clients/{key}/secrets"].is_null());
    assert!(spec["paths"]["/api/frp/install"].is_null());
    assert!(
        request(admin, Method::POST, CLIENTS, Some(&write))
            .await?
            .0
            .is_client_error()
    );
    assert!(spec["paths"][IMPORT]["post"].is_object());
    let config = json!({
        "content": "[common]\nbind_port=7001\ntoken=fixture-secret\nunknown=/fixture-secret/path\n"
    });
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request_json(admin, Method::POST, IMPORT, token, Some(config.clone()))
                .await?
                .0,
            expected
        );
    }
    let (status, preview) =
        request_json(admin, Method::POST, IMPORT, Some(&write), Some(config)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        preview,
        json!({"clients":[], "servers":[{"bindPort":7001}], "proxies":[], "ignoredCount":1})
    );
    let (status, error) = request_json(
        admin,
        Method::POST,
        IMPORT,
        Some(&write),
        Some(json!({"content": "token = ['fixture-secret'"})),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!error.to_string().contains("fixture-secret"));
    assert_eq!(
        request_json(
            admin,
            Method::POST,
            IMPORT,
            Some(&write),
            Some(json!({"content":"bindPort=7001","apply":{"target":"new"}}))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request_json(
            admin,
            Method::POST,
            IMPORT,
            Some(&write),
            Some(json!({"content":" ".repeat((128 << 10) + 1)}))
        )
        .await?
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(store.load_raw("frp")?, before);
    assert!(!store.data_dir("frp")?.exists());
    child.kill().await?;
    Ok(())
}
