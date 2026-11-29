#![cfg(feature = "mod-waf")]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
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
const INSTANCES: &str = "/api/waf/instances";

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
        let response = sender
            .send_request(builder.body(Empty::<Bytes>::new())?)
            .await?;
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
async fn waf_inventory_is_opt_in_scoped_and_reports_inactive_enforcement() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-waf$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["waf".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "waf-reader", "waf:read")?;
    let write = token(&tokens, "waf-writer", "waf:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi["paths"][INSTANCES].is_null());
    child.kill().await?;

    store.save(
        "waf",
        &json!({"instances": [{
            "key": "fixture",
            "name": "Fixture policy",
            "enable": true,
            "mode": "detect",
            "remark": "fixture-secret-remark",
            "skipBodyPaths": "/fixture-secret-path",
            "ruleSets": [{"enable": true, "kind": "custom", "param": "# fixture-secret-rule"}],
            "safeline": {"enable": true, "addr": "unix:/fixture-secret-provider.sock"}
        }]}),
    )?;
    let original = store.load_raw("waf")?;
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
        assert_eq!(instances[0]["key"], "fixture");
        assert_eq!(instances[0]["enable"], true);
        assert_eq!(instances[0]["active"], false);
        assert_eq!(instances[0]["enabledRuleSets"], 1);
        assert!(!instances.to_string().contains("fixture-secret"));
    }
    let (status, inventory) = request(admin, Method::GET, "/api/waf/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inventory["instanceCount"], 1);
    assert_eq!(inventory["enforcementAvailable"], false);
    assert_eq!(inventory["externalProviderAvailable"], false);
    let (status, catalog) = request(admin, Method::GET, "/api/waf/crs", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        catalog["files"]
            .as_array()
            .is_some_and(|files| !files.is_empty())
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][INSTANCES]["get"].is_object());
    assert!(openapi["paths"][INSTANCES]["post"].is_null());
    assert!(openapi["paths"]["/api/waf/safeline/test"].is_null());
    assert!(
        request(admin, Method::POST, INSTANCES, Some(&write))
            .await?
            .0
            .is_client_error()
    );
    assert_eq!(store.load_raw("waf")?, original);
    child.kill().await?;
    Ok(())
}
