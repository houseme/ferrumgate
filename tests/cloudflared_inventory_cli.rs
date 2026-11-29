#![cfg(feature = "mod-cloudflared")]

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
const TUNNELS: &str = "/api/cloudflared/tunnels";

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
async fn cloudflared_inventory_is_opt_in_scoped_and_excludes_tunnel_credentials() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-cloudflared$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["cloudflared".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "cloudflared-reader", "cloudflared:read")?;
    let write = token(&tokens, "cloudflared-writer", "cloudflared:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi["paths"][TUNNELS].is_null());
    child.kill().await?;

    store.save(
        "cloudflared",
        &json!({
            "settings": {"binPath":"/fixture-secret/program"},
            "install": {"proxy":"http://fixture-secret:password@127.0.0.1:9000"},
            "tunnels":[{
                "key":"012345abcdef",
                "name":"Fixture tunnel",
                "group":"Fixture group",
                "enable":true,
                "mode":"quick",
                "token":"fixture-secret-token",
                "apiToken":"fixture-secret-api",
                "service":"http://fixture-secret:password@127.0.0.1:8080",
                "extraArgs":["--config","/fixture-secret/argument"],
                "extraEnv":[["TOKEN","fixture-secret-env"]],
                "remark":"fixture-secret-remark"
            }],
        }),
    )?;
    let original = store.load_raw("cloudflared")?;

    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, TUNNELS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, TUNNELS, Some(&other)).await?.0,
        StatusCode::FORBIDDEN
    );
    for bearer in [&read, &write] {
        let (status, tunnels) = request(admin, Method::GET, TUNNELS, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            tunnels,
            json!([{
                "key":"012345abcdef",
                "name":"Fixture tunnel",
                "group":"Fixture group",
                "enable":true,
                "mode":"quick"
            }])
        );
    }
    let (status, state) =
        request(admin, Method::GET, "/api/cloudflared/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state,
        json!({"configured":true,"readOnly":true,"runtimeActive":false})
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][TUNNELS]["get"].is_object());
    assert!(openapi["paths"][TUNNELS]["post"].is_null());
    assert!(openapi["paths"]["/api/cloudflared/tunnels/{key}/secrets"].is_null());
    assert!(openapi["paths"]["/api/cloudflared/tunnels/{key}/ingress"].is_null());
    assert!(openapi["paths"]["/api/cloudflared/install"].is_null());
    assert_eq!(store.load_raw("cloudflared")?, original);
    assert!(!store.dir().join("bin").exists());
    child.kill().await?;
    Ok(())
}
