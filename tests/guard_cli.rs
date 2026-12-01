#![cfg(feature = "mod-guard")]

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
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const STDERR_LIMIT: u64 = 16 * 1024;
const MAX_ERROR_CAUSES: usize = 6;
const STATUS: &str = "/api/guard/status";

fn safe_startup_error(line: &str) -> String {
    let line = line
        .split_once(": ")
        .filter(|(index, _)| *index == "Error" || index.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(line, |(_, message)| message);
    if let Some(field) = line.strip_prefix("invalid guard configuration field ")
        && field.len() <= 100
        && field
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'[' | b']' | b'_'))
    {
        return format!("invalid guard configuration field {field}");
    }
    match line {
        "prepare guard"
        | "parse guard.json"
        | "compile guard jails"
        | "managed guard requires firewall, decoy ports and scan detection disabled"
        | "managed guard supports only auth.failed event jails" => line.to_owned(),
        _ => "[details withheld]".to_owned(),
    }
}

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
    let stderr = child.stderr.take().context("fgate stderr")?;
    let mut lines = BufReader::new(stderr.take(STDERR_LIMIT)).lines();
    let addr = timeout(DEADLINE, async {
        let mut causes = Vec::new();
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(value) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(value.parse::<SocketAddr>()?);
            }
            let trimmed = line.trim();
            if (line.starts_with("Error:") || !causes.is_empty())
                && !trimmed.is_empty()
                && trimmed != "Caused by:"
            {
                causes.push(safe_startup_error(trimmed));
                if causes.len() == MAX_ERROR_CAUSES {
                    break;
                }
            }
        }
        if causes.is_empty() {
            anyhow::bail!("management listener did not start");
        }
        anyhow::bail!("fgate startup failed: {}", causes.join(" -> "))
    })
    .await??;
    Ok((child, addr))
}

async fn get(addr: SocketAddr, path: &str, token: Option<&str>) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async {
        let io = TokioIo::new(TcpStream::connect(addr).await?);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(connection);
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, addr.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = sender
            .send_request(builder.body(Empty::<Bytes>::new())?)
            .await?;
        let status = response.status();
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok((status, serde_json::from_slice(&bytes)?))
    })
    .await?
}

#[tokio::test]
async fn directory_guard_is_opt_in_scoped_and_passive() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    AccountManager::open(store.clone(), Some("Fixture-guard$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["guard".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let token = |name: &str, scope: &str| {
        tokens.create(
            TokenInput {
                name: name.into(),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            time::OffsetDateTime::now_utc(),
        )
    };
    let (_, guard_read) = token("guard", "guard:read")?;
    let (_, status_read) = token("status", "status:read")?;
    drop(tokens);

    let (mut child, address) = start(&store).await?;
    let (_, spec) = get(address, "/api/openapi.json", Some(&guard_read)).await?;
    assert!(spec["paths"][STATUS].is_null());
    child.kill().await?;

    store.save("guard", &json!({
        "settings": {"enable":true},
        "jails": [
            {"key":"cafecafe1234","name":"Failed logins","enable":true,"source":"event","target":"auth.failed"},
            {"key":"fedcafedcafe","name":"Inactive source","enable":false,"source":"command","target":"fixture-private-source","filter":"sample <HOST>"}
        ],
    }))?;
    let (mut child, address) = start(&store).await?;
    assert_eq!(
        get(address, STATUS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(address, STATUS, Some(&status_read)).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, view) = get(address, STATUS, Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["firewall"], false);
    assert_eq!(view["persistent"], false);
    assert_eq!(view["trafficEnforcement"], false);
    assert_eq!(view["jails"]["enabled"], 1);
    let (status, view) = get(address, "/api/guard/bans?limit=1", Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view, json!({"bans":[],"total":0}));
    let (status, jails) = get(address, "/api/guard/jails", Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(jails[1]["name"], "Inactive source");
    assert!(!jails.to_string().contains("fixture-private"));
    let (_, spec) = get(address, "/api/openapi.json", Some(&guard_read)).await?;
    assert!(spec["paths"]["/api/guard/bans"]["get"].is_object());
    assert!(spec["paths"]["/api/guard/bans"]["post"].is_null());
    child.kill().await?;
    assert!(!store.data_dir("guard")?.exists());

    store.save(
        "guard",
        &json!({"settings": {"enable": true, "persistBans": true}}),
    )?;
    let guard = fg_guard::ManagedGuard::configured(&store, fg_core::events::EventBus::default())?
        .context("load guard fixture")?;
    guard.engine().service().ban_manual("192.0.2.42", -1)?;
    guard.engine().service().flush()?;
    drop(guard);
    let (mut child, address) = start(&store).await?;
    let (status, view) = get(address, STATUS, Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["persistent"], true);
    assert_eq!(view["trafficEnforcement"], false);
    assert_eq!(view["bans"], 1);
    let (status, view) = get(address, "/api/guard/bans", Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["bans"][0]["key"], "192.0.2.42");
    child.kill().await?;
    Ok(())
}
