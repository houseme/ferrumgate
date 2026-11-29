#![cfg(feature = "mod-ddns")]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
    timeout(DEADLINE, async {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(TcpStream::connect(address).await?))
                .await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = sender
            .send_request(request.body(Empty::<Bytes>::new())?)
            .await?;
        Ok((
            response.status(),
            response.into_body().collect().await?.to_bytes(),
        ))
    })
    .await?
}

#[tokio::test]
async fn directory_ddns_exposes_only_authorized_redacted_read_routes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Fixture-ddns$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ddns-tests",
        }),
    )?;
    store.save("ddns", &json!({"tasks": [{
        "key":"012345abcdef", "name":"home", "provider":"cloudflare",
        "credentials":{"id":"fixture-ddns-id","secret":"fixture-ddns-secret","extra":{"credential":"fixture-ddns-extra"}},
        "ipv4":{"command":"fixture-ddns-command"},
        "webhook":{"url":"https://fixture.test/fixture-ddns-hook"},
        "records":[{"key":"112345abcdef", "zone":"example.test", "value":"fixture-ddns-record"}],
    }]}))?;
    let manager = TokenManager::open(store, ["ddns".into()], Instant::now())?;
    let (_, token) = manager.create(
        TokenInput {
            name: "DDNS reader".into(),
            scopes: vec!["ddns:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    drop(manager);

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0", "--log-level", "info"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("management output")?).lines();
    let mut startup_errors = Vec::new();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(raw) = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(raw.parse::<SocketAddr>()?);
            }
            let diagnostic = line.trim();
            if startup_errors.len() < 8
                && (diagnostic.starts_with("Error:")
                    || diagnostic.starts_with("Caused by:")
                    || (!startup_errors.is_empty()
                        && diagnostic
                            .split_once(':')
                            .is_some_and(|(index, _)| index.parse::<usize>().is_ok())))
            {
                let sanitized = diagnostic.replace(&token, "[redacted]");
                startup_errors.push(sanitized.chars().take(256).collect::<String>());
            }
        }
        anyhow::bail!(
            "management listener did not start: {}",
            startup_errors.join(" | ")
        );
    })
    .await
    .with_context(|| {
        format!(
            "timed out waiting for management: {}",
            startup_errors.join(" | ")
        )
    })??;
    assert_eq!(
        request(address, Method::GET, "/api/ddns/tasks", None)
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = request(address, Method::GET, "/api/ddns/tasks", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!std::str::from_utf8(&body)?.contains("fixture-ddns-"));
    let body: Value = serde_json::from_slice(&body)?;
    assert_eq!(body[0]["name"], "home");
    assert_eq!(body[0]["recordCount"], 1);
    assert_eq!(
        request(address, Method::POST, "/api/ddns/tasks", Some(&token))
            .await?
            .0,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let (status, providers) =
        request(address, Method::GET, "/api/ddns/providers", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let providers: Vec<Value> = serde_json::from_slice(&providers)?;
    assert!(
        providers
            .iter()
            .any(|item| item["name"] == "cloudflare" && item["available"] == true)
    );
    let (_, settings) = request(address, Method::GET, "/api/ddns/settings", Some(&token)).await?;
    assert_eq!(serde_json::from_slice::<Value>(&settings)?["enable"], false);
    child.kill().await?;
    Ok(())
}
