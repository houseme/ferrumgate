#![cfg(feature = "mod-cron")]

use std::{
    io,
    net::SocketAddr,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Bytes};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const TASK: &str = "012345abcdef";

async fn start(directory: &Path) -> Result<(Child, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        let mut diagnostic = String::new();
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(address) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(address.parse()?);
            }
            diagnostic.push_str(&line);
            diagnostic.push('\n');
        }
        anyhow::bail!("management listener did not start: {diagnostic}");
    })
    .await??;
    Ok((child, address))
}

fn token(manager: &TokenManager, level: &str) -> Result<String> {
    let (_, token) = manager.create(
        TokenInput {
            name: format!("cron-{level}"),
            scopes: vec![format!("cron:{level}")],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    Ok(token)
}

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Value)> {
    let stream = timeout(DEADLINE, TcpStream::connect(address)).await??;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", address.to_string())
        .header("connection", "close");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = timeout(
        DEADLINE,
        sender.send_request(request.body(Full::<Bytes>::default())?),
    )
    .await??;
    let status = response.status();
    let data = timeout(DEADLINE, response.into_body().collect()).await??;
    Ok((status, serde_json::from_slice(&data.to_bytes())?))
}

#[tokio::test]
async fn cron_is_opt_in_and_only_writers_can_run_a_task() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-cron$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-cron-tests",
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);

    let (mut child, admin) = start(directory.path()).await?;
    let (status, _) = request(admin, Method::GET, "/api/cron/tasks", Some(&write)).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    child.kill().await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = listener.local_addr()?;
    store.save(
        "cron",
        &json!({"tasks": [{
            "key": TASK,
            "name": "local callback",
            "spec": "@every 1s",
            "type": "http",
            "http": {"method": "GET", "url": format!("http://{backend}/callback")},
        }]}),
    )?;
    let (mut child, admin) = start(directory.path()).await?;
    let (status, _) = request(admin, Method::GET, "/api/cron/tasks", None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let path = format!("/api/cron/tasks/{TASK}/run");
    let (status, _) = request(admin, Method::POST, &path, Some(&read)).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        timeout(Duration::from_millis(1200), listener.accept())
            .await
            .is_err()
    );

    let downstream = async {
        let (stream, _) = listener.accept().await?;
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(
                TokioIo::new(stream),
                hyper::service::service_fn(|request: Request<hyper::body::Incoming>| async move {
                    assert_eq!(request.uri().path(), "/callback");
                    Ok::<_, io::Error>(Response::new(Full::new(Bytes::from_static(b"local reply"))))
                }),
            )
            .await?;
        Ok::<_, anyhow::Error>(())
    };
    let ((status, record), ()) = timeout(DEADLINE, async {
        tokio::try_join!(
            request(admin, Method::POST, &path, Some(&write)),
            downstream
        )
    })
    .await??;
    assert_eq!(status, StatusCode::OK, "{record}");
    assert_eq!(record["success"], true);
    assert_eq!(record["manual"], true);
    let (status, tasks) = request(admin, Method::GET, "/api/cron/tasks", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    assert_eq!(tasks[0]["history"][0]["output"], "********");
    assert_eq!(tasks[0]["enable"], false);

    child.kill().await?;
    Ok(())
}
