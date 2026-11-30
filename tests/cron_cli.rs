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
use time::{OffsetDateTime, UtcOffset};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const TASK: &str = "012345abcdef";

async fn start(directory: &Path, extra_args: &[&str]) -> Result<(Child, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .args(extra_args)
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .env("TZ", "UTC")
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
    request_with_body(address, method, path, token, Bytes::new()).await
}

async fn request_with_body(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Bytes,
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
    if !body.is_empty() {
        request = request.header("content-type", "application/json");
    }
    let response = timeout(
        DEADLINE,
        sender.send_request(request.body(Full::new(body))?),
    )
    .await??;
    let status = response.status();
    let data = timeout(DEADLINE, response.into_body().collect()).await??;
    Ok((status, serde_json::from_slice(&data.to_bytes())?))
}

#[tokio::test]
async fn calendar_task_uses_configured_time_zone_in_fgate() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({"timeZone": "Asia/Kathmandu"}))?;
    store.save("cron", &json!({"tasks": []}))?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-cron$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-cron-tests",
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let write = token(&tokens, "write")?;
    let read = token(&tokens, "read")?;
    drop(tokens);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = listener.local_addr()?;
    let (mut child, admin) = start(directory.path(), &[]).await?;

    let preview =
        Bytes::from_static(br#"{"spec":"@daily","after":"2026-01-01T12:00:00+05:45","count":3}"#);
    let path = "/api/cron/parse";
    let (status, _) =
        request_with_body(admin, Method::POST, path, Some(&read), preview.clone()).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let before_preview = std::fs::read(directory.path().join("cron.json"))?;
    let before_settings = std::fs::read(directory.path().join("ferrumgate.json"))?;
    let response = timeout(DEADLINE, async {
        loop {
            let (status, response) =
                request_with_body(admin, Method::POST, path, Some(&write), preview.clone()).await?;
            if status != StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(status, StatusCode::OK, "{response}");
                return Ok::<_, anyhow::Error>(response);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("cron timezone must become ready")??;
    assert_eq!(response["nextRun"], "2026-01-01T18:15:00Z");
    assert_eq!(
        response["nextRuns"],
        json!([
            "2026-01-01T18:15:00Z",
            "2026-01-02T18:15:00Z",
            "2026-01-03T18:15:00Z",
        ])
    );

    let (status, response) = request_with_body(
        admin,
        Method::POST,
        path,
        Some(&write),
        serde_json::to_vec(&json!({
            "spec": "@daily", "after": "2026-01-01T12:00:00+05:45", "count": 2,
            "timeZone": "America/New_York",
        }))?
        .into(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["nextRun"], "2026-01-02T05:00:00Z");
    assert_eq!(
        response["nextRuns"],
        json!(["2026-01-02T05:00:00Z", "2026-01-03T05:00:00Z"])
    );
    assert_eq!(
        std::fs::read(directory.path().join("ferrumgate.json"))?,
        before_settings
    );

    let (status, _) = request_with_body(
        admin,
        Method::POST,
        path,
        Some(&write),
        Bytes::from_static(br#"{"spec":"@daily","after":"yesterday"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = request_with_body(
        admin,
        Method::POST,
        path,
        Some(&write),
        serde_json::to_vec(&json!({"spec": " ".repeat(4096)}))?.into(),
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        std::fs::read(directory.path().join("cron.json"))?,
        before_preview
    );
    let (status, tasks) = request(admin, Method::GET, "/api/cron/tasks", Some(&read)).await?;
    assert_eq!((status, tasks), (StatusCode::OK, json!([])));

    let upcoming = (OffsetDateTime::now_utc() + time::Duration::seconds(4))
        .to_offset(UtcOffset::from_hms(5, 45, 0)?);
    let spec = format!(
        "{} {} {} * * *",
        upcoming.second(),
        upcoming.minute(),
        upcoming.hour()
    );
    let task = json!({
        "key": TASK,
        "name": "calendar callback",
        "enable": true,
        "spec": spec,
        "type": "http",
        "http": {"method": "GET", "url": format!("http://{backend}/calendar")},
    });
    let (status, response) = request_with_body(
        admin,
        Method::POST,
        "/api/cron/tasks",
        Some(&write),
        serde_json::to_vec(&task)?.into(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    let next_run = upcoming
        .to_offset(UtcOffset::UTC)
        .replace_nanosecond(0)?
        .format(&time::format_description::well_known::Rfc3339)?;
    timeout(DEADLINE, async {
        loop {
            let (status, tasks) =
                request(admin, Method::GET, "/api/cron/tasks", Some(&write)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            if tasks[0]["nextRun"] == next_run {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("armed Kathmandu timer must be reported in UTC")??;
    timeout(DEADLINE, async {
        let (stream, _) = listener.accept().await?;
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(
                TokioIo::new(stream),
                hyper::service::service_fn(|request: Request<hyper::body::Incoming>| async move {
                    assert_eq!(request.uri().path(), "/calendar");
                    Ok::<_, io::Error>(Response::new(Full::new(Bytes::from_static(b"done"))))
                }),
            )
            .await?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn demo_does_not_start_configured_cron_commands() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let marker = directory.path().join("task-executed");
    let quoted = marker.display().to_string().replace('\'', "'\"'\"'");
    store.save(
        "cron",
        &json!({"tasks": [{
            "key": TASK,
            "name": "local marker",
            "spec": "@every 50ms",
            "enable": true,
            "type": "command",
            "command": format!("printf ran > '{quoted}'"),
        }]}),
    )?;
    let (mut child, _) = start(directory.path(), &["--demo"]).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!marker.exists(), "demo executed a configured cron command");
    child.kill().await?;

    let (mut child, _) = start(directory.path(), &[]).await?;
    timeout(DEADLINE, async {
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("the same cron command must run outside demo mode")?;
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn cron_remark_write_preserves_the_armed_timer_and_request() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "cron",
        &json!({"tasks": [{
            "key": TASK,
            "name": "fixture callback",
            "group": "operators",
            "enable": true,
            "spec": "@every 1h",
            "type": "http",
            "http": {"method": "GET", "url": "http://127.0.0.1:1/fixture"},
            "remark": "before"
        }]}),
    )?;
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
    let (mut child, admin) = start(directory.path(), &[]).await?;
    let path = format!("/api/cron/tasks/{TASK}/remark");
    let body = Bytes::from_static(br#"{"remark":"  after  "}"#);
    let (status, _) =
        request_with_body(admin, Method::PUT, &path, Some(&read), body.clone()).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let mut before = timeout(DEADLINE, async {
        loop {
            let (status, tasks) =
                request(admin, Method::GET, "/api/cron/tasks", Some(&write)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            if tasks[0]["nextRun"].is_string() {
                return Ok::<_, anyhow::Error>(tasks[0].clone());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("the cron task must be armed before editing its remark")??;
    let (status, response) =
        request_with_body(admin, Method::PUT, &path, Some(&write), body).await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response, json!({"ok": true}));
    before["remark"] = json!("after");
    let (status, tasks) = request(admin, Method::GET, "/api/cron/tasks", Some(&write)).await?;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    assert_eq!(tasks, json!([before]));
    let saved =
        serde_json::from_slice::<Value>(&std::fs::read(directory.path().join("cron.json"))?)?;
    assert_eq!(saved["tasks"][0]["remark"], "after");
    assert_eq!(saved["tasks"][0]["enable"], true);
    assert_eq!(
        saved["tasks"][0]["http"]["url"],
        "http://127.0.0.1:1/fixture"
    );
    child.kill().await?;
    Ok(())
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
    let tokens = TokenManager::open(
        store.clone(),
        ["cron".into(), "logs".into()],
        Instant::now(),
    )?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    let (_, logs_read) = tokens.create(
        TokenInput {
            name: "cron-log-reader".into(),
            scopes: vec!["logs:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    let (mut child, admin) = start(directory.path(), &[]).await?;
    let (status, _) = request(admin, Method::GET, "/api/cron/tasks", Some(&write)).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    child.kill().await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = listener.local_addr()?;
    store.save(
        "cron",
        &json!({"tasks": [{
            "key": TASK,
            "name": "fixture-private-task-name",
            "spec": "@every 1s",
            "type": "http",
            "http": {
                "method": "POST",
                "url": format!("http://{backend}/callback?key=fixture-target-key"),
                "headers": ["Authorization: Bearer fixture-request-auth"],
                "body": "fixture-request-body"
            },
        }]}),
    )?;
    let (mut child, admin) = start(directory.path(), &[]).await?;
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

    for (backend_status, expected) in [
        (StatusCode::OK, StatusCode::OK),
        (StatusCode::BAD_GATEWAY, StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let downstream = async {
            let (stream, _) = listener.accept().await?;
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(
                    TokioIo::new(stream),
                    hyper::service::service_fn(
                        move |request: Request<hyper::body::Incoming>| async move {
                            assert_eq!(request.uri().path(), "/callback");
                            assert_eq!(
                                request.headers()["authorization"],
                                "Bearer fixture-request-auth"
                            );
                            assert_eq!(
                                request
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_err(io::Error::other)?
                                    .to_bytes(),
                                "fixture-request-body"
                            );
                            let mut response = Response::new(Full::new(Bytes::from_static(
                                b"fixture-response-body",
                            )));
                            *response.status_mut() = backend_status;
                            Ok::<_, io::Error>(response)
                        },
                    ),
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
        assert_eq!(status, expected, "{record}");
        if status == StatusCode::OK {
            assert_eq!(record["success"], true);
            assert_eq!(record["manual"], true);
        }
    }
    let (status, tasks) = request(admin, Method::GET, "/api/cron/tasks", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    assert_eq!(tasks[0]["history"][0]["output"], "********");
    assert_eq!(tasks[0]["enable"], false);
    assert_eq!(tasks[0]["nextRun"], Value::Null);

    let log_path = "/api/logs?source=fg_core::cron";
    let (status, _) = request(admin, Method::GET, log_path, Some(&write)).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, entries) = request(admin, Method::GET, log_path, Some(&logs_read)).await?;
    assert_eq!(status, StatusCode::OK, "{entries}");
    let runs = entries.as_array().context("cron log array")?;
    assert_eq!(runs.len(), 2);
    for (outcome, level) in [("succeeded", "info"), ("failed", "warn")] {
        let event = runs
            .iter()
            .find(|run| run["fields"]["status"] == outcome)
            .with_context(|| format!("missing {outcome} log"))?;
        assert_eq!(event["source"], "fg_core::cron");
        assert_eq!(event["level"], level);
        assert_eq!(
            event["fields"],
            json!({"status": outcome, "kind": "http", "source": "manual"})
        );
        assert!(
            event["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("cron run finished in "))
        );
    }
    let serialized = entries.to_string();
    assert!(!serialized.contains("fixture-"));
    assert!(!serialized.contains("/callback"));
    let (status, sources) =
        request(admin, Method::GET, "/api/logs/sources", Some(&logs_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        sources
            .as_array()
            .is_some_and(|values| values.iter().any(|source| source == "fg_core::cron"))
    );

    child.kill().await?;
    Ok(())
}
