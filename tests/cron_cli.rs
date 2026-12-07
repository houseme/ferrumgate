#![cfg(feature = "mod-cron")]

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::AccountManager;
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::{ConfigStore, Loaded};
use hickory_proto::{
    op::{Message, MessageType, OpCode},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::{OffsetDateTime, UtcOffset};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    time::timeout,
};

#[cfg(unix)]
#[path = "../crates/fg-cron/tests/common/mod.rs"]
mod command_fixture;

const DEADLINE: Duration = Duration::from_secs(10);
const TASK: &str = "012345abcdef";
// .invalid is answered locally by the resolver as NXDOMAIN.
const CRON_DNS_HOST: &str = "cron-dns.fixture.test";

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
        .env_remove("no_proxy")
        .env("NO_PROXY", format!("127.0.0.1,{CRON_DNS_HOST}"))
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
    let authorization = token.map(|token| format!("Bearer {token}"));
    request_with_credentials(
        address,
        method,
        path,
        authorization
            .as_deref()
            .map(|value| (header::AUTHORIZATION, value)),
        body,
    )
    .await
}

async fn request_with_credentials(
    address: SocketAddr,
    method: Method,
    path: &str,
    credentials: Option<(header::HeaderName, &str)>,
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
    if let Some((header, value)) = credentials {
        request = request.header(header, value);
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

#[cfg(unix)]
#[tokio::test]
async fn cron_uses_the_bounded_command_summary_for_manual_runs_and_history() -> Result<()> {
    let program = command_fixture::sh_quote(&command_fixture::fixture());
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
    store.save(
        "cron",
        &json!({"tasks": [{
            "key": TASK,
            "name": "Command output fixture",
            "spec": "@every 1h",
            "type": "command",
            "command": format!("{program} emit-stderr"),
        }]}),
    )?;
    let tokens = TokenManager::open(store, ["cron".into()], Instant::now())?;
    let writer = token(&tokens, "write")?;
    drop(tokens);

    let (mut child, admin) = start(directory.path(), &[]).await?;
    let (status, record) = request(
        admin,
        Method::POST,
        &format!("/api/cron/tasks/{TASK}/run"),
        Some(&writer),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{record}");
    assert_eq!(record["success"], true);
    assert_eq!(record["manual"], true);
    let expected = format!("stdout\n{}", "🦀".repeat(3993));
    assert_eq!(record["output"], expected);

    let (status, tasks) = request(admin, Method::GET, "/api/cron/tasks", Some(&writer)).await?;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    assert_eq!(tasks[0]["history"], json!([record]));
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn cron_http_uses_live_custom_dns_and_obeys_outbound_policy() -> Result<()> {
    let dns = UdpSocket::bind("127.0.0.1:0").await?;
    let replacement = UdpSocket::bind("127.0.0.1:0").await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let host = format!("{CRON_DNS_HOST}:{}", listener.local_addr()?.port());
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "ferrumgate",
        &json!({
            "restrictOutbound": true,
            "dnsServers": [dns.local_addr()?.to_string()],
        }),
    )?;
    store.save(
        "cron",
        &json!({"tasks": [{
            "key": TASK,
            "name": "DNS fixture",
            "spec": "@every 1s",
            "type": "http",
            "http": {
                "method": "GET",
                "url": format!("http://{host}/callback"),
                "timeout": 4,
            },
        }]}),
    )?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-cron$123"))?;
    accounts.change_credentials("Fixture-cron$123", "operator", "Local-cron$Fixture123")?;
    let session = accounts
        .login("operator", "Local-cron$Fixture123")?
        .context("fixture admin session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let tokens = TokenManager::open(store, ["cron".into()], Instant::now())?;
    let write = token(&tokens, "write")?;
    drop(tokens);

    let (mut child, admin) = start(directory.path(), &[]).await?;
    let path = format!("/api/cron/tasks/{TASK}/run");
    let (status, _) = request(admin, Method::POST, &path, Some(&write)).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let mut wire = [0; 512];
    tokio::select! {
        packet = dns.recv_from(&mut wire) => anyhow::bail!("restricted task reached DNS: {packet:?}"),
        connection = listener.accept() => anyhow::bail!("restricted task reached HTTP: {connection:?}"),
        () = tokio::time::sleep(Duration::from_millis(100)) => {}
    }

    for resolver in [&dns, &replacement] {
        let (status, response) = request_with_credentials(
            admin,
            Method::PUT,
            "/api/system/settings",
            Some((header::COOKIE, &cookie)),
            serde_json::to_vec(&json!({
                "dnsServers": [resolver.local_addr()?.to_string()],
                "restrictOutbound": false,
            }))?
            .into(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{response}");
        let (record, (), ()) = timeout(DEADLINE, async {
            tokio::try_join!(
                async {
                    let (status, record) =
                        request(admin, Method::POST, &path, Some(&write)).await?;
                    anyhow::ensure!(
                        status == StatusCode::OK,
                        "manual callback returned {status}: {record}"
                    );
                    Ok(record)
                },
                answer_cron_dns(resolver),
                serve_cron_callback(&listener, &host),
            )
        })
        .await
        .context("manual cron DNS and HTTP fixture")??;
        assert_eq!(record["success"], true);
        assert_eq!(record["manual"], true);
    }

    let (status, record) = request_with_body(
        admin,
        Method::PUT,
        &format!("/api/cron/tasks/{TASK}/enable"),
        Some(&write),
        Bytes::from_static(br#"{"enable":true}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{record}");
    // The scheduler reaches the same host using the replacement resolver's
    // cached answer. Neither UDP fixture responds to queries for this run.
    timeout(DEADLINE, serve_cron_callback(&listener, &host))
        .await
        .context("scheduled HTTP callback with cached DNS")??;
    timeout(DEADLINE, async {
        loop {
            let (status, tasks) =
                request(admin, Method::GET, "/api/cron/tasks", Some(&write)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            if tasks[0]["history"].as_array().is_some_and(|history| {
                history
                    .iter()
                    .any(|run| run["manual"] == false && run["success"] == true)
            }) {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("scheduled HTTP callback completion record")??;
    child.kill().await?;
    Ok(())
}

async fn answer_cron_dns(socket: &UdpSocket) -> Result<()> {
    let mut wire = [0; 4096];
    let mut seen = Vec::with_capacity(2);
    while seen.len() < 2 {
        let (size, peer) = socket.recv_from(&mut wire).await?;
        let request = Message::from_vec(&wire[..size])?;
        let question = request.queries.first().context("DNS question")?;
        assert_eq!(question.name.to_utf8(), format!("{CRON_DNS_HOST}."));
        let record = match question.query_type {
            RecordType::A => RData::A(A(Ipv4Addr::LOCALHOST)),
            RecordType::AAAA => RData::AAAA(AAAA(Ipv4Addr::LOCALHOST.to_ipv6_mapped())),
            kind => anyhow::bail!("unexpected DNS question type {kind}"),
        };
        let mut reply = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
        reply.metadata.recursion_available = true;
        reply.add_query(question.clone());
        reply
            .answers
            .push(Record::from_rdata(question.name.clone(), 60, record));
        socket.send_to(&reply.to_vec()?, peer).await?;
        if !seen.contains(&question.query_type) {
            seen.push(question.query_type);
        }
    }
    Ok(())
}

async fn serve_cron_callback(listener: &TcpListener, host: &str) -> Result<()> {
    let (stream, _) = listener.accept().await?;
    hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(
            TokioIo::new(stream),
            hyper::service::service_fn(|request: Request<hyper::body::Incoming>| async move {
                assert_eq!(request.uri().path(), "/callback");
                assert_eq!(request.headers()[header::HOST], host);
                Ok::<_, io::Error>(Response::new(Full::new(Bytes::from_static(b"done"))))
            }),
        )
        .await?;
    Ok(())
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
async fn cron_conditional_enable_keeps_other_timers_and_rejects_disk_drift() -> Result<()> {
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
    let mut config = json!({"tasks": [
        {"key":TASK,"name":"first","enable":false,"spec":"@every 1h","type":"command","command":"echo first"},
        {"key":"112345abcdef","name":"second","enable":true,"spec":"@every 1h","type":"command","command":"echo second"}
    ]});
    store.save("cron", &config)?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (mut child, admin) = start(directory.path(), &[]).await?;
    let list = "/api/cron/tasks";
    let enable = format!("{list}/{TASK}/enable");
    let enabling = Bytes::from_static(br#"{"enable":true,"expectedEnable":false}"#);

    let sibling_timer = timeout(DEADLINE, async {
        loop {
            let (status, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            assert!(tasks[0]["nextRun"].is_null());
            if tasks[1]["nextRun"].is_string() {
                return Ok::<_, anyhow::Error>(tasks[1]["nextRun"].clone());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let original = store.load_raw("cron")?;
    for (token, body, expected) in [
        (&reader, enabling.clone(), StatusCode::FORBIDDEN),
        (
            &writer,
            Bytes::from_static(br#"{"enable":true,"expectedEnable":true}"#),
            StatusCode::CONFLICT,
        ),
        (
            &writer,
            Bytes::from_static(br#"{"enable":true,"expectedEnable":null}"#),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, response) =
            request_with_body(admin, Method::PUT, &enable, Some(token), body).await?;
        assert_eq!(status, expected, "{response}");
        assert_eq!(store.load_raw("cron")?, original);
    }
    let (status, body) =
        request_with_body(admin, Method::PUT, &enable, Some(&writer), enabling.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"ok":true}));
    timeout(DEADLINE, async {
        loop {
            let (status, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            if tasks[0]["nextRun"].is_string() {
                assert_eq!(tasks[1]["nextRun"], sibling_timer);
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let saved: serde_json::Value =
        serde_json::from_slice(&store.load_raw("cron")?.context("persist enabled task")?)?;
    assert_eq!(saved["tasks"][0]["enable"], true);
    let (status, _) = request_with_body(
        admin,
        Method::PUT,
        &enable,
        Some(&writer),
        Bytes::from_static(br#"{"enable":false}"#),
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "legacy clients may omit expectedEnable"
    );

    config["tasks"][0]["remark"] = json!("updated outside the management server");
    store.save("cron", &config)?;
    let external = store.load_raw("cron")?;
    let (status, body) =
        request_with_body(admin, Method::PUT, &enable, Some(&writer), enabling).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(store.load_raw("cron")?, external);
    child.kill().await?;
    let (mut restarted, admin) = start(directory.path(), &[]).await?;
    let (status, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    assert_eq!(tasks[0]["enable"], false);
    assert!(tasks[0]["nextRun"].is_null());
    assert_eq!(tasks[0]["remark"], config["tasks"][0]["remark"]);
    restarted.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn cron_cancels_only_the_observed_command_process_group() -> Result<()> {
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let executable = command_fixture::sh_quote(&command_fixture::fixture());
    let command = format!("{executable} hold {} & wait", backend.local_addr()?);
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
    let original = fg_cron::validate::normalize(serde_json::from_value(json!({"tasks": [
        {"key":TASK,"name":"cancellable command","enable":true,"spec":"@every 1h",
         "type":"command","command": command}
    ]}))?);
    store.save("cron", &original)?;
    let raw = store.load_raw("cron")?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (mut child, admin) = start(directory.path(), &[]).await?;
    let task = format!("/api/cron/tasks/{TASK}");
    let execution = format!("{task}/command-execution");
    let cancel = format!("{execution}/cancel");
    let status = || request(admin, Method::GET, &execution, Some(&reader));
    let start_run = || {
        let writer = writer.clone();
        let path = format!("{task}/run");
        tokio::spawn(async move { request(admin, Method::POST, &path, Some(&writer)).await })
    };
    let request_cancel =
        |path, credential, body| request_with_body(admin, Method::POST, path, credential, body);

    assert_eq!(status().await?, (StatusCode::OK, json!({"execution":null})));
    let first_run = start_run();
    let (mut first, _) = timeout(DEADLINE, backend.accept()).await??;
    let (code, first_snapshot) = status().await?;
    assert_eq!(code, StatusCode::OK);
    let first_metadata = first_snapshot["execution"]
        .as_object()
        .context("observed command execution")?;
    assert_eq!(first_metadata.len(), 4);
    assert_eq!(first_metadata["manual"], true);
    assert_eq!(
        first_metadata["timeout"],
        fg_cron::model::limits::COMMAND_TIMEOUT.as_secs()
    );
    let first_id = first_metadata["id"]
        .as_str()
        .context("first execution ID")?;
    let observed = Bytes::from(json!({"id": first_id}).to_string());

    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request_cancel(&cancel, credential, observed.clone())
                .await?
                .0,
            expected
        );
    }
    let http_cancel = format!("{task}/http-execution/cancel");
    assert_eq!(
        request_cancel(&http_cancel, Some(&writer), observed.clone())
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(status().await?.1, first_snapshot);
    assert_eq!(
        request_cancel(&cancel, Some(&writer), observed.clone()).await?,
        (StatusCode::OK, json!({"cancelled": true}))
    );
    assert_eq!(timeout(DEADLINE, first.read(&mut [0])).await??, 0);
    assert_eq!(
        timeout(DEADLINE, first_run).await???.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(status().await?, (StatusCode::OK, json!({"execution":null})));

    let next_run = start_run();
    let (mut next, _) = timeout(DEADLINE, backend.accept()).await??;
    let next_snapshot = status().await?.1;
    assert_ne!(next_snapshot["execution"]["id"], first_id);
    assert_eq!(
        request_cancel(&cancel, Some(&writer), observed).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(status().await?.1, next_snapshot);
    next.shutdown().await?;
    assert_eq!(timeout(DEADLINE, next_run).await???.0, StatusCode::OK);
    let history = format!("{task}/history?outcome=cancelled");
    let (code, history) = request(admin, Method::GET, &history, Some(&reader)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(history["total"], 1);
    assert_eq!(history["history"][0]["cancelled"], true);
    assert_eq!(history["history"][0]["success"], false);
    assert_eq!(history["history"][0]["skipped"], false);
    assert_eq!(store.load_raw("cron")?, raw);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn cron_cancels_only_the_observed_local_http_execution() -> Result<()> {
    const SIBLING: &str = "112345abcdef";
    let backend = TcpListener::bind("127.0.0.1:0").await?;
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
    let original = fg_cron::validate::normalize(serde_json::from_value(json!({"tasks": [
        {"key":TASK,"name":"cancellable","enable":true,"spec":"@every 1h","type":"http",
         "http":{"method":"GET","url":format!("http://{}/first", backend.local_addr()?),"timeout":30}},
        {"key":SIBLING,"name":"sibling","enable":true,"spec":"@every 1h","type":"http",
         "http":{"method":"GET","url":format!("http://{}/second", backend.local_addr()?),"timeout":30}}
    ]}))?);
    store.save("cron", &original)?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let raw = store.load_raw("cron")?;
    let changes = store.versions("cron")?.len();
    let (mut child, admin) = start(directory.path(), &[]).await?;
    let list = "/api/cron/tasks";
    let execution = format!("{list}/{TASK}/http-execution");
    let admit = format!("{execution}/start");
    let sibling_path = format!("{list}/{SIBLING}/http-execution");
    let cancel = format!("{execution}/cancel");
    let sibling_cancel = format!("{sibling_path}/cancel");
    let history = format!("{list}/{TASK}/history");
    let status = |path| request(admin, Method::GET, path, Some(&reader));
    let schedule = timeout(DEADLINE, async {
        loop {
            let (status, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
            assert_eq!(status, StatusCode::OK);
            if tasks[0]["nextRun"].is_string() && tasks[1]["nextRun"].is_string() {
                return Ok::<_, anyhow::Error>([
                    tasks[0]["nextRun"].clone(),
                    tasks[1]["nextRun"].clone(),
                ]);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(
        request(admin, Method::GET, &execution, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&execution).await?,
        (StatusCode::OK, json!({"execution":null}))
    );
    let start_run = |key| {
        let writer = writer.clone();
        let path = format!("{list}/{key}/run");
        tokio::spawn(async move { request(admin, Method::POST, &path, Some(&writer)).await })
    };
    let receive = |path: &'static str| {
        let backend = &backend;
        async move {
            let (mut stream, _) = backend.accept().await?;
            let mut received = Vec::new();
            while !received.ends_with(b"\r\n\r\n") {
                let mut buffer = [0; 512];
                let len = stream.read(&mut buffer).await?;
                anyhow::ensure!(
                    len > 0 && received.len() + len <= 4096,
                    "invalid fixture request"
                );
                received.extend_from_slice(&buffer[..len]);
            }
            assert!(received.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
            Ok::<_, anyhow::Error>(stream)
        }
    };
    let post_cancel = |path, token, body| request_with_body(admin, Method::POST, path, token, body);

    let run = start_run(TASK);
    let mut first = timeout(DEADLINE, receive("/first")).await??;
    let sibling = start_run(SIBLING);
    let mut second = timeout(DEADLINE, receive("/second")).await??;
    let (code, observed) = status(&execution).await?;
    assert_eq!(code, StatusCode::OK);
    let first_id = observed["execution"]["id"]
        .as_str()
        .context("active execution ID")?;
    assert_eq!(first_id.len(), 32);
    assert_eq!(observed["execution"]["timeout"], 30);
    assert_eq!(observed["execution"]["manual"], true);
    assert!(
        observed["execution"]["started"]
            .as_str()
            .is_some_and(|time| time.ends_with('Z'))
    );
    let sibling_state = status(&sibling_path).await?.1;
    let body = Bytes::from(json!({"id":first_id}).to_string());
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(post_cancel(&cancel, token, body.clone()).await?.0, expected);
    }
    assert_eq!(
        post_cancel(
            &cancel,
            Some(&writer),
            Bytes::from_static(br#"{"id":"invalid"}"#)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post_cancel(&sibling_cancel, Some(&writer), body.clone())
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        post_cancel(&cancel, Some(&writer), body.clone()).await?,
        (StatusCode::OK, json!({"cancelled":true}))
    );
    assert_eq!(timeout(DEADLINE, first.read(&mut [0])).await??, 0);
    assert_eq!(
        timeout(DEADLINE, run).await???.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        status(&execution).await?,
        (StatusCode::OK, json!({"execution":null}))
    );
    assert_eq!(status(&sibling_path).await?.1, sibling_state);
    let canceled = status(&history).await?.1;
    assert_eq!(canceled["total"], 1);
    assert_eq!(canceled["history"][0]["cancelled"], true);
    assert_eq!(canceled["history"][0]["success"], false);
    assert_eq!(canceled["history"][0]["skipped"], false);

    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, Method::POST, &admit, token).await?.0,
            expected
        );
    }
    let (code, receipt) = request(admin, Method::POST, &admit, Some(&writer)).await?;
    assert_eq!(code, StatusCode::ACCEPTED);
    let mut next = timeout(DEADLINE, receive("/first")).await??;
    let next_state = status(&execution).await?.1;
    assert_eq!(receipt, next_state["execution"]);
    assert_eq!(
        request(admin, Method::POST, &admit, Some(&writer)).await?.0,
        StatusCode::CONFLICT
    );
    let next_id = next_state["execution"]["id"]
        .as_str()
        .context("next active execution ID")?;
    assert_ne!(next_id, first_id);
    assert_eq!(
        post_cancel(&cancel, Some(&writer), body).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(status(&execution).await?.1, next_state);
    for stream in [&mut next, &mut second] {
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await?;
    }
    assert_eq!(timeout(DEADLINE, sibling).await???.0, StatusCode::OK);
    let latest = timeout(DEADLINE, async {
        loop {
            let (code, latest) = status(&history).await?;
            assert_eq!(code, StatusCode::OK);
            if latest["total"] == 2 {
                return Ok::<_, anyhow::Error>(latest);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(
        post_cancel(
            &cancel,
            Some(&writer),
            Bytes::from(json!({"id":next_id}).to_string())
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(latest["total"], 2);
    assert!(latest["history"][0].get("cancelled").is_none());
    assert_eq!(latest["history"][0]["success"], true);
    for (outcome, index) in [("cancelled", 1), ("succeeded", 0)] {
        let filtered = format!("{history}?limit=1&outcome={outcome}");
        assert_eq!(
            request(admin, Method::GET, &filtered, Some(&reader)).await?,
            (
                StatusCode::OK,
                json!({"total": 1, "history": [&latest["history"][index]]})
            )
        );
    }
    for outcome in ["skipped", "failed"] {
        let filtered = format!("{history}?outcome={outcome}");
        assert_eq!(
            request(admin, Method::GET, &filtered, Some(&reader)).await?,
            (StatusCode::OK, json!({"total": 0, "history": []}))
        );
    }
    let (_, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
    assert_eq!(
        [tasks[0]["nextRun"].clone(), tasks[1]["nextRun"].clone()],
        schedule
    );
    assert_eq!(store.load_raw("cron")?, raw);
    assert_eq!(store.versions("cron")?.len(), changes);

    // Each delete entry point must stop the admitted request for the task it removes.
    let (code, removed_run) = request(admin, Method::POST, &admit, Some(&writer)).await?;
    assert_eq!(code, StatusCode::ACCEPTED);
    let mut removed_upstream = timeout(DEADLINE, receive("/first")).await??;
    let (code, surviving_run) = request(
        admin,
        Method::POST,
        &format!("{sibling_path}/start"),
        Some(&writer),
    )
    .await?;
    assert_eq!(code, StatusCode::ACCEPTED);
    let mut surviving_upstream = timeout(DEADLINE, receive("/second")).await??;
    let task_path = format!("{list}/{TASK}");

    let mut drifted = original.clone();
    drifted.tasks[1].remark = "external edit before deletion".into();
    store.save("cron", &drifted)?;
    assert_eq!(
        request(admin, Method::DELETE, &task_path, Some(&writer))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(status(&execution).await?.1["execution"], removed_run);
    assert_eq!(status(&sibling_path).await?.1["execution"], surviving_run);
    store.write_raw("cron", raw.as_deref().context("saved cron settings")?)?;

    assert_eq!(
        request(admin, Method::DELETE, &task_path, Some(&writer)).await?,
        (StatusCode::OK, json!({"removed": 1}))
    );
    assert_eq!(
        timeout(DEADLINE, removed_upstream.read(&mut [0]))
            .await
            .context("single deletion must close its upstream request")??,
        0
    );
    assert_eq!(status(&execution).await?.0, StatusCode::NOT_FOUND);
    assert_eq!(status(&sibling_path).await?.1["execution"], surviving_run);

    assert_eq!(
        request_with_body(
            admin,
            Method::POST,
            "/api/cron/tasks-delete",
            Some(&writer),
            Bytes::from(json!({"keys": [SIBLING]}).to_string()),
        )
        .await?,
        (StatusCode::OK, json!({"removed": 1}))
    );
    assert_eq!(
        timeout(DEADLINE, surviving_upstream.read(&mut [0]))
            .await
            .context("batch deletion must close its upstream request")??,
        0
    );
    assert_eq!(
        request(admin, Method::GET, list, Some(&reader)).await?.1,
        json!([])
    );
    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn cron_command_timeout_applies_to_future_runs_without_rearming() -> Result<()> {
    const SIBLING: &str = "112345abcdef";
    const LIST: &str = "/api/cron/tasks";
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let executable = command_fixture::sh_quote(&command_fixture::fixture());
    let command = format!("{executable} hold {} & wait", backend.local_addr()?);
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
    let mut saved = serde_json::to_value(fg_cron::validate::normalize(serde_json::from_value(
        json!({"tasks": [
            {"key":TASK,"name":"bounded command","enable":true,"spec":"@every 1h",
             "type":"command","command":command},
            {"key":SIBLING,"name":"disabled HTTP fixture","spec":"@every 1h","type":"http",
             "http":{"url":format!("http://{}/callback", backend.local_addr()?),"method":"GET"}}
        ]}),
    )?))?;
    store.save("cron", &saved)?;
    let raw = store.load_raw("cron")?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (mut child, admin) = start(directory.path(), &[]).await?;

    let policy = format!("{LIST}/{TASK}/command-timeout");
    let execution = format!("{LIST}/{TASK}/command-execution");
    let read = || request(admin, Method::GET, &policy, Some(&reader));
    let change = |body: &'static str| {
        request_with_body(
            admin,
            Method::PUT,
            &policy,
            Some(&writer),
            Bytes::from_static(body.as_bytes()),
        )
    };
    let start_run = || {
        let path = format!("{LIST}/{TASK}/run");
        let writer = writer.clone();
        tokio::spawn(async move { request(admin, Method::POST, &path, Some(&writer)).await })
    };
    let update = r#"{"timeout":2,"expectedTimeout":600}"#;
    assert_eq!(read().await?, (StatusCode::OK, json!({"timeout": 600})));
    assert_eq!(
        request(admin, Method::GET, &policy, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request_with_body(
            admin,
            Method::PUT,
            &policy,
            Some(&reader),
            Bytes::from_static(update.as_bytes())
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            admin,
            Method::GET,
            &format!("{LIST}/{SIBLING}/command-timeout"),
            Some(&reader)
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    for invalid in [
        r#"{"timeout":0,"expectedTimeout":600}"#,
        r#"{"timeout":601,"expectedTimeout":600}"#,
    ] {
        assert_eq!(change(invalid).await?.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(store.load_raw("cron")?, raw);

    let timer = timeout(DEADLINE, async {
        loop {
            let (code, tasks) = request(admin, Method::GET, LIST, Some(&reader)).await?;
            assert_eq!(code, StatusCode::OK);
            if tasks[0]["nextRun"].is_string() {
                return Ok::<_, anyhow::Error>(tasks[0]["nextRun"].clone());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let old_run = start_run();
    let (mut old, _) = timeout(DEADLINE, backend.accept()).await??;
    assert_eq!(
        change(update).await?,
        (StatusCode::OK, json!({"timeout": 2}))
    );
    assert_eq!(change(update).await?.0, StatusCode::CONFLICT);
    assert_eq!(
        request(admin, Method::GET, LIST, Some(&reader)).await?.1[0]["nextRun"],
        timer
    );
    let status = || request(admin, Method::GET, &execution, Some(&reader));
    assert_eq!(status().await?.1["execution"]["timeout"], 600);
    assert!(
        timeout(Duration::from_millis(2150), old.read(&mut [0]))
            .await
            .is_err()
    );
    old.shutdown().await?;
    assert_eq!(timeout(DEADLINE, old_run).await???.0, StatusCode::OK);

    let new_run = start_run();
    let (mut next, _) = timeout(DEADLINE, backend.accept()).await??;
    assert_eq!(status().await?.1["execution"]["timeout"], 2);
    assert_eq!(timeout(DEADLINE, next.read(&mut [0])).await??, 0);
    assert_eq!(
        timeout(DEADLINE, new_run).await???.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    saved["tasks"][0]["commandTimeout"] = 2.into();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &store.load_raw("cron")?.context("saved policy")?
        )?,
        saved
    );
    saved["tasks"][1]["remark"] = "external edit".into();
    store.save("cron", &saved)?;
    let drifted = store.load_raw("cron")?;
    assert_eq!(
        change(r#"{"timeout":3,"expectedTimeout":2}"#).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("cron")?, drifted);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn cron_conditional_http_timeout_applies_to_future_runs_without_rearming() -> Result<()> {
    let backend = TcpListener::bind("127.0.0.1:0").await?;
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
    let original = fg_cron::validate::normalize(serde_json::from_value(json!({"tasks": [
        {"key":TASK,"name":"deadline","enable":true,"spec":"@every 1h","type":"http",
         "http":{"method":"POST","url":format!("http://{}/callback", backend.local_addr()?),
                 "headers":["Authorization: Bearer fixture-request-auth"],
                 "body":"fixture-request-body","timeout":8}},
        {"key":"112345abcdef","name":"sibling","enable":true,"spec":"@every 1h",
         "type":"command","command":"echo fixture"}
    ]}))?);
    store.save("cron", &original)?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (mut child, admin) = start(directory.path(), &[]).await?;

    let list = "/api/cron/tasks";
    let policy = format!("{list}/{TASK}/http-timeout");
    let run_path = format!("{list}/{TASK}/run");
    let original_bytes = store.load_raw("cron")?.context("stored configuration")?;
    let versions_before = store.versions("cron")?.len();
    let current = || request(admin, Method::GET, &policy, Some(&reader));
    let change = |body| request_with_body(admin, Method::PUT, &policy, Some(&writer), body);
    assert_eq!(
        request(admin, Method::GET, &policy, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(current().await?, (StatusCode::OK, json!({"timeout": 8})));
    assert_eq!(
        request(
            admin,
            Method::GET,
            "/api/cron/tasks/112345abcdef/http-timeout",
            Some(&reader),
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    let update = Bytes::from_static(br#"{"timeout":1,"expectedTimeout":8}"#);
    assert_eq!(
        request_with_body(admin, Method::PUT, &policy, Some(&reader), update.clone())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    for invalid in [
        r#"{"timeout":1}"#,
        r#"{"timeout":0,"expectedTimeout":8}"#,
        r#"{"timeout":601,"expectedTimeout":8}"#,
        r#"{"timeout":1,"expectedTimeout":8,"url":"http://127.0.0.1:1"}"#,
    ] {
        assert_eq!(
            change(Bytes::from_static(invalid.as_bytes())).await?.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        change(Bytes::from(vec![b' '; 1025])).await?.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        store.load_raw("cron")?.as_deref(),
        Some(original_bytes.as_slice())
    );
    let timers = timeout(DEADLINE, async {
        loop {
            let (status, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            if tasks[0]["nextRun"].is_string() && tasks[1]["nextRun"].is_string() {
                return Ok::<_, anyhow::Error>([
                    tasks[0]["nextRun"].clone(),
                    tasks[1]["nextRun"].clone(),
                ]);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let start_run = || {
        let writer = writer.clone();
        let run_path = run_path.clone();
        tokio::spawn(async move { request(admin, Method::POST, &run_path, Some(&writer)).await })
    };
    let receive = || async {
        let (mut stream, _) = backend.accept().await?;
        let mut received = Vec::new();
        while !received.ends_with(b"fixture-request-body") {
            let mut buffer = [0; 512];
            let len = stream.read(&mut buffer).await?;
            anyhow::ensure!(
                len > 0 && received.len() + len <= 4096,
                "invalid fixture request"
            );
            received.extend_from_slice(&buffer[..len]);
        }
        assert!(received.starts_with(b"POST /callback HTTP/1.1\r\n"));
        assert!(
            std::str::from_utf8(&received)?
                .contains("authorization: Bearer fixture-request-auth\r\n")
        );
        Ok::<_, anyhow::Error>(stream)
    };

    let old_run = start_run();
    let mut old_connection = timeout(DEADLINE, receive()).await??;
    let (status, response) = change(update.clone()).await?;
    assert_eq!((status, response), (StatusCode::OK, json!({"timeout": 1})));
    assert_eq!(current().await?, (StatusCode::OK, json!({"timeout": 1})));
    assert_eq!(change(update).await?.0, StatusCode::CONFLICT);
    let saved = store.load_raw("cron")?.context("updated configuration")?;
    let mut expected = serde_json::to_value(&original)?;
    expected["tasks"][0]["http"]["timeout"] = 1.into();
    assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected);
    let (_, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
    assert_eq!(
        [tasks[0]["nextRun"].clone(), tasks[1]["nextRun"].clone()],
        timers
    );
    assert_eq!(store.versions("cron")?.len(), versions_before + 1);

    tokio::time::sleep(Duration::from_millis(1250)).await;
    assert!(
        !old_run.is_finished(),
        "an admitted request retains its original timeout"
    );
    old_connection
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .await?;
    assert_eq!(timeout(DEADLINE, old_run).await???.0, StatusCode::OK);

    let new_run = start_run();
    let _new_connection = timeout(DEADLINE, receive()).await??;
    assert_eq!(
        timeout(Duration::from_secs(4), new_run).await???.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        change(Bytes::from_static(br#"{"timeout":1,"expectedTimeout":1}"#)).await?,
        (StatusCode::OK, json!({"timeout": 1}))
    );
    assert_eq!(store.versions("cron")?.len(), versions_before + 1);

    let mut drift = expected;
    drift["tasks"][1]["remark"] = "out-of-band edit".into();
    store.save("cron", &drift)?;
    let drift_bytes = store.load_raw("cron")?;
    assert_eq!(
        change(Bytes::from_static(br#"{"timeout":2,"expectedTimeout":1}"#))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("cron")?, drift_bytes);
    assert_eq!(current().await?, (StatusCode::OK, json!({"timeout": 1})));
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn cron_conditional_cleanup_checks_task_admission_and_exact_saved_bytes() -> Result<()> {
    const ENABLED: &str = "112345abcdef";
    const OTHER: &str = "212345abcdef";
    const LIST: &str = "/api/cron/tasks";
    let backend = TcpListener::bind("127.0.0.1:0").await?;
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
    let original = fg_cron::validate::normalize(serde_json::from_value(json!({"tasks": [
        {"key":TASK,"name":"disabled callback","enable":false,"spec":"@every 1h","type":"http",
         "http":{"url":format!("http://{}/cleanup", backend.local_addr()?),"method":"GET",
                 "headers":["Authorization: Bearer cleanup-fixture-secret"],"timeout":30}},
        {"key":ENABLED,"name":"enabled sibling","enable":true,"spec":"@every 1h",
         "type":"command","command":"echo fixture"},
        {"key":OTHER,"name":"disabled sibling","enable":false,"spec":"@every 1h",
         "type":"command","command":"echo placeholder","remark":"preserve raw"}
    ]}))?);
    let mut original_document = serde_json::to_value(&original)?;
    original_document["tasks"][2]["remark"] = " preserve raw ".into();
    store.save("cron", &original_document)?;
    let original_raw = store.load_raw("cron")?.context("original cron")?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (mut child, admin) = start(directory.path(), &[]).await?;
    let cleanup = format!("{LIST}/{TASK}/cleanup");
    let preview = format!("{cleanup}/preview");
    let armed = timeout(DEADLINE, async {
        loop {
            let (_, tasks) = request(admin, Method::GET, LIST, Some(&reader)).await?;
            if tasks[1]["nextRun"].is_string() {
                return Ok::<_, anyhow::Error>(tasks[1]["nextRun"].clone());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let prepare = || request(admin, Method::POST, &preview, Some(&writer));
    let submit = |body| request_with_body(admin, Method::POST, &cleanup, Some(&writer), body);
    assert_eq!(
        request(admin, Method::POST, &preview, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::POST, &preview, Some(&reader))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            admin,
            Method::POST,
            &format!("{LIST}/{ENABLED}/cleanup/preview"),
            Some(&writer),
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    let (status, metadata) = prepare().await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(metadata.as_object().context("preview fields")?.len(), 1);
    assert_eq!(
        metadata["revision"]
            .as_str()
            .context("cleanup revision")?
            .len(),
        32
    );
    let receipt = Bytes::from(json!({"revision":metadata["revision"]}).to_string());
    assert_eq!(
        request_with_body(
            admin,
            Method::POST,
            &cleanup,
            Some(&reader),
            receipt.clone()
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        submit(Bytes::from_static(b"{}")).await?.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request_with_body(
            admin,
            Method::POST,
            &format!("{LIST}/{OTHER}/cleanup"),
            Some(&writer),
            receipt.clone(),
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );

    // Manual requests can still run a disabled task. An admitted request
    // must block cleanup until its response and run record complete.
    let manual = tokio::spawn({
        let writer = writer.clone();
        async move {
            request(
                admin,
                Method::POST,
                &format!("{LIST}/{TASK}/run"),
                Some(&writer),
            )
            .await
        }
    });
    let (mut stream, _) = timeout(DEADLINE, backend.accept()).await??;
    let mut reader_stream = BufReader::new(&mut stream);
    let mut headers = Vec::new();
    timeout(DEADLINE, async {
        loop {
            let mut line = Vec::new();
            let count = reader_stream.read_until(b'\n', &mut line).await?;
            anyhow::ensure!(
                count > 0 && headers.len() + count <= 4096,
                "invalid fixture request"
            );
            headers.extend_from_slice(&line);
            if line == b"\r\n" {
                return Ok::<_, anyhow::Error>(());
            }
        }
    })
    .await??;
    assert!(headers.starts_with(b"GET /cleanup HTTP/1.1\r\n"));
    assert_eq!(submit(receipt.clone()).await?.0, StatusCode::CONFLICT);
    assert_eq!(prepare().await?.0, StatusCode::CONFLICT);
    assert_eq!(
        store.load_raw("cron")?.as_deref(),
        Some(original_raw.as_slice())
    );
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .await?;
    assert_eq!(timeout(DEADLINE, manual).await???.0, StatusCode::OK);

    // A byte-only file edit keeps the same task model but invalidates the receipt.
    let mut reformatted = original_raw;
    reformatted.push(b'\n');
    store.write_raw("cron", &reformatted)?;
    assert_eq!(submit(receipt).await?.0, StatusCode::CONFLICT);
    assert_eq!(
        store.load_raw("cron")?.as_deref(),
        Some(reformatted.as_slice())
    );
    let history_before = store.versions("cron")?.len();
    let (status, fresh) = prepare().await?;
    assert_eq!(status, StatusCode::OK);
    let receipt = Bytes::from(json!({"revision":fresh["revision"]}).to_string());
    assert_eq!(
        submit(receipt.clone()).await?,
        (StatusCode::OK, json!({"removed":1}))
    );
    assert_eq!(submit(receipt).await?.0, StatusCode::NOT_FOUND);
    let Loaded::Found(saved) = store.load::<fg_cron::FileConfig>("cron")? else {
        anyhow::bail!("missing cron configuration after cleanup");
    };
    let mut expected = original;
    expected.tasks.remove(0);
    assert_eq!(saved.tasks[1].remark, " preserve raw ");
    assert_eq!(fg_cron::normalize(saved), expected);
    let history = store.versions("cron")?;
    assert_eq!(history.len(), history_before + 1);
    assert_eq!(store.read_version("cron", &history[0].id)?, reformatted);
    let (_, active) = request(admin, Method::GET, LIST, Some(&reader)).await?;
    assert_eq!(active[0]["key"], ENABLED);
    assert_eq!(active[0]["nextRun"], armed);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn cron_conditional_schedule_rearms_only_the_changed_task() -> Result<()> {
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
    let original = fg_cron::validate::normalize(serde_json::from_value(json!({"tasks": [
        {"key":TASK,"name":"first","group":"fixtures","remark":"preserve me","enable":true,"spec":"@every 1h","type":"http",
         "http":{"method":"POST","url":"http://127.0.0.1:1/fixture","headers":["X-Fixture: keep"],"body":"preserve body","timeout":15}},
        {"key":"112345abcdef","name":"second","enable":true,"spec":"@every 1h","type":"command","command":"echo fixture"}
    ]}))?);
    store.save("cron", &original)?;
    let tokens = TokenManager::open(store.clone(), ["cron".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (mut child, admin) = start(directory.path(), &[]).await?;
    let list = "/api/cron/tasks";
    let schedule = format!("{list}/{TASK}/schedule");
    let update = Bytes::from_static(br#"{"spec":" @every 2h ","expectedSpec":"@every 1h"}"#);
    let old_timers = timeout(DEADLINE, async {
        loop {
            let (status, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            if let (Some(first), Some(second)) =
                (tasks[0]["nextRun"].as_str(), tasks[1]["nextRun"].as_str())
            {
                return Ok::<_, anyhow::Error>((first.to_owned(), second.to_owned()));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let raw_before = store.load_raw("cron")?;
    for (token, body, expected) in [
        (Some(reader.as_str()), update.clone(), StatusCode::FORBIDDEN),
        (None, update.clone(), StatusCode::UNAUTHORIZED),
        (
            Some(writer.as_str()),
            Bytes::from(vec![b' '; 4097]),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            Some(writer.as_str()),
            Bytes::from_static(br#"{"spec":"@every 2h"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Bytes::from_static(
                br#"{"spec":"@every 2h","expectedSpec":"@every 1h","enable":false}"#,
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Bytes::from_static(br#"{"spec":"@every 2h","expectedSpec":"@every 3h"}"#),
            StatusCode::CONFLICT,
        ),
    ] {
        let (status, response) =
            request_with_body(admin, Method::PUT, &schedule, token, body).await?;
        assert_eq!(status, expected, "{response}");
        assert_eq!(store.load_raw("cron")?, raw_before);
    }
    let (status, body) = request_with_body(
        admin,
        Method::PUT,
        &schedule,
        Some(&writer),
        Bytes::from_static(br#"{"spec":"@every 0s","expectedSpec":"@every 1h"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["problems"][0]["field"], format!("tasks.{TASK}.spec"));
    assert_eq!(store.load_raw("cron")?, raw_before);

    let (status, body) =
        request_with_body(admin, Method::PUT, &schedule, Some(&writer), update).await?;
    assert_eq!((status, body), (StatusCode::OK, json!({"ok":true})));
    let mut expected = original;
    expected.tasks[0].spec = "@every 2h".into();
    let saved = store
        .load_raw("cron")?
        .context("persist changed expression")?;
    assert_eq!(
        serde_json::from_slice::<fg_cron::model::FileConfig>(&saved)?,
        expected
    );
    let new_timer = timeout(DEADLINE, async {
        loop {
            let (status, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
            assert_eq!(status, StatusCode::OK, "{tasks}");
            assert_eq!(tasks[0]["spec"], "@every 2h");
            assert_eq!(tasks[1]["nextRun"], old_timers.1);
            if let Some(armed) = tasks[0]["nextRun"].as_str() {
                return Ok::<_, anyhow::Error>(armed.to_owned());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let date_format = &time::format_description::well_known::Rfc3339;
    let old = OffsetDateTime::parse(&old_timers.0, date_format)?;
    let new = OffsetDateTime::parse(&new_timer, date_format)?;
    assert!(new > old + time::Duration::minutes(59));

    let versions = store.versions("cron")?.len();
    let (status, body) = request_with_body(
        admin,
        Method::PUT,
        &schedule,
        Some(&writer),
        Bytes::from_static(br#"{"spec":"@every 2h","expectedSpec":"@every 2h"}"#),
    )
    .await?;
    assert_eq!((status, body), (StatusCode::OK, json!({"ok":true})));
    assert_eq!(store.load_raw("cron")?.as_deref(), Some(saved.as_slice()));
    assert_eq!(store.versions("cron")?.len(), versions);
    let (_, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
    assert_eq!(tasks[0]["nextRun"], new_timer);

    expected.tasks[0].remark = "external edit".into();
    store.save("cron", &expected)?;
    let externally_edited = store.load_raw("cron")?;
    let (status, body) = request_with_body(
        admin,
        Method::PUT,
        &schedule,
        Some(&writer),
        Bytes::from_static(br#"{"spec":"@every 3h","expectedSpec":"@every 2h"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(store.load_raw("cron")?, externally_edited);
    let (_, tasks) = request(admin, Method::GET, list, Some(&reader)).await?;
    assert_eq!(tasks[0]["spec"], "@every 2h");
    assert_eq!(tasks[0]["nextRun"], new_timer);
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

    let history_path = format!("/api/cron/tasks/{TASK}/history");
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(logs_read.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = request(admin, Method::GET, &history_path, credential).await?;
        assert_eq!(status, expected);
    }
    let (status, body) = request(admin, Method::GET, &history_path, Some(&read)).await?;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"total": 0, "history": []}))
    );
    let (status, _) = request(
        admin,
        Method::GET,
        "/api/cron/tasks/unknown/history",
        Some(&read),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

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

    let (status, retained) = request(admin, Method::GET, &history_path, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK, "{retained}");
    assert_eq!(retained["total"], 2);
    let history = retained["history"]
        .as_array()
        .context("retained cron run summaries")?;
    assert_eq!(history.len(), 2);
    for (summary, record) in history.iter().zip(
        tasks[0]["history"]
            .as_array()
            .context("cron list history")?
            .iter()
            .rev(),
    ) {
        assert_eq!(
            summary,
            &json!({
                "started": record["started"],
                "durationMs": record["durationMs"],
                "success": record["success"],
                "manual": record["manual"],
                "skipped": record["skipped"],
            })
        );
    }
    let (status, limited) = request(
        admin,
        Method::GET,
        &format!("{history_path}?limit=1"),
        Some(&write),
    )
    .await?;
    assert_eq!(
        (status, limited),
        (
            StatusCode::OK,
            json!({"total": 2, "history": [&history[0]]})
        )
    );
    assert_eq!(
        request(
            admin,
            Method::GET,
            &format!("{history_path}?outcome=failed"),
            Some(&read),
        )
        .await?,
        (
            StatusCode::OK,
            json!({"total": 1, "history": [&history[0]]})
        )
    );
    for query in [
        "limit=0",
        "limit=21",
        "limit=1&limit=2",
        "output=true",
        "outcome=FAILED",
        "outcome=",
        "outcome=failed&outcome=succeeded",
    ] {
        let (status, _) = request(
            admin,
            Method::GET,
            &format!("{history_path}?{query}"),
            Some(&read),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "query {query}");
    }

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
