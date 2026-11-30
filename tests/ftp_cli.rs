#![cfg(all(unix, feature = "mod-ftp"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);

async fn http(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    payload: Option<&Value>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = if let Some(payload) = payload {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(payload)?)
        } else {
            Bytes::new()
        };
        let response = sender.send_request(request.body(Full::new(body))?).await?;
        let (parts, body) = response.into_parts();
        Ok((
            parts.status,
            parts.headers,
            body.collect().await?.to_bytes(),
        ))
    })
    .await?
}

async fn get(address: SocketAddr, path: &str, token: Option<&str>) -> Result<(StatusCode, Bytes)> {
    let (status, _, bytes) = http(address, Method::GET, path, token, None).await?;
    Ok((status, bytes))
}

async fn start(
    directory: &std::path::Path,
) -> Result<(
    tokio::process::Child,
    SocketAddr,
    tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
)> {
    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        let mut startup_error = None;
        while let Some(line) = stderr.next_line().await? {
            if line.contains("management ready") {
                let address = line
                    .split_whitespace()
                    .find_map(|entry| entry.strip_prefix("listen="))
                    .context("management address")?;
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
            if line.starts_with("Error:") {
                startup_error = Some(line);
            }
        }
        anyhow::bail!("fgate did not start management: {startup_error:?}");
    })
    .await??;
    Ok((fgate, admin, stderr))
}

async fn reply(control: &mut BufReader<TcpStream>, prefix: &str) -> Result<String> {
    let mut line = String::new();
    timeout(DEADLINE, control.read_line(&mut line)).await??;
    ensure!(line.starts_with(prefix), "expected {prefix}, got {line:?}");
    Ok(line)
}

async fn send(control: &mut BufReader<TcpStream>, command: &str, prefix: &str) -> Result<String> {
    timeout(DEADLINE, control.get_mut().write_all(command.as_bytes())).await??;
    reply(control, prefix).await
}

#[tokio::test]
async fn directory_ftp_serves_a_shared_user_over_passive_loopback_and_drains() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let shared = temporary.path().join("share");
    std::fs::create_dir(&shared)?;
    std::fs::write(shared.join("fixture.txt"), "FTP fixture body")?;
    let store = ConfigStore::open(&directory)?;
    let password = "Fixture-ftp-password";
    store.save(
        "fileusers",
        &json!({"users": [{
            "name": "shared", "password": bcrypt::hash(password, 4)?,
            "root": shared, "readOnly": true
        }]}),
    )?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-FTP-Fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ftp-loopback"
        }),
    )?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let ftp = reserved.local_addr()?;
    store.save(
        "ftp",
        &json!({"enable": true, "port": ftp.port(), "sharedUsers": true, "users": [{
            "name": "local", "password": bcrypt::hash("Fixture-local-FTP", 4)?,
            "root": shared, "readOnly": true
        }]}),
    )?;
    let tokens = TokenManager::open(store, ["ftp".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "ftp-reader".into(),
            scopes: vec!["ftp:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    drop(reserved);

    let (mut fgate, admin, _stderr) = start(&directory).await?;

    assert_eq!(
        get(admin, "/api/ftp/status", None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = get(admin, "/api/ftp/settings", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&body)?;
    assert_eq!(body["users"][0]["password"], "********");
    assert_eq!(body["listenIp"], "127.0.0.1");
    assert_eq!(body["disableActiveMode"], true);
    timeout(DEADLINE, async {
        loop {
            let (status, body) = get(admin, "/api/ftp/status", Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            let body: Value = serde_json::from_slice(&body)?;
            if body["running"] == true {
                assert_eq!(body["listen"], ftp.to_string());
                return Ok::<(), anyhow::Error>(());
            }
            assert!(body.get("lastError").is_none(), "{body}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;

    let mut control = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut control, "220 ").await?;
    send(&mut control, "USER shared\r\n", "331 ").await?;
    send(&mut control, &format!("PASS {password}\r\n"), "230 ").await?;
    let passive = send(&mut control, "EPSV\r\n", "229 ").await?;
    let port = passive.split('|').nth(3).context("EPSV port")?.parse()?;
    let passive_address = SocketAddr::new(ftp.ip(), port);
    let mut data = timeout(DEADLINE, TcpStream::connect(passive_address)).await??;
    send(&mut control, "RETR fixture.txt\r\n", "150 ").await?;
    let mut content = Vec::new();
    timeout(DEADLINE, data.read_to_end(&mut content)).await??;
    assert_eq!(content, b"FTP fixture body");
    reply(&mut control, "226 ").await?;

    assert!(
        Command::new("kill")
            .args(["-TERM", &fgate.id().context("fgate PID")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, fgate.wait()).await??.success());
    assert!(TcpStream::connect(ftp).await.is_err());
    let mut drained = String::new();
    let _ = timeout(DEADLINE, control.read_to_string(&mut drained)).await??;
    Ok(())
}

#[tokio::test]
async fn directory_ftp_stages_loopback_settings_until_restart() -> Result<()> {
    const SETTINGS: &str = "/api/ftp/settings";
    const PREVIEW: &str = "/api/ftp/settings/preview";

    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let share = temporary.path().join("share");
    std::fs::create_dir(&share)?;
    let store = ConfigStore::open(&directory)?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-FTP-Fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ftp-staging"
        }),
    )?;
    let users = json!([{
        "name": "local", "password": bcrypt::hash("Fixture-local-FTP", 4)?,
        "root": share, "readOnly": true
    }]);
    store.save("ftp", &json!({"tlsMode": 1, "users": users}))?;
    let tokens = TokenManager::open(store.clone(), ["ftp".into()], Instant::now())?;
    let token = |level| {
        tokens.create(
            TokenInput {
                name: format!("ftp-{level}"),
                scopes: vec![format!("ftp:{level}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let (_, read) = token("read")?;
    let (_, write) = token("write")?;
    drop(tokens);

    let (mut fgate, admin, _stderr) = start(&directory).await?;
    let enable = json!({"enable": true});
    assert_eq!(
        http(admin, Method::PUT, SETTINGS, Some(&read), Some(&enable))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&enable))
            .await?
            .0,
        StatusCode::BAD_REQUEST,
        "unsupported FTPS config cannot be enabled"
    );
    assert_eq!(
        http(admin, Method::POST, PREVIEW, Some(&write), Some(&enable))
            .await?
            .0,
        StatusCode::BAD_REQUEST,
        "preview must apply the same FTPS restriction"
    );

    store.save("ftp", &json!({"users": users}))?;
    let original = store.load_raw("ftp")?.context("initial FTP config")?;
    for invalid in [
        json!({"port":0}),
        json!({"listenIp":"192.0.2.1"}),
        json!({"passiveStart":2200}),
        json!({"passiveStart":2201,"passiveEnd":2200}),
        json!({"tlsMode":1}),
        json!({"users":[]}),
    ] {
        assert_eq!(
            http(admin, Method::PUT, SETTINGS, Some(&write), Some(&invalid))
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(original.as_slice()));

    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let ftp = reserved.local_addr()?;
    let passive = TcpListener::bind("127.0.0.1:0").await?;
    let passive_port = passive.local_addr()?.port();
    let update = json!({
        "enable": true,
        "listenIp": "127.0.0.1",
        "port": ftp.port(),
        "passiveStart": passive_port,
        "passiveEnd": passive_port,
        "idleTimeout": 60,
        "connectionTimeout": 5
    });
    let before_preview = store.versions("ftp")?.len();
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            http(admin, Method::POST, PREVIEW, token, Some(&update))
                .await?
                .0,
            expected
        );
    }
    for (input, expected) in [
        (json!({"listenIp":"192.0.2.1"}), StatusCode::BAD_REQUEST),
        (json!({"passiveStart":2000}), StatusCode::BAD_REQUEST),
        (json!({"users":[]}), StatusCode::BAD_REQUEST),
        (
            json!({"listenIp":"x".repeat(4096)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(
            http(admin, Method::POST, PREVIEW, Some(&write), Some(&input))
                .await?
                .0,
            expected
        );
    }
    let mut preview = update.clone();
    preview["idleTimeout"] = json!(0);
    preview["connectionTimeout"] = json!(0);
    let (status, headers, bytes) =
        http(admin, Method::POST, PREVIEW, Some(&write), Some(&preview)).await?;
    assert_eq!(status, StatusCode::OK, "preview of reserved ports");
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    preview["idleTimeout"] = json!(900);
    preview["connectionTimeout"] = json!(30);
    assert_eq!(serde_json::from_slice::<Value>(&bytes)?, preview);
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(original.as_slice()));
    assert_eq!(store.versions("ftp")?.len(), before_preview);
    drop(reserved);

    let (status, headers, _) =
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let (status, bytes) = get(admin, SETTINGS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    let desired: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(desired["enable"], true);
    assert_eq!(desired["port"], ftp.port());
    assert_eq!(desired["passiveStart"], passive_port);
    assert_eq!(desired["passiveEnd"], passive_port);
    assert_eq!(desired["idleTimeout"], 60);
    assert_eq!(desired["connectionTimeout"], 5);
    assert_eq!(desired["users"][0]["password"], "********");
    assert_eq!(desired["status"]["running"], false);

    let raw = store.load_raw("ftp")?.context("staged FTP config")?;
    let persisted: Value = serde_json::from_slice(&raw)?;
    assert_eq!(persisted["users"], users);
    let (status, headers, _) =
        http(admin, Method::PUT, SETTINGS, Some(&write), Some(&update)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ftp")?.as_deref(), Some(raw.as_slice()));
    let versions = store.versions("ftp")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("ftp", &versions[0].id)?, original);

    fgate.kill().await?;
    let (mut fgate, admin, _stderr) = start(&directory).await?;
    timeout(DEADLINE, async {
        loop {
            let (_, bytes) = get(admin, "/api/ftp/status", Some(&read)).await?;
            let status: Value = serde_json::from_slice(&bytes)?;
            if status["running"] == true {
                assert_eq!(status["listen"], ftp.to_string());
                break Ok::<_, anyhow::Error>(());
            }
            assert!(status.get("lastError").is_none(), "{status}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let mut control = BufReader::new(timeout(DEADLINE, TcpStream::connect(ftp)).await??);
    reply(&mut control, "220 ").await?;
    send(&mut control, "USER local\r\n", "331 ").await?;
    send(&mut control, "PASS Fixture-local-FTP\r\n", "230 ").await?;
    // Keep the port reserved through the process restart, so the new admin
    // listener cannot take it while binding its own ephemeral port.
    drop(passive);
    let reply = send(&mut control, "EPSV\r\n", "229 ").await?;
    let port: u16 = reply.split('|').nth(3).context("EPSV port")?.parse()?;
    assert_eq!(port, passive_port);
    fgate.kill().await?;
    Ok(())
}
