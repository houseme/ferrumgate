#![cfg(all(unix, feature = "mod-ftp"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Bytes, header};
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

async fn get(address: SocketAddr, path: &str, token: Option<&str>) -> Result<(StatusCode, Bytes)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::get(path)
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

    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(&directory)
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
