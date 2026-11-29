#![cfg(all(unix, feature = "mod-webdav"))]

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
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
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
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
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
async fn webdav_directory_configuration_serves_shared_users_and_drains() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("private");
    let store = ConfigStore::open(&directory)?;
    let password = "Fixture-WebDAV-credential";
    let users = json!({"users": [{
        "name": "shared", "password": bcrypt::hash(password, 4)?,
        "root": temporary.path(), "readOnly": true
    }]});
    store.save("fileusers", &users)?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Admin-WebDAV-fixture$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-webdav-tests"
        }),
    )?;
    std::fs::write(temporary.path().join("visible.txt"), "fixture file")?;
    std::fs::write(directory.join("protected.txt"), "protected fixture")?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let dav = reserved.local_addr()?;
    store.save(
        "webdav",
        &json!({"enable": true, "port": dav.port(), "sharedUsers": true}),
    )?;
    let tokens = TokenManager::open(store, ["webdav".into(), "fileusers".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "webdav-reader".into(),
            scopes: vec!["webdav:read".into(), "fileusers:read".into()],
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
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        while let Some(line) = stderr.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|entry| entry.strip_prefix("listen="))
                    .context("management address")?
                    .parse::<SocketAddr>()
                    .map_err(anyhow::Error::from);
            }
        }
        anyhow::bail!("fgate did not start management")
    })
    .await??;

    let bearer = format!("Bearer {token}");
    let status_path = "/api/webdav/status";
    assert_eq!(
        call(admin, Method::GET, status_path, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    timeout(DEADLINE, async {
        loop {
            let (code, body) = call(admin, Method::GET, status_path, Some(&bearer)).await?;
            assert_eq!(code, StatusCode::OK);
            let status: Value = serde_json::from_slice(&body)?;
            if status["running"] == true {
                assert_eq!(status["listen"], dav.to_string());
                return Ok::<(), anyhow::Error>(());
            }
            assert!(status.get("lastError").is_none(), "{status}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let (code, body) = call(admin, Method::GET, "/api/fileusers", Some(&bearer)).await?;
    assert_eq!(code, StatusCode::OK);
    let view: Value = serde_json::from_slice(&body)?;
    assert_eq!(view["users"][0]["name"], "shared");
    assert_eq!(view["users"][0]["password"], "********");
    assert_eq!(view["users"][0]["services"], json!(["webdav"]));

    assert_eq!(
        call(dav, Method::GET, "/visible.txt", None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    // The fixture's shared username and password encoded for HTTP Basic.
    let credentials = "Basic c2hhcmVkOkZpeHR1cmUtV2ViREFWLWNyZWRlbnRpYWw=";
    let (code, content) = call(dav, Method::GET, "/visible.txt", Some(credentials)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(content, "fixture file");
    let code = call(
        dav,
        Method::GET,
        "/private/protected.txt",
        Some(credentials),
    )
    .await?
    .0;
    assert!(matches!(
        code,
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ));
    assert_eq!(
        call(dav, Method::PUT, "/forbidden.txt", Some(credentials))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );

    assert!(
        Command::new("kill")
            .args([
                "-TERM",
                &fgate.id().context("fgate process id")?.to_string()
            ])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, fgate.wait()).await??.success());
    assert!(TcpStream::connect(dav).await.is_err());
    Ok(())
}
