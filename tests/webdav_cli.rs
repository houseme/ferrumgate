#![cfg(all(unix, feature = "mod-webdav"))]

use std::{
    net::SocketAddr,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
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

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
    let (status, _, bytes) = request(address, method, path, authorization, None).await?;
    Ok((status, bytes))
}

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    authorization: Option<&str>,
    json: Option<&Value>,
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
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        let body = if let Some(value) = json {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(value)?)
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

async fn start(directory: &Path) -> Result<(Child, SocketAddr)> {
    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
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
    Ok((fgate, admin))
}

async fn stop(child: &mut Child) -> Result<()> {
    assert!(
        Command::new("kill")
            .args([
                "-TERM",
                &child.id().context("fgate process id")?.to_string()
            ])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    Ok(())
}

async fn wait_for_listener(admin: SocketAddr, target: SocketAddr, bearer: &str) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            let (code, body) = call(admin, Method::GET, "/api/webdav/status", Some(bearer)).await?;
            assert_eq!(code, StatusCode::OK);
            let status: Value = serde_json::from_slice(&body)?;
            if status["running"] == true {
                assert_eq!(status["listen"], target.to_string());
                return Ok::<(), anyhow::Error>(());
            }
            assert!(status.get("lastError").is_none(), "{status}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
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
    let reserved_next = TcpListener::bind("127.0.0.1:0").await?;
    let next = reserved_next.local_addr()?;
    let local_password = bcrypt::hash("fixture-local-only", 4)?;
    store.save(
        "webdav",
        &json!({
            "enable": true, "port": dav.port(), "sharedUsers": true,
            "users": [{"name": "local", "root": temporary.path(),
                "readOnly": true, "password": local_password}]
        }),
    )?;
    let tokens = TokenManager::open(
        store.clone(),
        ["webdav".into(), "fileusers".into()],
        Instant::now(),
    )?;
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
    let (_, writer) = tokens.create(
        TokenInput {
            name: "webdav-settings-writer".into(),
            scopes: vec!["webdav:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    drop(reserved);

    let (mut fgate, admin) = start(&directory).await?;
    let bearer = format!("Bearer {token}");
    let writer = format!("Bearer {writer}");
    let status_path = "/api/webdav/status";
    assert_eq!(
        call(admin, Method::GET, status_path, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    wait_for_listener(admin, dav, &bearer).await?;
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

    let settings_path = "/api/webdav/settings";
    let before = store.load_raw("webdav")?.context("WebDAV settings")?;
    for (credential, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(bearer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                settings_path,
                credential,
                Some(&json!({"enable": false}))
            )
            .await?
            .0,
            status,
        );
    }
    for invalid in [
        json!({"listenIp": "0.0.0.0"}),
        json!({"port": 0}),
        json!({"tls": true}),
        json!({"sharedUsers": false}),
        json!({"users":[]}),
    ] {
        assert_eq!(
            request(
                admin,
                Method::PUT,
                settings_path,
                Some(&writer),
                Some(&invalid)
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        store.load_raw("webdav")?.as_deref(),
        Some(before.as_slice())
    );
    assert!(store.versions("webdav")?.is_empty());
    let (status, body) = call(admin, Method::GET, settings_path, Some(&bearer)).await?;
    assert_eq!(status, StatusCode::OK);
    let mut desired: Value = serde_json::from_slice(&body)?;
    assert_eq!(desired["users"][0]["password"], "********");
    desired["port"] = next.port().into();
    let (status, headers, body) = request(
        admin,
        Method::PUT,
        settings_path,
        Some(&writer),
        Some(&desired),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let staged: Value = serde_json::from_slice(&body)?;
    assert_eq!(staged["users"][0]["password"], "********");
    assert_eq!(staged["port"], next.port());
    assert_eq!(staged["status"]["listen"], dav.to_string());
    let persisted = store.load_raw("webdav")?.context("staged settings")?;
    let persisted: Value = serde_json::from_slice(&persisted)?;
    assert_eq!(persisted["users"][0]["password"], local_password);
    let versions = store.versions("webdav")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("webdav", &versions[0].id)?, before);
    let (status, headers, _) = request(
        admin,
        Method::PUT,
        settings_path,
        Some(&writer),
        Some(&staged),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("webdav")?.len(), 1);
    assert_eq!(
        call(dav, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::OK
    );

    stop(&mut fgate).await?;
    assert!(TcpStream::connect(dav).await.is_err());
    drop(reserved_next);
    let (mut restarted, admin) = start(&directory).await?;
    wait_for_listener(admin, next, &bearer).await?;
    assert_eq!(
        call(next, Method::GET, "/visible.txt", Some(credentials))
            .await?
            .0,
        StatusCode::OK
    );
    stop(&mut restarted).await?;
    Ok(())
}
