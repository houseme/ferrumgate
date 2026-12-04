#![cfg(feature = "mod-webterminal")]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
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
const CONNECTIONS: &str = "/api/webterminal/connections";
const HOST_KEY_CHECK: &str = "/api/webterminal/security/host-key-check/012345abcdef";
const SFTP_CHECK: &str = "/api/webterminal/security/sftp-check/012345abcdef";
const SFTP_DIRECTORY_CHECK: &str = "/api/webterminal/security/sftp-directory-check/012345abcdef";
const SFTP_DIRECTORY_LIST: &str = "/api/webterminal/security/sftp-directory-list/012345abcdef";
const SFTP_FILE_STAT: &str = "/api/webterminal/security/sftp-file-stat/012345abcdef";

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
    request_with_auth(
        admin,
        method,
        path,
        token.map(|token| (header::AUTHORIZATION, format!("Bearer {token}"))),
    )
    .await
}

async fn request_with_auth(
    admin: SocketAddr,
    method: Method,
    path: &str,
    auth: Option<(header::HeaderName, String)>,
) -> Result<(StatusCode, Value)> {
    request_with_body(admin, method, path, auth, Bytes::new()).await
}

async fn request_with_body(
    admin: SocketAddr,
    method: Method,
    path: &str,
    auth: Option<(header::HeaderName, String)>,
    body: Bytes,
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
        if let Some((name, value)) = auth {
            builder = builder.header(name, value);
        }
        if !body.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let response = sender.send_request(builder.body(Full::new(body))?).await?;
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

#[tokio::test]
async fn ssh_host_key_check_requires_admin_session_and_live_outbound_permission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-probe$321"))?;
    accounts.change_credentials("Fixture-probe$321", "operator", "Local-probe$321")?;
    let administrator = accounts
        .login("operator", "Local-probe$321")?
        .context("administrator session")?;
    accounts.add_readonly_user(&administrator.token, "viewer", "Local-observe$321")?;
    let viewer = accounts
        .login("viewer", "Local-observe$321")?
        .context("read-only session")?;
    let admin_cookie = format!("gately_token={}", administrator.token);
    let viewer_cookie = format!("gately_token={}", viewer.token);
    drop(accounts);
    let tokens = TokenManager::open(
        store.clone(),
        ["webterminal".into()],
        std::time::Instant::now(),
    )?;
    let scoped_writer = token(&tokens, "terminal-writer", "webterminal:write")?;
    drop(tokens);
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    store.save(
        "webterminal",
        &json!({
            "connections": [{
                "key": "012345abcdef",
                "kind": "ssh",
                "host": "127.0.0.1",
                "port": target.local_addr()?.port(),
                "username": "fixture-user",
                "auth": {"kind":"password", "password":"fixture-sftp-password"},
                "sftpDirectory": "/fixture-directory",
                "hostKey": {"keyType":"ed25519", "fingerprint": fingerprint}
            }, {
                "key": "012345abcde0",
                "kind": "ssh",
                "host": "127.0.0.1",
                "port": target.local_addr()?.port()
            }, {
                "key": "012345abcde1",
                "kind": "ssh",
                "host": "127.0.0.1",
                "port": target.local_addr()?.port(),
                "hostKey": {"keyType":"ed25519", "fingerprint": fingerprint},
                "proxy": {"kind":"socks5", "host":"127.0.0.1"}
            }]
        }),
    )?;
    let original = store.load_raw("webterminal")?;
    let (mut child, addr) = start(&store).await?;
    let (status, connections) = request_with_auth(
        addr,
        Method::GET,
        CONNECTIONS,
        Some((header::COOKIE, admin_cookie.clone())),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(connections[0]["sftpDirectoryConfigured"], true);
    assert_eq!(connections[1]["sftpDirectoryConfigured"], false);
    assert_eq!(connections[2]["sftpDirectoryConfigured"], false);
    assert!(!connections.to_string().contains("fixture-directory"));
    assert!(!connections.to_string().contains("fixture-sftp-password"));
    for path in [
        HOST_KEY_CHECK,
        SFTP_CHECK,
        SFTP_DIRECTORY_CHECK,
        SFTP_DIRECTORY_LIST,
        SFTP_FILE_STAT,
    ] {
        assert_eq!(
            request(addr, Method::POST, path, None).await?.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(addr, Method::POST, path, Some(&scoped_writer))
                .await?
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request_with_auth(
                addr,
                Method::POST,
                path,
                Some((header::COOKIE, viewer_cookie.clone())),
            )
            .await?
            .0,
            StatusCode::FORBIDDEN
        );
    }
    for key in ["012345abcde0", "012345abcde1", "012345abcde2"] {
        let path = format!("/api/webterminal/security/host-key-check/{key}");
        assert_eq!(
            request_with_auth(
                addr,
                Method::POST,
                &path,
                Some((header::COOKIE, admin_cookie.clone())),
            )
            .await?
            .0,
            StatusCode::NOT_FOUND
        );
    }
    let unexpected_query = format!("{SFTP_DIRECTORY_LIST}?path=%2Fignored");
    assert_eq!(
        request_with_auth(
            addr,
            Method::POST,
            &unexpected_query,
            Some((header::COOKIE, admin_cookie.clone())),
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    for (body, status) in [
        ("0", StatusCode::BAD_REQUEST),
        ("{}", StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        assert_eq!(
            request_with_body(
                addr,
                Method::POST,
                SFTP_DIRECTORY_LIST,
                Some((header::COOKIE, admin_cookie.clone())),
                Bytes::from_static(body.as_bytes()),
            )
            .await?
            .0,
            status
        );
    }
    let valid_file = Bytes::from_static(br#"{"name":"report.txt"}"#);
    let file_query = format!("{SFTP_FILE_STAT}?name=ignored");
    for (path, body, status) in [
        (
            file_query.as_str(),
            valid_file.clone(),
            StatusCode::BAD_REQUEST,
        ),
        (
            SFTP_FILE_STAT,
            Bytes::from_static(br#"{"name":"../report.txt"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            SFTP_FILE_STAT,
            Bytes::from_static(br#"{"name":"report.txt","host":"ignored"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            SFTP_FILE_STAT,
            Bytes::from(format!(r#"{{"name":"{}"}}"#, "a".repeat(1024))),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(
            request_with_body(
                addr,
                Method::POST,
                path,
                Some((header::COOKIE, admin_cookie.clone())),
                body,
            )
            .await?
            .0,
            status
        );
    }
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    for path in [
        HOST_KEY_CHECK,
        SFTP_CHECK,
        SFTP_DIRECTORY_CHECK,
        SFTP_DIRECTORY_LIST,
        SFTP_FILE_STAT,
    ] {
        let incoming = async {
            let (connection, _) = timeout(DEADLINE, target.accept()).await??;
            drop(connection);
            Ok::<_, anyhow::Error>(())
        };
        let ((), (status, error)) = tokio::try_join!(
            incoming,
            request_with_body(
                addr,
                Method::POST,
                path,
                Some((header::COOKIE, admin_cookie.clone())),
                if path == SFTP_FILE_STAT {
                    valid_file.clone()
                } else {
                    Bytes::new()
                },
            )
        )?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!error.to_string().contains(&fingerprint));
        assert!(!error.to_string().contains("fixture-sftp-password"));
        assert!(!error.to_string().contains("fixture-directory"));
        assert!(!error.to_string().contains("report.txt"));
    }
    assert_eq!(store.load_raw("webterminal")?, original);
    child.kill().await?;

    store.save("ferrumgate", &json!({ "restrictOutbound": true }))?;
    let (mut child, addr) = start(&store).await?;
    for path in [
        HOST_KEY_CHECK,
        SFTP_CHECK,
        SFTP_DIRECTORY_CHECK,
        SFTP_DIRECTORY_LIST,
        SFTP_FILE_STAT,
    ] {
        assert_eq!(
            request_with_body(
                addr,
                Method::POST,
                path,
                Some((header::COOKIE, admin_cookie.clone())),
                if path == SFTP_FILE_STAT {
                    valid_file.clone()
                } else {
                    Bytes::new()
                },
            )
            .await?
            .0,
            StatusCode::FORBIDDEN
        );
    }
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    child.kill().await?;
    Ok(())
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
async fn terminal_inventory_is_opt_in_scoped_and_never_exposes_credentials_or_sessions()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-inventory$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["webterminal".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "terminal-reader", "webterminal:read")?;
    let write = token(&tokens, "terminal-writer", "webterminal:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi["paths"][CONNECTIONS].is_null());
    child.kill().await?;

    let target = TcpListener::bind("127.0.0.1:0").await?;
    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    store.save(
        "webterminal",
        &json!({
            "settings": {"allowLocalShell":true},
            "connections": [{
                "key": "012345abcdef",
                "name": "Fixture target",
                "kind": "ssh",
                "host": "terminal.example.test",
                "username": "fixture-secret-user",
                "auth": {"kind":"key","pasted":"fixture-secret-key","keyFile":"fixture-secret-path", "passphrase":"fixture-secret-passphrase"},
                "proxy":{"kind":"http","host":"local.example.test","password":"fixture-secret-proxy"},
                "env":[["TOKEN","fixture-secret-env"]],
                "shortcuts":[{"name":"test","command":"fixture-secret-command"}]
            }, {
                "key": "012345abcde0",
                "kind": "ssh",
                "host": "127.0.0.1",
                "port": target.local_addr()?.port(),
                "username": "fixture-secret-user",
                "hostKey":{"keyType":"ed25519", "fingerprint": fingerprint},
                "auth":{"kind":"key", "keyFile":"fixture-secret-file-that-does-not-exist"}
            }, {
                "key": "012345abcde1",
                "kind": "ssh",
                "host": "127.0.0.1",
                "hostKey":{"fingerprint": fingerprint},
                "auth":{"kind":"preset", "preset":"fixture-secret-missing-preset"}
            }, {
                "key": "012345abcde2",
                "kind": "ssh",
                "host": "127.0.0.1",
                "hostKey":{"fingerprint": fingerprint},
                "auth":{"kind":"preset", "preset":"fedcba543210"}
            }, {
                "key": "012345abcde3",
                "kind": "ssh",
                "host": "127.0.0.1",
                "hostKey":{"fingerprint": format!("{fingerprint}=")}
            }, {
                "key": "012345abcde4",
                "kind": "telnet",
                "host": "127.0.0.1"
            }, {
                "key": "012345abcde5",
                "kind": "ssh",
                "enable": false,
                "host": "127.0.0.1"
            }],
            "credentials": [{"key":"fedcba543210","name":"Fixture preset","username":"fixture-secret-preset-user","password":"fixture-secret-password"}],
            "security":{"twoFaSecret":"fixture-secret-totp"}
        }),
    )?;
    let original = store.load_raw("webterminal")?;
    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, CONNECTIONS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, CONNECTIONS, Some(&other))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    for bearer in [&read, &write] {
        let (status, connections) = request(admin, Method::GET, CONNECTIONS, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(connections[0]["host"], "terminal.example.test");
        assert_eq!(connections[0]["port"], 22);
        assert_eq!(connections[0]["sshPrerequisites"], "missingHostKey");
        assert_eq!(connections[1]["sshPrerequisites"], "configured");
        assert_eq!(connections[2]["sshPrerequisites"], "invalidPreset");
        assert_eq!(connections[3]["sshPrerequisites"], "configured");
        assert_eq!(connections[4]["sshPrerequisites"], "invalidHostKey");
        assert_eq!(connections[5]["sshPrerequisites"], "unsupportedProtocol");
        assert_eq!(connections[6]["sshPrerequisites"], "disabled");
        assert!(!connections.to_string().contains("fixture-secret"));
        assert!(!connections.to_string().contains(&fingerprint));
        let (status, presets) = request(
            admin,
            Method::GET,
            "/api/webterminal/credentials",
            Some(bearer),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(presets[0]["name"], "Fixture preset");
        assert!(!presets.to_string().contains("fixture-secret"));
    }
    let (status, settings) =
        request(admin, Method::GET, "/api/webterminal/settings", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["allowLocalShell"], false);
    let (status, support) =
        request(admin, Method::GET, "/api/webterminal/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(support["sessionsAvailable"], false);
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err(),
        "checking stored SSH prerequisites opened a target connection"
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][CONNECTIONS]["get"].is_object());
    assert!(openapi["paths"][CONNECTIONS]["post"].is_null());
    assert!(openapi["paths"]["/api/webterminal/sessions"].is_null());
    assert!(
        request(
            admin,
            Method::POST,
            "/api/webterminal/sessions",
            Some(&write)
        )
        .await?
        .0
        .is_client_error()
    );
    assert_eq!(store.load_raw("webterminal")?, original);
    child.kill().await?;
    Ok(())
}
