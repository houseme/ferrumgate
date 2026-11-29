#![cfg(all(unix, feature = "mod-wol"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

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
    net::{TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const DEVICES: &str = "/api/wol/devices";
const WAKE: &str = "/api/wol/devices/012345abcdef/wake";
const SETTINGS: &str = "/api/system/settings";

async fn call(
    admin: SocketAddr,
    method: Method,
    path: &str,
    credentials: Option<(header::HeaderName, &str)>,
    body: Bytes,
) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(admin).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONNECTION, "close");
        if let Some((name, value)) = credentials {
            request = request.header(name, value);
        }
        if !body.is_empty() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let answer = sender.send_request(request.body(Full::new(body))?).await?;
        let status = answer.status();
        let bytes = answer.into_body().collect().await?.to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Ok((status, body))
    })
    .await?
}

async fn update_policy(admin: SocketAddr, cookie: &str, restricted: bool) -> Result<()> {
    let (status, response) = call(
        admin,
        Method::PUT,
        SETTINGS,
        Some((header::COOKIE, cookie)),
        Bytes::from(json!({ "restrictOutbound": restricted }).to_string()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{response:?}");
    assert_eq!(response["restrictOutbound"], restricted);
    Ok(())
}

#[tokio::test]
async fn configured_unicast_wake_is_scoped_and_follows_live_outbound_policy() -> Result<()> {
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({ "restrictOutbound": true }))?;
    store.save(
        "wol",
        &json!({
            "settings": { "bemfa": { "enable": true, "uid": "fixture-private-bemfa-uid" } },
            "devices": [
                {
                    "key": "012345abcdef", "name": "loopback fixture",
                    "macs": ["02:01:02:03:04:05"],
                    "broadcastIps": [peer.local_addr()?.to_string()],
                    "repeat": 2,
                    "agentToken": "fixture-private-agent-token",
                    "shutdownHttp": {
                        "url": "https://fixture.invalid/fixture-private-uri",
                        "headers": ["X-Key: fixture-private-header"]
                    }
                }, {
                    "key": "112345abcdef", "name": "automatic broadcast fixture",
                    "macs": ["02:01:02:03:04:05"]
                }, {
                    "key": "212345abcdef", "name": "disabled fixture",
                    "enable": false, "macs": ["02:01:02:03:04:05"],
                    "broadcastIps": [peer.local_addr()?.to_string()]
                }
            ],
        }),
    )?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-wol$123"))?;
    accounts.change_credentials("Fixture-wol$123", "operator", "Local-wol$Fixture123")?;
    let session = accounts
        .login("operator", "Local-wol$Fixture123")?
        .context("fixture admin session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let manager = TokenManager::open(store, ["wol".into()], Instant::now())?;
    let token_for = |scope: &str| -> Result<String> {
        let (_, token) = manager.create(
            TokenInput {
                name: format!("fixture-{scope}"),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?;
        Ok(format!("Bearer {token}"))
    };
    let reader = token_for("wol:read")?;
    let writer = token_for("wol:write")?;
    drop(manager);

    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut output = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        while let Some(line) = output.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
                    .context("management address")?
                    .parse::<SocketAddr>()
                    .map_err(anyhow::Error::from);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;

    assert_eq!(
        call(admin, Method::GET, DEVICES, None, Bytes::new())
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let read = Some((header::AUTHORIZATION, reader.as_str()));
    let write = Some((header::AUTHORIZATION, writer.as_str()));
    let (status, views) = call(admin, Method::GET, DEVICES, read.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(views[0]["wakeAvailable"], true);
    assert_eq!(views[1]["wakeAvailable"], false);
    assert_eq!(views[2]["enable"], false);
    assert_eq!(views[2]["wakeAvailable"], false);
    let (_, settings) = call(
        admin,
        Method::GET,
        "/api/wol/settings",
        read.clone(),
        Bytes::new(),
    )
    .await?;
    for encoded in [views.to_string(), settings.to_string()] {
        assert!(!encoded.contains("fixture-private"), "{encoded}");
    }
    assert_eq!(settings["outboundRestricted"], true);

    for credentials in [read, write.clone()] {
        assert_eq!(
            call(admin, Method::POST, WAKE, credentials, Bytes::new())
                .await?
                .0,
            StatusCode::FORBIDDEN
        );
    }
    assert!(
        timeout(Duration::from_millis(80), peer.recv_from(&mut [0; 102]))
            .await
            .is_err()
    );

    update_policy(admin, &cookie, false).await?;
    for key in ["112345abcdef", "212345abcdef"] {
        assert_eq!(
            call(
                admin,
                Method::POST,
                &format!("/api/wol/devices/{key}/wake"),
                write.clone(),
                Bytes::new(),
            )
            .await?
            .0,
            StatusCode::CONFLICT
        );
    }
    let (status, wake) = call(admin, Method::POST, WAKE, write.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wake["packetsSent"], 2);
    let expected = fg_wol::magic::magic_packet([2, 1, 2, 3, 4, 5]);
    for _ in 0..2 {
        let mut packet = [0; 103];
        let (length, _) = timeout(DEADLINE, peer.recv_from(&mut packet)).await??;
        assert_eq!(&packet[..length], &expected);
    }

    update_policy(admin, &cookie, true).await?;
    assert_eq!(
        call(admin, Method::POST, WAKE, write, Bytes::new())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(
        timeout(Duration::from_millis(80), peer.recv_from(&mut [0; 102]))
            .await
            .is_err()
    );
    fgate.kill().await?;
    Ok(())
}
