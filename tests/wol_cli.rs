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
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const DEVICES: &str = "/api/wol/devices";
const GROUP: &str = "/api/wol/devices-group";
const NAME: &str = "/api/wol/devices/012345abcdef/name";
const REMARK: &str = "/api/wol/devices/012345abcdef/remark";
const READINESS: &str = "/api/wol/devices/012345abcdef/readiness";
const STATUS: &str = "/api/wol/devices/012345abcdef/status";
const WAKE: &str = "/api/wol/devices/012345abcdef/wake";
const SETTINGS: &str = "/api/system/settings";

async fn call(
    admin: SocketAddr,
    method: Method,
    path: &str,
    credentials: Option<(header::HeaderName, &str)>,
    body: Bytes,
) -> Result<(StatusCode, Value, Option<header::HeaderValue>)> {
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
        let activation = answer.headers().get("x-ferrumgate-activation").cloned();
        let bytes = answer.into_body().collect().await?.to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Ok((status, body, activation))
    })
    .await?
}

async fn update_policy(admin: SocketAddr, cookie: &str, restricted: bool) -> Result<()> {
    let (status, response, _) = call(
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
    let status_peer = TcpListener::bind("127.0.0.1:0").await?;
    let closing_peer = TcpListener::bind("127.0.0.1:0").await?;
    let check_addr = status_peer.local_addr()?.to_string();
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({ "restrictOutbound": true }))?;
    store.save(
        "wol",
        &json!({
            "settings": { "bemfa": { "enable": true, "uid": "fixture-private-bemfa-uid" } },
            "devices": [
                {
                    "key": "012345abcdef", "name": "loopback fixture", "remark": "shift A",
                    "macs": ["02:01:02:03:04:05"],
                    "broadcastIps": [peer.local_addr()?.to_string()],
                    "repeat": 2,
                    "checkAddr": check_addr,
                    "agentToken": "fixture-private-agent-token",
                    "shutdownHttp": {
                        "url": "https://fixture.invalid/fixture-private-uri",
                        "headers": ["X-Key: fixture-private-header"]
                    }
                }, {
                    "key": "112345abcdef", "name": "automatic broadcast fixture",
                    "macs": ["02:01:02:03:04:05"], "checkAddr": "localhost:5678"
                }, {
                    "key": "212345abcdef", "name": "disabled fixture",
                    "enable": false, "macs": ["02:01:02:03:04:05"],
                    "checkAddr": check_addr,
                    "broadcastIps": [peer.local_addr()?.to_string()]
                }, {
                    "key": "312345abcdef", "name": "closed port fixture",
                    "checkAddr": closing_peer.local_addr()?.to_string()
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
    let manager = TokenManager::open(store.clone(), ["wol".into()], Instant::now())?;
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
    let (status, views, _) = call(admin, Method::GET, DEVICES, read.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(views[0]["wakeAvailable"], true);
    assert_eq!(views[0]["remark"], "shift A");
    assert_eq!(views[1]["wakeAvailable"], false);
    assert_eq!(views[2]["enable"], false);
    assert_eq!(views[2]["wakeAvailable"], false);
    assert_eq!(
        call(admin, Method::GET, READINESS, None, Bytes::new())
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, readiness, _) =
        call(admin, Method::GET, READINESS, read.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        readiness,
        json!({"enable":true,"wakeAvailable":true,"outboundRestricted":true,"ready":false})
    );
    assert_eq!(
        call(
            admin,
            Method::GET,
            "/api/wol/devices/missing/readiness",
            read.clone(),
            Bytes::new()
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    let (_, settings, _) = call(
        admin,
        Method::GET,
        "/api/wol/settings",
        read.clone(),
        Bytes::new(),
    )
    .await?;
    for encoded in [views.to_string(), settings.to_string()] {
        assert!(!encoded.contains("fixture-private"), "{encoded}");
        assert!(!encoded.contains(&check_addr), "{encoded}");
    }
    assert_eq!(settings["outboundRestricted"], true);
    for (credentials, expected_status) in [
        (None, StatusCode::UNAUTHORIZED),
        (read.clone(), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            call(admin, Method::POST, STATUS, credentials, Bytes::new())
                .await?
                .0,
            expected_status
        );
    }
    let (status, blocked, _) =
        call(admin, Method::POST, STATUS, write.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        blocked,
        json!({"status":"unknown","reason":"outboundRestricted"})
    );
    assert!(
        timeout(Duration::from_millis(50), status_peer.accept())
            .await
            .is_err()
    );

    let prior = store.load_raw("wol")?.context("fixture wol.json")?;
    let group = Bytes::from(
        json!({
            "keys": ["012345abcdef", "212345abcdef"], "group": "  staging  "
        })
        .to_string(),
    );
    assert_eq!(
        call(admin, Method::PUT, GROUP, read.clone(), group.clone())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let invalid = Bytes::from(
        json!({
            "keys": ["012345abcdef", "absent"], "group": "must not save"
        })
        .to_string(),
    );
    assert_eq!(
        call(admin, Method::PUT, GROUP, write.clone(), invalid)
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(store.load_raw("wol")?.as_deref(), Some(prior.as_slice()));

    let (status, update, activation) =
        call(admin, Method::PUT, GROUP, write.clone(), group).await?;
    assert_eq!(status, StatusCode::OK, "{update}");
    assert_eq!(update, json!({"updated": 2}));
    assert_eq!(
        activation.as_ref().and_then(|value| value.to_str().ok()),
        Some("restart")
    );
    let mut expected: fg_wol::model::FileConfig = serde_json::from_slice(&prior)?;
    expected.devices[0].group = "staging".to_owned();
    expected.devices[2].group = "staging".to_owned();
    let new_bytes = store.load_raw("wol")?.context("updated fixture wol.json")?;
    let actual: fg_wol::model::FileConfig = serde_json::from_slice(&new_bytes)?;
    assert_eq!(actual, expected);

    let version_count = store.versions("wol")?.len();
    let name = "值班设备";
    let proposal = json!({ "name": format!("  {name}  ") });
    for (access, path, payload, expected_status) in [
        (None, NAME, proposal.clone(), StatusCode::UNAUTHORIZED),
        (read.clone(), NAME, proposal.clone(), StatusCode::FORBIDDEN),
        (
            write.clone(),
            "/api/wol/devices/missing/name",
            proposal.clone(),
            StatusCode::NOT_FOUND,
        ),
        (
            write.clone(),
            NAME,
            json!({"name": "  "}),
            StatusCode::BAD_REQUEST,
        ),
        (
            write.clone(),
            NAME,
            json!({"name": "line\nbreak"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            write.clone(),
            NAME,
            json!({"name": "甲".repeat(129)}),
            StatusCode::BAD_REQUEST,
        ),
        (
            write.clone(),
            NAME,
            json!({"name":name,"enable":false}),
            StatusCode::BAD_REQUEST,
        ),
        (
            write.clone(),
            NAME,
            json!({"name":"x".repeat(1024)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let (status, body, activation) = call(
            admin,
            Method::PUT,
            path,
            access,
            Bytes::from(payload.to_string()),
        )
        .await?;
        assert_eq!(status, expected_status, "{body}");
        assert!(activation.is_none());
    }
    assert_eq!(
        store.load_raw("wol")?.as_deref(),
        Some(new_bytes.as_slice())
    );
    assert_eq!(store.versions("wol")?.len(), version_count);

    let payload = Bytes::from(proposal.to_string());
    for expected_activation in [Some("restart"), None] {
        let (status, body, activation) =
            call(admin, Method::PUT, NAME, write.clone(), payload.clone()).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"ok": true}));
        assert_eq!(
            activation.as_ref().and_then(|value| value.to_str().ok()),
            expected_activation
        );
    }
    expected.devices[0].name = name.to_owned();
    let staged = store.load_raw("wol")?.context("renamed fixture device")?;
    assert_eq!(
        serde_json::from_slice::<fg_wol::model::FileConfig>(&staged)?,
        expected
    );
    let versions = store.versions("wol")?;
    assert_eq!(versions.len(), version_count + 1);
    assert_eq!(store.read_version("wol", &versions[0].id)?, new_bytes);

    let remark = "检查电源";
    let remark_payload = json!({"remark":format!("  {remark}  ")});
    for (access, payload, expected_status) in [
        (None, remark_payload.clone(), StatusCode::UNAUTHORIZED),
        (read.clone(), remark_payload.clone(), StatusCode::FORBIDDEN),
        (
            write.clone(),
            json!({"remark":"a\tb"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            write.clone(),
            json!({"remark":"甲".repeat(513)}),
            StatusCode::BAD_REQUEST,
        ),
        (
            write.clone(),
            json!({"remark":remark,"enable":false}),
            StatusCode::BAD_REQUEST,
        ),
        (
            write.clone(),
            json!({"remark":"x".repeat(4096)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let (status, body, activation) = call(
            admin,
            Method::PUT,
            REMARK,
            access,
            Bytes::from(payload.to_string()),
        )
        .await?;
        assert_eq!(status, expected_status, "{body}");
        assert!(activation.is_none());
    }
    assert_eq!(store.load_raw("wol")?.as_deref(), Some(staged.as_slice()));
    assert_eq!(store.versions("wol")?.len(), versions.len());

    let payload = Bytes::from(remark_payload.to_string());
    for expected_activation in [Some("restart"), None] {
        let (status, body, activation) =
            call(admin, Method::PUT, REMARK, write.clone(), payload.clone()).await?;
        assert_eq!((status, body), (StatusCode::OK, json!({"ok": true})));
        assert_eq!(
            activation.as_ref().and_then(|value| value.to_str().ok()),
            expected_activation
        );
    }
    let saved = store.load_raw("wol")?.context("updated device remark")?;
    let mut expected_json: Value = serde_json::from_slice(&staged)?;
    expected_json["devices"][0]["remark"] = remark.into();
    assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected_json);
    let remark_versions = store.versions("wol")?;
    assert_eq!(remark_versions.len(), versions.len() + 1);
    assert_eq!(store.read_version("wol", &remark_versions[0].id)?, staged);

    let (_, active, _) = call(admin, Method::GET, DEVICES, read.clone(), Bytes::new()).await?;
    assert_eq!(
        active, views,
        "display edits must leave the running inventory and wake plans unchanged"
    );

    for credentials in [read.clone(), write.clone()] {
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
    let (status, response, _) = call(
        admin,
        Method::POST,
        &format!("{STATUS}?target=127.0.0.1:1"),
        write.clone(),
        Bytes::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    let (status, response, _) = call(
        admin,
        Method::POST,
        STATUS,
        write.clone(),
        Bytes::from_static(b"{}"),
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{response}");
    assert!(
        timeout(Duration::from_millis(50), status_peer.accept())
            .await
            .is_err()
    );
    for (key, expected) in [
        ("012345abcdef", json!({"status":"reachable"})),
        (
            "112345abcdef",
            json!({"status":"unknown","reason":"noEligibleEndpoint"}),
        ),
        (
            "212345abcdef",
            json!({"status":"unknown","reason":"disabled"}),
        ),
    ] {
        let path = format!("/api/wol/devices/{key}/status");
        let (status, result, _) =
            call(admin, Method::POST, &path, write.clone(), Bytes::new()).await?;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result, expected);
    }
    drop(closing_peer);
    let (status, result, _) = call(
        admin,
        Method::POST,
        "/api/wol/devices/312345abcdef/status",
        write.clone(),
        Bytes::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result, json!({"status":"unreachable"}));
    let (mut stream, _) = timeout(DEADLINE, status_peer.accept()).await??;
    assert_eq!(timeout(DEADLINE, stream.read(&mut [0; 1])).await??, 0);
    assert!(
        timeout(Duration::from_millis(50), status_peer.accept())
            .await
            .is_err()
    );
    assert_eq!(
        call(
            admin,
            Method::POST,
            "/api/wol/devices/missing/status",
            write.clone(),
            Bytes::new()
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, readiness, _) =
        call(admin, Method::GET, READINESS, read.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(readiness["ready"], true);
    assert_eq!(readiness["lastReachability"]["status"], "reachable");
    assert!(
        readiness["lastReachability"]["ageSeconds"]
            .as_u64()
            .is_some_and(|age| age < 30)
    );
    assert!(!readiness.to_string().contains(&check_addr));
    assert!(
        timeout(Duration::from_millis(50), status_peer.accept())
            .await
            .is_err()
    );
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
    let (status, wake, _) = call(admin, Method::POST, WAKE, write.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wake["packetsSent"], 2);
    let expected = fg_wol::magic::magic_packet([2, 1, 2, 3, 4, 5]);
    for _ in 0..2 {
        let mut packet = [0; 103];
        let (length, _) = timeout(DEADLINE, peer.recv_from(&mut packet)).await??;
        assert_eq!(&packet[..length], &expected);
    }

    update_policy(admin, &cookie, true).await?;
    let (status, readiness, _) =
        call(admin, Method::GET, READINESS, read.clone(), Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(readiness["lastReachability"].is_null());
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
    update_policy(admin, &cookie, false).await?;
    let (status, readiness, _) = call(admin, Method::GET, READINESS, read, Bytes::new()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(readiness["ready"], true);
    assert!(readiness["lastReachability"].is_null());
    fgate.kill().await?;
    Ok(())
}
