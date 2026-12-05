#![cfg(all(unix, feature = "mod-stun"))]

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
use fg_stun::stun::message::{self, MAX_MESSAGE_SIZE};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    time::{sleep, timeout},
};

const DEADLINE: Duration = Duration::from_secs(10);
const RULES: &str = "/api/stun/rules";
const SETTINGS: &str = "/api/system/settings";
const METRICS: &str = "/api/metrics";
const SELFCHECK: &str = "/api/system/selfcheck";

async fn start(store_dir: &std::path::Path) -> Result<(Child, SocketAddr)> {
    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(store_dir)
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
    Ok((fgate, admin))
}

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

async fn await_mapping(admin: SocketAddr, bearer: &str, mapping: Option<&str>) -> Result<Value> {
    timeout(DEADLINE, async {
        loop {
            let (status, response) = call(
                admin,
                Method::GET,
                RULES,
                Some((header::AUTHORIZATION, bearer)),
                Bytes::new(),
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "{response:?}");
            let status = &response[0]["status"];
            if status["publicAddr"].as_str() == mapping
                && (mapping.is_some() || status["state"] == "stopped")
            {
                return Ok::<_, anyhow::Error>(status.clone());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

async fn await_gateway_mapping(admin: SocketAddr, bearer: &str, state: &str) -> Result<Value> {
    timeout(DEADLINE, async {
        loop {
            let (status, rules) = call(
                admin,
                Method::GET,
                RULES,
                Some((header::AUTHORIZATION, bearer)),
                Bytes::new(),
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "{rules:?}");
            let mapping = &rules[0]["status"]["gatewayMapping"];
            if mapping["state"] == state {
                return Ok(mapping.clone());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}

async fn scrape(admin: SocketAddr, bearer: &str) -> Result<String> {
    let (code, body) = call(
        admin,
        Method::GET,
        METRICS,
        Some((header::AUTHORIZATION, bearer)),
        Bytes::new(),
    )
    .await?;
    assert_eq!(code, StatusCode::OK, "{body:?}");
    Ok(body.as_str().context("Prometheus text")?.to_owned())
}

async fn assert_stun_selfcheck(admin: SocketAddr, cookie: &str, count: &str) -> Result<()> {
    let (status, response) = call(
        admin,
        Method::POST,
        SELFCHECK,
        Some((header::COOKIE, cookie)),
        Bytes::new(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{response:?}");
    let results = response["results"]
        .as_array()
        .context("system self-check results")?;
    assert!(results.contains(&json!({
        "id": "stun.module",
        "status": "ok",
        "params": {"enable": "true"},
    })));
    assert!(results.contains(&json!({
        "id": "stun.rules",
        "status": "info",
        "params": {"channels": count, "ready": count},
    })));
    Ok(())
}

#[tokio::test]
async fn directory_tcp_stun_uses_its_outbound_source_and_follows_live_policy() -> Result<()> {
    let peer = TcpListener::bind("127.0.0.1:0").await?;
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({ "restrictOutbound": true }))?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-stun$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-stun-tcp-tests",
        }),
    )?;
    store.save(
        "stun",
        &json!({
            "settings": {"enable": true},
            "rules": [{
                "key": "012345abcdef", "name": "loopback TCP", "enable": true,
                "protocol": "tcp", "bind": {"mode": "ip", "ip": "127.0.0.1"},
                "localPort": 0, "stunServers": [peer.local_addr()?.to_string()],
                "heartbeatInterval": 20000, "disableCheck": true, "disableForward": true,
            }]
        }),
    )?;
    let (accounts, _) = AccountManager::open(store.clone(), None)?;
    let session = accounts
        .login("operator", "Fixture-stun$123")?
        .context("fixture admin session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let manager = TokenManager::open(store, ["stun".into()], Instant::now())?;
    let (_, token) = manager.create(
        TokenInput {
            name: "fixture".into(),
            scopes: vec!["stun:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(manager);
    let bearer = format!("Bearer {token}");
    let (mut fgate, admin) = start(directory.path()).await?;
    await_mapping(admin, &bearer, None).await?;
    assert!(
        timeout(Duration::from_millis(100), peer.accept())
            .await
            .is_err()
    );

    for _ in 0..2 {
        update_policy(admin, &cookie, false).await?;
        let (mut stream, source) = timeout(DEADLINE, peer.accept()).await??;
        assert_eq!(source.ip(), "127.0.0.1".parse::<std::net::IpAddr>()?);
        let mut request = [0; message::HEADER_LEN];
        timeout(DEADLINE, stream.read_exact(&mut request)).await??;
        let tx = message::message_tx_id(&request).context("TCP binding request")?;
        let response = message::encode_binding_response(tx, source);
        timeout(DEADLINE, stream.write_all(&response)).await??;
        let mapped = source.to_string();
        let observed = await_mapping(admin, &bearer, Some(&mapped)).await?;
        assert_eq!(observed["lastBindingAt"], observed["since"]);
        assert!(observed["lastBindingAt"].is_string());
        let age = observed["lastBindingAgeMs"]
            .as_u64()
            .context("binding age")?;
        sleep(Duration::from_millis(50)).await;
        let (status, rules) = call(
            admin,
            Method::GET,
            RULES,
            Some((header::AUTHORIZATION, &bearer)),
            Bytes::new(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rules[0]["protocol"], "tcp");
        assert_eq!(rules[0]["status"]["localAddr"], mapped);
        assert_eq!(rules[0]["status"]["publicAddr"], mapped);
        assert_eq!(
            rules[0]["status"]["lastBindingAt"],
            observed["lastBindingAt"]
        );
        let later_age = rules[0]["status"]["lastBindingAgeMs"]
            .as_u64()
            .context("later binding age")?;
        assert!(later_age.saturating_sub(age) >= 50);

        update_policy(admin, &cookie, true).await?;
        let stopped = await_mapping(admin, &bearer, None).await?;
        assert!(stopped.get("lastBindingAt").is_none());
        assert!(stopped.get("lastBindingAgeMs").is_none());
        assert_eq!(timeout(DEADLINE, stream.read(&mut [0])).await??, 0);
        assert!(
            timeout(Duration::from_millis(100), peer.accept())
                .await
                .is_err()
        );
    }
    fgate.kill().await?;
    Ok(())
}

#[tokio::test]
async fn explicit_stun_peers_follow_live_outbound_policy() -> Result<()> {
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let gateway = UdpSocket::bind("127.0.0.1:0").await?;
    let gateway_addr = gateway.local_addr()?;
    let gateway_task = tokio::spawn(async move {
        let mut wire = [0; 16];
        while let Ok((len, peer)) = gateway.recv_from(&mut wire).await {
            let mut reply = vec![0, wire[1] | 0x80, 0, 0, 0, 0, 0, 1];
            match &wire[..len] {
                [0, 0] => reply.extend_from_slice(&[198, 51, 100, 42]),
                [0, 1, 0, 0, internal_high, internal_low, ..] if len == 12 => {
                    reply.extend_from_slice(&[*internal_high, *internal_low]);
                    let deleting = wire[8..12] == [0; 4];
                    reply.extend_from_slice(&if deleting { 0u16 } else { 4002 }.to_be_bytes());
                    reply.extend_from_slice(&if deleting { 0u32 } else { 60 }.to_be_bytes());
                }
                _ => continue,
            }
            gateway.send_to(&reply, peer).await?;
        }
        Ok::<_, std::io::Error>(())
    });
    let target = UdpSocket::bind("127.0.0.1:0").await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_535];
        while let Ok((received, source)) = target.recv_from(&mut buffer).await {
            target.send_to(&buffer[..received], source).await?;
        }
        Ok::<_, std::io::Error>(())
    });
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({ "restrictOutbound": true }))?;
    store.save(
        "stun",
        &json!({
            "settings": {"enable": true, "stunServers": [peer.local_addr()?.to_string()]},
            "rules": [{
                "key": "012345abcdef", "name": "loopback fixture", "enable": true,
                "protocol": "udp", "bind": {"mode": "ip", "ip": "127.0.0.1"},
                "useGlobalServers": true, "heartbeatInterval": 500,
                "disableCheck": true, "disableForward": false,
                "natpmp": true, "natpmpGateway": gateway_addr.to_string(),
                "targetAddresses": ["127.0.0.1"], "targetPort": target_port, "maxConnections": 1,
                "udpSessionTimeout": 1, "access": {"enable": true, "whitelist": ["127.0.0.1"]},
            }],
        }),
    )?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-stun$123"))?;
    accounts.change_credentials("Fixture-stun$123", "operator", "Local-stun$Fixture123")?;
    let session = accounts
        .login("operator", "Local-stun$Fixture123")?
        .context("fixture admin session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let manager = TokenManager::open(store, ["stun".into(), "metrics".into()], Instant::now())?;
    let (_, token) = manager.create(
        TokenInput {
            name: "stun-reader".into(),
            scopes: vec!["stun:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let bearer = format!("Bearer {token}");
    let (_, metrics_token) = manager.create(
        TokenInput {
            name: "metrics-reader".into(),
            scopes: vec!["metrics:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let metrics_bearer = format!("Bearer {metrics_token}");
    drop(manager);

    let (mut fgate, admin) = start(directory.path()).await?;
    assert_eq!(
        call(admin, Method::GET, RULES, None, Bytes::new()).await?.0,
        StatusCode::UNAUTHORIZED
    );
    await_mapping(admin, &bearer, None).await?;
    assert!(await_gateway_mapping(admin, &bearer, "stopped").await?["externalPort"].is_null());
    assert_eq!(
        call(
            admin,
            Method::GET,
            METRICS,
            Some((header::AUTHORIZATION, &bearer)),
            Bytes::new(),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN,
    );
    let blocked_metrics = scrape(admin, &metrics_bearer).await?;
    assert!(blocked_metrics.contains("ferrumgate_uptime_seconds"));
    assert!(!blocked_metrics.contains("ferrumgate_stun_up"));
    assert_eq!(
        call(
            admin,
            Method::POST,
            SELFCHECK,
            Some((header::AUTHORIZATION, &metrics_bearer)),
            Bytes::new(),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN,
    );
    assert_stun_selfcheck(admin, &cookie, "0").await?;
    let mut packet = [0; MAX_MESSAGE_SIZE];
    assert!(
        timeout(Duration::from_millis(250), peer.recv_from(&mut packet))
            .await
            .is_err()
    );

    update_policy(admin, &cookie, false).await?;
    let (length, source) = timeout(DEADLINE, peer.recv_from(&mut packet)).await??;
    let tx = message::message_tx_id(&packet[..length]).context("expected STUN transaction")?;
    let mapping = "198.51.100.42:4001";
    peer.send_to(
        &message::encode_binding_response(tx, mapping.parse()?),
        source,
    )
    .await?;
    let first_binding = await_mapping(admin, &bearer, Some(mapping)).await?;
    assert!(first_binding["lastBindingAt"].is_string());
    assert!(first_binding["lastBindingAgeMs"].is_u64());
    assert_eq!(first_binding["lastBindingAt"], first_binding["since"]);
    let lease = await_gateway_mapping(admin, &bearer, "active").await?;
    assert_eq!(lease["backend"], "natpmp");
    assert_eq!(lease["externalPort"], 4002);
    assert!(lease["expiresAt"].is_string());
    let first = UdpSocket::bind("127.0.0.1:0").await?;
    let second = UdpSocket::bind("127.0.0.1:0").await?;
    let payload = vec![0x42; 4096];
    let mut app_reply = [0; 4096];
    first.send_to(&payload, source).await?;
    let (size, return_peer) = timeout(DEADLINE, first.recv_from(&mut app_reply)).await??;
    assert_eq!(return_peer, source);
    assert_eq!(&app_reply[..size], &payload);
    second.send_to(&payload, source).await?;
    assert!(
        timeout(Duration::from_millis(100), second.recv_from(&mut app_reply))
            .await
            .is_err()
    );

    // Forwarding and the next STUN transaction share the exposed socket.
    let (length, next_source) = timeout(DEADLINE, peer.recv_from(&mut packet)).await??;
    let tx = message::message_tx_id(&packet[..length]).context("expected STUN heartbeat")?;
    assert_eq!(next_source, source);
    peer.send_to(
        &message::encode_binding_response(tx, mapping.parse()?),
        source,
    )
    .await?;
    timeout(DEADLINE, async {
        loop {
            let observed = await_mapping(admin, &bearer, Some(mapping)).await?;
            assert_eq!(observed["since"], first_binding["since"]);
            assert!(observed["lastBindingAt"].is_string());
            if observed["lastBindingAt"] != first_binding["lastBindingAt"] {
                assert!(observed["lastBindingAgeMs"].is_u64());
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let (size, return_peer) = timeout(DEADLINE, async {
        loop {
            second.send_to(&payload, source).await?;
            if let Ok(reply) =
                timeout(Duration::from_millis(100), second.recv_from(&mut app_reply)).await
            {
                return reply;
            }
        }
    })
    .await??;
    assert_eq!(return_peer, source);
    assert_eq!(&app_reply[..size], &payload);
    let live_metrics = scrape(admin, &metrics_bearer).await?;
    assert!(live_metrics.contains("ferrumgate_stun_up{rule=\"012345abcdef\"} 1\n"));
    assert!(live_metrics.contains("ferrumgate_stun_connections_total{rule=\"012345abcdef\"} 2\n"));
    assert!(!live_metrics.contains(mapping));
    assert!(!live_metrics.contains("loopback fixture"));
    assert_stun_selfcheck(admin, &cookie, "1").await?;

    update_policy(admin, &cookie, true).await?;
    let stopped = await_mapping(admin, &bearer, None).await?;
    assert!(stopped.get("lastBindingAt").is_none());
    assert!(stopped.get("lastBindingAgeMs").is_none());
    assert!(await_gateway_mapping(admin, &bearer, "stopped").await?["expiresAt"].is_null());
    UdpSocket::bind(source).await?;
    target_task.abort();
    assert!(
        !scrape(admin, &metrics_bearer)
            .await?
            .contains("ferrumgate_stun_up")
    );
    assert_stun_selfcheck(admin, &cookie, "0").await?;
    while peer.try_recv_from(&mut packet).is_ok() {}
    assert!(
        timeout(Duration::from_millis(650), peer.recv_from(&mut packet))
            .await
            .is_err()
    );
    let pid = fgate.id().context("fgate pid")?.to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await?
            .success()
    );
    assert!(
        timeout(Duration::from_secs(4), fgate.wait())
            .await??
            .success()
    );
    gateway_task.abort();
    Ok(())
}

#[tokio::test]
async fn natpmp_renews_the_granted_port_before_its_short_lease_expires() -> Result<()> {
    use tokio::sync::mpsc;

    const GRANTED_PORT: u16 = 40_001;
    const LEASE_SECS: u32 = 8;
    let stun = UdpSocket::bind("127.0.0.1:0").await?;
    let stun_addr = stun.local_addr()?;
    let stun_peer = tokio::spawn(async move {
        let mut wire = [0; MAX_MESSAGE_SIZE];
        let public = "203.0.113.20:44000".parse()?;
        while let Ok((len, peer)) = stun.recv_from(&mut wire).await {
            let tx = message::message_tx_id(&wire[..len]).context("fixture binding request")?;
            stun.send_to(&message::encode_binding_response(tx, public), peer)
                .await?;
        }
        Ok::<(), anyhow::Error>(())
    });
    let gateway = UdpSocket::bind("127.0.0.1:0").await?;
    let gateway_addr = gateway.local_addr()?;
    let (requests, mut received) = mpsc::channel(8);
    let gateway_peer = tokio::spawn(async move {
        let mut wire = [0; 16];
        let mut attempts = 0;
        while let Ok((len, peer)) = gateway.recv_from(&mut wire).await {
            let response = match &wire[..len] {
                // Different from the STUN address, so the initial port selection
                // must be made by this gateway instead of using the outer port.
                [0, 0] => vec![0, 0x80, 0, 0, 0, 0, 0, 1, 192, 0, 2, 20],
                [0, 1, 0, 0, internal_high, internal_low, ph, pl, a, b, c, d] => {
                    let port = u16::from_be_bytes([*ph, *pl]);
                    let lifetime = u32::from_be_bytes([*a, *b, *c, *d]);
                    requests.try_send((port, lifetime, Instant::now()))?;
                    if lifetime > 0 {
                        attempts += 1;
                    }
                    if lifetime > 0 && attempts == 2 {
                        gateway.send_to(&[0, 0x81, 0, 3, 0, 0, 0, 1], peer).await?;
                        continue;
                    }
                    let port = match (lifetime, port, attempts) {
                        (0, _, _) => 0,
                        (_, 0, 1) => GRANTED_PORT,
                        (_, 0, _) => GRANTED_PORT + 1,
                        _ => port,
                    };
                    let mut reply = vec![0, 0x81, 0, 0, 0, 0, 0, 1, *internal_high, *internal_low];
                    reply.extend_from_slice(&port.to_be_bytes());
                    reply.extend_from_slice(
                        &if lifetime == 0 { 0 } else { LEASE_SECS }.to_be_bytes(),
                    );
                    reply
                }
                _ => continue,
            };
            gateway.send_to(&response, peer).await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "stun",
        &json!({
            "settings": {"enable": true, "stunServers": [stun_addr.to_string()]},
            "rules": [{
                "key": "012345abcdef", "name": "short lease fixture", "enable": true,
                "protocol": "udp", "bind": {"mode": "ip", "ip": "127.0.0.1"},
                "useGlobalServers": true, "heartbeatInterval": 500,
                "disableCheck": true, "disableForward": true,
                "natpmp": true, "natpmpGateway": gateway_addr.to_string(),
            }],
        }),
    )?;
    AccountManager::open(store.clone(), Some("Fixture-stun$123"))?;
    let manager = TokenManager::open(store, ["stun".into()], Instant::now())?;
    let (_, token) = manager.create(
        TokenInput {
            name: "fixture".into(),
            scopes: vec!["stun:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(manager);
    let bearer = format!("Bearer {token}");
    let (mut fgate, admin) = start(directory.path()).await?;
    let initial = await_gateway_mapping(admin, &bearer, "active").await?;
    assert_eq!(initial["externalPort"], GRANTED_PORT);
    let remaining = initial["leaseRemainingMs"]
        .as_u64()
        .context("observed lease duration")?;
    let next_attempt = initial["nextAttemptInMs"]
        .as_u64()
        .context("observed renewal schedule")?;
    assert!((1..=u64::from(LEASE_SECS) * 1_000).contains(&remaining));
    assert!((1..remaining).contains(&next_attempt));
    let (port, lifetime, started) = timeout(DEADLINE, received.recv())
        .await?
        .context("initial mapping")?;
    assert_eq!(port, 0);
    assert!(lifetime > 0);

    let retrying = await_gateway_mapping(admin, &bearer, "renewalRetry")
        .await
        .context("gateway should expose the temporary renewal failure")?;
    assert_eq!(retrying["expiresAt"], initial["expiresAt"]);
    assert_eq!(retrying["externalPort"], GRANTED_PORT);
    assert!(
        retrying["leaseRemainingMs"]
            .as_u64()
            .is_some_and(|ms| ms < remaining)
    );
    assert!(
        retrying["nextAttemptInMs"]
            .as_u64()
            .is_some_and(|ms| ms <= u64::from(LEASE_SECS) * 500)
    );
    let renewed = await_gateway_mapping(admin, &bearer, "active")
        .await
        .context("gateway should recover during the original lease")?;
    assert_eq!(renewed["externalPort"], GRANTED_PORT);
    assert_ne!(renewed["expiresAt"], initial["expiresAt"]);
    for attempt in ["failed renewal", "successful retry"] {
        let (port, lifetime, requested_at) =
            timeout(DEADLINE, received.recv()).await?.context(attempt)?;
        assert_eq!(port, GRANTED_PORT, "{attempt}");
        assert!(lifetime > 0);
        assert!(
            requested_at.duration_since(started) < Duration::from_secs(u64::from(LEASE_SECS)),
            "{attempt}"
        );
    }

    let pid = fgate.id().context("fgate pid")?.to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await?
            .success()
    );
    assert!(
        timeout(Duration::from_secs(4), fgate.wait())
            .await??
            .success()
    );
    let (port, lifetime, _) = timeout(DEADLINE, received.recv())
        .await?
        .context("lease cleanup")?;
    assert_eq!((port, lifetime), (GRANTED_PORT, 0));
    stun_peer.abort();
    gateway_peer.abort();
    Ok(())
}

#[cfg(feature = "mod-ddns")]
#[tokio::test]
async fn changed_stun_mapping_syncs_ddns_variables_by_key_and_name() -> Result<()> {
    use std::convert::Infallible;

    use hyper::{Response, server::conn::http1, service::service_fn};
    use tokio::{net::TcpListener, sync::mpsc};

    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let callback = TcpListener::bind("127.0.0.1:0").await?;
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Fixture-stun$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-stun-ddns-tests",
        }),
    )?;
    store.save(
        "stun",
        &json!({
            "settings": {"enable": true, "stunServers": [peer.local_addr()?.to_string()]},
            "rules": [{
                "key": "012345abcdef", "name": "loopback_fixture", "enable": true,
                "protocol": "udp", "bind": {"mode": "ip", "ip": "127.0.0.1"},
                "useGlobalServers": true, "heartbeatInterval": 500,
                "disableCheck": true, "disableForward": true,
            }],
        }),
    )?;
    store.save(
        "ddns",
        &json!({
            "settings": {"enable": true},
            "tasks": [{
                "key": "112345abcdef", "name": "loopback DDNS callback", "enable": true,
                "provider": "callback",
                "credentials": {"extra": {
                    "url": format!("http://{}/update?value={{ip}}", callback.local_addr()?),
                }},
                "records": [{
                    "key": "212345abcdef", "enable": true, "typ": "TXT", "zone": "example.test",
                    "value": "{STUN_loopback_fixture_IP}|{STUN_012345abcdef_PORT}|{STUN_loopback_fixture_ADDR}",
                }],
            }],
        }),
    )?;

    let (_fgate, _) = start(directory.path()).await?;
    let mut packet = [0; MAX_MESSAGE_SIZE];
    for mapping in ["198.51.100.42:4001", "198.51.100.43:4002"] {
        let (len, source) = timeout(DEADLINE, peer.recv_from(&mut packet)).await??;
        let tx = message::message_tx_id(&packet[..len]).context("expected STUN transaction")?;
        peer.send_to(
            &message::encode_binding_response(tx, mapping.parse()?),
            source,
        )
        .await?;
    }

    // The scheduled first DDNS round starts after ten seconds. A mapping
    // change must push the new value immediately through the real provider.
    let target = timeout(Duration::from_secs(4), async {
        let (stream, _) = callback.accept().await?;
        let (observed, mut request) = mpsc::channel(1);
        http1::Builder::new()
            .keep_alive(false)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |request: Request<hyper::body::Incoming>| {
                    let _ = observed.try_send(request.uri().to_string());
                    std::future::ready(Ok::<_, Infallible>(Response::new(Full::new(Bytes::new()))))
                }),
            )
            .await?;
        request.recv().await.context("expected DDNS request")
    })
    .await??;
    assert_eq!(
        target,
        "/update?value=198.51.100.43%7C4002%7C198.51.100.43%3A4002"
    );
    Ok(())
}
