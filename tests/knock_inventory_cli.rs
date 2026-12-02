#![cfg(feature = "mod-knock")]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    net::TcpStream,
    process::{Child, ChildStderr, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const RULES: &str = "/api/knock/rules";
const STATUS: &str = "/api/knock/status";

async fn start(store: &ConfigStore) -> Result<(Child, SocketAddr, Lines<BufReader<ChildStderr>>)> {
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
    Ok((child, address, lines))
}

async fn request(
    admin: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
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
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = sender
            .send_request(builder.body(Empty::<Bytes>::new())?)
            .await?;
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
async fn knock_inventory_is_opt_in_scoped_and_read_only() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-knock$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["knock".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "knock-reader", "knock:read")?;
    let write = token(&tokens, "knock-writer", "knock:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin, _logs) = start(&store).await?;
    let (status, schema) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(schema["paths"][RULES].is_null());
    child.kill().await?;

    store.save(
        "knock",
        &json!({
            "settings": {"port": 0, "allowList": ["192.0.2.8"]},
            "rules": [{
                "key": "fixture-policy", "name": "Example policy", "enable": true,
                "ports": [{"proto":"tcp", "port": 1234}],
                "encKey": "fixture-excluded-encryption",
                "hmacKey": "fixture-excluded-hmac",
                "user": "fixture-excluded-user",
                "identities": [{
                    "id": "fixture-excluded-id",
                    "name": "fixture-excluded-identity",
                    "encKey": "fixture-excluded-identity-encryption",
                    "hmacKey": "fixture-excluded-identity-hmac"
                }]
            }]
        }),
    )?;
    let original = store.load_raw("knock")?;
    let (mut child, admin, _logs) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, RULES, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, RULES, Some(&other)).await?.0,
        StatusCode::FORBIDDEN
    );
    for bearer in [&read, &write] {
        let (status, rules) = request(admin, Method::GET, RULES, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rules[0]["name"], "Example policy");
        assert_eq!(rules[0]["identityCount"], 1);
        assert!(!rules.to_string().contains("fixture-excluded"));
        assert!(!rules.to_string().contains("encKey"));
        assert!(!rules.to_string().contains("hmacKey"));
    }

    let (status, settings) =
        request(admin, Method::GET, "/api/knock/settings", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["allowListCount"], 1);
    assert!(!settings.to_string().contains("192.0.2.8"));
    let (status, inventory) = request(admin, Method::GET, STATUS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inventory["runtimeActive"], false);
    assert_eq!(inventory["enabledRules"], 1);

    let (_, schema) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(schema["paths"][RULES]["get"].is_object());
    assert!(schema["paths"][RULES]["post"].is_null());
    for path in [
        "/api/knock/rules/{key}/secrets",
        "/api/knock/grants",
        "/api/knock/firewall/rules",
    ] {
        assert!(schema["paths"][path].is_null());
    }
    assert_eq!(store.load_raw("knock")?, original);
    child.kill().await?;
    Ok(())
}

#[cfg(feature = "mod-protoroute")]
async fn wait_for_udp_listener(admin: SocketAddr, bearer: &str) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            let (code, status) = request(admin, Method::GET, STATUS, Some(bearer)).await?;
            assert_eq!(code, StatusCode::OK);
            if status["udpListening"] == true {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("knock UDP listener did not become ready")?
}

#[cfg(feature = "mod-protoroute")]
async fn wait_for_udp_rejection(
    logs: &mut Lines<BufReader<ChildStderr>>,
    reason: &str,
) -> Result<()> {
    timeout(DEADLINE, async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("fg_knock:")
                && line
                    .split_ascii_whitespace()
                    .filter_map(|field| field.strip_prefix("reason="))
                    .any(|tag| tag.trim_matches('"') == reason)
            {
                return Ok(());
            }
        }
        anyhow::bail!("receiver exited before logging {reason}")
    })
    .await
    .with_context(|| format!("receiver did not log {reason}"))?
}

#[cfg(feature = "mod-protoroute")]
#[tokio::test]
async fn directory_receiver_admits_only_the_requested_port_until_expiry() -> Result<()> {
    use fg_knock::{Access, HmacType, Proto, client::generate_key, spa};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
    };

    const UDP_LEASE_SECONDS: u32 = 2;
    // The TCP assertion observes a live grant with a separate HTTP request.
    // Keep that lease longer than the request deadline.
    const TCP_LEASE_SECONDS: u32 = 30;
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-knock$321"))?;
    let tokens = TokenManager::open(store.clone(), ["knock".into()], std::time::Instant::now())?;
    let read = token(&tokens, "knock-reader", "knock:read")?;
    drop(tokens);
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let first = TcpListener::bind("127.0.0.1:0").await?;
    let second = TcpListener::bind("127.0.0.1:0").await?;
    let receiver = TcpListener::bind("127.0.0.1:0").await?;
    let a = first.local_addr()?;
    let b = second.local_addr()?;
    let spa_address = receiver.local_addr()?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let address = udp.local_addr()?;
    let enc = generate_key(32);
    let mac = generate_key(64);
    let credential = spa::Key::from_base64(&enc, &mac, HmacType::Sha256)
        .map_err(|error| anyhow::anyhow!("fixture key: {error:?}"))?;
    store.save("knock", &json!({
        "settings":{"runtimeEnable":true,"autoFirewall":false,"port":address.port()},
        "rules":[{"enable":true,"key":"admit","name":"Fixture grants","user":"fixture","requireAddr":true,
            "timeout":TCP_LEASE_SECONDS,"maxTimeout":TCP_LEASE_SECONDS,
            "ports":[format!("tcp/{}",a.port()),format!("tcp/{}",b.port())],"encKey":enc,"hmacKey":mac}]
    }))?;
    store.save("protoroute", &json!({"rules":[{
        "key":"relay","name":"Fixture relay","enable":true,"knock":"admit",
        "listenAddress":"127.0.0.1","protocols":["tcp4"],"listenPorts":format!("{},{}",a.port(),b.port()),
        "targetAddresses":["127.0.0.1"],"targetPorts":upstream.local_addr()?.port().to_string(),
        "routes":[{"name":"fixture HTTP","protocol":"http","targetAddresses":["127.0.0.1"],"targetPort":upstream.local_addr()?.port()}]
    },{
        "key":"spa","name":"Fixture SPA receiver","enable":true,
        "listenAddress":"127.0.0.1","protocols":["tcp4"],"listenPorts":spa_address.port().to_string(),
        "routes":[{"name":"fixture SPA","protocol":"spa"}]
    }]}))?;
    drop((first, second, receiver, udp));
    let (mut child, admin, mut logs) = start(&store).await?;
    wait_for_udp_listener(admin, &read).await?;
    let closed = |addr| async move {
        let mut stream = TcpStream::connect(addr).await?;
        let read = timeout(DEADLINE, stream.read(&mut [0])).await?;
        assert_eq!(read?, 0);
        Ok::<_, anyhow::Error>(())
    };
    closed(a).await?;
    // Managed receivers exclude the launch second from their replay window.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let sender = UdpSocket::bind("127.0.0.1:0").await?;
    let mut message = spa::Message {
        rand: String::new(),
        user: "unrecognized".into(),
        timestamp: OffsetDateTime::now_utc().unix_timestamp(),
        version: "3.0.0".into(),
        msg_type: spa::MsgType::ClientTimeoutAccess,
        addr: Some(a.ip()),
        access: vec![Access::new(Proto::Tcp, a.port())],
        nat: None,
        server_auth: None,
        client_timeout: Some(UDP_LEASE_SECONDS),
        digest: String::new(),
    };
    let encode = |message: &spa::Message| {
        spa::encode_random(message, &credential)
            .map_err(|error| anyhow::anyhow!("fixture packet: {error:?}"))
    };
    sender.send_to(&encode(&message)?, address).await?;
    wait_for_udp_rejection(&mut logs, "user-mismatch").await?;
    assert_eq!(
        request(admin, Method::GET, STATUS, Some(&read)).await?.1["grants"],
        0
    );
    message.user = "fixture".into();
    let packet = encode(&message)?;
    sender.send_to(&packet, address).await?;
    timeout(DEADLINE, async {
        loop {
            if request(admin, Method::GET, STATUS, Some(&read)).await?.1["grants"] == 1 {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    closed(b).await?;
    let mut client = TcpStream::connect(a).await?;
    let frame = b"GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n";
    client.write_all(frame).await?;
    let (mut backend, _) = timeout(DEADLINE, upstream.accept()).await??;
    let mut forwarded = vec![0; frame.len()];
    timeout(DEADLINE, backend.read_exact(&mut forwarded)).await??;
    assert_eq!(forwarded, frame);
    tokio::time::sleep(Duration::from_secs(UDP_LEASE_SECONDS.into())).await;
    sender.send_to(&packet, address).await?;
    wait_for_udp_rejection(&mut logs, "replay").await?;
    closed(a).await?;
    message.timestamp = OffsetDateTime::now_utc().unix_timestamp();
    message.msg_type = spa::MsgType::Access;
    message.client_timeout = None;
    // Stable test entropy keeps this fixture's TCP protocol classification
    // independent of the encrypted packet's randomized wire prefix.
    let mut tcp_packet = spa::encode(&message, &credential, &[0xa5; 16])
        .map_err(|error| anyhow::anyhow!("fixture packet: {error:?}"))?;
    let mut spa_client = TcpStream::connect(spa_address).await?;
    tcp_packet.push(b'\n');
    spa_client.write_all(&tcp_packet).await?;
    assert_eq!(timeout(DEADLINE, spa_client.read(&mut [0])).await??, 0);
    assert_eq!(
        request(admin, Method::GET, STATUS, Some(&read)).await?.1["grants"],
        1
    );
    child.kill().await?;
    let (mut restarted, admin, mut logs) = start(&store).await?;
    wait_for_udp_listener(admin, &read).await?;
    sender.send_to(&packet, address).await?;
    wait_for_udp_rejection(&mut logs, "before-start").await?;
    assert_eq!(
        request(admin, Method::GET, STATUS, Some(&read)).await?.1["grants"],
        0
    );
    closed(a).await?;
    restarted.kill().await?;
    Ok(())
}
