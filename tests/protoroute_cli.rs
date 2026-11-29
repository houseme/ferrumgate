#![cfg(all(unix, feature = "mod-protoroute"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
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
const RULES: &str = "/api/protoroute/rules";

async fn read_rules(address: SocketAddr, token: Option<&str>) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::get(RULES)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = sender
            .send_request(request.body(Empty::<Bytes>::new())?)
            .await?;
        let status = response.status();
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok((status, serde_json::from_slice(&bytes)?))
    })
    .await?
}

#[tokio::test]
async fn directory_protocol_router_relays_with_read_scope_and_stops_on_drain() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-protoroute$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-protoroute"
        }),
    )?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let relay = reserved.local_addr()?;
    store.save(
        "protoroute",
        &json!({"rules": [{
            "key": "012345abcdef", "name": "fixture rule", "enable": true,
            "protocols": ["tcp4"], "listenAddress": "127.0.0.1",
            "listenPorts": relay.port().to_string(),
            "routes": [{
                "name": "fixture HTTP route", "protocol": "http", "domains": ["app.test"],
                "targetAddresses": ["127.0.0.1"], "targetPort": backend.local_addr()?.port()
            }]
        }]}),
    )?;
    let manager = TokenManager::open(store, ["protoroute".into()], Instant::now())?;
    let (_, token) = manager.create(
        TokenInput {
            name: "routing-reader".into(),
            scopes: vec!["protoroute:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(manager);
    drop(reserved);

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
            if line.starts_with("Error:") {
                anyhow::bail!("fgate startup failed: {line}");
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    assert_eq!(read_rules(admin, None).await?.0, StatusCode::UNAUTHORIZED);
    timeout(DEADLINE, async {
        loop {
            let (status, value) = read_rules(admin, Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            if value[0]["listening"] == true {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;

    let mut client = TcpStream::connect(relay).await?;
    let request = b"GET /fixture HTTP/1.1\r\nHost: app.test\r\n\r\n";
    client.write_all(request).await?;
    let (mut upstream, _) = timeout(DEADLINE, backend.accept()).await??;
    let mut received = vec![0; request.len()];
    timeout(DEADLINE, upstream.read_exact(&mut received)).await??;
    assert_eq!(received.as_slice(), request);
    upstream.write_all(b"fixture reply").await?;
    let mut reply = [0; 13];
    timeout(DEADLINE, client.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"fixture reply");
    let (_, rules) = read_rules(admin, Some(&token)).await?;
    assert_eq!(rules[0]["routeHits"][0], 1);

    let pid = fgate.id().context("fgate pid")?.to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await?
            .success()
    );
    // Hold both sockets open so the configured module must cancel the relay
    // within the root management drain window.
    assert!(
        timeout(Duration::from_secs(4), fgate.wait())
            .await??
            .success()
    );
    assert_eq!(timeout(DEADLINE, client.read(&mut [0u8; 1])).await??, 0);
    assert!(TcpStream::connect(relay).await.is_err());
    Ok(())
}
