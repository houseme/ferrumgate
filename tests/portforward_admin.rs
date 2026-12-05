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
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, ChildStderr, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const RULES: &str = "/api/portforward/rules";
const SETTINGS: &str = "/api/portforward/settings";
const UDP_SESSION_USAGE: &str = "x-ferrumgate-udp-session-usage";
const TCP_ACTIVE_CONNECTIONS: &str = "x-ferrumgate-tcp-active-connections";
const TCP_STARTUP_LISTENERS: &str = "x-ferrumgate-tcp-startup-listeners";
const UDP_STARTUP_LISTENERS: &str = "x-ferrumgate-udp-startup-listeners";
const GROUP: &str = "/api/portforward/rules-group";

#[cfg(unix)]
#[path = "portforward_admin/guarded.rs"]
mod guarded;

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let (status, body, _) = call_with_headers(address, method, path, token, body).await?;
    Ok((status, body))
}

async fn call_with_activation(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value, Option<String>)> {
    let (status, body, headers) = call_with_headers(address, method, path, token, body).await?;
    let activation = headers
        .get("x-ferrumgate-activation")
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()?;
    Ok((status, body, activation))
}

async fn call_with_headers(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value, HeaderMap)> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, address.to_string())
        .header(header::CONNECTION, "close");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = if let Some(body) = body {
        request = request.header(header::CONTENT_TYPE, "application/json");
        Bytes::from(serde_json::to_vec(&body)?)
    } else {
        Bytes::new()
    };
    exchange(address, request.body(Full::new(body))?).await
}

async fn exchange(
    address: SocketAddr,
    request: Request<Full<Bytes>>,
) -> Result<(StatusCode, Value, HeaderMap)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let response = sender.send_request(request).await?;
        let (metadata, body) = response.into_parts();
        let bytes = body.collect().await?.to_bytes();
        Ok((
            metadata.status,
            serde_json::from_slice(&bytes)?,
            metadata.headers,
        ))
    })
    .await?
}

async fn start_gateway(dir: &Path) -> Result<(Child, Lines<BufReader<ChildStderr>>, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(dir)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(address) = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
            {
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((child, lines, address))
}

#[cfg(unix)]
#[tokio::test]
async fn reordered_dual_transport_rules_reload_on_their_original_listeners() -> Result<()> {
    async fn tcp_relay(
        frontend: SocketAddr,
        backend: &TcpListener,
    ) -> Result<(TcpStream, TcpStream)> {
        let mut client = timeout(DEADLINE, TcpStream::connect(frontend)).await??;
        client.write_all(b"start").await?;
        let (mut origin, _) = timeout(DEADLINE, backend.accept()).await??;
        let mut message = [0; 5];
        timeout(DEADLINE, origin.read_exact(&mut message)).await??;
        assert_eq!(&message, b"start");
        Ok((client, origin))
    }

    async fn udp_relay(client: &UdpSocket, backend: &UdpSocket) -> Result<SocketAddr> {
        let mut message = [0; 6];
        client.send(b"start").await?;
        let (count, peer) = timeout(DEADLINE, backend.recv_from(&mut message)).await??;
        assert_eq!(&message[..count], b"start");
        backend.send_to(b"reply", peer).await?;
        let count = timeout(DEADLINE, client.recv(&mut message)).await??;
        assert_eq!(&message[..count], b"reply");
        Ok(peer)
    }

    async fn udp_client(frontend: SocketAddr) -> Result<UdpSocket> {
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        client.connect(frontend).await?;
        Ok(client)
    }

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-portforward-reorder$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-port-forwarding-reorder"
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["portforward".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "forwarding fixture".into(),
            scopes: vec!["portforward:read".into(), "portforward:write".into()],
            group: None,
            disabled: false,
            expires_at: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    let mut origins = Vec::new();
    for _ in 0..3 {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let udp = UdpSocket::bind(tcp.local_addr()?).await?;
        origins.push((tcp, udp));
    }
    let mut reservations = Vec::new();
    let mut frontends = Vec::new();
    let mut rules = Vec::new();
    for (key, (origin, _)) in ["first", "second"].into_iter().zip(&origins) {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let frontend = tcp.local_addr()?;
        let udp = UdpSocket::bind(frontend).await?;
        reservations.push((tcp, udp));
        frontends.push(frontend);
        rules.push(json!({
            "key": key,
            "name": key,
            "enable": true,
            "protocols": ["tcp", "udp"],
            "listen_address": "127.0.0.1",
            "listen_ports": frontend.port().to_string(),
            "target_addresses": [origin.local_addr()?.to_string()],
        }));
    }
    store.save("portforward", &json!({"rules": rules}))?;
    drop(reservations);
    let (mut child, mut logs, admin) = start_gateway(directory.path()).await?;
    let (mut tcp, mut origin) = tcp_relay(frontends[0], &origins[0].0).await?;
    let udp = udp_client(frontends[0]).await?;
    let original_peer = udp_relay(&udp, &origins[0].1).await?;

    assert_eq!(
        call_with_activation(
            admin,
            Method::PUT,
            "/api/portforward/rules-order",
            Some(&token),
            Some(json!({"keys": ["second", "first"]})),
        )
        .await?,
        (StatusCode::OK, json!({"ok": true}), None)
    );
    let (status, rules) = call(admin, Method::GET, RULES, Some(&token), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rules[0]["key"], "second");
    let mut first = rules[1].clone();
    first["target_addresses"] = json!([origins[2].0.local_addr()?.to_string()]);
    assert_eq!(
        call_with_activation(
            admin,
            Method::PUT,
            "/api/portforward/rules/first",
            Some(&token),
            Some(first.clone()),
        )
        .await?,
        (StatusCode::OK, first, Some("reload-or-restart".to_owned()))
    );
    assert!(
        Command::new("kill")
            .args(["-HUP", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok(());
            }
            if line.contains("configuration reload rejected") {
                anyhow::bail!("forwarding reload rejected after rule reorder: {line}");
            }
        }
        anyhow::bail!("fgate exited before forwarding reload")
    })
    .await??;

    tcp.write_all(b"stayed").await?;
    let mut message = [0; 6];
    timeout(DEADLINE, origin.read_exact(&mut message)).await??;
    assert_eq!(&message, b"stayed");
    assert_eq!(udp_relay(&udp, &origins[0].1).await?, original_peer);
    for (frontend, backend) in [(frontends[0], &origins[2]), (frontends[1], &origins[1])] {
        let _relay = tcp_relay(frontend, &backend.0).await?;
        udp_relay(&udp_client(frontend).await?, &backend.1).await?;
    }
    let (status, _, headers) =
        call_with_headers(admin, Method::GET, SETTINGS, Some(&token), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[TCP_STARTUP_LISTENERS], "2");
    assert_eq!(headers[UDP_STARTUP_LISTENERS], "2");
    assert_eq!(headers[UDP_SESSION_USAGE], "3/1024");

    child.kill().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_reload_adds_and_removes_one_loopback_udp_listener_with_the_live_session_pool()
-> Result<()> {
    async fn reload(
        child: &Child,
        logs: &mut Lines<BufReader<ChildStderr>>,
        expected: &str,
    ) -> Result<()> {
        assert!(
            Command::new("kill")
                .args(["-HUP", &child.id().context("fgate pid")?.to_string()])
                .status()
                .await?
                .success()
        );
        timeout(DEADLINE, async {
            while let Some(line) = logs.next_line().await? {
                if line.contains("configuration reloaded")
                    || line.contains("configuration reload rejected")
                {
                    anyhow::ensure!(line.contains(expected), "unexpected reload result: {line}");
                    return Ok(());
                }
            }
            anyhow::bail!("fgate exited before forwarding reload")
        })
        .await?
    }

    async fn relay(
        client: &UdpSocket,
        frontend: SocketAddr,
        backend: &UdpSocket,
    ) -> Result<SocketAddr> {
        let mut message = [0; 16];
        client.send_to(b"request", frontend).await?;
        let (count, peer) = timeout(DEADLINE, backend.recv_from(&mut message)).await??;
        assert_eq!(&message[..count], b"request");
        backend.send_to(b"reply", peer).await?;
        let (count, from) = timeout(DEADLINE, client.recv_from(&mut message)).await??;
        assert_eq!((&message[..count], from), (&b"reply"[..], frontend));
        Ok(peer)
    }

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-portforward-append$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-port-forwarding-append"
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["portforward".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "forwarding observer".into(),
            scopes: vec!["portforward:read".into()],
            group: None,
            disabled: false,
            expires_at: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    let initial_bind = UdpSocket::bind("127.0.0.1:0").await?;
    let initial = initial_bind.local_addr()?;
    let occupied = UdpSocket::bind("127.0.0.1:0").await?;
    let appended = occupied.local_addr()?;
    let unused = UdpSocket::bind("127.0.0.1:0").await?;
    let origins = [
        UdpSocket::bind("127.0.0.1:0").await?,
        UdpSocket::bind("127.0.0.1:0").await?,
    ];
    let rule = |key: &str, listener: SocketAddr, target: SocketAddr| {
        json!({
            "key": key,
            "enable": true,
            "protocols": ["udp"],
            "listen_address": "127.0.0.1",
            "listen_ports": listener.port().to_string(),
            "target_addresses": [target.to_string()],
        })
    };
    let save = |rules| {
        store.save(
            "portforward",
            &json!({
                "settings": {"max_udp_sessions": 3}, "rules": rules
            }),
        )
    };
    save(vec![rule("initial", initial, origins[0].local_addr()?)])?;
    drop(initial_bind);
    let (mut child, mut logs, admin) = start_gateway(directory.path()).await?;
    let first_client = UdpSocket::bind("127.0.0.1:0").await?;
    let first_peer = relay(&first_client, initial, &origins[0]).await?;

    let candidate = vec![
        rule("appended", appended, origins[1].local_addr()?),
        rule("initial", initial, origins[1].local_addr()?),
    ];
    save(candidate.clone())?;
    reload(&child, &mut logs, "bind candidate UDP listener").await?;
    let second_client = UdpSocket::bind("127.0.0.1:0").await?;
    relay(&second_client, initial, &origins[0]).await?;

    drop(occupied);
    reload(&child, &mut logs, "configuration reloaded").await?;
    assert_eq!(
        relay(&first_client, initial, &origins[0]).await?,
        first_peer
    );
    let third_client = UdpSocket::bind("127.0.0.1:0").await?;
    let third_peer = relay(&third_client, appended, &origins[1]).await?;
    let (status, _, headers) =
        call_with_headers(admin, Method::GET, SETTINGS, Some(&token), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[UDP_STARTUP_LISTENERS], "1");
    assert_eq!(headers[UDP_SESSION_USAGE], "3/3");
    let extra_client = UdpSocket::bind("127.0.0.1:0").await?;
    extra_client.send_to(b"excess", appended).await?;
    let mut message = [0; 16];
    assert!(
        timeout(
            Duration::from_millis(200),
            origins[1].recv_from(&mut message)
        )
        .await
        .is_err()
    );

    let mut additional = candidate.clone();
    let unused_address = unused.local_addr()?;
    drop(unused);
    additional.push(rule(
        "second-append",
        unused_address,
        origins[1].local_addr()?,
    ));
    save(additional)?;
    reload(
        &child,
        &mut logs,
        "changing the UDP listener topology requires restart",
    )
    .await?;
    assert_eq!(
        relay(&third_client, appended, &origins[1]).await?,
        third_peer
    );

    // Dropping a startup listener is forbidden even if the candidate keeps
    // just the same number of listeners that were present at startup.
    save(vec![candidate[0].clone()])?;
    reload(&child, &mut logs, "module settings require restart").await?;
    assert_eq!(
        relay(&first_client, initial, &origins[0]).await?,
        first_peer
    );
    assert_eq!(
        relay(&third_client, appended, &origins[1]).await?,
        third_peer
    );

    save(vec![candidate[1].clone()])?;
    reload(&child, &mut logs, "configuration reloaded").await?;
    let released = timeout(DEADLINE, async {
        loop {
            match UdpSocket::bind(appended).await {
                Ok(socket) => return Ok::<_, std::io::Error>(socket),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(error),
            }
        }
    })
    .await??;
    assert_eq!(
        relay(&first_client, initial, &origins[0]).await?,
        first_peer
    );
    let (status, _, headers) =
        call_with_headers(admin, Method::GET, SETTINGS, Some(&token), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[UDP_STARTUP_LISTENERS], "1");
    assert_eq!(headers[UDP_SESSION_USAGE], "2/3");

    drop(released);
    save(candidate)?;
    reload(&child, &mut logs, "configuration reloaded").await?;
    relay(&extra_client, appended, &origins[1]).await?;

    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().context("fgate pid")?.to_string()])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    let _released = UdpSocket::bind(appended).await?;
    Ok(())
}

#[tokio::test]
async fn portforward_admin_reads_saved_settings_and_groups_without_interrupting_a_live_relay()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-portforward$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-port-forwarding-tests"
        }),
    )?;
    let tokens = TokenManager::open(
        store.clone(),
        ["portforward".into(), "status".into()],
        Instant::now(),
    )?;
    let issue = |scope: &str| -> Result<String> {
        Ok(tokens
            .create(
                TokenInput {
                    name: scope.replace(':', "-"),
                    scopes: vec![scope.to_owned()],
                    group: None,
                    disabled: false,
                    expires_at: None,
                },
                OffsetDateTime::now_utc(),
            )?
            .1)
    };
    let read = issue("portforward:read")?;
    let write = issue("portforward:write")?;
    let unrelated = issue("status:read")?;
    drop(tokens);

    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let udp_backend = UdpSocket::bind(backend.local_addr()?).await?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let forwarding = reserved.local_addr()?;
    let reserved_udp = UdpSocket::bind(forwarding).await?;
    store.save(
        "portforward",
        &json!({
            "settings": {"default_max_connections": 0, "dial_timeout": 9},
            "rules": [{
                "key": "edge",
                "name": "loopback edge",
                "enable": true,
                "protocols": ["tcp", "udp"],
                "listen_address": "127.0.0.1",
                "listen_ports": forwarding.port().to_string(),
                "target_addresses": [backend.local_addr()?.to_string()],
            }],
        }),
    )?;
    drop(reserved);
    drop(reserved_udp);

    let (mut child, mut lines, admin) = start_gateway(directory.path()).await?;

    assert_eq!(
        call(admin, Method::GET, RULES, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _, headers) =
        call_with_headers(admin, Method::GET, SETTINGS, Some(&unrelated), None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key(UDP_SESSION_USAGE));
    assert!(!headers.contains_key(TCP_ACTIVE_CONNECTIONS));
    assert!(!headers.contains_key(TCP_STARTUP_LISTENERS));
    assert!(!headers.contains_key(UDP_STARTUP_LISTENERS));
    let (status, before) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before[0]["key"], "edge");
    let (status, settings, headers) =
        call_with_headers(admin, Method::GET, SETTINGS, Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["default_max_connections"], 256);
    assert_eq!(settings["dial_timeout"], 9);
    assert_eq!(settings["max_udp_sessions"], 1024);
    assert_eq!(headers["x-ferrumgate-saved-udp-max-sessions"], "0");
    assert_eq!(headers["x-ferrumgate-saved-udp-startup-limit"], "1024");
    assert_eq!(headers[UDP_SESSION_USAGE], "0/1024");
    assert_eq!(headers[TCP_ACTIVE_CONNECTIONS], "0");
    assert_eq!(headers[TCP_STARTUP_LISTENERS], "1");
    assert_eq!(headers[UDP_STARTUP_LISTENERS], "1");

    let (status, schema) = call(admin, Method::GET, "/api/openapi.json", Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        schema["paths"][RULES]["get"]["x-required-scope"],
        "portforward:read"
    );
    assert_eq!(
        schema["paths"][RULES]["post"]["x-required-scope"],
        "portforward:write"
    );
    assert_eq!(
        schema["paths"][SETTINGS]["get"]["x-required-scope"],
        "portforward:read"
    );
    assert_eq!(
        schema["paths"][SETTINGS]["get"]["responses"]["200"]["headers"][UDP_SESSION_USAGE]["schema"]
            ["type"],
        "string"
    );
    assert_eq!(
        schema["paths"][SETTINGS]["get"]["responses"]["200"]["headers"][TCP_ACTIVE_CONNECTIONS]["schema"]
            ["type"],
        "string"
    );
    assert_eq!(
        schema["paths"][GROUP]["put"]["x-required-scope"],
        "portforward:write"
    );

    let mut forwarded = timeout(DEADLINE, TcpStream::connect(forwarding)).await??;
    forwarded.write_all(b"before").await?;
    let (mut upstream, _) = timeout(DEADLINE, backend.accept()).await??;
    let mut buffer = [0; 6];
    timeout(DEADLINE, upstream.read_exact(&mut buffer)).await??;
    assert_eq!(&buffer, b"before");
    let udp_client = UdpSocket::bind("127.0.0.1:0").await?;
    udp_client.connect(forwarding).await?;
    udp_client.send(b"before").await?;
    let (bytes, peer) = timeout(DEADLINE, udp_backend.recv_from(&mut buffer)).await??;
    assert_eq!(&buffer[..bytes], b"before");
    udp_backend.send_to(b"before", peer).await?;
    let bytes = timeout(DEADLINE, udp_client.recv(&mut buffer)).await??;
    assert_eq!(&buffer[..bytes], b"before");
    let (status, _, headers) =
        call_with_headers(admin, Method::GET, SETTINGS, Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[UDP_SESSION_USAGE], "1/1024");
    assert_eq!(headers[TCP_ACTIVE_CONNECTIONS], "1");

    let group = json!({"keys": ["edge"], "group": "  Ops  "});
    let original = store.load_raw("portforward")?;
    assert_eq!(
        call(admin, Method::PUT, GROUP, Some(&read), Some(group.clone()))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, _) = call(
        admin,
        Method::PUT,
        GROUP,
        Some(&write),
        Some(json!({"keys": ["edge", "missing"], "group": "broken"})),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(store.load_raw("portforward")?, original);
    assert_eq!(
        call(admin, Method::PUT, GROUP, Some(&write), Some(group)).await?,
        (StatusCode::OK, json!({"ok": true}))
    );

    let (_, after) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    let mut expected = before;
    expected[0]["group"] = json!("Ops");
    assert_eq!(after, expected);
    assert_eq!(store.versions("portforward")?.len(), 1);

    #[cfg(unix)]
    {
        let mut replacement = after[0].clone();
        replacement["deny"] = json!(["127.0.0.1"]);
        let path = "/api/portforward/rules/edge";
        let (status, saved, activation) = call_with_activation(
            admin,
            Method::PUT,
            path,
            Some(&write),
            Some(replacement.clone()),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved, replacement);
        assert_eq!(activation.as_deref(), Some("reload-or-restart"));
        assert_eq!(store.versions("portforward")?.len(), 2);
        assert_eq!(
            call_with_activation(admin, Method::PUT, path, Some(&write), Some(replacement)).await?,
            (StatusCode::OK, saved, None)
        );
        assert_eq!(store.versions("portforward")?.len(), 2);

        let pid = child.id().context("fgate pid")?;
        let sent = Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?;
        assert!(sent.success());
        timeout(DEADLINE, async {
            while let Some(line) = lines.next_line().await? {
                if line.contains("configuration reloaded") {
                    return Ok(());
                }
                if line.contains("configuration reload rejected") {
                    anyhow::bail!("forwarding source policy reload rejected");
                }
            }
            anyhow::bail!("fgate exited before forwarding source policy reload")
        })
        .await??;

        forwarded.write_all(b"stayed").await?;
        timeout(DEADLINE, upstream.read_exact(&mut buffer)).await??;
        assert_eq!(&buffer, b"stayed");
        let mut denied = timeout(DEADLINE, TcpStream::connect(forwarding)).await??;
        let result = timeout(DEADLINE, denied.read(&mut buffer)).await?;
        match result {
            Ok(bytes) => assert_eq!(bytes, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
        udp_client.send(b"denied").await?;
        assert!(
            timeout(
                Duration::from_millis(250),
                udp_backend.recv_from(&mut buffer)
            )
            .await
            .is_err()
        );
    }

    let mut draft = after[0].clone();
    draft["key"] = json!("draft");
    let original = store.load_raw("portforward")?;
    assert_eq!(
        call(admin, Method::POST, RULES, Some(&read), Some(draft.clone()))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            admin,
            Method::POST,
            RULES,
            Some(&write),
            Some(draft.clone())
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(store.load_raw("portforward")?, original);

    draft["enable"] = json!(false);
    assert_eq!(
        call_with_activation(
            admin,
            Method::POST,
            RULES,
            Some(&write),
            Some(draft.clone())
        )
        .await?,
        (StatusCode::OK, draft.clone(), Some("restart".to_owned()))
    );
    assert_eq!(
        call(
            admin,
            Method::PUT,
            "/api/portforward/rules/draft/enable",
            Some(&write),
            Some(json!({"enable": true})),
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, copied) = call(
        admin,
        Method::POST,
        "/api/portforward/rules/draft/copy",
        Some(&write),
        Some(draft.clone()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let copied_key = copied["key"].as_str().context("copied key")?;
    assert_eq!(copied_key.len(), 12);
    let order = json!({"keys": [copied_key, "draft", "edge"]});
    assert_eq!(
        call_with_activation(
            admin,
            Method::PUT,
            "/api/portforward/rules-order",
            Some(&write),
            Some(order)
        )
        .await?,
        (StatusCode::OK, json!({"ok": true}), None)
    );
    let (_, ordered) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    assert_eq!(ordered[0]["key"], copied_key);
    assert_eq!(ordered[1]["key"], "draft");
    assert_eq!(ordered[2]["key"], "edge");

    draft["name"] = json!("New name");
    assert_eq!(
        call(
            admin,
            Method::PUT,
            "/api/portforward/rules/draft",
            Some(&write),
            Some(draft.clone())
        )
        .await?,
        (StatusCode::OK, draft)
    );
    assert_eq!(
        call(
            admin,
            Method::DELETE,
            "/api/portforward/rules/draft",
            Some(&write),
            None
        )
        .await?,
        (StatusCode::OK, json!({"removed": 1}))
    );
    assert_eq!(
        call(
            admin,
            Method::POST,
            "/api/portforward/rules-delete",
            Some(&write),
            Some(json!({"keys": [copied_key]}))
        )
        .await?,
        (StatusCode::OK, json!({"removed": 1}))
    );
    let (_, settings, activation) = call_with_activation(
        admin,
        Method::PUT,
        SETTINGS,
        Some(&write),
        Some(json!({"dial_timeout": 8})),
    )
    .await?;
    assert_eq!(settings["dial_timeout"], 8);
    assert_eq!(activation.as_deref(), Some("restart"));
    assert_eq!(
        call_with_activation(
            admin,
            Method::PUT,
            SETTINGS,
            Some(&write),
            Some(settings.clone())
        )
        .await?,
        (StatusCode::OK, settings.clone(), None)
    );

    let mut candidate = settings;
    for (configured, activation) in [
        (5000, Some("restart")),
        (6000, None),
        (4095, Some("restart")),
    ] {
        candidate["max_udp_sessions"] = json!(configured);
        let (status, result, reported) = call_with_activation(
            admin,
            Method::PUT,
            SETTINGS,
            Some(&write),
            Some(candidate.clone()),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result, candidate);
        assert_eq!(reported.as_deref(), activation);
        let (status, saved, headers) =
            call_with_headers(admin, Method::GET, SETTINGS, Some(&read), None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved, candidate);
        assert_eq!(
            headers["x-ferrumgate-saved-udp-max-sessions"].to_str()?,
            configured.to_string()
        );
        assert_eq!(
            headers["x-ferrumgate-saved-udp-startup-limit"].to_str()?,
            configured.min(4096).to_string()
        );
        assert!(headers[UDP_SESSION_USAGE].to_str()?.ends_with("/1024"));
        assert_eq!(headers[TCP_ACTIVE_CONNECTIONS], "1");
    }

    forwarded.write_all(b"after!").await?;
    timeout(DEADLINE, upstream.read_exact(&mut buffer)).await??;
    assert_eq!(&buffer, b"after!");
    drop(forwarded);
    drop(upstream);
    timeout(DEADLINE, async {
        loop {
            let (status, _, headers) =
                call_with_headers(admin, Method::GET, SETTINGS, Some(&read), None).await?;
            assert_eq!(status, StatusCode::OK);
            if headers[TCP_ACTIVE_CONNECTIONS] == "0" {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("TCP relay activity did not return to zero after disconnect")??;

    let (status, _, login) = call_with_headers(
        admin,
        Method::POST,
        "/api/login",
        None,
        Some(json!({"username":"operator","password":"Fixture-portforward$123"})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let session = login
        .get(header::SET_COOKIE)
        .context("administrator session cookie")?
        .to_str()?
        .split(';')
        .next()
        .and_then(|cookie| cookie.strip_prefix("gately_token="))
        .context("administrator session token")?;
    let occupied_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let occupied = occupied_tcp.local_addr()?;
    let _occupied_udp = UdpSocket::bind(occupied).await?;
    let reservation = UdpSocket::bind("127.0.0.1:0").await?;
    let overlap = reservation.local_addr()?;

    let mut candidate: Value = serde_json::from_slice(
        &store
            .load_raw("portforward")?
            .context("saved forwarding rules")?,
    )?;
    let rules = candidate["rules"]
        .as_array_mut()
        .context("forwarding rules")?;
    for (key, address, port, protocols) in [
        (
            "probe-occupied",
            "127.0.0.1",
            occupied.port(),
            json!(["tcp", "udp"]),
        ),
        ("probe-wildcard", "0.0.0.0", overlap.port(), json!(["udp"])),
        (
            "probe-specific",
            "127.0.0.1",
            overlap.port(),
            json!(["udp"]),
        ),
    ] {
        rules.push(json!({
            "key": key,
            "name": key,
            "enable": false,
            "protocols": protocols,
            "listen_address": address,
            "listen_ports": port.to_string(),
            "target_addresses": [backend.local_addr()?.to_string()],
        }));
    }
    store.save("portforward", &candidate)?;
    drop(reservation);
    let original = store.load_raw("portforward")?;
    let versions = || {
        store.versions("portforward").map(|versions| {
            versions
                .into_iter()
                .map(|version| version.id)
                .collect::<Vec<_>>()
        })
    };
    let history = versions()?;
    let preview = |keys: &[&str], enable: bool| {
        json!({
            "method": "PUT",
            "path": "/api/portforward/rules-enable",
            "body": {"keys": keys, "enable": enable}
        })
    };
    const ACCESS_CHECK: &str = "/api/system/access-path/check";
    assert_eq!(
        call(
            admin,
            Method::POST,
            ACCESS_CHECK,
            Some(&write),
            Some(preview(&["edge"], true))
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    let access_check = |body| call(admin, Method::POST, ACCESS_CHECK, Some(session), Some(body));
    let single = |key, body| {
        json!({
            "method": "PUT",
            "path": format!("/api/portforward/rules/{key}/enable"),
            "body": body
        })
    };
    assert_eq!(
        call(
            admin,
            Method::POST,
            ACCESS_CHECK,
            Some(&write),
            Some(single("probe-occupied", json!({"enable":true}))),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN,
    );
    for method in ["POST", "PATCH", "DELETE"] {
        for (mut candidate, message) in [
            (
                preview(&["probe-occupied"], true),
                "batch listener preflight requires PUT",
            ),
            (
                single("probe-occupied", json!({"enable":true})),
                "single-rule listener preflight requires PUT",
            ),
        ] {
            candidate["method"] = json!(method);
            assert_eq!(
                access_check(candidate).await?,
                (StatusCode::BAD_REQUEST, json!({"error": message}))
            );
        }
    }
    let (status, findings) = access_check(single("probe-occupied", json!({"enable":true}))).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        access_check(single("probe%2Doccupied", json!({"enable":true}))).await?,
        (StatusCode::OK, findings.clone())
    );
    for invalid in ["probe%2Foccupied", "probe%FF"] {
        assert_eq!(
            access_check(single(invalid, json!({"enable":true})))
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let findings = findings
        .as_array()
        .context("single-rule listener findings")?;
    assert_eq!(findings.len(), 2);
    for (finding, transport) in findings.iter().zip(["TCP: ", "UDP: "]) {
        assert_eq!(finding["kind"], "listenUnavailable");
        assert_eq!(finding["module"], "portforward");
        assert_eq!(finding["addr"], occupied.to_string());
        assert!(
            finding["error"]
                .as_str()
                .context("reason")?
                .starts_with(transport)
        );
    }
    for (key, enable) in [("edge", true), ("edge", false), ("probe-occupied", false)] {
        assert_eq!(
            access_check(single(key, json!({"enable":enable}))).await?,
            (StatusCode::OK, json!([]))
        );
    }
    for (key, body, expected) in [
        ("unknown", json!({"enable":true}), StatusCode::NOT_FOUND),
        ("bad.key", json!({"enable":true}), StatusCode::BAD_REQUEST),
        (
            "probe-occupied",
            json!({"enable":"yes"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "probe-occupied",
            json!({"enable":true,"listen_address":"127.0.0.1"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(access_check(single(key, body)).await?.0, expected);
    }
    assert_eq!(store.load_raw("portforward")?, original);
    assert_eq!(versions()?, history);

    assert_eq!(
        access_check(preview(&["edge"], true)).await?,
        (StatusCode::OK, json!([]))
    );
    assert_eq!(
        access_check(preview(&["edge"], false)).await?,
        (StatusCode::OK, json!([]))
    );
    assert_eq!(
        access_check(preview(&["probe-occupied", "unknown"], true))
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    let preview_rule = |key: &str, body: Value| {
        json!({
            "method": "PUT",
            "path": format!("/api/portforward/rules/{key}/enable"),
            "body": body,
        })
    };
    for (key, enable) in [("edge", true), ("probe-occupied", false)] {
        assert_eq!(
            access_check(preview_rule(key, json!({"enable": enable}))).await?,
            (StatusCode::OK, json!([]))
        );
    }
    assert_eq!(
        access_check(preview_rule("unknown", json!({"enable": true})))
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        access_check(preview_rule(
            "probe-occupied",
            json!({"enable": true, "keys": ["edge"]}),
        ))
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    let single = access_check(preview_rule("probe%2Doccupied", json!({"enable": true}))).await?;
    assert_eq!(single.0, StatusCode::OK, "{}", single.1);
    assert_eq!(
        single,
        access_check(preview(&["probe-occupied"], true)).await?
    );
    assert_eq!(
        single.1.as_array().context("single rule findings")?.len(),
        2
    );
    let (status, findings) = access_check(preview(
        &["edge", "probe-occupied", "probe-wildcard", "probe-specific"],
        true,
    ))
    .await?;
    assert_eq!(status, StatusCode::OK, "{findings}");
    let findings = findings.as_array().context("listener findings")?;
    assert_eq!(findings.len(), 3, "{findings:?}");
    for (finding, (address, prefix)) in
        findings
            .iter()
            .zip([(occupied, "TCP: "), (occupied, "UDP: "), (overlap, "UDP: ")])
    {
        assert_eq!(finding["kind"], "listenUnavailable");
        assert_eq!(finding["module"], "portforward");
        assert_eq!(finding["addr"], address.to_string());
        assert!(
            finding["error"]
                .as_str()
                .context("reason")?
                .starts_with(prefix)
        );
    }
    // Closing the tentative wildcard scope also leaves its port available.
    let released = UdpSocket::bind(overlap).await?;
    drop(released);

    let replacement = |key, body| {
        json!({
            "method": "PUT",
            "path": format!("/api/portforward/rules/{key}"),
            "body": body,
        })
    };
    let original_edge = candidate["rules"]
        .as_array()
        .context("saved rules")?
        .iter()
        .find(|rule| rule["key"] == "edge")
        .context("saved loopback rule")?;
    let mut moved = original_edge.clone();
    moved["listen_ports"] = json!(occupied.port().to_string());
    assert_eq!(
        call(
            admin,
            Method::POST,
            ACCESS_CHECK,
            Some(&write),
            Some(replacement("edge", moved.clone())),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, findings) = access_check(replacement("edge", moved.clone())).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        access_check(replacement("%65dge", moved.clone())).await?,
        (StatusCode::OK, findings.clone())
    );
    for invalid in ["ed%2Fge", "ed%FF"] {
        assert_eq!(
            access_check(replacement(invalid, moved.clone())).await?.0,
            StatusCode::BAD_REQUEST
        );
    }
    let findings = findings
        .as_array()
        .context("replacement listener findings")?;
    assert_eq!(findings.len(), 2);
    for (finding, protocol) in findings.iter().zip(["TCP: ", "UDP: "]) {
        assert_eq!(finding["kind"], "listenUnavailable");
        assert_eq!(finding["module"], "portforward");
        assert_eq!(finding["addr"], occupied.to_string());
        assert!(
            finding["error"]
                .as_str()
                .context("reason")?
                .starts_with(protocol)
        );
    }

    let mut free = moved.clone();
    free["protocols"] = json!(["udp"]);
    free["listen_ports"] = json!(overlap.port().to_string());
    assert_eq!(
        access_check(replacement("edge", free.clone())).await?,
        (StatusCode::OK, json!([]))
    );
    let _released = UdpSocket::bind(overlap).await?;
    free["listen_address"] = json!("0.0.0.0");
    let (status, findings) = access_check(replacement("edge", free)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        findings[0]["error"],
        "UDP: replacement preflight cannot verify a non-loopback listener"
    );

    let mut renamed = original_edge.clone();
    renamed["name"] = json!("same listener");
    moved["enable"] = json!(false);
    for body in [original_edge.clone(), renamed, moved] {
        assert_eq!(
            access_check(replacement("edge", body)).await?,
            (StatusCode::OK, json!([]))
        );
    }
    assert_eq!(
        access_check(replacement("edge", json!({"enable":"yes"}))).await?,
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid port forwarding rule replacement candidate"})
        )
    );
    assert_eq!(
        access_check(replacement("missing", original_edge.clone()))
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    let mut too_large = original_edge.clone();
    too_large["remark"] = json!("x".repeat(1 << 20));
    assert_eq!(
        access_check(replacement("edge", too_large)).await?,
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "port forwarding configuration would exceed 1 MiB"})
        )
    );
    assert_eq!(store.load_raw("portforward")?, original);
    assert_eq!(versions()?, history);

    store.write_raw("portforward", br#"{"broken":"fixture-private"}"#)?;
    let (status, body) = call(admin, Method::GET, RULES, Some(&read), None).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!body.to_string().contains("fixture-private"));
    store.remove("portforward")?;
    assert_eq!(
        call(admin, Method::GET, RULES, Some(&read), None).await?,
        (StatusCode::OK, json!([]))
    );
    let (status, _, headers) =
        call_with_headers(admin, Method::GET, SETTINGS, Some(&read), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[TCP_STARTUP_LISTENERS], "1");
    assert_eq!(headers[UDP_STARTUP_LISTENERS], "1");
    child.kill().await?;
    Ok(())
}
