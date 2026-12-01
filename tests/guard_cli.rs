#![cfg(feature = "mod-guard")]

use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use fg_core::events::{EventBus, Kind};
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    process::{Child, Command},
    sync::{mpsc, oneshot},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const STDERR_LIMIT: u64 = 16 * 1024;
const MAX_ERROR_CAUSES: usize = 6;
const STATUS: &str = "/api/guard/status";
const SELFCHECK: &str = "/api/guard/selfcheck";

fn non_loopback_ipv4() -> Result<Option<Ipv4Addr>> {
    Ok(if_addrs::get_if_addrs()?.into_iter().find_map(|interface| {
        let IpAddr::V4(ip) = interface.ip() else {
            return None;
        };
        (!ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified()).then_some(ip)
    }))
}

fn guard_reader(store: Arc<ConfigStore>) -> Result<String> {
    AccountManager::open(store.clone(), Some("Fixture-forward-guard$321"))?;
    let tokens = TokenManager::open(store, ["guard".into()], std::time::Instant::now())?;
    let (_, read) = tokens.create(
        TokenInput {
            name: "guard".into(),
            scopes: vec!["guard:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    Ok(read)
}

fn safe_startup_error(line: &str) -> String {
    let line = line
        .split_once(": ")
        .filter(|(index, _)| *index == "Error" || index.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(line, |(_, message)| message);
    if let Some(field) = line.strip_prefix("invalid guard configuration field ")
        && field.len() <= 100
        && field
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'[' | b']' | b'_'))
    {
        return format!("invalid guard configuration field {field}");
    }
    match line {
        "prepare guard"
        | "parse guard.json"
        | "compile guard jails"
        | "managed guard requires firewall, decoy ports and scan detection disabled"
        | "managed guard supports only auth.failed, web.auth.failed and fileauth.failed event jails" => {
            line.to_owned()
        }
        _ => "[details withheld]".to_owned(),
    }
}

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
    let stderr = child.stderr.take().context("fgate stderr")?;
    let mut lines = BufReader::new(stderr.take(STDERR_LIMIT)).lines();
    let addr = timeout(DEADLINE, async {
        let mut causes = Vec::new();
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(value) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(value.parse::<SocketAddr>()?);
            }
            let trimmed = line.trim();
            if (line.starts_with("Error:") || !causes.is_empty())
                && !trimmed.is_empty()
                && trimmed != "Caused by:"
            {
                causes.push(safe_startup_error(trimmed));
                if causes.len() == MAX_ERROR_CAUSES {
                    break;
                }
            }
        }
        if causes.is_empty() {
            anyhow::bail!("management listener did not start");
        }
        anyhow::bail!("fgate startup failed: {}", causes.join(" -> "))
    })
    .await??;
    Ok((child, addr))
}

async fn get(addr: SocketAddr, path: &str, token: Option<&str>) -> Result<(StatusCode, Value)> {
    admin_request(Method::GET, addr, path, token, None).await
}

async fn admin_request(
    method: Method,
    addr: SocketAddr,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    timeout(DEADLINE, async {
        let io = TokioIo::new(TcpStream::connect(addr).await?);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(connection);
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, addr.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(body) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(serde_json::to_vec(&body)?)
            }
            None => Bytes::new(),
        };
        let response = sender.send_request(builder.body(Full::new(body))?).await?;
        let status = response.status();
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok((status, serde_json::from_slice(&bytes)?))
    })
    .await?
}

async fn create_ban(
    address: SocketAddr,
    token: Option<&str>,
    body: Value,
) -> Result<(StatusCode, Value)> {
    admin_request(Method::POST, address, "/api/guard/bans", token, Some(body)).await
}

#[tokio::test]
async fn directory_guard_is_opt_in_scoped_and_passive() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    store.save(
        "ferrumgate",
        &json!({
            "trustedProxies": ["198.51.100.99/32", "2001:db8:10::111", "::ffff:203.0.113.42/128"]
        }),
    )?;
    AccountManager::open(store.clone(), Some("Fixture-guard$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["guard".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let token = |name: &str, scope: &str| {
        tokens.create(
            TokenInput {
                name: name.into(),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            time::OffsetDateTime::now_utc(),
        )
    };
    let (_, guard_read) = token("guard", "guard:read")?;
    let (_, guard_write) = token("guard-write", "guard:write")?;
    let (_, status_read) = token("status", "status:read")?;
    drop(tokens);

    let (mut child, address) = start(&store).await?;
    let (_, spec) = get(address, "/api/openapi.json", Some(&guard_read)).await?;
    assert!(spec["paths"][STATUS].is_null());
    assert!(spec["paths"][SELFCHECK].is_null());
    child.kill().await?;

    store.save("guard", &json!({
        "settings": {"enable":true},
        "jails": [
            {"key":"cafecafe1234","name":"Failed logins","enable":true,"source":"event","target":"auth.failed"},
            {"key":"fedcafedcafe","name":"Inactive source","enable":false,"source":"command","target":"fixture-private-source","filter":"sample <HOST>"},
            {"key":"file-auth","name":"File logins","enable":true,"source":"event","target":"fileauth.failed"}
        ],
    }))?;
    let (mut child, address) = start(&store).await?;
    assert_eq!(
        get(address, STATUS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(address, STATUS, Some(&status_read)).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, view) = get(address, STATUS, Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["firewall"], false);
    assert_eq!(view["persistent"], false);
    assert_eq!(view["trafficEnforcement"], false);
    assert_eq!(view["jails"]["enabled"], 2);
    assert_eq!(
        get(address, SELFCHECK, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(address, SELFCHECK, Some(&status_read)).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, checks) = get(address, SELFCHECK, Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        checks["results"].as_array().context("guard checks")?.len(),
        4
    );
    assert_eq!(checks["results"][2]["id"], "guard.capacity");
    assert_eq!(checks["results"][2]["params"]["bans"], "0");
    let persistence = &checks["results"][3];
    assert_eq!(persistence["id"], "guard.persistence");
    assert_eq!(persistence["status"], "info");
    assert_eq!(persistence["params"]["enabled"], "false");
    assert!(!checks.to_string().contains("fixture-private"));
    let (status, view) = get(address, "/api/guard/bans?limit=1", Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view, json!({"bans":[],"total":0}));
    let (status, jails) = get(address, "/api/guard/jails", Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(jails[0]["compiled"], true);
    assert_eq!(jails[0]["event"], "auth.failed");
    assert_eq!(jails[0]["eventsMatched"], 0);
    assert_eq!(jails[0]["bans"], 0);
    assert_eq!(jails[1]["name"], "Inactive source");
    assert_eq!(jails[1]["compiled"], false);
    assert!(jails[1]["event"].is_null());
    assert!(jails[1]["eventsMatched"].is_null());
    assert!(jails[1]["bans"].is_null());
    assert_eq!(jails[2]["compiled"], true);
    assert_eq!(jails[2]["event"], "fileauth.failed");
    assert_eq!(jails[2]["eventsMatched"], 0);
    assert!(!jails.to_string().contains("fixture-private"));
    let (_, spec) = get(address, "/api/openapi.json", Some(&guard_read)).await?;
    assert!(spec["paths"]["/api/guard/bans"]["get"].is_object());
    assert_eq!(
        spec["paths"][SELFCHECK]["get"]["x-required-scope"],
        "guard:read"
    );
    let create = &spec["paths"]["/api/guard/bans"]["post"];
    assert_eq!(create["x-required-scope"], "guard:write");
    assert_eq!(
        create["requestBody"]["content"]["application/json"]["schema"]["required"],
        json!(["target"])
    );
    let unban = &spec["paths"]["/api/guard/bans"]["delete"];
    assert_eq!(unban["x-required-scope"], "guard:write");
    assert_eq!(unban["parameters"][0]["name"], "target");
    assert_eq!(unban["parameters"][0]["required"], true);
    child.kill().await?;
    assert!(!store.data_dir("guard")?.exists());

    store.save(
        "guard",
        &json!({
            "settings": {
                "enable": true, "persistBans": true,
                "enforcePortForwardBans": true, "enforceWebBans": true
            }
        }),
    )?;
    let (mut child, address) = start(&store).await?;
    let (status, view) = get(address, STATUS, Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["persistent"], true);
    assert_eq!(view["trafficEnforcement"], false);
    assert_eq!(view["webEnforcement"], false);
    assert_eq!(view["bans"], 0);
    let (status, checks) = get(address, SELFCHECK, Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    let persistence = &checks["results"][3];
    assert_eq!(persistence["status"], "info");
    assert_eq!(persistence["params"]["enabled"], "true");
    assert_eq!(persistence["params"]["saves"], "0");
    assert_eq!(persistence["params"]["loadWarnings"], "0");
    assert_eq!(
        create_ban(address, None, json!({"target":"192.0.2.42"}))
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        create_ban(address, Some(&guard_read), json!({"target":"192.0.2.42"}))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    for (body, message) in [
        (
            json!({"target": "127.0.0.1"}),
            "target covers the loopback address",
        ),
        (
            json!({"target": "0.0.0.0/0"}),
            "target overlaps a configured trusted proxy",
        ),
        (
            json!({"target": "198.51.100.64/26"}),
            "target overlaps a configured trusted proxy",
        ),
        (
            json!({"target": "2001:db8:10::222"}),
            "target overlaps a configured trusted proxy",
        ),
        (
            json!({"target": "203.0.113.42"}),
            "target overlaps a configured trusted proxy",
        ),
        (
            json!({"target": "192.0.2.42", "seconds": 30}),
            "seconds must be -1 (permanent) or between 3600 and 2592000",
        ),
        (
            json!({"target": "192.0.2.42", "unexpected": true}),
            "invalid JSON request",
        ),
    ] {
        let (status, rejected) = create_ban(address, Some(&guard_write), body).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(rejected["error"], message);
    }
    let (status, temporary) =
        create_ban(address, Some(&guard_write), json!({"target": "192.0.2.41"})).await?;
    assert_eq!(status, StatusCode::OK);
    let parse_time = |field: &str| {
        temporary[field]
            .as_str()
            .and_then(fg_net::banlist::rfc3339::parse)
            .context("ban timestamp")
    };
    assert_eq!(
        parse_time("until")?
            .duration_since(parse_time("created")?)?
            .as_secs(),
        86_400
    );
    assert_eq!(temporary["source"], "manual");
    for target in ["192.0.2.42", "192.0.2.0/24", "198.51.100.17"] {
        let (status, entry) = create_ban(
            address,
            Some(&guard_write),
            json!({"target":target,"seconds":-1}),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(entry["key"], target);
        assert_eq!(entry["source"], "manual");
        assert!(entry.get("until").is_none());
    }
    assert_eq!(
        create_ban(
            address,
            Some(&guard_write),
            json!({"target":"192.0.2.42","seconds":-1})
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    let remove = "/api/guard/bans?target=192.0.2.32%2F27";
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(guard_read.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            admin_request(Method::DELETE, address, remove, credential, None)
                .await?
                .0,
            expected
        );
    }
    for malformed in [
        "/api/guard/bans?target=invalid",
        "/api/guard/bans?target=192.0.2.41&target=192.0.2.42",
    ] {
        assert_eq!(
            admin_request(Method::DELETE, address, malformed, Some(&guard_write), None)
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let (_, before) = get(address, "/api/guard/bans", Some(&guard_read)).await?;
    assert_eq!(before["total"], 4);

    for count in [2, 0] {
        let (status, result) =
            admin_request(Method::DELETE, address, remove, Some(&guard_write), None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result, json!({"removed": count}));
    }
    let (status, after) = get(address, "/api/guard/bans", Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after["total"], 2);
    let left: Vec<_> = after["bans"]
        .as_array()
        .context("ban entries")?
        .iter()
        .filter_map(|ban| ban["key"].as_str())
        .collect();
    assert!(left.contains(&"192.0.2.0/24"));
    assert!(left.contains(&"198.51.100.17"));

    let bans_path = store.data_dir("guard")?.join("bans.json");
    timeout(DEADLINE, async {
        loop {
            match tokio::fs::read(&bans_path).await {
                Ok(bytes) => {
                    let file: fg_net::banlist::BanFile = serde_json::from_slice(&bytes)?;
                    if file.bans.len() == 2 {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    child.kill().await?;

    let audit = std::fs::read_to_string(dir.path().join("audit.log"))?;
    let audit = audit
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<serde_json::Result<Vec<_>>>()?;
    for method in ["POST", "DELETE"] {
        assert!(audit.iter().any(|entry| {
            entry["actor"] == "api-token:guard-write"
                && entry["method"] == method
                && entry["path"] == "/api/guard/bans"
                && entry["category"] == "change"
                && entry["status"] == 200
        }));
    }
    let (mut child, address) = start(&store).await?;
    let (status, restored) = get(address, "/api/guard/bans", Some(&guard_read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restored["total"], 2);
    let restored_entries = restored["bans"].as_array().context("restored bans")?;
    for entry in after["bans"].as_array().context("ban entries")? {
        assert!(restored_entries.contains(entry));
    }
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn opted_in_guard_applies_persisted_bans_to_tcp_and_udp_forwarding() -> Result<()> {
    let Some(local) = non_loopback_ipv4()? else {
        eprintln!("guard forwarding fixture requires a local non-loopback IPv4 address");
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    let read = guard_reader(store.clone())?;
    let tcp_backend = TcpListener::bind("127.0.0.1:0").await?;
    let udp_backend = UdpSocket::bind(tcp_backend.local_addr()?).await?;
    let reserve = TcpListener::bind((local, 0)).await?;
    let edge = reserve.local_addr()?;
    let reserve_udp = UdpSocket::bind(edge).await?;
    store.save(
        "portforward",
        &json!({
            "rules": [{
                "key": "edge",
                "name": "Local test forwarding",
                "enable": true,
                "protocols": ["tcp", "udp"],
                "listen_address": local,
                "listen_ports": edge.port().to_string(),
                "target_addresses": [tcp_backend.local_addr()?.to_string()],
            }],
        }),
    )?;
    store.save(
        "guard",
        &json!({"settings": {"enable": true, "persistBans": true}}),
    )?;
    let guard = fg_guard::ManagedGuard::configured(&store, fg_core::events::EventBus::default())?
        .context("load guard fixture")?;
    guard
        .engine()
        .service()
        .ban_manual(&local.to_string(), -1)?;
    guard.engine().service().flush()?;
    drop(guard);
    drop(reserve_udp);
    drop(reserve);

    let (mut child, admin) = start(&store)
        .await
        .context("start passive forwarding fixture")?;
    let (status, guard) = get(admin, STATUS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(guard["bans"], 1);
    assert_eq!(guard["trafficEnforcement"], false);
    let payload = b"guard forwarding";
    let mut received = [0; 16];
    let tcp_socket = TcpSocket::new_v4()?;
    tcp_socket.bind((local, 0).into())?;
    let mut tcp = timeout(DEADLINE, tcp_socket.connect(edge)).await??;
    tcp.write_all(payload).await?;
    let (mut upstream, _) = timeout(DEADLINE, tcp_backend.accept()).await??;
    timeout(DEADLINE, upstream.read_exact(&mut received)).await??;
    assert_eq!(&received, payload);
    drop(upstream);
    drop(tcp);
    let udp = UdpSocket::bind((local, 0)).await?;
    udp.send_to(payload, edge).await?;
    let (size, _) = timeout(DEADLINE, udp_backend.recv_from(&mut received)).await??;
    assert_eq!(&received[..size], payload);
    child.kill().await?;

    store.save(
        "guard",
        &json!({
            "settings": {"enable": true, "persistBans": true, "enforcePortForwardBans": true}
        }),
    )?;
    let (mut child, admin) = start(&store)
        .await
        .context("start enforcing forwarding fixture")?;
    let (status, guard) = get(admin, STATUS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(guard["bans"], 1);
    assert_eq!(guard["trafficEnforcement"], true);
    assert_eq!(guard["portForwardEnforcement"], true);
    assert_eq!(guard["webEnforcement"], false);
    let tcp_socket = TcpSocket::new_v4()?;
    tcp_socket.bind((local, 0).into())?;
    let mut tcp = timeout(DEADLINE, tcp_socket.connect(edge)).await??;
    let closed = timeout(DEADLINE, tcp.read(&mut received)).await?;
    assert!(
        matches!(closed, Ok(0))
            || closed.is_err_and(|error| matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ))
    );
    udp.send_to(payload, edge).await?;
    let no_relay = Duration::from_millis(250);
    let (tcp_upstream, udp_upstream) = tokio::join!(
        timeout(no_relay, tcp_backend.accept()),
        timeout(no_relay, udp_backend.recv_from(&mut received))
    );
    assert!(tcp_upstream.is_err());
    assert!(udp_upstream.is_err());
    child.kill().await?;
    Ok(())
}

async fn business_get(address: SocketAddr, host: &str) -> Result<(StatusCode, bool, Bytes)> {
    timeout(DEADLINE, async {
        let client = TcpSocket::new_v4()?;
        client.bind(SocketAddr::new(address.ip(), 0))?;
        let io = TokioIo::new(client.connect(address).await?);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(connection);
        let request = Request::get("/")
            .header(header::HOST, host)
            .header(header::CONNECTION, "close")
            .header("x-forwarded-for", "192.0.2.172")
            .body(Empty::<Bytes>::new())?;
        let response = sender.send_request(request).await?;
        let no_store = response
            .headers()
            .get(header::CACHE_CONTROL)
            .is_some_and(|value| value == "no-store");
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        Ok((status, no_store, body))
    })
    .await?
}

#[tokio::test]
async fn opted_in_guard_checks_web_tcp_peer_and_preserves_management() -> Result<()> {
    let Some(local) = non_loopback_ipv4()? else {
        eprintln!("guard Web fixture requires a local non-loopback IPv4 address");
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    let read = guard_reader(store.clone())?;
    let reservation = TcpListener::bind((local, 0)).await?;
    let edge = reservation.local_addr()?;
    let config = |domain: &str| {
        json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "web", "enable": true, "listenIp": local, "port": edge.port(),
                "sites": [{
                    "key": "text", "domains": [domain], "siteType": "text",
                    "textBody": "Guard fixture website"
                }]
            }]
        })
    };
    store.save("webservice", &config("guard-web.test"))?;
    store.save(
        "guard",
        &json!({"settings": {"enable": true, "persistBans": true}}),
    )?;
    let guard = fg_guard::ManagedGuard::configured(&store, fg_core::events::EventBus::default())?
        .context("load guard fixture")?;
    guard
        .engine()
        .service()
        .ban_manual(&local.to_string(), -1)?;
    guard.engine().service().flush()?;
    drop(guard);
    drop(reservation);

    let (mut child, admin) = start(&store)
        .await
        .context("start Web fixture without enforcement")?;
    let (status, guard) = get(admin, STATUS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(guard["webEnforcement"], false);
    assert_eq!(guard["bans"], 1);
    let (status, _, body) = business_get(edge, "guard-web.test").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"Guard fixture website");
    child.kill().await?;

    store.save(
        "guard",
        &json!({"settings": {"enable": true, "persistBans": true, "enforceWebBans": true}}),
    )?;
    let (mut child, admin) = start(&store)
        .await
        .context("start Web fixture with enforcement")?;
    let (status, guard) = get(admin, STATUS, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(guard["trafficEnforcement"], true);
    assert_eq!(guard["portForwardEnforcement"], false);
    assert_eq!(guard["webEnforcement"], true);
    let (status, no_store, _) = business_get(edge, "guard-web.test").await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(no_store);
    assert_eq!(
        business_get(edge, "reloaded-web.test").await?.0,
        StatusCode::NOT_FOUND
    );

    #[cfg(unix)]
    {
        store.save("webservice", &config("reloaded-web.test"))?;
        let id = child.id().context("Web fixture process ID")?;
        let signal = Command::new("kill")
            .args(["-HUP", &id.to_string()])
            .status()
            .await?;
        assert!(signal.success());
        timeout(DEADLINE, async {
            loop {
                let (status, no_store, _) = business_get(edge, "reloaded-web.test").await?;
                if status != StatusCode::NOT_FOUND {
                    assert_eq!(status, StatusCode::FORBIDDEN);
                    assert!(no_store);
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await??;
    }
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn local_site_password_rejections_emit_only_the_socket_peer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    let frontend = TcpListener::bind("127.0.0.1:0").await?;
    let address = frontend.local_addr()?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("http://{}", backend.local_addr()?);
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "web", "enable": true, "listenIp": "127.0.0.1", "port": address.port(),
                "sites": [{
                    "key": "site", "domains": ["passwords.test"], "siteType": "proxy",
                    "targets": [target], "basicAuth": true, "webAuth": true,
                    "users": [format!("site:{}", bcrypt::hash("valid-fixture", 4)?)]
                }]
            }]
        }),
    )?;
    store.save(
        "guard",
        &json!({
            "settings": {"enable": true},
            "jails": [{
                "key": "web-passwords", "name": "Web password failures", "enable": true,
                "source": "event", "target": "web.auth.failed", "maxRetry": 1
            }]
        }),
    )?;
    let events = EventBus::default();
    let guard =
        fg_guard::ManagedGuard::configured(&store, events.clone())?.context("guard config")?;
    let (capture, mut failures) = mpsc::channel(8);
    let _subscription = events.subscribe(move |event| {
        let capture = capture.clone();
        async move {
            if event.kind == Kind::WebAuthFailed {
                capture.send(event).await.expect("failure capture");
            }
        }
    })?;

    let (ready, waiting) = oneshot::channel();
    let (stop, shutdown) = oneshot::channel();
    drop(frontend);
    let server = tokio::spawn(fg_gateway::serve_managed(
        Some(dir.path().to_owned()),
        &[],
        ready,
        events,
        shutdown,
        fg_gateway::GuardOptions {
            observe_web_auth_failures: guard.observes_web_auth_failures(),
            ..Default::default()
        },
    ));
    timeout(DEADLINE, waiting).await??;
    let request = |request: hyper::http::request::Builder, body: &'static str| async move {
        timeout(DEADLINE, async move {
            let stream = TcpStream::connect(address).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            let response = sender
                .send_request(
                    request
                        .header(header::HOST, "passwords.test")
                        .header(header::CONNECTION, "close")
                        .body(Full::new(Bytes::from_static(body.as_bytes())))?,
                )
                .await?;
            let status = response.status();
            response.into_body().collect().await?;
            Ok::<_, anyhow::Error>(status)
        })
        .await?
    };

    assert_eq!(
        request(Request::get("/"), "").await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            Request::get("/").header(header::AUTHORIZATION, "Basic ignored"),
            ""
        )
        .await?,
        StatusCode::UNAUTHORIZED
    );
    let body = "username=site&password=rejected-fixture";
    request(
        Request::post("/__gately_auth").header(header::ORIGIN, "http://another.test"),
        body,
    )
    .await?;
    request(
        Request::post("/__gately_auth").header(header::ORIGIN, "http://passwords.test"),
        "",
    )
    .await?;
    let upstream = tokio::spawn(async move {
        let (stream, _) = backend.accept().await?;
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(
                TokioIo::new(stream),
                hyper::service::service_fn(|_| async {
                    let mut response = hyper::Response::new(Empty::<Bytes>::new());
                    *response.status_mut() = StatusCode::UNAUTHORIZED;
                    Ok::<_, std::convert::Infallible>(response)
                }),
            )
            .await?;
        Ok::<_, anyhow::Error>(())
    });
    let valid = format!(
        "Basic {}",
        data_encoding::BASE64.encode(b"site:valid-fixture")
    );
    assert_eq!(
        request(Request::get("/").header(header::AUTHORIZATION, valid), "").await?,
        StatusCode::UNAUTHORIZED
    );
    timeout(DEADLINE, upstream).await???;
    assert!(
        timeout(Duration::from_millis(100), failures.recv())
            .await
            .is_err()
    );

    let basic = format!(
        "Basic {}",
        data_encoding::BASE64.encode(b"site:rejected-fixture")
    );
    assert_eq!(
        request(
            Request::get("/")
                .header(header::AUTHORIZATION, basic)
                .header("x-forwarded-for", "192.0.2.42"),
            ""
        )
        .await?,
        StatusCode::UNAUTHORIZED
    );
    request(
        Request::post("/__gately_auth")
            .header(header::ORIGIN, "http://passwords.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
        body,
    )
    .await?;
    for _ in 0..2 {
        let event = timeout(DEADLINE, failures.recv())
            .await?
            .context("web password event")?;
        assert_eq!(event.module, "webservice");
        assert_eq!(event.fields, [("ip", "127.0.0.1".to_owned())]);
        assert!(event.args.is_empty());
    }
    assert!(
        timeout(Duration::from_millis(100), failures.recv())
            .await
            .is_err()
    );
    stop.send(()).expect("stop Web fixture");
    timeout(DEADLINE, server).await???;
    Ok(())
}
