use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncBufRead, Lines};
use tokio_tungstenite::{
    client_async,
    tungstenite::{Message, client::IntoClientRequest},
};

const PREVIEW: &str = "/api/protoroute/rules/012345abcdef/enable/preview";
const RECEIPT: &str = "x-ferrumgate-protoroute-preview";
const APPEND: &str = "/api/protoroute/rules/012345abcdef/listeners";
const APPEND_PREVIEW: &str = "/api/protoroute/rules/012345abcdef/listeners/preview";

#[tokio::test]
async fn guarded_routing_recovers_a_partial_bind_and_confirms_a_live_generation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let admin_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let first_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let second_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let extra_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let extra = extra_reservation.local_addr()?;
    let live_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let live = live_reservation.local_addr()?;
    let admin = admin_reservation.local_addr()?;
    let mut addresses = [
        first_reservation.local_addr()?,
        second_reservation.local_addr()?,
    ];
    addresses.sort_unstable();
    let [first, second] = addresses;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    store.save("ferrumgate", &json!({"listen": admin.to_string()}))?;
    let rules = json!({"rules":[{
        "key":"012345abcdef", "name":"guarded fixture", "enable":false, "protocols":["tcp4"], "listenAddress":"127.0.0.1",
        "listenPorts":format!("{},{}", first.port(), second.port()),
        "routes":[{
            "name":"HTTP fixture", "protocol":"http", "domains":["fixture.test"], "targetAddresses":["127.0.0.1"],
            "targetPort":backend.local_addr()?.port()
        }]
    }]});
    store.save("protoroute", &rules)?;
    let original = store
        .load_raw("protoroute")?
        .context("original protocol routing configuration")?;
    let password = "Fixture-guarded-routing$123";
    store.save(
        "account",
        &json!({
            "username":"operator", "passwordHash":bcrypt::hash(password, 4)?,
            "sessionSecret":"fixture-session-secret-for-guarded-routing"
        }),
    )?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let session = accounts
        .login("operator", password)?
        .context("administrator session")?;
    let cookie = header::HeaderValue::from_str(&format!("gately_token={}", session.token))?;
    let origin = header::HeaderValue::from_str(&format!("http://{admin}"))?;
    drop((
        accounts,
        admin_reservation,
        first_reservation,
        second_reservation,
    ));

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id();
    let mut logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    assert!(!management_ready(&mut logs).await?);
    let request = |method, path: &str, value: &Value| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONNECTION, "close")
            .header(header::ORIGIN, &origin)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(value.to_string())))
    };
    let enabled = json!({"enable":true});
    let preview = || request(Method::POST, PREVIEW, &enabled);
    let stage = |body: &Value, receipt: Option<&header::HeaderValue>| {
        let mut request = request(Method::PUT, RULE_ENABLE, body)?;
        request
            .headers_mut()
            .insert("x-gately-confirm", "1".parse()?);
        if let Some(receipt) = receipt {
            request.headers_mut().insert(RECEIPT, receipt.clone());
        }
        Ok::<_, anyhow::Error>(request)
    };
    let restart = || request(Method::POST, "/api/system/restart", &Value::Null);
    assert_eq!(
        exchange(admin, stage(&enabled, None)?).await?.0,
        StatusCode::PRECONDITION_REQUIRED
    );
    let reserved = TcpListener::bind(second).await?;
    let (status, headers, findings) = exchange(admin, preview()?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(findings[0]["module"], "protoroute");
    assert!(!headers.contains_key(RECEIPT));
    drop(reserved);
    let (status, headers, findings) = exchange(admin, preview()?).await?;
    assert_eq!((status, findings), (StatusCode::OK, json!([])));
    let receipt = headers.get(RECEIPT).context("preview receipt")?;
    assert_eq!(
        exchange(admin, stage(&json!({"enable":false}), Some(receipt))?)
            .await?
            .0,
        StatusCode::CONFLICT
    );
    let mut drifted = original.clone();
    drifted.push(b'\n');
    store.write_raw("protoroute", &drifted)?;
    assert_eq!(
        exchange(admin, stage(&enabled, Some(receipt))?).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("protoroute")?, Some(drifted));
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    store.write_raw("protoroute", &original)?;
    let (status, headers, body) = exchange(admin, stage(&enabled, Some(receipt))?).await?;
    assert_eq!((status, body), (StatusCode::OK, json!({"ok":true})));
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert!(TcpStream::connect(first).await.is_err());

    let staged = store.load_raw("protoroute")?;
    let (status, headers, mut fallback) =
        exchange(admin, request(Method::GET, RULE_FALLBACK, &Value::Null)?).await?;
    assert_eq!(status, StatusCode::OK);
    fallback["sniffTimeout"] = json!(0.2);
    let mut update_fallback = request(Method::PUT, RULE_FALLBACK, &fallback)?;
    update_fallback.headers_mut().insert(
        header::IF_MATCH,
        headers["x-ferrumgate-config-revision"].clone(),
    );
    assert_eq!(
        exchange(admin, update_fallback).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("protoroute")?, staged);

    let (status, headers, _) =
        exchange(admin, request(Method::GET, RULE_ROUTES, &Value::Null)?).await?;
    assert_eq!(status, StatusCode::OK);
    let mut update_routes = request(Method::PUT, RULE_ROUTES, &json!([]))?;
    update_routes.headers_mut().insert(
        header::IF_MATCH,
        headers["x-ferrumgate-config-revision"].clone(),
    );
    assert_eq!(
        exchange(admin, update_routes).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        exchange(
            admin,
            request(Method::PUT, RULE_ENABLE, &json!({"enable":false}))?
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("protoroute")?, staged);

    let occupied = TcpListener::bind(second).await?;
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(management_ready(&mut logs).await?);
    assert_eq!(child.id(), pid);
    assert_eq!(
        store.load_raw("protoroute")?.as_deref(),
        Some(original.as_slice())
    );
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    drop(TcpListener::bind(first).await?);
    drop(occupied);
    assert_eq!(
        exchange(admin, stage(&enabled, Some(receipt))?).await?.0,
        StatusCode::CONFLICT
    );

    let (_, headers, _) = exchange(admin, preview()?).await?;
    let fresh = headers.get(RECEIPT).context("fresh preview receipt")?;
    assert_eq!(
        exchange(admin, stage(&enabled, Some(fresh))?).await?.0,
        StatusCode::OK
    );
    let (_, _, pending) = exchange(
        admin,
        request(Method::GET, "/api/system/confirm", &Value::Null)?,
    )
    .await?;
    assert_eq!(pending["modules"], json!(["protoroute"]));
    assert_eq!(pending["status"], "waitRestart");
    let version = pending["id"].as_str().context("staged version")?;
    let mut cancel = request(Method::POST, "/api/system/confirm/rollback", &Value::Null)?;
    cancel
        .headers_mut()
        .insert(header::IF_MATCH, format!("\"{version}\"").parse()?);
    assert_eq!(
        exchange(admin, cancel).await?.2,
        json!({"result":"rolledBack"})
    );
    assert_eq!(
        store.load_raw("protoroute")?.as_deref(),
        Some(original.as_slice())
    );
    let (_, headers, _) = exchange(admin, preview()?).await?;
    let fresh = headers.get(RECEIPT).context("preview after cancellation")?;
    assert_eq!(
        exchange(admin, stage(&enabled, Some(fresh))?).await?.0,
        StatusCode::OK
    );
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(!management_ready(&mut logs).await?);
    assert_eq!(child.id(), pid);
    let check_relay = async |address: SocketAddr| {
        timeout(DEADLINE, async {
            let mut client = loop {
                match TcpStream::connect(address).await {
                    Ok(client) => break client,
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n";
            client.write_all(REQUEST).await?;
            let (mut peer, _) = backend.accept().await?;
            let mut received = [0u8; REQUEST.len()];
            peer.read_exact(&mut received).await?;
            assert_eq!(&received, REQUEST);
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| format!("relay at {address} did not become usable"))?
    };
    for address in addresses {
        check_relay(address).await?;
    }
    let confirm = || async {
        let (status, _, offer) = exchange(
            admin,
            request(Method::GET, "/api/system/confirm/offer", &Value::Null)?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(offer["modules"], json!(["protoroute"]));
        let proof = offer["confirmationProof"]
            .as_str()
            .context("confirmation proof")?;
        timeout(DEADLINE, async {
            let mut upgrade = format!("ws://{admin}/api/system/confirm/connect-versioned")
                .into_client_request()?;
            upgrade.headers_mut().insert(header::ORIGIN, origin.clone());
            upgrade.headers_mut().insert(header::COOKIE, cookie.clone());
            let (mut socket, _) = client_async(upgrade, TcpStream::connect(admin).await?).await?;
            socket
                .send(Message::text(format!("confirm:{proof}")))
                .await?;
            let result = socket.next().await.context("confirmation response")??;
            assert_eq!(
                serde_json::from_str::<Value>(result.to_text()?)?,
                json!({"result":"confirmed"})
            );
            Ok::<_, anyhow::Error>(())
        })
        .await?
    };
    confirm().await?;
    assert!(fg_config::confirm::read_state(directory.path()).is_none());

    let body = json!({"port": extra.port()});
    let append_preview = || request(Method::POST, APPEND_PREVIEW, &body);
    let (status, headers, findings) = exchange(admin, append_preview()?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(findings[0]["module"], "protoroute");
    assert!(!headers.contains_key(RECEIPT));
    drop(extra_reservation);
    assert_eq!(
        exchange(admin, request(Method::POST, APPEND, &body)?)
            .await?
            .0,
        StatusCode::PRECONDITION_REQUIRED,
    );
    let (status, headers, findings) = exchange(admin, append_preview()?).await?;
    assert_eq!((status, findings), (StatusCode::OK, json!([])));
    let append_receipt = headers.get(RECEIPT).context("listener append receipt")?;
    let append = |body: &Value, receipt: &header::HeaderValue| {
        let mut request = request(Method::POST, APPEND, body)?;
        request
            .headers_mut()
            .insert("x-gately-confirm", "1".parse()?);
        request.headers_mut().insert(RECEIPT, receipt.clone());
        Ok::<_, anyhow::Error>(request)
    };
    assert_eq!(
        exchange(
            admin,
            append(&json!({"port": first.port()}), append_receipt)?
        )
        .await?
        .0,
        StatusCode::CONFLICT,
    );
    let previous = store
        .load_raw("protoroute")?
        .context("active routing configuration")?;
    let mut drifted = previous.clone();
    drifted.push(b'\n');
    store.write_raw("protoroute", &drifted)?;
    assert_eq!(
        exchange(admin, append(&body, append_receipt)?).await?.0,
        StatusCode::CONFLICT,
    );
    assert_eq!(store.load_raw("protoroute")?, Some(drifted));
    let (_, headers, _) = exchange(admin, append_preview()?).await?;
    let append_receipt = headers
        .get(RECEIPT)
        .context("fresh listener append receipt")?;
    let (status, headers, result) = exchange(admin, append(&body, append_receipt)?).await?;
    assert_eq!((status, result), (StatusCode::OK, json!({"ok":true})));
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert!(TcpStream::connect(extra).await.is_err());
    check_relay(first).await?;
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(!management_ready(&mut logs).await?);
    assert_eq!(child.id(), pid);
    for address in [first, second, extra] {
        check_relay(address).await?;
    }
    confirm().await?;
    assert!(fg_config::confirm::read_state(directory.path()).is_none());

    let previous = store.load_raw("protoroute")?.context("pre-append bytes")?;
    let live_body = json!({"port": live.port(), "live": true});
    let guarded_body = json!({"port": live.port()});
    drop(live_reservation);
    let preview_body = |body: &Value| request(Method::POST, APPEND_PREVIEW, body);
    let (_, guarded_receipt, _) = exchange(admin, preview_body(&guarded_body)?).await?;
    let (status, live_receipt, findings) = exchange(admin, preview_body(&live_body)?).await?;
    assert_eq!((status, findings), (StatusCode::OK, json!([])));
    let live_receipt = live_receipt.get(RECEIPT).context("live append receipt")?;
    let guarded_receipt = guarded_receipt
        .get(RECEIPT)
        .context("guarded append receipt")?;
    assert_eq!(
        exchange(admin, append(&live_body, guarded_receipt)?)
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        exchange(admin, append(&guarded_body, live_receipt)?)
            .await?
            .0,
        StatusCode::CONFLICT
    );

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n";
    let mut held = TcpStream::connect(first).await?;
    held.write_all(REQUEST).await?;
    let (mut peer, _) = timeout(DEADLINE, backend.accept()).await??;
    let mut request_bytes = [0; REQUEST.len()];
    timeout(DEADLINE, peer.read_exact(&mut request_bytes)).await??;
    assert_eq!(&request_bytes, REQUEST);

    let blocked = TcpListener::bind(live).await?;
    assert_eq!(
        exchange(admin, append(&live_body, live_receipt)?).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("protoroute")?, Some(previous.clone()));
    drop(blocked);

    let mut staged: Value = serde_json::from_slice(&previous)?;
    staged["rules"][0]["remark"] = json!("unrelated staged edit");
    let staged = serde_json::to_vec(&staged)?;
    store.write_raw("protoroute", &staged)?;
    assert_eq!(
        exchange(admin, append(&live_body, live_receipt)?).await?.0,
        StatusCode::CONFLICT
    );
    let (_, staged_receipt, _) = exchange(admin, preview_body(&live_body)?).await?;
    assert_eq!(
        exchange(
            admin,
            append(
                &live_body,
                staged_receipt.get(RECEIPT).context("staged receipt")?
            )?
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("protoroute")?, Some(staged));
    assert!(TcpStream::connect(live).await.is_err());
    store.write_raw("protoroute", &previous)?;

    let (status, headers, result) = exchange(admin, append(&live_body, live_receipt)?).await?;
    assert_eq!((status, result), (StatusCode::OK, json!({"ok":true})));
    assert_eq!(headers["x-ferrumgate-activation"], "live");
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    const ECHO: &[u8] = b"existing relay survives";
    peer.write_all(ECHO).await?;
    let mut echo = [0; ECHO.len()];
    timeout(DEADLINE, held.read_exact(&mut echo)).await??;
    assert_eq!(&echo, ECHO);
    check_relay(live).await?;
    assert_eq!(
        exchange(admin, append(&live_body, live_receipt)?).await?.0,
        StatusCode::CONFLICT
    );
    let (status, _, rules) = exchange(admin, request(Method::GET, RULES, &Value::Null)?).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        rules[0]["listeners"]
            .as_array()
            .context("listener list")?
            .iter()
            .any(|listener| { listener["port"] == live.port() && listener["listening"] == true })
    );
    drop((held, peer));
    let version = store.versions("protoroute")?.remove(0).id;
    assert_eq!(store.read_version("protoroute", &version)?, previous);

    let get_revision = || async {
        let (status, headers, _) =
            exchange(admin, request(Method::GET, RULE_ROUTES, &Value::Null)?).await?;
        assert_eq!(status, StatusCode::OK);
        headers
            .get("x-ferrumgate-config-revision")
            .cloned()
            .context("saved routing revision")
    };
    let remove = |port, expected: Option<&header::HeaderValue>| {
        let path = format!("{APPEND}/{port}");
        let mut request = request(Method::DELETE, &path, &Value::Null)?;
        request
            .headers_mut()
            .insert("x-gately-confirm", "1".parse()?);
        if let Some(expected) = expected {
            request
                .headers_mut()
                .insert(header::IF_MATCH, expected.clone());
        }
        Ok::<_, anyhow::Error>(request)
    };
    let revision = get_revision().await?;
    assert_eq!(
        exchange(admin, remove(live.port(), None)?).await?.0,
        StatusCode::PRECONDITION_REQUIRED
    );
    assert_eq!(
        exchange(
            admin,
            remove(backend.local_addr()?.port(), Some(&revision))?
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );

    let appended = store.load_raw("protoroute")?.context("live append bytes")?;
    let mut changed: Value = serde_json::from_slice(&appended)?;
    changed["rules"][0]["remark"] = json!("staged during removal");
    let changed = serde_json::to_vec(&changed)?;
    store.write_raw("protoroute", &changed)?;
    assert_eq!(
        exchange(admin, remove(live.port(), Some(&revision))?)
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        exchange(admin, remove(live.port(), Some(&get_revision().await?))?)
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("protoroute")?, Some(changed));
    store.write_raw("protoroute", &appended)?;

    let mut held_live = TcpStream::connect(live).await?;
    held_live.write_all(REQUEST).await?;
    let (mut live_peer, _) = timeout(DEADLINE, backend.accept()).await??;
    timeout(DEADLINE, live_peer.read_exact(&mut request_bytes)).await??;
    assert_eq!(&request_bytes, REQUEST);
    let (status, headers, result) = exchange(admin, remove(live.port(), Some(&revision))?).await?;
    assert_eq!((status, result), (StatusCode::OK, json!({"ok":true})));
    assert_eq!(headers["x-ferrumgate-activation"], "live");
    assert!(TcpStream::connect(live).await.is_err());
    let removed: Value =
        serde_json::from_slice(&store.load_raw("protoroute")?.context("removal bytes")?)?;
    let ports = fg_protoroute::validate::parse_listen_ports(
        removed["rules"][0]["listenPorts"]
            .as_str()
            .context("remaining ports")?,
    )
    .map_err(anyhow::Error::msg)?;
    assert!(
        ports
            .iter()
            .all(|&(first, last)| !(first..=last).contains(&live.port()))
    );
    held_live.write_all(ECHO).await?;
    timeout(DEADLINE, live_peer.read_exact(&mut echo)).await??;
    assert_eq!(&echo, ECHO);
    live_peer.write_all(ECHO).await?;
    timeout(DEADLINE, held_live.read_exact(&mut echo)).await??;
    assert_eq!(&echo, ECHO);
    drop((held_live, live_peer));
    for address in [first, second, extra] {
        check_relay(address).await?;
    }
    let (status, headers, findings) = exchange(admin, preview_body(&live_body)?).await?;
    assert_eq!((status, findings), (StatusCode::OK, json!([])));
    let receipt = headers.get(RECEIPT).context("re-append receipt")?;
    assert_eq!(
        exchange(admin, append(&live_body, receipt)?).await?.0,
        StatusCode::OK
    );

    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(!management_ready(&mut logs).await?);
    check_relay(live).await?;
    let mut held_started = TcpStream::connect(live).await?;
    held_started.write_all(REQUEST).await?;
    let (mut started_peer, _) = timeout(DEADLINE, backend.accept()).await??;
    timeout(DEADLINE, started_peer.read_exact(&mut request_bytes)).await??;
    assert_eq!(&request_bytes, REQUEST);
    let revision = get_revision().await?;
    let (status, headers, result) = exchange(admin, remove(live.port(), Some(&revision))?).await?;
    assert_eq!((status, result), (StatusCode::OK, json!({"ok":true})));
    assert_eq!(headers["x-ferrumgate-activation"], "live");
    assert!(TcpStream::connect(live).await.is_err());
    let after_restart_removal: Value = serde_json::from_slice(
        &store
            .load_raw("protoroute")?
            .context("startup removal bytes")?,
    )?;
    assert_eq!(after_restart_removal, removed);
    started_peer.write_all(ECHO).await?;
    timeout(DEADLINE, held_started.read_exact(&mut echo)).await??;
    assert_eq!(&echo, ECHO);
    held_started.write_all(ECHO).await?;
    timeout(DEADLINE, started_peer.read_exact(&mut echo)).await??;
    assert_eq!(&echo, ECHO);
    drop((held_started, started_peer));
    for address in [first, second, extra] {
        check_relay(address).await?;
    }

    child.kill().await?;
    let output = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["rollback", "--admin-dir"])
        .arg(directory.path())
        .args([
            "--config",
            "protoroute",
            "--version",
            &version.to_string(),
            "--yes",
        ])
        .output()
        .await?;
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(store.load_raw("protoroute")?, Some(previous));
    let (_fgate, _, _output) = start_fgate(directory.path()).await?;
    check_relay(first).await?;
    assert!(TcpStream::connect(live).await.is_err());
    Ok(())
}

#[tokio::test]
async fn dual_family_routing_port_changes_preserve_established_relays() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let admin_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let admin = admin_reservation.local_addr()?;
    let (first_v4, first_v6) = reserve_dual_listener_port().await?;
    let (second_v4, second_v6) = reserve_dual_listener_port().await?;
    let removed = first_v4.local_addr()?.port();
    let retained = second_v4.local_addr()?.port();
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let password = "Fixture-dual-routing$123";
    store.save("ferrumgate", &json!({"listen": admin.to_string()}))?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash(password, 4)?,
            "sessionSecret": "fixture-session-secret-for-dual-routing"
        }),
    )?;
    store.save(
        "protoroute",
        &json!({"rules": [{
            "key": "012345abcdef", "name": "dual family fixture", "enable": true,
            "protocols": ["tcp4", "tcp6"], "listenPorts": format!("{removed},{retained}"),
            "access": {"enable": true, "whitelist": ["127.0.0.1", "::1"]},
            "routes": [{
                "name": "HTTP fixture", "protocol": "http", "domains": ["fixture.test"],
                "targetAddresses": ["127.0.0.1"], "targetPort": backend.local_addr()?.port()
            }]
        }]}),
    )?;
    let original = store
        .load_raw("protoroute")?
        .context("original routing bytes")?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let session = accounts
        .login("operator", password)?
        .context("admin login")?;
    let cookie = header::HeaderValue::from_str(&format!("gately_token={}", session.token))?;
    drop((accounts, admin_reservation, first_v4, second_v4, second_v6));

    let start = || -> Result<_> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["run", "-c"])
            .arg(directory.path())
            .env_remove("FERRUMGATE_APPLY_DIR")
            .env_remove("FERRUMGATE_DEMO")
            .env("FERRUMGATE_LOG_LEVEL", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
        Ok((child, logs))
    };
    let request = |method, path: &str| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONNECTION, "close")
            .header(header::ORIGIN, format!("http://{admin}"))
            .header(header::COOKIE, &cookie)
    };
    let revision = || async {
        let (status, headers, _) = exchange(
            admin,
            request(Method::GET, RULE_ROUTES).body(Full::default())?,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        headers
            .get("x-ferrumgate-config-revision")
            .cloned()
            .context("revision")
    };
    let remove = |port, expected: &header::HeaderValue| {
        request(Method::DELETE, &format!("{APPEND}/{port}"))
            .header("x-gately-confirm", "1")
            .header(header::IF_MATCH, expected)
            .body(Full::default())
    };
    let addresses = |port| {
        [
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
        ]
    };
    let relay = |address| {
        let backend = &backend;
        async move {
            timeout(DEADLINE, async {
                let mut client = loop {
                    match TcpStream::connect(address).await {
                        Ok(client) => break client,
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        Err(error) => return Err(error.into()),
                    }
                };
                const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n";
                client.write_all(REQUEST).await?;
                let (mut target, _) = backend.accept().await?;
                let mut bytes = [0; REQUEST.len()];
                target.read_exact(&mut bytes).await?;
                assert_eq!(&bytes, REQUEST);
                Ok::<_, anyhow::Error>((client, target))
            })
            .await
            .with_context(|| format!("routing at {address} did not become usable"))?
        }
    };

    let (mut child, mut logs) = start()?;
    management_ready(&mut logs).await?;
    drop(relay(addresses(removed)[0]).await?);
    let initial_revision = revision().await?;
    assert_eq!(
        exchange(admin, remove(removed, &initial_revision)?)
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        store.load_raw("protoroute")?.as_deref(),
        Some(original.as_slice())
    );
    drop(relay(addresses(removed)[0]).await?);
    child.kill().await?;
    drop(first_v6);

    let (mut child, mut logs) = start()?;
    management_ready(&mut logs).await?;
    let [ipv4, ipv6] = addresses(removed);
    let mut relays = [relay(ipv4).await?, relay(ipv6).await?];
    let (status, headers, body) = exchange(admin, remove(removed, &initial_revision)?).await?;
    assert_eq!((status, body), (StatusCode::OK, json!({"ok": true})));
    assert_eq!(headers["x-ferrumgate-activation"], "live");
    for address in [ipv4, ipv6] {
        assert!(
            timeout(DEADLINE, TcpStream::connect(address))
                .await?
                .is_err()
        );
    }
    for (client, target) in &mut relays {
        client.write_all(b"ping").await?;
        let mut bytes = [0; 4];
        timeout(DEADLINE, target.read_exact(&mut bytes)).await??;
        assert_eq!(&bytes, b"ping");
        target.write_all(b"pong").await?;
        timeout(DEADLINE, client.read_exact(&mut bytes)).await??;
        assert_eq!(&bytes, b"pong");
    }
    for address in addresses(retained) {
        drop(relay(address).await?);
    }
    let (status, _, rules) =
        exchange(admin, request(Method::GET, RULES).body(Full::default())?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        rules[0]["listeners"],
        json!([
            {"protocol": "tcp4", "port": retained, "listening": true},
            {"protocol": "tcp6", "port": retained, "listening": true}
        ])
    );
    assert_eq!(
        exchange(admin, remove(retained, &initial_revision)?)
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        exchange(admin, remove(retained, &revision().await?)?)
            .await?
            .0,
        StatusCode::CONFLICT
    );
    let saved: Value = serde_json::from_slice(
        &store
            .load_raw("protoroute")?
            .context("saved routing bytes")?,
    )?;
    assert_eq!(saved["rules"][0]["listenPorts"], retained.to_string());

    let (append_v4, append_v6) = reserve_dual_listener_port().await?;
    let appended = append_v4.local_addr()?.port();
    drop(append_v4);
    let preview_append = |live| {
        request(Method::POST, APPEND_PREVIEW)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                json!({"port": appended, "live": live}).to_string(),
            )))
    };
    let append = |receipt: &header::HeaderValue| {
        request(Method::POST, APPEND)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-gately-confirm", "1")
            .header(RECEIPT, receipt)
            .body(Full::new(Bytes::from(
                json!({"port": appended, "live": true}).to_string(),
            )))
    };
    let (status, headers, findings) = exchange(admin, preview_append(true)?).await?;
    assert_eq!(status, StatusCode::OK, "{findings}");
    assert_eq!(findings.as_array().context("preview findings")?.len(), 1);
    assert!(!headers.contains_key(RECEIPT));
    drop(append_v6);
    assert_eq!(
        exchange(admin, preview_append(false)?).await?.0,
        StatusCode::BAD_REQUEST
    );
    let (status, headers, findings) = exchange(admin, preview_append(true)?).await?;
    assert_eq!((status, findings), (StatusCode::OK, json!([])));
    let receipt = headers.get(RECEIPT).context("dual-family append receipt")?;

    let ipv6_blocker = tokio::net::TcpSocket::new_v6()?;
    socket2::SockRef::from(&ipv6_blocker).set_only_v6(true)?;
    ipv6_blocker.bind((std::net::Ipv6Addr::UNSPECIFIED, appended).into())?;
    let ipv6_blocker = ipv6_blocker.listen(1)?;
    let before_append = store.load_raw("protoroute")?;
    assert_eq!(
        exchange(admin, append(receipt)?).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("protoroute")?, before_append);
    assert!(TcpStream::connect(addresses(appended)[0]).await.is_err());
    drop(ipv6_blocker);

    let (status, headers, response) = exchange(admin, append(receipt)?).await?;
    assert_eq!((status, response), (StatusCode::OK, json!({"ok": true})));
    assert_eq!(headers["x-ferrumgate-activation"], "live");
    for port in [retained, appended] {
        for address in addresses(port) {
            drop(relay(address).await?);
        }
    }
    for (client, target) in &mut relays {
        client.write_all(b"keep").await?;
        let mut bytes = [0; 4];
        timeout(DEADLINE, target.read_exact(&mut bytes)).await??;
        assert_eq!(&bytes, b"keep");
    }
    let saved: Value = serde_json::from_slice(
        &store
            .load_raw("protoroute")?
            .context("dual listener append")?,
    )?;
    assert_eq!(
        saved["rules"][0]["listenPorts"],
        format!("{retained},{appended}")
    );
    child.kill().await?;
    Ok(())
}

async fn reserve_dual_listener_port() -> Result<(TcpListener, TcpListener)> {
    for _ in 0..8 {
        let ipv4 = TcpListener::bind("0.0.0.0:0").await?;
        let ipv6 = tokio::net::TcpSocket::new_v6()?;
        socket2::SockRef::from(&ipv6).set_only_v6(true)?;
        let address =
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, ipv4.local_addr()?.port()));
        match ipv6.bind(address) {
            Ok(()) => return Ok((ipv4, ipv6.listen(1)?)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("could not reserve a TCP port on both protocol families")
}

async fn management_ready(logs: &mut Lines<impl AsyncBufRead + Unpin>) -> Result<bool> {
    timeout(DEADLINE, async {
        let mut rolled_back = false;
        while let Some(line) = logs.next_line().await? {
            anyhow::ensure!(!line.starts_with("Error:"), "{line}");
            rolled_back |= line.contains("reason=\"listenerBind\"");
            if line.contains("management ready") {
                return Ok(rolled_back);
            }
        }
        anyhow::bail!("management stopped before publishing readiness");
    })
    .await?
}
