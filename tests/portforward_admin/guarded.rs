use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncBufRead, Lines};
use tokio_tungstenite::{
    client_async,
    tungstenite::{Message, client::IntoClientRequest},
};

const ENABLE: &str = "/api/portforward/rules-enable";
const PREVIEW: &str = "x-ferrumgate-portforward-preview";

#[tokio::test]
async fn guarded_forwarding_recovers_failed_tcp_and_udp_binds_then_confirms() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let admin_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let forwarding_reservation = TcpListener::bind("127.0.0.1:0").await?;
    let forwarding = forwarding_reservation.local_addr()?;
    let udp_reservation = UdpSocket::bind(forwarding).await?;
    let admin = admin_reservation.local_addr()?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let udp_backend = UdpSocket::bind(backend.local_addr()?).await?;
    let settings = json!({"listen":admin.to_string()});
    store.save("ferrumgate", &settings)?;
    let config = json!({
        "rules": [{
            "key":"candidate", "enable":false, "protocols":["tcp","udp"],
            "listen_address":"127.0.0.1", "listen_ports":forwarding.port().to_string(),
            "target_addresses":[backend.local_addr()?.to_string()]
        }]
    });
    store.save("portforward", &config)?;
    let original = store
        .load_raw("portforward")?
        .context("original configuration")?;
    let password = "Fixture-guarded-forwarding$123";
    store.save(
        "account",
        &json!({
            "username":"operator", "passwordHash":bcrypt::hash(password, 4)?,
            "sessionSecret":"fixture-session-secret-for-guarded-forwarding"
        }),
    )?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let session = accounts
        .login("operator", password)?
        .context("administrator session")?;
    let cookie = format!("gately_token={}", session.token);
    drop((
        accounts,
        admin_reservation,
        forwarding_reservation,
        udp_reservation,
    ));
    let origin = format!("http://{admin}");
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory.path())
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id();
    let mut logs = BufReader::new(child.stderr.take().context("startup log")?).lines();
    assert!(!ready(&mut logs).await?);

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
    let candidate = json!({"keys":["candidate"],"enable":true});
    let preview = || {
        request(
            Method::POST,
            "/api/system/access-path/check",
            &json!({
                "method":"PUT","path":ENABLE,"body":candidate
            }),
        )
    };
    let stage = |value: &Value, receipt: Option<&hyper::header::HeaderValue>| {
        let mut request = request(Method::PUT, ENABLE, value)?;
        request
            .headers_mut()
            .insert("x-gately-confirm", "1".parse()?);
        if let Some(receipt) = receipt {
            request.headers_mut().insert(PREVIEW, receipt.clone());
        }
        Ok::<_, anyhow::Error>(request)
    };
    let restart = || request(Method::POST, "/api/system/restart", &Value::Null);
    assert_eq!(
        exchange(admin, stage(&candidate, None)?).await?.0,
        StatusCode::PRECONDITION_REQUIRED
    );

    let occupied = UdpSocket::bind(forwarding).await?;
    let (status, risks, headers) = exchange(admin, preview()?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(risks[0]["module"], "portforward");
    assert!(!headers.contains_key(PREVIEW));
    drop(occupied);

    let (_, _, headers) = exchange(admin, preview()?).await?;
    let receipt = headers.get(PREVIEW).context("initial preview receipt")?;
    let mut drifted = original.clone();
    drifted.push(b'\n');
    store.write_raw("portforward", &drifted)?;
    assert_eq!(
        exchange(admin, stage(&candidate, Some(receipt))?).await?.0,
        StatusCode::CONFLICT
    );
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    assert_eq!(store.load_raw("portforward")?, Some(drifted));
    store.write_raw("portforward", &original)?;
    let (_, _, headers) = exchange(admin, preview()?).await?;
    let receipt = headers
        .get(PREVIEW)
        .context("cancellation preview receipt")?;
    assert_eq!(
        exchange(admin, stage(&candidate, Some(receipt))?).await?.0,
        StatusCode::OK
    );
    let status = request(Method::GET, "/api/system/confirm", &Value::Null)?;
    let (_, view, _) = exchange(admin, status).await?;
    assert_eq!(view["modules"], json!(["portforward"]));
    let version = view["id"].as_str().context("staged version")?;
    let mut cancel = request(Method::POST, "/api/system/confirm/rollback", &Value::Null)?;
    cancel
        .headers_mut()
        .insert(header::IF_MATCH, format!("\"{version}\"").parse()?);
    assert_eq!(
        exchange(admin, cancel).await?.1,
        json!({"result":"rolledBack"})
    );
    assert_eq!(
        store.load_raw("portforward")?.as_deref(),
        Some(original.as_slice())
    );

    for block_udp in [false, true] {
        let (status, findings, headers) = exchange(admin, preview()?).await?;
        assert_eq!((status, findings), (StatusCode::OK, json!([])));
        let receipt = headers.get(PREVIEW).context("preview receipt")?;
        let different = json!({"keys":["candidate"],"enable":false});
        assert_eq!(
            exchange(admin, stage(&different, Some(receipt))?).await?.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            store.load_raw("portforward")?.as_deref(),
            Some(original.as_slice())
        );
        let (status, body, headers) = exchange(admin, stage(&candidate, Some(receipt))?).await?;
        assert_eq!(
            (status, body["changed"].as_u64()),
            (StatusCode::OK, Some(1))
        );
        assert_eq!(headers["x-ferrumgate-activation"], "restart");
        assert!(TcpStream::connect(forwarding).await.is_err());
        let tcp = if block_udp {
            None
        } else {
            Some(TcpListener::bind(forwarding).await?)
        };
        let udp = if block_udp {
            Some(UdpSocket::bind(forwarding).await?)
        } else {
            None
        };
        assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
        assert!(
            ready(&mut logs).await?,
            "failed listener startup did not restore the candidate"
        );
        assert_eq!(child.id(), pid);
        assert_eq!(
            store.load_raw("portforward")?.as_deref(),
            Some(original.as_slice())
        );
        assert!(fg_config::confirm::read_state(directory.path()).is_none());
        drop((tcp, udp));
    }

    let (_, _, headers) = exchange(admin, preview()?).await?;
    let receipt = headers.get(PREVIEW).context("fresh preview receipt")?;
    assert_eq!(
        exchange(admin, stage(&candidate, Some(receipt))?).await?.0,
        StatusCode::OK
    );
    let saved = store.load_raw("portforward")?;
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(!ready(&mut logs).await?);
    assert_eq!(child.id(), pid);
    timeout(DEADLINE, async {
        let mut tcp = TcpStream::connect(forwarding).await?;
        tcp.write_all(b"tcp").await?;
        let (mut target, _) = backend.accept().await?;
        let mut data = [0; 3];
        target.read_exact(&mut data).await?;
        assert_eq!(&data, b"tcp");
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        udp.send_to(b"udp", forwarding).await?;
        let (size, relay) = udp_backend.recv_from(&mut data).await?;
        assert_eq!(&data[..size], b"udp");
        udp_backend.send_to(b"ack", relay).await?;
        let (size, _) = udp.recv_from(&mut data).await?;
        assert_eq!(&data[..size], b"ack");
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let offer = request(Method::GET, "/api/system/confirm/offer", &Value::Null)?;
    let (status, body, _) = exchange(admin, offer).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["modules"], json!(["portforward"]));
    let proof = body["confirmationProof"]
        .as_str()
        .context("confirmation proof")?;
    confirm(admin, &origin, &cookie, proof).await?;
    assert_eq!(store.load_raw("portforward")?, saved);
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    Ok(())
}

#[tokio::test]
async fn guarded_udp_listener_append_checks_receipt_and_recovers_conflicting_binds() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let admin_reserved = TcpListener::bind("127.0.0.1:0").await?;
    let admin = admin_reserved.local_addr()?;
    let primary_reserved = UdpSocket::bind("127.0.0.1:0").await?;
    let primary = primary_reserved.local_addr()?;
    // A TCP owner using the same number does not occupy the UDP endpoint.
    let secondary_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let secondary = secondary_tcp.local_addr()?;
    let secondary_udp = UdpSocket::bind(secondary).await?;
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let original_rule = json!({
        "key":"edge", "enable":true, "protocols":["udp"], "listen_address":"127.0.0.1",
        "listen_ports":primary.port().to_string(), "target_addresses":[backend.local_addr()?.to_string()]
    });
    store.save("ferrumgate", &json!({"listen":admin.to_string()}))?;
    store.save("portforward", &json!({"rules":[original_rule]}))?;
    let original = store
        .load_raw("portforward")?
        .context("original configuration")?;
    let password = "Fixture-guarded-udp-append$123";
    store.save(
        "account",
        &json!({
            "username":"operator", "passwordHash":bcrypt::hash(password, 4)?,
            "sessionSecret":"fixture-session-secret-for-guarded-udp-append"
        }),
    )?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let session = accounts
        .login("operator", password)?
        .context("administrator session")?;
    let cookie = format!("gately_token={}", session.token);
    let tokens = TokenManager::open(store.clone(), ["portforward".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "forwarding-writer".into(),
            scopes: vec!["portforward:write".into()],
            group: None,
            disabled: false,
            expires_at: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop((accounts, tokens, admin_reserved, primary_reserved));
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory.path())
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id();
    let mut logs = BufReader::new(child.stderr.take().context("startup log")?).lines();
    assert!(!ready(&mut logs).await?);

    let origin = format!("http://{admin}");
    let path = "/api/portforward/rules/edge";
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
    let preview = |path: &str, body: &Value| {
        request(
            Method::POST,
            "/api/system/access-path/check",
            &json!({"method":"PUT", "path":path, "body":body}),
        )
    };
    let stage = |value: &Value, receipt: Option<&hyper::header::HeaderValue>| {
        let mut request = request(Method::PUT, path, value)?;
        request
            .headers_mut()
            .insert("x-gately-confirm", "1".parse()?);
        if let Some(receipt) = receipt {
            request.headers_mut().insert(PREVIEW, receipt.clone());
        }
        Ok::<_, anyhow::Error>(request)
    };
    let restart = || request(Method::POST, "/api/system/restart", &Value::Null);
    let mut candidate = original_rule.clone();
    candidate["listen_ports"] = json!(format!("{},{}", primary.port(), secondary.port()));
    let (status, risks, headers) = exchange(admin, preview(path, &candidate)?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(risks[0]["addr"], secondary.to_string());
    assert!(!headers.contains_key(PREVIEW));
    drop(secondary_udp);

    let mut removal = candidate.clone();
    removal["listen_ports"] = json!(secondary.port().to_string());
    let (_, _, headers) = exchange(admin, preview(path, &removal)?).await?;
    assert!(!headers.contains_key(PREVIEW));
    let (status, risks, headers) = exchange(admin, preview(path, &candidate)?).await?;
    assert_eq!((status, risks), (StatusCode::OK, json!([])));
    assert!(!headers.contains_key("x-ferrumgate-web-listener-preview"));
    let receipt = headers.get(PREVIEW).context("UDP append receipt")?;
    assert_eq!(
        exchange(admin, stage(&candidate, None)?).await?.0,
        StatusCode::PRECONDITION_REQUIRED
    );
    let mut untrusted = stage(&candidate, Some(receipt))?;
    untrusted.headers_mut().remove(header::COOKIE);
    untrusted
        .headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    assert_eq!(exchange(admin, untrusted).await?.0, StatusCode::FORBIDDEN);
    let mut edited = candidate.clone();
    edited["remark"] = json!("different request");
    assert_eq!(
        exchange(admin, stage(&edited, Some(receipt))?).await?.0,
        StatusCode::CONFLICT
    );
    let (_, _, batch_headers) = exchange(
        admin,
        preview(ENABLE, &json!({"keys":["edge"],"enable":true}))?,
    )
    .await?;
    let batch_receipt = batch_headers.get(PREVIEW).context("batch receipt")?;
    assert_eq!(
        exchange(admin, stage(&candidate, Some(batch_receipt))?)
            .await?
            .0,
        StatusCode::CONFLICT
    );

    let mut drifted = original.clone();
    drifted.push(b'\n');
    store.write_raw("portforward", &drifted)?;
    assert_eq!(
        exchange(admin, stage(&candidate, Some(receipt))?).await?.0,
        StatusCode::CONFLICT
    );
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    assert_eq!(store.load_raw("portforward")?, Some(drifted));
    store.write_raw("portforward", &original)?;

    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let relay = |listener, payload: &'static [u8]| {
        let client = &client;
        let backend = &backend;
        async move {
            timeout(DEADLINE, async {
                client.send_to(payload, listener).await?;
                let mut buf = [0; 64];
                let (len, peer) = backend.recv_from(&mut buf).await?;
                assert_eq!(&buf[..len], payload);
                backend.send_to(payload, peer).await?;
                let (len, from) = client.recv_from(&mut buf).await?;
                assert_eq!((from, &buf[..len]), (listener, payload));
                Ok::<_, anyhow::Error>(peer)
            })
            .await?
        }
    };
    let peer = relay(primary, b"before").await?;
    let (status, _, headers) = exchange(admin, stage(&candidate, Some(receipt))?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(relay(primary, b"staged").await?, peer);
    let occupied = UdpSocket::bind(secondary).await?;
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(
        ready(&mut logs).await?,
        "conflicting listener startup must restore the original"
    );
    assert_eq!(child.id(), pid);
    assert_eq!(store.load_raw("portforward")?, Some(original));
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    relay(primary, b"recovered").await?;
    drop(occupied);

    let (_, _, headers) = exchange(admin, preview(path, &candidate)?).await?;
    assert_eq!(
        exchange(admin, stage(&candidate, headers.get(PREVIEW))?)
            .await?
            .0,
        StatusCode::OK
    );
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(!ready(&mut logs).await?);
    relay(primary, b"primary").await?;
    relay(secondary, b"secondary").await?;
    let offer = request(Method::GET, "/api/system/confirm/offer", &Value::Null)?;
    let (status, body, _) = exchange(admin, offer).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["modules"], json!(["portforward"]));
    let proof = body["confirmationProof"]
        .as_str()
        .context("confirmation proof")?;
    confirm(admin, &origin, &cookie, proof).await?;
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    let saved = store
        .load_raw("portforward")?
        .context("saved configuration")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&saved)?["rules"][0]["listen_ports"],
        candidate["listen_ports"]
    );
    Ok(())
}

#[tokio::test]
async fn guarded_tcp_listener_append_keeps_live_connections_and_recovers() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let admin_reserved = TcpListener::bind("127.0.0.1:0").await?;
    let admin = admin_reserved.local_addr()?;
    let primary_reserved = TcpListener::bind("127.0.0.1:0").await?;
    let primary = primary_reserved.local_addr()?;
    let primary_udp_reserved = UdpSocket::bind(primary).await?;
    let secondary_reserved = TcpListener::bind("127.0.0.1:0").await?;
    let secondary = secondary_reserved.local_addr()?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let rule = |key: &str, protocol: &str, ports: String| -> Result<Value> {
        Ok(json!({
            "key":key, "enable":true, "protocols":[protocol], "listen_address":"127.0.0.1",
            "listen_ports":ports, "target_addresses":[backend.local_addr()?.to_string()],
        }))
    };
    let before = primary.port().to_string();
    let after = format!("{before},{}", secondary.port());
    let candidate = rule("edge", "tcp", after.clone())?;
    let udp_candidate = rule("edge-udp", "udp", after)?;
    store.save("ferrumgate", &json!({"listen":admin.to_string()}))?;
    store.save(
        "portforward",
        &json!({"rules":[rule("edge", "tcp", before.clone())?, rule("edge-udp", "udp", before)?]}),
    )?;
    let original = store.load_raw("portforward")?.context("original rules")?;
    let password = "Fixture-guarded-tcp-append$123";
    store.save(
        "account",
        &json!({
            "username":"operator", "passwordHash":bcrypt::hash(password, 4)?,
            "sessionSecret":"fixture-session-secret-for-guarded-tcp-append"
        }),
    )?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let session = accounts
        .login("operator", password)?
        .context("administrator session")?;
    let cookie = format!("gately_token={}", session.token);
    drop((
        accounts,
        admin_reserved,
        primary_reserved,
        primary_udp_reserved,
    ));

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(directory.path())
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id();
    let mut logs = BufReader::new(child.stderr.take().context("startup log")?).lines();
    assert!(!ready(&mut logs).await?);

    let path = "/api/portforward/rules/edge";
    let origin = format!("http://{admin}");
    let request = |method, path: &str, body: &Value| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONNECTION, "close")
            .header(header::ORIGIN, &origin)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
    };
    let preview = |path: &str, body: &Value| {
        request(
            Method::POST,
            "/api/system/access-path/check",
            &json!({"method":"PUT", "path":path, "body":body}),
        )
    };
    let stage = |receipt: Option<&hyper::header::HeaderValue>| {
        let mut request = request(Method::PUT, path, &candidate)?;
        request
            .headers_mut()
            .insert("x-gately-confirm", "1".parse()?);
        if let Some(receipt) = receipt {
            request.headers_mut().insert(PREVIEW, receipt.clone());
        }
        Ok::<_, anyhow::Error>(request)
    };
    let restart = || request(Method::POST, "/api/system/restart", &Value::Null);

    let (status, risks, headers) = exchange(admin, preview(path, &candidate)?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(risks[0]["addr"], secondary.to_string());
    assert!(!headers.contains_key(PREVIEW));
    let (_, udp_risks, udp_headers) = exchange(
        admin,
        preview("/api/portforward/rules/edge-udp", &udp_candidate)?,
    )
    .await?;
    assert_eq!(udp_risks, json!([]));
    let udp_receipt = udp_headers.get(PREVIEW).context("UDP append receipt")?;
    drop(secondary_reserved);
    let _secondary_udp = UdpSocket::bind(secondary).await?;
    let (status, risks, headers) = exchange(admin, preview(path, &candidate)?).await?;
    assert_eq!((status, risks), (StatusCode::OK, json!([])));
    let receipt = headers.get(PREVIEW).context("TCP append receipt")?;
    assert_eq!(
        exchange(admin, stage(None)?).await?.0,
        StatusCode::PRECONDITION_REQUIRED
    );
    assert_eq!(
        exchange(admin, stage(Some(udp_receipt))?).await?.0,
        StatusCode::CONFLICT
    );

    let mut drifted = original.clone();
    drifted.push(b'\n');
    store.write_raw("portforward", &drifted)?;
    assert_eq!(
        exchange(admin, stage(Some(receipt))?).await?.0,
        StatusCode::CONFLICT
    );
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    assert_eq!(store.load_raw("portforward")?, Some(drifted));
    store.write_raw("portforward", &original)?;

    let (mut client, mut target) = open_tcp_relay(primary, &backend).await?;
    let (status, _, headers) = exchange(admin, stage(Some(receipt))?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    timeout(DEADLINE, async {
        client.write_all(b"staged").await?;
        let mut bytes = [0; 6];
        target.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"staged");
        target.write_all(b"staged").await?;
        client.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"staged");
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    drop((client, target));

    let blocked = TcpListener::bind(secondary).await?;
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(ready(&mut logs).await?);
    assert_eq!(child.id(), pid);
    assert_eq!(store.load_raw("portforward")?, Some(original));
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    open_tcp_relay(primary, &backend).await?;
    drop(blocked);

    let (_, _, headers) = exchange(admin, preview(path, &candidate)?).await?;
    assert_eq!(
        exchange(admin, stage(headers.get(PREVIEW))?).await?.0,
        StatusCode::OK
    );
    assert_eq!(exchange(admin, restart()?).await?.0, StatusCode::OK);
    assert!(!ready(&mut logs).await?);
    open_tcp_relay(primary, &backend).await?;
    open_tcp_relay(secondary, &backend).await?;
    let (status, body, _) = exchange(
        admin,
        request(Method::GET, "/api/system/confirm/offer", &Value::Null)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["modules"], json!(["portforward"]));
    let proof = body["confirmationProof"]
        .as_str()
        .context("confirmation proof")?;
    confirm(admin, &origin, &cookie, proof).await?;
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    let saved = store
        .load_raw("portforward")?
        .context("saved configuration")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&saved)?["rules"][0]["listen_ports"],
        candidate["listen_ports"]
    );
    Ok(())
}

async fn open_tcp_relay(
    listener: SocketAddr,
    backend: &TcpListener,
) -> Result<(TcpStream, TcpStream)> {
    timeout(DEADLINE, async {
        let mut client = TcpStream::connect(listener).await?;
        client.write_all(b"before").await?;
        let (mut target, _) = backend.accept().await?;
        let mut bytes = [0; 6];
        target.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"before");
        Ok((client, target))
    })
    .await?
}

async fn confirm(admin: SocketAddr, origin: &str, cookie: &str, proof: &str) -> Result<()> {
    timeout(DEADLINE, async {
        let mut upgrade =
            format!("ws://{admin}/api/system/confirm/connect-versioned").into_client_request()?;
        upgrade
            .headers_mut()
            .insert(header::ORIGIN, origin.parse()?);
        upgrade
            .headers_mut()
            .insert(header::COOKIE, cookie.parse()?);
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
}

async fn ready(logs: &mut Lines<impl AsyncBufRead + Unpin>) -> Result<bool> {
    timeout(DEADLINE, async {
        let mut recovered = false;
        while let Some(line) = logs.next_line().await? {
            recovered |= line.contains("reason=\"listenerBind\"");
            if line.contains("management ready") {
                return Ok(recovered);
            }
        }
        anyhow::bail!("management stopped before publishing readiness");
    })
    .await?
}
