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
    .await??;
    assert_eq!(store.load_raw("portforward")?, saved);
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    Ok(())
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
