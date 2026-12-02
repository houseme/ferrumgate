use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    client_async,
    tungstenite::{Message, client::IntoClientRequest},
};

const ENABLE: &str = "/api/webservice/listeners-enable";
const ROLLBACK: &str = "/api/system/confirm/rollback";

#[tokio::test]
async fn guarded_listener_cancels_restores_failed_bind_and_confirms_new_connection() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let ports = free_tcp_ports(3)?;
    let address = SocketAddr::from(([127, 0, 0, 1], ports[0]));
    let edge = SocketAddr::from(([127, 0, 0, 1], ports[1]));
    let candidate = SocketAddr::from(([127, 0, 0, 1], ports[2]));
    store.save("ferrumgate", &json!({"listen":address.to_string()}))?;
    store.save("webservice", &json!({
        "settings":{"enable":true},
        "listeners":[
            {"key":"edge","enable":true,"listenIp":"127.0.0.1","port":edge.port(),
             "sites":[{"key":"edge","domains":["edge.test"],"siteType":"text","textBody":"original"}]},
            {"key":"next","enable":false,"listenIp":"127.0.0.1","port":candidate.port()}
        ]
    }))?;
    let original = store
        .load_raw("webservice")?
        .context("original Web config")?;
    let settings = store
        .load_raw("ferrumgate")?
        .context("original global settings")?;
    let password = "Fixture-guarded-Web$123";
    store.save(
        "account",
        &json!({
            "username":"operator",
            "passwordHash":bcrypt::hash(password, 4)?,
            "sessionSecret":"fixture-session-secret-for-guarded-web-activation"
        }),
    )?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let session = accounts.login("operator", password)?.context("login")?;
    let cookie = format!("gately_token={}", session.token);
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let writer = token(&tokens, "write")?;
    drop((accounts, tokens));
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().context("fixture process")?;
    let mut logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    assert!(!ready(&mut logs).await?);
    let origin = format!("http://{address}");
    let send_to_admin = |method, path, data: Value| {
        let mut req = request(method, path, &address.to_string(), full(data.to_string()));
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().expect("fixture cookie"));
        req.headers_mut()
            .insert(header::ORIGIN, origin.parse().expect("fixture origin"));
        req.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        req
    };
    let body = json!({"keys":["next"],"enable":true});
    let stage = |tag: Option<&hyper::header::HeaderValue>| {
        let mut req = send_to_admin(Method::PUT, ENABLE, body.clone());
        req.headers_mut()
            .insert("x-gately-confirm", "1".parse().unwrap());
        if let Some(tag) = tag {
            req.headers_mut().insert(WEB_PREVIEW, tag.clone());
        }
        req
    };
    let preview = || {
        send_to_admin(
            Method::POST,
            "/api/system/access-path/check",
            json!({"method":"PUT","path":ENABLE,"body":body}),
        )
    };
    let mut admin = http_client(connect(address).await?).await?;
    let openapi = send_to_admin(Method::GET, "/api/openapi.json", Value::Null);
    let (status, spec) = drain(send(&mut admin, openapi).await?).await?;
    assert_eq!(status, 200);
    let responses = &spec["paths"][ENABLE]["put"]["responses"];
    assert_eq!(
        responses["200"]["headers"][ACTIVATION]["schema"]["type"],
        "string"
    );
    for status in ["409", "428", "503"] {
        assert_eq!(
            responses[status]["content"]["application/json"]["schema"]["properties"]["error"]["type"],
            "string"
        );
    }
    assert_eq!(drain(send(&mut admin, stage(None)).await?).await?.0, 428);
    let receipt = receive_preview(&mut admin, preview()).await?;
    let mut bearer = stage(Some(&receipt));
    bearer.headers_mut().remove(header::COOKIE);
    bearer
        .headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {writer}").parse()?);
    assert_eq!(drain(send(&mut admin, bearer).await?).await?.0, 403);
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(original.as_slice())
    );

    let response = send(&mut admin, stage(Some(&receipt))).await?;
    assert_eq!(response.headers()[ACTIVATION], "restart");
    assert_eq!(drain(response).await?, (200, json!({"changed":1})));
    let (_, pending) = drain(
        send(
            &mut admin,
            send_to_admin(Method::GET, "/api/system/confirm", Value::Null),
        )
        .await?,
    )
    .await?;
    assert_eq!(pending["status"], "waitRestart");
    assert_eq!(pending["modules"], json!(["webservice"]));
    assert_eq!(
        store.save_settings_wait_restart(
            Some(&settings),
            br#"{"confirmTimeout":30}"#,
            std::time::Duration::from_secs(30)
        )?,
        None
    );
    assert!(TcpStream::connect(candidate).await.is_err());
    let mut cancel = send_to_admin(Method::POST, ROLLBACK, Value::Null);
    cancel.headers_mut().insert(
        header::IF_MATCH,
        format!(
            "\"{}\"",
            pending["id"].as_str().context("staged generation")?
        )
        .parse()?,
    );
    assert_eq!(
        drain(send(&mut admin, cancel).await?).await?,
        (200, json!({"result":"rolledBack"}))
    );
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(original.as_slice())
    );
    assert!(fg_config::confirm::read_state(directory.path()).is_none());

    let receipt = receive_preview(&mut admin, preview()).await?;
    assert_eq!(
        drain(send(&mut admin, stage(Some(&receipt))).await?)
            .await?
            .0,
        200
    );
    let racer = std::net::TcpListener::bind(candidate)?;
    let restart = || send_to_admin(Method::POST, "/api/system/restart", Value::Null);
    assert_eq!(
        drain(send(&mut admin, restart()).await?).await?,
        (200, json!({"ok":true}))
    );
    drop(admin);
    assert!(
        ready(&mut logs).await?,
        "Web listener bind rollback was not recorded"
    );
    assert_eq!(child.id(), Some(pid));
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(original.as_slice())
    );
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(settings.as_slice())
    );
    let mut web = http_client(connect(edge).await?).await?;
    assert_eq!(
        get(&mut web, "edge.test", "/").await?,
        (200, Bytes::from_static(b"original"))
    );
    drop(racer);

    let mut admin = http_client(connect(address).await?).await?;
    let receipt = receive_preview(&mut admin, preview()).await?;
    assert_eq!(
        drain(send(&mut admin, stage(Some(&receipt))).await?)
            .await?
            .0,
        200
    );
    let saved = store.load_raw("webservice")?;
    assert_eq!(drain(send(&mut admin, restart()).await?).await?.0, 200);
    drop(admin);
    assert!(!ready(&mut logs).await?);
    assert_eq!(child.id(), Some(pid));
    drop(connect(candidate).await?);
    confirm_web(address, &cookie, &origin).await?;
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    assert_eq!(store.load_raw("webservice")?, saved);
    Ok(())
}

#[tokio::test]
async fn primary_port_preflight_binds_exact_change_and_failed_restart_restores_it() -> Result<()> {
    guarded_listener_port_change(false).await
}

#[tokio::test]
async fn secondary_port_preflight_binds_exact_change_and_failed_restart_restores_it() -> Result<()>
{
    guarded_listener_port_change(true).await
}

async fn guarded_listener_port_change(change_secondary: bool) -> Result<()> {
    const PRIMARY: &str = "/api/webservice/listeners/edge/port";
    const PRIMARY_PREVIEW: &str = "/api/webservice/listeners/edge/port/preview";
    const SECONDARY: &str = "/api/webservice/listeners/next/secondary-port";
    const SECONDARY_PREVIEW: &str = "/api/webservice/listeners/next/secondary-port/preview";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let ports = free_tcp_ports(4)?;
    let address = SocketAddr::from(([127, 0, 0, 1], ports[0]));
    let edge = SocketAddr::from(([127, 0, 0, 1], ports[1]));
    let secondary = SocketAddr::from(([127, 0, 0, 1], ports[2]));
    let candidate = SocketAddr::from(([127, 0, 0, 1], ports[3]));
    let (port_path, preview_path, other_preview, wrong_key, previous, unchanged) =
        if change_secondary {
            (
                SECONDARY,
                SECONDARY_PREVIEW,
                PRIMARY_PREVIEW,
                "/api/webservice/listeners/edge/secondary-port/preview",
                (secondary, "other.test", "secondary"),
                (edge, "edge.test", "original"),
            )
        } else {
            (
                PRIMARY,
                PRIMARY_PREVIEW,
                SECONDARY_PREVIEW,
                "/api/webservice/listeners/next/port/preview",
                (edge, "edge.test", "original"),
                (secondary, "other.test", "secondary"),
            )
        };
    store.save("ferrumgate", &json!({"listen":address.to_string()}))?;
    store.save("webservice", &json!({
        "settings":{"enable":true},
        "listeners":[
            {"key":"edge","enable":true,"listenIp":"127.0.0.1","port":edge.port(),
             "sites":[{"key":"edge","domains":["edge.test"],"siteType":"text","textBody":"original"}]},
            {"key":"next","enable":true,"listenIp":"127.0.0.1","port":secondary.port(),
             "sites":[{"key":"secondary","domains":["other.test"],"siteType":"text","textBody":"secondary"}]}
        ]
    }))?;
    let original = store
        .load_raw("webservice")?
        .context("original Web config")?;
    let settings = store.load_raw("ferrumgate")?;
    let password = "Fixture-primary-Web$123";
    store.save(
        "account",
        &json!({
            "username":"operator",
            "passwordHash":bcrypt::hash(password, 4)?,
            "sessionSecret":"fixture-session-secret-for-primary-web-activation"
        }),
    )?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let session = accounts.login("operator", password)?.context("login")?;
    let cookie = format!("gately_token={}", session.token);
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let writer = token(&tokens, "write")?;
    drop((accounts, tokens));
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().context("fixture process")?;
    let mut logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    assert!(!ready(&mut logs).await?);

    let origin = format!("http://{address}");
    let send_to_admin = |method, path, body: Value| {
        let mut req = request(method, path, &address.to_string(), full(body.to_string()));
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        req.headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        req.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        req
    };
    let preview = || send_to_admin(Method::POST, preview_path, json!({"port":candidate.port()}));
    let stage = |port, receipt: Option<&hyper::header::HeaderValue>| {
        let mut req = send_to_admin(Method::PUT, port_path, json!({"port":port}));
        req.headers_mut()
            .insert("x-gately-confirm", "1".parse().unwrap());
        if let Some(receipt) = receipt {
            req.headers_mut().insert(WEB_PREVIEW, receipt.clone());
        }
        req
    };
    let restart = || send_to_admin(Method::POST, "/api/system/restart", Value::Null);
    let mut admin = http_client(connect(address).await?).await?;
    assert_eq!(
        drain(send(&mut admin, stage(candidate.port(), None)).await?)
            .await?
            .0,
        428
    );
    let mut bearer = preview();
    bearer.headers_mut().remove(header::COOKIE);
    bearer
        .headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {writer}").parse()?);
    let mut denied = http_client(connect(address).await?).await?;
    assert_eq!(drain(send(&mut denied, bearer).await?).await?.0, 403);
    let wrong_listener = send_to_admin(Method::POST, wrong_key, json!({"port":candidate.port()}));
    assert_eq!(drain(send(&mut admin, wrong_listener).await?).await?.0, 409);

    let occupied = std::net::TcpListener::bind(candidate)?;
    let response = send(&mut admin, preview()).await?;
    assert!(!response.headers().contains_key(WEB_PREVIEW));
    let (status, findings) = drain(response).await?;
    assert_eq!(status, 200);
    assert_eq!(findings[0]["kind"], "listenUnavailable");
    assert_eq!(findings[0]["addr"], candidate.to_string());
    drop(occupied);

    let receipt = receive_preview(&mut admin, preview()).await?;
    let different_listener_receipt = receive_preview(
        &mut admin,
        send_to_admin(
            Method::POST,
            other_preview,
            json!({"port":candidate.port()}),
        ),
    )
    .await?;
    let batch_receipt = receive_preview(
        &mut admin,
        send_to_admin(
            Method::POST,
            "/api/system/access-path/check",
            json!({"method":"PUT","path":ENABLE,"body":{"keys":["edge"],"enable":true}}),
        ),
    )
    .await?;
    for (port, tag) in [
        (candidate.port(), &batch_receipt),
        (candidate.port(), &different_listener_receipt),
        (unchanged.0.port(), &receipt),
    ] {
        assert_eq!(
            drain(send(&mut admin, stage(port, Some(tag))).await?)
                .await?
                .0,
            409
        );
    }
    let config_file = directory.path().join("webservice.json");
    let mut drifted = original.clone();
    drifted.push(b' ');
    std::fs::write(&config_file, &drifted)?;
    assert_eq!(
        drain(send(&mut admin, stage(candidate.port(), Some(&receipt))).await?)
            .await?
            .0,
        409
    );
    assert_eq!(store.load_raw("webservice")?, Some(drifted));
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    std::fs::write(&config_file, &original)?;

    let receipt = receive_preview(&mut admin, preview()).await?;
    let mut web = http_client(connect(previous.0).await?).await?;
    let response = send(&mut admin, stage(candidate.port(), Some(&receipt))).await?;
    assert_eq!(response.headers()[ACTIVATION], "restart");
    assert_eq!(drain(response).await?, (200, json!({"ok":true})));
    assert_eq!(
        get(&mut web, previous.1, "/").await?,
        (200, Bytes::from_static(previous.2.as_bytes()))
    );
    assert!(TcpStream::connect(candidate).await.is_err());

    let racer = std::net::TcpListener::bind(candidate)?;
    assert_eq!(drain(send(&mut admin, restart()).await?).await?.0, 200);
    drop((admin, web));
    assert!(ready(&mut logs).await?);
    assert_eq!(child.id(), Some(pid));
    assert_eq!(store.load_raw("webservice")?, Some(original));
    assert_eq!(store.load_raw("ferrumgate")?, settings);
    let mut web = http_client(connect(previous.0).await?).await?;
    assert_eq!(
        get(&mut web, previous.1, "/").await?,
        (200, Bytes::from_static(previous.2.as_bytes()))
    );
    drop((racer, web));

    let mut admin = http_client(connect(address).await?).await?;
    let receipt = receive_preview(&mut admin, preview()).await?;
    assert_eq!(
        drain(send(&mut admin, stage(candidate.port(), Some(&receipt))).await?)
            .await?
            .0,
        200
    );
    assert_eq!(drain(send(&mut admin, restart()).await?).await?.0, 200);
    drop(admin);
    assert!(!ready(&mut logs).await?);
    assert_eq!(child.id(), Some(pid));
    assert!(TcpStream::connect(previous.0).await.is_err());
    for (address, host, body) in [(candidate, previous.1, previous.2), unchanged] {
        let mut web = http_client(connect(address).await?).await?;
        assert_eq!(
            get(&mut web, host, "/").await?,
            (200, Bytes::from_static(body.as_bytes()))
        );
    }
    confirm_web(address, &cookie, &origin).await?;
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    Ok(())
}

async fn confirm_web(address: SocketAddr, cookie: &str, origin: &str) -> Result<()> {
    let mut admin = http_client(connect(address).await?).await?;
    let mut request = request(
        Method::GET,
        "/api/system/confirm/offer",
        &address.to_string(),
        full(""),
    );
    request
        .headers_mut()
        .insert(header::COOKIE, cookie.parse()?);
    request
        .headers_mut()
        .insert(header::ORIGIN, origin.parse()?);
    let (status, offer) = drain(send(&mut admin, request).await?).await?;
    assert_eq!(status, 200, "{offer}");
    assert_eq!(offer["modules"], json!(["webservice"]));
    let proof = offer["confirmationProof"]
        .as_str()
        .context("confirmation proof")?;
    let result = timeout(DEADLINE, async {
        let mut upgrade =
            format!("ws://{address}/api/system/confirm/connect-versioned").into_client_request()?;
        upgrade
            .headers_mut()
            .insert(header::ORIGIN, origin.parse()?);
        upgrade
            .headers_mut()
            .insert(header::COOKIE, cookie.parse()?);
        let (mut socket, _) = client_async(upgrade, TcpStream::connect(address).await?).await?;
        socket
            .send(Message::text(format!("confirm:{proof}")))
            .await?;
        let message = socket.next().await.context("confirmation result")??;
        Ok::<Value, anyhow::Error>(serde_json::from_str(message.to_text()?)?)
    })
    .await??;
    assert_eq!(result, json!({"result":"confirmed"}));
    Ok(())
}

async fn ready(logs: &mut tokio::io::Lines<BufReader<ChildStderr>>) -> Result<bool> {
    timeout(DEADLINE, async {
        let mut rolled_back = false;
        while let Some(line) = logs.next_line().await? {
            if line.contains("reason=\"listenerBind\"") {
                rolled_back = true;
            }
            if line.contains("management ready") {
                return Ok(rolled_back);
            }
        }
        anyhow::bail!("management did not start")
    })
    .await?
}

async fn drain(response: hyper::Response<hyper::body::Incoming>) -> Result<(u16, Value)> {
    let status = response.status().as_u16();
    let data = response.into_body().collect().await?.to_bytes();
    Ok((status, serde_json::from_slice(&data)?))
}

async fn receive_preview(
    admin: &mut SendRequest<TestBody>,
    request: hyper::Request<TestBody>,
) -> Result<hyper::header::HeaderValue> {
    let response = send(admin, request).await?;
    let receipt = response.headers().get(WEB_PREVIEW).cloned();
    assert_eq!(drain(response).await?, (200, json!([])));
    receipt.context("preflight receipt")
}
