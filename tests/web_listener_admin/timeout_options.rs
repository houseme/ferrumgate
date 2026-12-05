use super::*;
use std::{sync::Arc, time::Duration};

use futures_util::{StreamExt, stream};
use http_body_util::StreamBody;
use hyper::{Request, Response, body::Frame};
use tokio::sync::Notify;

#[tokio::test]
async fn directory_site_timeouts_preserve_inheritance_and_validate_staging() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let origin = common::Origin::spawn(|stream| {
        common::serve_http(stream, |_| async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            common::response("delayed response")
        })
    })
    .await?;
    let port = free_tcp_ports(1)?[0];
    let inherited = json!({
        "key": "inherited", "siteType": "proxy", "domains": ["inherited.test"],
        "targets": [format!("http://{}", origin.addr)]
    });
    let mut overridden = inherited.clone();
    overridden["key"] = json!("overridden");
    overridden["domains"] = json!(["override.test"]);
    overridden["timeoutsConnectSecs"] = json!(3);
    overridden["timeoutsResponseSecs"] = json!(1);
    let config = json!({
        "settings": {"enable": true, "responseHeaderTimeoutMs": 4000},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": port,
            "sites": [inherited, overridden]
        }]
    });
    store.save("webservice", &config)?;
    let before = store.load_raw("webservice")?;
    let (_child, _logs, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    assert_eq!(get(&mut web, "override.test", "/").await?.0, 504);
    let (status, body) = get(&mut web, "inherited.test", "/").await?;
    assert_eq!(status, 200);
    assert_eq!(body, "delayed response");

    for (field, too_large) in [
        ("timeoutsConnectSecs", 301),
        ("timeoutsResponseSecs", 86_401),
    ] {
        let mut invalid = overridden.clone();
        invalid[field] = json!(too_large);
        let (status, activation, _) = api(
            &mut admin,
            Method::PUT,
            SITES,
            Some(&write),
            json!([inherited, invalid]),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!activation);
        assert_eq!(store.load_raw("webservice")?, before);
        assert!(store.versions("webservice")?.is_empty());

        // A hand-edited directory runs through the same bound without the
        // management candidate validator.
        let standalone = tempfile::tempdir()?;
        let mut invalid_config = config.clone();
        invalid_config["listeners"][0]["sites"][1][field] = json!(too_large);
        std::fs::write(
            standalone.path().join("webservice.json"),
            serde_json::to_vec(&invalid_config)?,
        )?;
        let check = timeout(
            DEADLINE,
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["check", "--dir"])
                .arg(standalone.path())
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        assert!(!check.status.success());
        let stderr = String::from_utf8_lossy(&check.stderr);
        assert!(stderr.contains(field), "{stderr}");
    }
    Ok(())
}

#[tokio::test]
async fn upstream_response_header_deadline_is_conditional_and_can_restore_inheritance() -> Result<()>
{
    const SITE: &str = "/api/webservice/listeners/edge/sites/primary/upstream-response-headers";
    const SIBLING: &str = "/api/webservice/listeners/edge/sites/sibling/upstream-response-headers";
    const BODY_IDLE: &str = "/api/webservice/listeners/edge/sites/primary/upstream-read-idle";
    let origin = common::Origin::spawn(|stream| {
        common::serve_http(stream, |_| async {
            tokio::time::sleep(Duration::from_millis(1_400)).await;
            common::response("delayed headers")
        })
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let endpoint = format!("http://{}", origin.addr);
    let mut config = json!({
        "settings": {"enable":true,"responseHeaderTimeoutMs":4000},
        "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,"sites":[
            {"key":"primary","domains":["primary.test"],"siteType":"proxy","targets":[endpoint],"upstreamIdleReadSecs":7},
            {"key":"sibling","domains":["sibling.test"],"siteType":"proxy","targets":[endpoint]}
        ]}]
    });
    store.save("webservice", &config)?;
    let (child, mut logs, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let (status, _, saved) = api(&mut admin, Method::GET, SITE, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["seconds"], 0);
    let revision = saved["revision"]
        .as_str()
        .context("response header deadline revision")?;
    let idle_revision = api(&mut admin, Method::GET, BODY_IDLE, Some(&read), Value::Null)
        .await?
        .2["revision"]
        .clone();
    let before = store.load_raw("webservice")?;
    for (path, access, candidate, status) in [
        (
            SITE,
            &read,
            json!({"seconds":1,"revision":revision}),
            StatusCode::FORBIDDEN,
        ),
        (
            SITE,
            &write,
            json!({"seconds":86_401,"revision":revision}),
            StatusCode::BAD_REQUEST,
        ),
        (
            SITE,
            &write,
            json!({"seconds":1,"revision":idle_revision}),
            StatusCode::CONFLICT,
        ),
        (
            SIBLING,
            &write,
            json!({"seconds":1,"revision":revision}),
            StatusCode::CONFLICT,
        ),
    ] {
        let mut client = http_client(connect(address).await?).await?;
        let (actual, activated, _) =
            api(&mut client, Method::PUT, path, Some(access), candidate).await?;
        assert_eq!(actual, status, "PUT {path}");
        assert!(!activated);
        assert_eq!(store.load_raw("webservice")?, before);
    }
    let (status, activated, _) = api(
        &mut admin,
        Method::PUT,
        SITE,
        Some(&write),
        json!({"seconds":0,"revision":revision}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activated);
    assert_eq!(store.load_raw("webservice")?, before);

    let (status, activated, receipt) = api(
        &mut admin,
        Method::PUT,
        SITE,
        Some(&write),
        json!({"seconds":1,"revision":revision}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activated);
    assert_eq!(receipt, json!({"seconds":1}));
    config["listeners"][0]["sites"][0]["timeoutsResponseSecs"] = json!(1);
    let saved_config: fg_gateway::web::FileConfig = serde_json::from_slice(
        &store
            .load_raw("webservice")?
            .context("saved Web configuration")?,
    )?;
    assert_eq!(saved_config, serde_json::from_value(config)?);

    let request = async |host: &str| -> Result<(u16, Bytes)> {
        let mut client = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
        get(&mut client, host, "/").await
    };
    assert_eq!(
        request("primary.test").await?.0,
        200,
        "saved override must await reload"
    );
    let pid = child.id().context("fgate PID")?;
    let reload = async |logs: &mut tokio::io::Lines<BufReader<ChildStderr>>| -> Result<()> {
        assert!(
            Command::new("kill")
                .args(["-HUP", &pid.to_string()])
                .status()
                .await?
                .success()
        );
        timeout(DEADLINE, async {
            while let Some(line) = logs.next_line().await? {
                if line.contains("configuration reloaded") {
                    return Ok(());
                }
            }
            anyhow::bail!("gateway exited before loading Web configuration")
        })
        .await?
    };
    reload(&mut logs).await?;
    let (primary, sibling) = tokio::try_join!(request("primary.test"), request("sibling.test"))?;
    assert_eq!(primary.0, 504);
    assert_eq!(sibling.0, 200);
    assert_eq!(sibling.1, "delayed headers");

    let before = store.load_raw("webservice")?;
    let (stale, activated, _) = api(
        &mut admin,
        Method::PUT,
        SITE,
        Some(&write),
        json!({"seconds":0,"revision":revision}),
    )
    .await?;
    assert_eq!(stale, StatusCode::CONFLICT);
    assert!(!activated);
    assert_eq!(store.load_raw("webservice")?, before);
    let observed = api(&mut admin, Method::GET, SITE, Some(&read), Value::Null)
        .await?
        .2;
    assert_eq!(observed["seconds"], 1);
    let (status, activated, receipt) = api(
        &mut admin,
        Method::PUT,
        SITE,
        Some(&write),
        json!({"seconds":0,"revision":observed["revision"]}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activated);
    assert_eq!(receipt, json!({"seconds":0}));
    reload(&mut logs).await?;
    assert_eq!(request("primary.test").await?.0, 200);
    Ok(())
}

#[tokio::test]
async fn upstream_read_idle_is_conditional_and_resets_only_the_stalled_h2_stream() -> Result<()> {
    const SITE: &str = "/api/webservice/listeners/edge/sites/primary/upstream-read-idle";
    const SIBLING: &str = "/api/webservice/listeners/edge/sites/sibling/upstream-read-idle";
    const HOST: &str = "idle.test";
    let release = Arc::new(Notify::new());
    let origin = common::Origin::spawn({
        let release = release.clone();
        move |stream| {
            let release = release.clone();
            common::serve_http(stream, move |request| {
                let release = release.clone();
                async move {
                    if request.uri().path() == "/stalled" {
                        let parts =
                            stream::once(async { Ok(Frame::data(Bytes::from_static(b"a"))) })
                                .chain(stream::once(async move {
                                    release.notified().await;
                                    Ok(Frame::data(Bytes::from_static(b"b")))
                                }));
                        Response::builder()
                            .header("content-length", "2")
                            .body(StreamBody::new(parts).boxed_unsync())
                            .expect("fixture streaming response")
                    } else {
                        common::response("healthy")
                    }
                }
            })
        }
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let ca = common::Ca::new()?;
    let identity = ca.identity(HOST)?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "ssl",
        &json!({"certs":[{
            "key":"fixture", "enable":true, "source":"upload", "remark":"h2-upstream-read-idle",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }]}),
    )?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let endpoint = format!("http://{}", origin.addr);
    let mut config = json!({
        "settings": {"enable":true},
        "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,"tls":true,"sites":[
            {"key":"primary","domains":[HOST],"siteType":"proxy","targets":[endpoint]},
            {"key":"sibling","domains":["sibling.test"],"siteType":"proxy","targets":[endpoint]}
        ]}]
    });
    store.save("webservice", &config)?;
    let (child, mut logs, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let (status, _, saved) = api(&mut admin, Method::GET, SITE, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["seconds"], 0);
    let revision = saved["revision"].as_str().context("management revision")?;
    let before = store.load_raw("webservice")?;
    // The authorization rejection may close HTTP/1 before reading the PUT body.
    let (denied, activated, _) = api(
        &mut http_client(connect(address).await?).await?,
        Method::PUT,
        SITE,
        Some(&read),
        json!({"seconds":1,"revision":revision}),
    )
    .await?;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    assert!(!activated);
    assert_eq!(store.load_raw("webservice")?, before);
    for (path, auth, seconds, status) in [
        (SITE, &write, 3_601, StatusCode::BAD_REQUEST),
        (SIBLING, &write, 1, StatusCode::CONFLICT),
    ] {
        let (actual, activated, _) = api(
            &mut admin,
            Method::PUT,
            path,
            Some(auth),
            json!({"seconds":seconds,"revision":revision}),
        )
        .await
        .with_context(|| format!("PUT {path}, expected {status}"))?;
        assert_eq!(actual, status);
        assert!(!activated);
        assert_eq!(store.load_raw("webservice")?, before);
    }
    config["listeners"][0]["sites"][1]["group"] = json!("saved elsewhere");
    store.save("webservice", &config)?;
    assert_eq!(
        api(
            &mut admin,
            Method::PUT,
            SITE,
            Some(&write),
            json!({"seconds":1,"revision":revision})
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    let saved = api(&mut admin, Method::GET, SITE, Some(&read), Value::Null)
        .await?
        .2;
    assert_ne!(saved["revision"], revision);
    let (status, activation, receipt) = api(
        &mut admin,
        Method::PUT,
        SITE,
        Some(&write),
        json!({"seconds":1,"revision":saved["revision"]}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(receipt, json!({"seconds":1}));
    assert_eq!(
        api(&mut admin, Method::GET, SITE, Some(&read), Value::Null)
            .await?
            .2["seconds"],
        1
    );
    config["listeners"][0]["sites"][0]["upstreamIdleReadSecs"] = json!(1);
    let loaded: fg_gateway::web::FileConfig = serde_json::from_slice(
        &store
            .load_raw("webservice")?
            .context("saved Web configuration")?,
    )?;
    assert_eq!(loaded, serde_json::from_value(config)?);

    let h2 = || async {
        let stream = ca
            .connect(([127, 0, 0, 1], port).into(), HOST, b"h2")
            .await?;
        let (sender, connection) = timeout(DEADLINE, h2::client::handshake(stream)).await??;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok::<_, anyhow::Error>(sender)
    };
    let request = |path: &str| {
        Request::builder()
            .uri(format!("https://{HOST}{path}"))
            .body(())
    };
    let mut client = timeout(DEADLINE, h2().await?.ready()).await??;
    let (response, _) = client.send_request(request("/stalled")?, true)?;
    let mut before_reload = timeout(DEADLINE, response).await??.into_body();
    assert_eq!(
        timeout(DEADLINE, before_reload.data())
            .await?
            .context("prefix before reload")??,
        "a"
    );
    tokio::time::sleep(Duration::from_millis(1_250)).await;
    release.notify_one();
    assert_eq!(
        timeout(DEADLINE, before_reload.data())
            .await?
            .context("tail before reload")??,
        "b"
    );

    assert!(
        Command::new("kill")
            .args(["-HUP", &child.id().context("fgate PID")?.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway exited before the timeout was loaded")
    })
    .await??;
    let mut client = timeout(DEADLINE, h2().await?.ready()).await??;
    let (response, _) = client.send_request(request("/stalled")?, true)?;
    let stalled = timeout(DEADLINE, response).await??;
    assert_eq!(stalled.status(), StatusCode::OK);
    let mut stalled = stalled.into_body();
    assert_eq!(
        timeout(DEADLINE, stalled.data())
            .await?
            .context("stalled prefix")??,
        "a"
    );
    let healthy = async |response: h2::client::ResponseFuture| -> Result<()> {
        let reply = timeout(DEADLINE, response).await??;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(
            timeout(DEADLINE, reply.into_body().data())
                .await?
                .context("healthy response")??,
            "healthy"
        );
        Ok(())
    };
    client = timeout(DEADLINE, client.ready()).await??;
    let (concurrent, _) = client.send_request(request("/healthy")?, true)?;
    healthy(concurrent).await?;
    let error = timeout(DEADLINE, stalled.data())
        .await?
        .context("expected a stream reset, not a clean EOF")?
        .expect_err("stalled stream must reset");
    assert!(error.is_reset(), "{error}");
    client = timeout(DEADLINE, client.ready())
        .await?
        .context("same H2 connection ready after stalled stream reset")?;
    let (after_reset, _) = client.send_request(request("/healthy")?, true)?;
    healthy(after_reset).await?;
    Ok(())
}
