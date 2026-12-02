use super::*;

#[tokio::test]
async fn private_upstream_ca_console_checks_revision_and_candidate_before_save() -> Result<()> {
    const TLS_NAME: &str = "origin.fixture.test";
    const CA: &str = "/api/webservice/listeners/edge/sites/private/upstream-ca";
    const OTHER: &str = "/api/webservice/listeners/edge/sites/other/upstream-ca";
    let directory = tempfile::tempdir()?;
    let other_dir = tempfile::tempdir()?;
    let ca = common::Ca::new()?;
    ca.write(directory.path())?;
    common::Ca::new()?.write(other_dir.path())?;
    std::fs::copy(
        other_dir.path().join("ca.pem"),
        directory.path().join("other.pem"),
    )?;
    let acceptor = ca.identity(TLS_NAME)?.acceptor(b"http/1.1")?;
    let origin = common::Origin::spawn(move |socket| {
        let acceptor = acceptor.clone();
        async move {
            let stream = acceptor.accept(socket).await?;
            common::serve_http(stream, |_| async { common::response("private origin") }).await
        }
    })
    .await?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let endpoint = format!("https://{}", origin.addr);
    let mut config = json!({
        "settings": {"enable": true},
        "listeners": [{"key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":port,
            "sites":[
                {"key":"private","siteType":"proxy","domains":["private.test"],"targets":[endpoint],"upstreamTlsServerName":TLS_NAME,"upstreamCaFile":"ca.pem"},
                {"key":"other","siteType":"proxy","domains":["other.test"],"targets":[endpoint],"upstreamTlsServerName":TLS_NAME,"upstreamCaFile":"ca.pem"},
                {"key":"plain","siteType":"proxy","domains":["plain.test"],"targets":[format!("http://{}", origin.addr)]}
            ]}]
    });
    store.save("webservice", &config)?;
    let (child, mut logs, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    assert_eq!(get(&mut web, "private.test", "/").await?.0, 200);
    let (status, activation, saved) =
        api(&mut admin, Method::GET, CA, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    assert_eq!(saved["caFile"], "ca.pem");
    let revision = saved["revision"].as_str().context("CA revision")?;
    assert_eq!(revision.len(), 43);
    assert_eq!(saved.as_object().context("CA view")?.len(), 2);
    assert_eq!(
        api(
            &mut admin,
            Method::GET,
            "/api/webservice/listeners/edge/sites/plain/upstream-ca",
            Some(&read),
            Value::Null
        )
        .await?
        .0,
        StatusCode::CONFLICT,
    );
    let (denied, _, _) = api(
        &mut http_client(connect(address).await?).await?,
        Method::PUT,
        CA,
        Some(&read),
        json!({"caFile":"other.pem","revision":revision}),
    )
    .await?;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    let unchanged = store.load_raw("webservice")?;
    for (path, file, status) in [
        (OTHER, "other.pem", StatusCode::CONFLICT),
        (CA, "../ca.pem", StatusCode::BAD_REQUEST),
        (CA, "missing.pem", StatusCode::BAD_REQUEST),
    ] {
        let (actual, activation, _) = api(
            &mut admin,
            Method::PUT,
            path,
            Some(&write),
            json!({"caFile":file,"revision":revision}),
        )
        .await?;
        assert_eq!(actual, status);
        assert!(!activation);
        assert_eq!(store.load_raw("webservice")?, unchanged);
    }
    assert!(store.versions("webservice")?.is_empty());
    config["listeners"][0]["sites"][0]["group"] = json!("changed elsewhere");
    store.save("webservice", &config)?;
    let after_drift = store.load_raw("webservice")?;
    assert_eq!(
        api(
            &mut admin,
            Method::PUT,
            CA,
            Some(&write),
            json!({"caFile":"other.pem","revision":revision})
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("webservice")?, after_drift);
    let latest = api(&mut admin, Method::GET, CA, Some(&read), Value::Null)
        .await?
        .2;
    assert_ne!(latest["revision"], revision);
    let (status, activation, receipt) = api(
        &mut admin,
        Method::PUT,
        CA,
        Some(&write),
        json!({"caFile":"other.pem","revision":latest["revision"]}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(receipt, json!({"caFile":"other.pem"}));
    let loaded: fg_gateway::web::FileConfig = serde_json::from_slice(
        &store
            .load_raw("webservice")?
            .context("saved Web configuration")?,
    )?;
    config["listeners"][0]["sites"][0]["upstreamCaFile"] = json!("other.pem");
    assert_eq!(loaded, serde_json::from_value(config)?);
    assert_eq!(get(&mut web, "private.test", "/").await?.0, 200);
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
                return Ok::<(), anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway exited before Web configuration reload")
    })
    .await??;
    assert_eq!(get(&mut web, "private.test", "/").await?.0, 502);
    assert_eq!(get(&mut web, "other.test", "/").await?.0, 200);
    Ok(())
}
