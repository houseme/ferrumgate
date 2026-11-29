use super::*;

#[tokio::test]
async fn panel_inventory_hides_destinations_and_activation_preserves_references() -> Result<()> {
    const PANELS: &str = "/api/webservice/panels";
    const ICONS: &str = "/api/webservice/panels/icons";
    const ENABLE: &str = "/api/webservice/panels/home/enable";
    const HOST: &str = "panel.test";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true},
            "listeners": [{"key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": port,
                           "sites": [{"key": "launch", "domains": [HOST], "siteType": "panel", "panel": "home"}]}],
            "panels": [{"key": "home", "name": "Home", "group": "Launch", "enable": true,
                        "links": [
                            {"name": "Public", "url": "https://public.invalid/"},
                            {"name": "Private", "url": "https://private.invalid/?token=panel-fixture", "authOnly": true},
                            {"name": "Hidden", "url": "https://hidden.invalid/", "hide": true}
                        ]}],
        }),
    )?;
    let initial = store.load_raw("webservice")?;
    let (child, mut lines, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    let (status, body) = get(&mut web, HOST, "/").await?;
    assert_eq!(status, 200);
    let html = std::str::from_utf8(&body)?;
    assert!(html.contains("public.invalid"));
    assert!(!html.contains("private.invalid"));
    assert!(!html.contains("hidden.invalid"));

    for path in [PANELS, ICONS] {
        let (status, _, _) = api(&mut admin, Method::GET, path, None, Value::Null).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, panels) =
        api(&mut admin, Method::GET, PANELS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        panels,
        json!([{"key": "home", "name": "Home", "group": "Launch", "enable": true}])
    );
    let (status, _, icons) = api(&mut admin, Method::GET, ICONS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        icons
            .as_array()
            .unwrap()
            .iter()
            .any(|icon| icon["name"] == "home")
    );

    for (path, grant, request_body, expected) in [
        (
            ENABLE,
            None,
            json!({"enable": false}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            ENABLE,
            Some(read.as_str()),
            json!({"enable": false}),
            StatusCode::FORBIDDEN,
        ),
        (
            ENABLE,
            Some(write.as_str()),
            json!({"enable": false, "links": []}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/webservice/panels/missing/enable",
            Some(write.as_str()),
            json!({"enable": false}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, activated, _) =
            api(&mut admin, Method::PUT, path, grant, request_body).await?;
        assert_eq!(status, expected);
        assert!(!activated);
    }
    assert_eq!(store.load_raw("webservice")?, initial);

    for activated in [true, false] {
        let (status, activation, response) = api(
            &mut admin,
            Method::PUT,
            ENABLE,
            Some(&write),
            json!({"enable": false}),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(activation, activated);
        assert_eq!(response, json!({"ok": true}));
        assert_eq!(store.versions("webservice")?.len(), 1);
    }
    let from_disk = store
        .load_raw("webservice")?
        .context("staged web configuration")?;
    let staged: Value = serde_json::from_slice(&from_disk)?;
    assert_eq!(staged["listeners"][0]["sites"][0]["panel"], "home");
    assert_eq!(staged["panels"][0]["enable"], false);
    assert_eq!(
        staged["panels"][0]["links"][1]["url"],
        "https://private.invalid/?token=panel-fixture"
    );
    assert_eq!(get(&mut web, HOST, "/").await?.0, 200);

    let pid = child.id().context("fgate pid")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await??;
    let (status, body) = get(&mut web, HOST, "/").await?;
    assert_eq!(status, 503);
    let html = std::str::from_utf8(&body)?;
    assert!(html.contains(r#"data-panel-status="disabled""#));
    assert!(!html.contains(".invalid"));
    Ok(())
}
