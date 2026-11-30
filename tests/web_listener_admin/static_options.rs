use super::*;

#[tokio::test]
async fn directory_static_options_validate_stage_and_reload() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let files = tempfile::tempdir()?;
    let about = "A public static fixture served by Clean URLs.\n".repeat(24);
    std::fs::create_dir(files.path().join("errors"))?;
    std::fs::create_dir(files.path().join("guide"))?;
    std::fs::write(files.path().join("about.html"), &about)?;
    std::fs::write(files.path().join("guide.html"), "html first")?;
    std::fs::write(files.path().join("guide/index.html"), "index second")?;
    std::fs::write(files.path().join("exact"), "exact first")?;
    std::fs::write(files.path().join("exact.html"), "not selected")?;
    std::fs::write(
        files.path().join("errors/missing.html"),
        "Custom missing fixture",
    )?;
    std::fs::write(
        directory.path().join("private-fixture.txt"),
        "not published",
    )?;
    std::os::unix::fs::symlink(
        directory.path().join("private-fixture.txt"),
        files.path().join("errors/outside.html"),
    )?;

    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let site = |key: &str, name: &str| json!({"key": key, "domains": [name], "siteType": "static", "root": files.path()});
    let base = site("base", "static.test");
    let plain = site("plain", "plain.test");
    let config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1",
            "port": port, "sites": [base, plain]
        }]
    });
    store.save("webservice", &config)?;
    let previous = store.load_raw("webservice")?;
    let (child, mut logs, admin_addr) = start(directory.path()).await?;
    let mut admin = http_client(connect(admin_addr).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    assert_eq!(get(&mut web, "static.test", "/about").await?.0, 404);
    assert_eq!(
        get(&mut web, "static.test", "/guide").await?.1,
        "index second"
    );

    for page in [
        "/absolute.html",
        "../outside.html",
        "errors/../outside.html",
        "C:\\outside.html",
    ] {
        let mut invalid = base.clone();
        invalid["notFoundPage"] = json!(page);
        let (status, activation, _) = api(
            &mut admin,
            Method::PUT,
            SITES,
            Some(&write),
            json!([invalid, plain]),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!activation);
        assert_eq!(store.load_raw("webservice")?, previous);
    }
    let invalid_text = json!({
        "key": "base", "domains": ["static.test"], "siteType": "text",
        "textBody": "fixture", "cleanUrls": true
    });
    assert_eq!(
        api(
            &mut admin,
            Method::PUT,
            SITES,
            Some(&write),
            json!([invalid_text, plain])
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST,
    );

    let mut configured = base;
    configured["cleanUrls"] = json!(true);
    configured["notFoundPage"] = json!("errors/missing.html");
    configured["compression"] = json!({"enabled": true});
    let mut blocked = site("blocked", "blocked.test");
    blocked["notFoundPage"] = json!("errors/outside.html");
    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        SITES,
        Some(&write),
        json!([configured, plain, blocked]),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(get(&mut web, "static.test", "/about").await?.0, 404);

    assert!(
        Command::new("kill")
            .args(["-HUP", &child.id().context("fgate process ID")?.to_string()])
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
        anyhow::bail!("gateway stopped before reloading")
    })
    .await??;

    assert_eq!(
        get(&mut web, "static.test", "/guide").await?.1,
        "html first"
    );
    assert_eq!(
        get(&mut web, "static.test", "/guide/").await?.1,
        "index second"
    );
    assert_eq!(
        get(&mut web, "static.test", "/exact").await?.1,
        "exact first"
    );
    assert_eq!(get(&mut web, "plain.test", "/about").await?.0, 404);
    let request = |method, path| {
        let mut req = request(method, path, "static.test", full(""));
        req.headers_mut()
            .insert(header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        req
    };
    let gzip = send(&mut web, request(Method::GET, "/about?q=fixture")).await?;
    assert_eq!(gzip.status(), StatusCode::OK);
    assert_eq!(gzip.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(
        gzip.into_body().collect().await?.to_bytes().as_ref(),
        fg_gateway::web::compress::gzip_compress(about.as_bytes())?
    );
    let mut ranged = request(Method::GET, "/about");
    ranged
        .headers_mut()
        .insert(header::RANGE, "bytes=2-5".parse()?);
    let partial = send(&mut web, ranged).await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert!(!partial.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(
        partial.into_body().collect().await?.to_bytes().as_ref(),
        &about.as_bytes()[2..=5]
    );
    let missing = send(&mut web, request(Method::GET, "/unknown")).await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert!(!missing.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(
        missing.into_body().collect().await?.to_bytes(),
        "Custom missing fixture"
    );
    let head = send(&mut web, request(Method::HEAD, "/unknown")).await?;
    assert_eq!(head.status(), StatusCode::NOT_FOUND);
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "22");
    assert!(head.into_body().collect().await?.to_bytes().is_empty());

    let (status, body) = get(&mut web, "blocked.test", "/unknown").await?;
    assert_eq!(status, 404);
    assert!(!String::from_utf8_lossy(&body).contains("not published"));
    Ok(())
}

#[tokio::test]
async fn standalone_directory_check_protects_its_configuration_tree() -> Result<()> {
    let root = tempfile::tempdir()?;
    let config = root.path().join("config");
    std::fs::create_dir(&config)?;
    std::fs::write(
        config.join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "edge", "enable": true, "listenIp": "127.0.0.1",
                "sites": [{
                    "key": "site", "siteType": "static", "domains": ["static.test"],
                    "root": root.path(), "notFoundPage": "config/webservice.json"
                }]
            }]
        }))?,
    )?;
    let check = timeout(
        DEADLINE,
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["check", "--dir"])
            .arg(config)
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    assert!(!check.status.success());
    assert!(
        String::from_utf8_lossy(&check.stderr)
            .contains("path overlaps a protected configuration directory"),
        "{}",
        String::from_utf8_lossy(&check.stderr),
    );
    Ok(())
}
