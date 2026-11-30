use super::*;
use std::time::Duration;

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
