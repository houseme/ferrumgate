use fg_gateway::web::FileConfig;

use super::*;

#[tokio::test]
async fn web_site_group_batch_is_atomic_and_does_not_reload_the_gateway() -> Result<()> {
    const BATCH: &str = "/api/webservice/sites/batch";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let ports = free_tcp_ports(2)?;
    let config: FileConfig = serde_json::from_value(json!({
        "settings": {"enable":true, "authSecret":"fixture-secret"},
        "listeners": [
            {"key":"edge","enable":true,"listenIp":"127.0.0.1","port":ports[0],"sites":[
                {"key":"home","domains":["home.test"],"siteType":"text","textBody":"ready",
                 "users":["fixture:fixture-password"]},
                {"key":"other","domains":["other.test"],"siteType":"text","textBody":"other"}
            ]},
            {"key":"staged","enable":false,"listenIp":"127.0.0.1","port":ports[1],"sites":[
                {"key":"home","domains":["staged.test"],"siteType":"text","textBody":"draft"}
            ]}
        ],
    }))?;
    store.save("webservice", &config)?;
    let (_child, _lines, admin_address) = start(directory.path()).await?;
    let mut admin = http_client(connect(admin_address).await?).await?;
    let mut web = http_client(connect(SocketAddr::from(([127, 0, 0, 1], ports[0]))).await?).await?;
    assert_eq!(
        get(&mut web, "home.test", "/").await?,
        (200, Bytes::from_static(b"ready"))
    );
    let original = store
        .load_raw("webservice")?
        .context("original configuration")?;
    let batch = |sites, options| json!({"action":"setOptions","sites":sites,"options":options});
    let references = json!([{"listener":"edge","site":"home"},{"listener":"staged","site":"home"}]);
    let valid = batch(references.clone(), json!({"group":"  Production  "}));
    for (token, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            api(&mut admin, Method::POST, BATCH, token, valid.clone())
                .await?
                .0,
            status
        );
    }
    for (payload, status) in [
        (
            batch(
                json!([{"listener":"edge","site":"home"},{"listener":"staged","site":"missing"}]),
                json!({"group":"Production"}),
            ),
            StatusCode::NOT_FOUND,
        ),
        (
            batch(
                json!([{"listener":"edge","site":"home"},{"listener":"edge","site":"home"}]),
                json!({"group":"Production"}),
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            batch(
                references.clone(),
                json!({"group":"Production","enable":false}),
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            batch(references.clone(), json!({"group":"组".repeat(65)})),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            api(&mut admin, Method::POST, BATCH, Some(&write), payload)
                .await?
                .0,
            status
        );
        assert_eq!(
            store.load_raw("webservice")?.as_deref(),
            Some(original.as_slice())
        );
    }
    assert!(store.versions("webservice")?.is_empty());

    let mut request = request(Method::POST, BATCH, "localhost", full(valid.to_string()));
    request
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {write}").parse()?);
    let response = send(&mut admin, request).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(ACTIVATION));
    let body: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(body, json!({"changed":2,"unchanged":0}));
    let mut expected = config;
    expected.listeners[0].sites[0].group = "Production".into();
    expected.listeners[1].sites[0].group = "Production".into();
    assert_eq!(
        store.load::<FileConfig>("webservice")?,
        fg_config::Loaded::Found(expected)
    );
    let versions = store.versions("webservice")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("webservice", &versions[0].id)?, original);
    assert_eq!(
        get(&mut web, "home.test", "/").await?,
        (200, Bytes::from_static(b"ready"))
    );
    let (status, _, updated) = api(&mut admin, Method::POST, BATCH, Some(&write), valid).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated, json!({"changed":0,"unchanged":2}));
    assert_eq!(store.versions("webservice")?.len(), 1);
    let (status, _, sites) = api(&mut admin, Method::GET, SITES, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sites[0]["group"], "Production");
    assert!(sites[0].get("users").is_none());
    Ok(())
}
