use anyhow::Result;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, header};
use serde_json::{Value, json};

use crate::common::{Gateway, connect, full, get, http_client, request, send};

#[tokio::test]
async fn directory_rate_limit_uses_peer_and_retains_unchanged_site_budget() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("webservice.json");
    let limited = |key: &str, domains: &[&str], burst| {
        json!({
            "key": key,
            "domains": domains,
            "siteType": "text",
            "textBody": "ok",
            "rateLimit": {"enable": true, "rate": 0.01, "burst": burst}
        })
    };
    let mut config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "rate-limited", "listenIp": "127.0.0.1", "port": 0, "enable": true,
            "sites": [
                limited("first", &["one.test", "alias.test"], 2),
                limited("second", &["two.test"], 1),
                {"domains": ["default.test"], "siteType": "text", "textBody": "ok"}
            ]
        }]
    });
    let write = |config: &Value| -> Result<()> {
        std::fs::write(&path, serde_json::to_vec(config)?)?;
        Ok(())
    };
    write(&config)?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;

    assert_eq!(get(&mut client, "one.test", "/").await?.0, 200);
    assert_eq!(get(&mut client, "alias.test", "/").await?.0, 200);

    let mut forged = request(Method::GET, "/", "alias.test", full(""));
    forged.headers_mut().insert(
        "x-forwarded-for",
        header::HeaderValue::from_static("192.0.2.123"),
    );
    let refused = send(&mut client, forged).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        refused.headers()[header::CONTENT_TYPE]
            .to_str()?
            .starts_with("text/plain")
    );
    refused.into_body().collect().await?;

    let mut new_client = http_client(connect(gateway.addr).await?).await?;
    assert_eq!(get(&mut new_client, "one.test", "/").await?.0, 429);
    assert_eq!(get(&mut client, "two.test", "/").await?.0, 200);
    assert_eq!(get(&mut client, "two.test", "/").await?.0, 429);
    for _ in 0..3 {
        assert_eq!(get(&mut client, "default.test", "/").await?.0, 200);
    }

    config["listeners"][0]["sites"][0]["textBody"] = json!("new text");
    write(&config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut client, "one.test", "/").await?.0, 429);

    config["listeners"][0]["sites"][0]["rateLimit"]["rate"] = json!(0);
    write(&config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reload rejected").await?;
    assert_eq!(get(&mut client, "one.test", "/").await?.0, 429);

    config["listeners"][0]["sites"][0]["rateLimit"] =
        json!({"enable": true, "rate": 0.01, "burst": 1});
    write(&config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut client, "one.test", "/").await?.1, "new text");
    assert_eq!(get(&mut client, "alias.test", "/").await?.0, 429);

    config["listeners"][0]["sites"][0]["rateLimit"]["enable"] = json!(false);
    write(&config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut client, "one.test", "/").await?.0, 200);
    assert_eq!(get(&mut client, "one.test", "/").await?.0, 200);
    Ok(())
}
