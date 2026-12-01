use std::{sync::Arc, time::Duration};

use anyhow::Result;
use futures_util::{StreamExt as _, stream};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Method, Response, StatusCode,
    body::{Bytes, Frame},
    header,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    sync::Notify,
    time::{sleep, timeout},
};

use crate::common::{
    DEADLINE, Gateway, Origin, connect, full, get, http_client, request, send, serve_http,
};

#[tokio::test]
async fn directory_max_conns_holds_streaming_response_until_finish_or_disconnect() -> Result<()> {
    let finish = Arc::new(Notify::new());
    let origin = Origin::spawn({
        let finish = finish.clone();
        move |stream| {
            let finish = finish.clone();
            serve_http(stream, move |request| {
                let finish = finish.clone();
                async move {
                    if request.uri().path() != "/slow" {
                        return Response::new(full("ok"));
                    }
                    let start =
                        stream::once(async { Ok(Frame::data(Bytes::from_static(b"first"))) });
                    let end = stream::once(async move {
                        finish.notified().await;
                        Ok(Frame::data(Bytes::from_static(b"last")))
                    });
                    Response::new(StreamBody::new(start.chain(end)).boxed_unsync())
                }
            })
        }
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let mut config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key":"edge", "listenIp":"127.0.0.1", "port":0, "enable":true,
            "sites": [
                {"key":"limited", "domains":["one.test","alias.test"], "siteType":"proxy",
                 "targets":[format!("http://{}", origin.addr)],
                 "rateLimit":{"enable":true, "maxConns":1}},
                {"key":"independent", "domains":["two.test"], "siteType":"text",
                 "textBody":"other"}
            ]
        }]
    });
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&config)?,
    )?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let mut first = http_client(connect(gateway.addr).await?).await?;
    let mut second = http_client(connect(gateway.addr).await?).await?;
    let response = send(
        &mut first,
        request(Method::GET, "/slow", "one.test", full("")),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(get(&mut second, "alias.test", "/fast").await?.0, 429);
    assert_eq!(get(&mut second, "two.test", "/").await?.1, "other");

    config["listeners"][0]["sites"][1]["textBody"] = json!("reloaded");
    let next = gateway.dir.path().join("next-webservice.json");
    std::fs::write(&next, serde_json::to_vec(&config)?)?;
    std::fs::rename(next, gateway.dir.path().join("webservice.json"))?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut second, "two.test", "/").await?.1, "reloaded");
    assert_eq!(get(&mut second, "alias.test", "/fast").await?.0, 429);
    finish.notify_one();
    let body = timeout(DEADLINE, response.into_body().collect()).await??;
    assert_eq!(body.to_bytes(), "firstlast");
    assert_eq!(get(&mut second, "alias.test", "/fast").await?.1, "ok");

    let mut interrupted = BufReader::new(connect(gateway.addr).await?);
    interrupted
        .get_mut()
        .write_all(b"GET /slow HTTP/1.1\r\nHost: one.test\r\n\r\n")
        .await?;
    let mut status = String::new();
    timeout(DEADLINE, interrupted.read_line(&mut status)).await??;
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
    assert_eq!(get(&mut second, "alias.test", "/fast").await?.0, 429);
    drop(interrupted);
    timeout(DEADLINE, async {
        loop {
            match get(&mut second, "alias.test", "/fast").await? {
                (200, body) => {
                    assert_eq!(body, "ok");
                    return Ok::<_, anyhow::Error>(());
                }
                (429, _) => sleep(Duration::from_millis(20)).await,
                result => anyhow::bail!("unexpected response {result:?}"),
            }
        }
    })
    .await??;
    Ok(())
}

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
