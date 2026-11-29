use std::sync::Arc;

use anyhow::{Context, Result};
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, StreamBody};
use hyper::{Method, Response, StatusCode, body::Frame, header};
use serde_json::json;
use tokio::{sync::Notify, time::timeout};

use crate::common::{
    DEADLINE, Gateway, Origin, connect, full, http_client, request, send, serve_http,
};

#[tokio::test]
async fn directory_error_pages_negotiate_and_preserve_the_proxy_stream() -> Result<()> {
    let finish = Arc::new(Notify::new());
    let release = finish.clone();
    let origin = Origin::spawn(move |socket| {
        let release = release.clone();
        serve_http(socket, move |request| {
            let release = release.clone();
            async move {
                if request.uri().path() == "/stream" {
                    let chunks = stream::iter([Ok(Frame::data("first".into()))]).chain(
                        stream::once(async move {
                            release.notified().await;
                            Ok(Frame::data("second".into()))
                        }),
                    );
                    return Response::new(StreamBody::new(chunks).boxed_unsync());
                }
                let mut response = Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_ENCODING, "identity")
                    .header(header::RETRY_AFTER, "7")
                    .header(header::ETAG, "\"upstream\"")
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .header("content-digest", "sha-256=:fixture:")
                    .header(header::SET_COOKIE, "first=ok")
                    .header(header::SET_COOKIE, "second=ok")
                    .body(if request.method() == Method::HEAD {
                        full("")
                    } else {
                        full("{}")
                    })
                    .unwrap();
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, "2".parse().unwrap());
                response
            }
        })
    })
    .await?;
    let closed_origin = Origin::spawn(|_| async { Ok(()) }).await?;
    let directory = tempfile::tempdir()?;
    let public = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "errors", "enable": true, "listenIp": "127.0.0.1", "port": 0,
                "sites": [
                    {"key": "themed", "domains": ["themed.test"], "siteType": "proxy",
                     "targets": [format!("http://{}", origin.addr)],
                     "requestHeaders": ["Accept: application/json"],
                     "responseHeaders": ["X-Backend-Only: applied"],
                     "cors": {"allowOrigins": ["https://client.test"]},
                     "errorPage": {"style": "terminal", "intercept": "5xx"}},
                    {"key": "passthrough", "domains": ["plain.test"], "siteType": "proxy",
                     "targets": [format!("http://{}", origin.addr)]},
                    {"key": "broken", "domains": ["broken.test"], "siteType": "proxy",
                     "targets": [format!("http://{}", closed_origin.addr)],
                     "errorPage": {"style": "neon"}},
                    {"key": "files", "domains": ["files.test"], "siteType": "static",
                     "root": public.path(), "errorPage": {"style": "pixel"}},
                    {"key": "fallback", "enable": false, "siteType": "text",
                     "textBody": "disabled", "errorPage": {"style": "editorial"}}
                ]
            }]
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let browser = |method, host| {
        let mut req = request(method, "/missing", host, full(""));
        req.headers_mut()
            .insert(header::ACCEPT, "text/html".parse().unwrap());
        req.headers_mut()
            .insert(header::ORIGIN, "https://client.test".parse().unwrap());
        req
    };

    let page = send(&mut client, browser(Method::GET, "themed.test")).await?;
    assert_eq!(page.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        page.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(page.headers()[header::RETRY_AFTER], "7");
    assert_eq!(
        page.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://client.test"
    );
    assert_eq!(page.headers().get_all(header::SET_COOKIE).iter().count(), 2);
    assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()?
            .starts_with("sandbox")
    );
    assert!(!page.headers().contains_key(header::CONTENT_ENCODING));
    assert!(!page.headers().contains_key(header::ETAG));
    assert!(!page.headers().contains_key("content-digest"));
    assert!(!page.headers().contains_key("x-backend-only"));
    let length = page.headers()[header::CONTENT_LENGTH]
        .to_str()?
        .parse::<usize>()?;
    let body = timeout(DEADLINE, page.into_body().collect())
        .await??
        .to_bytes();
    assert_eq!(length, body.len());
    assert!(std::str::from_utf8(&body)?.contains("data-style=\"terminal\""));

    let head = send(&mut client, browser(Method::HEAD, "themed.test")).await?;
    assert_eq!(head.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        head.headers()[header::CONTENT_LENGTH]
            .to_str()?
            .parse::<usize>()?,
        length
    );
    assert!(
        timeout(DEADLINE, head.into_body().collect())
            .await??
            .to_bytes()
            .is_empty()
    );

    for (host, accept) in [
        ("themed.test", "application/json,text/html;q=0"),
        ("plain.test", "text/html"),
    ] {
        let mut api = request(Method::GET, "/missing", host, full(""));
        api.headers_mut().insert(header::ACCEPT, accept.parse()?);
        let response = send(&mut client, api).await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::ETAG], "\"upstream\"");
        if host == "themed.test" {
            assert_eq!(response.headers()["x-backend-only"], "applied");
        }
        assert_eq!(
            timeout(DEADLINE, response.into_body().collect())
                .await??
                .to_bytes(),
            "{}"
        );
    }

    for (host, status, style) in [
        ("files.test", StatusCode::NOT_FOUND, "pixel"),
        ("other.test", StatusCode::NOT_FOUND, "editorial"),
        ("broken.test", StatusCode::BAD_GATEWAY, "neon"),
    ] {
        let response = send(&mut client, browser(Method::GET, host)).await?;
        assert_eq!(response.status(), status);
        let body = timeout(DEADLINE, response.into_body().collect())
            .await??
            .to_bytes();
        assert!(std::str::from_utf8(&body)?.contains(&format!("data-style=\"{style}\"")));
    }

    let response = send(
        &mut client,
        request(Method::GET, "/stream", "themed.test", full("")),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let first = timeout(DEADLINE, body.frame())
        .await?
        .context("first upstream frame")??;
    assert_eq!(first.data_ref().context("upstream data frame")?, "first");
    finish.notify_one();
    assert_eq!(
        timeout(DEADLINE, body.collect()).await??.to_bytes(),
        "second"
    );
    Ok(())
}
