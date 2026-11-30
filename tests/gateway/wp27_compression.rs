use anyhow::Result;
use fg_gateway::web::compress::gzip_compress;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, header};
use serde_json::json;
use tokio::time::timeout;

use crate::common::{DEADLINE, Gateway, connect, full, http_client, request, send};

#[tokio::test]
async fn directory_fixed_text_gzip_respects_variants_and_bypasses() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let public = "A public fixture served without request interpolation.\n".repeat(20);
    let small = "a".repeat(255);
    let large = "a".repeat(64 * 1024 + 1);
    let site = |host: &str, text: &str| {
        json!({
            "name": host,
            "domains": [host],
            "siteType": "text",
            "textBody": text,
            "compression": {"enabled": true}
        })
    };
    let mut enabled = site("enabled.test", &public);
    enabled["domains"] = json!(["enabled.test", "alias.test"]);
    let mut no_option = site("default.test", &public);
    no_option.as_object_mut().unwrap().remove("compression");
    let mut stream = site("events.test", &public);
    stream["textContentType"] = json!("text/event-stream");
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "text", "enable": true, "listenIp": "127.0.0.1", "port": 0,
                "sites": [enabled, no_option, stream, site("short.test", &small), site("large.test", &large)]
            }]
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let gzip = |method, host| {
        let mut req = request(method, "/", host, full(""));
        req.headers_mut()
            .insert(header::ACCEPT_ENCODING, "br, gzip".parse().unwrap());
        req
    };

    let response = send(&mut client, gzip(Method::GET, "enabled.test")).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
    let length = response.headers()[header::CONTENT_LENGTH]
        .to_str()?
        .parse::<usize>()?;
    let vary = response.headers()[header::VARY].clone();
    assert!(vary.to_str()?.contains("Accept-Encoding"));
    assert!(vary.to_str()?.contains("Authorization"));
    assert!(vary.to_str()?.contains("Cookie"));
    assert!(vary.to_str()?.contains("Range"));
    let encoded = timeout(DEADLINE, response.into_body().collect())
        .await??
        .to_bytes();
    assert_eq!(encoded.len(), length);
    assert!(encoded.len() < public.len());
    assert_eq!(encoded.as_ref(), gzip_compress(public.as_bytes())?);

    let head = send(&mut client, gzip(Method::HEAD, "alias.test")).await?;
    assert_eq!(head.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(head.headers()[header::VARY], vary);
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

    for (name, value) in [
        (header::RANGE, "bytes=0-19"),
        (header::COOKIE, "session=fixture"),
        (header::AUTHORIZATION, "Bearer fixture"),
        (header::PROXY_AUTHORIZATION, "Bearer fixture"),
        (header::ACCEPT_ENCODING, "gzip;q=0, *"),
    ] {
        let mut req = gzip(Method::GET, "enabled.test");
        req.headers_mut().append(name, value.parse()?);
        let response = send(&mut client, req).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::VARY], vary);
        assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
        assert_eq!(
            timeout(DEADLINE, response.into_body().collect())
                .await??
                .to_bytes(),
            public.as_bytes()
        );
    }

    for (host, expected) in [
        ("default.test", &public),
        ("events.test", &public),
        ("short.test", &small),
        ("large.test", &large),
    ] {
        let response = send(&mut client, gzip(Method::GET, host)).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
        assert!(!response.headers().contains_key(header::VARY));
        assert_eq!(
            timeout(DEADLINE, response.into_body().collect())
                .await??
                .to_bytes(),
            expected.as_bytes()
        );
    }
    Ok(())
}

#[tokio::test]
async fn directory_static_gzip_streams_and_preserves_identity_ranges() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let files = tempfile::tempdir()?;
    let public = "A public static fixture with multiple input chunks.\n".repeat(5_000);
    std::fs::write(files.path().join("index.html"), &public)?;
    std::fs::write(files.path().join("short.css"), "a".repeat(255))?;
    std::fs::write(files.path().join("blob.bin"), [7; 512])?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings": {"enable": true},
            "listeners": [{
                "key": "static", "enable": true, "listenIp": "127.0.0.1", "port": 0,
                "sites": [
                    {"domains": ["static.test"], "siteType": "static",
                     "root": files.path(), "compression": {"enabled": true}},
                    {"domains": ["default.test"], "siteType": "static", "root": files.path()}
                ]
            }]
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let gzip = |method, path, host| {
        let mut req = request(method, path, host, full(""));
        req.headers_mut()
            .insert(header::ACCEPT_ENCODING, "br, gzip".parse().unwrap());
        req
    };

    let response = send(&mut client, gzip(Method::GET, "/", "static.test")).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html");
    assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
    assert!(!response.headers().contains_key(header::ACCEPT_RANGES));
    let vary = response.headers()[header::VARY].clone();
    let modified = response.headers()[header::LAST_MODIFIED].clone();
    #[cfg(unix)]
    let etag = response.headers()[header::ETAG].clone();
    let encoded = timeout(DEADLINE, response.into_body().collect())
        .await??
        .to_bytes();
    assert_eq!(encoded.as_ref(), gzip_compress(public.as_bytes())?);

    let mut conditional = gzip(Method::GET, "/", "static.test");
    conditional
        .headers_mut()
        .insert(header::IF_MODIFIED_SINCE, modified.clone());
    let unchanged = send(&mut client, conditional).await?;
    assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(unchanged.headers()[header::LAST_MODIFIED], modified);
    assert_eq!(unchanged.headers()[header::VARY], vary);
    assert!(!unchanged.headers().contains_key(header::CONTENT_ENCODING));
    assert!(unchanged.into_body().collect().await?.to_bytes().is_empty());

    #[cfg(unix)]
    {
        let mut identity = request(Method::GET, "/", "static.test", full(""));
        identity
            .headers_mut()
            .insert(header::IF_NONE_MATCH, etag.clone());
        let unchanged = send(&mut client, identity).await?;
        assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(unchanged.headers()[header::ETAG], etag);
        assert_eq!(unchanged.headers()[header::VARY], vary);
        assert!(unchanged.into_body().collect().await?.to_bytes().is_empty());
    }

    let head = send(&mut client, gzip(Method::HEAD, "/", "static.test")).await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(head.headers()[header::VARY], vary);
    assert!(!head.headers().contains_key(header::CONTENT_LENGTH));
    assert!(
        timeout(DEADLINE, head.into_body().collect())
            .await??
            .to_bytes()
            .is_empty()
    );

    let mut range = gzip(Method::GET, "/", "static.test");
    range
        .headers_mut()
        .insert(header::RANGE, "bytes=4-16".parse()?);
    let partial = send(&mut client, range).await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert!(!partial.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(
        partial.headers()[header::CONTENT_RANGE],
        format!("bytes 4-16/{}", public.len())
    );
    assert_eq!(partial.headers()[header::CONTENT_LENGTH], "13");
    assert_eq!(
        timeout(DEADLINE, partial.into_body().collect())
            .await??
            .to_bytes(),
        &public.as_bytes()[4..=16]
    );
    let mut ranges = gzip(Method::GET, "/", "static.test");
    ranges
        .headers_mut()
        .insert(header::RANGE, "bytes=4-16,64-127".parse()?);
    let partial = send(&mut client, ranges).await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert!(!partial.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(partial.headers()[header::VARY], vary);
    assert!(
        partial.headers()[header::CONTENT_TYPE]
            .to_str()?
            .starts_with("multipart/byteranges;")
    );
    assert!(partial.into_body().collect().await?.to_bytes().len() > 77);

    for (name, value) in [
        (header::COOKIE, "session=fixture"),
        (header::AUTHORIZATION, "Bearer fixture"),
        (header::PROXY_AUTHORIZATION, "Bearer fixture"),
        (header::ACCEPT_ENCODING, "gzip;q=0, *"),
    ] {
        let mut req = gzip(Method::GET, "/", "static.test");
        req.headers_mut().append(name, value.parse()?);
        let response = send(&mut client, req).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
        assert_eq!(response.headers()[header::VARY], vary);
        assert_eq!(
            timeout(DEADLINE, response.into_body().collect())
                .await??
                .to_bytes(),
            public.as_bytes()
        );
    }

    for (path, host, expected) in [
        ("/", "default.test", public.len()),
        ("/short.css", "static.test", 255),
        ("/blob.bin", "static.test", 512),
    ] {
        let response = send(&mut client, gzip(Method::GET, path, host)).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
        assert!(!response.headers().contains_key(header::VARY));
        assert_eq!(
            timeout(DEADLINE, response.into_body().collect())
                .await??
                .to_bytes()
                .len(),
            expected
        );
    }
    Ok(())
}
