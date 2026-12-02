use anyhow::Result;
use fg_gateway::web::compress::gzip_compress;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, header};
use serde_json::json;
use tokio::time::timeout;

use crate::common::{DEADLINE, Gateway, connect, full, http_client, request, send};

#[tokio::test]
async fn directory_proxy_gzip_preserves_identity_and_replays_delayed_bytes() -> Result<()> {
    use std::sync::Arc;

    use futures_util::{StreamExt as _, stream};
    use http_body_util::StreamBody;
    use hyper::{
        Response,
        body::{Bytes, Frame},
    };
    use tokio::sync::Semaphore;

    use crate::common::{Origin, serve_http};

    let public = Bytes::from("A public upstream fixture without interpolation.\n".repeat(20));
    let encoded = Bytes::from(gzip_compress(&public)?);
    let release = Arc::new(Semaphore::new(0));
    let origin = Origin::spawn({
        let release = release.clone();
        let public = public.clone();
        let encoded = encoded.clone();
        move |socket| {
            let release = release.clone();
            let public = public.clone();
            let encoded = encoded.clone();
            serve_http(socket, move |request| {
                let release = release.clone();
                let public = public.clone();
                let encoded = encoded.clone();
                async move {
                    let mut response = Response::builder()
                        .header(header::CONTENT_TYPE, "text/plain")
                        .header(header::ETAG, "\"fixture\"")
                        .header(header::VARY, "Origin, Accept-Encoding, Cookie")
                        .header(header::ACCEPT_RANGES, "bytes");
                    let body = match request.uri().path() {
                        "/encoded" => {
                            response = response.header(header::CONTENT_ENCODING, "gzip");
                            full(encoded)
                        }
                        "/cookie" => {
                            response = response.header(header::SET_COOKIE, "fixture=private");
                            full(public)
                        }
                        "/immutable" => {
                            response =
                                response.header(header::CACHE_CONTROL, "public, No-Transform");
                            full(public)
                        }
                        "/events" => {
                            *response
                                .headers_mut()
                                .unwrap()
                                .get_mut(header::CONTENT_TYPE)
                                .unwrap() = header::HeaderValue::from_static("text/event-stream");
                            full(public)
                        }
                        "/short" => full("x".repeat(255)),
                        "/large" => full("x".repeat(64 * 1024 + 1)),
                        "/delayed" => {
                            response = response.header(header::CONTENT_LENGTH, public.len());
                            let head = public.slice(..512);
                            let tail = public.slice(512..);
                            let first = stream::once(std::future::ready(Ok(Frame::data(head))));
                            let rest = stream::once(async move {
                                release.acquire().await.unwrap().forget();
                                Ok(Frame::data(tail))
                            });
                            StreamBody::new(first.chain(rest)).boxed_unsync()
                        }
                        _ => full(public),
                    };
                    response.body(body).unwrap()
                }
            })
        }
    })
    .await?;
    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings":{"enable":true},
            "listeners":[{"key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":0, "sites":[
                {"domains":["proxy.test"], "siteType":"proxy", "targets":[format!("http://{}", origin.addr)],
                 "compression":{"enabled":true}},
                {"domains":["default.test"], "siteType":"proxy", "targets":[format!("http://{}", origin.addr)]}
            ]}]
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

    let reply = send(&mut client, gzip(Method::GET, "/", "proxy.test")).await?;
    assert_eq!(reply.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(reply.headers()[header::ETAG], "W/\"fixture\"");
    assert!(!reply.headers().contains_key(header::ACCEPT_RANGES));
    assert_eq!(
        reply.headers()[header::CONTENT_LENGTH]
            .to_str()?
            .parse::<usize>()?,
        encoded.len()
    );
    let vary: Vec<_> = reply
        .headers()
        .get_all(header::VARY)
        .iter()
        .flat_map(|value| value.to_str().unwrap().split(',').map(str::trim))
        .collect();
    for name in [
        "Origin",
        "Accept-Encoding",
        "Cookie",
        "Authorization",
        "Range",
    ] {
        assert_eq!(
            vary.iter()
                .filter(|value| value.eq_ignore_ascii_case(name))
                .count(),
            1
        );
    }
    assert_eq!(
        timeout(DEADLINE, reply.into_body().collect())
            .await??
            .to_bytes(),
        encoded
    );

    let head = send(&mut client, gzip(Method::HEAD, "/", "proxy.test")).await?;
    assert!(!head.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(head.headers()[header::ETAG], "\"fixture\"");
    assert_eq!(
        head.headers()[header::CONTENT_LENGTH]
            .to_str()?
            .parse::<usize>()?,
        public.len()
    );
    assert!(
        timeout(DEADLINE, head.into_body().collect())
            .await??
            .to_bytes()
            .is_empty()
    );
    for (name, value) in [
        (header::AUTHORIZATION, "Bearer fixture"),
        (header::PROXY_AUTHORIZATION, "Bearer fixture"),
        (header::COOKIE, "session=fixture"),
        (header::RANGE, "bytes=0-127"),
        (header::IF_MATCH, "\"fixture\""),
        (header::CACHE_CONTROL, "max-age=0, No-Transform"),
        (header::ACCEPT_ENCODING, "gzip;q=0, *"),
    ] {
        let mut req = gzip(Method::GET, "/", "proxy.test");
        req.headers_mut().insert(name, value.parse()?);
        let reply = send(&mut client, req).await?;
        assert!(!reply.headers().contains_key(header::CONTENT_ENCODING));
        assert_eq!(
            timeout(DEADLINE, reply.into_body().collect())
                .await??
                .to_bytes(),
            public
        );
    }
    let short = Bytes::from("x".repeat(255));
    let large = Bytes::from("x".repeat(64 * 1024 + 1));
    for (path, host, expected) in [
        ("/", "default.test", &public),
        ("/cookie", "proxy.test", &public),
        ("/immutable", "proxy.test", &public),
        ("/events", "proxy.test", &public),
        ("/short", "proxy.test", &short),
        ("/large", "proxy.test", &large),
    ] {
        let reply = send(&mut client, gzip(Method::GET, path, host)).await?;
        assert!(
            !reply.headers().contains_key(header::CONTENT_ENCODING),
            "{path}"
        );
        assert_eq!(
            timeout(DEADLINE, reply.into_body().collect())
                .await??
                .to_bytes(),
            *expected
        );
    }
    let reply = send(&mut client, gzip(Method::GET, "/encoded", "proxy.test")).await?;
    assert_eq!(reply.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(reply.headers()[header::ETAG], "\"fixture\"");
    assert_eq!(
        timeout(DEADLINE, reply.into_body().collect())
            .await??
            .to_bytes(),
        encoded
    );

    let mut delayed = send(&mut client, gzip(Method::GET, "/delayed", "proxy.test")).await?;
    assert!(!delayed.headers().contains_key(header::CONTENT_ENCODING));
    let first = timeout(DEADLINE, delayed.body_mut().frame())
        .await?
        .unwrap()?;
    let first = first.into_data().unwrap();
    assert!(!first.is_empty());
    assert_eq!(first, public.slice(..first.len()));
    release.add_permits(1);
    let tail = timeout(DEADLINE, delayed.into_body().collect())
        .await??
        .to_bytes();
    assert_eq!([first.as_ref(), tail.as_ref()].concat(), public);
    let path = gateway.dir.path().join("webservice.json");
    let mut config: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    config["listeners"][0]["sites"][0]["basicAuth"] = json!(true);
    config["listeners"][0]["sites"][0]["users"] = json!(["fixture:fixture-password"]);
    std::fs::write(path, serde_json::to_vec(&config)?)?;
    let error = fg_gateway::check_config(gateway.dir.path())
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("without authentication"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn directory_proxy_gzip_h2_preserves_trailers_and_identity() -> Result<()> {
    use std::sync::Arc;

    use hyper::{Request, Response, body::Bytes};
    use tokio::sync::Semaphore;

    use crate::common::{Ca, Origin};

    let public = Bytes::from("A public HTTP/2 fixture.\n".repeat(40));
    let encoded = Bytes::from(gzip_compress(&public)?);
    let release = Arc::new(Semaphore::new(0));
    let upstream = Origin::spawn({
        let public = public.clone();
        let release = release.clone();
        move |io| {
            let public = public.clone();
            let release = release.clone();
            async move {
                let mut connection = h2::server::handshake(io).await?;
                while let Some(stream) = connection.accept().await {
                    let (request, mut respond) = stream?;
                    let public = public.clone();
                    let release = release.clone();
                    tokio::spawn(async move {
                        let path = request.uri().path();
                        let has_tail = matches!(path, "/trailer" | "/late-trailer");
                        let response = Response::builder()
                            .header(
                                header::CONTENT_TYPE,
                                if path == "/grpc" {
                                    "application/grpc"
                                } else {
                                    "text/plain"
                                },
                            )
                            .header(header::CONTENT_LENGTH, public.len())
                            .header(header::ETAG, "\"fixture\"")
                            .body(())
                            .unwrap();
                        let mut tx = respond.send_response(response, false)?;
                        tx.send_data(public, !has_tail)?;
                        if path == "/late-trailer" {
                            release.acquire().await.unwrap().forget();
                        }
                        if has_tail {
                            let mut fields = hyper::HeaderMap::new();
                            fields.insert("x-fixture-tail", "intact".parse().unwrap());
                            tx.send_trailers(fields)?;
                        }
                        Ok::<_, h2::Error>(())
                    });
                }
                Ok::<_, anyhow::Error>(())
            }
        }
    })
    .await?;
    let ca = Ca::new()?;
    let identity = ca.identity("proxy.test")?;
    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("ssl.json"),
        serde_json::to_vec(&json!({"certs":[{
            "key":"fixture", "enable":true, "source":"upload", "remark":"proxy-compression",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }]}))?,
    )?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings":{"enable":true},
            "listeners":[{"key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":0,
                "tls":true, "sites":[{"domains":["proxy.test"], "siteType":"proxy",
                "targets":[format!("http://{}", upstream.addr)], "upstreamH2c":true,
                "compression":{"enabled":true}}]}]
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let tls = ca.connect(gateway.addr, "proxy.test", b"h2").await?;
    let (sender, connection) = timeout(DEADLINE, h2::client::handshake(tls)).await??;
    tokio::spawn(connection);

    for (path, requested, compressed) in [
        ("/", "gzip", true),
        ("/", "gzip;q=0, *", false),
        ("/trailer", "gzip", false),
        ("/late-trailer", "gzip", false),
        ("/grpc", "gzip", false),
    ] {
        let mut sender = timeout(DEADLINE, sender.clone().ready()).await??;
        let request = Request::builder()
            .uri(format!("https://proxy.test{path}"))
            .header(header::ACCEPT_ENCODING, requested)
            .body(())?;
        let (response, _) = sender.send_request(request, true)?;
        let response = timeout(DEADLINE, response).await??;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        if compressed {
            assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
            assert_eq!(response.headers()[header::ETAG], "W/\"fixture\"");
        } else {
            assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
            assert_eq!(response.headers()[header::ETAG], "\"fixture\"");
        }
        let expected = if compressed { &encoded } else { &public };
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH]
                .to_str()?
                .parse::<usize>()?,
            expected.len()
        );
        let mut body = response.into_body();
        let mut payload = Vec::new();
        while let Some(chunk) = timeout(DEADLINE, body.data()).await? {
            let chunk = chunk?;
            body.flow_control().release_capacity(chunk.len())?;
            payload.extend_from_slice(&chunk);
            if path == "/late-trailer" {
                release.add_permits(1);
            }
        }
        assert_eq!(payload.as_slice(), expected.as_ref(), "{path}");
        let trailers = timeout(DEADLINE, body.trailers()).await??;
        if matches!(path, "/trailer" | "/late-trailer") {
            assert_eq!(trailers.unwrap()["x-fixture-tail"], "intact");
        } else {
            assert!(trailers.is_none(), "{path}");
        }
    }
    Ok(())
}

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
