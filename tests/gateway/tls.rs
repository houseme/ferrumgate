use anyhow::Result;
use hyper::{Method, body::Bytes};

use super::common::*;

#[cfg(unix)]
#[tokio::test]
async fn directory_upstream_private_ca_is_site_scoped_and_reloads_transactionally() -> Result<()> {
    use serde_json::json;
    use std::{os::unix::fs::symlink, sync::Arc};
    use tokio::{sync::Notify, time::timeout};

    const TLS_NAME: &str = "origin.fixture.test";
    let directory = tempfile::tempdir()?;
    let wrong = tempfile::tempdir()?;
    let ca = Ca::new()?;
    ca.write(directory.path())?;
    Ca::new()?.write(wrong.path())?;
    std::fs::copy(
        wrong.path().join("ca.pem"),
        directory.path().join("wrong.pem"),
    )?;
    symlink(
        directory.path().join("ca.pem"),
        directory.path().join("linked.pem"),
    )?;
    std::fs::write(
        directory.path().join("large.pem"),
        vec![b'x'; 64 * 1024 + 1],
    )?;
    let health = Arc::new(Notify::new());
    let upstream = Origin::spawn({
        let acceptor = ca.identity(TLS_NAME)?.acceptor(b"http/1.1")?;
        let health = health.clone();
        move |socket| {
            let acceptor = acceptor.clone();
            let health = health.clone();
            async move {
                let stream = acceptor.accept(socket).await?;
                serve_http(stream, move |request| {
                    if request.uri().path() == "/health" {
                        health.notify_one();
                    }
                    async { response("private upstream") }
                })
                .await
            }
        }
    })
    .await?;
    let endpoint = format!("https://{}", upstream.addr);
    let trusted = json!({
        "key":"private","domains":["private.test","alias.test"],"siteType":"proxy",
        "targets":[endpoint],"upstreamTlsServerName":TLS_NAME,"upstreamCaFile":"ca.pem"
    });
    let mut sites = vec![
        trusted.clone(),
        json!({"key":"wrong","domains":["wrong.test"],"siteType":"proxy",
               "targets":[endpoint],"upstreamTlsServerName":TLS_NAME,"upstreamCaFile":"wrong.pem"}),
        json!({"key":"public","domains":["public.test"],"siteType":"proxy",
               "targets":[endpoint],"upstreamTlsServerName":TLS_NAME}),
        json!({"key":"health","domains":["health.test"],"siteType":"proxy",
               "targets":[endpoint],"upstreamTlsServerName":TLS_NAME,"upstreamCaFile":"ca.pem",
               "healthMode":"http","healthPath":"/health"}),
        json!({"key":"mismatch","domains":["mismatch.test"],"siteType":"proxy",
               "targets":[endpoint],"upstreamTlsServerName":"different.fixture.test","upstreamCaFile":"ca.pem"}),
    ];
    let write = |dir: &std::path::Path, sites: &[serde_json::Value], port| -> Result<()> {
        std::fs::write(
            dir.join("webservice.json"),
            serde_json::to_vec(&json!({
                "settings":{"enable":true},
                "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1",
                              "port":port,"sites":sites}]
            }))?,
        )?;
        Ok(())
    };
    let port = free_tcp_ports(1)?[0];
    write(directory.path(), &sites, port)?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    timeout(DEADLINE, health.notified()).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    for host in ["private.test", "alias.test", "health.test"] {
        assert_eq!(
            get(&mut client, host, "/").await?,
            (200, Bytes::from_static(b"private upstream"))
        );
    }
    for host in ["wrong.test", "public.test", "mismatch.test"] {
        assert_eq!(get(&mut client, host, "/").await?.0, 502, "{host}");
    }
    for bad_file in ["../ca.pem", "linked.pem", "large.pem"] {
        sites[0]["upstreamCaFile"] = json!(bad_file);
        write(gateway.dir.path(), &sites, port)?;
        gateway.signal("-HUP").await?;
        gateway.wait_log("configuration reload rejected").await?;
        assert_eq!(get(&mut client, "private.test", "/").await?.0, 200);
    }
    sites[0] = trusted;
    sites[0]["upstreamCaFile"] = json!("wrong.pem");
    write(gateway.dir.path(), &sites, port)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut client, "private.test", "/").await?.0, 502);
    assert_eq!(get(&mut client, "health.test", "/").await?.0, 200);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_upstream_tls_identity_verifies_names_and_isolates_shared_targets() -> Result<()>
{
    use serde_json::json;
    use std::sync::Arc;
    use tokio::{sync::Notify, time::timeout};

    const TLS_NAME: &str = "origin.fixture.test";
    let directory = tempfile::tempdir()?;
    let ca = Ca::new()?;
    ca.write(directory.path())?;
    let health = Arc::new(Notify::new());
    let upstream = Origin::spawn({
        let acceptor = ca.identity(TLS_NAME)?.acceptor(b"http/1.1")?;
        let health = health.clone();
        move |socket| {
            let acceptor = acceptor.clone();
            let health = health.clone();
            async move {
                let stream = acceptor.accept(socket).await?;
                let sni = stream.get_ref().1.server_name().unwrap_or("").to_owned();
                serve_http(stream, move |request| {
                    if request.uri().path() == "/health" {
                        health.notify_one();
                    }
                    let host = request.headers()["host"].to_str().unwrap_or("");
                    let body = format!("{sni}|{host}");
                    async move { hyper::Response::new(full(body)) }
                })
                .await
            }
        }
    })
    .await?;
    let default_origin = Origin::spawn({
        let acceptor = ca.identity("127.0.0.1")?.acceptor(b"http/1.1")?;
        move |socket| {
            let acceptor = acceptor.clone();
            async move {
                let stream = acceptor.accept(socket).await?;
                serve_http(stream, |_| async { response("URI identity") }).await
            }
        }
    })
    .await?;
    let plaintext = Origin::http("cleartext").await?;
    let untrusted = Origin::spawn({
        let acceptor = Ca::new()?.identity(TLS_NAME)?.acceptor(b"http/1.1")?;
        move |socket| {
            let acceptor = acceptor.clone();
            async move {
                let stream = acceptor.accept(socket).await?;
                serve_http(stream, |_| async { response("untrusted origin") }).await
            }
        }
    })
    .await?;
    let endpoint = format!("https://{}", upstream.addr);
    let sites = [
        json!({"key":"pinned","domains":["pinned.test"],"siteType":"proxy",
               "targets":[endpoint],"upstreamTlsServerName":"ORIGIN.FIXTURE.TEST.",
               "healthMode":"http","healthPath":"/health",
               "locations":[{"prefix":"/clear","targets":[format!("http://{}", plaintext.addr)]}]}),
        json!({"key":"different","domains":["different.test"],"siteType":"proxy",
               "targets":[endpoint],"upstreamTlsServerName":"different.fixture.test"}),
        json!({"key":"ip-mismatch","domains":["ip-mismatch.test"],"siteType":"proxy",
               "targets":[endpoint]}),
        json!({"key":"default","domains":["default.test"],"siteType":"proxy",
               "targets":[format!("https://{}", default_origin.addr)]}),
        json!({"key":"untrusted","domains":["untrusted.test"],"siteType":"proxy",
               "targets":[format!("https://{}", untrusted.addr)],"upstreamTlsServerName":TLS_NAME}),
    ];
    std::fs::write(
        directory.path().join("ferrumgate.json"),
        serde_json::to_vec(&json!({"upstreamCaFile":"ca.pem"}))?,
    )?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings":{"enable":true},
            "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1",
                          "port":free_tcp_ports(1)?[0],"sites":sites}]
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    timeout(DEADLINE, health.notified()).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;
    let pinned_body = format!("{TLS_NAME}|pinned.test");
    assert_eq!(
        get(&mut client, "pinned.test", "/").await?,
        (200, Bytes::from(pinned_body.clone()))
    );
    for host in ["different.test", "ip-mismatch.test", "untrusted.test"] {
        assert_eq!(get(&mut client, host, "/").await?.0, 502, "{host}");
    }
    assert_eq!(
        get(&mut client, "pinned.test", "/").await?,
        (200, Bytes::from(pinned_body))
    );
    assert_eq!(
        get(&mut client, "pinned.test", "/clear").await?,
        (200, Bytes::from_static(b"cleartext"))
    );
    assert_eq!(
        get(&mut client, "default.test", "/").await?,
        (200, Bytes::from_static(b"URI identity"))
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_oidc_uses_tls_issuer_and_rotates_live_signing_state() -> Result<()> {
    use anyhow::Context as _;
    use fg_gateway::web::oidc::{
        jwt::verify_rs256, keys::KeyPair, model::*, token::compute_pkce_s256,
    };
    use http_body_util::BodyExt as _;
    use hyper::header::{
        AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE,
    };
    use serde_json::{Value, json};

    const HOST: &str = "identity.test";
    const REDIRECT: &str = "https://application.test/callback";
    const ENCODED_REDIRECT: &str = "https%3A%2F%2Fapplication.test%2Fcallback";
    const VERIFIER: &str = "verifier-identifier-oidc-fixture-0123456789-ABCDEFG";
    const SECRET: &str = "fixture-oidc-client-secret";
    const OTHER_SECRET: &str = "fixture-oidc-other-secret";
    const INTROSPECT_PATH: &str = "/__gately_oidc/introspect";
    // HTTP Basic encoding of the synthetic local-confidential client credentials.
    const BASIC: &str = "Basic bG9jYWwtY29uZmlkZW50aWFsOmZpeHR1cmUtb2lkYy1jbGllbnQtc2VjcmV0";
    let directory = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let identity = ca.identity(HOST)?;
    let signing = KeyPair::generate()?;
    let ports = free_tcp_ports(3)?;
    let authority = format!("{HOST}:{}", ports[1]);
    let issuer = format!("https://{authority}");
    std::fs::write(
        directory.path().join("ssl.json"),
        serde_json::to_vec(&json!({"certs":[{
            "key":"fixture", "remark":"fixture", "enable":true, "source":"upload",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }]}))?,
    )?;
    let mut config = json!({
        "settings":{
            "enable":true,
            "authSecret":"local fixture session key 0123456789",
            "authUsers":[{"id":"u1","name":"alice","password":bcrypt::hash("fixture-password-oidc", 4)?}],
            "oidc":{"enable":true,"issuer":issuer,"signingKey":signing.to_pem(),
                "clients":[{"id":"local-app","name":"Fixture app","public":true,
                    "redirectUris":[REDIRECT]},
                    {"id":"local-confidential","secret":bcrypt::hash(SECRET, 4)?,
                        "redirectUris":[REDIRECT]},
                    {"id":"local-other","secret":bcrypt::hash(OTHER_SECRET, 4)?,"rotateRefreshTokens":true,
                        "redirectUris":[REDIRECT]}]}
        },
        "listeners":[
            {"key":"plain","enable":true,"listenIp":"127.0.0.1","port":ports[0]},
            {"key":"secure","enable":true,"listenIp":"127.0.0.1","port":ports[1],"tls":true,
                "sites":[{"key":"ordinary","domains":[HOST],"siteType":"text","textBody":"site"}]},
            {"key":"other-tls","enable":true,"listenIp":"127.0.0.1","port":ports[2],"tls":true}
        ]
    });
    let write = |dir: &std::path::Path, value: &Value| -> Result<()> {
        let next = dir.join("next-webservice.json");
        std::fs::write(&next, serde_json::to_vec(value)?)?;
        std::fs::rename(next, dir.join("webservice.json"))?;
        Ok(())
    };
    write(directory.path(), &config)?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let mut plain = http_client(connect(gateway.addr).await?).await?;
    let redirected = send(
        &mut plain,
        request(Method::GET, DISCOVERY_PATH, HOST, full("")),
    )
    .await?;
    assert_eq!(redirected.status(), 302);
    assert_eq!(
        redirected.headers()[LOCATION].to_str()?,
        format!("{issuer}{DISCOVERY_PATH}")
    );
    assert_eq!(
        send(
            &mut plain,
            request(Method::POST, TOKEN_PATH, HOST, full(""))
        )
        .await?
        .status(),
        403
    );
    assert_eq!(
        send(
            &mut plain,
            request(Method::POST, REVOKE_PATH, HOST, full(""))
        )
        .await?
        .status(),
        403
    );
    assert_eq!(
        send(
            &mut plain,
            request(Method::POST, INTROSPECT_PATH, HOST, full("token=fixture")),
        )
        .await?
        .status(),
        403
    );
    assert_eq!(
        get(&mut plain, "elsewhere.test", DISCOVERY_PATH).await?.0,
        404
    );

    let mut secure = http_client(
        ca.connect(([127, 0, 0, 1], ports[1]).into(), HOST, b"http/1.1")
            .await?,
    )
    .await?;
    let (status, body) = get(&mut secure, &authority, DISCOVERY_PATH).await?;
    assert_eq!(status, 200);
    let discovery: Value = serde_json::from_slice(&body)?;
    assert_eq!(discovery["issuer"], issuer);
    assert_eq!(
        discovery["revocation_endpoint"],
        format!("{issuer}{REVOKE_PATH}")
    );
    assert_eq!(
        discovery["revocation_endpoint_auth_methods_supported"],
        json!(["client_secret_basic", "client_secret_post"])
    );
    assert_eq!(
        discovery["introspection_endpoint"],
        format!("{issuer}{INTROSPECT_PATH}")
    );
    assert_eq!(
        discovery["introspection_endpoint_auth_methods_supported"],
        json!(["client_secret_basic", "client_secret_post"])
    );
    assert_eq!(get(&mut secure, &authority, INTROSPECT_PATH).await?.0, 405);
    assert_eq!(get(&mut secure, &authority, "/").await?.1, "site");
    assert_eq!(get(&mut secure, HOST, DISCOVERY_PATH).await?.0, 421);
    let mut other = http_client(
        ca.connect(([127, 0, 0, 1], ports[2]).into(), HOST, b"http/1.1")
            .await?,
    )
    .await?;
    assert_eq!(get(&mut other, &authority, DISCOVERY_PATH).await?.0, 421);
    let jwks: Value = serde_json::from_slice(&get(&mut secure, &authority, JWKS_PATH).await?.1)?;
    assert_eq!(jwks["keys"][0]["kid"], signing.kid());
    assert!(jwks["keys"][0].get("d").is_none());

    let login = |origin: &str| {
        let mut request = request(
            Method::POST,
            LOGIN_PATH,
            &authority,
            full("username=alice&password=fixture-password-oidc"),
        );
        request
            .headers_mut()
            .insert(ORIGIN, origin.parse().unwrap());
        request.headers_mut().insert(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        request
    };
    assert_eq!(
        send(&mut secure, login("https://identity.test"))
            .await?
            .status(),
        403
    );
    let logged_in = send(&mut secure, login(&issuer)).await?;
    assert_eq!(logged_in.status(), 302);
    let session = logged_in
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("gately_oidc="))
        .context("issuer session cookie")?;
    assert!(session.contains("Secure") && session.contains("HttpOnly"));
    let session = session.split(';').next().context("session cookie value")?;
    let auth_path = format!(
        "{AUTHORIZE_PATH}?client_id=local-app&redirect_uri={ENCODED_REDIRECT}&response_type=code&scope=openid&code_challenge={}&code_challenge_method=S256",
        compute_pkce_s256(VERIFIER)
    );
    let mut authorization = request(Method::GET, &auth_path, &authority, full(""));
    authorization.headers_mut().insert(COOKIE, session.parse()?);
    let authorized = send(&mut secure, authorization).await?;
    assert_eq!(authorized.status(), 302);
    let location = authorized.headers()[LOCATION].to_str()?;
    let code = location
        .strip_prefix(REDIRECT)
        .and_then(|query| query.strip_prefix("?code="))
        .context("client callback code")?;
    let exchange = || {
        let mut request = request(
            Method::POST,
            TOKEN_PATH,
            &authority,
            full(format!(
                "grant_type=authorization_code&client_id=local-app&redirect_uri={ENCODED_REDIRECT}&code={code}&code_verifier={VERIFIER}"
            )),
        );
        request.headers_mut().insert(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        request
    };
    let exchanged = send(&mut secure, exchange()).await?;
    assert_eq!(exchanged.status(), 200);
    let tokens: Value = serde_json::from_slice(&exchanged.into_body().collect().await?.to_bytes())?;
    let access = tokens["access_token"].as_str().context("access token")?;
    assert!(tokens.get("refresh_token").is_none());
    assert_eq!(send(&mut secure, exchange()).await?.status(), 400);
    let userinfo = || {
        let mut request = request(Method::GET, USERINFO_PATH, &authority, full(""));
        request
            .headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {access}").parse().unwrap());
        request
    };
    assert_eq!(send(&mut secure, userinfo()).await?.status(), 200);

    let mut authorization = request(
        Method::GET,
        &format!(
            "{AUTHORIZE_PATH}?client_id=local-confidential&redirect_uri={ENCODED_REDIRECT}&response_type=code&scope=openid%20offline_access"
        ),
        &authority,
        full(""),
    );
    authorization.headers_mut().insert(COOKIE, session.parse()?);
    let authorized = send(&mut secure, authorization).await?;
    assert_eq!(authorized.status(), 302);
    let code = authorized.headers()[LOCATION]
        .to_str()?
        .strip_prefix(REDIRECT)
        .and_then(|query| query.strip_prefix("?code="))
        .context("confidential client callback code")?;
    let post_form = |path, body: String| {
        let mut req = request(Method::POST, path, &authority, full(body));
        req.headers_mut().insert(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        req
    };
    let exchanged = send(
        &mut secure,
        post_form(
            TOKEN_PATH,
            format!("grant_type=authorization_code&client_id=local-confidential&client_secret={SECRET}&redirect_uri={ENCODED_REDIRECT}&code={code}"),
        ),
    )
    .await?;
    assert_eq!(exchanged.status(), 200);
    let tokens: Value = serde_json::from_slice(&exchanged.into_body().collect().await?.to_bytes())?;
    let refresh = tokens["refresh_token"].as_str().context("refresh token")?;
    let refresh_request = || {
        post_form(
            TOKEN_PATH,
            format!(
                "grant_type=refresh_token&client_id=local-confidential&client_secret={SECRET}&refresh_token={refresh}"
            ),
        )
    };

    for (body, status) in [
        (format!("client_id=local-confidential&token={refresh}"), 401),
        (format!("client_id=local-app&token={refresh}"), 400),
        (
            format!("client_id=local-other&client_secret={OTHER_SECRET}&token={refresh}"),
            200,
        ),
        (
            format!("client_id=local-confidential&client_secret={SECRET}&token=unknown"),
            200,
        ),
    ] {
        let response = send(&mut secure, post_form(REVOKE_PATH, body)).await?;
        assert_eq!(response.status(), status);
        let body = response.into_body().collect().await?.to_bytes();
        assert!(!String::from_utf8_lossy(&body).contains(refresh));
    }
    let access = tokens["access_token"].as_str().context("access token")?;
    let id_token = tokens["id_token"].as_str().context("ID token")?;
    let introspect = |token| -> Result<_> {
        let mut query = post_form(
            INTROSPECT_PATH,
            format!("token={token}&token_type_hint=refresh_token"),
        );
        query.headers_mut().insert(AUTHORIZATION, BASIC.parse()?);
        Ok(query)
    };
    for token in [access, refresh] {
        let response = send(&mut secure, introspect(token)?).await?;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-origin")
        );
        let report: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(report["active"], true);
        assert_eq!(report["client_id"], "local-confidential");
        assert_eq!(report["sub"], "u1");
        assert_eq!(report["iss"], issuer);
        assert!(report["exp"].as_i64() > report["iat"].as_i64());
        assert!(report.get("token").is_none());
    }
    let post_credentials =
        format!("client_id=local-confidential&client_secret={SECRET}&token={access}");
    let response = send(
        &mut secure,
        post_form(INTROSPECT_PATH, post_credentials.clone()),
    )
    .await?;
    assert_eq!(response.status(), 200);
    let report: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(report["active"], true);
    assert_eq!(report["token_type"], "Bearer");
    assert_eq!(report["scope"], "openid offline_access");
    let untyped = request(
        Method::POST,
        INTROSPECT_PATH,
        &authority,
        full(post_credentials),
    );
    assert_eq!(send(&mut secure, untyped).await?.status(), 415);
    for req in [
        introspect(id_token)?,
        introspect("unknown")?,
        post_form(
            INTROSPECT_PATH,
            format!("client_id=local-other&client_secret={OTHER_SECRET}&token={access}"),
        ),
        post_form(
            INTROSPECT_PATH,
            format!("client_id=local-other&client_secret={OTHER_SECRET}&token={refresh}"),
        ),
    ] {
        let response = send(&mut secure, req).await?;
        assert_eq!(response.status(), 200);
        let report: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(report, json!({"active": false}));
    }
    for (body, status) in [
        (format!("client_id=local-confidential&token={access}"), 401),
        (format!("client_id=local-app&token={access}"), 401),
        (
            format!(
                "client_id=local-confidential&client_secret={SECRET}&token={access}&token=other"
            ),
            400,
        ),
        (
            format!(
                "client_id=local-confidential&client_secret={SECRET}&token={}",
                "a".repeat(MAX_FORM_BYTES)
            ),
            413,
        ),
    ] {
        assert_eq!(
            send(&mut secure, post_form(INTROSPECT_PATH, body))
                .await?
                .status(),
            status
        );
    }
    let use_access = || -> Result<_> {
        let mut request = request(Method::GET, USERINFO_PATH, &authority, full(""));
        request
            .headers_mut()
            .insert(AUTHORIZATION, format!("Bearer {access}").parse()?);
        Ok(request)
    };
    let foreign_client = post_form(
        REVOKE_PATH,
        format!("client_id=local-other&client_secret={OTHER_SECRET}&token={access}"),
    );
    let response = send(&mut secure, foreign_client).await?;
    assert_eq!(response.status(), 200);
    assert!(response.into_body().collect().await?.to_bytes().is_empty());
    let revoke_with_basic = |token| -> Result<_> {
        let mut revoke = post_form(
            REVOKE_PATH,
            format!("token={token}&token_type_hint=refresh_token"),
        );
        revoke.headers_mut().insert(AUTHORIZATION, BASIC.parse()?);
        Ok(revoke)
    };
    let response = send(&mut secure, revoke_with_basic(id_token)?).await?;
    assert_eq!(response.status(), 200);
    assert!(response.into_body().collect().await?.to_bytes().is_empty());
    assert_eq!(send(&mut secure, use_access()?).await?.status(), 200);
    for _ in 0..2 {
        let response = send(&mut secure, revoke_with_basic(access)?).await?;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert!(response.into_body().collect().await?.to_bytes().is_empty());
        assert_eq!(send(&mut secure, use_access()?).await?.status(), 401);
    }

    let refreshed = send(&mut secure, refresh_request()).await?;
    assert_eq!(refreshed.status(), 200);
    let refreshed: Value =
        serde_json::from_slice(&refreshed.into_body().collect().await?.to_bytes())?;
    assert_eq!(refreshed["refresh_token"], refresh);

    for _ in 0..2 {
        let mut revoke = post_form(
            REVOKE_PATH,
            format!("token={refresh}&token_type_hint=access_token"),
        );
        revoke.headers_mut().insert(AUTHORIZATION, BASIC.parse()?);
        let response = send(&mut secure, revoke).await?;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert!(response.into_body().collect().await?.to_bytes().is_empty());
    }
    let rejected = send(&mut secure, refresh_request()).await?;
    assert_eq!(rejected.status(), 400);
    let error: Value = serde_json::from_slice(&rejected.into_body().collect().await?.to_bytes())?;
    assert_eq!(error["error"], "invalid_grant");
    for token in [access, refresh] {
        let response = send(&mut secure, introspect(token)?).await?;
        assert_eq!(response.status(), 200);
        let report: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(report, json!({"active": false}));
    }
    let still_active = refreshed["access_token"].as_str().context("access token")?;
    let mut prior_access = request(Method::GET, USERINFO_PATH, &authority, full(""));
    prior_access
        .headers_mut()
        .insert(AUTHORIZATION, format!("Bearer {still_active}").parse()?);
    assert_eq!(send(&mut secure, prior_access).await?.status(), 200);

    let auth_path = format!(
        "{AUTHORIZE_PATH}?client_id=local-other&redirect_uri={ENCODED_REDIRECT}&response_type=code&scope=openid%20profile%20offline_access"
    );
    let mut authorization = request(Method::GET, &auth_path, &authority, full(""));
    authorization.headers_mut().insert(COOKIE, session.parse()?);
    let authorized = send(&mut secure, authorization).await?;
    assert_eq!(authorized.status(), 302);
    let code = authorized.headers()[LOCATION]
        .to_str()?
        .strip_prefix(REDIRECT)
        .and_then(|query| query.strip_prefix("?code="))
        .context("rotating client callback code")?;
    let exchanged = send(
        &mut secure,
        post_form(
            TOKEN_PATH,
            format!("grant_type=authorization_code&client_id=local-other&client_secret={OTHER_SECRET}&redirect_uri={ENCODED_REDIRECT}&code={code}"),
        ),
    ).await?;
    assert_eq!(exchanged.status(), 200);
    let original: Value =
        serde_json::from_slice(&exchanged.into_body().collect().await?.to_bytes())?;
    let refresh = original["refresh_token"]
        .as_str()
        .context("original refresh token")?;
    let request_refresh = |token, scopes| {
        post_form(
            TOKEN_PATH,
            format!(
                "grant_type=refresh_token&client_id=local-other&client_secret={OTHER_SECRET}&refresh_token={token}{scopes}"
            ),
        )
    };
    let cross_client = post_form(
        TOKEN_PATH,
        format!(
            "grant_type=refresh_token&client_id=local-confidential&client_secret={SECRET}&refresh_token={refresh}"
        ),
    );
    assert_eq!(send(&mut secure, cross_client).await?.status(), 400);
    let mut second = http_client(
        ca.connect(([127, 0, 0, 1], ports[1]).into(), HOST, b"http/1.1")
            .await?,
    )
    .await?;
    let (first, second) = tokio::try_join!(
        send(&mut secure, request_refresh(refresh, "&scope=openid")),
        send(&mut second, request_refresh(refresh, "&scope=openid")),
    )?;
    let (success, replay) = if first.status() == 200 {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(success.status(), 200);
    assert_eq!(replay.status(), 400);
    let replay_error: Value =
        serde_json::from_slice(&replay.into_body().collect().await?.to_bytes())?;
    assert_eq!(replay_error["error"], "invalid_grant");
    let replaced: Value = serde_json::from_slice(&success.into_body().collect().await?.to_bytes())?;
    let replacement = replaced["refresh_token"]
        .as_str()
        .context("replacement refresh token")?;
    assert_ne!(replacement, refresh);
    assert_eq!(replaced["scope"], "openid");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .try_into()?;
    let original_id = verify_rs256(
        &signing,
        original["id_token"].as_str().context("original ID token")?,
        now,
        true,
    )?;
    let replaced_id = verify_rs256(
        &signing,
        replaced["id_token"]
            .as_str()
            .context("replacement ID token")?,
        now,
        true,
    )?;
    assert_eq!(replaced_id.sub, original_id.sub);
    assert_eq!(replaced_id.auth_time, original_id.auth_time);
    assert_eq!(replaced_id.aud, "local-other");
    assert_eq!(replaced_id.iss, issuer);
    let refreshed = send(&mut secure, request_refresh(replacement, "")).await?;
    assert_eq!(refreshed.status(), 200);
    let refreshed: Value =
        serde_json::from_slice(&refreshed.into_body().collect().await?.to_bytes())?;
    assert_eq!(refreshed["scope"], "openid profile offline_access");
    let latest = refreshed["refresh_token"]
        .as_str()
        .context("latest refresh token")?;
    assert_ne!(latest, replacement);
    let revoke_latest = post_form(
        REVOKE_PATH,
        format!("client_id=local-other&client_secret={OTHER_SECRET}&token={latest}"),
    );
    assert_eq!(send(&mut secure, revoke_latest).await?.status(), 200);
    assert_eq!(
        send(&mut secure, request_refresh(latest, ""))
            .await?
            .status(),
        400
    );

    config["listeners"][1]["sites"][0]["textBody"] = json!("updated site");
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(send(&mut secure, userinfo()).await?.status(), 200);
    let response = send(&mut secure, introspect(still_active)?).await?;
    assert_eq!(response.status(), 200);
    let report: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(report["active"], true);
    let rotated = KeyPair::generate()?;
    config["settings"]["oidc"]["signingKey"] = json!(rotated.to_pem());
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    let jwks: Value = serde_json::from_slice(&get(&mut secure, &authority, JWKS_PATH).await?.1)?;
    assert_eq!(jwks["keys"][0]["kid"], rotated.kid());
    assert_eq!(send(&mut secure, userinfo()).await?.status(), 401);
    let response = send(&mut secure, introspect(still_active)?).await?;
    assert_eq!(response.status(), 200);
    let report: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(report, json!({"active": false}));
    let logout = send(
        &mut secure,
        request(
            Method::POST,
            LOGOUT_PATH,
            &authority,
            full(format!(
                "client_id=local-app&post_logout_redirect_uri={ENCODED_REDIRECT}"
            )),
        ),
    )
    .await?;
    assert_eq!(logout.status(), 302);
    assert_eq!(logout.headers()[LOCATION], REDIRECT);
    assert!(logout.headers()[SET_COOKIE].to_str()?.contains("Max-Age=0"));
    gateway.signal("-INT").await?;
    gateway.wait_exit().await
}

#[cfg(unix)]
#[tokio::test]
async fn directory_extra_http_port_redirects_to_tls_and_reloads_serve_mode() -> Result<()> {
    use http_body_util::BodyExt as _;
    use hyper::header::LOCATION;
    use serde_json::{Value, json};

    const HOST: &str = "extra.test";
    let ports = free_tcp_ports(3)?;
    let extra = ([127, 0, 0, 1], ports[0]).into();
    let directory = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let identity = ca.identity(HOST)?;
    std::fs::write(
        directory.path().join("ssl.json"),
        serde_json::to_vec(&json!({"certs":[{
            "key":"fixture", "remark":"fixture", "enable":true, "source":"upload",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }]}))?,
    )?;
    let mut config = json!({
        "settings":{"enable":true},
        "listeners":[{
            "key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":ports[2],
            "tls":true, "httpPort":ports[0],
            "sites":[{"domains":[HOST], "siteType":"text", "textBody":"shared site"}],
        }],
    });
    let write = |dir: &std::path::Path, config: &Value| -> Result<()> {
        let path = dir.join("next-webservice.json");
        std::fs::write(&path, serde_json::to_vec(config)?)?;
        std::fs::rename(path, dir.join("webservice.json"))?;
        Ok(())
    };
    write(directory.path(), &config)?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let mut http = http_client(connect(extra).await?).await?;
    let mut https = http_client(ca.connect(gateway.addr, HOST, b"http/1.1").await?).await?;
    for (method, status) in [(Method::GET, 301), (Method::HEAD, 301), (Method::POST, 308)] {
        let response = send(
            &mut http,
            request(method, "/a%2Fb?q=x%26y", "extra.test:80", full("")),
        )
        .await?;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(
            response.headers()[LOCATION].to_str()?,
            format!("https://{HOST}:{}/a%2Fb?q=x%26y", gateway.addr.port()),
        );
        response.into_body().collect().await?;
    }
    assert_eq!(get(&mut http, "unknown.test", "/").await?.0, 404);
    assert_eq!(get(&mut https, HOST, "/").await?.1, "shared site");

    config["listeners"][0]["accessPort"] = json!(443);
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    let response = send(&mut http, request(Method::GET, "/", HOST, full(""))).await?;
    assert_eq!(response.headers()[LOCATION], "https://extra.test/");
    response.into_body().collect().await?;

    config["listeners"][0]["httpPortMode"] = json!("serve");
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut http, HOST, "/").await?.1, "shared site");
    assert_eq!(get(&mut https, HOST, "/").await?.1, "shared site");

    config["listeners"][0]["httpPort"] = json!(ports[1].to_string());
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    let rejected = gateway.wait_log("configuration reload rejected").await?;
    assert!(
        rejected.contains("listener topology requires restart"),
        "{rejected}"
    );
    assert_eq!(get(&mut http, HOST, "/").await?.1, "shared site");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_busy_extra_http_port_leaves_the_main_listener_serving() -> Result<()> {
    use serde_json::json;
    use tokio::net::TcpListener;

    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("webservice.json"),
        serde_json::to_vec(&json!({
            "settings":{"enable":true},
            "listeners":[{
                "key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":0,
                "httpPort":occupied.local_addr()?.port().to_string(),
                "sites":[{"domains":["main.test"], "siteType":"text", "textBody":"main still serving"}],
            }],
        }))?,
    )?;
    let gateway = Gateway::spawn_directory(directory).await?;
    let mut primary = http_client(connect(gateway.addr).await?).await?;
    assert_eq!(
        get(&mut primary, "main.test", "/").await?.1,
        "main still serving"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_tls_listener_dispatches_same_port_plaintext_and_reloads_mode() -> Result<()> {
    use http_body_util::BodyExt as _;
    use hyper::{Response, header::LOCATION};
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        time::timeout,
    };

    const HOST: &str = "mixed.test";
    let origin = Origin::spawn(|stream| {
        serve_http(stream, |request| async move {
            let scheme = request.headers()["x-forwarded-proto"].to_str().unwrap();
            Response::new(full(scheme.to_owned()))
        })
    })
    .await?;
    let directory = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let identity = ca.identity(HOST)?;
    std::fs::write(
        directory.path().join("ssl.json"),
        serde_json::to_vec(&json!({"certs":[{
            "key":"fixture", "remark":"fixture", "enable":true, "source":"upload",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }]}))?,
    )?;
    let mut config = json!({
        "settings":{"enable":true},
        "listeners":[
            {"key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":0,
             "tls":true, "plainHttp":true, "sites":[
                {"key":"app", "domains":[HOST], "siteType":"proxy",
                 "targets":[format!("http://{}", origin.addr)]},
                {"key":"close", "domains":["close.test"], "siteType":"close"}
             ]}
        ]
    });
    let write = |dir: &std::path::Path, config: &Value| -> Result<()> {
        let path = dir.join("next-webservice.json");
        std::fs::write(&path, serde_json::to_vec(config)?)?;
        std::fs::rename(path, dir.join("webservice.json"))?;
        Ok(())
    };
    write(directory.path(), &config)?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let mut stalled = connect(gateway.addr).await?;
    let mut secure = http_client(ca.connect(gateway.addr, HOST, b"http/1.1").await?).await?;
    assert_eq!(get(&mut secure, HOST, "/").await?.1, "https");
    let mut plain = http_client(connect(gateway.addr).await?).await?;
    for (method, status) in [(Method::GET, 301), (Method::HEAD, 301), (Method::POST, 308)] {
        let mut redirect = request(method, "/a%2Fb?q=ok", "mixed.test:8443", full(""));
        redirect
            .headers_mut()
            .insert("x-forwarded-proto", "https".parse()?);
        let reply = send(&mut plain, redirect).await?;
        assert_eq!(reply.status().as_u16(), status);
        assert_eq!(
            reply.headers()[LOCATION],
            "https://mixed.test:8443/a%2Fb?q=ok"
        );
        reply.into_body().collect().await?;
    }
    assert_eq!(get(&mut plain, "unknown.test", "/").await?.0, 404);
    let mut closing = connect(gateway.addr).await?;
    closing
        .write_all(b"GET / HTTP/1.1\r\nHost: close.test\r\n\r\n")
        .await?;
    assert_eq!(timeout(DEADLINE, closing.read(&mut [0])).await??, 0);

    config["listeners"][0]["plainHttp"] = json!("redirect");
    config["listeners"][0]["sites"][1]["domains"] = json!(["*"]);
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    let mut closing = connect(gateway.addr).await?;
    closing
        .write_all(b"GET / HTTP/1.1\r\nHost: unknown.test\r\n\r\n")
        .await?;
    assert_eq!(timeout(DEADLINE, closing.read(&mut [0])).await??, 0);
    assert_eq!(get(&mut plain, HOST, "/").await?.0, 301);

    config["listeners"][0]["plainHttp"] = json!("serve");
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut plain, HOST, "/").await?.1, "http");
    assert_eq!(get(&mut secure, HOST, "/").await?.1, "https");

    config["listeners"][0]["plainHttp"] = json!("");
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert!(get(&mut plain, HOST, "/").await.is_err());
    assert_eq!(get(&mut secure, HOST, "/").await?.1, "https");
    gateway.signal("-INT").await?;
    gateway.wait_exit().await?;
    assert_eq!(timeout(DEADLINE, stalled.read(&mut [0])).await??, 0);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_secondary_listeners_rebind_atomically_and_drain() -> Result<()> {
    use std::{sync::Arc, time::Duration};

    use serde_json::{Value, json};
    use tokio::{sync::Semaphore, time::timeout};

    const HOST: &str = "shared.test";
    let directory = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let identity = ca.identity(HOST)?;
    std::fs::write(
        directory.path().join("ssl.json"),
        serde_json::to_vec(&json!({"certs":[{
            "key":"fixture", "remark":"fixture", "enable":true, "source":"upload",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }]}))?,
    )?;
    let ports = free_tcp_ports(4)?;
    let addresses = [ports[0], ports[1]].map(|port| ([127, 0, 0, 1], port).into());
    let mut config = json!({
        "settings":{"enable":true, "statsEnabled":true},
        "listeners":[
            {"key":"plain", "enable":true, "listenIp":"127.0.0.1", "port":ports[0],
             "sites":[{"key":"same", "domains":[HOST], "siteType":"text", "textBody":"plain"}]},
            {"key":"secure", "enable":true, "listenIp":"127.0.0.1", "port":ports[1],
             "tls":true, "minTls":"1.3",
             "sites":[{"key":"same", "domains":[HOST], "siteType":"text", "textBody":"secure"}]}
        ]
    });
    let write = |dir: &std::path::Path, config: &Value| -> Result<()> {
        let path = dir.join("next-webservice.json");
        std::fs::write(&path, serde_json::to_vec(config)?)?;
        std::fs::rename(path, dir.join("webservice.json"))?;
        Ok(())
    };
    write(directory.path(), &config)?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    assert_eq!(gateway.addr, addresses[0]);
    let mut plain = http_client(connect(addresses[0]).await?).await?;
    let mut secure = http_client(ca.connect(addresses[1], HOST, b"http/1.1").await?).await?;
    assert_eq!(get(&mut plain, HOST, "/").await?.1, "plain");
    assert_eq!(get(&mut secure, HOST, "/").await?.1, "secure");

    config["listeners"][0]["sites"][0]["textBody"] = json!("plain after reload");
    config["listeners"][1]["sites"][0]["siteType"] = json!("unknown");
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reload rejected").await?;
    assert_eq!(get(&mut plain, HOST, "/").await?.1, "plain");
    assert_eq!(get(&mut secure, HOST, "/").await?.1, "secure");

    config["listeners"][1]["sites"][0]["siteType"] = json!("text");
    config["listeners"][1]["sites"][0]["textBody"] = json!("secure after reload");
    config["listeners"][1]["port"] = json!(ports[2]);
    config["listeners"][1]["httpPort"] = json!(ports[3].to_string());
    let occupied = tokio::net::TcpListener::bind(("127.0.0.1", ports[3])).await?;
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    let rejected = gateway.wait_log("configuration reload rejected").await?;
    assert!(
        rejected.contains("bind candidate extra HTTP listener"),
        "{rejected}"
    );
    assert_eq!(get(&mut plain, HOST, "/").await?.1, "plain");
    assert_eq!(get(&mut secure, HOST, "/").await?.1, "secure");
    drop(tokio::net::TcpListener::bind(("127.0.0.1", ports[2])).await?);
    drop(occupied);

    config["listeners"][1]["port"] = json!(ports[1]);
    config["listeners"][1]["httpPort"] = json!("");
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert_eq!(get(&mut plain, HOST, "/").await?.1, "plain after reload");
    assert_eq!(get(&mut secure, HOST, "/").await?.1, "secure after reload");

    let entered = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let origin = Origin::spawn({
        let entered = entered.clone();
        let release = release.clone();
        move |stream| {
            let entered = entered.clone();
            let release = release.clone();
            serve_http(stream, move |_| {
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    entered.add_permits(1);
                    release.acquire().await.unwrap().forget();
                    response("drained")
                }
            })
        }
    })
    .await?;
    for index in 0..2 {
        config["listeners"][index]["sites"][0] = json!({
            "key":"same", "domains":[HOST], "siteType":"proxy",
            "targets":[format!("http://{}", origin.addr)],
        });
    }
    write(gateway.dir.path(), &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    let replacement: std::net::SocketAddr = ([127, 0, 0, 1], ports[2]).into();
    let added: std::net::SocketAddr = ([127, 0, 0, 1], ports[3]).into();
    let replace = async {
        timeout(DEADLINE, entered.acquire_many(2)).await??.forget();
        config["listeners"][1]["port"] = json!(ports[2]);
        config["listeners"][1]["sites"][0] = json!({
            "key":"same", "domains":[HOST], "siteType":"text", "textBody":"replacement"
        });
        config["listeners"].as_array_mut().unwrap().push(json!({
            "key":"added", "enable":true, "listenIp":"127.0.0.1", "port":ports[3],
            "sites":[{"key":"same", "domains":[HOST], "siteType":"text", "textBody":"added"}]
        }));
        write(gateway.dir.path(), &config)?;
        gateway.signal("-HUP").await?;
        gateway.wait_log("configuration reloaded").await?;
        let mut tls = http_client(ca.connect(replacement, HOST, b"http/1.1").await?).await?;
        assert_eq!(get(&mut tls, HOST, "/").await?.1, "replacement");
        let mut retained = http_client(connect(added).await?).await?;
        assert_eq!(get(&mut retained, HOST, "/").await?.1, "added");

        config["listeners"].as_array_mut().unwrap().remove(1);
        config["listeners"][1]["sites"][0]["textBody"] = json!("retained with new index");
        write(gateway.dir.path(), &config)?;
        gateway.signal("-HUP").await?;
        let rejected = gateway.wait_log("configuration reload rejected").await?;
        assert!(
            rejected.contains("previous Web listeners are still draining"),
            "{rejected}"
        );
        assert_eq!(get(&mut retained, HOST, "/").await?.1, "added");
        timeout(DEADLINE, async {
            while tokio::net::TcpStream::connect(addresses[1]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        release.add_permits(2);
        Ok::<_, anyhow::Error>(retained)
    };
    let (plain_response, secure_response, mut retained) = tokio::try_join!(
        get(&mut plain, HOST, "/"),
        get(&mut secure, HOST, "/"),
        replace
    )?;
    assert_eq!(plain_response.1, "drained");
    assert_eq!(secure_response.1, "drained");
    timeout(DEADLINE, async {
        loop {
            gateway.signal("-HUP").await?;
            let line = gateway.wait_log("configuration reload").await?;
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
            assert!(
                line.contains("previous Web listeners are still draining"),
                "{line}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(
        get(&mut retained, HOST, "/").await?.1,
        "retained with new index"
    );
    gateway.signal("-INT").await?;
    gateway.wait_exit().await?;
    for address in addresses.into_iter().chain([replacement, added]) {
        assert!(connect(address).await.is_err());
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn directory_listener_minimum_tls_reloads_without_closing_existing_connections() -> Result<()>
{
    use std::path::Path;

    use rustls::version::{TLS12, TLS13};
    use serde_json::json;

    const HOST: &str = "app.test";
    const ALPN: &[u8] = b"http/1.1";
    let directory = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let identity = ca.identity(HOST)?;
    std::fs::write(
        directory.path().join("ssl.json"),
        serde_json::to_vec(&json!({"certs":[{
            "key":"fixture", "remark":"fixture", "enable":true, "source":"upload",
            "certPem":identity.cert.pem(), "keyPem":identity.key.serialize_pem()
        }]}))?,
    )?;
    let write = |dir: &Path, minimum: &str| -> Result<()> {
        let temporary = dir.join("next-webservice.json");
        std::fs::write(
            &temporary,
            serde_json::to_vec(&json!({
                "settings": {"enable": true},
                "listeners": [{
                    "key": "edge", "enable": true, "listenIp": "127.0.0.1",
                    "port": 0, "tls": true, "minTls": minimum,
                    "sites": [{"domains": [HOST], "siteType": "text", "textBody": "secure"}]
                }]
            }))?,
        )?;
        std::fs::rename(temporary, dir.join("webservice.json"))?;
        Ok(())
    };
    write(directory.path(), "1.0")?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let mut existing = http_client(
        ca.connect_with_versions(gateway.addr, HOST, ALPN, &[&TLS12])
            .await?,
    )
    .await?;
    assert_eq!(get(&mut existing, HOST, "/").await?.1, "secure");

    write(gateway.dir.path(), "2.0")?;
    gateway.signal("-HUP").await?;
    let rejected = gateway.wait_log("configuration reload rejected").await?;
    assert!(rejected.contains("minTls"), "{rejected}");
    ca.connect_with_versions(gateway.addr, HOST, ALPN, &[&TLS12])
        .await?;

    write(gateway.dir.path(), "1.3")?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    assert!(
        ca.connect_with_versions(gateway.addr, HOST, ALPN, &[&TLS12])
            .await
            .is_err()
    );
    let mut current = http_client(
        ca.connect_with_versions(gateway.addr, HOST, ALPN, &[&TLS13])
            .await?,
    )
    .await?;
    assert_eq!(get(&mut current, HOST, "/").await?.1, "secure");
    assert_eq!(get(&mut existing, HOST, "/").await?.1, "secure");

    write(gateway.dir.path(), "1.1")?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    ca.connect_with_versions(gateway.addr, HOST, ALPN, &[&TLS12])
        .await?;
    Ok(())
}

#[tokio::test]
async fn validates_tls_sni_origin_identity_and_trust() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ca = Ca::new()?;
    ca.write(dir.path())?;
    ca.identity("app.test")?.write(dir.path(), "app")?;
    ca.identity("site2.test")?.write(dir.path(), "site2")?;
    let backend = Origin::spawn({
        let acceptor = ca.identity("localhost")?.acceptor(b"http/1.1")?;
        move |socket| {
            let acceptor = acceptor.clone();
            async move {
                let stream = acceptor.accept(socket).await?;
                serve_http(stream, |request| async move {
                    assert_eq!(request.headers()["x-forwarded-proto"], "https");
                    response("secure")
                })
                .await
            }
        }
    })
    .await?;
    let routes = format!(
        "\n[[routes]]\nhost = \"app.test\"\nupstream = \"https://localhost:{}\"\n",
        backend.addr.port()
    ) + &route("site2.test", backend.addr, "/").replace("http://", "https://")
        + &certificate("app.test", "app")
        + &certificate("site2.test", "site2");
    let gateway = Gateway::with_dir(
        &config(&routes, "tls = true", "upstream_ca_file = \"ca.pem\""),
        dir,
    )
    .await?;
    let mut good = http_client(ca.connect(gateway.addr, "app.test", b"http/1.1").await?).await?;
    assert_eq!(get(&mut good, "app.test", "/").await?.1, "secure");
    assert_eq!(get(&mut good, "site2.test", "/").await?.0, 421);
    let mut wrong_origin =
        http_client(ca.connect(gateway.addr, "site2.test", b"http/1.1").await?).await?;
    assert_eq!(get(&mut wrong_origin, "site2.test", "/").await?.0, 502);
    assert!(
        ca.connect(gateway.addr, "unknown.test", b"http/1.1")
            .await
            .is_err()
    );

    let head = send(
        &mut good,
        request(Method::HEAD, "/", "app.test", full(Bytes::new())),
    )
    .await?;
    assert_eq!(head.status(), 200);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn rotates_leaf_and_rejects_mismatched_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let original = ca.identity("app.test")?;
    let next = ca.identity("app.test")?;
    original.write(dir.path(), "original")?;
    next.write(dir.path(), "next")?;
    let backend = Origin::http("ok").await?;
    let route = route("app.test", backend.addr, "/");
    let settings = |certificate: String| config(&(route.clone() + &certificate), "tls = true", "");
    // Legacy runtime: certificate rotation re-reads files on SIGHUP via
    // the TOML loader.
    let mut gateway =
        Gateway::with_dir_toml(&settings(certificate("app.test", "original")), dir).await?;
    let before = ca.connect(gateway.addr, "app.test", b"http/1.1").await?;
    assert_eq!(
        before.get_ref().1.peer_certificates().unwrap()[0],
        *original.cert.der()
    );
    gateway.replace(&settings(
        certificate("app.test", "next").replace("next.key", "original.key"),
    ))?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reload rejected").await?;
    let unchanged = ca.connect(gateway.addr, "app.test", b"http/1.1").await?;
    assert_eq!(
        unchanged.get_ref().1.peer_certificates().unwrap()[0],
        *original.cert.der()
    );
    gateway.replace(&settings(certificate("app.test", "next")))?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    let rotated = ca.connect(gateway.addr, "app.test", b"http/1.1").await?;
    assert_eq!(
        rotated.get_ref().1.peer_certificates().unwrap()[0],
        *next.cert.der()
    );
    Ok(())
}

#[tokio::test]
async fn selects_wildcard_certificate_and_prefers_exact_sni() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let wildcard = ca.identity("*.example.test")?;
    let exact = ca.identity("app.example.test")?;
    wildcard.write(dir.path(), "wildcard")?;
    exact.write(dir.path(), "exact")?;
    let backend = Origin::http("covered").await?;
    let routes = route("*.example.test", backend.addr, "/")
        + &route("strict.example.test", backend.addr, "/")
        + &certificate("*.example.test", "wildcard")
        + &certificate("app.example.test", "exact");
    let settings = config(&routes, "tls = true", "");
    assert!(
        !Gateway::check(
            dir.path(),
            &settings
                .replace("wildcard.pem", "exact.pem")
                .replace("wildcard.key", "exact.key")
        )
        .await?
    );
    let gateway = Gateway::with_dir(&settings, dir).await?;
    for (host, certificate) in [
        ("app.example.test", &exact.cert),
        ("other.example.test", &wildcard.cert),
        ("strict.example.test", &wildcard.cert),
    ] {
        let stream = ca.connect(gateway.addr, host, b"http/1.1").await?;
        assert_eq!(
            stream.get_ref().1.peer_certificates().unwrap()[0],
            *certificate.der()
        );
        assert_eq!(
            get(&mut http_client(stream).await?, host, "/").await?.1,
            "covered"
        );
    }
    assert!(
        ca.connect(gateway.addr, "two.deep.example.test", b"http/1.1")
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn ip_tls_uses_the_local_listener_address_and_restricts_http_authority() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let local = ca.identity("127.0.0.1")?;
    let unrelated = ca.identity("10.0.0.1")?;
    local.write(dir.path(), "local")?;
    unrelated.write(dir.path(), "unrelated")?;
    let backend = Origin::spawn(|socket| async move {
        serve_http(socket, |request| async move {
            assert_eq!(request.headers()["x-forwarded-proto"], "https");
            response("IP TLS")
        })
        .await
    })
    .await?;
    let routes = route("127.0.0.1", backend.addr, "/")
        + &route("10.0.0.1", backend.addr, "/")
        + &certificate("127.0.0.1", "local")
        + &certificate("10.0.0.1", "unrelated");
    let settings = config(&routes, "tls = true", "");
    let missing = settings
        .replace("local.pem", "unrelated.pem")
        .replace("local.key", "unrelated.key");
    assert!(!Gateway::check(dir.path(), &missing).await?);

    let gateway = Gateway::with_dir(&settings, dir).await?;
    let stream = ca.connect(gateway.addr, "127.0.0.1", b"http/1.1").await?;
    assert_eq!(
        stream.get_ref().1.peer_certificates().unwrap()[0],
        *local.cert.der()
    );
    let mut client = http_client(stream).await?;
    assert_eq!(get(&mut client, "127.0.0.1", "/").await?.1, "IP TLS");
    assert_eq!(get(&mut client, "10.0.0.1", "/").await?.0, 421);
    Ok(())
}

#[tokio::test]
async fn ip_tls_uses_latest_expiring_certificate_when_no_local_ip_matches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ca = Ca::new()?;
    let mut earlier = rcgen::CertificateParams::new(vec!["192.0.2.1".to_owned()])?;
    earlier.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(1);
    ca.identity_with_params(earlier)?
        .write(dir.path(), "earlier")?;
    let latest = ca.identity("2001:db8::1")?;
    latest.write(dir.path(), "latest")?;
    let origin = Origin::http("fallback").await?;
    let routes = route("192.0.2.1", origin.addr, "/")
        + &route("2001:db8::1", origin.addr, "/")
        + &certificate("192.0.2.1", "earlier")
        + &certificate("[2001:db8::1]", "latest");
    let gateway = Gateway::with_dir(&config(&routes, "tls = true", ""), dir).await?;
    let stream = ca.connect(gateway.addr, "2001:db8::1", b"http/1.1").await?;
    assert_eq!(
        stream.get_ref().1.peer_certificates().unwrap()[0],
        *latest.cert.der()
    );
    assert_eq!(
        get(&mut http_client(stream).await?, "[2001:db8::1]", "/")
            .await?
            .1,
        "fallback"
    );
    Ok(())
}
