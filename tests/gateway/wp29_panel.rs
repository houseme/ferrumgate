use anyhow::Result;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, header};
use serde_json::{Value, json};

use crate::common::{DEADLINE, Gateway, connect, full, get, http_client, request, send};

#[tokio::test]
async fn panel_serves_from_directory_with_auth_and_reload() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("ferrumgate.json"), "{}")?;
    let mut webservice = json!({
        "settings": {
            "enable": true,
            "authSecret": "test-signing-key-for-navigation-only",
            "authUsers": [{
                "id": "fixture-user",
                "name": "reader",
                "password": bcrypt::hash("test-password", 4)?,
                "groups": ["ops"]
            }]
        },
        "listeners": [{
            "key": "panel-listener",
            "enable": true,
            "listenIp": "127.0.0.1",
            "port": 0,
            "sites": [
                {"key": "public", "domains": ["*.panel.test"], "type": "panel", "panel": "home"},
                {"key": "with-auth", "domains": ["auth.test"], "siteType": "panel", "panel": "home",
                 "webAuth": true, "sharedUsers": true},
                {"key": "blocked", "domains": ["deny.test"], "siteType": "panel", "panel": "home",
                 "accessDeny": ["127.0.0.1"]},
                {"key": "disabled", "domains": ["off.test"], "siteType": "panel", "panel": "off"},
                {"key": "missing", "domains": ["missing.test"], "siteType": "panel", "panel": "missing"}
            ]
        }],
        "panels": [
            {"key": "home", "name": "Local panel", "enable": true, "links": [
                {"name": "Local presentation", "url": "https://public.test/{1}", "lanUrl": "http://{1}.lan.test/"},
                {"name": "Group resource", "url": "https://private.test/", "authGroups": ["ops"]},
                {"name": "Hidden resource", "url": "https://hidden.test/", "hide": true}
            ]},
            {"key": "off", "name": "Disabled panel", "enable": false}
        ]
    });
    let config_name = "webservice.json";
    let file = directory.path().join(config_name);
    std::fs::write(&file, serde_json::to_vec(&webservice)?)?;
    let mut gateway = Gateway::spawn_directory(directory).await?;
    let mut client = http_client(connect(gateway.addr).await?).await?;

    let host = "visitor.panel.test";
    let public = send(
        &mut client,
        request(Method::GET, "/?lang=en", host, full("")),
    )
    .await?;
    assert_eq!(public.status(), StatusCode::OK);
    assert_eq!(public.headers()[header::CACHE_CONTROL], "private, no-store");
    assert!(
        public
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );
    let public_body = tokio::time::timeout(DEADLINE, public.into_body().collect())
        .await??
        .to_bytes();
    let public_html = std::str::from_utf8(&public_body)?;
    assert!(
        public_html.contains("http://visitor.lan.test/"),
        "{public_html}"
    );
    assert!(!public_html.contains("Group resource"));
    assert!(!public_html.contains("private.test"));
    assert!(!public_html.contains("hidden.test"));

    let head = send(
        &mut client,
        request(Method::HEAD, "/?lang=en", host, full("")),
    )
    .await?;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
        head.headers()[header::CONTENT_LENGTH],
        public_body.len().to_string().as_str()
    );
    assert!(
        tokio::time::timeout(DEADLINE, head.into_body().collect())
            .await??
            .to_bytes()
            .is_empty()
    );
    assert_eq!(get(&mut client, "deny.test", "/").await?.0, 403);
    assert_eq!(get(&mut client, "off.test", "/").await?.0, 503);
    assert_eq!(get(&mut client, "missing.test", "/").await?.0, 404);

    let auth_host = "auth.test";
    assert_eq!(get(&mut client, auth_host, "/").await?.0, 401);
    let mut login = request(
        Method::POST,
        "/__gately_auth",
        auth_host,
        full("username=reader&password=test-password&next=%2F"),
    );
    login
        .headers_mut()
        .insert(header::ORIGIN, "http://auth.test".parse()?);
    login.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse()?,
    );
    let logged_in = send(&mut client, login).await?;
    assert!(logged_in.status().is_redirection());
    let cookie = logged_in.headers()[header::SET_COOKIE]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .parse()?;
    let mut authed = request(Method::GET, "/", auth_host, full(""));
    authed.headers_mut().insert(header::COOKIE, cookie);
    let authed = send(&mut client, authed).await?;
    assert_eq!(authed.status(), StatusCode::OK);
    let authed_body = tokio::time::timeout(DEADLINE, authed.into_body().collect())
        .await??
        .to_bytes();
    assert!(std::str::from_utf8(&authed_body)?.contains("https://private.test/"));
    drop(client);

    let config = gateway.dir.path().join(config_name);
    let candidate = gateway.dir.path().join("webservice-next.json");
    webservice["panels"][0]["enable"] = Value::Bool(false);
    std::fs::write(&candidate, serde_json::to_vec(&webservice)?)?;
    std::fs::rename(&candidate, &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reloaded").await?;
    let mut reloaded = http_client(connect(gateway.addr).await?).await?;
    assert_eq!(get(&mut reloaded, host, "/").await?.0, 503);

    webservice["panels"][0]["name"] = Value::String(String::new());
    webservice["panels"][0]["enable"] = Value::Bool(true);
    std::fs::write(&candidate, serde_json::to_vec(&webservice)?)?;
    std::fs::rename(&candidate, &config)?;
    gateway.signal("-HUP").await?;
    gateway.wait_log("configuration reload rejected").await?;
    let mut unchanged = http_client(connect(gateway.addr).await?).await?;
    assert_eq!(get(&mut unchanged, host, "/").await?.0, 503);
    Ok(())
}
