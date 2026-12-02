#![cfg(all(unix, feature = "mod-protoroute"))]

use std::{
    net::SocketAddr,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const RULES: &str = "/api/protoroute/rules";
const RULE_ENABLE: &str = "/api/protoroute/rules/012345abcdef/enable";
const RULE_ROUTES: &str = "/api/protoroute/rules/012345abcdef/routes";
const RULE_FALLBACK: &str = "/api/protoroute/rules/012345abcdef/fallback";

#[path = "protoroute_cli/guarded.rs"]
mod guarded;

async fn read_rules(address: SocketAddr, token: Option<&str>) -> Result<(StatusCode, Value)> {
    let (status, _, body) = api_request(address, Method::GET, RULES, token, "").await?;
    Ok((status, body))
}

async fn api_request(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Result<(StatusCode, bool, Value)> {
    let (status, headers, body) =
        api_request_with_revision(address, method, path, token, body, None).await?;
    let restart = headers
        .get("x-ferrumgate-activation")
        .is_some_and(|value| value == "restart");
    Ok((status, restart, body))
}

async fn api_request_with_revision(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &str,
    revision: Option<&header::HeaderValue>,
) -> Result<(StatusCode, header::HeaderMap, Value)> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, address.to_string())
        .header(header::CONNECTION, "close")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(revision) = revision {
        request = request.header(header::IF_MATCH, revision);
    }
    exchange(
        address,
        request.body(Full::new(Bytes::copy_from_slice(body.as_bytes())))?,
    )
    .await
}

async fn exchange(
    address: SocketAddr,
    request: Request<Full<Bytes>>,
) -> Result<(StatusCode, header::HeaderMap, Value)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let response = sender.send_request(request).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok((status, headers, serde_json::from_slice(&bytes)?))
    })
    .await?
}

async fn start_fgate(
    directory: &Path,
) -> Result<(
    tokio::process::Child,
    SocketAddr,
    tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
)> {
    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut output = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        while let Some(line) = output.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
                    .context("management address")?
                    .parse::<SocketAddr>()
                    .map_err(anyhow::Error::from);
            }
            if line.starts_with("Error:") {
                anyhow::bail!("fgate startup failed: {line}");
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((fgate, admin, output))
}

#[tokio::test]
async fn directory_protocol_router_relays_with_read_scope_and_stops_on_drain() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-protoroute$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-protoroute"
        }),
    )?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let relay = reserved.local_addr()?;
    let configured = json!({"rules": [{
        "key": "012345abcdef", "name": "fixture rule", "enable": true, "autoFirewall": true,
        "protocols": ["tcp4"], "listenAddress": "127.0.0.1",
        "listenPorts": relay.port().to_string(),
        "routes": [{
            "name": "fixture HTTP route", "protocol": "http", "domains": ["app.test"],
            "targetAddresses": ["127.0.0.1"], "targetPort": backend.local_addr()?.port()
        }]
    }]});
    store.save("protoroute", &configured)?;
    let manager = TokenManager::open(store.clone(), ["protoroute".into()], Instant::now())?;
    let (_, token) = manager.create(
        TokenInput {
            name: "routing-reader".into(),
            scopes: vec!["protoroute:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = manager.create(
        TokenInput {
            name: "routing-writer".into(),
            scopes: vec!["protoroute:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(manager);
    drop(reserved);

    let (mut fgate, admin, _output) = start_fgate(directory.path()).await?;
    assert_eq!(read_rules(admin, None).await?.0, StatusCode::UNAUTHORIZED);
    wait_until_listening(admin, &token).await?;

    let mut client = TcpStream::connect(relay).await?;
    let request = b"GET /fixture HTTP/1.1\r\nHost: app.test\r\n\r\n";
    client.write_all(request).await?;
    let (mut upstream, _) = timeout(DEADLINE, backend.accept()).await??;
    let mut received = vec![0; request.len()];
    timeout(DEADLINE, upstream.read_exact(&mut received)).await??;
    assert_eq!(received.as_slice(), request);
    upstream.write_all(b"fixture reply").await?;
    let mut reply = [0; 13];
    timeout(DEADLINE, client.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"fixture reply");
    let (_, rules) = read_rules(admin, Some(&token)).await?;
    assert_eq!(rules[0]["routeHits"][0], 1);

    for (path, actor, body, expected) in [
        (
            RULE_ENABLE,
            None,
            r#"{"enable":false}"#,
            StatusCode::UNAUTHORIZED,
        ),
        (
            RULE_ENABLE,
            Some(token.as_str()),
            r#"{"enable":false}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            RULE_ENABLE,
            Some(writer.as_str()),
            r#"{"enable":false,"listenPorts":"1"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/protoroute/rules/missing/enable",
            Some(writer.as_str()),
            r#"{"enable":true}"#,
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, restart, _) = api_request(admin, Method::PUT, path, actor, body).await?;
        assert_eq!(status, expected);
        assert!(!restart);
    }
    let read_saved = || -> Result<Value> {
        let raw = store
            .load_raw("protoroute")?
            .context("saved protocol routing config")?;
        Ok(serde_json::from_slice(&raw)?)
    };
    assert_eq!(read_saved()?, configured);
    assert!(store.versions("protoroute")?.is_empty());
    let (status, headers, mut routes) =
        api_request_with_revision(admin, Method::GET, RULE_ROUTES, Some(&token), "", None).await?;
    assert_eq!(status, StatusCode::OK);
    let revision = headers
        .get("x-ferrumgate-config-revision")
        .context("configuration revision")?;
    let second = TcpListener::bind("127.0.0.1:0").await?;
    routes[0]["targetPort"] = json!(second.local_addr()?.port());
    let body = routes.to_string();
    for (actor, tag, expected) in [
        (token.as_str(), Some(revision), StatusCode::FORBIDDEN),
        (writer.as_str(), None, StatusCode::PRECONDITION_REQUIRED),
        (writer.as_str(), Some(revision), StatusCode::OK),
        (
            writer.as_str(),
            Some(revision),
            StatusCode::PRECONDITION_FAILED,
        ),
    ] {
        let (status, headers, _) =
            api_request_with_revision(admin, Method::PUT, RULE_ROUTES, Some(actor), &body, tag)
                .await?;
        assert_eq!(status, expected);
        if expected == StatusCode::OK {
            assert_eq!(headers["x-ferrumgate-activation"], "live");
        }
    }
    let mut next = TcpStream::connect(relay).await?;
    next.write_all(request).await?;
    let (mut shifted, _) = timeout(DEADLINE, second.accept()).await??;
    timeout(DEADLINE, shifted.read_exact(&mut received)).await??;
    assert_eq!(received.as_slice(), request);
    upstream.write_all(b"old relay now").await?;
    timeout(DEADLINE, client.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"old relay now");
    drop((next, shifted));
    let configured = read_saved()?;
    assert_eq!(
        configured["rules"][0]["routes"][0]["targetPort"],
        routes[0]["targetPort"]
    );
    let (status, restart, response) = api_request(
        admin,
        Method::PUT,
        RULE_ENABLE,
        Some(&writer),
        r#"{"enable":false}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(restart);
    assert_eq!(response["ok"], true);
    let mut staged = configured.clone();
    staged["rules"][0]["enable"] = Value::Bool(false);
    assert_eq!(read_saved()?, staged);
    let versions = store.versions("protoroute")?;
    assert_eq!(versions.len(), 2);
    assert_eq!(
        serde_json::from_slice::<Value>(&store.read_version("protoroute", &versions[0].id)?)?,
        configured
    );
    let (_, restart, _) = api_request(
        admin,
        Method::PUT,
        RULE_ENABLE,
        Some(&writer),
        r#"{"enable":false}"#,
    )
    .await?;
    assert!(!restart);
    assert_eq!(store.versions("protoroute")?.len(), 2);
    let (_, active) = read_rules(admin, Some(&token)).await?;
    assert_eq!(active[0]["enable"], true);
    assert_eq!(active[0]["listening"], true);

    let pid = fgate.id().context("fgate pid")?.to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await?
            .success()
    );
    // Hold both sockets open so the configured module must cancel the relay
    // within the root management drain window.
    assert!(
        timeout(Duration::from_secs(4), fgate.wait())
            .await??
            .success()
    );
    assert_eq!(timeout(DEADLINE, client.read(&mut [0u8; 1])).await??, 0);
    assert!(TcpStream::connect(relay).await.is_err());
    let (_restarted, restarted_admin, _output) = start_fgate(directory.path()).await?;
    let (status, active) = read_rules(restarted_admin, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(active[0]["enable"], false);
    assert_eq!(active[0]["listening"], false);
    assert!(TcpStream::connect(relay).await.is_err());
    Ok(())
}

#[tokio::test]
async fn directory_fallback_edit_reuses_the_listener_and_keeps_existing_relays() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash("Fixture-protoroute$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-protoroute"
        }),
    )?;
    let original = TcpListener::bind("127.0.0.1:0").await?;
    let replacement = TcpListener::bind("127.0.0.1:0").await?;
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let relay = reserved.local_addr()?;
    let configured = json!({"rules": [{
        "key": "012345abcdef", "name": "fallback fixture", "enable": true, "protocols": ["tcp4"],
        "listenAddress": "127.0.0.1", "listenPorts": relay.port().to_string(),
        "targetAddresses": ["127.0.0.1"], "targetPorts": original.local_addr()?.port().to_string(),
        "sniffTimeout": 5.0
    }]});
    store.save("protoroute", &configured)?;
    let tokens = TokenManager::open(store.clone(), ["protoroute".into()], Instant::now())?;
    let add_token = |scope: &str| {
        tokens.create(
            TokenInput {
                name: scope.into(),
                scopes: vec![format!("protoroute:{scope}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let (_, reader) = add_token("read")?;
    let (_, writer) = add_token("write")?;
    drop(tokens);
    drop(reserved);
    let (_fgate, admin, _output) = start_fgate(directory.path()).await?;
    wait_until_listening(admin, &reader).await?;

    let mut old_client = TcpStream::connect(relay).await?;
    old_client
        .write_all(b"GET /fixture HTTP/1.1\r\nHost: app.test\r\n\r\n")
        .await?;
    let (mut old_upstream, _) = timeout(DEADLINE, original.accept()).await??;
    let (status, headers, mut fallback) =
        api_request_with_revision(admin, Method::GET, RULE_FALLBACK, Some(&reader), "", None)
            .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fallback["targetPorts"],
        configured["rules"][0]["targetPorts"]
    );
    assert_eq!(fallback["proxyProtocol"], "none");
    assert_eq!(fallback["sniffTimeout"], 5.0);
    let revision = headers
        .get("x-ferrumgate-config-revision")
        .context("fallback configuration revision")?;
    fallback["targetPorts"] = json!(replacement.local_addr()?.port().to_string());
    fallback["proxyProtocol"] = json!("v1");
    fallback["sniffTimeout"] = json!(0.1);
    let replacement_body = fallback.to_string();
    let mut invalid = fallback.clone();
    invalid["listenPorts"] = json!("1");
    let mut invalid_target = fallback.clone();
    invalid_target["targetPorts"] = json!("0");
    let invalid = invalid.to_string();
    let invalid_target = invalid_target.to_string();
    let original_bytes = store.load_raw("protoroute")?;
    for (token, tag, body, expected) in [
        (
            None,
            Some(revision),
            replacement_body.as_str(),
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some(reader.as_str()),
            Some(revision),
            replacement_body.as_str(),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(writer.as_str()),
            None,
            replacement_body.as_str(),
            StatusCode::PRECONDITION_REQUIRED,
        ),
        (
            Some(writer.as_str()),
            Some(revision),
            invalid.as_str(),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Some(revision),
            invalid_target.as_str(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, _, _) =
            api_request_with_revision(admin, Method::PUT, RULE_FALLBACK, token, body, tag).await?;
        assert_eq!(status, expected);
    }
    assert_eq!(store.load_raw("protoroute")?, original_bytes);
    assert!(store.versions("protoroute")?.is_empty());

    let (status, headers, _) = api_request_with_revision(
        admin,
        Method::PUT,
        RULE_FALLBACK,
        Some(&writer),
        &replacement_body,
        Some(revision),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "live");
    let (status, _, _) = api_request_with_revision(
        admin,
        Method::PUT,
        RULE_FALLBACK,
        Some(&writer),
        &replacement_body,
        Some(revision),
    )
    .await?;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let mut expected = configured.clone();
    for (key, value) in fallback.as_object().context("fallback fields")? {
        expected["rules"][0][key] = value.clone();
    }
    let saved = store
        .load_raw("protoroute")?
        .context("saved routing rule")?;
    assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected);
    assert_eq!(store.versions("protoroute")?.len(), 1);

    let _new_client = TcpStream::connect(relay).await?;
    let (new_upstream, _) = timeout(Duration::from_secs(3), replacement.accept()).await??;
    let mut header = String::new();
    timeout(
        DEADLINE,
        BufReader::new(new_upstream).read_line(&mut header),
    )
    .await??;
    assert!(header.starts_with("PROXY TCP4 "), "{header:?}");
    old_upstream.write_all(b"original session").await?;
    let mut payload = [0; 16];
    timeout(DEADLINE, old_client.read_exact(&mut payload)).await??;
    assert_eq!(&payload, b"original session");

    // An unrelated staged listener edit must remain staged with the fallback.
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let staged_port = reserved.local_addr()?.port().to_string();
    expected["rules"][0]["listenPorts"] = json!(staged_port);
    store.save("protoroute", &expected)?;
    let (status, headers, mut staged_fallback) =
        api_request_with_revision(admin, Method::GET, RULE_FALLBACK, Some(&reader), "", None)
            .await?;
    assert_eq!(status, StatusCode::OK);
    let revision = headers
        .get("x-ferrumgate-config-revision")
        .context("staged configuration revision")?;
    staged_fallback["targetPorts"] = configured["rules"][0]["targetPorts"].clone();
    let (status, headers, _) = api_request_with_revision(
        admin,
        Method::PUT,
        RULE_FALLBACK,
        Some(&writer),
        &staged_fallback.to_string(),
        Some(revision),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let (status, active) = read_rules(admin, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        active[0]["listenPorts"],
        configured["rules"][0]["listenPorts"]
    );
    assert_eq!(active[0]["targetPorts"], fallback["targetPorts"]);
    Ok(())
}

async fn wait_until_listening(admin: SocketAddr, read_token: &str) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            let (status, value) = read_rules(admin, Some(read_token)).await?;
            assert_eq!(status, StatusCode::OK);
            if value[0]["listening"] == true {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?
}
