#![cfg(feature = "mod-waf")]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);
const INSTANCES: &str = "/api/waf/instances";

async fn start(store: &ConfigStore) -> Result<(Child, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(store.dir())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(value) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(value.parse::<SocketAddr>()?);
            }
            if line.starts_with("Error:") {
                anyhow::bail!("fgate startup failed: {line}");
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((child, address))
}

#[tokio::test]
async fn directory_waf_blocks_before_upstream_and_preserves_partial_uploads() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-waf$321"))?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("http://{}", backend.local_addr()?);
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let gateway = reserved.local_addr()?;
    store.save("webservice", &json!({
        "settings":{"enable":true},
        "listeners":[{
            "key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":gateway.port(),
            "sites":[
                {"key":"block", "domains":["block.test"], "siteType":"proxy", "targets":[target], "waf":"deny"},
                {"key":"partial", "domains":["partial.test"], "siteType":"proxy", "targets":[target], "waf":"partial"}
            ]
        }]
    }))?;
    store.save("waf", &json!({"instances":[{
        "key":"deny", "name":"Fixture reject", "enable":true, "bodyLimitMb":1,
        "ruleSets":[
            {"enable":true,"kind":"crs","param":"*"},
            {"enable":true,"kind":"custom","param":
                "SecRule REQUEST_HEADERS:X-Ferrumgate-Fixture \"@streq deny\" \"id:10001,phase:1,deny,status:403\""}
        ]
    },{
        "key":"partial", "name":"Fixture partial", "enable":true, "bodyLimitMb":1,
        "bodyLimitAction":"partial",
        "ruleSets":[{"enable":true,"kind":"crs","param":"*"}]
    }]}))?;
    drop(reserved);
    let (mut child, _) = start(&store).await?;
    let upstream = tokio::spawn(async move {
        let (stream, _) = backend.accept().await?;
        hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                hyper::service::service_fn(|request: Request<hyper::body::Incoming>| async move {
                    let bytes = request.into_body().collect().await?.to_bytes();
                    Ok::<_, hyper::Error>(hyper::Response::new(Full::new(bytes)))
                }),
            )
            .await?;
        Ok::<_, anyhow::Error>(())
    });
    let send = |host: &'static str, marker: &'static str, payload: Vec<Bytes>| async move {
        timeout(DEADLINE, async move {
            let stream = TcpStream::connect(gateway).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            let frames =
                futures_util::stream::iter(payload.into_iter().map(|bytes| {
                    Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(bytes))
                }));
            let response = sender
                .send_request(
                    Request::post("/upload")
                        .header(header::HOST, host)
                        .header(header::CONNECTION, "close")
                        .header("x-ferrumgate-fixture", marker)
                        .body(StreamBody::new(frames))?,
                )
                .await?;
            Ok::<_, anyhow::Error>((
                response.status(),
                response.into_body().collect().await?.to_bytes(),
            ))
        })
        .await?
    };
    let (blocked, _) = send("block.test", "deny", vec![Bytes::from_static(b"fixture")]).await?;
    assert_eq!(blocked, StatusCode::FORBIDDEN);
    let payload = Bytes::from(vec![b'a'; 1024 * 1024 + 128]);
    let (oversize, _) = send("block.test", "allow", vec![payload.clone()]).await?;
    assert_eq!(oversize, StatusCode::PAYLOAD_TOO_LARGE);
    let (passed, body) = send(
        "partial.test",
        "allow",
        vec![payload.clone(), Bytes::from_static(b"end")],
    )
    .await?;
    assert_eq!(passed, StatusCode::OK);
    assert_eq!(&body[..payload.len()], payload.as_ref());
    assert_eq!(&body[payload.len()..], b"end");
    child.kill().await?;
    timeout(DEADLINE, upstream).await???;
    Ok(())
}

async fn request(
    admin: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Value)> {
    let credential = token.map(|token| (header::AUTHORIZATION, format!("Bearer {token}")));
    let (status, _, body) = request_json(admin, method, path, credential, None).await?;
    Ok((status, body))
}

async fn request_json(
    admin: SocketAddr,
    method: Method,
    path: &str,
    credential: Option<(header::HeaderName, String)>,
    body: Option<Value>,
) -> Result<(StatusCode, hyper::HeaderMap, Value)> {
    timeout(DEADLINE, async move {
        let stream = TcpStream::connect(admin).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, admin.to_string())
            .header(header::CONNECTION, "close");
        if let Some((name, value)) = credential {
            builder = builder.header(name, value);
        }
        let body = if let Some(document) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(&document)?)
        } else {
            Bytes::new()
        };
        let response = sender.send_request(builder.body(Full::new(body))?).await?;
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await?.to_bytes();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        Ok((parts.status, parts.headers, json))
    })
    .await?
}

#[tokio::test]
async fn active_native_waf_can_apply_saved_blocking_enforcement_without_restart() -> Result<()> {
    const ENFORCEMENT: &str = "/api/waf/instances/fixture/enforcement";
    const APPLY: &str = "/api/waf/instances/fixture/enforcement/apply";
    const RULES: &str = "/api/waf/instances/fixture/rules";
    const APPLY_RULES: &str = "/api/waf/instances/fixture/rules/apply";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-waf$321"))?;
    accounts.change_credentials("Fixture-waf$321", "operator", "Local-waf$Fixture321")?;
    let session = accounts
        .login("operator", "Local-waf$Fixture321")?
        .context("fixture administrator session")?;
    let cookie = || Some((header::COOKIE, format!("gately_token={}", session.token)));
    let tokens = TokenManager::open(store.clone(), ["waf".into()], std::time::Instant::now())?;
    let read = token(&tokens, "waf-reader", "waf:read")?;
    let write = token(&tokens, "waf-writer", "waf:write")?;
    drop(tokens);
    drop(accounts);

    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("http://{}", backend.local_addr()?);
    let reserved = TcpListener::bind("127.0.0.1:0").await?;
    let gateway = reserved.local_addr()?;
    store.save("webservice", &json!({
        "settings":{"enable":true},
        "listeners":[{
            "key":"edge", "enable":true, "listenIp":"127.0.0.1", "port":gateway.port(),
            "sites":[
                {"key":"sample","domains":["fixture.test"],"siteType":"proxy","targets":[target],"waf":"fixture"},
                {"key":"sibling","domains":["sibling.test"],"siteType":"proxy","targets":[target],"waf":"sibling"}
            ]
        }]
    }))?;
    let mut saved = json!({"instances":[{
        "key":"fixture","name":"Fixture policy","enable":true,"mode":"detect","remark":"fixture-note",
        "ruleSets":[{"enable":true,"kind":"custom","param":
            "SecRule REQUEST_HEADERS:X-Ferrumgate-Fixture \"@streq match\" \"id:10001,phase:1,deny,status:403\""}]
    },{
        "key":"unused","enable":true,"mode":"detect"
    }]});
    let mut sibling = saved["instances"][0].clone();
    sibling["key"] = json!("sibling");
    saved["instances"]
        .as_array_mut()
        .context("fixture instances")?
        .push(sibling);
    store.save("waf", &saved)?;
    drop(reserved);

    let (mut child, admin) = start(&store).await?;
    let upstream = tokio::spawn(async move {
        for _ in 0..6 {
            let (stream, _) = backend.accept().await?;
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(
                    TokioIo::new(stream),
                    hyper::service::service_fn(|_: Request<hyper::body::Incoming>| async {
                        Ok::<_, hyper::Error>(hyper::Response::new(Full::new(Bytes::from_static(
                            b"upstream",
                        ))))
                    }),
                )
                .await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    let visit = |marker: &'static str| async move {
        timeout(DEADLINE, async move {
            let stream = TcpStream::connect(gateway).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            let response = sender
                .send_request(
                    Request::get("/")
                        .header(header::HOST, "fixture.test")
                        .header(header::CONNECTION, "close")
                        .header("x-ferrumgate-fixture", marker)
                        .body(Full::new(Bytes::new()))?,
                )
                .await?;
            let status = response.status();
            let body = response.into_body().collect().await?.to_bytes();
            Ok::<_, anyhow::Error>((status, body))
        })
        .await?
    };
    assert_eq!(
        visit("match").await?,
        (StatusCode::OK, Bytes::from_static(b"upstream"))
    );
    assert_eq!(
        request(admin, Method::GET, ENFORCEMENT, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            admin,
            Method::GET,
            "/api/waf/instances/unused/enforcement",
            Some(&read)
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, initial) = request(admin, Method::GET, ENFORCEMENT, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["savedMode"], "detect");
    assert_eq!(initial["loadedMode"], "detect");
    assert!(!initial.to_string().contains("fixture-note"));
    let initial_apply = json!({"revision":initial["revision"]});
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (
            Some((header::AUTHORIZATION, format!("Bearer {write}"))),
            StatusCode::FORBIDDEN,
        ),
        (cookie(), StatusCode::CONFLICT),
    ] {
        assert_eq!(
            request_json(
                admin,
                Method::POST,
                APPLY,
                credential,
                Some(initial_apply.clone())
            )
            .await?
            .0,
            expected
        );
    }
    let initial_revision = json!({"mode":"block","revision":initial["revision"]});
    assert_eq!(
        request_json(
            admin,
            Method::PUT,
            ENFORCEMENT,
            None,
            Some(initial_revision.clone())
        )
        .await?
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request_json(
            admin,
            Method::PUT,
            ENFORCEMENT,
            Some((header::AUTHORIZATION, format!("Bearer {write}"))),
            Some(initial_revision.clone())
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request_json(
            admin,
            Method::PUT,
            ENFORCEMENT,
            cookie(),
            Some(json!({"mode":"detect","revision":initial["revision"]}))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );

    saved["instances"][1]["remark"] = json!("unrelated administrator change");
    store.save("waf", &saved)?;
    assert_eq!(
        request_json(
            admin,
            Method::PUT,
            ENFORCEMENT,
            cookie(),
            Some(initial_revision.clone())
        )
        .await?
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        store.load::<Value>("waf")?,
        fg_config::Loaded::Found(saved.clone())
    );

    let (_, inspected) = request(admin, Method::GET, ENFORCEMENT, Some(&read)).await?;
    let revision = json!({"mode":"block","revision":inspected["revision"]});
    let (status, headers, staged) = request_json(
        admin,
        Method::PUT,
        ENFORCEMENT,
        cookie(),
        Some(revision.clone()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(staged, json!({"savedMode":"block","loadedMode":"detect"}));
    saved["instances"][0]["mode"] = json!("block");
    assert_eq!(store.load::<Value>("waf")?, fg_config::Loaded::Found(saved));
    assert_eq!(
        request_json(admin, Method::PUT, ENFORCEMENT, cookie(), Some(revision))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let (status, staged) = request(admin, Method::GET, ENFORCEMENT, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(staged["savedMode"], "block");
    assert_eq!(staged["loadedMode"], "detect");
    let current_raw = store.load_raw("waf")?;
    let history = store.versions("waf")?.len();
    let (status, headers, _) = request_json(
        admin,
        Method::PUT,
        ENFORCEMENT,
        cookie(),
        Some(json!({"mode":"block","revision":staged["revision"]})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("waf")?, current_raw);
    assert_eq!(store.versions("waf")?.len(), history);
    assert_eq!(
        visit("match").await?,
        (StatusCode::OK, Bytes::from_static(b"upstream"))
    );
    assert_eq!(
        request_json(admin, Method::POST, APPLY, cookie(), Some(initial_apply))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let apply = json!({"revision":staged["revision"]});
    let original = current_raw.as_deref().context("staged configuration")?;
    let mut drifted: Value = serde_json::from_slice(original)?;
    drifted["instances"][0]["bodyLimitMb"] = json!(2);
    store.save("waf", &drifted)?;
    assert_eq!(
        request_json(admin, Method::POST, APPLY, cookie(), Some(apply.clone()))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    store.write_raw("waf", original)?;
    let (_, still_detecting) = request(admin, Method::GET, ENFORCEMENT, Some(&read)).await?;
    assert_eq!(still_detecting, staged);
    let (status, headers, applied) =
        request_json(admin, Method::POST, APPLY, cookie(), Some(apply.clone())).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(applied, json!({"savedMode":"block","loadedMode":"block"}));
    assert_eq!(store.load_raw("waf")?, current_raw);
    assert_eq!(store.versions("waf")?.len(), history);
    assert_eq!(visit("match").await?.0, StatusCode::FORBIDDEN);
    assert_eq!(
        visit("different").await?,
        (StatusCode::OK, Bytes::from_static(b"upstream"))
    );
    let (status, untouched) = request(
        admin,
        Method::GET,
        "/api/waf/instances/sibling/enforcement",
        Some(&read),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(untouched["savedMode"], "detect");
    assert_eq!(untouched["loadedMode"], "detect");
    assert_eq!(
        request_json(admin, Method::POST, APPLY, cookie(), Some(apply))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let (_, updated) = request(admin, Method::GET, ENFORCEMENT, Some(&read)).await?;
    assert_eq!(updated["loadedMode"], "block");
    assert_ne!(updated["revision"], staged["revision"]);
    let (status, _, already_applied) = request_json(
        admin,
        Method::POST,
        APPLY,
        cookie(),
        Some(json!({"revision":updated["revision"]})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(already_applied, applied);

    let (status, rules) = request(admin, Method::GET, RULES, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rules["pending"], false);
    let rule_count = rules["loadedRuleCount"]
        .as_u64()
        .context("loaded rule count")?;
    assert!(rule_count > 0);
    drifted["instances"][0]["bodyLimitMb"] = json!(0);
    drifted["instances"][0]["ruleSets"][0]["param"] = json!(
        "SecRule REQUEST_HEADERS:X-Ferrumgate-Fixture \"@rx [\" \"id:10001,phase:1,deny,status:403\""
    );
    store.save("waf", &drifted)?;
    let (status, invalid) = request(admin, Method::GET, RULES, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(invalid["pending"], true);
    assert_eq!(invalid["loadedRuleCount"], rule_count);
    assert!(!invalid.to_string().contains("SecRule"));
    let invalid_ticket = json!({"revision":invalid["revision"]});
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (
            Some((header::AUTHORIZATION, format!("Bearer {write}"))),
            StatusCode::FORBIDDEN,
        ),
        (cookie(), StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let (status, _, body) = request_json(
            admin,
            Method::POST,
            APPLY_RULES,
            credential,
            Some(invalid_ticket.clone()),
        )
        .await?;
        assert_eq!(status, expected);
        assert!(!body.to_string().contains("SecRule"));
    }
    assert_eq!(visit("match").await?.0, StatusCode::FORBIDDEN);
    assert_eq!(visit("next").await?.0, StatusCode::OK);

    drifted["instances"][0]["ruleSets"][0]["param"] = json!(
        "SecRule REQUEST_HEADERS:X-Ferrumgate-Fixture \"@streq next\" \"id:10002,phase:1,deny,status:403\""
    );
    store.save("waf", &drifted)?;
    assert_eq!(
        request_json(
            admin,
            Method::POST,
            APPLY_RULES,
            cookie(),
            Some(invalid_ticket)
        )
        .await?
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    let (status, candidate) = request(admin, Method::GET, RULES, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(candidate["pending"], true);
    let ticket = json!({"revision":candidate["revision"]});
    let saved_policy = store.load_raw("waf")?;
    let history = store.versions("waf")?.len();
    let (status, headers, live) = request_json(
        admin,
        Method::POST,
        APPLY_RULES,
        cookie(),
        Some(ticket.clone()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(live, json!({"pending":false,"loadedRuleCount":rule_count}));
    assert_eq!(store.load_raw("waf")?, saved_policy);
    assert_eq!(store.versions("waf")?.len(), history);
    assert_eq!(visit("match").await?.0, StatusCode::OK);
    assert_eq!(visit("next").await?.0, StatusCode::FORBIDDEN);
    assert_eq!(
        request_json(admin, Method::POST, APPLY_RULES, cookie(), Some(ticket))
            .await?
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let (status, enforcement) = request(admin, Method::GET, ENFORCEMENT, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(enforcement["loadedMode"], "block");
    child.kill().await?;

    let (mut child, admin) = start(&store).await?;
    let (status, current) = request(admin, Method::GET, ENFORCEMENT, Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["loadedMode"], "block");
    assert_eq!(current["savedMode"], "block");
    assert_eq!(visit("next").await?.0, StatusCode::FORBIDDEN);
    assert_eq!(
        visit("different").await?,
        (StatusCode::OK, Bytes::from_static(b"upstream"))
    );
    child.kill().await?;
    timeout(DEADLINE, upstream)
        .await
        .context("finish fixture upstream")???;
    Ok(())
}

fn token(manager: &TokenManager, name: &str, scope: &str) -> Result<String> {
    Ok(manager
        .create(
            TokenInput {
                name: name.into(),
                scopes: vec![scope.into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?
        .1)
}

#[tokio::test]
async fn waf_inventory_is_opt_in_scoped_and_reports_inactive_enforcement() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    AccountManager::open(store.clone(), Some("Fixture-waf$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["waf".into(), "status".into()],
        std::time::Instant::now(),
    )?;
    let read = token(&tokens, "waf-reader", "waf:read")?;
    let write = token(&tokens, "waf-writer", "waf:write")?;
    let other = token(&tokens, "system-reader", "status:read")?;
    drop(tokens);

    let (mut child, admin) = start(&store).await?;
    let (status, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(openapi["paths"][INSTANCES].is_null());
    child.kill().await?;

    store.save(
        "waf",
        &json!({"instances": [{
            "key": "fixture",
            "name": "Fixture policy",
            "enable": true,
            "mode": "detect",
            "remark": "fixture-secret-remark",
            "skipBodyPaths": "/fixture-secret-path",
            "ruleSets": [{"enable": true, "kind": "custom", "param": "# fixture-secret-rule"}],
            "safeline": {"enable": true, "addr": "unix:/fixture-secret-provider.sock"}
        }]}),
    )?;
    let original = store.load_raw("waf")?;
    let (mut child, admin) = start(&store).await?;
    assert_eq!(
        request(admin, Method::GET, INSTANCES, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(admin, Method::GET, INSTANCES, Some(&other))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    for bearer in [&read, &write] {
        let (status, instances) = request(admin, Method::GET, INSTANCES, Some(bearer)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(instances[0]["key"], "fixture");
        assert_eq!(instances[0]["enable"], true);
        assert_eq!(instances[0]["active"], false);
        assert_eq!(instances[0]["enabledRuleSets"], 1);
        assert!(!instances.to_string().contains("fixture-secret"));
    }
    let (status, inventory) = request(admin, Method::GET, "/api/waf/status", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inventory["instanceCount"], 1);
    assert_eq!(inventory["enforcementAvailable"], false);
    assert_eq!(inventory["externalProviderAvailable"], false);
    let (status, catalog) = request(admin, Method::GET, "/api/waf/crs", Some(&read)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        catalog["files"]
            .as_array()
            .is_some_and(|files| !files.is_empty())
    );
    let (_, openapi) = request(admin, Method::GET, "/api/openapi.json", Some(&write)).await?;
    assert!(openapi["paths"][INSTANCES]["get"].is_object());
    assert!(openapi["paths"][INSTANCES]["post"].is_null());
    assert!(openapi["paths"]["/api/waf/safeline/test"].is_null());
    assert!(
        request(admin, Method::POST, INSTANCES, Some(&write))
            .await?
            .0
            .is_client_error()
    );
    assert_eq!(store.load_raw("waf")?, original);
    child.kill().await?;
    Ok(())
}
