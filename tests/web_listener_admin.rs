#![cfg(unix)]

use std::{net::SocketAddr, process::Stdio, time::Instant};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, body::Bytes, client::conn::http1::SendRequest, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, ChildStderr, Command},
    time::timeout,
};

#[path = "web_listener_admin/changeset_preflight.rs"]
mod changeset_preflight;
#[allow(dead_code)]
#[path = "gateway/common.rs"]
mod common;
#[path = "web_listener_admin/guarded.rs"]
mod guarded;
#[path = "web_listener_admin/shared_auth.rs"]
mod shared_auth;
#[path = "web_listener_admin/site_batch.rs"]
mod site_batch;

#[path = "web_listener_admin/panel.rs"]
mod panel;
#[path = "web_listener_admin/static_options.rs"]
mod static_options;
#[path = "web_listener_admin/timeout_options.rs"]
mod timeout_options;
#[path = "web_listener_admin/upstream_balancing.rs"]
mod upstream_balancing;
#[path = "web_listener_admin/upstream_ca.rs"]
mod upstream_ca;

use common::{DEADLINE, TestBody, connect, free_tcp_ports, full, get, http_client, request, send};

const LISTENERS: &str = "/api/webservice/listeners";
const SETTINGS: &str = "/api/webservice/settings";
const SITES: &str = "/api/webservice/listeners/edge/sites";
const ACTIVATION: &str = "x-ferrumgate-activation";
const WEB_PREVIEW: &str = "x-ferrumgate-web-listener-preview";
const STATS: &str = "/api/webservice/stats";
const TOPOLOGY: &str = "/api/webservice/topology";

fn token(tokens: &TokenManager, level: &str) -> Result<String> {
    let (_, token) = tokens.create(
        TokenInput {
            name: format!("web-{level}"),
            scopes: vec![format!("webservice:{level}")],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    Ok(token)
}

async fn api(
    admin: &mut SendRequest<TestBody>,
    method: Method,
    path: &str,
    token: Option<&str>,
    json: Value,
) -> Result<(StatusCode, bool, Value)> {
    let response = api_response(admin, method, path, token, json, None).await?;
    let status = response.status();
    let activation = response
        .headers()
        .get(ACTIVATION)
        .is_some_and(|value| value == "reload-or-restart");
    let data = response.into_body().collect().await?.to_bytes();
    Ok((status, activation, serde_json::from_slice(&data)?))
}

async fn api_response(
    admin: &mut SendRequest<TestBody>,
    method: Method,
    path: &str,
    token: Option<&str>,
    json: Value,
    preview: Option<&str>,
) -> Result<hyper::Response<hyper::body::Incoming>> {
    let mut req = request(method, path, "localhost", full(json.to_string()));
    req.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    if let Some(token) = token {
        req.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    }
    if let Some(preview) = preview {
        req.headers_mut().insert(WEB_PREVIEW, preview.parse()?);
    }
    send(admin, req).await
}

async fn start(
    directory: &std::path::Path,
) -> Result<(Child, tokio::io::Lines<BufReader<ChildStderr>>, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-web-listener-42!")
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(address) = line
                    .split_whitespace()
                    .find_map(|part| part.strip_prefix("listen="))
            {
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((child, lines, address))
}

#[tokio::test]
async fn web_listener_batch_preflight_checks_only_new_bindings_and_leaves_files_intact()
-> Result<()> {
    const PREVIEW: &str = "/api/system/access-path/check";
    const PASSWORD: &str = "Fixture-listener-preview$321";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save(
        "account",
        &json!({
            "username":"operator",
            "passwordHash":bcrypt::hash(PASSWORD, 4)?,
            "sessionSecret":"fixture-session-secret-for-web-listener-preflight"
        }),
    )?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let write = token(&tokens, "write")?;
    drop(tokens);

    let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
    let busy_port = occupied.local_addr()?.port();
    let ports = free_tcp_ports(2)?;
    store.save(
        "webservice",
        &json!({
            "settings": {"enable":true},
            "listeners": [
                {"key":"edge","enable":true,"listenIp":"127.0.0.1","port":ports[0],
                 "sites":[{"key":"keep","enable":true,"domains":["keep.test"],
                           "siteType":"text","textBody":"still serving"}]},
                {"key":"busy","enable":false,"listenIp":"127.0.0.1","port":busy_port},
                {"key":"free","enable":false,"listenIp":"127.0.0.1","port":ports[1]}
            ]
        }),
    )?;
    let (mut child, _logs, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let mut login = request(
        Method::POST,
        "/api/login",
        "localhost",
        full(json!({"username":"operator","password":PASSWORD}).to_string()),
    );
    login
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    let login = send(&mut admin, login).await?;
    assert_eq!(login.status(), StatusCode::OK);
    let session = login
        .headers()
        .get(header::SET_COOKIE)
        .context("admin cookie")?
        .to_str()?
        .split(';')
        .next()
        .and_then(|value| value.strip_prefix("gately_token="))
        .context("admin session")?
        .to_owned();
    login.into_body().collect().await?;

    let before = store.load_raw("webservice")?;
    let history_count = store.versions("webservice")?.len();
    let preview = |keys: &[&str], enable: bool| {
        json!({
            "method":"PUT",
            "path":"/api/webservice/listeners-enable",
            "body":{"keys":keys,"enable":enable},
        })
    };
    for (bearer, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(write.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            api(
                &mut admin,
                Method::POST,
                PREVIEW,
                bearer,
                preview(&["free"], true)
            )
            .await?
            .0,
            expected
        );
    }
    let mut wrong_method = preview(&["free"], true);
    wrong_method["method"] = json!("POST");
    let (status, _, error) = api(
        &mut admin,
        Method::POST,
        PREVIEW,
        Some(&session),
        wrong_method,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(
        error,
        json!({"error": "batch listener preflight requires PUT"})
    );

    let response = api_response(
        &mut admin,
        Method::POST,
        PREVIEW,
        Some(&session),
        preview(&["edge", "busy", "free"], true),
        None,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(WEB_PREVIEW));
    let findings: Value =
        serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    let findings = findings.as_array().context("bind findings")?;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["kind"], "listenUnavailable");
    assert_eq!(findings[0]["module"], "webservice");
    assert_eq!(findings[0]["addr"], occupied.local_addr()?.to_string());
    assert_eq!(findings[0]["fields"], json!(["listenIp", "port"]));
    let single = |key, method, body| {
        json!({
            "method": method,
            "path": format!("/api/webservice/listeners/{key}/enable"),
            "body": body
        })
    };
    let (status, _, single_findings) = api(
        &mut admin,
        Method::POST,
        PREVIEW,
        Some(&session),
        single("b%75sy", "PUT", json!({"enable": true})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{single_findings}");
    assert_eq!(single_findings, json!(findings));
    for candidate in [
        single("b%75sy", "POST", json!({"enable": true})),
        single("b%75sy", "PUT", json!({"enable": true, "port": busy_port})),
    ] {
        assert_eq!(
            api(&mut admin, Method::POST, PREVIEW, Some(&session), candidate)
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        api(
            &mut admin,
            Method::POST,
            PREVIEW,
            Some(&session),
            preview(&["missing"], true)
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        api(
            &mut admin,
            Method::POST,
            PREVIEW,
            Some(&session),
            preview(&["edge"], false)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    drop(std::net::TcpListener::bind(("127.0.0.1", ports[1]))?);
    let service = SocketAddr::from(([127, 0, 0, 1], ports[0]));
    let mut client = http_client(connect(service).await?).await?;
    assert_eq!(
        get(&mut client, "keep.test", "/").await?,
        (200, Bytes::from_static(b"still serving"))
    );
    assert_eq!(store.load_raw("webservice")?, before);
    assert_eq!(store.versions("webservice")?.len(), history_count);

    async fn receipt(
        admin: &mut SendRequest<TestBody>,
        session: &str,
        candidate: Value,
    ) -> Result<String> {
        let response = api_response(
            admin,
            Method::POST,
            "/api/system/access-path/check",
            Some(session),
            candidate,
            None,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let tag = response
            .headers()
            .get(WEB_PREVIEW)
            .context("preview receipt")?
            .to_str()?
            .to_owned();
        assert_eq!(
            serde_json::from_slice::<Value>(&response.into_body().collect().await?.to_bytes())?,
            json!([])
        );
        Ok(tag)
    }
    let tag = receipt(
        &mut admin,
        &session,
        single("free", "PUT", json!({"enable":true})),
    )
    .await?;
    let enable = json!({"keys":["free"],"enable":true});
    const ENABLE: &str = "/api/webservice/listeners-enable";
    for (candidate, header, expected) in [
        (enable.clone(), "invalid", StatusCode::BAD_REQUEST),
        (
            json!({"keys":["busy"],"enable":true}),
            tag.as_str(),
            StatusCode::CONFLICT,
        ),
        (
            json!({"keys":["free"],"enable":false}),
            tag.as_str(),
            StatusCode::CONFLICT,
        ),
    ] {
        let response = api_response(
            &mut admin,
            Method::PUT,
            ENABLE,
            Some(&session),
            candidate,
            Some(header),
        )
        .await?;
        assert_eq!(response.status(), expected);
        response.into_body().collect().await?;
    }
    assert_eq!(store.load_raw("webservice")?, before);
    assert_eq!(store.versions("webservice")?.len(), history_count);

    let original = String::from_utf8(before.context("saved Web configuration")?)?;
    let updated = original.replacen("still serving", "live snapshot", 1);
    assert_ne!(updated, original);
    assert_eq!(updated.len(), original.len());
    store.write_raw("webservice", updated.as_bytes())?;
    let response = api_response(
        &mut admin,
        Method::PUT,
        ENABLE,
        Some(&session),
        enable.clone(),
        Some(&tag),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    response.into_body().collect().await?;
    assert!(store.raw_matches("webservice", Some(updated.as_bytes()))?);
    assert_eq!(store.versions("webservice")?.len(), history_count);

    let fresh = receipt(&mut admin, &session, preview(&["free"], true)).await?;
    let response = api_response(
        &mut admin,
        Method::PUT,
        ENABLE,
        Some(&session),
        enable,
        Some(&fresh),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[ACTIVATION], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&response.into_body().collect().await?.to_bytes())?,
        json!({"changed":1})
    );
    let saved: Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("saved candidate")?)?;
    assert_eq!(saved["listeners"][2]["enable"], true);
    assert_eq!(
        saved["listeners"][0]["sites"][0]["textBody"],
        "live snapshot"
    );
    assert_eq!(
        get(&mut client, "keep.test", "/").await?,
        (200, Bytes::from_static(b"still serving"))
    );
    timeout(DEADLINE, async {
        loop {
            let (status, _, audit) = api(
                &mut admin,
                Method::GET,
                "/api/audit?category=change&q=%2Fapi%2Fwebservice%2Flisteners-enable",
                Some(&session),
                Value::Null,
            )
            .await?;
            assert_eq!(status, StatusCode::OK);
            if audit["total"].as_u64().context("audit total")? >= 5 {
                let entries = audit["entries"].as_array().context("audit entries")?;
                assert_eq!(entries.len(), 5);
                for (entry, status) in entries.iter().zip([200, 409, 409, 409, 400]) {
                    assert_eq!(entry["actor"], "operator");
                    assert_eq!(entry["ip"], "127.0.0.1");
                    assert_eq!(entry["method"], "PUT");
                    assert_eq!(entry["path"], ENABLE);
                    assert_eq!(entry["status"], status);
                }
                assert!(!audit.to_string().contains(&tag));
                assert!(!audit.to_string().contains(&fresh));
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .context("wait for conditional Web save audit entries")??;

    let old_process_tag = receipt(&mut admin, &session, preview(&["free"], true)).await?;
    child.kill().await?;
    let (mut restarted, _logs, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let mut client = http_client(connect(service).await?).await?;
    assert_eq!(
        get(&mut client, "keep.test", "/").await?,
        (200, Bytes::from_static(b"live snapshot"))
    );
    let new_listener = SocketAddr::from(([127, 0, 0, 1], ports[1]));
    drop(connect(new_listener).await?);

    // The saved bytes and the requested no-op did not change between
    // preview and save. The restarted process must still reject the tag.
    let response = api_response(
        &mut admin,
        Method::PUT,
        ENABLE,
        Some(&write),
        json!({"keys":["free"],"enable":true}),
        Some(&old_process_tag),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    response.into_body().collect().await?;
    restarted.kill().await?;
    Ok(())
}

#[tokio::test]
async fn login_appearance_preview_is_scoped_bounded_and_inert() -> Result<()> {
    const PREVIEW: &str = "/api/webservice/loginpage/preview";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true},
            "listeners": [{
                "key":"preview", "enable":true, "listenIp":"127.0.0.1", "port":port,
                "sites":[{"key":"preview", "domains":["preview.test"], "siteType":"text",
                          "textBody":"preview fixture"}],
            }],
        }),
    )?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    let before = store.load_raw("webservice")?;
    let history_len = store.versions("webservice")?.len();

    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        let mut admin = http_client(connect(address).await?).await?;
        let (status, _, _) = api(&mut admin, Method::POST, PREVIEW, token, json!({})).await?;
        assert_eq!(status, expected);
    }

    let mut admin = http_client(connect(address).await?).await?;
    let (status, activation, response) = api(
        &mut admin,
        Method::POST,
        PREVIEW,
        Some(&write),
        json!({
            "style":"split",
            "title":"<strong>Preview</strong>",
            "description":"Unsaved appearance",
            "hideFooter":true,
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    let html = response["html"].as_str().context("preview document")?;
    assert!(html.contains(concat!(
        "<head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"",
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
    )));
    assert!(html.contains("skin-split"));
    assert!(html.contains("&lt;strong&gt;Preview&lt;/strong&gt;"));
    assert!(html.contains("Unsaved appearance"));
    assert!(!html.contains("<strong>Preview</strong>"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("<footer"));

    for (invalid, expected) in [
        (json!({"html":"markup"}), StatusCode::BAD_REQUEST),
        (json!({"css":"body {}"}), StatusCode::BAD_REQUEST),
        (json!({"password":"fixture"}), StatusCode::BAD_REQUEST),
        (
            json!({"backgroundUrl":"https://example.invalid"}),
            StatusCode::BAD_REQUEST,
        ),
        (json!({"style":"unknown"}), StatusCode::BAD_REQUEST),
        (json!({"title":"a".repeat(61)}), StatusCode::BAD_REQUEST),
        (
            json!({"title":"a".repeat(4096)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let mut admin = http_client(connect(address).await?).await?;
        let (status, _, _) = api(&mut admin, Method::POST, PREVIEW, Some(&write), invalid).await?;
        assert_eq!(status, expected);
    }

    assert_eq!(store.load_raw("webservice")?, before);
    assert_eq!(store.versions("webservice")?.len(), history_len);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn site_login_branding_is_persisted_and_rendered_after_reload() -> Result<()> {
    use fg_gateway::web::auth::AUTH_PATH;

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let origin = common::Origin::spawn(|stream| {
        common::serve_http(stream, |_| async { common::response("branding fixture") })
    })
    .await?;
    let mut site = json!({
        "key": "private", "domains": ["brand.test"], "siteType": "proxy",
        "targets": [format!("http://{}", origin.addr)], "webAuth": true,
    });
    let users = json!(["fixture:legacy-branding-password"]);
    let mut initial = site.clone();
    initial["users"] = users.clone();
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true},
            "listeners": [{"key": "edge", "enable": true, "listenIp": "127.0.0.1",
                           "port": port, "sites": [initial]}],
        }),
    )?;
    let (child, mut lines, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let mut visitor = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    let (status, before_page) = get(&mut visitor, "brand.test", AUTH_PATH).await?;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&before_page).contains("<title>请登录</title>"));

    let before = store.load_raw("webservice")?;
    let branding = json!({"title": "Brand <b>&", "description": "Welcome <script>"});
    for (access, branding, status) in [
        (&read, branding.clone(), StatusCode::FORBIDDEN),
        (&write, json!({"css": "p {}"}), StatusCode::BAD_REQUEST),
        (
            &write,
            json!({"title": "字".repeat(61), "description": "说明".repeat(81)}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        site["loginBranding"] = branding;
        let (actual, activation, _) =
            api(&mut admin, Method::PUT, SITES, Some(access), json!([site])).await?;
        assert_eq!(actual, status);
        assert!(!activation);
        assert_eq!(store.load_raw("webservice")?, before);
    }

    site["loginStyle"] = "split".into();
    site["loginBranding"] = branding.clone();
    let (status, activation, _) =
        api(&mut admin, Method::PUT, SITES, Some(&write), json!([site])).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    let (status, _, sites) = api(&mut admin, Method::GET, SITES, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sites[0]["loginBranding"], branding);
    assert!(sites[0].get("users").is_none());
    let raw = store.load_raw("webservice")?.context("stored webservice")?;
    let saved: Value = serde_json::from_slice(&raw)?;
    assert_eq!(saved["listeners"][0]["sites"][0]["loginBranding"], branding);
    assert_eq!(saved["listeners"][0]["sites"][0]["users"], users);
    assert_eq!(
        get(&mut visitor, "brand.test", AUTH_PATH).await?.1,
        before_page
    );

    let pid = child.id().context("fgate pid")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await??;
    let response = send(
        &mut visitor,
        request(Method::GET, AUTH_PATH, "brand.test", full("")),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'"
    );
    let rendered = response.into_body().collect().await?.to_bytes();
    let html = std::str::from_utf8(&rendered)?;
    assert!(html.contains("skin-split"));
    assert!(html.contains("<title>Brand &lt;b&gt;&amp;</title>"));
    assert!(html.contains("Welcome &lt;script&gt;"));
    assert!(!html.contains("<script"));
    assert!(html.contains("<form method=\"post\" action=\"/__gately_auth\">"));
    Ok(())
}

#[tokio::test]
async fn site_access_log_is_opt_in_and_records_only_response_metadata() -> Result<()> {
    const ACCESS_LOG: &str = "/api/webservice/logs?source=web%3A%3Aaccess";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let mut config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": port,
            "sites": [
                {"key": "logged", "domains": ["logged.test"], "siteType": "text",
                 "textBody": "logged", "textStatusCode": 410, "accessLog": true},
                {"key": "ordinary", "domains": ["ordinary.test"], "siteType": "text",
                 "textBody": "ordinary"},
            ],
        }],
    });
    store.save("webservice", &config)?;
    let (child, mut lines, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    let mut visit = request(
        Method::GET,
        "/fixture-private-path?ticket=fixture-query",
        "logged.test",
        full(""),
    );
    for (name, value) in [
        (header::AUTHORIZATION, "Bearer fixture-credential"),
        (header::COOKIE, "fixture=session"),
        (header::REFERER, "https://fixture-referrer.test/"),
        (header::USER_AGENT, "fixture-agent"),
        ("x-forwarded-for".parse()?, "192.0.2.8"),
    ] {
        visit.headers_mut().insert(name, value.parse()?);
    }
    let response = send(&mut web, visit).await?;
    assert_eq!(response.status(), StatusCode::GONE);
    response.into_body().collect().await?;
    assert_eq!(get(&mut web, "ordinary.test", "/").await?.0, 200);

    let (status, _, _) = api(&mut admin, Method::GET, ACCESS_LOG, None, Value::Null).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, entries) = api(
        &mut admin,
        Method::GET,
        ACCESS_LOG,
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let rows = entries.as_array().context("access log entries")?;
    assert_eq!(rows.len(), 1, "{entries}");
    assert_eq!(rows[0]["source"], "web::access");
    assert_eq!(
        rows[0]["fields"],
        json!({"listener": "edge", "site": "logged", "status": "410"})
    );
    assert!(
        rows[0]["message"]
            .as_str()
            .is_some_and(|message| message.starts_with("site access response headers in "))
    );
    let serialized = entries.to_string();
    for private in [
        "logged.test",
        "fixture-",
        "fixture=session",
        "192.0.2.8",
        "127.0.0.1",
    ] {
        assert!(!serialized.contains(private), "{entries}");
    }

    config["listeners"][0]["sites"][0]["accessLog"] = false.into();
    store.save("webservice", &config)?;
    let pid = child.id().context("fgate process ID")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await??;
    assert_eq!(get(&mut web, "logged.test", "/").await?.0, 410);
    let (status, _, after) = api(
        &mut admin,
        Method::GET,
        ACCESS_LOG,
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entries, after);
    Ok(())
}

#[tokio::test]
async fn web_listener_admin_checks_permissions_persists_and_serves_after_reload() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let ports = free_tcp_ports(2)?;
    let active = json!({
        "key": "edge", "name": "Existing", "enable": true,
        "listenIp": "127.0.0.1", "port": ports[0],
        "sites": [
            {"key": "base", "domains": ["base.test"], "siteType": "text", "textBody": "before"},
            {"key": "off", "enable": false, "domains": ["off.test"], "siteType": "text", "textBody": "after"}
        ]
    });
    let staged = json!({
        "key": "staged", "name": "Staged", "listenIp": "127.0.0.1", "port": ports[1],
    });
    store.save("webservice", &json!({
        "settings": {
            "enable": true,
            "authSecret": "fixture-web-secret",
            "authUsers": [{"id": "fixture", "name": "fixture", "password": "fixture", "totpSecret": "fixture"}]
        },
        "listeners": [active]
    }))?;
    let (child, mut lines, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let address = SocketAddr::from(([127, 0, 0, 1], ports[0]));
    let mut web = http_client(connect(address).await?).await?;
    assert_eq!(
        get(&mut web, "base.test", "/").await?,
        (200, Bytes::from_static(b"before"))
    );

    let before = store.load_raw("webservice")?;
    let (status, _, _) = api(&mut admin, Method::GET, LISTENERS, None, Value::Null).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = api(
        &mut admin,
        Method::POST,
        LISTENERS,
        Some(&read),
        staged.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(store.load_raw("webservice")?, before);

    let (status, _, settings) =
        api(&mut admin, Method::GET, SETTINGS, Some(&write), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["authSecret"], fg_admin::SECRET_MASK);
    assert_eq!(settings["authUsers"][0]["password"], fg_admin::SECRET_MASK);
    assert_eq!(
        settings["authUsers"][0]["totpSecret"],
        fg_admin::SECRET_MASK
    );
    let (status, _, listeners) =
        api(&mut admin, Method::GET, LISTENERS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listeners[0]["key"], "edge");
    assert_eq!(listeners[0]["sites"], json!([]));

    let (status, activation, created) =
        api(&mut admin, Method::POST, LISTENERS, Some(&write), staged).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(created["key"], "staged");
    let saved = store.load_raw("webservice")?;
    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners/edge/enable",
        Some(&write),
        json!({"enable": false}),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!activation);
    assert_eq!(store.load_raw("webservice")?, saved);
    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners/edge",
        Some(&write),
        active.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!activation);
    assert_eq!(store.load_raw("webservice")?, saved);

    let mut updated = active;
    updated.as_object_mut().context("listener")?.remove("sites");
    updated["name"] = "Updated".into();
    let (status, activation, changed) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners/edge",
        Some(&write),
        updated,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(changed["name"], "Updated");
    assert_eq!(changed["sites"], json!([]));
    let stored: Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("saved file")?)?;
    assert_eq!(stored["listeners"][0]["sites"][1]["textBody"], "after");
    assert_eq!(stored["listeners"][0]["sites"][1]["enable"], false);
    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/listeners/edge/enable",
        Some(&write),
        json!({"enable": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(get(&mut web, "off.test", "/").await?.0, 404);
    let pid = child.id().context("fgate pid")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await??;
    assert_eq!(
        get(&mut web, "off.test", "/").await?,
        (200, Bytes::from_static(b"after"))
    );
    let mut enable = request(
        Method::PUT,
        "/api/webservice/listeners/staged/enable",
        "localhost",
        full(r#"{"enable":true}"#),
    );
    enable
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    enable
        .headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {write}").parse()?);
    let response = send(&mut admin, enable).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[ACTIVATION], "restart");
    Ok(())
}

#[tokio::test]
async fn web_settings_update_preserves_auth_and_applies_on_restart() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let origin = common::Origin::spawn(|stream| async move {
        common::serve_http(stream, |request| async move {
            if request.uri().path() == "/slow" {
                return std::future::pending().await;
            }
            hyper::Response::new(full("ready"))
        })
        .await
    })
    .await?;
    let initial = json!({
        "settings": {
            "enable": true,
            "authSecret": "fixture-web-secret",
            "authUsers": [{
                "id": "fixture", "name": "fixture", "password": "fixture-password",
                "totpSecret": "fixture-totp", "groups":["staff"]
            }],
            "ssoDomains": ["example.test"],
            "autoBanSeconds": 900
        },
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": port,
            "sites": [{
                "key": "base", "domains": ["base.test"], "siteType": "proxy",
                "targets": [format!("http://{}", origin.addr)]
            }]
        }]
    });
    store.save("webservice", &initial)?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let listen = SocketAddr::from(([127, 0, 0, 1], port));
    let mut web = http_client(connect(listen).await?).await?;
    assert_eq!(get(&mut web, "base.test", "/").await?.0, 200);

    let original = store.load_raw("webservice")?.context("original file")?;
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (status, _, _) = api(
            &mut admin,
            Method::PUT,
            SETTINGS,
            token,
            json!({"statsEnabled": true}),
        )
        .await?;
        assert_eq!(status, expected);
    }
    for invalid in [
        json!({"authSecret": "changed"}),
        json!({"authUsers": []}),
        json!({"responseHeaderTimeoutMs": 0}),
        json!({"responseHeaderTimeoutMs": 300001}),
    ] {
        let (status, _, _) = api(&mut admin, Method::PUT, SETTINGS, Some(&write), invalid).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(original.as_slice())
    );
    assert!(store.versions("webservice")?.is_empty());

    let (status, _, mut settings) =
        api(&mut admin, Method::GET, SETTINGS, Some(&write), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    settings["statsEnabled"] = true.into();
    settings["responseHeaderTimeoutMs"] = 50.into();
    let send_update = |settings: &Value| -> Result<_> {
        let mut req = request(
            Method::PUT,
            SETTINGS,
            "localhost",
            full(settings.to_string()),
        );
        req.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        req.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {write}").parse()?);
        Ok(req)
    };

    let response = send(&mut admin, send_update(&settings)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[ACTIVATION], "restart");
    let returned: Value =
        serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(returned, settings);
    let versions = store.versions("webservice")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("webservice", &versions[0].id)?, original);

    let response = send(&mut admin, send_update(&settings)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(ACTIVATION));
    response.into_body().collect().await?;
    assert_eq!(store.versions("webservice")?.len(), 1);
    let stored: Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("saved file")?)?;
    for key in ["enable", "authSecret", "ssoDomains", "autoBanSeconds"] {
        assert_eq!(stored["settings"][key], initial["settings"][key]);
    }
    for key in ["id", "name", "password", "totpSecret", "groups"] {
        assert_eq!(
            stored["settings"]["authUsers"][0][key],
            initial["settings"]["authUsers"][0][key]
        );
    }
    assert_eq!(stored["listeners"][0]["sites"][0]["key"], "base");
    assert_eq!(get(&mut web, "base.test", "/").await?.0, 200);
    drop(web);
    drop(admin);
    child.kill().await?;

    let (_child, _lines, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;
    let (_, _, openapi) = api(
        &mut admin,
        Method::GET,
        "/api/openapi.json",
        Some(&read),
        Value::Null,
    )
    .await?;
    assert!(openapi["paths"][STATS]["get"].is_object());
    let mut web = http_client(connect(listen).await?).await?;
    assert_eq!(get(&mut web, "base.test", "/slow").await?.0, 504);
    Ok(())
}

#[tokio::test]
async fn site_admin_replaces_atomically_and_reloads_the_live_listener() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let site = json!({
        "key": "base", "domains": ["base.test"], "siteType": "text", "textBody": "before",
        "users": ["fixture:legacy-fixture-password"]
    });
    let mut replacement = site.clone();
    replacement.as_object_mut().context("site")?.remove("users");
    replacement["textBody"] = "updated".into();
    let original = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "name": "Retain this listener", "enable": true,
            "listenIp": "127.0.0.1", "port": port, "sites": [site.clone()]
        }]
    });
    store.save("webservice", &original)?;
    let old = store.load_raw("webservice")?;
    let (child, mut lines, admin_address) = start(directory.path()).await?;
    let mut admin = http_client(connect(admin_address).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;

    let (status, _, sites) = api(&mut admin, Method::GET, SITES, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        sites,
        json!([{
            "key": "base", "name": "", "enable": true, "group": "", "domains": ["base.test"],
            "siteType": "text",
            "webAuth": false, "authOptional": false, "trustAuthUsers": false,
            "trustBackendAuth": false, "passAuthCookies": false, "adminPass": false
        }])
    );
    for (access, body, expected) in [
        (&read, json!([replacement.clone()]), StatusCode::FORBIDDEN),
        (&write, json!([site]), StatusCode::BAD_REQUEST),
        (
            &write,
            json!([{"siteType": "proxy", "domains": ["other.test"]}]),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, activation, error) =
            api(&mut admin, Method::PUT, SITES, Some(access), body).await?;
        assert_eq!(status, expected);
        assert!(!activation);
        assert!(!error.to_string().contains("legacy-fixture-password"));
        assert_eq!(store.load_raw("webservice")?, old);
    }
    let body = json!([replacement]);
    let (status, activation, response) =
        api(&mut admin, Method::PUT, SITES, Some(&write), body.clone()).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    assert_eq!(response, sites);
    let saved: Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("saved sites")?)?;
    assert_eq!(saved["listeners"][0]["name"], "Retain this listener");
    assert_eq!(
        saved["listeners"][0]["sites"][0]["users"],
        original["listeners"][0]["sites"][0]["users"]
    );
    assert_eq!(store.versions("webservice")?.len(), 1);
    let (status, activation, _) = api(&mut admin, Method::PUT, SITES, Some(&write), body).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    assert_eq!(store.versions("webservice")?.len(), 1);

    assert_eq!(get(&mut web, "base.test", "/").await?.1, "before");
    let pid = child.id().context("fgate pid")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await??;
    assert_eq!(get(&mut web, "base.test", "/").await?.1, "updated");
    Ok(())
}

#[tokio::test]
async fn site_statistics_are_opt_in_and_count_anonymous_responses() -> Result<()> {
    const METRICS: &str = "/api/webservice/metrics";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(
        store.clone(),
        ["webservice".into(), "status".into()],
        Instant::now(),
    )?;
    let read = token(&tokens, "read")?;
    let unrelated = tokens
        .create(
            TokenInput {
                name: "unrelated".into(),
                scopes: vec!["status:read".into()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?
        .1;
    drop(tokens);

    let port = free_tcp_ports(1)?[0];
    let origin = common::Origin::spawn(|stream| {
        common::serve_http(stream, |request| async move {
            if request.uri().path() == "/stream" {
                return hyper::Response::new(common::frames([
                    hyper::body::Frame::data(Bytes::from(vec![b'x'; 32 * 1024])),
                    hyper::body::Frame::data(Bytes::from_static(b"tail")),
                ]));
            }
            let status = if request.uri().path() == "/missing" {
                StatusCode::NOT_FOUND
            } else if request.uri().path() == "/error" {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::OK
            };
            hyper::Response::builder()
                .status(status)
                .body(full("fixture"))
                .unwrap()
        })
    })
    .await?;
    let mut config = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp":"127.0.0.1", "port": port,
            "sites": [{
                "key": "site", "siteType":"proxy", "domains":["one.test", "alias.test"],
                "targets":[format!("http://{}", origin.addr)]
            }]
        }]
    });
    store.save("webservice", &config)?;
    let (mut child, _lines, addr) = start(directory.path()).await?;
    let mut admin = http_client(connect(addr).await?).await?;
    let (status, _, spec) = api(
        &mut admin,
        Method::GET,
        "/api/openapi.json",
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(spec["paths"].is_object());
    assert!(spec["paths"].get(STATS).is_none());
    assert!(spec["paths"].get(METRICS).is_none());
    assert!(spec["paths"].get(TOPOLOGY).is_none());
    drop(admin);
    child.kill().await?;

    config["settings"]["statsEnabled"] = true.into();
    store.save("webservice", &config)?;
    let (child, mut lines, addr) = start(directory.path()).await?;
    let mut admin = http_client(connect(addr).await?).await?;
    let (status, _, spec) = api(
        &mut admin,
        Method::GET,
        "/api/openapi.json",
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        spec["paths"][STATS]["get"]["x-required-scope"],
        "webservice:read"
    );
    assert_eq!(
        spec["paths"][METRICS]["get"]["x-required-scope"],
        "webservice:read"
    );
    assert_eq!(
        spec["paths"][TOPOLOGY]["get"]["x-required-scope"],
        "webservice:read"
    );
    let scrape = |token: Option<&str>| -> Result<_> {
        let mut req = request(Method::GET, METRICS, "localhost", full(""));
        if let Some(token) = token {
            req.headers_mut()
                .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        }
        Ok(req)
    };
    let path = format!("{STATS}?listener=edge&site=site&range=6h");
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(unrelated.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            api(&mut admin, Method::GET, &path, token, Value::Null)
                .await?
                .0,
            expected
        );
        let denied = send(&mut admin, scrape(token)?).await?;
        assert_eq!(denied.status(), expected);
        denied.into_body().collect().await?;
        assert_eq!(
            api(&mut admin, Method::GET, TOPOLOGY, token, Value::Null)
                .await?
                .0,
            expected
        );
    }
    assert_eq!(
        api(&mut admin, Method::GET, STATS, Some(&read), Value::Null)
            .await?
            .0,
        StatusCode::BAD_REQUEST
    );

    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    assert_eq!(get(&mut web, "one.test", "/").await?.0, 200);
    assert_eq!(
        get(&mut web, "alias.test", "/missing?fixture=secret-probe")
            .await?
            .0,
        404
    );
    assert_eq!(get(&mut web, "unmatched.test", "/").await?.0, 404);
    assert_eq!(get(&mut web, "one.test", "/error").await?.0, 502);
    assert_eq!(
        get(&mut web, "alias.test", "/stream").await?.1.len(),
        32 * 1024 + 4
    );
    let head = send(&mut web, request(Method::HEAD, "/", "one.test", full(""))).await?;
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "7");
    assert!(head.into_body().collect().await?.to_bytes().is_empty());
    let (status, _, stats) = api(&mut admin, Method::GET, &path, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stats["range"], "6h");
    assert_eq!(stats["summary"]["requests"], 5);
    let bytes_out = 32 * 1024 + 4 + 3 * 7;
    assert_eq!(stats["summary"]["bytesOut"], bytes_out);
    assert_eq!(stats["summary"]["errors4xx"], 1);
    assert!(stats["summary"]["overallP95Ms"].is_number());
    assert_eq!(stats["summary"]["topIps"], json!([]));
    assert!(!stats.to_string().contains("secret-probe"));
    let response = send(&mut admin, scrape(Some(&read))?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let metrics = response.into_body().collect().await?.to_bytes();
    let text = std::str::from_utf8(&metrics)?;
    for (name, value) in [
        ("requests_total", 5),
        ("errors_total", 1),
        ("response_bytes_total", bytes_out),
        ("request_duration_seconds_count", 5),
    ] {
        assert!(text.lines().any(|line| line
            == format!("ferrumgate_site_{name}{{listener=\"edge\",site=\"site\"}} {value}")));
    }
    assert!(text.contains("class=\"5xx\",listener=\"edge\",site=\"site\"} 1"));
    assert!(!text.contains("secret-probe"));
    assert!(!text.contains("ferrumgate_upstream_"));

    let pid = child.id().context("fgate pid")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok::<_, anyhow::Error>(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await??;
    let (_, _, stats) = api(&mut admin, Method::GET, &path, Some(&read), Value::Null).await?;
    assert_eq!(stats["summary"]["requests"], 5);
    assert_eq!(stats["summary"]["bytesOut"], bytes_out);
    let after_reload = send(&mut admin, scrape(Some(&read))?).await?;
    assert_eq!(
        after_reload.into_body().collect().await?.to_bytes(),
        metrics
    );
    Ok(())
}

#[tokio::test]
async fn protected_site_stats_reports_live_health_without_backend_details() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;
    use tokio::sync::Notify;

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    drop(tokens);
    let signal = Arc::new(AtomicBool::new(false));
    let request_started = Arc::new(Notify::new());
    let release_request = Arc::new(Notify::new());
    let primary = common::Origin::spawn({
        let signal = signal.clone();
        let request_started = request_started.clone();
        let release_request = release_request.clone();
        move |stream| {
            let signal = signal.clone();
            let request_started = request_started.clone();
            let release_request = release_request.clone();
            common::serve_http(stream, move |request| {
                let healthy = signal.load(Ordering::Relaxed);
                let held = request.uri().path() == "/private-request-fixture";
                let status = match request.uri().path() {
                    "/redirect-outcome-fixture" => 302,
                    "/missing-outcome-fixture" => 404,
                    "/failed-outcome-fixture" => 503,
                    _ if healthy => 200,
                    _ => 503,
                };
                let request_started = request_started.clone();
                let release_request = release_request.clone();
                async move {
                    if held {
                        request_started.notify_one();
                        release_request.notified().await;
                    }
                    hyper::Response::builder()
                        .status(status)
                        .body(full("fixture"))
                        .unwrap()
                }
            })
        }
    })
    .await?;
    let location = common::Origin::spawn(|stream| {
        common::serve_http(stream, |_| async { common::response("location") })
    })
    .await?;
    let ports = free_tcp_ports(2)?;
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true, "statsEnabled": true},
            "listeners": [{
                "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": ports[0],
                "sites": [{
                    "key": "site", "siteType": "proxy", "domains": ["one.test", "alias.test"],
                    "targets": [format!("http://{}", primary.addr)],
                    "healthMode": "http", "healthPath": "/health", "healthIntervalSecs": 1,
                    "healthFails": 1, "healthPasses": 1,
                    "locations": [{
                        "prefix": "/private-location-fixture",
                        "targets": [format!("http://{}/private-backend-fixture", location.addr)]
                    }]
                }]
            }, {
                "key": "second", "enable": true, "listenIp": "127.0.0.1", "port": ports[1],
                "sites": [{
                    "key": "site", "siteType": "text", "domains": ["one.test"], "textBody": "second listener"
                }]
            }]
        }),
    )?;
    let (_child, _lines, addr) = start(directory.path()).await?;
    let mut admin = http_client(connect(addr).await?).await?;
    let path = format!("{STATS}?listener=edge&site=site");
    assert_eq!(
        api(&mut admin, Method::GET, &path, None, Value::Null)
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api(&mut admin, Method::GET, TOPOLOGY, None, Value::Null)
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let mut secondary = http_client(connect(([127, 0, 0, 1], ports[1]).into()).await?).await?;
    assert_eq!(
        get(&mut secondary, "one.test", "/").await?.1,
        "second listener"
    );
    let other = format!("{STATS}?listener=second&site=site");
    let (status, _, view) = api(&mut admin, Method::GET, &other, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["summary"]["requests"], 1);
    assert_eq!(view["backends"], json!([]));

    for healthy in [false, true] {
        signal.store(healthy, Ordering::Relaxed);
        let view = timeout(DEADLINE, async {
            loop {
                let (status, _, view) =
                    api(&mut admin, Method::GET, &path, Some(&read), Value::Null).await?;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(view["summary"]["requests"], 0);
                assert_eq!(view["backends"].as_array().unwrap().len(), 4);
                if [0, 2]
                    .iter()
                    .all(|&index| view["backends"][index]["healthy"].as_bool() == Some(healthy))
                {
                    return Ok::<_, anyhow::Error>(view);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await??;
        assert_eq!(view["backendsTruncated"], false);
        for (index, row) in view["backends"].as_array().unwrap().iter().enumerate() {
            assert_eq!(row["domainIndex"], index / 2 + 1);
            assert_eq!(row["backendIndex"], 1);
            assert_eq!(row["weight"], 1);
            assert_eq!(row["backup"], false);
            assert_eq!(row["conns"], 0);
            if index % 2 == 0 {
                assert!(row.get("locationIndex").is_none());
            } else {
                assert_eq!(row["locationIndex"], 1);
                assert_eq!(row["healthy"], true);
            }
        }
        let body = view.to_string();
        for hidden in [
            primary.addr.to_string(),
            location.addr.to_string(),
            "private-location-fixture".to_owned(),
            "private-backend-fixture".to_owned(),
        ] {
            assert!(!body.contains(&hidden));
        }
    }

    let mut primary_client = http_client(connect(([127, 0, 0, 1], ports[0]).into()).await?).await?;
    let live_request = tokio::spawn(async move {
        get(&mut primary_client, "one.test", "/private-request-fixture").await
    });
    timeout(DEADLINE, request_started.notified()).await?;
    let wall_ms = || OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    let before = wall_ms();
    let topology = api_response(
        &mut admin,
        Method::GET,
        TOPOLOGY,
        Some(&read),
        Value::Null,
        None,
    )
    .await?;
    assert_eq!(topology.status(), StatusCode::OK);
    assert_eq!(topology.headers()[header::CACHE_CONTROL], "no-store");
    let body = topology.into_body().collect().await?.to_bytes();
    let after = wall_ms();
    let mut active: Value = serde_json::from_slice(&body)?;
    let sampled = active
        .as_object_mut()
        .and_then(|fields| fields.remove("sampledAtUnixMs"))
        .and_then(|field| field.as_u64())
        .context("topology sampledAtUnixMs is missing or invalid")?;
    assert!((before..=after).contains(&i128::from(sampled)));
    let none = json!({"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0});
    let one = json!({"2xx": 1, "3xx": 0, "4xx": 0, "5xx": 0});
    assert_eq!(
        active,
        json!({"activeRequests": 1, "statusCounts": one, "listeners": [
            {"key": "edge", "activeRequests": 1, "statusCounts": none, "sites": [
                {"key": "site", "siteType": "proxy", "activeRequests": 1,
                 "requests": 0, "statusCounts": none}
            ]},
            {"key": "second", "activeRequests": 0, "statusCounts": one, "sites": [
                {"key": "site", "siteType": "text", "activeRequests": 0,
                 "requests": 1, "statusCounts": one}
            ]}
        ]})
    );
    release_request.notify_one();
    assert_eq!(timeout(DEADLINE, live_request).await???.0, 200);
    let finished = timeout(DEADLINE, async {
        loop {
            let (status, _, view) =
                api(&mut admin, Method::GET, TOPOLOGY, Some(&read), Value::Null).await?;
            assert_eq!(status, StatusCode::OK);
            if view["activeRequests"] == 0 {
                return Ok::<_, anyhow::Error>(view);
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    assert_eq!(finished["listeners"][0]["sites"][0]["requests"], 1);
    assert_eq!(finished["listeners"][1], active["listeners"][1]);

    let mut primary_client = http_client(connect(([127, 0, 0, 1], ports[0]).into()).await?).await?;
    for (path, expected) in [
        ("/redirect-outcome-fixture", 302),
        ("/missing-outcome-fixture", 404),
        ("/failed-outcome-fixture", 503),
    ] {
        assert_eq!(
            get(&mut primary_client, "one.test", path).await?.0,
            expected
        );
    }
    let (status, _, mixed) =
        api(&mut admin, Method::GET, TOPOLOGY, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    let mixed_counts = json!({"2xx": 1, "3xx": 1, "4xx": 1, "5xx": 1});
    assert_eq!(mixed["listeners"][0]["statusCounts"], mixed_counts);
    assert_eq!(mixed["listeners"][0]["sites"][0]["requests"], 4);
    assert_eq!(
        mixed["listeners"][0]["sites"][0]["statusCounts"],
        mixed_counts
    );
    assert_eq!(mixed["listeners"][1]["statusCounts"], one);
    assert_eq!(
        mixed["statusCounts"],
        json!({"2xx": 2, "3xx": 1, "4xx": 1, "5xx": 1})
    );
    Ok(())
}

/// WP-25 认证选项：the per-site auth switches round-trip through the
/// dedicated endpoint, honor the plan's constraints (the cookie
/// forwarding and the backend marker require site authentication off,
/// the auth scopes require it on) and persist into webservice.json.
#[tokio::test]
async fn site_auth_options_toggle_and_validate_constraints() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    let origin = common::Origin::spawn(|stream| async move {
        common::serve_http(stream, |_request| async move {
            hyper::Response::new(full("ready"))
        })
        .await
    })
    .await?;
    let initial = json!({
        "settings": {"enable": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": port,
            "sites": [{
                "key": "gated", "domains": ["gated.test"], "siteType": "proxy",
                "webAuth": true, "sharedUsers": true,
                "targets": [format!("http://{}", origin.addr)]
            }, {
                "key": "waf", "domains": ["waf.test"], "siteType": "proxy",
                "targets": [format!("http://{}", origin.addr)]
            }]
        }]
    });
    store.save("webservice", &initial)?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    let mut admin = http_client(connect(address).await?).await?;

    // 权限：read 令牌只能读，write 才能改。
    let options_path =
        |site: &str| format!("/api/webservice/listeners/edge/sites/{site}/auth-options");
    let (status, _, _) = api(
        &mut admin,
        Method::PUT,
        &options_path("gated"),
        Some(&read),
        json!({"trustAuthUsers": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // webAuth 站点：authOptional 与信任开关可用。
    let (status, _, body) = api(
        &mut admin,
        Method::PUT,
        &options_path("gated"),
        Some(&write),
        json!({"authOptional": true, "trustAuthUsers": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authOptional"], true);
    assert_eq!(body["trustAuthUsers"], true);
    // 约束：认证范围内的 Cookie 转发被拒绝（站点开着认证）。
    let (status, _, body) = api(
        &mut admin,
        Method::PUT,
        &options_path("gated"),
        Some(&write),
        json!({"passAuthCookies": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // 约束：无认证站点不能开认证范围。
    let (status, _, _) = api(
        &mut admin,
        Method::PUT,
        &options_path("waf"),
        Some(&write),
        json!({"authOptional": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // 无认证站点：Cookie 转发与信任标记可用，并写回 webservice.json。
    let (status, _, body) = api(
        &mut admin,
        Method::PUT,
        &options_path("waf"),
        Some(&write),
        json!({"passAuthCookies": true, "trustBackendAuth": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stored: Value =
        serde_json::from_slice(&store.load_raw("webservice")?.context("stored file")?)?;
    let waf = stored["listeners"][0]["sites"]
        .as_array()
        .context("sites")?
        .iter()
        .find(|site| site["key"] == "waf")
        .context("waf site")?;
    assert_eq!(waf["passAuthCookies"], true);
    assert_eq!(waf["trustBackendAuth"], true);
    // 未知站点 404。
    let (status, _, _) = api(
        &mut admin,
        Method::PUT,
        &options_path("ghost"),
        Some(&write),
        json!({"trustAuthUsers": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);

    child.kill().await?;
    Ok(())
}
