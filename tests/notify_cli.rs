#![cfg(all(unix, feature = "mod-notify"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::{sleep, timeout},
};

#[allow(dead_code)]
#[path = "gateway/common.rs"]
mod common;
use common::{DEADLINE, connect, full, http_client, request, send};

#[tokio::test]
async fn directory_webhook_draft_edits_audit_the_admin_without_recording_secrets() -> Result<()> {
    const PATH: &str = "/api/notify/channels/draft/webhook-bearer";
    const TIMEOUT_PATH: &str = "/api/notify/channels/draft/webhook-timeout";
    const URL: &str = "https://hooks.example.test/fixture?secret=endpoint-private";
    const TOKEN: &str = "notify-fixture-bearer";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({"restrictOutbound":true}))?;
    store.save(
        "notify",
        &json!({"channels":[
            {"key":"draft","name":" Draft ","kind":"webhook","config":{"url":URL,"method":" post "}},
            {"key":"active","name":"Active","kind":"webhook","enable":true,"config":{"url":URL}}
        ]}),
    )?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-notify$123"))?;
    accounts.change_credentials("Fixture-notify$123", "operator", "Local-notify$Fixture123")?;
    let admin = accounts
        .login("operator", "Local-notify$Fixture123")?
        .context("fixture administrator session")?;
    let cookie = format!("gately_token={}", admin.token);
    drop(accounts);
    let tokens = TokenManager::open(store, ["notify".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "notify-writer".into(),
            scopes: vec!["notify:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    let bearer = format!("Bearer {token}");
    drop(tokens);

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut output = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let addr = timeout(DEADLINE, async {
        while let Some(line) = output.next_line().await? {
            if line.contains("management ready") {
                return Ok::<_, anyhow::Error>(
                    line.split_ascii_whitespace()
                        .find_map(|field| field.strip_prefix("listen="))
                        .context("management address")?
                        .parse::<SocketAddr>()?,
                );
            }
        }
        anyhow::bail!("management fixture failed to start")
    })
    .await??;
    let mut client = http_client(connect(addr).await?).await?;
    let mut get = request(Method::GET, PATH, "localhost", full(""));
    get.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let read = send(&mut client, get).await?;
    assert_eq!(read.status(), StatusCode::OK);
    let viewed: Value = serde_json::from_slice(&read.into_body().collect().await?.to_bytes())?;
    assert_eq!(viewed["configured"], false);

    let mut put = request(
        Method::PUT,
        PATH,
        "localhost",
        full(json!({"token":TOKEN,"revision":viewed["revision"]}).to_string()),
    );
    put.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    put.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let written = send(&mut client, put).await?;
    assert_eq!(written.status(), StatusCode::OK);
    let written = written.into_body().collect().await?.to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&written)?["configured"],
        true
    );
    let written = std::str::from_utf8(&written)?;
    assert!(!written.contains(TOKEN));
    assert!(!written.contains(URL));

    let mut get = request(Method::GET, TIMEOUT_PATH, "localhost", full(""));
    get.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let response = send(&mut client, get).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let viewed: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(viewed["timeoutMs"], Value::Null);
    let put = |path, body: Value| -> Result<_> {
        let mut request = request(Method::PUT, path, "localhost", full(body.to_string()));
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse()?);
        Ok(request)
    };
    for body in [
        json!({"revision":viewed["revision"]}),
        json!({"timeoutMs":249,"revision":viewed["revision"]}),
        json!({"timeoutMs":10001,"revision":viewed["revision"]}),
    ] {
        let response = send(&mut client, put(TIMEOUT_PATH, body)?).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        response.into_body().collect().await?;
    }
    let update = json!({"timeoutMs":1500,"revision":viewed["revision"]});
    let response = send(
        &mut client,
        put(
            "/api/notify/channels/active/webhook-timeout",
            update.clone(),
        )?,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    response.into_body().collect().await?;
    let mut token_update = put(TIMEOUT_PATH, update.clone())?;
    token_update.headers_mut().remove(header::COOKIE);
    token_update
        .headers_mut()
        .insert(header::AUTHORIZATION, bearer.parse()?);
    // Authorization rejects the request before consuming its body.
    let mut token_client = http_client(connect(addr).await?).await?;
    let response = send(&mut token_client, token_update).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    response.into_body().collect().await?;
    let response = send(&mut client, put(TIMEOUT_PATH, update.clone())?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await?.to_bytes();
    let saved: Value = serde_json::from_slice(&body)?;
    assert_eq!(saved["timeoutMs"], 1500);
    assert_ne!(saved["revision"], viewed["revision"]);
    assert!(!std::str::from_utf8(&body)?.contains(TOKEN));
    assert!(!std::str::from_utf8(&body)?.contains(URL));

    let response = send(&mut client, put(TIMEOUT_PATH, update)?).await?;
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    response.into_body().collect().await?;
    let snapshot = ConfigStore::open(directory.path())?;
    let disk: Value = serde_json::from_slice(&snapshot.load_raw("notify")?.context("notify")?)?;
    assert_eq!(disk["channels"][0]["config"]["url"], URL);
    assert_eq!(
        disk["channels"][0]["config"]["headers"],
        json!([format!("Authorization: Bearer {TOKEN}")])
    );
    assert_eq!(disk["channels"][0]["config"]["timeoutMs"], 1500);
    assert_eq!(disk["channels"][0]["config"]["method"], " post ");
    assert_eq!(disk["channels"][0]["name"], " Draft ");
    assert!(disk["channels"][1]["config"].get("timeoutMs").is_none());
    let response = send(
        &mut client,
        put(
            TIMEOUT_PATH,
            json!({"timeoutMs":null,"revision":saved["revision"]}),
        )?,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let cleared: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(cleared["timeoutMs"], Value::Null);
    let disk: Value = serde_json::from_slice(&snapshot.load_raw("notify")?.context("notify")?)?;
    assert!(disk["channels"][0]["config"].get("timeoutMs").is_none());

    let audit_path = directory.path().join("audit.log");
    let audit = timeout(DEADLINE, async {
        loop {
            let log = std::fs::read_to_string(&audit_path)?;
            if [PATH, TIMEOUT_PATH].iter().all(|path| {
                log.lines().any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                        entry["path"] == *path
                            && entry["method"] == "PUT"
                            && entry["actor"] == "operator"
                            && entry["status"] == 200
                    })
                })
            }) {
                return Ok::<_, anyhow::Error>(log);
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert!(!audit.contains(TOKEN));
    assert!(!audit.contains(&token));
    assert!(!audit.contains(URL));
    child.kill().await?;
    Ok(())
}
