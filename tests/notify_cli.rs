#![cfg(all(unix, feature = "mod-notify"))]

use std::{net::SocketAddr, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::AccountManager;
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
async fn directory_webhook_bearer_update_audits_the_admin_without_recording_secrets() -> Result<()>
{
    const PATH: &str = "/api/notify/channels/draft/webhook-bearer";
    const URL: &str = "https://hooks.example.test/fixture?secret=endpoint-private";
    const TOKEN: &str = "notify-fixture-bearer";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({"restrictOutbound":true}))?;
    store.save(
        "notify",
        &json!({"channels":[{"key":"draft","name":"Draft","kind":"webhook","config":{"url":URL}}]}),
    )?;
    let (accounts, _) = AccountManager::open(store, Some("Fixture-notify$123"))?;
    accounts.change_credentials("Fixture-notify$123", "operator", "Local-notify$Fixture123")?;
    let admin = accounts
        .login("operator", "Local-notify$Fixture123")?
        .context("fixture administrator session")?;
    let cookie = format!("gately_token={}", admin.token);
    drop(accounts);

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

    let audit_path = directory.path().join("audit.log");
    let audit = timeout(DEADLINE, async {
        loop {
            let log = std::fs::read_to_string(&audit_path)?;
            if log.lines().any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                    entry["path"] == PATH
                        && entry["method"] == "PUT"
                        && entry["actor"] == "operator"
                        && entry["status"] == 200
                })
            }) {
                return Ok::<_, anyhow::Error>(log);
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert!(!audit.contains(TOKEN));
    assert!(!audit.contains(URL));
    child.kill().await?;
    Ok(())
}
