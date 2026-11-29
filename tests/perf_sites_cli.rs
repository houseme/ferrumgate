#![cfg(all(unix, feature = "mod-perf"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode, client::conn::http1::SendRequest, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::{sleep, timeout},
};

#[allow(dead_code)]
#[path = "gateway/common.rs"]
mod common;

use common::{DEADLINE, TestBody, connect, free_tcp_ports, full, get, http_client, request, send};

async fn sites(
    admin: &mut SendRequest<TestBody>,
    token: Option<&str>,
) -> Result<(StatusCode, Value)> {
    call(admin, Method::GET, "/api/perf/sites", token, None).await
}

async fn call(
    admin: &mut SendRequest<TestBody>,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let has_body = body.is_some();
    let body = body.map(|body| body.to_string()).unwrap_or_default();
    let mut req = request(method, path, "localhost", full(body));
    if has_body {
        req.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse()?);
    }
    if let Some(token) = token {
        req.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    }
    let response = send(admin, req).await?;
    let status = response.status();
    let json = timeout(DEADLINE, response.into_body().collect())
        .await??
        .to_bytes();
    Ok((status, serde_json::from_slice(&json)?))
}

async fn verify_rule_writes(
    admin: &mut SendRequest<TestBody>,
    store: &ConfigStore,
    reader: &str,
    writer: &str,
) -> Result<()> {
    const RULES: &str = "/api/perf/rules";
    let create = json!({
        "key": "abcdef012345",
        "name": "Fixture CPU alert",
        "metric": "hostCpu",
        "threshold": 90.0
    });
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = call(admin, Method::POST, RULES, token, Some(create.clone())).await?;
        assert_eq!(status, expected);
    }
    let original = store.load_raw("perf")?.context("initial perf.json")?;
    let (status, created) = call(admin, Method::POST, RULES, Some(writer), Some(create)).await?;
    assert_eq!(status, StatusCode::OK, "{created}");
    let (status, rules) = call(admin, Method::GET, RULES, Some(reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rules, json!([created.clone()]));

    let versions = store.versions("perf")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("perf", &versions[0].id)?, original);
    let saved = store.load_raw("perf")?.context("saved perf.json")?;
    assert_eq!(serde_json::from_slice::<Value>(&saved)?["rules"], rules);

    let path = "/api/perf/rules/abcdef012345/enable";
    let external = json!({"rules": [{"key":"012345abcdef","name":"Manual edit"}]});
    store.save("perf", &external)?;
    let (status, error) = call(
        admin,
        Method::PUT,
        path,
        Some(writer),
        Some(json!({"enable": false})),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(
        serde_json::from_slice::<Value>(&store.load_raw("perf")?.context("external perf.json")?)?,
        external,
    );
    assert_eq!(
        call(admin, Method::GET, RULES, Some(reader), None).await?.1,
        rules
    );

    store.write_raw("perf", &saved)?;
    let (status, body) = call(
        admin,
        Method::PUT,
        path,
        Some(writer),
        Some(json!({"enable": false})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, rules) = call(admin, Method::GET, RULES, Some(reader), None).await?;
    assert_eq!(rules[0]["enable"], false);
    let saved = store.load_raw("perf")?.context("disabled perf.json")?;
    assert_eq!(serde_json::from_slice::<Value>(&saved)?["rules"], rules);
    Ok(())
}

#[tokio::test]
async fn perf_samples_opt_in_site_counters_and_reloads_site_identity() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("perf", &json!({"rules": []}))?;
    let tokens = TokenManager::open(store.clone(), ["perf".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "perf-site-reader".into(),
            scopes: vec!["perf:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = tokens.create(
        TokenInput {
            name: "perf-rule-writer".into(),
            scopes: vec!["perf:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    let port = free_tcp_ports(1)?[0];
    let origin = common::Origin::spawn(|stream| {
        common::serve_http(stream, |request| async move {
            let status = if request.uri().path() == "/unavailable" {
                StatusCode::SERVICE_UNAVAILABLE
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
        "settings": {"enable": true, "statsEnabled": true},
        "listeners": [{
            "key": "edge", "enable": true, "listenIp":"127.0.0.1", "port": port,
            "sites": [{
                "key": "site-one", "name": "Observed Site", "siteType":"proxy",
                "domains":["one.test", "alias.test"],
                "targets":[format!("http://{}", origin.addr)]
            }]
        }]
    });
    store.save("webservice", &config)?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-perf-site-42!")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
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
    let mut admin = http_client(connect(address).await?).await?;
    assert_eq!(sites(&mut admin, None).await?.0, StatusCode::UNAUTHORIZED);
    verify_rule_writes(&mut admin, &store, &token, &writer).await?;
    let sampled = |rows: &Value, key: &str| rows[0]["name"] == key;
    timeout(Duration::from_secs(8), async {
        loop {
            let (status, rows) = sites(&mut admin, Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            if sampled(&rows, "site-one") {
                assert!(rows[0]["active"].is_null());
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("first site baseline")??;

    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    assert_eq!(get(&mut web, "one.test", "/?fixture=private").await?.0, 200);
    assert_eq!(get(&mut web, "alias.test", "/unavailable").await?.0, 503);
    assert_eq!(get(&mut web, "unmatched.test", "/").await?.0, 404);
    timeout(Duration::from_secs(8), async {
        loop {
            let (status, rows) = sites(&mut admin, Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            if rows[0]["windowRequests"] == 2 {
                assert_eq!(rows[0]["err5xx"].as_f64(), Some(50.0));
                assert!(rows[0]["qps"].as_f64().is_some_and(|qps| qps > 0.0));
                assert!(rows[0]["latencyP95"].is_number());
                assert!(!rows.to_string().contains("fixture=private"));
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("the sampled request window")??;

    config["listeners"][0]["sites"][0]["key"] = "site-two".into();
    store.save("webservice", &config)?;
    let pid = child.id().context("fgate pid")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    timeout(Duration::from_secs(8), async {
        loop {
            let (status, rows) = sites(&mut admin, Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            if sampled(&rows, "site-two") {
                assert_eq!(rows.as_array().unwrap().len(), 1);
                assert_eq!(rows[0]["windowRequests"], 0);
                assert!(rows[0]["latencyP95"].is_null());
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("site replacement after reload")??;
    drop(admin);
    drop(web);
    let pid = pid.to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    let audit = std::fs::read_to_string(directory.path().join("audit.log"))?;
    assert!(audit.contains(r#""path":"/api/perf/rules/abcdef012345/enable""#));
    Ok(())
}
