#![cfg(all(unix, feature = "mod-perf"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Method, StatusCode,
    body::{Bytes, Frame},
    client::conn::http1::SendRequest,
    header,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
    sync::Notify,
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

async fn active_gauge(admin: &mut SendRequest<TestBody>, token: &str) -> Result<u64> {
    let mut req = request(
        Method::GET,
        "/api/webservice/metrics",
        "localhost",
        full(""),
    );
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
    let response = send(admin, req).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await?.to_bytes();
    let line = std::str::from_utf8(&bytes)?
        .lines()
        .find_map(|line| {
            line.strip_prefix(
                "ferrumgate_site_active_requests{listener=\"edge\",site=\"site-one\"} ",
            )
        })
        .context("missing site active gauge")?;
    Ok(line.parse()?)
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
    let tokens = TokenManager::open(
        store.clone(),
        ["perf".into(), "webservice".into()],
        Instant::now(),
    )?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "perf-site-reader".into(),
            scopes: vec!["perf:read".into(), "webservice:read".into()],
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

    let ports = free_tcp_ports(
        if cfg!(all(
            any(target_os = "linux", target_os = "macos"),
            feature = "mod-filebrowser"
        )) {
            2
        } else {
            1
        },
    )?;
    let port = ports[0];
    #[cfg(all(
        any(target_os = "linux", target_os = "macos"),
        feature = "mod-filebrowser"
    ))]
    let managed_fixture = tempfile::tempdir()?;
    #[cfg(all(
        any(target_os = "linux", target_os = "macos"),
        feature = "mod-filebrowser"
    ))]
    {
        let executable = managed_fixture.path().join("filebrowser-perf-fixture");
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("crates/fg-filebrowser/tests/fixtures/filebrowser.rs");
        let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let status = Command::new(compiler)
            .arg("--edition=2021")
            .arg(source)
            .arg("-o")
            .arg(&executable)
            .status()
            .await?;
        anyhow::ensure!(status.success(), "compile File Browser performance fixture");
        let shared = managed_fixture.path().join("fixture-shared");
        std::fs::create_dir(&shared)?;
        store.save(
            "filebrowser",
            &json!({
                "settings": {"binPath": executable},
                "instances": [{
                    "key": "perfchild", "name": "Performance fixture", "enable": true,
                    "port": ports[1], "sources": [{"path": shared}],
                    "adminPassword": "fixture-perf-child-secret"
                }]
            }),
        )?;
    }
    #[derive(Default)]
    struct HeldResponse {
        entered: Notify,
        release_headers: Notify,
        release_body: Notify,
    }
    let fixture = Arc::new(HeldResponse::default());
    let origin = common::Origin::spawn({
        let fixture = fixture.clone();
        move |socket| {
            let fixture = fixture.clone();
            async move {
                common::serve_http(socket, move |request| {
                    let fixture = fixture.clone();
                    async move {
                        if request.uri().path() == "/held" {
                            fixture.entered.notify_one();
                            fixture.release_headers.notified().await;
                            let chunks =
                                stream::iter([Ok(Frame::data(Bytes::from_static(b"first")))])
                                    .chain(stream::once(async move {
                                        fixture.release_body.notified().await;
                                        Ok(Frame::data(Bytes::from_static(b"last")))
                                    }));
                            return hyper::Response::new(StreamBody::new(chunks).boxed_unsync());
                        }
                        let status = if request.uri().path() == "/unavailable" {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            StatusCode::OK
                        };
                        hyper::Response::builder()
                            .status(status)
                            .body(full("fixture"))
                            .unwrap()
                    }
                })
                .await
            }
        }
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
                assert_eq!(rows[0]["active"], 0);
                assert_eq!(rows[0]["healthyBackends"], 2);
                assert_eq!(rows[0]["totalBackends"], 2);
                assert_eq!(rows[0]["backendsTruncated"], false);
                assert_eq!(
                    rows[0]["backends"],
                    json!([
                        {"name":"d1:b1","healthy":true,"conns":0},
                        {"name":"d2:b1","healthy":true,"conns":0},
                    ])
                );
                assert!(!rows.to_string().contains(&origin.addr.to_string()));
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

    let mut held = BufReader::new(connect(([127, 0, 0, 1], port).into()).await?);
    held.get_mut()
        .write_all(b"GET /held HTTP/1.1\r\nHost: one.test\r\n\r\n")
        .await?;
    timeout(DEADLINE, fixture.entered.notified()).await?;
    assert_eq!(active_gauge(&mut admin, &token).await?, 1);
    // The backend gauge includes the attempt while the origin holds its headers.
    let before_headers = timeout(Duration::from_secs(8), async {
        loop {
            let (status, rows) = sites(&mut admin, Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            if rows[0]["backends"][0]["conns"] == 1 {
                assert_eq!(rows[0]["backends"][1]["conns"], 0);
                return rows[0]["windowRequests"]
                    .as_u64()
                    .context("sampled request count");
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("sampled active backend attempt")??;
    let (status, overview) = call(
        &mut admin,
        Method::GET,
        "/api/perf/overview?range=60s",
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let points = overview["series"]["backendConns"]["points"]
        .as_array()
        .context("backend connection history")?;
    assert!(
        points
            .iter()
            .any(|point| point["value"].as_f64() == Some(1.0))
    );
    fixture.release_headers.notify_one();
    let mut response = String::new();
    timeout(DEADLINE, held.read_line(&mut response)).await??;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    timeout(Duration::from_secs(8), async {
        loop {
            let (status, rows) = sites(&mut admin, Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            // The site's request count advances when the response headers are sent.
            if rows[0]["windowRequests"] == before_headers + 1
                && rows[0]["active"] == 1
                && rows[0]["backends"][0]["conns"] == 1
            {
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("held body still counts as active")??;
    drop(held);
    timeout(Duration::from_secs(8), async {
        loop {
            let (status, rows) = sites(&mut admin, Some(&token)).await?;
            assert_eq!(status, StatusCode::OK);
            if rows[0]["active"] == 0 && rows[0]["backends"][0]["conns"] == 0 {
                assert_eq!(active_gauge(&mut admin, &token).await?, 0);
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("downstream disconnect releases the unfinished body")??;
    fixture.release_body.notify_one();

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
                assert_eq!(rows[0]["active"], 0);
                return Ok::<_, anyhow::Error>(());
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("site replacement after reload")??;
    #[cfg(all(
        any(target_os = "linux", target_os = "macos"),
        feature = "mod-filebrowser"
    ))]
    {
        const PROCESSES: &str = "/api/perf/processes?scope=filebrowser";
        assert_eq!(
            call(&mut admin, Method::GET, PROCESSES, None, None)
                .await?
                .0,
            StatusCode::UNAUTHORIZED
        );
        let (status, payload) =
            call(&mut admin, Method::GET, PROCESSES, Some(&token), None).await?;
        assert_eq!(status, StatusCode::OK);
        let rows = payload["processes"]
            .as_array()
            .context("managed processes")?;
        assert_eq!(rows.len(), 1, "{payload}");
        let row = &rows[0];
        assert_eq!(row["key"], "filebrowser:perfchild");
        assert_eq!(row["name"], "filebrowser-perf-fixture");
        assert!(row["pid"].as_u64().is_some_and(|pid| pid > 0));
        assert_eq!(row["gone"], false);
        assert_eq!(row["sampleStatus"], "available");
        let sampled_at = payload["sampledAt"]
            .as_str()
            .context("latest process snapshot time")?;
        OffsetDateTime::parse(sampled_at, &time::format_description::well_known::Rfc3339)?;
        assert!(payload["sampleAgeMs"].as_u64().is_some(), "{payload}");
        assert_eq!(row["sampledAt"], sampled_at);
        let started_at = row["startedAt"].as_str().context("process start time")?;
        let started_at =
            OffsetDateTime::parse(started_at, &time::format_description::well_known::Rfc3339)?;
        let sampled_at =
            OffsetDateTime::parse(sampled_at, &time::format_description::well_known::Rfc3339)?;
        assert!(started_at <= sampled_at);
        assert_eq!(row["restarts"], 0);
        assert!(row["rss"].as_u64().is_some_and(|rss| rss > 0));
        assert!(row["cpu"].as_f64().is_some_and(|cpu| cpu >= 0.0));
        assert!(
            row["history"]
                .as_array()
                .is_some_and(|points| points.len() >= 2)
        );
        assert!(!payload.to_string().contains("fixture-perf-child-secret"));
        assert!(!payload.to_string().contains("fixture-shared"));
    }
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
