#![cfg(feature = "mod-ddns")]

use std::{
    net::SocketAddr,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(10);

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
    let (status, _, body) = request_with_body(address, method, path, token, None).await?;
    Ok((status, body))
}

async fn request_with_body(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    timeout(DEADLINE, async {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(TcpStream::connect(address).await?))
                .await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let response = sender
            .send_request(request.body(Full::new(Bytes::copy_from_slice(
                body.unwrap_or_default().as_bytes(),
            )))?)
            .await?;
        let (parts, body) = response.into_parts();
        Ok((
            parts.status,
            parts.headers,
            body.collect().await?.to_bytes(),
        ))
    })
    .await?
}

#[tokio::test]
async fn directory_ddns_redacts_tasks_and_applies_only_authorized_edits() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    store.save(
        "account",
        &json!({
            "username": "operator", "passwordHash": bcrypt::hash("Fixture-ddns$123", 4)?,
            "sessionSecret": "fixture-session-secret-for-ddns-tests",
        }),
    )?;
    let original = json!({"tasks": [{
        "key":"012345abcdef", "name":"home", "provider":"cloudflare",
        "credentials":{"id":"fixture-ddns-id","secret":"fixture-ddns-secret","extra":{"credential":"fixture-ddns-extra"}},
        "ipv4":{"command":"fixture-ddns-command"},
        "webhook":{"url":"https://fixture.test/fixture-ddns-hook","proxy":"http://user:fixture-ddns-proxy@127.0.0.1:18080"},
        "records":[
            {"key":" 112345abcdef ", "zone":"example.test", "value":"{STUN_fixture-ddns-record_ADDR}", "remark":"fixture-ddns-record-remark", "group":"old"},
            {"key":"312345abcdef", "zone":"example.test", "sub":"lab", "ttl":120, "group":"leave-me"},
        ],
    },{
        "key":"212345abcdef", "name":"lab", "provider":"cloudflare", "group":"old",
        "credentials":{"id":"fixture-ddns-id-2","secret":"fixture-ddns-secret-2"},
    }]});
    store.save("ddns", &original)?;
    let manager = TokenManager::open(store.clone(), ["ddns".into()], Instant::now())?;
    let (_, token) = manager.create(
        TokenInput {
            name: "DDNS reader".into(),
            scopes: vec!["ddns:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = manager.create(
        TokenInput {
            name: "DDNS writer".into(),
            scopes: vec!["ddns:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    drop(manager);

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0", "--log-level", "info"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("management output")?).lines();
    let mut startup_errors = Vec::new();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(raw) = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
            {
                return Ok::<_, anyhow::Error>(raw.parse::<SocketAddr>()?);
            }
            let diagnostic = line.trim();
            if startup_errors.len() < 8
                && (diagnostic.starts_with("Error:")
                    || diagnostic.starts_with("Caused by:")
                    || (!startup_errors.is_empty()
                        && diagnostic
                            .split_once(':')
                            .is_some_and(|(index, _)| index.parse::<usize>().is_ok())))
            {
                let sanitized = diagnostic
                    .replace(&token, "[redacted]")
                    .replace(&writer, "[redacted]");
                startup_errors.push(sanitized.chars().take(256).collect::<String>());
            }
        }
        anyhow::bail!(
            "management listener did not start: {}",
            startup_errors.join(" | ")
        );
    })
    .await
    .with_context(|| {
        format!(
            "timed out waiting for management: {}",
            startup_errors.join(" | ")
        )
    })??;
    assert_eq!(
        request(address, Method::GET, "/api/ddns/tasks", None)
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = request(address, Method::GET, "/api/ddns/tasks", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!std::str::from_utf8(&body)?.contains("fixture-ddns-"));
    let body: Value = serde_json::from_slice(&body)?;
    assert_eq!(body[0]["name"], "home");
    assert_eq!(body[0]["recordCount"], 2);
    assert_eq!(body[0]["recordsReferenceStun"], true);
    assert_eq!(body[1]["recordsReferenceStun"], false);

    let saved_task_path = "/api/ddns/tasks/012345abcdef/saved";
    for (path, credential, expected_status) in [
        (saved_task_path, None, StatusCode::UNAUTHORIZED),
        (
            "/api/ddns/tasks/missing/saved",
            Some(token.as_str()),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/ddns/tasks/invalid.key/saved",
            Some(token.as_str()),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, bytes) = request(address, Method::GET, path, credential).await?;
        assert_eq!(status, expected_status);
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    let (status, headers, bytes) =
        request_with_body(address, Method::GET, saved_task_path, Some(&token), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    let home_summary: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        home_summary,
        json!({
            "key":"012345abcdef", "name":"home", "provider":"cloudflare", "group":"", "remark":"",
            "enable":false, "recordCount":2, "interval":0, "forceInterval":3600, "httpTimeout":0,
            "recordsReferenceStun":true,
        })
    );

    let compare_task_path = "/api/ddns/tasks/012345abcdef/saved/compare";
    for (path, credential, expected_status) in [
        (compare_task_path, None, StatusCode::UNAUTHORIZED),
        (
            "/api/ddns/tasks/missing/saved/compare",
            Some(token.as_str()),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/ddns/tasks/invalid.key/saved/compare",
            Some(token.as_str()),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, bytes) = request(address, Method::GET, path, credential).await?;
        assert_eq!(status, expected_status);
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    let (status, headers, bytes) =
        request_with_body(address, Method::GET, compare_task_path, Some(&token), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"activeTask":true,"pendingChanges":{
            "name":false,"provider":false,"group":false,"remark":false,"enable":false,
            "interval":false,"forceInterval":false,"httpTimeout":false,"recordCount":false,
        }})
    );

    let saved_tasks_path = "/api/ddns/tasks-saved";
    assert_eq!(
        request(address, Method::GET, saved_tasks_path, None)
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let oversized_query = format!("offset={}1", "0".repeat(1024));
    let oversized_search = format!("q={}", "a".repeat(65));
    for query in [
        "limit=0",
        "limit=101",
        "offset=-1",
        "offset=4294967296",
        "limit=1&limit=2",
        "q=home&q=lab",
        "q=%00",
        "unknown=fixture-ddns-query",
        oversized_search.as_str(),
        oversized_query.as_str(),
    ] {
        let path = format!("{saved_tasks_path}?{query}");
        let (status, bytes) = request(address, Method::GET, &path, Some(&token)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "query {query}");
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-query"));
    }
    let (status, headers, bytes) = request_with_body(
        address,
        Method::GET,
        "/api/ddns/tasks-saved?limit=1",
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"items":[home_summary], "offset":0, "limit":1, "total":2, "omitted":0})
    );
    let (status, bytes) = request(
        address,
        Method::GET,
        "/api/ddns/tasks-saved?limit=1&q=HOME",
        Some(&token),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"items":[home_summary], "offset":0, "limit":1, "total":1, "omitted":0})
    );
    let (status, bytes) = request(
        address,
        Method::GET,
        "/api/ddns/tasks-saved?q=fixture-ddns-secret",
        Some(&token),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"items":[], "offset":0, "limit":50, "total":0, "omitted":0})
    );

    let records_path = "/api/ddns/tasks/012345abcdef/records";
    assert_eq!(
        request(address, Method::GET, records_path, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    for (path, expected_status) in [
        ("/api/ddns/tasks/missing/records", StatusCode::NOT_FOUND),
        (
            "/api/ddns/tasks/invalid.key/records",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request(address, Method::GET, path, Some(&token)).await?.0,
            expected_status
        );
    }
    let (status, records) = request(address, Method::GET, records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!std::str::from_utf8(&records)?.contains("fixture-ddns-"));
    let active_records = json!([
        {"key":"112345abcdef","enable":false,"zone":"example.test","sub":"@","typ":"A","ttl":0,"group":"old"},
        {"key":"312345abcdef","enable":false,"zone":"example.test","sub":"lab","typ":"A","ttl":120,"group":"leave-me"}
    ]);
    assert_eq!(serde_json::from_slice::<Value>(&records)?, active_records);
    let saved_records_path = "/api/ddns/tasks/012345abcdef/saved/records";
    for (path, credential, expected_status) in [
        (saved_records_path, None, StatusCode::UNAUTHORIZED),
        (
            "/api/ddns/tasks/missing/saved/records",
            Some(token.as_str()),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/ddns/tasks/invalid.key/saved/records",
            Some(token.as_str()),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, bytes) = request(address, Method::GET, path, credential).await?;
        assert_eq!(status, expected_status);
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    let (status, headers, records) =
        request_with_body(address, Method::GET, saved_records_path, Some(&token), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(serde_json::from_slice::<Value>(&records)?, active_records);

    let compare_records_path = "/api/ddns/tasks/012345abcdef/saved/records/compare";
    for (path, credential, expected_status) in [
        (compare_records_path, None, StatusCode::UNAUTHORIZED),
        (
            "/api/ddns/tasks/missing/saved/records/compare",
            Some(token.as_str()),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/ddns/tasks/invalid.key/saved/records/compare",
            Some(token.as_str()),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, bytes) = request(address, Method::GET, path, credential).await?;
        assert_eq!(status, expected_status);
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    let (status, headers, difference) = request_with_body(
        address,
        Method::GET,
        compare_records_path,
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&difference)?,
        json!({"activeTask":true,"added":[],"removed":[],"changed":[],"orderChanged":false})
    );

    let (status, empty_records) = request(
        address,
        Method::GET,
        "/api/ddns/tasks/212345abcdef/records",
        Some(&writer),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&empty_records)?, json!([]));
    assert!(store.versions("ddns")?.is_empty());

    assert_eq!(
        request_with_body(
            address,
            Method::POST,
            "/api/ddns/tasks",
            Some(&token),
            Some(r#"{"name":"Reader draft","provider":"cloudflare"}"#),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, providers) =
        request(address, Method::GET, "/api/ddns/providers", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let providers: Vec<Value> = serde_json::from_slice(&providers)?;
    assert!(
        providers
            .iter()
            .any(|item| item["name"] == "cloudflare" && item["available"] == true)
    );
    let (_, settings) = request(address, Method::GET, "/api/ddns/settings", Some(&token)).await?;
    assert_eq!(serde_json::from_slice::<Value>(&settings)?["enable"], false);

    let settings_compare_path = "/api/ddns/settings/compare";
    assert_eq!(
        request(address, Method::GET, settings_compare_path, None)
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let initial_settings = json!({"enable":false,"deleteRemote":false});
    let original_raw = store.load_raw("ddns")?;
    let (status, headers, body) = request_with_body(
        address,
        Method::GET,
        settings_compare_path,
        Some(&token),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"active":initial_settings,"saved":initial_settings,"pendingChanges":initial_settings})
    );
    assert_eq!(store.load_raw("ddns")?, original_raw);
    assert!(store.versions("ddns")?.is_empty());

    let path = "/api/ddns/settings";
    let payload = Some(r#"{"enable":true,"deleteRemote":true}"#);
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(token.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (status, headers, _) =
            request_with_body(address, Method::PUT, path, token, payload).await?;
        assert_eq!(status, expected);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
    }
    let (status, _, error) = request_with_body(
        address,
        Method::PUT,
        path,
        Some(&writer),
        Some(r#"{"enable":true,"unexpected":"fixture-ddns-input"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!std::str::from_utf8(&error)?.contains("fixture-ddns-input"));
    assert_eq!(
        serde_json::from_slice::<Value>(&store.load_raw("ddns")?.context("configuration")?)?,
        original
    );
    assert!(store.versions("ddns")?.is_empty());

    let (status, headers, body) =
        request_with_body(address, Method::PUT, path, Some(&writer), payload).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"enable":true,"deleteRemote":true})
    );
    let (status, saved) = request(address, Method::GET, path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&saved)?,
        serde_json::from_slice::<Value>(&body)?
    );
    let staged_settings = store.load_raw("ddns")?.context("saved configuration")?;
    let config: Value = serde_json::from_slice(&staged_settings)?;
    assert_eq!(config["tasks"], original["tasks"]);
    let (status, body) = request(address, Method::GET, settings_compare_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({
            "active":initial_settings,
            "saved":{"enable":true,"deleteRemote":true},
            "pendingChanges":{"enable":true,"deleteRemote":true},
        })
    );
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(staged_settings.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), 1);
    let global: Value =
        serde_json::from_slice(&store.load_raw("ferrumgate")?.context("global settings")?)?;
    assert_eq!(global["restrictOutbound"], true);

    let (status, headers, _) =
        request_with_body(address, Method::PUT, path, Some(&writer), payload).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("ddns")?.len(), 1);

    let task_path = "/api/ddns/tasks/012345abcdef/enable";
    let enable = Some(r#"{"enable":true}"#);
    let (status, _, _) =
        request_with_body(address, Method::PUT, task_path, Some(&token), enable).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = request_with_body(
        address,
        Method::PUT,
        "/api/ddns/tasks/missing/enable",
        Some(&writer),
        enable,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(store.versions("ddns")?.len(), 1);

    let (status, headers, body) =
        request_with_body(address, Method::PUT, task_path, Some(&writer), enable).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    let mut expected = config;
    expected["tasks"][0]["enable"] = true.into();
    let actual: Value = serde_json::from_slice(
        &store
            .load_raw("ddns")?
            .context("staged task configuration")?,
    )?;
    assert_eq!(actual, expected);
    let (status, tasks) = request(address, Method::GET, "/api/ddns/tasks", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&tasks)?[0]["enable"], false);

    let (status, headers, _) =
        request_with_body(address, Method::PUT, task_path, Some(&writer), enable).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("ddns")?.len(), 2);

    let group_path = "/api/ddns/tasks-group";
    let group = Some(r#"{"keys":["012345abcdef","212345abcdef"],"group":"  ops  "}"#);
    let (status, _, _) =
        request_with_body(address, Method::PUT, group_path, Some(&token), group).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = request_with_body(
        address,
        Method::PUT,
        group_path,
        Some(&writer),
        Some(r#"{"keys":["012345abcdef","missing"],"group":"ops"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let oversized = json!({"keys":["012345abcdef"],"group":"组".repeat(65)}).to_string();
    let (status, _, _) = request_with_body(
        address,
        Method::PUT,
        group_path,
        Some(&writer),
        Some(&oversized),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(store.versions("ddns")?.len(), 2);
    let untouched: Value =
        serde_json::from_slice(&store.load_raw("ddns")?.context("unmodified task groups")?)?;
    assert_eq!(untouched, expected);

    let (status, headers, body) =
        request_with_body(address, Method::PUT, group_path, Some(&writer), group).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    for task in expected["tasks"].as_array_mut().context("expected tasks")? {
        task["group"] = "ops".into();
    }
    let grouped: Value =
        serde_json::from_slice(&store.load_raw("ddns")?.context("saved task groups")?)?;
    assert_eq!(grouped, expected);
    let (status, tasks) = request(address, Method::GET, "/api/ddns/tasks", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!std::str::from_utf8(&tasks)?.contains("fixture-ddns-"));
    let tasks: Vec<Value> = serde_json::from_slice(&tasks)?;
    assert_eq!(tasks.len(), 2);
    assert!(
        tasks
            .iter()
            .all(|task| task["group"] == "ops" && task["enable"] == false)
    );

    let (status, headers, _) =
        request_with_body(address, Method::PUT, group_path, Some(&writer), group).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("ddns")?.len(), 3);

    let order_path = "/api/ddns/tasks-order";
    let order = Some(r#"{"keys":["212345abcdef","012345abcdef"]}"#);
    let raw = store.load_raw("ddns")?;
    for (credential, payload, expected_status) in [
        (None, order, StatusCode::UNAUTHORIZED),
        (Some(token.as_str()), order, StatusCode::FORBIDDEN),
        (
            Some(writer.as_str()),
            Some(r#"{"keys":["012345abcdef","012345abcdef"]}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Some(r#"{"keys":["012345abcdef","fixture-ddns-unknown"]}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Some(r#"{"keys":["012345abcdef"]}"#),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, headers, body) =
            request_with_body(address, Method::PUT, order_path, credential, payload).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&body)?.contains("fixture-ddns-"));
    }
    assert_eq!(store.load_raw("ddns")?, raw);
    assert_eq!(store.versions("ddns")?.len(), 3);

    let (status, headers, body) =
        request_with_body(address, Method::PUT, order_path, Some(&writer), order).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    expected["tasks"] = json!([expected["tasks"][1], expected["tasks"][0]]);
    let ordered: Value =
        serde_json::from_slice(&store.load_raw("ddns")?.context("saved task order")?)?;
    assert_eq!(ordered, expected);
    let (status, tasks) = request(address, Method::GET, "/api/ddns/tasks", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let tasks: Vec<Value> = serde_json::from_slice(&tasks)?;
    assert_eq!(tasks[0]["key"], "012345abcdef");
    assert_eq!(tasks[1]["key"], "212345abcdef");

    let (status, headers, _) =
        request_with_body(address, Method::PUT, order_path, Some(&writer), order).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("ddns")?.len(), 4);

    let metadata_path = "/api/ddns/tasks/012345abcdef/metadata";
    let metadata = Some(r#"{"name":" 家庭网关 ","remark":" 备用接入 "}"#);
    let guarded_metadata = json!({
        "name":" 家庭网关 ","remark":" 备用接入 ",
        "expected":{"name":home_summary["name"],"remark":home_summary["remark"]},
    })
    .to_string();
    let oversized = json!({"name":"家".repeat(129),"remark":""}).to_string();
    let oversized_remark = json!({"name":"家","remark":"注".repeat(513)}).to_string();
    let oversized_expected =
        json!({"name":"改名","expected":{"name":"home","remark":"注".repeat(513)}}).to_string();
    let oversized_body = " ".repeat(8193);
    let raw = store.load_raw("ddns")?;
    for (path, credential, payload, expected_status) in [
        (metadata_path, None, metadata, StatusCode::UNAUTHORIZED),
        (
            metadata_path,
            Some(token.as_str()),
            metadata,
            StatusCode::FORBIDDEN,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(r#"{"name":"改名","remark":"","enable":false}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(r#"{"name":"改\u0000名","remark":""}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some("{}"),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(r#"{"name":null,"remark":"note"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(r#"{"name":"改名","expected":null}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(r#"{"name":"改名","expected":{"name":"home"}}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(r#"{"name":"改名","expected":["home",""]}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(
                r#"{"name":"改名","expected":{"name":"home","name":"fixture-ddns-duplicate","remark":""}}"#,
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(
                r#"{"name":"改名","expected":{"name":"home","remark":"","token":"fixture-ddns-private"}}"#,
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(oversized.as_str()),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(oversized_remark.as_str()),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(oversized_expected.as_str()),
            StatusCode::BAD_REQUEST,
        ),
        (
            metadata_path,
            Some(writer.as_str()),
            Some(oversized_body.as_str()),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "/api/ddns/tasks/missing/metadata",
            Some(writer.as_str()),
            metadata,
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, headers, body) =
            request_with_body(address, Method::PUT, path, credential, payload).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&body)?.contains("fixture-ddns-"));
    }
    assert_eq!(store.load_raw("ddns")?, raw);
    assert_eq!(store.versions("ddns")?.len(), 4);

    let (status, headers, body) = request_with_body(
        address,
        Method::PUT,
        metadata_path,
        Some(&writer),
        Some(&guarded_metadata),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    expected["tasks"][1]["name"] = "家庭网关".into();
    expected["tasks"][1]["remark"] = "备用接入".into();
    let saved = store.load_raw("ddns")?.context("saved task metadata")?;
    assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected);
    for stale in [
        guarded_metadata.as_str(),
        r#"{"remark":"fixture-ddns-overwrite","expected":{"name":"家庭网关","remark":"旧备注"}}"#,
    ] {
        let (status, headers, error) = request_with_body(
            address,
            Method::PUT,
            metadata_path,
            Some(&writer),
            Some(stale),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&error)?.contains("fixture-ddns-"));
    }
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(saved.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 5);
    let (status, tasks) = request(address, Method::GET, "/api/ddns/tasks", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let tasks: Vec<Value> = serde_json::from_slice(&tasks)?;
    assert_eq!(tasks[0]["name"], "home");
    assert_eq!(tasks[0]["enable"], false);
    assert!(tasks[0].get("remark").is_none());
    let (status, bytes) = request(address, Method::GET, saved_task_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let saved_task: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(saved_task["name"], "家庭网关");
    assert_eq!(saved_task["remark"], "备用接入");
    let (status, bytes) = request(
        address,
        Method::GET,
        "/api/ddns/tasks-saved?q=%20%E5%AE%B6%E5%BA%AD%20",
        Some(&token),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"items":[saved_task], "offset":0, "limit":50, "total":1, "omitted":0})
    );
    let (status, bytes) = request(address, Method::GET, compare_task_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"activeTask":true,"pendingChanges":{
            "name":true,"provider":false,"group":false,"remark":true,"enable":true,
            "interval":false,"forceInterval":false,"httpTimeout":false,"recordCount":false,
        }})
    );

    let (status, headers, _) =
        request_with_body(address, Method::PUT, metadata_path, Some(&writer), metadata).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("ddns")?.len(), 5);
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(saved.as_slice()));

    let layout_path = "/api/ddns/tasks/012345abcdef/records-layout";
    let layout =
        Some(r#"{"keys":["312345abcdef","112345abcdef"],"groups":{"112345abcdef":"  家庭  "}}"#);
    let oversized_group = json!({
        "keys": ["312345abcdef", "112345abcdef"],
        "groups": {"112345abcdef": "组".repeat(65)},
    })
    .to_string();
    for (credential, payload, expected_status) in [
        (None, layout, StatusCode::UNAUTHORIZED),
        (Some(token.as_str()), layout, StatusCode::FORBIDDEN),
        (
            Some(writer.as_str()),
            Some(r#"{"keys":["112345abcdef","112345abcdef"]}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Some(r#"{"keys":["312345abcdef"]}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Some(r#"{"keys":["312345abcdef","112345abcdef"],"groups":{"missing":"ops"}}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Some(oversized_group.as_str()),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            Some(
                r#"{"keys":["312345abcdef","112345abcdef"],"groups":{"112345abcdef":"ops\u0000team"}}"#,
            ),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, headers, body) =
            request_with_body(address, Method::PUT, layout_path, credential, payload).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&body)?.contains("fixture-ddns-"));
    }
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(saved.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 5);

    let (status, headers, body) =
        request_with_body(address, Method::PUT, layout_path, Some(&writer), layout).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    let records = expected["tasks"][1]["records"]
        .as_array_mut()
        .context("expected records")?;
    records.swap(0, 1);
    records[1]["group"] = "家庭".into();
    let layout_saved = store.load_raw("ddns")?.context("saved record layout")?;
    assert_eq!(serde_json::from_slice::<Value>(&layout_saved)?, expected);

    let (status, headers, _) =
        request_with_body(address, Method::PUT, layout_path, Some(&writer), layout).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("ddns")?.len(), 6);
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(layout_saved.as_slice())
    );

    let record_path = "/api/ddns/tasks/012345abcdef/records/112345abcdef/enable";
    let record_enable = Some(r#"{"enable":true}"#);
    let oversized_body = " ".repeat(4097);
    for (path, credential, payload, expected_status) in [
        (record_path, None, record_enable, StatusCode::UNAUTHORIZED),
        (
            record_path,
            Some(token.as_str()),
            record_enable,
            StatusCode::FORBIDDEN,
        ),
        (
            record_path,
            Some(writer.as_str()),
            Some(r#"{"enable":true,"value":"new"}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            record_path,
            Some(writer.as_str()),
            Some(r#"{"enable":true,"expected":null}"#),
            StatusCode::BAD_REQUEST,
        ),
        (
            record_path,
            Some(writer.as_str()),
            Some(oversized_body.as_str()),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "/api/ddns/tasks/012345abcdef/records/missing/enable",
            Some(writer.as_str()),
            record_enable,
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, headers, body) =
            request_with_body(address, Method::PUT, path, credential, payload).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&body)?.contains("fixture-ddns-"));
    }
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(layout_saved.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), 6);

    let (status, headers, body) = request_with_body(
        address,
        Method::PUT,
        record_path,
        Some(&writer),
        record_enable,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    expected["tasks"][1]["records"][1]["enable"] = true.into();
    let enabled = store.load_raw("ddns")?.context("saved record activation")?;
    assert_eq!(serde_json::from_slice::<Value>(&enabled)?, expected);

    let (status, headers, _) = request_with_body(
        address,
        Method::PUT,
        record_path,
        Some(&writer),
        record_enable,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(enabled.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 7);
    let (status, records) = request(address, Method::GET, records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&records)?, active_records);
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(enabled.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 7);

    let draft = r#"{"key":"desk-draft","zone":" example.test. ","sub":" DesK ","typ":"AAAA","value":"2001:db8::17","ttl":60,"group":" racks "}"#;
    let oversized_draft = " ".repeat(8 * 1024 + 1);
    for (credential, payload, expected_status) in [
        (None, draft, StatusCode::UNAUTHORIZED),
        (Some(token.as_str()), draft, StatusCode::FORBIDDEN),
        (
            Some(writer.as_str()),
            r#"{"zone":"example.test","enable":true}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"zone":"example.test","sub":"bad/path"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"zone":"example.test","key":"112345abcdef"}"#,
            StatusCode::CONFLICT,
        ),
        (
            Some(writer.as_str()),
            oversized_draft.as_str(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let (status, headers, bytes) = request_with_body(
            address,
            Method::POST,
            records_path,
            credential,
            Some(payload),
        )
        .await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(enabled.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 7);

    let (status, headers, bytes) = request_with_body(
        address,
        Method::POST,
        records_path,
        Some(&writer),
        Some(draft),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"key":"desk-draft"})
    );
    expected["tasks"][1]["records"]
        .as_array_mut()
        .context("records")?
        .push(json!({
            "key":"desk-draft", "enable":false, "zone":"example.test", "sub":"desk", "typ":"AAAA",
            "value":"2001:db8::17", "ttl":60, "line":"", "remark":"", "group":"racks"
        }));
    let drafted = store.load_raw("ddns")?.context("saved record draft")?;
    assert_eq!(serde_json::from_slice::<Value>(&drafted)?, expected);
    assert_eq!(store.versions("ddns")?.len(), 8);

    let (status, headers, bytes) = request_with_body(
        address,
        Method::POST,
        records_path,
        Some(&writer),
        Some(draft),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"key":"desk-draft"})
    );
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(drafted.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 8);
    let (status, records) = request(address, Method::GET, records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&records)?, active_records);
    let saved_layout = vec![
        json!({"key":"312345abcdef","enable":false,"zone":"example.test","sub":"lab","typ":"A","ttl":120,"group":"leave-me"}),
        json!({"key":"112345abcdef","enable":true,"zone":"example.test","sub":"@","typ":"A","ttl":0,"group":"家庭"}),
    ];
    let mut with_draft = saved_layout.clone();
    with_draft.push(json!({
        "key":"desk-draft","enable":false,"zone":"example.test","sub":"desk","typ":"AAAA","ttl":60,"group":"racks",
    }));
    let (status, records) = request(address, Method::GET, saved_records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Vec<Value>>(&records)?, with_draft);
    let (status, difference) =
        request(address, Method::GET, compare_records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&difference)?,
        json!({"activeTask":true,"added":["desk-draft"],"removed":[],"changed":["112345abcdef"],"orderChanged":true})
    );
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(drafted.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 8);

    let (status, headers, bytes) = request_with_body(
        address,
        Method::POST,
        "/api/ddns/tasks/212345abcdef/records",
        Some(&writer),
        Some(r#"{"zone":"example.test","value":"{STUN_fixture-ddns-draft_IP}"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let response: Value = serde_json::from_slice(&bytes)?;
    let key = response["key"].as_str().context("generated record key")?;
    assert_eq!(key.len(), 12);
    assert!(
        key.bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert_eq!(response, json!({"key":key}));
    expected["tasks"][0]["records"] = json!([{
        "key":key, "enable":false, "zone":"example.test", "sub":"@", "typ":"A",
        "value":"{STUN_fixture-ddns-draft_IP}", "ttl":0, "line":"", "remark":"", "group":""
    }]);
    let saved = store.load_raw("ddns")?.context("generated-key draft")?;
    assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected);
    assert_eq!(store.versions("ddns")?.len(), 9);

    let (status, bytes) = request(
        address,
        Method::GET,
        "/api/ddns/tasks/212345abcdef/saved",
        Some(&token),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?["recordsReferenceStun"],
        true
    );

    let metadata_path = "/api/ddns/tasks/212345abcdef/metadata";
    let mut previous = saved;
    for (payload, field, value, revision_count) in [
        (r#"{"name":"  Home lab  "}"#, "name", "Home lab", 10),
        (
            r#"{"remark":"  Secondary uplink  ","expected":{"name":" Home lab ","remark":" "}}"#,
            "remark",
            "Secondary uplink",
            11,
        ),
        (r#"{"remark":" "}"#, "remark", "", 12),
    ] {
        let (status, headers, bytes) = request_with_body(
            address,
            Method::PUT,
            metadata_path,
            Some(&writer),
            Some(payload),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["x-ferrumgate-activation"], "restart");
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes)?,
            json!({"ok": true})
        );
        expected["tasks"][0][field] = json!(value);
        let current = store
            .load_raw("ddns")?
            .context("partially saved task metadata")?;
        assert_eq!(serde_json::from_slice::<Value>(&current)?, expected);
        let revisions = store.versions("ddns")?;
        assert_eq!(revisions.len(), revision_count);
        assert_eq!(store.read_version("ddns", &revisions[0].id)?, previous);
        previous = current;
    }

    let (status, headers, _) = request_with_body(
        address,
        Method::PUT,
        metadata_path,
        Some(&writer),
        Some(r#"{"name":"Home lab"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.versions("ddns")?.len(), 12);
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(previous.as_slice())
    );
    let (status, bytes) = request(address, Method::GET, "/api/ddns/tasks", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let tasks: Vec<Value> = serde_json::from_slice(&bytes)?;
    let active_lab = tasks
        .iter()
        .find(|task| task["key"] == "212345abcdef")
        .context("active lab task")?;
    assert_eq!(active_lab["name"], "lab");
    assert_eq!(active_lab["enable"], false);
    assert_eq!(active_lab["recordsReferenceStun"], false);

    let draft_path = format!("{records_path}/desk-draft");
    let enabled_path = format!("{records_path}/112345abcdef");
    let missing_path = format!("{records_path}/missing");
    for (path, credential, expected_status) in [
        (draft_path.as_str(), None, StatusCode::UNAUTHORIZED),
        (
            draft_path.as_str(),
            Some(token.as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            enabled_path.as_str(),
            Some(writer.as_str()),
            StatusCode::CONFLICT,
        ),
        (
            missing_path.as_str(),
            Some(writer.as_str()),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, headers, bytes) =
            request_with_body(address, Method::DELETE, path, credential, None).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(previous.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), 12);

    let (status, headers, bytes) =
        request_with_body(address, Method::DELETE, &draft_path, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"removed":1})
    );
    expected["tasks"][1]["records"]
        .as_array_mut()
        .context("saved records")?
        .retain(|record| record["key"] != "desk-draft");
    let removed = store.load_raw("ddns")?.context("saved record deletion")?;
    assert_eq!(serde_json::from_slice::<Value>(&removed)?, expected);
    let revisions = store.versions("ddns")?;
    assert_eq!(revisions.len(), 13);
    assert_eq!(store.read_version("ddns", &revisions[0].id)?, previous);

    let (status, headers, _) =
        request_with_body(address, Method::DELETE, &draft_path, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(removed.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 13);
    let (status, records) = request(address, Method::GET, records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&records)?, active_records);
    let (status, records) = request(address, Method::GET, saved_records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Vec<Value>>(&records)?,
        saved_layout
    );

    let tasks_path = "/api/ddns/tasks";
    let task_draft = r#"{"key":"spare","name":" Backup DNS ","provider":" cloudflare ","group":" Lab ","remark":" Awaiting configuration "}"#;
    let oversized_task = " ".repeat(8 * 1024 + 1);
    for (credential, body, expected_status) in [
        (None, task_draft, StatusCode::UNAUTHORIZED),
        (Some(token.as_str()), task_draft, StatusCode::FORBIDDEN),
        (
            Some(writer.as_str()),
            r#"{"name":"DNS","provider":"cloudflare","enable":true}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"name":"DNS","provider":"cloudflare","credentials":{"secret":"fixture-extra-secret"}}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"name":"DNS","provider":"cloudflare","ipv4":{"command":"fixture-command"}}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"name":"DNS","provider":"cloudflare","webhook":{"url":"https://fixture.test"}}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"name":"DNS","provider":"unknown"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"key":"012345abcdef","name":"DNS","provider":"cloudflare"}"#,
            StatusCode::CONFLICT,
        ),
        (
            Some(writer.as_str()),
            oversized_task.as_str(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let (status, headers, bytes) =
            request_with_body(address, Method::POST, tasks_path, credential, Some(body)).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-"));
    }
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(removed.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 13);

    let (status, headers, bytes) = request_with_body(
        address,
        Method::POST,
        tasks_path,
        Some(&writer),
        Some(task_draft),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"key":"spare"})
    );
    expected["tasks"]
        .as_array_mut()
        .context("saved tasks")?
        .push(json!({
            "key":"spare", "enable":false, "provider":"cloudflare",
            "name":"Backup DNS", "group":"Lab", "remark":"Awaiting configuration",
        }));
    let drafted = store.load_raw("ddns")?.context("saved task draft")?;
    assert_eq!(serde_json::from_slice::<Value>(&drafted)?, expected);
    let revisions = store.versions("ddns")?;
    assert_eq!(revisions.len(), 14);
    assert_eq!(store.read_version("ddns", &revisions[0].id)?, removed);

    let (status, headers, bytes) = request_with_body(
        address,
        Method::POST,
        tasks_path,
        Some(&writer),
        Some(task_draft),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"key":"spare"})
    );
    assert_eq!(
        request_with_body(
            address,
            Method::PUT,
            "/api/ddns/tasks/spare/enable",
            Some(&writer),
            Some(r#"{"enable":true}"#)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(drafted.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 14);
    let (status, bytes) = request(address, Method::GET, tasks_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let active: Vec<Value> = serde_json::from_slice(&bytes)?;
    assert!(active.iter().all(|task| task["key"] != "spare"));
    let saved_spare_path = "/api/ddns/tasks/spare/saved";
    let (status, bytes) = request(address, Method::GET, saved_spare_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let spare_summary: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        spare_summary,
        json!({
            "key":"spare", "name":"Backup DNS", "provider":"cloudflare", "group":"Lab",
            "remark":"Awaiting configuration", "enable":false, "recordCount":0,
            "interval":0, "forceInterval":3600, "httpTimeout":0,
            "recordsReferenceStun":false,
        })
    );
    let (status, bytes) = request(
        address,
        Method::GET,
        "/api/ddns/tasks/spare/saved/compare",
        Some(&token),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"activeTask":false,"pendingChanges":null})
    );
    let (status, records) = request(
        address,
        Method::GET,
        "/api/ddns/tasks/spare/saved/records",
        Some(&token),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&records)?, json!([]));
    let (status, difference) = request(
        address,
        Method::GET,
        "/api/ddns/tasks/spare/saved/records/compare",
        Some(&token),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&difference)?,
        json!({"activeTask":false,"added":[],"removed":[],"changed":[],"orderChanged":false})
    );
    let last_page = "/api/ddns/tasks-saved?offset=2";
    let (status, bytes) = request(address, Method::GET, last_page, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"items":[spare_summary], "offset":2, "limit":50, "total":3, "omitted":0})
    );

    let spare_path = "/api/ddns/tasks/spare";
    for (path, credential, expected_status) in [
        (spare_path, None, StatusCode::UNAUTHORIZED),
        (spare_path, Some(token.as_str()), StatusCode::FORBIDDEN),
        (
            "/api/ddns/tasks/212345abcdef",
            Some(writer.as_str()),
            StatusCode::CONFLICT,
        ),
        (
            "/api/ddns/tasks/012345abcdef",
            Some(writer.as_str()),
            StatusCode::CONFLICT,
        ),
        (
            "/api/ddns/tasks/missing",
            Some(writer.as_str()),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, headers, bytes) =
            request_with_body(address, Method::DELETE, path, credential, None).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(drafted.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), 14);

    let (status, headers, bytes) =
        request_with_body(address, Method::DELETE, spare_path, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"removed":1})
    );
    let expected_tasks = expected["tasks"].as_array_mut().context("saved tasks")?;
    expected_tasks.retain(|task| task["key"] != "spare");
    let without_spare = store.load_raw("ddns")?.context("saved task deletion")?;
    assert_eq!(serde_json::from_slice::<Value>(&without_spare)?, expected);
    let revisions = store.versions("ddns")?;
    assert_eq!(revisions.len(), 15);
    assert_eq!(store.read_version("ddns", &revisions[0].id)?, drafted);
    assert_eq!(
        request(address, Method::GET, saved_spare_path, Some(&token))
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, bytes) = request(address, Method::GET, last_page, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"items":[], "offset":2, "limit":50, "total":2, "omitted":0})
    );

    let (status, headers, _) =
        request_with_body(address, Method::DELETE, spare_path, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(without_spare.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), 15);
    let (status, bytes) = request(address, Method::GET, tasks_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Vec<Value>>(&bytes)?, active);

    let (status, headers, _) = request_with_body(
        address,
        Method::PUT,
        path,
        Some(&writer),
        Some(r#"{"enable":false,"deleteRemote":true}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let (status, body) = request(address, Method::GET, settings_compare_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({
            "active":initial_settings,
            "saved":{"enable":false,"deleteRemote":true},
            "pendingChanges":{"enable":false,"deleteRemote":true},
        })
    );
    assert_eq!(store.versions("ddns")?.len(), 16);

    let before_group = store
        .load_raw("ddns")?
        .context("configuration before guarded grouping")?;
    let (status, body) = request(address, Method::GET, saved_task_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let saved_task: Value = serde_json::from_slice(&body)?;
    let guarded_group = json!({
        "keys":["012345abcdef"],"group":" core ",
        "expected":{"name":saved_task["name"],"remark":saved_task["remark"],"group":saved_task["group"]},
    })
    .to_string();
    for (credential, payload, expected_status) in [
        (
            token.as_str(),
            guarded_group.as_str(),
            StatusCode::FORBIDDEN,
        ),
        (
            writer.as_str(),
            r#"{"keys":["012345abcdef","212345abcdef"],"group":"core","expected":{"name":"家庭网关","remark":"备用接入","group":"ops"}}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            writer.as_str(),
            r#"{"keys":["012345abcdef","012345abcdef"],"group":"core","expected":{"name":"家庭网关","remark":"备用接入","group":"ops"}}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            writer.as_str(),
            r#"{"keys":["012345abcdef"],"group":"core","expected":{"name":"家庭网关","remark":"备用接入"}}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            writer.as_str(),
            r#"{"keys":["012345abcdef"],"group":"core","expected":{"name":"家庭网关","remark":"备用接入","group":"fixture-ddns-stale"}}"#,
            StatusCode::CONFLICT,
        ),
    ] {
        let (status, headers, bytes) = request_with_body(
            address,
            Method::PUT,
            group_path,
            Some(credential),
            Some(payload),
        )
        .await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-ddns-"));
    }
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(before_group.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), 16);

    let (status, headers, bytes) = request_with_body(
        address,
        Method::PUT,
        group_path,
        Some(&writer),
        Some(&guarded_group),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(serde_json::from_slice::<Value>(&bytes)?, json!({"ok":true}));
    let mut expected_grouped: Value = serde_json::from_slice(&before_group)?;
    let saved_home = expected_grouped["tasks"]
        .as_array_mut()
        .context("saved tasks")?
        .iter_mut()
        .find(|task| task["key"] == "012345abcdef")
        .context("saved home task")?;
    saved_home["group"] = "core".into();
    let after_group = store.load_raw("ddns")?.context("guarded grouping result")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&after_group)?,
        expected_grouped
    );
    let revisions = store.versions("ddns")?;
    assert_eq!(revisions.len(), 17);
    assert_eq!(store.read_version("ddns", &revisions[0].id)?, before_group);

    let (status, headers, _) = request_with_body(
        address,
        Method::PUT,
        group_path,
        Some(&writer),
        Some(&guarded_group),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(after_group.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), 17);

    let mut expected_active = active;
    let active_home = expected_active
        .iter_mut()
        .find(|task| task["key"] == "012345abcdef")
        .context("current home task")?;
    active_home["group"] = "core".into();
    let (status, bytes) = request(address, Method::GET, tasks_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Vec<Value>>(&bytes)?,
        expected_active
    );

    let credentials_path = "/api/ddns/tasks/012345abcdef/credentials";
    let credentials =
        r#"{"provider":"cloudflare","credentials":{"secret":"fixture-replacement"}} "#;
    for (bearer, body, expected) in [
        (&token, credentials, StatusCode::FORBIDDEN),
        (
            &writer,
            r#"{"provider":"route53","credentials":{"secret":"fixture-replacement"}}"#,
            StatusCode::CONFLICT,
        ),
        (
            &writer,
            r#"{"provider":"cloudflare","credentials":{"secret":" ******** "}}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, _, bytes) = request_with_body(
            address,
            Method::PUT,
            credentials_path,
            Some(bearer),
            Some(body),
        )
        .await?;
        assert_eq!(status, expected);
        assert!(!String::from_utf8_lossy(&bytes).contains("fixture-replacement"));
    }
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(after_group.as_slice())
    );
    let (status, headers, bytes) = request_with_body(
        address,
        Method::PUT,
        credentials_path,
        Some(&writer),
        Some(credentials),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{bytes:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&bytes)?, json!({"ok":true}));
    let (_, headers, _) = request_with_body(
        address,
        Method::PUT,
        credentials_path,
        Some(&writer),
        Some(credentials),
    )
    .await?;
    assert!(!headers.contains_key("x-ferrumgate-activation"));

    let record_path = "/api/ddns/tasks/012345abcdef/records/312345abcdef";
    let (status, headers, bytes) = request_with_body(
        address,
        Method::PUT,
        record_path,
        Some(&writer),
        Some(r#"{"zone":"example.test","sub":"updated","ttl":300,"value":"192.0.2.1"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{bytes:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&bytes)?, json!({"ok":true}));
    let document: Value =
        serde_json::from_slice(&store.load_raw("ddns")?.context("staged edits")?)?;
    let home = document["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["key"] == "012345abcdef")
        .context("home")?;
    assert_eq!(home["credentials"]["secret"], "fixture-replacement");
    let record = home["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == "312345abcdef")
        .context("updated record")?;
    assert_eq!(record["value"], "192.0.2.1");
    assert_eq!(store.versions("ddns")?.len(), 19);

    let timing_path = "/api/ddns/tasks/012345abcdef/timing";
    let timing = r#"{"expected":{"interval":0,"forceInterval":0,"httpTimeout":0},"timing":{"interval":120,"forceInterval":600,"httpTimeout":15}}"#;
    let (status, _, _) = request_with_body(
        address,
        Method::PUT,
        timing_path,
        Some(&token),
        Some(timing),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let saved: Value =
        serde_json::from_slice(&store.load_raw("ddns")?.context("staged timing baseline")?)?;
    let current = saved["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["key"] == "012345abcdef")
        .context("timing baseline task")?;
    let (status, summary) = request(address, Method::GET, saved_task_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let summary: Value = serde_json::from_slice(&summary)?;
    let field = |name: &str| summary[name].as_u64().expect("saved timing option");
    let timing = json!({
        "expected":{"interval":field("interval"),"forceInterval":field("forceInterval"),"httpTimeout":field("httpTimeout")},
        "timing":{"interval":120,"forceInterval":600,"httpTimeout":15}
    });
    let body = timing.to_string();
    let (status, headers, bytes) = request_with_body(
        address,
        Method::PUT,
        timing_path,
        Some(&writer),
        Some(&body),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{bytes:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    let (status, headers, _) = request_with_body(
        address,
        Method::PUT,
        timing_path,
        Some(&writer),
        Some(&body),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    let mut stale = timing;
    stale["timing"]["interval"] = json!(160);
    let (status, _, _) = request_with_body(
        address,
        Method::PUT,
        timing_path,
        Some(&writer),
        Some(&stale.to_string()),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    let latest: Value =
        serde_json::from_slice(&store.load_raw("ddns")?.context("staged timing edit")?)?;
    let edited = latest["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["key"] == "012345abcdef")
        .context("timing result task")?;
    assert_eq!(edited["interval"], 120);
    assert_eq!(edited["forceInterval"], 600);
    assert_eq!(edited["httpTimeout"], 15);
    assert_eq!(edited["credentials"], current["credentials"]);
    assert_eq!(edited["records"], current["records"]);

    let ttl_path = format!("{record_path}/ttl");
    let (status, saved_records) =
        request(address, Method::GET, saved_records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let records: Vec<Value> = serde_json::from_slice(&saved_records)?;
    let expected = records
        .iter()
        .find(|record| record["key"] == "312345abcdef")
        .context("saved record for a TTL edit")?;
    assert_eq!(expected["ttl"], 300);
    assert!(expected.get("value").is_none());
    let before = store
        .load_raw("ddns")?
        .context("TTL baseline configuration")?;
    let (_, active_before) = request(address, Method::GET, records_path, Some(&token)).await?;
    let versions_before = store.versions("ddns")?.len();
    let body = json!({"expected":expected,"ttl":0}).to_string();
    assert_eq!(
        request_with_body(address, Method::PUT, &ttl_path, Some(&token), Some(&body))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    let mut stale = expected.clone();
    stale["sub"] = json!("stale-owner");
    let stale = json!({"expected":stale,"ttl":0}).to_string();
    assert_eq!(
        request_with_body(address, Method::PUT, &ttl_path, Some(&writer), Some(&stale))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(before.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), versions_before);

    let (status, headers, result) =
        request_with_body(address, Method::PUT, &ttl_path, Some(&writer), Some(&body)).await?;
    assert_eq!(status, StatusCode::OK, "{result:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&result)?,
        json!({"ok":true})
    );
    let mut expected_document: Value = serde_json::from_slice(&before)?;
    let updated_record = expected_document["tasks"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|task| task["key"] == "012345abcdef")
        .context("saved task")?["records"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|record| record["key"] == "312345abcdef")
        .context("saved record")?;
    updated_record["ttl"] = json!(0);
    let after = store.load_raw("ddns")?.context("TTL configuration")?;
    assert_eq!(serde_json::from_slice::<Value>(&after)?, expected_document);
    assert_eq!(store.versions("ddns")?.len(), versions_before + 1);
    let (_, active_after) = request(address, Method::GET, records_path, Some(&token)).await?;
    assert_eq!(active_after, active_before);

    assert_eq!(
        request_with_body(address, Method::PUT, &ttl_path, Some(&writer), Some(&body))
            .await?
            .0,
        StatusCode::CONFLICT,
        "stale metadata is rejected even when the requested TTL is already saved"
    );
    let mut current_record = expected.clone();
    current_record["ttl"] = json!(0);
    let body = json!({"expected":current_record,"ttl":0}).to_string();
    let (status, headers, _) =
        request_with_body(address, Method::PUT, &ttl_path, Some(&writer), Some(&body)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(after.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), versions_before + 1);

    let enable_path = format!("{record_path}/enable-conditional");
    for missing_expected in [r#"{"enable":true}"#, r#"{"enable":true,"expected":null}"#] {
        let (status, headers, _) = request_with_body(
            address,
            Method::PUT,
            &enable_path,
            Some(&writer),
            Some(missing_expected),
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
    }
    let (status, inventory) =
        request(address, Method::GET, saved_records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let inventory: Vec<Value> = serde_json::from_slice(&inventory)?;
    let observed = inventory
        .into_iter()
        .find(|record| record["key"] == "312345abcdef")
        .context("saved record for conditional activation")?;
    assert_eq!(observed["enable"], false);
    let activation = json!({"expected":observed,"enable":true}).to_string();
    let mut stale = observed.clone();
    stale["group"] = json!("stale group");
    let stale = json!({"expected":stale,"enable":true}).to_string();
    let versions_before = store.versions("ddns")?.len();
    for (credential, body, status) in [
        (None, &activation, StatusCode::UNAUTHORIZED),
        (Some(token.as_str()), &activation, StatusCode::FORBIDDEN),
        (Some(writer.as_str()), &stale, StatusCode::CONFLICT),
    ] {
        let (actual, headers, response) =
            request_with_body(address, Method::PUT, &enable_path, credential, Some(body)).await?;
        assert_eq!(actual, status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert!(!std::str::from_utf8(&response)?.contains("fixture-ddns-"));
    }
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(after.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), versions_before);

    let (status, headers, response) = request_with_body(
        address,
        Method::PUT,
        &enable_path,
        Some(&writer),
        Some(&activation),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{response:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&response)?,
        json!({"ok":true})
    );
    expected_document["tasks"]
        .as_array_mut()
        .context("saved tasks")?
        .iter_mut()
        .find(|task| task["key"] == "012345abcdef")
        .context("saved task")?["records"]
        .as_array_mut()
        .context("saved records")?
        .iter_mut()
        .find(|record| record["key"] == "312345abcdef")
        .context("saved record")?["enable"] = json!(true);
    let after_enable = store.load_raw("ddns")?.context("conditional activation")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&after_enable)?,
        expected_document
    );
    assert_eq!(
        request(address, Method::GET, records_path, Some(&token))
            .await?
            .1,
        active_before
    );
    assert_eq!(
        request_with_body(
            address,
            Method::PUT,
            &enable_path,
            Some(&writer),
            Some(&activation)
        )
        .await?
        .0,
        StatusCode::CONFLICT,
        "stale metadata is rejected even when the requested state is already saved"
    );
    let mut observed = observed;
    observed["enable"] = json!(true);
    let activation = json!({"expected":observed,"enable":true}).to_string();
    let (status, headers, _) = request_with_body(
        address,
        Method::PUT,
        &enable_path,
        Some(&writer),
        Some(&activation),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(after_enable.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), versions_before + 1);

    let group_path = format!("{record_path}/group");
    let group = json!({"expected": observed, "group": " 家庭网络 "}).to_string();
    let malformed = json!({"expected": observed, "group": "bad\n"}).to_string();
    let oversized = json!({"expected": observed, "group": "组".repeat(65)}).to_string();
    let versions_before = store.versions("ddns")?.len();
    for (credential, body, expected_status) in [
        (None, group.as_str(), StatusCode::UNAUTHORIZED),
        (Some(token.as_str()), group.as_str(), StatusCode::FORBIDDEN),
        (
            Some(writer.as_str()),
            malformed.as_str(),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            oversized.as_str(),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer.as_str()),
            r#"{"group":"ops"}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, headers, _) =
            request_with_body(address, Method::PUT, &group_path, credential, Some(body)).await?;
        assert_eq!(status, expected_status);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
    }
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(after_enable.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), versions_before);

    let (status, headers, result) = request_with_body(
        address,
        Method::PUT,
        &group_path,
        Some(&writer),
        Some(&group),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{result:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&result)?,
        json!({"ok": true})
    );
    let record = expected_document["tasks"]
        .as_array_mut()
        .context("saved tasks")?
        .iter_mut()
        .find(|task| task["key"] == "012345abcdef")
        .context("saved task")?["records"]
        .as_array_mut()
        .context("saved records")?
        .iter_mut()
        .find(|record| record["key"] == "312345abcdef")
        .context("saved record")?;
    record["group"] = json!("家庭网络");
    let after_group = store.load_raw("ddns")?.context("conditional grouping")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&after_group)?,
        expected_document
    );
    assert_eq!(
        request(address, Method::GET, records_path, Some(&token))
            .await?
            .1,
        active_before
    );

    // A stale retry must conflict even when its requested group is already saved.
    assert_eq!(
        request_with_body(
            address,
            Method::PUT,
            &group_path,
            Some(&writer),
            Some(&group)
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    let (status, saved) = request(address, Method::GET, saved_records_path, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let saved: Vec<Value> = serde_json::from_slice(&saved)?;
    let observed = saved
        .iter()
        .find(|record| record["key"] == "312345abcdef")
        .context("regrouped record")?;
    assert_eq!(observed["group"], "家庭网络");
    let unchanged = json!({"expected": observed, "group": "家庭网络"}).to_string();
    let (status, headers, _) = request_with_body(
        address,
        Method::PUT,
        &group_path,
        Some(&writer),
        Some(&unchanged),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(after_group.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), versions_before + 1);

    check_conditional_credentials(address, &store, &token, &writer).await?;
    check_conditional_task_activation(address, &store, &token, &writer).await?;
    child.kill().await?;
    Ok(())
}

async fn check_conditional_task_activation(
    address: SocketAddr,
    store: &ConfigStore,
    reader: &str,
    writer: &str,
) -> Result<()> {
    const FIRST: &str = "/api/ddns/tasks/012345abcdef/enable-conditional";
    const SECOND: &str = "/api/ddns/tasks/212345abcdef/enable-conditional";
    const CREDENTIALS: &str = "/api/ddns/tasks/012345abcdef/credentials/conditional";
    let mut saved: Value = serde_json::from_slice(
        &store
            .load_raw("ddns")?
            .context("saved DDNS configuration")?,
    )?;
    let index = saved["tasks"]
        .as_array()
        .context("saved tasks")?
        .iter()
        .position(|task| task["key"] == "012345abcdef")
        .context("observed task")?;
    saved["tasks"][index]["enable"] = false.into();
    store.save("ddns", &saved)?;

    let inspect = |path| async move {
        let (status, headers, body) =
            request_with_body(address, Method::GET, path, Some(reader), None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let observed: Value = serde_json::from_slice(&body)?;
        assert_eq!(observed["revision"].as_str().unwrap().len(), 43);
        Ok::<_, anyhow::Error>(observed)
    };
    let put = |path, auth, body: Value| async move {
        request_with_body(address, Method::PUT, path, auth, Some(&body.to_string())).await
    };
    let active_before = request(address, Method::GET, "/api/ddns/tasks", Some(reader)).await?;
    let raw = store.load_raw("ddns")?;
    let history = store.versions("ddns")?.len();
    assert_eq!(
        request(address, Method::GET, FIRST, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let observed = inspect(FIRST).await?;
    assert_eq!(
        observed,
        json!({"enable":false,"canEnable":true,"revision":observed["revision"]})
    );
    let request_body = json!({"enable":true,"revision":observed["revision"]});
    for (path, auth, body, expected) in [
        (FIRST, None, request_body.clone(), StatusCode::UNAUTHORIZED),
        (
            FIRST,
            Some(reader),
            request_body.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            FIRST,
            Some(writer),
            json!({"enable":true}),
            StatusCode::BAD_REQUEST,
        ),
        (
            SECOND,
            Some(writer),
            request_body.clone(),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            FIRST,
            Some(writer),
            json!({"enable":true,"revision":inspect(CREDENTIALS).await?["revision"]}),
            StatusCode::PRECONDITION_FAILED,
        ),
    ] {
        let (actual, headers, _) = put(path, auth, body).await?;
        assert_eq!(actual, expected, "{path}");
        assert!(!headers.contains_key("x-ferrumgate-activation"));
    }
    assert_eq!(store.load_raw("ddns")?, raw);
    assert_eq!(store.versions("ddns")?.len(), history);

    // The public metadata stays the same, but a credential changed after review.
    saved["tasks"][index]["credentials"]["secret"] = "********".into();
    store.save("ddns", &saved)?;
    let invalid_raw = store.load_raw("ddns")?;
    let invalid_history = store.versions("ddns")?.len();
    assert_eq!(
        put(FIRST, Some(writer), request_body).await?.0,
        StatusCode::PRECONDITION_FAILED
    );
    let invalid = inspect(FIRST).await?;
    assert_eq!(invalid["canEnable"], false);
    assert_eq!(
        put(
            FIRST,
            Some(writer),
            json!({"enable":true,"revision":invalid["revision"]})
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(store.load_raw("ddns")?, invalid_raw);
    assert_eq!(store.versions("ddns")?.len(), invalid_history);

    saved["tasks"][index]["credentials"]["secret"] = "fixture-activation-secret".into();
    store.save("ddns", &saved)?;
    let revision = inspect(FIRST).await?["revision"].clone();
    let enable = json!({"enable":true,"revision":revision});
    let (status, headers, body) = put(FIRST, Some(writer), enable.clone()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"enable":true})
    );
    saved["tasks"][index]["enable"] = true.into();
    let enabled_raw = store.load_raw("ddns")?.context("enabled config")?;
    assert_eq!(serde_json::from_slice::<Value>(&enabled_raw)?, saved);
    assert_eq!(
        request(address, Method::GET, "/api/ddns/tasks", Some(reader)).await?,
        active_before
    );
    assert_eq!(
        put(FIRST, Some(writer), enable).await?.0,
        StatusCode::PRECONDITION_FAILED
    );

    let observed = inspect(FIRST).await?;
    assert_eq!(observed["enable"], true);
    let history = store.versions("ddns")?.len();
    let (status, headers, _) = put(
        FIRST,
        Some(writer),
        json!({"enable":true,"revision":observed["revision"]}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(enabled_raw.as_slice())
    );
    assert_eq!(store.versions("ddns")?.len(), history);

    let (status, headers, _) = put(
        FIRST,
        Some(writer),
        json!({"enable":false,"revision":observed["revision"]}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(inspect(FIRST).await?["enable"], false);
    Ok(())
}

async fn check_conditional_credentials(
    address: SocketAddr,
    store: &ConfigStore,
    reader: &str,
    writer: &str,
) -> Result<()> {
    const FIRST: &str = "/api/ddns/tasks/012345abcdef/credentials/conditional";
    const SECOND: &str = "/api/ddns/tasks/212345abcdef/credentials/conditional";
    let mut document: Value = serde_json::from_slice(
        &store
            .load_raw("ddns")?
            .context("saved DDNS configuration")?,
    )?;
    for task in document["tasks"]
        .as_array_mut()
        .context("saved DDNS tasks")?
    {
        task["enable"] = false.into();
    }
    store.save("ddns", &document)?;
    let get_revision = |path| async move {
        let (status, headers, body) =
            request_with_body(address, Method::GET, path, Some(reader), None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let observed: Value = serde_json::from_slice(&body)?;
        assert_eq!(observed.as_object().unwrap().len(), 2);
        assert_eq!(observed["provider"], "cloudflare");
        let revision = observed["revision"].as_str().context("DDNS revision")?;
        assert_eq!(revision.len(), 43);
        Ok::<_, anyhow::Error>(revision.to_owned())
    };
    assert_eq!(
        request(address, Method::GET, FIRST, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let revision = get_revision(FIRST).await?;
    let active = request(address, Method::GET, "/api/ddns/tasks", Some(reader)).await?;
    assert_eq!(active.0, StatusCode::OK);
    let mut body = json!({
        "revision": revision,
        "replacement": {
            "provider": "cloudflare", "credentials": {"secret": "fixture-conditional-secret"}
        },
    });
    let put = |path, credential, body: String| async move {
        let (status, headers, bytes) =
            request_with_body(address, Method::PUT, path, credential, Some(&body)).await?;
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-conditional-secret"));
        Ok::<_, anyhow::Error>((status, headers, bytes))
    };
    let before = store.load_raw("ddns")?;
    let history_before = store.versions("ddns")?.len();
    for (path, credential, expected) in [
        (FIRST, None, StatusCode::UNAUTHORIZED),
        (FIRST, Some(reader), StatusCode::FORBIDDEN),
        (SECOND, Some(writer), StatusCode::PRECONDITION_FAILED),
    ] {
        let (status, headers, _) = put(path, credential, body.to_string()).await?;
        assert_eq!(status, expected);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
    }
    assert_eq!(store.load_raw("ddns")?, before);
    assert_eq!(store.versions("ddns")?.len(), history_before);

    // Edit only a secret while keeping the provider and public metadata intact.
    let tasks = document["tasks"]
        .as_array_mut()
        .context("saved DDNS tasks")?;
    let first_index = tasks
        .iter()
        .position(|task| task["key"] == "012345abcdef")
        .context("observed DDNS task")?;
    tasks[first_index]["credentials"]["secret"] = "fixture-other-editor-secret".into();
    store.save("ddns", &document)?;
    let drifted = store.load_raw("ddns")?;
    let history_drifted = store.versions("ddns")?.len();
    let (status, headers, _) = put(FIRST, Some(writer), body.to_string()).await?;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ddns")?, drifted);
    assert_eq!(store.versions("ddns")?.len(), history_drifted);

    body["revision"] = get_revision(FIRST).await?.into();
    let (status, headers, result) = put(FIRST, Some(writer), body.to_string()).await?;
    assert_eq!(status, StatusCode::OK, "{result:?}");
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&result)?,
        json!({"ok":true})
    );
    document["tasks"][first_index]["credentials"] =
        json!({"id":"", "secret":"fixture-conditional-secret", "extra":{}});
    let saved = store.load_raw("ddns")?.context("staged credentials")?;
    assert_eq!(serde_json::from_slice::<Value>(&saved)?, document);
    assert_eq!(
        request(address, Method::GET, "/api/ddns/tasks", Some(reader)).await?,
        active
    );

    body["revision"] = get_revision(FIRST).await?.into();
    let (status, headers, _) = put(FIRST, Some(writer), body.to_string()).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(store.load_raw("ddns")?.as_deref(), Some(saved.as_slice()));
    assert_eq!(store.versions("ddns")?.len(), history_drifted + 1);

    document["tasks"][first_index]["enable"] = true.into();
    store.save("ddns", &document)?;
    assert_eq!(
        request(address, Method::GET, FIRST, Some(reader)).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        put(FIRST, Some(writer), body.to_string()).await?.0,
        StatusCode::CONFLICT
    );
    Ok(())
}
