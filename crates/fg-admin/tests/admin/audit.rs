use anyhow::Context;
use fg_admin::{AuditLog, Category, Entry};
use fg_auth::{AccountManager, token::TokenManager};

use super::*;

const JSON: (&str, &str) = ("content-type", "application/json");
const PASSWORD: &str = "fixture-password";

fn prepare_accounts(store: Arc<ConfigStore>, readonly: bool) -> Result<Arc<AccountManager>> {
    let mut account = json!({
        "username":"operator",
        "passwordHash":bcrypt::hash(PASSWORD, 4)?,
        "sessionSecret":"fixture-session-secret-for-tests-only",
    });
    if readonly {
        account["users"] = json!([{
            "username":"viewer",
            "passwordHash":bcrypt::hash("fixture-viewer-password", 4)?,
            "role":"readonly"
        }]);
    }
    store.save("account", &account)?;
    let (accounts, _) = AccountManager::open(store.clone(), None)?;
    Ok(Arc::new(accounts))
}

fn credentials(username: &str, password: &str) -> String {
    json!({"username": username, "password": password}).to_string()
}

fn session_cookie(headers: &HeaderMap) -> Result<String> {
    let cookie = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|cookie| cookie.to_str().ok())
        .find(|cookie| cookie.starts_with("gately_token="))
        .expect("session cookie");
    Ok(cookie
        .split_once(';')
        .expect("cookie attributes")
        .0
        .to_owned())
}

fn audited_router(
    store: Arc<ConfigStore>,
    accounts: Arc<AccountManager>,
    audit: Arc<AuditLog>,
    tokens: Option<Arc<TokenManager>>,
) -> Result<Router> {
    let registry = Registry::new(&["ddns"]);
    let enabled = registry.resolve_enabled(&[], false);
    let mut router = ApiRouter::default()
        .with_modules(registry, enabled)
        .with_audit(audit);
    if let Some(tokens) = tokens.as_ref() {
        router = router.with_token_authentication(tokens.clone());
    }
    let mut router = router.with_accounts(accounts, "", false)?;
    if let Some(tokens) = tokens {
        router = router.with_token_management(tokens);
    }
    let router = router.route(
        Method::GET,
        "/api/ddns/rules/export",
        "Export rules",
        || async { Json(json!([1, 2, 3])) },
    );
    attach_collection(router, store)
}

#[tokio::test]
async fn audit_records_logins_changes_and_sensitive_reads_without_bodies() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(&dir.path().join("config"))?;
    store.save("ddns", &vec![rule("audited", "audited rule")])?;
    let accounts = prepare_accounts(store.clone(), false)?;
    let audit = AuditLog::open(store.dir())?;
    let server = Server::start(audited_router(
        store.clone(),
        accounts,
        audit.clone(),
        None,
    )?)
    .await?;

    assert_eq!(
        server
            .call(
                "POST",
                "/api/login",
                &[JSON],
                credentials("operator", "wrong-password")
            )
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (_, headers, _) = server
        .call(
            "POST",
            "/api/login",
            &[JSON],
            credentials("operator", PASSWORD),
        )
        .await?;
    let cookie = session_cookie(&headers)?;
    let auth = [("cookie", cookie.as_str())];
    let edit = [JSON, auth[0]];

    // A plain read is not audited.
    assert_eq!(
        server
            .call("GET", "/api/ddns/rules", &auth, Body::empty())
            .await?
            .0,
        StatusCode::OK
    );
    // A change and a sensitive read are.
    assert_eq!(
        server
            .call(
                "PUT",
                "/api/ddns/rules/audited",
                &edit,
                r#"{"name":"renamed","secret":"fixture-request-secret"}"#
            )
            .await?
            .0,
        StatusCode::OK
    );
    assert_eq!(
        server
            .call("GET", "/api/ddns/rules/export", &auth, Body::empty())
            .await?
            .0,
        StatusCode::OK
    );
    audit.flush();

    // No request bodies, credentials or secrets reach the audit file.
    let log = fs::read_to_string(store.dir().join("audit.log"))?;
    for forbidden in ["wrong-password", PASSWORD, "fixture-request-secret"] {
        assert!(!log.contains(forbidden), "audit leaked {forbidden}");
    }
    assert!(log.contains("\"actor\":\"operator\""));

    let (_, headers, logins) = server
        .call("GET", "/api/audit?category=login", &auth, Body::empty())
        .await?;
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(logins["total"], 2);
    let entries = logins["entries"].as_array().unwrap();
    assert_eq!(entries[0]["status"], 200, "newest entry is the success");
    assert_eq!(entries[0]["detail"], Value::Null);
    assert_eq!(entries[1]["status"], 401);
    assert_eq!(entries[1]["detail"], "login.invalid-credentials");
    for entry in entries {
        assert_eq!(entry["actor"], "operator");
        assert_eq!(entry["category"], "login");
        assert!(entry["path"].as_str().unwrap().starts_with("/api/login"));
    }

    let (_, _, changes) = server
        .call("GET", "/api/audit?category=change", &auth, Body::empty())
        .await?;
    assert_eq!(changes["total"], 1);
    let change = &changes["entries"][0];
    assert_eq!(change["path"], "/api/ddns/rules/audited");
    assert_eq!(change["method"], "PUT");
    assert_eq!(change["module"], "ddns");
    assert_eq!(change["status"], 200);

    let (_, _, access) = server
        .call("GET", "/api/audit?category=access", &auth, Body::empty())
        .await?;
    assert_eq!(access["total"], 1);
    assert_eq!(access["entries"][0]["path"], "/api/ddns/rules/export");

    let (_, _, missing) = server
        .call("GET", "/api/audit?q=nothing-matches", &auth, Body::empty())
        .await?;
    assert_eq!(missing["total"], 0);
    assert_eq!(missing["entries"].as_array().unwrap().len(), 0);
    for query in [
        "category=bogus",
        "limit=1001",
        "from=2026",
        "statusClass=200",
        "statusClass=",
        "statusClass=2xx&statusClass=4xx",
    ] {
        assert_eq!(
            server
                .call("GET", &format!("/api/audit?{query}"), &auth, Body::empty())
                .await?
                .0,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn audit_anchor_ignores_new_matching_appends_and_rejects_eviction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    let accounts = prepare_accounts(store.clone(), false)?;
    let fixture = |sequence: u8| Entry {
        // Appends sharing the exact clock timestamp must not shift anchored pages.
        time: "2026-12-02T00:00:01Z".into(),
        actor: "anchored-operator".into(),
        ip: "127.0.0.1".parse().unwrap(),
        via: None,
        category: Category::Change,
        module: "fixture".into(),
        method: "POST".into(),
        path: format!("/api/fixture/{sequence:02}"),
        status: 503,
        detail: String::new(),
    };
    let line_bytes = (serde_json::to_vec(&fixture(0))?.len() + 1) as u64;
    let audit = AuditLog::open_with(store.dir(), line_bytes * 2)?;
    for sequence in 0..5 {
        audit.record(fixture(sequence));
    }
    audit.flush();
    let admin = accounts
        .login("operator", PASSWORD)?
        .context("administrator session")?;
    let cookie = format!("gately_token={}", admin.token);
    let auth = [("cookie", cookie.as_str())];
    let router = ApiRouter::default()
        .with_audit(audit.clone())
        .with_accounts(accounts, "", false)?
        .finish();
    let document = router.document();
    let operation = &document["paths"]["/api/audit"]["get"];
    let anchor_parameter = operation["parameters"]
        .as_array()
        .context("OpenAPI audit parameters")?
        .iter()
        .find(|parameter| parameter["name"] == "anchor")
        .context("OpenAPI audit anchor parameter")?;
    assert_eq!(anchor_parameter["in"], "query");
    assert_eq!(anchor_parameter["required"], false);
    assert!(operation["responses"]["409"].is_object());
    let server = Server::start(router.router).await?;
    let filters = "/api/audit?category=change&method=POST&statusClass=5xx&module=fixture&limit=2&q=anchored-operator&to=2026-12-02T00%3A00%3A01Z";
    let (status, _, latest) = server
        .call(
            "GET",
            &format!("{filters}&anchor=latest"),
            &auth,
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(latest["entries"][0]["path"], "/api/fixture/04");
    assert_eq!(latest["entries"][1]["path"], "/api/fixture/03");
    assert_eq!(latest["total"], 5);
    let anchor = latest["pageAnchor"].as_str().context("page anchor token")?;
    assert_eq!(anchor.len(), 128);

    for sequence in 5..7 {
        audit.record(fixture(sequence));
    }
    audit.flush();
    let (status, _, legacy) = server
        .call("GET", &format!("{filters}&offset=2"), &auth, Body::empty())
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy["total"], 7);
    assert!(legacy.get("pageAnchor").is_none());
    assert_eq!(legacy["entries"][0]["path"], "/api/fixture/04");

    for (offset, expected) in [
        (2, &["/api/fixture/02", "/api/fixture/01"][..]),
        (4, &["/api/fixture/00"][..]),
        (0, &["/api/fixture/04", "/api/fixture/03"][..]),
    ] {
        let (status, _, page) = server
            .call(
                "GET",
                &format!("{filters}&offset={offset}&anchor={anchor}"),
                &auth,
                Body::empty(),
            )
            .await?;
        assert_eq!(status, StatusCode::OK, "offset {offset}");
        assert_eq!(page["total"], 5);
        assert_eq!(page["pageAnchor"], anchor);
        let paths = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["path"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(paths, expected, "offset {offset}");
    }

    for invalid in [
        "?anchor=latest&offset=1".to_owned(),
        "?anchor=%20".to_owned(),
        format!("?anchor={}", "AB".repeat(64)),
        "?anchor=latest&anchor=latest".to_owned(),
    ] {
        assert_eq!(
            server
                .call("GET", &format!("/api/audit{invalid}"), &auth, Body::empty())
                .await?
                .0,
            StatusCode::BAD_REQUEST,
            "{invalid}"
        );
    }
    for unavailable in [
        format!("{filters}&offset=2&anchor={}", "0".repeat(128)),
        format!("/api/audit?method=GET&anchor={anchor}"),
        format!(
            "{}&anchor={anchor}",
            filters.replace("q=anchored-operator", "q=anchored")
        ),
        format!("{}&anchor={anchor}", filters.replace("&module=fixture", "")),
    ] {
        assert_eq!(
            server
                .call("GET", &unavailable, &auth, Body::empty())
                .await?
                .0,
            StatusCode::CONFLICT,
            "{unavailable}"
        );
    }

    // A byte-identical replacement boundary cannot revive the original page.
    audit.record(fixture(4));
    audit.flush();
    let anchored = format!("{filters}&offset=2&anchor={anchor}");
    assert_eq!(
        server.call("GET", &anchored, &auth, Body::empty()).await?.0,
        StatusCode::CONFLICT
    );
    for sequence in 8..24 {
        audit.record(fixture(sequence));
    }
    audit.flush();
    assert_eq!(
        server.call("GET", &anchored, &auth, Body::empty()).await?.0,
        StatusCode::CONFLICT
    );
    Ok(())
}

#[tokio::test]
async fn audit_offsets_cross_rotated_files_after_all_filters() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    let accounts = prepare_accounts(store.clone(), true)?;
    let fixture = |sequence: u8| Entry {
        time: format!("2026-12-02T00:00:{sequence:02}Z"),
        actor: if sequence == 6 {
            "skip-sample"
        } else {
            "page-sample"
        }
        .into(),
        ip: "127.0.0.1".parse().unwrap(),
        via: None,
        category: if sequence == 4 {
            Category::Access
        } else {
            Category::Change
        },
        module: if matches!(sequence, 1 | 3 | 7) {
            "fixture"
        } else {
            "another"
        }
        .into(),
        method: ["GET", "GET", "PUT", "GET", "GET", "PUT", "FOO", "GET"][usize::from(sequence)]
            .into(),
        path: format!("/api/fixture/{sequence:02}"),
        status: [101, 204, 501, 503, 303, 401, 999, 504][usize::from(sequence)],
        detail: format!("page-{sequence:02}"),
    };
    let line_bytes = (serde_json::to_vec(&fixture(0))?.len() + 1) as u64;
    // The writer rotates after the third equal-length line exceeds this cap.
    let audit = AuditLog::open_with(store.dir(), line_bytes * 2)?;
    for sequence in 0..8 {
        let entry = fixture(sequence);
        assert_eq!((serde_json::to_vec(&entry)?.len() + 1) as u64, line_bytes);
        audit.record(entry);
    }
    audit.flush();
    assert!(store.dir().join("audit.log.2").is_file());
    assert_eq!(audit.failed(), 0);
    let admin = accounts
        .login("operator", PASSWORD)?
        .context("administrator session")?;
    let viewer = accounts
        .login("viewer", "fixture-viewer-password")?
        .context("read-only session")?;
    let admin_cookie = format!("gately_token={}", admin.token);
    let viewer_cookie = format!("gately_token={}", viewer.token);
    let router = ApiRouter::default()
        .with_audit(audit)
        .with_accounts(accounts, "", false)?
        .finish();
    let document = router.document();
    let offset = document["paths"]["/api/audit"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|parameter| parameter["name"] == "offset")
        .context("OpenAPI audit offset parameter")?;
    assert_eq!(offset["in"], "query");
    assert_eq!(offset["required"], false);
    assert_eq!(offset["schema"]["type"], "integer");
    assert_eq!(offset["schema"]["minimum"].as_f64(), Some(0.0));
    let status_class = document["paths"]["/api/audit"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|parameter| parameter["name"] == "statusClass")
        .context("OpenAPI audit statusClass parameter")?;
    assert_eq!(status_class["in"], "query");
    assert_eq!(status_class["required"], false);
    assert_eq!(
        status_class["schema"]["enum"],
        json!(["1xx", "2xx", "3xx", "4xx", "5xx", "unknown"])
    );
    let method = document["paths"]["/api/audit"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|parameter| parameter["name"] == "method")
        .context("OpenAPI audit method parameter")?;
    assert_eq!(method["in"], "query");
    assert_eq!(method["required"], false);
    assert_eq!(
        method["schema"]["enum"],
        json!([
            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT",
            "unknown"
        ])
    );
    let module = document["paths"]["/api/audit"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|parameter| parameter["name"] == "module")
        .context("OpenAPI audit module parameter")?;
    assert_eq!(module["in"], "query");
    assert_eq!(module["required"], false);
    assert_eq!(module["schema"]["type"], "string");
    assert_eq!(module["schema"]["maxLength"], 64);
    let server = Server::start(router.router).await?;
    let filters = "/api/audit?category=change&q=PAGE-sample&from=2026-12-02T00%3A00%3A01Z&to=2026-12-02T00%3A00%3A07Z&limit=2";
    let auth = [("cookie", admin_cookie.as_str())];
    let last_offset = format!("&offset={}", usize::MAX);
    for (suffix, expected) in [
        ("", &["page-07", "page-05"][..]),
        ("&offset=0", &["page-07", "page-05"][..]),
        ("&offset=2", &["page-03", "page-02"][..]),
        ("&offset=4", &["page-01"][..]),
        ("&offset=5", &[][..]),
        (last_offset.as_str(), &[][..]),
    ] {
        let (status, _, page) = server
            .call("GET", &format!("{filters}{suffix}"), &auth, Body::empty())
            .await?;
        assert_eq!(status, StatusCode::OK, "{suffix}");
        assert_eq!(page["total"], 5, "{suffix}");
        let details = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["detail"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(details, expected, "{suffix}");
    }
    for (status_class, offset, total, expected) in [
        ("5xx", 0, 3, &["page-07", "page-03"][..]),
        ("5xx", 2, 3, &["page-02"][..]),
        ("4xx", 0, 1, &["page-05"][..]),
        ("2xx", 0, 1, &["page-01"][..]),
        ("1xx", 0, 0, &[][..]),
        ("3xx", 0, 0, &[][..]),
        ("unknown", 0, 0, &[][..]),
    ] {
        let (status, _, page) = server
            .call(
                "GET",
                &format!("{filters}&statusClass={status_class}&offset={offset}"),
                &auth,
                Body::empty(),
            )
            .await?;
        assert_eq!(status, StatusCode::OK, "{status_class}");
        assert_eq!(page["total"], total, "{status_class}");
        let details = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["detail"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(details, expected, "{status_class}");
    }
    for (class, detail) in [
        ("1xx", "page-00"),
        ("3xx", "page-04"),
        ("unknown", "page-06"),
    ] {
        let (status, _, page) = server
            .call(
                "GET",
                &format!("/api/audit?statusClass={class}"),
                &auth,
                Body::empty(),
            )
            .await?;
        assert_eq!(status, StatusCode::OK, "{class}");
        assert_eq!(page["total"], 1, "{class}");
        assert_eq!(page["entries"][0]["detail"], detail, "{class}");
    }
    for (suffix, total, expected) in [
        ("&method=GET", 3, &["page-07", "page-03"][..]),
        ("&method=GET&offset=2", 3, &["page-01"][..]),
        ("&method=GET&statusClass=5xx&offset=1", 2, &["page-03"][..]),
        ("&method=PUT&statusClass=5xx", 1, &["page-02"][..]),
        ("&method=POST", 0, &[][..]),
        ("&module=fixture", 3, &["page-07", "page-03"][..]),
        ("&module=fixture&offset=2", 3, &["page-01"][..]),
        (
            "&module=fixture&method=GET&statusClass=5xx&offset=1",
            2,
            &["page-03"][..],
        ),
        ("&module=another&statusClass=5xx", 1, &["page-02"][..]),
        ("&module=openapi.json", 0, &[][..]),
    ] {
        let (status, _, page) = server
            .call("GET", &format!("{filters}{suffix}"), &auth, Body::empty())
            .await?;
        assert_eq!(status, StatusCode::OK, "{suffix}");
        assert_eq!(page["total"], total, "{suffix}");
        let details = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["detail"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(details, expected, "{suffix}");
    }
    let (status, _, page) = server
        .call("GET", "/api/audit?method=unknown", &auth, Body::empty())
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["total"], 1);
    assert_eq!(page["entries"][0]["detail"], "page-06");
    let too_long = "a".repeat(65);
    for invalid in [
        "",
        "Fixture",
        "fixture%20",
        "a%2Fb",
        "%E4%B8%AD",
        "fixture&module=another",
        &too_long,
    ] {
        assert_eq!(
            server
                .call(
                    "GET",
                    &format!("/api/audit?module={invalid}"),
                    &auth,
                    Body::empty(),
                )
                .await?
                .0,
            StatusCode::BAD_REQUEST,
            "{invalid}"
        );
    }
    for invalid in ["get", "", "FOO", "GET&method=POST"] {
        assert_eq!(
            server
                .call(
                    "GET",
                    &format!("/api/audit?method={invalid}"),
                    &auth,
                    Body::empty(),
                )
                .await?
                .0,
            StatusCode::BAD_REQUEST,
            "{invalid}",
        );
    }
    for invalid in [
        "-1",
        "1.5",
        "",
        "nope",
        "18446744073709551616",
        "1&offset=2",
    ] {
        assert_eq!(
            server
                .call(
                    "GET",
                    &format!("/api/audit?offset={invalid}"),
                    &auth,
                    Body::empty()
                )
                .await?
                .0,
            StatusCode::BAD_REQUEST,
            "{invalid}",
        );
    }
    assert_eq!(
        server
            .call("GET", "/api/audit?statusClass=5xx", &[], Body::empty())
            .await?
            .0,
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(
        server
            .call(
                "GET",
                "/api/audit?statusClass=5xx",
                &[("cookie", viewer_cookie.as_str())],
                Body::empty()
            )
            .await?
            .0,
        StatusCode::FORBIDDEN,
    );
    Ok(())
}

#[tokio::test]
async fn audit_names_tokens_and_denies_non_administrative_readers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(&dir.path().join("config"))?;
    store.save("ddns", &vec![rule("audited", "audited rule")])?;
    let accounts = prepare_accounts(store.clone(), true)?;
    let tokens = Arc::new(TokenManager::open(
        store.clone(),
        [],
        std::time::Instant::now(),
    )?);
    let audit = AuditLog::open(store.dir())?;
    let server = Server::start(audited_router(
        store.clone(),
        accounts.clone(),
        audit.clone(),
        Some(tokens),
    )?)
    .await?;
    let admin = accounts
        .login("operator", PASSWORD)?
        .expect("administrator session");
    let viewer = accounts
        .login("viewer", "fixture-viewer-password")?
        .expect("read-only session");
    let admin_cookie = format!("gately_token={}", admin.token);
    let viewer_cookie = format!("gately_token={}", viewer.token);
    let admin_auth = [("cookie", admin_cookie.as_str())];

    assert_eq!(
        server
            .call("GET", "/api/audit", &[], Body::empty())
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server
            .call(
                "GET",
                "/api/audit",
                &[("cookie", viewer_cookie.as_str())],
                Body::empty()
            )
            .await?
            .0,
        StatusCode::FORBIDDEN
    );

    let (status, _, issued) = server
        .call(
            "POST",
            "/api/tokens",
            &[JSON, admin_auth[0]],
            r#"{"name":"ops","scopes":["ddns:write"]}"#,
        )
        .await?;
    assert_eq!(status, StatusCode::OK, "create the API token");
    let secret = issued["secret"].as_str().expect("token secret").to_owned();
    let bearer = format!("Bearer {secret}");
    let token_auth = [("authorization", bearer.as_str())];
    assert_eq!(
        server
            .call(
                "PUT",
                "/api/ddns/rules/audited",
                &[JSON, token_auth[0]],
                r#"{"name":"token-edit"}"#
            )
            .await?
            .0,
        StatusCode::OK
    );
    assert_eq!(
        server
            .call(
                "GET",
                "/api/audit?statusClass=2xx",
                &token_auth,
                Body::empty()
            )
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    audit.flush();
    let log = fs::read_to_string(store.dir().join("audit.log"))?;
    assert!(log.contains("\"actor\":\"api-token:ops\""), "token actor");

    let (_, _, matched) = server
        .call(
            "GET",
            "/api/audit?q=api-token:ops",
            &admin_auth,
            Body::empty(),
        )
        .await?;
    assert_eq!(matched["total"], 1);
    assert_eq!(matched["entries"][0]["actor"], "api-token:ops");
    assert_eq!(matched["entries"][0]["path"], "/api/ddns/rules/audited");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn audit_write_failures_never_fail_the_audited_request() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(&dir.path().join("config"))?;
    store.save("ddns", &vec![rule("audited", "audited rule")])?;
    let accounts = prepare_accounts(store.clone(), false)?;
    let audit_dir = dir.path().join("audit-home");
    // A tiny cap forces rotation against the frozen directory later.
    let audit = AuditLog::open_with(&audit_dir, 200)?;
    let server = Server::start(audited_router(
        store.clone(),
        accounts.clone(),
        audit.clone(),
        None,
    )?)
    .await?;
    let session = accounts
        .login("operator", PASSWORD)?
        .expect("administrator session");
    let cookie = format!("gately_token={}", session.token);
    let auth = [("cookie", cookie.as_str())];
    let edit = [JSON, auth[0]];
    assert_eq!(
        server
            .call(
                "PUT",
                "/api/ddns/rules/audited",
                &edit,
                r#"{"name":"first"}"#
            )
            .await?
            .0,
        StatusCode::OK
    );
    audit.flush();
    assert_eq!(audit.failed(), 0);

    let permissions = fs::metadata(&audit_dir)?.permissions();
    fs::set_permissions(&audit_dir, fs::Permissions::from_mode(0o500))?;
    assert_eq!(
        server
            .call(
                "PUT",
                "/api/ddns/rules/audited",
                &edit,
                r#"{"name":"second"}"#
            )
            .await?
            .0,
        StatusCode::OK
    );
    audit.flush();
    assert!(audit.failed() >= 1, "the audit file is unwritable");
    fs::set_permissions(&audit_dir, permissions)?;
    let Loaded::Found(rows) = store.load::<Vec<Rule>>("ddns")? else {
        panic!("persisted collection")
    };
    assert_eq!(
        rows.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(),
        ["second"]
    );
    Ok(())
}
