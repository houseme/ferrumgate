use std::{
    io::{Cursor, Read},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use anyhow::Result;
use axum::http::{HeaderMap, StatusCode, header};
use fg_admin::{
    Admin, ApiRouter, Principal, SystemRoutes,
    publicip::{Family, PublicIpCache},
};
use fg_core::{registry::Registry, settings::Settings};

fn router() -> Admin {
    router_with("/tmp/ferrumgate-config".into(), Settings::default(), |_| {
        Some(Principal::Session { read_only: false })
    })
}

fn router_with(
    config_dir: PathBuf,
    settings: Settings,
    principal: impl Fn(&HeaderMap) -> Option<Principal> + Send + Sync + 'static,
) -> Admin {
    system_routes(config_dir, settings)
        .register(ApiRouter::new(principal))
        .finish()
}

fn system_routes(config_dir: PathBuf, settings: Settings) -> SystemRoutes {
    // AccountManager holds an exclusive .account.lock for its whole
    // lifetime, and tests using this helper run in parallel: give each
    // call its own account directory.
    static ROUTER_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let accounts_dir = std::env::temp_dir().join(format!(
        "fg-admin-system-test-{}-{}",
        std::process::id(),
        ROUTER_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let (accounts, _) =
        fg_auth::AccountManager::open(fg_config::ConfigStore::open(&accounts_dir).unwrap(), None)
            .unwrap();
    let registry = Registry::new(&["webservice", "ssl", "portforward"]);
    let enabled = registry.resolve_enabled(&["portforward".to_owned()], false);
    SystemRoutes {
        config_dir,
        modules: Arc::new((registry, enabled)),
        started_at: std::time::SystemTime::now(),
        settings: Arc::new(settings),
        public_ip: Arc::new(|_| {
            Box::pin(async { Err("测试中不查询".to_owned()) })
                as std::pin::Pin<
                    Box<
                        dyn std::future::Future<
                                Output = std::result::Result<std::net::IpAddr, String>,
                            > + Send,
                    >,
                >
        }),
        probe_head: Arc::new(|_hostport: String, _https: bool| {
            Box::pin(async { Err("测试中不探测".to_owned()) })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, String>> + Send>>
        }),
        clock: None,
        module_selfchecks: None,
        onboarding_store: {
            let dir = tempfile::tempdir().unwrap();
            fg_config::ConfigStore::open(dir.path()).unwrap()
        },
        hold: std::sync::Arc::new(fg_core::apply_hold::ApplyHold::new()),
        admin_listen: "127.0.0.1:16680".parse().unwrap(),
        external_admin_origin: false,
        hops: std::sync::Arc::new(fg_core::access_path::HopRegistry::default()),
        signing_key: std::sync::Arc::new(vec![0u8; 32]),
        accounts: Arc::new(accounts),
    }
}

async fn get(admin: &Admin, path: &str) -> Result<(StatusCode, serde_json::Value)> {
    let (status, _, bytes) = get_raw(admin, path).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

#[tokio::test]
async fn runtime_uptime_survives_an_independent_wall_clock() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut routes = system_routes(directory.path().to_owned(), Settings::default());
    let future_wall_start = SystemTime::now() + Duration::from_secs(3_600);
    routes.started_at = future_wall_start;
    let monotonic_start = Instant::now() - Duration::from_secs(8);
    let router = ApiRouter::new(|_| Some(Principal::Session { read_only: false }));
    let admin = routes
        .register_from_start(
            router,
            monotonic_start,
            fg_admin::ListenerBatchChecks::default(),
        )
        .finish();

    let (status, info) = get(&admin, "/api/status").await?;
    assert_eq!(status, StatusCode::OK);
    let timestamp = info["startedAt"].as_str().expect("RFC 3339 start time");
    assert_eq!(
        time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)?,
        time::OffsetDateTime::from(future_wall_start)
    );
    let first = info["uptimeSeconds"].as_u64().expect("status uptime");
    assert!(first >= 8);

    let (status, report) = get(&admin, "/api/system/diagnostics?preview=1").await?;
    assert_eq!(status, StatusCode::OK);
    let files = report["files"].as_array().expect("diagnostic files");
    let summary = files
        .iter()
        .find(|file| file["name"] == "summary.json")
        .expect("summary file");
    let summary: serde_json::Value =
        serde_json::from_str(summary["content"].as_str().expect("summary JSON"))?;
    assert_eq!(summary["startedAt"].as_str(), Some(timestamp));
    let second = summary["uptimeSeconds"]
        .as_u64()
        .expect("diagnostic uptime");
    assert!(second >= first);

    let (status, _, archive) = get_raw(&admin, "/api/system/diagnostics?preview=0").await?;
    assert_eq!(status, StatusCode::OK);
    let mut archive = zip::ZipArchive::new(Cursor::new(archive))?;
    let exported: serde_json::Value = serde_json::from_reader(archive.by_name("summary.json")?)?;
    assert_eq!(exported["startedAt"].as_str(), Some(timestamp));

    let (status, _, body) = get_raw(&admin, "/api/metrics").await?;
    assert_eq!(status, StatusCode::OK);
    let metric: f64 = std::str::from_utf8(&body)?
        .lines()
        .find_map(|line| line.strip_prefix("ferrumgate_uptime_seconds "))
        .expect("uptime gauge")
        .parse()?;
    assert!(metric >= second as f64);
    Ok(())
}

async fn get_raw(admin: &Admin, path: &str) -> Result<(StatusCode, HeaderMap, hyper::body::Bytes)> {
    get_raw_with_headers(admin, path, &[]).await
}

async fn get_raw_with_headers(
    admin: &Admin,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(StatusCode, HeaderMap, hyper::body::Bytes)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let service = axum::Router::new().merge(admin.router.clone());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            service.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
    });
    let stream = tokio::net::TcpStream::connect(address).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut request = hyper::Request::builder()
        .uri(path)
        .header("host", address.to_string());
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    let request = request.body(http_body_util::Full::new(hyper::body::Bytes::new()))?;
    let response = sender.send_request(request).await?;
    let (parts, body) = response.into_parts();
    let bytes = http_body_util::BodyExt::collect(body).await?.to_bytes();
    server.abort();
    Ok((parts.status, parts.headers, bytes))
}

#[tokio::test]
async fn configuration_history_reports_bounded_metadata_to_administrator_sessions() -> Result<()> {
    use fg_auth::token::{TokenInput, TokenManager};
    use fg_config::{ConfigStore, DEFAULT_HISTORY_KEEP};
    use serde_json::{Value, json};
    use std::time::{Instant, SystemTime};
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};

    const CATALOG: &str = "/api/history";
    const VERSIONS: &str = "/api/history/versions";
    const WEB_VERSIONS: &str = "/api/history/versions?name=webservice";
    const COMPARE: &str = "/api/history/compare";
    const OLD_CONFIG: &[u8] = br#"{
        "removed-fixture":"history-content-fixture",
        "sensitive-private-fixture":{"auth":"old-secret-fixture"},
        "same-fixture":{"a":[1,2],"b":true}
    }"#;
    const CURRENT_CONFIG: &[u8] = br#"{
        "added-fixture":"current-content-fixture",
        "sensitive-private-fixture":{"auth":"new-secret-fixture"},
        "same-fixture":{"b":true,"a":[1,2]}
    }"#;
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    store.enable_history(DEFAULT_HISTORY_KEEP, &["custom-private"]);
    store.write_raw("webservice", OLD_CONFIG)?;
    store.write_raw("webservice", CURRENT_CONFIG)?;
    let original = store.versions("webservice")?.remove(0);
    let comparison = format!("{COMPARE}?name=webservice&version={}", original.id);

    // Add filesystem fixtures to exercise retained data from earlier policies.
    let history = dir.path().join("history");
    for name in ["account", "tokens", "custom-private", "empty-config"] {
        std::fs::create_dir(history.join(name))?;
        if name != "empty-config" {
            std::fs::write(
                history.join(name).join("20000101T000000.000000000Z.json"),
                b"private-fixture",
            )?;
        }
    }
    for second in 0..DEFAULT_HISTORY_KEEP {
        std::fs::write(
            history
                .join("webservice")
                .join(format!("20000101T0000{second:02}.000000000Z.json")),
            b"version-fixture",
        )?;
    }

    let admin_password = "fixture-administrator-password";
    let viewer_password = "fixture-viewer-password";
    store.save(
        "account",
        &json!({
            "username": "operator",
            "passwordHash": bcrypt::hash(admin_password, 4)?,
            "sessionSecret": "fixture-session-key-for-tests-only",
            "users": [{"username": "viewer", "passwordHash": bcrypt::hash(viewer_password, 4)?,
                "role": "readonly"}]
        }),
    )?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let accounts = Arc::new(accounts);
    let admin_cookie = format!(
        "gately_token={}",
        accounts
            .login("operator", admin_password)?
            .expect("admin session")
            .token
    );
    let viewer_cookie = format!(
        "gately_token={}",
        accounts
            .login("viewer", viewer_password)?
            .expect("viewer session")
            .token
    );
    let tokens = Arc::new(TokenManager::open(store.clone(), [], Instant::now())?);
    let (_, token) = tokens.create(
        TokenInput {
            name: "history fixture".into(),
            scopes: vec!["*".into()],
            expires_at: None,
            disabled: false,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let bearer = format!("Bearer {token}");
    let audit = fg_admin::AuditLog::open(store.dir())?;
    let registry = Registry::new(&["webservice"]);
    let enabled = registry.resolve_enabled(&[], false);
    let router = ApiRouter::new(|_| None)
        .with_audit(audit.clone())
        .with_token_authentication(tokens)
        .with_accounts(accounts.clone(), "", false)?;
    let admin = SystemRoutes {
        config_dir: dir.path().into(),
        modules: Arc::new((registry, enabled)),
        started_at: SystemTime::now(),
        settings: Arc::new(Settings::default()),
        public_ip: unreachable_lookup(),
        probe_head: unreachable_head(),
        clock: None,
        module_selfchecks: None,
        onboarding_store: store,
        hold: Arc::new(fg_core::apply_hold::ApplyHold::new()),
        admin_listen: "127.0.0.1:16680".parse()?,
        external_admin_origin: false,
        hops: Arc::new(fg_core::access_path::HopRegistry::default()),
        signing_key: Arc::new(vec![0u8; 32]),
        accounts,
    }
    .register(router)
    .finish();

    for path in [CATALOG, VERSIONS, COMPARE] {
        let document = &admin.document()["paths"][path];
        assert_eq!(document["get"]["x-required-scope"], "!denied");
        assert_eq!(document["get"]["x-token-allowed"], false);
        assert_eq!(document.as_object().unwrap().len(), 1);
    }
    for path in [CATALOG, WEB_VERSIONS, comparison.as_str()] {
        assert_eq!(get_raw(&admin, path).await?.0, StatusCode::UNAUTHORIZED);
        for headers in [
            [("cookie", viewer_cookie.as_str())],
            [("authorization", bearer.as_str())],
        ] {
            assert_eq!(
                get_raw_with_headers(&admin, path, &headers).await?.0,
                StatusCode::FORBIDDEN
            );
        }
    }

    let headers = [("cookie", admin_cookie.as_str())];
    let (status, response_headers, body) = get_raw_with_headers(&admin, CATALOG, &headers).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"configs": [{"name":"webservice"}]})
    );

    let (status, response_headers, body) =
        get_raw_with_headers(&admin, WEB_VERSIONS, &headers).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_headers[header::CACHE_CONTROL], "no-store");
    let response: Value = serde_json::from_slice(&body)?;
    assert_eq!(response["truncated"], true);
    let versions = response["versions"].as_array().unwrap();
    assert_eq!(versions.len(), DEFAULT_HISTORY_KEEP);
    assert_eq!(
        versions[0],
        json!({
            "id": original.id.to_string(),
            "time": original.time.format(&Rfc3339)?,
            "size": OLD_CONFIG.len(),
        })
    );
    assert_eq!(versions.last().unwrap()["id"], "20000101T000001.000000000Z");
    assert!(!String::from_utf8_lossy(&body).contains("content-fixture"));

    let (status, response_headers, body) =
        get_raw_with_headers(&admin, &comparison, &headers).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response_headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"currentExists":true,"added":1,"removed":1,"changed":1,"unchanged":1})
    );

    audit.flush();
    let log = std::fs::read_to_string(dir.path().join("audit.log"))?;
    let entries = log
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(entries.len(), 3);
    for (entry, path) in entries.iter().zip([CATALOG, VERSIONS, COMPARE]) {
        let time = entry["time"].as_str().unwrap();
        OffsetDateTime::parse(time, &Rfc3339)?;
        assert_eq!(
            *entry,
            json!({
                "time":time,
                "actor":"operator",
                "ip":"127.0.0.1",
                "category":"access",
                "module":"history",
                "method":"GET",
                "path":path,
                "status":200,
            })
        );
    }

    for name in [
        "account",
        "tokens",
        "custom-private",
        "empty-config",
        "missing-config",
    ] {
        let path = format!("{VERSIONS}?name={name}");
        let (status, response_headers, body) =
            get_raw_with_headers(&admin, &path, &headers).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response_headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"versions":[], "truncated":false})
        );
    }
    for path in [
        VERSIONS,
        "/api/history/versions?name=.",
        "/api/history/versions?name=a&name=b",
    ] {
        let (status, _, body) = get_raw_with_headers(&admin, path, &headers).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error":"invalid configuration history query"})
        );
    }

    for path in [
        COMPARE,
        "/api/history/compare?name=webservice&version=invalid",
        "/api/history/compare?name=.&version=20000101T000000.000000000Z",
    ] {
        let (status, _, body) = get_raw_with_headers(&admin, path, &headers).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error":"invalid configuration history query"})
        );
    }
    for name in ["account", "custom-private", "missing-config"] {
        let path = format!("{COMPARE}?name={name}&version=20000101T000000.000000000Z");
        let (status, _, body) = get_raw_with_headers(&admin, &path, &headers).await?;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error":"configuration history version not found"})
        );
    }

    let current_path = dir.path().join("webservice.json");
    std::fs::remove_file(&current_path)?;
    let (status, _, body) = get_raw_with_headers(&admin, &comparison, &headers).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"currentExists":false,"added":0,"removed":3,"changed":0,"unchanged":0})
    );

    let archived_path = history
        .join("webservice")
        .join(format!("{}.json", original.id));
    for path in [&current_path, &archived_path] {
        for invalid in [b"[]".as_slice(), br#"{"private-parse-fixture":"#] {
            std::fs::write(path, invalid)?;
            let (status, _, body) = get_raw_with_headers(&admin, &comparison, &headers).await?;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(
                serde_json::from_slice::<Value>(&body)?,
                json!({"error":"configuration history comparison requires JSON objects"})
            );
        }
        std::fs::File::create(path)?.set_len((1 << 20) + 1)?;
        let (status, _, body) = get_raw_with_headers(&admin, &comparison, &headers).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error":"configuration history is unavailable"})
        );
        std::fs::write(path, CURRENT_CONFIG)?;
    }
    Ok(())
}

#[tokio::test]
async fn selfcheck_reports_unsampled_clock_as_unavailable() -> Result<()> {
    let (status, response) = post_json(&router(), "/api/system/selfcheck", "").await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    let mut clock_results = response["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| {
            item["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("time."))
        });
    assert_eq!(
        clock_results.next(),
        Some(&serde_json::json!({"id": "time.unavailable", "status": "info"}))
    );
    assert_eq!(clock_results.next(), None);
    Ok(())
}

#[tokio::test]
async fn storage_usage_reads_the_configured_root_and_external_logs() -> Result<()> {
    let config = tempfile::tempdir()?;
    let logs = tempfile::tempdir()?;
    std::fs::create_dir(config.path().join("history"))?;
    std::fs::write(config.path().join("history/marker.json"), b"history")?;
    std::fs::write(config.path().join("marker.json"), b"config")?;
    std::fs::write(logs.path().join("run.log"), b"logs")?;
    let settings: Settings = serde_json::from_value(serde_json::json!({
        "logDir": logs.path()
    }))?;
    let admin = router_with(config.path().into(), settings, |_| {
        Some(Principal::Session { read_only: false })
    });
    let (status, usage) = get(&admin, "/api/system/storage").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(usage["totalBytes"], 13);
    assert_eq!(usage["logDir"]["bytes"], 4);
    #[cfg(unix)]
    {
        let stats = rustix::fs::statvfs(config.path())?;
        let filesystem = &usage["filesystem"];
        let total = stats.f_frsize.checked_mul(stats.f_blocks).unwrap();
        assert_eq!(filesystem["totalBytes"], total);
        assert!(filesystem["availableBytes"].as_u64().unwrap() <= total);
    }
    #[cfg(not(unix))]
    assert!(usage.get("filesystem").is_none());
    assert!(!usage.to_string().contains("marker.json"));
    let mut deep = config.path().to_owned();
    for _ in 0..65 {
        deep.push("nested");
        std::fs::create_dir(&deep)?;
    }
    let (status, response) = get(&admin, "/api/system/storage").await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response["error"], "storage usage exceeds scan limits");
    Ok(())
}

#[tokio::test]
async fn diagnostics_preview_and_zip_include_only_selected_facts() -> Result<()> {
    const ROUTE: &str = "/api/system/diagnostics";
    let dir = tempfile::tempdir()?;
    for (name, content) in [
        ("ferrumgate.json", "fixture-config-secret"),
        ("account.json", "fixture-account-secret"),
        ("tokens.json", "fixture-token-secret"),
        ("gateway.log", "fixture-log-secret"),
    ] {
        std::fs::write(
            dir.path().join(name),
            serde_json::json!({"password": content}).to_string(),
        )?;
    }
    let settings: Settings = serde_json::from_value(serde_json::json!({
        "listen": "192.0.2.56:16680",
        "httpsListen": "[2001:db8::1]:443",
        "timeZone": "fixture-settings-identifier",
    }))?;
    let admin = || {
        router_with(dir.path().into(), settings.clone(), |_| {
            Some(Principal::Session { read_only: false })
        })
    };
    let configured = admin();
    let operation = &configured.document()["paths"][ROUTE]["get"];
    assert_eq!(operation["x-token-allowed"], false);
    assert_eq!(
        operation["responses"]["200"]["content"]["application/zip"]["schema"]["format"],
        "binary"
    );
    let (status, preview) = get(&configured, ROUTE).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preview["files"].as_array().unwrap().len(), 3);

    let (status, headers, bytes) = get_raw(&admin(), &format!("{ROUTE}?preview=0&logs=1")).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/zip");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"ferrumgate-diagnostics.zip\""
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert!(bytes.len() <= 32 * 1024);
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    assert_eq!(archive.len(), 3);
    #[cfg(unix)]
    let volume_total = {
        let stats = rustix::fs::statvfs(dir.path())?;
        stats.f_frsize.checked_mul(stats.f_blocks).unwrap()
    };
    let listed = preview["files"].as_array().unwrap();
    for (file, expected) in listed
        .iter()
        .zip(["README.txt", "summary.json", "modules.json"])
    {
        assert_eq!(file["name"], expected);
        let mut exported = String::new();
        archive.by_name(expected)?.read_to_string(&mut exported)?;
        let previewed = file["content"].as_str().unwrap();
        assert_eq!(file["size"], previewed.len());
        for text in [&*exported, previewed] {
            for excluded in [
                "fixture-",
                "192.0.2.56",
                "2001:db8::1",
                dir.path().to_str().unwrap(),
            ] {
                assert!(!text.contains(excluded));
            }
        }
        if expected == "summary.json" {
            for text in [&*exported, previewed] {
                let summary: serde_json::Value = serde_json::from_str(text)?;
                assert_eq!(summary["version"], env!("CARGO_PKG_VERSION"));
                assert_eq!(summary["os"], std::env::consts::OS);
                assert!(summary["uptimeSeconds"].is_u64());
                assert!(summary["procRssBytes"].is_u64());
                #[cfg(unix)]
                {
                    let filesystem = &summary["configFilesystem"];
                    assert_eq!(filesystem["totalBytes"], volume_total);
                    assert!(filesystem["availableBytes"].as_u64().unwrap() <= volume_total);
                }
                #[cfg(not(unix))]
                assert!(summary.get("configFilesystem").is_none());
                assert_eq!(
                    summary["locales"],
                    serde_json::json!(fg_core::features::LOCALES)
                );
                assert_eq!(
                    summary["moduleCounts"],
                    serde_json::json!({
                        "enabled": 2,
                        "disabled": 1,
                        "absent": fg_core::registry::CATALOG.len() - 3,
                    })
                );
                #[cfg(target_os = "linux")]
                {
                    assert!(summary["procThreads"].as_u64().is_some_and(|n| n != 0));
                    assert!(summary["procOpenFds"].as_u64().is_some_and(|n| n != 0));
                }
            }
        } else {
            assert_eq!(exported, previewed);
        }
    }

    assert_eq!(
        get_raw(&admin(), &format!("{ROUTE}?preview=2")).await?.0,
        StatusCode::BAD_REQUEST
    );
    let url = format!("{ROUTE}?preview=0");
    let token = router_with(dir.path().into(), Settings::default(), |_| {
        Some(Principal::Token {
            scopes: vec!["*".into()],
        })
    });
    assert_eq!(get_raw(&token, &url).await?.0, StatusCode::FORBIDDEN);
    let readonly = router_with(dir.path().into(), Settings::default(), |_| {
        Some(Principal::Session { read_only: true })
    });
    assert_eq!(get_raw(&readonly, &url).await?.0, StatusCode::FORBIDDEN);
    let anonymous = router_with(dir.path().into(), Settings::default(), |_| None);
    assert_eq!(get_raw(&anonymous, &url).await?.0, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn diagnostics_show_only_current_guarded_change_metadata() -> Result<()> {
    use fg_config::{
        ConfigStore,
        confirm::{GuardedConfig, recover},
    };
    use serde_json::json;

    const ROUTE: &str = "/api/system/diagnostics";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let mut routes = system_routes(directory.path().into(), Settings::default());
    routes.onboarding_store = store.clone();
    let admin = routes
        .register(ApiRouter::new(|_| {
            Some(Principal::Session { read_only: false })
        }))
        .finish();

    async fn summary(admin: &Admin) -> Result<serde_json::Value> {
        let (status, preview) = get(admin, ROUTE).await?;
        assert_eq!(status, StatusCode::OK);
        let files = preview["files"].as_array().unwrap();
        let content = files
            .iter()
            .find(|file| file["name"] == "summary.json")
            .and_then(|file| file["content"].as_str())
            .expect("summary contents");
        assert!(!content.contains("fixture-guarded-private"));
        Ok(serde_json::from_str(content)?)
    }

    assert!(summary(&admin).await?.get("guardedChange").is_none());
    let original = br#"{"key":"fixture-guarded-private-original"}"#;
    store.write_raw("portforward", original)?;
    assert!(
        store
            .save_listener_wait_restart(
                GuardedConfig::Portforward,
                Some(original),
                &json!({"key":"fixture-guarded-private-candidate"}),
                std::time::Duration::from_secs(60),
            )?
            .is_some()
    );
    let state = store.confirmation_status()?.unwrap();
    let revision = state.guarded_restart_id().unwrap();
    let metadata = json!({
        "config":"portforward",
        "phase":"awaitingRestart",
        "rollbackScheduled":false,
        "restartRequested":false,
    });
    let preview = summary(&admin).await?;
    assert_eq!(preview["guardedChange"], metadata);
    assert!(!preview.to_string().contains(revision));
    let (status, _, archive) = get_raw(&admin, "/api/system/diagnostics?preview=0").await?;
    assert_eq!(status, StatusCode::OK);
    let mut archive = zip::ZipArchive::new(Cursor::new(archive))?;
    let exported: serde_json::Value = serde_json::from_reader(archive.by_name("summary.json")?)?;
    assert_eq!(exported["guardedChange"], metadata);
    assert!(!exported.to_string().contains(revision));
    assert!(!exported.to_string().contains("fixture-guarded-private"));

    recover(store.dir(), std::time::SystemTime::now())?;
    assert_eq!(
        summary(&admin).await?["guardedChange"]["phase"],
        "awaitingConfirmation"
    );
    store.write_raw("portforward", original)?;
    assert!(summary(&admin).await?.get("guardedChange").is_none());
    std::fs::write(
        store.dir().join("pending-confirm.state"),
        b"fixture-guarded-private-invalid",
    )?;
    assert_eq!(
        summary(&admin).await?["guardedChange"],
        json!({"phase":"unavailable"})
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn diagnostics_omit_unavailable_configuration_filesystem() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let admin = router_with(dir.path().join("missing"), Settings::default(), |_| {
        Some(Principal::Session { read_only: false })
    });
    let (status, preview) = get(&admin, "/api/system/diagnostics").await?;
    assert_eq!(status, StatusCode::OK);
    let file = &preview["files"][1];
    assert_eq!(file["name"], "summary.json");
    let summary: serde_json::Value = serde_json::from_str(file["content"].as_str().unwrap())?;
    assert!(summary.get("configFilesystem").is_none());
    Ok(())
}

#[tokio::test]
async fn status_lists_module_states_and_runtime_fields() -> Result<()> {
    let admin = router();
    assert_eq!(
        admin.document()["paths"]["/api/status"]["get"]["x-required-scope"],
        "status:read"
    );
    let (status, body) = get(&admin, "/api/status").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["os"], std::env::consts::OS);
    assert_eq!(body["arch"], std::env::consts::ARCH);
    assert_eq!(body["uptimeSeconds"], 0);
    assert!(body["procRssBytes"].is_u64());
    assert!(body["startedAt"].as_str().unwrap().contains('T'));
    assert!(
        body["configDir"]
            .as_str()
            .unwrap()
            .contains("ferrumgate-config")
    );
    let modules = body["modules"].as_array().unwrap();
    let state = |id: &str| {
        modules
            .iter()
            .find(|module| module["id"] == id)
            .unwrap_or_else(|| panic!("missing module {id}"))
    };
    assert_eq!(state("webservice")["status"], "enabled");
    assert_eq!(state("ssl")["status"], "enabled");
    assert_eq!(state("portforward")["status"], "disabled");
    assert_eq!(state("ddns")["status"], "absent");
    Ok(())
}

#[tokio::test]
async fn info_reports_build_contents() -> Result<()> {
    let admin = router();
    let (status, body) = get(&admin, "/api/system/info").await?;
    assert_eq!(status, StatusCode::OK);
    let included = body["includedModules"].as_array().unwrap();
    assert!(included.iter().any(|id| id == "webservice"));
    assert!(!included.iter().any(|id| id == "ddns"));
    let absent = body["absentModules"].as_array().unwrap();
    assert!(absent.iter().any(|id| id == "ddns"));
    assert!(!absent.iter().any(|id| id == "ssl"));
    use fg_core::features::{LANG_ALL, LANG_CJK_EN, LOCALES};

    assert_eq!(body["locales"], serde_json::json!(LOCALES));
    let tier = match LOCALES {
        locales if locales == LANG_ALL => "full",
        locales if locales == LANG_CJK_EN => "cjk-en",
        _ => "zh",
    };
    assert_eq!(body["languages"], tier);
    Ok(())
}

fn stub_lookup(
    calls: Arc<std::sync::atomic::AtomicUsize>,
    delay: Duration,
) -> fg_admin::publicip::Lookup {
    Arc::new(move |family: Family| {
        let calls = calls.clone();
        Box::pin(async move {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(delay).await;
            match family {
                Family::Ipv4 => Ok("203.0.113.10".parse().unwrap()),
                Family::Ipv6 => Ok("2001:db8::10".parse().unwrap()),
            }
        })
            as std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = std::result::Result<std::net::IpAddr, String>>
                        + Send,
                >,
            >
    })
}

#[tokio::test]
async fn publicip_coalesces_concurrent_lookups() -> Result<()> {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cache = Arc::new(PublicIpCache::new(stub_lookup(
        calls.clone(),
        Duration::from_millis(100),
    )));
    let (a, b, c) = tokio::join!(cache.refresh(), cache.refresh(), cache.refresh());
    assert_eq!(a.ipv4, Some("203.0.113.10".parse()?));
    assert_eq!(b.ipv6, Some("2001:db8::10".parse()?));
    assert_eq!(c.ipv4, a.ipv4);
    // Both families run inside one shared refresh.
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(a.checked_at.is_some());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn publicip_reads_remain_available_and_refresh_survives_cancellation() -> Result<()> {
    use tokio::sync::Semaphore;

    let started = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let cache = {
        let started = started.clone();
        let release = release.clone();
        Arc::new(PublicIpCache::new(Arc::new(move |family| {
            let started = started.clone();
            let release = release.clone();
            Box::pin(async move {
                started.add_permits(1);
                release.acquire().await.expect("fixture release").forget();
                Ok(match family {
                    Family::Ipv4 => "203.0.113.10".parse().unwrap(),
                    Family::Ipv6 => "2001:db8::10".parse().unwrap(),
                })
            })
        })))
    };
    let first = tokio::spawn({
        let cache = cache.clone();
        async move { cache.refresh().await }
    });
    tokio::time::timeout(Duration::from_secs(1), started.acquire_many(2))
        .await??
        .forget();
    let old = tokio::time::timeout(Duration::from_secs(1), cache.get()).await?;
    assert!(old.checked_at.is_none());
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());

    let next = tokio::spawn({
        let cache = cache.clone();
        async move { cache.refresh().await }
    });
    tokio::task::yield_now().await;
    release.add_permits(2);
    let snapshot = tokio::time::timeout(Duration::from_secs(1), next).await??;
    assert_eq!(snapshot.ipv4, Some("203.0.113.10".parse()?));
    assert_eq!(snapshot.ipv6, Some("2001:db8::10".parse()?));
    assert_eq!(snapshot, cache.get().await);
    assert_eq!(
        started.available_permits(),
        0,
        "no replacement lookup started"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn publicip_both_families_share_one_elapsed_deadline() -> Result<()> {
    let cache = PublicIpCache::new(Arc::new(|family| {
        Box::pin(async move {
            match family {
                Family::Ipv4 => {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    Ok("203.0.113.10".parse().unwrap())
                }
                Family::Ipv6 => std::future::pending().await,
            }
        })
    }));
    let start = tokio::time::Instant::now();
    let result = cache.refresh().await;
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(result.ipv4, Some("203.0.113.10".parse()?));
    assert_eq!(result.ipv6, None);
    assert_eq!(result.errors.as_ref().unwrap()["ipv6"], "查询超时");
    assert_eq!(result, cache.get().await);
    Ok(())
}

#[tokio::test]
async fn publicip_throttles_within_ten_seconds() -> Result<()> {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cache = Arc::new(PublicIpCache::new(stub_lookup(
        calls.clone(),
        Duration::from_millis(5),
    )));
    let first = cache.refresh().await;
    let second = cache.refresh().await;
    assert_eq!(first, second);
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "no new lookups in the window"
    );
    // The cached read never triggers lookups.
    let cached = cache.get().await;
    assert_eq!(cached.ipv4, first.ipv4);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn publicip_records_family_errors() -> Result<()> {
    let lookup: fg_admin::publicip::Lookup = Arc::new(|family: Family| {
        Box::pin(async move {
            match family {
                Family::Ipv4 => Ok("203.0.113.10".parse().unwrap()),
                Family::Ipv6 => Err("没有公网 IPv6".to_owned()),
            }
        })
            as std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = std::result::Result<std::net::IpAddr, String>>
                        + Send,
                >,
            >
    });
    let cache = PublicIpCache::new(lookup);
    let result = cache.refresh().await;
    assert_eq!(result.ipv4, Some("203.0.113.10".parse()?));
    assert_eq!(result.ipv6, None);
    let errors = result.errors.expect("failure recorded");
    assert_eq!(errors["ipv6"], "没有公网 IPv6");
    assert!(!errors.contains_key("ipv4"));
    Ok(())
}

#[tokio::test]
async fn onboarding_scenes_done_and_dismiss_follow_the_validation_rules() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(dir.path())?;
    let registry = Registry::new(&["webservice"]);
    let enabled = registry.resolve_enabled(&[], false);
    fg_admin::mark_fresh_install(&store)?;
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let accounts = Arc::new(accounts);
    let admin = SystemRoutes {
        config_dir: dir.path().to_owned(),
        modules: Arc::new((registry, enabled)),
        started_at: std::time::SystemTime::now(),
        settings: Arc::new(Settings::default()),
        public_ip: unreachable_lookup(),
        probe_head: unreachable_head(),
        clock: None,
        module_selfchecks: None,
        onboarding_store: store.clone(),
        hold: std::sync::Arc::new(fg_core::apply_hold::ApplyHold::new()),
        admin_listen: "127.0.0.1:16680".parse().unwrap(),
        external_admin_origin: false,
        hops: std::sync::Arc::new(fg_core::access_path::HopRegistry::default()),
        signing_key: std::sync::Arc::new(vec![0u8; 32]),
        accounts: accounts.clone(),
    }
    .register(ApiRouter::new(|_| {
        Some(Principal::Session { read_only: false })
    }))
    .finish();
    let (status, body) = get(&admin, "/api/system/onboarding").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["pending"], true);
    assert_eq!(body["scenePending"], true);
    let (status, body) = post_json(
        &admin,
        "/api/system/onboarding/scenes",
        r#"{"scenes":["web","web","vps"]}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scenes"], serde_json::json!(["web", "vps"]));
    assert_eq!(body["pending"], true);
    assert_eq!(body["scenePending"], false);
    let (status, _) = post_json(
        &admin,
        "/api/system/onboarding/scenes",
        r#"{"scenes":["bogus"]}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = post_json(
        &admin,
        "/api/system/onboarding/done",
        r#"{"item":"network-check"}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["done"], serde_json::json!(["network-check"]));
    let (status, _) = post_json(
        &admin,
        "/api/system/onboarding/done",
        r#"{"item":"Bad_Item"}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = post_json(&admin, "/api/system/onboarding/dismiss", "").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["pending"], false);
    assert_eq!(body["scenePending"], false);
    assert_eq!(body["done"], serde_json::json!(["network-check"]));
    assert!(!accounts.onboarding_pending());
    let fg_config::Loaded::Found(saved) = store.load::<serde_json::Value>("account")? else {
        anyhow::bail!("account was not saved");
    };
    assert!(saved.get("onboardingPending").is_none());
    Ok(())
}

fn unreachable_lookup() -> fg_admin::publicip::Lookup {
    Arc::new(|_| {
        Box::pin(async { Err("测试中不查询".to_owned()) })
            as std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = std::result::Result<std::net::IpAddr, String>>
                        + Send,
                >,
            >
    })
}

fn unreachable_head() -> fg_admin::probe::HeadLookup {
    Arc::new(|_: String, _: bool| {
        Box::pin(async { Err("测试中不探测".to_owned()) })
            as std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, String>> + Send>>
    })
}

async fn post_json(
    admin: &Admin,
    path: &str,
    body: &str,
) -> Result<(StatusCode, serde_json::Value)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let service = axum::Router::new().merge(admin.router.clone());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            service.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
    });
    let stream = tokio::net::TcpStream::connect(address).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri(path)
        .header("host", address.to_string())
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(hyper::body::Bytes::from(
            body.to_owned(),
        )))?;
    let response = sender.send_request(request).await?;
    let status = response.status();
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await?
        .to_bytes();
    let value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    server.abort();
    Ok((status, value))
}

#[tokio::test]
async fn confirmation_status_is_bounded_read_only_and_admin_session_only() -> Result<()> {
    use std::{
        sync::atomic::{AtomicU8, Ordering},
        time::{Duration, SystemTime},
    };

    const ROUTE: &str = "/api/system/confirm";
    let dir = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(dir.path())?;
    let registry = Registry::new(&["webservice"]);
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let principal = Arc::new(AtomicU8::new(0));
    let principal_for_requests = principal.clone();
    let admin = SystemRoutes {
        config_dir: dir.path().to_owned(),
        modules: Arc::new((registry, registry.resolve_enabled(&[], false))),
        started_at: SystemTime::now(),
        settings: Arc::new(Settings::default()),
        public_ip: unreachable_lookup(),
        probe_head: unreachable_head(),
        clock: None,
        module_selfchecks: None,
        onboarding_store: store,
        hold: Arc::new(fg_core::apply_hold::ApplyHold::new()),
        admin_listen: "127.0.0.1:16680".parse()?,
        external_admin_origin: false,
        hops: Arc::new(fg_core::access_path::HopRegistry::default()),
        signing_key: Arc::new(vec![0u8; 32]),
        accounts: Arc::new(accounts),
    }
    .register(ApiRouter::new(move |_| {
        match principal_for_requests.load(Ordering::Relaxed) {
            0 => Some(Principal::Session { read_only: false }),
            1 => Some(Principal::Session { read_only: true }),
            2 => Some(Principal::Token {
                scopes: vec!["*".into()],
            }),
            _ => None,
        }
    }))
    .finish();
    let paths = &admin.document()["paths"];
    assert_eq!(paths[ROUTE]["get"]["x-token-allowed"], false);
    assert_eq!(
        paths["/api/system/confirm/connect"]["get"]["x-token-allowed"],
        false
    );
    assert!(paths.get("/api/system/confirm/rollback").is_none());

    let (status, body) = get(&admin, ROUTE).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], false);
    assert_eq!(body["status"], "none");

    let mut pending = fg_config::confirm::begin(
        dir.path(),
        [
            ("webservice".into(), Some("archive-payload-fixture".into())),
            ("ferrumgate".into(), None),
            (
                "unknown-config-fixture".into(),
                Some("unlisted-data".into()),
            ),
        ]
        .into_iter()
        .collect(),
        Duration::from_secs(120),
        SystemTime::now(),
    )?;
    pending.id = "private-id-fixture".into();
    pending.errors.push("private-error-fixture".into());
    fg_config::confirm::write_state(dir.path(), &pending)?;

    let (status, headers, bytes) = get_raw(&admin, ROUTE).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let body: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(body["active"], true);
    assert_eq!(body["status"], "applying");
    assert_eq!(body["id"], "");
    assert!(body.get("errors").is_none());
    assert_eq!(
        body["modules"],
        serde_json::json!(["ferrumgate", "webservice"])
    );
    assert!(
        body["secondsLeft"]
            .as_u64()
            .is_some_and(|left| left > 0 && left <= 120)
    );
    let expected_deadline = time::OffsetDateTime::from(pending.deadline)
        .format(&time::format_description::well_known::Rfc3339)?;
    assert_eq!(body["deadline"], expected_deadline);
    assert!(!std::str::from_utf8(&bytes)?.contains("fixture"));
    assert_eq!(
        fg_config::confirm::read_state(dir.path()),
        Some(pending.clone())
    );

    pending.deadline = SystemTime::UNIX_EPOCH;
    for (rollback, hold, wait_restart, expected) in [
        (false, false, true, "waitRestart"),
        (false, true, false, "hold"),
        (true, false, false, "rollingBack"),
        (false, false, false, "expired"),
    ] {
        pending.rollback = rollback;
        pending.hold = hold;
        pending.wait_restart = wait_restart;
        fg_config::confirm::write_state(dir.path(), &pending)?;
        let (status, body) = get(&admin, ROUTE).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["active"], true);
        assert_eq!(body["status"], expected);
        assert_eq!(body["secondsLeft"], 0);
        if expected == "expired" {
            assert_eq!(body["deadline"], "1970-01-01T00:00:00Z");
        } else {
            assert_eq!(body["deadline"], "");
        }
        assert_eq!(
            fg_config::confirm::read_state(dir.path()),
            Some(pending.clone())
        );
    }

    for (identity, expected) in [
        (1, StatusCode::FORBIDDEN),
        (2, StatusCode::FORBIDDEN),
        (3, StatusCode::UNAUTHORIZED),
    ] {
        principal.store(identity, Ordering::Relaxed);
        let (status, body) = get(&admin, ROUTE).await?;
        assert_eq!(status, expected);
        assert!(body.get("active").is_none());
    }
    principal.store(0, Ordering::Relaxed);

    let path = dir.path().join("pending-confirm.state");
    std::fs::File::create(&path)?.set_len((64 << 20) + 1)?;
    let (status, body) = get(&admin, ROUTE).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body,
        serde_json::json!({"error": "confirmation status unavailable"})
    );

    #[cfg(unix)]
    {
        let outside = tempfile::NamedTempFile::new()?;
        std::fs::remove_file(&path)?;
        std::os::unix::fs::symlink(outside.path(), path)?;
        assert_eq!(get(&admin, ROUTE).await?.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    Ok(())
}

#[tokio::test]
async fn access_path_preflight_uses_trusted_request_provenance() -> Result<()> {
    use axum::Extension;
    use fg_admin::gateway::ViaGateway;
    use fg_net::ClientAddr;
    use serde_json::json;

    const CHECK: &str = "/api/system/access-path/check";
    const PROPOSED: &str = r#"{"method":"PUT","path":"/api/system/settings","body":{"lanOnly":true,"forceHTTPS":true}}"#;
    let dir = tempfile::tempdir()?;
    let mut admin = router_with(dir.path().to_owned(), Settings::default(), |_| {
        Some(Principal::Session { read_only: false })
    });
    let base = admin.router.clone();
    let https = json!({
        "kind": "forceHttps", "hop": 0, "module": "settings",
        "fields": ["forceHTTPS"], "addr": "", "error": "",
    });
    let outside = json!([{
        "kind": "lanOnly", "hop": 0, "module": "settings",
        "fields": ["lanOnly"], "addr": "", "error": "",
    }, https.clone()]);
    let inside = json!([https]);

    // The HTTP transport is always loopback. Only the request metadata
    // provided by the listener or gateway differs between test cases.
    for (label, source, via_gateway, expected) in [
        ("direct loopback", None, false, &inside),
        (
            "verified external source",
            Some(("192.0.2.50", true)),
            false,
            &outside,
        ),
        (
            "unverified external claim on direct loopback",
            Some(("192.0.2.50", false)),
            false,
            &inside,
        ),
        ("gateway without source metadata", None, true, &outside),
        (
            "gateway with an unverified loopback claim",
            Some(("127.0.0.1", false)),
            true,
            &outside,
        ),
        (
            "gateway with a verified IPv4-mapped LAN source",
            Some(("::ffff:192.168.1.8", true)),
            true,
            &inside,
        ),
    ] {
        let mut service = base.clone();
        if let Some((address, verified)) = source {
            service = service.layer(Extension(ClientAddr {
                ip: address.parse()?,
                via: None,
                verified,
            }));
        }
        if via_gateway {
            service = service.layer(Extension(ViaGateway));
        }
        admin.router = service;
        let (status, risks) = post_json(&admin, CHECK, PROPOSED).await?;
        assert_eq!(status, StatusCode::OK, "{label}: {risks}");
        assert_eq!(&risks, expected, "{label}");
    }
    Ok(())
}

#[tokio::test]
async fn access_path_preflight_validates_system_settings_candidate_types() -> Result<()> {
    use serde_json::json;

    const CHECK: &str = "/api/system/access-path/check";
    const SETTINGS: &str = "/api/system/settings";
    let directory = tempfile::tempdir()?;
    let admin = router_with(directory.path().to_owned(), Settings::default(), |_| {
        Some(Principal::Session { read_only: false })
    });
    let empty = (StatusCode::OK, json!([]));
    let candidate = |body| json!({"method":"PUT","path":SETTINGS,"body":body});

    assert_eq!(
        post_json(
            &admin,
            CHECK,
            &json!({"method":"PUT","path":SETTINGS}).to_string()
        )
        .await?,
        empty
    );
    for body in [
        json!(null),
        json!({}),
        json!({"lanOnly":false,"forceHTTPS":false}),
    ] {
        assert_eq!(
            post_json(&admin, CHECK, &candidate(body).to_string()).await?,
            empty
        );
    }

    for (body, message) in [
        (
            json!("fixture-private"),
            "system settings candidate body must be an object",
        ),
        (
            json!([]),
            "system settings candidate body must be an object",
        ),
        (
            json!(false),
            "system settings candidate body must be an object",
        ),
        (json!(1), "system settings candidate body must be an object"),
        (
            json!({"lanOnly":"fixture-private"}),
            "lanOnly must be a boolean",
        ),
        (json!({"lanOnly":null}), "lanOnly must be a boolean"),
        (json!({"forceHTTPS":1}), "forceHTTPS must be a boolean"),
        (json!({"forceHTTPS":{}}), "forceHTTPS must be a boolean"),
    ] {
        assert_eq!(
            post_json(&admin, CHECK, &candidate(body).to_string()).await?,
            (StatusCode::BAD_REQUEST, json!({"error":message}))
        );
    }

    assert_eq!(
        post_json(
            &admin,
            CHECK,
            &candidate(json!({"forceHTTPS":true})).to_string()
        )
        .await?,
        (
            StatusCode::OK,
            json!([{
                "kind":"forceHttps","hop":0,"module":"settings",
                "fields":["forceHTTPS"],"addr":"","error":"",
            }])
        )
    );
    assert_eq!(
        post_json(
            &admin,
            CHECK,
            &candidate(json!({"listen":null})).to_string()
        )
        .await?,
        (
            StatusCode::OK,
            json!([{
                "kind":"listenUnavailable","hop":0,"module":"settings",
                "fields":["listen"],"addr":"","error":"expected :port or an IP socket address",
            }])
        )
    );
    assert_eq!(
        post_json(
            &admin,
            CHECK,
            &json!({"method":"PUT","path":"/api/cron/tasks/fixture","body":[]}).to_string()
        )
        .await?,
        empty
    );
    Ok(())
}

#[tokio::test]
async fn changeset_endpoints_hold_and_release_with_session_only_access() -> Result<()> {
    use std::{
        sync::atomic::{AtomicU8, Ordering},
        time::{Duration, SystemTime},
    };

    const PATH_CHECK: &str = "/api/system/access-path/check";
    const CHECK: &str = "/api/system/changeset/check";
    const DISCARD: &str = "/api/system/changeset/discard";
    let dir = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(dir.path())?;
    let hold = Arc::new(fg_core::apply_hold::ApplyHold::new());
    let registry = Registry::new(&["webservice"]);
    let enabled = registry.resolve_enabled(&[], false);
    let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
    let principal = Arc::new(AtomicU8::new(0));
    let request_principal = principal.clone();
    let admin = SystemRoutes {
        config_dir: dir.path().to_owned(),
        modules: Arc::new((registry, enabled)),
        started_at: std::time::SystemTime::now(),
        settings: Arc::new(Settings::default()),
        public_ip: unreachable_lookup(),
        probe_head: unreachable_head(),
        clock: None,
        module_selfchecks: None,
        onboarding_store: store.clone(),
        hold: hold.clone(),
        admin_listen: "127.0.0.2:16680".parse().unwrap(),
        external_admin_origin: false,
        hops: std::sync::Arc::new(fg_core::access_path::HopRegistry::default()),
        signing_key: std::sync::Arc::new(vec![0u8; 32]),
        accounts: Arc::new(accounts),
    }
    .register(ApiRouter::new(move |_| {
        match request_principal.load(Ordering::Relaxed) {
            0 => Some(Principal::Session { read_only: false }),
            1 => Some(Principal::Session { read_only: true }),
            2 => Some(Principal::Token {
                scopes: vec!["*".into()],
            }),
            _ => None,
        }
    }))
    .finish();
    // The changeset endpoints are session-only; this test pins their
    // scoping via the OpenAPI document.
    assert_eq!(
        admin.document()["paths"]["/api/system/changeset/begin"]["post"]["x-required-scope"],
        "!denied"
    );
    assert_eq!(
        admin.document()["paths"][PATH_CHECK]["post"]["x-required-scope"],
        "!denied"
    );
    assert_eq!(
        admin.document()["paths"][CHECK]["post"]["x-required-scope"],
        "!denied"
    );
    let empty_check = (StatusCode::OK, serde_json::json!([]));
    assert_eq!(post_json(&admin, CHECK, "").await?, empty_check);
    for (mode, status) in [
        (1, StatusCode::FORBIDDEN),
        (2, StatusCode::FORBIDDEN),
        (3, StatusCode::UNAUTHORIZED),
    ] {
        principal.store(mode, Ordering::Relaxed);
        assert_eq!(post_json(&admin, CHECK, "").await?.0, status);
    }
    principal.store(0, Ordering::Relaxed);

    let on_hold = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = on_hold.local_addr()?;
    let mut probe = serde_json::json!({
        "method": "PUT",
        "path": "/api/system/settings",
        "body": {"listen": format!(" :{} ", address.port())},
    });
    let (status, body) = post_json(&admin, PATH_CHECK, &serde_json::to_string(&probe)?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["kind"], "adminListen");
    assert_eq!(body[0]["addr"], address.to_string());
    assert_eq!(body[1]["kind"], "listenUnavailable");
    assert_eq!(body[1]["addr"], address.to_string());

    for https in [
        serde_json::json!(address.to_string()),
        serde_json::json!([address.to_string()]),
        serde_json::Value::Null,
    ] {
        probe["body"]["httpsListen"] = https;
        let (status, body) = post_json(&admin, PATH_CHECK, &serde_json::to_string(&probe)?).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            serde_json::json!({"error":"HTTPS listener preflight is unavailable"})
        );
    }

    probe["body"]["httpsListen"] = serde_json::json!(" \t ");
    probe["body"]["listen"] = serde_json::json!(" \t ");
    let (status, body) = post_json(&admin, PATH_CHECK, &serde_json::to_string(&probe)?).await?;
    assert_eq!(status, StatusCode::OK);
    let default = fg_core::settings::management_bind_address(fg_core::settings::DEFAULT_LISTEN)?;
    // Availability may depend on the host; both results must name the default.
    assert_eq!(body[0]["kind"], "adminListen");
    assert_eq!(body[0]["addr"], default.to_string());

    probe["body"]["listen"] = serde_json::json!(":0");
    let (status, body) = post_json(&admin, PATH_CHECK, &serde_json::to_string(&probe)?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["kind"], "adminListen");
    assert_eq!(body[1]["kind"], "listenUnavailable");
    assert_eq!(body[1]["addr"], "127.0.0.1:0");
    assert_eq!(
        body[1]["error"],
        "port 0 selects a dynamic port and cannot be preflighted"
    );

    probe["body"]["listen"] = serde_json::json!("fixture-private-candidate");
    let (status, body) = post_json(&admin, PATH_CHECK, &serde_json::to_string(&probe)?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!([{
            "kind": "listenUnavailable", "hop": 0, "module": "settings",
            "fields": ["listen"], "addr": "", "error": "expected :port or an IP socket address",
        }])
    );

    probe["method"] = serde_json::json!("GET");
    let (status, body) = post_json(&admin, PATH_CHECK, &serde_json::to_string(&probe)?).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"],
        "candidate method must be POST, PUT, PATCH or DELETE"
    );

    // An opt-in settings save may coexist with an empty batch. Discard must
    // leave its exact persisted confirmation and settings versions unchanged.
    let state_path = dir.path().join("pending-confirm.state");
    let settings = br#"{"disabledModules":["ddns"]}"#;
    assert!(
        store
            .save_settings_wait_restart(None, settings, Duration::from_secs(90))?
            .is_some()
    );
    let guarded = std::fs::read(&state_path)?;
    hold.begin();
    assert_eq!(post_json(&admin, CHECK, "").await?, empty_check);
    assert!(hold.defer_action(
        "webservice",
        "site",
        Box::new(|| panic!("discarded action"))
    ));
    let queued = hold.snapshot();
    assert_eq!(
        post_json(&admin, CHECK, "").await?,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "batch listener preflight unavailable"}),
        )
    );
    assert_eq!(hold.snapshot(), queued);
    assert_eq!(std::fs::read(&state_path)?, guarded);
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(settings.as_slice())
    );
    let (status, body) = post_json(&admin, DISCARD, "").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!({"active": false, "pending": []}));
    assert!(!hold.is_active());
    assert!(hold.pending().is_empty());
    assert_eq!(post_json(&admin, CHECK, "").await?, empty_check);
    assert_eq!(std::fs::read(&state_path)?, guarded);
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(settings.as_slice())
    );

    fg_config::confirm::discard(dir.path());
    let mut batch = fg_config::confirm::begin(
        dir.path(),
        [("webservice".to_owned(), None)].into_iter().collect(),
        Duration::from_secs(90),
        SystemTime::now(),
    )?;
    let ordinary = std::fs::read(&state_path)?;
    assert_eq!(post_json(&admin, DISCARD, "").await?.0, StatusCode::OK);
    assert_eq!(std::fs::read(&state_path)?, ordinary);

    batch.hold = true;
    fg_config::confirm::write_state(dir.path(), &batch)?;
    assert_eq!(post_json(&admin, DISCARD, "").await?.0, StatusCode::OK);
    batch.rollback = true;
    assert_eq!(
        fg_config::confirm::read_state(dir.path()),
        Some(batch.clone())
    );

    batch.errors.push("fixture listener failure".to_owned());
    fg_config::confirm::write_state(dir.path(), &batch)?;
    let already_marked = std::fs::read(&state_path)?;
    assert_eq!(post_json(&admin, DISCARD, "").await?.0, StatusCode::OK);
    assert_eq!(std::fs::read(&state_path)?, already_marked);

    // If the pending state cannot be inspected, keep queued actions so the
    // caller can retry after repairing the state.
    hold.begin();
    assert!(hold.defer_action("webservice", "retained", Box::new(|| {})));
    std::fs::write(&state_path, b"not a pending state")?;
    let (status, body) = post_json(&admin, DISCARD, "").await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body,
        serde_json::json!({"error": "batch rollback state unavailable"})
    );
    assert!(hold.is_active());
    assert_eq!(
        hold.pending(),
        vec![("webservice".to_owned(), "retained".to_owned())]
    );
    assert_eq!(std::fs::read(&state_path)?, b"not a pending state");

    // Applying the in-memory queue does not start confirmation, even if
    // an independent settings save is already awaiting a restart.
    std::fs::write(&state_path, &guarded)?;
    let (released, finished) = tokio::sync::oneshot::channel();
    assert!(hold.defer_action(
        "webservice",
        "retained",
        Box::new(move || {
            let _ = released.send(());
        }),
    ));
    let (status, body) = post_json(&admin, "/api/system/changeset/apply", "").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["applied"], 1);
    assert_eq!(body["confirm"], false);
    tokio::time::timeout(Duration::from_secs(3), finished).await??;
    assert_eq!(hold.snapshot(), (true, Vec::new()));
    assert_eq!(std::fs::read(state_path)?, guarded);
    Ok(())
}
