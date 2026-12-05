use super::*;
use fg_logging::{Logs, Options};

const READ: [(&str, &str); 1] = [("x-test-id", "log-reader")];
const WRITE: [(&str, &str); 1] = [("x-test-id", "log-writer")];
const ROOT: [(&str, &str); 1] = [("x-test-id", "admin")];

fn log_principal(headers: &HeaderMap) -> Option<Principal> {
    principal(headers).or_else(|| {
        let scopes = match headers.get("x-test-id")?.to_str().ok()? {
            "log-reader" => vec!["webservice:read".into()],
            "log-writer" => vec!["webservice:write".into()],
            _ => return None,
        };
        Some(Principal::Token { scopes })
    })
}

#[tokio::test]
async fn log_source_window_summarizes_one_retained_snapshot_without_records() -> Result<()> {
    const PATH: &str = "/api/logs/window";
    const VIEWER: [(&str, &str); 1] = [("x-test-id", "viewer")];
    let directory = tempfile::tempdir()?;
    let row = |seq, source, time| {
        json!({"seq":seq,"time":time,"source":source,"level":"info",
            "message":"fixture body","fields":{"token":"fixture-token"}})
        .to_string()
            + "\n"
    };
    fs::write(
        directory.path().join("gately.log.1"),
        row(1, "fg_core::auth", "2026-12-02T05:00:00+01:00")
            + &row(2, "other", "2026-12-01T00:00:00Z"),
    )?;
    fs::write(
        directory.path().join("gately.log"),
        row(3, "fg_core::auth", "2026-12-02T01:00:00.000000001Z")
            + &row(4, "fg_core::auth", "2026-12-02T03:00:00Z")
            + &row(5, "other", "2026-12-03T00:00:00Z"),
    )?;
    let logs = Logs::start(
        Options {
            directory: Some(directory.path().to_owned()),
            lines: 1,
            ..Options::default()
        },
        std::io::sink(),
    )?;
    let server = Server::start(
        ApiRouter::new(log_principal)
            .with_logs(logs.handle())
            .finish()
            .router,
    )
    .await?;
    let query = format!("{PATH}?source=fg_core%3A%3Aauth");
    for (identity, expected) in [
        (&[][..], StatusCode::UNAUTHORIZED),
        (&READ[..], StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            server.call("GET", &query, identity, Body::empty()).await?.0,
            expected
        );
    }
    let (status, headers, window) = server.call("GET", &query, &VIEWER, Body::empty()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(
        window,
        json!({"earliest":"2026-12-02T01:00:00.000000001Z","latest":"2026-12-02T04:00:00Z"})
    );
    let (status, _, window) = server
        .call(
            "GET",
            &format!("{PATH}?source=FG_CORE%3A%3AAUTH"),
            &ROOT,
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(window, json!({"earliest":null,"latest":null}));
    for query in [
        PATH.to_owned(),
        format!("{PATH}?source=bad%2Fsource"),
        format!("{PATH}?source={}", "x".repeat(257)),
    ] {
        assert_eq!(
            server.call("GET", &query, &ROOT, Body::empty()).await?.0,
            StatusCode::BAD_REQUEST
        );
    }
    logs.shutdown(Duration::from_secs(3))?;
    Ok(())
}

#[tokio::test]
async fn exact_log_level_selects_the_retained_source_before_the_limit() -> Result<()> {
    const PATH: &str = "/api/logs";
    const HAS_MORE: &str = "x-ferrumgate-logs-has-more";
    const VIEWER: [(&str, &str); 1] = [("x-test-id", "viewer")];
    let dir = tempfile::tempdir()?;
    let persisted = [
        (1, "auth-fixture", "warn"),
        (2, "other-source", "warn"),
        (3, "auth-fixture", "info"),
        (4, "auth-fixture", "error"),
    ]
    .map(|(seq, source, level)| {
        json!({
            "seq": seq, "time": "2026-11-26T00:00:00Z",
            "source": source, "level": level, "message": "fixture message",
            "fields": {"token": "fixture-token"}
        })
        .to_string()
            + "\n"
    })
    .concat();
    fs::write(dir.path().join("gately.log"), persisted)?;
    let logs = Logs::start(
        Options {
            directory: Some(dir.path().to_owned()),
            lines: 1,
            ..Options::default()
        },
        std::io::sink(),
    )?;
    let admin = ApiRouter::new(log_principal)
        .with_logs(logs.handle())
        .finish();
    let document = admin.document();
    let operation = &document["paths"][PATH]["get"];
    assert!(operation["responses"]["200"]["headers"][HAS_MORE].is_object());
    let parameters = operation["parameters"].as_array().unwrap();
    assert!(parameters.iter().any(|param| param["name"] == "exactLevel"
        && param["in"] == "query"
        && param["required"] == false));
    let server = Server::start(admin.router).await?;
    let query = format!("{PATH}?source=auth-fixture&exactLevel=warn&limit=1");
    for (identity, expected) in [
        (&[][..], StatusCode::UNAUTHORIZED),
        (&READ[..], StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            server.call("GET", &query, identity, Body::empty()).await?.0,
            expected
        );
    }
    let (status, headers, rows) = server.call("GET", &query, &VIEWER, Body::empty()).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[HAS_MORE], "false");
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["seq"], 1);
    assert_eq!(rows[0]["level"], "warn");
    assert_eq!(rows[0]["fields"]["token"], SECRET_MASK);

    let query_minimum = format!("{PATH}?source=auth-fixture&level=warn&limit=1");
    let (status, headers, minimum) = server
        .call("GET", &query_minimum, &VIEWER, Body::empty())
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[HAS_MORE], "true");
    assert_eq!(minimum[0]["seq"], 4);
    let (status, headers, previous) = server
        .call(
            "GET",
            &format!("{query_minimum}&before=4"),
            &VIEWER,
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[HAS_MORE], "false");
    assert_eq!(previous, rows);
    let (status, headers, _) = server
        .call("GET", &format!("{PATH}?limit=0"), &ROOT, Body::empty())
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(HAS_MORE));
    let (status, _, intersection) = server
        .call(
            "GET",
            &format!("{query}&level=error"),
            &VIEWER,
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(intersection, json!([]));

    for invalid in ["", "all", "Warning", "warn,error"] {
        assert_eq!(
            server
                .call(
                    "GET",
                    &format!("{PATH}?exactLevel={invalid}"),
                    &VIEWER,
                    Body::empty()
                )
                .await?
                .0,
            StatusCode::BAD_REQUEST,
        );
    }
    let (status, headers, exported) = server
        .call_raw(
            "GET",
            &format!("{PATH}/export?source=auth-fixture&exactLevel=warn"),
            &VIEWER,
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(HAS_MORE));
    let exported: Value = serde_json::from_slice(&exported)?;
    assert_eq!(exported, rows[0]);
    logs.shutdown(Duration::from_secs(3))?;
    Ok(())
}

#[tokio::test]
async fn utc_log_day_keeps_the_same_bounds_for_older_pages_and_export() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let record = |seq, time, source, level| {
        json!({"seq":seq,"time":time,"source":source,"level":level,"message":"fixture"}).to_string()
            + "\n"
    };
    fs::write(
        directory.path().join("gately.log.1"),
        [
            record(1, "2026-12-01T23:59:59.999999999Z", "fgate", "warn"),
            record(2, "2026-12-02T00:00:00Z", "fgate", "warn"),
            record(3, "2026-12-02T00:00:00Z", "server", "warn"),
        ]
        .concat(),
    )?;
    fs::write(
        directory.path().join("gately.log"),
        [
            record(4, "2026-12-02T23:59:59.999999999Z", "fgate", "warn"),
            record(5, "2026-12-02T23:59:59.999999999Z", "fgate", "info"),
            record(6, "2026-12-03T00:00:00Z", "fgate", "warn"),
        ]
        .concat(),
    )?;
    let logs = Logs::start(
        Options {
            directory: Some(directory.path().to_owned()),
            ..Options::default()
        },
        std::io::sink(),
    )?;
    let router = ApiRouter::new(log_principal)
        .with_logs(logs.handle())
        .finish();
    let server = Server::start(router.router).await?;
    let filter =
        "source=fgate&exactLevel=warn&from=2026-12-02T00:00:00Z&to=2026-12-02T23:59:59.999999999Z";
    let query = format!("/api/logs?limit=1&{filter}");
    for (cursor, seq) in [("", 4), ("&before=4", 2)] {
        let page = format!("{query}{cursor}");
        let (status, _, rows) = server.call("GET", &page, &ROOT, Body::empty()).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["seq"], seq);
    }
    let (status, _, rows) = server
        .call("GET", &format!("{query}&before=2"), &ROOT, Body::empty())
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rows, json!([]));
    let (status, _, exported) = server
        .call_raw(
            "GET",
            &format!("/api/logs/export?{filter}&format=jsonl"),
            &ROOT,
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    let seq = serde_json::Deserializer::from_slice(&exported)
        .into_iter::<Value>()
        .map(|entry| Ok(entry?["seq"].as_u64().unwrap()))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(seq, [2, 4]);
    logs.shutdown(Duration::from_secs(3))?;
    Ok(())
}

#[tokio::test]
async fn log_queries_exports_and_clear_enforce_the_same_scope() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let record = |seq, source, message, fields| {
        json!({
            "seq":seq, "time":"2026-11-26T00:00:00Z", "level":"info",
            "source":source, "message":message, "fields":fields,
        })
    };
    let persisted = [
        record(1, "previous", "previous request", json!({"status":"200"})),
        record(
            2,
            "site",
            "request failed https://site.test/?token=fixture-url",
            json!({
                "status":"503", "ip":"192.0.2.55", "path":"=fixture-formula", "token":"fixture-field"
            }),
        ),
        record(
            3,
            "site",
            "admin request",
            json!({"status":"502","admin":"1"}),
        ),
    ];
    let file = dir.path().join("webservice.log");
    fs::write(&file, persisted.map(|row| row.to_string() + "\n").concat())?;
    let logs = Logs::start(
        Options {
            directory: Some(dir.path().to_owned()),
            lines: 1,
            ..Options::default()
        },
        std::io::sink(),
    )?;
    let registry = Registry::new(&["webservice", "portforward"]);
    let enabled = registry.resolve_enabled(&["portforward".into()], false);
    let admin = ApiRouter::new(log_principal)
        .with_modules(registry, enabled)
        .with_logs(logs.handle())
        .finish();
    let expected_spec = admin.document().clone();
    let server = Server::start(admin.router).await?;
    let path = "/api/webservice/logs";
    let (status, _, page) = server
        .call(
            "GET",
            &format!(
                "{path}?limit=5&since=1&status=5xx&hideAdmin=1&from=1795651200000&q=request+failed"
            ),
            &READ,
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.as_array().unwrap().len(), 1);
    assert_eq!(page[0]["seq"], 2);
    assert_eq!(page[0]["fields"]["token"], SECRET_MASK);
    assert!(!page[0]["message"].as_str().unwrap().contains("fixture-url"));
    let (_, _, page) = server.call("GET", path, &READ, Body::empty()).await?;
    assert_eq!(page.as_array().unwrap().len(), 1);
    assert_eq!(page[0]["seq"], 3);
    for id in [READ, WRITE] {
        let (_, _, page) = server
            .call(
                "GET",
                &format!("{path}?limit=5&q=fixture-field"),
                &id,
                Body::empty(),
            )
            .await?;
        assert_eq!(page.as_array().unwrap().len(), usize::from(id == WRITE));
    }
    for query in [
        "limit=20001",
        "since=-1",
        "status=bogus",
        "from=2026",
        "from=1795651200000&to=1795651100000",
    ] {
        let (status, _, body) = server
            .call("GET", &format!("{path}?{query}"), &READ, Body::empty())
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert!(body["error"].is_string());
    }
    assert_eq!(
        server
            .call("GET", "/api/logs", &READ, Body::empty())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server.call("DELETE", path, &READ, Body::empty()).await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .call("GET", "/api/portforward/logs", &ROOT, Body::empty())
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server
            .call("GET", "/api/ssl/logs", &ROOT, Body::empty())
            .await?
            .0,
        StatusCode::NOT_FOUND
    );
    let (_, _, sources) = server
        .call("GET", &format!("{path}/sources"), &READ, Body::empty())
        .await?;
    assert_eq!(sources, json!(["previous", "site"]));
    let export = format!("{path}/export?status=503");
    let (status, headers, ndjson) = server
        .call_raw(
            "GET",
            &export,
            &[READ[0], ("accept-encoding", "gzip")],
            Body::empty(),
        )
        .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["content-type"],
        "application/x-ndjson; charset=utf-8"
    );
    assert_eq!(headers["cache-control"], "no-store");
    assert!(headers.get("content-encoding").is_none());
    assert!(headers.get("content-length").is_none());
    let row: Value = serde_json::from_slice(&ndjson)?;
    assert_eq!(row["fields"]["token"], SECRET_MASK);
    assert!(!std::str::from_utf8(&ndjson)?.contains("fixture-url"));
    let (_, _, filtered) = server
        .call_raw(
            "GET",
            &format!("{export}&q=fixture-url"),
            &READ,
            Body::empty(),
        )
        .await?;
    assert!(filtered.is_empty());
    for id in [READ, WRITE] {
        let (status, headers, csv) = server
            .call_raw("GET", &format!("{export}&format=csv"), &id, Body::empty())
            .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["content-type"], "text/csv; charset=utf-8");
        assert_eq!(
            headers["content-disposition"],
            "attachment; filename=logs.csv"
        );
        let csv = std::str::from_utf8(&csv)?;
        assert!(csv.starts_with("\u{feff}time,"));
        assert!(csv.contains("'=fixture-formula"));
        assert_eq!(csv.contains("fixture-url"), id == WRITE);
    }
    let (_, _, spec) = server
        .call("GET", "/api/openapi.json", &READ, Body::empty())
        .await?;
    assert_eq!(spec, expected_spec);
    assert!(spec["paths"]["/api/ssl/logs"].is_null());
    assert!(spec["paths"]["/api/portforward/logs"].is_null());
    let operation = &spec["paths"][path]["get"];
    assert_eq!(operation["x-required-scope"], "webservice:read");
    let entries = &operation["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(entries["type"], "array");
    assert_eq!(entries["items"]["properties"]["seq"]["type"], "integer");
    assert_eq!(entries["items"]["properties"]["time"]["type"], "string");
    let parameters = operation["parameters"].as_array().unwrap();
    assert!(parameters.iter().any(|param| param["name"] == "hideAdmin"));
    assert!(!parameters.iter().any(|param| param["name"] == "format"));
    let export_doc = &spec["paths"][format!("{path}/export")]["get"];
    assert_eq!(export_doc["x-stream"], true);
    assert_eq!(
        export_doc["responses"]["200"]["content"]["text/csv"]["schema"]["format"],
        "binary"
    );
    assert_eq!(
        server.call("DELETE", path, &WRITE, Body::empty()).await?.2,
        json!({"ok":true})
    );
    assert_eq!(
        server
            .call("GET", &format!("{path}?limit=20"), &READ, Body::empty())
            .await?
            .2,
        json!([])
    );
    assert_eq!(
        server
            .call("GET", &format!("{path}/sources"), &READ, Body::empty())
            .await?
            .2,
        json!([])
    );
    logs.shutdown(Duration::from_secs(3))?;
    Ok(())
}
