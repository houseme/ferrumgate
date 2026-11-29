//! Comprehensive integration tests for WP-55 WAF integration layer (`fg-waf`).
//!
//! Covers every test case in WP-55 §6 plus end-to-end management API routes,
//! CRS SQLi/XSS/LFI/RCE blocking, rule-set ordering, Prometheus metrics,
//! `waf.json` persistence, and graceful `Module::run` drain.

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Router, body::Body};
use fg_config::ConfigStore;
use fg_core::{
    events::{Event, EventBus, Kind},
    metrics::write_text,
    module::Module as _,
};
use fg_waf::{
    AdminSession, AsyncReadWrite, BodyLimitAction, BodySkipReason, BypassContext, BypassReason,
    CRS_VERSION, Deps, FileConfig, FnTransport, Instance, LogFilter, Mode, Module, RuleSet,
    RuleSetKind, SafeLine, SafeLineAddr, SafeLineClient, SafeLineRequest, SafeLineTestResult,
    SafeLineTransport, SafeLineVerdict, SiteTrustPolicy, SystemTransport, Verdict, VisitorAuth,
    WafManager, WafProvider, WafRequest, normalize, t1k, validate,
};
use http_body_util::BodyExt;
use hyper::{Method, Request, StatusCode};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    service::TowerToHyperService,
};
use tokio::io::AsyncWriteExt;

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn crs_ruleset() -> RuleSet {
    RuleSet {
        enable: true,
        remark: "OWASP CRS v4".to_owned(),
        kind: RuleSetKind::Crs,
        param: "*".to_owned(),
    }
}

fn custom_ruleset(seclang: &str) -> RuleSet {
    RuleSet {
        enable: true,
        remark: "custom".to_owned(),
        kind: RuleSetKind::Custom,
        param: seclang.to_owned(),
    }
}

fn base_instance(key: &str) -> Instance {
    Instance {
        key: key.to_owned(),
        name: format!("WAF {key}"),
        enable: true,
        mode: Mode::Block,
        paranoia: 1,
        inbound_threshold: 5,
        outbound_threshold: 4,
        rule_sets: vec![crs_ruleset()],
        ..Instance::default()
    }
}

fn duplex_transport<F, Fut>(handler: F) -> Arc<dyn SafeLineTransport>
where
    F: Fn(tokio::io::DuplexStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let handler = Arc::new(handler);
    Arc::new(FnTransport(move |_addr: &SafeLineAddr| {
        let handler = Arc::clone(&handler);
        async move {
            let (client, server) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                handler(server).await;
            });
            Ok(Box::new(client) as Box<dyn AsyncReadWrite>)
        }
    }))
}

fn failing_transport(msg: &'static str) -> Arc<dyn SafeLineTransport> {
    Arc::new(FnTransport(move |_addr: &SafeLineAddr| async move {
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, msg))
    }))
}

/// Sends a single HTTP/1.1 request to an Axum `Router` over an in-memory
/// `tokio::io::duplex` pipe (zero OS TCP socket binds).
async fn send_router_request(
    router: &Router,
    method: Method,
    uri: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let service = TowerToHyperService::new(router.clone());

    let server = tokio::spawn(async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("http1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder().method(method).uri(uri);
    let body_bytes = if let Some(json_str) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(json_str.to_owned())
    } else {
        Body::empty()
    };
    let req = builder.body(body_bytes).expect("build request");
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let raw = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();

    drop(sender);
    let _ = conn_task.await;
    let _ = server.await;
    let _ = TokioExecutor::new();

    let json = serde_json::from_slice(&raw).unwrap_or_else(|e| {
        panic!(
            "expected JSON response (status {status}), got {:?}: {e}",
            String::from_utf8_lossy(&raw)
        )
    });
    (status, json)
}

// ---------------------------------------------------------------------------
// WP-55 §6 Integration Tests
// ---------------------------------------------------------------------------

#[test]
fn instance_validation() {
    let mut good = base_instance("prod-waf");
    good.paranoia = 4;
    good.body_limit_mb = 1024;
    good.safeline = SafeLine {
        enable: true,
        addr: "unix:/run/safeline/snserver.sock".to_owned(),
        timeout_ms: 30_000,
        body_limit_kb: 65_536,
        fail_closed: true,
    };
    let cfg = normalize(FileConfig {
        instances: vec![good],
    });
    assert!(validate(&cfg).is_empty());

    let bad = FileConfig {
        instances: vec![
            Instance {
                key: "dup".to_owned(),
                paranoia: 0,
                body_limit_mb: 2048,
                skip_body_paths: "relative/upload".to_owned(),
                safeline: SafeLine {
                    enable: true,
                    addr: "not-a-valid-addr".to_owned(),
                    timeout_ms: 40_000,
                    body_limit_kb: 70_000,
                    fail_closed: false,
                },
                ..Instance::default()
            },
            Instance {
                key: "dup".to_owned(),
                paranoia: 5,
                ..Instance::default()
            },
        ],
    };
    let problems = validate(&bad);
    let has_field = |suffix: &str| problems.iter().any(|p| p.field.ends_with(suffix));
    assert!(has_field("instances[0].paranoia"));
    assert!(has_field("instances[0].bodyLimitMb"));
    assert!(has_field("instances[0].skipBodyPaths"));
    assert!(has_field("instances[0].safeline.addr"));
    assert!(has_field("instances[0].safeline.timeoutMs"));
    assert!(has_field("instances[0].safeline.bodyLimitKb"));
    assert!(has_field("instances[1].paranoia"));
    assert!(
        problems
            .iter()
            .any(|p| p.field == "instances[1].key" && p.reason.contains("duplicate"))
    );
}

#[test]
fn missing_or_disabled_instance_passes() {
    let mut disabled = base_instance("off");
    disabled.enable = false;

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![disabled],
        },
        None,
        Arc::new(SystemTransport),
    );

    assert!(!mgr.has("nonexistent"));
    assert!(!mgr.has("off"));

    let mut req1 = WafRequest::new("GET", "/?id=1%20UNION%20SELECT%201,2,3--");
    assert_eq!(mgr.check("nonexistent", &mut req1), Verdict::Pass);

    let mut req2 = WafRequest::new("GET", "/?id=1%20UNION%20SELECT%201,2,3--");
    assert_eq!(mgr.check("off", &mut req2), Verdict::Pass);
}

#[test]
fn compile_failed_instance_passes_and_reports_error() {
    let mut broken = base_instance("broken");
    broken.rule_sets = vec![custom_ruleset("SecRule BROKEN_SYNTAX_WITHOUT_OPERATOR")];

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![broken],
        },
        None,
        Arc::new(SystemTransport),
    );

    // Compile-failed instance is treated as absent -> passes requests cleanly.
    assert!(!mgr.has("broken"));
    let mut req = WafRequest::new("GET", "/?q=<script>alert(1)</script>");
    assert_eq!(mgr.check("broken", &mut req), Verdict::Pass);

    // Error is recorded for the instance list display and Prometheus metrics.
    let status = mgr.instance_status("broken");
    assert!(!status.active);
    assert!(
        status.last_error.is_some(),
        "expected compile error to be recorded"
    );

    let prom = write_text(&mgr.samples());
    assert!(prom.contains("ferrumgate_waf_compile_errors{instance=\"broken\"} 1"));
}

#[tokio::test]
async fn admin_session_bypasses_waf() {
    let safeline_calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&safeline_calls);
    let transport = duplex_transport(move |mut server| {
        let calls_srv = Arc::clone(&calls_srv);
        async move {
            calls_srv.fetch_add(1, Ordering::SeqCst);
            let _ = t1k::read_message(&mut server).await;
            let _ = t1k::write_frame(
                &mut server,
                &t1k::Frame::new(t1k::TAG_HEADER, true, "action: block\nstatus: 403\n"),
            )
            .await;
            let _ = server.flush().await;
        }
    });

    let mut inst = base_instance("admin-test");
    inst.safeline = SafeLine {
        enable: true,
        addr: "127.0.0.1:8000".to_owned(),
        timeout_ms: 1000,
        body_limit_kb: 1024,
        fail_closed: true,
    };

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![inst],
        },
        None,
        transport,
    );

    // Valid full admin session bypasses BOTH SecLang and SafeLine!
    let mut admin_req = WafRequest::new("POST", "/admin/save")
        .with_header("Content-Type", "application/x-www-form-urlencoded")
        .with_body(b"script=<script>alert(1)</script>&path=../../etc/passwd")
        .with_bypass(BypassContext::valid_admin());
    assert_eq!(
        mgr.check_async("admin-test", &mut admin_req).await,
        Verdict::Pass
    );
    assert_eq!(admin_req.outcome.bypassed, Some(BypassReason::AdminSession));
    assert_eq!(
        safeline_calls.load(Ordering::SeqCst),
        0,
        "valid admin session must skip SafeLine too"
    );

    // Read-only admin account is STILL inspected and blocked.
    let mut readonly_req = WafRequest::new("GET", "/?q=<script>alert(1)</script>")
        .with_bypass(BypassContext::readonly_admin());
    assert!(
        mgr.check_async("admin-test", &mut readonly_req)
            .await
            .is_blocked(),
        "readonly admin must still be inspected"
    );
    assert!(safeline_calls.load(Ordering::SeqCst) >= 1);

    // Other-instance admin session is STILL inspected and blocked.
    let mut other_req =
        WafRequest::new("GET", "/?q=<script>alert(1)</script>").with_bypass(BypassContext {
            admin_session: AdminSession::OtherInstance,
            ..BypassContext::default()
        });
    assert!(
        mgr.check_async("admin-test", &mut other_req)
            .await
            .is_blocked()
    );
}

#[test]
fn trusted_authed_user_bypasses_waf() {
    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![base_instance("site-waf")],
        },
        None,
        Arc::new(SystemTransport),
    );

    let trust_users = SiteTrustPolicy {
        trust_auth_users: true,
        trust_backend_auth_marker: false,
    };

    // Verified FerrumGate authenticated user bypasses when trust_auth_users is enabled.
    let mut trusted_req = WafRequest::new("GET", "/?id=1%20UNION%20SELECT%201,2--").with_bypass(
        BypassContext::visitor(VisitorAuth::TrustedUser, trust_users),
    );
    assert_eq!(mgr.check("site-waf", &mut trusted_req), Verdict::Pass);
    assert_eq!(
        trusted_req.outcome.bypassed,
        Some(BypassReason::TrustedAuthUser)
    );

    // Wildcard OAuth, forward auth, share link, and guests MUST still be blocked.
    for cred in [
        VisitorAuth::WildcardOAuth,
        VisitorAuth::ForwardAuth,
        VisitorAuth::ShareLink,
        VisitorAuth::Guest,
    ] {
        let mut req = WafRequest::new("GET", "/?id=1%20UNION%20SELECT%201,2--")
            .with_bypass(BypassContext::visitor(cred, trust_users));
        assert!(
            mgr.check("site-waf", &mut req).is_blocked(),
            "{cred:?} must NOT bypass WAF"
        );
    }

    // Dual-layer backend auth marker bypasses only when trust_backend_auth_marker is enabled.
    let trust_backend = SiteTrustPolicy {
        trust_auth_users: false,
        trust_backend_auth_marker: true,
    };
    let mut dual_req = WafRequest::new("GET", "/?id=1%20UNION%20SELECT%201,2--").with_bypass(
        BypassContext::visitor(VisitorAuth::BackendAuthMarker, trust_backend),
    );
    assert_eq!(mgr.check("site-waf", &mut dual_req), Verdict::Pass);
    assert_eq!(
        dual_req.outcome.bypassed,
        Some(BypassReason::BackendAuthMarker)
    );
}

#[test]
fn body_over_limit_rejects_413() {
    let mut inst = base_instance("reject-limit");
    inst.body_limit_mb = 1; // 1 MiB
    inst.body_limit_action = BodyLimitAction::Reject;

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![inst],
        },
        None,
        Arc::new(SystemTransport),
    );

    let big_body = vec![b'a'; 1024 * 1024 + 16];
    let mut req = WafRequest::new("POST", "/upload")
        .with_header("Content-Type", "text/plain")
        .with_body(&big_body);

    match mgr.check("reject-limit", &mut req) {
        Verdict::Block {
            status, event_id, ..
        } => {
            assert_eq!(status, 413);
            assert!(event_id.is_some());
            assert_eq!(req.outcome.deny, Some("waf"));
        }
        other => panic!("expected 413 block, got {other:?}"),
    }
}

#[test]
fn body_partial_forwards_rest() {
    let mut inst = base_instance("partial-limit");
    inst.body_limit_mb = 1; // 1 MiB
    inst.body_limit_action = BodyLimitAction::Partial;

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![inst],
        },
        None,
        Arc::new(SystemTransport),
    );

    // Benign 1 MiB prefix + trailing payload beyond the 1 MiB limit:
    // Partial mode inspects only the first 1 MiB and leaves the remainder untouched for forwarding!
    let mut body = vec![b'x'; 1024 * 1024];
    let tail = b"<script>alert(1)</script>TAIL-DATA";
    body.extend_from_slice(tail);

    let mut req = WafRequest::new("POST", "/upload")
        .with_header("Content-Type", "text/plain")
        .with_body(&body);
    assert_eq!(mgr.check("partial-limit", &mut req), Verdict::Pass);
    assert_eq!(req.outcome.body_inspected_bytes, 1024 * 1024);
    assert_eq!(req.outcome.body_remainder_bytes, tail.len());
    assert_eq!(req.uninspected_remainder(), tail);
    assert_eq!(req.forwarded_body(), body.as_slice());

    // Conversely, an attack inside the inspected prefix IS still caught and blocked.
    let mut evil_prefix = b"q=<script>alert(1)</script>".to_vec();
    evil_prefix.resize(1024 * 1024 + 64, b'y');
    let mut evil_req = WafRequest::new("POST", "/upload")
        .with_header("Content-Type", "application/x-www-form-urlencoded")
        .with_body(&evil_prefix);
    assert!(mgr.check("partial-limit", &mut evil_req).is_blocked());
}

#[test]
fn skip_body_paths_skips_body_only() {
    let mut inst = base_instance("skip-paths");
    inst.skip_body_paths = "/api/upload\n/remote.php/dav/".to_owned();

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![inst],
        },
        None,
        Arc::new(SystemTransport),
    );

    // Attack in body on skipped path -> passes because body is skipped.
    let mut skipped_body_req = WafRequest::new("POST", "/api/upload/file")
        .with_header("Content-Type", "application/x-www-form-urlencoded")
        .with_body(b"payload=<script>alert(1)</script>&sql=1 UNION SELECT 1,2,3--");
    assert_eq!(
        mgr.check("skip-paths", &mut skipped_body_req),
        Verdict::Pass
    );
    assert_eq!(
        skipped_body_req.outcome.body_skipped,
        Some(BodySkipReason::SkipBodyPath)
    );
    assert_eq!(skipped_body_req.outcome.body_inspected_bytes, 0);

    // Attack in query string on the SAME skipped path -> STILL blocked!
    let mut query_attack_req =
        WafRequest::new("POST", "/api/upload/file?q=<script>alert(1)</script>")
            .with_header("Content-Type", "text/plain")
            .with_body(b"benign file bytes");
    assert!(
        mgr.check("skip-paths", &mut query_attack_req).is_blocked(),
        "headers/URI/query must still be inspected even when body is skipped"
    );
}

#[test]
fn webdav_mode_allows_methods_and_headers() {
    let standard = base_instance("std");
    let mut webdav = base_instance("dav");
    webdav.webdav = true;

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![standard, webdav],
        },
        None,
        Arc::new(SystemTransport),
    );

    // Standard instance blocks PROPFIND, Lock-Token/If/Content-Range, and binary Content-Type.
    let mut std_propfind = WafRequest::new("PROPFIND", "/dav/");
    assert!(mgr.check("std", &mut std_propfind).is_blocked());

    let mut std_hdr = WafRequest::new("POST", "/dav/file")
        .with_header("Lock-Token", "<urn:uuid:1234>")
        .with_header("Content-Type", "application/octet-stream");
    assert!(mgr.check("std", &mut std_hdr).is_blocked());

    // WebDAV instance allows all WebDAV methods, WebDAV headers, and arbitrary upload Content-Type.
    for method in [
        "PUT",
        "DELETE",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    ] {
        let mut req = WafRequest::new(method, "/dav/docs/report.bin")
            .with_header("Lock-Token", "<urn:uuid:1234>")
            .with_header("If", "(<urn:uuid:1234>)")
            .with_header("Content-Range", "bytes 0-10/20")
            .with_header("Content-Type", "application/octet-stream")
            .with_body(b"binary-data-content");
        assert_eq!(
            mgr.check("dav", &mut req),
            Verdict::Pass,
            "WebDAV mode should allow {method} with WebDAV headers and binary Content-Type"
        );
    }

    // Real SQLi/XSS attacks on WebDAV instance are still caught!
    let mut dav_attack = WafRequest::new("PROPFIND", "/dav/?id=1%20UNION%20SELECT%201,2,3--");
    assert!(mgr.check("dav", &mut dav_attack).is_blocked());
}

#[test]
fn expect_100_continue_allowed() {
    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![base_instance("std")],
        },
        None,
        Arc::new(SystemTransport),
    );

    // Expect: 100-continue is always allowed even when webdav is false.
    let mut req_ok = WafRequest::new("POST", "/upload")
        .with_header("Expect", "100-continue")
        .with_header("Content-Type", "text/plain")
        .with_body(b"hello world");
    assert_eq!(mgr.check("std", &mut req_ok), Verdict::Pass);

    // Unexpected Expect value still triggers protocol enforcement.
    let mut req_bad = WafRequest::new("POST", "/upload")
        .with_header("Expect", "999-invalid")
        .with_header("Content-Type", "text/plain");
    assert!(mgr.check("std", &mut req_bad).is_blocked());
}

#[tokio::test]
async fn detect_mode_logs_but_passes() {
    let bus = EventBus::default();
    let received = Arc::new(AtomicUsize::new(0));
    let received_sub = Arc::clone(&received);
    let _sub = bus
        .subscribe(move |_evt: Arc<Event>| {
            let received_sub = Arc::clone(&received_sub);
            async move {
                received_sub.fetch_add(1, Ordering::SeqCst);
            }
        })
        .expect("subscribe");

    let mut inst = base_instance("detect-only");
    inst.mode = Mode::Detect;

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![inst],
        },
        Some(bus),
        Arc::new(SystemTransport),
    );

    let mut req = WafRequest::new("GET", "/search?q=<script>alert(1)</script>")
        .with_host("blog.example.com")
        .with_remote_addr(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));

    let verdict = mgr.check_async("detect-only", &mut req).await;
    assert_eq!(verdict, Verdict::DetectPass);
    assert_eq!(req.outcome.deny, None);
    assert!(req.outcome.event_id.is_some());

    let status = mgr.instance_status("detect-only");
    assert_eq!(status.blocked_count, 0);
    assert_eq!(status.detected_count, 1);
    assert!(status.hit_count >= 1);

    let logs = mgr.query_logs(&LogFilter {
        host: Some("blog.example.com".to_owned()),
        ..LogFilter::default()
    });
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].action, "detected");
    assert_eq!(logs[0].mode, "detect");

    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        received.load(Ordering::SeqCst),
        0,
        "detect mode must not emit waf.blocked events"
    );
}

#[tokio::test]
async fn block_records_deny_waf_and_emits_event() {
    let bus = EventBus::default();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Arc<Event>>(8);
    let _sub = bus
        .subscribe(move |evt: Arc<Event>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(evt).await;
            }
        })
        .expect("subscribe");

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![base_instance("prod")],
        },
        Some(bus),
        Arc::new(SystemTransport),
    );

    // 1. Browser client (`Accept: text/html`) receives HTML block page with event ID.
    let mut browser_req = WafRequest::new("GET", "/login?user=' OR '1'='1")
        .with_host("app.example.com")
        .with_header("Accept", "text/html,application/xhtml+xml")
        .with_remote_addr(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));

    let verdict = mgr.check_async("prod", &mut browser_req).await;
    let html_eid = match &verdict {
        Verdict::Block {
            status,
            body,
            event_id,
        } => {
            assert_eq!(*status, 403);
            assert_eq!(verdict.content_type(), "text/html; charset=utf-8");
            let eid = event_id.clone().expect("event_id");
            let html = String::from_utf8_lossy(body);
            assert!(html.contains("<!DOCTYPE html>"));
            assert!(html.contains(&eid));
            eid
        }
        other => panic!("expected Block verdict, got {other:?}"),
    };
    assert_eq!(browser_req.outcome.deny, Some("waf"));

    // 2. Non-browser API client receives JSON with event_id.
    let mut api_req = WafRequest::new("GET", "/api/items?q=<script>alert(1)</script>")
        .with_host("api.example.com")
        .with_header("Accept", "application/json");
    let api_verdict = mgr.check_async("prod", &mut api_req).await;
    match &api_verdict {
        Verdict::Block {
            status,
            body,
            event_id,
        } => {
            assert_eq!(*status, 403);
            assert_eq!(
                api_verdict.content_type(),
                "application/json; charset=utf-8"
            );
            let val: serde_json::Value = serde_json::from_slice(body).expect("valid json");
            assert_eq!(val["status"], 403);
            assert_eq!(val["event_id"], event_id.as_deref().unwrap());
        }
        other => panic!("expected Block verdict, got {other:?}"),
    }

    // 3. Verify `waf.blocked` event arrived on the EventBus.
    let evt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("event timeout")
        .expect("event received");
    assert_eq!(evt.kind, Kind::WafBlocked);
    assert_eq!(evt.module, "waf");
    assert!(
        evt.fields
            .iter()
            .any(|(k, v)| *k == "eventId" && v == &html_eid)
    );
    assert!(evt.fields.iter().any(|(k, v)| *k == "deny" && v == "waf"));
    assert!(
        evt.fields
            .iter()
            .any(|(k, v)| *k == "ip" && v == "198.51.100.7")
    );

    // 4. Verify counters, hit logs, and Prometheus metrics.
    let status = mgr.instance_status("prod");
    assert_eq!(status.blocked_count, 2);
    assert!(status.hit_count >= 2);

    let prom = write_text(&mgr.samples());
    assert!(prom.contains("ferrumgate_waf_blocked_total{instance=\"prod\"} 2"));
    assert!(prom.contains("ferrumgate_waf_requests_total{instance=\"prod\"} 2"));
}

#[tokio::test]
async fn safeline_heartbeat_and_example_attack() {
    let seen_heartbeat = Arc::new(AtomicUsize::new(0));
    let seen_example_host = Arc::new(AtomicUsize::new(0));
    let seen_example_ip = Arc::new(AtomicUsize::new(0));

    let hb = Arc::clone(&seen_heartbeat);
    let host = Arc::clone(&seen_example_host);
    let ip = Arc::clone(&seen_example_ip);

    let transport = duplex_transport(move |mut server| {
        let hb = Arc::clone(&hb);
        let host = Arc::clone(&host);
        let ip = Arc::clone(&ip);
        async move {
            let frames = t1k::read_message(&mut server).await.expect("read");
            if frames.iter().any(|f| f.tag == t1k::TAG_HEARTBEAT) {
                hb.fetch_add(1, Ordering::SeqCst);
                let _ = t1k::write_frame(
                    &mut server,
                    &t1k::Frame::new(t1k::TAG_HEARTBEAT, true, b"pong"),
                )
                .await;
                let _ = server.flush().await;
                return;
            }
            let head = String::from_utf8_lossy(&frames[0].payload);
            if head.contains("Host: gately-test.invalid") {
                host.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(extra) = frames.iter().find(|f| f.tag == t1k::TAG_EXTRA_HEADER) {
                let extra_str = String::from_utf8_lossy(&extra.payload);
                if extra_str.contains("SrcIP:127.0.0.1") {
                    ip.fetch_add(1, Ordering::SeqCst);
                }
            }
            let reply = if head.contains("UNION%20SELECT") {
                "action: block\nstatus: 403\nevent_id: sl-test-99\nreason: SQLi detected\n"
            } else {
                "action: pass\n"
            };
            let _ =
                t1k::write_frame(&mut server, &t1k::Frame::new(t1k::TAG_HEADER, true, reply)).await;
            let _ = server.flush().await;
        }
    });

    let cfg = SafeLine {
        enable: true,
        addr: "127.0.0.1:8000".to_owned(),
        timeout_ms: 1000,
        body_limit_kb: 1024,
        fail_closed: false,
    };
    let client = SafeLineClient::with_transport(&cfg, transport).expect("client");
    let res = client.test_connection().await;

    assert!(res.ok);
    assert!(res.heartbeat_ok);
    assert!(res.example_blocked);
    assert_eq!(res.status, Some(403));
    assert_eq!(res.event_id.as_deref(), Some("sl-test-99"));
    assert_eq!(seen_heartbeat.load(Ordering::SeqCst), 1);
    assert_eq!(seen_example_host.load(Ordering::SeqCst), 1);
    assert_eq!(seen_example_ip.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn safeline_unavailable_passes_or_503() {
    let mut fail_open = base_instance("sl-open");
    fail_open.rule_sets.clear();
    fail_open.safeline = SafeLine {
        enable: true,
        addr: "127.0.0.1:8000".to_owned(),
        timeout_ms: 500,
        body_limit_kb: 1024,
        fail_closed: false,
    };

    let mut fail_closed = base_instance("sl-closed");
    fail_closed.rule_sets.clear();
    fail_closed.safeline = SafeLine {
        enable: true,
        addr: "127.0.0.1:8000".to_owned(),
        timeout_ms: 500,
        body_limit_kb: 1024,
        fail_closed: true,
    };

    // 1. Connection refused
    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![fail_open.clone(), fail_closed.clone()],
        },
        None,
        failing_transport("detector offline"),
    );

    let mut req_open = WafRequest::new("GET", "/hello");
    assert_eq!(
        mgr.check_async("sl-open", &mut req_open).await,
        Verdict::Pass
    );
    assert_eq!(mgr.instance_status("sl-open").safeline_failures, 1);
    assert!(mgr.instance_status("sl-open").safeline_error.is_some());

    let mut req_closed = WafRequest::new("GET", "/hello");
    match mgr.check_async("sl-closed", &mut req_closed).await {
        Verdict::Block { status, .. } => assert_eq!(status, 503),
        other => panic!("expected 503 for failClosed, got {other:?}"),
    }
    assert_eq!(mgr.instance_status("sl-closed").safeline_failures, 1);

    // 2. Unrecognized startup response -> treated as unavailable (passes on fail-open, 503 on fail-closed).
    let garbage_transport = duplex_transport(|mut server| async move {
        let _ = t1k::read_message(&mut server).await;
        let _ = t1k::write_frame(
            &mut server,
            &t1k::Frame::new(t1k::TAG_HEADER, true, "warming up...\n"),
        )
        .await;
        let _ = server.flush().await;
    });
    let mgr_garbage = WafManager::from_config(
        &FileConfig {
            instances: vec![fail_open.clone(), fail_closed.clone()],
        },
        None,
        garbage_transport,
    );
    let mut req_g1 = WafRequest::new("GET", "/");
    assert_eq!(
        mgr_garbage.check_async("sl-open", &mut req_g1).await,
        Verdict::Pass
    );
    let mut req_g2 = WafRequest::new("GET", "/");
    match mgr_garbage.check_async("sl-closed", &mut req_g2).await {
        Verdict::Block { status, .. } => assert_eq!(status, 503),
        other => panic!("expected 503 on unrecognized response with failClosed, got {other:?}"),
    }

    // 3. Timeout -> treated as unavailable.
    let slow_transport = duplex_transport(|mut server| async move {
        let _ = t1k::read_message(&mut server).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let mut fast_timeout_closed = fail_closed;
    fast_timeout_closed.safeline.timeout_ms = 50;
    let mgr_slow = WafManager::from_config(
        &FileConfig {
            instances: vec![fast_timeout_closed],
        },
        None,
        slow_transport,
    );
    let mut req_timeout = WafRequest::new("GET", "/");
    match mgr_slow.check_async("sl-closed", &mut req_timeout).await {
        Verdict::Block { status, .. } => assert_eq!(status, 503),
        other => panic!("expected 503 on timeout with failClosed, got {other:?}"),
    }
}

#[tokio::test]
async fn safeline_body_limit() {
    // Default is 1024 KiB.
    let default_cfg = SafeLine {
        enable: true,
        addr: "127.0.0.1:8000".to_owned(),
        ..SafeLine::default()
    };
    assert_eq!(default_cfg.effective_body_limit_bytes(), 1024 * 1024);

    let captured_len = Arc::new(AtomicUsize::new(0));
    let cap_srv = Arc::clone(&captured_len);
    let transport = duplex_transport(move |mut server| {
        let cap_srv = Arc::clone(&cap_srv);
        async move {
            let frames = t1k::read_message(&mut server).await.expect("read");
            let body_len = frames
                .iter()
                .find(|f| f.tag == t1k::TAG_BODY)
                .map(|f| f.payload.len())
                .unwrap_or(0);
            cap_srv.store(body_len, Ordering::SeqCst);
            let _ = t1k::write_frame(
                &mut server,
                &t1k::Frame::new(t1k::TAG_HEADER, true, "action: pass\n"),
            )
            .await;
            let _ = server.flush().await;
        }
    });

    let cfg = SafeLine {
        enable: true,
        addr: "127.0.0.1:8000".to_owned(),
        timeout_ms: 1000,
        body_limit_kb: 4, // 4096 bytes
        fail_closed: false,
    };
    let client = SafeLineClient::with_transport(&cfg, transport).unwrap();
    let payload = vec![b'Z'; 16 * 1024];
    let req = SafeLineRequest {
        method: "POST",
        uri: "/upload",
        protocol: "HTTP/1.1",
        host: "files.example.com",
        headers: &[],
        remote_addr: None,
        body: &payload,
        skip_body: false,
    };
    assert_eq!(client.inspect(&req).await.unwrap(), SafeLineVerdict::Pass);
    assert_eq!(captured_len.load(Ordering::SeqCst), 4096);
}

#[tokio::test]
async fn safeline_addr_unix_or_tcp() {
    assert!(matches!(
        SafeLineAddr::parse("127.0.0.1:8000"),
        Ok(SafeLineAddr::Tcp { port: 8000, .. })
    ));
    assert!(matches!(
        SafeLineAddr::parse("[::1]:9000"),
        Ok(SafeLineAddr::Tcp { port: 9000, .. })
    ));
    assert!(matches!(
        SafeLineAddr::parse("unix:/tmp/safeline.sock"),
        Ok(SafeLineAddr::Unix(_))
    ));
    assert!(SafeLineAddr::parse("unix:relative.sock").is_err());

    // Verify SafeLineClient dispatches both Tcp and Unix parsed addresses to its transport.
    let seen_addrs = Arc::new(tokio::sync::Mutex::new(Vec::<SafeLineAddr>::new()));
    let seen_clone = Arc::clone(&seen_addrs);
    let recording_transport: Arc<dyn SafeLineTransport> =
        Arc::new(FnTransport(move |addr: &SafeLineAddr| {
            let addr = addr.clone();
            let seen_clone = Arc::clone(&seen_clone);
            async move {
                seen_clone.lock().await.push(addr);
                let (client, mut server) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let frames = t1k::read_message(&mut server).await.expect("read");
                    assert!(frames.iter().any(|f| f.tag == t1k::TAG_HEARTBEAT));
                    t1k::write_frame(
                        &mut server,
                        &t1k::Frame::new(t1k::TAG_HEARTBEAT, true, b"ok"),
                    )
                    .await
                    .expect("write");
                    server.flush().await.expect("flush");
                });
                Ok(Box::new(client) as Box<dyn AsyncReadWrite>)
            }
        }));

    let tcp_client = SafeLineClient::with_transport(
        &SafeLine {
            enable: true,
            addr: "127.0.0.1:8000".to_owned(),
            ..SafeLine::default()
        },
        Arc::clone(&recording_transport),
    )
    .expect("tcp client");
    tcp_client.heartbeat().await.expect("tcp heartbeat");

    let unix_client = SafeLineClient::with_transport(
        &SafeLine {
            enable: true,
            addr: "unix:/var/run/safeline/snserver.sock".to_owned(),
            ..SafeLine::default()
        },
        Arc::clone(&recording_transport),
    )
    .expect("unix client");
    unix_client.heartbeat().await.expect("unix heartbeat");

    let addrs = seen_addrs.lock().await;
    assert_eq!(addrs.len(), 2);
    assert!(matches!(&addrs[0], SafeLineAddr::Tcp { host, port: 8000 } if host == "127.0.0.1"));
    assert!(
        matches!(&addrs[1], SafeLineAddr::Unix(p) if p.to_str() == Some("/var/run/safeline/snserver.sock"))
    );

    // On Unix, also exercise real OS UnixListener/UnixStream when the environment permits socket connect.
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("t1k.sock");
        if let Ok(listener) = tokio::net::UnixListener::bind(&sock_path) {
            let server = tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await
                    && let Ok(frames) = t1k::read_message(&mut stream).await
                    && frames.iter().any(|f| f.tag == t1k::TAG_HEARTBEAT)
                {
                    let _ = t1k::write_frame(
                        &mut stream,
                        &t1k::Frame::new(t1k::TAG_HEARTBEAT, true, b"ok"),
                    )
                    .await;
                    let _ = stream.flush().await;
                }
            });

            let cfg = SafeLine {
                enable: true,
                addr: format!("unix:{}", sock_path.display()),
                timeout_ms: 1000,
                body_limit_kb: 1024,
                fail_closed: false,
            };
            let client = SafeLineClient::new(&cfg).expect("os unix client");
            match client.heartbeat().await {
                Ok(()) => server.await.expect("unix server task"),
                Err(fg_waf::SafeLineError::Connect(msg))
                    if msg.contains("Operation not permitted")
                        || msg.contains("Permission denied") =>
                {
                    server.abort();
                }
                Err(other) => panic!("unexpected OS unix heartbeat error: {other}"),
            }
        }
    }
}

#[test]
fn grpc_streaming_skips_body_while_http1_fake_grpc_is_inspected() {
    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![base_instance("grpc-test")],
        },
        None,
        Arc::new(SystemTransport),
    );

    // Real HTTP/2 gRPC with unknown Content-Length skips body inspection.
    let mut h2_grpc = WafRequest::new("POST", "/svc.Greeter/Stream")
        .with_protocol("HTTP/2")
        .with_header("Content-Type", "application/grpc")
        .with_body(b"<script>alert(1)</script>");
    // Note: Content-Type application/grpc fails CRS 920420 unless WebDAV or custom rule allows it;
    // verify body skip reason is recorded cleanly.
    let _ = mgr.check("grpc-test", &mut h2_grpc);
    assert_eq!(
        h2_grpc.outcome.body_skipped,
        Some(BodySkipReason::GrpcStreaming)
    );
    assert_eq!(h2_grpc.outcome.body_inspected_bytes, 0);

    // Fake gRPC over HTTP/1.1 IS inspected!
    let mut fake_grpc = WafRequest::new("POST", "/svc.Greeter/Stream")
        .with_protocol("HTTP/1.1")
        .with_header("Content-Type", "application/grpc")
        .with_body(b"payload=<script>alert(1)</script>");
    assert!(mgr.check("grpc-test", &mut fake_grpc).is_blocked());
    assert_eq!(fake_grpc.outcome.body_skipped, None);
    assert!(fake_grpc.outcome.body_inspected_bytes > 0);
}

#[test]
fn sqli_xss_lfi_rce_end_to_end_blocking_and_ruleset_order() {
    let mut pl1 = base_instance("pl1");
    pl1.paranoia = 1;

    let mut pl2 = base_instance("pl2");
    pl2.paranoia = 2;

    // Rule-set order: CRS followed by custom SecRuleRemoveById disables rule 941110 & 941100.
    let mut custom_remove = base_instance("remove-xss");
    custom_remove.rule_sets = vec![
        crs_ruleset(),
        custom_ruleset("SecRuleRemoveById 941100 941110"),
    ];

    let mgr = WafManager::from_config(
        &FileConfig {
            instances: vec![pl1, pl2, custom_remove],
        },
        None,
        Arc::new(SystemTransport),
    );

    // Benign traffic passes cleanly.
    let mut clean = WafRequest::new("GET", "/articles/rust-waf?page=2&sort=newest")
        .with_host("docs.example.com")
        .with_header("User-Agent", "Mozilla/5.0");
    assert_eq!(mgr.check("pl1", &mut clean), Verdict::Pass);

    // SQLi blocked.
    let mut sqli = WafRequest::new(
        "GET",
        "/items?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
    );
    assert!(mgr.check("pl1", &mut sqli).is_blocked());

    // XSS blocked.
    let mut xss = WafRequest::new("GET", "/search?q=<script>alert(document.cookie)</script>");
    assert!(mgr.check("pl1", &mut xss).is_blocked());

    // LFI / Path Traversal blocked.
    let mut lfi = WafRequest::new("GET", "/download?file=../../../../etc/passwd");
    assert!(mgr.check("pl1", &mut lfi).is_blocked());

    // RCE / Command injection blocked.
    let mut rce = WafRequest::new("GET", "/ping?host=127.0.0.1;cat%20/etc/passwd");
    assert!(mgr.check("pl1", &mut rce).is_blocked());

    // PL2 rule (942200) triggers on PL2 instance, not on PL1 for `/*!` comment hint alone.
    let mut pl2_only = WafRequest::new("GET", "/search?q=/*!50000hello*/");
    assert_eq!(mgr.check("pl1", &mut pl2_only), Verdict::Pass);
    let mut pl2_hit = WafRequest::new("GET", "/search?q=/*!50000hello*/");
    assert!(mgr.check("pl2", &mut pl2_hit).is_blocked());

    // SecRuleRemoveById after CRS disables XSS rules while keeping SQLi active.
    let mut xss_removed = WafRequest::new("GET", "/search?q=<script>alert(1)</script>");
    assert_eq!(mgr.check("remove-xss", &mut xss_removed), Verdict::Pass);
    let mut sqli_still_blocked = WafRequest::new("GET", "/items?id=1%20UNION%20SELECT%201,2--");
    assert!(
        mgr.check("remove-xss", &mut sqli_still_blocked)
            .is_blocked()
    );
}

#[tokio::test]
async fn routes_crud_batch_crs_and_safeline_test_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(tmp.path()).expect("open config store");

    let transport = duplex_transport(|mut server| async move {
        let frames = t1k::read_message(&mut server).await.expect("read");
        if frames.iter().any(|f| f.tag == t1k::TAG_HEARTBEAT) {
            let _ = t1k::write_frame(
                &mut server,
                &t1k::Frame::new(t1k::TAG_HEARTBEAT, true, b"ok"),
            )
            .await;
        } else {
            let _ = t1k::write_frame(
                &mut server,
                &t1k::Frame::new(
                    t1k::TAG_HEADER,
                    true,
                    "action: block\nstatus: 403\nevent_id: api-test-1\n",
                ),
            )
            .await;
        }
        let _ = server.flush().await;
    });

    let module = Module::new(
        Arc::clone(&store),
        Deps {
            events: Some(EventBus::default()),
            safeline_transport: Some(transport),
        },
    )
    .expect("create waf module");
    let manager = module.manager();
    let router = module.mount(Router::new());

    // 1. Initially empty list.
    let (status, list) =
        send_router_request(&router, Method::GET, "/api/waf/instances", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 0);

    // 2. Create instance (auto-generated 12-hex key).
    let create_body = r#"{
        "name": "Primary WAF",
        "group": "prod",
        "enable": true,
        "mode": "block",
        "paranoia": 1,
        "ruleSets": [{"enable": true, "kind": "crs", "param": "*"}]
    }"#;
    let (status, created) = send_router_request(
        &router,
        Method::POST,
        "/api/waf/instances",
        Some(create_body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let key1 = created["key"].as_str().expect("generated key").to_owned();
    assert_eq!(key1.len(), 12);
    assert_eq!(created["active"], true);
    assert!(manager.has(&key1));

    // Verify invalid payload returns 400 with problems.
    let (status, bad_resp) = send_router_request(
        &router,
        Method::POST,
        "/api/waf/instances",
        Some(r#"{"name":"Bad","paranoia":9}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!bad_resp["problems"].as_array().unwrap().is_empty());

    // 3. Copy instance.
    let (status, copied) = send_router_request(
        &router,
        Method::POST,
        &format!("/api/waf/instances/{key1}/copy"),
        Some("{}"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let key2 = copied["key"].as_str().expect("copied key").to_owned();
    assert_ne!(key1, key2);

    // 4. Update instance (PUT).
    let (status, updated) = send_router_request(
        &router,
        Method::PUT,
        &format!("/api/waf/instances/{key2}"),
        Some(r#"{"name":"WebDAV WAF","enable":true,"webdav":true,"mode":"detect","paranoia":2}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["name"], "WebDAV WAF");
    assert_eq!(updated["webdav"], true);
    assert_eq!(updated["mode"], "detect");

    // 5. Reorder instances.
    let (status, _) = send_router_request(
        &router,
        Method::PUT,
        "/api/waf/instances-order",
        Some(&format!(r#"{{"keys":["{key2}","{key1}"]}}"#)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, list) = send_router_request(&router, Method::GET, "/api/waf/instances", None).await;
    assert_eq!(list[0]["key"], key2);
    assert_eq!(list[1]["key"], key1);

    // 6. Toggle enable & batch enable & batch group.
    let (status, _) = send_router_request(
        &router,
        Method::PUT,
        &format!("/api/waf/instances/{key1}/enable"),
        Some(r#"{"enable":false}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!manager.has(&key1));

    let (status, batch_en) = send_router_request(
        &router,
        Method::PUT,
        "/api/waf/instances-enable",
        Some(&format!(r#"{{"keys":["{key1}","{key2}"],"enable":true}}"#)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(batch_en["changed"], 1);
    assert!(manager.has(&key1));

    let (status, _) = send_router_request(
        &router,
        Method::PUT,
        "/api/waf/instances-group",
        Some(&format!(r#"{{"keys":["{key1}","{key2}"],"group":"edge"}}"#)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 7. POST /api/waf/safeline/test.
    let (status, sl_json) = send_router_request(
        &router,
        Method::POST,
        "/api/waf/safeline/test",
        Some(r#"{"addr":"127.0.0.1:8000","timeoutMs":1000}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sl_res: SafeLineTestResult = serde_json::from_value(sl_json).expect("safeline test result");
    assert!(sl_res.ok);
    assert!(sl_res.heartbeat_ok);
    assert!(sl_res.example_blocked);
    assert_eq!(sl_res.event_id.as_deref(), Some("api-test-1"));

    // 8. GET /api/waf/crs and GET /api/waf/crs/{file}.
    let (status, crs_list) = send_router_request(&router, Method::GET, "/api/waf/crs", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(crs_list["version"], CRS_VERSION);
    assert!(crs_list["files"].as_array().unwrap().len() >= 8);

    let (status, sqli_file) = send_router_request(
        &router,
        Method::GET,
        "/api/waf/crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        sqli_file["content"]
            .as_str()
            .unwrap()
            .contains("@detectSQLi")
    );

    let (status, _) =
        send_router_request(&router, Method::GET, "/api/waf/crs/MISSING.conf", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 9. Trigger a block and query /api/waf/hits?host=shop.example.com.
    let mut attack =
        WafRequest::new("GET", "/cart?id=1%20UNION%20SELECT%201,2--").with_host("shop.example.com");
    assert!(manager.check(&key1, &mut attack).is_blocked());

    let (status, hits) = send_router_request(
        &router,
        Method::GET,
        "/api/waf/hits?host=shop.example.com",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["host"], "shop.example.com");

    // 10. Batch delete & single delete + verify persisted waf.json.
    let (status, del_one) = send_router_request(
        &router,
        Method::DELETE,
        &format!("/api/waf/instances/{key2}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del_one["removed"], 1);

    let (status, del_batch) = send_router_request(
        &router,
        Method::POST,
        "/api/waf/instances-delete",
        Some(&format!(r#"{{"keys":["{key1}"]}}"#)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del_batch["removed"], 1);
    assert!(!manager.has(&key1));

    // Confirm waf.json was persisted cleanly.
    let persisted: fg_config::Loaded<FileConfig> = store.load(fg_waf::CONFIG_NAME).unwrap();
    assert_eq!(persisted, fg_config::Loaded::Found(FileConfig::default()));

    // 11. Module::ID and graceful drain.
    assert_eq!(Module::ID, "waf");
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let run_task = tokio::spawn(module.run(drain_rx));
    drain_tx.send(true).unwrap();
    run_task.await.unwrap().expect("clean module drain");
}
