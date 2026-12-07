//! Management HTTP API integration tests (WP-69 §4/§6).

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, UNIX_EPOCH},
};

use axum::http::StatusCode;
use fg_config::ConfigStore;
use fg_core::{
    events::{Event, EventBus, Kind},
    sysstat::{HostStats, NetRate, ProcStats, Sysstat},
};
use fg_perf::{
    BackendSnapshot, Deps, Module, PerfService, ProcHandle, RawProc, SiteSnapshot, limits,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

struct StaticSysstat {
    cpu: Mutex<Option<f64>>,
    net: Mutex<Vec<NetRate>>,
}

impl Sysstat for StaticSysstat {
    fn host(&self) -> HostStats {
        HostStats {
            cpu_percent: *self.cpu.lock().unwrap(),
            mem_used: 2048,
            mem_total: 4096,
            net: self.net.lock().unwrap().clone(),
            ..HostStats::default()
        }
    }

    fn proc(&self) -> ProcStats {
        ProcStats {
            cpu_percent: Some(1.5),
            rss_bytes: 32 * 1024 * 1024,
            ..ProcStats::default()
        }
    }
}

/// Pure in-memory bidirectional byte stream so tests run real `axum::serve`
/// HTTP/1.1 without touching OS sockets.
struct PipeStream {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    buf: Vec<u8>,
    pos: usize,
}

fn pipe_pair() -> (PipeStream, PipeStream) {
    let (tx_a, rx_b) = mpsc::unbounded_channel();
    let (tx_b, rx_a) = mpsc::unbounded_channel();
    (
        PipeStream {
            rx: rx_a,
            tx: Some(tx_a),
            buf: Vec::new(),
            pos: 0,
        },
        PipeStream {
            rx: rx_b,
            tx: Some(tx_b),
            buf: Vec::new(),
            pos: 0,
        },
    )
}

impl AsyncRead for PipeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.buf.len() {
            let avail = &self.buf[self.pos..];
            let n = avail.len().min(out.remaining());
            out.put_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(out.remaining());
                out.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.buf = chunk;
                    self.pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PipeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(tx) = &self.tx else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
        };
        tx.send(data.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "peer closed"))?;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx.take();
        Poll::Ready(Ok(()))
    }
}

struct PipeListener {
    rx: mpsc::UnboundedReceiver<PipeStream>,
}

impl axum::serve::Listener for PipeListener {
    type Io = PipeStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(io) => (io, ()),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(())
    }
}

struct Harness {
    connect: mpsc::UnboundedSender<PipeStream>,
    service: Arc<PerfService>,
    sysstat: Arc<StaticSysstat>,
    clock: Arc<AtomicU64>,
    frp_reading: Arc<Mutex<Option<RawProc>>>,
    events: Arc<Mutex<Vec<Arc<Event>>>>,
    _sub: fg_core::events::Subscription,
    _dir: tempfile::TempDir,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let bus = EventBus::default();
    let events = Arc::new(Mutex::new(Vec::new()));
    let capture = Arc::clone(&events);
    let sub = bus
        .subscribe(move |event| {
            let capture = Arc::clone(&capture);
            async move {
                capture.lock().unwrap().push(event);
            }
        })
        .unwrap();

    let clock = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_clone = Arc::clone(&clock);
    let sysstat = Arc::new(StaticSysstat {
        cpu: Mutex::new(Some(95.0)),
        net: Mutex::new(Vec::new()),
    });
    let frp_reading = Arc::new(Mutex::new(Some(RawProc {
        cpu_percent: Some(1.0),
        rss_bytes: Some(1024),
    })));
    let listed_frp = Arc::clone(&frp_reading);
    let sampled_frp = Arc::clone(&frp_reading);
    let deps = Deps {
        sysstat: sysstat.clone(),
        config_mount: Some(dir.path().to_path_buf()),
        site_stats: Some(Arc::new(|| {
            vec![SiteSnapshot {
                name: "blog".to_owned(),
                active: Some(2),
                qps: Some(5.0),
                err5xx: Some(0.0),
                latency_p95: Some(12.0),
                window_requests: 50,
                window_span: Duration::from_secs(60),
                backends_truncated: false,
                backends: vec![BackendSnapshot {
                    name: "up1".to_owned(),
                    healthy: true,
                    conns: 2,
                }],
            }]
        })),
        managed_procs: Some(Arc::new(move || {
            let frp = listed_frp.lock().unwrap().is_some().then(|| ProcHandle {
                key: "frp:main".to_owned(),
                name: "frpc".to_owned(),
                pid: Some(101),
                launch: None,
            });
            frp.into_iter()
                .chain([ProcHandle {
                    key: "tailscale:node1".to_owned(),
                    name: "tailscaled".to_owned(),
                    pid: Some(202),
                    launch: None,
                }])
                .collect()
        })),
        proc_reader: Arc::new(move |handle| match handle.pid {
            Some(101) => sampled_frp.lock().unwrap().unwrap_or_default(),
            Some(202) => RawProc {
                cpu_percent: Some(3.0),
                rss_bytes: Some(2048),
            },
            _ => RawProc::default(),
        }),
        clock: Arc::new(move || {
            UNIX_EPOCH + Duration::from_secs(clock_clone.load(Ordering::SeqCst))
        }),
        sample_interval: Duration::from_secs(5),
    };

    let module = Module::new(store, bus, deps).unwrap();
    let service = module.service();
    let app = module.mount(axum::Router::new());
    let (connect, rx) = mpsc::unbounded_channel();
    let listener = PipeListener { rx };
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Harness {
        connect,
        service,
        sysstat,
        clock,
        frp_reading,
        events,
        _sub: sub,
        _dir: dir,
    }
}

impl Harness {
    async fn send_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, String, String) {
        let (mut client, server) = pipe_pair();
        self.connect.send(server).expect("server running");

        let payload = body.map(|v| v.to_string()).unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let req_bytes = request.as_bytes();
        let mut written = 0;
        while written < req_bytes.len() {
            let n = poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &req_bytes[written..]))
                .await
                .unwrap();
            written += n;
        }

        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let mut buf = ReadBuf::new(&mut chunk);
            poll_fn(|cx| Pin::new(&mut client).poll_read(cx, &mut buf))
                .await
                .unwrap();
            if buf.filled().is_empty() {
                break;
            }
            raw.extend_from_slice(buf.filled());
        }

        let text = String::from_utf8(raw).expect("utf-8 HTTP response");
        let (head, body_raw) = text.split_once("\r\n\r\n").expect("HTTP header/body split");
        let mut lines = head.lines();
        let status_line = lines.next().expect("status line");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .unwrap();
        let mut content_type = String::new();
        let mut chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-type") {
                    content_type = v.trim().to_owned();
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }
        let body = if chunked {
            decode_chunked(body_raw)
        } else {
            body_raw.to_owned()
        };
        (StatusCode::from_u16(code).unwrap(), content_type, body)
    }

    async fn send(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let (status, _, text) = self.send_raw(method, path, body).await;
        let json: Value = serde_json::from_str(&text).unwrap_or_else(|e| {
            panic!("invalid JSON ({status}): {e}: {text}");
        });
        (status, json)
    }
}

fn decode_chunked(mut rest: &str) -> String {
    let mut out = String::new();
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        out.push_str(&after[..size]);
        rest = &after[size + 2..];
    }
    out
}

#[tokio::test]
async fn overview_sites_processes_and_ranges() {
    let h = harness().await;
    h.service.sample_once().await;
    h.clock.fetch_add(60, Ordering::SeqCst);
    h.service.sample_once().await;

    // Default and explicit ranges
    for (path, expected_range, expected_step) in [
        ("/api/perf/overview", "60s", 5),
        ("/api/perf/overview?range=60s", "60s", 5),
        ("/api/perf/overview?range=1h", "1h", 60),
        ("/api/perf/overview?range=24h", "24h", 300),
    ] {
        let (status, body) = h.send("GET", path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["range"], expected_range);
        assert_eq!(body["step"], expected_step);
        assert!(
            !body["series"]["hostCpu"]["points"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    // Invalid range returns 400
    let (status, _) = h.send("GET", "/api/perf/overview?range=7d", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Sites view
    let (status, sites) = h.send("GET", "/api/perf/sites", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sites.as_array().unwrap().len(), 1);
    assert_eq!(sites[0]["name"], "blog");
    assert_eq!(sites[0]["healthyBackends"], 1);

    // Processes view (unscoped and scoped)
    let (status, procs) = h.send("GET", "/api/perf/processes", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(procs["processes"].as_array().unwrap().len(), 2);
    assert_eq!(procs["totalCpu"], 4.0);
    assert_eq!(procs["totalRss"], 3072);

    let (status, scoped) = h.send("GET", "/api/perf/processes?scope=frp", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(scoped["processes"].as_array().unwrap().len(), 1);
    assert_eq!(scoped["processes"][0]["key"], "frp:main");
    assert_eq!(scoped["totalCpu"], 1.0);
    assert_eq!(scoped["totalRss"], 1024);
}

#[tokio::test]
async fn gone_process_retains_the_last_measurement_after_an_unavailable_sample() {
    let h = harness().await;
    let path = "/api/perf/processes?scope=frp";
    h.service.sample_once().await;
    let (status, initial) = h.send("GET", path, None).await;
    assert_eq!(status, StatusCode::OK);
    let initial = &initial["processes"][0];
    assert_eq!(initial["sampleStatus"], "available");
    assert!(initial["sampledAt"].is_string());

    *h.frp_reading.lock().unwrap() = Some(RawProc::default());
    h.clock.fetch_add(5, Ordering::SeqCst);
    h.service.sample_once().await;
    let (_, unavailable) = h.send("GET", path, None).await;
    let unavailable = &unavailable["processes"][0];
    assert_eq!(unavailable["sampleStatus"], "unavailable");
    for field in ["cpu", "rss", "sampledAt"] {
        assert_eq!(unavailable[field], Value::Null, "unavailable {field}");
    }

    *h.frp_reading.lock().unwrap() = None;
    h.clock.fetch_add(5, Ordering::SeqCst);
    h.service.sample_once().await;
    let (_, gone) = h.send("GET", path, None).await;
    let gone = &gone["processes"][0];
    assert_eq!(gone["sampleStatus"], "gone");
    for field in ["cpu", "rss", "sampledAt"] {
        assert_eq!(gone[field], initial[field], "last measured {field}");
    }
    assert_eq!(gone["history"], unavailable["history"]);

    h.clock
        .fetch_add(limits::GONE_GRACE.as_secs(), Ordering::SeqCst);
    h.service.sample_once().await;
    let (_, expired) = h.send("GET", path, None).await;
    assert_eq!(expired["processes"], json!([]));
    assert_eq!(expired["totalCpu"], Value::Null);
    assert_eq!(expired["totalRss"], Value::Null);
}

#[tokio::test]
async fn managed_process_snapshot_uses_the_latest_sample_after_clock_rollback() {
    let h = harness().await;
    let path = "/api/perf/processes?scope=frp";
    let (status, empty) = h.send("GET", path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["sampledAt"], Value::Null);
    assert_eq!(empty["sampleAgeMs"], Value::Null);

    h.service.sample_once().await;
    let (_, first) = h.send("GET", path, None).await;
    let first_row = &first["processes"][0];
    assert_eq!(first["sampledAt"], first_row["sampledAt"]);
    assert_eq!(first_row["rss"], 1024);

    h.clock.fetch_sub(60, Ordering::SeqCst);
    *h.frp_reading.lock().unwrap() = Some(RawProc {
        cpu_percent: Some(2.0),
        rss_bytes: Some(4096),
    });
    h.service.sample_once().await;
    let (status, latest) = h.send("GET", path, None).await;
    assert_eq!(status, StatusCode::OK);
    let latest_row = &latest["processes"][0];
    assert_eq!(latest_row["rss"], 4096);
    assert_ne!(first["sampledAt"], latest_row["sampledAt"]);
    assert_eq!(latest["sampledAt"], latest_row["sampledAt"]);
    assert!(latest["sampleAgeMs"].is_u64());
    assert_eq!(latest_row["history"], first_row["history"]);
}

#[tokio::test]
async fn overview_returns_only_the_requested_existing_series() {
    let h = harness().await;
    h.service.sample_once().await;
    let (status, full) = h.send("GET", "/api/perf/overview?range=24h", None).await;
    assert_eq!(status, StatusCode::OK);
    let full_series = full["series"].as_object().unwrap();
    assert_eq!(full_series.len(), 15);

    for (key, expected) in full_series {
        let path = format!("/api/perf/overview?range=24h&metric={key}");
        let (status, body) = h.send("GET", &path, None).await;
        assert_eq!(status, StatusCode::OK, "series {key}");
        assert_eq!(body["range"], full["range"]);
        assert_eq!(body["step"], full["step"]);
        assert_eq!(body["alerts"], full["alerts"]);
        let returned = body["series"].as_object().unwrap();
        assert_eq!(returned.len(), 1);
        assert_eq!(returned.get(key), Some(expected));
    }

    for query in [
        "metric",
        "metric=",
        "metric=host",
        "metric=HostCpu",
        "metric=hostCpu,hostMem",
        "metric=hostCpu&metric=hostMem",
    ] {
        let path = format!("/api/perf/overview?{query}");
        let (status, body) = h.send("GET", &path, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "query {query}");
        assert_eq!(
            body["error"],
            "invalid metric; expected one declared performance series key"
        );
    }
}

#[tokio::test]
async fn overview_network_rates_preserve_byte_units_and_missing_samples() {
    let h = harness().await;
    // Start on a five-minute boundary so each fixture bucket is explicit.
    let first = 1_700_000_100;
    for (elapsed, counters) in [
        (0, Some((100, 400))),
        (5, Some((650, 550))),
        (10, Some((650, 550))),
        (15, Some((20, 560))),
        (20, None),
        (25, Some((120, 860))),
        (60, None),
        (300, None),
    ] {
        h.clock.store(first + elapsed, Ordering::SeqCst);
        *h.sysstat.net.lock().unwrap() = counters.map_or_else(Vec::new, |(received, sent)| {
            vec![
                NetRate {
                    interface: "fixture-private-interface".into(),
                    received,
                    sent,
                },
                NetRate {
                    interface: "lo".into(),
                    received: 10_000 + elapsed * 200,
                    sent: 10_000 + elapsed * 500,
                },
            ]
        });
        h.service.sample_once().await;
    }

    for (range, step, received, sent) in [
        (
            "60s",
            5,
            vec![
                None,
                Some(110.0),
                Some(0.0),
                None,
                None,
                Some(10.0),
                None,
                None,
            ],
            vec![
                None,
                Some(30.0),
                Some(0.0),
                None,
                None,
                Some(30.0),
                None,
                None,
            ],
        ),
        (
            "1h",
            60,
            vec![Some(40.0), None, None],
            vec![Some(20.0), None, None],
        ),
        ("24h", 300, vec![Some(40.0), None], vec![Some(20.0), None]),
    ] {
        let path = format!("/api/perf/overview?range={range}");
        let (status, overview) = h.send("GET", &path, None).await;
        assert_eq!(status, StatusCode::OK);
        for (key, expected) in [("netRxBps", received), ("netTxBps", sent)] {
            let series = &overview["series"][key];
            assert_eq!(series["range"], range);
            assert_eq!(series["step"], step);
            let points = series["points"].as_array().unwrap();
            let values: Vec<_> = points.iter().map(|point| point["value"].as_f64()).collect();
            assert_eq!(values, expected, "{key} ({range})");
            assert_eq!(series["peak"].as_array().unwrap().len(), points.len());
        }
        assert!(!overview.to_string().contains("fixture-private-interface"));
    }
}

#[tokio::test]
async fn overview_network_rebases_when_interfaces_change_or_one_counter_resets() {
    const A: &str = "fixture-private-interface-a";
    const B: &str = "fixture-private-interface-b";
    const C: &str = "fixture-private-interface-c";
    type NetworkSample = (&'static [(&'static str, u64, u64)], Option<(f64, f64)>);
    let samples: [NetworkSample; 12] = [
        (&[(A, 100, 100), (B, 1000, 1000)], None),
        (&[(B, 1050, 1060), (A, 150, 140)], Some((20.0, 20.0))),
        // A resets even though growth on B hides the drop in the total.
        (&[(A, 20, 160), (B, 2000, 2100)], None),
        (&[(A, 45, 210), (B, 2025, 2150)], Some((10.0, 20.0))),
        (&[(A, 70, 260), (C, 3000, 3100)], None),
        (&[(A, 95, 310)], None),
        (&[(A, 120, 360), (B, 5000, 6000)], None),
        (&[(B, 5000, 6000), (A, 120, 360)], Some((0.0, 0.0))),
        (&[("lo", 400, 600)], None),
        (&[("lo", 450, 650)], Some((10.0, 10.0))),
        (&[], None),
        (&[("lo", 550, 850)], Some((10.0, 20.0))),
    ];
    let h = harness().await;
    for (interfaces, _) in samples {
        *h.sysstat.net.lock().unwrap() = interfaces
            .iter()
            .map(|&(interface, received, sent)| NetRate {
                interface: interface.to_owned(),
                received,
                sent,
            })
            .collect();
        h.service.sample_once().await;
        h.clock.fetch_add(5, Ordering::SeqCst);
    }

    let (status, overview) = h.send("GET", "/api/perf/overview?range=60s", None).await;
    assert_eq!(status, StatusCode::OK);
    let readings = |key| {
        overview["series"][key]["points"]
            .as_array()
            .unwrap()
            .iter()
            .map(|point| point["value"].as_f64())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        readings("netRxBps"),
        samples.map(|(_, expected)| expected.map(|(rx, _)| rx))
    );
    assert_eq!(
        readings("netTxBps"),
        samples.map(|(_, expected)| expected.map(|(_, tx)| tx))
    );
    let body = overview.to_string();
    assert!([A, B, C].iter().all(|&interface| !body.contains(interface)));
}

#[tokio::test]
async fn rules_crud_batch_and_alert_recovery_flow() {
    let h = harness().await;

    // Create rule 1
    let (status, r1) = h
        .send(
            "POST",
            "/api/perf/rules",
            Some(json!({
                "name": "CPU high",
                "metric": "hostCpu",
                "op": ">",
                "threshold": 90.0,
                "durationMinutes": 1
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let k1 = r1["key"].as_str().unwrap().to_owned();
    assert_eq!(k1.len(), 12);

    // Copy rule 1
    let (status, r2) = h
        .send(
            "POST",
            &format!("/api/perf/rules/{k1}/copy"),
            Some(json!({
                "name": "CPU high copy",
                "metric": "hostCpu",
                "op": ">",
                "threshold": 99.0,
                "durationMinutes": 1
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let k2 = r2["key"].as_str().unwrap().to_owned();
    assert_ne!(k1, k2);

    // Order rules: reverse
    let (status, _) = h
        .send(
            "PUT",
            "/api/perf/rules-order",
            Some(json!({ "keys": [k2, k1] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = h.send("GET", "/api/perf/rules", None).await;
    assert_eq!(list[0]["key"], k2);
    assert_eq!(list[1]["key"], k1);

    // Group rules
    let (status, _) = h
        .send(
            "PUT",
            "/api/perf/rules-group",
            Some(json!({ "keys": [k1, k2], "group": "host" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Trigger alert on rule 1 (hostCpu = 95 > 90; rule 2 is > 99 so not met).
    h.service.sample_once().await;
    h.clock.fetch_add(60, Ordering::SeqCst);
    h.service.sample_once().await;

    let (status, alerts) = h.send("GET", "/api/perf/alerts", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(alerts.as_array().unwrap().len(), 1);
    assert_eq!(alerts[0]["rule"], k1);
    assert_eq!(alerts[0]["state"], "firing");

    let (status, content_type, metrics_text) = h.send_raw("GET", "/api/perf/metrics", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.starts_with("text/plain"));
    assert!(metrics_text.contains("ferrumgate_perf_alerts_firing 1"));

    // Non-semantic edit (rename only) preserves firing alert.
    let (status, _) = h
        .send(
            "PUT",
            &format!("/api/perf/rules/{k1}"),
            Some(json!({
                "name": "CPU renamed",
                "group": "host",
                "enable": true,
                "metric": "hostCpu",
                "op": ">",
                "threshold": 90.0,
                "durationMinutes": 1,
                "level": "error"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.service.firing_count(), 1);

    // Semantic edit (threshold 90 -> 80) clears firing and emits perf.recovered(ruleEdited).
    let (status, _) = h
        .send(
            "PUT",
            &format!("/api/perf/rules/{k1}"),
            Some(json!({
                "name": "CPU renamed",
                "group": "host",
                "enable": true,
                "metric": "hostCpu",
                "op": ">",
                "threshold": 80.0,
                "durationMinutes": 1,
                "level": "error"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.service.firing_count(), 0);

    // Fire again, then disable via /enable -> emits perf.recovered(ruleDisabled).
    h.clock.fetch_add(5, Ordering::SeqCst);
    h.service.sample_once().await;
    h.clock.fetch_add(60, Ordering::SeqCst);
    h.service.sample_once().await;
    assert_eq!(h.service.firing_count(), 1);

    let (status, _) = h
        .send(
            "PUT",
            &format!("/api/perf/rules/{k1}/enable"),
            Some(json!({ "enable": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.service.firing_count(), 0);

    // Re-enable rule 1, fire again, then single DELETE emits perf.recovered(ruleDeleted).
    let (status, _) = h
        .send(
            "PUT",
            &format!("/api/perf/rules/{k1}/enable"),
            Some(json!({ "enable": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    h.clock.fetch_add(5, Ordering::SeqCst);
    h.service.sample_once().await;
    h.clock.fetch_add(60, Ordering::SeqCst);
    h.service.sample_once().await;
    assert_eq!(h.service.firing_count(), 1);

    let (status, res) = h
        .send("DELETE", &format!("/api/perf/rules/{k1}"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["removed"], 1);
    assert_eq!(h.service.firing_count(), 0);

    // Batch enable & batch delete remaining rule 2
    let (status, res) = h
        .send(
            "PUT",
            "/api/perf/rules-enable",
            Some(json!({ "keys": [k2], "enable": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["changed"], 1);

    let (status, res) = h
        .send(
            "POST",
            "/api/perf/rules-delete",
            Some(json!({ "keys": [k2] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["removed"], 1);

    // Unknown key returns 404; invalid key returns 400.
    let (status, _) = h.send("DELETE", "/api/perf/rules/deadbeefcafe", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h.send("DELETE", "/api/perf/rules/not-hex!", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Wait briefly and verify EventBus captured fired + ruleEdited + ruleDisabled + ruleDeleted.
    for _ in 0..40 {
        if h.events.lock().unwrap().len() >= 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let captured = h.events.lock().unwrap();
    assert!(captured.iter().any(|e| e.kind == Kind::PerfAlert));
    for expected_reason in ["ruleEdited", "ruleDisabled", "ruleDeleted"] {
        assert!(
            captured.iter().any(|e| {
                e.kind == Kind::PerfRecovered
                    && e.args
                        .iter()
                        .any(|(k, v)| *k == "reason" && v == expected_reason)
            }),
            "missing recovery reason {expected_reason}"
        );
    }
}

#[tokio::test]
async fn recovery_window_is_validated_persisted_and_used_by_the_sampler() {
    let h = harness().await;
    let mut rule = json!({
        "name": "Sustained CPU recovery",
        "metric": "hostCpu",
        "op": ">",
        "threshold": 90,
        "durationMinutes": 1,
        "recoveryMinutes": 1441
    });
    let path = "/api/perf/rules";
    let (status, problems) = h.send("POST", path, Some(rule.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problems["problems"][0]["field"], "rules[0].recoveryMinutes");
    assert_eq!(h.send("GET", path, None).await.1, json!([]));

    rule["recoveryMinutes"] = json!(1);
    let (status, saved) = h.send("POST", path, Some(rule)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["recoveryMinutes"], 1);
    assert_eq!(h.send("GET", path, None).await.1, json!([saved]));
    let raw = ConfigStore::open(h._dir.path())
        .unwrap()
        .load_raw("perf")
        .unwrap()
        .unwrap();
    let raw: fg_perf::FileConfig = serde_json::from_slice(&raw).unwrap();
    assert_eq!(raw.rules.len(), 1);
    assert_eq!(
        serde_json::to_value(&raw.rules[0]).unwrap()["recoveryMinutes"],
        1
    );

    h.service.sample_once().await;
    h.clock.fetch_add(60, Ordering::SeqCst);
    h.service.sample_once().await;
    assert_eq!(h.service.firing_count(), 1);

    *h.sysstat.cpu.lock().unwrap() = Some(80.0);
    h.service.sample_once().await;
    h.clock.fetch_add(59, Ordering::SeqCst);
    h.service.sample_once().await;
    assert_eq!(h.service.firing_count(), 1);
    assert_eq!(
        h.send("GET", "/api/perf/alerts", None).await.1[0]["state"],
        "firing"
    );

    h.clock.fetch_add(1, Ordering::SeqCst);
    h.service.sample_once().await;
    assert_eq!(h.service.firing_count(), 0);
    assert_eq!(h.send("GET", "/api/perf/alerts", None).await.1, json!([]));
}

#[tokio::test]
async fn rules_enforce_max_limit_200() {
    let h = harness().await;
    // Seed 200 rules directly into config, then verify 201st via POST returns 400.
    {
        let cfg = h.service.config();
        let mut guard = cfg.write().await;
        for i in 0..limits::MAX_RULES {
            guard.rules.push(fg_perf::AlertRule {
                key: format!("{i:012x}"),
                name: format!("rule-{i}"),
                ..fg_perf::AlertRule::default()
            });
        }
    }
    let (status, body) = h
        .send(
            "POST",
            "/api/perf/rules",
            Some(json!({
                "name": "overflow",
                "metric": "hostCpu",
                "op": ">",
                "threshold": 90.0
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["problems"][0]["field"], "rules");
}
