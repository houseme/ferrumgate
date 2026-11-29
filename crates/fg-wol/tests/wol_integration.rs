//! Integration tests for WP-72 Wake-on-LAN (`fg-wol`).

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Extension, Router};
use fg_config::ConfigStore;
use fg_core::module::Module as CoreModule;
use fg_wol::agent::scripts::{agent_scripts, get_script};
use fg_wol::bemfa::{
    BemfaAction, BemfaClientConfig, BemfaCommandHandler, build_default_tls_config,
    handshake_tls_stream, mqtt, run_session,
};
use fg_wol::magic::{
    BoxFuture, PacketSender, WakeError, magic_packet, parse_mac, wake_with_sender,
};
use fg_wol::model::{
    Action, BemfaSettings, Device, FileConfig, HttpAction, MASKED_SECRET, Settings, ShutdownMode,
    limits,
};
use fg_wol::online::{
    DEFAULT_PROBE_PORTS, TcpProbeFn, check_device_status_with_prober, probe_tcp_with,
};
use fg_wol::routes::RequestContext;
use fg_wol::shutdown::ShutdownError;
use fg_wol::shutdown::http::{
    HttpTransportFn, PreparedHttpRequest, RawHttpResponse, execute_http_action_with,
};
use fg_wol::shutdown::ssh::{ListSshTargetsFn, SshExecFn, SshExecResult, SshTarget};
use fg_wol::{Deps, Module, WolState};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

type WakePacket = (SocketAddr, [u8; 102]);

struct RecordingSender {
    packets: Arc<Mutex<Vec<WakePacket>>>,
}

impl PacketSender for RecordingSender {
    fn send_packet<'a>(
        &'a self,
        target: SocketAddr,
        packet: &'a [u8; 102],
    ) -> BoxFuture<'a, Result<(), WakeError>> {
        self.packets.lock().unwrap().push((target, *packet));
        Box::pin(async { Ok(()) })
    }
}

/// In-memory HTTP/1.1 client driving an `axum::Router` over `tokio::io::duplex(256 * 1024)`.
#[derive(Clone)]
struct TestClient {
    router: Router,
}

struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl TestResponse {
    fn status(&self) -> StatusCode {
        self.status
    }

    fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json<T: DeserializeOwned>(&self) -> T {
        serde_json::from_slice(&self.body).unwrap()
    }
}

struct TestRequestBuilder {
    router: Router,
    method: Method,
    uri: String,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Bytes,
}

impl TestClient {
    fn new(router: Router) -> Self {
        Self { router }
    }

    fn request(&self, method: Method, uri: impl Into<String>) -> TestRequestBuilder {
        TestRequestBuilder {
            router: self.router.clone(),
            method,
            uri: uri.into(),
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    fn get(&self, uri: impl Into<String>) -> TestRequestBuilder {
        self.request(Method::GET, uri)
    }

    fn post(&self, uri: impl Into<String>) -> TestRequestBuilder {
        self.request(Method::POST, uri)
    }

    fn put(&self, uri: impl Into<String>) -> TestRequestBuilder {
        self.request(Method::PUT, uri)
    }

    fn delete(&self, uri: impl Into<String>) -> TestRequestBuilder {
        self.request(Method::DELETE, uri)
    }
}

impl TestRequestBuilder {
    fn header(mut self, name: &str, value: impl AsRef<str>) -> Self {
        let hname = HeaderName::from_bytes(name.as_bytes()).unwrap();
        let hval = HeaderValue::from_str(value.as_ref()).unwrap();
        self.headers.push((hname, hval));
        self
    }

    fn json<T: Serialize>(mut self, value: &T) -> Self {
        self.headers.push((
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        ));
        self.body = Bytes::from(serde_json::to_vec(value).unwrap());
        self
    }

    async fn send(self) -> TestResponse {
        let parsed: Uri = self.uri.parse().unwrap();
        let path_and_query = parsed
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
            .to_string();

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let svc = TowerToHyperService::new(self.router);
        let server_task = tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), svc)
                .await;
        });

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(self.method)
            .uri(path_and_query)
            .header("host", "localhost");
        for (k, v) in self.headers {
            builder = builder.header(k, v);
        }
        let req = builder.body(Full::new(self.body)).unwrap();

        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();

        conn_task.abort();
        server_task.abort();

        TestResponse {
            status,
            headers,
            body,
        }
    }
}

/// Build an `HttpTransportFn` driving an `axum::Router` over `tokio::io::duplex(64 * 1024)` + `hyper`.
fn router_http_transport(router: Router) -> HttpTransportFn {
    Arc::new(move |prepared: PreparedHttpRequest| {
        let router = router.clone();
        Box::pin(async move {
            let parsed: Uri = prepared
                .url
                .parse()
                .map_err(|e| ShutdownError::HttpInvalid(format!("invalid URI: {e}")))?;
            let path_and_query = parsed
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/")
                .to_string();

            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let svc = TowerToHyperService::new(router);
            let server_task = tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server_io), svc)
                    .await;
            });

            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                .await
                .map_err(|e| ShutdownError::HttpFailed {
                    status: None,
                    message: format!("handshake failed: {e}"),
                })?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let method = Method::from_bytes(prepared.method.as_str().as_bytes())
                .map_err(|e| ShutdownError::HttpInvalid(format!("invalid method: {e}")))?;
            let mut builder = Request::builder()
                .method(method)
                .uri(path_and_query)
                .header("host", "localhost");
            for (name, val) in &prepared.headers {
                if let (Ok(hname), Ok(hval)) = (
                    HeaderName::from_bytes(name.as_str().as_bytes()),
                    HeaderValue::from_bytes(val.as_bytes()),
                ) {
                    builder = builder.header(hname, hval);
                }
            }
            let req = builder
                .body(Full::new(Bytes::from(prepared.body)))
                .map_err(|e| ShutdownError::HttpInvalid(format!("build request: {e}")))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| ShutdownError::HttpFailed {
                    status: None,
                    message: format!("HTTP request failed: {e}"),
                })?;
            let status = resp.status().as_u16();
            let body = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| ShutdownError::HttpFailed {
                    status: Some(status),
                    message: format!("read response body: {e}"),
                })?
                .to_bytes()
                .to_vec();

            conn_task.abort();
            server_task.abort();

            Ok(RawHttpResponse { status, body })
        })
    })
}

#[tokio::test]
async fn magic_packet_broadcast_and_repeat() {
    let target: SocketAddr = "192.168.1.255:9".parse().unwrap();

    let mac1 = parse_mac("00:11:22:33:44:55").unwrap();
    let mac2 = parse_mac("AA-BB-CC-DD-EE-FF").unwrap();
    let expected1 = magic_packet(mac1.bytes());
    let expected2 = magic_packet(mac2.bytes());

    // Directly verify magic packet 102-byte wire format: 6 * 0xFF + 16 * MAC.
    for (mac, pkt) in [(mac1, &expected1), (mac2, &expected2)] {
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            let offset = 6 + i * 6;
            assert_eq!(&pkt[offset..offset + 6], &mac.bytes());
        }
    }

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sender = RecordingSender {
        packets: Arc::clone(&recorded),
    };

    let res = wake_with_sender(&sender, &[mac1, mac2], &[target], 3)
        .await
        .unwrap();
    assert_eq!(res.packets_sent, 6);
    assert_eq!(res.repeat, 3);
    assert_eq!(res.targets, vec![target.to_string()]);
    assert_eq!(
        res.macs,
        vec![
            "00:11:22:33:44:55".to_string(),
            "AA:BB:CC:DD:EE:FF".to_string()
        ]
    );

    let sent = recorded.lock().unwrap().clone();
    assert_eq!(sent.len(), 6);
    assert!(
        sent.iter()
            .all(|(dst, pkt)| *dst == target && pkt.len() == 102)
    );
    assert_eq!(sent.iter().filter(|(_, pkt)| *pkt == expected1).count(), 3);
    assert_eq!(sent.iter().filter(|(_, pkt)| *pkt == expected2).count(), 3);
}

#[tokio::test]
async fn online_probe_tcp() {
    let hub = fg_wol::agent::hub::AgentHub::new();

    let probed_addrs = Arc::new(Mutex::new(Vec::<String>::new()));
    let open_endpoints = Arc::new(HashSet::from([
        "10.0.0.10:8443".to_string(),
        "10.0.0.20:445".to_string(),
        "10.0.0.30:3389".to_string(),
    ]));

    let probed_ref = Arc::clone(&probed_addrs);
    let open_ref = Arc::clone(&open_endpoints);
    let prober: TcpProbeFn = Arc::new(move |addr, _timeout| {
        probed_ref.lock().unwrap().push(addr.clone());
        let is_open = open_ref.contains(&addr);
        Box::pin(async move {
            if addr == "10.0.0.99:22" {
                tokio::time::sleep(Duration::from_millis(250)).await;
                return true;
            }
            is_open
        })
    });

    // 1. Custom port override (`host:port`) probes only that exact port.
    assert!(probe_tcp_with("10.0.0.10:8443", Duration::from_millis(50), &prober).await);
    assert!(!probe_tcp_with("10.0.0.10:22", Duration::from_millis(50), &prober).await);
    probed_addrs.lock().unwrap().clear();

    let custom_dev = Device {
        key: "dev-custom".into(),
        name: "custom-box".into(),
        macs: vec!["AA:BB:CC:DD:EE:FF".into()],
        check_addr: "10.0.0.10:8443".into(),
        ..Default::default()
    };
    let st_custom =
        check_device_status_with_prober(&custom_dev, &hub, Duration::from_millis(50), &prober)
            .await;
    assert!(st_custom.online);
    assert_eq!(st_custom.method, "tcp");
    assert_eq!(*probed_addrs.lock().unwrap(), vec!["10.0.0.10:8443"]);

    // 2. Multi-port reachability on bare host falls through default ports until 445 succeeds.
    probed_addrs.lock().unwrap().clear();
    let multi_dev = Device {
        key: "dev-multi".into(),
        name: "nas".into(),
        macs: vec!["AA:BB:CC:DD:EE:FF".into()],
        check_addr: "10.0.0.20".into(),
        ..Default::default()
    };
    let st_multi =
        check_device_status_with_prober(&multi_dev, &hub, Duration::from_millis(50), &prober).await;
    assert!(st_multi.online);
    assert_eq!(st_multi.method, "tcp");
    assert_eq!(
        *probed_addrs.lock().unwrap(),
        vec![
            "10.0.0.20:22",
            "10.0.0.20:80",
            "10.0.0.20:443",
            "10.0.0.20:445"
        ]
    );

    // Unreachable bare host probes all default ports and returns offline.
    probed_addrs.lock().unwrap().clear();
    let down_dev = Device {
        key: "dev-down".into(),
        name: "down-box".into(),
        macs: vec!["AA:BB:CC:DD:EE:FF".into()],
        check_addr: "10.0.0.21".into(),
        ..Default::default()
    };
    let st_down =
        check_device_status_with_prober(&down_dev, &hub, Duration::from_millis(50), &prober).await;
    assert!(!st_down.online);
    assert_eq!(st_down.method, "tcp");
    assert_eq!(
        probed_addrs.lock().unwrap().len(),
        DEFAULT_PROBE_PORTS.len()
    );

    // Comma-separated multi-port list succeeds when a later port responds.
    probed_addrs.lock().unwrap().clear();
    let list_dev = Device {
        key: "dev-list".into(),
        name: "win-box".into(),
        macs: vec!["AA:BB:CC:DD:EE:FF".into()],
        check_addr: "10.0.0.30:22, 10.0.0.30:3389".into(),
        ..Default::default()
    };
    let st_list =
        check_device_status_with_prober(&list_dev, &hub, Duration::from_millis(50), &prober).await;
    assert!(st_list.online);
    assert_eq!(
        *probed_addrs.lock().unwrap(),
        vec!["10.0.0.30:22", "10.0.0.30:3389"]
    );

    // 3. Empty host (`""` / whitespace / hostless `:80`) yields unknown (`online: false`, `method: "none"`).
    probed_addrs.lock().unwrap().clear();
    for empty_addr in ["", "   ", ":80"] {
        let empty_dev = Device {
            key: "dev-empty".into(),
            name: "no-probe".into(),
            macs: vec!["AA:BB:CC:DD:EE:FF".into()],
            check_addr: empty_addr.into(),
            ..Default::default()
        };
        let st_empty =
            check_device_status_with_prober(&empty_dev, &hub, Duration::from_millis(50), &prober)
                .await;
        assert!(!st_empty.online);
        assert_eq!(st_empty.method, "none");
    }
    assert!(probed_addrs.lock().unwrap().is_empty());

    // 4. Timeout handling is enforced deterministically in milliseconds.
    let slow_dev = Device {
        key: "dev-slow".into(),
        name: "slow-box".into(),
        macs: vec!["AA:BB:CC:DD:EE:FF".into()],
        check_addr: "10.0.0.99:22".into(),
        ..Default::default()
    };
    let started = Instant::now();
    let st_slow =
        check_device_status_with_prober(&slow_dev, &hub, Duration::from_millis(20), &prober).await;
    assert!(!st_slow.online);
    assert_eq!(st_slow.method, "tcp");
    assert!(started.elapsed() < Duration::from_millis(180));
}

#[tokio::test]
async fn shutdown_http_method_auto_and_2xx() {
    type RecordedHttp = (String, Option<String>, Option<String>, String);
    let recorded = Arc::new(Mutex::new(Vec::<RecordedHttp>::new()));
    let rec_get = Arc::clone(&recorded);
    let rec_post = Arc::clone(&recorded);

    let app = Router::new()
        .route(
            "/auto-get",
            get(move |headers: HeaderMap| {
                let rec = Arc::clone(&rec_get);
                async move {
                    let ct = headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let auth = headers
                        .get("x-power-key")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    rec.lock()
                        .unwrap()
                        .push(("GET".into(), ct, auth, String::new()));
                    (StatusCode::OK, "ok-get")
                }
            }),
        )
        .route(
            "/auto-post",
            post(move |headers: HeaderMap, body: Bytes| {
                let rec = Arc::clone(&rec_post);
                async move {
                    let ct = headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let auth = headers
                        .get("x-power-key")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let body_str = String::from_utf8_lossy(&body).into_owned();
                    rec.lock()
                        .unwrap()
                        .push(("POST".into(), ct, auth, body_str));
                    (StatusCode::NO_CONTENT, "")
                }
            }),
        )
        .route(
            "/fail",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        )
        .route(
            "/huge",
            get(|| async { (StatusCode::OK, "Z".repeat(limits::HTTP_OUTPUT_LIMIT * 3)) }),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                (StatusCode::OK, "late")
            }),
        );

    let transport = router_http_transport(app);

    // 1. Empty method + empty body => GET
    let get_action = HttpAction {
        method: String::new(),
        url: "http://power.local/auto-get".into(),
        headers: vec!["X-Power-Key: secret-hdr".into()],
        body: String::new(),
        insecure_skip_verify: false,
    };
    let out = execute_http_action_with(
        &get_action,
        Action::Shutdown,
        Duration::from_secs(2),
        &transport,
    )
    .await
    .unwrap();
    assert!(out.started);
    assert_eq!(out.status_code, Some(200));
    assert_eq!(out.output, "ok-get");

    // 2. Empty method + JSON body => POST + auto Content-Type: application/json
    let post_action = HttpAction {
        method: String::new(),
        url: "http://power.local/auto-post".into(),
        headers: vec!["X-Power-Key: secret-post".into()],
        body: r#"{"action":"shutdown"}"#.into(),
        insecure_skip_verify: false,
    };
    let out = execute_http_action_with(
        &post_action,
        Action::Shutdown,
        Duration::from_secs(2),
        &transport,
    )
    .await
    .unwrap();
    assert!(out.started);
    assert_eq!(out.status_code, Some(204));

    let log = recorded.lock().unwrap().clone();
    assert_eq!(
        log[0],
        ("GET".into(), None, Some("secret-hdr".into()), String::new())
    );
    assert_eq!(
        log[1],
        (
            "POST".into(),
            Some("application/json".into()),
            Some("secret-post".into()),
            r#"{"action":"shutdown"}"#.into()
        )
    );

    // 3. Non-2xx fails
    let fail_action = HttpAction {
        method: "GET".into(),
        url: "http://power.local/fail".into(),
        headers: vec![],
        body: String::new(),
        insecure_skip_verify: false,
    };
    let err = execute_http_action_with(
        &fail_action,
        Action::Shutdown,
        Duration::from_secs(2),
        &transport,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        ShutdownError::HttpFailed {
            status: Some(500),
            ..
        }
    ));

    // 4. Response output capped at 16 KiB
    let huge_action = HttpAction {
        method: "GET".into(),
        url: "http://power.local/huge".into(),
        headers: vec![],
        body: String::new(),
        insecure_skip_verify: false,
    };
    let out = execute_http_action_with(
        &huge_action,
        Action::Shutdown,
        Duration::from_secs(2),
        &transport,
    )
    .await
    .unwrap();
    assert_eq!(out.output.len(), limits::HTTP_OUTPUT_LIMIT);

    // 5. Slow endpoint exceeding timeout fails with ShutdownError::Timeout
    let slow_action = HttpAction {
        method: "GET".into(),
        url: "http://power.local/slow".into(),
        headers: vec![],
        body: String::new(),
        insecure_skip_verify: false,
    };
    let err = execute_http_action_with(
        &slow_action,
        Action::Shutdown,
        Duration::from_millis(25),
        &transport,
    )
    .await
    .unwrap_err();
    assert_eq!(err, ShutdownError::Timeout);
}

#[tokio::test]
async fn bemfa_connects_tls_with_uid_as_client_id() {
    // Generate a self-signed certificate for `localhost`.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
    );

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    // 1. Default webpki-roots TLS config MUST reject the untrusted self-signed cert over duplex.
    let (reject_client_io, reject_server_io) = tokio::io::duplex(64 * 1024);
    let acceptor_reject = acceptor.clone();
    let reject_server = tokio::spawn(async move {
        let _ = acceptor_reject.accept(reject_server_io).await;
    });

    let default_tls = build_default_tls_config().unwrap();
    let untrusted = handshake_tls_stream(
        "localhost",
        reject_client_io,
        default_tls,
        Duration::from_secs(2),
    )
    .await;
    assert!(
        untrusted.is_err(),
        "default TLS config must reject untrusted self-signed broker certificate"
    );
    let _ = reject_server.await;

    // 2. Client trusting our test CA connects over TLS (duplex) and runs full MQTT session.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let trusted_tls = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let broker_task = tokio::spawn(async move {
        let mut tls = acceptor.accept(server_io).await.unwrap();

        let connect = mqtt::read_packet(&mut tls).await.unwrap();
        assert_eq!(
            connect,
            mqtt::Packet::Connect {
                client_id: "bemfa-uid-secret-999".into(),
                keep_alive: 1,
                clean_session: true,
            }
        );
        mqtt::write_packet(
            &mut tls,
            &mqtt::Packet::ConnAck {
                session_present: false,
                return_code: 0,
            },
        )
        .await
        .unwrap();

        let sub = mqtt::read_packet(&mut tls).await.unwrap();
        assert_eq!(
            sub,
            mqtt::Packet::Subscribe {
                packet_id: 1,
                topics: vec![("desk001".into(), 1)],
            }
        );
        mqtt::write_packet(
            &mut tls,
            &mqtt::Packet::SubAck {
                packet_id: 1,
                return_codes: vec![1],
            },
        )
        .await
        .unwrap();

        // Wait past replay_grace, then send QoS 1 "on" and expect PUBACK + state "on".
        tokio::time::sleep(Duration::from_millis(25)).await;
        mqtt::write_packet(
            &mut tls,
            &mqtt::Packet::Publish {
                dup: false,
                qos: 1,
                retain: false,
                topic: "desk001".into(),
                packet_id: Some(7),
                payload: b"on".to_vec(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            mqtt::read_packet(&mut tls).await.unwrap(),
            mqtt::Packet::PubAck { packet_id: 7 }
        );
        assert_eq!(
            mqtt::read_packet(&mut tls).await.unwrap(),
            mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "desk001".into(),
                packet_id: None,
                payload: b"on".to_vec(),
            }
        );

        // Wait past debounce, then send QoS 1 "off" and expect PUBACK + state "off".
        tokio::time::sleep(Duration::from_millis(25)).await;
        mqtt::write_packet(
            &mut tls,
            &mqtt::Packet::Publish {
                dup: false,
                qos: 1,
                retain: false,
                topic: "desk001".into(),
                packet_id: Some(8),
                payload: b"off".to_vec(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            mqtt::read_packet(&mut tls).await.unwrap(),
            mqtt::Packet::PubAck { packet_id: 8 }
        );
        assert_eq!(
            mqtt::read_packet(&mut tls).await.unwrap(),
            mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "desk001".into(),
                packet_id: None,
                payload: b"off".to_vec(),
            }
        );

        // Wait for keepalive PINGREQ and reply PINGRESP.
        let ping = tokio::time::timeout(Duration::from_secs(3), mqtt::read_packet(&mut tls))
            .await
            .expect("expected PINGREQ")
            .unwrap();
        assert_eq!(ping, mqtt::Packet::PingReq);
        mqtt::write_packet(&mut tls, &mqtt::Packet::PingResp)
            .await
            .unwrap();

        // Expect DISCONNECT on graceful cancel.
        let disc = tokio::time::timeout(Duration::from_secs(3), mqtt::read_packet(&mut tls))
            .await
            .expect("expected DISCONNECT")
            .unwrap();
        assert_eq!(disc, mqtt::Packet::Disconnect);
    });

    struct RecordingBemfaHandler {
        events: Arc<Mutex<Vec<(String, BemfaAction)>>>,
    }
    impl BemfaCommandHandler for RecordingBemfaHandler {
        fn handle(
            &self,
            device_key: String,
            action: BemfaAction,
        ) -> BoxFuture<'static, anyhow::Result<()>> {
            self.events.lock().unwrap().push((device_key, action));
            Box::pin(async { Ok(()) })
        }
    }

    let events = Arc::new(Mutex::new(Vec::new()));
    let stream = handshake_tls_stream("localhost", client_io, trusted_tls, Duration::from_secs(2))
        .await
        .unwrap();
    let cfg = BemfaClientConfig {
        keepalive: Duration::from_secs(1),
        connect_timeout: Duration::from_secs(2),
        replay_grace: Duration::from_millis(10),
        debounce: Duration::from_millis(10),
        ..Default::default()
    };
    let mut topics = BTreeMap::new();
    topics.insert("desk001".into(), "dev1".into());
    let cancel = CancellationToken::new();
    let c_clone = cancel.clone();
    let events_ref = Arc::clone(&events);

    let session = tokio::spawn(async move {
        run_session(
            stream,
            "bemfa-uid-secret-999",
            topics,
            Arc::new(RecordingBemfaHandler { events: events_ref }),
            &cfg,
            None,
            c_clone,
        )
        .await
    });

    // Wait long enough for on + off + one PINGREQ/PINGRESP cycle (~600ms total).
    tokio::time::sleep(Duration::from_millis(650)).await;
    cancel.cancel();

    session.await.unwrap().unwrap();
    broker_task.await.unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            ("dev1".into(), BemfaAction::Wake),
            ("dev1".into(), BemfaAction::Shutdown),
        ]
    );
}

#[tokio::test]
async fn bemfa_on_wakes_off_shuts_down() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();

    let sent_packets = Arc::new(Mutex::new(Vec::new()));
    let ssh_calls = Arc::new(AtomicUsize::new(0));
    let ssh_calls_ref = Arc::clone(&ssh_calls);

    let deps = Deps {
        packet_sender: Arc::new(RecordingSender {
            packets: Arc::clone(&sent_packets),
        }),
        ssh_exec: Some(Arc::new(move |req| {
            let calls = Arc::clone(&ssh_calls_ref);
            Box::pin(async move {
                assert_eq!(req.conn_key, "ssh-home");
                assert_eq!(req.command, "poweroff");
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(SshExecResult {
                    exit_code: None,
                    output: String::new(),
                    disconnected_after_send: true,
                })
            })
        })),
        ..Default::default()
    };

    let state = WolState::load_or_init(store, deps).unwrap();
    let dev = Device {
        key: "112233445566".into(),
        name: "home-pc".into(),
        macs: vec!["AA:BB:CC:DD:EE:FF".into()],
        broadcast_ips: vec!["127.0.0.1".into()],
        port: 9,
        repeat: 2,
        shutdown_mode: ShutdownMode::Ssh,
        shutdown_conn: "ssh-home".into(),
        shutdown_command: "poweroff".into(),
        bemfa_topic: "homepc001".into(),
        ..Default::default()
    };
    state
        .save_config(FileConfig {
            settings: Settings {
                enable: true,
                bemfa: BemfaSettings {
                    enable: true,
                    uid: "uid-live-test".into(),
                },
            },
            devices: vec![dev],
        })
        .unwrap();

    struct BridgeHandler(Arc<WolState>);
    impl BemfaCommandHandler for BridgeHandler {
        fn handle(
            &self,
            device_key: String,
            action: BemfaAction,
        ) -> BoxFuture<'static, anyhow::Result<()>> {
            let st = Arc::clone(&self.0);
            Box::pin(async move {
                match action {
                    BemfaAction::Wake => st
                        .wake_device(&device_key)
                        .await
                        .map(|_| ())
                        .map_err(|e| anyhow::anyhow!(e.message)),
                    BemfaAction::Shutdown => st
                        .shutdown_device(&device_key, Action::Shutdown)
                        .await
                        .map(|_| ())
                        .map_err(|e| anyhow::anyhow!(e.message)),
                }
            })
        }
    }

    let (client_io, mut broker_io) = tokio::io::duplex(8192);
    let cancel = CancellationToken::new();
    let c_clone = cancel.clone();
    let cfg = BemfaClientConfig {
        keepalive: Duration::from_secs(30),
        connect_timeout: Duration::from_secs(2),
        debounce: Duration::from_millis(50),
        replay_grace: Duration::from_millis(20),
        ..Default::default()
    };
    let mut topics = BTreeMap::new();
    topics.insert("homepc001".into(), "112233445566".into());

    let session = tokio::spawn(async move {
        run_session(
            client_io,
            "uid-live-test",
            topics,
            Arc::new(BridgeHandler(state)),
            &cfg,
            None,
            c_clone,
        )
        .await
    });

    let _ = mqtt::read_packet(&mut broker_io).await.unwrap();
    mqtt::write_packet(
        &mut broker_io,
        &mqtt::Packet::ConnAck {
            session_present: false,
            return_code: 0,
        },
    )
    .await
    .unwrap();
    let _ = mqtt::read_packet(&mut broker_io).await.unwrap();
    mqtt::write_packet(
        &mut broker_io,
        &mqtt::Packet::SubAck {
            packet_id: 1,
            return_codes: vec![1],
        },
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(35)).await;

    // Publish "on" => wakes device and publishes "on" back.
    mqtt::write_packet(
        &mut broker_io,
        &mqtt::Packet::Publish {
            dup: false,
            qos: 0,
            retain: false,
            topic: "homepc001".into(),
            packet_id: None,
            payload: b"on".to_vec(),
        },
    )
    .await
    .unwrap();
    let ack_on = mqtt::read_packet(&mut broker_io).await.unwrap();
    assert_eq!(
        ack_on,
        mqtt::Packet::Publish {
            dup: false,
            qos: 0,
            retain: false,
            topic: "homepc001".into(),
            packet_id: None,
            payload: b"on".to_vec(),
        }
    );
    assert_eq!(sent_packets.lock().unwrap().len(), 2);

    tokio::time::sleep(Duration::from_millis(65)).await;

    // Publish "off" => shuts down device via SSH and publishes "off" back.
    mqtt::write_packet(
        &mut broker_io,
        &mqtt::Packet::Publish {
            dup: false,
            qos: 0,
            retain: false,
            topic: "homepc001".into(),
            packet_id: None,
            payload: b"off".to_vec(),
        },
    )
    .await
    .unwrap();
    let ack_off = mqtt::read_packet(&mut broker_io).await.unwrap();
    assert_eq!(
        ack_off,
        mqtt::Packet::Publish {
            dup: false,
            qos: 0,
            retain: false,
            topic: "homepc001".into(),
            packet_id: None,
            payload: b"off".to_vec(),
        }
    );
    assert_eq!(ssh_calls.load(Ordering::SeqCst), 1);

    cancel.cancel();
    session.await.unwrap().unwrap();
}

#[tokio::test]
async fn routes_full_crud_agent_flow_and_settings() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();

    let sent_packets = Arc::new(Mutex::new(Vec::new()));
    let list_ssh: ListSshTargetsFn = Arc::new(|| {
        Box::pin(async {
            Ok(vec![SshTarget {
                key: "ssh-1".into(),
                name: "prod-box".into(),
                host: "10.0.0.10".into(),
                port: 22,
            }])
        })
    });
    let ssh_exec: SshExecFn = Arc::new(|_req| {
        Box::pin(async {
            Ok(SshExecResult {
                exit_code: Some(0),
                output: "poweroff scheduled".into(),
                disconnected_after_send: false,
            })
        })
    });

    let deps = Deps {
        ssh_exec: Some(ssh_exec),
        list_ssh_targets: Some(list_ssh),
        packet_sender: Arc::new(RecordingSender {
            packets: Arc::clone(&sent_packets),
        }),
        agent_poll_wait: Duration::from_secs(5),
        ..Default::default()
    };

    let module = Module::new(store, deps).unwrap();
    let client = TestClient::new(module.router());

    // 1. Create an agent-mode device
    let resp = client
        .post("/api/wol/devices")
        .json(&serde_json::json!({
            "name": "workstation",
            "macs": ["aa-bb-cc-dd-ee-ff"],
            "broadcastIps": ["127.0.0.1"],
            "shutdownMode": "agent",
            "bemfaTopic": "ws001"
        }))
        .send()
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    let created: Device = resp.json();
    assert_eq!(created.key.len(), 12);
    assert_eq!(created.macs, vec!["AA:BB:CC:DD:EE:FF"]);
    assert_eq!(created.port, 9);
    assert_eq!(created.repeat, 3);
    assert_eq!(created.agent_token, MASKED_SECRET);

    // 2. Fetch unmasked agent token via /secrets
    let sec: serde_json::Value = client
        .get(format!("/api/wol/devices/{}/secrets", created.key))
        .send()
        .await
        .json();
    let token = sec["agentToken"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);

    // 3. Updating device with masked agentToken preserves existing token
    let mut updated_req = created.clone();
    updated_req.remark = "updated remark".into();
    let upd_resp = client
        .put(format!("/api/wol/devices/{}", created.key))
        .json(&updated_req)
        .send()
        .await;
    assert_eq!(upd_resp.status(), StatusCode::OK);
    let sec_after: serde_json::Value = client
        .get(format!("/api/wol/devices/{}/secrets", created.key))
        .send()
        .await
        .json();
    assert_eq!(sec_after["agentToken"].as_str().unwrap(), token);

    // 4. Wake device
    let wake_resp = client
        .post(format!("/api/wol/devices/{}/wake", created.key))
        .send()
        .await;
    assert_eq!(wake_resp.status(), StatusCode::OK);
    assert_eq!(sent_packets.lock().unwrap().len(), 3);

    // 5. Public agent poll + shutdown + ack flow over in-memory HTTP/1.1
    let poll_client = client.clone();
    let poll_token = token.clone();
    let poller = tokio::spawn(async move {
        poll_client
            .post("/api/wol/public/agent/poll")
            .header("Authorization", format!("Bearer {poll_token}"))
            .header("X-Agent-Client", "host-1")
            .send()
            .await
    });

    tokio::time::sleep(Duration::from_millis(40)).await;

    // Duplicate concurrent client with same token gets 409 Conflict
    let dup = client
        .post("/api/wol/public/agent/poll")
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Agent-Client", "host-2")
        .send()
        .await;
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // Check online status shows agent online
    let st: serde_json::Value = client
        .get(format!("/api/wol/devices/{}/status", created.key))
        .send()
        .await
        .json();
    assert_eq!(st["online"], true);
    assert_eq!(st["agentOnline"], true);
    assert_eq!(st["method"], "agent");

    // Dispatch reboot via management API
    let shut_client = client.clone();
    let shut_url = format!("/api/wol/devices/{}/shutdown", created.key);
    let shut_task = tokio::spawn(async move {
        shut_client
            .post(shut_url)
            .json(&serde_json::json!({ "action": "reboot" }))
            .send()
            .await
    });

    let poll_resp = poller.await.unwrap();
    assert_eq!(poll_resp.status(), StatusCode::OK);
    let wire = poll_resp.text();
    let parts: Vec<&str> = wire.split_whitespace().collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], "cmd");
    assert_eq!(parts[2], "reboot");
    let cmd_id = parts[1];

    // Agent acks command BEFORE executing
    let ack_resp = client
        .post(format!("/api/wol/public/agent/ack?id={cmd_id}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await;
    assert_eq!(ack_resp.status(), StatusCode::OK);

    let shut_resp = shut_task.await.unwrap();
    assert_eq!(shut_resp.status(), StatusCode::OK);

    // Re-acking same cmd_id returns 410 Gone
    let stale_ack = client
        .post(format!("/api/wol/public/agent/ack?id={cmd_id}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await;
    assert_eq!(stale_ack.status(), StatusCode::GONE);

    // 6. Regenerate agent token disconnects active poller immediately
    let poll_client2 = client.clone();
    let poll_token2 = token.clone();
    let active_poller = tokio::spawn(async move {
        poll_client2
            .post("/api/wol/public/agent/poll")
            .header("Authorization", format!("Bearer {poll_token2}"))
            .header("X-Agent-Client", "host-1")
            .send()
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let regen: serde_json::Value = client
        .post(format!(
            "/api/wol/devices/{}/agent-token/regenerate",
            created.key
        ))
        .send()
        .await
        .json();
    let new_token = regen["agentToken"].as_str().unwrap().to_string();
    assert_ne!(new_token, token);

    let kicked = active_poller.await.unwrap();
    assert_eq!(kicked.status(), StatusCode::UNAUTHORIZED);

    // 7. Copy, group, order, enable, batch-delete
    let copied: Device = client
        .post(format!("/api/wol/devices/{}/copy", created.key))
        .send()
        .await
        .json();
    assert_ne!(copied.key, created.key);
    assert!(copied.bemfa_topic.is_empty());

    assert_eq!(
        client
            .put("/api/wol/devices-group")
            .json(&serde_json::json!({ "keys": [created.key, copied.key], "group": "lab" }))
            .send()
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .put("/api/wol/devices-order")
            .json(&serde_json::json!({ "keys": [copied.key, created.key] }))
            .send()
            .await
            .status(),
        StatusCode::OK
    );
    let listed: Vec<Device> = client.get("/api/wol/devices").send().await.json();
    assert_eq!(listed[0].key, copied.key);
    assert_eq!(listed[0].group, "lab");

    assert_eq!(
        client
            .put(format!("/api/wol/devices/{}/enable", created.key))
            .json(&serde_json::json!({ "enable": false }))
            .send()
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .put("/api/wol/devices-enable")
            .json(&serde_json::json!({ "keys": [created.key], "enable": true }))
            .send()
            .await
            .status(),
        StatusCode::OK
    );

    // 8. Agent scripts & SHA-256 verification
    let checksums: BTreeMap<String, String> =
        client.get("/api/wol/agent-scripts").send().await.json();
    assert_eq!(checksums.len(), agent_scripts().len());
    for (name, expected_hash) in &checksums {
        let body = client
            .get(format!("/api/wol/public/agent/{name}"))
            .send()
            .await
            .text();
        let digest = Sha256::digest(body.as_bytes());
        let hex = fg_wol::model::encode_hex(&digest);
        assert_eq!(&hex, expected_hash);
        assert_eq!(get_script(name).unwrap().content, body);
    }

    // 9. SSH targets & Settings/Bemfa secret masking + merge
    let targets: Vec<SshTarget> = client.get("/api/wol/ssh-targets").send().await.json();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].key, "ssh-1");

    let put_settings = client
        .put("/api/wol/settings")
        .json(&serde_json::json!({
            "enable": true,
            "bemfa": { "enable": true, "uid": "top-secret-bemfa-uid" }
        }))
        .send()
        .await;
    assert_eq!(put_settings.status(), StatusCode::OK);
    let masked_settings: Settings = put_settings.json();
    assert_eq!(masked_settings.bemfa.uid, MASKED_SECRET);

    // Sending masked placeholder back preserves real UID
    let put_again = client
        .put("/api/wol/bemfa")
        .json(&serde_json::json!({
            "enable": true,
            "uid": MASKED_SECRET
        }))
        .send()
        .await;
    assert_eq!(put_again.status(), StatusCode::OK);

    let bemfa_sec: serde_json::Value = client.get("/api/wol/bemfa/secrets").send().await.json();
    assert_eq!(bemfa_sec["uid"], "top-secret-bemfa-uid");

    // 10. Batch delete
    assert_eq!(
        client
            .post("/api/wol/devices-delete")
            .json(&serde_json::json!({ "keys": [copied.key] }))
            .send()
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .delete(format!("/api/wol/devices/{}", created.key))
            .send()
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn ssh_scopes_required() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();

    let list_ssh: ListSshTargetsFn = Arc::new(|| Box::pin(async { Ok(vec![]) }));
    let ssh_exec: SshExecFn = Arc::new(|_req| {
        Box::pin(async {
            Ok(SshExecResult {
                exit_code: Some(0),
                output: String::new(),
                disconnected_after_send: false,
            })
        })
    });

    let module = Module::new(
        store,
        Deps {
            ssh_exec: Some(ssh_exec),
            list_ssh_targets: Some(list_ssh),
            ..Default::default()
        },
    )
    .unwrap();

    // Pre-populate an SSH device.
    module
        .state()
        .save_config(FileConfig {
            settings: Settings::default(),
            devices: vec![Device {
                key: "sshdev123456".into(),
                name: "linux-srv".into(),
                macs: vec!["AA:BB:CC:DD:EE:FF".into()],
                shutdown_mode: ShutdownMode::Ssh,
                shutdown_conn: "conn-1".into(),
                shutdown_command: "poweroff".into(),
                ..Default::default()
            }],
        })
        .unwrap();

    // Router with ONLY wol:read + wol:write (missing webterminal scopes)
    let wol_only_ctx = RequestContext {
        scopes: Some(HashSet::from(["wol:read".into(), "wol:write".into()])),
        ..Default::default()
    };
    let denied_client = TestClient::new(module.router().layer(Extension(wol_only_ctx)));

    // GET /api/wol/ssh-targets requires webterminal:read
    assert_eq!(
        denied_client
            .get("/api/wol/ssh-targets")
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    // POST /api/wol/devices requires webterminal:write
    assert_eq!(
        denied_client
            .post("/api/wol/devices")
            .json(&serde_json::json!({
                "name": "box",
                "macs": ["AA:BB:CC:DD:EE:FF"]
            }))
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    // POST /api/wol/devices/{key}/shutdown on SSH device requires webterminal:write
    assert_eq!(
        denied_client
            .post("/api/wol/devices/sshdev123456/shutdown")
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    // Router with both wol:* and webterminal:* succeeds
    let full_ctx = RequestContext {
        scopes: Some(HashSet::from([
            "wol:read".into(),
            "wol:write".into(),
            "webterminal:read".into(),
            "webterminal:write".into(),
        ])),
        ..Default::default()
    };
    let ok_client = TestClient::new(module.router().layer(Extension(full_ctx)));
    assert_eq!(
        ok_client.get("/api/wol/ssh-targets").send().await.status(),
        StatusCode::OK
    );
    assert_eq!(
        ok_client
            .post("/api/wol/devices/sshdev123456/shutdown")
            .send()
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn agent_public_routes_bypass_entry_not_ban_or_lan_only() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();

    let module = Module::new(
        store,
        Deps {
            agent_poll_wait: Duration::from_millis(30),
            ..Default::default()
        },
    )
    .unwrap();

    let token = "a".repeat(64);
    module
        .state()
        .save_config(FileConfig {
            settings: Settings::default(),
            devices: vec![Device {
                key: "agentdev0001".into(),
                name: "agent-pc".into(),
                macs: vec!["AA:BB:CC:DD:EE:FF".into()],
                shutdown_mode: ShutdownMode::Agent,
                agent_token: token.clone(),
                ..Default::default()
            }],
        })
        .unwrap();

    // 1. entry_verified = false: management route blocked (403), public agent poll with valid token succeeds (200 noop), bad token gets 401.
    let no_entry = RequestContext {
        entry_verified: false,
        ..Default::default()
    };
    let c1 = TestClient::new(module.router().layer(Extension(no_entry)));
    assert_eq!(
        c1.get("/api/wol/devices").send().await.status(),
        StatusCode::FORBIDDEN
    );
    let ok_poll = c1
        .post("/api/wol/public/agent/poll")
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await;
    assert_eq!(ok_poll.status(), StatusCode::OK);
    assert_eq!(ok_poll.text(), "noop");

    let bad_poll = c1
        .post("/api/wol/public/agent/poll")
        .header("Authorization", "Bearer wrong-token")
        .send()
        .await;
    assert_eq!(bad_poll.status(), StatusCode::UNAUTHORIZED);

    // 2. is_banned = true: even valid token on public agent route is rejected (403).
    let banned = RequestContext {
        is_banned: true,
        entry_verified: false,
        ..Default::default()
    };
    let c2 = TestClient::new(module.router().layer(Extension(banned)));
    assert_eq!(
        c2.post("/api/wol/public/agent/poll")
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. lan_only = true, is_lan = false: even valid token on public agent route is rejected (403).
    let wan_blocked = RequestContext {
        lan_only: true,
        is_lan: false,
        entry_verified: false,
        ..Default::default()
    };
    let c3 = TestClient::new(module.router().layer(Extension(wan_blocked)));
    assert_eq!(
        c3.post("/api/wol/public/agent/poll")
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn module_loads_defaults_and_drains_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();

    // Write minimal raw JSON omitting port, repeat, enable, key, and agentToken.
    store
        .write_raw(
            "wol",
            br#"{"devices":[{"name":"nas","macs":["11-22-33-44-55-66"],"shutdownMode":"agent"}]}"#,
        )
        .unwrap();

    let module = Module::new(store, Deps::default()).unwrap();
    assert_eq!(Module::ID, "wol");

    let snap = module.state().snapshot();
    assert_eq!(snap.devices.len(), 1);
    let dev = &snap.devices[0];
    assert_eq!(dev.key.len(), 12);
    assert_eq!(dev.port, 9);
    assert_eq!(dev.repeat, 3);
    assert!(dev.enable);
    assert_eq!(dev.macs, vec!["11:22:33:44:55:66"]);
    assert_eq!(dev.agent_token.len(), 64);

    // Configuration saved before background startup must be retained by the watch.
    let state = module.state();
    let mut config = (*state.snapshot()).clone();
    config.devices[0].name = "updated".into();
    state.save_config(config).unwrap();
    assert_eq!(state.cfg_tx.subscribe().borrow().devices[0].name, "updated");

    // Run module task and drain cleanly.
    let (drain_tx, drain_rx) = watch::channel(false);
    let task = tokio::spawn(async move { module.run(drain_rx).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    drain_tx.send(true).unwrap();
    task.await.unwrap().unwrap();
}
