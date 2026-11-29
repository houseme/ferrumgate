//! Integration tests for WP-72 Wake-on-LAN (`fg-wol`).

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Router};
use fg_config::ConfigStore;
use fg_core::module::Module as CoreModule;
use fg_wol::agent::scripts::{agent_scripts, get_script};
use fg_wol::bemfa::{
    BemfaAction, BemfaClientConfig, BemfaCommandHandler, build_default_tls_config, connect_tls,
    mqtt, run_session,
};
use fg_wol::magic::{BoxFuture, PacketSender, WakeError, magic_packet, parse_mac, wake};
use fg_wol::model::{
    Action, BemfaSettings, Device, FileConfig, HttpAction, MASKED_SECRET, Settings, ShutdownMode,
    limits,
};
use fg_wol::online::{check_device_status, probe_tcp};
use fg_wol::routes::RequestContext;
use fg_wol::shutdown::ShutdownError;
use fg_wol::shutdown::http::execute_http_action;
use fg_wol::shutdown::ssh::{ListSshTargetsFn, SshExecFn, SshExecResult, SshTarget};
use fg_wol::{Deps, Module, WolState};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

struct RecordingSender {
    packets: Arc<Mutex<Vec<(SocketAddr, [u8; 102])>>>,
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

async fn spawn_router(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (addr, handle)
}

async fn post_json<T: Serialize>(
    client: &reqwest::Client,
    url: String,
    body: &T,
) -> reqwest::Response {
    client
        .post(url)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body).unwrap())
        .send()
        .await
        .unwrap()
}

async fn put_json<T: Serialize>(
    client: &reqwest::Client,
    url: String,
    body: &T,
) -> reqwest::Response {
    client
        .put(url)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body).unwrap())
        .send()
        .await
        .unwrap()
}

async fn parse_json<T: DeserializeOwned>(resp: reqwest::Response) -> T {
    let bytes = resp.bytes().await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn magic_packet_broadcast_and_repeat() {
    let recv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = recv_sock.local_addr().unwrap();

    let mac1 = parse_mac("00:11:22:33:44:55").unwrap();
    let mac2 = parse_mac("AA-BB-CC-DD-EE-FF").unwrap();
    let expected1 = magic_packet(mac1.bytes());
    let expected2 = magic_packet(mac2.bytes());

    let res = wake(&[mac1, mac2], &[target], 3).await.unwrap();
    assert_eq!(res.packets_sent, 6);
    assert_eq!(res.repeat, 3);

    let mut received = Vec::new();
    let mut peers = HashSet::new();
    let mut buf = [0u8; 256];
    for _ in 0..6 {
        let (n, peer) = tokio::time::timeout(Duration::from_secs(2), recv_sock.recv_from(&mut buf))
            .await
            .expect("timed out waiting for magic packet")
            .unwrap();
        assert_eq!(n, 102);
        peers.insert(peer);
        received.push(buf[..102].to_vec());
    }
    assert_eq!(peers.len(), 1);

    assert_eq!(
        received
            .iter()
            .filter(|p| p.as_slice() == expected1)
            .count(),
        3
    );
    assert_eq!(
        received
            .iter()
            .filter(|p| p.as_slice() == expected2)
            .count(),
        3
    );
}

#[tokio::test]
async fn online_probe_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let addr_str = addr.to_string();

    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    assert!(probe_tcp(&addr_str, Duration::from_secs(1)).await);
    accept_task.await.unwrap();

    // After listener drops, probing the closed port returns false.
    let hub = fg_wol::agent::hub::AgentHub::new();
    let dev = Device {
        key: "dev1".into(),
        name: "box".into(),
        macs: vec!["AA:BB:CC:DD:EE:FF".into()],
        check_addr: addr_str,
        ..Default::default()
    };
    let status = check_device_status(&dev, &hub, Duration::from_millis(300)).await;
    assert!(!status.online);
    assert_eq!(status.method, "tcp");
}

#[tokio::test]
async fn shutdown_http_method_auto_and_2xx() {
    let recorded = Arc::new(Mutex::new(Vec::<(String, Option<String>, String)>::new()));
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
                    rec.lock().unwrap().push(("GET".into(), ct, String::new()));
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
                    let body_str = String::from_utf8_lossy(&body).into_owned();
                    rec.lock().unwrap().push(("POST".into(), ct, body_str));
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
        );

    let (addr, server) = spawn_router(app).await;

    // 1. Empty method + empty body => GET
    let get_action = HttpAction {
        method: String::new(),
        url: format!("http://{addr}/auto-get"),
        headers: vec![],
        body: String::new(),
        insecure_skip_verify: false,
    };
    let out = execute_http_action(&get_action, Action::Shutdown, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(out.started);
    assert_eq!(out.status_code, Some(200));
    assert_eq!(out.output, "ok-get");

    // 2. Empty method + JSON body => POST + auto Content-Type: application/json
    let post_action = HttpAction {
        method: String::new(),
        url: format!("http://{addr}/auto-post"),
        headers: vec![],
        body: r#"{"action":"shutdown"}"#.into(),
        insecure_skip_verify: false,
    };
    let out = execute_http_action(&post_action, Action::Shutdown, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(out.started);
    assert_eq!(out.status_code, Some(204));

    let log = recorded.lock().unwrap().clone();
    assert_eq!(log[0], ("GET".into(), None, String::new()));
    assert_eq!(
        log[1],
        (
            "POST".into(),
            Some("application/json".into()),
            r#"{"action":"shutdown"}"#.into()
        )
    );

    // 3. Non-2xx fails
    let fail_action = HttpAction {
        method: "GET".into(),
        url: format!("http://{addr}/fail"),
        headers: vec![],
        body: String::new(),
        insecure_skip_verify: false,
    };
    let err = execute_http_action(&fail_action, Action::Shutdown, Duration::from_secs(5))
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
        url: format!("http://{addr}/huge"),
        headers: vec![],
        body: String::new(),
        insecure_skip_verify: false,
    };
    let out = execute_http_action(&huge_action, Action::Shutdown, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(out.output.len(), limits::HTTP_OUTPUT_LIMIT);

    server.abort();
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    // 1. Default webpki-roots TLS config MUST reject the untrusted self-signed cert.
    let acceptor_reject = acceptor.clone();
    let reject_server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor_reject.accept(tcp).await;
        }
        listener
    });

    let default_tls = build_default_tls_config().unwrap();
    let untrusted = connect_tls("localhost", port, default_tls, Duration::from_secs(3)).await;
    assert!(
        untrusted.is_err(),
        "default TLS config must reject untrusted self-signed broker certificate"
    );

    let listener = reject_server.await.unwrap();

    // 2. Client trusting our test CA connects over TLS and sends CONNECT with uid as client_id.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let trusted_tls = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let broker_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();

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
                topics: vec![("desk001".into(), 0)],
            }
        );
        mqtt::write_packet(
            &mut tls,
            &mqtt::Packet::SubAck {
                packet_id: 1,
                return_codes: vec![0],
            },
        )
        .await
        .unwrap();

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

    struct NoopHandler;
    impl BemfaCommandHandler for NoopHandler {
        fn handle(
            &self,
            _device_key: String,
            _action: BemfaAction,
        ) -> BoxFuture<'static, anyhow::Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    let stream = connect_tls("localhost", port, trusted_tls, Duration::from_secs(3))
        .await
        .unwrap();
    let cfg = BemfaClientConfig {
        keepalive: Duration::from_secs(1),
        connect_timeout: Duration::from_secs(3),
        replay_grace: Duration::from_millis(10),
        debounce: Duration::from_millis(10),
        ..Default::default()
    };
    let mut topics = BTreeMap::new();
    topics.insert("desk001".into(), "dev1".into());
    let cancel = CancellationToken::new();
    let c_clone = cancel.clone();

    let session = tokio::spawn(async move {
        run_session(
            stream,
            "bemfa-uid-secret-999",
            topics,
            Arc::new(NoopHandler),
            &cfg,
            None,
            c_clone,
        )
        .await
    });

    // Wait long enough for one PINGREQ/PINGRESP cycle (~500ms).
    tokio::time::sleep(Duration::from_millis(750)).await;
    cancel.cancel();

    session.await.unwrap().unwrap();
    broker_task.await.unwrap();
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
            return_codes: vec![0],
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
    let (addr, server) = spawn_router(module.router()).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Create an agent-mode device
    let resp = post_json(
        &client,
        format!("{base}/api/wol/devices"),
        &serde_json::json!({
            "name": "workstation",
            "macs": ["aa-bb-cc-dd-ee-ff"],
            "broadcastIps": ["127.0.0.1"],
            "shutdownMode": "agent",
            "bemfaTopic": "ws001"
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    let created: Device = parse_json(resp).await;
    assert_eq!(created.key.len(), 12);
    assert_eq!(created.macs, vec!["AA:BB:CC:DD:EE:FF"]);
    assert_eq!(created.port, 9);
    assert_eq!(created.repeat, 3);
    assert_eq!(created.agent_token, MASKED_SECRET);

    // 2. Fetch unmasked agent token via /secrets
    let sec: serde_json::Value = parse_json(
        client
            .get(format!("{base}/api/wol/devices/{}/secrets", created.key))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let token = sec["agentToken"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);

    // 3. Updating device with masked agentToken preserves existing token
    let mut updated_req = created.clone();
    updated_req.remark = "updated remark".into();
    let upd_resp = put_json(
        &client,
        format!("{base}/api/wol/devices/{}", created.key),
        &updated_req,
    )
    .await;
    assert_eq!(upd_resp.status(), StatusCode::OK);
    let sec_after: serde_json::Value = parse_json(
        client
            .get(format!("{base}/api/wol/devices/{}/secrets", created.key))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(sec_after["agentToken"].as_str().unwrap(), token);

    // 4. Wake device
    let wake_resp = client
        .post(format!("{base}/api/wol/devices/{}/wake", created.key))
        .send()
        .await
        .unwrap();
    assert_eq!(wake_resp.status(), StatusCode::OK);
    assert_eq!(sent_packets.lock().unwrap().len(), 3);

    // 5. Public agent poll + shutdown + ack flow over HTTP
    let poll_client = client.clone();
    let poll_url = format!("{base}/api/wol/public/agent/poll");
    let poll_token = token.clone();
    let poller = tokio::spawn(async move {
        poll_client
            .post(poll_url)
            .header("Authorization", format!("Bearer {poll_token}"))
            .header("X-Agent-Client", "host-1")
            .send()
            .await
            .unwrap()
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Duplicate concurrent client with same token gets 409 Conflict
    let dup = client
        .post(format!("{base}/api/wol/public/agent/poll"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Agent-Client", "host-2")
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // Check online status shows agent online
    let st: serde_json::Value = parse_json(
        client
            .get(format!("{base}/api/wol/devices/{}/status", created.key))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st["online"], true);
    assert_eq!(st["agentOnline"], true);
    assert_eq!(st["method"], "agent");

    // Dispatch reboot via management API
    let shut_client = client.clone();
    let shut_url = format!("{base}/api/wol/devices/{}/shutdown", created.key);
    let shut_task = tokio::spawn(async move {
        post_json(
            &shut_client,
            shut_url,
            &serde_json::json!({ "action": "reboot" }),
        )
        .await
    });

    let poll_resp = poller.await.unwrap();
    assert_eq!(poll_resp.status(), StatusCode::OK);
    let wire = poll_resp.text().await.unwrap();
    let parts: Vec<&str> = wire.split_whitespace().collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], "cmd");
    assert_eq!(parts[2], "reboot");
    let cmd_id = parts[1];

    // Agent acks command BEFORE executing
    let ack_resp = client
        .post(format!("{base}/api/wol/public/agent/ack?id={cmd_id}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), StatusCode::OK);

    let shut_resp = shut_task.await.unwrap();
    assert_eq!(shut_resp.status(), StatusCode::OK);

    // Re-acking same cmd_id returns 410 Gone
    let stale_ack = client
        .post(format!("{base}/api/wol/public/agent/ack?id={cmd_id}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_ack.status(), StatusCode::GONE);

    // 6. Regenerate agent token disconnects active poller immediately
    let poll_client2 = client.clone();
    let poll_url2 = format!("{base}/api/wol/public/agent/poll");
    let poll_token2 = token.clone();
    let active_poller = tokio::spawn(async move {
        poll_client2
            .post(poll_url2)
            .header("Authorization", format!("Bearer {poll_token2}"))
            .header("X-Agent-Client", "host-1")
            .send()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let regen: serde_json::Value = parse_json(
        client
            .post(format!(
                "{base}/api/wol/devices/{}/agent-token/regenerate",
                created.key
            ))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let new_token = regen["agentToken"].as_str().unwrap().to_string();
    assert_ne!(new_token, token);

    let kicked = active_poller.await.unwrap();
    assert_eq!(kicked.status(), StatusCode::UNAUTHORIZED);

    // 7. Copy, group, order, enable, batch-delete
    let copied: Device = parse_json(
        client
            .post(format!("{base}/api/wol/devices/{}/copy", created.key))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_ne!(copied.key, created.key);
    assert!(copied.bemfa_topic.is_empty());

    assert_eq!(
        put_json(
            &client,
            format!("{base}/api/wol/devices-group"),
            &serde_json::json!({ "keys": [created.key, copied.key], "group": "lab" }),
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_json(
            &client,
            format!("{base}/api/wol/devices-order"),
            &serde_json::json!({ "keys": [copied.key, created.key] }),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let listed: Vec<Device> = parse_json(
        client
            .get(format!("{base}/api/wol/devices"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(listed[0].key, copied.key);
    assert_eq!(listed[0].group, "lab");

    assert_eq!(
        put_json(
            &client,
            format!("{base}/api/wol/devices/{}/enable", created.key),
            &serde_json::json!({ "enable": false }),
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_json(
            &client,
            format!("{base}/api/wol/devices-enable"),
            &serde_json::json!({ "keys": [created.key], "enable": true }),
        )
        .await
        .status(),
        StatusCode::OK
    );

    // 8. Agent scripts & SHA-256 verification
    let checksums: BTreeMap<String, String> = parse_json(
        client
            .get(format!("{base}/api/wol/agent-scripts"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(checksums.len(), agent_scripts().len());
    for (name, expected_hash) in &checksums {
        let body = client
            .get(format!("{base}/api/wol/public/agent/{name}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let digest = Sha256::digest(body.as_bytes());
        let hex = fg_wol::model::encode_hex(&digest);
        assert_eq!(&hex, expected_hash);
        assert_eq!(get_script(name).unwrap().content, body);
    }

    // 9. SSH targets & Settings/Bemfa secret masking + merge
    let targets: Vec<SshTarget> = parse_json(
        client
            .get(format!("{base}/api/wol/ssh-targets"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].key, "ssh-1");

    let put_settings = put_json(
        &client,
        format!("{base}/api/wol/settings"),
        &serde_json::json!({
            "enable": true,
            "bemfa": { "enable": true, "uid": "top-secret-bemfa-uid" }
        }),
    )
    .await;
    assert_eq!(put_settings.status(), StatusCode::OK);
    let masked_settings: Settings = parse_json(put_settings).await;
    assert_eq!(masked_settings.bemfa.uid, MASKED_SECRET);

    // Sending masked placeholder back preserves real UID
    let put_again = put_json(
        &client,
        format!("{base}/api/wol/bemfa"),
        &serde_json::json!({
            "enable": true,
            "uid": MASKED_SECRET
        }),
    )
    .await;
    assert_eq!(put_again.status(), StatusCode::OK);

    let bemfa_sec: serde_json::Value = parse_json(
        client
            .get(format!("{base}/api/wol/bemfa/secrets"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bemfa_sec["uid"], "top-secret-bemfa-uid");

    // 10. Batch delete
    assert_eq!(
        post_json(
            &client,
            format!("{base}/api/wol/devices-delete"),
            &serde_json::json!({ "keys": [copied.key] }),
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .delete(format!("{base}/api/wol/devices/{}", created.key))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    server.abort();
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
    let (addr_denied, srv_denied) =
        spawn_router(module.router().layer(Extension(wol_only_ctx))).await;

    let client = reqwest::Client::new();
    // GET /api/wol/ssh-targets requires webterminal:read
    assert_eq!(
        client
            .get(format!("http://{addr_denied}/api/wol/ssh-targets"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // POST /api/wol/devices requires webterminal:write
    assert_eq!(
        post_json(
            &client,
            format!("http://{addr_denied}/api/wol/devices"),
            &serde_json::json!({
                "name": "box",
                "macs": ["AA:BB:CC:DD:EE:FF"]
            }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    // POST /api/wol/devices/{key}/shutdown on SSH device requires webterminal:write
    assert_eq!(
        client
            .post(format!(
                "http://{addr_denied}/api/wol/devices/sshdev123456/shutdown"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    srv_denied.abort();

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
    let (addr_ok, srv_ok) = spawn_router(module.router().layer(Extension(full_ctx))).await;
    assert_eq!(
        client
            .get(format!("http://{addr_ok}/api/wol/ssh-targets"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!(
                "http://{addr_ok}/api/wol/devices/sshdev123456/shutdown"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    srv_ok.abort();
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

    let client = reqwest::Client::new();

    // 1. entry_verified = false: management route blocked (403), public agent poll with valid token succeeds (200 noop), bad token gets 401.
    let no_entry = RequestContext {
        entry_verified: false,
        ..Default::default()
    };
    let (addr1, s1) = spawn_router(module.router().layer(Extension(no_entry))).await;
    assert_eq!(
        client
            .get(format!("http://{addr1}/api/wol/devices"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let ok_poll = client
        .post(format!("http://{addr1}/api/wol/public/agent/poll"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_poll.status(), StatusCode::OK);
    assert_eq!(ok_poll.text().await.unwrap(), "noop");

    let bad_poll = client
        .post(format!("http://{addr1}/api/wol/public/agent/poll"))
        .header("Authorization", "Bearer wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_poll.status(), StatusCode::UNAUTHORIZED);
    s1.abort();

    // 2. is_banned = true: even valid token on public agent route is rejected (403).
    let banned = RequestContext {
        is_banned: true,
        entry_verified: false,
        ..Default::default()
    };
    let (addr2, s2) = spawn_router(module.router().layer(Extension(banned))).await;
    assert_eq!(
        client
            .post(format!("http://{addr2}/api/wol/public/agent/poll"))
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    s2.abort();

    // 3. lan_only = true, is_lan = false: even valid token on public agent route is rejected (403).
    let wan_blocked = RequestContext {
        lan_only: true,
        is_lan: false,
        entry_verified: false,
        ..Default::default()
    };
    let (addr3, s3) = spawn_router(module.router().layer(Extension(wan_blocked))).await;
    assert_eq!(
        client
            .post(format!("http://{addr3}/api/wol/public/agent/poll"))
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    s3.abort();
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
