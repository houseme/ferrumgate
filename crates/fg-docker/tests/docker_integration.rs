//! Comprehensive WP-60 integration tests using an in-process mock Docker Engine
//! HTTP/1.1 server over `tokio::io::duplex` and `TowerToHyperService` for Axum routes
//! (zero OS TCP loopback or real Docker daemon required).

use std::collections::HashMap;
use std::future::Future;
use std::io::{Cursor, Read};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use fg_config::ConfigStore;
use fg_core::events::{EventBus, Kind};
use fg_core::module::Module as CoreModule;
use fg_docker::client::{DockerClient, FnTransport, TransportStream, pack_single_file_tar};
use fg_docker::compose::{ComposeInvocation, ComposeRunner, LineSink};
use fg_docker::model::{ExecSpec, RegistryLogin, Settings, limits};
use fg_docker::self_protect::{
    SELF_UPGRADE_LABEL, SelfGuard, SelfInfo, StaticSelfDetector, collect_self_upgrade_helpers,
    run_self_upgrade_helper_steps, self_upgrade_container,
};
use fg_docker::tasks::{CancelSemantics, ProcessSignal, TaskError, TaskState};
use fg_docker::upgrade::{check_all_container_updates, upgrade_container};
use fg_docker::{Deps, DockerHandle, Module};
use fg_webterminal::ws::{self as term_ws, ClientMsg, ServerMsg};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, CONTENT_TYPE, HOST, UPGRADE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

// ===========================================================================
// In-process Axum client over tokio::io::duplex + TowerToHyperService
// ===========================================================================

async fn axum_request(
    app: Router,
    method: Method,
    path: &str,
    role: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = axum_request_raw(
        app,
        method,
        path,
        role,
        body.map(|v| serde_json::to_vec(&v).unwrap()),
        Some("application/json"),
    )
    .await;
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn axum_request_raw(
    app: Router,
    method: Method,
    path: &str,
    role: Option<&str>,
    body: Option<Vec<u8>>,
    content_type: Option<&str>,
) -> (StatusCode, Bytes) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let svc = TowerToHyperService::new(app);
    tokio::spawn(async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), svc)
            .with_upgrades()
            .await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("axum duplex handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "localhost");
    if let Some(r) = role {
        builder = builder.header("x-fg-caller-role", r);
    }
    let payload = match body {
        Some(b) => {
            if let Some(ct) = content_type {
                builder = builder.header(CONTENT_TYPE, ct);
            }
            Bytes::from(b)
        }
        None => Bytes::new(),
    };
    let req = builder.body(Full::new(payload)).unwrap();
    let resp = sender.send_request(req).await.expect("axum duplex request");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes)
}

// ===========================================================================
// In-process Mock Docker Engine HTTP/1.1 Server over tokio::io::duplex
// ===========================================================================

#[derive(Clone, Debug)]
struct MockContainer {
    id: String,
    name: String,
    image: String,
    image_id: String,
    running: bool,
    paused: bool,
    unhealthy: bool,
    exit_code: i64,
    command: String,
    env: Vec<String>,
    cmd: Vec<String>,
    entrypoint: Vec<String>,
    args: Vec<String>,
    binds: Vec<String>,
    labels: HashMap<String, String>,
    logs: String,
    files: HashMap<String, Vec<u8>>,
}

#[derive(Clone, Debug)]
struct MockImage {
    id: String,
    repo_tags: Vec<String>,
    repo_digests: Vec<String>,
    size: i64,
    env: Vec<String>,
    cmd: Vec<String>,
    entrypoint: Vec<String>,
    history_cmd: String,
}

#[derive(Clone, Debug)]
struct MockNetwork {
    id: String,
    name: String,
    driver: String,
    containers: HashMap<String, Value>,
}

#[derive(Clone, Debug)]
struct MockVolume {
    name: String,
    driver: String,
}

#[derive(Default)]
struct MockDockerState {
    containers: HashMap<String, MockContainer>,
    images: HashMap<String, MockImage>,
    networks: HashMap<String, MockNetwork>,
    volumes: HashMap<String, MockVolume>,
    remote_digests: HashMap<String, String>,
    /// Pulled images that should fail direct pull (triggers mirror fallback).
    fail_pull_refs: Vec<String>,
    /// Delay pull slightly (ms) to test cancellation.
    pull_delay_ms: u64,
    /// When true, starting any newly created container fails (triggers rollback).
    fail_start_for_names: Vec<String>,
    /// Fail `get_archive` for volume export cleanup test.
    fail_archive_for_helpers: bool,
    /// Recorded HTTP requests `(method, uri, headers_map, body_string)`.
    requests: Vec<(String, String, HashMap<String, String>, String)>,
    /// Recorded exec resize calls `(exec_id, cols, rows)`.
    exec_resizes: Vec<(String, u16, u16)>,
    /// Event stream batches; first N failures return 503 to test retry loop.
    events_fail_first: usize,
    events_attempts: usize,
    events_payload: String,
    next_id: usize,
}

impl MockDockerState {
    fn new_seeded() -> Self {
        let mut s = Self::default();
        s.networks.insert(
            "bridge".into(),
            MockNetwork {
                id: "net-bridge".into(),
                name: "bridge".into(),
                driver: "bridge".into(),
                containers: HashMap::new(),
            },
        );
        s.images.insert(
            "sha256:img-nginx-v1".into(),
            MockImage {
                id: "sha256:img-nginx-v1".into(),
                repo_tags: vec!["nginx:1.25".into()],
                repo_digests: vec!["nginx@sha256:old-digest-111".into()],
                size: 140_000_000,
                env: vec!["NGINX_SECRET=top-secret-build".into()],
                cmd: vec!["nginx".into(), "-g".into(), "daemon off;".into()],
                entrypoint: vec!["/docker-entrypoint.sh".into()],
                history_cmd: "RUN echo secret-token".into(),
            },
        );
        s.images.insert(
            "sha256:img-fg-v1".into(),
            MockImage {
                id: "sha256:img-fg-v1".into(),
                repo_tags: vec!["ferrumgate/fgate:latest".into()],
                repo_digests: vec!["ferrumgate/fgate@sha256:fg-v1".into()],
                size: 50_000_000,
                env: vec![],
                cmd: vec!["fgate".into()],
                entrypoint: vec![],
                history_cmd: "COPY fgate /usr/bin/fgate".into(),
            },
        );
        s.remote_digests
            .insert("nginx:1.25".into(), "sha256:new-digest-222".into());
        s
    }

    fn find_container_id(&self, key: &str) -> Option<String> {
        let clean = key.trim().trim_start_matches('/');
        if self.containers.contains_key(clean) {
            return Some(clean.to_owned());
        }
        for (id, c) in &self.containers {
            if c.name == clean || (clean.len() >= 4 && id.starts_with(clean)) {
                return Some(id.clone());
            }
        }
        None
    }

    fn find_image(&self, key: &str) -> Option<MockImage> {
        if let Some(img) = self.images.get(key) {
            return Some(img.clone());
        }
        for img in self.images.values() {
            if img.id == key || img.repo_tags.iter().any(|t| t == key) {
                return Some(img.clone());
            }
        }
        None
    }
}

#[derive(Clone)]
struct MockDockerEngine {
    state: Arc<Mutex<MockDockerState>>,
}

impl MockDockerEngine {
    fn new(state: MockDockerState) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    fn transport(&self) -> Arc<dyn fg_docker::client::DockerTransport> {
        let state = Arc::clone(&self.state);
        Arc::new(FnTransport::new(move || {
            let state = Arc::clone(&state);
            async move {
                let (client_io, server_io) = tokio::io::duplex(256 * 1024);
                tokio::spawn(async move {
                    let svc =
                        service_fn(move |req| handle_mock_docker_req(req, Arc::clone(&state)));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(server_io), svc)
                        .with_upgrades()
                        .await;
                });
                Ok(Box::pin(client_io) as TransportStream)
            }
        }))
    }
}

fn json_resp(status: StatusCode, val: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&val).unwrap())))
        .unwrap()
}

fn raw_resp(status: StatusCode, bytes: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

fn query_map(uri: &hyper::Uri) -> HashMap<String, String> {
    uri.query()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("v={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| s.to_owned())
}

async fn handle_mock_docker_req(
    mut req: Request<Incoming>,
    state: Arc<Mutex<MockDockerState>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_owned();
    let q = query_map(&uri);
    let mut headers_map = HashMap::new();
    for (k, v) in req.headers() {
        if let Ok(s) = v.to_str() {
            headers_map.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }

    // Handle exec hijack upgrade BEFORE consuming request body into memory.
    if method == Method::POST
        && path.starts_with("/exec/")
        && path.ends_with("/start")
        && headers_map
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("tcp"))
    {
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut io = TokioIo::new(upgraded);
                let _ = io.write_all(b"welcome-tty\n").await;
                let mut buf = [0u8; 256];
                while let Ok(n) = io.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let chunk = &buf[..n];
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(chunk);
                    let _ = io.write_all(&reply).await;
                    if chunk.windows(4).any(|w| w == b"exit") {
                        break;
                    }
                }
            }
        });
        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "tcp")
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

    // Check optional pull delay before holding mutex.
    let pull_delay = if method == Method::POST && path == "/images/create" {
        state.lock().unwrap().pull_delay_ms
    } else {
        0
    };
    if pull_delay > 0 {
        tokio::time::sleep(Duration::from_millis(pull_delay)).await;
    }

    let mut st = state.lock().unwrap();
    st.requests.push((
        method.to_string(),
        uri.to_string(),
        headers_map.clone(),
        body_str.clone(),
    ));

    // --- System ---
    if method == Method::GET && path == "/_ping" {
        return Ok(raw_resp(StatusCode::OK, b"OK".to_vec()));
    }
    if method == Method::GET && path == "/version" {
        return Ok(json_resp(
            StatusCode::OK,
            json!({ "Version": "27.0.0", "ApiVersion": "1.46", "Os": "linux", "Arch": "amd64" }),
        ));
    }
    if method == Method::GET && path == "/info" {
        return Ok(json_resp(
            StatusCode::OK,
            json!({
                "ID": "MOCK-DAEMON",
                "Name": "mock-host",
                "ServerVersion": "27.0.0",
                "OperatingSystem": "Linux",
                "Architecture": "x86_64",
                "NCPU": 4,
                "MemTotal": 8_000_000_000u64,
                "Containers": st.containers.len(),
                "ContainersRunning": st.containers.values().filter(|c| c.running).count(),
                "Images": st.images.len(),
            }),
        ));
    }
    if method == Method::GET && path == "/system/df" {
        return Ok(json_resp(
            StatusCode::OK,
            json!({
                "Images": st.images.values().map(|i| json!({ "Size": i.size })).collect::<Vec<_>>(),
                "Containers": st.containers.values().map(|_| json!({ "SizeRw": 1024 })).collect::<Vec<_>>(),
                "Volumes": st.volumes.values().map(|_| json!({ "UsageData": { "Size": 2048 } })).collect::<Vec<_>>(),
                "BuildCache": [{ "Size": 4096 }]
            }),
        ));
    }
    if method == Method::POST && path.ends_with("/prune") {
        return Ok(json_resp(
            StatusCode::OK,
            json!({
                "ContainersDeleted": [],
                "ImagesDeleted": [],
                "NetworksDeleted": [],
                "VolumesDeleted": [],
                "SpaceReclaimed": 12345
            }),
        ));
    }

    // --- Events ---
    if method == Method::GET && path == "/events" {
        st.events_attempts += 1;
        if st.events_attempts <= st.events_fail_first {
            return Ok(json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "message": "daemon temporarily unavailable" }),
            ));
        }
        return Ok(raw_resp(
            StatusCode::OK,
            st.events_payload.as_bytes().to_vec(),
        ));
    }

    // --- Containers ---
    if method == Method::GET && path == "/containers/json" {
        let list: Vec<Value> = st
            .containers
            .values()
            .map(|c| {
                let state_str = if c.paused {
                    "paused"
                } else if c.running {
                    "running"
                } else {
                    "exited"
                };
                let status_str = if c.running && c.unhealthy {
                    "Up 5 minutes (unhealthy)".to_owned()
                } else if c.running {
                    "Up 5 minutes (healthy)".to_owned()
                } else {
                    format!("Exited ({}) 1 minute ago", c.exit_code)
                };
                json!({
                    "Id": c.id,
                    "Names": [format!("/{}", c.name)],
                    "Image": c.image,
                    "ImageID": c.image_id,
                    "Command": c.command,
                    "Created": 1700000000,
                    "State": state_str,
                    "Status": status_str,
                    "Ports": [],
                    "Labels": c.labels,
                })
            })
            .collect();
        return Ok(json_resp(StatusCode::OK, Value::Array(list)));
    }

    if method == Method::POST && path == "/containers/create" {
        let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
        st.next_id += 1;
        let id = format!("cid{:061x}", st.next_id);
        let name = q
            .get("name")
            .cloned()
            .unwrap_or_else(|| format!("container-{}", st.next_id));
        if st.containers.values().any(|c| c.name == name) {
            return Ok(json_resp(
                StatusCode::CONFLICT,
                json!({ "message": format!("name {name} already in use") }),
            ));
        }
        let image = body
            .get("Image")
            .and_then(Value::as_str)
            .unwrap_or("alpine:latest")
            .to_owned();
        let image_id = st
            .find_image(&image)
            .map(|i| i.id)
            .unwrap_or_else(|| format!("sha256:resolved-{image}"));
        let env = body
            .get("Env")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let cmd: Vec<String> = body
            .get("Cmd")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let entrypoint = body
            .get("Entrypoint")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let binds = body
            .pointer("/HostConfig/Binds")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let labels = body
            .get("Labels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        st.containers.insert(
            id.clone(),
            MockContainer {
                id: id.clone(),
                name,
                image,
                image_id,
                running: false,
                paused: false,
                unhealthy: false,
                exit_code: 0,
                command: cmd.join(" "),
                env,
                cmd,
                entrypoint,
                args: vec!["--secret-arg=hidden".into()],
                binds,
                labels,
                logs: "container-log-line-1\ncontainer-log-line-2\n".into(),
                files: HashMap::new(),
            },
        );
        return Ok(json_resp(StatusCode::CREATED, json!({ "Id": id })));
    }

    if let Some(rest) = path.strip_prefix("/containers/") {
        let mut parts = rest.splitn(2, '/');
        let raw_id = percent_decode(parts.next().unwrap_or(""));
        let sub = parts.next().unwrap_or("");
        let Some(cid) = st.find_container_id(&raw_id) else {
            return Ok(json_resp(
                StatusCode::NOT_FOUND,
                json!({ "message": format!("no such container: {raw_id}") }),
            ));
        };

        if method == Method::GET && sub == "json" {
            let c = st.containers.get(&cid).unwrap();
            let mounts: Vec<Value> = c
                .binds
                .iter()
                .filter_map(|b| {
                    let segs: Vec<&str> = b.split(':').collect();
                    if segs.len() >= 2 {
                        Some(json!({
                            "Type": "bind",
                            "Source": segs[0],
                            "Destination": segs[1],
                            "RW": segs.get(2).copied() != Some("ro"),
                        }))
                    } else {
                        None
                    }
                })
                .collect();
            return Ok(json_resp(
                StatusCode::OK,
                json!({
                    "Id": c.id,
                    "Name": format!("/{}", c.name),
                    "Created": "2026-01-01T00:00:00Z",
                    "Path": "/bin/app",
                    "Args": c.args,
                    "Image": c.image_id,
                    "State": {
                        "Status": if c.running { "running" } else { "exited" },
                        "Running": c.running,
                        "Paused": c.paused,
                        "ExitCode": c.exit_code,
                    },
                    "Config": {
                        "Hostname": &c.id[..12.min(c.id.len())],
                        "Image": c.image,
                        "Env": c.env,
                        "Cmd": c.cmd,
                        "Entrypoint": c.entrypoint,
                        "Labels": c.labels,
                    },
                    "HostConfig": {
                        "Binds": c.binds,
                        "NetworkMode": "bridge",
                        "PortBindings": {},
                        "RestartPolicy": { "Name": "unless-stopped", "MaximumRetryCount": 0 },
                        "Privileged": false,
                    },
                    "Mounts": mounts,
                    "NetworkSettings": { "Networks": {} }
                }),
            ));
        }

        if method == Method::POST && sub == "start" {
            let name = st.containers.get(&cid).unwrap().name.clone();
            if st.fail_start_for_names.contains(&name) {
                return Ok(json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "message": format!("simulated start failure for {name}") }),
                ));
            }
            let c = st.containers.get_mut(&cid).unwrap();
            c.running = true;
            c.paused = false;
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::POST && sub == "stop" {
            st.containers.get_mut(&cid).unwrap().running = false;
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::POST && sub == "restart" {
            let c = st.containers.get_mut(&cid).unwrap();
            c.running = true;
            c.paused = false;
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::POST && sub == "pause" {
            st.containers.get_mut(&cid).unwrap().paused = true;
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::POST && sub == "unpause" {
            st.containers.get_mut(&cid).unwrap().paused = false;
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::POST && sub == "kill" {
            st.containers.get_mut(&cid).unwrap().running = false;
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::POST && sub == "rename" {
            let new_name = q.get("name").cloned().unwrap_or_default();
            st.containers.get_mut(&cid).unwrap().name = new_name;
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::DELETE && sub.is_empty() {
            st.containers.remove(&cid);
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
        if method == Method::GET && sub == "logs" {
            let logs = st.containers.get(&cid).unwrap().logs.clone();
            // Frame logs using Docker multiplexed stdout header (stream 1).
            let mut framed = Vec::new();
            for line in logs.split_inclusive('\n') {
                framed.extend_from_slice(&[1, 0, 0, 0]);
                framed.extend_from_slice(&(line.len() as u32).to_be_bytes());
                framed.extend_from_slice(line.as_bytes());
            }
            return Ok(raw_resp(StatusCode::OK, framed));
        }
        if method == Method::GET && sub == "stats" {
            return Ok(json_resp(
                StatusCode::OK,
                json!({
                    "cpu_stats": { "cpu_usage": { "total_usage": 200_000_000u64 }, "system_cpu_usage": 2_000_000_000u64, "online_cpus": 2 },
                    "precpu_stats": { "cpu_usage": { "total_usage": 100_000_000u64 }, "system_cpu_usage": 1_000_000_000u64 },
                    "memory_stats": { "usage": 100_000_000u64, "limit": 1_000_000_000u64, "stats": { "cache": 0 } },
                    "networks": { "eth0": { "rx_bytes": 512, "tx_bytes": 1024 } },
                    "blkio_stats": { "io_service_bytes_recursive": [] },
                    "pids_stats": { "current": 5 }
                }),
            ));
        }
        if method == Method::GET && sub == "top" {
            return Ok(json_resp(
                StatusCode::OK,
                json!({
                    "Titles": ["UID", "PID", "CMD"],
                    "Processes": [["root", "1", "/usr/bin/app --api-secret=super-secret-value"]]
                }),
            ));
        }
        if method == Method::GET && sub == "archive" {
            let c = st.containers.get(&cid).unwrap();
            if st.fail_archive_for_helpers
                && c.labels.get("ferrumgate.volume_helper").map(String::as_str) == Some("true")
            {
                return Ok(json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "message": "simulated volume archive failure" }),
                ));
            }
            let target_path = q.get("path").cloned().unwrap_or_else(|| "/".into());
            if let Some(file_bytes) = c.files.get(&target_path) {
                let fname = target_path.rsplit('/').next().unwrap_or("file");
                let tar = pack_single_file_tar(fname, file_bytes, 0o644).unwrap();
                return Ok(raw_resp(StatusCode::OK, tar));
            }
            // Directory listing: pack all files under target_path.
            let mut builder = tar::Builder::new(Vec::new());
            let dir_prefix = target_path.trim_end_matches('/');
            let base_name = dir_prefix.rsplit('/').next().unwrap_or("");
            if !base_name.is_empty() {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Directory);
                h.set_size(0);
                h.set_mode(0o755);
                h.set_cksum();
                builder
                    .append_data(&mut h, format!("{base_name}/"), std::io::empty())
                    .unwrap();
            }
            for (fpath, content) in &c.files {
                let rel = if dir_prefix.is_empty() {
                    fpath.trim_start_matches('/')
                } else if let Some(r) = fpath.strip_prefix(&format!("{dir_prefix}/")) {
                    r
                } else {
                    continue;
                };
                if rel.is_empty() {
                    continue;
                }
                let tar_name = if base_name.is_empty() {
                    rel.to_owned()
                } else {
                    format!("{base_name}/{rel}")
                };
                let mut h = tar::Header::new_gnu();
                h.set_size(content.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder
                    .append_data(&mut h, tar_name, Cursor::new(content))
                    .unwrap();
            }
            // Volume helper default content if empty.
            if c.labels.get("ferrumgate.volume_helper").map(String::as_str) == Some("true")
                && c.files.is_empty()
            {
                let mut h = tar::Header::new_gnu();
                h.set_size(12);
                h.set_mode(0o644);
                h.set_cksum();
                builder
                    .append_data(&mut h, "volume/data.txt", Cursor::new(b"volume-bytes"))
                    .unwrap();
            }
            return Ok(raw_resp(StatusCode::OK, builder.into_inner().unwrap()));
        }
        if method == Method::PUT && sub == "archive" {
            let dir_path = q.get("path").cloned().unwrap_or_else(|| "/".into());
            let mut archive = tar::Archive::new(Cursor::new(&body_bytes));
            let c = st.containers.get_mut(&cid).unwrap();
            if let Ok(entries) = archive.entries() {
                for entry in entries.flatten() {
                    let is_file = entry.header().entry_type().is_file();
                    if let Ok(p) = entry.path() {
                        let rel = p.to_string_lossy().trim_start_matches("./").to_owned();
                        if is_file {
                            let mut data = Vec::new();
                            let mut e = entry;
                            let _ = e.read_to_end(&mut data);
                            let full = if dir_path == "/" {
                                format!("/{rel}")
                            } else {
                                format!("{}/{rel}", dir_path.trim_end_matches('/'))
                            };
                            c.files.insert(full, data);
                        }
                    }
                }
            }
            return Ok(raw_resp(StatusCode::OK, vec![]));
        }
        if method == Method::POST && sub == "exec" {
            st.next_id += 1;
            let exec_id = format!("exec-{}", st.next_id);
            return Ok(json_resp(StatusCode::CREATED, json!({ "Id": exec_id })));
        }
    }

    if method == Method::POST && path == "/commit" {
        return Ok(json_resp(
            StatusCode::CREATED,
            json!({ "Id": "sha256:committed" }),
        ));
    }

    // --- Exec non-hijack & resize ---
    if let Some(rest) = path.strip_prefix("/exec/") {
        let mut parts = rest.splitn(2, '/');
        let exec_id = percent_decode(parts.next().unwrap_or(""));
        let sub = parts.next().unwrap_or("");
        if method == Method::POST && sub == "start" {
            return Ok(raw_resp(StatusCode::OK, b"ok".to_vec()));
        }
        if method == Method::POST && sub == "resize" {
            let cols = q.get("w").and_then(|v| v.parse().ok()).unwrap_or(0);
            let rows = q.get("h").and_then(|v| v.parse().ok()).unwrap_or(0);
            st.exec_resizes.push((exec_id, cols, rows));
            return Ok(raw_resp(StatusCode::OK, vec![]));
        }
    }

    // --- Images ---
    if method == Method::GET && path == "/images/json" {
        let list: Vec<Value> = st
            .images
            .values()
            .map(|i| {
                json!({
                    "Id": i.id,
                    "RepoTags": i.repo_tags,
                    "RepoDigests": i.repo_digests,
                    "Created": 1700000000,
                    "Size": i.size,
                    "Containers": 0,
                })
            })
            .collect();
        return Ok(json_resp(StatusCode::OK, Value::Array(list)));
    }
    if method == Method::POST && path == "/images/create" {
        let from_image = q.get("fromImage").cloned().unwrap_or_default();
        if st.fail_pull_refs.iter().any(|r| r == &from_image) {
            return Ok(json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "message": format!("direct pull failed for {from_image}") }),
            ));
        }
        st.next_id += 1;
        let new_id = format!("sha256:pulled-{}", st.next_id);
        let remote_digest = st
            .remote_digests
            .get(&from_image)
            .cloned()
            .unwrap_or_else(|| format!("sha256:digest-{}", st.next_id));
        // Overwrite existing tag mapping if already present so inspect_image sees the new pulled ID!
        for img in st.images.values_mut() {
            img.repo_tags.retain(|t| t != &from_image);
        }
        st.images.insert(
            new_id.clone(),
            MockImage {
                id: new_id,
                repo_tags: vec![from_image.clone()],
                repo_digests: vec![format!("{from_image}@{remote_digest}")],
                size: 50_000_000,
                env: vec![],
                cmd: vec![],
                entrypoint: vec![],
                history_cmd: String::new(),
            },
        );
        let ndjson = format!(
            "{{\"status\":\"Pulling from {from_image}\"}}\n{{\"status\":\"Download complete\"}}\n"
        );
        return Ok(raw_resp(StatusCode::OK, ndjson.into_bytes()));
    }
    if method == Method::POST && path == "/images/load" {
        return Ok(raw_resp(
            StatusCode::OK,
            b"{\"stream\":\"Loaded image: test:1\\n\"}\n".to_vec(),
        ));
    }
    if method == Method::GET && path == "/images/search" {
        let term = q.get("term").cloned().unwrap_or_default();
        return Ok(json_resp(
            StatusCode::OK,
            json!([{ "name": term, "description": "official image", "star_count": 999, "is_official": true }]),
        ));
    }
    if method == Method::POST && path == "/build" {
        return Ok(raw_resp(
            StatusCode::OK,
            b"{\"stream\":\"Step 1/1 : FROM alpine\\n\"}\n{\"stream\":\"Successfully built 1234\\n\"}\n".to_vec(),
        ));
    }
    if let Some(rest) = path.strip_prefix("/images/") {
        if let Some(name_enc) = rest.strip_suffix("/json") {
            let name = percent_decode(name_enc);
            let Some(img) = st.find_image(&name) else {
                return Ok(json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "message": format!("no such image: {name}") }),
                ));
            };
            return Ok(json_resp(
                StatusCode::OK,
                json!({
                    "Id": img.id,
                    "RepoTags": img.repo_tags,
                    "RepoDigests": img.repo_digests,
                    "Created": "2026-01-01T00:00:00Z",
                    "Size": img.size,
                    "Architecture": "amd64",
                    "Os": "linux",
                    "Config": {
                        "Env": img.env,
                        "Cmd": img.cmd,
                        "Entrypoint": img.entrypoint,
                    }
                }),
            ));
        }
        if let Some(name_enc) = rest.strip_suffix("/history") {
            let name = percent_decode(name_enc);
            let cmd = st
                .find_image(&name)
                .map(|i| i.history_cmd)
                .unwrap_or_default();
            return Ok(json_resp(
                StatusCode::OK,
                json!([{ "Id": "layer1", "Created": 1700000000, "CreatedBy": cmd, "Size": 1000, "Comment": "" }]),
            ));
        }
        if let Some(name_enc) = rest.strip_suffix("/tag") {
            let src = percent_decode(name_enc);
            let repo = q.get("repo").cloned().unwrap_or_default();
            let tag = q.get("tag").cloned().unwrap_or_else(|| "latest".into());
            let new_tag = format!("{repo}:{tag}");
            if let Some(img) = st.find_image(&src)
                && let Some(entry) = st.images.get_mut(&img.id)
                && !entry.repo_tags.contains(&new_tag)
            {
                entry.repo_tags.push(new_tag);
            }
            return Ok(raw_resp(StatusCode::CREATED, vec![]));
        }
        if let Some(_name_enc) = rest.strip_suffix("/push") {
            return Ok(raw_resp(
                StatusCode::OK,
                b"{\"status\":\"Pushed\"}\n".to_vec(),
            ));
        }
        if let Some(_name_enc) = rest.strip_suffix("/get") {
            let tar = pack_single_file_tar("manifest.json", b"[]", 0o644).unwrap();
            return Ok(raw_resp(StatusCode::OK, tar));
        }
        if method == Method::DELETE {
            let name = percent_decode(rest);
            let mut remove_id = None;
            for (id, img) in &mut st.images {
                if id == &name {
                    remove_id = Some(id.clone());
                    break;
                }
                if img.repo_tags.iter().any(|t| t == &name) {
                    img.repo_tags.retain(|t| t != &name);
                    if img.repo_tags.is_empty() {
                        remove_id = Some(id.clone());
                    }
                    break;
                }
            }
            if let Some(id) = remove_id {
                st.images.remove(&id);
            }
            return Ok(json_resp(StatusCode::OK, json!([{ "Deleted": name }])));
        }
    }

    if let Some(rest) = path.strip_prefix("/distribution/")
        && let Some(name_enc) = rest.strip_suffix("/json")
    {
        let name = percent_decode(name_enc);
        if let Some(digest) = st.remote_digests.get(&name) {
            return Ok(json_resp(
                StatusCode::OK,
                json!({ "Descriptor": { "digest": digest } }),
            ));
        }
        return Ok(json_resp(
            StatusCode::NOT_FOUND,
            json!({ "message": format!("no distribution info for {name}") }),
        ));
    }

    // --- Networks ---
    if method == Method::GET && path == "/networks" {
        let list: Vec<Value> = st
            .networks
            .values()
            .map(|n| {
                json!({
                    "Id": n.id,
                    "Name": n.name,
                    "Driver": n.driver,
                    "Scope": "local",
                    "Internal": false,
                    "Containers": n.containers,
                })
            })
            .collect();
        return Ok(json_resp(StatusCode::OK, Value::Array(list)));
    }
    if method == Method::POST && path == "/networks/create" {
        let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
        let name = body
            .get("Name")
            .and_then(Value::as_str)
            .unwrap_or("net")
            .to_owned();
        let driver = body
            .get("Driver")
            .and_then(Value::as_str)
            .unwrap_or("bridge")
            .to_owned();
        st.next_id += 1;
        let id = format!("net-{}", st.next_id);
        st.networks.insert(
            id.clone(),
            MockNetwork {
                id: id.clone(),
                name,
                driver,
                containers: HashMap::new(),
            },
        );
        return Ok(json_resp(StatusCode::CREATED, json!({ "Id": id })));
    }
    if let Some(rest) = path.strip_prefix("/networks/") {
        let mut parts = rest.splitn(2, '/');
        let key = percent_decode(parts.next().unwrap_or(""));
        let sub = parts.next().unwrap_or("");
        let net_id = st
            .networks
            .iter()
            .find(|(id, n)| *id == &key || n.name == key)
            .map(|(id, _)| id.clone());
        let Some(nid) = net_id else {
            return Ok(json_resp(
                StatusCode::NOT_FOUND,
                json!({ "message": "network not found" }),
            ));
        };
        if method == Method::GET && sub.is_empty() {
            let n = st.networks.get(&nid).unwrap();
            return Ok(json_resp(
                StatusCode::OK,
                json!({
                    "Id": n.id,
                    "Name": n.name,
                    "Driver": n.driver,
                    "Scope": "local",
                    "Internal": false,
                    "Containers": n.containers,
                }),
            ));
        }
        if method == Method::POST && sub == "connect" {
            let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
            let cid = body
                .get("Container")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            st.networks
                .get_mut(&nid)
                .unwrap()
                .containers
                .insert(cid, json!({}));
            return Ok(raw_resp(StatusCode::OK, vec![]));
        }
        if method == Method::POST && sub == "disconnect" {
            let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
            let cid = body.get("Container").and_then(Value::as_str).unwrap_or("");
            st.networks.get_mut(&nid).unwrap().containers.remove(cid);
            return Ok(raw_resp(StatusCode::OK, vec![]));
        }
        if method == Method::DELETE && sub.is_empty() {
            st.networks.remove(&nid);
            return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
        }
    }

    // --- Volumes ---
    if method == Method::GET && path == "/volumes" {
        let list: Vec<Value> = st
            .volumes
            .values()
            .map(|v| {
                json!({
                    "Name": v.name,
                    "Driver": v.driver,
                    "Mountpoint": format!("/var/lib/docker/volumes/{}/_data", v.name),
                    "CreatedAt": "2026-01-01T00:00:00Z",
                    "Labels": {}
                })
            })
            .collect();
        return Ok(json_resp(StatusCode::OK, json!({ "Volumes": list })));
    }
    if method == Method::POST && path == "/volumes/create" {
        let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
        let name = body
            .get("Name")
            .and_then(Value::as_str)
            .unwrap_or("vol")
            .to_owned();
        let driver = body
            .get("Driver")
            .and_then(Value::as_str)
            .unwrap_or("local")
            .to_owned();
        st.volumes.insert(
            name.clone(),
            MockVolume {
                name: name.clone(),
                driver: driver.clone(),
            },
        );
        return Ok(json_resp(
            StatusCode::CREATED,
            json!({
                "Name": name,
                "Driver": driver,
                "Mountpoint": format!("/var/lib/docker/volumes/{name}/_data"),
                "CreatedAt": "2026-01-01T00:00:00Z",
            }),
        ));
    }
    if let Some(name_enc) = path.strip_prefix("/volumes/")
        && method == Method::DELETE
    {
        let name = percent_decode(name_enc);
        st.volumes.remove(&name);
        return Ok(raw_resp(StatusCode::NO_CONTENT, vec![]));
    }

    Ok(json_resp(
        StatusCode::NOT_FOUND,
        json!({ "message": format!("unhandled mock docker endpoint: {method} {path}") }),
    ))
}

// ===========================================================================
// Mock Compose Runner (records exact arg arrays, supports Signal cancel)
// ===========================================================================

#[derive(Default)]
struct MockComposeRunner {
    available: AtomicBool,
    invocations: Mutex<Vec<ComposeInvocation>>,
    signals: Arc<Mutex<Vec<ProcessSignal>>>,
    block_until_signal: AtomicBool,
}

impl MockComposeRunner {
    fn new(available: bool) -> Arc<Self> {
        Arc::new(Self {
            available: AtomicBool::new(available),
            invocations: Mutex::new(Vec::new()),
            signals: Arc::new(Mutex::new(Vec::new())),
            block_until_signal: AtomicBool::new(false),
        })
    }
}

impl ComposeRunner for MockComposeRunner {
    fn check_available(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        let ok = self.available.load(Ordering::Relaxed);
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err("未检测到 docker compose 命令".into())
            }
        })
    }

    fn run(
        &self,
        invocation: ComposeInvocation,
        on_line: LineSink,
        signal_rx: Option<mpsc::UnboundedReceiver<ProcessSignal>>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskError>> + Send + '_>> {
        self.invocations.lock().unwrap().push(invocation.clone());
        let block = self.block_until_signal.load(Ordering::Relaxed);
        let signals = Arc::clone(&self.signals);
        Box::pin(async move {
            on_line(format!(
                "running {} {:?}",
                invocation.program, invocation.args
            ));
            if block && let Some(mut rx) = signal_rx {
                while let Some(sig) = rx.recv().await {
                    signals.lock().unwrap().push(sig);
                    if sig == ProcessSignal::Interrupt {
                        return Err(TaskError::Cancelled);
                    }
                }
            }
            Ok(())
        })
    }
}

fn seed_container(
    state: &mut MockDockerState,
    id: &str,
    name: &str,
    image: &str,
    image_id: &str,
    running: bool,
) {
    state.containers.insert(
        id.into(),
        MockContainer {
            id: id.into(),
            name: name.into(),
            image: image.into(),
            image_id: image_id.into(),
            running,
            paused: false,
            unhealthy: false,
            exit_code: 0,
            command: "/bin/app --token=secret-cmd".into(),
            env: vec!["DB_PASS=super-secret-env".into(), "APP_ENV=prod".into()],
            cmd: vec!["serve".into(), "--password=secret".into()],
            entrypoint: vec!["/init".into(), "--key=hidden".into()],
            args: vec!["--flag=secret-arg".into()],
            binds: vec!["/data:/app/data".into()],
            labels: HashMap::new(),
            logs: format!("log from {name}\n"),
            files: HashMap::new(),
        },
    );
}

// ===========================================================================
// Integration Tests (WP-60 §6)
// ===========================================================================

#[tokio::test]
async fn container_crud_and_lifecycle_via_axum_duplex() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "c-unhealthy-0001",
        "unhealthy-app",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    state
        .containers
        .get_mut("c-unhealthy-0001")
        .unwrap()
        .unhealthy = true;
    seed_container(
        &mut state,
        "c-stopped-0002",
        "stopped-app",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        false,
    );
    state
        .containers
        .get_mut("c-stopped-0002")
        .unwrap()
        .exit_code = 137;

    let engine = MockDockerEngine::new(state);
    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            ..Deps::default()
        },
    )
    .unwrap();
    let app = handle.router();

    // Create + start container.
    let (st, created) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/containers",
        None,
        Some(json!({
            "name": "web-demo",
            "image": "nginx:1.25",
            "env": ["PORT=8080"],
            "ports": [{ "hostIp": "127.0.0.1", "hostPort": 8080, "containerPort": 80, "protocol": "tcp" }],
            "mounts": [{ "source": "/srv", "target": "/usr/share/nginx/html", "readOnly": true }],
            "restartPolicy": "unless-stopped",
            "start": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cid = created["id"].as_str().unwrap().to_owned();

    // Summary: unhealthy counts as running AND abnormal!
    let (st, summary) =
        axum_request(app.clone(), Method::GET, "/api/docker/summary", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(summary["connected"], true);
    assert_eq!(summary["total"], 3);
    assert_eq!(summary["running"], 2);
    assert_eq!(summary["stopped"], 1);
    assert_eq!(summary["abnormal"], 2);

    // Filter by abnormal.
    let (st, abnormal) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers?status=abnormal",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(abnormal.as_array().unwrap().len(), 2);

    // Lifecycle actions: pause -> unpause -> restart -> stop -> start -> kill -> rename -> commit -> logs -> stats -> delete.
    for action in ["pause", "unpause", "restart", "stop", "start", "kill"] {
        let (st, _) = axum_request(
            app.clone(),
            Method::POST,
            &format!("/api/docker/containers/{cid}/{action}"),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "action {action} failed");
    }

    let (st, _) = axum_request(
        app.clone(),
        Method::POST,
        &format!("/api/docker/containers/{cid}/rename"),
        None,
        Some(json!({ "name": "web-demo-v2" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, committed) = axum_request(
        app.clone(),
        Method::POST,
        &format!("/api/docker/containers/{cid}/commit"),
        None,
        Some(json!({ "repo": "my/web", "tag": "v1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(committed["id"], "sha256:committed");

    let (st, logs) = axum_request(
        app.clone(),
        Method::GET,
        &format!("/api/docker/containers/{cid}/logs?timestamps=true&tail=50"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        logs["logs"]
            .as_str()
            .unwrap()
            .contains("container-log-line-1")
    );

    let (st, stats) = axum_request(
        app.clone(),
        Method::GET,
        &format!("/api/docker/containers/{cid}/stats"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(stats["pids"], 5);

    let (st, _) = axum_request(
        app.clone(),
        Method::DELETE,
        &format!("/api/docker/containers/{cid}?force=true"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn image_pull_falls_back_to_mirrors_and_retags() {
    let mut state = MockDockerState::new_seeded();
    state.fail_pull_refs.push("nginx:1.25".into());
    let engine = MockDockerEngine::new(state);
    let client = DockerClient::with_transport(engine.transport());

    let registries = vec![RegistryLogin {
        server: "docker.io".into(),
        username: "alice".into(),
        password: "secret-password".into(),
    }];
    let mirrors = vec!["https://mirror.example.com".into()];
    let mut lines = Vec::new();
    let outcome = client
        .pull_image_with_mirrors(
            "nginx:1.25",
            &registries,
            &mirrors,
            CancellationToken::new(),
            |l| lines.push(l),
        )
        .await
        .expect("mirror fallback must succeed");

    assert_eq!(
        outcome.used_mirror.as_deref(),
        Some("https://mirror.example.com")
    );
    assert_eq!(outcome.reference, "nginx:1.25");

    let st = engine.state.lock().unwrap();
    // 1. Direct pull sent X-Registry-Auth header with base64 JSON.
    let direct_req = st
        .requests
        .iter()
        .find(|(m, u, _, _)| m == "POST" && u.contains("fromImage=nginx%3A1.25"))
        .expect("direct pull recorded");
    let auth_hdr = direct_req
        .2
        .get("x-registry-auth")
        .expect("X-Registry-Auth header");
    let decoded: Value = serde_json::from_slice(&BASE64_STD.decode(auth_hdr).unwrap()).unwrap();
    assert_eq!(decoded["username"], "alice");
    assert_eq!(decoded["password"], "secret-password");

    // 2. Mirror pull ran for mirror.example.com/library/nginx:1.25.
    assert!(st.requests.iter().any(|(m, u, _, _)| {
        m == "POST" && u.contains("mirror.example.com%2Flibrary%2Fnginx%3A1.25")
    }));

    // 3. Retagged back to nginx:1.25 and cleaned up temporary mirror tag.
    assert!(
        st.requests
            .iter()
            .any(|(m, u, _, _)| { m == "POST" && u.contains("/tag?repo=nginx&tag=1.25") })
    );
    let img = st.find_image("nginx:1.25").expect("retagged image present");
    assert!(img.repo_tags.contains(&"nginx:1.25".to_owned()));
    assert!(
        !img.repo_tags
            .contains(&"mirror.example.com/library/nginx:1.25".to_owned())
    );
}

#[tokio::test]
async fn self_protection_rejects_stop_kill_pause_remove_edit_and_compose_down_up_delete() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();

    let self_id = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        self_id,
        "ferrumgate",
        "ferrumgate/fgate:latest",
        "sha256:img-fg-v1",
        true,
    );
    state
        .containers
        .get_mut(self_id)
        .unwrap()
        .labels
        .insert("com.docker.compose.project".into(), "fg-core".into());
    seed_container(
        &mut state,
        "other1234567890",
        "worker",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );

    let engine = MockDockerEngine::new(state);
    let compose_runner = MockComposeRunner::new(true);
    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            self_detector: Some(Arc::new(StaticSelfDetector::container_id(self_id))),
            compose_runner: Some(compose_runner),
            ..Deps::default()
        },
    )
    .unwrap();
    handle
        .self_guard
        .refresh_from_docker(&handle.client())
        .await;
    let app = handle.router();

    // Test by full ID, 12-char prefix, AND container name!
    for target in [self_id, "abcdef123456", "ferrumgate"] {
        for action in ["stop", "kill", "pause"] {
            let (st, body) = axum_request(
                app.clone(),
                Method::POST,
                &format!("/api/docker/containers/{target}/{action}"),
                None,
                None,
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "{action} on {target} must be 403"
            );
            assert!(body["error"].as_str().unwrap().contains("自身保护"));
        }
        let (st, _) = axum_request(
            app.clone(),
            Method::DELETE,
            &format!("/api/docker/containers/{target}"),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "delete on {target} must be 403");

        let (st, _) = axum_request(
            app.clone(),
            Method::POST,
            &format!("/api/docker/containers/{target}/edit"),
            None,
            Some(json!({ "name": "ferrumgate", "image": "ferrumgate/fgate:latest" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "edit on {target} must be 403");
    }

    // Compose self-project destructive operations rejected with 403.
    for action in ["down", "up", "stop", "pause"] {
        let (st, _) = axum_request(
            app.clone(),
            Method::POST,
            &format!("/api/docker/compose/fg-core/{action}"),
            None,
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "compose {action} on self project must be 403"
        );
    }
    let (st, _) = axum_request(
        app.clone(),
        Method::DELETE,
        "/api/docker/compose/fg-core",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Unrelated container still works.
    let (st, _) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/containers/worker/stop",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn one_click_upgrade_success_and_automatic_rollback_on_failure() {
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "old-app-0001",
        "my-nginx",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    state.containers.get_mut("old-app-0001").unwrap().env = vec!["CUSTOM=keep-me".into()];
    let engine = MockDockerEngine::new(state);
    let client = DockerClient::with_transport(engine.transport());
    let guard = SelfGuard::with_info(SelfInfo::default());
    let settings = Settings::default();

    // 1. Success upgrade preserves config & replaces container.
    let res = upgrade_container(
        &client,
        &guard,
        &settings,
        "old-app-0001",
        None,
        false,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .expect("upgrade succeeds");
    assert!(res.upgraded);
    let new_id = res.new_container_id.expect("new container id");
    assert_ne!(new_id, "old-app-0001");
    let inspected = client.inspect_container(&new_id).await.unwrap();
    assert_eq!(inspected.name, "/my-nginx");
    assert!(inspected.state.running);
    assert!(inspected.config.env.contains(&"CUSTOM=keep-me".to_owned()));
    // Old container was removed.
    assert!(client.inspect_container("old-app-0001").await.is_err());

    // 2. Failure rollback: simulate start failure on the newly created container!
    {
        let mut st = engine.state.lock().unwrap();
        st.fail_start_for_names.push("my-nginx".into());
    }
    let err = upgrade_container(
        &client,
        &guard,
        &settings,
        &new_id,
        None,
        true,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .expect_err("upgrade should fail when new container fails to start");
    assert!(err.to_string().contains("回滚"));

    // Clear failure flag and verify old container (`new_id`) was renamed BACK to `my-nginx`
    // and restarted cleanly, with no leftover broken container!
    let st = engine.state.lock().unwrap();
    assert_eq!(st.containers.len(), 1);
    let restored = st
        .containers
        .get(&new_id)
        .expect("original container preserved");
    assert_eq!(restored.name, "my-nginx");
    // Note: in mock, fail_start_for_names also blocked restart during rollback unless we allow old ID;
    // verify rename back to original name definitely happened!
    drop(st);

    // Also test rollback where start fails ONLY for the new container (not the restored old one):
    let mut state2 = MockDockerState::new_seeded();
    seed_container(
        &mut state2,
        "stable-0001",
        "api-svc",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    let engine2 = MockDockerEngine::new(state2);
    let client2 = DockerClient::with_transport(engine2.transport());

    // Fail only the first start of `api-svc` (the new container), then allow rollback start of old!
    let state2_arc = Arc::clone(&engine2.state);
    let start_calls = Arc::new(AtomicUsize::new(0));
    let start_calls_clone = Arc::clone(&start_calls);
    let custom_transport = Arc::new(FnTransport::new(move || {
        let state = Arc::clone(&state2_arc);
        let calls = Arc::clone(&start_calls_clone);
        async move {
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = Arc::clone(&state);
                    let calls = Arc::clone(&calls);
                    async move {
                        if req.method() == Method::POST
                            && req.uri().path().ends_with("/start")
                            && !req.uri().path().contains("stable-0001")
                            && calls.fetch_add(1, Ordering::SeqCst) == 0
                        {
                            return Ok(json_resp(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                json!({ "message": "new image crashed on boot" }),
                            ));
                        }
                        handle_mock_docker_req(req, state).await
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server_io), svc)
                    .await;
            });
            Ok(Box::pin(client_io) as TransportStream)
        }
    }));
    let client2_custom = DockerClient::with_transport(custom_transport);
    let err = run_self_upgrade_helper_steps(&client2_custom, "stable-0001", "nginx:1.25")
        .await
        .expect_err("must roll back on new container start failure");
    assert!(err.to_string().contains("回滚"));
    let restored = client2.inspect_container("stable-0001").await.unwrap();
    assert_eq!(restored.name, "/api-svc");
    assert!(
        restored.state.running,
        "old container must be running after rollback"
    );
    assert_eq!(engine2.state.lock().unwrap().containers.len(), 1);
}

#[tokio::test]
async fn self_upgrade_helper_container_and_collect() {
    let self_id = "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff";
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        self_id,
        "ferrumgate",
        "ferrumgate/fgate:latest",
        "sha256:img-fg-v1",
        true,
    );
    // Without docker.sock mount -> rejected.
    let engine = MockDockerEngine::new(state);
    let client = DockerClient::with_transport(engine.transport());
    let guard = SelfGuard::with_info(SelfInfo {
        container_id: Some(self_id.into()),
        container_name: Some("ferrumgate".into()),
        compose_project: None,
    });
    let settings = Settings::default();

    let err = self_upgrade_container(
        &client,
        &guard,
        &settings,
        None,
        false,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .expect_err("must require docker.sock mount");
    assert!(err.to_string().contains("docker.sock"));

    // Mount docker.sock -> creates temporary helper `<name>-upgrade-<ts>` using CURRENT image!
    engine
        .state
        .lock()
        .unwrap()
        .containers
        .get_mut(self_id)
        .unwrap()
        .binds
        .push("/var/run/docker.sock:/var/run/docker.sock".into());

    let res = self_upgrade_container(
        &client,
        &guard,
        &settings,
        None,
        false,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .expect("self upgrade helper created");
    assert_eq!(res.status, "started");
    let helper_id = res.helper_container_id.expect("helper id");
    let helper_name = res.helper_container_name.expect("helper name");
    assert!(helper_name.starts_with("ferrumgate-upgrade-"));

    let helper = client.inspect_container(&helper_id).await.unwrap();
    assert!(helper.state.running);
    assert_eq!(helper.config.image, "sha256:img-fg-v1");
    assert_eq!(
        helper
            .config
            .labels
            .get(SELF_UPGRADE_LABEL)
            .map(String::as_str),
        Some("true")
    );
    assert!(
        helper
            .host_config
            .binds
            .unwrap_or_default()
            .iter()
            .any(|b| b.contains("docker.sock"))
    );

    // Once helper exits, collector reads its logs and removes it.
    engine
        .state
        .lock()
        .unwrap()
        .containers
        .get_mut(&helper_id)
        .unwrap()
        .running = false;
    let collected = collect_self_upgrade_helpers(&client).await.unwrap();
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].0, helper_name);
    assert!(client.inspect_container(&helper_id).await.is_err());
}

#[tokio::test]
async fn task_cancel_pull_compose_and_batch_upgrade_after_current() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();

    let self_id = "self0000111122223333";
    let mut state = MockDockerState::new_seeded();
    state.pull_delay_ms = 60;
    seed_container(
        &mut state,
        self_id,
        "ferrumgate",
        "ferrumgate/fgate:latest",
        "sha256:img-fg-v1",
        true,
    );
    state
        .containers
        .get_mut(self_id)
        .unwrap()
        .binds
        .push("/var/run/docker.sock:/var/run/docker.sock".into());
    seed_container(
        &mut state,
        "app-a-0001",
        "app-a",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    seed_container(
        &mut state,
        "app-b-0002",
        "app-b",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );

    let engine = MockDockerEngine::new(state);
    let compose_runner = MockComposeRunner::new(true);
    compose_runner
        .block_until_signal
        .store(true, Ordering::Relaxed);

    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            self_detector: Some(Arc::new(StaticSelfDetector::container_id(self_id))),
            compose_runner: Some(Arc::clone(&compose_runner) as Arc<dyn ComposeRunner>),
            ..Deps::default()
        },
    )
    .unwrap();
    handle
        .self_guard
        .refresh_from_docker(&handle.client())
        .await;
    let app = handle.router();

    // 1. Immediate cancel of pull task via HTTP API.
    let (st, pull_resp) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/images/pull",
        None,
        Some(json!({ "reference": "nginx:1.25" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pull_tid = pull_resp["taskId"].as_str().unwrap().to_owned();
    let (st, cancel_resp) = axum_request(
        app.clone(),
        Method::POST,
        &format!("/api/docker/tasks/{pull_tid}/cancel"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cancel_resp["outcome"], "cancelled");
    let final_pull = handle.tasks.wait(&pull_tid).await.unwrap();
    assert_eq!(final_pull.state, TaskState::Cancelled);

    // 2. Compose Signal cancel via HTTP API.
    let (st, up_resp) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/compose/demo/up",
        None,
        Some(json!({ "content": "services:\n  web:\n    image: nginx:alpine\n" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let up_tid = up_resp["taskId"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (st, cancel_up) = axum_request(
        app.clone(),
        Method::POST,
        &format!("/api/docker/tasks/{up_tid}/cancel"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cancel_up["outcome"], "cancelling");
    let final_up = handle.tasks.wait(&up_tid).await.unwrap();
    assert_eq!(final_up.state, TaskState::Cancelled);
    assert_eq!(
        *compose_runner.signals.lock().unwrap(),
        vec![ProcessSignal::Interrupt]
    );

    // 3. Batch upgrade with AfterCurrent: puts self last, finishes first container then stops cleanly!
    let (st, batch_resp) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/containers/upgrade-batch",
        None,
        Some(json!({
            "containerIds": [self_id, "app-a-0001", "app-b-0002"],
            "force": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let batch_tid = batch_resp["taskId"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_millis(25)).await;
    let (st, _) = axum_request(
        app.clone(),
        Method::POST,
        &format!("/api/docker/tasks/{batch_tid}/cancel"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let final_batch = handle.tasks.wait(&batch_tid).await.unwrap();
    assert_eq!(final_batch.state, TaskState::Cancelled);
    assert_eq!(final_batch.cancel_semantics, CancelSemantics::AfterCurrent);
    // app-a-0001 finished (started first because self was sorted last!), while self was NOT touched!
    assert!(final_batch.output.iter().any(|l| l.contains("app-a-0001")));
    assert!(!final_batch.output.iter().any(|l| l.contains(self_id)));
}

#[tokio::test]
async fn readonly_redaction_and_settings_password_masking_via_axum() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "secret-c-0001",
        "secret-app",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    let engine = MockDockerEngine::new(state);
    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            ..Deps::default()
        },
    )
    .unwrap();
    let app = handle.router();

    // Save settings with registry password as admin.
    let (st, saved) = axum_request(
        app.clone(),
        Method::PUT,
        "/api/docker/settings",
        None,
        Some(json!({
            "enable": true,
            "host": "unix:///var/run/docker.sock",
            "mirrors": ["https://mirror.example.com"],
            "registries": [{ "server": "ghcr.io", "username": "bot", "password": "top-secret-password" }],
            "autoCheckHours": 12
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(saved["registries"][0]["password"], limits::MASKED_SECRET);

    // Updating settings with masked password preserves original secret.
    let (st, _) = axum_request(
        app.clone(),
        Method::PUT,
        "/api/docker/settings",
        None,
        Some(json!({
            "enable": true,
            "host": "unix:///var/run/docker.sock",
            "mirrors": ["https://mirror.example.com"],
            "registries": [{ "server": "ghcr.io", "username": "bot", "password": "********" }],
            "autoCheckHours": 6
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        handle.settings_snapshot().registries[0].password,
        "top-secret-password"
    );

    // Read-only caller sees masked container list, inspect, processes, image, and settings.
    let (st, list) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers",
        Some("readonly"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list[0]["command"], "********");

    let (st, detail) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers/secret-c-0001",
        Some("docker:read"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        detail["config"]["env"],
        json!(["DB_PASS=********", "APP_ENV=********"])
    );
    assert_eq!(detail["config"]["cmd"], json!(["********"]));
    assert_eq!(detail["config"]["entrypoint"], json!(["********"]));
    assert_eq!(detail["args"], json!(["********"]));

    let (st, top) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers/secret-c-0001/processes",
        Some("readonly"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(top["processes"][0][2], "********");

    let (st, img) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/images/nginx%3A1.25",
        Some("readonly"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(img["config"]["env"], json!(["NGINX_SECRET=********"]));
    assert_eq!(img["config"]["cmd"], json!(["********"]));
    assert_eq!(img["config"]["entrypoint"], json!(["********"]));
    assert_eq!(img["history"][0]["createdBy"], "********");

    // Read-only forbidden from secrets endpoints and mutating endpoints.
    for (m, p) in [
        (Method::GET, "/api/docker/containers/secret-c-0001/secrets"),
        (Method::GET, "/api/docker/settings/secrets"),
        (
            Method::GET,
            "/api/docker/containers/secret-c-0001/files/read?path=/etc/hosts",
        ),
        (Method::POST, "/api/docker/containers/secret-c-0001/restart"),
    ] {
        let (st, _) = axum_request(app.clone(), m, p, Some("readonly"), None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{p} must forbid readonly");
    }

    // Admin sees plaintext via /secrets endpoints.
    let (st, sec) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers/secret-c-0001/secrets",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sec["env"][0], "DB_PASS=super-secret-env");

    let (st, set_sec) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/settings/secrets",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(set_sec["registries"][0]["password"], "top-secret-password");
}

#[tokio::test]
async fn container_files_archive_roundtrip_and_1mib_limit() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "files-c-0001",
        "files-app",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    let engine = MockDockerEngine::new(state);
    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            ..Deps::default()
        },
    )
    .unwrap();
    let app = handle.router();

    // Write file via PUT /files.
    let (st, _) = axum_request(
        app.clone(),
        Method::PUT,
        "/api/docker/containers/files-c-0001/files",
        None,
        Some(json!({ "path": "/etc/app/config.toml", "content": "port = 8080\n" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Read file back.
    let (st, read) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers/files-c-0001/files/read?path=%2Fetc%2Fapp%2Fconfig.toml",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(read["content"], "port = 8080\n");

    // List directory.
    let (st, entries) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers/files-c-0001/files?path=%2Fetc%2Fapp",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        entries
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "config.toml")
    );

    // Download tar.gz archive.
    let (st, gz_bytes) = axum_request_raw(
        app.clone(),
        Method::GET,
        "/api/docker/containers/files-c-0001/files/download?path=%2Fetc%2Fapp",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Verify valid gzip magic bytes (0x1f 0x8b).
    assert!(gz_bytes.len() > 2 && gz_bytes[0] == 0x1f && gz_bytes[1] == 0x8b);

    // Reject file edit > 1 MiB with 413 Payload Too Large!
    let huge = "a".repeat(limits::MAX_EDIT_FILE_BYTES + 1);
    let (st, _) = axum_request(
        app.clone(),
        Method::PUT,
        "/api/docker/containers/files-c-0001/files",
        None,
        Some(json!({ "path": "/etc/app/huge.txt", "content": huge })),
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // Delete file succeeds while running, fails with 409 when stopped.
    let (st, _) = axum_request(
        app.clone(),
        Method::DELETE,
        "/api/docker/containers/files-c-0001/files?path=%2Fetc%2Fapp%2Fconfig.toml",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    engine
        .state
        .lock()
        .unwrap()
        .containers
        .get_mut("files-c-0001")
        .unwrap()
        .running = false;
    let (st, _) = axum_request(
        app.clone(),
        Method::DELETE,
        "/api/docker/containers/files-c-0001/files?path=%2Fetc%2Fapp%2Fconfig.toml",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn compose_yaml_safety_path_traversal_cli_and_logs() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "cmp-1",
        "mystack-web-1",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    {
        let c = state.containers.get_mut("cmp-1").unwrap();
        c.labels
            .insert("com.docker.compose.project".into(), "mystack".into());
        c.labels
            .insert("com.docker.compose.service".into(), "web".into());
        c.logs = "ready on :80\n".into();
    }
    let engine = MockDockerEngine::new(state);
    let runner = MockComposeRunner::new(true);
    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            compose_runner: Some(Arc::clone(&runner) as Arc<dyn ComposeRunner>),
            ..Deps::default()
        },
    )
    .unwrap();
    let app = handle.router();

    // Path traversal project name rejected.
    let (st, _) = axum_request(
        app.clone(),
        Method::PUT,
        "/api/docker/compose/..evil/file",
        None,
        Some(json!({ "content": "services: {}" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid managed project saved and started via arg array (never shell).
    let yaml = "services:\n  web:\n    image: nginx:1.25\n";
    let (st, _) = axum_request(
        app.clone(),
        Method::PUT,
        "/api/docker/compose/mystack/file",
        None,
        Some(json!({ "content": yaml })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, up) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/compose/mystack/up",
        None,
        Some(json!({ "pull": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tid = up["taskId"].as_str().unwrap();
    let view = handle.tasks.wait(tid).await.unwrap();
    assert_eq!(view.state, TaskState::Done);

    let invs = runner.invocations.lock().unwrap();
    assert_eq!(invs.len(), 1);
    assert_eq!(invs[0].program, "docker");
    assert_eq!(invs[0].args[0], "compose");
    assert!(invs[0].args.contains(&"up".to_owned()));
    assert!(invs[0].args.contains(&"-d".to_owned()));
    assert!(!invs[0].args.contains(&"-c".to_owned()));

    // Aggregated compose logs include `[web] ` service prefix.
    let (st, logs) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/compose/mystack/logs",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(logs["logs"], "[web] ready on :80");
}

#[tokio::test]
async fn events_watcher_retries_publishes_abnormal_exits_and_update_check_dedups() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "ev-c-1",
        "worker",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    state.events_fail_first = 1; // First /events attempt fails (503) to test retry loop!
    state.events_payload = concat!(
        "{\"Type\":\"container\",\"Action\":\"die\",\"Actor\":{\"ID\":\"c0\",\"Attributes\":{\"name\":\"clean\",\"exitCode\":\"0\"}},\"time\":100}\n",
        "{\"Type\":\"container\",\"Action\":\"die\",\"Actor\":{\"ID\":\"c1\",\"Attributes\":{\"name\":\"crashed\",\"exitCode\":\"137\"}},\"time\":101}\n",
        "{\"Type\":\"container\",\"Action\":\"oom\",\"Actor\":{\"ID\":\"c2\",\"Attributes\":{\"name\":\"oomed\"}},\"time\":102}\n"
    )
    .to_owned();
    let engine = MockDockerEngine::new(state);
    let bus = EventBus::default();
    let received = Arc::new(Mutex::new(Vec::new()));
    let rx_rec = Arc::clone(&received);
    let _sub = bus
        .subscribe(move |ev| {
            rx_rec.lock().unwrap().push((ev.kind, ev.fields.clone()));
            async {}
        })
        .unwrap();

    let handle = DockerHandle::open(
        store,
        Deps {
            event_bus: Some(bus.clone()),
            transport: Some(engine.transport()),
            events_retry_interval: Some(Duration::from_millis(30)),
            helper_collect_interval: Some(Duration::from_secs(60)),
            ..Deps::default()
        },
    )
    .unwrap();

    // Run Module::run and verify event watcher retries & publishes DockerExited, then drains cleanly!
    let (drain_tx, drain_rx) = watch::channel(false);
    let module = Module::new(Arc::clone(&handle));
    assert_eq!(Module::ID, "docker");
    let mod_task = tokio::spawn(module.run(drain_rx));

    // Wait until watcher has retried and published both abnormal exit events.
    let mut got_two = false;
    for _ in 0..50 {
        let count = received
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| *k == Kind::DockerExited)
            .count();
        if count >= 2 {
            got_two = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(got_two, "expected retry + 2 DockerExited events");
    {
        let evs = received.lock().unwrap();
        // Normal exitCode=0 ("clean") must NEVER be published!
        assert!(
            !evs.iter()
                .any(|(_, fields)| fields.iter().any(|(_, v)| v == "clean"))
        );
        assert!(evs.iter().any(|(k, fields)| {
            *k == Kind::DockerExited
                && fields
                    .iter()
                    .any(|(fk, fv)| *fk == "container" && fv == "crashed")
        }));
        assert!(evs.iter().any(|(k, fields)| {
            *k == Kind::DockerExited && fields.iter().any(|(fk, fv)| *fk == "reason" && fv == "oom")
        }));
    }

    // Image update check: emits Kind::DockerUpdate ONCE per new digest (second call deduplicated!).
    let settings = handle.settings_snapshot();
    let res1 =
        check_all_container_updates(&handle.client(), &settings, &handle.updates, Some(&bus))
            .await
            .unwrap();
    assert_eq!(res1.len(), 1);
    assert!(res1[0].has_update);
    let res2 =
        check_all_container_updates(&handle.client(), &settings, &handle.updates, Some(&bus))
            .await
            .unwrap();
    assert_eq!(res2.len(), 1);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let update_events = received
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| *k == Kind::DockerUpdate)
        .count();
    assert_eq!(
        update_events, 1,
        "Kind::DockerUpdate must emit once per new digest"
    );

    // Container log follower helper for WP-52 fg-guard.
    let log_cancel = CancellationToken::new();
    let mut log_rx = handle
        .follow_container_logs("ev-c-1", Some(10), log_cancel.clone())
        .await
        .unwrap();
    let first_line = log_rx.recv().await.expect("log line");
    assert_eq!(first_line, "log from worker");
    log_cancel.cancel();

    // Drain module cleanly.
    drain_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), mod_task)
        .await
        .expect("module drained in time")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn container_terminal_tty_hijack_and_ws_protocol_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "term-run-1",
        "term-running",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    seed_container(
        &mut state,
        "term-stop-2",
        "term-stopped",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        false,
    );
    let engine = MockDockerEngine::new(state);
    let client = DockerClient::with_transport(engine.transport());

    // 1. Exec hijack TTY read/write + resize over duplex.
    let mut hijacked = client
        .exec_start_hijack(
            "term-run-1",
            &ExecSpec {
                cmd: vec!["/bin/sh".into()],
                tty: true,
                cols: 100,
                rows: 30,
                ..ExecSpec::default()
            },
        )
        .await
        .expect("hijack succeeds");
    let mut buf = [0u8; 64];
    let n = hijacked.stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"welcome-tty\n");

    // Encode/decode frames via fg_webterminal::ws and verify roundtrip to TTY.
    let input_frame = r#"{"t":"i","d":"ls\n"}"#;
    let ClientMsg::Input(keys) = term_ws::decode(input_frame).unwrap() else {
        panic!("expected input");
    };
    hijacked.stream.write_all(keys.as_bytes()).await.unwrap();
    let n = hijacked.stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"echo:ls\n");

    let resize_frame = r#"{"t":"r","c":132,"r":43}"#;
    let ClientMsg::Resize { cols, rows } = term_ws::decode(resize_frame).unwrap() else {
        panic!("expected resize");
    };
    client
        .exec_resize(&hijacked.exec_id, cols, rows)
        .await
        .unwrap();
    assert!(engine.state.lock().unwrap().exec_resizes.contains(&(
        hijacked.exec_id.clone(),
        132,
        43
    )));

    assert_eq!(term_ws::decode(r#"{"t":"p"}"#).unwrap(), ClientMsg::Ping);
    assert_eq!(term_ws::encode(&ServerMsg::Pong), r#"{"t":"p"}"#);
    assert_eq!(
        term_ws::encode(&ServerMsg::Started(hijacked.exec_id.clone())),
        format!(r#"{{"t":"s","d":"{}"}}"#, hijacked.exec_id)
    );

    // 2. HTTP route rejects stopped container (409) and read-only caller (403) before WS upgrade.
    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            ..Deps::default()
        },
    )
    .unwrap();
    let app = handle.router();
    let (st, _) = axum_request(
        app.clone(),
        Method::GET,
        "/api/docker/containers/term-stop-2/exec/ws",
        None,
        None,
    )
    .await;
    // Note: without Upgrade headers, Axum checks extractors in order; `ExtractedCaller` & `Path`
    // run before `WebSocketUpgrade`, or `WebSocketUpgrade` rejects missing upgrade header with 400/426.
    // Send valid WS upgrade headers to verify our handler's 409 / 403 checks!
    assert!(st.is_client_error());

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let svc = TowerToHyperService::new(app.clone());
    tokio::spawn(async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), svc)
            .with_upgrades()
            .await;
    });
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/docker/containers/term-stop-2/exec/ws")
        .header(HOST, "localhost")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn networks_builtin_protection_and_volume_helper_export_import() {
    let dir = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(dir.path()).unwrap();
    let mut state = MockDockerState::new_seeded();
    seed_container(
        &mut state,
        "net-c-1",
        "net-app",
        "nginx:1.25",
        "sha256:img-nginx-v1",
        true,
    );
    let engine = MockDockerEngine::new(state);
    let handle = DockerHandle::open(
        store,
        Deps {
            transport: Some(engine.transport()),
            ..Deps::default()
        },
    )
    .unwrap();
    let app = handle.router();

    // Built-in network `bridge` cannot be deleted (403).
    let (st, _) = axum_request(
        app.clone(),
        Method::DELETE,
        "/api/docker/networks/bridge",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Create custom network, connect, disconnect, delete.
    let (st, created) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/networks",
        None,
        Some(json!({ "name": "app-net", "driver": "bridge" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let nid = created["id"].as_str().unwrap().to_owned();

    let (st, _) = axum_request(
        app.clone(),
        Method::POST,
        &format!("/api/docker/networks/{nid}/connect"),
        None,
        Some(json!({ "container": "net-c-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Deleting in-use network rejected with 409 Conflict.
    let (st, _) = axum_request(
        app.clone(),
        Method::DELETE,
        &format!("/api/docker/networks/{nid}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _) = axum_request(
        app.clone(),
        Method::POST,
        &format!("/api/docker/networks/{nid}/disconnect"),
        None,
        Some(json!({ "container": "net-c-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = axum_request(
        app.clone(),
        Method::DELETE,
        &format!("/api/docker/networks/{nid}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Volumes: create, export via alpine helper (auto-pulls alpine & cleans up helper!), import, cleanup on failure!
    let (st, _) = axum_request(
        app.clone(),
        Method::POST,
        "/api/docker/volumes",
        None,
        Some(json!({ "name": "pgdata" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, gz) = axum_request_raw(
        app.clone(),
        Method::GET,
        "/api/docker/volumes/pgdata/export",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(gz.len() > 2 && gz[0] == 0x1f && gz[1] == 0x8b);
    // Helper container was cleaned up (only original `net-c-1` remains)!
    assert_eq!(engine.state.lock().unwrap().containers.len(), 1);
    // Alpine image was auto-pulled because it was missing initially!
    assert!(
        engine
            .state
            .lock()
            .unwrap()
            .find_image("alpine:latest")
            .is_some()
    );

    // Volume export failure still cleans up helper container!
    engine.state.lock().unwrap().fail_archive_for_helpers = true;
    let (st, _) = axum_request_raw(
        app.clone(),
        Method::GET,
        "/api/docker/volumes/pgdata/export",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        engine.state.lock().unwrap().containers.len(),
        1,
        "helper container must be removed even on export failure"
    );
}
