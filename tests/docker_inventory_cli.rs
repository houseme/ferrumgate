#![cfg(all(unix, feature = "mod-docker"))]

use std::{
    convert::Infallible,
    net::SocketAddr,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Bytes, header, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    net::{TcpStream, UnixListener},
    process::{Child, ChildStderr, Command},
    sync::Notify,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(8);
const CONTAINERS: &str = "/api/docker/containers";
const DETAIL: &str = "/api/docker/containers/0123456789ab";
const STATS: &str = "/api/docker/containers/0123456789ab/stats";
const PROCESSES: &str = "/api/docker/containers/0123456789ab/processes";
const PROCESS_ROUTE: &str = "/api/docker/containers/{id}/processes";
const COMPOSE_PROJECTS: &str = "/api/docker/compose/projects";
const COMPOSE_SERVICES: &str = "/api/docker/compose/projects/alpha/services";
const COMPOSE_SERVICES_ROUTE: &str = "/api/docker/compose/projects/{name}/services";
const COMPOSE_VOLUMES: &str = "/api/docker/compose/projects/alpha/volumes";
const COMPOSE_VOLUMES_ROUTE: &str = "/api/docker/compose/projects/{name}/volumes";
const COMPOSE_NETWORKS: &str = "/api/docker/compose/projects/alpha/networks";
const COMPOSE_NETWORKS_ROUTE: &str = "/api/docker/compose/projects/{name}/networks";
const COMPOSE_TOPOLOGY: &str = "/api/docker/compose/projects/alpha/topology";
const COMPOSE_TOPOLOGY_ROUTE: &str = "/api/docker/compose/projects/{name}/topology";
const PRIVATE_NETWORK_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MESH_NETWORK_ID: &str = "w2p076iuhyope13pmzbcnawn1";
const IMAGES: &str = "/api/docker/images";
const IMAGE_DETAIL_ROUTE: &str = "/api/docker/images/{id}";
const IMAGE_HISTORY_ROUTE: &str = "/api/docker/images/{id}/history";
const IMAGE_ID: &str = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const SECOND_IMAGE_ID: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const IMAGE_DISK_USAGE: &str = "/api/docker/disk-usage/images";
const VOLUMES: &str = "/api/docker/volumes";
const NETWORKS: &str = "/api/docker/networks";
const START_ROUTE: &str = "/api/docker/security/container-start/{id}";
const STOP_ROUTE: &str = "/api/docker/security/container-stop/{id}";
const RESTART_ROUTE: &str = "/api/docker/security/container-restart/{id}";
const PREVIOUS_START: &str = "2026-12-05T00:00:00.123456789Z";
const NEXT_START: &str = "2026-12-05T00:01:00.987654321Z";
const START_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CONTAINER_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SECOND_CONTAINER_ID: &str =
    "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
const THIRD_CONTAINER_ID: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn compose_services_fixture(mode: usize) -> (StatusCode, Bytes) {
    if (20..=24).contains(&mode) {
        return compose_topology_containers_fixture(mode);
    }
    let running = json!({
        "Id":CONTAINER_ID,"State":"running","Command":"engine-private-command",
        "ImageID":format!("sha256:{}", IMAGE_ID[7..].to_ascii_uppercase()),
        "Health":{"Status":"healthy","FailingStreak":17,"Log":["engine-private-health-log"]},
        "Image":"engine-private-registry.example/compose/web:latest",
        "Env":["engine-private-env"],"Mounts":[{"Source":"/engine-private-host"}],
        "Labels":{
            "com.docker.compose.project":"alpha","com.docker.compose.service":"web",
            "com.docker.compose.project.config_files":"/engine-private-compose.yaml",
        },
    });
    let rows = match mode {
        1 => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Bytes::from_static(br#"{"message":"engine-private-error"}"#),
            );
        }
        2 => {
            return (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1]));
        }
        3 => (0..1001)
            .map(|id| {
                json!({"Id":format!("{id:064x}"),"State":"running","Labels":{
                    "com.docker.compose.project":"alpha","com.docker.compose.service":"web",
                }})
            })
            .collect(),
        4 => vec![
            json!({"Id":"engine-private-bad-id","State":"running","Labels":{
                "com.docker.compose.project":"alpha","com.docker.compose.service":"web",
            }}),
        ],
        5 => vec![json!({"Id":CONTAINER_ID,"State":"running","Labels":{
            "com.docker.compose.project":"alpha-shadow","com.docker.compose.service":"web",
        }})],
        6 => vec![running.clone(), running],
        7 => vec![json!({"Id":CONTAINER_ID,"State":"paused","Labels":{
            "com.docker.compose.project":"alpha","com.docker.compose.service":"/engine-private-service",
        }})],
        _ => vec![
            json!({"Id":SECOND_CONTAINER_ID,"State":"paused","ImageID":SECOND_IMAGE_ID,
                "Health":{"Status":"none","Log":["engine-private-health-log"]},"Labels":{
                "com.docker.compose.project":"alpha","com.docker.compose.service":"web",
            }}),
            running,
            json!({"Id":THIRD_CONTAINER_ID,"State":"unexpected-engine-private-state",
                "ImageID":{"reference":"engine-private-image-id"},
                "Health":{"Status":["engine-private-health-array"],"Log":["engine-private-health-log"]},
                "Labels":{
                "com.docker.compose.project":"alpha","com.docker.compose.service":"db",
            }}),
            json!({"Id":CONTAINER_ID,"State":"running","Labels":{
                "com.docker.compose.project":"alpha-shadow","com.docker.compose.service":"engine-private-service",
            }}),
        ],
    };
    (
        StatusCode::OK,
        Bytes::from(serde_json::to_vec(&rows).unwrap()),
    )
}

fn compose_topology_containers_fixture(mode: usize) -> (StatusCode, Bytes) {
    let replica = |id: &str, project: &str, service: &str, state: &str, network_id: &str| {
        json!({
            "Id": id, "State": state, "Command":"engine-private-process",
            "Labels":{"com.docker.compose.project":project,"com.docker.compose.service":service,
                      "private":"engine-private-label"},
            "NetworkSettings":{"Networks":{
                "alpha_private":{"NetworkID":network_id,"IPAddress":"192.0.2.10"},
                "engine-private-external":{"NetworkID":MESH_NETWORK_ID,"IPAddress":"192.0.2.11"}
            }}
        })
    };
    let first = replica(CONTAINER_ID, "alpha", "web", "running", PRIVATE_NETWORK_ID);
    let rows = match mode {
        21 => vec![first.clone(), first],
        23 => {
            let mut row = first;
            row["NetworkSettings"]["Networks"] = serde_json::to_value(
                (0..4097)
                    .map(|n| (format!("network{n}"), json!({})))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
            .unwrap();
            vec![row]
        }
        24 => (0..257)
            .map(|n| {
                replica(
                    &format!("{n:064x}"),
                    "alpha",
                    &format!("service{n}"),
                    "running",
                    PRIVATE_NETWORK_ID,
                )
            })
            .collect(),
        _ => vec![
            first,
            replica(
                SECOND_CONTAINER_ID,
                "alpha",
                "web",
                "exited",
                PRIVATE_NETWORK_ID,
            ),
            replica(
                THIRD_CONTAINER_ID,
                "alpha",
                "engine-private-stale",
                "running",
                MESH_NETWORK_ID,
            ),
            replica(
                &"d".repeat(64),
                "alpha-shadow",
                "engine-private-foreign",
                "running",
                PRIVATE_NETWORK_ID,
            ),
        ],
    };
    (
        StatusCode::OK,
        Bytes::from(serde_json::to_vec(&rows).unwrap()),
    )
}

fn compose_volumes_fixture(mode: usize) -> (StatusCode, Bytes) {
    let volume = |name: &str, project: &str| {
        json!({
            "Name": name, "Driver": "local", "Mountpoint": "/engine-private-volume-path",
            "Options": {"device":"engine-private-device"},
            "Labels": {
                "com.docker.compose.project": project,
                "com.docker.compose.volume": "data", "private":"engine-private-label",
            },
        })
    };
    let owned = volume("alpha_data", "alpha");
    let payload = match mode {
        1 => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Bytes::from_static(br#"{"message":"engine-private-error"}"#),
            );
        }
        2 => return (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
        3 => json!({"Volumes":vec![volume("shadow", "beta"); 1001]}),
        4 => json!({"Volumes":[volume("../engine-private-path", "alpha")]}),
        5 => json!({"Volumes":null}),
        6 => json!({"Volumes":[owned.clone(), owned]}),
        7 => {
            json!({"Volumes": (0..129).map(|n| volume(&format!("data{n}"), "alpha")).collect::<Vec<_>>() })
        }
        8 => json!({"Volumes":[owned], "Warnings":["engine-private-incomplete"]}),
        _ => json!({"Volumes":[
            owned,
            {"Name":"alpha_backup","Driver":"engine-private/plugin:1","Labels":{
                "com.docker.compose.project":"alpha","com.docker.compose.volume":"_backup"
            }},
            volume("engine-private-foreign", "alpha-shadow"),
            {"Name":"engine-private-unlabeled","Driver":"local","Labels":null},
            {"Name":"engine-private-external","Driver":"local","Labels":{
                "com.docker.compose.project":"alpha"
            }},
        ]}),
    };
    (
        StatusCode::OK,
        Bytes::from(serde_json::to_vec(&payload).unwrap()),
    )
}

fn compose_networks_fixture(mode: usize) -> (StatusCode, Bytes) {
    let network = |name: &str, project: &str| {
        json!({
            "Name": name, "Driver":"bridge", "Scope":"local", "Internal":true,
            "Id":"engine-private-id", "Options":{"private":"engine-private-option"},
            "IPAM":{"Config":[{"Subnet":"192.0.2.0/24"}]},
            "Containers":{"engine-private-container":{"IPv4Address":"192.0.2.2/24"}},
            "Labels":{
                "com.docker.compose.project":project, "com.docker.compose.network":"private",
                "example":"engine-private-label",
            },
        })
    };
    let mut owned = network("alpha_private", "alpha");
    owned["Id"] = json!(PRIVATE_NETWORK_ID);
    let rows = match mode {
        1 => {
            return (
                StatusCode::BAD_REQUEST,
                Bytes::from_static(b"engine-private-error"),
            );
        }
        2 => return (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
        3 => vec![network("shadow", "beta"); 1001],
        4 => vec![network("../engine-private-path", "alpha")],
        5 => vec![network("engine-private-unowned", "alpha-shadow")],
        6 => vec![owned.clone(), owned],
        7 => (0..129)
            .map(|n| network(&format!("net{n}"), "alpha"))
            .collect(),
        22 => vec![
            owned.clone(),
            json!({
                "Id":PRIVATE_NETWORK_ID,"Name":"alpha_other","Driver":"bridge","Scope":"local","Internal":true,
                "Labels":{"com.docker.compose.project":"alpha","com.docker.compose.network":"other"}
            }),
        ],
        _ => vec![
            owned,
            json!({"Id":MESH_NETWORK_ID,"Name":"alpha_mesh","Driver":"engine-private/vendor:1","Scope":"engine-private-scope","Internal":false,"Labels":{
                "com.docker.compose.project":"alpha","com.docker.compose.network":"_mesh"
            }}),
            network("engine-private-foreign", "alpha-shadow"),
            json!({"Name":"engine-private-external","Driver":"bridge","Scope":"local","Internal":false,"Labels":{
                "com.docker.compose.project":"alpha"
            }}),
        ],
    };
    (
        StatusCode::OK,
        Bytes::from(serde_json::to_vec(&rows).unwrap()),
    )
}

fn stats_fixture() -> Value {
    json!({
        "id": CONTAINER_ID,
        "name": "/secret-fixture-container-name",
        "cpu_stats": {
            "cpu_usage": {"total_usage": 300, "percpu_usage": [150, 150]},
            "system_cpu_usage": 2000,
            "online_cpus": 0,
        },
        "precpu_stats": {"cpu_usage": {"total_usage": 100}, "system_cpu_usage": 1000},
        "memory_stats": {"usage": 150, "limit": 1000, "stats": {"inactive_file": 50}},
        "networks": {
            "secret-fixture-network": {"rx_bytes": u64::MAX, "tx_bytes": 20},
            "eth0": {"rx_bytes": 10, "tx_bytes": 30},
        },
        "blkio_stats": {"io_service_bytes_recursive": [
            {"op": "read", "value": 4096}, {"op": "write", "value": 8192},
        ]},
        "pids_stats": {"current": 3},
        "unexpected": "secret-fixture-field",
    })
}

fn stats_without_cpu_baseline() -> Value {
    let mut stats = stats_fixture();
    stats.as_object_mut().unwrap().remove("precpu_stats");
    stats["memory_stats"]["stats"]["inactive_file"] = json!(225);
    stats
}

async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
) -> Result<(StatusCode, Bytes)> {
    let bearer = token.map(|token| format!("Bearer {token}"));
    request(
        address,
        method,
        path,
        bearer
            .as_deref()
            .map(|value| (header::AUTHORIZATION, value)),
    )
    .await
}

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    credential: Option<(header::HeaderName, &str)>,
) -> Result<(StatusCode, Bytes)> {
    request_body(address, method, path, credential, None).await
}

async fn request_body(
    address: SocketAddr,
    method: Method,
    path: &str,
    credential: Option<(header::HeaderName, &str)>,
    body: Option<Bytes>,
) -> Result<(StatusCode, Bytes)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(conn);
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .header(header::CONNECTION, "close");
        if let Some((name, value)) = credential {
            req = req.header(name, value);
        }
        if body.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let response = sender
            .send_request(req.body(Full::new(body.unwrap_or_default()))?)
            .await?;
        Ok((
            response.status(),
            response.into_body().collect().await?.to_bytes(),
        ))
    })
    .await?
}

async fn launch_docker(
    config: &std::path::Path,
) -> Result<(Child, Lines<BufReader<ChildStderr>>, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(config)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("management stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready") {
                return Ok::<_, anyhow::Error>(
                    line.split_whitespace()
                        .find_map(|field| field.strip_prefix("listen="))
                        .context("management address")?
                        .parse()?,
                );
            }
        }
        anyhow::bail!("management did not start")
    })
    .await??;
    Ok((child, lines, address))
}

#[tokio::test]
async fn container_events_read_a_bounded_redacted_history_for_the_exact_id() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("engine.sock");
    let listener = UnixListener::bind(&socket)?;
    let mode = Arc::new(AtomicUsize::new(0));
    let event_requests = Arc::new(AtomicUsize::new(0));
    let engine = tokio::spawn({
        let (mode, event_requests) = (mode.clone(), event_requests.clone());
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (mode, event_requests) = (mode.clone(), event_requests.clone());
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(move |req| {
                        let mode = mode.load(Ordering::Relaxed);
                        let event_requests = event_requests.clone();
                        async move {
                            assert_eq!(req.method(), Method::GET);
                            let (status, body) = if req.uri().path() == format!("/containers/{CONTAINER_ID}/json") {
                                assert!(req.uri().query().is_none());
                                match mode {
                                    1 => (StatusCode::NOT_FOUND, Bytes::from_static(b"engine-private-error")),
                                    2 => (StatusCode::OK, json!({"Id":SECOND_CONTAINER_ID}).to_string().into()),
                                    _ => (StatusCode::OK, json!({"Id":CONTAINER_ID,"Config":{"Env":["engine-private-inspect"]}}).to_string().into()),
                                }
                            } else {
                                assert_eq!(req.uri().path(), "/events");
                                event_requests.fetch_add(1, Ordering::Relaxed);
                                let query: std::collections::BTreeMap<_, _> = req.uri().query()
                                    .expect("finite query")
                                    .split('&')
                                    .map(|pair| pair.split_once('=').expect("query pair"))
                                    .collect();
                                assert_eq!(query.len(), 3);
                                let since: i64 = query["since"].parse().unwrap();
                                let until: i64 = query["until"].parse().unwrap();
                                assert_eq!(until - since, 3600);
                                let container = format!("%22container%22%3A%5B%22{CONTAINER_ID}%22%5D");
                                let kind = "%22type%22%3A%5B%22container%22%5D";
                                assert!(
                                    query["filters"] == format!("%7B{container}%2C{kind}%7D")
                                    || query["filters"] == format!("%7B{kind}%2C{container}%7D"),
                                    "unexpected upstream filter: {}", query["filters"],
                                );
                                let event = |kind: &str, action: &str, id: &str, at: i64| json!({
                                    "Type": kind, "Action": action, "Actor":{"ID":id,"Attributes":{"secret":"engine-private-event"}},"time":at
                                }).to_string();
                                let body = match mode {
                                    3 => Bytes::from_static(b"{engine-private-malformed"),
                                    4 => Bytes::from(vec![b' '; 512 * 1024 + 1]),
                                    5 => {
                                        std::future::pending::<()>().await;
                                        unreachable!("stalled Engine request")
                                    }
                                    _ => (1..=40).map(|offset| event("container", "start", CONTAINER_ID, until - offset))
                                        .chain([
                                            event("container", "restart", SECOND_CONTAINER_ID, until),
                                            event("image", "start", CONTAINER_ID, until),
                                            event("container", "exec_start: engine-private-command", CONTAINER_ID, until),
                                            event("container", "pause", CONTAINER_ID, since - 1),
                                            event("container", "stop", CONTAINER_ID, until + 1),
                                        ]).collect::<Vec<_>>().join("\n").into(),
                                };
                                (StatusCode::OK, body)
                            };
                            Ok::<_, Infallible>(Response::builder().status(status).body(Full::new(body)).unwrap())
                        }
                    }))
                    .await;
            }
        }
    });
    let config = directory.path().join("config");
    let store = ConfigStore::open(&config)?;
    AccountManager::open(store.clone(), Some("Docker-admin-fixture$123"))?;
    store.save(
        "docker",
        &json!({"host":format!("unix://{}", socket.display())}),
    )?;
    let tokens = TokenManager::open(store, ["docker".into(), "status".into()], Instant::now())?;
    let token = |name: &str, scope: &str| -> Result<String> {
        Ok(tokens
            .create(
                TokenInput {
                    name: name.to_owned(),
                    scopes: vec![scope.to_owned()],
                    disabled: false,
                    expires_at: None,
                    group: None,
                },
                OffsetDateTime::now_utc(),
            )?
            .1)
    };
    let reader = token("events-reader", "docker:read")?;
    let unrelated = token("unrelated-reader", "status:read")?;
    drop(tokens);
    let (mut child, _logs, address) = launch_docker(&config).await?;
    let path = format!("{CONTAINERS}/{CONTAINER_ID}/events");
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(unrelated.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(call(address, Method::GET, &path, token).await?.0, expected);
    }
    let prefix = format!("{CONTAINERS}/{}/events", &CONTAINER_ID[..12]);
    assert_eq!(
        call(address, Method::GET, &prefix, Some(&reader)).await?.0,
        StatusCode::BAD_REQUEST
    );
    for (selected_mode, expected) in [(1, StatusCode::NOT_FOUND), (2, StatusCode::BAD_GATEWAY)] {
        mode.store(selected_mode, Ordering::Relaxed);
        assert_eq!(
            call(address, Method::GET, &path, Some(&reader)).await?.0,
            expected
        );
    }
    assert_eq!(event_requests.load(Ordering::Relaxed), 0);

    mode.store(0, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, &path, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&body).contains("engine-private"));
    let history: Value = serde_json::from_slice(&body)?;
    assert_eq!(history["containerId"], CONTAINER_ID);
    let rows = history["events"].as_array().context("event rows")?;
    assert_eq!(rows.len(), 32);
    for row in rows {
        assert_eq!(row.as_object().context("event object")?.len(), 2);
        assert_eq!(row["action"], "start");
    }
    for rows in rows.windows(2) {
        let timestamp = |row: &Value| {
            OffsetDateTime::parse(
                row["at"].as_str().unwrap(),
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
        };
        assert_eq!(
            timestamp(&rows[0]).unix_timestamp() - timestamp(&rows[1]).unix_timestamp(),
            1
        );
    }

    for (selected_mode, expected) in [
        (3, StatusCode::BAD_GATEWAY),
        (4, StatusCode::BAD_GATEWAY),
        (5, StatusCode::GATEWAY_TIMEOUT),
    ] {
        mode.store(selected_mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, &path, Some(&reader)).await?;
        assert_eq!(status, expected);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private"));
    }
    child.kill().await?;
    engine.abort();
    Ok(())
}

#[tokio::test]
async fn compose_stats_require_a_stable_replica_and_cancel_on_disconnect() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("engine.sock");
    let listener = UnixListener::bind(&socket)?;
    let mode = Arc::new(AtomicUsize::new(0));
    let inspections = Arc::new(AtomicUsize::new(0));
    let samples = Arc::new(AtomicUsize::new(0));
    let pending_sample = Arc::new(Notify::new());
    let engine = tokio::spawn({
        let (mode, inspections, samples, pending_sample) = (
            mode.clone(),
            inspections.clone(),
            samples.clone(),
            pending_sample.clone(),
        );
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (mode, inspections, samples, pending_sample) = (
                    mode.clone(),
                    inspections.clone(),
                    samples.clone(),
                    pending_sample.clone(),
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(move |req| {
                        let mode = mode.load(Ordering::Relaxed);
                        let inspections = inspections.clone();
                        let samples = samples.clone();
                        let pending_sample = pending_sample.clone();
                        async move {
                            assert_eq!(req.method(), Method::GET);
                            let body = if req.uri().path() == format!("/containers/{CONTAINER_ID}/json") {
                                assert!(req.uri().query().is_none());
                                let index = inspections.fetch_add(1, Ordering::Relaxed);
                                json!({
                                    "Id": CONTAINER_ID,
                                    "State": {"Status": "running", "Running": true,
                                        "StartedAt": if mode == 1 && index > 0 { NEXT_START } else { PREVIOUS_START }},
                                    "RestartCount": 10,
                                    "Config": {"Env": ["engine-private-env"], "Labels": {
                                        "com.docker.compose.project": "alpha", "com.docker.compose.service": "web",
                                        "secret": "engine-private-label"
                                    }},
                                })
                            } else {
                                assert_eq!(req.uri().path(), format!("/containers/{CONTAINER_ID}/stats"));
                                assert_eq!(req.uri().query(), Some("stream=false"));
                                let sample = samples.fetch_add(1, Ordering::Relaxed);
                                if mode == 2 {
                                    pending_sample.notify_one();
                                    std::future::pending::<()>().await;
                                }
                                if mode == 0 && sample == 1 {
                                    let mut stats = stats_without_cpu_baseline();
                                    stats["precpu_stats"] = json!({
                                        "cpu_usage": {"total_usage": 0}, "system_cpu_usage": 0,
                                    });
                                    stats
                                } else {
                                    stats_fixture()
                                }
                            };
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body.to_string()))))
                        }
                    }))
                    .await;
            }
        }
    });

    let config = directory.path().join("config");
    let store = ConfigStore::open(&config)?;
    AccountManager::open(store.clone(), Some("Docker-admin-fixture$123"))?;
    store.save(
        "docker",
        &json!({"host": format!("unix://{}", socket.display())}),
    )?;
    let tokens = TokenManager::open(store, ["docker".into(), "status".into()], Instant::now())?;
    let token = |name: &str, scope: &str| -> Result<String> {
        Ok(tokens
            .create(
                TokenInput {
                    name: name.to_owned(),
                    scopes: vec![scope.to_owned()],
                    disabled: false,
                    expires_at: None,
                    group: None,
                },
                OffsetDateTime::now_utc(),
            )?
            .1)
    };
    let reader = token("compose-reader", "docker:read")?;
    let unrelated = token("status-reader", "status:read")?;
    drop(tokens);
    let (mut child, _logs, address) = launch_docker(&config).await?;
    let series_path = |project: &str, service: &str, id: &str| {
        format!("/api/docker/compose/projects/{project}/services/{service}/containers/{id}/stats")
    };
    let path = series_path("alpha", "web", CONTAINER_ID);
    for (token, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(unrelated.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(call(address, Method::GET, &path, token).await?.0, status);
    }
    assert_eq!(
        call(
            address,
            Method::GET,
            &series_path("alpha", "web", &CONTAINER_ID[..12]),
            Some(&reader)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(inspections.load(Ordering::Relaxed), 0);
    for (project, service) in [("wrong", "web"), ("alpha", "wrong")] {
        assert_eq!(
            call(
                address,
                Method::GET,
                &series_path(project, service, CONTAINER_ID),
                Some(&reader)
            )
            .await?
            .0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(samples.load(Ordering::Relaxed), 0);
    inspections.store(0, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, &path, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&body).contains("private"));
    assert!(!String::from_utf8_lossy(&body).contains("secret"));
    let series: Value = serde_json::from_slice(&body)?;
    assert_eq!(series["containerId"], CONTAINER_ID);
    let readings = series["samples"].as_array().context("samples")?;
    assert_eq!(readings.len(), 3);
    assert_eq!(readings[0]["usage"]["memUsage"], 100);
    assert_eq!(readings[1]["usage"]["cpuPercent"], 0.0);
    assert_eq!(readings[1]["usage"]["memUsage"], 150);
    assert_eq!(readings[1]["usage"]["memPercent"], 15.0);
    assert_eq!(readings[2]["usage"]["cpuPercent"], 40.0);
    for pair in readings.windows(2) {
        assert!(
            pair[1]["elapsedMs"].as_u64().unwrap() - pair[0]["elapsedMs"].as_u64().unwrap() >= 1000
        );
    }
    assert_eq!(inspections.load(Ordering::Relaxed), 2);
    assert_eq!(samples.load(Ordering::Relaxed), 3);

    inspections.store(0, Ordering::Relaxed);
    mode.store(1, Ordering::Relaxed);
    assert_eq!(
        call(address, Method::GET, &path, Some(&reader)).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(inspections.load(Ordering::Relaxed), 2);
    assert_eq!(samples.load(Ordering::Relaxed), 6);

    mode.store(2, Ordering::Relaxed);
    let mut client = TcpStream::connect(address).await?;
    client
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {reader}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    timeout(DEADLINE, pending_sample.notified()).await?;
    drop(client);
    mode.store(0, Ordering::Relaxed);
    // The mock accepts each Engine connection serially. A new inspection
    // cannot arrive unless the disconnected caller released the pending socket.
    assert_eq!(
        call(
            address,
            Method::GET,
            &series_path("wrong", "web", CONTAINER_ID),
            Some(&reader)
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(samples.load(Ordering::Relaxed), 7);
    child.kill().await?;
    engine.abort();
    Ok(())
}

#[tokio::test]
async fn docker_inventory_uses_only_scoped_redacted_gets_to_the_explicit_socket() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("engine.sock");
    let listener = UnixListener::bind(&socket)?;
    let reads = Arc::new(AtomicUsize::new(0));
    let container_mode = Arc::new(AtomicUsize::new(0));
    let engine = tokio::spawn({
        let reads = reads.clone();
        let container_mode = container_mode.clone();
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let reads = reads.clone();
                let container_mode = container_mode.clone();
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(move |req| {
                        assert_eq!(req.method(), Method::GET);
                        reads.fetch_add(1, Ordering::Relaxed);
                        let (status, body) = match req.uri().path() {
                            "/info" => (StatusCode::OK, Bytes::from_static(br#"{"ID":"daemon-id-fixture","Name":"daemon-name-fixture","Containers":2}"#)),
                            "/version" => (StatusCode::OK, Bytes::from_static(br#"{"Version":"29.0.0","ApiVersion":"1.52"}"#)),
                            "/containers/json" if req.uri().query() == Some(
                                "all=1&filters=%7B%22label%22%3A%5B%22com.docker.compose.project%3Dalpha%22%5D%7D"
                            ) => compose_services_fixture(container_mode.load(Ordering::Relaxed)),
                            "/containers/json" if req.uri().query() != Some("all=1") => {
                                assert_eq!(req.uri().query(), Some(
                                    "all=1&filters=%7B%22label%22%3A%5B%22com.docker.compose.project%22%5D%7D"
                                ));
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::INTERNAL_SERVER_ERROR, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&vec![json!({
                                        "State":"running",
                                        "Labels":{"com.docker.compose.project":"alpha"},
                                    }); 1001]).unwrap())),
                                    4 => (StatusCode::OK, Bytes::from_static(br#"[{"State":[],"Labels":{"com.docker.compose.project":"alpha"}}]"#)),
                                    5 => (StatusCode::OK, Bytes::from_static(b"[]")),
                                    _ => (StatusCode::OK, Bytes::from_static(br#"[
                                        {"State":"running","Labels":{"com.docker.compose.project":"zeta","com.docker.compose.service":"web"}},
                                        {"State":"running","Command":"engine-private-command","Labels":{
                                            "com.docker.compose.project":"alpha","com.docker.compose.service":"web",
                                            "com.docker.compose.project.working_dir":"/engine-private-workdir",
                                            "com.docker.compose.project.config_files":"/engine-private-compose.yaml",
                                            "private":"engine-private-label"
                                        }},
                                        {"State":"exited","Labels":{"com.docker.compose.project":"alpha","com.docker.compose.service":"web"}},
                                        {"State":"paused","Labels":{"com.docker.compose.project":"alpha","com.docker.compose.service":"db"}},
                                        {"State":"exited","Labels":{"com.docker.compose.project":"idle","com.docker.compose.service":"/engine-private-service"}},
                                        {"State":"running","Labels":{"com.docker.compose.project":"/engine-private-project","com.docker.compose.service":"web"}},
                                        {"State":"running","Labels":null}
                                    ]"#)),
                                }
                            }
                            "/containers/json" => {
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::BAD_REQUEST, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    _ => (StatusCode::OK, Bytes::from_static(br#"[{"Id":"one","Names":["/fixture"],"Image":"local/fixture","State":"running","Command":"serve --password=container-secret-fixture","Labels":{"secret":"label-secret-fixture"}},{"Id":"two","State":"exited"}]"#)),
                                }
                            }
                            path if path
                                .strip_prefix("/containers/")
                                .and_then(|path| path.strip_suffix("/json"))
                                .is_some_and(|id| matches!(id, "0123456789ab" | CONTAINER_ID)) =>
                            {
                                assert!(req.uri().query().is_none());
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::NOT_FOUND, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from_static(br#"{"Id":"9876543210abcdef9876543210abcdef9876543210abcdef9876543210abcdef","State":{"Status":"running"}}"#)),
                                    mode @ 4..=6 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&match mode {
                                        4 => json!({
                                            "Id":CONTAINER_ID,"State":{"Status":"running"},
                                            "Image":"secret-fixture-registry/image:tag",
                                            "Created":"2026-02-30T00:00:00Z"
                                        }),
                                        5 => json!({
                                            "Id":CONTAINER_ID,"State":{"Status":"running"},
                                            "Image":{"untrusted":"secret-fixture-object"},
                                            "Created":"9999-12-31T23:59:59-01:00"
                                        }),
                                        _ => json!({"Id":CONTAINER_ID,"State":{"Status":"running"}}),
                                    }).unwrap())),
                                    _ => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!({
                                        "Id": CONTAINER_ID,
                                        "Name": "/fixture",
                                        "Image": format!("sha256:{}", IMAGE_ID[7..].to_ascii_uppercase()),
                                        "Created": "2026-11-27T23:30:00.123456789-01:00",
                                        "Path": "/secret-fixture-executable",
                                        "Args": ["secret-fixture-arg"],
                                        "State": {
                                            "Status": "running",
                                            "Running": true,
                                            "Pid": 987,
                                            "Health": {"Status": "healthy", "FailingStreak": 0, "Log": [{"Output": "secret-fixture-health"}]},
                                            "Error": "secret-fixture-state",
                                        },
                                        "RestartCount": 2,
                                        "Config": {
                                            "Env": ["TOKEN=secret-fixture-env"],
                                            "Entrypoint": ["secret-fixture-entrypoint"],
                                            "Cmd": ["secret-fixture-command"],
                                            "Labels": {"private":"secret-fixture-label"},
                                            "WorkingDir": "/secret-fixture-workdir",
                                        },
                                        "HostConfig": {
                                            "Memory": 65536,
                                            "NanoCpus": 2000000000i64,
                                            "Binds": ["/secret-fixture-host:/tmp:ro"],
                                        },
                                        "Mounts": [{"Source": "/secret-fixture-mount"}],
                                        "NetworkSettings": {"Networks": {"secret-fixture-network": {}}},
                                    })).unwrap())),
                                }
                            }
                            "/containers/0123456789ab/stats" => {
                                assert_eq!(req.uri().query(), Some("stream=false"));
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::NOT_FOUND, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from_static(br#"{"id":"9876543210abcdef9876543210abcdef9876543210abcdef9876543210abcdef"}"#)),
                                    4 => (StatusCode::OK, Bytes::from_static(br#"[1,2]"#)),
                                    5 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&stats_without_cpu_baseline()).unwrap())),
                                    _ => (StatusCode::OK, Bytes::from(serde_json::to_vec(&stats_fixture()).unwrap())),
                                }
                            }
                            "/containers/0123456789ab/top" => {
                                assert_eq!(req.uri().query(), Some("ps_args=-o%20pid,ppid,rss"));
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::NOT_FOUND, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 256 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!({
                                        "Titles":["PID","PPID","RSS"],
                                        "Processes":vec![["2","1","4"]; 1001],
                                    })).unwrap())),
                                    4 => (StatusCode::OK, Bytes::from_static(br#"{"Titles":["PID","PPID","CMD"],"Processes":[["2","1","engine-private-command"]]}"#)),
                                    5 => (StatusCode::OK, Bytes::from_static(br#"{"Titles":["PID","PPID","RSS"],"Processes":[["engine-private-command","1","4"]]}"#)),
                                    6 => (StatusCode::OK, Bytes::from_static(br#"{"Titles":["PID","PPID","RSS"],"Processes":null}"#)),
                                    7 => (StatusCode::OK, Bytes::from_static(br#"{"Titles":["PID","PPID","RSS"],"Processes":[["2","1","18446744073709551615"]]}"#)),
                                    8 => (StatusCode::OK, Bytes::from_static(br#"{"Titles":["PID","PPID","RSS"]}"#)),
                                    9 => (StatusCode::INTERNAL_SERVER_ERROR, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    _ => (StatusCode::OK, Bytes::from_static(br#"{
                                        "Titles":["PID","PPID","RSS"],
                                        "Processes":[["42","0","1234"],["43","42","0"]],
                                        "Extra":"engine-private-extra"
                                    }"#)),
                                }
                            }
                            "/images/json" => {
                                assert_eq!(req.uri().query(), Some("all=false"));
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::BAD_REQUEST, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&vec![json!({}); 1001]).unwrap())),
                                    _ => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!([
                                        {
                                            "Id":IMAGE_ID, "RepoTags":["local/fixture:latest"],
                                            "RepoDigests":["local/fixture@sha256:abc"],
                                            "Created":1_700_000_000, "Size":32_768, "Containers":2,
                                            "Labels":{"private":"image-private-label"},
                                            "Descriptor":{"annotations":{"private":"image-private-annotation"}},
                                            "dangling":true,
                                        },
                                        {"Id":"image-two", "RepoTags":["<none>:<none>"], "Containers":-1},
                                        {"Id":"image-three", "RepoTags":null, "RepoDigests":null},
                                    ])).unwrap())),
                                }
                            }
                            "/images/sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/json" => {
                                assert!(req.uri().query().is_none());
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::NOT_FOUND, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 256 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from_static(br#"{"Id":"sha256:engine-private-other-image","Size":1}"#)),
                                    4 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!({"Id":IMAGE_ID,"Size":"engine-private-size"})).unwrap())),
                                    5 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!({"Id":IMAGE_ID,"Size":32768})).unwrap())),
                                    _ => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!({
                                        "Id": IMAGE_ID, "Os":"linux", "Architecture":"arm64", "Variant":"v8",
                                        "Created":"2026-10-01T10:00:00Z", "Size":32768,
                                        "Config": {
                                            "Env": ["VALUE=engine-private-env"],
                                            "Cmd": ["engine-private-command"],
                                            "Entrypoint": ["engine-private-entrypoint"],
                                            "Labels": {"private":"engine-private-label"}
                                        },
                                        "GraphDriver": {"Data":{"UpperDir":"/engine-private-path"}},
                                        "RootFS": {"Layers":["engine-private-layer"]},
                                        "Author": "engine-private-author",
                                        "Descriptor": {"annotations":{"private":"engine-private-annotation"}},
                                    })).unwrap())),
                                }
                            }
                            "/images/sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789/history" => {
                                assert!(req.uri().query().is_none());
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::NOT_FOUND, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&vec![json!({"Created":0,"Size":0}); 1001]).unwrap())),
                                    4 => (StatusCode::OK, Bytes::from_static(br#"[{"Created":"engine-private-field","Size":0}]"#)),
                                    5 => (StatusCode::OK, Bytes::from_static(b"[]")),
                                    _ => (StatusCode::OK, Bytes::from_static(br#"[
                                        {"Created":1700000000,"Size":32768,"Id":"engine-private-id",
                                         "CreatedBy":"engine-private-command","Comment":"engine-private-comment",
                                         "Tags":["engine-private-tag"]},
                                        {"Created":1699999999,"Size":0,"Id":"<missing>"}
                                    ]"#)),
                                }
                            }
                            "/v1.44/system/df" => {
                                assert_eq!(req.uri().query(), Some("type=image"));
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::BAD_REQUEST, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!({"Images": vec![json!({}); 1001]})).unwrap())),
                                    4 => (StatusCode::OK, Bytes::from_static(br#"{"LayersSize":-1,"Images":[]}"#)),
                                    5 => (StatusCode::OK, Bytes::from_static(br#"{"Images":[]}"#)),
                                    6 => (StatusCode::OK, Bytes::from_static(br#"{"LayersSize":0,"Images":null}"#)),
                                    7 => (StatusCode::OK, Bytes::from_static(br#"{"LayersSize":700}"#)),
                                    _ => (StatusCode::OK, Bytes::from_static(br#"{
                                        "LayersSize":49152,
                                        "Images":[
                                            {"Id":"engine-private-one","Size":32768,"SharedSize":16384,"Labels":{"private":"engine-private-label"}},
                                            {"Id":"engine-private-two","Size":32768,"SharedSize":16384,"RepoTags":["engine-private-tag"]}
                                        ],
                                        "Containers":[{"SizeRw":8192,"Command":"engine-private-command"}],
                                        "Volumes":[{"Mountpoint":"/engine-private-mount"}],
                                        "BuildCache":[{"Description":"engine-private-cache"}]
                                    }"#)),
                                }
                            }
                            "/volumes" if req.uri().query().is_some() => {
                                assert_eq!(req.uri().query(), Some("filters=%7B%22label%22%3A%5B%22com.docker.compose.project%3Dalpha%22%2C%22com.docker.compose.volume%22%5D%7D"));
                                compose_volumes_fixture(container_mode.load(Ordering::Relaxed))
                            }
                            "/volumes" => {
                                assert!(req.uri().query().is_none());
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::BAD_REQUEST, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&json!({
                                        "Volumes": vec![json!({"Name":"data", "Driver":"local"}); 1001],
                                    })).unwrap())),
                                    4 => (StatusCode::OK, Bytes::from_static(br#"{"Volumes":{"Name":"data"}}"#)),
                                    5 => (StatusCode::OK, Bytes::from_static(br#"{"Volumes":null,"Warnings":["engine-private-warning"]}"#)),
                                    _ => (StatusCode::OK, Bytes::from_static(br#"{
                                        "Volumes":[
                                            {"Name":"data","Driver":"local","Mountpoint":"/private-volume-path","Labels":{"key":"private-label"},"Options":{"device":"private-device"},"Status":{"secret":"private-status"}},
                                            {"Name":"backup","Driver":"vendor/plugin:1"}
                                        ],
                                        "Warnings":["engine-private-warning"]
                                    }"#)),
                                }
                            }
                            "/networks" if req.uri().query().is_some() => {
                                assert_eq!(req.uri().query(), Some("filters=%7B%22label%22%3A%5B%22com.docker.compose.project%3Dalpha%22%2C%22com.docker.compose.network%22%5D%7D"));
                                compose_networks_fixture(container_mode.load(Ordering::Relaxed))
                            }
                            "/networks" => {
                                assert!(req.uri().query().is_none());
                                match container_mode.load(Ordering::Relaxed) {
                                    1 => (StatusCode::BAD_REQUEST, Bytes::from_static(br#"{"message":"engine-private-error"}"#)),
                                    2 => (StatusCode::OK, Bytes::from(vec![b' '; 4 * 1024 * 1024 + 1])),
                                    3 => (StatusCode::OK, Bytes::from(serde_json::to_vec(&vec![
                                        json!({"Name":"bridge","Driver":"bridge","Scope":"local","Internal":false}); 1001
                                    ]).unwrap())),
                                    4 => (StatusCode::OK, Bytes::from_static(br#"[{"Name":"bad","Driver":1,"Scope":"local","Internal":false}]"#)),
                                    5 => (StatusCode::OK, Bytes::from_static(b"[]")),
                                    _ => (StatusCode::OK, Bytes::from_static(br#"[
                                        {"Name":"bridge","Driver":"bridge","Scope":"local","Internal":false,"Id":"private-network-id"},
                                        {"Name":"overlay","Driver":"overlay","Scope":"swarm","Internal":true,
                                         "IPAM":{"Config":[{"Subnet":"192.0.2.0/24","Gateway":"192.0.2.1"}]},
                                         "Containers":{"private-container":{"IPv4Address":"192.0.2.2/24"}},
                                         "Peers":[{"Name":"private-peer","IP":"192.0.2.3"}],
                                         "Options":{"example":"private-option"},"Labels":{"example":"private-label"}}
                                    ]"#)),
                                }
                            }
                            path => panic!("unexpected Docker fixture path {path}"),
                        };
                        async move {
                            Ok::<_, Infallible>(Response::builder().status(status).body(Full::new(body)).unwrap())
                        }
                    }))
                    .await;
            }
        }
    });

    let config = directory.path().join("config");
    let store = ConfigStore::open(&config)?;
    fg_auth::AccountManager::open(store.clone(), Some("Docker-admin-fixture$123"))?;
    store.save(
        "docker",
        &json!({"host":format!("unix://{}", socket.display())}),
    )?;
    let tokens = TokenManager::open(store, ["docker".into(), "status".into()], Instant::now())?;
    let token = |name: &str, scope: &str| -> Result<String> {
        Ok(tokens
            .create(
                TokenInput {
                    name: name.to_owned(),
                    scopes: vec![scope.to_owned()],
                    disabled: false,
                    expires_at: None,
                    group: None,
                },
                OffsetDateTime::now_utc(),
            )?
            .1)
    };
    let reader = token("docker-reader", "docker:read")?;
    let writer = token("docker-writer", "docker:write")?;
    let wrong_scope = token("status-reader", "status:read")?;
    drop(tokens);

    let (mut child, _logs, address) = launch_docker(&config).await?;

    assert_eq!(
        call(address, Method::GET, CONTAINERS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(address, Method::GET, CONTAINERS, Some(&wrong_scope))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert!(
        call(address, Method::POST, CONTAINERS, Some(&writer))
            .await?
            .0
            .is_client_error()
    );
    assert_eq!(
        call(address, Method::GET, DETAIL, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(address, Method::GET, DETAIL, Some(&wrong_scope))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            address,
            Method::GET,
            "/api/docker/containers/not-an-id",
            Some(&reader)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert!(
        call(address, Method::POST, DETAIL, Some(&writer))
            .await?
            .0
            .is_client_error()
    );
    assert_eq!(
        call(address, Method::GET, STATS, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(address, Method::GET, STATS, Some(&wrong_scope))
            .await?
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            address,
            Method::GET,
            "/api/docker/containers/not-an-id/stats",
            Some(&reader),
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            address,
            Method::GET,
            "/api/docker/containers/not-an-id/processes",
            Some(&reader),
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    let image_detail = format!("{IMAGES}/{IMAGE_ID}");
    let image_history = format!("{image_detail}/history");
    for path in [
        PROCESSES,
        COMPOSE_PROJECTS,
        COMPOSE_SERVICES,
        COMPOSE_VOLUMES,
        COMPOSE_NETWORKS,
        COMPOSE_TOPOLOGY,
        IMAGES,
        VOLUMES,
        NETWORKS,
        &image_detail,
        &image_history,
        IMAGE_DISK_USAGE,
    ] {
        for (credential, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(wrong_scope.as_str()), StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                call(address, Method::GET, path, credential).await?.0,
                expected,
            );
        }
        assert!(
            call(address, Method::POST, path, Some(&writer))
                .await?
                .0
                .is_client_error()
        );
    }
    for id in [
        "fixture:latest",
        "abcdef",
        "sha512:abcdef",
        "local%2Ffixture",
    ] {
        for suffix in ["", "/history"] {
            let path = format!("{IMAGES}/{id}{suffix}");
            assert_eq!(
                call(address, Method::GET, &path, Some(&reader)).await?.0,
                StatusCode::BAD_REQUEST,
            );
        }
    }
    for name in ["Alpha", "alpha%2Fshadow", "alpha%3Dshadow", "_alpha"] {
        for resource in ["services", "volumes", "networks", "topology"] {
            let path = format!("{COMPOSE_PROJECTS}/{name}/{resource}");
            assert_eq!(
                call(address, Method::GET, &path, Some(&reader)).await?.0,
                StatusCode::BAD_REQUEST
            );
        }
    }
    assert!(
        call(address, Method::DELETE, &image_detail, Some(&writer))
            .await?
            .0
            .is_client_error()
    );
    assert_eq!(reads.load(Ordering::Relaxed), 0);

    let (status, document) = call(address, Method::GET, "/api/openapi.json", Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    let document: Value = serde_json::from_slice(&document)?;
    assert_eq!(
        document["paths"][CONTAINERS]["get"]["x-required-scope"],
        "docker:read"
    );
    assert!(document["paths"][CONTAINERS]["post"].is_null());
    assert!(document["paths"][START_ROUTE].is_null());
    assert!(document["paths"][STOP_ROUTE].is_null());
    let detail_path = &document["paths"]["/api/docker/containers/{id}"];
    assert_eq!(detail_path["get"]["x-required-scope"], "docker:read");
    assert!(detail_path["delete"].is_null());
    assert_eq!(
        document["paths"]["/api/docker/containers/{id}/stats"]["get"]["x-required-scope"],
        "docker:read"
    );
    for path in [
        PROCESS_ROUTE,
        COMPOSE_PROJECTS,
        COMPOSE_SERVICES_ROUTE,
        COMPOSE_VOLUMES_ROUTE,
        COMPOSE_NETWORKS_ROUTE,
        COMPOSE_TOPOLOGY_ROUTE,
        IMAGES,
        IMAGE_DETAIL_ROUTE,
        IMAGE_HISTORY_ROUTE,
        VOLUMES,
        NETWORKS,
        IMAGE_DISK_USAGE,
    ] {
        assert_eq!(
            document["paths"][path]["get"]["x-required-scope"],
            "docker:read"
        );
        assert!(document["paths"][path]["post"].is_null());
    }
    assert_eq!(
        document["paths"][COMPOSE_VOLUMES_ROUTE]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["properties"]["volumes"]["maxItems"],
        128
    );
    assert_eq!(
        document["paths"][COMPOSE_NETWORKS_ROUTE]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["properties"]["networks"]["maxItems"],
        128
    );
    assert!(document["paths"][IMAGE_DETAIL_ROUTE]["delete"].is_null());

    let projects = format!("{COMPOSE_PROJECTS}?filters=ignored");
    for (path, credential) in [(COMPOSE_PROJECTS, &reader), (projects.as_str(), &writer)] {
        let (status, body) = call(address, Method::GET, path, Some(credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!([
                {
                    "name":"alpha","status":"partial","containerCount":3,"runningContainers":1,
                    "services":{
                        "db":{"containerCount":1,"runningContainers":0},
                        "web":{"containerCount":2,"runningContainers":1},
                    },
                },
                {"name":"idle","status":"stopped","containerCount":1,"runningContainers":0,"services":{}},
                {
                    "name":"zeta","status":"running","containerCount":1,"runningContainers":1,
                    "services":{"web":{"containerCount":1,"runningContainers":1}},
                },
            ]),
        );
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-"));
    }
    for mode in [1, 2, 3, 4] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, COMPOSE_PROJECTS, Some(&reader)).await?;
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "Compose fixture mode {mode}"
        );
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, COMPOSE_PROJECTS, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!([]));
    container_mode.store(0, Ordering::Relaxed);

    let services = format!("{COMPOSE_SERVICES}?filters=ignored");
    for credential in [&reader, &writer] {
        let (status, body) = call(address, Method::GET, &services, Some(credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!([
                {
                    "name":"db","status":"stopped","containerCount":1,"runningContainers":0,
                    "containers":[{"id":THIRD_CONTAINER_ID,"state":"unknown"}],
                },
                {
                    "name":"web","status":"partial","containerCount":2,"runningContainers":1,
                    "containers":[
                        {"id":CONTAINER_ID,"state":"running","imageId":IMAGE_ID,"health":"healthy"},
                        {"id":SECOND_CONTAINER_ID,"state":"paused","imageId":SECOND_IMAGE_ID},
                    ],
                },
            ]),
        );
        assert!(!String::from_utf8_lossy(&body).contains("engine-private"));
    }
    for (mode, expected) in [
        (1, StatusCode::BAD_GATEWAY),
        (2, StatusCode::BAD_GATEWAY),
        (3, StatusCode::BAD_GATEWAY),
        (4, StatusCode::BAD_GATEWAY),
        (5, StatusCode::NOT_FOUND),
        (6, StatusCode::BAD_GATEWAY),
        (7, StatusCode::OK),
    ] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, COMPOSE_SERVICES, Some(&reader)).await?;
        assert_eq!(status, expected, "Compose service fixture mode {mode}");
        assert!(!String::from_utf8_lossy(&body).contains("engine-private"));
        if status == StatusCode::OK {
            assert_eq!(serde_json::from_slice::<Value>(&body)?, json!([]));
        }
    }
    container_mode.store(0, Ordering::Relaxed);

    let volumes_query = format!("{COMPOSE_VOLUMES}?filters=ignored");
    let (status, body) = call(address, Method::GET, &volumes_query, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"project":"alpha","volumes":[
            {"name":"alpha_backup","volumeKey":"_backup","driver":null},
            {"name":"alpha_data","volumeKey":"data","driver":"local"},
        ]})
    );
    for mode in [1, 2, 3, 4, 6, 7, 8] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, COMPOSE_VOLUMES, Some(&reader)).await?;
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "Compose volume fixture mode {mode}"
        );
        assert!(!String::from_utf8_lossy(&body).contains("engine-private"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, COMPOSE_VOLUMES, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"project":"alpha","volumes":[]})
    );
    container_mode.store(0, Ordering::Relaxed);

    let networks_query = format!("{COMPOSE_NETWORKS}?filters=ignored");
    let (status, body) = call(address, Method::GET, &networks_query, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"project":"alpha","networks":[
            {"name":"alpha_mesh","networkKey":"_mesh","driver":null,"scope":null,"internal":false},
            {"name":"alpha_private","networkKey":"private","driver":"bridge","scope":"local","internal":true},
        ]})
    );
    for mode in [1, 2, 3, 4, 6, 7] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, COMPOSE_NETWORKS, Some(&reader)).await?;
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "Compose network fixture mode {mode}"
        );
        assert!(!String::from_utf8_lossy(&body).contains("engine-private"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, COMPOSE_NETWORKS, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"project":"alpha","networks":[]})
    );
    container_mode.store(20, Ordering::Relaxed);
    let path = format!("{COMPOSE_TOPOLOGY}?filters=ignored");
    let (status, body) = call(address, Method::GET, &path, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"project":"alpha","networks":[
            {"name":"alpha_mesh","networkKey":"_mesh","services":[]},
            {"name":"alpha_private","networkKey":"private","services":[
                {"name":"web","containerCount":2,"runningContainers":1}
            ]},
        ]})
    );
    for mode in [21, 22, 23, 24] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, COMPOSE_TOPOLOGY, Some(&reader)).await?;
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "topology fixture mode {mode}"
        );
        assert!(!String::from_utf8_lossy(&body).contains("engine-private"));
    }
    container_mode.store(0, Ordering::Relaxed);

    let (status, info) = call(address, Method::GET, "/api/docker/info", Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&info).contains("daemon-"));
    assert_eq!(
        serde_json::from_slice::<Value>(&info)?["version"]["version"],
        "29.0.0"
    );
    for credential in [&reader, &writer] {
        let (status, bytes) = call(
            address,
            Method::GET,
            "/api/docker/containers?status=running",
            Some(credential),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!String::from_utf8_lossy(&bytes).contains("secret-fixture"));
        let result: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(result.as_array().context("container collection")?.len(), 1);
        assert_eq!(result[0]["id"], "one");
        assert_eq!(result[0]["command"], "********");
        assert_eq!(result[0]["labels"], json!({}));
    }

    let full_detail = format!("{CONTAINERS}/{CONTAINER_ID}");
    for (detail_path, credential) in [(DETAIL, &reader), (full_detail.as_str(), &writer)] {
        let (status, body) = call(address, Method::GET, detail_path, Some(credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!String::from_utf8_lossy(&body).contains("secret-fixture"));
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({
                "id": CONTAINER_ID,
                "name": "/fixture",
                "imageId": IMAGE_ID,
                "createdAt": "2026-11-28T00:30:00.123456789Z",
                "state": {
                    "status": "running",
                    "running": true,
                    "paused": false,
                    "restarting": false,
                    "oomKilled": false,
                    "exitCode": 0,
                    "health": {"status": "healthy", "failingStreak": 0},
                },
                "restartCount": 2,
                "resources": {"memory": 65536, "nanoCpus": 2000000000i64},
            }),
        );
    }
    for (mode, expected) in [
        (1, StatusCode::NOT_FOUND),
        (2, StatusCode::BAD_GATEWAY),
        (3, StatusCode::BAD_GATEWAY),
    ] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, DETAIL, Some(&reader)).await?;
        assert_eq!(status, expected);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
    }
    for mode in 4..=6 {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, &full_detail, Some(&reader)).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!String::from_utf8_lossy(&body).contains("secret-fixture"));
        let detail: Value = serde_json::from_slice(&body)?;
        assert_eq!(detail["id"], CONTAINER_ID);
        assert_eq!(detail["state"]["status"], "running");
        assert!(
            detail.get("imageId").is_none() && detail.get("createdAt").is_none(),
            "{detail}"
        );
    }

    container_mode.store(0, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, STATS, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({
            "cpuPercent": 40.0,
            "memUsage": 100,
            "memLimit": 1000,
            "memPercent": 10.0,
            "netRxBytes": u64::MAX,
            "netTxBytes": 50,
            "blkReadBytes": 4096,
            "blkWriteBytes": 8192,
            "pids": 3,
        }),
    );
    for (mode, expected) in [
        (1, StatusCode::NOT_FOUND),
        (2, StatusCode::BAD_GATEWAY),
        (3, StatusCode::BAD_GATEWAY),
        (4, StatusCode::BAD_GATEWAY),
    ] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, STATS, Some(&reader)).await?;
        assert_eq!(status, expected);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, STATS, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    let stats: Value = serde_json::from_slice(&body)?;
    assert_eq!(stats["cpuPercent"], 0.0);
    assert_eq!(stats["memUsage"], 150);
    assert_eq!(stats["memPercent"], 15.0);

    container_mode.store(0, Ordering::Relaxed);
    let with_query = format!("{PROCESSES}?ps_args=-ef");
    for (path, credential) in [(PROCESSES, &reader), (with_query.as_str(), &writer)] {
        let (status, body) = call(address, Method::GET, path, Some(credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!([
                {"pid":42,"parentPid":0,"residentBytes":1_263_616},
                {"pid":43,"parentPid":42,"residentBytes":0},
            ])
        );
    }
    for (mode, expected) in [
        (1, StatusCode::NOT_FOUND),
        (2, StatusCode::BAD_GATEWAY),
        (3, StatusCode::BAD_GATEWAY),
        (4, StatusCode::BAD_GATEWAY),
        (5, StatusCode::BAD_GATEWAY),
        (7, StatusCode::BAD_GATEWAY),
        (8, StatusCode::BAD_GATEWAY),
        (9, StatusCode::BAD_GATEWAY),
    ] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, PROCESSES, Some(&reader)).await?;
        assert_eq!(status, expected, "process fixture mode {mode}");
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-"));
    }
    container_mode.store(6, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, PROCESSES, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!([]));

    for mode in [1, 2] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, CONTAINERS, Some(&reader)).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
    }

    container_mode.store(0, Ordering::Relaxed);
    for credential in [&reader, &writer] {
        let (status, body) = call(
            address,
            Method::GET,
            "/api/docker/images?all=true",
            Some(credential),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!([
                {
                    "id":IMAGE_ID, "repoTags":["local/fixture:latest"],
                    "repoDigests":["local/fixture@sha256:abc"],
                    "created":1_700_000_000, "size":32_768, "containers":2, "dangling":false,
                },
                {
                    "id":"image-two", "repoTags":["<none>:<none>"], "repoDigests":null,
                    "created":0, "size":0, "containers":-1, "dangling":true,
                },
                {
                    "id":"image-three", "repoTags":null, "repoDigests":null,
                    "created":0, "size":0, "containers":0, "dangling":true,
                },
            ]),
        );
    }
    for mode in [1, 2, 3] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, IMAGES, Some(&reader)).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
    }

    container_mode.store(0, Ordering::Relaxed);
    let bare_id = IMAGE_ID.trim_start_matches("sha256:").to_ascii_uppercase();
    for (path, credential) in [
        (format!("{image_detail}?platform=ignored"), &reader),
        (format!("{IMAGES}/{bare_id}"), &writer),
    ] {
        let (status, body) = call(address, Method::GET, &path, Some(credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({
                "id":IMAGE_ID, "os":"linux", "architecture":"arm64", "variant":"v8",
                "created":"2026-10-01T10:00:00Z", "size":32768,
            }),
        );
    }
    for (mode, expected) in [
        (1, StatusCode::NOT_FOUND),
        (2, StatusCode::BAD_GATEWAY),
        (3, StatusCode::BAD_GATEWAY),
        (4, StatusCode::BAD_GATEWAY),
    ] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, &image_detail, Some(&reader)).await?;
        assert_eq!(status, expected);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, &image_detail, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"id":IMAGE_ID,"size":32768})
    );

    container_mode.store(0, Ordering::Relaxed);
    for (path, credential) in [
        (format!("{image_history}?platform=ignored"), &reader),
        (format!("{IMAGES}/{bare_id}/history"), &writer),
    ] {
        let (status, body) = call(address, Method::GET, &path, Some(credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!([{"created":1700000000,"size":32768},{"created":1699999999,"size":0}]),
        );
    }
    for (mode, expected) in [
        (1, StatusCode::NOT_FOUND),
        (2, StatusCode::BAD_GATEWAY),
        (3, StatusCode::BAD_GATEWAY),
        (4, StatusCode::BAD_GATEWAY),
    ] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, &image_history, Some(&reader)).await?;
        assert_eq!(status, expected);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, &image_history, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!([]));

    container_mode.store(0, Ordering::Relaxed);
    for credential in [&reader, &writer] {
        let before = reads.load(Ordering::Relaxed);
        let (status, body) = call(
            address,
            Method::GET,
            &format!("{IMAGE_DISK_USAGE}?type=volume&verbose=true"),
            Some(credential),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"totalBytes":49152,"imageCount":2})
        );
        assert_eq!(reads.load(Ordering::Relaxed), before + 1);
    }
    for mode in [1, 2, 3, 4, 7] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, IMAGE_DISK_USAGE, Some(&reader)).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-"));
    }
    for mode in [5, 6] {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, IMAGE_DISK_USAGE, Some(&reader)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"totalBytes":0,"imageCount":0})
        );
    }

    container_mode.store(0, Ordering::Relaxed);
    for credential in [&reader, &writer] {
        let (status, body) = call(
            address,
            Method::GET,
            "/api/docker/volumes?filters=ignored",
            Some(credential),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!([
                {"name":"data","driver":"local"},
                {"name":"backup","driver":"vendor/plugin:1"},
            ]),
        );
    }
    for mode in 1..=4 {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, VOLUMES, Some(&reader)).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, VOLUMES, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!([]));

    container_mode.store(0, Ordering::Relaxed);
    for credential in [&reader, &writer] {
        let (status, body) = call(
            address,
            Method::GET,
            "/api/docker/networks?filters=ignored",
            Some(credential),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!([
                {"name":"bridge","driver":"bridge","scope":"local","internal":false},
                {"name":"overlay","driver":"overlay","scope":"swarm","internal":true},
            ]),
        );
    }
    for mode in 1..=4 {
        container_mode.store(mode, Ordering::Relaxed);
        let (status, body) = call(address, Method::GET, NETWORKS, Some(&reader)).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
    }
    container_mode.store(5, Ordering::Relaxed);
    let (status, body) = call(address, Method::GET, NETWORKS, Some(&reader)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!([]));
    child.kill().await?;
    engine.abort();
    Ok(())
}

#[tokio::test]
async fn docker_actions_are_bound_to_explicit_containers_and_administrator_sessions() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("engine.sock");
    let listener = UnixListener::bind(&socket)?;
    let mode = Arc::new(AtomicUsize::new(0));
    let restarts = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let engine = tokio::spawn({
        let mode = mode.clone();
        let calls = calls.clone();
        let restarts = restarts.clone();
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mode = mode.clone();
                let calls = calls.clone();
                let restarts = restarts.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |request: Request<hyper::body::Incoming>| {
                                let mode = mode.load(Ordering::Relaxed);
                                let calls = calls.clone();
                                let restarts = restarts.clone();
                                async move {
                                    let (parts, body) = request.into_parts();
                                    assert!(body.collect().await.unwrap().to_bytes().is_empty());
                                    calls.lock().unwrap().push(parts.method.clone());
                                    let id = parts.uri.path().split('/').nth(2).unwrap();
                                    assert!(matches!(id, START_ID | SECOND_CONTAINER_ID));
                                    let (status, body) = if parts.method == Method::GET {
                                        assert_eq!(
                                            parts.uri.path(),
                                            format!("/containers/{id}/json")
                                        );
                                        assert!(parts.uri.query().is_none());
                                        match mode {
                                            2 => (
                                                StatusCode::OK,
                                                json!({"Id": "f".repeat(64)}).to_string(),
                                            ),
                                            3 => (
                                                StatusCode::NOT_FOUND,
                                                "engine-private-error".into(),
                                            ),
                                            10 if restarts.load(Ordering::Relaxed) != 0 => (
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                "engine-private-error".into(),
                                            ),
                                            _ => (
                                                StatusCode::OK,
                                                json!({
                                                    "Id": id,
                                                    "State": {
                                                        "Status": if mode == 7 {"exited"} else {"running"},
                                                        "Running": mode != 7,
                                                        "StartedAt": if mode == 8 && restarts.load(Ordering::Relaxed) != 0 {NEXT_START} else {PREVIOUS_START},
                                                    },
                                                    "stopAvailable": true,
                                                    "restartAvailable": true,
                                                })
                                                .to_string(),
                                            ),
                                        }
                                    } else {
                                        assert_eq!(parts.method, Method::POST);
                                        if id == START_ID {
                                            assert_eq!(
                                                parts.uri.path(),
                                                format!("/containers/{id}/start")
                                            );
                                            assert!(parts.uri.query().is_none());
                                        } else if parts.uri.path().ends_with("/stop") {
                                            assert_eq!(
                                                parts.uri.path(),
                                                format!("/containers/{id}/stop")
                                            );
                                            assert_eq!(parts.uri.query(), Some("t=5"));
                                        } else {
                                            assert_eq!(parts.uri.path(), format!("/containers/{id}/restart"));
                                            assert_eq!(parts.uri.query(), Some("t=5"));
                                            restarts.fetch_add(1, Ordering::Relaxed);
                                        }
                                        match mode {
                                            1 => (StatusCode::NOT_MODIFIED, String::new()),
                                            4 => (
                                                StatusCode::NOT_FOUND,
                                                "engine-private-error".into(),
                                            ),
                                            5 => (
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                "engine-private-error".into(),
                                            ),
                                            6 => std::future::pending().await,
                                            _ => (StatusCode::NO_CONTENT, String::new()),
                                        }
                                    };
                                    let response = Response::builder()
                                        .status(status)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap();
                                    Ok::<_, Infallible>(response)
                                }
                            }),
                        )
                        .await;
                });
            }
        }
    });

    let config = directory.path().join("config");
    let store = ConfigStore::open(&config)?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Initial-fixture$123"))?;
    accounts.change_credentials("Initial-fixture$123", "operator", "Docker-admin$123")?;
    let admin = accounts
        .login("operator", "Docker-admin$123")?
        .context("administrator session")?;
    accounts.add_readonly_user(&admin.token, "viewer", "Docker-observe$123")?;
    let viewer = accounts
        .login("viewer", "Docker-observe$123")?
        .context("viewer session")?;
    let admin_cookie = format!("gately_token={}", admin.token);
    let viewer_cookie = format!("gately_token={}", viewer.token);
    drop(accounts);
    store.save(
        "docker",
        &json!({
            "host": format!("unix://{}", socket.display()),
            "startAllowedContainerIds": [START_ID],
            "stopAllowedContainerIds": [SECOND_CONTAINER_ID.to_ascii_uppercase()],
            "restartAllowedContainerIds": [SECOND_CONTAINER_ID.to_ascii_uppercase()],
        }),
    )?;
    let tokens = TokenManager::open(store, ["docker".into()], Instant::now())?;
    let (_, token) = tokens.create(
        TokenInput {
            name: "docker-writer".into(),
            scopes: vec!["docker:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let bearer = format!("Bearer {token}");
    drop(tokens);
    let (mut child, _logs, address) = launch_docker(&config).await?;
    let (_, bytes) = call(address, Method::GET, "/api/openapi.json", Some(&token)).await?;
    let document: Value = serde_json::from_slice(&bytes)?;
    let document_text = String::from_utf8_lossy(&bytes);
    assert!(!document_text.contains(START_ID));
    assert!(!document_text.contains(SECOND_CONTAINER_ID));

    for (id, mode_value, expected) in [
        (SECOND_CONTAINER_ID, 0, json!(true)),
        (START_ID, 0, Value::Null),
        (SECOND_CONTAINER_ID, 7, Value::Null),
    ] {
        mode.store(mode_value, Ordering::Relaxed);
        let (status, body) = request(
            address,
            Method::GET,
            &format!("/api/docker/containers/{id}"),
            Some((header::COOKIE, &admin_cookie)),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let detail: Value = serde_json::from_slice(&body)?;
        assert_eq!(detail["id"], id);
        assert_eq!(detail["stopAvailable"], expected);
        assert_eq!(detail["restartAvailable"], expected);
        assert_eq!(detail["state"]["startedAt"], PREVIOUS_START);
        assert_eq!(std::mem::take(&mut *calls.lock().unwrap()), [Method::GET]);
    }
    mode.store(0, Ordering::Relaxed);

    for (route, id, other_id) in [
        (START_ROUTE, START_ID, SECOND_CONTAINER_ID),
        (STOP_ROUTE, SECOND_CONTAINER_ID, START_ID),
    ] {
        let path = route.replace("{id}", id);
        for (credential, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some((header::AUTHORIZATION, bearer.as_str())),
                StatusCode::FORBIDDEN,
            ),
            (
                Some((header::COOKIE, viewer_cookie.as_str())),
                StatusCode::FORBIDDEN,
            ),
        ] {
            assert_eq!(
                request(address, Method::POST, &path, credential).await?.0,
                expected
            );
        }
        for (candidate, expected) in [
            (&id[..12], StatusCode::BAD_REQUEST),
            (other_id, StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                request(
                    address,
                    Method::POST,
                    &route.replace("{id}", candidate),
                    Some((header::COOKIE, &admin_cookie)),
                )
                .await?
                .0,
                expected
            );
        }
        assert!(calls.lock().unwrap().is_empty());

        let operation = &document["paths"][route]["post"];
        assert_eq!(operation["x-required-scope"], "!denied");
        assert_eq!(operation["x-token-allowed"], false);
        assert!(operation["responses"]["204"].is_object());
        assert_eq!(operation["parameters"][0]["name"], "id");
        assert_eq!(operation["parameters"][0]["in"], "path");
        let path = if route == STOP_ROUTE {
            format!("{path}?t=-1&signal=SIGKILL")
        } else {
            path
        };
        for (mode_value, expected, sent_action) in [
            (0, StatusCode::NO_CONTENT, true),
            (1, StatusCode::NO_CONTENT, true),
            (2, StatusCode::BAD_GATEWAY, false),
            (3, StatusCode::NOT_FOUND, false),
            (4, StatusCode::NOT_FOUND, true),
            (5, StatusCode::BAD_GATEWAY, true),
            (6, StatusCode::GATEWAY_TIMEOUT, true),
        ] {
            mode.store(mode_value, Ordering::Relaxed);
            let (status, body) = request(
                address,
                Method::POST,
                &path,
                Some((header::COOKIE, &admin_cookie)),
            )
            .await?;
            assert_eq!(status, expected);
            if status == StatusCode::NO_CONTENT {
                assert!(body.is_empty());
            }
            assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
            let observed = std::mem::take(&mut *calls.lock().unwrap());
            assert_eq!(
                observed,
                if sent_action {
                    vec![Method::GET, Method::POST]
                } else {
                    vec![Method::GET]
                }
            );
        }
    }
    let operation = &document["paths"][RESTART_ROUTE]["post"];
    assert_eq!(operation["x-required-scope"], "!denied");
    assert_eq!(operation["x-token-allowed"], false);
    assert!(operation["responses"]["200"].is_object());
    assert!(operation["responses"]["409"].is_object());
    assert_eq!(operation["x-upload-max-bytes"], 256);
    assert!(operation["requestBody"]["content"]["application/json"]["schema"]["properties"]["startedAt"].is_object());
    let restart_path = RESTART_ROUTE.replace("{id}", SECOND_CONTAINER_ID);
    let cookie = Some((header::COOKIE, admin_cookie.as_str()));
    let (status, _) = request_body(
        address,
        Method::POST,
        &restart_path,
        cookie.clone(),
        Some(json!({"startedAt": "a".repeat(256)}).to_string().into()),
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (
            Some((header::AUTHORIZATION, bearer.as_str())),
            StatusCode::FORBIDDEN,
        ),
        (
            Some((header::COOKIE, viewer_cookie.as_str())),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, _) = request_body(
            address,
            Method::POST,
            &restart_path,
            credential,
            Some(json!({"startedAt": PREVIOUS_START}).to_string().into()),
        )
        .await?;
        assert_eq!(status, expected);
    }
    for (id, started_at, expected) in [
        (
            &SECOND_CONTAINER_ID[..12],
            PREVIOUS_START,
            StatusCode::BAD_REQUEST,
        ),
        (START_ID, PREVIOUS_START, StatusCode::FORBIDDEN),
        (SECOND_CONTAINER_ID, "invalid", StatusCode::BAD_REQUEST),
    ] {
        let path = RESTART_ROUTE.replace("{id}", id);
        let (status, _) = request_body(
            address,
            Method::POST,
            &path,
            cookie.clone(),
            Some(json!({"startedAt": started_at}).to_string().into()),
        )
        .await?;
        assert_eq!(status, expected);
    }
    assert!(calls.lock().unwrap().is_empty());

    for (engine_mode, expected_start, expected_status, expected_calls, receipt) in [
        (
            2,
            PREVIOUS_START,
            StatusCode::BAD_GATEWAY,
            &[Method::GET][..],
            Value::Null,
        ),
        (
            3,
            PREVIOUS_START,
            StatusCode::NOT_FOUND,
            &[Method::GET],
            Value::Null,
        ),
        (
            4,
            PREVIOUS_START,
            StatusCode::NOT_FOUND,
            &[Method::GET, Method::POST],
            Value::Null,
        ),
        (
            5,
            PREVIOUS_START,
            StatusCode::BAD_GATEWAY,
            &[Method::GET, Method::POST],
            Value::Null,
        ),
        (
            7,
            PREVIOUS_START,
            StatusCode::CONFLICT,
            &[Method::GET],
            Value::Null,
        ),
        (
            8,
            NEXT_START,
            StatusCode::CONFLICT,
            &[Method::GET],
            Value::Null,
        ),
        (
            8,
            PREVIOUS_START,
            StatusCode::OK,
            &[Method::GET, Method::POST, Method::GET],
            json!(NEXT_START),
        ),
        (
            9,
            PREVIOUS_START,
            StatusCode::OK,
            &[Method::GET, Method::POST, Method::GET],
            Value::Null,
        ),
        (
            10,
            PREVIOUS_START,
            StatusCode::OK,
            &[Method::GET, Method::POST, Method::GET],
            Value::Null,
        ),
    ] {
        restarts.store(0, Ordering::Relaxed);
        mode.store(engine_mode, Ordering::Relaxed);
        let (status, body) = request_body(
            address,
            Method::POST,
            &format!("{restart_path}?t=-1&signal=SIGKILL"),
            cookie.clone(),
            Some(json!({"startedAt": expected_start}).to_string().into()),
        )
        .await?;
        assert_eq!(status, expected_status, "engine mode {engine_mode}");
        assert!(!String::from_utf8_lossy(&body).contains("engine-private-error"));
        assert_eq!(std::mem::take(&mut *calls.lock().unwrap()), expected_calls);
        if status == StatusCode::OK {
            assert_eq!(
                serde_json::from_slice::<Value>(&body)?,
                json!({"startedAt": receipt})
            );
        }
    }
    timeout(DEADLINE, async {
        loop {
            let (status, body) = request(
                address,
                Method::GET,
                "/api/audit?module=docker&method=POST",
                cookie.clone(),
            )
            .await?;
            assert_eq!(status, StatusCode::OK);
            let page: Value = serde_json::from_slice(&body)?;
            let entries = page["entries"].as_array().context("audit entries")?;
            if entries.iter().any(|entry| {
                entry["path"] == restart_path
                    && entry["actor"] == "operator"
                    && entry["status"] == 200
                    && entry.get("detail").is_none()
            }) {
                break Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    child.kill().await?;
    engine.abort();
    Ok(())
}
