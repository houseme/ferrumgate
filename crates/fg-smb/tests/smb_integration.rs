//! Comprehensive integration tests for `fg-smb` (WP-65 Decision D5 Path 2).
//!
//! Covers:
//! - SMB username / share name compatibility & incompatible shared-user skipping
//! - Protected config directory rejection and parent-dir `veto files` hiding
//! - Deterministic `smb.conf` rendering (SMB2_02..SMB3_11, encryption, injection
//!   resistance, single vs multi-mount vs colliding per-user includes, `0600`)
//! - Pure-Rust mDNS `_smb._tcp.local.` packet encoding & graceful degradation
//! - Supervised mock `smbd` process lifecycle (`rustc`-compiled binary, no shell
//!   scripts), selective password updates without restart, structural restarts,
//!   `OpenPorts` registration, and `Module::run` graceful drain
//! - Shared `Throttle` / `FailureReporter` (`fileauth.failed`) hooks
//! - Axum management API routes over `tokio::io::duplex` + `TowerToHyperService`

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use axum::Router;
use fg_config::ConfigStore;
use fg_core::{
    events::{EventBus, Kind},
    module::Module as CoreModule,
};
use fg_files::{
    CONFIG_NAME as FILEUSERS_CONFIG_NAME, FailureReporter, FileUsers, FileUsersStore, Mount,
    PASSWORD_MASK, ServiceKind, SharedUser, Throttle, hash_password,
};
use fg_net::openports::{OpenPorts, Proto};
use fg_proc::Proc;
use fg_smb::{
    ApplyOutcome, Deps, LocalUser, MdnsConfig, MdnsResponder, Module, Settings, SharedUsersAction,
    build_shares, encode_announcement, encode_goodbye, limits, render_bundle, render_smb_conf,
    resolve_accounts, validate_settings,
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// Rust-compiled mock `smbd` binary (no shell scripts per conventions §4)
// ---------------------------------------------------------------------------

const MOCK_SMBD_SOURCE: &str = r#"
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut conf_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "-s" && i + 1 < args.len() {
            conf_path = Some(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    let conf = conf_path.expect("mock smbd requires -s <smb.conf>");
    assert!(Path::new(&conf).is_file(), "smb.conf must exist at {conf}");

    if let Ok(cwd) = std::env::current_dir() {
        let log_path = cwd.join("mock_smbd_launches.log");
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
            let _ = writeln!(f, "pid={} args={}", std::process::id(), args[1..].join(" "));
            let _ = f.flush();
        }
    }

    println!("mock smbd ready conf={conf}");
    loop {
        thread::sleep(Duration::from_millis(50));
    }
}
"#;

fn mock_smbd_binary() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let id = std::process::id();
        let src_path = std::env::temp_dir().join(format!("fg-smb-mock-smbd-{id}.rs"));
        let out_path = std::env::temp_dir().join(format!("fg-smb-mock-smbd-{id}"));
        std::fs::write(&src_path, MOCK_SMBD_SOURCE).expect("write mock smbd source");
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
        let status = Command::new(rustc)
            .args(["--edition", "2021", "-O"])
            .arg("-o")
            .arg(&out_path)
            .arg(&src_path)
            .status()
            .expect("invoke rustc for mock smbd");
        assert!(status.success(), "compiling mock smbd failed");
        let _ = std::fs::remove_file(&src_path);
        out_path
    })
    .clone()
}

// ---------------------------------------------------------------------------
// In-memory duplex Axum HTTP client helper (sandbox-safe, no TCP connect)
// ---------------------------------------------------------------------------

async fn send_http(
    router: &Router,
    method: Method,
    uri: &str,
    body: Option<Vec<u8>>,
) -> (StatusCode, Value) {
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let service = TowerToHyperService::new(router.clone());
    let server_task = tokio::spawn(async move {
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

    let mut req_builder = Request::builder().method(method).uri(uri);
    let payload = if let Some(bytes) = body {
        req_builder = req_builder.header("content-type", "application/json");
        Bytes::from(bytes)
    } else {
        Bytes::new()
    };
    let req = req_builder.body(Full::new(payload)).expect("build request");
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    let json_val: Value = serde_json::from_slice(&collected)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&collected) }));

    drop(sender);
    let _ = conn_task.await;
    let _ = server_task.await;
    (status, json_val)
}

fn make_shared_store(cfg: Arc<ConfigStore>, bus: Option<EventBus>) -> Arc<FileUsersStore> {
    let throttle = Arc::new(Throttle::new());
    let reporter = Arc::new(FailureReporter::new(bus));
    FileUsersStore::load_with_options(
        cfg,
        throttle,
        reporter,
        4,
        Arc::new(std::time::SystemTime::now),
    )
    .expect("load FileUsersStore")
}

async fn wait_for_launch_log(data_dir: &Path, expected_lines: usize) -> Vec<String> {
    let log_path = data_dir.join("mock_smbd_launches.log");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(content) = std::fs::read_to_string(&log_path) {
            let lines: Vec<String> = content
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(ToString::to_string)
                .collect();
            if lines.len() >= expected_lines {
                return lines;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {expected_lines} mock smbd launch(es) in {}",
            log_path.display()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ---------------------------------------------------------------------------
// 1. Protected config dir rejection & parent dir veto hiding
// ---------------------------------------------------------------------------

#[test]
fn protected_config_dir_rejected_and_parent_dir_generates_veto_files() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("fg-config");
    let sub_inside_cfg = cfg_dir.join("nested");
    std::fs::create_dir_all(&sub_inside_cfg).unwrap();

    // ConfigStore::open registers `cfg_dir` in `fg_core::fsperm::protect`.
    let _store = ConfigStore::open(&cfg_dir).unwrap();

    // Direct config dir or subdirectory inside it MUST be rejected by validate_settings.
    let direct_cfg = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "alice".to_string(),
            password: "pw".to_string(),
            root: cfg_dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let probs = validate_settings(&direct_cfg, &[], true);
    assert!(
        probs.iter().any(|p| p.field == "users[0].root"),
        "expected protected config dir to be rejected: {probs:?}"
    );

    let nested_cfg = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "alice".to_string(),
            password: "pw".to_string(),
            mounts: vec![Mount {
                name: "secret".to_string(),
                path: sub_inside_cfg,
                read_only: true,
            }],
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    let probs = validate_settings(&nested_cfg, &[], true);
    assert!(
        probs.iter().any(|p| p.field == "users[0].mounts[0].path"),
        "expected nested protected config dir mount to be rejected: {probs:?}"
    );

    // Sharing the PARENT directory containing `cfg_dir` IS allowed, and `smb.conf`
    // MUST emit `veto files = /fg-config/` + `delete veto files = no` + `wide links = no`.
    let parent_shared = Settings {
        enable: true,
        users: vec![LocalUser {
            name: "alice".to_string(),
            password: "pw".to_string(),
            root: tmp.path().to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };
    assert!(validate_settings(&parent_shared, &[], true).is_empty());

    let resolved = resolve_accounts(&parent_shared, &[], true);
    let shares = build_shares(&resolved.accounts, std::slice::from_ref(&cfg_dir));
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].veto_files, vec!["fg-config".to_string()]);
    assert!(shares[0].follow_symlinks);
    assert!(!shares[0].wide_links);

    let conf = render_smb_conf(&parent_shared, &shares, &cfg_dir.join("smb")).unwrap();
    assert!(conf.contains("veto files = /fg-config/"));
    assert!(conf.contains("delete veto files = no"));
    assert!(conf.contains("follow symlinks = yes"));
    assert!(conf.contains("wide links = no"));
}

// ---------------------------------------------------------------------------
// 2. SMB compatibility & incompatible shared-user skipping
// ---------------------------------------------------------------------------

#[test]
fn incompatible_shared_users_skipped_with_warnings_local_wins() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let share_ok = tmp.path().join("ok");
    let share_local = tmp.path().join("local");
    std::fs::create_dir_all(&share_ok).unwrap();
    std::fs::create_dir_all(&share_local).unwrap();
    let _store = ConfigStore::open(&cfg_dir).unwrap();

    let settings = Settings {
        enable: true,
        shared_users: true,
        users: vec![LocalUser {
            name: "alice".to_string(),
            password: "local-password".to_string(),
            root: share_local.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };

    let shared_users = vec![
        // Shadowed by local "alice" (case-insensitive) -> local wins silently.
        SharedUser {
            name: "ALICE".to_string(),
            password: "shared-password".to_string(),
            root: share_ok.to_string_lossy().into_owned(),
            ..SharedUser::default()
        },
        // Bcrypt-only password -> skipped with warning.
        SharedUser {
            name: "bcrypt_user".to_string(),
            password: hash_password("pw123", 4).unwrap(),
            root: share_ok.to_string_lossy().into_owned(),
            ..SharedUser::default()
        },
        // Invalid SMB character in username -> skipped with warning.
        SharedUser {
            name: "bad?user".to_string(),
            password: "plain-pw".to_string(),
            root: share_ok.to_string_lossy().into_owned(),
            ..SharedUser::default()
        },
        // Protected config dir -> skipped with warning.
        SharedUser {
            name: "cfg_user".to_string(),
            password: "plain-pw".to_string(),
            root: cfg_dir.to_string_lossy().into_owned(),
            ..SharedUser::default()
        },
        // Valid shared user with multiple mounts.
        SharedUser {
            name: "bob".to_string(),
            password: "bob-plain-pw".to_string(),
            mounts: vec![
                Mount {
                    name: "docs".to_string(),
                    path: share_ok.clone(),
                    read_only: true,
                },
                Mount {
                    name: "drop".to_string(),
                    path: share_ok.clone(),
                    read_only: false,
                },
            ],
            ..SharedUser::default()
        },
    ];

    assert!(validate_settings(&settings, &shared_users, true).is_empty());
    let resolved = resolve_accounts(&settings, &shared_users, true);
    assert_eq!(resolved.accounts.len(), 2);
    assert_eq!(resolved.accounts[0].name, "alice");
    assert_eq!(resolved.accounts[0].password, "local-password");
    assert_eq!(resolved.accounts[1].name, "bob");

    let skipped_names: Vec<&str> = resolved
        .warnings
        .iter()
        .map(|w| w.username.as_str())
        .collect();
    assert_eq!(skipped_names, vec!["bcrypt_user", "bad?user", "cfg_user"]);

    let shares = build_shares(&resolved.accounts, &[]);
    assert_eq!(shares.len(), 3);
    let rendered = render_bundle(&settings, &shares, &cfg_dir.join("smb"), "WORKGROUP").unwrap();
    assert!(rendered.main_conf.contains("[alice]"));
    assert!(rendered.main_conf.contains("[docs]"));
    assert!(rendered.main_conf.contains("[drop]"));
    assert!(rendered.main_conf.contains("server min protocol = SMB2_02"));
    assert!(rendered.main_conf.contains("server max protocol = SMB3_11"));
    assert!(rendered.main_conf.contains("smb encrypt = desired"));
}

// ---------------------------------------------------------------------------
// 3. Supervised mock `smbd` lifecycle, selective password updates, OpenPorts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn supervised_mock_smbd_lifecycle_selective_pw_update_and_drain() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let share_a = tmp.path().join("share-a");
    let share_b = tmp.path().join("share-b");
    std::fs::create_dir_all(&share_a).unwrap();
    std::fs::create_dir_all(&share_b).unwrap();

    let store = ConfigStore::open(&cfg_dir).unwrap();
    let proc = Proc::open(&store, None).unwrap();
    let open_ports = OpenPorts::new();
    // Seed fileusers.json directly so `suser` retains a plaintext password
    // required by NTLM/Samba (FileUsersStore::save hashes passwords with bcrypt).
    store
        .save(
            FILEUSERS_CONFIG_NAME,
            &FileUsers {
                users: vec![SharedUser {
                    name: "suser".to_string(),
                    password: "shared-pw-1".to_string(),
                    root: share_b.to_string_lossy().into_owned(),
                    read_only: true,
                    mounts: Vec::new(),
                    remark: String::new(),
                }],
                self_service_password: true,
            },
        )
        .unwrap();
    let shared = make_shared_store(Arc::clone(&store), None);

    let synced: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let disconnected: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let synced_cb = Arc::clone(&synced);
    let disc_cb = Arc::clone(&disconnected);

    let mut deps = Deps::new(Arc::clone(&shared), Arc::clone(&proc));
    deps.open_ports = Some(Arc::clone(&open_ports));
    deps.password_sync = Some(Arc::new(move |user, pw, _conf| {
        synced_cb
            .lock()
            .unwrap()
            .push((user.to_string(), pw.to_string()));
        Ok(())
    }));
    deps.disconnect_user = Some(Arc::new(move |user, _conf| {
        disc_cb.lock().unwrap().push(user.to_string());
        Ok(())
    }));

    let module = Module::new(Arc::clone(&store), deps).unwrap();
    let rt = module.runtime();
    let mock_bin = mock_smbd_binary();

    let initial = Settings {
        enable: true,
        listen_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 4445,
        require_encryption: true,
        mdns: false,
        shared_users: true,
        smbd_path: Some(mock_bin.to_string_lossy().into_owned()),
        smbd_sha256: None,
        smbpasswd_path: None,
        users: vec![LocalUser {
            name: "alice".to_string(),
            password: "alice-pw-1".to_string(),
            root: share_a.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
    };

    let outcome = rt.apply(initial.clone()).await.expect("start mock smbd");
    assert_eq!(outcome, ApplyOutcome::Restarted);

    let launches = wait_for_launch_log(rt.data_dir(), 1).await;
    assert!(launches[0].contains("-F --no-process-group -s"));

    let st1 = rt.status();
    assert!(st1.running);
    let pid1 = st1.pid.expect("mock smbd pid");
    assert_eq!(st1.active_users, 2);
    assert_eq!(st1.active_shares, 2);
    assert!(st1.require_encryption);
    assert!(open_ports.is_open(Proto::Tcp, 4445));
    assert!(shared.services("suser").contains(&ServiceKind::Smb));

    // Verify generated smb.conf exists with 0600 permissions.
    let conf_path = rt.data_dir().join(limits::SMB_CONF_FILENAME);
    let conf_text = std::fs::read_to_string(&conf_path).unwrap();
    assert!(conf_text.contains("smb encrypt = required"));
    assert!(conf_text.contains("smb ports = 4445"));
    assert!(conf_text.contains("interfaces = 127.0.0.1"));
    assert!(conf_text.contains("bind interfaces only = yes"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&conf_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 1) Password-only change on local user -> NO restart, same PID, selective sync + disconnect!
    synced.lock().unwrap().clear();
    disconnected.lock().unwrap().clear();
    let mut pw_only = initial.clone();
    pw_only.users[0].password = "alice-pw-2".to_string();
    let outcome = rt.apply(pw_only.clone()).await.expect("pw only update");
    assert_eq!(
        outcome,
        ApplyOutcome::UpdatedPasswords(vec!["alice".to_string()])
    );
    assert_eq!(
        rt.status().pid,
        Some(pid1),
        "smbd must NOT restart on password-only change"
    );
    assert_eq!(
        *synced.lock().unwrap(),
        vec![("alice".to_string(), "alice-pw-2".to_string())]
    );
    assert_eq!(*disconnected.lock().unwrap(), vec!["alice".to_string()]);

    // 2) Shared-user password-only change (e.g. self-service password change) -> NO restart!
    synced.lock().unwrap().clear();
    disconnected.lock().unwrap().clear();
    let prev_shared = vec![SharedUser {
        name: "suser".to_string(),
        password: "shared-pw-1".to_string(),
        root: share_b.to_string_lossy().into_owned(),
        read_only: true,
        ..SharedUser::default()
    }];
    let next_shared = vec![SharedUser {
        name: "suser".to_string(),
        password: "shared-pw-2".to_string(),
        root: share_b.to_string_lossy().into_owned(),
        read_only: true,
        ..SharedUser::default()
    }];
    let action = rt
        .on_shared_users_changed(&prev_shared, &next_shared)
        .await
        .expect("shared pw change");
    assert_eq!(
        action,
        SharedUsersAction::UpdatedPasswords(vec!["suser".to_string()])
    );
    assert_eq!(rt.status().pid, Some(pid1));
    assert_eq!(
        *synced.lock().unwrap(),
        vec![("suser".to_string(), "shared-pw-2".to_string())]
    );
    assert_eq!(*disconnected.lock().unwrap(), vec!["suser".to_string()]);

    // 3) Structural change (port + encryption) -> restarts smbd with new PID and updates OpenPorts.
    let mut structural = pw_only.clone();
    structural.port = 5445;
    structural.require_encryption = false;
    let outcome = rt.apply(structural).await.expect("structural restart");
    assert_eq!(outcome, ApplyOutcome::Restarted);

    let launches = wait_for_launch_log(rt.data_dir(), 2).await;
    assert_eq!(launches.len(), 2);
    let pid2 = rt.status().pid.expect("restarted pid");
    assert_ne!(pid1, pid2);
    assert!(!open_ports.is_open(Proto::Tcp, 4445));
    assert!(open_ports.is_open(Proto::Tcp, 5445));

    // 4) Graceful stop via Module::run drain channel cleans up process & OpenPorts.
    let (drain_tx, drain_rx) = watch::channel(false);
    let run_handle = tokio::spawn(module.run(drain_rx));
    tokio::time::sleep(Duration::from_millis(80)).await;
    drain_tx.send(true).unwrap();
    run_handle.await.unwrap().expect("module drain ok");

    assert!(!rt.status().running);
    assert!(!open_ports.is_open(Proto::Tcp, 5445));
}

// ---------------------------------------------------------------------------
// 4. Shared Throttle & FailureReporter (`fileauth.failed` with service="smb")
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_failure_throttle_and_event_bus_reporting() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
    let proc = Proc::open(&store, None).unwrap();
    let bus = EventBus::new(16);
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel();
    let _sub = bus
        .subscribe(move |ev| {
            let tx = ev_tx.clone();
            async move {
                let _ = tx.send(ev);
            }
        })
        .expect("subscribe");
    let shared = make_shared_store(Arc::clone(&store), Some(bus));
    let deps = Deps::new(shared, proc);
    let module = Module::new(store, deps).unwrap();
    let rt = module.runtime();

    let attacker_v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 0xbbbb, 0, 0, 0, 1));
    let attacker_v6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 0xbbbb, 0, 0, 0, 99));

    for i in 0..9 {
        assert!(rt.allows_auth(attacker_v6_a));
        assert!(!rt.record_auth_failure(attacker_v6_a, Some(&format!("user{i}"))));
    }
    // 10th failure from another host in the SAME /64 triggers throttling.
    assert!(rt.record_auth_failure(attacker_v6_b, Some("admin")));
    assert!(!rt.allows_auth(attacker_v6_a));
    assert!(!rt.allows_auth(attacker_v6_b));

    let ev = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .expect("timed out waiting for event")
        .expect("expected fileauth.failed event");
    assert_eq!(ev.kind, Kind::FileAuthFailed);
    assert_eq!(ev.module, "smb");
    assert!(ev.fields.iter().any(|(k, v)| *k == "service" && v == "smb"));
}

// ---------------------------------------------------------------------------
// 5. mDNS packet encoding & graceful responder degradation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mdns_packets_and_graceful_responder_lifecycle() {
    let cfg = MdnsConfig::new(
        "FerrumGate",
        "fg-nas",
        445,
        vec![Ipv4Addr::new(10, 0, 0, 5)],
        vec![Ipv6Addr::LOCALHOST],
    );
    let announce = encode_announcement(&cfg).unwrap();
    let goodbye = encode_goodbye(&cfg).unwrap();
    assert_eq!(announce.len(), goodbye.len());
    assert_ne!(announce, goodbye);

    // Starting MdnsResponder must NEVER panic or block even if multicast bind
    // is denied by the sandbox.
    let cancel = CancellationToken::new();
    let responder = MdnsResponder::start(cfg, cancel);
    if !responder.is_active() {
        assert!(responder.error().is_some());
    }
    responder.stop().await;
}

// ---------------------------------------------------------------------------
// 6. Axum Management API over `tokio::io::duplex` + `TowerToHyperService`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn smb_management_routes_over_duplex_full_workflow() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let share_dir = tmp.path().join("share");
    let shared_dir = tmp.path().join("shared-dir");
    std::fs::create_dir_all(&share_dir).unwrap();
    std::fs::create_dir_all(&shared_dir).unwrap();

    let store = ConfigStore::open(&cfg_dir).unwrap();
    let proc = Proc::open(&store, None).unwrap();
    let open_ports = OpenPorts::new();

    // Populate one SMB-compatible plaintext shared user and one bcrypt-only shared user.
    store
        .save(
            FILEUSERS_CONFIG_NAME,
            &FileUsers {
                users: vec![
                    SharedUser {
                        name: "s_plain".to_string(),
                        password: "shared-plain-pw".to_string(),
                        root: shared_dir.to_string_lossy().into_owned(),
                        read_only: true,
                        ..SharedUser::default()
                    },
                    SharedUser {
                        name: "s_hashed".to_string(),
                        password: hash_password("hashed-pw", 4).unwrap(),
                        root: shared_dir.to_string_lossy().into_owned(),
                        ..SharedUser::default()
                    },
                ],
                self_service_password: false,
            },
        )
        .unwrap();
    let shared = make_shared_store(Arc::clone(&store), None);

    let mut deps = Deps::new(Arc::clone(&shared), Arc::clone(&proc));
    deps.open_ports = Some(Arc::clone(&open_ports));
    deps.host_hint = Some("192.168.10.2".to_string());
    deps.password_sync = Some(Arc::new(|_, _, _| Ok(())));
    deps.disconnect_user = Some(Arc::new(|_, _| Ok(())));

    let module = Module::new(Arc::clone(&store), deps).unwrap();
    let router = module.mount(Router::new());
    let mock_bin = mock_smbd_binary();

    // Initial GET /api/smb/settings -> disabled default port 445.
    let (status, body) = send_http(&router, Method::GET, "/api/smb/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enable"], json!(false));
    assert_eq!(body["port"], json!(445));
    assert_eq!(body["status"]["running"], json!(false));

    // Reject unknown field (deny_unknown_fields).
    let (status, _) = send_http(
        &router,
        Method::PUT,
        "/api/smb/settings",
        Some(serde_json::to_vec(&json!({ "bogusField": 1 })).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Reject enabling with zero users.
    let (status, body) = send_http(
        &router,
        Method::PUT,
        "/api/smb/settings",
        Some(serde_json::to_vec(&json!({ "enable": true, "port": 4445 })).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["field"] == "users")
    );

    // Reject protected config dir as root.
    let (status, body) = send_http(
        &router,
        Method::PUT,
        "/api/smb/settings",
        Some(
            serde_json::to_vec(&json!({
                "enable": true,
                "port": 4445,
                "users": [{
                    "name": "alice",
                    "password": "secret",
                    "root": cfg_dir.to_string_lossy()
                }]
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["field"] == "users[0].root")
    );

    // Reject bcrypt hash as local SMB password.
    let (status, body) = send_http(
        &router,
        Method::PUT,
        "/api/smb/settings",
        Some(
            serde_json::to_vec(&json!({
                "enable": true,
                "port": 4445,
                "users": [{
                    "name": "alice",
                    "password": hash_password("secret", 4).unwrap(),
                    "root": share_dir.to_string_lossy()
                }]
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["field"] == "users[0].password")
    );

    // Save valid settings with local user + sharedUsers=true + mock smbd.
    let valid_payload = json!({
        "enable": true,
        "listenIp": "",
        "port": 4445,
        "requireEncryption": true,
        "mdns": false,
        "sharedUsers": true,
        "smbdPath": mock_bin.to_string_lossy(),
        "users": [{
            "name": "alice",
            "password": "alice-plaintext",
            "root": share_dir.to_string_lossy(),
            "readOnly": false
        }]
    });
    let mut pinned_payload = valid_payload.clone();
    pinned_payload["smbdSha256"] = json!("00".repeat(32));
    let (status, body) = send_http(
        &router,
        Method::PUT,
        "/api/smb/settings",
        Some(serde_json::to_vec(&pinned_payload).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "smbdSha256 requires startup-managed SMB");

    let (status, body) = send_http(
        &router,
        Method::PUT,
        "/api/smb/settings",
        Some(serde_json::to_vec(&valid_payload).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "put_settings failed: {body}");
    assert_eq!(body["ok"], json!(true));
    // Warnings report both port != 445 for Windows AND skipped bcrypt shared user `s_hashed`.
    let skipped = body["skippedSharedUsers"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["username"], json!("s_hashed"));
    assert!(
        body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("445"))
    );

    // GET /api/smb/settings returns masked password `********`.
    let (status, body) = send_http(&router, Method::GET, "/api/smb/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["users"][0]["password"], json!(PASSWORD_MASK));
    assert_eq!(body["status"]["running"], json!(true));
    let pid_before = body["status"]["pid"].as_u64().expect("pid running");

    // GET /api/smb/settings/secrets returns unmasked plaintext password (`hashed: false`).
    let (status, body) = send_http(&router, Method::GET, "/api/smb/settings/secrets", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["users"][0]["name"], json!("alice"));
    assert_eq!(body["users"][0]["password"], json!("alice-plaintext"));
    assert_eq!(body["users"][0]["hashed"], json!(false));

    // Re-saving with masked `********` preserves plaintext and does NOT restart smbd!
    let masked_resave = json!({
        "enable": true,
        "listenIp": "",
        "port": 4445,
        "requireEncryption": true,
        "mdns": false,
        "sharedUsers": true,
        "smbdPath": mock_bin.to_string_lossy(),
        "users": [{
            "name": "alice",
            "password": PASSWORD_MASK,
            "root": share_dir.to_string_lossy(),
            "readOnly": false
        }]
    });
    let (status, _) = send_http(
        &router,
        Method::PUT,
        "/api/smb/settings",
        Some(serde_json::to_vec(&masked_resave).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, secrets) =
        send_http(&router, Method::GET, "/api/smb/settings/secrets", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(secrets["users"][0]["password"], json!("alice-plaintext"));

    let (status, st) = send_http(&router, Method::GET, "/api/smb/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(st["pid"].as_u64(), Some(pid_before));
    assert_eq!(st["activeUsers"], json!(2));
    assert_eq!(st["activeShares"], json!(2));

    // GET /api/smb/shares returns both alice (local) and s_plain (shared) with platform addresses.
    let (status, shares_resp) = send_http(&router, Method::GET, "/api/smb/shares", None).await;
    assert_eq!(status, StatusCode::OK);
    let shares_arr = shares_resp["shares"].as_array().unwrap();
    assert_eq!(shares_arr.len(), 2);
    assert_eq!(shares_arr[0]["shareName"], json!("alice"));
    assert_eq!(
        shares_arr[0]["addresses"]["macos"],
        json!("smb://192.168.10.2:4445/alice")
    );
    assert_eq!(
        shares_arr[0]["addresses"]["windows"],
        json!(r"\\192.168.10.2\alice")
    );
    assert!(shares_arr[0]["addresses"]["windowsPortWarning"].is_string());
    assert_eq!(shares_arr[1]["shareName"], json!("s_plain"));
    assert_eq!(shares_arr[1]["readOnly"], json!(true));

    // POST /api/smb/restart restarts supervised mock smbd with a fresh PID.
    let (status, body) = send_http(&router, Method::POST, "/api/smb/restart", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], json!(true));

    let (status, st_after) = send_http(&router, Method::GET, "/api/smb/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(st_after["running"], json!(true));
    assert_ne!(st_after["pid"].as_u64(), Some(pid_before));

    // Clean up supervised process.
    module.runtime().stop().await;
    assert!(!open_ports.is_open(Proto::Tcp, 4445));
}

// ---------------------------------------------------------------------------
// 7. Missing explicit `smbdPath` reports status error without registering ports
// ---------------------------------------------------------------------------

#[tokio::test]
async fn missing_smbd_binary_reports_error_and_leaves_ports_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let share_dir = tmp.path().join("share");
    std::fs::create_dir_all(&share_dir).unwrap();

    let store = ConfigStore::open(&cfg_dir).unwrap();
    let proc = Proc::open(&store, None).unwrap();
    let open_ports = OpenPorts::new();
    let shared = make_shared_store(Arc::clone(&store), None);

    let mut deps = Deps::new(shared, proc);
    deps.open_ports = Some(Arc::clone(&open_ports));
    let module = Module::new(store, deps).unwrap();
    let rt = module.runtime();

    let bad = Settings {
        enable: true,
        port: 4445,
        smbd_path: Some("/definitely/nonexistent/smbd-bin".to_string()),
        users: vec![LocalUser {
            name: "alice".to_string(),
            password: "plain".to_string(),
            root: share_dir.to_string_lossy().into_owned(),
            ..LocalUser::default()
        }],
        ..Settings::default()
    };

    let err = rt.apply(bad).await.expect_err("missing smbd must fail");
    assert!(err.to_string().contains("smbdPath"));
    let st = rt.status();
    assert!(!st.running);
    assert!(st.last_error.is_some());
    assert!(!open_ports.is_open(Proto::Tcp, 4445));
}

// ---------------------------------------------------------------------------
// 8. Colliding multi-mount share names across users emit per-user `0600` confs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn colliding_mount_names_generate_per_user_0600_includes() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let dir_a = tmp.path().join("alice-docs");
    let dir_b = tmp.path().join("bob-docs");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let store = ConfigStore::open(&cfg_dir).unwrap();
    let proc = Proc::open(&store, None).unwrap();
    let shared = make_shared_store(Arc::clone(&store), None);

    let mut deps = Deps::new(shared, proc);
    deps.password_sync = Some(Arc::new(|_, _, _| Ok(())));
    deps.disconnect_user = Some(Arc::new(|_, _| Ok(())));
    let module = Module::new(store, deps).unwrap();
    let rt = module.runtime();

    let settings = Settings {
        enable: true,
        port: 4445,
        smbd_path: Some(mock_smbd_binary().to_string_lossy().into_owned()),
        users: vec![
            LocalUser {
                name: "Alice".to_string(),
                password: "pw1".to_string(),
                mounts: vec![Mount {
                    name: "docs".to_string(),
                    path: dir_a.clone(),
                    read_only: true,
                }],
                ..LocalUser::default()
            },
            LocalUser {
                name: "Bob".to_string(),
                password: "pw2".to_string(),
                mounts: vec![Mount {
                    name: "docs".to_string(),
                    path: dir_b.clone(),
                    read_only: false,
                }],
                ..LocalUser::default()
            },
        ],
        ..Settings::default()
    };

    rt.apply(settings)
        .await
        .expect("start with colliding mounts");
    let data_dir = rt.data_dir();
    let main_conf = std::fs::read_to_string(data_dir.join(limits::SMB_CONF_FILENAME)).unwrap();
    assert!(main_conf.contains("include ="));
    assert!(main_conf.contains("/users/%U.conf"));

    let alice_conf = std::fs::read_to_string(data_dir.join("users/alice.conf")).unwrap();
    let bob_conf = std::fs::read_to_string(data_dir.join("users/bob.conf")).unwrap();
    assert!(alice_conf.contains("[docs]"));
    assert!(alice_conf.contains(&dir_a.to_string_lossy().into_owned()));
    assert!(alice_conf.contains("read only = yes"));
    assert!(bob_conf.contains("[docs]"));
    assert!(bob_conf.contains(&dir_b.to_string_lossy().into_owned()));
    assert!(bob_conf.contains("read only = no"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in ["smb.conf", "users/alice.conf", "users/bob.conf"] {
            let mode = std::fs::metadata(data_dir.join(rel))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{rel} must be 0600");
        }
    }

    rt.stop().await;
}
