//! Comprehensive integration tests for WP-70 (`fg-backup`).
//!
//! All HTTP route tests execute against the real Axum `Router` over in-memory
//! `tokio::io::duplex` + `hyper_util::service::TowerToHyperService` (no OS sockets).

use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use axum::Router;
use fg_backup::{
    BackupEntry, BackupManager, BackupTarget, BackupTrigger, Deps, KdfParams, MAGIC, Module,
    RestoreError, RestoreOptions, Settings, crypto, limits, unpack_and_validate,
};
use fg_config::ConfigStore;
use fg_core::{
    events::{Event, EventBus, Kind},
    module::Module as CoreModule,
};
use fg_storage::{FileConfig as StorageFileConfig, Mount, MountKind, StorageManager};
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    header::{CONTENT_DISPOSITION, CONTENT_TYPE},
    server::conn::http1 as server_http1,
};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde_json::{Value, json};
use time::{
    Date, Month, OffsetDateTime, Time, ext::NumericalDuration,
    format_description::well_known::Rfc3339,
};
use tokio::sync::{mpsc, watch};
use zip::{ZipWriter, write::SimpleFileOptions};

// ---------------------------------------------------------------------------
// Helpers: deterministic clock + in-memory HTTP client over tokio::io::duplex
// ---------------------------------------------------------------------------

struct StepClock {
    now: Mutex<OffsetDateTime>,
}

impl StepClock {
    fn new(start: OffsetDateTime) -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(start),
        })
    }

    fn set(&self, dt: OffsetDateTime) {
        *self.now.lock().unwrap() = dt;
    }

    fn advance_secs(&self, secs: i64) {
        let mut guard = self.now.lock().unwrap();
        *guard += secs.seconds();
    }

    fn as_fn(self: &Arc<Self>) -> fg_backup::ClockFn {
        let me = Arc::clone(self);
        Arc::new(move || *me.now.lock().unwrap())
    }
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::new_utc(
        Date::from_calendar_date(2026, Month::November, 29).unwrap(),
        Time::from_hms(3, 0, 0).unwrap(),
    )
}

fn fast_kdf() -> KdfParams {
    KdfParams {
        log_n: 10,
        r: 8,
        p: 1,
        salt_len: 16,
    }
}

/// Sends a single HTTP/1.1 request to an Axum `Router` over an in-memory `tokio::io::duplex`
/// stream via `TowerToHyperService`, returning `(StatusCode, HeaderMap, Bytes)`.
async fn send_duplex(
    router: &Router,
    req: Request<Full<Bytes>>,
) -> (StatusCode, hyper::HeaderMap, Bytes) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let svc = TowerToHyperService::new(router.clone());

    let server_task = tokio::spawn(async move {
        let _ = server_http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), svc)
            .await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("duplex HTTP/1.1 handshake");

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.expect("send duplex request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();

    drop(sender);
    let _ = conn_task.await;
    let _ = server_task.await;

    (status, headers, body)
}

async fn send_json_duplex(
    router: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let bytes = if let Some(v) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        Bytes::from(v.to_string())
    } else {
        Bytes::new()
    };
    let req = builder.body(Full::new(bytes)).unwrap();
    let (status, _, raw) = send_duplex(router, req).await;
    let val: Value = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&raw) }));
    (status, val)
}

fn seed_config_dir(store: &ConfigStore) {
    store
        .write_raw("ferrumgate", br#"{"listenPort":8080,"site":"alpha"}"#)
        .unwrap();
    store
        .write_raw("account", br#"{"admin":"root","hash":"$2b$10$orig"}"#)
        .unwrap();
    store
        .write_raw("tokens", br#"{"tokens":["tok-orig-1"]}"#)
        .unwrap();
    store
        .write_raw("webservice", br#"{"rules":[{"host":"a.example"}]}"#)
        .unwrap();
}

#[tokio::test]
async fn admitted_manual_backup_owns_execution_without_a_waiter() {
    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    seed_config_dir(&store);
    let manager = Arc::new(
        BackupManager::load(
            store,
            Deps {
                clock: Some(StepClock::new(fixed_time()).as_fn()),
                ..Deps::default()
            },
        )
        .unwrap(),
    );

    // On this single-threaded runtime the spawned task has not attempted I/O yet.
    let admitted = manager.start_manual_backup().unwrap();
    let observed = manager.status();
    assert!(observed.running);
    assert_eq!(observed.active_run, Some(admitted.clone()));
    assert!(matches!(
        manager.start_manual_backup(),
        Err(fg_backup::ManagerError::Conflict(_))
    ));

    let result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = manager.status();
            if !status.running {
                assert!(status.active_run.is_none());
                break status.last_run.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(result.run_id.as_deref(), Some(admitted.run_id.as_str()));
    assert_eq!(result.started_at, admitted.started_at);
    assert_eq!(result.trigger, admitted.trigger);
    assert!(result.ok);
    assert_eq!(manager.list_backups().await.unwrap().len(), 1);

    manager.cancellation_token().cancel();
    assert!(matches!(
        manager.start_manual_backup(),
        Err(fg_backup::ManagerError::Conflict(_))
    ));
    assert_eq!(manager.status().last_run, Some(result));
}

#[tokio::test]
async fn recent_backup_runs_keep_distinct_outcomes_within_the_history_limit() {
    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    seed_config_dir(&store);
    let manager = BackupManager::load(
        store.clone(),
        Deps {
            clock: Some(StepClock::new(fixed_time()).as_fn()),
            ..Deps::default()
        },
    )
    .unwrap();
    assert!(manager.status().recent_runs.is_empty());

    let first = manager.run_backup_now().await.unwrap();
    // The frozen clock forces the same archive name. The original stays published.
    assert!(manager.run_backup(BackupTrigger::Scheduled).await.is_err());
    let status = manager.status();
    assert_eq!(status.recent_runs.len(), 2);
    assert_eq!(status.recent_runs[1], first);
    let failed = &status.recent_runs[0];
    assert_eq!(failed.run_id, status.last_run.unwrap().run_id);
    assert_ne!(failed.run_id, first.run_id);
    assert_eq!(failed.started_at, first.started_at);
    assert_eq!(failed.trigger, BackupTrigger::Scheduled);
    assert!(!failed.ok);
    assert!(failed.entry.is_none());
    assert_eq!(failed.error.as_deref(), Some("backup failed"));

    for _ in 0..limits::MAX_RECENT_RUNS - 1 {
        assert!(manager.run_backup_now().await.is_err());
    }
    let status = manager.status();
    assert_eq!(status.recent_runs.len(), limits::MAX_RECENT_RUNS);
    assert_eq!(status.recent_runs.last(), Some(failed));
    assert_eq!(
        status.recent_runs[0].run_id,
        status.last_run.unwrap().run_id
    );
    assert!(
        status
            .recent_runs
            .iter()
            .all(|run| run.run_id != first.run_id)
    );

    let reloaded = BackupManager::load(store, Deps::default()).unwrap();
    #[cfg(unix)]
    {
        let restored = reloaded.status();
        assert!(!restored.running);
        assert!(restored.active_run.is_none());
        assert_eq!(restored.last_run, status.recent_runs.first().cloned());
        assert_eq!(restored.recent_runs, status.recent_runs);
    }
    #[cfg(not(unix))]
    assert!(reloaded.status().recent_runs.is_empty());
    assert_eq!(reloaded.list_backups().await.unwrap().len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn a_failed_history_checkpoint_keeps_the_archive_and_retries_in_memory_outcomes() {
    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    seed_config_dir(&store);
    let clock = StepClock::new(fixed_time());
    let manager = BackupManager::load(
        store.clone(),
        Deps {
            clock: Some(clock.as_fn()),
            ..Deps::default()
        },
    )
    .unwrap();
    let state = directory.path().join("backup_runs.state");
    fs::create_dir(&state).unwrap();

    let first = manager.run_backup_now().await.unwrap();
    let entry = first.entry.as_ref().unwrap();
    let bytes = fs::read(directory.path().join("backups").join(&entry.name)).unwrap();
    unpack_and_validate(&bytes).unwrap();
    assert_eq!(
        manager.status().recent_runs.as_slice(),
        std::slice::from_ref(&first)
    );
    assert!(state.is_dir());
    assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".backup_runs.state.")
    }));

    fs::remove_dir(&state).unwrap();
    clock.advance_secs(1);
    let second = manager.run_backup_now().await.unwrap();
    drop(manager);
    let restarted = BackupManager::load(store, Deps::default()).unwrap();
    assert_eq!(restarted.status().recent_runs, [second, first]);
    assert_eq!(restarted.list_backups().await.unwrap().len(), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn backup_history_ignores_a_symlink_to_valid_external_state() {
    let directory = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(directory.path()).unwrap();
    seed_config_dir(&store);
    let manager = BackupManager::load(store.clone(), Deps::default()).unwrap();
    manager.run_backup_now().await.unwrap();
    drop(manager);

    let state = directory.path().join("backup_runs.state");
    let external = tempfile::tempdir().unwrap();
    let target = external.path().join("run-history");
    fs::rename(&state, &target).unwrap();
    std::os::unix::fs::symlink(&target, state).unwrap();
    let restarted = BackupManager::load(store, Deps::default()).unwrap();
    assert!(restarted.status().recent_runs.is_empty());
    assert_eq!(restarted.list_backups().await.unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// 1. Plain & encrypted backup roundtrip + exclusion of non-config artifacts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plain_and_encrypted_backup_roundtrip_excludes_runtime_artifacts() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(tmp.path()).unwrap();
    seed_config_dir(&store);

    // Populate artifacts that MUST NOT appear in backups.
    fs::write(store.dir().join("audit.log"), "secret audit line\n").unwrap();
    fs::write(store.dir().join("pending-confirm.state"), r#"{"id":"1"}"#).unwrap();
    fs::write(store.dir().join("rollback-request.state"), r#"{"id":"2"}"#).unwrap();
    for dir_name in ["logs", "visitors", "history", "backups", "bin"] {
        let sub = store.dir().join(dir_name);
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("noise.json"), r#"{"ignore":true}"#).unwrap();
    }

    #[cfg(unix)]
    {
        let external = tempfile::tempdir().unwrap();
        let outside = external.path().join("secret.json");
        fs::write(&outside, r#"{"leaked":true}"#).unwrap();
        std::os::unix::fs::symlink(&outside, store.dir().join("escaped.json")).unwrap();
    }

    let clock = StepClock::new(fixed_time());
    let mgr = BackupManager::load(
        Arc::clone(&store),
        Deps {
            clock: Some(clock.as_fn()),
            // Use default strong scrypt N=32768 here to verify production crypto end-to-end!
            ..Default::default()
        },
    )
    .unwrap();

    // Plain backup.
    let plain_res = mgr.run_backup_now().await.unwrap();
    assert!(plain_res.ok);
    let plain_entry = plain_res.entry.unwrap();
    assert!(!plain_entry.encrypted);
    assert!(plain_entry.name.ends_with(".zip"));

    let plain_bytes = mgr.read_backup(&plain_entry.name).await.unwrap();
    assert!(!crypto::is_encrypted(&plain_bytes));
    let extracted = unpack_and_validate(&plain_bytes).unwrap();
    let names: Vec<&str> = extracted.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "account.json",
            "ferrumgate.json",
            "tokens.json",
            "webservice.json",
        ]
    );
    assert!(extracted.manifest.is_some());

    // Encrypted backup with strong scrypt + AES-256-GCM ("FGBK\x01").
    clock.advance_secs(10);
    mgr.update_settings(Settings {
        encrypt: true,
        password: "vault-passphrase-2026".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    let enc_res = mgr.run_backup_now().await.unwrap();
    assert!(enc_res.ok);
    let enc_entry = enc_res.entry.unwrap();
    assert!(enc_entry.encrypted);
    assert!(enc_entry.name.ends_with(".zip.enc"));

    let enc_bytes = mgr.read_backup(&enc_entry.name).await.unwrap();
    assert!(enc_bytes.starts_with(MAGIC));
    assert!(crypto::is_encrypted(&enc_bytes));

    // Decrypting with right password recovers exact zip entries.
    let decrypted_zip = crypto::decrypt(&enc_bytes, "vault-passphrase-2026").unwrap();
    let extracted_enc = unpack_and_validate(&decrypted_zip).unwrap();
    assert_eq!(extracted_enc.entries.len(), 5); // includes backup.json now saved by update_settings

    // Wrong password & tampered ciphertext rejected cleanly.
    assert_eq!(
        crypto::decrypt(&enc_bytes, "wrong-password"),
        Err(crypto::CryptoError::DecryptionFailed)
    );
    let mut tampered = enc_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert_eq!(
        crypto::decrypt(&tampered, "vault-passphrase-2026"),
        Err(crypto::CryptoError::DecryptionFailed)
    );
}

// ---------------------------------------------------------------------------
// 2. Hardened restore: reject zip-slip / symlink / bad JSON / bad password BEFORE touching disk
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_rejects_malicious_and_invalid_archives_before_touching_config_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(tmp.path()).unwrap();
    seed_config_dir(&store);

    let clock = StepClock::new(fixed_time());
    let mgr = BackupManager::load(
        Arc::clone(&store),
        Deps {
            clock: Some(clock.as_fn()),
            kdf_params: Some(fast_kdf()),
            ..Default::default()
        },
    )
    .unwrap();

    let orig_fg = store.load_raw("ferrumgate").unwrap().unwrap();

    // Case A: zip-slip traversal (../evil.json).
    let mut zip_slip = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut zip_slip);
        w.start_file("ferrumgate.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(br#"{"pwned":true}"#).unwrap();
        w.start_file("../escape.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"{}").unwrap();
        w.finish().unwrap();
    }
    assert!(
        mgr.restore_from_bytes(zip_slip.into_inner(), RestoreOptions::default())
            .await
            .is_err()
    );

    // Case B: symlink entry inside archive.
    let mut zip_sym = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut zip_sym);
        w.start_file("ferrumgate.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(br#"{"pwned":true}"#).unwrap();
        w.add_symlink("sym.json", "/etc/passwd", SimpleFileOptions::default())
            .unwrap();
        w.finish().unwrap();
    }
    assert!(
        mgr.restore_from_bytes(zip_sym.into_inner(), RestoreOptions::default())
            .await
            .is_err()
    );

    // Case C: invalid JSON entry.
    let mut zip_bad_json = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut zip_bad_json);
        w.start_file("ferrumgate.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(br#"{"good":1}"#).unwrap();
        w.start_file("broken.json", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"{invalid").unwrap();
        w.finish().unwrap();
    }
    assert!(
        mgr.restore_from_bytes(zip_bad_json.into_inner(), RestoreOptions::default())
            .await
            .is_err()
    );

    // Case D: encrypted backup with missing or wrong password.
    let good_zip = fg_backup::pack_config_dir(store.dir(), fixed_time()).unwrap();
    let enc = crypto::encrypt_with_params(&good_zip, "secret123", fast_kdf()).unwrap();
    let missing_pw_err = mgr
        .restore_from_bytes(enc.clone(), RestoreOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(
        missing_pw_err,
        fg_backup::ManagerError::Restore(RestoreError::PasswordRequired)
    ));
    let wrong_pw_err = mgr
        .restore_from_bytes(
            enc,
            RestoreOptions {
                password: Some("nope".into()),
                keep_account: true,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        wrong_pw_err,
        fg_backup::ManagerError::Restore(RestoreError::DecryptionFailed(_))
    ));

    // Live config is untouched AND no pre-restore snapshot dir was created!
    assert_eq!(store.load_raw("ferrumgate").unwrap().unwrap(), orig_fg);
    let snap_dirs: Vec<_> = fs::read_dir(store.dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("backup-"))
        .collect();
    assert!(
        snap_dirs.is_empty(),
        "failed restore must not create snapshot dirs"
    );
}

// ---------------------------------------------------------------------------
// 3. Restore snapshot, keep_account true vs false, and WP-04 pending-confirm discard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_creates_snapshot_honors_keep_account_and_discards_pending_confirm() {
    // Prepare source backup from machine A.
    let src_tmp = tempfile::tempdir().unwrap();
    let src_store = ConfigStore::open(src_tmp.path()).unwrap();
    src_store
        .write_raw("ferrumgate", br#"{"listenPort":9443,"site":"from-backup"}"#)
        .unwrap();
    src_store
        .write_raw(
            "account",
            br#"{"admin":"backup-admin","hash":"$2b$10$bak"}"#,
        )
        .unwrap();
    src_store
        .write_raw("tokens", br#"{"tokens":["tok-from-backup"]}"#)
        .unwrap();
    src_store
        .write_raw("webservice", br#"{"rules":[{"host":"restored.example"}]}"#)
        .unwrap();

    let backup_zip = fg_backup::pack_config_dir(src_store.dir(), fixed_time()).unwrap();
    let encrypted_backup =
        crypto::encrypt_with_params(&backup_zip, "restore-secret", fast_kdf()).unwrap();

    // Target machine B with distinct live configs and a pending confirmation.
    let dst_tmp = tempfile::tempdir().unwrap();
    let dst_store = ConfigStore::open(dst_tmp.path()).unwrap();
    seed_config_dir(&dst_store);
    fs::create_dir_all(dst_store.dir().join("history")).unwrap();
    fs::write(dst_store.dir().join("history/old.json"), "{}").unwrap();

    fg_config::confirm::begin(
        dst_store.dir(),
        BTreeMap::from([("ferrumgate".to_string(), Some("{}".to_string()))]),
        Duration::from_secs(90),
        SystemTime::now(),
    )
    .unwrap();
    assert!(fg_config::confirm::read_state(dst_store.dir()).is_some());

    let discard_hits = Arc::new(AtomicUsize::new(0));
    let discard_hits_cb = Arc::clone(&discard_hits);
    let clock = StepClock::new(fixed_time());
    let mgr = BackupManager::load(
        Arc::clone(&dst_store),
        Deps {
            clock: Some(clock.as_fn()),
            kdf_params: Some(fast_kdf()),
            discard_pending_confirm: Some(Arc::new(move || {
                discard_hits_cb.fetch_add(1, Ordering::SeqCst);
            })),
            ..Default::default()
        },
    )
    .unwrap();

    // Restore #1: default keep_account = true preserves account.json & tokens.json.
    let report1 = mgr
        .restore_from_bytes(
            encrypted_backup.clone(),
            RestoreOptions {
                password: Some("restore-secret".into()),
                keep_account: true,
            },
        )
        .await
        .unwrap();

    assert_eq!(report1.snapshot_dir, "backup-20261129-030000");
    assert!(!report1.account_restored);
    assert!(report1.pending_confirm_discarded);
    assert_eq!(discard_hits.load(Ordering::SeqCst), 1);
    assert!(fg_config::confirm::read_state(dst_store.dir()).is_none());
    assert!(
        report1
            .preserved_files
            .contains(&"account.json".to_string())
    );
    assert!(report1.preserved_files.contains(&"tokens.json".to_string()));

    // Verify pre-restore snapshot directory contains original live top-level *.json only.
    let snap_path = dst_store.dir().join(&report1.snapshot_dir);
    assert!(snap_path.is_dir());
    assert!(snap_path.join("ferrumgate.json").is_file());
    assert!(snap_path.join("account.json").is_file());
    assert!(!snap_path.join("history").exists());
    assert_eq!(
        fs::read_to_string(snap_path.join("ferrumgate.json")).unwrap(),
        r#"{"listenPort":8080,"site":"alpha"}"#
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&snap_path).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(snap_path.join("account.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    // Live ferrumgate.json & webservice.json restored, while account.json & tokens.json preserved!
    assert_eq!(
        String::from_utf8(dst_store.load_raw("ferrumgate").unwrap().unwrap()).unwrap(),
        r#"{"listenPort":9443,"site":"from-backup"}"#
    );
    assert_eq!(
        String::from_utf8(dst_store.load_raw("account").unwrap().unwrap()).unwrap(),
        r#"{"admin":"root","hash":"$2b$10$orig"}"#
    );
    assert_eq!(
        String::from_utf8(dst_store.load_raw("tokens").unwrap().unwrap()).unwrap(),
        r#"{"tokens":["tok-orig-1"]}"#
    );

    // Restore #2: keep_account = false replaces account.json & tokens.json as well.
    let report2 = mgr
        .restore_from_bytes(
            encrypted_backup,
            RestoreOptions {
                password: Some("restore-secret".into()),
                keep_account: false,
            },
        )
        .await
        .unwrap();

    // Same timestamp creates unique snapshot directory `backup-20261129-030000-1`.
    assert_eq!(report2.snapshot_dir, "backup-20261129-030000-1");
    assert!(report2.account_restored);
    assert_eq!(
        String::from_utf8(dst_store.load_raw("account").unwrap().unwrap()).unwrap(),
        r#"{"admin":"backup-admin","hash":"$2b$10$bak"}"#
    );
    assert_eq!(
        String::from_utf8(dst_store.load_raw("tokens").unwrap().unwrap()).unwrap(),
        r#"{"tokens":["tok-from-backup"]}"#
    );
}

// ---------------------------------------------------------------------------
// 4. Retention pruning by count and age (local backups) + foreign files untouched
// ---------------------------------------------------------------------------

#[tokio::test]
async fn same_second_backup_preserves_the_published_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(tmp.path()).unwrap();
    seed_config_dir(&store);
    let clock = StepClock::new(fixed_time());
    let mgr = BackupManager::load(
        store.clone(),
        Deps {
            clock: Some(clock.as_fn()),
            ..Default::default()
        },
    )
    .unwrap();
    let first = mgr.run_backup_now().await.unwrap().entry.unwrap();
    let bytes = mgr.read_backup(&first.name).await.unwrap();
    store.save("fixture", &json!({"changed": true})).unwrap();
    assert!(mgr.run_backup_now().await.is_err());
    assert_eq!(mgr.read_backup(&first.name).await.unwrap(), bytes);
    assert_eq!(fs::read_dir(mgr.local_backup_dir()).unwrap().count(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn configured_backups_reject_a_linked_destination() {
    let tmp = tempfile::tempdir().unwrap();
    let external = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(tmp.path()).unwrap();
    assert!(
        Module::configured(store.clone(), EventBus::default())
            .unwrap()
            .is_none()
    );
    store.save("backup", &json!({})).unwrap();
    std::os::unix::fs::symlink(external.path(), tmp.path().join("backups")).unwrap();
    assert!(Module::configured(store, EventBus::default()).is_err());
    assert_eq!(fs::read_dir(external.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn retention_prunes_by_count_and_age_preserving_foreign_files() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(tmp.path()).unwrap();
    seed_config_dir(&store);

    let clock = StepClock::new(fixed_time());
    let mgr = BackupManager::load(
        Arc::clone(&store),
        Deps {
            clock: Some(clock.as_fn()),
            ..Default::default()
        },
    )
    .unwrap();

    // Pre-place an upstream Gately backup and a custom file in backups/.
    fs::create_dir_all(mgr.local_backup_dir()).unwrap();
    fs::write(
        mgr.local_backup_dir()
            .join("gately-backup-20200101-000000.zip"),
        b"upstream",
    )
    .unwrap();
    fs::write(mgr.local_backup_dir().join("keep-me.txt"), b"note").unwrap();

    mgr.update_settings(Settings {
        keep_count: 2,
        keep_days: 0,
        ..Default::default()
    })
    .await
    .unwrap();

    // Create 4 backups 1 day apart -> keep_count=2 should prune the oldest 2.
    for day in 0..4 {
        clock.set(fixed_time() + (day as i64).days());
        mgr.run_backup_now().await.unwrap();
    }

    let remaining = mgr.list_backups().await.unwrap();
    let own_remaining: Vec<&BackupEntry> = remaining
        .iter()
        .filter(|e| e.name.starts_with(limits::BACKUP_PREFIX))
        .collect();
    assert_eq!(own_remaining.len(), 2);
    assert_eq!(
        own_remaining[0].name,
        "ferrumgate-backup-20261202-030000.zip"
    );
    assert_eq!(
        own_remaining[1].name,
        "ferrumgate-backup-20261201-030000.zip"
    );
    // Foreign files must remain untouched.
    assert!(
        mgr.local_backup_dir()
            .join("gately-backup-20200101-000000.zip")
            .exists()
    );
    assert!(mgr.local_backup_dir().join("keep-me.txt").exists());

    // Now test age-based pruning (`keep_days = 3`, `keep_count = 10`) after jumping 10 days ahead.
    mgr.update_settings(Settings {
        keep_count: 10,
        keep_days: 3,
        ..Default::default()
    })
    .await
    .unwrap();

    clock.set(fixed_time() + 14.days());
    let res = mgr.run_backup_now().await.unwrap();
    assert_eq!(res.pruned, 2);

    let after_age = mgr.list_backups().await.unwrap();
    let own_after_age: Vec<&BackupEntry> = after_age
        .iter()
        .filter(|e| e.name.starts_with(limits::BACKUP_PREFIX))
        .collect();
    assert_eq!(own_after_age.len(), 1);
    assert_eq!(
        own_after_age[0].name,
        "ferrumgate-backup-20261213-030000.zip"
    );
}

// ---------------------------------------------------------------------------
// 5. Storage mount target (fg-storage local mount + read-only rejection + EventBus events)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mount_backup_roundtrip_readonly_rejection_and_event_bus() {
    let cfg_tmp = tempfile::tempdir().unwrap();
    let mount_tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(cfg_tmp.path()).unwrap();
    seed_config_dir(&store);

    let storage = Arc::new(StorageManager::in_memory(StorageFileConfig {
        mounts: vec![
            Mount {
                key: "nas_rw_00001".into(),
                name: "Writable NAS".into(),
                enable: true,
                kind: MountKind::Local,
                path: PathBuf::from(mount_tmp.path()),
                read_only: false,
                ..Default::default()
            },
            Mount {
                key: "nas_ro_00002".into(),
                name: "ReadOnly NAS".into(),
                enable: true,
                kind: MountKind::Local,
                path: PathBuf::from(mount_tmp.path()),
                read_only: true,
                ..Default::default()
            },
        ],
        ..Default::default()
    }));

    let bus = EventBus::default();
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<Arc<Event>>();
    let _sub = bus
        .subscribe(move |ev| {
            let tx = ev_tx.clone();
            async move {
                let _ = tx.send(ev);
            }
        })
        .unwrap();

    let clock = StepClock::new(fixed_time());
    let mgr = BackupManager::load(
        Arc::clone(&store),
        Deps {
            storage: Some(Arc::clone(&storage)),
            events: Some(bus),
            clock: Some(clock.as_fn()),
            kdf_params: Some(fast_kdf()),
            ..Default::default()
        },
    )
    .unwrap();

    // Configure writable mount target with encryption & keep_count = 2.
    mgr.update_settings(Settings {
        encrypt: true,
        password: "mount-secret-password".into(),
        keep_count: 2,
        target: BackupTarget::Mount,
        mount_key: "nas_rw_00001".into(),
        remote_dir: "ferrumgate/nightly".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    // Run 3 backups -> 1 pruned on mount, 2 remaining.
    for i in 0..3 {
        clock.set(fixed_time() + (i * 60).seconds());
        let res = mgr.run_backup_now().await.unwrap();
        assert!(res.ok);
    }

    let listed = mgr.list_backups().await.unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].target, BackupTarget::Mount);
    assert!(listed[0].encrypted);
    assert_eq!(listed[0].sha256.len(), 64);

    // Verify file exists in the underlying local mount subdir.
    let latest_name = listed[0].name.clone();
    assert!(
        mount_tmp
            .path()
            .join("ferrumgate/nightly")
            .join(&latest_name)
            .is_file()
    );

    // Mutate live config then restore from mount by name!
    store
        .write_raw("ferrumgate", br#"{"listenPort":1111}"#)
        .unwrap();
    let report = mgr
        .restore_by_name(
            &latest_name,
            RestoreOptions {
                password: Some("mount-secret-password".into()),
                keep_account: true,
            },
        )
        .await
        .unwrap();
    assert!(
        report
            .restored_files
            .contains(&"ferrumgate.json".to_string())
    );
    assert_eq!(
        String::from_utf8(store.load_raw("ferrumgate").unwrap().unwrap()).unwrap(),
        r#"{"listenPort":8080,"site":"alpha"}"#
    );

    // Switch to read-only mount -> backup must fail cleanly and emit `backup.failed`.
    mgr.update_settings(Settings {
        encrypt: true,
        password: limits::SECRET_MASK.into(),
        keep_count: 2,
        target: BackupTarget::Mount,
        mount_key: "nas_ro_00002".into(),
        remote_dir: "ferrumgate/nightly".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    clock.advance_secs(60);
    let err = mgr.run_backup_now().await.unwrap_err();
    assert!(matches!(err, fg_backup::ManagerError::Forbidden(_)));

    // Verify EventBus received 3 BackupDone events + 1 BackupFailed event, with zero password leakage.
    let mut done_count = 0usize;
    let mut failed_count = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while done_count + failed_count < 4 && tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), ev_rx.recv()).await {
            for (_, v) in ev.args.iter().chain(ev.fields.iter()) {
                assert!(
                    !v.contains("mount-secret-password"),
                    "event must never leak backup password"
                );
            }
            match ev.kind {
                Kind::BackupDone => done_count += 1,
                Kind::BackupFailed => failed_count += 1,
                _ => {}
            }
        }
    }
    assert_eq!(done_count, 3);
    assert_eq!(failed_count, 1);
}

// ---------------------------------------------------------------------------
// 6. Background scheduler + Module::run drain
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scheduled_module_runs_backup_and_drains_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(tmp.path()).unwrap();
    seed_config_dir(&store);

    let clock = StepClock::new(fixed_time());
    let module = Module::new(
        Arc::clone(&store),
        Deps {
            clock: Some(clock.as_fn()),
            ..Default::default()
        },
    )
    .unwrap();
    let mgr = module.manager();

    let original = Settings {
        enable: true,
        schedule: "@every 1s".into(),
        ..Default::default()
    };
    mgr.update_settings(original.clone()).await.unwrap();

    let (drain_tx, drain_rx) = watch::channel(false);
    let task = module.run(drain_rx);
    tokio::pin!(task);
    tokio::select! {
        biased;
        _ = &mut task => panic!("scheduler exited before arming"),
        _ = std::future::ready(()) => {}
    }

    let timestamp = |offset: i64| Some((fixed_time() + offset.seconds()).format(&Rfc3339).unwrap());
    assert_eq!(mgr.status().next_run_at, timestamp(1));
    clock.advance_secs(-1);
    assert_eq!(mgr.status().next_run_at, timestamp(1));

    // A newly loaded schedule must not inherit the other schedule's pending deadline.
    mgr.update_settings(Settings {
        schedule: "@every 2h".into(),
        ..original.clone()
    })
    .await
    .unwrap();
    assert_eq!(mgr.status().next_run_at, None);
    mgr.update_settings(original).await.unwrap();

    clock.advance_secs(3);
    let observe = async {
        loop {
            let status = mgr.status();
            if status
                .last_run
                .as_ref()
                .is_some_and(|r| r.ok && r.trigger == fg_backup::BackupTrigger::Scheduled)
            {
                assert_eq!(status.next_run_at, timestamp(3));
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drain_tx.send(true).unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(task, observe)
    })
    .await
    .expect("scheduler executed the armed run and drained");
    result.unwrap();
    assert_eq!(mgr.status().next_run_at, None);
}

// ---------------------------------------------------------------------------
// 7. Full Axum management API routes over tokio::io::duplex
// ---------------------------------------------------------------------------

#[tokio::test]
async fn axum_routes_crud_run_download_restore_upload_and_delete_over_duplex() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(tmp.path()).unwrap();
    seed_config_dir(&store);

    let clock = StepClock::new(fixed_time());
    let module = Module::new(
        Arc::clone(&store),
        Deps {
            clock: Some(clock.as_fn()),
            kdf_params: Some(fast_kdf()),
            ..Default::default()
        },
    )
    .unwrap();
    let router = module.mount(Router::new());

    // 1. GET /api/backup/settings (defaults).
    let (status, val) = send_json_duplex(&router, Method::GET, "/api/backup/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["enable"], false);
    assert_eq!(val["schedule"], "0 3 * * *");
    assert_eq!(val["keepCount"], 7);
    assert_eq!(val["target"], "local");
    assert_eq!(val["includeHistory"], false);

    // 2. PUT /api/backup/settings with invalid payload -> 400.
    let (status, _) = send_json_duplex(
        &router,
        Method::PUT,
        "/api/backup/settings",
        Some(json!({
            "enable": true,
            "schedule": "invalid cron",
            "encrypt": true,
            "password": "",
            "keepCount": 999
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. PUT /api/backup/settings with encryption password -> returns masked ********.
    let (status, val) = send_json_duplex(
        &router,
        Method::PUT,
        "/api/backup/settings",
        Some(json!({
            "enable": true,
            "schedule": "@daily",
            "encrypt": true,
            "password": "api-secret-password",
            "keepCount": 5,
            "keepDays": 30,
            "target": "local",
            "includeHistory": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["password"], limits::SECRET_MASK);

    // 4. PUT /api/backup/settings submitting blank password preserves stored password.
    let (status, val) = send_json_duplex(
        &router,
        Method::PUT,
        "/api/backup/settings",
        Some(json!({
            "enable": true,
            "schedule": "0 4 * * *",
            "encrypt": true,
            "password": "",
            "keepCount": 5,
            "keepDays": 30,
            "target": "local"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["password"], limits::SECRET_MASK);

    // 5. GET /api/backup/settings/secrets returns plaintext password.
    let (status, secrets) =
        send_json_duplex(&router, Method::GET, "/api/backup/settings/secrets", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(secrets["encrypt"], true);
    assert_eq!(secrets["password"], "api-secret-password");

    // 6. POST /api/backup/run triggers encrypted backup.
    let (status, run_val) = send_json_duplex(&router, Method::POST, "/api/backup/run", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(run_val["ok"], true);
    let backup_name = run_val["entry"]["name"].as_str().unwrap().to_string();
    assert!(backup_name.ends_with(".zip.enc"));

    // 7. GET /api/backup/status reflects lastRun & nextRunAt.
    let (status, st_val) = send_json_duplex(&router, Method::GET, "/api/backup/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(st_val["enabled"], true);
    assert_eq!(st_val["running"], false);
    assert!(st_val["nextRunAt"].is_string());
    assert_eq!(st_val["lastRun"]["ok"], true);

    // 8. GET /api/backup/list lists the created backup.
    let (status, list_val) = send_json_duplex(&router, Method::GET, "/api/backup/list", None).await;
    assert_eq!(status, StatusCode::OK);
    let backups = list_val["backups"].as_array().unwrap();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0]["name"], backup_name);
    assert_eq!(backups[0]["encrypted"], true);

    // 9. GET /api/backup/download/{name} returns raw encrypted bytes + attachment header.
    let dl_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/backup/download/{backup_name}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, headers, downloaded) = send_duplex(&router, dl_req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(downloaded.starts_with(MAGIC));
    assert!(
        headers
            .get(CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains(&backup_name)
    );

    // Path traversal download rejected.
    let (status, _) = send_json_duplex(
        &router,
        Method::GET,
        "/api/backup/download/..%2Faccount.json",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 10. Mutate live config + account, then POST /api/backup/restore:
    store
        .write_raw("ferrumgate", br#"{"listenPort":9999,"site":"mutated"}"#)
        .unwrap();
    store
        .write_raw("account", br#"{"admin":"new-admin","hash":"$2b$10$new"}"#)
        .unwrap();

    // Missing password on encrypted backup -> 422 Unprocessable Entity.
    let (status, _) = send_json_duplex(
        &router,
        Method::POST,
        "/api/backup/restore",
        Some(json!({ "name": backup_name })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Wrong password -> 400 Bad Request.
    let (status, _) = send_json_duplex(
        &router,
        Method::POST,
        "/api/backup/restore",
        Some(json!({ "name": backup_name, "password": "wrong" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Right password with default keepAccount=true -> 200 OK, preserves new-admin!
    let (status, restore_val) = send_json_duplex(
        &router,
        Method::POST,
        "/api/backup/restore",
        Some(json!({
            "name": backup_name,
            "password": "api-secret-password"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restore_val["accountRestored"], false);
    assert_eq!(
        String::from_utf8(store.load_raw("ferrumgate").unwrap().unwrap()).unwrap(),
        r#"{"listenPort":8080,"site":"alpha"}"#
    );
    assert_eq!(
        String::from_utf8(store.load_raw("account").unwrap().unwrap()).unwrap(),
        r#"{"admin":"new-admin","hash":"$2b$10$new"}"#
    );

    // 11. POST /api/backup/upload-restore with keepAccount=false restores original account!
    let upload_req = Request::builder()
        .method(Method::POST)
        .uri("/api/backup/upload-restore?keepAccount=false")
        .header("x-backup-password", "api-secret-password")
        .body(Full::new(downloaded))
        .unwrap();
    let (status, _, raw_resp) = send_duplex(&router, upload_req).await;
    assert_eq!(status, StatusCode::OK);
    let upload_val: Value = serde_json::from_slice(&raw_resp).unwrap();
    assert_eq!(upload_val["accountRestored"], true);
    assert_eq!(
        String::from_utf8(store.load_raw("account").unwrap().unwrap()).unwrap(),
        r#"{"admin":"root","hash":"$2b$10$orig"}"#
    );

    // 12. DELETE /api/backup/{name} deletes backup; subsequent download returns 404.
    let (status, del_val) = send_json_duplex(
        &router,
        Method::DELETE,
        &format!("/api/backup/{backup_name}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del_val["ok"], true);

    let (status, _) = send_json_duplex(
        &router,
        Method::GET,
        &format!("/api/backup/download/{backup_name}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
