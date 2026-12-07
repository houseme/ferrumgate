#![cfg(all(unix, feature = "mod-backup", feature = "mod-storage"))]

use std::{net::SocketAddr, path::Path, process::Stdio, time::Instant};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_backup::{KdfParams, encrypt_with_params, unpack_and_validate};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    net::TcpStream,
    process::{Child, ChildStderr, Command},
    time::timeout,
};

const DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
const EXPORT_PATH: &str = "/api/system/backup";
const PREVIEW_COMBINED: &str =
    "/api/system/restore/candidate/preview-backup-schedule-and-retention";
const PREVIEW_RETENTION: &str = "/api/system/restore/candidate/preview-backup-retention";
const PREVIEW_SCHEDULE: &str = "/api/system/restore/candidate/preview-backup-schedule";
const UPLOAD_PREFLIGHT_PATH: &str = "/api/system/restore/preflight";
const UPLOAD_RECHECK_PATH: &str = "/api/system/restore/preflight/recheck";
const CANDIDATE_PATH: &str = "/api/system/restore/candidate";
const CANDIDATE_RECHECK_PATH: &str = "/api/system/restore/candidate/recheck";
const SETTINGS_PATH: &str = "/api/backup/settings";
const RETENTION_PATH: &str = "/api/backup/retention-preview";
const ASYNC_RUN_PATH: &str = "/api/backup/run-async";
const BACKUP_STATUS_PATH: &str = "/api/backup/status";
const PREFLIGHT_PASSWORD: &str = "fixture-encrypted-归档-password";
const LEGACY_FIXTURE_PASSWORD: &str = "fixture-legacy-preflight";

// Public synthetic interoperability vector, generated independently of fg-backup.
// In a temporary directory, set `umask 077` and create the files with
// `printf '%s\n' '{}' > account.json` and
// `printf '%s\n' '{"example":"legacy-envelope"}' > legacy-example.json`.
// Run `TZ=UTC touch -t 202612010000 account.json legacy-example.json`, then
// `TZ=UTC zip -q -X -0 fixture.zip account.json legacy-example.json`.
// Run `node --input-type=module - fixture.zip` with the following stdin:
// import { createCipheriv, scryptSync } from "node:crypto";
// import { readFileSync } from "node:fs";
// const magic = Buffer.from("GATELYBK1");
// const salt = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
// const nonce = Buffer.from("101112131415161718191a1b", "hex");
// const key = scryptSync("fixture-legacy-preflight", salt, 32, {
//     N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024,
// });
// const cipher = createCipheriv("aes-256-gcm", key, nonce);
// cipher.setAAD(magic);
// const payload = readFileSync(process.argv[2]);
// console.log(Buffer.concat([
//     magic, salt, nonce, cipher.update(payload), cipher.final(), cipher.getAuthTag()
// ]).toString("hex"));
// Node and ZIP are fixture-generation tools and are unnecessary for the test.
const LEGACY_FIXTURE_HEX: &str = concat!(
    "474154454c59424b31000102030405060708090a0b0c0d0e0f101112131415161718191a",
    "1b6239da27964418734443cddcc63acc671d19df3d6351bd902f2c50a6988aaa5e183a02",
    "f64b8f106c9cbcb62fa61d27444268bfd3128e42743ce4d1bdb61e390b132016efcf4a49",
    "6a981aac55fd9b41d7227f17e8f9069c0458cca810f1f861297d65aeb92c73d59bd8d959",
    "b727e3f52da9d23399e36a6c1193c03f98ebb46cdc51af2b54cffed6f5757df64fb1b97a",
    "64ae76619939d10b21bf72b832f5563dff1efcdd3d4acea231b710c3e4d1a91005e42fed",
    "46dd3b57d20eec0ea2cb7783776e0d8fc6e16deb28d481f70c95d850a3850ba592ab7f4e",
    "29eb00f636a7a34839744933959b8ea069f1a629c5f0e2338253de692364a7ddcf5ead7b",
    "f94b66e8e7489b9b558f83999c3a3e999814b06e791aa91df17e05d968e520c11589",
);

#[tokio::test]
async fn asynchronous_local_backup_reports_the_admitted_run_after_disconnect() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("storage", &json!({}))?;
    store.save("backup", &json!({"settings": {"enable": false}}))?;
    drop(AccountManager::open(
        store.clone(),
        Some("Fixture-backup$123"),
    )?);
    let tokens = TokenManager::open(store, ["backup".into()], Instant::now())?;
    let (_, reader) = tokens.create(
        TokenInput {
            name: "reader".into(),
            scopes: vec!["backup:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = tokens.create(
        TokenInput {
            name: "writer".into(),
            scopes: vec!["backup:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    let (mut child, address, _logs) = start_backup(directory.path(), &[]).await?;
    let request = |address: SocketAddr, method: Method, path: &str, token: Option<&str>| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        request.body(Full::new(Bytes::new()))
    };
    for (token, code) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        let (response, _) = send_once(
            address,
            request(address, Method::POST, ASYNC_RUN_PATH, token)?,
        )
        .await?;
        assert_eq!(response.status, code);
    }
    let (response, _) = send_once(
        address,
        request(address, Method::GET, BACKUP_STATUS_PATH, None)?,
    )
    .await?;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(!directory.path().join("backups").exists());

    let (response, bytes) = send_once(
        address,
        request(address, Method::POST, ASYNC_RUN_PATH, Some(&writer))?,
    )
    .await?;
    assert_eq!(response.status, StatusCode::ACCEPTED);
    assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
    let receipt: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(receipt.as_object().context("backup receipt")?.len(), 2);
    let run_id = receipt["runId"].as_str().context("admitted run ID")?;
    assert_eq!(run_id.len(), 32);
    let finished = timeout(DEADLINE, async {
        loop {
            let (response, bytes) = send_once(
                address,
                request(address, Method::GET, BACKUP_STATUS_PATH, Some(&reader))?,
            )
            .await?;
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
            let status: Value = serde_json::from_slice(&bytes)?;
            if status["running"] == true {
                assert_eq!(status["activeRun"]["runId"], run_id);
                assert_eq!(status["activeRun"]["startedAt"], receipt["startedAt"]);
            } else if status["lastRun"]["runId"] == run_id {
                assert!(status["activeRun"].is_null());
                assert_eq!(status["recentRuns"], json!([status["lastRun"]]));
                break Ok::<_, anyhow::Error>(status["lastRun"].clone());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(finished["startedAt"], receipt["startedAt"]);
    assert_eq!(finished["trigger"], "manual");
    assert_eq!(finished["ok"], true);
    let name = finished["entry"]["name"]
        .as_str()
        .context("published archive")?;
    let backup_dir = directory.path().join("backups");
    let archive = std::fs::read(backup_dir.join(name))?;
    unpack_and_validate(&archive)?;

    // Block a subsequent write without changing the original archive.
    let held_dir = directory.path().join("held-backups");
    std::fs::rename(&backup_dir, &held_dir)?;
    std::fs::write(&backup_dir, b"blocking fixture")?;
    let (response, _) = send_once(
        address,
        request(address, Method::POST, "/api/backup/run", Some(&writer))?,
    )
    .await?;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    let (response, bytes) = send_once(
        address,
        request(address, Method::GET, BACKUP_STATUS_PATH, Some(&reader))?,
    )
    .await?;
    assert_eq!(response.status, StatusCode::OK);
    let status: Value = serde_json::from_slice(&bytes)?;
    let runs = status["recentRuns"].as_array().context("run history")?;
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0], status["lastRun"]);
    assert_eq!(runs[0]["error"], "backup failed");
    assert_ne!(runs[0]["runId"], run_id);
    assert_eq!(runs[1], finished);
    let expected_runs = status["recentRuns"].clone();
    let state_path = directory.path().join("backup_runs.state");
    assert_eq!(
        std::fs::metadata(&state_path)?.permissions().mode() & 0o777,
        0o600
    );
    let checkpoint: Value = serde_json::from_slice(&std::fs::read(&state_path)?)?;
    assert_eq!(checkpoint["runs"], expected_runs);

    std::fs::remove_file(&backup_dir)?;
    std::fs::rename(&held_dir, &backup_dir)?;
    stop_backup(&mut child).await?;

    let (mut restarted, address, _logs) = start_backup(directory.path(), &[]).await?;
    let (response, bytes) = send_once(
        address,
        request(address, Method::GET, BACKUP_STATUS_PATH, Some(&reader))?,
    )
    .await?;
    assert_eq!(response.status, StatusCode::OK);
    let status: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(status["running"], false);
    assert!(status["activeRun"].is_null());
    assert_eq!(status["recentRuns"], expected_runs);
    assert_eq!(status["lastRun"], expected_runs[0]);
    assert_eq!(std::fs::read(backup_dir.join(name))?, archive);
    stop_backup(&mut restarted).await
}

#[tokio::test]
async fn local_backup_uses_protected_metadata_and_keeps_the_archive_private() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    store.save("storage", &json!({}))?;
    store.save(
        "backup",
        &json!({
            "settings": {
                "password": "fixture-backup-secret",
                "mountKey": "fixture-unused-mount",
                "remoteDir": "fixture-unused-path"
            }
        }),
    )?;
    store.save(
        "fixture",
        &json!({ "credential": "fixture-archive-secret" }),
    )?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-backup$123"))?;
    accounts.change_credentials("Fixture-backup$123", "operator", "Local-backup$Fixture123")?;
    let admin = accounts
        .login("operator", "Local-backup$Fixture123")?
        .context("fixture administrator session")?;
    accounts.add_readonly_user(&admin.token, "viewer", "Local-observe$Fixture123")?;
    let viewer = accounts
        .login("viewer", "Local-observe$Fixture123")?
        .context("fixture read-only session")?;
    let admin_cookie = format!("gately_token={}", admin.token);
    let viewer_cookie = format!("gately_token={}", viewer.token);
    drop(accounts);

    let tokens = TokenManager::open(store.clone(), ["backup".into()], Instant::now())?;
    let create = |scope: &str| {
        tokens.create(
            TokenInput {
                name: scope.replace(':', "-"),
                scopes: vec![scope.to_owned()],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )
    };
    let reader = create("backup:read")?.1;
    let writer = create("backup:write")?.1;
    drop(tokens);

    let (mut child, address, _logs) = start_backup(dir.path(), &[]).await?;
    let name = timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let request = |method: Method, path: &str, token: Option<&str>| {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, address.to_string());
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            request.body(Full::new(Bytes::new()))
        };
        let detailed_retention = format!("{RETENTION_PATH}?details=true");
        for (method, path, token, expected) in [
            (
                Method::GET,
                "/api/backup/settings",
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (Method::GET, RETENTION_PATH, None, StatusCode::UNAUTHORIZED),
            (
                Method::GET,
                detailed_retention.as_str(),
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/backup/run",
                Some(reader.as_str()),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let response = sender.send_request(request(method, path, token)?).await?;
            assert_eq!(response.status(), expected);
            response.into_body().collect().await?;
        }

        let response = sender
            .send_request(request(Method::GET, "/api/backup/settings", Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await?.to_bytes();
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-"));
        let settings: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(settings["password"], "********");
        assert_eq!(settings["enable"], false);

        let put = |token: &str, body: Value| -> Result<_> {
            let mut req = request(Method::PUT, SETTINGS_PATH, Some(token))?;
            req.headers_mut()
                .insert(header::CONTENT_TYPE, "application/json".parse()?);
            *req.body_mut() = Full::new(serde_json::to_vec(&body)?.into());
            Ok(req)
        };
        let original = store.load_raw("backup")?;
        let response = sender
            .send_request(put(&reader, json!({"enable": true}))?)
            .await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        response.into_body().collect().await?;
        for invalid in [
            json!({"schedule": "fixture-invalid-schedule"}),
            json!({"keepCount": 366}),
            json!({"keepDays": 3651}),
            json!({"password": "fixture-attempted-password"}),
            json!({"encrypt": true}),
            json!({"target": "mount", "mountKey": "fixture-forbidden"}),
        ] {
            let response = sender.send_request(put(&writer, invalid)?).await?;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let error = response.into_body().collect().await?.to_bytes();
            assert!(!std::str::from_utf8(&error)?.contains("fixture-"));
        }
        assert_eq!(store.load_raw("backup")?, original);
        assert!(store.versions("backup")?.is_empty());

        let mut staged = settings;
        staged["enable"] = true.into();
        staged["schedule"] = "@every 24h".into();
        staged["keepCount"] = 4.into();
        staged["keepDays"] = 10.into();
        for expected_change in [true, false] {
            let response = sender.send_request(put(&writer, staged.clone())?).await?;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get("x-ferrumgate-activation")
                    .and_then(|value| value.to_str().ok()),
                expected_change.then_some("restart")
            );
            let stored: Value =
                serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
            assert_eq!(stored, staged);
        }
        let response = sender
            .send_request(request(Method::GET, SETTINGS_PATH, Some(&reader))?)
            .await?;
        let staged_view: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(staged_view, staged);
        let serialized = store.load_raw("backup")?.context("saved backup settings")?;
        let stored: Value = serde_json::from_slice(&serialized)?;
        assert_eq!(stored["settings"]["password"], "fixture-backup-secret");
        assert_eq!(stored["settings"]["mountKey"], "fixture-unused-mount");
        assert_eq!(stored["settings"]["remoteDir"], "fixture-unused-path");
        assert_eq!(stored["settings"]["encrypt"], false);
        assert_eq!(stored["settings"]["keepCount"], 4);
        assert_eq!(stored["settings"]["keepDays"], 10);
        let history = store.versions("backup")?;
        assert_eq!(history.len(), 1);
        assert_eq!(
            Some(store.read_version("backup", &history[0].id)?),
            original
        );
        let response = sender
            .send_request(request(Method::GET, "/api/backup/status", Some(&reader))?)
            .await?;
        let active: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(active["enabled"], false);
        assert_eq!(active["schedule"], "0 3 * * *");
        assert!(active["nextRunAt"].is_null());
        let response = sender
            .send_request(request(Method::GET, RETENTION_PATH, Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let initial_preview: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(initial_preview["keepCount"], 7);
        assert_eq!(initial_preview["keepDays"], 0);
        assert_eq!(initial_preview["candidates"], json!([]));
        assert_eq!(initial_preview["candidateBytes"], 0);
        assert!(!dir.path().join("backups").exists());

        for (token, cookie, expected) in [
            (None, None, StatusCode::UNAUTHORIZED),
            (Some(reader.as_str()), None, StatusCode::FORBIDDEN),
            (Some(writer.as_str()), None, StatusCode::FORBIDDEN),
            (None, Some(viewer_cookie.as_str()), StatusCode::FORBIDDEN),
        ] {
            let mut export = request(Method::GET, EXPORT_PATH, token)?;
            if let Some(cookie) = cookie {
                export.headers_mut().insert(header::COOKIE, cookie.parse()?);
            }
            let response = sender.send_request(export).await?;
            assert_eq!(response.status(), expected);
            let error = response.into_body().collect().await?.to_bytes();
            assert!(!std::str::from_utf8(&error)?.contains("fixture-"));
        }
        let mut export = request(Method::GET, EXPORT_PATH, None)?;
        export
            .headers_mut()
            .insert(header::COOKIE, admin_cookie.parse()?);
        let response = sender.send_request(export).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/zip");
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        let disposition = response.headers()[header::CONTENT_DISPOSITION].to_str()?;
        assert!(disposition.starts_with("attachment; filename=\"ferrumgate-backup-"));
        assert!(disposition.ends_with(".zip\""));
        let size: usize = response.headers()[header::CONTENT_LENGTH]
            .to_str()?
            .parse()?;
        let bytes = response.into_body().collect().await?.to_bytes();
        assert_eq!(size, bytes.len());
        let exported = unpack_and_validate(&bytes)?;
        let entry = |filename: &str| {
            exported
                .entries
                .iter()
                .find(|entry| entry.name == filename)
                .map(|entry| entry.data.as_slice())
        };
        assert_eq!(entry("fixture.json"), store.load_raw("fixture")?.as_deref());
        assert_eq!(entry("backup.json"), Some(serialized.as_slice()));
        assert!(entry("account.json").is_some());
        assert!(!dir.path().join("backups").exists());
        let current_history = store.versions("backup")?;
        assert_eq!(current_history.len(), 1);
        assert_eq!(current_history[0].id, history[0].id);
        let response = sender
            .send_request(request(Method::GET, "/api/backup/status", Some(&reader))?)
            .await?;
        let after_export: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(after_export, active);

        let response = sender
            .send_request(request(Method::POST, "/api/backup/run", Some(&writer))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let run: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(run["ok"], true);
        let name = run["entry"]["name"]
            .as_str()
            .context("backup filename")?
            .to_owned();

        let response = sender
            .send_request(request(Method::GET, "/api/backup/list", Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let list: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(list["backups"][0]["name"], name);
        assert_eq!(list["backups"][0]["sha256"], "");
        assert_eq!(list["backups"][0]["target"], "local");
        let revision = list["backups"][0]["archiveRevision"]
            .as_str()
            .context("listed archive revision")?;
        assert_eq!(revision.len(), 64);
        assert!(revision.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        assert_eq!(list["localDownloadAvailable"], cfg!(unix));
        let backups_dir = dir.path().join("backups");
        use std::os::unix::fs::PermissionsExt as _;
        let private_mode = std::fs::metadata(&backups_dir)?.permissions();
        std::fs::set_permissions(&backups_dir, std::fs::Permissions::from_mode(0o755))?;
        let denied = send_once(
            address,
            request(Method::GET, "/api/backup/list", Some(&reader))?,
        )
        .await;
        std::fs::set_permissions(&backups_dir, private_mode)?;
        let (response, body) = denied?;
        assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!std::str::from_utf8(&body)?.contains(&name));

        let archive_path = format!("/api/backup/local/{name}");
        let preflight_path = format!("{archive_path}/preflight");
        for (token, cookie, expected) in [
            (None, None, StatusCode::UNAUTHORIZED),
            (Some(reader.as_str()), None, StatusCode::FORBIDDEN),
            (Some(writer.as_str()), None, StatusCode::FORBIDDEN),
            (None, Some(viewer_cookie.as_str()), StatusCode::FORBIDDEN),
        ] {
            for path in [&archive_path, &preflight_path] {
                let mut req = request(Method::GET, path, token)?;
                if let Some(cookie) = cookie {
                    req.headers_mut().insert(header::COOKIE, cookie.parse()?);
                }
                let response = sender.send_request(req).await?;
                assert_eq!(response.status(), expected);
                let error = response.into_body().collect().await?.to_bytes();
                assert!(!std::str::from_utf8(&error)?.contains("fixture-"));
            }
        }

        let archive = dir.path().join("backups").join(&name);
        let bytes = std::fs::read(&archive)?;
        let current = store.load_raw("fixture")?;
        let verify =
            |path: &str, token: Option<&str>, cookie: Option<&str>, body: Value| -> Result<_> {
                let mut req = request(Method::POST, &format!("{path}/verify"), token)?;
                req.headers_mut()
                    .insert(header::CONTENT_TYPE, "application/json".parse()?);
                if let Some(cookie) = cookie {
                    req.headers_mut().insert(header::COOKIE, cookie.parse()?);
                }
                *req.body_mut() = Full::new(serde_json::to_vec(&body)?.into());
                Ok(req)
            };
        let digest = fg_backup::archive::sha256_hex(&bytes);
        let expected_digest = json!({"sha256": digest.to_ascii_uppercase()});
        let check_receipt = |body: &[u8], matches: bool| -> Result<()> {
            let receipt: Value = serde_json::from_slice(body)?;
            assert_eq!(receipt.as_object().context("verification receipt")?.len(), 4);
            assert_eq!(receipt["matches"], matches);
            assert_eq!(receipt["bytes"], bytes.len());
            assert_eq!(receipt["archiveRevision"], revision);
            let checked_at = OffsetDateTime::parse(
                receipt["checkedAt"].as_str().context("verification timestamp")?,
                &time::format_description::well_known::Rfc3339,
            )?;
            assert_eq!(checked_at.offset(), time::UtcOffset::UTC);
            Ok(())
        };
        for (token, cookie, status) in [
            (None, None, StatusCode::UNAUTHORIZED),
            (Some(reader.as_str()), None, StatusCode::FORBIDDEN),
            (Some(writer.as_str()), None, StatusCode::FORBIDDEN),
            (None, Some(viewer_cookie.as_str()), StatusCode::FORBIDDEN),
        ] {
            let (response, body) = send_once(
                address,
                verify(&archive_path, token, cookie, expected_digest.clone())?,
            )
            .await?;
            assert_eq!(response.status, status);
            assert!(!std::str::from_utf8(&body)?.contains(&digest));
        }
        let (response, body) = send_once(
            address,
            verify(&archive_path, None, Some(&admin_cookie), expected_digest)?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        check_receipt(&body, true)?;
        let selected = json!({
            "sha256": digest, "expectedBytes": bytes.len(), "expectedRevision": revision
        });
        let (response, body) = send_once(
            address,
            verify(&archive_path, None, Some(&admin_cookie), selected)?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK);
        check_receipt(&body, true)?;

        let stale = json!({"sha256": digest, "expectedBytes": bytes.len() + 1});
        let (response, body) = send_once(
            address,
            verify(&archive_path, None, Some(&admin_cookie), stale)?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error": "backup archive size changed"})
        );

        let stale_revision = json!({
            "sha256": digest, "expectedBytes": bytes.len(), "expectedRevision": "0".repeat(64)
        });
        let (response, body) = send_once(
            address,
            verify(&archive_path, None, Some(&admin_cookie), stale_revision)?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error": "backup archive revision changed"})
        );

        let other = json!({
            "sha256": fg_backup::archive::sha256_hex(b"other archive"),
            "expectedBytes": bytes.len()
        });
        let (response, body) = send_once(
            address,
            verify(&archive_path, None, Some(&admin_cookie), other)?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        check_receipt(&body, false)?;
        for (input, expected) in [
            (json!({"sha256": "z".repeat(64)}), StatusCode::BAD_REQUEST),
            (
                json!({"sha256": digest, "expectedRevision": "A".repeat(64)}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"sha256": digest, "extra": true}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"sha256": digest, "expectedBytes": -1}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"sha256": "a".repeat(1024)}),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let (response, _) = send_once(
                address,
                verify(&archive_path, None, Some(&admin_cookie), input)?,
            )
            .await?;
            assert_eq!(response.status, expected);
        }

        let selected_download = |query: &str| -> Result<_> {
            let mut req = request(Method::GET, &format!("{archive_path}?{query}"), None)?;
            req.headers_mut().insert(header::COOKIE, admin_cookie.parse()?);
            Ok(req)
        };
        let expected_revision = format!("expectedRevision={revision}");
        let (response, body) = send_once(address, selected_download(&expected_revision)?).await?;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(body.as_ref(), bytes);

        // Replacing the inode can leave the name, length, contents and mtime unchanged.
        let replacement = archive.with_file_name(".replacement-download.tmp");
        let mtime = std::fs::metadata(&archive)?.modified()?;
        std::fs::copy(&archive, &replacement)?;
        std::fs::File::options()
            .write(true)
            .open(&replacement)?
            .set_modified(mtime)?;
        std::fs::rename(replacement, &archive)?;
        assert_eq!(std::fs::metadata(&archive)?.modified()?, mtime);
        let (response, body) = send_once(address, selected_download(&expected_revision)?).await?;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        assert!(response.headers.get(header::CONTENT_DISPOSITION).is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error": "backup archive revision changed"})
        );
        for invalid in [
            "expectedRevision=".to_owned(),
            format!("expectedRevision={}", "A".repeat(64)),
            format!("{expected_revision}&{expected_revision}"),
        ] {
            let (response, _) = send_once(address, selected_download(&invalid)?).await?;
            assert_eq!(response.status, StatusCode::BAD_REQUEST);
            assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        }

        let mut preflight = request(Method::GET, &preflight_path, None)?;
        preflight
            .headers_mut()
            .insert(header::COOKIE, admin_cookie.parse()?);
        let response = sender.send_request(preflight).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let preview: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(preview["archiveSha256"], digest);
        assert_eq!(preview["keepAccount"], true);
        configuration_revision(&preview)?;
        assert_eq!(
            preview["entryCount"],
            unpack_and_validate(&bytes)?.entries.len()
        );
        assert_eq!(preview["hasAccount"], true);
        assert_eq!(preview["changes"]["added"], json!([]));
        assert!(
            preview["changes"]["unchanged"]
                .as_array()
                .is_some_and(|names| names.contains(&json!("fixture.json")))
        );
        assert_eq!(
            preview["changes"]["preserved"],
            json!(["account.json", "tokens.json"])
        );
        let mut replacing = request(
            Method::GET,
            &format!("{preflight_path}?keepAccount=false"),
            None,
        )?;
        replacing
            .headers_mut()
            .insert(header::COOKIE, admin_cookie.parse()?);
        let (response, body) = send_once(address, replacing).await?;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        let replacing: Value = serde_json::from_slice(&body)?;
        assert_eq!(replacing["keepAccount"], false);
        assert_eq!(replacing["archiveSha256"], digest);
        assert_ne!(
            configuration_revision(&replacing)?,
            configuration_revision(&preview)?
        );
        assert_eq!(replacing["changes"]["preserved"], json!([]));
        for file in ["account.json", "tokens.json"] {
            assert!(
                ["added", "replaced", "unchanged"].into_iter().any(|kind| {
                    replacing["changes"][kind]
                        .as_array()
                        .is_some_and(|files| files.contains(&json!(file)))
                })
            );
        }
        assert!(!preview.to_string().contains("fixture-archive-secret"));
        let recheck_path = format!("{preflight_path}/recheck");
        let expectation = json!({
            "archiveSha256": digest.to_ascii_uppercase(),
            "configurationRevision": configuration_revision(&preview)?,
            "keepAccount": true
        });
        let recheck = |token: Option<&str>, cookie: Option<&str>, body: &Value| -> Result<_> {
            let mut req = request(Method::POST, &recheck_path, token)?;
            req.headers_mut()
                .insert(header::CONTENT_TYPE, "application/json".parse()?);
            if let Some(cookie) = cookie {
                req.headers_mut().insert(header::COOKIE, cookie.parse()?);
            }
            *req.body_mut() = Full::new(serde_json::to_vec(body)?.into());
            Ok(req)
        };
        for (token, cookie, status) in [
            (None, None, StatusCode::UNAUTHORIZED),
            (Some(reader.as_str()), None, StatusCode::FORBIDDEN),
            (Some(writer.as_str()), None, StatusCode::FORBIDDEN),
            (None, Some(viewer_cookie.as_str()), StatusCode::FORBIDDEN),
            (None, Some(admin_cookie.as_str()), StatusCode::NO_CONTENT),
        ] {
            let (response, body) =
                send_once(address, recheck(token, cookie, &expectation)?).await?;
            assert_eq!(response.status, status);
            if status == StatusCode::NO_CONTENT {
                assert!(body.is_empty());
            }
        }
        for (field, value, status) in [
            ("archiveSha256", json!("invalid digest"), StatusCode::BAD_REQUEST),
            ("archiveSha256", json!("f".repeat(64)), StatusCode::CONFLICT),
            ("keepAccount", json!(false), StatusCode::CONFLICT),
        ] {
            let mut stale = expectation.clone();
            stale[field] = value;
            let (response, _) =
                send_once(address, recheck(None, Some(&admin_cookie), &stale)?).await?;
            assert_eq!(response.status, status);
        }
        {
            let _transaction = fg_config::confirm::lock_for_restore(store.dir())?;
            let (response, _) = send_once(
                address,
                recheck(None, Some(&admin_cookie), &expectation)?,
            )
            .await?;
            assert_eq!(response.status, StatusCode::CONFLICT);
        }
        let replacement = fg_backup::archive::pack_entries(
            &[fg_backup::archive::ArchiveEntry {
                name: "fixture.json".into(),
                data: br#"{"fixture":"different-backup"}"#.to_vec(),
            }],
            OffsetDateTime::UNIX_EPOCH,
        )?;
        std::fs::write(&archive, &replacement)?;
        let (response, _) = send_once(
            address,
            recheck(None, Some(&admin_cookie), &expectation)?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert_eq!(std::fs::read(&archive)?, replacement);
        std::fs::write(&archive, &bytes)?;
        let changed = br#"{"fixture":"concurrent-config"}"#;
        store.write_raw("fixture", changed)?;
        let (response, _) = send_once(
            address,
            recheck(None, Some(&admin_cookie), &expectation)?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw("fixture")?.as_deref(), Some(changed.as_slice()));
        store.write_raw("fixture", current.as_deref().context("fixture configuration")?)?;

        assert_eq!(store.load_raw("fixture")?, current);
        assert_eq!(
            store.load_raw("backup")?.as_deref(),
            Some(serialized.as_slice())
        );
        let current_history = store.versions("backup")?;
        assert_eq!(current_history.len(), 1);
        assert_eq!(current_history[0].id, history[0].id);
        assert_eq!(std::fs::read(&archive)?, bytes);
        let mut req = request(Method::GET, &archive_path, None)?;
        req.headers_mut()
            .insert(header::COOKIE, admin_cookie.parse()?);
        let response = sender.send_request(req).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/zip");
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION].to_str()?,
            format!("attachment; filename=\"{name}\"")
        );
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH].to_str()?,
            bytes.len().to_string()
        );
        assert_eq!(
            response.into_body().collect().await?.to_bytes().as_ref(),
            bytes.as_slice()
        );

        let missing = "ferrumgate-backup-20000102-000000.zip";
        let link = "ferrumgate-backup-20000103-000000.zip";
        std::os::unix::fs::symlink(
            dir.path().join("fixture.json"),
            dir.path().join("backups").join(link),
        )?;
        for (name, status) in [
            (missing, StatusCode::NOT_FOUND),
            (link, StatusCode::NOT_FOUND),
            ("%2e%2e%2ffixture.json", StatusCode::BAD_REQUEST),
        ] {
            let path = format!("/api/backup/local/{name}");
            let mut req = request(Method::GET, &path, None)?;
            req.headers_mut()
                .insert(header::COOKIE, admin_cookie.parse()?);
            let response = sender.send_request(req).await?;
            assert_eq!(response.status(), status);
            let error = response.into_body().collect().await?.to_bytes();
            assert!(!std::str::from_utf8(&error)?.contains("fixture-"));
            let (response, _) = send_once(
                address,
                verify(&path, None, Some(&admin_cookie), json!({"sha256": digest}))?,
            )
            .await?;
            assert_eq!(response.status, status);
        }
        let backups = dir.path().join("backups");
        let older: Vec<_> = (1..=8)
            .map(|day| format!("ferrumgate-backup-200101{day:02}-000000.zip"))
            .collect();
        for name in &older {
            std::fs::write(backups.join(name), b"fixture-archived-content")?;
        }
        std::fs::write(
            backups.join("gately-backup-20000104-000000.zip"),
            b"foreign",
        )?;
        let response = sender
            .send_request(request(Method::GET, RETENTION_PATH, Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await?.to_bytes();
        let text = std::str::from_utf8(&bytes)?;
        assert!(!text.contains("fixture-"));
        assert!(!text.contains(dir.path().to_str().context("fixture path")?));
        let preview: Value = serde_json::from_slice(&bytes)?;
        assert!(preview["evaluatedAt"].is_string());
        assert_eq!(preview["keepCount"], 7);
        assert_eq!(preview["keepDays"], 0);
        assert_eq!(preview["candidates"], json!(&older[..2]));
        let fixture_size = b"fixture-archived-content".len();
        assert_eq!(preview["candidateBytes"], fixture_size * 2);
        assert!(preview.get("candidateDetails").is_none());

        let response = sender
            .send_request(request(Method::GET, &detailed_retention, Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = response.into_body().collect().await?.to_bytes();
        let text = std::str::from_utf8(&bytes)?;
        assert!(!text.contains("fixture-"));
        assert!(!text.contains(dir.path().to_str().context("fixture path")?));
        let detailed: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(detailed["candidates"], preview["candidates"]);
        assert_eq!(detailed["candidateBytes"], preview["candidateBytes"]);
        assert_eq!(
            detailed["candidateDetails"],
            json!([
                {
                    "name": older[0], "createdAt": "2001-01-01T00:00:00Z",
                    "size": fixture_size, "overCount": true, "overAge": false,
                },
                {
                    "name": older[1], "createdAt": "2001-01-02T00:00:00Z",
                    "size": fixture_size, "overCount": true, "overAge": false,
                },
            ])
        );
        for query in [
            "details=false",
            "details=maybe",
            "details=true&details=false",
        ] {
            let path = format!("{RETENTION_PATH}?{query}");
            let response = sender
                .send_request(request(Method::GET, &path, Some(&reader))?)
                .await?;
            let status = response.status();
            let body: Value =
                serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
            if query == "details=false" {
                assert_eq!(status, StatusCode::OK);
                assert!(body.get("candidateDetails").is_none());
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(body, json!({"error": "invalid retention preview query"}));
            }
        }

        let proposal =
            |path: &str, token: Option<&str>, cookie: Option<&str>, body: Value| -> Result<_> {
                let mut req = request(Method::POST, path, token)?;
                req.headers_mut()
                    .insert(header::CONTENT_TYPE, "application/json".parse()?);
                if let Some(cookie) = cookie {
                    req.headers_mut().insert(header::COOKIE, cookie.parse()?);
                }
                *req.body_mut() = Full::new(serde_json::to_vec(&body)?.into());
                Ok(req)
            };
        let policy = json!({"keepCount": 3, "keepDays": 0});
        for (token, cookie, expected) in [
            (None, None, StatusCode::UNAUTHORIZED),
            (Some(reader.as_str()), None, StatusCode::FORBIDDEN),
            (Some(writer.as_str()), None, StatusCode::FORBIDDEN),
            (None, Some(viewer_cookie.as_str()), StatusCode::FORBIDDEN),
        ] {
            for path in [RETENTION_PATH, detailed_retention.as_str()] {
                let (response, _) =
                    send_once(address, proposal(path, token, cookie, policy.clone())?).await?;
                assert_eq!(response.status, expected);
            }
        }
        for (invalid, expected) in [
            (
                json!({"keepCount": 366, "keepDays": 0}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"keepCount": 3, "keepDays": 3651}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"keepCount": 3, "keepDays": 0, "password": "unexpected"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"keepCount": 3, "keepDays": 0, "extra": "x".repeat(1024)}),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            for path in [RETENTION_PATH, detailed_retention.as_str()] {
                let (response, _) = send_once(
                    address,
                    proposal(path, None, Some(&admin_cookie), invalid.clone())?,
                )
                .await?;
                assert_eq!(response.status, expected);
            }
        }
        for (policy, count, candidates) in [
            (policy, 3, &older[..6]),
            (json!({"keepCount": 0, "keepDays": 0}), 7, &older[..2]),
            (json!({"keepCount": 7, "keepDays": 1}), 7, older.as_slice()),
        ] {
            let response = sender
                .send_request(proposal(
                    RETENTION_PATH,
                    None,
                    Some(&admin_cookie),
                    policy.clone(),
                )?)
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let bytes = response.into_body().collect().await?.to_bytes();
            let result: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(result["keepCount"], count);
            assert_eq!(result["keepDays"], policy["keepDays"]);
            assert_eq!(result["candidates"], json!(candidates));
            assert_eq!(result["candidateBytes"], fixture_size * candidates.len());
            assert!(result.get("candidateDetails").is_none());
        }
        let (response, bytes) = send_once(
            address,
            proposal(
                &detailed_retention,
                None,
                Some(&admin_cookie),
                json!({"keepCount": 7, "keepDays": 1}),
            )?,
        )
        .await?;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        let text = std::str::from_utf8(&bytes)?;
        assert!(!text.contains("fixture-"));
        assert!(!text.contains(dir.path().to_str().context("fixture path")?));
        let detailed: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(detailed["keepCount"], 7);
        assert_eq!(detailed["keepDays"], 1);
        assert_eq!(detailed["candidates"], json!(older));
        assert_eq!(detailed["candidateBytes"], fixture_size * older.len());
        let rows = detailed["candidateDetails"]
            .as_array()
            .context("candidate details")?;
        assert_eq!(rows.len(), older.len());
        for (index, (row, name)) in rows.iter().zip(&older).enumerate() {
            assert_eq!(
                row,
                &json!({
                    "name": name, "createdAt": format!("2001-01-{:02}T00:00:00Z", index + 1),
                    "size": fixture_size, "overCount": index < 2, "overAge": true,
                })
            );
        }
        for query in [
            "details=false",
            "details=maybe",
            "details=true&details=false",
        ] {
            let path = format!("{RETENTION_PATH}?{query}");
            let (response, bytes) = send_once(
                address,
                proposal(
                    &path,
                    None,
                    Some(&admin_cookie),
                    json!({"keepCount": 7, "keepDays": 0}),
                )?,
            )
            .await?;
            let body: Value = serde_json::from_slice(&bytes)?;
            if query == "details=false" {
                assert_eq!(response.status, StatusCode::OK);
                assert!(body.get("candidateDetails").is_none());
            } else {
                assert_eq!(response.status, StatusCode::BAD_REQUEST);
                assert_eq!(body, json!({"error": "invalid retention preview query"}));
            }
        }
        assert_eq!(
            store.load_raw("backup")?.as_deref(),
            Some(serialized.as_slice())
        );
        assert_eq!(store.versions("backup")?.len(), history.len());
        for name in &older {
            assert_eq!(
                std::fs::read(backups.join(name))?,
                b"fixture-archived-content"
            );
        }

        let response = sender
            .send_request(request(Method::GET, "/api/openapi.json", Some(&writer))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let doc: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(
            doc["paths"]["/api/backup/run"]["post"]["x-required-scope"],
            "backup:write"
        );
        assert_eq!(
            doc["paths"][SETTINGS_PATH]["put"]["x-required-scope"],
            "backup:write"
        );
        assert_eq!(
            doc["paths"][RETENTION_PATH]["get"]["x-required-scope"],
            "backup:read"
        );
        for method in ["get", "post"] {
            assert!(
                doc["paths"][RETENTION_PATH][method]["parameters"]
                    .as_array()
                    .is_some_and(|parameters| parameters.iter().any(|parameter| {
                        parameter["name"] == "details"
                            && parameter["in"] == "query"
                            && parameter["required"] == false
                            && parameter["schema"]["type"] == "boolean"
                    }))
            );
        }
        let proposed_retention = &doc["paths"][RETENTION_PATH]["post"];
        assert_eq!(proposed_retention["x-token-allowed"], false);
        assert_eq!(proposed_retention["x-upload-max-bytes"], 1024);
        for path in [EXPORT_PATH, "/api/backup/local/{name}"] {
            let operation = &doc["paths"][path]["get"];
            assert_eq!(operation["x-token-allowed"], false);
            assert_eq!(operation["x-stream"], true);
        }
        let download = &doc["paths"]["/api/backup/local/{name}"]["get"];
        assert!(download["responses"]["409"].is_object());
        assert!(download["parameters"].as_array().is_some_and(|parameters| {
            parameters.iter().any(|parameter| {
                parameter["name"] == "expectedRevision"
                    && parameter["in"] == "query"
                    && parameter["required"] == false
                    && parameter["schema"]["pattern"] == "^[0-9a-f]{64}$"
            })
        }));
        let local_preflight = &doc["paths"]["/api/backup/local/{name}/preflight"];
        assert_eq!(local_preflight["post"]["x-token-allowed"], false);
        assert_eq!(
            local_preflight["post"]["requestBody"]["content"]["application/json"]["schema"]
                ["properties"]["keepAccount"]["default"],
            true
        );
        let uploaded_preflight = &doc["paths"][UPLOAD_PREFLIGHT_PATH]["post"];
        assert_eq!(uploaded_preflight["x-token-allowed"], false);
        for operation in [&local_preflight["get"], uploaded_preflight] {
            assert!(
                operation["parameters"].as_array().is_some_and(|parameters| {
                    parameters.iter().any(|parameter| {
                        parameter["name"] == "keepAccount"
                            && parameter["in"] == "query"
                            && parameter["required"] == false
                            && parameter["schema"]["type"] == "boolean"
                            && parameter["schema"]["default"] == true
                    })
                }),
                "{operation}"
            );
        }
        assert_eq!(
            uploaded_preflight["x-upload-max-bytes"],
            fg_backup::model::limits::MAX_UPLOAD_BYTES as u64
        );
        let uploaded_recheck = &doc["paths"][UPLOAD_RECHECK_PATH]["post"];
        assert_eq!(uploaded_recheck["x-token-allowed"], false);
        assert_eq!(
            uploaded_recheck["x-upload-max-bytes"],
            fg_backup::model::limits::MAX_UPLOAD_BYTES as u64
        );
        assert!(uploaded_recheck["responses"]["204"].is_object());
        let parameters = uploaded_recheck["parameters"].as_array().context("recheck query")?;
        for field in ["archiveSha256", "configurationRevision", "keepAccount"] {
            assert!(parameters.iter().any(|parameter| {
                parameter["name"] == field
                    && parameter["in"] == "query"
                    && parameter["required"] == true
            }));
        }
        for path in [PREVIEW_COMBINED, PREVIEW_RETENTION, PREVIEW_SCHEDULE] {
            let policy_preview = &doc["paths"][path]["post"];
            assert_eq!(policy_preview["x-token-allowed"], false, "{path}");
            assert_eq!(policy_preview["x-upload-max-bytes"], 1024, "{path}");
        }
        let verify = &doc["paths"]["/api/backup/local/{name}/verify"]["post"];
        assert_eq!(verify["x-token-allowed"], false);
        assert_eq!(verify["x-upload-max-bytes"], 1024);
        assert!(verify["responses"]["409"].is_object());
        let schema = &verify["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(schema["required"], json!(["sha256"]));
        assert!(schema["properties"]["expectedBytes"].is_object());
        let recheck = &doc["paths"]["/api/backup/local/{name}/preflight/recheck"]["post"];
        assert_eq!(recheck["x-token-allowed"], false);
        assert_eq!(recheck["x-upload-max-bytes"], 4096);
        assert!(recheck["responses"]["204"].is_object());
        let recheck_fields = recheck["requestBody"]["content"]["application/json"]["schema"]
            ["required"].as_array().context("required recheck fields")?;
        for field in ["archiveSha256", "configurationRevision", "keepAccount"] {
            assert!(recheck_fields.contains(&json!(field)));
        }
        for path in [
            "/api/backup/secrets",
            "/api/backup/download/{name}",
            "/api/backup/restore",
            "/api/system/restore",
        ] {
            assert!(doc["paths"][path].is_null(), "sensitive route {path}");
        }
        Ok::<_, anyhow::Error>(name)
    })
    .await??;

    use std::os::unix::fs::PermissionsExt;
    let archive_dir = dir.path().join("backups");
    let archive = archive_dir.join(&name);
    assert_eq!(
        std::fs::metadata(&archive_dir)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&archive)?.permissions().mode() & 0o777,
        0o600
    );
    let contents = unpack_and_validate(&std::fs::read(&archive)?)?;
    let entry = contents
        .entries
        .iter()
        .find(|entry| entry.name == "fixture.json")
        .context("fixture archive entry")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&entry.data)?["credential"],
        "fixture-archive-secret"
    );

    {
        use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};

        let encrypted_name = format!("{name}.enc");
        let encrypted_path = archive_dir.join(&encrypted_name);
        let encrypted = encrypt_with_params(
            &std::fs::read(&archive)?,
            PREFLIGHT_PASSWORD,
            KdfParams {
                log_n: 10,
                ..KdfParams::default()
            },
        )?;
        let encrypted_digest = fg_backup::archive::sha256_hex(&encrypted);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&encrypted_path)?
            .write_all(&encrypted)?;
        let settings_before = store.load_raw("backup")?;
        let fixture_before = store.load_raw("fixture")?;
        let account_before = store.load_raw("account")?;
        let tokens_before = store.load_raw("tokens")?;
        let path = format!("/api/backup/local/{encrypted_name}/preflight");
        let get = Request::builder()
            .uri(path.as_str())
            .header(header::HOST, address.to_string())
            .header(header::COOKIE, admin_cookie.as_str())
            .body(Full::new(Bytes::new()))?;
        let (parts, _) = send_once(address, get).await?;
        assert_eq!(parts.status, StatusCode::UNPROCESSABLE_ENTITY);

        let mut saved_comparison = None;
        let mut account_comparison = None;
        for (token, cookie, body, expected) in [
            (
                None,
                None,
                json!({"password":PREFLIGHT_PASSWORD}),
                StatusCode::UNAUTHORIZED,
            ),
            (
                Some(writer.as_str()),
                None,
                json!({"password":PREFLIGHT_PASSWORD}),
                StatusCode::FORBIDDEN,
            ),
            (
                None,
                Some(viewer_cookie.as_str()),
                json!({"password":PREFLIGHT_PASSWORD}),
                StatusCode::FORBIDDEN,
            ),
            (
                None,
                Some(admin_cookie.as_str()),
                json!({}),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                None,
                Some(admin_cookie.as_str()),
                json!({"password":"fixture-wrong-password"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                None,
                Some(admin_cookie.as_str()),
                json!({"password":PREFLIGHT_PASSWORD}),
                StatusCode::OK,
            ),
            (
                None,
                Some(admin_cookie.as_str()),
                json!({"password":PREFLIGHT_PASSWORD,"keepAccount":false}),
                StatusCode::OK,
            ),
            (
                None,
                Some(admin_cookie.as_str()),
                json!({"password":PREFLIGHT_PASSWORD,"keepAccount":null}),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let mut builder = Request::builder()
                .method(Method::POST)
                .uri(path.as_str())
                .header(header::HOST, address.to_string())
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            if let Some(cookie) = cookie {
                builder = builder.header(header::COOKIE, cookie);
            }
            let request = builder.body(Full::new(serde_json::to_vec(&body)?.into()))?;
            let (parts, response) = send_once(address, request).await?;
            assert_eq!(parts.status, expected);
            assert!(!std::str::from_utf8(&response)?.contains("fixture-"));
            if expected == StatusCode::OK {
                assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
                let preview: Value = serde_json::from_slice(&response)?;
                let keep_account = body["keepAccount"].as_bool().unwrap_or(true);
                assert_eq!(preview["keepAccount"], keep_account);
                assert_eq!(preview["archiveSha256"], encrypted_digest);
                assert_eq!(preview["entryCount"], contents.entries.len());
                assert_eq!(preview["hasAccount"], true);
                assert!(
                    preview["changes"]["unchanged"]
                        .as_array()
                        .is_some_and(|names| names.contains(&json!("fixture.json")))
                );
                let comparison = Some((
                    preview["changes"].clone(),
                    configuration_revision(&preview)?.to_owned(),
                ));
                if keep_account {
                    assert_eq!(
                        preview["changes"]["preserved"],
                        json!(["account.json", "tokens.json"])
                    );
                    let recheck = Request::builder()
                        .method(Method::POST)
                        .uri(format!("{path}/recheck"))
                        .header(header::HOST, address.to_string())
                        .header(header::COOKIE, &admin_cookie)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(
                            serde_json::to_vec(&json!({
                                "archiveSha256": preview["archiveSha256"],
                                "configurationRevision": preview["configurationRevision"],
                                "keepAccount": true,
                                "password": PREFLIGHT_PASSWORD
                            }))?
                            .into(),
                        ))?;
                    let (parts, response) = send_once(address, recheck).await?;
                    assert_eq!(parts.status, StatusCode::NO_CONTENT);
                    assert!(response.is_empty());
                    saved_comparison = comparison;
                } else {
                    assert_eq!(preview["changes"]["preserved"], json!([]));
                    account_comparison = comparison;
                }
            }
        }

        assert_legacy_local_preflight(&archive_dir, address, &admin_cookie).await?;
        assert!(store.load_raw("legacy-example")?.is_none());

        let oversized = "ferrumgate-backup-20210101-000002.zip";
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(archive_dir.join(oversized))?
            .set_len(fg_backup::model::limits::MAX_LOCAL_DOWNLOAD_BYTES + 1)?;
        let request = Request::builder()
            .uri(format!("/api/backup/local/{oversized}/preflight"))
            .header(header::HOST, address.to_string())
            .header(header::COOKIE, admin_cookie.as_str())
            .body(Full::new(Bytes::new()))?;
        let (parts, body) = send_once(address, request).await?;
        assert_eq!(parts.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error": "backup exceeds preflight size limit"})
        );
        std::fs::remove_file(archive_dir.join(oversized))?;

        let plain = Bytes::from(std::fs::read(&archive)?);
        let compare_path = format!("{UPLOAD_PREFLIGHT_PATH}?compare=true");
        let summary_path = format!("{UPLOAD_PREFLIGHT_PATH}?compare=false");
        let account_compare_path = format!("{compare_path}&keepAccount=false");
        let account_summary_path = format!("{summary_path}&keepAccount=false");
        let invalid_path = format!("{UPLOAD_PREFLIGHT_PATH}?compare=maybe");
        let plain_digest = fg_backup::archive::sha256_hex(&plain);
        let (saved_changes, saved_revision) =
            saved_comparison.context("saved archive comparison")?;
        let (account_changes, account_revision) =
            account_comparison.context("account archive comparison")?;
        assert_ne!(saved_revision, account_revision);
        for (identity, expected) in [
            (String::new(), StatusCode::UNAUTHORIZED),
            (
                format!("Authorization: Bearer {writer}\r\n"),
                StatusCode::FORBIDDEN,
            ),
            (
                format!("Cookie: {viewer_cookie}\r\n"),
                StatusCode::FORBIDDEN,
            ),
        ] {
            assert_eq!(
                check_rejected_preflight(address, &identity).await?,
                expected
            );
        }
        for (path, token, cookie, bytes, expected) in [
            (
                UPLOAD_PREFLIGHT_PATH,
                None,
                None,
                plain.clone(),
                StatusCode::UNAUTHORIZED,
            ),
            (
                compare_path.as_str(),
                Some(writer.as_str()),
                None,
                plain.clone(),
                StatusCode::FORBIDDEN,
            ),
            (
                compare_path.as_str(),
                None,
                Some(viewer_cookie.as_str()),
                plain.clone(),
                StatusCode::FORBIDDEN,
            ),
            (
                UPLOAD_PREFLIGHT_PATH,
                None,
                Some(admin_cookie.as_str()),
                Bytes::from_static(b"fixture-invalid-upload"),
                StatusCode::BAD_REQUEST,
            ),
            (
                compare_path.as_str(),
                None,
                Some(admin_cookie.as_str()),
                Bytes::copy_from_slice(&encrypted),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                invalid_path.as_str(),
                None,
                Some(admin_cookie.as_str()),
                plain.clone(),
                StatusCode::BAD_REQUEST,
            ),
            (
                UPLOAD_PREFLIGHT_PATH,
                None,
                Some(admin_cookie.as_str()),
                plain.clone(),
                StatusCode::OK,
            ),
            (
                summary_path.as_str(),
                None,
                Some(admin_cookie.as_str()),
                plain.clone(),
                StatusCode::OK,
            ),
            (
                compare_path.as_str(),
                None,
                Some(admin_cookie.as_str()),
                plain.clone(),
                StatusCode::OK,
            ),
            (
                account_compare_path.as_str(),
                None,
                Some(admin_cookie.as_str()),
                plain.clone(),
                StatusCode::OK,
            ),
            (
                account_summary_path.as_str(),
                None,
                Some(admin_cookie.as_str()),
                plain.clone(),
                StatusCode::OK,
            ),
        ] {
            let mut builder = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::HOST, address.to_string())
                .header(header::CONTENT_TYPE, "application/zip");
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            if let Some(cookie) = cookie {
                builder = builder.header(header::COOKIE, cookie);
            }
            let (parts, response) = send_once(address, builder.body(Full::new(bytes))?).await?;
            assert_eq!(parts.status, expected);
            assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
            assert!(!std::str::from_utf8(&response)?.contains("fixture-"));
            if expected == StatusCode::OK {
                let mut expected = json!({
                    "entryCount": contents.entries.len(),
                    "hasAccount": true,
                    "keepAccount": !path.ends_with("keepAccount=false"),
                    "archiveSha256": plain_digest,
                });
                if path == compare_path {
                    expected["changes"] = saved_changes.clone();
                    expected["configurationRevision"] = json!(saved_revision);
                } else if path == account_compare_path {
                    expected["changes"] = account_changes.clone();
                    expected["configurationRevision"] = json!(account_revision);
                }
                assert_eq!(serde_json::from_slice::<Value>(&response)?, expected);
            }
        }

        let password = header::HeaderValue::from_bytes(PREFLIGHT_PASSWORD.as_bytes())?;
        let encoded = Bytes::copy_from_slice(&encrypted);
        for (path, password, status) in [
            (summary_path.as_str(), password.clone(), StatusCode::OK),
            (compare_path.as_str(), password.clone(), StatusCode::OK),
            (
                compare_path.as_str(),
                header::HeaderValue::from_static("fixture-wrong-password"),
                StatusCode::BAD_REQUEST,
            ),
            (
                compare_path.as_str(),
                header::HeaderValue::from_str(
                    &"y".repeat(fg_backup::model::limits::MAX_PASSWORD_LEN + 1),
                )?,
                StatusCode::BAD_REQUEST,
            ),
            (
                compare_path.as_str(),
                header::HeaderValue::from_bytes(b"\xff")?,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, admin_cookie.as_str())
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("x-backup-password", password)
                .body(Full::new(encoded.clone()))?;
            let (parts, bytes) = send_once(address, request).await?;
            assert_eq!(parts.status, status);
            assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
            let text = std::str::from_utf8(&bytes)?;
            assert!(!text.contains("fixture-archive-secret"));
            assert!(!text.contains("fixture-encrypted-"));
            assert!(!text.contains("fixture-wrong-password"));
            if status == StatusCode::OK {
                let mut expected = json!({
                    "entryCount": contents.entries.len(),
                    "hasAccount": true,
                    "keepAccount": true,
                    "archiveSha256": encrypted_digest,
                });
                if path == compare_path {
                    expected["changes"] = saved_changes.clone();
                    expected["configurationRevision"] = json!(saved_revision);
                }
                assert_eq!(serde_json::from_slice::<Value>(&bytes)?, expected);
            }
        }

        let plain_recheck = format!(
            "{UPLOAD_RECHECK_PATH}?archiveSha256={}&configurationRevision={saved_revision}",
            plain_digest.to_ascii_uppercase()
        );
        let preserve = format!("{plain_recheck}&keepAccount=true");
        let replace = format!("{plain_recheck}&keepAccount=false");
        let confirmed_replace = replace.replace(&saved_revision, &account_revision);
        let wrong_digest = preserve.replace(&plain_digest.to_ascii_uppercase(), &"0".repeat(64));
        let invalid_digest = preserve.replace(&plain_digest.to_ascii_uppercase(), "invalid");
        let encrypted_recheck =
            preserve.replace(&plain_digest.to_ascii_uppercase(), &encrypted_digest);
        let check_recheck = async |path: &str,
                                   identity: Option<(&str, &str)>,
                                   bytes: Bytes,
                                   password: Option<&str>,
                                   expected: StatusCode| {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::HOST, address.to_string());
            if let Some((name, value)) = identity {
                request = request.header(name, value);
            }
            if let Some(password) = password {
                request = request.header("x-backup-password", password.as_bytes());
            }
            let (parts, bytes) = send_once(address, request.body(Full::new(bytes))?).await?;
            assert_eq!(parts.status, expected, "{path}");
            assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
            assert!(!std::str::from_utf8(&bytes)?.contains("fixture-"));
            if expected == StatusCode::NO_CONTENT {
                assert!(bytes.is_empty());
            }
            Ok::<_, anyhow::Error>(())
        };
        let writer = format!("Bearer {writer}");
        let admin = Some(("cookie", admin_cookie.as_str()));
        for (identity, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some(("authorization", writer.as_str())),
                StatusCode::FORBIDDEN,
            ),
            (
                Some(("cookie", viewer_cookie.as_str())),
                StatusCode::FORBIDDEN,
            ),
        ] {
            check_recheck(&preserve, identity, plain.clone(), None, expected).await?;
        }
        for (path, expected) in [
            (&plain_recheck, StatusCode::BAD_REQUEST),
            (&invalid_digest, StatusCode::BAD_REQUEST),
            (&wrong_digest, StatusCode::CONFLICT),
            (&replace, StatusCode::CONFLICT),
            (&preserve, StatusCode::NO_CONTENT),
            (&confirmed_replace, StatusCode::NO_CONTENT),
        ] {
            check_recheck(path, admin, plain.clone(), None, expected).await?;
        }
        for (password, expected) in [
            (None, StatusCode::UNPROCESSABLE_ENTITY),
            (Some("fixture-wrong-password"), StatusCode::BAD_REQUEST),
            (Some(PREFLIGHT_PASSWORD), StatusCode::NO_CONTENT),
        ] {
            check_recheck(
                &encrypted_recheck,
                admin,
                encoded.clone(),
                password,
                expected,
            )
            .await?;
        }
        let encrypted_stage = encrypted_recheck.replacen(UPLOAD_RECHECK_PATH, CANDIDATE_PATH, 1);
        let candidate = async |method: Method,
                               path: &str,
                               identity: Option<(&str, &str)>,
                               bytes: Bytes,
                               password: Option<&str>,
                               expected: StatusCode| {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, address.to_string())
                .header(header::CONTENT_TYPE, "application/json");
            if let Some((name, value)) = identity {
                request = request.header(name, value);
            }
            if let Some(password) = password {
                request = request.header("x-backup-password", password.as_bytes());
            }
            let (parts, body) = send_once(address, request.body(Full::new(bytes))?).await?;
            assert_eq!(parts.status, expected, "{path}");
            assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
            assert!(!std::str::from_utf8(&body)?.contains("fixture-archive-secret"));
            assert!(!std::str::from_utf8(&body)?.contains(PREFLIGHT_PASSWORD));
            Ok::<_, anyhow::Error>(body)
        };
        for (identity, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some(("authorization", writer.as_str())),
                StatusCode::FORBIDDEN,
            ),
            (
                Some(("cookie", viewer_cookie.as_str())),
                StatusCode::FORBIDDEN,
            ),
            (admin, StatusCode::NOT_FOUND),
        ] {
            candidate(
                Method::GET,
                CANDIDATE_PATH,
                identity,
                Bytes::new(),
                None,
                expected,
            )
            .await?;
        }
        let do_stage = |path, expected| {
            candidate(
                Method::POST,
                path,
                admin,
                encoded.clone(),
                Some(PREFLIGHT_PASSWORD),
                expected,
            )
        };
        let wrong_stage = encrypted_stage.replace(&encrypted_digest, &"0".repeat(64));
        let replace_stage = encrypted_stage.replace("keepAccount=true", "keepAccount=false");
        do_stage(&wrong_stage, StatusCode::CONFLICT).await?;
        do_stage(&replace_stage, StatusCode::BAD_REQUEST).await?;
        {
            let _transaction = fg_config::confirm::lock_for_restore(store.dir())?;
            check_recheck(&preserve, admin, plain.clone(), None, StatusCode::CONFLICT).await?;
            do_stage(&encrypted_stage, StatusCode::CONFLICT).await?;
        }
        let archive_revision = async || -> Result<String> {
            let listed = candidate(
                Method::GET,
                "/api/backup/list",
                admin,
                Bytes::new(),
                None,
                StatusCode::OK,
            )
            .await?;
            let listed: Value = serde_json::from_slice(&listed)?;
            listed["backups"]
                .as_array()
                .context("local archive list")?
                .iter()
                .find(|entry| entry["name"] == encrypted_name)
                .and_then(|entry| entry["archiveRevision"].as_str())
                .map(str::to_owned)
                .context("listed encrypted archive revision")
        };
        let local_stage = format!("{CANDIDATE_PATH}/local/{encrypted_name}");
        let stage_local = async |identity, body: &Value, expected| {
            candidate(
                Method::POST,
                &local_stage,
                identity,
                Bytes::from(body.to_string()),
                None,
                expected,
            )
            .await
        };
        let mut local_request = json!({
            "archiveRevision": archive_revision().await?,
            "archiveSha256": encrypted_digest,
            "configurationRevision": saved_revision,
        });
        for (identity, status) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some(("authorization", writer.as_str())),
                StatusCode::FORBIDDEN,
            ),
            (
                Some(("cookie", viewer_cookie.as_str())),
                StatusCode::FORBIDDEN,
            ),
            (admin, StatusCode::UNPROCESSABLE_ENTITY),
        ] {
            stage_local(identity, &local_request, status).await?;
        }
        let replacement = archive_dir.join("replacement");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&replacement)?
            .write_all(&encrypted)?;
        std::fs::rename(&replacement, &encrypted_path)?;
        local_request["password"] = json!(PREFLIGHT_PASSWORD);
        stage_local(admin, &local_request, StatusCode::CONFLICT).await?;
        let current_revision = archive_revision().await?;
        assert_ne!(local_request["archiveRevision"], current_revision);
        local_request["archiveRevision"] = json!(current_revision);
        for field in ["archiveSha256", "configurationRevision"] {
            let mut stale = local_request.clone();
            stale[field] = json!("0".repeat(64));
            stage_local(admin, &stale, StatusCode::CONFLICT).await?;
        }
        let staged = stage_local(admin, &local_request, StatusCode::CREATED).await?;
        let staged: Value = serde_json::from_slice(&staged)?;
        let id = staged["candidateId"]
            .as_str()
            .context("candidate identity")?;
        assert_eq!(id.len(), 32);
        assert!((1..=300).contains(&staged["expiresInSeconds"].as_u64().context("lifetime")?));
        assert_eq!(staged["archiveSha256"], encrypted_digest);
        assert_eq!(staged["configurationRevision"], saved_revision);
        assert_eq!(staged["changes"], saved_changes);
        assert_eq!(staged["keepAccount"], true);
        let body = candidate(
            Method::GET,
            CANDIDATE_PATH,
            admin,
            Bytes::new(),
            None,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(serde_json::from_slice::<Value>(&body)?["candidateId"], id);
        do_stage(&encrypted_stage, StatusCode::CONFLICT).await?;

        let selected = Bytes::from(json!({"candidateId": id}).to_string());
        let candidate_recheck = |password, expected| {
            candidate(
                Method::POST,
                CANDIDATE_RECHECK_PATH,
                admin,
                selected.clone(),
                password,
                expected,
            )
        };
        candidate_recheck(None, StatusCode::UNPROCESSABLE_ENTITY).await?;
        candidate_recheck(Some(PREFLIGHT_PASSWORD), StatusCode::NO_CONTENT).await?;
        let policy_identity = Bytes::from(
            json!({
                "candidateId": id,
                "archiveSha256": encrypted_digest,
                "configurationRevision": saved_revision,
            })
            .to_string(),
        );
        for (password, expected) in [
            (None, StatusCode::UNPROCESSABLE_ENTITY),
            (Some("wrong-password"), StatusCode::BAD_REQUEST),
            (Some(PREFLIGHT_PASSWORD), StatusCode::OK),
        ] {
            let body = candidate(
                Method::POST,
                PREVIEW_COMBINED,
                admin,
                policy_identity.clone(),
                password,
                expected,
            )
            .await?;
            assert!(!std::str::from_utf8(&body)?.contains("fixture-backup-secret"));
            if expected == StatusCode::OK {
                let settings = json!({"schedule":"@every 24h", "keepCount":4, "keepDays":10});
                assert_eq!(
                    serde_json::from_slice::<Value>(&body)?,
                    json!({"current":settings, "archived":settings})
                );
                assert_eq!(store.load_raw("backup")?, settings_before);
            }
        }
        for (path, fields) in [
            (PREVIEW_RETENTION, json!({"keepCount":4, "keepDays":10})),
            (PREVIEW_SCHEDULE, json!({"schedule":"@every 24h"})),
        ] {
            candidate(
                Method::POST,
                path,
                admin,
                policy_identity.clone(),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await?;
            let body = candidate(
                Method::POST,
                path,
                admin,
                policy_identity.clone(),
                Some(PREFLIGHT_PASSWORD),
                StatusCode::OK,
            )
            .await?;
            assert_eq!(
                serde_json::from_slice::<Value>(&body)?,
                json!({"current": fields, "archived": fields})
            );
            assert_eq!(store.load_raw("backup")?, settings_before);
        }
        std::fs::write(
            dir.path().join("fixture.json"),
            br#"{"fixture":"concurrent-config"}"#,
        )?;
        check_recheck(&preserve, admin, plain, None, StatusCode::CONFLICT).await?;
        candidate_recheck(Some(PREFLIGHT_PASSWORD), StatusCode::CONFLICT).await?;
        let wrong_id = format!("{CANDIDATE_PATH}?candidateId={}", "0".repeat(32));
        candidate(
            Method::DELETE,
            &wrong_id,
            admin,
            Bytes::new(),
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;
        let selected_path = format!("{CANDIDATE_PATH}?candidateId={id}");
        candidate(
            Method::DELETE,
            &selected_path,
            admin,
            Bytes::new(),
            None,
            StatusCode::NO_CONTENT,
        )
        .await?;
        candidate_recheck(Some(PREFLIGHT_PASSWORD), StatusCode::NOT_FOUND).await?;
        candidate(
            Method::GET,
            CANDIDATE_PATH,
            admin,
            Bytes::new(),
            None,
            StatusCode::NOT_FOUND,
        )
        .await?;
        std::fs::write(
            dir.path().join("fixture.json"),
            fixture_before.as_deref().context("saved fixture")?,
        )?;

        let (parts, bytes) = send_once(
            address,
            Request::builder()
                .method(Method::POST)
                .uri(UPLOAD_PREFLIGHT_PATH)
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, admin_cookie.as_str())
                .header("x-backup-password", password)
                .header("x-backup-password", "fixture-wrong-password")
                .body(Full::new(encoded))?,
        )
        .await?;
        assert_eq!(parts.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes)?,
            json!({"error": "invalid backup preflight password header"})
        );
        let archive_without_account = Bytes::from(fg_backup::pack_entries(
            &[fg_backup::ArchiveEntry {
                name: "fixture.json".into(),
                data: br#"{"enabled":true}"#.to_vec(),
            }],
            OffsetDateTime::UNIX_EPOCH,
        )?);
        for path in [&account_compare_path, &account_summary_path] {
            let (parts, bytes) = send_once(
                address,
                Request::builder()
                    .method(Method::POST)
                    .uri(path.as_str())
                    .header(header::HOST, address.to_string())
                    .header(header::COOKIE, admin_cookie.as_str())
                    .header(header::CONTENT_TYPE, "application/zip")
                    .body(Full::new(archive_without_account.clone()))?,
            )
            .await?;
            assert_eq!(parts.status, StatusCode::BAD_REQUEST);
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes)?,
                json!({"error": "backup archive does not contain account.json"})
            );
        }
        let mut oversized = TcpStream::connect(address).await?;
        oversized
            .write_all(format!(
                "POST {UPLOAD_PREFLIGHT_PATH} HTTP/1.1\r\nHost: {address}\r\nCookie: {admin_cookie}\r\nContent-Length: {}\r\n\r\n",
                fg_backup::model::limits::MAX_UPLOAD_BYTES + 1,
            ).as_bytes())
            .await?;
        let mut status_line = String::new();
        BufReader::new(oversized)
            .read_line(&mut status_line)
            .await?;
        assert!(status_line.starts_with("HTTP/1.1 413 "), "{status_line}");
        assert_eq!(store.load_raw("backup")?, settings_before);
        assert_eq!(store.load_raw("fixture")?, fixture_before);
        assert_eq!(store.load_raw("account")?, account_before);
        assert_eq!(store.load_raw("tokens")?, tokens_before);
        assert_eq!(store.versions("backup")?.len(), 1);
        assert_eq!(std::fs::read(encrypted_path)?, encrypted);
        for entry in std::fs::read_dir(dir.path())? {
            assert!(!entry?.file_name().to_string_lossy().starts_with("backup-"));
        }
    }
    stop_backup(&mut child).await?;
    let audit = std::fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(audit.contains(&format!("\"path\":\"/api/backup/local/{name}\"")));
    assert!(audit.contains("\"path\":\"/api/backup/settings\""));
    assert!(audit.contains(&format!("\"path\":\"{UPLOAD_RECHECK_PATH}\"")));
    assert!(!audit.contains("archiveSha256="));
    assert!(!audit.contains("fixture-archive-secret"));
    assert!(!audit.contains("fixture-backup-secret"));
    assert!(!audit.contains("fixture-attempted-password"));
    assert!(!audit.contains("fixture-not-for-logs"));
    assert!(!audit.contains(PREFLIGHT_PASSWORD));
    assert!(!audit.contains("fixture-wrong-password"));

    let (mut restarted, address, _restarted_logs) = start_backup(dir.path(), &[]).await?;
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let status_request = || {
            Request::builder()
                .uri("/api/backup/status")
                .header(header::HOST, address.to_string())
                .header(header::AUTHORIZATION, format!("Bearer {reader}"))
                .body(Full::new(Bytes::new()))
        };
        let active = loop {
            let response = sender.send_request(status_request()?).await?;
            assert_eq!(response.status(), StatusCode::OK);
            let status: Value =
                serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
            if status["nextRunAt"].is_string() {
                break status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        assert_eq!(active["enabled"], true);
        assert_eq!(active["schedule"], "@every 24h");

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let response = sender.send_request(status_request()?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let repeated: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(repeated["nextRunAt"], active["nextRunAt"]);
        let request = Request::builder()
            .uri(RETENTION_PATH)
            .header(header::HOST, address.to_string())
            .header(header::AUTHORIZATION, format!("Bearer {reader}"))
            .body(Full::new(Bytes::new()))?;
        let response = sender.send_request(request).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let preview: Value =
            serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(preview["keepCount"], 4);
        assert_eq!(preview["keepDays"], 10);
        assert_eq!(preview["candidates"].as_array().unwrap().len(), 8);
        assert!(dir.path().join("backups").join(&name).is_file());
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    stop_backup(&mut restarted).await?;

    let (mut demo, address, _demo_logs) = start_backup(dir.path(), &["--demo"]).await?;
    assert_eq!(
        check_rejected_preflight(address, &format!("Cookie: {admin_cookie}\r\n")).await?,
        StatusCode::FORBIDDEN
    );
    stop_backup(&mut demo).await
}

#[tokio::test]
async fn restores_observed_local_backup_policy_and_can_roll_it_back() -> Result<()> {
    use std::{
        collections::BTreeMap,
        time::{Duration, SystemTime},
    };

    const APPLY: &str = "/api/system/restore/candidate/apply-backup-retention";
    const APPLY_SCHEDULE: &str = "/api/system/restore/candidate/apply-backup-schedule";
    const APPLY_COMBINED: &str =
        "/api/system/restore/candidate/apply-backup-schedule-and-retention";
    const PREVIEW_AUTOMATIC: &str = "/api/system/restore/candidate/preview-backup-local-policy";
    const APPLY_AUTOMATIC: &str = "/api/system/restore/candidate/apply-backup-local-policy";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("storage", &json!({}))?;
    store.save("ferrumgate", &json!({"restrictOutbound": true}))?;
    store.save("backup", &json!({
        "settings": {"keepCount": 7, "keepDays": 0, "encrypt": true, "password": "current-fixture-password"}
    }))?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-backup$123"))?;
    accounts.change_credentials("Fixture-backup$123", "operator", "Local-backup$Fixture123")?;
    let admin = accounts
        .login("operator", "Local-backup$Fixture123")?
        .context("fixture administrator session")?;
    accounts.add_readonly_user(&admin.token, "viewer", "Local-observe$Fixture123")?;
    let viewer = accounts
        .login("viewer", "Local-observe$Fixture123")?
        .context("fixture read-only session")?;
    let admin_cookie = format!("gately_token={}", admin.token);
    let viewer_cookie = format!("gately_token={}", viewer.token);
    drop(accounts);

    let token_store = TokenManager::open(store.clone(), ["backup".into()], Instant::now())?;
    let (_, writer) = token_store.create(
        TokenInput {
            name: "backup-writer".into(),
            scopes: vec!["backup:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        OffsetDateTime::now_utc(),
    )?;
    let bearer = format!("Bearer {writer}");
    drop(token_store);

    let source = tempfile::tempdir()?;
    std::fs::write(source.path().join("account.json"), "{}")?;
    std::fs::write(
        source.path().join("ferrumgate.json"),
        br#"{"restrictOutbound": false}"#,
    )?;
    std::fs::write(
        source.path().join("backup.json"),
        br#"{"settings":{
        "keepCount": 3, "keepDays": 42, "enable": true, "schedule": "@hourly"
    }}"#,
    )?;
    let archive = Bytes::from(fg_backup::archive::pack_config_dir(
        source.path(),
        OffsetDateTime::now_utc(),
    )?);
    let (mut child, address, _logs) = start_backup(directory.path(), &[]).await?;
    let call = async |method, path: &str, identity: Option<(&str, &str)>, body| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONTENT_TYPE, "application/json");
        if let Some((name, value)) = identity {
            request = request.header(name, value);
        }
        send_once(address, request.body(Full::new(body))?).await
    };
    let admin = Some(("cookie", admin_cookie.as_str()));
    let stage_archive = async |archive: &Bytes| -> Result<Value> {
        let digest = fg_backup::archive::sha256_hex(archive);
        let (preview, body) = call(
            Method::POST,
            "/api/system/restore/preflight?compare=true&keepAccount=true",
            admin,
            archive.clone(),
        )
        .await?;
        assert_eq!(preview.status, StatusCode::OK);
        let preview: Value = serde_json::from_slice(&body)?;
        let revision = configuration_revision(&preview)?;
        let path = format!(
            "{CANDIDATE_PATH}?archiveSha256={digest}&configurationRevision={revision}&keepAccount=true"
        );
        let (staged, body) = call(Method::POST, &path, admin, archive.clone()).await?;
        assert_eq!(staged.status, StatusCode::CREATED);
        let receipt: Value = serde_json::from_slice(&body)?;
        Ok(json!({
            "candidateId": receipt["candidateId"],
            "archiveSha256": receipt["archiveSha256"],
            "configurationRevision": receipt["configurationRevision"],
        }))
    };
    let stage = async || stage_archive(&archive).await;
    let apply = async |identity, request: &Value| {
        call(
            Method::POST,
            APPLY,
            identity,
            Bytes::from(request.to_string()),
        )
        .await
    };
    let preview_fields = async |path: &str, identity, request: &Value| {
        call(
            Method::POST,
            path,
            identity,
            Bytes::from(request.to_string()),
        )
        .await
    };
    let preview_policy =
        async |identity, request: &Value| preview_fields(PREVIEW_COMBINED, identity, request).await;

    let stale = stage().await?;
    // Ordinary saved settings can change without writing a confirmation state.
    let mut disk = store.load_raw("backup")?.context("initial saved backup")?;
    disk.extend_from_slice(b"\n ");
    std::fs::write(directory.path().join("backup.json"), &disk)?;
    assert_eq!(apply(admin, &stale).await?.0.status, StatusCode::CONFLICT);
    for path in [
        PREVIEW_COMBINED,
        PREVIEW_RETENTION,
        PREVIEW_SCHEDULE,
        PREVIEW_AUTOMATIC,
    ] {
        assert_eq!(
            preview_fields(path, admin, &stale).await?.0.status,
            StatusCode::CONFLICT,
            "{path}"
        );
    }
    assert_eq!(store.load_raw("backup")?, Some(disk.clone()));
    let discard = format!(
        "{CANDIDATE_PATH}?candidateId={}",
        stale["candidateId"].as_str().context("stale id")?
    );
    assert_eq!(
        call(Method::DELETE, &discard, admin, Bytes::new())
            .await?
            .0
            .status,
        StatusCode::NO_CONTENT
    );
    let selected = stage().await?;
    for (identity, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (
            Some(("cookie", viewer_cookie.as_str())),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(("authorization", bearer.as_str())),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(apply(identity, &selected).await?.0.status, expected);
        for path in [
            PREVIEW_COMBINED,
            PREVIEW_RETENTION,
            PREVIEW_SCHEDULE,
            PREVIEW_AUTOMATIC,
            APPLY_AUTOMATIC,
        ] {
            assert_eq!(
                preview_fields(path, identity, &selected).await?.0.status,
                expected,
                "{path}"
            );
        }
    }
    let mut wrong = selected.clone();
    wrong["archiveSha256"] = json!("0".repeat(64));
    assert_eq!(apply(admin, &wrong).await?.0.status, StatusCode::CONFLICT);
    assert_eq!(
        preview_policy(admin, &wrong).await?.0.status,
        StatusCode::CONFLICT
    );
    fg_config::confirm::begin_wait_restart(
        directory.path(),
        BTreeMap::from([("fixture".into(), None)]),
        Duration::from_secs(300),
        SystemTime::now(),
    )?;
    assert_eq!(
        apply(admin, &selected).await?.0.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        preview_policy(admin, &selected).await?.0.status,
        StatusCode::CONFLICT
    );
    assert!(fg_config::confirm::read_status(directory.path())?.is_some());
    assert_eq!(store.load_raw("backup")?, Some(disk.clone()));
    assert!(store.versions("backup")?.is_empty());
    fg_config::confirm::discard(directory.path());

    let discard = format!(
        "{CANDIDATE_PATH}?candidateId={}",
        selected["candidateId"].as_str().context("selected id")?
    );
    assert_eq!(
        call(Method::DELETE, &discard, admin, Bytes::new())
            .await?
            .0
            .status,
        StatusCode::NO_CONTENT
    );
    for (path, settings, expected) in [
        (
            PREVIEW_RETENTION,
            json!({"enable": true, "keepCount": 3, "keepDays": 42}),
            json!({
                "current": {"keepCount": 7, "keepDays": 0},
                "archived": {"keepCount": 3, "keepDays": 42}
            }),
        ),
        (
            PREVIEW_SCHEDULE,
            json!({"enable": true, "schedule": "@hourly"}),
            json!({
                "current": {"schedule": fg_backup::model::limits::DEFAULT_SCHEDULE},
                "archived": {"schedule": "@hourly"}
            }),
        ),
    ] {
        std::fs::write(
            source.path().join("backup.json"),
            serde_json::to_vec(&json!({"settings": settings}))?,
        )?;
        let partial = Bytes::from(fg_backup::archive::pack_config_dir(
            source.path(),
            OffsetDateTime::now_utc(),
        )?);
        let request = stage_archive(&partial).await?;
        let (parts, body) = preview_fields(path, admin, &request).await?;
        assert_eq!(parts.status, StatusCode::OK, "{path}");
        assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(serde_json::from_slice::<Value>(&body)?, expected);
        assert_eq!(
            preview_policy(admin, &request).await?.0.status,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
        assert_eq!(store.load_raw("backup")?, Some(disk.clone()));
        assert!(store.versions("backup")?.is_empty());
        let discard = format!(
            "{CANDIDATE_PATH}?candidateId={}",
            request["candidateId"]
                .as_str()
                .context("partial candidate ID")?
        );
        assert_eq!(
            call(Method::DELETE, &discard, admin, Bytes::new())
                .await?
                .0
                .status,
            StatusCode::NO_CONTENT
        );
    }
    let selected = stage().await?;
    let account = store.load_raw("account")?;
    let settings = store.load_raw("ferrumgate")?;
    let tokens = store.load_raw("tokens")?;
    let (parts, body) = apply(admin, &selected).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed": true})
    );
    assert_eq!(
        apply(admin, &selected).await?.0.status,
        StatusCode::NOT_FOUND
    );
    let original: Value = serde_json::from_slice(&disk)?;
    let mut restored = original.clone();
    restored["settings"]["keepCount"] = json!(3);
    restored["settings"]["keepDays"] = json!(42);
    assert_eq!(
        serde_json::from_slice::<Value>(&store.load_raw("backup")?.context("restored backup")?)?,
        restored
    );
    assert_eq!(store.load_raw("account")?, account);
    assert_eq!(store.load_raw("tokens")?, tokens);
    assert_eq!(store.load_raw("ferrumgate")?, settings);
    let versions = store.versions("backup")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("backup", &versions[0].id)?, disk);

    let (parts, body) = apply(admin, &stage().await?).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert!(!parts.headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed": false})
    );
    assert_eq!(store.versions("backup")?.len(), 1);

    let before_schedule = store.load_raw("backup")?.context("restored retention")?;
    for incomplete in [
        json!({"schedule": "@hourly"}),
        json!({"keepCount": 9}),
        json!({"keepDays": 15}),
    ] {
        std::fs::write(
            source.path().join("backup.json"),
            serde_json::to_vec(&json!({"settings": incomplete}))?,
        )?;
        let partial = Bytes::from(fg_backup::archive::pack_config_dir(
            source.path(),
            OffsetDateTime::now_utc(),
        )?);
        let request = stage_archive(&partial).await?;
        for path in [PREVIEW_RETENTION, APPLY] {
            let (parts, body) = preview_fields(path, admin, &request).await?;
            assert_eq!(parts.status, StatusCode::BAD_REQUEST, "{path}: {body:?}");
        }
        assert_eq!(store.load_raw("backup")?, Some(before_schedule.clone()));
        assert_eq!(store.versions("backup")?.len(), 1);
        let id = request["candidateId"].as_str().context("candidate id")?;
        let discard = format!("{CANDIDATE_PATH}?candidateId={id}");
        assert_eq!(
            call(Method::DELETE, &discard, admin, Bytes::new())
                .await?
                .0
                .status,
            StatusCode::NO_CONTENT
        );
    }
    let apply_schedule = async |request: &Value| {
        call(
            Method::POST,
            APPLY_SCHEDULE,
            admin,
            Bytes::from(request.to_string()),
        )
        .await
    };
    for settings in [
        json!({"enable":true}),
        json!({"enable":true,"schedule":"  "}),
        json!({"enable":true,"schedule":"not a schedule"}),
    ] {
        std::fs::write(
            source.path().join("backup.json"),
            serde_json::to_vec(&json!({"settings":settings}))?,
        )?;
        let invalid = Bytes::from(fg_backup::archive::pack_config_dir(
            source.path(),
            OffsetDateTime::now_utc(),
        )?);
        let request = stage_archive(&invalid).await?;
        assert_eq!(
            apply_schedule(&request).await?.0.status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(store.load_raw("backup")?, Some(before_schedule.clone()));
        assert_eq!(store.versions("backup")?.len(), 1);
        let discard = format!(
            "{CANDIDATE_PATH}?candidateId={}",
            request["candidateId"]
                .as_str()
                .context("invalid schedule candidate ID")?
        );
        assert_eq!(
            call(Method::DELETE, &discard, admin, Bytes::new())
                .await?
                .0
                .status,
            StatusCode::NO_CONTENT
        );
    }

    let selected = stage().await?;
    assert_eq!(
        call(
            Method::POST,
            APPLY_SCHEDULE,
            Some(("authorization", bearer.as_str())),
            Bytes::from(selected.to_string()),
        )
        .await?
        .0
        .status,
        StatusCode::FORBIDDEN
    );
    let (parts, body) = apply_schedule(&selected).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed":true})
    );
    assert_eq!(
        apply_schedule(&selected).await?.0.status,
        StatusCode::NOT_FOUND
    );
    restored["settings"]["schedule"] = json!("@hourly");
    assert_eq!(
        serde_json::from_slice::<Value>(&store.load_raw("backup")?.context("restored schedule")?)?,
        restored
    );
    assert_eq!(store.load_raw("account")?, account);
    assert_eq!(store.load_raw("tokens")?, tokens);
    assert_eq!(store.load_raw("ferrumgate")?, settings);
    assert_eq!(store.versions("backup")?.len(), 2);
    let schedule_version = store
        .versions("backup")?
        .into_iter()
        .find(|version| version.id != versions[0].id)
        .context("schedule restore history")?;
    assert_eq!(
        store.read_version("backup", &schedule_version.id)?,
        before_schedule
    );
    let (parts, body) = apply_schedule(&stage().await?).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert!(!parts.headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed":false})
    );
    assert_eq!(store.versions("backup")?.len(), 2);

    let before_combined = store.load_raw("backup")?.context("restored schedule")?;
    let apply_combined = async |identity, request: &Value| {
        call(
            Method::POST,
            APPLY_COMBINED,
            identity,
            Bytes::from(request.to_string()),
        )
        .await
    };
    for settings in [
        json!({"schedule":"not a schedule","keepCount":5,"keepDays":8}),
        json!({"schedule":"@daily","keepCount":5,"keepDays":u32::MAX}),
        json!({"schedule":"@daily","keepCount":5}),
        json!({"keepCount":5,"keepDays":8}),
    ] {
        std::fs::write(
            source.path().join("backup.json"),
            serde_json::to_vec(&json!({"settings": settings}))?,
        )?;
        let invalid = Bytes::from(fg_backup::archive::pack_config_dir(
            source.path(),
            OffsetDateTime::now_utc(),
        )?);
        let request = stage_archive(&invalid).await?;
        assert_eq!(
            apply_combined(admin, &request).await?.0.status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            preview_policy(admin, &request).await?.0.status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(store.load_raw("backup")?, Some(before_combined.clone()));
        assert_eq!(store.versions("backup")?.len(), 2);
        let discard = format!(
            "{CANDIDATE_PATH}?candidateId={}",
            request["candidateId"]
                .as_str()
                .context("invalid combined candidate ID")?
        );
        assert_eq!(
            call(Method::DELETE, &discard, admin, Bytes::new())
                .await?
                .0
                .status,
            StatusCode::NO_CONTENT
        );
    }

    std::fs::write(
        source.path().join("backup.json"),
        br#"{"settings":{"schedule":"@daily","keepCount":5,"keepDays":8,"enable":true}}"#,
    )?;
    let combined = Bytes::from(fg_backup::archive::pack_config_dir(
        source.path(),
        OffsetDateTime::now_utc(),
    )?);
    let selected = stage_archive(&combined).await?;
    assert_eq!(
        apply_combined(Some(("authorization", bearer.as_str())), &selected)
            .await?
            .0
            .status,
        StatusCode::FORBIDDEN
    );
    let mut wrong_revision = selected.clone();
    wrong_revision["configurationRevision"] = json!("0".repeat(64));
    assert_eq!(
        apply_combined(admin, &wrong_revision).await?.0.status,
        StatusCode::CONFLICT
    );
    assert_eq!(store.load_raw("backup")?, Some(before_combined.clone()));
    assert_eq!(store.versions("backup")?.len(), 2);

    for _ in 0..2 {
        let (parts, body) = preview_policy(admin, &selected).await?;
        assert_eq!(parts.status, StatusCode::OK);
        assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({
                "current":{"schedule":"@hourly", "keepCount":3, "keepDays":42},
                "archived":{"schedule":"@daily", "keepCount":5, "keepDays":8}
            })
        );
        assert_eq!(store.load_raw("backup")?, Some(before_combined.clone()));
        assert_eq!(store.versions("backup")?.len(), 2);
    }
    let (parts, body) = apply_combined(admin, &selected).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(
        preview_policy(admin, &selected).await?.0.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(parts.headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed": true})
    );
    assert_eq!(
        apply_combined(admin, &selected).await?.0.status,
        StatusCode::NOT_FOUND
    );
    restored["settings"]["schedule"] = json!("@daily");
    restored["settings"]["keepCount"] = json!(5);
    restored["settings"]["keepDays"] = json!(8);
    assert_eq!(
        serde_json::from_slice::<Value>(&store.load_raw("backup")?.context("combined restore")?)?,
        restored
    );
    assert_eq!(store.load_raw("account")?, account);
    assert_eq!(store.load_raw("tokens")?, tokens);
    assert_eq!(store.load_raw("ferrumgate")?, settings);
    let combined_versions = store.versions("backup")?;
    assert_eq!(combined_versions.len(), 3);
    let combined_version = combined_versions
        .into_iter()
        .find(|version| version.id != versions[0].id && version.id != schedule_version.id)
        .context("combined restore history")?;
    assert_eq!(
        store.read_version("backup", &combined_version.id)?,
        before_combined
    );
    let (parts, body) = apply_combined(admin, &stage_archive(&combined).await?).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert!(!parts.headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed": false})
    );
    assert_eq!(store.versions("backup")?.len(), 3);

    let before_automatic = store.load_raw("backup")?.context("saved combined policy")?;
    std::fs::write(
        source.path().join("backup.json"),
        br#"{"settings":{"schedule":"@every 2h","keepCount":9,"keepDays":15}}"#,
    )?;
    let implicit = Bytes::from(fg_backup::archive::pack_config_dir(
        source.path(),
        OffsetDateTime::now_utc(),
    )?);
    let selected = stage_archive(&implicit).await?;
    for path in [PREVIEW_AUTOMATIC, APPLY_AUTOMATIC] {
        assert_eq!(
            preview_fields(path, admin, &selected).await?.0.status,
            StatusCode::BAD_REQUEST,
            "{path} requires explicit enablement"
        );
    }
    assert_eq!(store.load_raw("backup")?, Some(before_automatic.clone()));
    assert_eq!(store.versions("backup")?.len(), 3);
    let discard = format!(
        "{CANDIDATE_PATH}?candidateId={}",
        selected["candidateId"]
            .as_str()
            .context("implicit enablement candidate ID")?
    );
    assert_eq!(
        call(Method::DELETE, &discard, admin, Bytes::new())
            .await?
            .0
            .status,
        StatusCode::NO_CONTENT
    );

    std::fs::write(
        source.path().join("backup.json"),
        br#"{"settings":{"enable":true,"schedule":"@every 2h","keepCount":9,"keepDays":15,"password":"archived-fixture-password"}}"#,
    )?;
    let automatic = Bytes::from(fg_backup::archive::pack_config_dir(
        source.path(),
        OffsetDateTime::now_utc(),
    )?);
    let selected = stage_archive(&automatic).await?;
    let (parts, body) = preview_fields(PREVIEW_AUTOMATIC, admin, &selected).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({
            "current":{"enable":false,"schedule":"@daily","keepCount":5,"keepDays":8},
            "archived":{"enable":true,"schedule":"@every 2h","keepCount":9,"keepDays":15}
        })
    );
    assert_eq!(store.load_raw("backup")?, Some(before_automatic.clone()));
    assert_eq!(store.versions("backup")?.len(), 3);
    let (parts, body) = preview_fields(APPLY_AUTOMATIC, admin, &selected).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed":true})
    );
    assert_eq!(
        preview_fields(APPLY_AUTOMATIC, admin, &selected)
            .await?
            .0
            .status,
        StatusCode::NOT_FOUND
    );
    restored["settings"]["enable"] = json!(true);
    restored["settings"]["schedule"] = json!("@every 2h");
    restored["settings"]["keepCount"] = json!(9);
    restored["settings"]["keepDays"] = json!(15);
    assert_eq!(
        serde_json::from_slice::<Value>(
            &store
                .load_raw("backup")?
                .context("restored automatic policy")?
        )?,
        restored
    );
    assert_eq!(store.load_raw("account")?, account);
    assert_eq!(store.load_raw("tokens")?, tokens);
    assert_eq!(store.load_raw("ferrumgate")?, settings);
    let automatic_versions = store.versions("backup")?;
    assert_eq!(automatic_versions.len(), 4);
    let automatic_version = automatic_versions
        .into_iter()
        .find(|version| {
            version.id != versions[0].id
                && version.id != schedule_version.id
                && version.id != combined_version.id
        })
        .context("automatic restore history")?;
    assert_eq!(
        store.read_version("backup", &automatic_version.id)?,
        before_automatic
    );
    let (parts, body) =
        preview_fields(APPLY_AUTOMATIC, admin, &stage_archive(&automatic).await?).await?;
    assert_eq!(parts.status, StatusCode::OK);
    assert!(!parts.headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"changed":false})
    );
    assert_eq!(store.versions("backup")?.len(), 4);

    let active_schedule = async |address: SocketAddr| -> Result<Value> {
        let (parts, body) = send_once(
            address,
            Request::builder()
                .uri("/api/backup/status")
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, &admin_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
        assert_eq!(parts.status, StatusCode::OK);
        Ok(serde_json::from_slice(&body)?)
    };
    let active = async |address| -> Result<Value> {
        let (parts, body) = send_once(
            address,
            Request::builder()
                .uri(RETENTION_PATH)
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, &admin_cookie)
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
        assert_eq!(parts.status, StatusCode::OK);
        Ok(serde_json::from_slice(&body)?)
    };
    assert_eq!(active(address).await?["keepCount"], 7);
    assert_eq!(active_schedule(address).await?["enabled"], false);
    assert_eq!(
        active_schedule(address).await?["schedule"],
        fg_backup::model::limits::DEFAULT_SCHEDULE
    );
    stop_backup(&mut child).await?;
    let (mut child, address, _logs) = start_backup(directory.path(), &[]).await?;
    assert_eq!(active(address).await?["keepCount"], 9);
    assert_eq!(active(address).await?["keepDays"], 15);
    let status = active_schedule(address).await?;
    assert_eq!(status["schedule"], "@every 2h");
    assert_eq!(status["enabled"], true);
    assert!(status["nextRunAt"].is_string());
    stop_backup(&mut child).await?;

    let rollback_to = async |version: &str| -> Result<()> {
        let rollback = timeout(
            DEADLINE,
            Command::new(env!("CARGO_BIN_EXE_fgate"))
                .args(["rollback", "--admin-dir"])
                .arg(directory.path())
                .args(["--config", "backup", "--version", version, "--yes"])
                .output(),
        )
        .await??;
        assert!(rollback.status.success(), "{:?}", rollback.stderr);
        Ok(())
    };
    rollback_to(&automatic_version.id.to_string()).await?;
    assert_eq!(store.load_raw("backup")?, Some(before_automatic));
    rollback_to(&combined_version.id.to_string()).await?;
    assert_eq!(store.load_raw("backup")?, Some(before_combined));
    rollback_to(&schedule_version.id.to_string()).await?;
    assert_eq!(store.load_raw("backup")?, Some(before_schedule));
    let version = versions[0].id.to_string();
    rollback_to(&version).await?;
    assert_eq!(store.load_raw("backup")?, Some(disk));
    assert_eq!(store.load_raw("account")?, account);
    Ok(())
}

async fn check_rejected_preflight(address: SocketAddr, identity: &str) -> Result<StatusCode> {
    timeout(DEADLINE, async {
        let mut connection = TcpStream::connect(address).await?;
        // Leave the declared body unsent to prove that authorization runs first.
        connection
            .write_all(format!(
                "POST {UPLOAD_PREFLIGHT_PATH} HTTP/1.1\r\nHost: {address}\r\n{identity}X-Backup-Password: fixture-not-for-logs\r\nContent-Length: 32\r\n\r\n",
            ).as_bytes())
            .await?;
        let mut status = String::new();
        BufReader::new(connection).read_line(&mut status).await?;
        status.split_whitespace().nth(1).context("early preflight response")?.parse()
            .map_err(anyhow::Error::from)
    }).await.context("preflight response before upload body")?
}

async fn assert_legacy_local_preflight(
    archive_dir: &Path,
    address: SocketAddr,
    admin_cookie: &str,
) -> Result<()> {
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};

    let fixture = data_encoding::HEXLOWER.decode(LEGACY_FIXTURE_HEX.as_bytes())?;
    let mut tampered = fixture.clone();
    *tampered
        .last_mut()
        .context("legacy fixture authentication tag")? ^= 1;
    for (name, archive, status, mut expected) in [
        (
            "ferrumgate-backup-20210101-000000.zip.enc",
            fixture,
            StatusCode::OK,
            json!({
                "entryCount": 2,
                "hasAccount": true,
                "keepAccount": true,
                "changes": {
                    "added": ["legacy-example.json"],
                    "replaced": [],
                    "unchanged": [],
                    "preserved": ["account.json"],
                },
            }),
        ),
        (
            "ferrumgate-backup-20210101-000001.zip.enc",
            tampered,
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid backup archive"}),
        ),
    ] {
        let path = archive_dir.join(name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(&archive)?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/backup/local/{name}/preflight"))
            .header(header::HOST, address.to_string())
            .header(header::COOKIE, admin_cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(
                serde_json::to_vec(&json!({"password": LEGACY_FIXTURE_PASSWORD}))?.into(),
            ))?;
        let (parts, response) = send_once(address, request).await?;
        assert_eq!(parts.status, status);
        assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
        let preview: Value = serde_json::from_slice(&response)?;
        if status == StatusCode::OK {
            expected["archiveSha256"] = json!(fg_backup::archive::sha256_hex(&archive));
            expected["configurationRevision"] = json!(configuration_revision(&preview)?);
        }
        assert_eq!(preview, expected);
        assert_eq!(std::fs::read(&path)?, archive);
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn configuration_revision(preview: &Value) -> Result<&str> {
    preview["configurationRevision"]
        .as_str()
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .context("valid configuration revision")
}

async fn send_once(
    address: SocketAddr,
    request: Request<Full<Bytes>>,
) -> Result<(hyper::http::response::Parts, Bytes)> {
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let (parts, body) = sender.send_request(request).await?.into_parts();
        Ok((parts, body.collect().await?.to_bytes()))
    })
    .await?
}

async fn start_backup(
    dir: &Path,
    extra_args: &[&str],
) -> Result<(Child, SocketAddr, Lines<BufReader<ChildStderr>>)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "--config-dir"])
        .arg(dir)
        .args(["--admin-listen", "127.0.0.1:0"])
        .args(extra_args)
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-backup$123")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = logs.next_line().await? {
            if line.contains("management ready") {
                let address = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management listen address")?;
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    Ok((child, address, logs))
}

async fn stop_backup(child: &mut Child) -> Result<()> {
    let child_pid = child.id().context("fgate pid")?.to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &child_pid])
            .status()
            .await?
            .success()
    );
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    Ok(())
}
