#![cfg(all(unix, feature = "mod-filebrowser"))]

use std::{net::SocketAddr, path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    time::{sleep, timeout},
};

const DEADLINE: Duration = Duration::from_secs(8);

fn build_fixture(dir: &Path) -> Result<std::path::PathBuf> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/fg-filebrowser/tests/fixtures/filebrowser.rs");
    let executable = dir.join("filebrowser-fixture");
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let status = std::process::Command::new(compiler)
        .arg("--edition=2021")
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .status()?;
    anyhow::ensure!(status.success(), "compile File Browser fixture");
    Ok(executable)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn prepare_filebrowser(source: &Path, output: &Path, digest: &str) -> Result<std::process::Output> {
    Ok(std::process::Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["prepare-file-browser", "--source"])
        .arg(source)
        .args(["--sha256", digest, "--output"])
        .arg(output)
        .output()?)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn filebrowser_preparation_rejects_unverified_or_existing_paths() -> Result<()> {
    use sha2::{Digest as _, Sha256};
    use std::{fs, os::unix::fs::symlink};

    let directory = tempfile::tempdir()?;
    let source = directory.path().join("source");
    let source_link = directory.path().join("source-link");
    let output = directory.path().join("filebrowser");
    let bytes = b"local fixture bytes";
    let digest = hex::encode(Sha256::digest(bytes));
    let wrong_digest = "00".repeat(32);
    fs::write(&source, bytes)?;
    symlink(&source, &source_link)?;
    let oversized = directory.path().join("oversized");
    fs::File::create(&oversized)?
        .set_len(fg_filebrowser::model::limits::PROGRAM_SNAPSHOT_MAX_BYTES + 1)?;
    let empty = directory.path().join("empty");
    fs::File::create(&empty)?;

    for (source_path, checksum, reason) in [
        (&source, "not-a-digest", "64 hexadecimal characters"),
        (&source, wrong_digest.as_str(), "SHA-256 mismatch"),
        (&source_link, digest.as_str(), "not a regular file"),
        (&oversized, digest.as_str(), "nonempty and at most"),
        (&empty, digest.as_str(), "nonempty and at most"),
    ] {
        let rejected = prepare_filebrowser(source_path, &output, checksum)?;
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(!rejected.status.success(), "{source_path:?}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(rejected.stdout.is_empty());
        assert!(!output.exists());
    }

    fs::write(&output, b"existing")?;
    let rejected = prepare_filebrowser(&source, &output, &digest)?;
    assert!(!rejected.status.success());
    assert_eq!(fs::read(&output)?, b"existing");
    let dangling = directory.path().join("new-target");
    let symlink_output = directory.path().join("output-link");
    symlink(&dangling, &symlink_output)?;
    let rejected = prepare_filebrowser(&source, &symlink_output, &digest)?;
    assert!(!rejected.status.success());
    assert_eq!(fs::read_link(&symlink_output)?, dangling);
    assert!(!dangling.exists());

    for entry in fs::read_dir(directory.path())? {
        assert!(
            !entry?
                .file_name()
                .to_string_lossy()
                .starts_with(".ferrumgate-binary-")
        );
    }
    assert_eq!(fs::read(&source)?, bytes);
    Ok(())
}

async fn launch(store: &ConfigStore) -> Result<(Child, SocketAddr)> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(store.dir())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("bootstrap output")?).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready")
                && let Some(address) = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
            {
                return Ok::<SocketAddr, anyhow::Error>(address.parse()?);
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    // Keep draining so the running process does not lose its diagnostics pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Ok((child, address))
}

async fn send_term(pid: u32) -> Result<()> {
    assert!(
        Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await?
            .success()
    );
    Ok(())
}

async fn read(address: SocketAddr, path: &str, token: Option<&str>) -> Result<(StatusCode, Value)> {
    let (status, _, body) = request(address, Method::GET, path, token, None).await?;
    Ok((status, body))
}

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, bool, Value)> {
    let request = async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = if let Some(body) = body {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(body.to_string())
        } else {
            Bytes::new()
        };
        let response = sender.send_request(request.body(Full::new(body))?).await?;
        let status = response.status();
        let restart = response
            .headers()
            .get("x-ferrumgate-activation")
            .is_some_and(|value| value == "restart");
        let body = response.into_body().collect().await?.to_bytes();
        Ok::<_, anyhow::Error>((status, restart, serde_json::from_slice(&body)?))
    };
    timeout(DEADLINE, request).await?
}

async fn assert_staged_runtime_policy(
    address: SocketAddr,
    store: &ConfigStore,
    reader: &str,
    writer: &str,
) -> Result<()> {
    let path = "/api/filebrowser/instances/localfiles/runtime-policy";
    let initial = json!({"disableWebDav":false, "tokenHours":2});
    let desired = json!({"disableWebDav":true, "tokenHours":6});
    let payload = json!({"expected":initial, "policy":desired});
    let before = store.load_raw("filebrowser")?.context("saved config")?;
    let history = store.versions("filebrowser")?.len();
    assert_eq!(read(address, path, None).await?.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        read(address, path, Some(reader)).await?,
        (StatusCode::OK, json!({"saved":initial, "loaded":initial}))
    );
    for (token, body, expected) in [
        (None, payload.clone(), StatusCode::UNAUTHORIZED),
        (Some(reader), payload.clone(), StatusCode::FORBIDDEN),
        (
            Some(writer),
            json!({"policy":desired}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            json!({"expected":initial, "policy":{
                "disableWebDav":true, "tokenHours":6, "listenIp":"0.0.0.0"
            }}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            json!({"expected":desired, "policy":desired}),
            StatusCode::CONFLICT,
        ),
    ] {
        assert_eq!(
            request(address, Method::PUT, path, token, Some(body))
                .await?
                .0,
            expected
        );
    }
    assert_eq!(store.load_raw("filebrowser")?.as_deref(), Some(&before[..]));
    assert_eq!(store.versions("filebrowser")?.len(), history);

    let (status, restart, body) = request(
        address,
        Method::PUT,
        path,
        Some(writer),
        Some(payload.clone()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(restart);
    assert_eq!(body, json!({"ok":true, "policy":desired}));
    assert_eq!(
        read(address, path, Some(reader)).await?,
        (StatusCode::OK, json!({"saved":desired, "loaded":initial}))
    );
    assert_eq!(
        request(address, Method::PUT, path, Some(writer), Some(payload))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    let staged = store.load_raw("filebrowser")?.context("staged policy")?;
    let mut expected: Value = serde_json::from_slice(&before)?;
    let local = expected["instances"]
        .as_array_mut()
        .and_then(|rows| rows.iter_mut().find(|row| row["key"] == "localfiles"))
        .context("local instance")?;
    local["disableWebDav"] = json!(true);
    local["tokenHours"] = json!(6);
    assert_eq!(serde_json::from_slice::<Value>(&staged)?, expected);
    let versions = store.versions("filebrowser")?;
    assert_eq!(versions.len(), history + 1);
    assert_eq!(store.read_version("filebrowser", &versions[0].id)?, before);
    let (status, restart, _) = request(
        address,
        Method::PUT,
        path,
        Some(writer),
        Some(json!({"expected":desired, "policy":desired})),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!restart);
    assert_eq!(store.load_raw("filebrowser")?.as_deref(), Some(&staged[..]));
    assert_eq!(store.versions("filebrowser")?.len(), history + 1);
    Ok(())
}

async fn assert_staged_order(
    address: SocketAddr,
    store: &ConfigStore,
    reader: &str,
    writer: &str,
) -> Result<()> {
    let order = "/api/filebrowser/instances-order";
    let payload = json!({ "keys": ["archive", "localfiles"] });
    let before = store.load_raw("filebrowser")?.context("saved config")?;
    let count = store.versions("filebrowser")?.len();
    for (access, body, expected) in [
        (None, payload.clone(), StatusCode::UNAUTHORIZED),
        (Some(reader), payload.clone(), StatusCode::FORBIDDEN),
        (
            Some(writer),
            json!({"keys":["archive"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            json!({"keys":["archive", "archive"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            json!({"keys":vec!["archive"; 65]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            json!({"keys":["archive", "missing"]}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, restart, body) =
            request(address, Method::PUT, order, access, Some(body)).await?;
        assert_eq!(status, expected, "{body}");
        assert!(!restart);
    }
    assert_eq!(
        store.load_raw("filebrowser")?.as_deref(),
        Some(before.as_slice())
    );
    assert_eq!(store.versions("filebrowser")?.len(), count);

    for changed in [true, false] {
        let (status, restart, body) = request(
            address,
            Method::PUT,
            order,
            Some(writer),
            Some(payload.clone()),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(restart, changed);
        assert_eq!(body, json!({"ok": true}));
    }
    let staged = store.load_raw("filebrowser")?.context("staged order")?;
    let mut expected: Value = serde_json::from_slice(&before)?;
    expected["instances"]
        .as_array_mut()
        .context("fixture instances")?
        .swap(0, 1);
    assert_eq!(serde_json::from_slice::<Value>(&staged)?, expected);
    let versions = store.versions("filebrowser")?;
    assert_eq!(versions.len(), count + 1);
    assert_eq!(store.read_version("filebrowser", &versions[0].id)?, before);

    let (_, live) = read(address, "/api/filebrowser/instances", Some(reader)).await?;
    assert_eq!(live["instances"][0]["key"], "localfiles");
    assert_eq!(live["instances"][0]["running"], true);
    assert_eq!(live["instances"][1]["key"], "archive");
    Ok(())
}

async fn assert_staged_name(
    address: SocketAddr,
    store: &ConfigStore,
    reader: &str,
    writer: &str,
) -> Result<()> {
    let rename = "/api/filebrowser/instances/localfiles/name";
    let name = "值班文件";
    let proposal = json!({"name": format!("  {name}  ")});
    let before = store.load_raw("filebrowser")?.context("saved config")?;
    let version_count = store.versions("filebrowser")?.len();
    for (access, path, body, expected) in [
        (None, rename, proposal.clone(), StatusCode::UNAUTHORIZED),
        (
            Some(reader),
            rename,
            proposal.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(writer),
            rename,
            json!({"name":" ARCHIVE TEST "}),
            StatusCode::CONFLICT,
        ),
        (
            Some(writer),
            rename,
            json!({"name":"  "}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            rename,
            json!({"name":"甲".repeat(129)}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            rename,
            json!({"name":"line\nbreak"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            rename,
            json!({"name":"New name","key":"changed"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(writer),
            rename,
            json!({"name":"x".repeat(4096)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            Some(writer),
            "/api/filebrowser/instances/missing/name",
            proposal.clone(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, restart, payload) =
            request(address, Method::PUT, path, access, Some(body)).await?;
        assert_eq!(status, expected, "{payload}");
        assert!(!restart);
    }
    assert_eq!(store.load_raw("filebrowser")?.as_deref(), Some(&before[..]));
    assert_eq!(store.versions("filebrowser")?.len(), version_count);

    for changed in [true, false] {
        let (status, restart, body) = request(
            address,
            Method::PUT,
            rename,
            Some(writer),
            Some(proposal.clone()),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(restart, changed);
        assert_eq!(body, json!({"ok":true,"name":name}));
    }
    let staged = store.load_raw("filebrowser")?.context("staged name")?;
    let mut expected: Value = serde_json::from_slice(&before)?;
    expected["instances"][0]["name"] = json!(name);
    assert_eq!(serde_json::from_slice::<Value>(&staged)?, expected);
    let versions = store.versions("filebrowser")?;
    assert_eq!(versions.len(), version_count + 1);
    assert_eq!(store.read_version("filebrowser", &versions[0].id)?, before);

    let (_, live) = read(address, "/api/filebrowser/instances", Some(reader)).await?;
    assert_eq!(live["instances"][0]["key"], "localfiles");
    assert_eq!(live["instances"][0]["name"], "local test");
    assert_eq!(live["instances"][0]["running"], true);
    Ok(())
}

#[tokio::test]
async fn filebrowser_starts_only_the_configured_program_and_protects_management_reads() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let executable = build_fixture(directory.path())?;
    let shared = directory.path().join("shared");
    std::fs::create_dir(&shared)?;
    let store = ConfigStore::open(&directory.path().join("config"))?;
    AccountManager::open(store.clone(), Some("Fixture-filebrowser$321"))?;
    let tokens = TokenManager::open(
        store.clone(),
        ["filebrowser".into()],
        std::time::Instant::now(),
    )?;
    let (_, credential) = tokens.create(
        TokenInput {
            name: "filebrowser-reader".into(),
            scopes: vec!["filebrowser:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = tokens.create(
        TokenInput {
            name: "filebrowser-writer".into(),
            scopes: vec!["filebrowser:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    drop(tokens);

    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let listener = probe.local_addr()?;
    drop(probe);
    let instance = json!({
        "key": "localfiles",
        "name": "local test",
        "enable": true,
        "port": listener.port(),
        "adminPassword": "fixture-filebrowser-secret",
        "sources": [{"path": shared}],
        "accessUrls": ["https://files.example.test/path?fixtureSecret=yes"]
    });
    let local_bin = store.data_dir("bin")?;
    std::fs::create_dir(&local_bin)?;
    std::fs::copy(&executable, local_bin.join("filebrowser"))?;

    for (configured, already_staged) in [(false, false), (true, false), (true, true)] {
        let bin_path = if configured {
            executable.to_str().context("fixture path")?
        } else {
            ""
        };
        if !already_staged {
            store.save(
                "filebrowser",
                &json!({
                    "settings": {"binPath": bin_path},
                    "install": {"proxy": "http://fixture:proxy-secret@localhost:9"},
                    "instances": [instance.clone(), {
                        "key":"archive",
                        "name":"archive test",
                        "adminPassword":"fixture-archive-secret"
                    }]
                }),
            )?;
        }
        let (mut child, address) = launch(&store).await?;

        let path = "/api/filebrowser/instances";
        assert_eq!(read(address, path, None).await?.0, StatusCode::UNAUTHORIZED);
        let view = timeout(DEADLINE, async {
            loop {
                let (status, body) = read(address, path, Some(&credential)).await?;
                assert_eq!(status, StatusCode::OK);
                let view = body["instances"]
                    .as_array()
                    .and_then(|rows| rows.iter().find(|row| row["key"] == "localfiles"))
                    .context("local instance status")?;
                if view["running"] == true || view["failed"].is_string() || already_staged {
                    return Ok::<Value, anyhow::Error>(view.clone());
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await??;
        assert_eq!(view["enable"], !already_staged, "{view}");
        assert_eq!(view["running"], configured && !already_staged, "{view}");
        assert_eq!(view["programPinConfigured"], false);
        assert_eq!(view["runningProgramVerified"], false);
        assert_eq!(
            view["name"],
            if already_staged {
                "值班文件"
            } else {
                "local test"
            }
        );
        assert_eq!(view["listenIp"], "127.0.0.1");
        assert_eq!(view["adminPassword"], "********");
        assert_eq!(view["effectiveUrl"], "https://files.example.test");
        assert_eq!(
            view["remark"],
            if already_staged { "Shift handover" } else { "" }
        );
        assert_eq!(
            view["group"],
            if already_staged { "Operations" } else { "" }
        );
        if already_staged {
            let (_, live) = read(address, path, Some(&credential)).await?;
            assert_eq!(live["instances"][0]["key"], "archive");
            assert_eq!(live["instances"][0]["group"], "Operations");
            assert_eq!(live["instances"][1]["key"], "localfiles");
            assert_eq!(live["instances"][1]["disableWebDav"], true);
            assert_eq!(live["instances"][1]["tokenHours"], 6);
        }
        let (status, settings) =
            read(address, "/api/filebrowser/settings", Some(&credential)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(settings["install"]["proxy"], "********");

        if configured && !already_staged {
            timeout(DEADLINE, async {
                while TcpStream::connect(listener).await.is_err() {
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await?;
            let rendered =
                std::fs::read_to_string(store.dir().join("filebrowser/localfiles/config.json"))?;
            assert!(rendered.contains("${FILEBROWSER_ADMIN_PASSWORD}"));
            assert!(!rendered.contains("fixture-filebrowser-secret"));
            let (status, _, _) = request(
                address,
                Method::POST,
                "/api/filebrowser/instances/localfiles/restart",
                Some(&writer),
                Some(json!({"expectedPid": view["pid"], "expectedSince": view["since"]})),
            )
            .await?;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "unpinned child cannot be restarted"
            );

            let remark = "/api/filebrowser/instances/localfiles/remark";
            let payload = json!({ "remark": "  Shift handover  " });
            let before = store.load_raw("filebrowser")?.context("saved config")?;
            let version_count = store.versions("filebrowser")?.len();
            for (access, body, expected) in [
                (None, payload.clone(), StatusCode::UNAUTHORIZED),
                (
                    Some(credential.as_str()),
                    payload.clone(),
                    StatusCode::FORBIDDEN,
                ),
                (
                    Some(writer.as_str()),
                    json!({"remark":"x","adminPassword":"ignored"}),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    Some(writer.as_str()),
                    json!({"remark": "x".repeat(513)}),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    Some(writer.as_str()),
                    json!({"remark":"line\nbreak"}),
                    StatusCode::BAD_REQUEST,
                ),
            ] {
                let (status, restart, _) =
                    request(address, Method::PUT, remark, access, Some(body)).await?;
                assert_eq!(status, expected);
                assert!(!restart);
            }
            assert_eq!(
                request(
                    address,
                    Method::PUT,
                    "/api/filebrowser/instances/missing/remark",
                    Some(&writer),
                    Some(payload.clone()),
                )
                .await?
                .0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(store.load_raw("filebrowser")?.as_deref(), Some(&before[..]));
            assert_eq!(store.versions("filebrowser")?.len(), version_count);

            for expected_restart in [true, false] {
                let (status, restart, body) = request(
                    address,
                    Method::PUT,
                    remark,
                    Some(&writer),
                    Some(payload.clone()),
                )
                .await?;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(restart, expected_restart);
                assert_eq!(body, json!({"ok":true,"remark":"Shift handover"}));
            }
            let mut expected: Value = serde_json::from_slice(&before)?;
            expected["instances"][0]["remark"] = json!("Shift handover");
            let raw = store.load_raw("filebrowser")?.context("staged remark")?;
            assert_eq!(serde_json::from_slice::<Value>(&raw)?, expected);
            let versions = store.versions("filebrowser")?;
            assert_eq!(versions.len(), version_count + 1);
            assert_eq!(store.read_version("filebrowser", &versions[0].id)?, before);
            let (_, live) = read(address, path, Some(&credential)).await?;
            assert_eq!(live["instances"][0]["remark"], "");
            assert_eq!(live["instances"][0]["running"], true);

            let group = "/api/filebrowser/instances-group";
            let payload = json!({ "keys": ["archive", "localfiles"], "group": "  Operations  " });
            let version_count = versions.len();
            for (access, body, expected) in [
                (None, payload.clone(), StatusCode::UNAUTHORIZED),
                (
                    Some(credential.as_str()),
                    payload.clone(),
                    StatusCode::FORBIDDEN,
                ),
                (
                    Some(writer.as_str()),
                    json!({ "keys": ["localfiles", "missing"], "group":"Other" }),
                    StatusCode::NOT_FOUND,
                ),
                (
                    Some(writer.as_str()),
                    json!({ "keys": ["localfiles"], "group": "x".repeat(65) }),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    Some(writer.as_str()),
                    json!({ "keys": ["localfiles"], "group": "a\nb" }),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    Some(writer.as_str()),
                    json!({ "keys": vec!["localfiles"; 501], "group": "Other" }),
                    StatusCode::BAD_REQUEST,
                ),
            ] {
                let (status, restart, body) =
                    request(address, Method::PUT, group, access, Some(body)).await?;
                assert_eq!(status, expected, "{body}");
                assert!(!restart);
            }
            assert_eq!(
                store.load_raw("filebrowser")?.as_deref(),
                Some(raw.as_slice())
            );
            assert_eq!(store.versions("filebrowser")?.len(), version_count);

            for changed in [2, 0] {
                let (status, restart, body) = request(
                    address,
                    Method::PUT,
                    group,
                    Some(&writer),
                    Some(payload.clone()),
                )
                .await?;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(restart, changed > 0);
                assert_eq!(body, json!({"changed": changed}));
            }
            expected["instances"][0]["group"] = json!("Operations");
            expected["instances"][1]["group"] = json!("Operations");
            let grouped = store.load_raw("filebrowser")?.context("staged group")?;
            assert_eq!(serde_json::from_slice::<Value>(&grouped)?, expected);
            let versions = store.versions("filebrowser")?;
            assert_eq!(versions.len(), version_count + 1);
            assert_eq!(store.read_version("filebrowser", &versions[0].id)?, raw);
            let (_, live) = read(address, path, Some(&credential)).await?;
            assert_eq!(live["instances"][0]["group"], "");
            assert_eq!(live["instances"][1]["group"], "");
            assert_eq!(live["instances"][0]["running"], true);
        } else {
            if !configured {
                assert!(
                    view["failed"]
                        .as_str()
                        .is_some_and(|error| error.contains("binPath"))
                );
            }
            assert!(TcpStream::connect(listener).await.is_err());
        }
        if !already_staged {
            let toggle = "/api/filebrowser/instances/localfiles/enable";
            let change = json!({ "enable": false });
            for (credential, expected) in [
                (None, StatusCode::UNAUTHORIZED),
                (Some(credential.as_str()), StatusCode::FORBIDDEN),
            ] {
                assert_eq!(
                    request(
                        address,
                        Method::PUT,
                        toggle,
                        credential,
                        Some(change.clone())
                    )
                    .await?
                    .0,
                    expected
                );
            }
            let before: Value =
                serde_json::from_slice(&store.load_raw("filebrowser")?.context("saved config")?)?;
            let versions = store.versions("filebrowser")?.len();
            let (status, restart, response) = request(
                address,
                Method::PUT,
                toggle,
                Some(&writer),
                Some(change.clone()),
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "{response}");
            assert!(restart);
            assert_eq!(response, json!({"ok": true, "enable": false}));
            let after: Value =
                serde_json::from_slice(&store.load_raw("filebrowser")?.context("staged config")?)?;
            assert_eq!(after["settings"], before["settings"]);
            assert_eq!(after["install"], before["install"]);
            assert_eq!(after["instances"][0]["enable"], false);
            assert_eq!(
                after["instances"][0]["adminPassword"],
                before["instances"][0]["adminPassword"]
            );
            assert_eq!(
                after["instances"][0]["sources"],
                before["instances"][0]["sources"]
            );
            assert_eq!(store.versions("filebrowser")?.len(), versions + 1);

            let (status, restart, _) =
                request(address, Method::PUT, toggle, Some(&writer), Some(change)).await?;
            assert_eq!(status, StatusCode::OK);
            assert!(!restart);
            assert_eq!(store.versions("filebrowser")?.len(), versions + 1);
            if configured {
                let (_, live) = read(address, path, Some(&credential)).await?;
                assert_eq!(live["instances"][0]["enable"], true);
                assert!(TcpStream::connect(listener).await.is_ok());
                assert_staged_name(address, &store, &credential, &writer).await?;
                assert_staged_order(address, &store, &credential, &writer).await?;
                assert_staged_runtime_policy(address, &store, &credential, &writer).await?;
                assert!(TcpStream::connect(listener).await.is_ok());
            } else {
                let (status, restart, _) = request(
                    address,
                    Method::PUT,
                    toggle,
                    Some(&writer),
                    Some(json!({ "enable": true })),
                )
                .await?;
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert!(!restart);
                assert_eq!(store.versions("filebrowser")?.len(), versions + 1);
            }
        }
        send_term(child.id().context("running process id")?).await?;
        assert!(timeout(DEADLINE, child.wait()).await??.success());
        assert!(TcpStream::connect(listener).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn filebrowser_restarts_only_the_pinned_local_executable() -> Result<()> {
    use sha2::{Digest as _, Sha256};
    use std::{fs, os::unix::fs::PermissionsExt as _};

    let directory = tempfile::tempdir()?;
    let executable = build_fixture(directory.path())?;
    let fingerprint = hex::encode(Sha256::digest(fs::read(&executable)?));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let executable = {
        let candidate = directory.path().join("verified-filebrowser");
        let result = prepare_filebrowser(&executable, &candidate, &fingerprint.to_uppercase())?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let file = fs::metadata(&candidate)?;
        assert_eq!(file.permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::read(&candidate)?, fs::read(&executable)?);
        let receipt: Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(
            receipt,
            json!({
                "settings":{"binPath": candidate.canonicalize()?, "binSha256":fingerprint},
                "bytes": file.len()
            })
        );
        candidate
    };
    let saved_executable = directory.path().join("actual-program");
    fs::copy(&executable, &saved_executable)?;
    let symlink = directory.path().join("program-link");
    std::os::unix::fs::symlink(&saved_executable, &symlink)?;
    let oversized = directory.path().join("oversized");
    fs::File::create(&oversized)?.set_len(128 * 1024 * 1024 + 1)?;
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o700))?;
    let shared = directory.path().join("shared");
    fs::create_dir(&shared)?;
    let store = ConfigStore::open(&directory.path().join("config"))?;
    drop(AccountManager::open(
        store.clone(),
        Some("Fixture-filebrowser$321"),
    )?);
    let tokens = TokenManager::open(
        store.clone(),
        ["filebrowser".into()],
        std::time::Instant::now(),
    )?;
    let (_, reader) = tokens.create(
        TokenInput {
            name: "filebrowser-reader".into(),
            scopes: vec!["filebrowser:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    let (_, writer) = tokens.create(
        TokenInput {
            name: "filebrowser-restart-writer".into(),
            scopes: vec!["filebrowser:write".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    drop(tokens);
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let listener = SocketAddr::from(([127, 0, 0, 1], port));

    let settings = |path: &Path| -> Result<()> {
        store.save(
            "filebrowser",
            &json!({
                "settings": {"binPath":path, "binSha256":fingerprint},
                "instances":[{"key":"localfiles","name":"pinned", "enable":true, "port":port,
                    "adminPassword":"fixture-filebrowser-secret","sources":[{"path":shared}]}]
            }),
        )?;
        Ok(())
    };
    let status = |address, prior: Option<u32>| {
        let reader = &reader;
        async move {
            timeout(DEADLINE, async {
                loop {
                    let (_, response) =
                        read(address, "/api/filebrowser/instances", Some(reader)).await?;
                    let instance = &response["instances"][0];
                    let pid = instance["pid"].as_u64().map(|pid| pid as u32);
                    if instance["failed"].is_string() || (pid.is_some() && pid != prior) {
                        return Ok::<_, anyhow::Error>(instance.clone());
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await?
        }
    };

    settings(&executable)?;
    let (mut child, address) = launch(&store).await?;
    let initial = status(address, None).await?;
    assert_eq!(initial["running"], true, "{initial}");
    assert_eq!(initial["programPinConfigured"], true);
    assert_eq!(initial["runningProgramVerified"], true);
    assert!(initial.get("lastExit").is_none());
    let pid = initial["pid"].as_u64().context("pinned child pid")? as u32;
    let replacement = directory.path().join("replacement");
    fs::write(&replacement, b"program bytes do not match")?;
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o700))?;
    fs::rename(replacement, &executable)?;
    send_term(pid).await?;
    let restarted = status(address, Some(pid)).await?;
    assert_eq!(restarted["running"], true, "{restarted}");
    assert_eq!(restarted["programPinConfigured"], true);
    assert_eq!(restarted["runningProgramVerified"], true);
    let exit = restarted["lastExit"]
        .as_object()
        .context("observed child exit")?;
    assert_eq!(exit.len(), 2);
    assert_eq!(exit["signal"], 15);
    let at = exit["at"].as_str().context("observed exit time")?;
    assert!(
        time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)?
            .offset()
            .is_utc()
    );
    assert!(!restarted.to_string().contains(&fingerprint));
    assert!(!restarted.to_string().contains(".filebrowser-program-"));
    let restart_path = "/api/filebrowser/instances/localfiles/restart";
    let observation = json!({"expectedPid": restarted["pid"], "expectedSince": restarted["since"]});
    let stale_time =
        json!({"expectedPid": restarted["pid"], "expectedSince": "2025-01-01T00:00:00Z"});
    assert_eq!(
        request(
            address,
            Method::POST,
            restart_path,
            Some(&reader),
            Some(observation.clone())
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            address,
            Method::POST,
            restart_path,
            Some(&writer),
            Some(stale_time)
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        read(address, "/api/filebrowser/instances", Some(&reader))
            .await?
            .1["instances"][0]["pid"],
        restarted["pid"]
    );
    let (code, restart_gateway, _) = request(
        address,
        Method::PUT,
        "/api/filebrowser/instances/localfiles/enable",
        Some(&writer),
        Some(json!({"enable":false})),
    )
    .await?;
    assert_eq!(code, StatusCode::OK);
    assert!(restart_gateway);
    let staged = store.load_raw("filebrowser")?.context("staged disable")?;
    let history = store.versions("filebrowser")?.len();
    let (code, restart_gateway, receipt) = request(
        address,
        Method::POST,
        restart_path,
        Some(&writer),
        Some(observation.clone()),
    )
    .await?;
    assert_eq!(code, StatusCode::OK, "{receipt}");
    assert!(!restart_gateway);
    assert_eq!(receipt, json!({"ok":true}));
    let previous = restarted["pid"].as_u64().context("prior pinned child")? as u32;
    let restarted = status(address, Some(previous)).await?;
    assert_eq!(restarted["running"], true, "{restarted}");
    assert_eq!(restarted["enable"], true);
    assert_eq!(restarted["runningProgramVerified"], true);
    assert_eq!(restarted["lastExit"]["signal"], 15);
    assert_eq!(
        request(
            address,
            Method::POST,
            restart_path,
            Some(&writer),
            Some(observation)
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        store.load_raw("filebrowser")?.as_deref(),
        Some(staged.as_slice())
    );
    assert_eq!(store.versions("filebrowser")?.len(), history);
    timeout(DEADLINE, async {
        while TcpStream::connect(listener).await.is_err() {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await?;
    send_term(child.id().context("gateway process id")?).await?;
    assert!(timeout(DEADLINE, child.wait()).await??.success());

    for (source, reason) in [
        (&executable, "does not match binSha256"),
        (&symlink, "without a symlink"),
        (&oversized, "at most 128 MiB"),
    ] {
        settings(source)?;
        let (mut child, address) = launch(&store).await?;
        let refused = status(address, None).await?;
        assert_eq!(refused["running"], false, "{refused}");
        assert_eq!(refused["programPinConfigured"], true);
        assert_eq!(refused["runningProgramVerified"], false);
        assert!(refused.get("lastExit").is_none());
        assert!(
            refused["failed"]
                .as_str()
                .is_some_and(|message| message.contains(reason)),
            "{refused}"
        );
        assert!(TcpStream::connect(listener).await.is_err());
        send_term(child.id().context("gateway process id")?).await?;
        assert!(timeout(DEADLINE, child.wait()).await??.success());
        for entry in fs::read_dir(store.dir())? {
            assert!(
                !entry?
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".filebrowser-program-")
            );
        }
    }
    Ok(())
}
