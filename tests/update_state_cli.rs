use std::{net::SocketAddr, process::Stdio, time::Instant};

use anyhow::{Context, Result};
use fg_admin::update::{
    CACHE_FILE, ProgramUpdate, ReleaseBrief, SecurityAdvisory, UpdateCache, save_cache,
};
use fg_auth::token::{TokenInput, TokenManager};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

const STATE: &str = "/api/system/update/state";
const CHECKSUMS_PREFLIGHT: &str = "/api/system/upgrade/checksums/preflight";

#[tokio::test]
async fn cached_update_state_is_scoped_available_in_demo_and_safe_to_display() -> Result<()> {
    cached_state_case(true, false, true).await
}

#[tokio::test]
async fn manual_release_check_is_mounted_and_respects_outbound_policy() -> Result<()> {
    cached_state_case(false, true, true).await
}

#[tokio::test]
async fn automatic_release_checks_require_deployment_opt_in() -> Result<()> {
    cached_state_case(false, false, false).await?;
    cached_state_case(false, false, true).await
}

async fn cached_state_case(demo: bool, restricted: bool, opt_in: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::open(dir.path())?;
    if restricted {
        store.save("ferrumgate", &json!({"restrictOutbound":true}))?;
    }
    // Keep the automatic timer away from its due time in the real process;
    // fake fetchers exercise an actual request in the scheduler tests.
    let checked_at = if !demo && !restricted {
        OffsetDateTime::now_utc()
    } else {
        OffsetDateTime::UNIX_EPOCH
    };
    let cache = UpdateCache {
        checked_at: Some(checked_at),
        failed_at: Some(OffsetDateTime::UNIX_EPOCH + time::Duration::minutes(1)),
        error: Some("fixture-proxy-secret".into()),
        latest: Some(ReleaseBrief {
            tag: "v9.8.7".into(),
            url: "https://example.test/fixture-release-secret".into(),
            notes: "fixture-release-note".into(),
            ..ReleaseBrief::default()
        }),
        notes: "fixture-raw-notes".into(),
        advisories: vec![SecurityAdvisory {
            ghsa_id: "GHSA-aaaa-bbbb-cccc".into(),
            summary: "fixture-advisory-summary".into(),
            severity: Some("high".into()),
            url: "https://example.test/fixture-advisory-secret".into(),
            vulnerable_version_range: "< 9.8.7".into(),
            ..SecurityAdvisory::default()
        }],
        programs: [(
            "example".into(),
            ProgramUpdate {
                error: Some("fixture-program-error".into()),
                ..ProgramUpdate::default()
            },
        )]
        .into(),
        ..UpdateCache::default()
    };
    save_cache(dir.path(), &cache)?;
    let path = dir.path().join(CACHE_FILE);
    let original = std::fs::read(&path)?;

    let tokens = TokenManager::open(store, ["ssl".into(), "status".into()], Instant::now())?;
    let create = |scope: &str| -> Result<String> {
        Ok(tokens
            .create(
                TokenInput {
                    name: scope.replace(':', "-"),
                    scopes: vec![scope.to_owned()],
                    disabled: false,
                    expires_at: None,
                    group: None,
                },
                OffsetDateTime::now_utc(),
            )?
            .1)
    };
    let reader = create("status:read")?;
    let writer = create("status:write")?;
    let other = create("ssl:read")?;
    drop(tokens);

    let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
    command
        .args(["run", "--config-dir"])
        .arg(dir.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_AUTO_UPDATE_CHECK")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-update$123")
        .env("FERRUMGATE_DEMO", if demo { "1" } else { "0" })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if opt_in {
        command.env("FERRUMGATE_AUTO_UPDATE_CHECK", "1");
    }
    let mut child = command.spawn()?;
    let mut logs = BufReader::new(child.stderr.take().context("fgate stderr")?).lines();
    let deadline = std::time::Duration::from_secs(10);
    let address = timeout(deadline, async {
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

    timeout(deadline, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let request = |path: &str, token: Option<&str>| {
            let mut request = Request::builder()
                .uri(path)
                .header(header::HOST, address.to_string());
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            request.body(Empty::<Bytes>::new())
        };
        for (token, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(other.as_str()), StatusCode::FORBIDDEN),
        ] {
            let response = sender.send_request(request(STATE, token)?).await?;
            assert_eq!(response.status(), expected);
            response.into_body().collect().await?;
        }
        let response = sender.send_request(request(STATE, Some(&reader))?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = response.into_body().collect().await?.to_bytes();
        let view: Value = serde_json::from_slice(&bytes)?;
        assert!(!std::str::from_utf8(&bytes)?.contains("fixture-"));
        assert_eq!(view["current"], env!("CARGO_PKG_VERSION"));
        assert_eq!(view["latest"], "v9.8.7");
        assert_eq!(
            view["url"],
            "https://github.com/houseme/ferrumgate/releases/tag/v9.8.7"
        );
        assert_eq!(
            view["checkedAt"],
            checked_at.format(&time::format_description::well_known::Rfc3339)?
        );
        assert_eq!(view["failedAt"], "1970-01-01T00:01:00Z");
        assert_eq!(view["hasUpdate"], true);
        assert_eq!(view["comparable"], true);
        assert_eq!(view["security"], true);
        assert_eq!(view["advisories"][0]["ghsaId"], "GHSA-aaaa-bbbb-cccc");
        assert_eq!(view["autoCheck"], !demo && !restricted && opt_in);
        assert_eq!(view["selfUpgrade"]["supported"], false);

        let response = sender
            .send_request(request("/api/openapi.json", Some(&reader))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let doc: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
        assert_eq!(
            doc["paths"][STATE]["get"]["x-required-scope"],
            json!("status:read")
        );
        let manual = "/api/system/update";
        if demo {
            assert!(doc["paths"][manual].is_null());
            assert!(doc["paths"][CHECKSUMS_PREFLIGHT].is_null());
        } else {
            assert_eq!(
                doc["paths"][manual]["post"]["x-required-scope"],
                "status:write"
            );
            let preflight = &doc["paths"][CHECKSUMS_PREFLIGHT]["post"];
            assert_eq!(preflight["x-token-allowed"], false);
            assert_eq!(preflight["x-upload-max-bytes"], 2 << 20);
            for (token, expected) in [
                (None, StatusCode::UNAUTHORIZED),
                (Some(writer.as_str()), StatusCode::FORBIDDEN),
            ] {
                let mut request = request(CHECKSUMS_PREFLIGHT, token)?;
                *request.method_mut() = hyper::Method::POST;
                let response = sender.send_request(request).await?;
                assert_eq!(response.status(), expected);
                response.into_body().collect().await?;
            }
        }
        let mut checks = vec![(&reader, StatusCode::FORBIDDEN)];
        if demo {
            checks.push((&writer, StatusCode::FORBIDDEN));
        } else if restricted {
            checks.push((&writer, StatusCode::SERVICE_UNAVAILABLE));
        }
        for (token, status) in checks {
            let mut request = request(manual, Some(token))?;
            *request.method_mut() = hyper::Method::POST;
            let response = sender.send_request(request).await?;
            assert_eq!(response.status(), status);
            response.into_body().collect().await?;
        }
        assert!(doc["paths"]["/api/system/upgrade"].is_null());
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    assert_eq!(std::fs::read(&path)?, original);
    child.kill().await?;
    Ok(())
}
