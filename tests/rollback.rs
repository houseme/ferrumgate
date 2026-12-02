use std::{process::Stdio, time::Duration};

use tokio::{io::AsyncWriteExt, process::Command};

use anyhow::Result;
use serde_json::json;

const DEADLINE: Duration = Duration::from_secs(30);

fn rollback_command(dir: &std::path::Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
    command
        .arg("rollback")
        .arg("--admin-dir")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn seed_history(
    dir: &std::path::Path,
    name: &str,
) -> Result<std::sync::Arc<fg_config::ConfigStore>> {
    let store = fg_config::ConfigStore::open(dir)?;
    store.enable_history(20, &[]);
    store.save(name, &json!({"step": 1}))?;
    store.save(name, &json!({"step": 2}))?;
    Ok(store)
}

#[tokio::test]
async fn rollback_list_config_reads_only_the_newest_retained_metadata() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let dir = directory.path();
    let live = dir.join("ddns.json");
    std::fs::write(dir.join("ferrumgate.json"), "{}")?;
    std::fs::write(&live, b"live configuration fixture")?;
    let history = dir.join("history");
    for name in ["ddns", "cron", "tokens"] {
        std::fs::create_dir_all(history.join(name))?;
    }
    let snapshot = b"private snapshot fixture";
    for index in 0..32 {
        let file = format!("20261201T000000.{index:09}Z.json");
        std::fs::write(history.join("ddns").join(file), snapshot)?;
    }
    let hidden = "20990101T000000.000000001Z.json";
    for name in ["cron", "tokens"] {
        std::fs::write(history.join(name).join(hidden), snapshot)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))?;
    }

    let listed = rollback_command(dir, &["--list-config", "ddns"])
        .output()
        .await?;
    assert!(listed.status.success(), "{:?}", listed.stderr);
    let output = String::from_utf8(listed.stdout)?;
    assert!(!output.contains("private snapshot fixture"));
    assert!(!output.contains("20990101"));
    let mut rows = output.lines().skip(2);
    for index in (2..32).rev() {
        let version = format!("20261201T000000.{index:09}Z");
        let bytes = snapshot.len().to_string();
        assert!(rows.next().is_some_and(|row| {
            row.split_whitespace()
                .eq([version.as_str(), bytes.as_str()])
        }));
    }
    assert_eq!(rows.next(), Some("仅显示最近 30 条，另有更早版本。"));
    assert!(rows.next().is_none());

    let removed = rollback_command(dir, &["--list-config", "cron"])
        .output()
        .await?;
    assert!(removed.status.success());
    assert!(String::from_utf8(removed.stdout)?.contains(hidden.trim_end_matches(".json")));
    assert!(!dir.join("cron.json").exists());
    let excluded = rollback_command(dir, &["--list-config", "tokens"])
        .output()
        .await?;
    assert!(excluded.status.success());
    assert_eq!(
        String::from_utf8(excluded.stdout)?.trim(),
        "配置 tokens 没有可回滚的配置历史"
    );
    let invalid = rollback_command(dir, &["--list-config", "../outside"])
        .output()
        .await?;
    assert!(!invalid.status.success());
    let conflict = rollback_command(dir, &["--list-config", "ddns", "--last"])
        .output()
        .await?;
    assert_eq!(conflict.status.code(), Some(2));
    assert!(!dir.join("rollback-request.state").exists());
    assert_eq!(std::fs::read(live)?, b"live configuration fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir)?.permissions().mode() & 0o777, 0o750);
    }
    Ok(())
}

#[tokio::test]
async fn rollback_explicit_version_shows_the_config_and_restores_only_that_snapshot() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let dir = directory.path();
    std::fs::write(dir.join("ferrumgate.json"), "{}\n")?;
    let store = seed_history(dir, "ddns")?;
    let history = dir.join("history/ddns");
    let version = store.versions("ddns")?.remove(0).id;
    let archived = store.read_version("ddns", &version)?;
    let version = version.to_string();

    let absent = "20990101T000000.000000001Z";
    let folder = "20990101T000000.000000002Z";
    std::fs::create_dir(history.join(format!("{folder}.json")))?;
    for invalid in [absent, folder] {
        let output = rollback_command(dir, &["--config", "ddns", "--version", invalid, "--yes"])
            .output()
            .await?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("没有版本"));
    }
    #[cfg(unix)]
    {
        let link = "20990101T000000.000000003Z";
        std::os::unix::fs::symlink(
            history.join(format!("{version}.json")),
            history.join(format!("{link}.json")),
        )?;
        let output = rollback_command(dir, &["--config", "ddns", "--version", link, "--yes"])
            .output()
            .await?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("没有版本"));
    }

    let args = ["--config", "ddns", "--version", version.as_str()];
    let output = rollback_command(dir, &args).output().await?;
    assert!(output.status.success(), "{:?}", output.stderr);
    let stdout = String::from_utf8(output.stdout)?;
    assert!(
        stdout.contains(&format!("配置 ddns 到 {version}")),
        "{stdout}"
    );
    assert!(stdout.contains("已取消"));
    assert!(!dir.join("rollback-request.state").exists());

    let output = tokio::time::timeout(DEADLINE, rollback_command(dir, &args).arg("--yes").output())
        .await??;
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(store.load_raw("ddns")?, Some(archived));
    Ok(())
}

#[tokio::test]
async fn rollback_last_restores_the_newest_version_across_configurations() -> Result<()> {
    let directory = tempfile::tempdir()?;
    // A marker file proves this is a configuration directory.
    std::fs::write(directory.path().join("ferrumgate.json"), "{}\n")?;
    let store = seed_history(directory.path(), "ddns")?;
    store.save("cron", &json!({"step": 1}))?;
    store.save("cron", &json!({"step": 2}))?;
    store.save("ddns", &json!({"step": 3}))?;
    let ddns_versions = store.versions("ddns")?;
    let cron_versions = store.versions("cron")?;
    let newest = &ddns_versions[0];
    assert!(ddns_versions[1].id < cron_versions[0].id && cron_versions[0].id < newest.id);

    let listed = rollback_command(directory.path(), &["--list"])
        .output()
        .await?;
    assert!(listed.status.success());
    let listing = String::from_utf8(listed.stdout)?;
    let expected_id = newest.id.to_string();
    assert!(
        listing.lines().any(|line| {
            line.split_whitespace()
                .eq(["2", "ddns", expected_id.as_str()])
        }),
        "{listing}"
    );

    let output = tokio::time::timeout(
        DEADLINE,
        rollback_command(directory.path(), &["--last", "--yes"]).output(),
    )
    .await??;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("已直接改写配置文件"), "{stdout}");
    assert_eq!(
        store.load_raw("ddns")?.expect("restored configuration"),
        store.read_version("ddns", &newest.id)?
    );
    let untouched = store.load_raw("cron")?.expect("other configuration");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&untouched)?,
        json!({"step": 2})
    );
    assert_eq!(store.versions("ddns")?.len(), ddns_versions.len());
    Ok(())
}

#[tokio::test]
async fn rollback_listing_and_last_keep_history_filtering_across_many_versions() -> Result<()> {
    use std::fs;

    const VERSION_COUNT: u32 = 4_097;
    let directory = tempfile::tempdir()?;
    let dir = directory.path();
    for name in ["ferrumgate", "cron", "ddns", "tokens"] {
        fs::write(dir.join(format!("{name}.json")), "{}")?;
    }
    let history = dir.join("history");
    for name in ["cron", "ddns", "retired", "tokens"] {
        fs::create_dir_all(history.join(name))?;
    }
    let ddns = history.join("ddns");
    for nanos in (0..VERSION_COUNT).rev() {
        fs::write(ddns.join(format!("20261201T000000.{nanos:09}Z.json")), "{}")?;
    }
    let newest = format!("20261201T000000.{:09}Z", VERSION_COUNT - 1);
    fs::write(history.join("cron").join(format!("{newest}.json")), "{}")?;
    let newer = "20990101T000000.000000000Z.json";
    for name in ["retired", "tokens"] {
        fs::write(history.join(name).join(newer), "{}")?;
    }
    fs::create_dir(ddns.join(newer))?;
    fs::write(ddns.join("20990230T000000.000000000Z.json"), "{}")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        dir.join("ddns.json"),
        ddns.join("20990102T000000.000000000Z.json"),
    )?;

    let listed =
        tokio::time::timeout(DEADLINE, rollback_command(dir, &["--list"]).output()).await??;
    assert!(listed.status.success(), "{:?}", listed.stderr);
    let listing = String::from_utf8(listed.stdout)?;
    let mut rows = listing.lines().skip(1);
    assert!(
        rows.next()
            .unwrap()
            .split_whitespace()
            .eq(["1", "cron", newest.as_str()])
    );
    assert!(
        rows.next()
            .unwrap()
            .split_whitespace()
            .eq(["2", "ddns", newest.as_str()])
    );
    assert!(rows.next().is_none(), "{listing}");

    let last =
        tokio::time::timeout(DEADLINE, rollback_command(dir, &["--last"]).output()).await??;
    assert!(last.status.success(), "{:?}", last.stderr);
    let selected = String::from_utf8(last.stdout)?;
    assert!(
        selected.contains(&format!("配置 ddns 到 {newest}")),
        "{selected}"
    );
    assert!(selected.contains("已取消"));
    assert!(!dir.join("rollback-request.state").exists());
    assert_eq!(fs::read(dir.join("ddns.json"))?, b"{}");
    Ok(())
}

#[tokio::test]
async fn rollback_picker_restores_the_newest_version_of_the_selected_configuration() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("ferrumgate.json"), "{}\n")?;
    let store = seed_history(directory.path(), "ddns")?;
    store.save("ddns", &json!({"step": 3}))?;
    let mut child = rollback_command(directory.path(), &["--yes"])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().expect("interactive rollback input");
    stdin.write_all(b"1\n").await?;
    drop(stdin);
    let output = tokio::time::timeout(DEADLINE, child.wait_with_output()).await??;
    assert!(output.status.success());
    let restored = store.load_raw("ddns")?.expect("restored configuration");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&restored)?,
        json!({"step": 2})
    );
    Ok(())
}

#[tokio::test]
async fn rollback_refuses_foreign_directory() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let output = rollback_command(directory.path(), &["--last", "--yes"])
        .output()
        .await
        .expect("run fgate rollback");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stderr.contains("不是 FerrumGate 的配置目录"), "{stderr}");
    assert!(
        !directory.path().join("rollback-request.state").exists(),
        "nothing is written into a foreign directory"
    );
    Ok(())
}

#[tokio::test]
async fn rollback_requires_yes_or_a_terminal() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("ferrumgate.json"), "{}\n")?;
    let store = seed_history(directory.path(), "ddns")?;
    let output = rollback_command(directory.path(), &["--last"])
        .output()
        .await
        .expect("run fgate rollback");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("已取消"), "{stdout}");
    let mut current = serde_json::to_vec_pretty(&json!({"step": 2}))?;
    current.push(b'\n');
    assert_eq!(
        store
            .load_raw("ddns")?
            .as_deref()
            .map(|bytes| bytes.to_vec()),
        Some(current),
        "nothing changed without confirmation"
    );
    assert!(!directory.path().join("rollback-request.state").exists());
    Ok(())
}

#[tokio::test]
async fn rollback_list_reports_only_current_guarded_settings_without_writing_state() -> Result<()> {
    use std::{fs, time::SystemTime};

    let directory = tempfile::tempdir()?;
    let dir = directory.path();
    let store = fg_config::ConfigStore::open(dir)?;
    let original = br#"{"probe":"archived-content-marker"}"#;
    let candidate = br#"{"probe":"https://fixture-user:secret-marker@fixture.invalid/"}"#;
    store.write_raw("ferrumgate", original)?;
    let pending = dir.join("pending-confirm.state");
    let lock_path = dir.join(".pending-confirm.lock");
    let list = || async {
        let output =
            tokio::time::timeout(DEADLINE, rollback_command(dir, &["--list"]).output()).await??;
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(output.stderr.is_empty());
        let stdout = String::from_utf8(output.stdout)?;
        for hidden in [
            "archived-content-marker",
            "secret-marker",
            "fixture.invalid",
            dir.to_str().unwrap(),
        ] {
            assert!(
                !stdout.contains(hidden),
                "guarded listing disclosed fixture data"
            );
        }
        Ok::<_, anyhow::Error>(stdout)
    };

    assert_eq!(list().await?.trim(), "没有可回滚的配置历史");
    assert!(!pending.exists());
    assert!(!lock_path.exists());
    store.save_settings_wait_restart(
        Some(original),
        candidate,
        fg_config::confirm::DEFAULT_TIMEOUT,
    )?;
    let before = fs::read(&pending)?;
    let lock_before = fs::read(&lock_path)?;
    let id = fg_config::confirm::read_state(dir).unwrap().id;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)?;
    lock.try_lock()?;
    let waiting = list().await?;
    assert!(waiting.contains("守护设置候选：尚未重启生效"));
    assert!(waiting.contains("下次启动回滚：未登记"));
    assert!(!waiting.contains(&id));
    assert_eq!(fs::read(&pending)?, before);
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(candidate.as_slice())
    );
    assert!(!dir.join("rollback-request.state").exists());
    // Other fixtures can fork before the descriptor closes on exec.
    lock.unlock()?;
    drop(lock);
    assert_eq!(fs::read(&lock_path)?, lock_before);

    let generation = store.pending_generation()?.unwrap();
    assert!(store.schedule_guarded_rollback(&generation)?);
    let scheduled_before = fs::read(&pending)?;
    let scheduled = list().await?;
    assert!(scheduled.contains("守护设置候选：尚未重启生效"));
    assert!(scheduled.contains("下次启动回滚：已登记"));
    assert!(!scheduled.contains("运行实例重启请求"));
    assert!(!scheduled.contains(&id));
    assert_eq!(fs::read(&pending)?, scheduled_before);
    assert_eq!(fs::read(&lock_path)?, lock_before);

    let replacement = br#"{"probe":"newer-settings-marker"}"#;
    store.write_raw("ferrumgate", replacement)?;
    assert_eq!(list().await?.trim(), "没有可回滚的配置历史");
    assert_eq!(fs::read(&pending)?, scheduled_before);
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(replacement.as_slice())
    );

    // Keep the same guarded record while exercising the activated phases
    // against explicit past and future deadlines.
    store.write_raw("ferrumgate", candidate)?;
    let now = SystemTime::now();
    let mut activated: serde_json::Value = serde_json::from_slice(&before)?;
    activated["waitRestart"] = json!(false);
    activated["created"] = json!(now - Duration::from_secs(120));
    activated["applied"] = json!(now - Duration::from_secs(60));
    for (deadline, phase) in [
        (now + DEADLINE, "等待确认"),
        (now - Duration::from_secs(1), "确认已超时"),
    ] {
        activated["deadline"] = json!(deadline);
        let active_before = serde_json::to_vec(&activated)?;
        fs::write(&pending, &active_before)?;
        let listing = list().await?;
        assert!(
            listing.contains(&format!("守护设置候选：{phase}")),
            "{listing}"
        );
        assert!(listing.contains("下次启动回滚：未登记"));
        assert_eq!(fs::read(&pending)?, active_before);
    }

    #[cfg(unix)]
    {
        activated["deadline"] = json!(SystemTime::now() + DEADLINE);
        fs::write(&pending, serde_json::to_vec(&activated)?)?;
        let generation = store.pending_generation()?.unwrap();
        assert!(store.schedule_guarded_rollback(&generation)?);
        let startup_only = list().await?;
        assert!(startup_only.contains("下次启动回滚：已登记"));
        assert!(!startup_only.contains("运行实例重启请求"));

        let generation = store.pending_generation()?.unwrap();
        assert!(store.schedule_guarded_restart(&generation)?);
        let requested = fs::read(&pending)?;
        let listing = list().await?;
        assert!(listing.contains("下次启动回滚：已登记"));
        assert!(listing.contains("运行实例重启请求：已登记"));
        assert!(!listing.contains(&id));
        assert_eq!(fs::read(&pending)?, requested);
        assert_eq!(
            store.load_raw("ferrumgate")?.as_deref(),
            Some(candidate.as_slice())
        );
    }

    activated["hold"] = json!(true);
    let batch = serde_json::to_vec(&activated)?;
    fs::write(&pending, &batch)?;
    assert_eq!(list().await?.trim(), "没有可回滚的配置历史");
    assert_eq!(fs::read(&pending)?, batch);
    assert_eq!(fs::read(&lock_path)?, lock_before);
    assert!(!dir.join("rollback-request.state").exists());
    Ok(())
}

#[tokio::test]
async fn rollback_pending_schedules_startup_recovery_without_changing_the_settings() -> Result<()> {
    use anyhow::Context as _;
    use tokio::io::{AsyncBufReadExt, BufReader};

    for superseded in [false, true] {
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let original = b"{ \"disabledModules\": [], \"disableUpdateCheck\": true }\n";
        let candidate = b"{\"disabledModules\":[\"webservice\"],\"disableUpdateCheck\":true}\n";
        let newer = b"{\"disableUpdateCheck\":true,\"language\":\"en\"}\n";
        store.write_raw("ferrumgate", original)?;
        store
            .save_settings_wait_restart(
                Some(original),
                candidate,
                fg_config::confirm::DEFAULT_TIMEOUT,
            )?
            .context("register guarded candidate")?;
        let mut pending = fg_config::confirm::read_state(directory.path())
            .context("pending confirmation before rollback command")?;
        let request_path = directory.path().join("rollback-request.state");
        let existing_request = b"unrelated queue fixture";
        std::fs::write(&request_path, existing_request)?;

        let output = tokio::time::timeout(
            DEADLINE,
            rollback_command(directory.path(), &["--pending", "--yes"]).output(),
        )
        .await??;
        assert!(output.status.success(), "{:?}", output.stderr);
        let stdout = String::from_utf8(output.stdout)?;
        assert!(
            stdout.contains("已安排在下次启动时回滚待确认变更"),
            "{stdout}"
        );
        assert_eq!(std::fs::read(&request_path)?, existing_request);
        std::fs::remove_file(&request_path)?;
        pending.rollback = true;
        assert_eq!(
            fg_config::confirm::read_state(directory.path()),
            Some(pending)
        );
        assert_eq!(
            store.load_raw("ferrumgate")?.as_deref(),
            Some(candidate.as_slice())
        );

        if superseded {
            store.write_raw("ferrumgate", newer)?;
            let pending_path = directory.path().join("pending-confirm.state");
            let before = std::fs::read(&pending_path)?;
            let output = tokio::time::timeout(
                DEADLINE,
                rollback_command(directory.path(), &["--pending", "--yes"]).output(),
            )
            .await??;
            assert!(!output.status.success());
            assert_eq!(std::fs::read(&pending_path)?, before);
        }

        let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["run", "-c"])
            .arg(directory.path())
            .args(["--admin-listen", "127.0.0.1:0"])
            .env_remove("FERRUMGATE_APPLY_DIR")
            .env_remove("FERRUMGATE_AUTO_UPDATE_CHECK")
            .env_remove("FERRUMGATE_DEMO")
            .env_remove("FERRUMGATE_INITIAL_PASSWORD")
            .env("FERRUMGATE_LOG_LEVEL", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stderr = child.stderr.take().context("management output")?;
        tokio::time::timeout(DEADLINE, async {
            let mut lines = BufReader::new(stderr).lines();
            while let Some(line) = lines.next_line().await? {
                if line.contains("management ready") {
                    return Ok::<_, anyhow::Error>(());
                }
            }
            anyhow::bail!("management listener did not start")
        })
        .await??;

        let expected = if superseded {
            newer.as_slice()
        } else {
            original.as_slice()
        };
        assert_eq!(store.load_raw("ferrumgate")?.as_deref(), Some(expected));
        assert!(!directory.path().join("pending-confirm.state").exists());
        child.kill().await?;
    }
    Ok(())
}

#[tokio::test]
async fn rollback_delegates_to_running_instance() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let accounts = directory.path().join("accounts");
    let config_path = directory.path().join("gateway.toml");
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        store.enable_history(20, &[]);
        store.save("ferrumgate", &json!({"language":"en"}))?;
        store.save("ferrumgate", &json!({"language":"zh"}))?;
    }
    // A dummy peer so the data-plane configuration has one valid route.
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend.local_addr()?;
    tokio::spawn(async move {
        loop {
            let _ = backend.accept().await;
        }
    });
    std::fs::write(
        &config_path,
        format!(
            "schema_version = 1\n\n[server]\nlisten = \"127.0.0.1:0\"\n\n\
             [[routes]]\nhost = \"app.test\"\npath_prefix = \"/\"\n\
             upstream = \"http://{backend_addr}\"\n"
        ),
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(&config_path)
        .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
        .arg(&accounts)
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stderr = child.stderr.take().expect("management output");
    tokio::time::timeout(DEADLINE, async {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut lines = BufReader::new(&mut stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains("management ready") {
                return Ok::<(), anyhow::Error>(());
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;

    let output = tokio::time::timeout(
        DEADLINE,
        rollback_command(&accounts, &["--last", "--yes"]).output(),
    )
    .await??;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("已交给运行中的实例处理"), "{stdout}");

    let reverted = tokio::time::timeout(DEADLINE, async {
        loop {
            let store = fg_config::ConfigStore::open(&accounts)?;
            if let Some(bytes) = store.load_raw("ferrumgate")? {
                let value: serde_json::Value = serde_json::from_slice(&bytes)?;
                if value["language"] == "en" {
                    return Ok::<_, anyhow::Error>(());
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await?;
    assert!(
        reverted.is_ok(),
        "the running instance applied the rollback"
    );

    let id = child.id().expect("gateway PID");
    nix_kill(id).await?;
    let _ = tokio::time::timeout(DEADLINE, child.wait()).await?;
    Ok(())
}

#[cfg(unix)]
async fn nix_kill(id: u32) -> Result<()> {
    let status = Command::new("kill")
        .args(["-INT", &id.to_string()])
        .status()
        .await?;
    anyhow::ensure!(status.success(), "SIGINT the gateway");
    Ok(())
}

#[cfg(not(unix))]
async fn nix_kill(_id: u32) -> Result<()> {
    Ok(())
}

#[tokio::test]
async fn unconfirmed_save_restores_on_next_start() -> Result<()> {
    check_pending_save_on_start(false).await
}

#[tokio::test]
async fn restart_required_save_starts_full_window_on_first_start() -> Result<()> {
    check_pending_save_on_start(true).await
}

async fn check_pending_save_on_start(wait_restart: bool) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let accounts = directory.path().join("accounts");
    let config_path = directory.path().join("gateway.toml");
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend.local_addr()?;
    tokio::spawn(async move {
        loop {
            let _ = backend.accept().await;
        }
    });
    std::fs::write(
        &config_path,
        format!(
            "schema_version = 1\n\n[server]\nlisten = \"127.0.0.1:0\"\n\n\
             [[routes]]\nhost = \"app.test\"\npath_prefix = \"/\"\n\
             upstream = \"http://{backend_addr}\"\n"
        ),
    )?;
    {
        let store = fg_config::ConfigStore::open(&accounts)?;
        store.enable_history(20, &[]);
        store.save("ferrumgate", &json!({"language":"en"}))?;
    }
    let saved_at = std::time::SystemTime::now() - Duration::from_secs(120);
    let timeout = fg_config::confirm::DEFAULT_TIMEOUT;
    let archived = std::collections::BTreeMap::from([(
        "ferrumgate".to_owned(),
        Some("{\"language\":\"zh\"}\n".to_owned()),
    )]);
    if wait_restart {
        fg_config::confirm::begin_wait_restart(&accounts, archived, timeout, saved_at)?;
    } else {
        fg_config::confirm::begin(&accounts, archived, timeout, saved_at)?;
    }
    let before_boot = std::time::SystemTime::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["serve", "--config"])
        .arg(&config_path)
        .args(["--admin-listen", "127.0.0.1:0", "--admin-dir"])
        .arg(&accounts)
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = child.stderr.take().expect("management output");
    tokio::time::timeout(DEADLINE, async {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut lines = BufReader::new(&mut stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains("management ready") {
                return Ok::<(), anyhow::Error>(());
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    let store = fg_config::ConfigStore::open(&accounts)?;
    let raw = store.load_raw("ferrumgate")?.expect("settings");
    let value: serde_json::Value = serde_json::from_slice(&raw)?;
    if wait_restart {
        assert_eq!(value["language"], "en", "restart loads the saved settings");
        let pending = fg_config::confirm::read_state(&accounts).expect("live confirmation window");
        assert!(!pending.wait_restart);
        assert_eq!(pending.boots, 1);
        assert!(pending.applied >= before_boot);
        assert_eq!(pending.deadline, pending.applied + timeout);
    } else {
        assert_eq!(value["language"], "zh", "the pre-save content won");
        assert!(
            !accounts.join("pending-confirm.state").exists(),
            "state removed after rollback"
        );
    }
    let id = child.id().expect("gateway PID");
    nix_kill(id).await?;
    let _ = tokio::time::timeout(DEADLINE, child.wait()).await?;
    Ok(())
}

#[cfg(unix)]
async fn management_ready(
    logs: &mut tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStderr>>,
    mut observe: impl FnMut(&str),
) -> Result<std::net::SocketAddr> {
    use anyhow::Context as _;
    tokio::time::timeout(DEADLINE, async {
        while let Some(line) = logs.next_line().await? {
            observe(&line);
            if line.contains("management ready") {
                return Ok(line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("listen="))
                    .context("management address")?
                    .parse()?);
            }
        }
        anyhow::bail!("fgate exited before management was ready");
    })
    .await?
}

#[cfg(unix)]
#[tokio::test]
async fn guarded_settings_expiry_drains_and_reexecutes_the_running_process() -> Result<()> {
    guarded_settings_restore_after_restart(GuardedRollbackSource::Expiry).await
}

#[cfg(unix)]
#[tokio::test]
async fn guarded_settings_manual_rollback_restarts_the_active_generation() -> Result<()> {
    guarded_settings_restore_after_restart(GuardedRollbackSource::Admin).await
}

#[cfg(unix)]
#[tokio::test]
async fn guarded_settings_cli_request_restarts_the_active_generation() -> Result<()> {
    guarded_settings_restore_after_restart(GuardedRollbackSource::Cli).await
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum GuardedRollbackSource {
    Expiry,
    Admin,
    Cli,
}

#[cfg(unix)]
async fn guarded_settings_restore_after_restart(source: GuardedRollbackSource) -> Result<()> {
    use std::net::SocketAddr;

    use anyhow::Context as _;
    use fg_auth::AccountManager;
    use http_body_util::{BodyExt, Empty};
    use hyper::{Request, StatusCode, body::Bytes, client::conn::http1, header};
    use hyper_util::rt::TokioIo;
    use serde_json::Value;
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::TcpStream,
        time::timeout,
    };

    async fn request(
        address: SocketAddr,
        cookie: &str,
        path: &str,
        rollback_version: Option<&str>,
    ) -> Result<(StatusCode, Value)> {
        timeout(DEADLINE, async {
            let stream = TcpStream::connect(address).await?;
            let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            let mut request = Request::get(path)
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, cookie)
                .header(header::CONNECTION, "close");
            if let Some(version) = rollback_version {
                request = request
                    .method(hyper::Method::POST)
                    .header(header::ORIGIN, format!("http://{address}"))
                    .header(header::IF_MATCH, format!("\"{version}\""));
            }
            let response = sender
                .send_request(request.body(Empty::<Bytes>::new())?)
                .await?;
            Ok((
                response.status(),
                serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?,
            ))
        })
        .await?
    }

    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    let original = b"{\n  \"confirmTimeout\": 30, \"disabledModules\": []\n}\n";
    let candidate = b"{\"confirmTimeout\":30,\"disabledModules\":[\"webservice\"]}\n";
    store.write_raw("ferrumgate", original)?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Initial-expiry$Fixture123"))?;
    accounts.change_credentials(
        "Initial-expiry$Fixture123",
        "operator",
        "Active-expiry$Fixture123",
    )?;
    let admin = accounts
        .login("operator", "Active-expiry$Fixture123")?
        .context("administrator session")?;
    drop(accounts);
    let cookie = format!("gately_token={}", admin.token);

    // The settings API accepts at least 30 seconds. Persist a shorter guarded
    // record through the store so the smoke test exercises a real deadline.
    let window = Duration::from_secs(if source == GuardedRollbackSource::Expiry {
        5
    } else {
        60
    });
    assert!(
        store
            .save_settings_wait_restart(Some(original), candidate, window)?
            .context("guarded settings not registered")?
            .changed
    );
    assert!(
        fg_config::confirm::read_state(directory.path())
            .context("pending before startup")?
            .wait_restart
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_AUTO_UPDATE_CHECK")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().context("fgate pid")?;
    let mut logs = BufReader::new(child.stderr.take().context("fgate startup log")?).lines();
    let address = management_ready(&mut logs, |_| {})
        .await
        .context("initial management listener")?;
    let pending = fg_config::confirm::read_state(directory.path()).context("armed deadline")?;
    assert!(!pending.wait_restart && !pending.rollback);
    assert_eq!(pending.boots, 1);
    assert_eq!(pending.deadline, pending.applied + window);
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(candidate.as_slice())
    );
    let (status, applied) = request(address, &cookie, "/api/system/settings", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(applied["disabledModules"], json!(["webservice"]));
    assert_eq!(applied["restartRequired"], false);

    if source == GuardedRollbackSource::Admin {
        let (status, active) = request(address, &cookie, "/api/system/confirm", None).await?;
        assert_eq!(status, StatusCode::OK);
        let version = active["id"].as_str().context("active rollback version")?;
        let revision = version
            .strip_prefix("active-")
            .context("active rollback prefix")?;
        assert!(fg_config::confirm::valid_guarded_id(revision));
        assert_ne!(revision, pending.id);
        let origin = format!("http://{address}");
        assert_eq!(active["status"], "applying");
        assert_eq!(active["confirmationOrigin"], origin);
        assert_eq!(active["rollbackOrigin"], origin);
        let rollback = "/api/system/confirm/rollback";
        let old_version = format!("active-{}", pending.id);
        for stale in [
            pending.id.as_str(),
            old_version.as_str(),
            "active-0000000000000000",
        ] {
            assert_eq!(
                request(address, &cookie, rollback, Some(stale)).await?.0,
                StatusCode::CONFLICT
            );
            assert_eq!(
                fg_config::confirm::read_state(directory.path()).as_ref(),
                Some(&pending)
            );
        }
        assert_eq!(
            request(address, &cookie, rollback, Some(version)).await?,
            (StatusCode::OK, json!({"result":"restartScheduled"}))
        );
    }

    if source == GuardedRollbackSource::Cli {
        let output = timeout(
            DEADLINE,
            rollback_command(directory.path(), &["--pending", "--restart", "--yes"]).output(),
        )
        .await??;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8(output.stdout)?.contains("已登记回滚与重启请求"));
        assert!(!directory.path().join("rollback-request.state").exists());
    }

    let reason = if source == GuardedRollbackSource::Expiry {
        "timeout"
    } else {
        "manual"
    };
    let mut draining = false;
    let mut recovered = false;
    let address = management_ready(&mut logs, |line| {
        if line.contains("gateway draining connections") {
            draining = true;
        }
        if line.contains("unconfirmed save rolled back on startup") {
            assert!(draining, "restart must begin with the gateway drain");
            assert!(line.contains(&format!("reason=\"{reason}\"")), "{line}");
            recovered = true;
        }
    })
    .await
    .context("management listener did not return after guarded rollback")?;
    assert!(
        recovered,
        "the next process image recovered the guarded candidate"
    );
    assert_eq!(child.id(), Some(pid));
    assert!(
        child.try_wait()?.is_none(),
        "the original PID is still serving"
    );
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(original.as_slice())
    );
    assert!(!directory.path().join("pending-confirm.state").exists());
    let (status, restored) = request(address, &cookie, "/api/system/settings", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restored["disabledModules"], json!([]));
    assert_eq!(restored["restartRequired"], false);

    nix_kill(pid).await?;
    assert!(timeout(DEADLINE, child.wait()).await??.success());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn guarded_listener_stages_cancels_and_recovers_from_a_startup_conflict() -> Result<()> {
    use std::net::SocketAddr;

    use anyhow::Context as _;
    use fg_auth::AccountManager;
    use futures_util::{SinkExt, StreamExt};
    use http_body_util::{BodyExt, Full};
    use hyper::{Method, Request, StatusCode, body::Bytes, client::conn::http1, header};
    use hyper_util::rt::TokioIo;
    use serde_json::Value;
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    use tokio_tungstenite::{
        client_async,
        tungstenite::{Message, client::IntoClientRequest},
    };

    const SETTINGS: &str = "/api/system/settings";
    async fn request(
        address: SocketAddr,
        cookie: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
        revision: Option<&str>,
    ) -> Result<(StatusCode, Value)> {
        timeout(DEADLINE, async {
            let io = TcpStream::connect(address).await?;
            let (mut sender, connection) = http1::handshake(TokioIo::new(io)).await?;
            tokio::spawn(connection);
            let mut builder = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, format!("http://{address}"))
                .header(header::CONNECTION, "close");
            if let Some(revision) = revision {
                builder = builder.header(header::IF_MATCH, format!("\"{revision}\""));
            }
            let bytes = if let Some(body) = body {
                builder = builder
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-gately-confirm", "1");
                serde_json::to_vec(&body)?
            } else {
                Vec::new()
            };
            let response = sender
                .send_request(builder.body(Full::new(Bytes::from(bytes)))?)
                .await?;
            let status = response.status();
            let body = response.into_body().collect().await?.to_bytes();
            Ok((status, serde_json::from_slice(&body)?))
        })
        .await?
    }

    let dir = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(dir.path())?;
    let original_reservation = TcpListener::bind(("127.0.0.1", 0)).await?;
    let original = original_reservation.local_addr()?;
    let occupied = TcpListener::bind(("127.0.0.1", 0)).await?;
    let candidate = occupied.local_addr()?;
    let original_bytes = format!("{{ \"listen\" : \"{original}\" }}\n");
    store.write_raw("ferrumgate", original_bytes.as_bytes())?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Initial-bind$Fixture123"))?;
    accounts.change_credentials(
        "Initial-bind$Fixture123",
        "operator",
        "Active-bind$Fixture123",
    )?;
    let admin = accounts
        .login("operator", "Active-bind$Fixture123")?
        .context("administrator session")?;
    let cookie = format!("gately_token={}", admin.token);
    drop(accounts);

    let spawn = |flags: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["run", "-c"])
            .arg(dir.path())
            .args(flags)
            .env_remove("FERRUMGATE_APPLY_DIR")
            .env_remove("FERRUMGATE_AUTO_UPDATE_CHECK")
            .env_remove("FERRUMGATE_DEMO")
            .env_remove("FERRUMGATE_INITIAL_PASSWORD")
            .env("FERRUMGATE_LOG_LEVEL", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
    };

    drop(original_reservation);
    let mut child = spawn(&[])?;
    let pid = child.id().context("fgate PID")?;
    let mut logs = BufReader::new(child.stderr.take().context("startup log")?).lines();
    assert_eq!(management_ready(&mut logs, |_| {}).await?, original);
    let proposal = json!({"listen":candidate.to_string()});
    for (body, want) in [
        (proposal.clone(), StatusCode::CONFLICT),
        (json!({"listen":"127.0.0.1:0"}), StatusCode::BAD_REQUEST),
        (json!({"listen":"0.0.0.0:16680"}), StatusCode::BAD_REQUEST),
        (
            json!({"listen":candidate.to_string(),"disabledModules":["webservice"]}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request(original, &cookie, Method::PUT, SETTINGS, Some(body), None)
                .await?
                .0,
            want
        );
        assert!(fg_config::confirm::read_state(dir.path()).is_none());
        assert_eq!(
            store.load_raw("ferrumgate")?.as_deref(),
            Some(original_bytes.as_bytes())
        );
    }
    drop(occupied);
    let stage = || {
        request(
            original,
            &cookie,
            Method::PUT,
            SETTINGS,
            Some(proposal.clone()),
            None,
        )
    };
    let (status, response) = stage().await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["restartRequired"], true);
    let pending = fg_config::confirm::read_state(dir.path()).context("guarded listener save")?;
    assert!(pending.wait_restart);
    assert_eq!(
        request(
            original,
            &cookie,
            Method::POST,
            "/api/system/confirm/rollback",
            None,
            Some(&pending.id),
        )
        .await?,
        (StatusCode::OK, json!({"result":"rolledBack"}))
    );
    let (status, response) = request(original, &cookie, Method::GET, SETTINGS, None, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["listen"], original.to_string());
    assert_eq!(response["restartRequired"], false);
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(original_bytes.as_bytes())
    );

    let (status, response) = stage().await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    // Occupy the candidate after preflight, so only the real bind can detect
    // the race. The failed startup must restore the original prior to service.
    let racer = TcpListener::bind(candidate).await?;
    assert_eq!(
        request(
            original,
            &cookie,
            Method::POST,
            "/api/system/restart",
            None,
            None
        )
        .await?,
        (StatusCode::OK, json!({"ok":true}))
    );
    let mut recovered = false;
    let restored = management_ready(&mut logs, |line| {
        if line.contains("unconfirmed save rolled back on startup") {
            assert!(line.contains("reason=\"listenerBind\""), "{line}");
            recovered = true;
        }
    })
    .await?;
    assert!(recovered && restored == original);
    assert_eq!(child.id(), Some(pid));
    assert_eq!(
        store.load_raw("ferrumgate")?.as_deref(),
        Some(original_bytes.as_bytes())
    );
    assert!(fg_config::confirm::read_state(dir.path()).is_none());
    drop(racer);
    let (status, response) = stage().await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(
        request(
            original,
            &cookie,
            Method::POST,
            "/api/system/restart",
            None,
            None
        )
        .await?,
        (StatusCode::OK, json!({"ok":true}))
    );
    assert_eq!(management_ready(&mut logs, |_| {}).await?, candidate);
    let (status, active) = request(
        candidate,
        &cookie,
        Method::GET,
        "/api/system/confirm/offer",
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{active}");
    let candidate_origin = format!("http://{candidate}");
    assert_eq!(active["confirmationOrigin"], candidate_origin);
    let proof = active["confirmationProof"].as_str().context("proof")?;
    let confirmation = timeout(DEADLINE, async {
        let mut upgrade = format!("ws://{candidate}/api/system/confirm/connect-versioned")
            .into_client_request()?;
        upgrade
            .headers_mut()
            .insert(header::ORIGIN, candidate_origin.parse()?);
        upgrade
            .headers_mut()
            .insert(header::COOKIE, cookie.parse()?);
        let (mut socket, _) = client_async(upgrade, TcpStream::connect(candidate).await?).await?;
        socket
            .send(Message::text(format!("confirm:{proof}")))
            .await?;
        let message = socket.next().await.context("confirmation result")??;
        Ok::<Value, anyhow::Error>(serde_json::from_str(message.to_text()?)?)
    })
    .await??;
    assert_eq!(confirmation, json!({"result":"confirmed"}));
    assert!(fg_config::confirm::read_state(dir.path()).is_none());
    assert_eq!(
        store
            .load_raw("ferrumgate")?
            .map(|raw| serde_json::from_slice::<Value>(&raw))
            .transpose()?
            .context("confirmed settings")?["listen"],
        candidate.to_string()
    );
    nix_kill(pid).await?;
    assert!(timeout(DEADLINE, child.wait()).await??.success());

    let mut overridden = spawn(&["--admin-listen", "127.0.0.1:0"])?;
    let mut logs =
        BufReader::new(overridden.stderr.take().context("override startup log")?).lines();
    let override_address = management_ready(&mut logs, |_| {}).await?;
    let (status, response) = request(
        override_address,
        &cookie,
        Method::PUT,
        SETTINGS,
        Some(json!({"listen":original.to_string()})),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        response["error"],
        "guarded HTTP listener staging is unavailable for this launch"
    );
    assert!(fg_config::confirm::read_state(dir.path()).is_none());
    nix_kill(overridden.id().context("override PID")?).await?;
    assert!(timeout(DEADLINE, overridden.wait()).await??.success());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn live_confirmation_requires_same_origin_and_a_new_direct_tcp_connection() -> Result<()> {
    use std::{
        collections::BTreeMap,
        net::SocketAddr,
        time::{Instant, SystemTime},
    };

    use anyhow::Context as _;
    use fg_auth::{
        AccountManager,
        token::{TokenInput, TokenManager},
    };
    use futures_util::{SinkExt, StreamExt};
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, StatusCode, body::Bytes, client::conn::http1, header};
    use hyper_util::rt::TokioIo;
    use serde_json::Value;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpStream, UnixStream},
        time::timeout,
    };
    use tokio_tungstenite::{
        client_async,
        tungstenite::{Error, Message, client::IntoClientRequest},
    };

    const LEGACY_SOCKET: &str = "/api/system/confirm/connect";
    const VERSIONED_SOCKET: &str = "/api/system/confirm/connect-versioned";
    const ARCHIVED_MARKER: &str = "/fixture-archived-confirm-config";
    const AUDIT_DEADLINE: Duration = Duration::from_secs(10);

    // The fixture publishes while fgate is running. Retry only when the
    // nonblocking transaction lock is busy, before any state has changed.
    async fn publish_pending_fixture<T>(mut publish: impl FnMut() -> Result<T>) -> Result<T> {
        const MAX_ATTEMPTS: usize = 20;
        for _ in 1..MAX_ATTEMPTS {
            match publish() {
                Err(error)
                    if matches!(
                        error.downcast_ref::<std::fs::TryLockError>(),
                        Some(std::fs::TryLockError::WouldBlock)
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                result => return result,
            }
        }
        publish()
    }

    fn assert_audit_entries(entries: &[Value], paths: &[&str]) -> Result<()> {
        assert_eq!(entries.len(), paths.len());
        for (entry, path) in entries.iter().zip(paths) {
            let mut fields = entry
                .as_object()
                .context("confirmation audit entry")?
                .clone();
            let timestamp = fields.remove("time").context("audit timestamp")?;
            let timestamp = time::OffsetDateTime::parse(
                timestamp.as_str().context("audit timestamp string")?,
                &time::format_description::well_known::Rfc3339,
            )?;
            assert_eq!(timestamp.offset(), time::UtcOffset::UTC);
            assert!(
                Value::Object(fields)
                    == json!({
                        "actor":"operator", "ip":"127.0.0.1", "category":"change", "module":"system",
                        "method":"GET", "path":path, "status":101, "detail":"confirmation.confirmed",
                    }),
                "unexpected fields in the confirmation audit entry for {path}"
            );
        }
        Ok(())
    }

    let directory = tempfile::tempdir()?;
    let store = fg_config::ConfigStore::open(directory.path())?;
    store.save("ferrumgate", &json!({"language":"en"}))?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Initial-confirm$Fixture123"))?;
    accounts.change_credentials(
        "Initial-confirm$Fixture123",
        "operator",
        "Live-confirm$Fixture123",
    )?;
    let admin_session = accounts
        .login("operator", "Live-confirm$Fixture123")?
        .context("administrator session")?;
    accounts.add_readonly_user(&admin_session.token, "viewer", "Read-confirm$Fixture123")?;
    let readonly_session = accounts
        .login("viewer", "Read-confirm$Fixture123")?
        .context("readonly session")?;
    drop(accounts);
    let admin_cookie = format!("gately_token={}", admin_session.token);
    let readonly_cookie = format!("gately_token={}", readonly_session.token);
    let session_bearer = format!("Bearer {}", admin_session.token);
    let tokens = TokenManager::open(store, ["status".into()], Instant::now())?;
    let (_, api_token) = tokens.create(
        TokenInput {
            name: "confirm-test".into(),
            scopes: vec!["*".into()],
            expires_at: None,
            disabled: false,
            group: None,
        },
        time::OffsetDateTime::now_utc(),
    )?;
    let api_bearer = format!("Bearer {api_token}");
    drop(tokens);

    let gateway_dir = tempfile::tempdir()?;
    let gateway = gateway_dir.path().join("admin.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0", "--gateway-socket"])
        .arg(&gateway)
        .args(["--gateway-prefix", "/ui"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env_remove("FERRUMGATE_INITIAL_PASSWORD")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stderr = child.stderr.take().context("management startup log")?;
    let mut lines = BufReader::new(stderr).lines();
    let address = timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("management ready") {
                return Ok::<_, anyhow::Error>(
                    line.split_whitespace()
                        .find_map(|part| part.strip_prefix("listen="))
                        .context("management address")?
                        .parse::<SocketAddr>()?,
                );
            }
        }
        anyhow::bail!("management listener did not start")
    })
    .await??;
    let origin = format!("http://{address}");
    let different_scheme = format!("https://{address}");
    let url = format!("ws://{address}/api/system/confirm/connect");
    let request = |origin: Option<&str>, cookie: Option<&str>, authorization: Option<&str>| {
        let mut request = url.as_str().into_client_request()?;
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse()?);
        }
        if let Some(cookie) = cookie {
            request
                .headers_mut()
                .insert(header::COOKIE, cookie.parse()?);
        }
        if let Some(authorization) = authorization {
            request
                .headers_mut()
                .insert(header::AUTHORIZATION, authorization.parse()?);
        }
        Ok::<_, anyhow::Error>(request)
    };
    timeout(DEADLINE, async {
        let mut reused = TcpStream::connect(address).await?;
        reused
            .write_all(
                format!(
                    "HEAD /api/status HTTP/1.1\r\nHost: {address}\r\nCookie: {admin_cookie}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        {
            let mut response = BufReader::new(&mut reused).lines();
            assert_eq!(
                response
                    .next_line()
                    .await?
                    .as_deref()
                    .and_then(|line| line.split_whitespace().nth(1)),
                Some("200")
            );
            while response
                .next_line()
                .await?
                .is_some_and(|line| !line.is_empty())
            {}
        }

        let pending = publish_pending_fixture(|| {
            fg_config::confirm::begin(
                directory.path(),
                BTreeMap::from([(
                    "ferrumgate".into(),
                    Some(json!({"language":"zh","logDir":ARCHIVED_MARKER}).to_string()),
                )]),
                fg_config::confirm::DEFAULT_TIMEOUT,
                SystemTime::now(),
            )
        })
        .await?;
        for (source, cookie, bearer) in [
            (None, Some(admin_cookie.as_str()), None),
            (
                Some("http://outside.test"),
                Some(admin_cookie.as_str()),
                None,
            ),
            (
                Some(different_scheme.as_str()),
                Some(admin_cookie.as_str()),
                None,
            ),
            (Some(origin.as_str()), Some(readonly_cookie.as_str()), None),
            (Some(origin.as_str()), None, Some(session_bearer.as_str())),
            (
                Some(origin.as_str()),
                Some(admin_cookie.as_str()),
                Some(api_bearer.as_str()),
            ),
        ] {
            let Err(Error::Http(response)) = client_async(
                request(source, cookie, bearer)?,
                TcpStream::connect(address).await?,
            )
            .await
            else {
                anyhow::bail!("expected handshake rejection");
            };
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        for (source, name, value) in [
            ("http://outside.test", "host", "outside.test"),
            (origin.as_str(), "x-forwarded-host", "outside.test"),
            (origin.as_str(), "x-forwarded-for", "127.0.0.1"),
            (origin.as_str(), "sec-fetch-site", "cross-site"),
        ] {
            let mut claim = request(Some(source), Some(&admin_cookie), None)?;
            claim
                .headers_mut()
                .insert(hyper::header::HeaderName::from_static(name), value.parse()?);
            let Err(Error::Http(response)) =
                client_async(claim, TcpStream::connect(address).await?).await
            else {
                anyhow::bail!("expected {name} handshake rejection");
            };
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        let gateway_url = format!("ws://{address}/ui/api/system/confirm/connect");
        let mut gateway_request = gateway_url.into_client_request()?;
        gateway_request
            .headers_mut()
            .insert(header::ORIGIN, origin.parse()?);
        gateway_request
            .headers_mut()
            .insert(header::COOKIE, admin_cookie.parse()?);
        gateway_request
            .headers_mut()
            .insert("x-real-ip", "127.0.0.1".parse()?);
        gateway_request
            .headers_mut()
            .insert("sec-fetch-site", "same-origin".parse()?);
        let Err(Error::Http(response)) =
            client_async(gateway_request, UnixStream::connect(&gateway).await?).await
        else {
            anyhow::bail!("expected gateway handshake rejection");
        };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        for (stream, expected) in [
            (reused, "applying"),
            (TcpStream::connect(address).await?, "confirmed"),
        ] {
            let (mut websocket, _) =
                client_async(request(Some(&origin), Some(&admin_cookie), None)?, stream).await?;
            websocket.send(Message::text("confirm")).await?;
            let frame = websocket.next().await.context("confirmation response")??;
            let body: serde_json::Value = serde_json::from_str(frame.to_text()?)?;
            assert_eq!(body, json!({ "result": expected }));
            assert_eq!(
                fg_config::confirm::read_state(directory.path()),
                (expected == "applying").then(|| pending.clone())
            );
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;

    let put = |address: SocketAddr,
               cookie: &str,
               bearer: Option<&str>,
               guard: bool,
               body: serde_json::Value| {
        let mut request = Request::put("/api/system/settings")
            .header(header::HOST, address.to_string())
            .header(header::ORIGIN, format!("http://{address}"))
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(bearer) = bearer {
            request = request.header(header::AUTHORIZATION, bearer);
        }
        if guard {
            request = request.header("x-gately-confirm", "1");
        }
        let request = request.body(Full::new(Bytes::from(body.to_string())));
        async move {
            let (mut sender, connection) =
                http1::handshake(TokioIo::new(TcpStream::connect(address).await?)).await?;
            tokio::spawn(connection);
            let response = timeout(DEADLINE, sender.send_request(request?)).await??;
            let status = response.status();
            let body = response.into_body().collect().await?.to_bytes();
            Ok::<_, anyhow::Error>((status, serde_json::from_slice::<serde_json::Value>(&body)?))
        }
    };
    let confirm_http = |address: SocketAddr,
                        method: hyper::Method,
                        path: &'static str,
                        cookie: &str,
                        origin: Option<&str>,
                        bearer: Option<&str>,
                        if_match: Option<&str>| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::COOKIE, cookie);
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some(bearer) = bearer {
            request = request.header(header::AUTHORIZATION, bearer);
        }
        if let Some(if_match) = if_match {
            request = request.header(header::IF_MATCH, if_match);
        }
        let request = request.body(Full::new(Bytes::new()));
        async move {
            let (mut sender, connection) =
                http1::handshake(TokioIo::new(TcpStream::connect(address).await?)).await?;
            tokio::spawn(connection);
            let response = timeout(DEADLINE, sender.send_request(request?)).await??;
            let status = response.status();
            let body = response.into_body().collect().await?.to_bytes();
            Ok::<_, anyhow::Error>((status, body))
        }
    };
    const ROLLBACK: &str = "/api/system/confirm/rollback";
    const OFFER: &str = "/api/system/confirm/offer";
    let audit_page = |address: SocketAddr, minimum: u64| {
        let cookie = admin_cookie.as_str();
        async move {
            timeout(AUDIT_DEADLINE, async {
                loop {
                    let (status, body) = confirm_http(
                        address,
                        hyper::Method::GET,
                        "/api/audit?q=%2Fapi%2Fsystem%2Fconfirm%2Fconnect&limit=100",
                        cookie,
                        None,
                        None,
                        None,
                    )
                    .await?;
                    assert_eq!(status, StatusCode::OK);
                    let page: Value = serde_json::from_slice(&body)?;
                    if page["total"].as_u64().context("audit total")? >= minimum {
                        return Ok::<_, anyhow::Error>(page);
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .context("wait for confirmation audit writer")?
        }
    };
    let legacy_audit = audit_page(address, 1).await?;
    assert_eq!(legacy_audit["total"], 1);
    assert_audit_entries(
        legacy_audit["entries"]
            .as_array()
            .context("audit entries")?,
        &[LEGACY_SOCKET],
    )?;

    let fetch_offer = || {
        confirm_http(
            address,
            hyper::Method::GET,
            OFFER,
            &admin_cookie,
            None,
            None,
            None,
        )
    };
    assert_eq!(fetch_offer().await?.0, StatusCode::CONFLICT);
    assert_eq!(
        confirm_http(
            address,
            hyper::Method::GET,
            OFFER,
            &readonly_cookie,
            None,
            None,
            None
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    let applied = SystemTime::now() - Duration::from_secs(1);
    let mut versioned_pending = publish_pending_fixture(|| {
        fg_config::confirm::begin(
            directory.path(),
            BTreeMap::from([("webservice".to_owned(), None)]),
            Duration::from_secs(60),
            applied,
        )
    })
    .await?;

    let (status, body) = fetch_offer().await?;
    assert_eq!(status, StatusCode::OK);
    let offer: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(offer["status"], "applying");
    assert_eq!(offer["confirmationOrigin"], origin);
    let old_proof = offer["confirmationProof"]
        .as_str()
        .context("versioned proof")?;
    assert_eq!(old_proof.len(), 64);
    let (_, status) = confirm_http(
        address,
        hyper::Method::GET,
        "/api/system/confirm",
        &admin_cookie,
        None,
        None,
        None,
    )
    .await?;
    let status: serde_json::Value = serde_json::from_slice(&status)?;
    assert!(status.get("confirmationProof").is_none());

    // Changing state bytes without replacing the old numeric ID invalidates the proof.
    versioned_pending.deadline += Duration::from_secs(1);
    publish_pending_fixture(|| {
        fg_config::confirm::write_state(directory.path(), &versioned_pending)
    })
    .await?;
    let send_proof = |proof: String| {
        let request = (|| {
            let url = format!("ws://{address}/api/system/confirm/connect-versioned");
            let mut request = url.as_str().into_client_request()?;
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse()?);
            request
                .headers_mut()
                .insert(header::COOKIE, admin_cookie.parse()?);
            Ok::<_, anyhow::Error>(request)
        })();
        async move {
            let (mut websocket, _) =
                client_async(request?, TcpStream::connect(address).await?).await?;
            websocket
                .send(Message::text(format!("confirm:{proof}")))
                .await?;
            let frame = websocket
                .next()
                .await
                .context("versioned confirmation response")??;
            Ok::<_, anyhow::Error>(serde_json::from_str::<serde_json::Value>(frame.to_text()?)?)
        }
    };
    let result = timeout(DEADLINE, send_proof(old_proof.to_owned())).await??;
    assert_eq!(result, json!({"result":"applying"}));
    assert_eq!(
        fg_config::confirm::read_state(directory.path()).as_ref(),
        Some(&versioned_pending)
    );
    assert!(
        audit_page(address, 1).await? == legacy_audit,
        "a stale proof must leave the successful confirmation audit unchanged"
    );

    let (status, body) = fetch_offer().await?;
    assert_eq!(status, StatusCode::OK);
    let offer: serde_json::Value = serde_json::from_slice(&body)?;
    let fresh_proof = offer["confirmationProof"]
        .as_str()
        .context("fresh versioned proof")?;
    let result = timeout(DEADLINE, send_proof(fresh_proof.to_owned())).await??;
    assert_eq!(result, json!({"result":"confirmed"}));
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    // The writer handles entries in submission order. Observing the fresh
    // success also rules out an audit entry from the earlier stale request.
    let versioned_audit = audit_page(address, 2).await?;
    assert_eq!(versioned_audit["total"], 2);
    assert_audit_entries(
        versioned_audit["entries"]
            .as_array()
            .context("audit entries")?,
        &[VERSIONED_SOCKET, LEGACY_SOCKET],
    )?;

    let settings_file = directory.path().join("ferrumgate.json");
    let pending_file = directory.path().join("pending-confirm.state");
    for saved in [
        json!({"language":"en","listen":"127.0.0.1:16999"}),
        json!({"language":"en","safePath":"/fixture-later-entry"}),
        json!({"language":"en","upstreamCaFile":"fixture-later-ca.pem"}),
        json!({"language":"en","shutdownTimeoutMs":4500}),
    ] {
        let (status, response) = put(address, &admin_cookie, None, false, saved.clone()).await?;
        assert_eq!(status, StatusCode::OK, "{response}");
        let disk_before = std::fs::read(&settings_file)?;
        assert_eq!(
            put(address, &admin_cookie, None, true, saved.clone())
                .await?
                .0,
            StatusCode::OK,
            "an unchanged guarded save should not require a restart"
        );
        let mut staged = saved;
        staged["disabledModules"] = json!(["ddns"]);
        let (status, response) = put(address, &admin_cookie, None, true, staged).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{response}");
        assert_eq!(
            response,
            json!({"error":"apply or undo the previously saved management access or restart settings first"})
        );
        assert_eq!(std::fs::read(&settings_file)?, disk_before);
        assert!(!pending_file.exists());
    }
    let (status, response) = put(
        address,
        &admin_cookie,
        None,
        false,
        json!({"language":"en"}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{response}");

    let proposal = json!({"language":"en","disabledModules":["ddns"]});
    let originals = std::fs::read(settings_file)?;
    for (cookie, bearer, body, expected) in [
        (
            readonly_cookie.as_str(),
            None,
            proposal.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            admin_cookie.as_str(),
            Some(session_bearer.as_str()),
            proposal.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            admin_cookie.as_str(),
            None,
            json!({"language":"zh","disabledModules":["ddns"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            admin_cookie.as_str(),
            None,
            json!({"language":"en"}),
            StatusCode::OK,
        ),
    ] {
        assert_eq!(put(address, cookie, bearer, true, body).await?.0, expected);
        assert!(fg_config::confirm::read_state(directory.path()).is_none());
        assert_eq!(
            std::fs::read(directory.path().join("ferrumgate.json"))?,
            originals
        );
    }
    let (status, response) = put(address, &admin_cookie, None, true, proposal.clone()).await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["restartRequired"], true);
    let guarded = fg_config::confirm::read_state(directory.path()).context("guarded state")?;
    assert!(guarded.wait_restart);
    assert_eq!(
        guarded.files["ferrumgate"].as_deref().map(str::as_bytes),
        Some(originals.as_slice())
    );
    assert_eq!(
        put(
            address,
            &admin_cookie,
            None,
            true,
            json!({"language":"en","disabledModules":["ddns","nettools"]})
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        fg_config::confirm::read_state(directory.path()),
        Some(guarded.clone())
    );

    for (cookie, origin, bearer) in [
        (readonly_cookie.as_str(), Some(origin.as_str()), None),
        (admin_cookie.as_str(), None, None),
        (admin_cookie.as_str(), Some(different_scheme.as_str()), None),
        (
            admin_cookie.as_str(),
            Some(origin.as_str()),
            Some(session_bearer.as_str()),
        ),
    ] {
        let (status, _) = confirm_http(
            address,
            hyper::Method::POST,
            ROLLBACK,
            cookie,
            origin,
            bearer,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            fg_config::confirm::read_state(directory.path()),
            Some(guarded.clone())
        );
    }
    let (status, body) = confirm_http(
        address,
        hyper::Method::GET,
        "/api/system/confirm",
        &admin_cookie,
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let confirmation: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(confirmation["status"], "waitRestart");
    assert_eq!(confirmation["id"], guarded.id);
    assert_eq!(confirmation["rollbackOrigin"], origin);
    let version = format!("\"{}\"", guarded.id);
    for (if_match, expected) in [
        ("\"0000000000000000\"".to_owned(), StatusCode::CONFLICT),
        (format!("W/{version}"), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            confirm_http(
                address,
                hyper::Method::POST,
                ROLLBACK,
                &admin_cookie,
                Some(&origin),
                None,
                Some(&if_match),
            )
            .await?
            .0,
            expected
        );
        assert_eq!(
            fg_config::confirm::read_state(directory.path()).as_ref(),
            Some(&guarded)
        );
    }
    assert_eq!(
        put(
            address,
            &admin_cookie,
            None,
            false,
            json!({"language":"zh","disabledModules":["ddns"]}),
        )
        .await?
        .0,
        StatusCode::OK,
    );
    let (status, body) = confirm_http(
        address,
        hyper::Method::GET,
        "/api/system/confirm",
        &admin_cookie,
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let superseded: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(superseded["status"], "none");
    assert_eq!(superseded["active"], false);
    assert!(superseded.get("rollbackOrigin").is_none());
    assert_eq!(
        fg_config::confirm::read_state(directory.path()).as_ref(),
        Some(&guarded)
    );
    assert_eq!(
        confirm_http(
            address,
            hyper::Method::POST,
            ROLLBACK,
            &admin_cookie,
            Some(&origin),
            None,
            Some(&version)
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        put(address, &admin_cookie, None, false, proposal.clone())
            .await?
            .0,
        StatusCode::OK,
    );
    for (if_match, result) in [(Some(version.as_str()), "rolledBack"), (None, "none")] {
        let (status, body) = confirm_http(
            address,
            hyper::Method::POST,
            ROLLBACK,
            &admin_cookie,
            Some(&origin),
            None,
            if_match,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body)?,
            json!({"result":result})
        );
        assert!(fg_config::confirm::read_state(directory.path()).is_none());
        assert_eq!(
            std::fs::read(directory.path().join("ferrumgate.json"))?,
            originals
        );
    }
    let (status, body) = confirm_http(
        address,
        hyper::Method::GET,
        "/api/system/settings",
        &admin_cookie,
        None,
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let settings: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(settings["restartRequired"], false);
    assert_eq!(settings["disabledModules"], json!([]));

    assert_eq!(
        put(address, &admin_cookie, None, true, proposal).await?.0,
        StatusCode::OK
    );

    child.kill().await?;
    let mut restarted = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(directory.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_DEMO")
        .env("FERRUMGATE_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut log = BufReader::new(
        restarted
            .stderr
            .take()
            .context("restarted management log")?,
    )
    .lines();
    let next_address = timeout(DEADLINE, async {
        while let Some(line) = log.next_line().await? {
            if line.contains("management ready") {
                return Ok::<_, anyhow::Error>(
                    line.split_whitespace()
                        .find_map(|word| word.strip_prefix("listen="))
                        .context("restarted management endpoint")?
                        .parse::<SocketAddr>()?,
                );
            }
        }
        anyhow::bail!("restarted management did not listen")
    })
    .await??;
    let resumed = fg_config::confirm::read_state(directory.path()).context("resumed state")?;
    assert!(!resumed.wait_restart);
    assert_eq!(
        confirm_http(
            next_address,
            hyper::Method::POST,
            ROLLBACK,
            &admin_cookie,
            Some(&format!("http://{next_address}")),
            None,
            None,
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        fg_config::confirm::read_state(directory.path()).as_ref(),
        Some(&resumed)
    );
    let next_origin = format!("http://{next_address}");
    let read_confirmation = || {
        confirm_http(
            next_address,
            hyper::Method::GET,
            "/api/system/confirm",
            &admin_cookie,
            None,
            None,
            None,
        )
    };
    let (status, body) = read_confirmation().await?;
    assert_eq!(status, StatusCode::OK);
    let applying: Value = serde_json::from_slice(&body)?;
    assert_eq!(applying["confirmationOrigin"], next_origin);

    let config = directory.path().join("ferrumgate.json");
    let candidate_bytes = std::fs::read(&config)?;
    assert_eq!(
        put(
            next_address,
            &admin_cookie,
            None,
            false,
            json!({"language":"zh","disabledModules":["ddns"]}),
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert_ne!(std::fs::read(&config)?, candidate_bytes);
    let (status, body) = read_confirmation().await?;
    assert_eq!(status, StatusCode::OK);
    let superseded: Value = serde_json::from_slice(&body)?;
    assert_eq!(superseded["active"], true);
    assert_eq!(superseded["status"], "applying");
    assert!(superseded.get("confirmationOrigin").is_none());
    assert_eq!(
        confirm_http(
            next_address,
            hyper::Method::GET,
            OFFER,
            &admin_cookie,
            None,
            None,
            None
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        fg_config::confirm::read_state(directory.path()).as_ref(),
        Some(&resumed)
    );
    assert_eq!(
        put(
            next_address,
            &admin_cookie,
            None,
            false,
            json!({"language":"en","disabledModules":["ddns"]}),
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert_eq!(std::fs::read(&config)?, candidate_bytes);

    let mut fresh =
        format!("ws://{next_address}/api/system/confirm/connect").into_client_request()?;
    fresh
        .headers_mut()
        .insert(header::ORIGIN, format!("http://{next_address}").parse()?);
    fresh
        .headers_mut()
        .insert(header::COOKIE, admin_cookie.parse()?);
    timeout(DEADLINE, async {
        let (mut socket, _) = client_async(fresh, TcpStream::connect(next_address).await?).await?;
        socket.send(Message::text("confirm")).await?;
        let frame = socket
            .next()
            .await
            .context("guarded confirmation result")??;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(frame.to_text()?)?,
            json!({"result":"confirmed"})
        );
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    assert_eq!(
        put(
            next_address,
            &admin_cookie,
            None,
            false,
            json!({"language":"en"})
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert!(fg_config::confirm::read_state(directory.path()).is_none());
    let audit = audit_page(next_address, 3).await?;
    assert_eq!(audit["total"], 3);
    assert_audit_entries(
        audit["entries"]
            .as_array()
            .context("audit entries after restart")?,
        &[LEGACY_SOCKET, VERSIONED_SOCKET, LEGACY_SOCKET],
    )?;
    nix_kill(restarted.id().context("restarted fgate PID")?).await?;
    assert!(timeout(DEADLINE, restarted.wait()).await??.success());

    let audit_log = std::fs::read_to_string(directory.path().join("audit.log"))?;
    for private in [
        old_proof,
        fresh_proof,
        admin_session.token.as_str(),
        readonly_session.token.as_str(),
        api_token.as_str(),
        versioned_pending.id.as_str(),
        ARCHIVED_MARKER,
    ] {
        assert!(
            !audit_log.contains(private),
            "confirmation detail must not expose raw authentication or configuration data"
        );
    }
    let mut persisted = Vec::new();
    for line in audit_log.lines() {
        let entry: Value = serde_json::from_str(line)?;
        if entry["path"]
            .as_str()
            .is_some_and(|path| path.starts_with(LEGACY_SOCKET))
        {
            persisted.push(entry);
        }
    }
    assert_audit_entries(
        &persisted,
        &[LEGACY_SOCKET, VERSIONED_SOCKET, LEGACY_SOCKET],
    )?;
    Ok(())
}
