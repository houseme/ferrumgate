#![cfg(all(feature = "mod-backup", any(target_os = "linux", target_os = "macos")))]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
    time::Instant,
};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_backup::{ArchiveEntry, KdfParams, encrypt_with_params, pack_entries};
use fg_config::ConfigStore;
use serde_json::{Value, json};
use time::OffsetDateTime;

const ACCOUNT_PASSWORD: &str = "Recovered!Account$2026";
const ZIP_PASSWORD: &str = "fixture-密码 with final space ";

fn archive(entries: &[ArchiveEntry]) -> Result<Vec<u8>> {
    Ok(pack_entries(entries, OffsetDateTime::now_utc())?)
}

fn entry(name: &str, data: &[u8]) -> ArchiveEntry {
    ArchiveEntry {
        name: name.into(),
        data: data.into(),
    }
}

fn restore(archive: &Path, target: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
    command
        .arg("restore-backup")
        .arg("--archive")
        .arg(archive)
        .arg("--dir")
        .arg(target);
    command
}

fn inspect(archive: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
    command
        .arg("restore-backup")
        .arg("--archive")
        .arg(archive)
        .arg("--inspect");
    command
}

fn expect_failure(output: Output, expected: &str) -> Result<()> {
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let error = std::str::from_utf8(&output.stderr)?;
    assert!(error.contains(expected), "{error:?}");
    Ok(())
}

fn assert_no_stage(parent: &Path) -> Result<()> {
    for child in parent.read_dir()? {
        assert!(
            !child?
                .file_name()
                .to_string_lossy()
                .starts_with(".ferrumgate-restore-"),
            "restore left a staging directory"
        );
    }
    Ok(())
}

#[test]
fn encrypted_restore_publishes_private_configuration_and_rotates_sessions() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("source");
    let store = ConfigStore::open(&source)?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-backup$123"))?;
    accounts.change_credentials("Fixture-backup$123", "recover-admin", ACCOUNT_PASSWORD)?;
    let session = accounts
        .login("recover-admin", ACCOUNT_PASSWORD)?
        .context("source session")?;
    let saved_account = store.load_raw("account")?.context("source account")?;
    // Simulate sessions minted after a snapshot, including the epoch immediately after it.
    accounts.revoke_all()?;
    let later = accounts
        .login("recover-admin", ACCOUNT_PASSWORD)?
        .context("later source session")?;
    let latest_account = store
        .load_raw("account")?
        .context("current source account")?;

    let tokens = TokenManager::open(store.clone(), ["backup".into()], Instant::now())?;
    let now = OffsetDateTime::now_utc();
    let (_, token) = tokens.create(
        TokenInput {
            name: "recovered-backup-reader".into(),
            scopes: vec!["backup:read".into()],
            disabled: false,
            expires_at: None,
            group: None,
        },
        now,
    )?;
    let tokens_json = store.load_raw("tokens")?.context("source tokens")?;
    let web = br#"{"settings":{"enable":false}}"#;
    let backup = br#"{"settings":{"schedule":"@every 24h","keepCount":6}}"#;
    let zip = archive(&[
        entry("account.json", &saved_account),
        entry("tokens.json", &tokens_json),
        entry("webservice.json", web),
        entry("backup.json", backup),
    ])?;
    let encrypted = encrypt_with_params(
        &zip,
        ZIP_PASSWORD,
        KdfParams {
            log_n: 10,
            r: 8,
            p: 1,
            salt_len: 16,
        },
    )?;
    let file = root.path().join("backup.zip.enc");
    fs::write(&file, &encrypted)?;
    let password = root.path().join("password");
    fs::write(&password, "wrong-password\n")?;
    fs::set_permissions(&password, fs::Permissions::from_mode(0o600))?;
    let target = root.path().join("recovered");
    expect_failure(inspect(&file).output()?, "requires --password-file")?;
    expect_failure(
        inspect(&file)
            .arg("--password-file")
            .arg(&password)
            .output()?,
        "wrong password or corrupted data",
    )?;
    expect_failure(
        restore(&file, &target)
            .arg("--restore-credentials")
            .arg("--password-file")
            .arg(&password)
            .output()?,
        "wrong password or corrupted data",
    )?;
    assert!(!target.exists());
    fs::write(&password, format!("{ZIP_PASSWORD}\r\n"))?;
    let original_children = root.path().read_dir()?.count();
    let inspected = inspect(&file)
        .arg("--password-file")
        .arg(&password)
        .output()?;
    assert!(
        inspected.status.success(),
        "{}",
        String::from_utf8_lossy(&inspected.stderr)
    );
    let digest = fg_backup::archive::sha256_hex(&encrypted);
    assert_eq!(
        serde_json::from_slice::<Value>(&inspected.stdout)?,
        json!({
            "archiveSha256": digest,
            "encrypted": true,
            "files": [
                {"name": "account.json", "size": saved_account.len()},
                {"name": "backup.json", "size": backup.len()},
                {"name": "tokens.json", "size": tokens_json.len()},
                {"name": "webservice.json", "size": web.len()},
            ],
        })
    );
    assert_eq!(root.path().read_dir()?.count(), original_children);
    assert!(!target.exists());

    let mut replaced = encrypted.clone();
    *replaced
        .last_mut()
        .context("encrypted archive is nonempty")? ^= 1;
    fs::write(&file, replaced)?;
    expect_failure(
        restore(&file, &target)
            .arg("--restore-credentials")
            .arg("--password-file")
            .arg(&password)
            .arg("--expected-sha256")
            .arg(&digest)
            .output()?,
        "SHA-256 does not match",
    )?;
    assert!(!target.exists());
    assert_no_stage(root.path())?;
    fs::write(&file, &encrypted)?;
    let result = restore(&file, &target)
        .arg("--restore-credentials")
        .arg("--password-file")
        .arg(&password)
        .arg("--expected-sha256")
        .arg(digest.to_ascii_uppercase())
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::read(target.join("webservice.json"))?, web);
    assert_eq!(fs::read(target.join("backup.json"))?, backup);
    assert_eq!(fs::read(target.join("tokens.json"))?, tokens_json);
    let names = [
        "account.json",
        "backup.json",
        "tokens.json",
        "webservice.json",
    ];
    assert_eq!(target.read_dir()?.count(), names.len());
    for name in names {
        assert_eq!(
            fs::metadata(target.join(name))?.permissions().mode() & 0o777,
            0o600
        );
    }
    let recovered = ConfigStore::open(&target)?;
    let (recovered_accounts, generated) = AccountManager::open(recovered.clone(), None)?;
    assert!(generated.is_none());
    assert!(recovered_accounts.identify(&session.token).is_none());
    assert!(recovered_accounts.identify(&later.token).is_none());
    let current = recovered_accounts
        .login("recover-admin", ACCOUNT_PASSWORD)?
        .context("restored login")?;
    assert!(recovered_accounts.identify(&current.token).is_some());
    assert!(accounts.identify(&later.token).is_some());
    let recovered_tokens = TokenManager::open(recovered, ["backup".into()], Instant::now())?;
    assert_eq!(
        recovered_tokens.authenticate(&token, now, None)?.scopes(),
        ["backup:read"]
    );
    assert_eq!(store.load_raw("account")?, Some(latest_account));
    assert_eq!(fs::read(&file)?, encrypted);
    assert_no_stage(root.path())
}

#[test]
fn restore_rejects_unsafe_destinations_and_invalid_configuration() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = ConfigStore::open(&root.path().join("source"))?;
    let _ = AccountManager::open(source.clone(), Some("Fixture-backup$123"))?;
    let account = source.load_raw("account")?.context("source account")?;
    let path = root.path().join("backup.zip");
    let target = root.path().join("recovered");
    let candidate = || {
        let mut command = restore(&path, &target);
        command.arg("--restore-credentials");
        command
    };
    for (entries, expected) in [
        (vec![entry("backup.json", b"{}")], "missing account.json"),
        (
            vec![entry("account.json", b"{}")],
            "validate recovered administrator account",
        ),
        (
            vec![
                entry("account.json", &account),
                entry(
                    "webservice.json",
                    br#"{"settings":{"responseHeaderTimeoutMs":0}}"#,
                ),
            ],
            "validate recovered gateway configuration",
        ),
    ] {
        fs::write(&path, archive(&entries)?)?;
        expect_failure(candidate().output()?, expected)?;
        assert!(!target.exists());
        assert_no_stage(root.path())?;
    }
    let zip = archive(&[entry("account.json", &account)])?;
    fs::write(&path, &zip)?;
    expect_failure(restore(&path, &target).output()?, "--restore-credentials")?;
    assert!(!target.exists());

    let dangling = root.path().join("never-written");
    symlink(&dangling, &target)?;
    expect_failure(candidate().output()?, "recovery directory already exists")?;
    assert_eq!(target.read_link()?, dangling);
    fs::remove_file(&target)?;

    let untrusted = root.path().join("writable-parent");
    fs::create_dir(&untrusted)?;
    fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o770))?;
    expect_failure(
        restore(&path, &untrusted.join("restore"))
            .arg("--restore-credentials")
            .output()?,
        "writable only by its owner",
    )?;
    assert_eq!(untrusted.read_dir()?.count(), 0);
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| candidate().output());
        let second = candidate().output();
        [first.join().expect("restore command thread"), second]
    });
    let (first, second) = (first?, second?);
    assert_ne!(
        first.status.success(),
        second.status.success(),
        "{first:?} {second:?}"
    );
    let previous = fs::read(target.join("account.json"))?;
    expect_failure(candidate().output()?, "recovery directory already exists")?;
    assert_eq!(fs::read(target.join("account.json"))?, previous);
    assert_eq!(fs::read(&path)?, zip);
    assert_no_stage(root.path())
}

#[test]
fn inspection_of_plain_archive_reports_metadata_and_requires_valid_json() -> Result<()> {
    let workspace = tempfile::tempdir()?;
    let path = workspace.path().join("backup.zip");
    let settings = br#"{"keepCount":4}"#;
    let zip = archive(&[entry("backup.json", settings)])?;
    fs::write(&path, &zip)?;
    let result = inspect(&path).output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout)?,
        json!({
            "archiveSha256": fg_backup::archive::sha256_hex(&zip),
            "encrypted": false,
            "files": [{"name": "backup.json", "size": settings.len()}],
        })
    );
    for argument in ["--dir", "--restore-credentials", "--expected-sha256"] {
        let mut command = inspect(&path);
        command.arg(argument);
        if argument == "--dir" {
            command.arg(workspace.path().join("unused"));
        } else if argument == "--expected-sha256" {
            command.arg(fg_backup::archive::sha256_hex(&zip));
        }
        expect_failure(command.output()?, "cannot be used with")?;
    }
    fs::write(&path, archive(&[entry("backup.json", b"invalid")])?)?;
    let result = inspect(&path).output()?;
    assert!(result.stdout.is_empty());
    expect_failure(result, "is not valid JSON")?;
    assert_eq!(workspace.path().read_dir()?.count(), 1);
    Ok(())
}
