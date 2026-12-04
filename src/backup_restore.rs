use std::{
    ffi::OsStr,
    fs::{self, File, Permissions},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use clap::Args;
use fg_auth::{AccountManager, token::TokenManager};
use fg_backup::{
    archive::{self, ArchiveFileMetadata},
    crypto, limits,
};
use fg_config::ConfigStore;
use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, fstat, fsync, open, openat, renameat_with, statat,
};
use rustix::io::Errno;
use serde::Serialize;
use tempfile::TempDir;

#[derive(Args)]
pub(crate) struct RestoreBackupArgs {
    /// Local ZIP or encrypted backup archive.
    #[arg(long)]
    archive: PathBuf,
    /// Print a redacted JSON inventory and the SHA-256 of the input file.
    #[arg(long)]
    inspect: bool,
    /// New configuration directory under an existing private parent.
    #[arg(long, required_unless_present = "inspect", conflicts_with = "inspect")]
    dir: Option<PathBuf>,
    /// Explicitly recover archived credentials, including any API tokens.
    #[arg(long, required_unless_present = "inspect", conflicts_with = "inspect")]
    restore_credentials: bool,
    /// Require the original archive bytes to match a SHA-256 from inspection.
    #[arg(long, conflicts_with = "inspect", value_parser = parse_sha256)]
    expected_sha256: Option<String>,
    /// Read the encryption password from a private file, omitting one final newline.
    #[arg(long)]
    password_file: Option<PathBuf>,
}

struct PreparedRestore {
    parent: File,
    stage: TempDir,
    stage_dir: File,
    destination: PathBuf,
    file_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveInspection {
    archive_sha256: String,
    encrypted: bool,
    files: Vec<ArchiveFileMetadata>,
}

pub(crate) async fn run(args: RestoreBackupArgs) -> Result<()> {
    if args.inspect {
        return tokio::task::spawn_blocking(move || {
            inspect_archive(&args.archive, args.password_file.as_deref())
        })
        .await?;
    }
    let restore = tokio::task::spawn_blocking(move || PreparedRestore::prepare(args)).await??;
    restore.check_stage()?;
    fg_gateway::check_config(restore.stage.path())
        .await
        .context("validate recovered gateway configuration")?;
    tokio::task::spawn_blocking(move || restore.publish()).await?
}

fn inspect_archive(path: &Path, password_file: Option<&Path>) -> Result<()> {
    let raw = read_archive(path)?;
    let archive_sha256 = archive::sha256_hex(&raw);
    let encrypted = crypto::is_encrypted(&raw);
    let zip = decode_backup_zip(raw, password_file)?;
    let files = archive::inspect_and_validate(&zip).context("validate backup archive")?;
    let inspection = ArchiveInspection {
        archive_sha256,
        encrypted,
        files,
    };
    println!("{}", serde_json::to_string_pretty(&inspection)?);
    Ok(())
}

impl PreparedRestore {
    fn prepare(args: RestoreBackupArgs) -> Result<Self> {
        ensure!(
            args.restore_credentials,
            "--restore-credentials is required"
        );
        let directory = args.dir.as_deref().context("--dir is required")?;
        let name = directory
            .file_name()
            .context("name the recovery directory")?;
        let parent_path = directory
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .context("resolve the recovery directory parent")?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let parent = File::from(
            open(&parent_path, flags, Mode::empty()).context("open recovery directory parent")?,
        );
        ensure!(
            fstat(&parent)?.st_mode & 0o022 == 0,
            "recovery directory parent must be writable only by its owner"
        );
        match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(_) => anyhow::bail!("recovery directory already exists"),
            Err(error) => return Err(error).context("check recovery directory destination"),
        }

        let raw = read_archive(&args.archive)?;
        if let Some(expected) = args.expected_sha256.as_deref() {
            ensure!(
                archive::sha256_hex(&raw) == expected,
                "backup archive SHA-256 does not match the expected value"
            );
        }
        let zip = decode_backup_zip(raw, args.password_file.as_deref())?;
        let extracted = archive::unpack_and_validate(&zip).context("validate backup archive")?;
        ensure!(
            extracted
                .entries
                .iter()
                .any(|entry| entry.name == "account.json"),
            "backup archive is missing account.json"
        );

        let stage = tempfile::Builder::new()
            .prefix(".ferrumgate-restore-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(&parent_path)
            .context("create private recovery staging directory")?;
        let stage_dir = File::from(
            openat(&parent, stage_name(&stage)?, flags, Mode::empty())
                .context("open recovery staging directory")?,
        );
        let restore = Self {
            parent,
            stage,
            stage_dir,
            destination: parent_path.join(name),
            file_count: extracted.entries.len(),
        };
        restore.check_stage()?;
        for entry in extracted.entries {
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
            let mut file = File::from(
                openat(
                    &restore.stage_dir,
                    &entry.name,
                    flags,
                    Mode::RUSR | Mode::WUSR,
                )
                .with_context(|| format!("create recovered {}", entry.name))?,
            );
            file.write_all(&entry.data)
                .with_context(|| format!("write recovered {}", entry.name))?;
            file.sync_all()
                .with_context(|| format!("sync recovered {}", entry.name))?;
        }

        let store = ConfigStore::open(restore.stage.path())?;
        {
            let (accounts, generated) = AccountManager::open(store.clone(), None)
                .context("validate recovered administrator account")?;
            ensure!(
                generated.is_none(),
                "recovered administrator account disappeared"
            );
            let _tokens = TokenManager::open(store, [], Instant::now())
                .context("validate recovered API tokens")?;
            accounts
                .rotate_restored_sessions()
                .context("rotate recovered sessions")?;
        }
        for lock in [".account.lock", ".tokens.lock"] {
            fs::remove_file(restore.stage.path().join(lock))
                .context("remove recovery validation lock")?;
        }
        Ok(restore)
    }

    fn check_stage(&self) -> Result<()> {
        let anchored = fstat(&self.stage_dir)?;
        let named = statat(
            &self.parent,
            stage_name(&self.stage)?,
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let by_path = open(self.stage.path(), flags, Mode::empty())?;
        let by_path = fstat(by_path)?;
        let identity = (anchored.st_dev, anchored.st_ino);
        ensure!(
            identity == (named.st_dev, named.st_ino)
                && identity == (by_path.st_dev, by_path.st_ino),
            "recovery staging directory moved"
        );
        Ok(())
    }

    fn publish(self) -> Result<()> {
        self.check_stage()?;
        fsync(&self.stage_dir).context("sync recovered configuration directory")?;
        let name = self
            .destination
            .file_name()
            .context("name the recovery directory")?;
        renameat_with(
            &self.parent,
            stage_name(&self.stage)?,
            &self.parent,
            name,
            RenameFlags::NOREPLACE,
        )
        .context("publish recovery directory without overwriting")?;
        let _ = self.stage.keep();
        fsync(&self.parent).with_context(|| {
            format!(
                "recovery directory {} was published but parent synchronization failed",
                self.destination.display()
            )
        })?;
        println!(
            "Recovered {} configuration files in {}",
            self.file_count,
            self.destination.display()
        );
        Ok(())
    }
}

fn stage_name(stage: &TempDir) -> Result<&OsStr> {
    stage.path().file_name().context("name the recovery stage")
}

fn parse_sha256(input: &str) -> Result<String, String> {
    if input.len() != 64 || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("a SHA-256 must contain exactly 64 hexadecimal digits".into());
    }
    Ok(input.to_ascii_lowercase())
}

fn read_archive(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_regular(path).context("open backup archive")?;
    read_bounded(&mut file, limits::MAX_LOCAL_DOWNLOAD_BYTES).context("read backup archive")
}

fn decode_backup_zip(raw: Vec<u8>, password_file: Option<&Path>) -> Result<Vec<u8>> {
    if crypto::is_encrypted(&raw) {
        let path = password_file.context("encrypted backup requires --password-file")?;
        let password = read_password(path)?;
        crypto::decrypt_with_default_budget(&raw, &password).context("decrypt backup archive")
    } else {
        ensure!(password_file.is_none(), "backup archive is not encrypted");
        Ok(raw)
    }
}

fn open_regular(path: &Path) -> Result<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(open(path, flags, Mode::empty())?);
    ensure!(file.metadata()?.is_file(), "expected a regular input file");
    Ok(file)
}

fn read_bounded(file: &mut File, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        file.metadata()?.len() <= limit,
        "input exceeds {limit} bytes"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "input exceeds {limit} bytes");
    Ok(bytes)
}

fn read_password(path: &Path) -> Result<String> {
    let mut file = open_regular(path).context("open backup password file")?;
    ensure!(
        file.metadata()?.permissions().mode() & 0o077 == 0,
        "backup password file must only be accessible to its owner"
    );
    let bytes = read_bounded(&mut file, limits::MAX_PASSWORD_LEN as u64 + 2)
        .context("read backup password file")?;
    let mut password = String::from_utf8(bytes).context("backup password file must be UTF-8")?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    ensure!(
        !password.is_empty() && password.len() <= limits::MAX_PASSWORD_LEN,
        "invalid backup password length"
    );
    Ok(password)
}
