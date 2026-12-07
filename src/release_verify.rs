use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use clap::Args;
use fg_admin::update::{
    MAX_CHECKSUMS_BODY, MAX_SIGNATURE_BODY, MAX_UPGRADE_ARCHIVE,
    upgrade::download::{ReleaseLayout, inspect_release_tar_gz, stage_release_tar_gz_binary},
};
use fg_release_sig::ChecksumEntry;
use serde::Serialize;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod upgrade;

const LAYOUT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Args)]
#[cfg_attr(
    any(target_os = "linux", target_os = "macos"),
    command(group(clap::ArgGroup::new("upgrade_mode").args(["prepare_upgrade", "verify_upgrade", "activate_upgrade", "prepare_rollback"])))
)]
pub(super) struct VerifyReleaseArgs {
    /// The local release artifact to verify.
    #[arg(required_unless_present = "directory", conflicts_with = "directory")]
    artifact: Option<PathBuf>,
    /// Verify every artifact listed in the signed checksums in this local directory.
    #[arg(long, value_name = "DIR")]
    directory: Option<PathBuf>,
    /// Also inspect a single verified .tar.gz archive and report its executable layout.
    #[arg(long, conflicts_with = "directory")]
    inspect_layout: bool,
    /// Require the signed archive name to declare this published release target.
    #[arg(
        long,
        requires = "inspect_layout",
        conflicts_with = "directory",
        value_name = "TARGET",
        value_parser = [
            "linux-amd64", "linux-arm64", "linux-arm", "darwin-amd64", "darwin-arm64",
            "windows-amd64", "freebsd-amd64",
        ]
    )]
    expect_target: Option<String>,
    /// Publish a verified root executable to a new private local file.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        requires_all = ["expect_target", "inspect_layout"],
        conflicts_with = "directory",
        value_name = "PATH"
    )]
    prepare_binary: Option<PathBuf>,
    /// Publish an offline upgrade bundle with verified candidate and rollback binaries.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        requires_all = ["expect_target", "inspect_layout", "current_binary", "expected_current_sha256"],
        conflicts_with_all = ["directory", "prepare_binary"],
        value_name = "DIR"
    )]
    prepare_upgrade: Option<PathBuf>,
    /// Recheck the candidate, rollback, and receipt against the signed artifact and current executable.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        requires_all = ["expect_target", "inspect_layout", "current_binary", "expected_current_sha256"],
        conflicts_with_all = ["directory", "prepare_binary"],
        value_name = "DIR"
    )]
    verify_upgrade: Option<PathBuf>,
    /// With --verify-upgrade, also verify the activated DIR/fgate against the signed candidate.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        requires = "verify_upgrade",
        conflicts_with_all = ["prepare_upgrade", "activate_upgrade", "prepare_rollback", "prepare_binary", "directory"]
    )]
    require_activated: bool,
    /// Recheck the handoff and publish DIR/fgate for offline activation without overwriting.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        requires_all = ["expect_target", "inspect_layout", "current_binary", "expected_current_sha256"],
        conflicts_with_all = ["directory", "prepare_binary"],
        value_name = "DIR"
    )]
    activate_upgrade: Option<PathBuf>,
    /// Verify the handoff and publish DIR/fgate.rollback without overwriting.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        requires_all = ["expect_target", "inspect_layout", "expected_current_sha256"],
        conflicts_with_all = ["directory", "prepare_binary", "current_binary"],
        value_name = "DIR"
    )]
    prepare_rollback: Option<PathBuf>,
    /// Current local executable to use as the reference for the rollback copy.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(long, requires = "upgrade_mode", value_name = "PATH")]
    current_binary: Option<PathBuf>,
    /// Independently recorded SHA-256 of the current executable.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(long, requires = "upgrade_mode", value_name = "DIGEST", value_parser = upgrade::parse_sha256)]
    expected_current_sha256: Option<String>,
    /// Emit one JSON document after all selected artifacts are verified.
    #[arg(long)]
    json: bool,
    /// Signed checksums.txt file.
    #[arg(long)]
    checksums: PathBuf,
    /// Detached Minisign signature of the checksum file.
    #[arg(long)]
    signature: PathBuf,
    /// Independently trusted public key file. Defaults to the build's trusted keys.
    #[arg(long, value_name = "FILE")]
    public_key: Option<PathBuf>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerificationReport<'a> {
    signing_key_id: &'a str,
    artifacts: &'a [VerifiedArtifact<'a>],
}

#[derive(Serialize)]
struct VerifiedArtifact<'a> {
    filename: &'a str,
    sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    layout: Option<ReleaseLayout>,
    #[serde(rename = "preparedBinary", skip_serializing_if = "Option::is_none")]
    prepared_binary: Option<&'a str>,
}

pub(super) fn run(args: VerifyReleaseArgs) -> Result<()> {
    let artifact = args
        .artifact
        .as_ref()
        .map(|path| {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .context("release artifact filename must be UTF-8")?;
            fg_release_sig::artifact_name_key(name)?;
            Ok::<_, anyhow::Error>((path, name))
        })
        .transpose()?;
    let checksums = read_metadata(&args.checksums, MAX_CHECKSUMS_BODY)?;
    let signature = read_metadata(&args.signature, MAX_SIGNATURE_BODY)?;
    let explicit_key = args
        .public_key
        .as_deref()
        .map(|path| {
            String::from_utf8(read_metadata(path, 4 << 10)?)
                .context("public key is not valid UTF-8")
        })
        .transpose()?;
    let keys = match explicit_key.as_deref() {
        Some(key) => vec![key],
        None => fg_release_sig::trusted_keys(),
    };
    let (key_id, entries) = fg_release_sig::verify_manifest(&keys, &checksums, &signature)?;
    if let Some((path, name)) = artifact {
        let entry = entries
            .iter()
            .find(|entry| entry.filename == name)
            .with_context(|| format!("artifact {name:?} is missing from the signed checksums"))?;
        if let Some(target) = &args.expect_target {
            // The signed name declares the OS. An executable header alone cannot
            // distinguish targets that share a format and CPU architecture.
            let suffix = format!("_{}.tar.gz", target.replace('-', "_"));
            ensure!(
                entry
                    .filename
                    .strip_prefix("fgate_")
                    .and_then(|name| name.strip_suffix(&suffix))
                    .is_some_and(|version| !version.is_empty()),
                "signed archive {name:?} does not match expected release target {target}"
            );
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let prepared_binary = args
            .prepare_binary
            .as_deref()
            .map(|path| path.to_str().context("prepared binary path must be UTF-8"))
            .transpose()?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let prepared_binary: Option<&str> = None;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut candidate = args
            .prepare_binary
            .as_deref()
            .or(args.prepare_upgrade.as_deref())
            .map(BinaryCandidate::new)
            .transpose()?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut verified_executable = args
            .verify_upgrade
            .as_ref()
            .or(args.activate_upgrade.as_ref())
            .or(args.prepare_rollback.as_ref())
            .map(|_| tempfile::tempfile())
            .transpose()
            .context("create a private executable snapshot")?;
        let layout = read_regular(path, |file, metadata| {
            let size = metadata.len();
            if args.inspect_layout {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let destination = candidate
                    .as_mut()
                    .map(|candidate| &mut candidate.file)
                    .or(verified_executable.as_mut());
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let destination = None;
                return inspect_verified_layout(file, size, entry, destination).map(Some);
            }
            verify_digest(file, size, entry)?;
            Ok(None)
        })?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(directory) = args
            .prepare_upgrade
            .as_ref()
            .or(args.verify_upgrade.as_ref())
            .or(args.activate_upgrade.as_ref())
            .or(args.prepare_rollback.as_ref())
        {
            let size = layout
                .as_ref()
                .context("missing release layout")?
                .binary_bytes;
            let source = upgrade::UpgradeSource {
                signing_key_id: &key_id,
                target: args
                    .expect_target
                    .as_deref()
                    .context("missing release target")?,
                archive: entry,
                expected_current_sha256: args
                    .expected_current_sha256
                    .as_deref()
                    .context("missing current binary SHA-256")?,
            };
            let current = || {
                args.current_binary
                    .as_deref()
                    .context("missing current binary")
            };
            let (action, receipt) = if let Some(candidate) = candidate {
                (
                    "Prepared verified",
                    upgrade::publish(candidate, size, current()?, &source)?,
                )
            } else {
                let mut extracted = verified_executable.context("missing executable snapshot")?;
                if args.prepare_rollback.is_some() {
                    (
                        "Prepared offline rollback from",
                        upgrade::prepare_rollback(directory, &mut extracted, size, &source)?,
                    )
                } else if args.activate_upgrade.is_some() {
                    (
                        "Activated offline",
                        upgrade::activate(directory, &mut extracted, size, current()?, &source)?,
                    )
                } else {
                    (
                        "Verified",
                        upgrade::verify(
                            directory,
                            &mut extracted,
                            size,
                            current()?,
                            &source,
                            args.require_activated,
                        )?,
                    )
                }
            };
            if args.json {
                println!("{receipt}");
            } else {
                println!("{action} upgrade bundle {directory:?}");
            }
            return Ok(());
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(candidate) = candidate {
            let size = layout
                .as_ref()
                .context("missing release layout")?
                .binary_bytes;
            candidate.publish(size)?;
        }
        let digest = &entry.sha256;
        if args.json {
            print_report(
                &key_id,
                &[VerifiedArtifact {
                    filename: name,
                    sha256: digest,
                    layout,
                    prepared_binary,
                }],
            )?;
        } else {
            let layout = layout
                .map(|layout| serde_json::to_string(&layout))
                .transpose()?;
            println!("Verified {name:?} (minisign key {key_id}, SHA-256 {digest})");
            if let Some(layout) = layout {
                println!("Layout {layout}");
            }
            if let Some(prepared_binary) = prepared_binary {
                println!("Prepared executable {prepared_binary:?}");
            }
        }
    } else {
        // Remove trailing separators and `.` so no-follow checks apply to the
        // selected directory itself even if the input used those suffixes.
        let directory: PathBuf = args
            .directory
            .context("release directory is required")?
            .components()
            .collect();
        verify_directory(&directory, &entries)?;
        if args.json {
            let artifacts: Vec<_> = entries
                .iter()
                .map(|entry| VerifiedArtifact {
                    filename: &entry.filename,
                    sha256: &entry.sha256,
                    layout: None,
                    prepared_binary: None,
                })
                .collect();
            print_report(&key_id, &artifacts)?;
        } else {
            println!(
                "Verified {} release artifacts (minisign key {key_id})",
                entries.len()
            );
        }
    }
    Ok(())
}

fn print_report(key_id: &str, artifacts: &[VerifiedArtifact<'_>]) -> Result<()> {
    let report = serde_json::to_string(&VerificationReport {
        signing_key_id: key_id,
        artifacts,
    })?;
    println!("{report}");
    Ok(())
}

fn inspect_verified_layout(
    file: &mut File,
    size: u64,
    entry: &ChecksumEntry,
    destination: Option<&mut File>,
) -> Result<ReleaseLayout> {
    ensure!(
        entry.filename.ends_with(".tar.gz"),
        "--inspect-layout requires a .tar.gz release artifact"
    );
    ensure!(
        size <= MAX_UPGRADE_ARCHIVE,
        "release archive exceeds {MAX_UPGRADE_ARCHIVE} bytes"
    );

    // Inspect the same private bytes that passed the signed digest check.
    // Holding the original descriptor alone cannot prevent in-place writes.
    let mut snapshot = tempfile::tempfile().context("create a private archive snapshot")?;
    ensure!(
        io::copy(&mut file.take(size + 1), &mut snapshot)? == size,
        "release artifact length changed while reading"
    );
    snapshot.rewind()?;
    verify_digest(&mut snapshot, size, entry)?;
    snapshot.rewind()?;

    let started = Instant::now();
    let cancelled = || started.elapsed() >= LAYOUT_TIMEOUT;
    match destination {
        Some(destination) => {
            stage_release_tar_gz_binary(snapshot, &entry.filename, destination, cancelled)
        }
        None => inspect_release_tar_gz(snapshot, &entry.filename, cancelled),
    }
    .context("inspect release archive layout")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct BinaryCandidate {
    parent: File,
    directory: File,
    file: File,
    destination: PathBuf,
    stage: tempfile::TempDir,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl BinaryCandidate {
    fn new(destination: &Path) -> Result<Self> {
        use std::{fs::Permissions, os::unix::fs::PermissionsExt as _};

        use rustix::fs::{Mode, OFlags, fstat, open, openat};

        let filename = destination
            .file_name()
            .context("name the prepared binary")?;
        let parent_path = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .context("resolve the prepared binary parent")?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let parent = File::from(open(&parent_path, flags, Mode::empty())?);
        ensure!(
            fstat(&parent)?.st_mode & 0o022 == 0,
            "prepared binary parent must be writable only by its owner"
        );
        let stage = tempfile::Builder::new()
            .prefix(".ferrumgate-binary-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(&parent_path)
            .context("create a private binary staging directory")?;
        let stage_name = stage.path().file_name().context("name the binary stage")?;
        let directory = File::from(openat(&parent, stage_name, flags, Mode::empty())?);
        let file = File::from(openat(
            &directory,
            "candidate",
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        Ok(Self {
            parent,
            directory,
            file,
            destination: parent_path.join(filename),
            stage,
        })
    }

    fn publish(self, size: u64) -> Result<()> {
        use rustix::fs::{RenameFlags, fsync, renameat_with};

        ensure!(
            self.file.metadata()?.len() == size,
            "prepared binary differs from the inspected length"
        );
        sync_executable(&self.file)?;
        self.check_parent()?;
        self.check_entry("candidate", &self.file)?;
        let filename = self
            .destination
            .file_name()
            .context("name the prepared binary")?;
        renameat_with(
            &self.directory,
            "candidate",
            &self.parent,
            filename,
            RenameFlags::NOREPLACE,
        )
        .context("publish prepared binary without overwriting")?;
        drop(self.stage);
        fsync(&self.parent).with_context(|| {
            format!(
                "prepared binary {} was published but parent synchronization failed",
                self.destination.display()
            )
        })?;
        Ok(())
    }

    fn check_parent(&self) -> Result<()> {
        use rustix::fs::{fstat, lstat};

        let anchored = fstat(&self.parent)?;
        let parent_path = self
            .destination
            .parent()
            .context("locate the binary parent")?;
        let named = lstat(parent_path)?;
        ensure!(
            (named.st_dev, named.st_ino) == (anchored.st_dev, anchored.st_ino),
            "prepared binary parent moved"
        );
        Ok(())
    }

    fn check_entry(&self, name: &str, file: &File) -> Result<()> {
        use rustix::fs::{AtFlags, fstat, statat};

        let written = fstat(file)?;
        let staged = statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            (staged.st_dev, staged.st_ino) == (written.st_dev, written.st_ino),
            "prepared binary staging file changed"
        );
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sync_executable(file: &File) -> Result<()> {
    use rustix::fs::{Mode, fchmod};

    fchmod(file, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
    file.sync_all().context("sync the prepared binary")
}

#[cfg(all(
    feature = "mod-filebrowser",
    any(target_os = "linux", target_os = "macos")
))]
pub(super) fn prepare_local_executable(
    source: &Path,
    destination: &Path,
    sha256: &str,
    max_bytes: u64,
) -> Result<(String, u64)> {
    let mut candidate = BinaryCandidate::new(destination)?;
    let destination = candidate
        .destination
        .to_str()
        .context("prepared binary path must be UTF-8")?
        .to_owned();
    ensure!(
        destination.trim_end() == destination,
        "prepared binary path must not end in whitespace"
    );
    let size = read_regular(source, |file, metadata| {
        let size = metadata.len();
        ensure!(
            (1..=max_bytes).contains(&size),
            "local executable must be nonempty and at most {max_bytes} bytes"
        );
        ensure!(
            io::copy(&mut file.take(size + 1), &mut candidate.file)? == size,
            "local executable length changed while reading"
        );
        candidate.file.rewind()?;
        ensure!(
            fg_release_sig::sha256_reader(&mut candidate.file)? == sha256,
            "local executable SHA-256 mismatch"
        );
        Ok(size)
    })?;
    candidate.publish(size)?;
    Ok((destination, size))
}

fn verify_digest(file: &mut File, size: u64, entry: &ChecksumEntry) -> Result<()> {
    let limit = size
        .checked_add(1)
        .context("release artifact size is out of range")?;
    let mut bounded = file.take(limit);
    let digest = fg_release_sig::sha256_reader(&mut bounded)?;
    ensure!(
        bounded.limit() == 1,
        "release artifact length changed while reading"
    );
    ensure!(
        digest == entry.sha256,
        "SHA-256 mismatch for artifact {:?}",
        entry.filename
    );
    Ok(())
}

#[cfg(unix)]
fn same_stat_revision(before: &rustix::fs::Stat, after: &rustix::fs::Stat) -> bool {
    (before.st_dev, before.st_ino, before.st_size) == (after.st_dev, after.st_ino, after.st_size)
        && (before.st_mode, before.st_uid, before.st_nlink)
            == (after.st_mode, after.st_uid, after.st_nlink)
        && (
            before.st_mtime,
            before.st_mtime_nsec,
            before.st_ctime,
            before.st_ctime_nsec,
        ) == (
            after.st_mtime,
            after.st_mtime_nsec,
            after.st_ctime,
            after.st_ctime_nsec,
        )
}

#[cfg(unix)]
fn verify_directory(directory: &Path, entries: &[ChecksumEntry]) -> Result<()> {
    use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Stat};

    fn same_file(before: &Stat, after: &Stat) -> bool {
        FileType::from_raw_mode(after.st_mode) == FileType::RegularFile
            && same_stat_revision(before, after)
    }

    let initial =
        fs::lstat(directory).with_context(|| format!("inspect {}", directory.display()))?;
    let same_directory = |current: &Stat| {
        FileType::from_raw_mode(current.st_mode) == FileType::Directory
            && (initial.st_dev, initial.st_ino) == (current.st_dev, current.st_ino)
    };
    ensure!(
        same_directory(&initial),
        "{} is not a directory",
        directory.display()
    );
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let dir = fs::open(directory, flags | OFlags::DIRECTORY, Mode::empty())
        .with_context(|| format!("open {}", directory.display()))?;
    ensure!(
        same_directory(&fs::fstat(&dir)?),
        "{} changed while opening",
        directory.display()
    );
    let inspect = |name: &str| {
        fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)
            .with_context(|| format!("inspect release artifact {name:?}"))
    };
    let mut verified = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.filename.as_str();
        let before = inspect(name)?;
        ensure!(
            FileType::from_raw_mode(before.st_mode) == FileType::RegularFile,
            "release artifact {name:?} is not a regular file"
        );
        let mut file = File::from(
            fs::openat(&dir, name, flags | OFlags::NOCTTY, Mode::empty())
                .with_context(|| format!("open release artifact {name:?}"))?,
        );
        ensure!(
            same_file(&before, &fs::fstat(&file)?),
            "release artifact {name:?} changed while opening"
        );
        let size =
            u64::try_from(before.st_size).context("release artifact size is out of range")?;
        verify_digest(&mut file, size, entry)
            .with_context(|| format!("read release artifact {name:?}"))?;
        ensure!(
            same_file(&before, &fs::fstat(&file)?),
            "release artifact {name:?} changed while reading"
        );
        verified.push((name, before));
    }
    for (name, before) in verified {
        ensure!(
            same_file(&before, &inspect(name)?),
            "release artifact {name:?} changed during verification"
        );
    }
    ensure!(
        same_directory(
            &fs::lstat(directory).with_context(|| format!("inspect {}", directory.display()))?
        ),
        "{} changed during verification",
        directory.display()
    );
    Ok(())
}

#[cfg(not(unix))]
fn verify_directory(directory: &Path, entries: &[ChecksumEntry]) -> Result<()> {
    let before = directory
        .symlink_metadata()
        .with_context(|| format!("inspect {}", directory.display()))?;
    ensure!(
        before.is_dir(),
        "{} is not a directory",
        directory.display()
    );

    let mut verified = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = directory.join(&entry.filename);
        let initial = read_regular(&path, |file, metadata| {
            verify_digest(file, metadata.len(), entry)?;
            Ok(metadata.clone())
        })?;
        verified.push((path, initial));
    }
    for (path, initial) in verified {
        ensure!(
            same_revision(
                &initial,
                &path
                    .symlink_metadata()
                    .with_context(|| format!("inspect {}", path.display()))?
            ),
            "{} changed during verification",
            path.display()
        );
    }
    let current = directory
        .symlink_metadata()
        .with_context(|| format!("inspect {}", directory.display()))?;
    ensure!(
        current.is_dir() && before.modified()? == current.modified()?,
        "{} changed during verification",
        directory.display()
    );
    Ok(())
}

fn read_metadata(path: &Path, limit: u64) -> Result<Vec<u8>> {
    read_regular(path, |file, metadata| {
        let size = metadata.len();
        ensure!(size <= limit, "release metadata exceeds {limit} bytes");
        let mut bytes = Vec::with_capacity(size as usize);
        file.take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == size,
            "release metadata length changed while reading"
        );
        Ok(bytes)
    })
}

fn read_regular<T>(path: &Path, read: impl FnOnce(&mut File, &Metadata) -> Result<T>) -> Result<T> {
    let initial = path
        .symlink_metadata()
        .with_context(|| format!("inspect {}", path.display()))?;
    ensure!(
        initial.is_file(),
        "{} is not a regular file",
        path.display()
    );
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{self, Mode, OFlags};
        File::from(
            fs::open(
                path,
                OFlags::RDONLY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC
                    | OFlags::NOCTTY,
                Mode::empty(),
            )
            .with_context(|| format!("open {}", path.display()))?,
        )
    };
    #[cfg(not(unix))]
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    ensure!(
        same_revision(&initial, &file.metadata()?),
        "{} changed while opening",
        path.display()
    );
    let result = read(&mut file, &initial).with_context(|| format!("read {}", path.display()))?;
    ensure!(
        same_revision(&initial, &file.metadata()?)
            && same_revision(&initial, &path.symlink_metadata()?),
        "{} changed during verification",
        path.display()
    );
    Ok(result)
}

fn same_revision(before: &Metadata, after: &Metadata) -> bool {
    let same = after.is_file()
        && before.len() == after.len()
        && before.modified().ok() == after.modified().ok();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        same && (
            before.dev(),
            before.ino(),
            before.ctime(),
            before.ctime_nsec(),
        ) == (after.dev(), after.ino(), after.ctime(), after.ctime_nsec())
    }
    #[cfg(not(unix))]
    same
}
