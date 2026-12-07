use std::{
    fs::{File, Metadata},
    io::{self, Read, Seek, Write},
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use fg_admin::update::upgrade::download::MAX_UPGRADE_BINARY;
use fg_release_sig::{ChecksumEntry, sha256_reader};
use rustix::fs::{
    self, AtFlags, FileType, Mode, OFlags, RenameFlags, fstat, fsync, openat, renameat_with, statat,
};
use serde::Serialize;

use super::{BinaryCandidate, read_regular, same_stat_revision, sync_executable};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Receipt<'a> {
    version: u8,
    signing_key_id: &'a str,
    target: &'a str,
    archive_filename: &'a str,
    archive_sha256: &'a str,
    candidate: &'a Executable,
    rollback: Executable,
}

#[derive(Serialize)]
struct Executable {
    filename: &'static str,
    bytes: u64,
    sha256: String,
}

const CANDIDATE: &str = "candidate";
const ROLLBACK: &str = "rollback";
const RECEIPT: &str = "receipt.json";
const ACTIVE: &str = "fgate";
const RESTORED: &str = "fgate.rollback";

pub(super) struct UpgradeSource<'a> {
    pub signing_key_id: &'a str,
    pub target: &'a str,
    pub archive: &'a ChecksumEntry,
    pub expected_current_sha256: &'a str,
}

impl UpgradeSource<'_> {
    fn receipt(&self, candidate: &Executable, rollback_bytes: u64) -> Result<String> {
        Ok(serde_json::to_string(&Receipt {
            version: 1,
            signing_key_id: self.signing_key_id,
            target: self.target,
            archive_filename: &self.archive.filename,
            archive_sha256: &self.archive.sha256,
            candidate,
            rollback: Executable {
                filename: ROLLBACK,
                bytes: rollback_bytes,
                sha256: self.expected_current_sha256.to_owned(),
            },
        })?)
    }
}

pub(super) fn parse_sha256(value: &str) -> Result<String, &'static str> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("SHA-256 must be 64 hexadecimal characters");
    }
    Ok(value.to_ascii_lowercase())
}

pub(super) fn publish(
    mut candidate: BinaryCandidate,
    candidate_bytes: u64,
    current: &Path,
    source: &UpgradeSource<'_>,
) -> Result<String> {
    let create_file = |name| {
        openat(
            &candidate.directory,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map(File::from)
    };
    let mut rollback = create_file(ROLLBACK).context("create private rollback copy")?;
    let rollback_bytes = read_regular(current, |file, metadata| {
        let size = current_executable_size(metadata)?;
        ensure!(
            io::copy(&mut file.take(size + 1), &mut rollback)? == size,
            "current executable length changed while reading"
        );
        Ok(size)
    })?;
    let rollback_sha256 = bounded_sha256(&mut rollback, rollback_bytes)?;
    ensure!(
        rollback_sha256 == source.expected_current_sha256,
        "current executable SHA-256 mismatch"
    );
    let candidate_sha256 = bounded_sha256(&mut candidate.file, candidate_bytes)?;
    sync_executable(&candidate.file)?;
    sync_executable(&rollback)?;

    let receipt = source.receipt(
        &Executable {
            filename: CANDIDATE,
            bytes: candidate_bytes,
            sha256: candidate_sha256,
        },
        rollback_bytes,
    )?;
    let mut receipt_file = create_file(RECEIPT).context("create private upgrade receipt")?;
    writeln!(receipt_file, "{receipt}")?;
    receipt_file
        .sync_all()
        .context("sync the upgrade receipt")?;
    fsync(&candidate.directory).context("sync the upgrade staging directory")?;

    candidate.check_parent()?;
    candidate.check_entry(CANDIDATE, &candidate.file)?;
    candidate.check_entry(ROLLBACK, &rollback)?;
    candidate.check_entry(RECEIPT, &receipt_file)?;
    let stage_name = candidate
        .stage
        .path()
        .file_name()
        .context("name the upgrade stage")?;
    let opened = fstat(&candidate.directory)?;
    let named = statat(&candidate.parent, stage_name, AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino),
        "upgrade staging directory moved"
    );
    let filename = candidate
        .destination
        .file_name()
        .context("name the upgrade bundle")?;
    renameat_with(
        &candidate.parent,
        stage_name,
        &candidate.parent,
        filename,
        RenameFlags::NOREPLACE,
    )
    .context("publish the upgrade bundle without overwriting")?;
    let _ = candidate.stage.keep();
    fsync(&candidate.parent).with_context(|| {
        format!(
            "upgrade bundle {} was published but parent synchronization failed",
            candidate.destination.display()
        )
    })?;
    Ok(receipt)
}

pub(super) fn verify(
    path: &Path,
    extracted: &mut File,
    candidate_bytes: u64,
    current: &Path,
    source: &UpgradeSource<'_>,
    require_activated: bool,
) -> Result<String> {
    // This snapshot was created by the verifier, so its owner is the expected
    // owner of the private handoff created under the same filesystem identity.
    let owner = extracted.metadata()?.uid();
    let (path, directory) = open_bundle(path)?;
    let candidate = candidate_executable(extracted, candidate_bytes)?;
    verify_bundle(
        &path,
        &directory,
        owner,
        &candidate,
        source,
        Rollback::CheckCurrent(current),
        require_activated,
    )
    .map(|(receipt, _)| receipt)
}

pub(super) fn activate(
    path: &Path,
    extracted: &mut File,
    candidate_bytes: u64,
    current: &Path,
    source: &UpgradeSource<'_>,
) -> Result<String> {
    let owner = extracted.metadata()?.uid();
    let (path, directory) = open_bundle(path)?;
    let candidate = candidate_executable(extracted, candidate_bytes)?;
    let mut active = stage_binary(&path, &directory, owner, ACTIVE)?;
    extracted.rewind()?;
    ensure!(
        io::copy(&mut extracted.take(candidate_bytes + 1), &mut active.file)? == candidate_bytes
            && bounded_sha256(&mut active.file, candidate_bytes)? == candidate.sha256,
        "staged active executable differs from the signed candidate"
    );
    let (receipt, _) = verify_bundle(
        &path,
        &directory,
        owner,
        &candidate,
        source,
        Rollback::CheckCurrent(current),
        false,
    )?;
    active.publish(candidate_bytes)?;
    Ok(receipt)
}

pub(super) fn prepare_rollback(
    path: &Path,
    extracted: &mut File,
    candidate_bytes: u64,
    source: &UpgradeSource<'_>,
) -> Result<String> {
    let owner = extracted.metadata()?.uid();
    let (path, directory) = open_bundle(path)?;
    let candidate = candidate_executable(extracted, candidate_bytes)?;
    let mut restored = stage_binary(&path, &directory, owner, RESTORED)?;
    let (receipt, bytes) = verify_bundle(
        &path,
        &directory,
        owner,
        &candidate,
        source,
        Rollback::CopyTo(&mut restored.file),
        false,
    )?;
    restored.publish(bytes)?;
    Ok(receipt)
}

fn candidate_executable(extracted: &mut File, bytes: u64) -> Result<Executable> {
    Ok(Executable {
        filename: CANDIDATE,
        bytes,
        sha256: bounded_sha256(extracted, bytes)?,
    })
}

fn stage_binary(path: &Path, directory: &File, owner: u32, name: &str) -> Result<BinaryCandidate> {
    let opened = fstat(directory)?;
    check_bundle_owner(&opened, owner)?;
    let staged = BinaryCandidate::new(&path.join(name))?;
    let parent = fstat(&staged.parent)?;
    ensure!(
        (opened.st_dev, opened.st_ino) == (parent.st_dev, parent.st_ino),
        "upgrade bundle moved before staging"
    );
    Ok(staged)
}

fn open_bundle(path: &Path) -> Result<(PathBuf, File)> {
    // Normalize trailing separators and `.` before applying the no-follow check.
    let path: PathBuf = path.components().collect();
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::DIRECTORY;
    let directory =
        fs::open(&path, flags, Mode::empty()).context("open the upgrade bundle directory")?;
    Ok((path, File::from(directory)))
}

fn check_bundle_owner(stat: &fs::Stat, owner: u32) -> Result<()> {
    ensure!(
        stat.st_uid == owner && stat.st_mode & 0o7777 == 0o700,
        "upgrade bundle must be a private directory owned by the verifier"
    );
    Ok(())
}

enum Rollback<'a> {
    CheckCurrent(&'a Path),
    CopyTo(&'a mut File),
}

fn verify_bundle(
    path: &Path,
    directory: &File,
    owner: u32,
    candidate: &Executable,
    source: &UpgradeSource<'_>,
    rollback: Rollback<'_>,
    require_activated: bool,
) -> Result<(String, u64)> {
    let initial = fstat(directory)?;
    check_bundle_owner(&initial, owner)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let entry = |name| {
        statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .with_context(|| format!("inspect upgrade bundle entry {name}"))
    };

    let verify = |bytes, mut output: Option<&mut File>| {
        let receipt = source.receipt(candidate, bytes)?;
        let receipt_file = format!("{receipt}\n");
        let receipt_sha256 = sha256_reader(receipt_file.as_bytes())?;
        let expected = [
            (CANDIDATE, candidate.bytes, candidate.sha256.as_str(), 0o700),
            (ROLLBACK, bytes, source.expected_current_sha256, 0o700),
            (
                RECEIPT,
                receipt_file.len() as u64,
                receipt_sha256.as_str(),
                0o600,
            ),
        ];

        let active = require_activated.then_some((
            ACTIVE,
            candidate.bytes,
            candidate.sha256.as_str(),
            0o700,
        ));
        let mut verified = Vec::with_capacity(expected.len() + usize::from(require_activated));
        for (name, bytes, digest, mode) in expected.into_iter().chain(active) {
            let before = entry(name)?;
            ensure!(
                FileType::from_raw_mode(before.st_mode) == FileType::RegularFile
                    && before.st_uid == owner
                    && before.st_mode & 0o7777 == mode
                    && before.st_nlink == 1,
                "upgrade bundle entry {name} must be an owner-only regular file with a single link and mode {mode:04o}"
            );
            ensure!(
                u64::try_from(before.st_size).ok() == Some(bytes),
                "upgrade bundle entry {name} length mismatch"
            );
            let mut file = File::from(openat(
                directory,
                name,
                flags | OFlags::NONBLOCK | OFlags::NOCTTY,
                Mode::empty(),
            )?);
            ensure!(
                same_stat_revision(&before, &fstat(&file)?),
                "upgrade bundle entry {name} changed while opening"
            );
            let actual = if name == ROLLBACK
                && let Some(output) = output.take()
            {
                ensure!(
                    io::copy(&mut (&mut file).take(bytes + 1), output)? == bytes,
                    "rollback executable length changed while reading"
                );
                bounded_sha256(output, bytes)?
            } else {
                bounded_sha256(&mut file, bytes)?
            };
            ensure!(
                actual == digest,
                "upgrade bundle entry {name} SHA-256 mismatch"
            );
            ensure!(
                same_stat_revision(&before, &fstat(&file)?),
                "upgrade bundle entry {name} changed while reading"
            );
            verified.push((name, before));
        }
        for (name, before) in verified {
            ensure!(
                same_stat_revision(&before, &entry(name)?),
                "upgrade bundle entry {name} changed during verification"
            );
        }
        ensure!(
            same_stat_revision(&initial, &fs::lstat(path)?),
            "upgrade bundle changed during verification"
        );
        Ok((receipt, bytes))
    };
    match rollback {
        Rollback::CheckCurrent(path) => read_regular(path, |current, metadata| {
            let bytes = current_executable_size(metadata)?;
            ensure!(
                bounded_sha256(current, bytes)? == source.expected_current_sha256,
                "current executable SHA-256 mismatch"
            );
            verify(bytes, None)
        }),
        Rollback::CopyTo(output) => {
            let bytes = u64::try_from(entry(ROLLBACK)?.st_size)?;
            ensure!(
                (1..=MAX_UPGRADE_BINARY).contains(&bytes),
                "rollback executable must be nonempty and at most {MAX_UPGRADE_BINARY} bytes"
            );
            verify(bytes, Some(output))
        }
    }
}

fn current_executable_size(metadata: &Metadata) -> Result<u64> {
    let size = metadata.len();
    ensure!(
        (1..=MAX_UPGRADE_BINARY).contains(&size),
        "current executable must be nonempty and at most {MAX_UPGRADE_BINARY} bytes"
    );
    ensure!(
        metadata.permissions().mode() & 0o111 != 0,
        "current binary must be executable"
    );
    Ok(size)
}

fn bounded_sha256(file: &mut File, bytes: u64) -> Result<String> {
    file.rewind()?;
    let mut reader = file.take(bytes + 1);
    let digest = sha256_reader(&mut reader)?;
    ensure!(reader.limit() == 1, "file length changed while hashing");
    Ok(digest)
}
