use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    os::unix::fs::PermissionsExt as _,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use fg_admin::update::upgrade::download::MAX_UPGRADE_BINARY;
use fg_release_sig::{ChecksumEntry, sha256_reader};
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, fstat, fsync, openat, renameat_with, statat};
use serde::Serialize;

use super::{BinaryCandidate, read_regular, sync_executable};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Receipt<'a> {
    version: u8,
    signing_key_id: &'a str,
    target: &'a str,
    archive_filename: &'a str,
    archive_sha256: &'a str,
    candidate: Executable,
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

pub(super) fn parse_sha256(value: &str) -> Result<String, &'static str> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("SHA-256 must be 64 hexadecimal characters");
    }
    Ok(value.to_ascii_lowercase())
}

pub(super) fn publish(
    mut candidate: BinaryCandidate,
    candidate_bytes: u64,
    signing_key_id: &str,
    target: &str,
    archive: &ChecksumEntry,
    current: &Path,
    expected_current_sha256: &str,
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
        let size = metadata.len();
        ensure!(
            (1..=MAX_UPGRADE_BINARY).contains(&size),
            "current executable must be nonempty and at most {MAX_UPGRADE_BINARY} bytes"
        );
        ensure!(
            metadata.permissions().mode() & 0o111 != 0,
            "current binary must be executable"
        );
        ensure!(
            io::copy(&mut file.take(size + 1), &mut rollback)? == size,
            "current executable length changed while reading"
        );
        Ok(size)
    })?;
    let rollback_sha256 = staged_sha256(&mut rollback, rollback_bytes)?;
    ensure!(
        rollback_sha256 == expected_current_sha256,
        "current executable SHA-256 mismatch"
    );
    let candidate_sha256 = staged_sha256(&mut candidate.file, candidate_bytes)?;
    sync_executable(&candidate.file)?;
    sync_executable(&rollback)?;

    let receipt = serde_json::to_string(&Receipt {
        version: 1,
        signing_key_id,
        target,
        archive_filename: &archive.filename,
        archive_sha256: &archive.sha256,
        candidate: Executable {
            filename: CANDIDATE,
            bytes: candidate_bytes,
            sha256: candidate_sha256,
        },
        rollback: Executable {
            filename: ROLLBACK,
            bytes: rollback_bytes,
            sha256: rollback_sha256,
        },
    })?;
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

fn staged_sha256(file: &mut File, bytes: u64) -> Result<String> {
    file.rewind()?;
    let mut reader = file.take(bytes + 1);
    let digest = sha256_reader(&mut reader)?;
    ensure!(reader.limit() == 1, "staged executable length changed");
    Ok(digest)
}
