//! Verifies a flat release directory while keeping all reads anchored to it.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use fg_release_sig::{ChecksumEntry, SIGNATURE_FILE, sha256_reader};
use rustix::fs::{self, AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat};

use super::{MAX_CHECKSUMS, MAX_SIGNATURE, options, read_bounded, verify_manifest_bytes};

const CHECKSUMS_FILE: &str = "checksums.txt";
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOCTTY);

pub(super) fn verify(args: &[String]) -> Result<()> {
    let [directory, public_key] = options(args, ["--dir", "--public-key"])?.map(Path::new);
    let (key_id, count) = verify_directory(directory, public_key, |_| Ok(()))?;
    println!("Verified release directory with {count} signed artifacts (minisign key {key_id})");
    Ok(())
}

/// Verifies the signed manifest and all directory entries against one anchored snapshot.
///
/// The caller can require additional properties of the authenticated manifest before
/// streaming the artifacts. The returned count includes all signed entries.
pub(crate) fn verify_directory(
    directory: &Path,
    public_key: &Path,
    check_manifest: impl FnOnce(&[ChecksumEntry]) -> Result<()>,
) -> Result<(String, usize)> {
    // Remove trailing separators before opening the last component with NOFOLLOW.
    let directory: PathBuf = directory.components().collect();
    let root = fs::open(&directory, READ_FLAGS | OFlags::DIRECTORY, Mode::empty())
        .context("open release directory without following links")?;
    let directory_before = fs::fstat(&root)?;

    let (checksums, checksum_stat) = read_file(&root, CHECKSUMS_FILE, |file| {
        read_bounded(file, MAX_CHECKSUMS)
    })?;
    let (signature, signature_stat) = read_file(&root, SIGNATURE_FILE, |file| {
        read_bounded(file, MAX_SIGNATURE)
    })?;
    let (key_id, entries) = verify_manifest_bytes(public_key, &checksums, &signature)?;
    check_manifest(&entries)?;
    let mut missing: HashSet<_> = entries
        .iter()
        .map(|entry| entry.filename.as_str())
        .collect();
    for entry in Dir::read_from(&root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .context("release filename must be UTF-8")?;
        if matches!(name, "." | ".." | CHECKSUMS_FILE | SIGNATURE_FILE) {
            continue;
        }
        ensure!(
            missing.remove(name),
            "artifact `{name}` is missing from the signed checksums"
        );
    }
    if let Some(name) = missing.into_iter().min() {
        bail!("signed artifact `{name}` is absent from the release directory");
    }

    let mut checked = Vec::with_capacity(entries.len() + 2);
    checked.extend([
        (CHECKSUMS_FILE, checksum_stat),
        (SIGNATURE_FILE, signature_stat),
    ]);
    for entry in &entries {
        let (digest, metadata) = read_file(&root, &entry.filename, |file| {
            let limit = file.metadata()?.len().saturating_add(1);
            Ok(sha256_reader(file.take(limit))?)
        })?;
        ensure!(
            digest == entry.sha256,
            "SHA-256 mismatch for artifact `{}`",
            entry.filename
        );
        checked.push((entry.filename.as_str(), metadata));
    }
    for (name, expected) in checked {
        let now = fs::statat(&root, name, AtFlags::SYMLINK_NOFOLLOW)
            .with_context(|| format!("recheck release file `{name}`"))?;
        ensure!(
            same_object(&expected, &now),
            "release file `{name}` changed during verification"
        );
    }
    let directory_now = fs::statat(CWD, &directory, AtFlags::SYMLINK_NOFOLLOW)
        .context("recheck release directory")?;
    ensure!(
        same_object(&directory_before, &directory_now),
        "release directory changed during verification"
    );
    Ok((key_id, entries.len()))
}

fn read_file<T>(
    root: &OwnedFd,
    name: &str,
    read: impl FnOnce(&mut File) -> Result<T>,
) -> Result<(T, Stat)> {
    let metadata = fs::statat(root, name, AtFlags::SYMLINK_NOFOLLOW)
        .with_context(|| format!("inspect release file `{name}`"))?;
    ensure!(
        FileType::from_raw_mode(metadata.st_mode) == FileType::RegularFile,
        "release file `{name}` is not a regular file"
    );
    let descriptor = fs::openat(root, name, READ_FLAGS, Mode::empty())
        .with_context(|| format!("open release file `{name}` without following links"))?;
    ensure!(
        same_object(&metadata, &fs::fstat(&descriptor)?),
        "release file `{name}` changed while opening"
    );
    let mut file = File::from(descriptor);
    let contents = read(&mut file).with_context(|| format!("read release file `{name}`"))?;
    ensure!(
        same_object(&metadata, &fs::fstat(&file)?),
        "release file `{name}` changed during verification"
    );
    Ok((contents, metadata))
}

fn same_object(before: &Stat, after: &Stat) -> bool {
    (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_nlink,
        before.st_size,
    ) == (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_nlink,
        after.st_size,
    ) && (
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_file_changed_while_reading() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("asset.tar.gz");
        std::fs::write(&path, b"original")?;
        let root = fs::open(temp.path(), READ_FLAGS | OFlags::DIRECTORY, Mode::empty())?;
        let error = read_file(&root, "asset.tar.gz", |file| {
            let digest = sha256_reader(file)?;
            std::fs::write(&path, b"changed length")?;
            Ok(digest)
        })
        .unwrap_err();
        assert!(error.to_string().contains("changed during verification"));
        Ok(())
    }

    #[test]
    fn rejects_replacement_of_a_file_already_open_for_reading() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("asset.tar.gz");
        let replacement = temp.path().join("replacement");
        std::fs::write(&path, b"original")?;
        std::fs::write(&replacement, b"new file")?;
        let root = fs::open(temp.path(), READ_FLAGS | OFlags::DIRECTORY, Mode::empty())?;
        let error = read_file(&root, "asset.tar.gz", |file| {
            let digest = sha256_reader(file)?;
            std::fs::rename(&replacement, &path)?;
            Ok(digest)
        })
        .unwrap_err();
        assert!(error.to_string().contains("changed during verification"));
        Ok(())
    }
}
