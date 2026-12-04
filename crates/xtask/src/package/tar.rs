//! Staged `.tar.gz` release archive builder (WP-92 §3.3).
//!
//! Bundles `<fgate|fgate.exe>` (mode `0755`), `LICENSE` (`0644`), and
//! `README.md` (`0644`) in fixed order by invoking the system `tar` binary
//! with an explicit argument array (never through a shell).

use std::{
    fs::File,
    io::{BufReader, Read},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};
use fg_release_sig::{artifact_name_key, sha256_reader};
use flate2::bufread::GzDecoder;

#[cfg(unix)]
use crate::package::admin_ui::stage_admin_ui;
use crate::package::targets::{Kind, Target, local_asset_name, tar_asset_name};

#[derive(Default)]
pub struct ArchiveOptions<'a> {
    pub profile: Option<&'a str>,
    pub admin_ui_dir: Option<&'a Path>,
}

/// Files bundled inside every release `.tar.gz`, in exact order.
pub fn archive_member_order(target: &Target) -> [&'static str; 3] {
    [target.exe_name(), "LICENSE", "README.md"]
}

/// Metadata returned when inspecting a `.tar.gz` archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntry {
    pub mode: String,
    pub name: String,
}

/// Builds a release or custom-profile `.tar.gz` archive containing the binary
/// (mode `0755`), `LICENSE`, `README.md` and optional Unix management assets.
/// Publishes the archive after verifying its members against the staged files.
pub fn build_tar_gz(
    binary: &Path,
    license: &Path,
    readme: &Path,
    version: &str,
    target: &Target,
    options: ArchiveOptions<'_>,
    out_dir: &Path,
) -> Result<PathBuf> {
    ensure!(
        binary.is_file(),
        "binary does not exist: {}",
        binary.display()
    );
    ensure!(
        license.is_file(),
        "LICENSE does not exist: {}",
        license.display()
    );
    ensure!(
        readme.is_file(),
        "README.md does not exist: {}",
        readme.display()
    );

    if options.admin_ui_dir.is_some() {
        ensure!(
            target.kind == Kind::Tar && !target.is_windows(),
            "management UI assets require a Unix tar target"
        );
        ensure!(
            cfg!(unix),
            "packing management UI assets requires a Unix host"
        );
    }

    let asset_name = match options.profile {
        Some(key) => local_asset_name(version, key, target.id),
        None => tar_asset_name(version, target.id),
    };
    artifact_name_key(&asset_name).context("invalid release archive name")?;
    let archive_path = out_dir.join(&asset_name);

    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output directory {}", out_dir.display()))?;

    // Stage each invocation independently and keep its partial archive off
    // the final name. Staging under the destination makes publication atomic.
    let stage_dir = tempfile::Builder::new()
        .prefix(".stage-tar-")
        .tempdir_in(out_dir)
        .with_context(|| format!("failed to create staging dir in {}", out_dir.display()))?;
    #[cfg(unix)]
    let ui_members = options
        .admin_ui_dir
        .map(|source| stage_admin_ui(source, &stage_dir.path().join("admin-ui")))
        .transpose()?
        .unwrap_or_default();
    #[cfg(not(unix))]
    let ui_members = Vec::<PathBuf>::new();
    let exe_dest = stage_dir.path().join(target.exe_name());
    let license_dest = stage_dir.path().join("LICENSE");
    let readme_dest = stage_dir.path().join("README.md");

    std::fs::copy(binary, &exe_dest)
        .with_context(|| format!("failed to stage {}", binary.display()))?;
    std::fs::copy(license, &license_dest)
        .with_context(|| format!("failed to stage {}", license.display()))?;
    std::fs::copy(readme, &readme_dest)
        .with_context(|| format!("failed to stage {}", readme.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exe_dest, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("failed to chmod 0755 {}", exe_dest.display()))?;
        std::fs::set_permissions(&license_dest, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("failed to chmod 0644 {}", license_dest.display()))?;
        std::fs::set_permissions(&readme_dest, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("failed to chmod 0644 {}", readme_dest.display()))?;
    }

    let members: Vec<_> = archive_member_order(target)
        .map(PathBuf::from)
        .into_iter()
        .chain(
            ui_members
                .iter()
                .map(|member| Path::new("admin-ui").join(member)),
        )
        .collect();
    let staged_archive = stage_dir.path().join(".archive.tar.gz");
    let status = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .arg("-czf")
        .arg(&staged_archive)
        .arg("-C")
        .arg(stage_dir.path())
        .args(&members)
        .status()
        .context("failed to spawn `tar` for archive creation")?;
    if !status.success() {
        bail!(
            "`tar -czf {}` failed with {status}",
            staged_archive.display()
        );
    }
    verify_staged_archive(&staged_archive, stage_dir.path(), &members)
        .with_context(|| format!("verify staged release archive {asset_name}"))?;
    std::fs::rename(&staged_archive, &archive_path)
        .with_context(|| format!("failed to publish archive {}", archive_path.display()))?;
    Ok(archive_path)
}

fn verify_staged_archive(archive: &Path, stage: &Path, members: &[PathBuf]) -> Result<()> {
    let compressed = BufReader::new(File::open(archive)?);
    let mut archive = tar::Archive::new(GzDecoder::new(compressed));
    let mut entries = archive.entries()?;
    for (index, member) in members.iter().enumerate() {
        let entry = entries
            .next()
            .with_context(|| format!("missing archive member {}", member.display()))??;
        ensure!(
            entry.path()? == *member && entry.header().entry_type().is_file(),
            "expected regular archive member {}",
            member.display()
        );
        if cfg!(unix) {
            let expected_mode = if index == 0 { 0o755 } else { 0o644 };
            ensure!(
                entry.header().mode()? == expected_mode,
                "incorrect mode for archive member {}",
                member.display()
            );
        }
        let staged = File::open(stage.join(member))?;
        ensure!(
            entry.size() == staged.metadata()?.len()
                && sha256_reader(entry)? == sha256_reader(staged)?,
            "incorrect bytes for archive member {}",
            member.display()
        );
    }
    ensure!(
        entries.next().transpose()?.is_none(),
        "unexpected archive member"
    );

    // The tar iterator stops at the first zero block. Require the second and
    // drain the stream to validate the gzip footer and any zero padding.
    let mut decoded = archive.into_inner();
    let mut padding = [0; 8192];
    decoded.read_exact(&mut padding[..512])?;
    ensure!(
        padding[..512].iter().all(|&byte| byte == 0),
        "invalid tar terminator"
    );
    loop {
        let count = decoded.read(&mut padding)?;
        if count == 0 {
            break;
        }
        ensure!(
            padding[..count].iter().all(|&byte| byte == 0),
            "unexpected data after tar terminator"
        );
    }
    ensure!(
        decoded.into_inner().read(&mut padding[..1])? == 0,
        "unexpected data after gzip footer"
    );
    Ok(())
}

/// Lists entries and permissions of a `.tar.gz` archive via `tar -tvzf` (arg array).
pub fn inspect_tar_gz(archive_path: &Path) -> Result<Vec<ArchiveEntry>> {
    let output = Command::new("tar")
        .arg("-tvzf")
        .arg(archive_path)
        .output()
        .with_context(|| format!("failed to run `tar -tvzf {}`", archive_path.display()))?;
    if !output.status.success() {
        bail!(
            "`tar -tvzf {}` failed with {}: {}",
            archive_path.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let stdout = String::from_utf8(output.stdout).context("tar listing is not valid UTF-8")?;
    let mut entries = Vec::new();
    for line in stdout.lines().filter(|line| !line.trim().is_empty()) {
        let mut parts = line.split_whitespace();
        let mode = parts.next().unwrap_or_default().to_string();
        let name = line
            .split_whitespace()
            .last()
            .unwrap_or_default()
            .trim_start_matches("./")
            .to_string();
        entries.push(ArchiveEntry { mode, name });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::verify_staged_archive;
    use anyhow::Result;
    use flate2::{Compression, write::GzEncoder};
    use std::{fs, io::Write as _, path::PathBuf};

    #[test]
    fn readback_rejects_changed_members_and_trailing_data() -> Result<()> {
        let stage = tempfile::tempdir()?;
        let members = [PathBuf::from("fgate"), PathBuf::from("LICENSE")];
        let archive = stage.path().join("release.tar.gz");
        fs::write(stage.path().join(&members[0]), b"program")?;
        fs::write(stage.path().join(&members[1]), b"license")?;

        let pack = |files: &[(&str, u32, &[u8])], tail: &[u8]| -> Result<()> {
            let compressed = GzEncoder::new(fs::File::create(&archive)?, Compression::fast());
            let mut tar = tar::Builder::new(compressed);
            for &(path, mode, contents) in files {
                let mut header = tar::Header::new_ustar();
                header.set_mode(mode);
                header.set_size(contents.len() as u64);
                tar.append_data(&mut header, path, contents)?;
            }
            tar.into_inner()?.finish()?.write_all(tail)?;
            Ok(())
        };

        let executable = ("fgate", 0o755, b"program".as_slice());
        let license = ("LICENSE", 0o644, b"license".as_slice());
        pack(&[executable, license], b"")?;
        verify_staged_archive(&archive, stage.path(), &members)?;

        for (entries, trailing, error) in [
            (
                &[executable][..],
                b"".as_slice(),
                "missing archive member LICENSE",
            ),
            (
                &[license, executable][..],
                b"",
                "expected regular archive member fgate",
            ),
            (
                &[executable, ("LICENSE", 0o644, b"changed")][..],
                b"",
                "incorrect bytes for archive member LICENSE",
            ),
            (
                &[executable, license, ("extra", 0o644, b"extra")][..],
                b"",
                "unexpected archive member",
            ),
            (
                &[executable, license][..],
                b"trailing",
                "unexpected data after gzip footer",
            ),
        ] {
            pack(entries, trailing)?;
            assert_eq!(
                verify_staged_archive(&archive, stage.path(), &members)
                    .expect_err("changed archive must fail readback")
                    .to_string(),
                error
            );
        }
        #[cfg(unix)]
        {
            pack(&[("fgate", 0o644, b"program"), license], b"")?;
            assert_eq!(
                verify_staged_archive(&archive, stage.path(), &members)
                    .expect_err("root executable must retain its mode")
                    .to_string(),
                "incorrect mode for archive member fgate"
            );
        }
        Ok(())
    }
}
