//! Staged `.tar.gz` release archive builder (WP-92 §3.3).
//!
//! Bundles `<fgate|fgate.exe>` (mode `0755`), `LICENSE` (`0644`), and
//! `README.md` (`0644`) in fixed order by invoking the system `tar` binary
//! with an explicit argument array (never through a shell).

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use fg_release_sig::artifact_name_key;
#[cfg(unix)]
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};
#[cfg(unix)]
use std::{
    fs::{File, Permissions, canonicalize, create_dir_all},
    io::{self, Read},
    os::unix::fs::PermissionsExt,
};

use crate::package::targets::{Kind, Target, local_asset_name, tar_asset_name};

// `xtask ui-build` publishes these exact members. Optional gzip companions
// match the three assets compressed by the builder.
#[cfg(unix)]
const UI_FILES: [(&str, bool); 8] = [
    ("assets/fg-ui.js", true),
    ("assets/fg-ui.js.gz", false),
    ("assets/fg-ui_bg.wasm", true),
    ("assets/fg-ui_bg.wasm.gz", false),
    ("boot.mjs", true),
    ("index.html", true),
    ("style.css", true),
    ("style.css.gz", false),
];

// Match the raw asset limits of fg_admin::AdminAssets directory loading.
#[cfg(unix)]
const MAX_UI_ASSET: u64 = 16 << 20;
#[cfg(unix)]
const MAX_UI_BUNDLE: u64 = 64 << 20;
#[cfg(unix)]
const ASSET_READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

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
        .map(|source| stage_admin_ui(source, stage_dir.path()))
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

    let staged_archive = stage_dir.path().join(".archive.tar.gz");
    let status = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .arg("-czf")
        .arg(&staged_archive)
        .arg("-C")
        .arg(stage_dir.path())
        .args(archive_member_order(target))
        .args(&ui_members)
        .status()
        .context("failed to spawn `tar` for archive creation")?;
    if !status.success() {
        bail!(
            "`tar -czf {}` failed with {status}",
            staged_archive.display()
        );
    }
    std::fs::rename(&staged_archive, &archive_path)
        .with_context(|| format!("failed to publish archive {}", archive_path.display()))?;
    Ok(archive_path)
}

#[cfg(unix)]
fn stage_admin_ui(source: &Path, stage: &Path) -> Result<Vec<PathBuf>> {
    let source: PathBuf = source.components().collect();
    let before = fs::statat(fs::CWD, &source, AtFlags::SYMLINK_NOFOLLOW)
        .with_context(|| format!("inspect management UI directory {}", source.display()))?;
    ensure!(
        FileType::from_raw_mode(before.st_mode) == FileType::Directory,
        "management UI bundle must be a real directory"
    );

    // Match the production loader: walk the canonical path from an anchored
    // root so a replaced ancestor cannot redirect any subsequent open.
    let canonical = canonicalize(&source)?;
    let directory_flags = ASSET_READ_FLAGS | OFlags::DIRECTORY;
    let mut root = fs::open("/", directory_flags, Mode::empty())?;
    for component in canonical.iter().skip(1) {
        root = fs::openat(&root, component, directory_flags, Mode::empty())?;
    }
    let opened = fs::fstat(&root)?;
    ensure!(
        (before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
        "management UI bundle directory changed while opening"
    );
    let before = fs::statat(&root, "assets", AtFlags::SYMLINK_NOFOLLOW)
        .context("inspect management UI assets directory")?;
    ensure!(
        FileType::from_raw_mode(before.st_mode) == FileType::Directory,
        "management UI assets must be a real directory"
    );
    let assets = fs::openat(&root, "assets", directory_flags, Mode::empty())?;
    let opened = fs::fstat(&assets)?;
    ensure!(
        (before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
        "management UI assets directory changed while opening"
    );

    for (prefix, directory) in [("", &root), ("assets", &assets)] {
        for entry in Dir::read_from(directory)? {
            let entry = entry?;
            let name = entry.file_name().to_str()?;
            if matches!(name, "." | "..") {
                continue;
            }
            let relative = Path::new(prefix).join(name);
            ensure!(
                relative == Path::new("assets")
                    || UI_FILES.iter().any(|(name, _)| relative == Path::new(name)),
                "unexpected management UI asset {}",
                relative.display()
            );
        }
    }

    let mut remaining = MAX_UI_BUNDLE;
    let mut selected = Vec::with_capacity(UI_FILES.len());
    for (relative, required) in UI_FILES {
        let (directory, name) = relative
            .strip_prefix("assets/")
            .map_or((&root, relative), |name| (&assets, name));
        let before = match fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) if !required => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("read management UI asset {relative}"));
            }
        };
        ensure!(
            FileType::from_raw_mode(before.st_mode) == FileType::RegularFile && before.st_size > 0,
            "management UI asset must be a non-empty regular file: {relative}"
        );
        ensure!(
            before.st_nlink == 1,
            "management UI asset must have one link: {relative}"
        );
        let length = u64::try_from(before.st_size)?;
        ensure!(
            length <= MAX_UI_ASSET,
            "management UI asset exceeds 16 MiB: {relative}"
        );
        ensure!(length <= remaining, "management UI bundle exceeds 64 MiB");
        remaining -= length;
        selected.push((relative, directory, name, before, length));
    }

    create_dir_all(stage.join("admin-ui/assets"))?;
    let mut members = Vec::with_capacity(selected.len());
    for (relative, directory, name, before, length) in selected {
        let member = Path::new("admin-ui").join(relative);
        let input = fs::openat(
            directory,
            name,
            ASSET_READ_FLAGS | OFlags::NOCTTY,
            Mode::empty(),
        )
        .with_context(|| format!("open management UI asset {relative}"))?;
        ensure!(
            same_asset(&before, &fs::fstat(&input)?),
            "management UI asset changed while opening: {relative}"
        );
        let input = File::from(input);
        let output = stage.join(&member);
        let mut output_file = File::create(&output)?;
        let written = io::copy(&mut (&input).take(length + 1), &mut output_file)?;
        ensure!(
            written == length
                && same_asset(&before, &fs::fstat(&input)?)
                && same_asset(
                    &before,
                    &fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?
                ),
            "management UI asset changed during staging: {relative}"
        );
        output_file.set_permissions(Permissions::from_mode(0o644))?;
        members.push(member);
    }
    Ok(members)
}

#[cfg(unix)]
fn same_asset(before: &Stat, after: &Stat) -> bool {
    FileType::from_raw_mode(after.st_mode) == FileType::RegularFile
        && after.st_nlink == 1
        && (before.st_dev, before.st_ino, before.st_size)
            == (after.st_dev, after.st_ino, after.st_size)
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
