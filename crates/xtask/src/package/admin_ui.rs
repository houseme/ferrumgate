//! Descriptor-anchored staging for published management UI bundles.

use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use std::{
    fs::{File, Permissions, canonicalize, create_dir_all},
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

// `xtask ui-build` publishes these exact members. Optional gzip companions
// match the three assets compressed by the builder.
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
const MAX_UI_ASSET: u64 = 16 << 20;
const MAX_UI_BUNDLE: u64 = 64 << 20;
const ASSET_READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

pub(super) fn stage_admin_ui(source: &Path, stage: &Path) -> Result<Vec<PathBuf>> {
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

    create_dir_all(stage.join("assets"))?;
    let mut members = Vec::with_capacity(selected.len());
    for (relative, directory, name, before, length) in selected {
        let member = PathBuf::from(relative);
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
