use std::{
    fs::File,
    os::fd::AsFd,
    path::{Path, PathBuf},
};

use anyhow::Context;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};

use super::*;

const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const MAX_FILES: usize = 1024;

impl AdminAssets {
    /// Loads a trusted operator's UI build into a bounded, immutable snapshot.
    /// Accepts index.html and ordinary web assets at the root or in flat assets/.
    pub fn from_directory(
        path: &Path,
        data_config: &Path,
        prefix: &str,
        gateway_prefix: Option<&str>,
    ) -> Result<Self> {
        let path: PathBuf = path.components().collect();
        let before = fs::statat(fs::CWD, &path, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            FileType::from_raw_mode(before.st_mode) == FileType::Directory,
            "management assets must be a real directory"
        );
        let path = std::fs::canonicalize(path)?;
        let data_config =
            std::fs::canonicalize(data_config).or_else(|_| std::path::absolute(data_config))?;
        ensure!(
            !fg_core::fsperm::overlap(&path, &data_config),
            "management asset directory overlaps the data configuration"
        );
        // Also excludes registered management configuration and log directories.
        let published = fg_core::fsperm::publish_static_root(&path)?;
        // Anchor each lookup so an ancestor replaced during startup cannot redirect a later open.
        let directory_flags = READ_FLAGS | OFlags::DIRECTORY;
        let mut root = fs::open("/", directory_flags, Mode::empty())?;
        for component in path.iter().skip(1) {
            root = fs::openat(&root, component, directory_flags, Mode::empty())?;
        }
        let opened = fs::fstat(&root)?;
        ensure!(
            (before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
            "management asset directory changed during loading"
        );
        let index = String::from_utf8(read_asset(&root, "index.html", MAX_ASSET)?)
            .context("management index is not valid UTF-8")?;
        let render_index = |prefix: &str| -> Result<Representation> {
            let prefix = normalized_prefix(prefix)?;
            let rendered = crate::gateway::inject_base(&index, prefix);
            index_representation(&rendered, prefix)
        };
        let normal = render_index(prefix)?;
        let gateway_index = gateway_prefix.map(render_index).transpose()?;
        let mut remaining = MAX_BUNDLE
            - normal.identity.len()
            - gateway_index
                .as_ref()
                .map_or(0, |index| index.identity.len());
        let mut representations = HashMap::new();
        for entry in Dir::read_from(&root)? {
            let entry = entry?;
            let name = entry.file_name().to_str()?;
            match name {
                "." | ".." | "index.html" => {}
                "assets" => {
                    let assets = fs::openat(&root, name, directory_flags, Mode::empty())?;
                    for entry in Dir::read_from(&assets)? {
                        let entry = entry?;
                        let name = entry.file_name().to_str()?;
                        if matches!(name, "." | "..") {
                            continue;
                        }
                        load_asset(
                            &assets,
                            "assets/",
                            name,
                            &mut remaining,
                            &mut representations,
                        )?;
                    }
                }
                name => load_asset(&root, "", name, &mut remaining, &mut representations)?,
            }
        }
        Ok(Self(Arc::new(Bundle {
            index: normal,
            gateway_index,
            allow_wasm: representations.keys().any(|path| path.ends_with(".wasm")),
            assets: representations,
            _published: Some(published),
        })))
    }
}

fn read_asset(dir: impl AsFd, name: &str, budget: usize) -> Result<Vec<u8>> {
    let before = fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        FileType::from_raw_mode(before.st_mode) == FileType::RegularFile && before.st_nlink == 1,
        "management assets must be regular files with one link"
    );
    let file = fs::openat(dir, name, READ_FLAGS | OFlags::NOCTTY, Mode::empty())?;
    let opened = fs::fstat(&file)?;
    ensure!(
        (opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino)
            && FileType::from_raw_mode(opened.st_mode) == FileType::RegularFile
            && opened.st_nlink == 1,
        "management asset changed during loading"
    );
    let length = usize::try_from(opened.st_size)?;
    ensure!(length <= budget, "management asset size limit exceeded");
    let mut bytes = Vec::with_capacity(length);
    File::from(file)
        .take((budget + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= budget,
        "management asset size limit exceeded"
    );
    Ok(bytes)
}

fn load_asset(
    dir: impl AsFd,
    prefix: &str,
    name: &str,
    remaining: &mut usize,
    representations: &mut HashMap<Box<str>, Representation>,
) -> Result<()> {
    let path = format!("/{prefix}{name}");
    ensure!(
        name.as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && valid_path(&path),
        "invalid management asset name"
    );
    let content_type = match name.rsplit_once('.').map(|(_, extension)| extension) {
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("webmanifest") => "application/manifest+json",
        Some("ico") => "image/x-icon",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        _ => anyhow::bail!("unsupported management asset type"),
    };
    ensure!(
        representations.len() < MAX_FILES,
        "too many management assets"
    );
    let identity = Bytes::from(read_asset(dir, name, (*remaining).min(MAX_ASSET))?);
    *remaining -= identity.len();
    ensure!(
        representations
            .insert(
                path.into_boxed_str(),
                Representation {
                    content_type: HeaderValue::from_static(content_type),
                    identity,
                    gzip: None,
                    // The operator's filenames need not be content-addressed.
                    cache: HeaderValue::from_static("no-cache"),
                }
            )
            .is_none(),
        "duplicate management asset"
    );
    Ok(())
}
