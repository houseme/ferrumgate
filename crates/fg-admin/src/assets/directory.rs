use std::{
    fs::File,
    os::fd::AsFd,
    path::{Path, PathBuf},
};

use anyhow::Context;
use flate2::bufread::GzDecoder;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};

use super::*;

const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const MAX_FILES: usize = 1024;
const MAX_DIRECTORIES: usize = 128;
const MAX_DEPTH: usize = 4;

impl AdminAssets {
    /// Loads a trusted operator's UI build into a bounded, immutable snapshot.
    /// Accepts index.html and ordinary web assets at the root or below assets/,
    /// with optional gzip companions for the ordinary assets.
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
        let index_stat = fs::statat(&root, "index.html", AtFlags::SYMLINK_NOFOLLOW)?;
        let index = String::from_utf8(read_asset(&root, "index.html", index_stat, MAX_ASSET)?)
            .context("management index is not valid UTF-8")?;
        let render_index = |prefix: &str| -> Result<Representation> {
            let prefix = normalized_prefix(prefix)?;
            let rendered = crate::gateway::inject_base(&index, prefix);
            index_representation(&rendered, prefix)
        };
        let normal = render_index(prefix)?;
        let gateway_index = gateway_prefix.map(render_index).transpose()?;
        let remaining = MAX_BUNDLE
            - normal.identity.bytes.len()
            - gateway_index
                .as_ref()
                .map_or(0, |index| index.identity.bytes.len());
        let mut assets = DirectoryAssets {
            remaining,
            directories: 0,
            representations: HashMap::new(),
            companions: Vec::new(),
        };
        assets.walk(&root, "/", 0)?;
        for (path, gzip) in assets.companions {
            let representation = assets
                .representations
                .get_mut(path.as_ref())
                .context("management gzip companion requires an identity asset")?;
            validate_companion(&representation.identity.bytes, &gzip)?;
            representation.gzip = Some(AssetBytes::new(gzip, "gzip"));
        }
        Ok(Self(Arc::new(Bundle {
            index: normal,
            gateway_index,
            allow_wasm: assets
                .representations
                .keys()
                .any(|path| path.ends_with(".wasm")),
            assets: assets.representations,
            _published: Some(published),
        })))
    }
}

fn read_asset(dir: impl AsFd, name: &str, before: fs::Stat, budget: usize) -> Result<Vec<u8>> {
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

struct DirectoryAssets {
    remaining: usize,
    directories: usize,
    representations: HashMap<Box<str>, Representation>,
    companions: Vec<(Box<str>, Bytes)>,
}

impl DirectoryAssets {
    fn walk(&mut self, dir: &impl AsFd, prefix: &str, depth: usize) -> Result<()> {
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_str()?;
            if matches!(name, "." | "..") || (depth == 0 && name == "index.html") {
                continue;
            }
            let path = format!("{prefix}{name}");
            ensure!(
                name.as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                    && valid_path(&path),
                "invalid management asset name"
            );
            let before = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = FileType::from_raw_mode(before.st_mode);
            if kind != FileType::Directory {
                self.load_file(dir, name, path, before)?;
                continue;
            }

            ensure!(
                depth != 0 || name == "assets",
                "management asset directories must be under assets/"
            );
            ensure!(
                depth < MAX_DEPTH,
                "management asset directory nesting limit exceeded"
            );
            ensure!(
                self.directories < MAX_DIRECTORIES,
                "too many management asset directories"
            );
            self.directories += 1;
            let child = fs::openat(dir, name, READ_FLAGS | OFlags::DIRECTORY, Mode::empty())?;
            let opened = fs::fstat(&child)?;
            ensure!(
                (before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
                "management asset directory changed during loading"
            );
            self.walk(&child, &format!("{path}/"), depth + 1)?;
        }
        Ok(())
    }

    fn load_file(
        &mut self,
        dir: &impl AsFd,
        name: &str,
        mut path: String,
        before: fs::Stat,
    ) -> Result<()> {
        let companion = path.ends_with(".gz");
        if companion {
            path.truncate(path.len() - ".gz".len());
        }
        let content_type = match path.rsplit_once('.').map(|(_, extension)| extension) {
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
            self.representations.len() + self.companions.len() < MAX_FILES,
            "too many management asset files"
        );
        let bytes = Bytes::from(read_asset(
            dir,
            name,
            before,
            self.remaining.min(MAX_ASSET),
        )?);
        self.remaining -= bytes.len();
        if companion {
            self.companions.push((path.into_boxed_str(), bytes));
            return Ok(());
        }
        ensure!(
            self.representations
                .insert(
                    path.into_boxed_str(),
                    Representation {
                        content_type: HeaderValue::from_static(content_type),
                        identity: AssetBytes::new(bytes, "identity"),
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
}

fn validate_companion(identity: &[u8], gzip: &[u8]) -> Result<()> {
    let mut decoder = GzDecoder::new(gzip);
    let mut buf = [0; 8 * 1024];
    for chunk in identity.chunks(buf.len()) {
        let decoded = &mut buf[..chunk.len()];
        decoder
            .read_exact(decoded)
            .context("invalid management gzip companion")?;
        ensure!(
            decoded == chunk,
            "management gzip companion does not match asset"
        );
    }
    let mut extra = [0];
    ensure!(
        decoder
            .read(&mut extra)
            .context("invalid management gzip companion")?
            == 0
            && decoder.get_ref().is_empty(),
        "management gzip companion has extra data"
    );
    Ok(())
}
