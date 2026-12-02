use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::package::tools::{sha256_bytes, sha256_file};
use anyhow::{Context, Result, bail, ensure};

const TRUNK_VERSION: &str = "trunk 0.22.2";
const BINDGEN_VERSION: &str = "wasm-bindgen 0.2.130";
const COMPRESS: [&str; 3] = ["style.css", "assets/fg-ui.js", "assets/fg-ui_bg.wasm"];
// Keep the build output within the management server's per-asset limit.
const MAX_ASSET_BYTES: u64 = 16 << 20;
const MAX_WASM_INPUT_BYTES: u64 = 64 << 20;
const WASM_HEADER: &[u8] = b"\0asm\x01\0\0\0";

pub(super) fn run(root: &Path, args: &[String]) -> Result<()> {
    let offline = match args {
        [] => false,
        [flag] if flag == "--offline" => true,
        [flag] if flag == "--help" || flag == "-h" => {
            println!("Usage: cargo run --locked -p xtask -- ui-build [--offline]");
            return Ok(());
        }
        _ => bail!("usage: ui-build [--offline]"),
    };
    build(root, offline).map(drop)
}

pub(super) fn build(root: &Path, offline: bool) -> Result<PathBuf> {
    verify_version("trunk", TRUNK_VERSION)?;
    verify_version("wasm-bindgen", BINDGEN_VERSION)?;

    let target = root.join("target");
    let releases = target.join("admin-ui");
    fs::create_dir_all(&releases).context("create admin UI output directory")?;
    let staging = tempfile::tempdir_in(&releases).context("stage admin UI build")?;
    let dist = staging.path().join("dist");
    let cargo_target = target.join("ui-cargo");
    let mut build = Command::new("trunk");
    build
        .current_dir(root.join("ui"))
        .env("CARGO_TARGET_DIR", &cargo_target)
        .env("CARGO_BUILD_BUILD_DIR", &cargo_target)
        .args([
            "build",
            "--config",
            "Trunk.toml",
            "--release",
            "--locked",
            "--dist",
        ])
        .arg(&dist);
    if offline {
        build.arg("--offline").env("CARGO_NET_OFFLINE", "true");
    }
    ensure!(
        build.status().context("run Trunk build")?.success(),
        "Trunk build failed"
    );
    // Trunk's build lock is not a web asset.
    match fs::remove_file(dist.join(".trunk-lock")) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove Trunk build lock"),
    }

    // Keep compiler metadata available to wasm-bindgen. Only remove the
    // debugging name section from the finished module, before hashing and gzip.
    let wasm = dist.join("assets/fg-ui_bg.wasm");
    let mut input = Vec::new();
    File::open(&wasm)?
        .take(MAX_WASM_INPUT_BYTES + 1)
        .read_to_end(&mut input)?;
    ensure!(
        input.len() as u64 <= MAX_WASM_INPUT_BYTES,
        "generated management Wasm exceeds 64 MiB"
    );
    let stripped = strip_wasm_names(&input)?;
    drop(input);
    fs::write(wasm, stripped)?;

    let mut files = vec![PathBuf::from("index.html"), PathBuf::from("boot.mjs")];
    for relative in COMPRESS {
        let identity = dist.join(relative);
        let length = asset_length(&identity)?;
        let companion = PathBuf::from(format!("{relative}.gz"));
        let compressed = dist.join(&companion);
        let output = File::create(&compressed).context("create gzip companion")?;
        let status = Command::new("gzip")
            .args(["-n", "-9", "-c"])
            .arg(&identity)
            .stdout(Stdio::from(output))
            .status()
            .context("gzip is required to compress admin UI assets")?;
        ensure!(status.success(), "gzip failed for {relative}");
        if file_length(&compressed)? < length {
            files.push(companion);
        } else {
            fs::remove_file(&compressed)?;
        }
        files.push(PathBuf::from(relative));
    }
    files.sort_unstable();
    let digest = bundle_digest(&dist, &files)?;
    let release = releases.join(&digest);
    // Publish the complete versioned directory. A repeated or concurrent build of
    // the same bytes can reuse its directory. Previously published versions stay usable.
    if let Err(error) = fs::rename(&dist, &release)
        && bundle_digest(&release, &files).ok().as_ref() != Some(&digest)
    {
        return Err(error).context("publish admin UI directory");
    }
    println!("Admin UI directory: {}", release.display());
    Ok(release)
}

fn verify_version(binary: &str, expected: &str) -> Result<()> {
    let version = Command::new(binary)
        .arg("--version")
        .output()
        .with_context(|| format!("install {expected} and add it to PATH"))?;
    ensure!(
        version.status.success() && std::str::from_utf8(&version.stdout)?.trim() == expected,
        "expected {expected} on PATH"
    );
    Ok(())
}

fn file_length(path: &Path) -> Result<u64> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("read {}", path.display()))?;
    ensure!(
        metadata.is_file() && metadata.len() > 0,
        "invalid UI file {}",
        path.display()
    );
    Ok(metadata.len())
}

fn asset_length(path: &Path) -> Result<u64> {
    let length = file_length(path)?;
    ensure!(
        length <= MAX_ASSET_BYTES,
        "management UI asset exceeds 16 MiB: {}",
        path.display()
    );
    Ok(length)
}

fn wasm_length(bytes: &mut &[u8]) -> Option<usize> {
    let mut length = 0u32;
    for shift in (0..=28).step_by(7) {
        let (&byte, remaining) = bytes.split_first()?;
        *bytes = remaining;
        if shift == 28 && byte >= 16 {
            return None;
        }
        length |= u32::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(length as usize);
        }
    }
    None
}

fn strip_wasm_names(input: &[u8]) -> Result<Vec<u8>> {
    let mut sections = input
        .strip_prefix(WASM_HEADER)
        .context("invalid Wasm header")?;
    let mut output = WASM_HEADER.to_vec();
    while let Some((&id, mut payload)) = sections.split_first() {
        let length = wasm_length(&mut payload).context("invalid Wasm section length")?;
        let (mut section, remaining) = payload
            .split_at_checked(length)
            .context("truncated Wasm section")?;
        let is_name = if id == 0 {
            let length =
                wasm_length(&mut section).context("invalid Wasm custom section name length")?;
            section
                .get(..length)
                .context("truncated Wasm custom section name")?
                == b"name"
        } else {
            false
        };
        if !is_name {
            let length = sections.len() - remaining.len();
            ensure!(
                (output.len() + length) as u64 <= MAX_ASSET_BYTES,
                "management UI Wasm exceeds 16 MiB after removing the name section"
            );
            output.extend_from_slice(&sections[..length]);
        }
        sections = remaining;
    }
    Ok(output)
}

fn bundle_digest(root: &Path, files: &[PathBuf]) -> Result<String> {
    let assets = files
        .iter()
        .filter(|path| path.starts_with("assets"))
        .count();
    let assets_dir = root.join("assets");
    ensure!(
        fs::symlink_metadata(root)?.is_dir()
            && fs::symlink_metadata(&assets_dir)?.is_dir()
            && fs::read_dir(&assets_dir)?.count() == assets
            && fs::read_dir(root)?.count() == files.len() - assets + 1,
        "unexpected files in UI output {}",
        root.display()
    );
    let mut manifest = Vec::new();
    for relative in files {
        let path = root.join(relative);
        asset_length(&path)?;
        manifest.extend_from_slice(relative.as_os_str().as_encoded_bytes());
        manifest.push(0);
        manifest.extend_from_slice(sha256_file(&path)?.as_bytes());
    }
    Ok(sha256_bytes(&manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_assets_fit_the_management_server_limit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("fg-ui_bg.wasm");
        let file = File::create(&path)?;
        file.set_len(MAX_ASSET_BYTES)?;
        assert_eq!(asset_length(&path)?, MAX_ASSET_BYTES);
        file.set_len(MAX_ASSET_BYTES + 1)?;
        assert!(asset_length(&path).is_err());
        Ok(())
    }

    #[test]
    fn strips_only_the_wasm_name_section_and_rejects_invalid_lengths() -> Result<()> {
        let name = b"\0\x07\x04name\x01\0";
        let features = b"\0\x11\x0ftarget_features\0";
        let standard = b"\x01\x01\0";
        let input = [WASM_HEADER, name, standard, features].concat();
        assert_eq!(
            strip_wasm_names(&input)?,
            [WASM_HEADER, standard, features].concat()
        );
        for bad in [
            b"\0\x80".as_slice(),
            b"\0\xff\xff\xff\xff\x10".as_slice(),
            b"\0\x02\x05x".as_slice(),
        ] {
            assert!(strip_wasm_names(&[WASM_HEADER, bad].concat()).is_err());
        }
        Ok(())
    }
}
