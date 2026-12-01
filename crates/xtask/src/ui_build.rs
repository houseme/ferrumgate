use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::package::tools::{sha256_bytes, sha256_file};
use anyhow::{Context, Result, bail, ensure};

const TRUNK_VERSION: &str = "trunk 0.22.2";
const BINDGEN_VERSION: &str = "wasm-bindgen 0.2.130";
const COMPRESS: [&str; 3] = ["style.css", "assets/fg-ui.js", "assets/fg-ui_bg.wasm"];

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
    // Keep target-feature metadata available to bindgen. Re-emit the bound
    // module without its large name section and verify the loader still matches.
    let stripped = staging.path().join("stripped");
    let status = Command::new("wasm-bindgen")
        .args([
            "--target",
            "web",
            "--out-name",
            "fg-ui",
            "--no-typescript",
            "--remove-name-section",
            "--out-dir",
        ])
        .arg(&stripped)
        .arg(cargo_target.join("wasm32-unknown-unknown/release/fg-ui.wasm"))
        .status()
        .context("remove management Wasm name section")?;
    ensure!(status.success(), "wasm-bindgen name removal failed");
    ensure!(
        fs::read(stripped.join("fg-ui.js"))? == fs::read(dist.join("assets/fg-ui.js"))?,
        "wasm-bindgen generated a different management UI loader"
    );
    fs::rename(
        stripped.join("fg-ui_bg.wasm"),
        dist.join("assets/fg-ui_bg.wasm"),
    )
    .context("install management Wasm without name section")?;

    // Trunk's build lock is not a web asset.
    match fs::remove_file(dist.join(".trunk-lock")) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove Trunk build lock"),
    }

    let mut files = vec![PathBuf::from("index.html"), PathBuf::from("boot.mjs")];
    for relative in COMPRESS {
        let identity = dist.join(relative);
        let length = file_length(&identity)?;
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
    Ok(())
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
        file_length(&path)?;
        manifest.extend_from_slice(relative.as_os_str().as_encoded_bytes());
        manifest.push(0);
        manifest.extend_from_slice(sha256_file(&path)?.as_bytes());
    }
    Ok(sha256_bytes(&manifest))
}
