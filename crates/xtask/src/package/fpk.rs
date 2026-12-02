//! fnOS `.fpk` package manifest renderer, project staging, and `fnpack`
//! invocation via argument arrays (WP-92 §2, §3.3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

#[cfg(unix)]
use super::admin_ui::stage_admin_ui;
use super::elf::linux_elf_has_entry;
use super::tools::{FNPACK_TOOL, verify_and_stage_tool, verify_file_sha256};

/// Supported fnOS hardware platforms and their backing Linux musl targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FpkPlatform {
    X86,
    Arm,
}

impl FpkPlatform {
    pub fn from_target_id(target_id: &str) -> Result<Self> {
        match target_id {
            "fnos-x86" | "x86" => Ok(Self::X86),
            "fnos-arm" | "arm" => Ok(Self::Arm),
            other => bail!("unsupported fnOS target `{other}`; expected `fnos-x86` or `fnos-arm`"),
        }
    }

    pub fn target_id(self) -> &'static str {
        match self {
            Self::X86 => "fnos-x86",
            Self::Arm => "fnos-arm",
        }
    }

    /// Value written to the fnOS `manifest` `platform` field.
    pub fn manifest_platform(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::Arm => "arm",
        }
    }

    /// Backing Linux target ID whose static musl binary is packaged.
    pub fn binary_source_target(self) -> &'static str {
        match self {
            Self::X86 => "linux-amd64",
            Self::Arm => "linux-arm64",
        }
    }

    /// Backing Rust target triple.
    pub fn triple(self) -> &'static str {
        match self {
            Self::X86 => "x86_64-unknown-linux-musl",
            Self::Arm => "aarch64-unknown-linux-musl",
        }
    }
}

/// Filename published by `xtask package fpk`.
pub fn fpk_filename(version: &str, platform: FpkPlatform) -> String {
    format!("fgate_{version}_{}.fpk", platform.target_id())
}

/// Normalizes a release tag like `v0.5.4` into the fnOS manifest version (`0.5.4`).
pub fn normalize_fpk_version(version: &str) -> Result<String> {
    let trimmed = version.trim();
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
    ensure!(!stripped.is_empty(), "fnOS version must not be empty");
    ensure!(
        !stripped
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'\n' || b == b'\r'),
        "fnOS version contains control characters: `{version}`"
    );
    Ok(stripped.to_string())
}

/// Renders the fnOS `manifest` file for `version` and `platform`.
pub fn render_manifest(version: &str, platform: FpkPlatform) -> Result<String> {
    let ver = normalize_fpk_version(version)?;
    let plat = platform.manifest_platform();
    Ok(format!(
        "appname               = ferrumgate\n\
         version               = {ver}\n\
         display_name          = FerrumGate\n\
         desc                  = All-in-one reverse proxy, port forwarding, DDNS and network gateway\n\
         platform              = {plat}\n\
         source                = thirdparty\n\
         maintainer            = FerrumGate\n\
         distributor           = FerrumGate\n\
         desktop_uidir         = ui\n\
         desktop_applaunchname = ferrumgate.Application\n\
         service_port          = 16680\n\
         checkport             = false\n\
         os_min_version        = 0.8.0\n"
    ))
}

/// Assembles a self-contained fnOS `.fpk` project directory ready for `fnpack`.
pub fn stage_fpk_project(
    template_dir: Option<&Path>,
    binary: &Path,
    version: &str,
    platform: FpkPlatform,
    staging_dir: &Path,
    admin_ui_dir: Option<&Path>,
) -> Result<PathBuf> {
    ensure!(
        binary.is_file(),
        "fnOS source binary does not exist: {}",
        binary.display()
    );

    let manifest = render_manifest(version, platform)?;
    #[cfg(not(unix))]
    ensure!(
        admin_ui_dir.is_none(),
        "packing management UI assets requires a Unix host"
    );

    let parent = staging_dir
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    if let Some(template) = template_dir {
        ensure!(
            template.is_dir(),
            "fnOS template must be a directory: {}",
            template.display()
        );
        ensure!(
            !parent.starts_with(template.canonicalize()?),
            "fnOS staging directory must be outside the template"
        );
    }
    let candidate = tempfile::Builder::new()
        .prefix(".stage-fpk-")
        .tempdir_in(parent)?;
    let staging = candidate.path();

    for subdir in ["app/server", "cmd", "config", "wizard"] {
        std::fs::create_dir_all(staging.join(subdir))
            .with_context(|| format!("failed to create staging subdir `{subdir}`"))?;
    }

    if let Some(template) = template_dir {
        copy_dir_contents(template, staging)?;
    }
    #[cfg(unix)]
    if let Some(bundle) = admin_ui_dir {
        let ui_destination = staging.join("app/server/admin-ui");
        ensure!(
            !ui_destination.exists(),
            "fnOS template already contains app/server/admin-ui"
        );
        stage_admin_ui(bundle, &ui_destination)?;
    }

    std::fs::write(staging.join("manifest"), manifest)
        .with_context(|| format!("failed to write {}/manifest", staging_dir.display()))?;

    let bin_dest = staging.join("app/server/fgate");
    std::fs::copy(binary, &bin_dest).with_context(|| {
        format!(
            "failed to copy binary {} to {}",
            binary.display(),
            bin_dest.display()
        )
    })?;
    let target_id = platform.target_id();
    ensure!(
        linux_elf_has_entry(&bin_dest, platform.triple())
            .with_context(|| format!("validate staged fnOS target {target_id}"))?,
        "ELF executable for fnOS target {target_id} must have an entry point"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dest, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("failed to chmod 0755 {}", bin_dest.display()))?;
    }

    if staging_dir.exists() {
        std::fs::remove_dir_all(staging_dir)
            .with_context(|| format!("failed to clear {}", staging_dir.display()))?;
    }
    std::fs::rename(candidate.path(), staging_dir)
        .with_context(|| format!("publish fnOS project {}", staging_dir.display()))?;
    Ok(staging_dir.to_path_buf())
}

/// Argument array for invoking `fnpack` (no shell interpolation).
pub fn fnpack_args(staging_dir: &Path) -> [OsString; 3] {
    [
        "build".into(),
        "--directory".into(),
        staging_dir.as_os_str().to_owned(),
    ]
}

/// Invokes a verified `fnpack` binary with an argument array to emit `.fpk`.
pub fn build_fpk(
    fnpack_bin: &Path,
    sha256: &str,
    staging_dir: &Path,
    output_fpk: &Path,
) -> Result<()> {
    ensure!(
        fnpack_bin.is_file(),
        "fnpack binary does not exist: {}",
        fnpack_bin.display()
    );
    let parent = output_fpk
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let candidate = tempfile::Builder::new()
        .prefix(".package-fpk-")
        .tempdir_in(parent.canonicalize()?)?;
    let packer = verify_and_stage_tool(&FNPACK_TOOL, fnpack_bin, candidate.path(), sha256)?;
    verify_file_sha256(&packer, sha256)?;
    let status = Command::new(&packer)
        .current_dir(candidate.path())
        .args(fnpack_args(&staging_dir.canonicalize()?))
        .status()
        .context("failed to start verified fnpack")?;
    ensure!(status.success(), "fnpack exited with {status}");
    // fnpack 1.2.3 can report a build failure with a zero exit status.
    let built = candidate.path().join("ferrumgate.fpk");
    let metadata = built
        .symlink_metadata()
        .context("fnpack did not produce ferrumgate.fpk")?;
    ensure!(
        metadata.is_file() && metadata.len() > 0,
        "fnpack output must be a nonempty regular file"
    );
    std::fs::rename(built, output_fpk)
        .with_context(|| format!("publish fnOS package {}", output_fpk.display()))?;
    Ok(())
}

fn copy_dir_contents(src: &Path, dst: &Path) -> Result<()> {
    for entry in
        std::fs::read_dir(src).with_context(|| format!("failed to read {}", src.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            std::fs::create_dir_all(&target)?;
            copy_dir_contents(&path, &target)?;
        } else if file_type.is_file() {
            std::fs::copy(&path, &target)?;
        } else {
            bail!(
                "fnOS template contains an unsupported file: {}",
                path.display()
            );
        }
    }
    Ok(())
}
