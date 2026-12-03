//! fnOS `.fpk` package manifest renderer, project staging, and `fnpack`
//! invocation via argument arrays (WP-92 §2, §3.3).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Take};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use fg_release_sig::sha256_reader;
use flate2::bufread::GzDecoder;
use md5::{Digest, Md5};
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
    let staging = staging_dir.canonicalize()?;
    let manifest = manifest_fields(&mut File::open(staging.join("manifest"))?)?;
    let mut outer = staged_tree(&staging, &["app", "manifest"])?;
    let mut app = staged_tree(&staging.join("app"), &[])?;
    // fnpack can copy these root config files into app.tgz as well.
    for name in ["config/privilege", "config/resource"] {
        if let Some(Some(file)) = outer.get(name) {
            app.entry("config".into()).or_insert(None);
            app.entry(name.into()).or_insert_with(|| {
                Some(StagedFile {
                    required: false,
                    ..file.clone()
                })
            });
        }
    }
    let packer = verify_and_stage_tool(&FNPACK_TOOL, fnpack_bin, candidate.path(), sha256)?;
    verify_file_sha256(&packer, sha256)?;
    let status = Command::new(&packer)
        .current_dir(candidate.path())
        .args(fnpack_args(&staging))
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
    verify_fpk(&mut File::open(&built)?, &manifest, &mut outer, &mut app)
        .context("verify generated fnOS package before publishing")?;
    std::fs::rename(built, output_fpk)
        .with_context(|| format!("publish fnOS package {}", output_fpk.display()))?;
    Ok(())
}

#[derive(Clone)]
struct StagedFile {
    size: u64,
    sha256: String,
    executable: bool,
    required: bool,
}

type StagedTree = BTreeMap<String, Option<StagedFile>>;
type FpkReader<'a> = Take<GzDecoder<BufReader<&'a mut dyn Read>>>;

struct AppChecksum<'a> {
    source: &'a mut dyn Read,
    digest: Md5,
}

impl Read for AppChecksum<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.source.read(buffer)?;
        self.digest.update(&buffer[..count]);
        Ok(count)
    }
}

fn md5_hex(digest: md5::digest::Output<Md5>) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn staged_tree(root: &Path, skip_root: &[&str]) -> Result<StagedTree> {
    let mut tree = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
            let entry = entry?;
            if dir == root && skip_root.iter().any(|name| entry.file_name() == *name) {
                continue;
            }
            let path = entry.path();
            let key = path
                .strip_prefix(root)?
                .components()
                .map(|component| component.as_os_str().to_str().context("non-UTF-8 filename"))
                .collect::<Result<Vec<_>>>()?
                .join("/");
            check_member_path(&key)?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                tree.insert(key, None);
                pending.push(path);
            } else {
                ensure!(kind.is_file(), "unsupported staged member: {key}");
                let file = File::open(path)?;
                let metadata = file.metadata()?;
                #[cfg(unix)]
                let executable = {
                    use std::os::unix::fs::PermissionsExt as _;
                    metadata.permissions().mode() & 0o111 != 0
                };
                #[cfg(not(unix))]
                let executable = false;
                tree.insert(
                    key,
                    Some(StagedFile {
                        size: metadata.len(),
                        sha256: sha256_reader(file)?,
                        executable,
                        required: true,
                    }),
                );
            }
        }
    }
    Ok(tree)
}

fn manifest_fields(reader: &mut dyn Read) -> Result<BTreeMap<String, String>> {
    const MAX_BYTES: u64 = 64 * 1024;
    let mut text = String::new();
    reader.take(MAX_BYTES + 1).read_to_string(&mut text)?;
    ensure!(
        text.len() as u64 <= MAX_BYTES,
        "fnOS manifest exceeds 64 KiB"
    );
    let mut fields = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (name, value) = line.split_once('=').context("invalid fnOS manifest line")?;
        let name = name.trim();
        ensure!(
            !name.is_empty()
                && fields
                    .insert(name.to_owned(), value.trim().to_owned())
                    .is_none(),
            "empty or duplicate fnOS manifest field"
        );
    }
    Ok(fields)
}

fn verify_fpk(
    reader: &mut dyn Read,
    manifest: &BTreeMap<String, String>,
    outer: &mut StagedTree,
    app: &mut StagedTree,
) -> Result<()> {
    ensure!(
        app.get("server/fgate").is_some_and(Option::is_some),
        "staged fnOS project has no server/fgate"
    );
    let app_budget = tree_budget(app);
    let outer_budget = tree_budget(outer)
        .saturating_add(app_budget)
        .saturating_add(app_budget / 100);
    let mut manifest_seen = false;
    let mut declared_checksum = None;
    let mut actual_checksum = None;
    visit_archive(reader, outer_budget, outer.len() + 2, |name, entry| {
        match name {
            "manifest" => {
                ensure!(
                    entry.header().entry_type().is_file(),
                    "invalid fnOS manifest type"
                );
                let mut received = manifest_fields(entry)?;
                // fnpack adds the application archive's digest to the manifest.
                if let Some(checksum) = received.remove("checksum") {
                    ensure!(
                        checksum.len() == 32
                            && checksum.bytes().all(|byte| byte.is_ascii_hexdigit()),
                        "invalid fnOS manifest checksum field"
                    );
                    declared_checksum = Some(checksum.to_ascii_lowercase());
                }
                ensure!(
                    received == *manifest,
                    "fnOS package manifest differs from staging"
                );
                manifest_seen = true;
            }
            "app.tgz" => {
                ensure!(
                    entry.header().entry_type().is_file(),
                    "invalid fnOS application archive type"
                );
                let mut compressed = AppChecksum {
                    source: entry,
                    digest: Md5::new(),
                };
                visit_archive(&mut compressed, app_budget, app.len(), |path, member| {
                    verify_member(app, path, member, path == "server/fgate")
                })
                .context("verify fnOS app.tgz")?;
                actual_checksum = Some(md5_hex(compressed.digest.finalize()));
            }
            path => verify_member(outer, path, entry, false)?,
        }
        Ok(())
    })?;
    ensure!(
        manifest_seen && actual_checksum.is_some(),
        "fnOS package needs manifest and app.tgz"
    );
    ensure!(
        declared_checksum.is_none() || declared_checksum == actual_checksum,
        "fnOS manifest checksum does not match app.tgz"
    );
    for tree in [outer, app] {
        if let Some((name, _)) = tree
            .iter()
            .find(|(_, member)| member.as_ref().is_some_and(|file| file.required))
        {
            bail!("fnOS package is missing staged file: {name}");
        }
    }
    Ok(())
}

fn tree_budget(tree: &StagedTree) -> u64 {
    // Bound the decompressed stream by staged payload and generous per-member
    // space for TAR headers, extended names, padding, and the end of archive.
    tree.values().fold(1 << 20, |total, member| {
        total
            .saturating_add(4096)
            .saturating_add(member.as_ref().map_or(0, |file| file.size))
    })
}

fn visit_archive(
    reader: &mut dyn Read,
    budget: u64,
    max_members: usize,
    mut visit: impl FnMut(&str, &mut tar::Entry<'_, FpkReader<'_>>) -> Result<()>,
) -> Result<()> {
    let compressed = BufReader::new(reader);
    let decoded = GzDecoder::new(compressed).take(budget.saturating_add(1));
    let mut archive = tar::Archive::new(decoded);
    let mut seen = BTreeSet::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let bytes = entry.path_bytes();
        let name = std::str::from_utf8(&bytes).context("non-UTF-8 fnOS member")?;
        let name = name.strip_prefix("./").unwrap_or(name);
        let name = if entry.header().entry_type().is_dir() {
            name.strip_suffix('/').unwrap_or(name)
        } else {
            name
        };
        check_member_path(name)?;
        let name = name.to_owned();
        ensure!(
            seen.insert(name.clone()),
            "duplicate fnOS package member: {name}"
        );
        ensure!(seen.len() <= max_members, "too many fnOS package members");
        visit(&name, &mut entry)?;
    }
    // Read the remaining zero padding and gzip trailer, including its CRC.
    let mut decoded = archive.into_inner();
    let mut buffer = [0; 8192];
    loop {
        let count = decoded.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        ensure!(
            buffer[..count].iter().all(|byte| *byte == 0),
            "data after fnOS tar end"
        );
    }
    ensure!(
        decoded.limit() > 0,
        "fnOS archive exceeds staged size budget"
    );
    ensure!(
        decoded.into_inner().into_inner().fill_buf()?.is_empty(),
        "data after fnOS gzip stream"
    );
    Ok(())
}

fn check_member_path(name: &str) -> Result<()> {
    ensure!(
        !name.contains('\\')
            && !name.chars().any(char::is_control)
            && name.split('/').all(|part| !matches!(part, "" | "." | "..")),
        "invalid fnOS package member path"
    );
    Ok(())
}

fn verify_member(
    expected: &mut StagedTree,
    path: &str,
    entry: &mut tar::Entry<'_, FpkReader<'_>>,
    require_executable: bool,
) -> Result<()> {
    let member = expected
        .remove(path)
        .with_context(|| format!("unexpected fnOS package member: {path}"))?;
    let kind = entry.header().entry_type();
    match member {
        None => ensure!(
            kind.is_dir() && entry.size() == 0,
            "invalid fnOS directory: {path}"
        ),
        Some(file) => {
            ensure!(
                kind.is_file() && entry.size() == file.size,
                "fnOS file type or size differs from staging: {path}"
            );
            if require_executable || file.executable {
                ensure!(
                    entry.header().mode()? & 0o111 != 0,
                    "fnOS file is not executable: {path}"
                );
            }
            ensure!(
                sha256_reader(entry)? == file.sha256,
                "fnOS file differs from staging: {path}"
            );
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn gzip_tar(members: &[(&str, &[u8])]) -> Result<Vec<u8>> {
        let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, bytes) in members {
            let mut header = tar::Header::new_ustar();
            header.set_mode(0o755);
            header.set_size(bytes.len() as u64);
            archive.append_data(&mut header, name, *bytes)?;
        }
        Ok(archive.into_inner()?.finish()?)
    }

    #[test]
    fn fnos_validates_fnpack_checksum_of_the_compressed_app() -> Result<()> {
        let program = b"fixture program";
        let compressed_app = gzip_tar(&[("server/fgate", program)])?;
        let checksum = md5_hex(Md5::digest(&compressed_app));
        let expected = manifest_fields(&mut "appname=ferrumgate\n".as_bytes())?;
        let mut staged_app = BTreeMap::from([(
            "server/fgate".to_owned(),
            Some(StagedFile {
                size: program.len() as u64,
                sha256: sha256_reader(program.as_slice())?,
                executable: true,
                required: true,
            }),
        )]);
        let manifest = format!("appname = ferrumgate\nchecksum = {checksum}\n");
        let package = gzip_tar(&[
            ("app.tgz", &compressed_app),
            ("manifest", manifest.as_bytes()),
        ])?;
        verify_fpk(
            &mut package.as_slice(),
            &expected,
            &mut BTreeMap::new(),
            &mut staged_app,
        )
    }
}
