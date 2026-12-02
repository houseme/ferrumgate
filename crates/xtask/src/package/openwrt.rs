//! OpenWrt `.ipk` (opkg, <= 24.10) and `.apk` (apk-tools v3, >= 25.12)
//! packaging metadata, version conversion, `DISTRIB_ARCH` guard, procd init
//! script, sysupgrade `keep.d` file, and Alpine container invocation
//! (WP-92 §2, §3.3, §3.4, §8).

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

#[cfg(unix)]
use crate::package::admin_ui::stage_admin_ui;
use crate::package::tools::openwrt_packager_image_ref;

/// Description of one OpenWrt target architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct OpenwrtArch {
    pub target_id: &'static str,
    pub arch_id: &'static str,
    pub triple: &'static str,
    /// Shell glob matched against `DISTRIB_ARCH` in `/etc/openwrt_release`.
    pub distrib_arch_glob: &'static str,
    pub hardware_note: Option<&'static str>,
}

/// All 6 OpenWrt architectures supported by the target matrix.
pub const OPENWRT_ARCHES: &[OpenwrtArch] = &[
    OpenwrtArch {
        target_id: "openwrt-amd64",
        arch_id: "amd64",
        triple: "x86_64-unknown-linux-musl",
        distrib_arch_glob: "x86_64",
        hardware_note: None,
    },
    OpenwrtArch {
        target_id: "openwrt-arm64",
        arch_id: "arm64",
        triple: "aarch64-unknown-linux-musl",
        distrib_arch_glob: "aarch64_*",
        hardware_note: None,
    },
    OpenwrtArch {
        target_id: "openwrt-arm",
        arch_id: "arm",
        triple: "armv7-unknown-linux-musleabihf",
        distrib_arch_glob: "arm_cortex-a*_*",
        hardware_note: Some(
            "Requires ARMv7 with hardware FPU (VFPv3/NEON); non-FPU arm_cortex-a9 devices cannot run this build",
        ),
    },
    OpenwrtArch {
        target_id: "openwrt-mipsle",
        arch_id: "mipsle",
        triple: "mipsel-unknown-linux-musl",
        distrib_arch_glob: "mipsel_*",
        hardware_note: Some("Soft-float MIPS little-endian"),
    },
    OpenwrtArch {
        target_id: "openwrt-mips",
        arch_id: "mips",
        triple: "mips-unknown-linux-musl",
        distrib_arch_glob: "mips_*",
        hardware_note: Some("Soft-float MIPS big-endian"),
    },
    OpenwrtArch {
        target_id: "openwrt-riscv64",
        arch_id: "riscv64",
        triple: "riscv64gc-unknown-linux-musl",
        distrib_arch_glob: "riscv64_*",
        hardware_note: None,
    },
];

pub fn find_openwrt_arch(target_id: &str) -> Option<&'static OpenwrtArch> {
    OPENWRT_ARCHES
        .iter()
        .find(|arch| arch.target_id == target_id || arch.arch_id == target_id)
}

/// Converted package versions for opkg (`.ipk`) and apk-tools v3 (`.apk`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OpenwrtVersion {
    /// opkg version string (e.g. `0.5.4-r1` or `0.5.4~rc1-r1`).
    pub ipk: String,
    /// apk-tools v3 version string (e.g. `0.5.4-r1` or `0.5.4_rc1-r1`).
    pub apk: String,
}

/// Converts a FerrumGate release tag into OpenWrt `.ipk` and `.apk` versions
/// (WP-92 §3.3).
///
/// Examples:
/// - `v0.5.4` -> `ipk: "0.5.4-r1"`, `apk: "0.5.4-r1"`
/// - `v0.5.4-rc.1` -> `ipk: "0.5.4~rc1-r1"`, `apk: "0.5.4_rc1-r1"`
/// - `v0.5.4-beta.2` -> `ipk: "0.5.4~beta2-r1"`, `apk: "0.5.4_beta2-r1"`
/// - `v0.5.4-alpha.1` -> `ipk: "0.5.4~alpha1-r1"`, `apk: "0.5.4_alpha1-r1"`
pub fn convert_version(version: &str) -> Result<OpenwrtVersion> {
    let raw = version.trim();
    let stripped = raw.strip_prefix('v').unwrap_or(raw);
    ensure!(!stripped.is_empty(), "OpenWrt version must not be empty");

    let (base, prerelease) = match stripped.split_once('-') {
        Some((b, pre)) => (b, Some(pre)),
        None => (stripped, None),
    };

    let parts: Vec<&str> = base.split('.').collect();
    ensure!(
        (2..=4).contains(&parts.len())
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
        "invalid base version `{version}`: expected 2 to 4 numeric dot-separated parts"
    );

    match prerelease {
        None => Ok(OpenwrtVersion {
            ipk: format!("{base}-r1"),
            apk: format!("{base}-r1"),
        }),
        Some(pre) => {
            let normalized = normalize_prerelease(pre)?;
            Ok(OpenwrtVersion {
                ipk: format!("{base}~{normalized}-r1"),
                apk: format!("{base}_{normalized}-r1"),
            })
        }
    }
}

fn normalize_prerelease(pre: &str) -> Result<String> {
    let compact: String = pre
        .chars()
        .filter(|c| *c != '.' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    ensure!(
        !compact.is_empty() && compact.bytes().all(|b| b.is_ascii_alphanumeric()),
        "invalid prerelease tag `{pre}`"
    );
    Ok(compact)
}

/// Content installed at `/lib/upgrade/keep.d/ferrumgate` so OpenWrt sysupgrade
/// preserves the FerrumGate configuration directory and UCI file.
pub const KEEP_D_CONTENT: &str = "/etc/ferrumgate/\n/etc/config/ferrumgate\n";

/// Default UCI configuration installed at `/etc/config/ferrumgate`.
pub const DEFAULT_UCI_CONFIG: &str = "\
config main 'main'
\toption enabled '1'
\toption port ''
";

/// Procd init script installed at `/etc/init.d/ferrumgate` (and committed as
/// `deploy/openwrt/ferrumgate.init`).
///
/// Key guarantees (WP-92 §2 / §3.3 / §8):
/// - `START=99`, `STOP=10`, `USE_PROCD=1`
/// - `respawn 3600 5 5` and `nofile 65535`
/// - UCI `main.port` replaces ONLY the listening port while preserving the
///   configured host. The compact form `:16680` denotes IPv4 loopback.
///   A port outside `1..=65535` is ignored.
/// - `service_triggers` reloads when `/etc/config/ferrumgate` changes
pub const PROCD_INIT_SCRIPT: &str = include_str!("../../../../deploy/openwrt/ferrumgate.init");

/// Renders the opkg `.ipk` `control` metadata file.
/// Static musl binaries do not depend on OpenWrt's libc, so `Architecture` is
/// deliberately `all` and wrong-architecture installs are blocked in `preinst`.
pub fn render_ipk_control(version: &OpenwrtVersion, arch: &OpenwrtArch) -> String {
    format!(
        "Package: ferrumgate\n\
         Version: {}\n\
         Architecture: all\n\
         Maintainer: FerrumGate <https://github.com/houseme/ferrumgate>\n\
         Section: net\n\
         Priority: optional\n\
         Description: FerrumGate reverse proxy and network gateway ({} static musl)\n",
        version.ipk, arch.arch_id
    )
}

/// Renders the apk-tools v3 `.apk` package info metadata.
/// Uses `arch = noarch` paired with the `DISTRIB_ARCH` pre-install guard.
pub fn render_apk_pkginfo(version: &OpenwrtVersion, arch: &OpenwrtArch) -> String {
    format!(
        "pkgname = ferrumgate\n\
         pkgver = {}\n\
         pkgdesc = FerrumGate reverse proxy and network gateway ({} static musl)\n\
         url = https://github.com/houseme/ferrumgate\n\
         arch = noarch\n\
         license = Apache-2.0\n",
        version.apk, arch.arch_id
    )
}

/// Renders the POSIX `preinst` script that inspects `/etc/openwrt_release`
/// (`DISTRIB_ARCH`) and rejects installation on mismatched architectures.
pub fn render_preinst_script(arch: &OpenwrtArch) -> String {
    format!(
        "#!/bin/sh\n\
         set -eu\n\
         \n\
         RELEASE_FILE=\"${{IPKG_INSTROOT:-}}/etc/openwrt_release\"\n\
         if [ -r \"$RELEASE_FILE\" ]; then\n\
         \tDISTRIB_ARCH=\"\"\n\
         \t. \"$RELEASE_FILE\"\n\
         \tcase \"${{DISTRIB_ARCH:-}}\" in\n\
         \t\t{glob})\n\
         \t\t\t;;\n\
         \t\t*)\n\
         \t\t\techo \"ferrumgate: package is built for {arch_id} ({glob}), refusing to install on DISTRIB_ARCH=${{DISTRIB_ARCH:-unknown}}\" >&2\n\
         \t\t\texit 1\n\
         \t\t\t;;\n\
         \tesac\n\
         fi\n\
         exit 0\n",
        glob = arch.distrib_arch_glob,
        arch_id = arch.arch_id,
    )
}

/// Renders the POSIX `postinst` script.
/// When running under ImageBuilder (`IPKG_INSTROOT` is non-empty), it enables
/// boot-time startup links without trying to start the daemon on the build host.
pub fn render_postinst_script() -> &'static str {
    "#!/bin/sh\n\
     set -eu\n\
     \n\
     if [ -n \"${IPKG_INSTROOT:-}\" ]; then\n\
     \tif [ -x \"${IPKG_INSTROOT}/etc/init.d/ferrumgate\" ]; then\n\
     \t\tIPKG_INSTROOT=\"$IPKG_INSTROOT\" \"${IPKG_INSTROOT}/etc/init.d/ferrumgate\" enable 2>/dev/null || true\n\
     \tfi\n\
     else\n\
     \t/etc/init.d/ferrumgate enable\n\
     \t/etc/init.d/ferrumgate restart || /etc/init.d/ferrumgate start\n\
     fi\n\
     exit 0\n"
}

/// Filenames produced for one OpenWrt target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenwrtPackageNames {
    pub ipk: String,
    pub apk: String,
}

pub fn package_filenames(version: &OpenwrtVersion, arch: &OpenwrtArch) -> OpenwrtPackageNames {
    OpenwrtPackageNames {
        ipk: format!("ferrumgate_{}_{}.ipk", version.ipk, arch.arch_id),
        apk: format!("ferrumgate-{}-{}.apk", version.apk, arch.arch_id),
    }
}

fn validate_binary_elf(binary: &Path, arch: &OpenwrtArch) -> Result<()> {
    // ELF gABI EI_CLASS, EI_DATA and e_machine for each Rust target CPU.
    let (class, data, machine) = match arch.triple.split('-').next() {
        Some("x86_64") => (2, 1, 62),
        Some("aarch64") => (2, 1, 183),
        Some("armv7") => (1, 1, 40),
        Some("mipsel") => (1, 1, 8),
        Some("mips") => (1, 2, 8),
        Some("riscv64gc") => (2, 1, 243),
        _ => bail!(
            "no ELF architecture mapping for OpenWrt target {}",
            arch.triple
        ),
    };
    let target = arch.triple;
    let (length, size_offset) = if class == 1 { (52, 40) } else { (64, 52) };
    let mut header = [0; 64];
    File::open(binary)
        .with_context(|| format!("open staged OpenWrt binary {}", binary.display()))?
        .read_exact(&mut header[..length])
        .with_context(|| format!("read ELF header for OpenWrt target {target}"))?;
    ensure!(
        header.starts_with(b"\x7fELF") && header[6] == 1,
        "OpenWrt target {target} requires an ELF binary with version 1"
    );
    ensure!(
        header[4] == class && header[5] == data,
        "ELF class or byte order does not match OpenWrt target {target}"
    );

    let (decode, version) = if data == 1 {
        (
            u16::from_le_bytes as fn([u8; 2]) -> u16,
            1_u32.to_le_bytes(),
        )
    } else {
        (
            u16::from_be_bytes as fn([u8; 2]) -> u16,
            1_u32.to_be_bytes(),
        )
    };
    ensure!(
        header[20..24] == version
            && usize::from(decode([header[size_offset], header[size_offset + 1]])) == length
            && matches!(decode([header[16], header[17]]), 2 | 3),
        "invalid ELF header for OpenWrt target {target}"
    );
    ensure!(
        decode([header[18], header[19]]) == machine,
        "ELF machine does not match OpenWrt target {target}"
    );
    Ok(())
}

/// Stages the OpenWrt rootfs payload and control scripts for `.ipk` / `.apk`
/// creation.
pub fn stage_openwrt_tree(
    binary: &Path,
    version: &str,
    arch: &OpenwrtArch,
    staging_dir: &Path,
    admin_ui_dir: Option<&Path>,
) -> Result<OpenwrtVersion> {
    ensure!(
        binary.is_file(),
        "OpenWrt source binary does not exist: {}",
        binary.display()
    );
    let parsed_ver = convert_version(version)?;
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
    let candidate = tempfile::Builder::new()
        .prefix(".stage-openwrt-")
        .tempdir_in(parent)?;
    let rootfs = candidate.path().join("rootfs");
    let control = candidate.path().join("control");
    let apk_meta = candidate.path().join("apk");
    #[cfg(unix)]
    if let Some(source) = admin_ui_dir {
        stage_admin_ui(source, &rootfs.join("usr/share/ferrumgate/admin-ui"))?;
    }

    for dir in [
        rootfs.join("usr/bin"),
        rootfs.join("etc/init.d"),
        rootfs.join("etc/config"),
        rootfs.join("lib/upgrade/keep.d"),
        control.clone(),
        apk_meta.clone(),
    ] {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create {}", dir.display()))?;
    }

    let bin_dest = rootfs.join("usr/bin/fgate");
    std::fs::copy(binary, &bin_dest).with_context(|| {
        format!(
            "failed to copy binary {} to {}",
            binary.display(),
            bin_dest.display()
        )
    })?;
    let init_dest = rootfs.join("etc/init.d/ferrumgate");
    std::fs::write(&init_dest, PROCD_INIT_SCRIPT)?;
    std::fs::write(rootfs.join("etc/config/ferrumgate"), DEFAULT_UCI_CONFIG)?;
    std::fs::write(rootfs.join("lib/upgrade/keep.d/ferrumgate"), KEEP_D_CONTENT)?;

    std::fs::write(
        control.join("control"),
        render_ipk_control(&parsed_ver, arch),
    )?;
    let preinst_dest = control.join("preinst");
    std::fs::write(&preinst_dest, render_preinst_script(arch))?;
    let postinst_dest = control.join("postinst");
    std::fs::write(&postinst_dest, render_postinst_script())?;

    std::fs::write(
        apk_meta.join("PKGINFO"),
        render_apk_pkginfo(&parsed_ver, arch),
    )?;
    let apk_pre = apk_meta.join("pre-install");
    std::fs::write(&apk_pre, render_preinst_script(arch))?;
    let apk_post = apk_meta.join("post-install");
    std::fs::write(&apk_post, render_postinst_script())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for exec_file in [
            &bin_dest,
            &init_dest,
            &preinst_dest,
            &postinst_dest,
            &apk_pre,
            &apk_post,
        ] {
            std::fs::set_permissions(exec_file, std::fs::Permissions::from_mode(0o755))
                .with_context(|| format!("failed to chmod 0755 {}", exec_file.display()))?;
        }
    }

    // Validate the bytes that will be packaged while the previous stage is
    // still untouched.
    validate_binary_elf(&bin_dest, arch)?;
    if staging_dir.exists() {
        std::fs::remove_dir_all(staging_dir)
            .with_context(|| format!("failed to clean {}", staging_dir.display()))?;
    }
    std::fs::rename(candidate.path(), staging_dir)
        .with_context(|| format!("failed to publish {}", staging_dir.display()))?;
    Ok(parsed_ver)
}

/// Argument array to run the pinned Alpine 3.24 root packager container to emit
/// `.ipk` and `.apk` from a staged directory (no shell interpolation in Rust).
pub fn docker_packager_args(
    staging_dir: &Path,
    out_dir: &Path,
    version: &OpenwrtVersion,
    arch: &OpenwrtArch,
) -> Vec<String> {
    let names = package_filenames(version, arch);
    vec![
        "run".to_string(),
        "--rm".to_string(),
        "--user".to_string(),
        "0:0".to_string(),
        "-v".to_string(),
        format!("{}:/work/stage:ro", staging_dir.display()),
        "-v".to_string(),
        format!("{}:/work/out:rw", out_dir.display()),
        "-e".to_string(),
        format!("IPK_NAME={}", names.ipk),
        "-e".to_string(),
        format!("APK_NAME={}", names.apk),
        "-e".to_string(),
        format!("PKG_VER={}", version.apk),
        openwrt_packager_image_ref().to_string(),
        "/bin/sh".to_string(),
        "-eu".to_string(),
        "-c".to_string(),
        CONTAINER_PACK_SCRIPT.to_string(),
    ]
}

const CONTAINER_PACK_SCRIPT: &str = r#"
mkdir -p /tmp/pkg/data /tmp/pkg/control
cp -a /work/stage/rootfs/. /tmp/pkg/data/
cp -a /work/stage/control/. /tmp/pkg/control/
chown -R 0:0 /tmp/pkg
printf '2.0\n' > /tmp/pkg/debian-binary
tar -czf /tmp/pkg/data.tar.gz -C /tmp/pkg/data .
tar -czf /tmp/pkg/control.tar.gz -C /tmp/pkg/control .
tar -czf "/work/out/${IPK_NAME}" -C /tmp/pkg debian-binary control.tar.gz data.tar.gz
apk mkpkg --info "name:ferrumgate" --info "version:${PKG_VER}" --info "arch:noarch" \
    --info "description:FerrumGate reverse proxy and network gateway" \
    --info "license:Apache-2.0" \
    --script "pre-install:/work/stage/apk/pre-install" \
    --script "post-install:/work/stage/apk/post-install" \
    --files /tmp/pkg/data \
    --output "/work/out/${APK_NAME}"
"#;

/// Executes the pinned Alpine container packager to build `.ipk` and `.apk`.
pub fn build_openwrt_packages(
    staging_dir: &Path,
    out_dir: &Path,
    version: &OpenwrtVersion,
    arch: &OpenwrtArch,
) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create {}", out_dir.display()))?;
    let staged_packages = tempfile::Builder::new()
        .prefix(".package-openwrt-")
        .tempdir_in(out_dir.canonicalize()?)?;
    let args = docker_packager_args(
        &staging_dir.canonicalize()?,
        staged_packages.path(),
        version,
        arch,
    );
    let status = Command::new("docker")
        .args(&args)
        .status()
        .context("failed to spawn `docker` for OpenWrt packaging")?;
    if !status.success() {
        bail!("OpenWrt container packager failed with {status}");
    }
    let names = package_filenames(version, arch);
    let ipk = staged_packages.path().join(&names.ipk);
    let apk = staged_packages.path().join(&names.apk);
    ensure!(
        ipk.is_file() && apk.is_file(),
        "OpenWrt packager did not create both packages"
    );
    let published_ipk = out_dir.join(names.ipk);
    let published_apk = out_dir.join(names.apk);
    std::fs::rename(ipk, &published_ipk).context("publish OpenWrt IPK")?;
    std::fs::rename(apk, &published_apk).context("publish OpenWrt APK")?;
    Ok((published_ipk, published_apk))
}
