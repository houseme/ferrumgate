//! WP-92 packaging, manifest, script, Dockerfile, Compose, Grafana dashboard,
//! and release workflow verification tests.

use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;
use xtask::modules::manifest::Manifest;
use xtask::modules::resolve::{ResolveOptions, resolve};
use xtask::package::build::{BuildSpec, cargo_build_args, cargo_env, rustflags_env_key};
use xtask::package::docker::{DockerBuildArgs, DockerBuildSpec, docker_buildx_args, image_tags};
use xtask::package::fpk::{FpkPlatform, fnpack_args, render_manifest, stage_fpk_project};
use xtask::package::luci::stage_luci_tree;
use xtask::package::openwrt::{
    KEEP_D_CONTENT, OPENWRT_ARCHES, PROCD_INIT_SCRIPT, convert_version, docker_packager_args,
    find_openwrt_arch, render_apk_pkginfo, render_ipk_control, render_preinst_script,
    stage_openwrt_tree,
};
use xtask::package::tar::{ArchiveOptions, build_tar_gz, inspect_tar_gz};
use xtask::package::targets::{
    DOCKER_PLATFORMS, Kind, Runner, TARGETS, find_target, local_asset_name, tar_asset_name,
};
use xtask::package::tools::{
    FNPACK_TOOL, PINNED_TOOLS, ToolKind, is_valid_sha256, sha256_bytes, verify_and_stage_tool,
    verify_file_sha256,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("xtask lives at crates/xtask")
        .to_path_buf()
}

fn repo_manifest() -> Manifest {
    Manifest::load(&repo_root().join("features.toml")).expect("features.toml parses")
}

fn all_optional(manifest: &Manifest) -> Vec<String> {
    manifest.optional().map(|m| m.id.clone()).collect()
}

#[test]
fn targets_cover_upstream_matrix() {
    let manifest = repo_manifest();
    let manifest_ids: Vec<&str> = manifest.target_ids().collect();
    let package_ids: Vec<&str> = TARGETS.iter().map(|t| t.id).collect();

    assert_eq!(TARGETS.len(), 19);
    assert_eq!(package_ids, manifest_ids);

    assert_eq!(TARGETS.iter().filter(|t| t.kind == Kind::Docker).count(), 1);
    assert_eq!(TARGETS.iter().filter(|t| t.kind == Kind::Tar).count(), 10);
    assert_eq!(TARGETS.iter().filter(|t| t.kind == Kind::Fpk).count(), 2);
    assert_eq!(
        TARGETS.iter().filter(|t| t.kind == Kind::Openwrt).count(),
        6
    );

    // macOS targets run on macOS runners; everything else builds on Linux.
    let macos_ids: Vec<&str> = TARGETS
        .iter()
        .filter(|t| t.runner == Runner::Macos)
        .map(|t| t.id)
        .collect();
    assert_eq!(macos_ids, ["darwin-amd64", "darwin-arm64"]);

    // WP-92 §8: the 6 mips/mipsle/riscv64 targets are pending AWS-LC cross-build validation.
    let crypto_pending: Vec<&str> = TARGETS
        .iter()
        .filter(|t| !t.crypto_supported)
        .map(|t| t.id)
        .collect();
    assert_eq!(
        crypto_pending,
        [
            "linux-mipsle",
            "linux-mips",
            "linux-riscv64",
            "openwrt-mipsle",
            "openwrt-mips",
            "openwrt-riscv64",
        ]
    );
    for target in TARGETS.iter().filter(|t| !t.crypto_supported) {
        let note = target
            .crypto_note
            .expect("target pending crypto validation must carry an explanatory note");
        assert!(
            note.contains("AWS-LC"),
            "note for {} should mention AWS-LC: {note}",
            target.id
        );
    }

    // Spot-check key Rust target triples.
    assert_eq!(
        find_target("linux-amd64").unwrap().triple,
        "x86_64-unknown-linux-musl"
    );
    assert_eq!(
        find_target("linux-arm").unwrap().triple,
        "armv7-unknown-linux-musleabihf"
    );
    assert_eq!(
        find_target("windows-amd64").unwrap().exe_name(),
        "fgate.exe"
    );
    assert_eq!(find_target("linux-arm64").unwrap().exe_name(), "fgate");
}

#[test]
fn asset_names_follow_convention() {
    assert_eq!(
        tar_asset_name("v0.5.4", "linux-amd64"),
        "fgate_v0.5.4_linux_amd64.tar.gz"
    );
    assert_eq!(
        tar_asset_name("v0.5.4", "windows-amd64"),
        "fgate_v0.5.4_windows_amd64.tar.gz"
    );
    assert_eq!(
        tar_asset_name("v0.5.4", "darwin-arm64"),
        "fgate_v0.5.4_darwin_arm64.tar.gz"
    );
    assert_eq!(
        tar_asset_name("v0.5.4", "freebsd-amd64"),
        "fgate_v0.5.4_freebsd_amd64.tar.gz"
    );

    assert_eq!(
        local_asset_name("v0.5.4", "38c0084cbdde", "linux-arm64"),
        "fgate_v0.5.4_38c0084cbdde_linux-arm64.tar.gz"
    );
    assert_eq!(
        local_asset_name("v0.5.4", "38c0084cbdde", "fnos-arm"),
        "fgate_v0.5.4_38c0084cbdde_fnos-arm.fpk"
    );
    assert_eq!(
        local_asset_name("v0.5.4", "38c0084cbdde", "fnos-x86"),
        "fgate_v0.5.4_38c0084cbdde_fnos-x86.fpk"
    );
}

#[test]
fn cargo_env_and_build_args_inject_metadata_and_static_flags() {
    let manifest = repo_manifest();
    let implemented = all_optional(&manifest);
    let resolved = resolve(
        &manifest,
        &ResolveOptions {
            modules: Some("guard,cron".to_string()),
            lang: Some("cjk-en".to_string()),
            ..ResolveOptions::default()
        },
        &implemented,
    )
    .expect("resolve succeeds");

    let spec = BuildSpec {
        version: "v0.5.4".to_string(),
        commit: "abc1234".to_string(),
        build_date: "2026-11-28T00:00:00Z".to_string(),
        profile: Some(resolved.profile.clone()),
        resolved,
    };

    let arm64 = find_target("linux-arm64").unwrap();
    let env = cargo_env(&spec, arm64);
    assert!(env.contains(&("FERRUMGATE_VERSION".to_string(), "v0.5.4".to_string())));
    assert!(env.contains(&("FERRUMGATE_COMMIT".to_string(), "abc1234".to_string())));
    assert!(env.contains(&(
        "FERRUMGATE_BUILD_DATE".to_string(),
        "2026-11-28T00:00:00Z".to_string()
    )));
    assert!(env.contains(&(
        rustflags_env_key("aarch64-unknown-linux-musl"),
        "-C target-feature=+crt-static".to_string()
    )));

    let mipsle = find_target("linux-mipsle").unwrap();
    let mips_env = cargo_env(&spec, mipsle);
    assert!(mips_env.contains(&(
        "CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS".to_string(),
        "-C target-feature=+crt-static,+soft-float".to_string()
    )));

    let args = cargo_build_args(&spec, arm64).expect("cargo args");
    assert_eq!(
        args,
        [
            "build",
            "--release",
            "--locked",
            "--bin",
            "fgate",
            "--target",
            "aarch64-unknown-linux-musl",
            "--no-default-features",
            "--features",
            "mod-guard,mod-cron,lang-cjk-en",
        ]
    );

    let docker = find_target("docker").unwrap();
    assert!(cargo_build_args(&spec, docker).is_err());
}

#[test]
fn tar_contains_exe_license_readme_in_order() {
    let temp = TempDir::new().expect("tempdir");
    let bin = temp.path().join("fgate-bin");
    let license = temp.path().join("LICENSE");
    let readme = temp.path().join("README.md");
    std::fs::write(&bin, b"#!/bin/sh\necho fgate\n").unwrap();
    std::fs::write(&license, b"Apache-2.0\n").unwrap();
    std::fs::write(&readme, b"# FerrumGate\n").unwrap();

    let out_dir = temp.path().join("dist");
    let linux_target = find_target("linux-amd64").unwrap();
    let existing_stage = out_dir.join(".stage-tar-linux-amd64");
    std::fs::create_dir_all(&existing_stage).unwrap();
    let marker = existing_stage.join("fixture");
    std::fs::write(&marker, b"separate staging directory").unwrap();
    let archive = build_tar_gz(
        &bin,
        &license,
        &readme,
        "v0.5.4",
        linux_target,
        ArchiveOptions::default(),
        &out_dir,
    )
    .expect("build linux tar.gz");
    assert_eq!(
        std::fs::read(marker).unwrap(),
        b"separate staging directory"
    );
    assert_eq!(
        archive.file_name().unwrap().to_str().unwrap(),
        "fgate_v0.5.4_linux_amd64.tar.gz"
    );

    let entries = inspect_tar_gz(&archive).expect("inspect linux tar.gz");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["fgate", "LICENSE", "README.md"]);
    #[cfg(unix)]
    assert!(
        entries[0].mode.contains("rwxr-xr-x"),
        "fgate must have mode 0755, got {}",
        entries[0].mode
    );

    let win_target = find_target("windows-amd64").unwrap();
    let win_archive = build_tar_gz(
        &bin,
        &license,
        &readme,
        "v0.5.4",
        win_target,
        ArchiveOptions {
            profile: Some("38c0084cbdde"),
            ..ArchiveOptions::default()
        },
        &out_dir,
    )
    .expect("build windows tar.gz");
    assert_eq!(
        win_archive.file_name().unwrap().to_str().unwrap(),
        "fgate_v0.5.4_38c0084cbdde_windows-amd64.tar.gz"
    );
    let win_entries = inspect_tar_gz(&win_archive).expect("inspect windows tar.gz");
    let win_names: Vec<&str> = win_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(win_names, ["fgate.exe", "LICENSE", "README.md"]);
}

#[cfg(unix)]
#[test]
fn package_build_stages_binaries_in_clean_target_directories() {
    use std::{env, fs, os::unix::fs::symlink};

    const FIXTURE: &str = "FERRUMGATE_STAGING_TEST_WORKSPACE";
    if let Some(root) = env::var_os(FIXTURE) {
        let root = PathBuf::from(root);
        let out = root.join("dist/bin");
        let args = [
            "build",
            "--modules",
            "",
            "--targets",
            "linux-amd64,windows-amd64",
            "--out",
            out.to_str().unwrap(),
        ]
        .map(str::to_owned);
        let mut dry_run = args.to_vec();
        dry_run.push("--dry-run".to_owned());
        xtask::package::run(&root, &dry_run).unwrap();
        assert!(!out.exists());
        xtask::package::run(&root, &args).unwrap();
        return;
    }

    let fixture = TempDir::new().unwrap();
    let root = fixture.path();
    fs::copy(
        repo_root().join("features.toml"),
        root.join("features.toml"),
    )
    .unwrap();
    let tools = root.join("tools");
    fs::create_dir(&tools).unwrap();
    // Cargo's outputs are seeded below. A no-op executable isolates staging
    // from compiler and cross-toolchain availability for both targets.
    let no_op = [Path::new("/usr/bin/true"), Path::new("/bin/true")]
        .into_iter()
        .find(|path| path.is_file())
        .expect("POSIX true executable");
    symlink(no_op, tools.join("cargo")).unwrap();

    let targets = [("linux-amd64", "fgate"), ("windows-amd64", "fgate.exe")];
    for (id, executable) in targets {
        let target = find_target(id).unwrap();
        let build_dir = root.join("target").join(target.triple).join("release");
        fs::create_dir_all(&build_dir).unwrap();
        fs::write(build_dir.join(executable), id.as_bytes()).unwrap();
    }
    let output = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "package_build_stages_binaries_in_clean_target_directories",
        ])
        .env(FIXTURE, root)
        .env("PATH", &tools)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for (id, executable) in targets {
        assert_eq!(
            fs::read(root.join("dist/bin").join(id).join(executable)).unwrap(),
            id.as_bytes(),
        );
    }
}

#[cfg(unix)]
const ADMIN_UI_FILES: [&str; 5] = [
    "assets/fg-ui.js",
    "assets/fg-ui_bg.wasm",
    "boot.mjs",
    "index.html",
    "style.css",
];

#[cfg(unix)]
fn write_admin_ui_fixture(root: &Path) {
    std::fs::create_dir_all(root.join("assets")).unwrap();
    for name in ADMIN_UI_FILES {
        std::fs::write(root.join(name), name.as_bytes()).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn tar_cli_adds_published_ui_members_in_order_and_preserves_bytes() {
    use std::{
        fs::{File, Permissions, set_permissions},
        os::unix::fs::PermissionsExt,
        time::{Duration, UNIX_EPOCH},
    };

    let temp = TempDir::new().unwrap();
    let binary = temp.path().join("binary");
    let bundle = temp.path().join("published-ui");
    let out = temp.path().join("dist");
    std::fs::write(&binary, b"fixture executable").unwrap();
    write_admin_ui_fixture(&bundle);
    let gzip = Command::new("gzip")
        .args(["-n", "-c"])
        .arg(bundle.join("assets/fg-ui.js"))
        .output()
        .expect("compress fixture asset");
    assert!(gzip.status.success());
    std::fs::write(bundle.join("assets/fg-ui.js.gz"), gzip.stdout).unwrap();

    let pack = || {
        let result = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .current_dir(repo_root())
            .args(["package", "tar", "--binary"])
            .arg(&binary)
            .args(["--version", "v0.5.4", "--target", "darwin-arm64", "--out"])
            .arg(&out)
            .arg("--admin-ui-dir")
            .arg(&bundle)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    pack();
    let archive = out.join(tar_asset_name("v0.5.4", "darwin-arm64"));
    let first = std::fs::read(&archive).unwrap();
    for source in [&binary, &bundle.join("boot.mjs")] {
        set_permissions(source, Permissions::from_mode(0o700)).unwrap();
        File::open(source)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(123))
            .unwrap();
    }
    pack();
    assert!(
        std::fs::read(&archive).unwrap() == first,
        "source permission or timestamp changes affected the archive bytes"
    );
    let gzip = flate2::read::GzDecoder::new(first.as_slice());
    let gzip_header = gzip.header().expect("archive has a gzip header");
    assert_eq!(gzip_header.mtime(), 0);
    assert_eq!(gzip_header.operating_system(), 255);
    assert!(gzip_header.filename().is_none());
    let mut tar = tar::Archive::new(gzip);
    for entry in tar.entries().unwrap() {
        let entry = entry.unwrap();
        assert_eq!(entry.header().mtime().unwrap(), 0, "{:?}", entry.path());
        assert_eq!(entry.header().uid().unwrap(), 0);
        assert_eq!(entry.header().gid().unwrap(), 0);
    }
    let entries = inspect_tar_gz(&archive).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        [
            "fgate",
            "LICENSE",
            "README.md",
            "admin-ui/assets/fg-ui.js",
            "admin-ui/assets/fg-ui.js.gz",
            "admin-ui/assets/fg-ui_bg.wasm",
            "admin-ui/boot.mjs",
            "admin-ui/index.html",
            "admin-ui/style.css",
        ],
    );
    assert!(
        entries[3..]
            .iter()
            .all(|entry| entry.mode.contains("rw-r--r--"))
    );
    let extracted = temp.path().join("extracted");
    std::fs::create_dir(&extracted).unwrap();
    assert!(
        Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&extracted)
            .status()
            .unwrap()
            .success()
    );
    for name in ADMIN_UI_FILES.into_iter().chain(["assets/fg-ui.js.gz"]) {
        assert_eq!(
            std::fs::read(extracted.join("admin-ui").join(name)).unwrap(),
            std::fs::read(bundle.join(name)).unwrap(),
        );
    }
}

#[cfg(unix)]
#[test]
fn tar_rejects_invalid_ui_inputs_without_replacing_the_published_archive() {
    use std::{fs, os::unix::fs::symlink};
    use xtask::package::targets::Target;

    let temp = TempDir::new().unwrap();
    let binary = temp.path().join("binary");
    let bundle = temp.path().join("published-ui");
    let out = temp.path().join("dist");
    let linux = find_target("linux-amd64").unwrap();
    fs::write(&binary, b"fixture executable").unwrap();
    write_admin_ui_fixture(&bundle);
    let build = |target: &Target, options: ArchiveOptions<'_>| {
        build_tar_gz(&binary, &binary, &binary, "v0.5.4", target, options, &out)
    };
    let archive = build(linux, ArchiveOptions::default()).unwrap();
    let original = fs::read(&archive).unwrap();
    let reject = |target: &Target, source: &Path| {
        build(
            target,
            ArchiveOptions {
                profile: None,
                admin_ui_dir: Some(source),
            },
        )
        .unwrap_err()
        .to_string()
    };

    assert!(reject(find_target("windows-amd64").unwrap(), &bundle).contains("Unix tar target"));
    assert!(reject(find_target("fnos-arm").unwrap(), &bundle).contains("Unix tar target"));
    let alias = temp.path().join("linked-ui");
    symlink(&bundle, &alias).unwrap();
    assert!(reject(linux, &alias.join("")).contains("real directory"));

    let assets = bundle.join("assets");
    let assets_source = temp.path().join("assets-source");
    fs::rename(&assets, &assets_source).unwrap();
    symlink(&assets_source, &assets).unwrap();
    assert!(reject(linux, &bundle).contains("real directory"));
    fs::remove_file(&assets).unwrap();
    fs::rename(&assets_source, &assets).unwrap();

    let boot = bundle.join("boot.mjs");
    fs::remove_file(&boot).unwrap();
    assert!(reject(linux, &bundle).contains("read management UI asset boot.mjs"));
    symlink(&binary, &boot).unwrap();
    assert!(reject(linux, &bundle).contains("regular file"));
    fs::remove_file(&boot).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&boot)
            .status()
            .unwrap()
            .success()
    );
    assert!(reject(linux, &bundle).contains("regular file"));
    fs::remove_file(&boot).unwrap();
    fs::hard_link(&binary, &boot).unwrap();
    assert!(reject(linux, &bundle).contains("one link"));
    fs::remove_file(&boot).unwrap();
    fs::write(&boot, b"").unwrap();
    assert!(reject(linux, &bundle).contains("non-empty"));
    fs::write(&boot, b"boot.mjs").unwrap();

    let extra = bundle.join("index.html.gz");
    fs::write(&extra, b"unsupported companion").unwrap();
    assert!(reject(linux, &bundle).contains("unexpected management UI asset"));
    fs::remove_file(extra).unwrap();

    fs::OpenOptions::new()
        .write(true)
        .open(&boot)
        .unwrap()
        .set_len((16 << 20) + 1)
        .unwrap();
    assert!(reject(linux, &bundle).contains("exceeds 16 MiB"));
    for relative in ADMIN_UI_FILES {
        fs::OpenOptions::new()
            .write(true)
            .open(bundle.join(relative))
            .unwrap()
            .set_len(13 << 20)
            .unwrap();
    }
    assert!(reject(linux, &bundle).contains("exceeds 64 MiB"));
    assert_eq!(fs::read(&archive).unwrap(), original);
    assert_eq!(fs::read_dir(out).unwrap().count(), 1);
}

#[test]
fn tar_rejects_nonportable_basename_before_creating_output() {
    let temp = TempDir::new().expect("tempdir");
    let binary = temp.path().join("fixture");
    let out = temp.path().join("dist");
    std::fs::write(&binary, b"not an executable").unwrap();
    let failure = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["package", "tar", "--binary"])
        .arg(&binary)
        .args([
            "--version",
            "v0.5.4 local",
            "--target",
            "linux-amd64",
            "--out",
        ])
        .arg(&out)
        .output()
        .expect("invoke package tar");
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("invalid release archive name"));
    assert!(!out.exists());
}

#[test]
fn fpk_manifest_matches_version_and_platform() {
    let x86 = render_manifest("v0.5.4", FpkPlatform::X86).expect("x86 manifest");
    assert!(x86.contains("appname               = ferrumgate\n"));
    assert!(x86.contains("version               = 0.5.4\n"));
    assert!(x86.contains("platform              = x86\n"));
    assert!(x86.contains("service_port          = 16680\n"));

    let arm = render_manifest("v0.5.4", FpkPlatform::Arm).expect("arm manifest");
    assert!(arm.contains("version               = 0.5.4\n"));
    assert!(arm.contains("platform              = arm\n"));

    assert_eq!(FpkPlatform::X86.binary_source_target(), "linux-amd64");
    assert_eq!(FpkPlatform::Arm.binary_source_target(), "linux-arm64");

    // Reject control-character injection in version.
    assert!(render_manifest("v0.5.4\nplatform = evil", FpkPlatform::X86).is_err());

    // Committed template matches rendered default manifest.
    let template = std::fs::read_to_string(repo_root().join("deploy/fnos/manifest"))
        .expect("deploy/fnos/manifest exists");
    assert_eq!(
        template,
        render_manifest("v0.1.0", FpkPlatform::X86).expect("default manifest")
    );

    // Verify project staging and fnpack argument array.
    let temp = TempDir::new().expect("tempdir");
    let bin = temp.path().join("fgate");
    std::fs::write(&bin, fnos_elf_executable(183)).unwrap();
    let stage = temp.path().join("stage-arm");
    stage_fpk_project(
        Some(&repo_root().join("deploy/fnos")),
        &bin,
        "v0.5.4",
        FpkPlatform::Arm,
        &stage,
        None,
    )
    .expect("stage fpk");
    assert_eq!(
        std::fs::read_to_string(stage.join("manifest")).unwrap(),
        arm
    );
    assert!(stage.join("app/server/fgate").is_file());
    assert!(!stage.join("app/server/admin-ui").exists());

    let args = fnpack_args(&stage);
    assert_eq!(args[0], "build");
    assert_eq!(args[1], "--directory");
    assert_eq!(args[2], stage.as_os_str());
}

fn fnos_elf_executable(machine: u16) -> Vec<u8> {
    let mut header = openwrt_elf_header(2, 1, machine);
    header[24] = 1;
    header
}

#[cfg(unix)]
#[test]
fn fpk_cli_verifies_the_tool_and_publishes_the_expected_archive() -> anyhow::Result<()> {
    use std::fs;

    let temp = TempDir::new()?;
    let binary = temp.path().join("fgate-bin");
    let payload = fnos_elf_executable(183);
    fs::write(&binary, &payload)?;
    let template = temp.path().join("template");
    fs::create_dir_all(template.join("cmd"))?;
    fs::write(template.join("cmd/main"), b"fixture launcher")?;
    fs::create_dir_all(template.join("config"))?;
    fs::write(template.join("config/resource"), b"fixture resource")?;
    let ui = temp.path().join("published-ui");
    write_admin_ui_fixture(&ui);
    let tool = temp.path().join("fnpack");
    let script = br#"#!/bin/sh
set -eu
[ "$#" -eq 3 ] && [ "$1" = build ] && [ "$2" = --directory ] || exit 7
[ -f "$3/cmd/main" ] || exit 0
export COPYFILE_DISABLE=1
mkdir -p fpk-fixture/envelope
cp -R "$3/app" fpk-fixture/app
cp -R "$3/config" fpk-fixture/app/config
cp -R "$3/config" "$3/cmd" "$3/manifest" fpk-fixture/envelope/
case "${FGATE_FPK_FIXTURE:-}" in
    payload) printf 'x' | dd of=fpk-fixture/app/server/fgate bs=1 conv=notrunc 2>/dev/null ;;
    permissions) chmod 0644 fpk-fixture/app/server/fgate ;;
    manifest) printf 'version = 9.0.0\n' > fpk-fixture/envelope/manifest ;;
    checksum) printf 'checksum = 00000000000000000000000000000000\n' >> fpk-fixture/envelope/manifest ;;
esac
tar -czf fpk-fixture/envelope/app.tgz -C fpk-fixture/app server config
tar -czf ferrumgate.fpk -C fpk-fixture/envelope app.tgz config cmd manifest
"#;
    fs::write(&tool, script)?;
    let digest = sha256_bytes(script);
    let out = temp.path().join("out");
    let run = |hash: &str, variant: &str| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .current_dir(repo_root())
            .env("FGATE_FPK_FIXTURE", variant)
            .args(["package", "fpk", "--binary"])
            .arg(&binary)
            .args(["--version", "v0.5.4", "--target", "fnos-arm", "--out"])
            .arg(&out)
            .arg("--template-dir")
            .arg(&template)
            .arg("--admin-ui-dir")
            .arg(&ui)
            .arg("--fnpack")
            .arg(&tool)
            .args(["--fnpack-sha256", hash])
            .output()
    };
    let archive = out.join("fgate_v0.5.4_fnos-arm.fpk");
    let wrong = run(&"0".repeat(64), "")?;
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("SHA-256 mismatch"));
    assert!(!archive.exists());

    let result = run(&digest, "")?;
    assert!(result.status.success(), "{result:?}");
    let expected_archive = fs::read(&archive)?;
    assert!(expected_archive.starts_with(&[0x1f, 0x8b]));
    for (variant, message) in [
        ("payload", "fnOS file differs from staging: server/fgate"),
        ("permissions", "fnOS file is not executable: server/fgate"),
        ("manifest", "fnOS package manifest differs from staging"),
        ("checksum", "fnOS manifest checksum does not match app.tgz"),
    ] {
        let rejected = run(&digest, variant)?;
        assert!(!rejected.status.success(), "{rejected:?}");
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(stderr.contains(message), "{stderr}");
        assert_eq!(fs::read(&archive)?, expected_archive);
    }
    let stage = out.join("stage-fnos-arm");
    let staged = stage.join("app/server/admin-ui");
    for asset in ADMIN_UI_FILES {
        assert_eq!(fs::read(staged.join(asset))?, asset.as_bytes());
    }

    fs::write(
        template.join("cmd/main"),
        b"must not replace previous staging",
    )?;
    let mut shared_object = openwrt_elf_header(2, 1, 183);
    shared_object[16..18].copy_from_slice(&3_u16.to_le_bytes());
    for (invalid, message) in [
        (fnos_elf_executable(62), "ELF machine does not match"),
        (shared_object, "must have an entry point"),
        (vec![0; 64], "requires an ELF binary"),
    ] {
        fs::write(&binary, invalid)?;
        let rejected = run(&digest, "")?;
        assert!(!rejected.status.success());
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(stderr.contains(message), "{stderr}");
        assert_eq!(fs::read(stage.join("cmd/main"))?, b"fixture launcher");
        assert_eq!(fs::read(stage.join("app/server/fgate"))?, payload);
        assert_eq!(fs::read(&archive)?, expected_archive);
    }

    fs::write(&binary, &payload)?;
    fs::remove_file(template.join("cmd/main"))?;
    let missing = run(&digest, "")?;
    assert!(!missing.status.success());
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("fnpack did not produce ferrumgate.fpk")
    );
    assert_eq!(fs::read(&archive)?, expected_archive);
    Ok(())
}

#[test]
fn openwrt_packages_arch_all_with_arch_check() {
    // Version conversion: release and prerelease mappings for opkg vs apk-tools v3.
    let rel = convert_version("v0.5.4").expect("release version");
    assert_eq!(rel.ipk, "0.5.4-r1");
    assert_eq!(rel.apk, "0.5.4-r1");

    let rc = convert_version("v0.5.4-rc.1").expect("rc version");
    assert_eq!(rc.ipk, "0.5.4~rc1-r1");
    assert_eq!(rc.apk, "0.5.4_rc1-r1");

    let beta = convert_version("v1.2.3-beta.2").expect("beta version");
    assert_eq!(beta.ipk, "1.2.3~beta2-r1");
    assert_eq!(beta.apk, "1.2.3_beta2-r1");

    assert_eq!(OPENWRT_ARCHES.len(), 6);
    for arch in OPENWRT_ARCHES {
        let control = render_ipk_control(&rel, arch);
        assert!(
            control.contains("Architecture: all\n"),
            "{} control must be Architecture: all",
            arch.target_id
        );
        let pkginfo = render_apk_pkginfo(&rel, arch);
        assert!(
            pkginfo.contains("arch = noarch\n"),
            "{} PKGINFO must be arch = noarch",
            arch.target_id
        );
    }

    // Verify preinst DISTRIB_ARCH guard accepts matching arch and blocks mismatched arch.
    let cases = [
        ("openwrt-amd64", "x86_64", "aarch64_cortex-a53"),
        ("openwrt-arm64", "aarch64_cortex-a53", "mipsel_24kc"),
        ("openwrt-arm", "arm_cortex-a7_neon-vfpv4", "x86_64"),
        ("openwrt-mipsle", "mipsel_24kc", "mips_24kc"),
        ("openwrt-mips", "mips_24kc", "mipsel_24kc"),
        ("openwrt-riscv64", "riscv64_riscv64", "aarch64_generic"),
    ];
    let temp = TempDir::new().expect("tempdir");
    for (target_id, good_arch, bad_arch) in cases {
        let arch = find_openwrt_arch(target_id).unwrap();
        let preinst_path = temp.path().join(format!("preinst-{target_id}.sh"));
        std::fs::write(&preinst_path, render_preinst_script(arch)).unwrap();

        let good_root = temp.path().join(format!("good-{target_id}"));
        std::fs::create_dir_all(good_root.join("etc")).unwrap();
        std::fs::write(
            good_root.join("etc/openwrt_release"),
            format!("DISTRIB_ARCH='{good_arch}'\n"),
        )
        .unwrap();
        let ok = Command::new("/bin/sh")
            .arg(&preinst_path)
            .env("IPKG_INSTROOT", &good_root)
            .output()
            .expect("run preinst");
        assert!(
            ok.status.success(),
            "{target_id} should accept {good_arch}: {}",
            String::from_utf8_lossy(&ok.stderr)
        );

        let bad_root = temp.path().join(format!("bad-{target_id}"));
        std::fs::create_dir_all(bad_root.join("etc")).unwrap();
        std::fs::write(
            bad_root.join("etc/openwrt_release"),
            format!("DISTRIB_ARCH='{bad_arch}'\n"),
        )
        .unwrap();
        let rejected = Command::new("/bin/sh")
            .arg(&preinst_path)
            .env("IPKG_INSTROOT", &bad_root)
            .output()
            .expect("run preinst mismatch");
        assert!(
            !rejected.status.success(),
            "{target_id} must reject mismatched arch {bad_arch}"
        );
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(
            stderr.contains("refusing to install"),
            "expected clear error for {target_id}, got: {stderr}"
        );
    }

    // Verify container packager args use a pinned Alpine 3.24 patch release.
    let arm64 = find_openwrt_arch("openwrt-arm64").unwrap();
    let docker_args = docker_packager_args(temp.path(), temp.path(), &rel, arm64);
    assert!(
        docker_args.iter().any(
            |arg| arg.starts_with("docker.io/library/alpine:3.24.") && arg.contains("@sha256:")
        ),
        "OpenWrt packager must pin alpine:3.24 by digest: {docker_args:?}"
    );

    // Verify LuCI staging produces arch-independent metadata + valid JSON.
    let luci_stage = temp.path().join("luci");
    stage_luci_tree("v0.5.4", &luci_stage).expect("stage luci");
    let luci_control = std::fs::read_to_string(luci_stage.join("control/control")).unwrap();
    assert!(luci_control.contains("Architecture: all\n"));
    let luci_apk = std::fs::read_to_string(luci_stage.join("apk/PKGINFO")).unwrap();
    assert!(luci_apk.contains("arch = noarch\n"));
    let menu: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            luci_stage.join("rootfs/usr/share/luci/menu.d/luci-app-ferrumgate.json"),
        )
        .unwrap(),
    )
    .expect("LuCI menu JSON parses");
    assert!(menu.get("admin/services/ferrumgate").is_some());
    let acl: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            luci_stage.join("rootfs/usr/share/rpcd/acl.d/luci-app-ferrumgate.json"),
        )
        .unwrap(),
    )
    .expect("LuCI ACL JSON parses");
    assert!(acl.get("luci-app-ferrumgate").is_some());
}

#[test]
fn openwrt_staging_checks_elf_machine_class_and_endianness() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let binary = temp.path().join("fgate");
    let staged = temp.path().join("stage");
    let payload = staged.join("rootfs/usr/bin/fgate");
    for (target, class, endian, machine) in [
        ("openwrt-amd64", 2, 1, 62),
        ("openwrt-arm64", 2, 1, 183),
        ("openwrt-arm", 1, 1, 40),
        ("openwrt-mipsle", 1, 1, 8),
        ("openwrt-mips", 1, 2, 8),
        ("openwrt-riscv64", 2, 1, 243),
    ] {
        let arch = find_openwrt_arch(target).expect("known OpenWrt target");
        let valid = openwrt_elf_header(class, endian, machine);
        std::fs::write(&binary, &valid)?;
        stage_openwrt_tree(&binary, "v0.5.4", arch, &staged, None)?;
        assert_eq!(std::fs::read(&payload)?, valid);
        for invalid in [
            openwrt_elf_header(class, endian, 3),
            openwrt_elf_header(3 - class, endian, machine),
            openwrt_elf_header(class, 3 - endian, machine),
            valid[..valid.len() - 1].to_vec(),
            b"unexpected binary format".to_vec(),
        ] {
            std::fs::write(&binary, invalid)?;
            let error = stage_openwrt_tree(&binary, "v0.5.4", arch, &staged, None).unwrap_err();
            assert!(format!("{error:#}").contains("ELF"), "{error:#}");
            assert_eq!(std::fs::read(&payload)?, valid);
        }
    }
    Ok(())
}

fn openwrt_elf_header(class: u8, endian: u8, machine: u16) -> Vec<u8> {
    let (size, header_size_offset) = if class == 1 { (52, 40) } else { (64, 52) };
    let encode = if endian == 1 {
        u16::to_le_bytes
    } else {
        u16::to_be_bytes
    };
    let mut header = vec![0; size];
    header[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, endian, 1]);
    header[16..18].copy_from_slice(&encode(2));
    header[18..20].copy_from_slice(&encode(machine));
    let version = if endian == 1 {
        1_u32.to_le_bytes()
    } else {
        1_u32.to_be_bytes()
    };
    header[20..24].copy_from_slice(&version);
    header[header_size_offset..header_size_offset + 2].copy_from_slice(&encode(size as u16));
    header
}

#[test]
fn openwrt_keep_d_preserves_config_dir() {
    let temp = TempDir::new().expect("tempdir");
    let bin = temp.path().join("fgate");
    std::fs::write(&bin, openwrt_elf_header(2, 1, 183)).unwrap();
    let stage = temp.path().join("openwrt-stage");
    let arch = find_openwrt_arch("openwrt-arm64").unwrap();

    stage_openwrt_tree(&bin, "v0.5.4", arch, &stage, None).expect("stage openwrt");

    let keep_d = std::fs::read_to_string(stage.join("rootfs/lib/upgrade/keep.d/ferrumgate"))
        .expect("keep.d file exists");
    assert_eq!(keep_d, KEEP_D_CONTENT);
    assert!(keep_d.lines().any(|line| line == "/etc/ferrumgate/"));
    assert!(keep_d.lines().any(|line| line == "/etc/config/ferrumgate"));
    assert!(stage.join("rootfs/usr/bin/fgate").is_file());
    assert_eq!(
        std::fs::read_to_string(stage.join("rootfs/etc/init.d/ferrumgate")).unwrap(),
        PROCD_INIT_SCRIPT
    );
    assert!(!stage.join("rootfs/usr/share/ferrumgate/admin-ui").exists());
}

#[cfg(unix)]
#[test]
#[ignore = "requires a local Docker daemon with the pinned Alpine packager image cached"]
fn openwrt_packager_reads_back_ipk_and_apk_payloads() -> anyhow::Result<()> {
    use xtask::package::openwrt::package_filenames;

    let temp = TempDir::new()?;
    let binary = temp.path().join("fgate");
    let bundle = temp.path().join("management-ui");
    let stage = temp.path().join("stage");
    let arch = find_openwrt_arch("openwrt-arm64").expect("OpenWrt ARM64 target");
    std::fs::write(&binary, openwrt_elf_header(2, 1, 183))?;
    write_admin_ui_fixture(&bundle);
    let version = stage_openwrt_tree(&binary, "v0.5.4", arch, &stage, Some(&bundle))?;
    let names = package_filenames(&version, arch);

    for (label, marker, failure) in [
        ("valid", None, None),
        (
            "bad-ipk",
            Some("tar -czf /tmp/pkg/data.tar.gz"),
            Some("OpenWrt ipk payload differs from the staged files"),
        ),
        (
            "bad-apk",
            Some("apk mkpkg --info"),
            Some("OpenWrt apk payload differs from the staged files"),
        ),
    ] {
        let output = temp.path().join(label);
        std::fs::create_dir(&output)?;
        let mut args = docker_packager_args(&stage, &output, &version, arch);
        args.insert(1, "--pull=never".to_owned());
        if let Some(marker) = marker {
            let script = args.last_mut().expect("packager shell script");
            assert!(script.contains(marker));
            // Keep the archive structurally valid while changing the staged program bytes.
            *script = script.replacen(
                marker,
                &format!("printf 'different program' > /tmp/pkg/data/usr/bin/fgate\n{marker}"),
                1,
            );
        }
        let result = Command::new("docker").args(args).output()?;
        let stderr = String::from_utf8_lossy(&result.stderr);
        if let Some(failure) = failure {
            assert!(!result.status.success(), "{label} unexpectedly passed");
            assert!(stderr.contains(failure), "{label}: {stderr}");
        } else {
            assert!(result.status.success(), "{label}: {stderr}");
            assert!(std::fs::metadata(output.join(&names.ipk))?.len() > 0);
            assert!(std::fs::metadata(output.join(&names.apk))?.len() > 0);
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn openwrt_cli_stages_the_published_management_ui_and_rejects_partial_updates() -> anyhow::Result<()>
{
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new()?;
    let binary = temp.path().join("fgate");
    let bundle = temp.path().join("published ui");
    let out = temp.path().join("dist");
    std::fs::write(&binary, openwrt_elf_header(2, 1, 183))?;
    write_admin_ui_fixture(&bundle);
    let staged = out.join("stage-openwrt-arm64/rootfs/usr/share/ferrumgate/admin-ui");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .current_dir(repo_root())
            .args(["package", "openwrt", "--stage-only", "--binary"])
            .arg(&binary)
            .args(["--version", "v0.5.4", "--target", "openwrt-arm64", "--out"])
            .arg(&out)
            .arg("--admin-ui-dir")
            .arg(&bundle)
            .output()
    };
    let first = run()?;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    for name in ADMIN_UI_FILES {
        let asset = staged.join(name);
        assert_eq!(std::fs::read(&asset)?, name.as_bytes());
        assert_eq!(asset.metadata()?.permissions().mode() & 0o777, 0o644);
    }

    std::fs::write(&binary, openwrt_elf_header(2, 1, 62))?;
    let mismatched_binary = run()?;
    assert!(!mismatched_binary.status.success());
    assert!(
        String::from_utf8_lossy(&mismatched_binary.stderr).contains("ELF machine does not match")
    );
    assert_eq!(std::fs::read(staged.join("index.html"))?, b"index.html");
    std::fs::write(&binary, openwrt_elf_header(2, 1, 183))?;

    // A changed index with a missing required asset must leave the previous stage usable.
    std::fs::write(bundle.join("index.html"), b"updated index")?;
    std::fs::remove_file(bundle.join("assets/fg-ui_bg.wasm"))?;
    let invalid = run()?;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("assets/fg-ui_bg.wasm"));
    assert_eq!(std::fs::read(staged.join("index.html"))?, b"index.html");
    assert!(staged.join("assets/fg-ui_bg.wasm").is_file());
    assert_eq!(std::fs::read_dir(&out)?.count(), 1);
    Ok(())
}

#[test]
fn procd_init_script_ignores_invalid_port_keeps_host() {
    // Snapshot invariants (WP-92 §2 / §3.4).
    for expected in [
        "#!/bin/sh /etc/rc.common",
        "START=99",
        "STOP=10",
        "USE_PROCD=1",
        "procd_set_param respawn 3600 5 5",
        "procd_set_param limits nofile=\"65535 65535\"",
        "procd_add_reload_trigger \"ferrumgate\"",
    ] {
        assert!(
            PROCD_INIT_SCRIPT.contains(expected),
            "procd init script missing `{expected}`"
        );
    }

    // Extract helper functions and verify actual POSIX sh behavior on port rewriting.
    let helper_end = PROCD_INIT_SCRIPT
        .find("start_service()")
        .expect("start_service marker");
    let helpers = &PROCD_INIT_SCRIPT[..helper_end];
    let temp = TempDir::new().expect("tempdir");
    let harness = temp.path().join("harness.sh");
    std::fs::write(
        &harness,
        format!("{helpers}\nreplace_listen_port \"$1\" \"$2\"\n"),
    )
    .unwrap();

    let run = |addr: &str, port: &str| -> String {
        let out = Command::new("/bin/sh")
            .arg(&harness)
            .arg(addr)
            .arg(port)
            .output()
            .expect("run sh harness");
        assert!(
            out.status.success(),
            "harness failed for ({addr}, {port}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .trim_end_matches('\n')
            .to_string()
    };

    // Valid ports replace ONLY the port and preserve the host part.
    assert_eq!(run("127.0.0.1:16680", "8080"), "127.0.0.1:8080");
    assert_eq!(run("192.168.1.1:16680", "1"), "192.168.1.1:1");
    assert_eq!(run("192.168.1.1:16680", "65535"), "192.168.1.1:65535");
    assert_eq!(run("[::1]:16680", "8443"), "[::1]:8443");
    assert_eq!(run(":16680", "9000"), "127.0.0.1:9000");

    // Invalid ports are ignored completely, keeping the original listen address.
    for bad_port in [
        "",
        "0",
        "080",
        "-1",
        "65536",
        "99999",
        "999999999999999999999",
        "abc",
        "8080;id",
    ] {
        assert_eq!(
            run("127.0.0.1:16680", bad_port),
            "127.0.0.1:16680",
            "invalid port `{bad_port}` must be ignored"
        );
    }
}

#[cfg(unix)]
#[test]
fn procd_starts_directory_mode_with_an_optional_loopback_port_override() -> anyhow::Result<()> {
    let directory = TempDir::new()?;
    let ui_dir = directory.path().join("separate management UI");
    let script = format!(
        r#"{PROCD_INIT_SCRIPT}
CONF_DIR="$1"
ADMIN_UI_DIR="$2"
config_load() {{ :; }}
config_get_bool() {{ enabled=1; }}
config_get() {{ uci_port="$PORT"; }}
procd_open_instance() {{ :; }}
procd_close_instance() {{ :; }}
procd_set_param() {{
    if [ "$1" = command ]; then
        shift
        printf '%s\n' "$@"
    fi
}}
start_service
"#,
    );
    let launch = |port: &str| -> anyhow::Result<Vec<String>> {
        let output = Command::new("/bin/sh")
            .args(["-c", &script, "openwrt-fixture"])
            .arg(directory.path())
            .arg(&ui_dir)
            .env("PORT", port)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?
            .lines()
            .map(str::to_owned)
            .collect())
    };
    let arguments = [
        "/usr/bin/fgate",
        "run",
        "--config-dir",
        directory.path().to_str().unwrap(),
    ];
    assert_eq!(launch("")?, arguments);
    assert_eq!(launch("invalid")?, arguments);
    assert_eq!(
        launch("9000")?,
        [arguments.as_slice(), &["--admin-listen", "127.0.0.1:9000"]].concat()
    );
    std::fs::write(
        directory.path().join("ferrumgate.json"),
        r#"{"listen":"[::1]:16680"}"#,
    )?;
    assert_eq!(
        launch("9000")?,
        [arguments.as_slice(), &["--admin-listen", "[::1]:9000"]].concat()
    );

    write_admin_ui_fixture(&ui_dir);
    let ui_args = ["--admin-ui-dir", ui_dir.to_str().unwrap()];
    assert_eq!(launch("")?, [arguments.as_slice(), &ui_args].concat());
    assert_eq!(
        launch("9000")?,
        [
            arguments.as_slice(),
            &["--admin-listen", "[::1]:9000"],
            &ui_args
        ]
        .concat()
    );
    Ok(())
}

#[test]
fn docker_custom_build_args_trim_packages() {
    let manifest = repo_manifest();
    let implemented = all_optional(&manifest);

    let resolve_mods = |mods: &str, lang: &str| {
        let resolved = resolve(
            &manifest,
            &ResolveOptions {
                modules: Some(mods.to_string()),
                lang: Some(lang.to_string()),
                ..ResolveOptions::default()
            },
            &implemented,
        )
        .expect("resolve");
        DockerBuildArgs::from_resolved(
            &manifest,
            &resolved,
            "v0.5.4",
            "deadbeef",
            "2026-11-28T00:00:00Z",
        )
    };

    let minimal = resolve_mods("", "zh");
    assert!(!minimal.with_docker_cli);
    assert!(!minimal.with_nftables);
    assert_eq!(minimal.ferrumgate_features, "lang-zh-cn");
    assert_eq!(minimal.ferrumgate_lang, "zh");
    assert_eq!(minimal.ferrumgate_locales, "zh-CN");

    let guard_only = resolve_mods("guard", "cjk-en");
    assert!(!guard_only.with_docker_cli);
    assert!(guard_only.with_nftables);

    let stun_only = resolve_mods("stun", "all");
    assert!(!stun_only.with_docker_cli);
    assert!(stun_only.with_nftables);

    let docker_only = resolve_mods("docker", "all");
    assert!(docker_only.with_docker_cli);
    assert!(!docker_only.with_nftables);

    let both = resolve_mods("docker,guard", "all");
    assert!(both.with_docker_cli);
    assert!(both.with_nftables);

    let tags = image_tags("v0.5.4", &["ghcr.io/houseme/ferrumgate"], true);
    assert_eq!(
        tags,
        [
            "ghcr.io/houseme/ferrumgate:0.5.4",
            "ghcr.io/houseme/ferrumgate:latest"
        ]
    );
    let rc_tags = image_tags("v0.5.4-rc.1", &["ghcr.io/houseme/ferrumgate"], true);
    assert_eq!(rc_tags, ["ghcr.io/houseme/ferrumgate:0.5.4-rc.1"]);

    let spec = DockerBuildSpec::new(minimal, tags, true);
    assert_eq!(spec.platforms, DOCKER_PLATFORMS);
    let args = docker_buildx_args(&spec);
    assert!(args.contains(&"linux/amd64,linux/arm64,linux/arm/v7".to_string()));
    assert!(args.contains(&"WITH_DOCKER_CLI=0".to_string()));
    assert!(args.contains(&"WITH_NFTABLES=0".to_string()));
    assert!(args.contains(&"FERRUMGATE_FEATURES=lang-zh-cn".to_string()));
    assert!(args.contains(&"--sbom=true".to_string()));
    assert!(args.contains(&"--provenance=mode=max".to_string()));
    assert!(args.contains(&"--push".to_string()));
}

#[cfg(unix)]
#[test]
fn docker_builder_uses_defaults_or_the_explicit_feature_list() {
    let dockerfile = std::fs::read_to_string(repo_root().join("deploy/Dockerfile"))
        .expect("deploy/Dockerfile exists");
    let default_features = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("ARG FERRUMGATE_FEATURES="))
        .expect("features build argument");
    let run = dockerfile
        .split_once("\nRUN set -eu;")
        .and_then(|(_, rest)| rest.split_once("\n\n"))
        .map(|(run, _)| run)
        .expect("Rust builder RUN instruction");
    let shell = format!(
        "rustup() {{ :; }}\ninstall() {{ :; }}\ncargo() {{ printf '%s\\n' \"$@\"; }}\nset -eu;{run}"
    );
    let base_args = [
        "build",
        "--release",
        "--locked",
        "--bin",
        "fgate",
        "--target",
        "x86_64-unknown-linux-musl",
    ];
    let custom_features = "mod-guard,lang-zh-cn";
    for (features, extra) in [
        (default_features, &[][..]),
        (
            custom_features,
            &["--no-default-features", "--features", custom_features][..],
        ),
    ] {
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(&shell)
            .env("TARGETARCH", "amd64")
            .env("TARGETVARIANT", "")
            .env("FERRUMGATE_FEATURES", features)
            .output()
            .expect("run builder command with stand-ins");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("Cargo arguments are UTF-8");
        assert_eq!(
            stdout.lines().collect::<Vec<_>>(),
            [base_args.as_slice(), extra].concat()
        );
    }
}

#[test]
fn docker_nftables_pinned_to_1_1_1() {
    let dockerfile = std::fs::read_to_string(repo_root().join("deploy/Dockerfile"))
        .expect("deploy/Dockerfile exists");

    assert!(
        dockerfile.contains("FROM alpine:3.23"),
        "runtime image must be alpine:3.23"
    );
    assert!(
        dockerfile.contains("alpine/v3.21/main"),
        "nftables must be pulled from Alpine 3.21 repository"
    );
    assert!(
        dockerfile.contains("nftables=1.1.1"),
        "nftables must be pinned to 1.1.1 to avoid host nft list ruleset crash (WP-92 §2/§8)"
    );
    assert!(
        dockerfile.contains("iptables-legacy") && dockerfile.contains("ipset"),
        "fallback firewall tools must be installed with WITH_NFTABLES"
    );
    assert!(
        dockerfile.contains("/usr/sbin/iptables") && dockerfile.contains("rm -f"),
        "un-suffixed nf_tables iptables symlinks must be removed"
    );
    assert!(dockerfile.contains("ARG WITH_DOCKER_CLI"));
    assert!(dockerfile.contains("ARG WITH_NFTABLES"));
    assert!(dockerfile.contains("ENV FERRUMGATE_CONFIG_DIR=/etc/ferrumgate"));
    assert!(dockerfile.contains("VOLUME [\"/etc/ferrumgate\"]"));
    assert!(dockerfile.contains("EXPOSE 16680"));
}

#[test]
fn docker_default_launches_directory_mode_from_the_environment() {
    let dockerfile = std::fs::read_to_string(repo_root().join("deploy/Dockerfile")).unwrap();
    let (_, last_stage) = dockerfile.rsplit_once("\nFROM ").unwrap();
    assert_eq!(last_stage.trim(), "runtime AS standalone-runtime");
    let command = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("CMD "))
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<String>>(command).unwrap(),
        ["run"]
    );
}

#[test]
fn release_docker_image_uses_the_verified_management_ui_artifact() {
    let root = repo_root();
    let workflow = std::fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    let (_, image) = workflow.split_once("\n  image:\n").unwrap();
    let (prepare, build) = image
        .split_once("\n        uses: docker/build-push-action@")
        .expect("image job has a Docker build action");
    assert!(prepare.contains("needs: admin-ui\n"));
    assert!(prepare.contains("artifact-ids: ${{ needs.admin-ui.outputs.artifact_id }}\n"));
    assert!(prepare.contains("path: ${{ runner.temp }}/release-admin-ui\n"));
    assert!(prepare.contains("digest-mismatch: error\n"));
    assert!(prepare.contains("flavor: latest=auto\n"));
    assert!(prepare.contains("type=semver,pattern={{version}},value=${{ env.RELEASE_VERSION }}\n"));
    assert!(!prepare.contains("type=raw,value=latest"));
    assert!(build.contains("target: runtime-with-ui\n"));
    assert!(build.contains("release-admin-ui=${{ runner.temp }}/release-admin-ui\n"));
    assert!(build.contains("push: ${{ env.RELEASE_VALIDATE_ONLY != 'true' }}\n"));

    let dockerfile = std::fs::read_to_string(root.join("deploy/Dockerfile")).unwrap();
    let (_, runtime) = dockerfile
        .split_once("\nFROM runtime AS runtime-with-ui\n")
        .unwrap();
    let ui_dir = "/usr/share/ferrumgate/admin-ui";
    assert!(runtime.contains(&format!("COPY --from=release-admin-ui / {ui_dir}/\n")));
    let command = runtime
        .lines()
        .find_map(|line| line.strip_prefix("CMD "))
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Vec<String>>(command).unwrap(),
        ["run", "--admin-ui-dir", ui_dir]
    );
}

#[test]
fn release_openwrt_packages_reuse_built_linux_binaries_and_the_verified_ui() {
    let workflow = std::fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect(".github/workflows/release.yml exists");
    let (_, linux) = workflow.split_once("\n  binaries:\n").unwrap();
    let (linux, _) = linux.split_once("\n  binaries-macos:\n").unwrap();
    let (before_packages, packages) = linux
        .split_once("      - name: Package OpenWrt IPK and APK")
        .unwrap();
    assert!(before_packages.contains("--targets linux-amd64,linux-arm64,linux-arm,"));
    assert!(before_packages.contains("artifact-ids: ${{ needs.admin-ui.outputs.artifact_id }}\n"));
    assert!(before_packages.contains("path: ${{ runner.temp }}/release-admin-ui\n"));
    assert!(before_packages.contains("digest-mismatch: error\n"));
    assert!(before_packages.contains("name: release-artifacts-linux\n"));

    let (build, upload) = packages
        .split_once("      - name: Upload unsigned OpenWrt release packages")
        .unwrap();
    assert!(build.contains("for arch in amd64 arm64 arm; do"));
    assert!(build.contains("--binary \"dist/bin/linux-${arch}/fgate\""));
    assert!(build.contains("--target \"openwrt-${arch}\""));
    assert!(build.contains("--admin-ui-dir \"$RUNNER_TEMP/release-admin-ui\""));
    assert!(upload.contains("name: release-artifacts-openwrt\n"));
    assert!(upload.contains("${{ runner.temp }}/openwrt-packages/*.ipk\n"));
    assert!(upload.contains("${{ runner.temp }}/openwrt-packages/*.apk\n"));
    assert!(upload.contains("if-no-files-found: error\n"));
}

#[test]
fn release_workflow_validation_is_manual_and_skips_registry_publication() {
    let workflow = std::fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect(".github/workflows/release.yml exists");
    let (_, dispatch) = workflow
        .split_once("\n  workflow_dispatch:\n")
        .expect("release accepts manual dispatch");
    let (_, input) = dispatch
        .split_once("\n      validate_only:\n")
        .expect("manual release accepts validate_only");
    let properties: Vec<_> = input
        .lines()
        .take_while(|line| line.starts_with("        "))
        .map(str::trim)
        .collect();
    assert!(properties.contains(&"type: boolean"));
    assert!(properties.contains(&"default: false"));

    let (_, image) = workflow.split_once("\n  image:\n").unwrap();
    assert!(image.contains(
        "RELEASE_VALIDATE_ONLY: ${{ github.event_name == 'workflow_dispatch' && inputs.validate_only }}\n"
    ));
    for (registry, condition) in [
        (
            "registry: ghcr.io",
            "if: ${{ env.RELEASE_VALIDATE_ONLY != 'true' }}",
        ),
        (
            "username: ${{ secrets.DOCKERHUB_USERNAME }}",
            "if: ${{ env.RELEASE_VALIDATE_ONLY != 'true' && env.DOCKERHUB_ENABLED == 'true' }}",
        ),
    ] {
        let login = image
            .split("\n      - ")
            .find(|step| {
                step.contains("\n        uses: docker/login-action@") && step.contains(registry)
            })
            .unwrap_or_else(|| panic!("missing registry login step for {registry}"));
        assert!(
            login.lines().any(|line| line.trim() == condition),
            "missing validation guard for {registry}"
        );
    }
    let (_, build) = image
        .split_once("\n        uses: docker/build-push-action@")
        .expect("image job has a Docker build action");
    assert!(build.contains("push: ${{ env.RELEASE_VALIDATE_ONLY != 'true' }}\n"));
    assert!(build.contains(
        "outputs: ${{ env.RELEASE_VALIDATE_ONLY == 'true' && 'type=cacheonly' || '' }}\n"
    ));
}

#[test]
fn compose_example_parses() {
    let compose = std::fs::read_to_string(repo_root().join("deploy/docker-compose.yml"))
        .expect("deploy/docker-compose.yml exists");

    // Basic structural YAML sanity: no tabs, non-empty, valid key/list lines.
    assert!(
        !compose.contains('\t'),
        "docker-compose.yml must not contain tab characters"
    );
    for (lineno, raw) in compose.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        assert!(
            trimmed.starts_with("- ") || trimmed.contains(':'),
            "unexpected YAML syntax at line {}: `{raw}`",
            lineno + 1
        );
    }

    for required in [
        "services:",
        "ferrumgate:",
        "network_mode: host",
        "- NET_ADMIN",
        "- ./data:/etc/ferrumgate",
        "- /var/run/docker.sock:/var/run/docker.sock",
        "TZ=",
        "FERRUMGATE_LOG_LEVEL",
        "driver: json-file",
        "max-size: \"10m\"",
        "max-file: \"3\"",
    ] {
        assert!(
            compose.contains(required),
            "deploy/docker-compose.yml missing `{required}`"
        );
    }

    // Verify systemd unit file matches WP-95 requirements.
    let unit = std::fs::read_to_string(repo_root().join("deploy/systemd/ferrumgate.service"))
        .expect("deploy/systemd/ferrumgate.service exists");
    for required in [
        "After=network-online.target",
        "Wants=network-online.target",
        "Type=simple",
        "Restart=on-failure",
        "RestartSec=3",
        "AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN",
        "LimitNOFILE=1048576",
        "WantedBy=multi-user.target",
    ] {
        assert!(
            unit.contains(required),
            "deploy/systemd/ferrumgate.service missing `{required}`"
        );
    }
}

#[test]
fn external_tools_are_pinned_and_hash_checked() {
    assert!(!PINNED_TOOLS.is_empty());
    for tool in PINNED_TOOLS {
        assert!(!tool.name.is_empty(), "tool name must not be empty");
        assert!(!tool.version.is_empty(), "tool version must not be empty");
        assert!(!tool.source.is_empty(), "tool source must not be empty");
        assert!(
            is_valid_sha256(tool.sha256),
            "tool `{}` has invalid SHA-256: `{}`",
            tool.name,
            tool.sha256
        );
        if tool.kind == ToolKind::ContainerImage {
            let expected_suffix = format!("@sha256:{}", tool.sha256);
            assert!(
                tool.source.ends_with(&expected_suffix),
                "container image `{}` must pin its digest in source: {}",
                tool.name,
                tool.source
            );
        }
    }

    // Verify hash-check succeeds for matching payload and rejects tampered payload before staging.
    let temp = TempDir::new().expect("tempdir");
    let payload = b"fake-fnpack-binary-content";
    let digest = sha256_bytes(payload);
    let downloaded = temp.path().join("fnpack-download");
    std::fs::write(&downloaded, payload).unwrap();

    verify_file_sha256(&downloaded, &digest).expect("matching digest passes");
    assert!(verify_file_sha256(&downloaded, &"0".repeat(64)).is_err());

    let tool_root = temp.path().join("isolated-tools");
    let staged = verify_and_stage_tool(&FNPACK_TOOL, &downloaded, &tool_root, &digest)
        .expect("stage verified tool");
    assert!(staged.is_file());
    assert!(
        staged.starts_with(tool_root.join(format!("{}-{}", FNPACK_TOOL.name, FNPACK_TOOL.version)))
    );

    // Tampered download must fail before touching the isolated tool directory.
    let bad_download = temp.path().join("fnpack-tampered");
    std::fs::write(&bad_download, b"tampered-binary").unwrap();
    let bad_root = temp.path().join("isolated-bad");
    assert!(verify_and_stage_tool(&FNPACK_TOOL, &bad_download, &bad_root, &digest).is_err());
    assert!(!bad_root.exists());
}

#[test]
fn grafana_dashboard_uses_ferrumgate_prefix() {
    let raw = std::fs::read_to_string(repo_root().join("deploy/grafana/ferrumgate-dashboard.json"))
        .expect("deploy/grafana/ferrumgate-dashboard.json exists");
    assert!(
        !raw.contains("gately_"),
        "Grafana dashboard must not contain legacy gately_ metric prefix"
    );

    let dashboard: serde_json::Value =
        serde_json::from_str(&raw).expect("Grafana dashboard must be valid JSON");
    let panels = dashboard
        .get("panels")
        .and_then(|v| v.as_array())
        .expect("dashboard has panels array");
    assert!(!panels.is_empty(), "dashboard must define panels");

    let mut expr_count = 0usize;
    for panel in panels {
        let targets = panel
            .get("targets")
            .and_then(|v| v.as_array())
            .expect("panel has targets");
        for target in targets {
            let expr = target
                .get("expr")
                .and_then(|v| v.as_str())
                .expect("target has PromQL expr");
            assert!(
                expr.contains("ferrumgate_"),
                "PromQL expr must use ferrumgate_ prefix (D12): `{expr}`"
            );
            expr_count += 1;
        }
    }
    assert!(expr_count >= 10, "expected >= 10 metric expressions");
}

#[test]
fn release_workflow_triggers_on_tags_and_has_provenance() {
    let workflow = std::fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect(".github/workflows/release.yml exists");

    // Triggers on v* tags.
    assert!(workflow.contains("tags:"));
    assert!(workflow.contains("\"v*\""));

    // Has binaries and image jobs.
    assert!(workflow.contains("\n  binaries:\n"));
    assert!(workflow.contains("\n  image:\n"));

    // Minimal default permissions + checkout without persisting credentials.
    assert!(workflow.contains("\npermissions:\n  contents: read\n"));
    assert!(workflow.contains("persist-credentials: false"));

    // Multi-platform image with SBOM, max provenance, GHCR + optional Docker Hub login.
    assert!(workflow.contains("platforms: linux/amd64,linux/arm64,linux/arm/v7"));
    assert!(workflow.contains("sbom: true"));
    assert!(workflow.contains("provenance: mode=max"));
    assert!(workflow.contains("registry: ghcr.io"));
    assert!(workflow.contains("DOCKERHUB_USERNAME"));
    assert!(workflow.contains("DOCKERHUB_TOKEN"));

    // Every action reference is pinned to a version tag or SHA (never floating).
    for line in workflow
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with("uses:") || line.starts_with("- uses:"))
    {
        let reference = line.trim_start_matches("- ").trim();
        let Some((_, version)) = reference.split_once('@') else {
            panic!("action reference must be pinned with @: {line}");
        };
        assert!(
            !matches!(version, "main" | "master" | ""),
            "action must not use floating ref: {line}"
        );
    }
}
