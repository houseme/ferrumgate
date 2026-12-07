use std::{fs, io::Cursor, path::Path, process::Command};

use anyhow::Result;
use fg_release_sig::{KeyId, SecretKey, sha256_reader};

const RELEASE_ELF_GZIP: &str = concat!(
    "1f8b08000000000000034b4b4f2c4965a02d300002735353300d04e8b48121121b226e666e6ac0a0",
    "6040637781416971496211d04a7ad8350841bdab8f1b1323239ccfc4603780ae1905f40641ae8e2e",
    "beae7ab92934b40394a9cd4c4c70e67f60018096ffcd8d0c8d47f33f3d405a66454969512ad740bb",
    "63148c8251300a46017d0100fe15c7c8000c0000",
);

#[cfg(unix)]
#[test]
#[ignore = "requires the Linux, Windows and FreeBSD outputs of the Linux release packaging job"]
fn packaged_linux_runner_releases_support_signed_layout_inspection() -> Result<()> {
    verify_packaged_release_layouts(&[
        ("linux", "amd64", "fgate", "elf"),
        ("linux", "arm64", "fgate", "elf"),
        ("linux", "arm", "fgate", "elf"),
        ("windows", "amd64", "fgate.exe", "pe"),
        ("freebsd", "amd64", "fgate", "elf"),
    ])
}

#[cfg(unix)]
#[test]
#[ignore = "requires the AMD64 and ARM64 outputs of the macOS release packaging job"]
fn packaged_macos_releases_support_signed_layout_inspection() -> Result<()> {
    verify_packaged_release_layouts(&[
        ("darwin", "amd64", "fgate", "mach-o"),
        ("darwin", "arm64", "fgate", "mach-o"),
    ])
}

#[cfg(unix)]
fn verify_packaged_release_layouts(targets: &[(&str, &str, &str, &str)]) -> Result<()> {
    use std::{env, fmt::Write as _, path::PathBuf};

    use anyhow::Context as _;

    let dist = PathBuf::from(
        env::var_os("FGATE_TEST_RELEASE_DIST").context("FGATE_TEST_RELEASE_DIST must be set")?,
    );
    let version = env::var("RELEASE_VERSION").context("RELEASE_VERSION must be set")?;
    let scratch = tempfile::tempdir()?;
    let checksums = scratch.path().join("checksums.txt");
    let signature = scratch.path().join(fg_release_sig::SIGNATURE_FILE);
    let public = scratch.path().join("trusted.pub");
    let key = SecretKey::from_seed(KeyId([76; 8]), [21; 32]);
    fs::write(&public, key.public_key().to_pub_file("release fixture"))?;

    let mut manifest = String::new();
    let mut cases = Vec::new();
    for &(os, architecture, executable, format) in targets {
        let name = format!("fgate_{version}_{os}_{architecture}.tar.gz");
        fg_release_sig::artifact_name_key(&name)?;
        let archive = dist.join("artifacts").join(&name);
        let digest = sha256_reader(
            fs::File::open(&archive).with_context(|| format!("open packaged {name}"))?,
        )?;
        let binary_bytes = fs::metadata(
            dist.join("bin")
                .join(format!("{os}-{architecture}"))
                .join(executable),
        )?
        .len();
        writeln!(manifest, "{digest}  {name}")?;
        cases.push((
            name,
            archive,
            digest,
            os,
            format,
            architecture,
            binary_bytes,
        ));
    }
    fs::write(&checksums, &manifest)?;
    fs::write(
        &signature,
        key.sign(
            manifest.as_bytes(),
            "fixture signature",
            "native package layout",
        )?,
    )?;

    for (name, archive, digest, os, format, architecture, binary_bytes) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("verify-release")
            .arg(archive)
            .args(["--inspect-layout", "--json"])
            .arg("--expect-target")
            .arg(format!("{os}-{architecture}"))
            .arg("--checksums")
            .arg(&checksums)
            .arg("--signature")
            .arg(&signature)
            .arg("--public-key")
            .arg(&public)
            .output()?;
        assert!(output.status.success(), "{name}: {output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .with_context(|| format!("read layout report for {name}"))?;
        // The executable, LICENSE and README are mandatory. Unix archives may
        // also carry the validated management UI.
        let member_count = report["artifacts"][0]["layout"]["memberCount"]
            .as_u64()
            .filter(|&count| count >= 3)
            .with_context(|| format!("missing archive members for {name}"))?;
        assert_eq!(
            report,
            serde_json::json!({
                "signingKeyId": KeyId([76; 8]).to_string(),
                "artifacts": [{
                    "filename": name,
                    "sha256": digest,
                    "layout": {
                        "binaryBytes": binary_bytes,
                        "binaryFormat": format,
                        "binaryArchitecture": architecture,
                        "memberCount": member_count
                    }
                }]
            }),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn inspects_only_a_digest_verified_release_archive() -> Result<()> {
    // Gzipped USTAR fixtures containing README.md and a root executable header.
    let elf = hex::decode(RELEASE_ELF_GZIP)?;
    let pe = hex::decode(concat!(
        "1f8b08000000000000034b4b4f2c49d54bad4865a01d300002735353300d04e8b421121b2a6e6e6a",
        "6cc0a060404337c1416971496211d04a7ad83508816f14f97a1ba8607f802b03434a1b238ad80706",
        "26066e262a183e0a0882205747175f57bddc141ada01cad4662626b8f23fa80440cfff4686c6a3f9",
        "9f1e202db3a2a4b428956ba0dd310a46c1281805a380be000057ccfc05000c0000",
    ))?;
    let scratch = tempfile::tempdir()?;
    let checksums = scratch.path().join("checksums.txt");
    let signature = scratch.path().join(fg_release_sig::SIGNATURE_FILE);
    let public = scratch.path().join("trusted.pub");
    let key = SecretKey::from_seed(KeyId([64; 8]), [19; 32]);
    fs::write(&public, key.public_key().to_pub_file("test trust"))?;
    let signed_fixture = |name: &str, contents: &[u8]| -> Result<_> {
        let path = scratch.path().join(name);
        fs::write(&path, contents)?;
        let digest = sha256_reader(contents)?;
        let manifest = format!("{digest}  {name}\n");
        fs::write(&checksums, &manifest)?;
        fs::write(
            &signature,
            key.sign(manifest.as_bytes(), "fixture signature", "layout fixture")?,
        )?;
        Ok(path)
    };
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command
            .current_dir(scratch.path())
            .arg("verify-release")
            .arg("--checksums")
            .arg(&checksums)
            .arg("--signature")
            .arg(&signature)
            .arg("--public-key")
            .arg(&public);
        command
    };
    let inspect = |path: &Path| command().arg(path).arg("--inspect-layout").output();
    let linux = "fgate_v1.0.0_linux_amd64.tar.gz";
    let windows = "fgate_v1.0.0_windows_amd64.tar.gz";
    let freebsd = "fgate_v1.0.0_freebsd_amd64.tar.gz";
    for (name, contents, format, binary_bytes, target) in [
        (linux, &elf, "elf", 64, "linux-amd64"),
        (windows, &pe, "pe", 512, "windows-amd64"),
        (freebsd, &elf, "elf", 64, "freebsd-amd64"),
    ] {
        let path = signed_fixture(name, contents)?;
        let default = command().arg(&path).output()?;
        assert!(default.status.success(), "{default:?}");
        let checked = inspect(&path)?;
        assert!(checked.status.success(), "{checked:?}");
        let stdout = std::str::from_utf8(&checked.stdout)?;
        let layout = stdout
            .strip_prefix(std::str::from_utf8(&default.stdout)?)
            .and_then(|report| report.strip_prefix("Layout "))
            .expect("unchanged verification output followed by an archive layout");
        let expected_layout = serde_json::json!({
            "memberCount": 2,
            "binaryBytes": binary_bytes,
            "binaryFormat": format,
            "binaryArchitecture": "amd64"
        });
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(layout)?,
            expected_layout
        );
        let json = command()
            .arg(&path)
            .args(["--inspect-layout", "--json"])
            .output()?;
        assert!(json.status.success(), "{json:?}");
        assert!(json.stderr.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&json.stdout)?,
            serde_json::json!({
                "signingKeyId": KeyId([64; 8]).to_string(),
                "artifacts": [{
                    "filename": name,
                    "sha256": sha256_reader(contents.as_slice())?,
                    "layout": expected_layout
                }]
            })
        );
        let guarded = command()
            .arg(&path)
            .args(["--inspect-layout", "--json", "--expect-target", target])
            .output()?;
        assert!(guarded.status.success(), "{guarded:?}");
        assert_eq!(guarded.stdout, json.stdout);
        assert_eq!(&fs::read(&path)?, contents);
    }

    for (name, target) in [
        (linux, "freebsd-amd64"),
        (freebsd, "linux-amd64"),
        (linux, "linux-arm64"),
        ("custom_linux_amd64.tar.gz", "linux-amd64"),
        ("fgate__linux_amd64.tar.gz", "linux-amd64"),
    ] {
        let path = signed_fixture(name, &elf)?;
        let rejected = command()
            .arg(&path)
            .args(["--inspect-layout", "--json", "--expect-target", target])
            .output()?;
        assert!(!rejected.status.success(), "{name}: {rejected:?}");
        assert!(rejected.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&rejected.stderr)
                .contains("does not match expected release target")
        );
    }

    let signed_linux = signed_fixture(linux, &elf)?;
    for args in [
        &["--expect-target", "linux-amd64"][..],
        &["--inspect-layout", "--expect-target", "linux-riscv64"][..],
    ] {
        let rejected = command().arg(&signed_linux).args(args).output()?;
        assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
        assert!(rejected.stdout.is_empty());
    }

    let wrong_target = signed_fixture(linux, &pe)?;
    let invalid = command()
        .arg(&wrong_target)
        .args([
            "--inspect-layout",
            "--json",
            "--expect-target",
            "linux-amd64",
        ])
        .output()?;
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("inspect release archive layout"));

    let tampered = signed_fixture(linux, &elf)?;
    fs::write(&tampered, b"not the signed archive")?;
    let invalid = inspect(&tampered)?;
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("SHA-256 mismatch"));

    fs::OpenOptions::new()
        .write(true)
        .open(&tampered)?
        .set_len((128 << 20) + 1)?;
    let oversized = inspect(&tampered)?;
    assert!(!oversized.status.success());
    assert!(oversized.stdout.is_empty());
    assert!(String::from_utf8_lossy(&oversized.stderr).contains("archive exceeds 134217728 bytes"));

    let zip = signed_fixture("fgate_v1.0.0_windows_amd64.zip", &pe)?;
    let unsupported = inspect(&zip)?;
    assert!(!unsupported.status.success());
    assert!(unsupported.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains(".tar.gz"));

    let directory = command()
        .arg("--directory")
        .arg(scratch.path())
        .args(["--inspect-layout", "--expect-target", "linux-amd64"])
        .output()?;
    assert!(!directory.status.success());
    assert!(directory.stdout.is_empty());
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn prepares_only_a_fully_verified_binary_without_clobbering() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let scratch = tempfile::tempdir()?;
    let name = "fgate_v1.0.0_linux_amd64.tar.gz";
    let archive = scratch.path().join(name);
    let checksums = scratch.path().join("checksums.txt");
    let signature = scratch.path().join(fg_release_sig::SIGNATURE_FILE);
    let public = scratch.path().join("trusted.pub");
    let key = SecretKey::from_seed(KeyId([74; 8]), [26; 32]);
    fs::write(&public, key.public_key().to_pub_file("test trust"))?;
    let sign = |contents: &[u8]| -> Result<_> {
        let digest = sha256_reader(contents)?;
        let manifest = format!("{digest}  {name}\n");
        fs::write(&archive, contents)?;
        fs::write(&checksums, &manifest)?;
        fs::write(
            &signature,
            key.sign(
                manifest.as_bytes(),
                "fixture signature",
                "candidate fixture",
            )?,
        )?;
        Ok(digest)
    };
    let command = |destination: &Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command
            .current_dir(scratch.path())
            .arg("verify-release")
            .arg(&archive)
            .arg("--checksums")
            .arg(&checksums)
            .arg("--signature")
            .arg(&signature)
            .arg("--public-key")
            .arg(&public)
            .arg("--prepare-binary")
            .arg(destination)
            .args(["--inspect-layout", "--json"]);
        command
    };
    let prepare = |destination: &Path| {
        command(destination)
            .args(["--expect-target", "linux-amd64"])
            .output()
    };
    let elf = hex::decode(RELEASE_ELF_GZIP)?;
    let digest = sign(&elf)?;
    let destination = Path::new("fgate.candidate");
    let output_path = scratch.path().join(destination);

    let missing_target = command(destination).output()?;
    assert_eq!(missing_target.status.code(), Some(2), "{missing_target:?}");
    let wrong_target = command(destination)
        .args(["--expect-target", "freebsd-amd64"])
        .output()?;
    assert!(!wrong_target.status.success());
    assert!(!output_path.exists());

    let prepared = prepare(destination)?;
    assert!(prepared.status.success(), "{prepared:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&prepared.stdout)?,
        serde_json::json!({
            "signingKeyId": KeyId([74; 8]).to_string(),
            "artifacts": [{
                "filename": name,
                "sha256": digest,
                "preparedBinary": "fgate.candidate",
                "layout": {
                    "binaryFormat": "elf",
                    "binaryArchitecture": "amd64",
                    "binaryBytes": 64,
                    "memberCount": 2,
                },
            }],
        })
    );
    let mut expected = [0; 64];
    expected[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    expected[16..20].copy_from_slice(&[2, 0, 62, 0]);
    assert_eq!(fs::read(&output_path)?, expected);
    assert_eq!(
        fs::metadata(&output_path)?.permissions().mode() & 0o777,
        0o700
    );

    fs::write(&output_path, b"existing candidate")?;
    let occupied = prepare(destination)?;
    assert!(!occupied.status.success());
    assert!(occupied.stdout.is_empty());
    assert_eq!(fs::read(&output_path)?, b"existing candidate");
    fs::remove_file(&output_path)?;
    symlink("missing-target", &output_path)?;
    assert!(!prepare(destination)?.status.success());
    assert_eq!(fs::read_link(&output_path)?, Path::new("missing-target"));
    fs::remove_file(&output_path)?;

    let mut trailing_bytes = elf.clone();
    trailing_bytes.push(0);
    sign(&trailing_bytes)?;
    let malformed = prepare(destination)?;
    assert!(!malformed.status.success());
    assert!(malformed.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&malformed.stderr).contains("trailing compressed release data")
    );
    assert!(!output_path.exists());

    sign(&elf)?;
    fs::write(&archive, &trailing_bytes)?;
    let tampered = prepare(destination)?;
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("SHA-256 mismatch"));
    assert!(!output_path.exists());
    assert_eq!(
        fs::read_dir(scratch.path())?.count(),
        4,
        "no staging residue"
    );
    Ok(())
}

#[test]
fn verifies_one_local_artifact_using_independent_minisign_trust() -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let archive = scratch.path().join("fgate_v1.0.0_linux_amd64.tar.gz");
    let checksums = scratch.path().join("checksums.txt");
    let signature = scratch.path().join(fg_release_sig::SIGNATURE_FILE);
    let public = scratch.path().join("trusted.pub");
    let contents = vec![0x17u8; 24 << 10];
    let digest = sha256_reader(Cursor::new(&contents))?;
    let name = archive.file_name().unwrap().to_str().unwrap();
    let manifest = format!("{digest}  {name}\n");
    let key = SecretKey::from_seed(KeyId([41; 8]), [13; 32]);
    let wrong = SecretKey::from_seed(KeyId([41; 8]), [14; 32]);
    let signed = key.sign(manifest.as_bytes(), "fixture signature", "test release")?;
    let trusted = key.public_key().to_pub_file("test trust");
    fs::write(&archive, &contents)?;
    fs::write(&checksums, &manifest)?;
    fs::write(&signature, &signed)?;
    fs::write(&public, &trusted)?;

    let run = |key_file: Option<&Path>, json: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command
            .current_dir(scratch.path())
            .arg("verify-release")
            .arg(&archive)
            .arg("--checksums")
            .arg(&checksums)
            .arg("--signature")
            .arg(&signature)
            .env("FERRUMGATE_SIGNING_PUBKEY", &trusted);
        if let Some(path) = key_file {
            command.arg("--public-key").arg(path);
        }
        if json {
            command.arg("--json");
        }
        command.output()
    };
    if fg_release_sig::trusted_keys().is_empty() {
        let implicit = run(None, false)?;
        assert!(!implicit.status.success());
        assert!(
            String::from_utf8_lossy(&implicit.stderr)
                .contains("no trusted release signing keys configured")
        );
    }
    let good = run(Some(&public), false)?;
    assert!(good.status.success(), "{good:?}");
    assert!(String::from_utf8_lossy(&good.stdout).contains(&digest));
    let json = run(Some(&public), true)?;
    assert!(json.status.success(), "{json:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&json.stdout)?,
        serde_json::json!({
            "signingKeyId": KeyId([41; 8]).to_string(),
            "artifacts": [{"filename": name, "sha256": digest}]
        })
    );

    fs::write(&public, wrong.public_key().to_pub_file("wrong trust"))?;
    let untrusted = run(Some(&public), true)?;
    assert!(!untrusted.status.success());
    assert!(untrusted.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&untrusted.stderr).contains("verify release checksum signature")
    );
    fs::write(&public, &trusted)?;

    let malformed = format!("{manifest}{digest}  {}\n", name.to_ascii_uppercase());
    fs::write(&checksums, &malformed)?;
    fs::write(
        &signature,
        key.sign(
            malformed.as_bytes(),
            "fixture signature",
            "ambiguous metadata",
        )?,
    )?;
    let ambiguous = run(Some(&public), false)?;
    assert!(!ambiguous.status.success());
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("duplicate entry"));
    fs::write(&checksums, manifest)?;
    fs::write(&signature, signed)?;

    fs::write(&archive, b"changed artifact")?;
    let bad_hash = run(Some(&public), true)?;
    assert!(!bad_hash.status.success());
    assert!(bad_hash.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad_hash.stderr).contains("SHA-256 mismatch"));
    assert_eq!(fs::read(&archive)?, b"changed artifact");
    #[cfg(unix)]
    {
        let backing = scratch.path().join("valid-bytes");
        fs::write(&backing, &contents)?;
        fs::remove_file(&archive)?;
        std::os::unix::fs::symlink(backing, &archive)?;
        let link = run(Some(&public), false)?;
        assert!(!link.status.success());
        assert!(String::from_utf8_lossy(&link.stderr).contains("is not a regular file"));
    }
    assert!(!scratch.path().join("data").exists());
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn publishes_an_upgrade_bundle_bound_to_the_signed_archive_and_current_binary() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let scratch = tempfile::tempdir()?;
    let root = scratch.path();
    let name = "fgate_v1.0.0_linux_amd64.tar.gz";
    let archive = root.join(name);
    let current = root.join("installed");
    let bundle = root.join("upgrade");
    let elf = hex::decode(RELEASE_ELF_GZIP)?;
    let archive_sha256 = sha256_reader(elf.as_slice())?;
    let manifest = format!("{archive_sha256}  {name}\n");
    let key_id = KeyId([75; 8]);
    let key = SecretKey::from_seed(key_id, [27; 32]);
    fs::write(&archive, &elf)?;
    fs::write(root.join("checksums.txt"), &manifest)?;
    fs::write(
        root.join("checksums.txt.minisig"),
        key.sign(manifest.as_bytes(), "fixture signature", "upgrade bundle")?,
    )?;
    fs::write(
        root.join("trusted.pub"),
        key.public_key().to_pub_file("test trust"),
    )?;
    let mut candidate = [0; 64];
    candidate[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    candidate[16..20].copy_from_slice(&[2, 0, 62, 0]);
    let mut old = candidate;
    old[63] = 1;
    fs::write(&current, old)?;
    fs::set_permissions(&current, fs::Permissions::from_mode(0o755))?;
    let current_sha256 = sha256_reader(old.as_slice())?;

    let base_command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command.current_dir(root).args([
            "verify-release",
            name,
            "--inspect-layout",
            "--expect-target",
            "linux-amd64",
            "--checksums",
            "checksums.txt",
            "--signature",
            "checksums.txt.minisig",
            "--public-key",
            "trusted.pub",
            "--json",
        ]);
        command
    };
    let command = |installed: &Path| {
        let mut command = base_command();
        command.arg("--current-binary").arg(installed);
        command
    };
    let prepare = |installed: &Path| {
        let mut command = command(installed);
        command.args(["--prepare-upgrade", "upgrade"]);
        command
    };
    let run = |installed: &Path, digest: &str| {
        prepare(installed)
            .args(["--expected-current-sha256", digest])
            .output()
    };
    assert_eq!(prepare(&current).output()?.status.code(), Some(2));
    assert_eq!(run(&current, "xyz")?.status.code(), Some(2));
    let mismatch = run(&current, &"0".repeat(64))?;
    assert!(!mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("current executable SHA-256 mismatch")
    );
    fs::write(&archive, b"tampered release")?;
    let tampered = run(&current, &current_sha256)?;
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("SHA-256 mismatch for artifact"));
    fs::write(&archive, &elf)?;
    let alias = root.join("installed-symlink");
    symlink(&current, &alias)?;
    assert!(!run(&alias, &current_sha256)?.status.success());
    assert!(!bundle.exists());

    symlink("missing-target", &bundle)?;
    assert!(!run(&current, &current_sha256)?.status.success());
    assert_eq!(fs::read_link(&bundle)?, Path::new("missing-target"));
    fs::remove_file(&bundle)?;
    let prepared = run(&current, &current_sha256.to_ascii_uppercase())?;
    assert!(prepared.status.success(), "{prepared:?}");
    assert_eq!(fs::read(bundle.join("receipt.json"))?, prepared.stdout);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&prepared.stdout)?,
        serde_json::json!({
            "version": 1,
            "signingKeyId": key_id.to_string(),
            "target": "linux-amd64",
            "archiveFilename": name,
            "archiveSha256": archive_sha256,
            "candidate": {"filename": "candidate", "bytes": 64, "sha256": sha256_reader(candidate.as_slice())?},
            "rollback": {"filename": "rollback", "bytes": 64, "sha256": current_sha256},
        })
    );
    assert_eq!(fs::read(bundle.join("candidate"))?, candidate);
    assert_eq!(fs::read(bundle.join("rollback"))?, old);
    for path in [&bundle, &bundle.join("candidate"), &bundle.join("rollback")] {
        assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o700);
    }
    assert_eq!(
        fs::metadata(bundle.join("receipt.json"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let occupied = run(&current, &current_sha256)?;
    assert!(!occupied.status.success());
    assert!(occupied.stdout.is_empty());
    assert_eq!(fs::read(bundle.join("receipt.json"))?, prepared.stdout);

    let verify = |directory: &Path| {
        command(&current)
            .arg("--verify-upgrade")
            .arg(directory)
            .args(["--expected-current-sha256", &current_sha256])
            .output()
    };
    let activate = |directory: &Path| {
        command(&current)
            .arg("--activate-upgrade")
            .arg(directory)
            .args(["--expected-current-sha256", &current_sha256])
            .output()
    };
    let verify_activated = || {
        command(&current)
            .arg("--verify-upgrade")
            .arg(&bundle)
            .args([
                "--require-activated",
                "--expected-current-sha256",
                &current_sha256,
            ])
            .output()
    };
    let prepare_rollback = |directory: &Path, digest: &str| {
        base_command()
            .arg("--prepare-rollback")
            .arg(directory)
            .args(["--expected-current-sha256", digest])
            .output()
    };
    let active_path = bundle.join("fgate");
    let verified = verify(&bundle)?;
    assert!(verified.status.success(), "{verified:?}");
    assert_eq!(verified.stdout, prepared.stdout);
    let not_activated = verify_activated()?;
    assert!(!not_activated.status.success(), "{not_activated:?}");
    assert!(not_activated.stdout.is_empty());
    let verify_flag_without_mode = base_command().arg("--require-activated").output()?;
    assert_eq!(verify_flag_without_mode.status.code(), Some(2));
    let activate_with_verify_flag = command(&current)
        .args(["--activate-upgrade", "upgrade", "--require-activated"])
        .args(["--expected-current-sha256", &current_sha256])
        .output()?;
    assert_eq!(activate_with_verify_flag.status.code(), Some(2));
    assert!(!active_path.exists());
    assert_eq!(
        prepare(&current)
            .args([
                "--verify-upgrade",
                "upgrade",
                "--expected-current-sha256",
                &current_sha256
            ])
            .output()?
            .status
            .code(),
        Some(2)
    );

    fs::write(&current, candidate)?;
    let changed_current = verify(&bundle)?;
    assert!(!changed_current.status.success());
    assert!(
        String::from_utf8_lossy(&changed_current.stderr)
            .contains("current executable SHA-256 mismatch")
    );
    let stale_activation = activate(&bundle)?;
    assert!(!stale_activation.status.success());
    assert!(stale_activation.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&stale_activation.stderr)
            .contains("current executable SHA-256 mismatch")
    );
    assert!(!active_path.exists());
    fs::write(&current, old)?;
    fs::write(&archive, b"tampered release")?;
    let changed_archive = verify(&bundle)?;
    assert!(!changed_archive.status.success());
    assert!(
        String::from_utf8_lossy(&changed_archive.stderr).contains("SHA-256 mismatch for artifact")
    );
    fs::write(&archive, &elf)?;

    let candidate_path = bundle.join("candidate");
    let receipt_path = bundle.join("receipt.json");
    let forged_receipt = String::from_utf8(prepared.stdout.clone())?.replace(
        &sha256_reader(candidate.as_slice())?,
        &sha256_reader(old.as_slice())?,
    );
    fs::write(&candidate_path, old)?;
    fs::write(&receipt_path, &forged_receipt)?;
    let forged = verify(&bundle)?;
    assert!(!forged.status.success());
    assert!(String::from_utf8_lossy(&forged.stderr).contains("candidate SHA-256 mismatch"));
    let forged_activation = activate(&bundle)?;
    assert!(!forged_activation.status.success());
    assert!(forged_activation.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&forged_activation.stderr).contains("candidate SHA-256 mismatch")
    );
    assert!(!active_path.exists());
    fs::write(&candidate_path, candidate)?;
    let bad_receipt = verify(&bundle)?;
    assert!(!bad_receipt.status.success());
    assert!(String::from_utf8_lossy(&bad_receipt.stderr).contains("receipt.json SHA-256 mismatch"));
    fs::write(&receipt_path, &prepared.stdout)?;

    fs::set_permissions(&candidate_path, fs::Permissions::from_mode(0o750))?;
    let public_candidate = verify(&bundle)?;
    assert!(!public_candidate.status.success());
    assert!(
        String::from_utf8_lossy(&public_candidate.stderr)
            .contains("candidate must be an owner-only")
    );
    fs::set_permissions(&candidate_path, fs::Permissions::from_mode(0o700))?;
    let rollback_path = bundle.join("rollback");
    fs::write(&rollback_path, candidate)?;
    let changed_rollback = verify(&bundle)?;
    assert!(!changed_rollback.status.success());
    assert!(
        String::from_utf8_lossy(&changed_rollback.stderr).contains("rollback SHA-256 mismatch")
    );
    fs::write(&rollback_path, old)?;
    let rollback_alias = root.join("rollback-hardlink");
    fs::hard_link(&rollback_path, &rollback_alias)?;
    let shared_rollback = verify(&bundle)?;
    assert!(!shared_rollback.status.success());
    assert!(
        String::from_utf8_lossy(&shared_rollback.stderr).contains("rollback must be an owner-only")
    );
    fs::remove_file(rollback_alias)?;
    let saved_receipt = bundle.join("saved-receipt");
    fs::rename(&receipt_path, &saved_receipt)?;
    symlink(&saved_receipt, &receipt_path)?;
    assert!(!verify(&bundle)?.status.success());
    fs::remove_file(&receipt_path)?;
    fs::rename(saved_receipt, &receipt_path)?;
    let bundle_alias = root.join("bundle-alias");
    symlink(&bundle, &bundle_alias)?;
    assert!(!verify(&bundle_alias.join("."))?.status.success());
    assert_eq!(verify(&bundle)?.stdout, prepared.stdout);

    assert!(!activate(&bundle_alias.join("."))?.status.success());
    assert!(!active_path.exists());
    symlink("missing-active-target", &active_path)?;
    let linked_activation = activate(&bundle)?;
    assert!(!linked_activation.status.success());
    assert!(linked_activation.stdout.is_empty());
    assert_eq!(
        fs::read_link(&active_path)?,
        Path::new("missing-active-target")
    );
    fs::remove_file(&active_path)?;

    let activated = activate(&bundle)?;
    assert!(activated.status.success(), "{activated:?}");
    assert_eq!(activated.stdout, prepared.stdout);
    assert_eq!(fs::read(&active_path)?, candidate);
    assert_eq!(
        fs::metadata(&active_path)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::read(&candidate_path)?, candidate);
    assert_eq!(fs::read(&rollback_path)?, old);
    assert_eq!(fs::read(&receipt_path)?, prepared.stdout);
    assert_eq!(fs::read_dir(&bundle)?.count(), 4);
    assert_eq!(verify(&bundle)?.stdout, prepared.stdout);
    let verified_active = verify_activated()?;
    assert!(verified_active.status.success(), "{verified_active:?}");
    assert_eq!(verified_active.stdout, prepared.stdout);
    let repeated_activation = activate(&bundle)?;
    assert!(!repeated_activation.status.success());
    assert!(repeated_activation.stdout.is_empty());
    assert_eq!(fs::read(&active_path)?, candidate);
    assert_eq!(fs::read_dir(&bundle)?.count(), 4);

    let saved_active = root.join("saved-active");
    fs::rename(&active_path, &saved_active)?;
    symlink(&saved_active, &active_path)?;
    let linked_active = verify_activated()?;
    assert!(!linked_active.status.success(), "{linked_active:?}");
    assert!(
        String::from_utf8_lossy(&linked_active.stderr)
            .contains("entry fgate must be an owner-only regular file")
    );
    assert!(linked_active.stdout.is_empty());
    fs::remove_file(&active_path)?;
    fs::rename(saved_active, &active_path)?;

    let mut changed = candidate.to_vec();
    changed[0] ^= 1;
    fs::write(&active_path, &changed)?;
    let mismatched_active = verify_activated()?;
    assert!(!mismatched_active.status.success(), "{mismatched_active:?}");
    assert!(
        String::from_utf8_lossy(&mismatched_active.stderr).contains("entry fgate SHA-256 mismatch")
    );
    assert!(mismatched_active.stdout.is_empty());
    assert_eq!(fs::read(&active_path)?, changed);
    assert_eq!(verify(&bundle)?.stdout, prepared.stdout);

    let restored_path = bundle.join("fgate.rollback");
    let rollback_with_installed = command(&current)
        .args(["--prepare-rollback", "upgrade"])
        .args(["--expected-current-sha256", &current_sha256])
        .output()?;
    assert_eq!(rollback_with_installed.status.code(), Some(2));
    assert!(!restored_path.exists());
    assert_eq!(
        base_command()
            .args(["--prepare-rollback", "upgrade"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert!(!restored_path.exists());

    // The old executable may have been replaced already. Recovery trusts the
    // independently recorded digest and leaves the active candidate alone.
    fs::write(&current, candidate)?;
    let wrong_digest = prepare_rollback(&bundle, &"0".repeat(64))?;
    assert!(!wrong_digest.status.success(), "{wrong_digest:?}");
    assert!(
        String::from_utf8_lossy(&wrong_digest.stderr).contains("entry rollback SHA-256 mismatch")
    );
    assert!(wrong_digest.stdout.is_empty());
    assert!(!restored_path.exists());
    fs::write(&rollback_path, candidate)?;
    let changed_rollback = prepare_rollback(&bundle, &current_sha256)?;
    assert!(!changed_rollback.status.success(), "{changed_rollback:?}");
    assert!(
        String::from_utf8_lossy(&changed_rollback.stderr)
            .contains("entry rollback SHA-256 mismatch")
    );
    assert!(!restored_path.exists());
    fs::write(&rollback_path, old)?;
    assert!(
        !prepare_rollback(&bundle_alias.join("."), &current_sha256)?
            .status
            .success()
    );
    symlink("missing-recovery-target", &restored_path)?;
    assert!(!prepare_rollback(&bundle, &current_sha256)?.status.success());
    assert_eq!(
        fs::read_link(&restored_path)?,
        Path::new("missing-recovery-target")
    );
    fs::remove_file(&restored_path)?;
    let restored = prepare_rollback(&bundle, &current_sha256)?;
    assert!(restored.status.success(), "{restored:?}");
    assert_eq!(restored.stdout, prepared.stdout);
    assert_eq!(fs::read(&restored_path)?, old);
    assert_eq!(
        fs::metadata(&restored_path)?.permissions().mode() & 0o777,
        0o700
    );
    assert!(!prepare_rollback(&bundle, &current_sha256)?.status.success());
    assert_eq!(fs::read(&restored_path)?, old);
    assert_eq!(fs::read(&active_path)?, changed);
    assert_eq!(fs::read(&current)?, candidate);
    fs::write(&current, old)?;

    assert_eq!(fs::read(&current)?, old);
    assert_eq!(fs::metadata(&current)?.permissions().mode() & 0o777, 0o755);
    assert!(!fs::read_dir(root)?.filter_map(Result::ok).any(|entry| {
        entry
            .file_name()
            .to_string_lossy()
            .starts_with(".ferrumgate-binary-")
    }));
    Ok(())
}

#[test]
fn verifies_only_the_signed_members_of_an_explicit_release_directory() -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let directory = scratch.path().join("artifacts");
    fs::create_dir(&directory)?;
    let first = "fgate_v1.0.0_linux_amd64.tar.gz";
    let second = "fgate_v1.0.0_darwin_arm64.tar.gz";
    let checksums = scratch.path().join("checksums.txt");
    let signature = scratch.path().join(fg_release_sig::SIGNATURE_FILE);
    let public = scratch.path().join("trusted.pub");
    let first_bytes = vec![0x47_u8; 32 << 10];
    let second_bytes = b"another release artifact";
    let first_digest = sha256_reader(first_bytes.as_slice())?;
    let second_digest = sha256_reader(second_bytes.as_slice())?;
    let manifest = format!("{first_digest}  {first}\n{second_digest}  {second}\n");
    let key = SecretKey::from_seed(KeyId([52; 8]), [17; 32]);
    let wrong_key = SecretKey::from_seed(KeyId([52; 8]), [18; 32]);
    fs::write(directory.join(first), &first_bytes)?;
    fs::write(directory.join(second), second_bytes)?;
    fs::write(
        directory.join("local-notes.txt"),
        "not part of the signed manifest",
    )?;
    fs::write(&checksums, &manifest)?;
    fs::write(
        &signature,
        key.sign(
            manifest.as_bytes(),
            "fixture signature",
            "directory release",
        )?,
    )?;
    fs::write(&public, key.public_key().to_pub_file("test trust"))?;

    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
        command
            .current_dir(scratch.path())
            .arg("verify-release")
            .arg("--checksums")
            .arg(&checksums)
            .arg("--signature")
            .arg(&signature)
            .arg("--public-key")
            .arg(&public);
        command
    };
    let run = |path: &Path| command().arg("--directory").arg(path).output();
    let verified = run(&directory)?;
    assert!(verified.status.success(), "{verified:?}");
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Verified 2 release artifacts"));
    let run_json = || {
        command()
            .arg("--directory")
            .arg(&directory)
            .arg("--json")
            .output()
    };
    let verified_json = run_json()?;
    assert!(verified_json.status.success(), "{verified_json:?}");
    assert!(verified_json.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&verified_json.stdout)?,
        serde_json::json!({
            "signingKeyId": KeyId([52; 8]).to_string(),
            "artifacts": [
                {"filename": first, "sha256": first_digest},
                {"filename": second, "sha256": second_digest}
            ]
        })
    );

    let ambiguous = command()
        .arg(directory.join(first))
        .arg("--directory")
        .arg(&directory)
        .arg("--json")
        .output()?;
    assert!(!ambiguous.status.success());
    assert!(ambiguous.stdout.is_empty());

    fs::write(&public, wrong_key.public_key().to_pub_file("wrong trust"))?;
    let untrusted = run(&directory)?;
    assert!(!untrusted.status.success());
    assert!(untrusted.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&untrusted.stderr).contains("verify release checksum signature")
    );
    fs::write(&public, key.public_key().to_pub_file("test trust"))?;

    let second_path = directory.join(second);
    fs::write(&second_path, b"wrong bytes")?;
    let mismatch = run_json()?;
    assert!(!mismatch.status.success());
    assert!(mismatch.stdout.is_empty());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("SHA-256 mismatch"));
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains(second));

    fs::remove_file(&second_path)?;
    let missing = run_json()?;
    assert!(!missing.status.success());
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains(second));

    fs::create_dir(&second_path)?;
    let non_regular = run(&directory)?;
    assert!(!non_regular.status.success());
    assert!(non_regular.stdout.is_empty());
    assert!(String::from_utf8_lossy(&non_regular.stderr).contains("is not a regular file"));
    fs::remove_dir(&second_path)?;

    let non_directory = run(&directory.join(first))?;
    assert!(!non_directory.status.success());
    assert!(non_directory.stdout.is_empty());
    assert!(String::from_utf8_lossy(&non_directory.stderr).contains("is not a directory"));

    #[cfg(unix)]
    {
        let backing = scratch.path().join("valid-second-artifact");
        fs::write(&backing, second_bytes)?;
        std::os::unix::fs::symlink(backing, &second_path)?;
        let member_link = run(&directory)?;
        assert!(!member_link.status.success());
        assert!(member_link.stdout.is_empty());
        assert!(String::from_utf8_lossy(&member_link.stderr).contains("is not a regular file"));
        fs::remove_file(&second_path)?;
        fs::write(&second_path, second_bytes)?;

        let linked_directory = scratch.path().join("linked-directory");
        std::os::unix::fs::symlink(&directory, &linked_directory)?;
        for path in [&linked_directory, &linked_directory.join(".")] {
            let directory_link = run(path)?;
            assert!(!directory_link.status.success());
            assert!(directory_link.stdout.is_empty());
            assert!(String::from_utf8_lossy(&directory_link.stderr).contains("is not a directory"));
        }
    }
    assert!(!scratch.path().join("data").exists());
    Ok(())
}

#[test]
fn native_tag_builds_and_the_signer_use_the_same_release_public_key() {
    let workflow = include_str!("../.github/workflows/release.yml");
    let key_input = "FERRUMGATE_SIGNING_PUBKEY: ${{ github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && vars.FERRUMGATE_SIGNING_PUBKEY || '' }}";
    let (_, native_builds) = workflow.split_once("\n  binaries:\n").unwrap();
    let (linux, after_linux) = native_builds.split_once("\n  binaries-macos:\n").unwrap();
    let (macos, signing) = after_linux.split_once("\n  sign-manifest:\n").unwrap();
    for build in [linux, macos] {
        assert!(build.contains(key_input));
        assert!(build.contains("cargo run --locked -p xtask -- package build"));
        assert!(!build.contains("secrets.FERRUMGATE_SIGNING_KEY"));
    }
    assert!(signing.contains("SIGNING_PUBLIC_KEY: ${{ vars.FERRUMGATE_SIGNING_PUBKEY }}"));
}
