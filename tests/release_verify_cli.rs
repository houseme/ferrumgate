use std::{fs, io::Cursor, path::Path, process::Command};

use anyhow::Result;
use fg_release_sig::{KeyId, SecretKey, sha256_reader};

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

    let run = |key_file: Option<&Path>| {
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
        command.output()
    };
    if fg_release_sig::trusted_keys().is_empty() {
        let implicit = run(None)?;
        assert!(!implicit.status.success());
        assert!(
            String::from_utf8_lossy(&implicit.stderr)
                .contains("no trusted release signing keys configured")
        );
    }
    let good = run(Some(&public))?;
    assert!(good.status.success(), "{good:?}");
    assert!(String::from_utf8_lossy(&good.stdout).contains(&digest));

    fs::write(&public, wrong.public_key().to_pub_file("wrong trust"))?;
    let untrusted = run(Some(&public))?;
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
    let ambiguous = run(Some(&public))?;
    assert!(!ambiguous.status.success());
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("duplicate entry"));
    fs::write(&checksums, manifest)?;
    fs::write(&signature, signed)?;

    fs::write(&archive, b"changed artifact")?;
    let bad_hash = run(Some(&public))?;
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
        let link = run(Some(&public))?;
        assert!(!link.status.success());
        assert!(String::from_utf8_lossy(&link.stderr).contains("is not a regular file"));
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
