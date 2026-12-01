use std::fs;
use std::process::Command;

use fg_release_sig::{KeyId, SecretKey};
use xtask::package::tools::sha256_bytes;

#[test]
fn generates_checksums_in_order_and_preserves_existing_output() {
    let directory = tempfile::tempdir().unwrap();
    let checksums = directory.path().join("checksums.txt");
    let first = directory.path().join("first.tar.gz");
    let second = directory.path().join("second.fpk");
    fs::write(&first, b"first artifact").unwrap();
    fs::write(&second, b"second artifact").unwrap();

    let run = || {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["sign", "checksums", "--output"])
            .arg(&checksums)
            .args([&second, &first])
            .output()
            .unwrap()
    };
    let initial = run();
    assert!(initial.status.success(), "{initial:?}");
    let manifest = fs::read_to_string(&checksums).unwrap();
    assert_eq!(
        manifest,
        format!(
            "{}  first.tar.gz\n{}  second.fpk\n",
            sha256_bytes(b"first artifact"),
            sha256_bytes(b"second artifact")
        )
    );
    fs::write(&first, b"changed artifact").unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read_to_string(&checksums).unwrap(), manifest);
}

#[test]
fn checksum_generation_rejects_unsafe_names_and_case_aliases_before_opening() -> anyhow::Result<()>
{
    let directory = tempfile::tempdir()?;
    let checksums = directory.path().join("checksums.txt");
    let run = |filenames: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["sign", "checksums", "--output"])
            .arg(&checksums)
            .args(
                filenames
                    .iter()
                    .map(|filename| directory.path().join(filename)),
            )
            .output()
    };

    for (filenames, message) in [
        (vec!["fgate.fpk:stream"], "portable ASCII basename"),
        (vec!["NUL.tar.gz"], "reserved device"),
        (vec!["fgate.tar.gz", "FGATE.tar.gz"], "duplicate artifact"),
    ] {
        let output = run(&filenames)?;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains(message), "{error}");
        assert!(!checksums.exists());
    }
    let artifact = "fgate_v1.2.3+build_linux_amd64.tar.gz";
    fs::write(directory.path().join(artifact), b"release fixture")?;
    assert!(run(&[artifact])?.status.success());
    assert_eq!(
        fs::read_to_string(&checksums)?,
        format!("{}  {artifact}\n", sha256_bytes(b"release fixture"))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn signs_with_private_files_and_rejects_existing_or_invalid_output() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let checksums = directory.path().join("checksums.txt");
    let signature = directory.path().join("checksums.txt.minisig");
    let password_file = directory.path().join("password-file");
    let key_file = directory.path().join("fgate.key");
    let password = "fixture-only-signing-password";
    let key = SecretKey::from_seed(KeyId([2; 8]), [4; 32]);
    let encrypted = key
        .encode_encrypted(
            password,
            fg_release_sig::KDF_OPSLIMIT_MIN,
            fg_release_sig::KDF_MEMLIMIT_MIN,
        )
        .unwrap();
    fs::write(&key_file, encrypted).unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&password_file, format!("{password}\r\n")).unwrap();
    fs::set_permissions(&password_file, fs::Permissions::from_mode(0o640)).unwrap();
    let manifest = format!("{}  signed.tar.gz\n", sha256_bytes(b"signed artifact"));
    fs::write(&checksums, &manifest).unwrap();

    let sign = || {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["sign", "sign", "--checksums"])
            .arg(&checksums)
            .arg("--key")
            .arg(&key_file)
            .arg("--password-file")
            .arg(&password_file)
            .args(["--trusted-comment", "test release"])
            .output()
            .unwrap()
    };
    let denied = sign();
    assert!(!denied.status.success());
    let denied_error = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_error.contains("no group or other permissions"));
    assert!(!denied_error.contains(password));
    assert!(!signature.exists());

    fs::set_permissions(&password_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&checksums, b"invalid checksums").unwrap();
    assert!(!sign().status.success());
    assert!(!signature.exists());
    fs::write(&checksums, &manifest).unwrap();

    let signed = sign();
    assert!(signed.status.success(), "{signed:?}");
    let signature_bytes = fs::read(&signature).unwrap();
    let public_key = key.public_key().to_pub_file("test release key");
    let key_id =
        fg_release_sig::verify(&[&public_key], manifest.as_bytes(), &signature_bytes).unwrap();
    assert_eq!(key_id, key.key_id().to_string());
    assert!(!sign().status.success());
    assert_eq!(fs::read(&signature).unwrap(), signature_bytes);

    let key_before = fs::read(&key_file).unwrap();
    let refused_keygen = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["sign", "keygen", "--dir"])
        .arg(directory.path())
        .arg("--password-file")
        .arg(password_file)
        .output()
        .unwrap();
    assert!(!refused_keygen.status.success());
    assert!(String::from_utf8_lossy(&refused_keygen.stderr).contains("already exists"));
    assert_eq!(fs::read(&key_file).unwrap(), key_before);
    assert!(!directory.path().join("fgate.pub").exists());
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[test]
fn signed_bundle_requires_the_independent_public_key_and_publishes_both_files() -> anyhow::Result<()>
{
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let output = root.join("signed");
    let key_path = root.join("fixture.key");
    let password_path = root.join("password-file");
    let public_path = root.join("trusted.pub");
    let first = root.join("a.tar.gz");
    let second = root.join("b.ipk");
    let link = root.join("link.ipk");
    let password = "offline-fixture-only-password";
    let key = SecretKey::generate()?;
    // Matching IDs alone cannot authorize a different signing key.
    let wrong_key = SecretKey::from_seed(key.key_id(), [9; 32]);
    fs::write(
        &key_path,
        key.encode_encrypted(
            password,
            fg_release_sig::KDF_OPSLIMIT_MIN,
            fg_release_sig::KDF_MEMLIMIT_MIN,
        )?,
    )?;
    fs::write(&password_path, format!("{password}\n"))?;
    for path in [&key_path, &password_path] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    fs::write(
        &public_path,
        wrong_key.public_key().to_pub_file("wrong key"),
    )?;
    fs::write(&first, b"first artifact")?;
    fs::write(&second, b"second artifact")?;
    symlink(&second, &link)?;

    let run = |artifacts: &[&Path]| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["sign", "bundle", "--out-dir"])
            .arg(&output)
            .arg("--key")
            .arg(&key_path)
            .arg("--password-file")
            .arg(&password_path)
            .arg("--public-key")
            .arg(&public_path)
            .args(["--trusted-comment", "offline test release", "--artifacts"])
            .args(artifacts)
            .output()
    };
    let mismatched = run(&[&second, &first])?;
    assert!(!mismatched.status.success());
    assert!(mismatched.stdout.is_empty());
    let error = String::from_utf8(mismatched.stderr)?;
    assert!(error.contains("verify release checksum signature"));
    assert!(!error.contains(password));
    assert!(!output.exists());
    fs::write(&public_path, key.public_key().to_pub_file("trusted key"))?;

    let untrusted_path = run(&[&first, &link])?;
    assert!(!untrusted_path.status.success());
    assert!(String::from_utf8(untrusted_path.stderr)?.contains("artifact must be a regular file"));
    assert!(!output.exists());

    let published = run(&[&second, &first])?;
    assert!(published.status.success(), "{published:?}");
    assert_eq!(fs::read_dir(&output)?.count(), 2);
    let checksums = output.join("checksums.txt");
    let signature = output.join(fg_release_sig::SIGNATURE_FILE);
    let manifest = fs::read_to_string(&checksums)?;
    let signature_bytes = fs::read(&signature)?;
    assert_eq!(
        manifest,
        format!(
            "{}  a.tar.gz\n{}  b.ipk\n",
            sha256_bytes(b"first artifact"),
            sha256_bytes(b"second artifact")
        )
    );

    assert!(!run(&[&first, &second])?.status.success());
    assert_eq!(fs::read_to_string(&checksums)?, manifest);
    assert_eq!(fs::read(&signature)?, signature_bytes);
    fs::remove_file(&key_path)?;
    fs::remove_file(&password_path)?;

    let verify = || {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["sign", "verify-all", "--public-key"])
            .arg(&public_path)
            .arg("--signature")
            .arg(&signature)
            .arg("--checksums")
            .arg(&checksums)
            .arg("--artifacts")
            .args([&first, &second])
            .output()
    };
    let verified = verify()?;
    assert!(verified.status.success(), "{verified:?}");
    fs::write(&second, b"changed artifact")?;
    let tampered = verify()?;
    assert!(!tampered.status.success());
    assert!(tampered.stdout.is_empty());
    assert!(String::from_utf8(tampered.stderr)?.contains("SHA-256 mismatch"));
    Ok(())
}

#[test]
fn verifies_explicit_artifact_against_signed_checksums() {
    let directory = tempfile::tempdir().unwrap();
    let checksums = directory.path().join("checksums.txt");
    let signature = directory.path().join("checksums.txt.minisig");
    let public_key = directory.path().join("fixture.pub");
    let artifact = directory.path().join("fgate_fixture.tar.gz");
    let contents = b"release artifact fixture";
    let digest = sha256_bytes(contents);
    let manifest = format!("{digest}  fgate_fixture.tar.gz\n");
    let key = SecretKey::from_seed(KeyId([1; 8]), [3; 32]);
    fs::write(&public_key, key.public_key().to_pub_file("test key")).unwrap();
    fs::write(&checksums, &manifest).unwrap();
    fs::write(
        &signature,
        key.sign(manifest.as_bytes(), "test signature", "test release")
            .unwrap(),
    )
    .unwrap();
    fs::write(&artifact, contents).unwrap();

    let run = |artifact: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["sign", "verify", "--public-key"])
            .arg(&public_key)
            .arg("--artifact")
            .arg(artifact)
            .arg("--signature")
            .arg(&signature)
            .arg("--checksums")
            .arg(&checksums)
            .output()
            .unwrap()
    };

    let verified = run(&artifact);
    assert!(verified.status.success(), "{verified:?}");
    let report = String::from_utf8(verified.stdout).unwrap();
    assert!(report.contains(&key.key_id().to_string()));
    assert!(report.contains(&digest));

    let missing = run(&directory.path().join("different.tar.gz"));
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing from the signed checksums"));

    fs::remove_file(&artifact).unwrap();
    fs::create_dir(&artifact).unwrap();
    let nonregular_artifact = run(&artifact);
    assert!(!nonregular_artifact.status.success());
    assert!(String::from_utf8_lossy(&nonregular_artifact.stderr).contains("not a regular file"));
    fs::remove_dir(&artifact).unwrap();

    fs::write(&artifact, b"altered artifact").unwrap();
    let altered = run(&artifact);
    assert!(!altered.status.success());
    assert!(String::from_utf8_lossy(&altered.stderr).contains("SHA-256 mismatch"));

    let altered_digest = sha256_bytes(b"altered artifact");
    fs::write(
        &checksums,
        format!("{altered_digest}  fgate_fixture.tar.gz\n"),
    )
    .unwrap();
    let unverified = run(&artifact);
    assert!(!unverified.status.success());
    assert!(
        String::from_utf8_lossy(&unverified.stderr).contains("verify release checksum signature")
    );

    fs::remove_file(&signature).unwrap();
    fs::create_dir(&signature).unwrap();
    let nonregular_signature = run(&artifact);
    assert!(!nonregular_signature.status.success());
    assert!(
        String::from_utf8_lossy(&nonregular_signature.stderr)
            .contains("input must be a regular file")
    );
}

#[test]
fn verifies_exact_set_of_signed_artifacts_without_partial_success() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let checksums = directory.path().join("checksums.txt");
    let signature = directory.path().join("checksums.txt.minisig");
    let public_key = directory.path().join("fixture.pub");
    let first = directory.path().join("first.tar.gz");
    let second = directory.path().join("second.fpk");
    let extra = directory.path().join("extra.tar.gz");
    let manifest = format!(
        "{}  first.tar.gz\n{}  second.fpk\n",
        sha256_bytes(b"first"),
        sha256_bytes(b"second")
    );
    let key = SecretKey::from_seed(KeyId([5; 8]), [6; 32]);
    fs::write(&public_key, key.public_key().to_pub_file("fixture key"))?;
    fs::write(&checksums, &manifest)?;
    fs::write(
        &signature,
        key.sign(manifest.as_bytes(), "fixture signature", "fixture release")?,
    )?;
    fs::write(&first, b"first")?;
    fs::write(&second, b"second")?;
    let run = |artifacts: &[&std::path::Path]| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["sign", "verify-all", "--public-key"])
            .arg(&public_key)
            .arg("--signature")
            .arg(&signature)
            .arg("--checksums")
            .arg(&checksums)
            .arg("--artifacts")
            .args(artifacts)
            .output()
    };
    let verified = run(&[&second, &first])?;
    assert!(verified.status.success(), "{verified:?}");
    assert_eq!(
        String::from_utf8(verified.stdout)?.trim(),
        format!(
            "Verified all 2 signed artifacts (minisign key {})",
            key.key_id()
        )
    );

    for (artifacts, message) in [
        (
            vec![first.as_path()],
            "signed artifact `second.fpk` was not supplied",
        ),
        (
            vec![&first, &second, &extra],
            "artifact `extra.tar.gz` is missing",
        ),
        (
            vec![&first, &first],
            "first.tar.gz` was specified more than once",
        ),
        (Vec::new(), "--artifacts requires at least one file"),
    ] {
        let output = run(&artifacts)?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains(message), "{error}");
    }

    fs::write(&second, b"changed")?;
    let mismatched = run(&[&first, &second])?;
    assert!(!mismatched.status.success());
    assert!(mismatched.stdout.is_empty());
    assert!(String::from_utf8(mismatched.stderr)?.contains("SHA-256 mismatch"));

    #[cfg(unix)]
    {
        let backing_file = directory.path().join("backing");
        fs::write(&backing_file, b"second")?;
        fs::remove_file(&second)?;
        std::os::unix::fs::symlink(backing_file, &second)?;
        let symlink = run(&[&first, &second])?;
        assert!(!symlink.status.success());
        assert!(symlink.stdout.is_empty());
        assert!(String::from_utf8(symlink.stderr)?.contains("not a regular file"));
    }

    fs::write(&checksums, format!("{manifest}\n"))?;
    let invalid_signature = run(&[&first, &second])?;
    assert!(!invalid_signature.status.success());
    assert!(invalid_signature.stdout.is_empty());
    assert!(
        String::from_utf8(invalid_signature.stderr)?.contains("verify release checksum signature")
    );

    let unsafe_manifest = format!("{}  AUX.fpk\n", sha256_bytes(b"input"));
    fs::write(&checksums, &unsafe_manifest)?;
    fs::write(
        &signature,
        key.sign(
            unsafe_manifest.as_bytes(),
            "fixture signature",
            "fixture release",
        )?,
    )?;
    let unsafe_name = run(&[&first])?;
    assert!(!unsafe_name.status.success());
    assert!(unsafe_name.stdout.is_empty());
    assert!(String::from_utf8(unsafe_name.stderr)?.contains("reserved device"));
    Ok(())
}
