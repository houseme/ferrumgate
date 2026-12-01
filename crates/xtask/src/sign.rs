//! Local release checksum, signing, and verification commands.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
use fg_release_sig::SIGNATURE_FILE;
use fg_release_sig::{ChecksumEntry, SecretKey, artifact_name_key};

use crate::package::tools::{sha256_file, verify_file_sha256};

#[cfg(unix)]
mod directory;

const USAGE: &str = "cargo run -p xtask -- sign <command>\n\
    keygen --dir <dir> --password-file <file>\n\
    checksums --output <file> <artifact>...\n\
    sign --checksums <file> --key <file> --password-file <file> --trusted-comment <text>\n\
    bundle --out-dir <dir> --key <file> --password-file <file> --public-key <file> --trusted-comment <text> --artifacts <file>...\n\
    verify --checksums <file> --signature <file> --public-key <file> --artifact <file>\n\
    verify-all --checksums <file> --signature <file> --public-key <file> --artifacts <file>...\n\
    verify-dir --dir <flat-release-dir> --public-key <file> (Unix)";
// Use the same checksum and signature limits as the online upgrade path.
const MAX_CHECKSUMS: u64 = 1 << 20;
const MAX_SIGNATURE: u64 = 64 << 10;
const MAX_PUBLIC_KEY: u64 = 4 << 10;

pub(super) fn run(args: &[String]) -> Result<()> {
    match args {
        [] => println!("Usage: {USAGE}"),
        [help] | [_, help] if matches!(help.as_str(), "--help" | "-h") => {
            println!("Usage: {USAGE}");
        }
        [command, flags @ ..] => match command.as_str() {
            "keygen" => keygen(flags)?,
            "checksums" => checksums(flags)?,
            "sign" => sign(flags)?,
            "bundle" => bundle(flags)?,
            "verify" => verify(flags)?,
            "verify-all" => verify_all(flags)?,
            #[cfg(unix)]
            "verify-dir" => directory::verify(flags)?,
            #[cfg(not(unix))]
            "verify-dir" => bail!("release directory verification requires a Unix host"),
            _ => bail!("unknown sign subcommand; usage: {USAGE}"),
        },
    }
    Ok(())
}

fn options<'a, const N: usize>(args: &'a [String], names: [&str; N]) -> Result<[&'a str; N]> {
    let mut values = [""; N];
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let index = names
            .iter()
            .position(|name| *name == flag)
            .context("unknown option")?;
        ensure!(values[index].is_empty(), "duplicate option `{flag}`");
        values[index] = args
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))
            .with_context(|| format!("missing value for `{flag}`"))?;
    }
    for (name, value) in names.into_iter().zip(values) {
        ensure!(!value.is_empty(), "{name} is required");
    }
    Ok(values)
}

fn keygen(args: &[String]) -> Result<()> {
    let [dir, password_file] = options(args, ["--dir", "--password-file"])?;
    let password = read_private_file(Path::new(password_file), "password file")?;
    let password = parse_password(&password)?;
    let dir = Path::new(dir);
    let secret = dir.join("fgate.key");
    let public = dir.join("fgate.pub");
    require_new_file(&secret)?;
    require_new_file(&public)?;

    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let staged = tempfile::tempdir_in(dir).context("stage release key pair")?;
    let key_id = fg_release_sig::keygen_to_dir(staged.path(), password)?;
    fs::hard_link(staged.path().join("fgate.key"), &secret)
        .context("install release private key without overwriting")?;
    if let Err(error) = fs::hard_link(staged.path().join("fgate.pub"), &public) {
        fs::remove_file(&secret).context("remove incomplete release key pair")?;
        return Err(error).context("install release public key without overwriting");
    }
    println!("Generated release key {key_id} in {}", dir.display());
    Ok(())
}

fn checksums(args: &[String]) -> Result<()> {
    let [flag, output, artifacts @ ..] = args else {
        bail!("expected `checksums --output <file> <artifact>...`");
    };
    ensure!(
        flag == "--output" && !artifacts.is_empty(),
        "expected `checksums --output <file> <artifact>...`"
    );
    let output = Path::new(output);
    require_new_file(output)?;
    let manifest = generate_checksums(artifacts)?;
    write_new_file(output, manifest.as_bytes())
}

fn generate_checksums(artifacts: &[String]) -> Result<String> {
    let mut seen = HashSet::new();
    let mut manifest_bytes = 0;
    let mut paths: Vec<_> = artifacts
        .iter()
        .map(|argument| {
            let path = Path::new(argument);
            let filename = artifact_filename(path)?;
            ensure!(
                seen.insert(artifact_name_key(filename)?),
                "duplicate artifact `{filename}`"
            );
            manifest_bytes += 64 + 2 + filename.len() as u64 + 1;
            ensure!(
                manifest_bytes <= MAX_CHECKSUMS,
                "checksum file exceeds {MAX_CHECKSUMS} bytes"
            );
            Ok((filename, path))
        })
        .collect::<Result<_>>()?;
    paths.sort_unstable_by_key(|(filename, _)| *filename);
    let mut candidate = String::with_capacity(manifest_bytes as usize);
    for (filename, path) in paths {
        ensure!(
            fs::metadata(path)?.is_file(),
            "artifact `{filename}` is not a regular file"
        );
        let hash = sha256_file(path)?;
        use std::fmt::Write as _;
        writeln!(candidate, "{hash}  {filename}")?;
    }
    Ok(candidate)
}

fn sign(args: &[String]) -> Result<()> {
    let [checksums, secret, password_file, comment] = options(
        args,
        [
            "--checksums",
            "--key",
            "--password-file",
            "--trusted-comment",
        ],
    )?;
    let output = format!("{checksums}.minisig");
    let output = Path::new(&output);
    require_new_file(output)?;
    let checksums = read_metadata(Path::new(checksums), MAX_CHECKSUMS)?;
    let manifest = std::str::from_utf8(&checksums).context("checksum file is not valid UTF-8")?;
    fg_release_sig::verify_checksums_file(manifest)?;

    let key = load_signing_key(secret, password_file)?;
    let candidate = sign_checksums(&key, &checksums, comment)?;
    let public_key = key.public_key().to_pub_file("");
    let key_id = fg_release_sig::verify(&[&public_key], &checksums, &candidate)?;
    write_new_file(output, &candidate)?;
    println!("Wrote {} with minisign key {key_id}", output.display());
    Ok(())
}

fn load_signing_key(secret: &str, password_file: &str) -> Result<SecretKey> {
    let password = read_private_file(Path::new(password_file), "password file")?;
    let password = parse_password(&password)?;
    let secret = read_private_file(Path::new(secret), "private key file")?;
    let secret = std::str::from_utf8(&secret).context("private key file is not valid UTF-8")?;
    SecretKey::parse(secret, password).context("open release private key")
}

fn sign_checksums(key: &SecretKey, checksums: &[u8], comment: &str) -> Result<Vec<u8>> {
    let candidate = key.sign(checksums, "FerrumGate release signature", comment)?;
    ensure!(
        candidate.len() as u64 <= MAX_SIGNATURE,
        "signature exceeds {MAX_SIGNATURE} bytes"
    );
    Ok(candidate)
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn bundle(args: &[String]) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    let (flags, artifacts) = artifact_options(args)?;
    let [output, secret, password_file, public_key, comment] = options(
        flags,
        [
            "--out-dir",
            "--key",
            "--password-file",
            "--public-key",
            "--trusted-comment",
        ],
    )?;
    let output = Path::new(output);
    require_new_file(output)?;

    for artifact in artifacts.iter().map(Path::new) {
        ensure!(
            artifact.symlink_metadata()?.is_file(),
            "artifact must be a regular file: {}",
            artifact.display()
        );
    }
    let checksums = generate_checksums(artifacts)?;
    let key = load_signing_key(secret, password_file)?;
    let signature = sign_checksums(&key, checksums.as_bytes(), comment)?;
    let (key_id, entries) =
        verify_manifest_bytes(Path::new(public_key), checksums.as_bytes(), &signature)?;
    verify_artifacts(&entries, artifacts)?;

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staged = tempfile::tempdir_in(parent).context("stage signed release manifest")?;
    write_new_file(&staged.path().join("checksums.txt"), checksums.as_bytes())?;
    write_new_file(&staged.path().join(SIGNATURE_FILE), &signature)?;
    renameat_with(CWD, staged.path(), CWD, output, RenameFlags::NOREPLACE).with_context(|| {
        format!(
            "publish signed release manifest to {} without overwriting",
            output.display()
        )
    })?;
    println!(
        "Verified and wrote checksums for {} artifacts (minisign key {key_id}) in {}",
        entries.len(),
        output.display()
    );
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn bundle(_args: &[String]) -> Result<()> {
    bail!("preparing a signed release bundle requires Linux or macOS")
}

fn verify(args: &[String]) -> Result<()> {
    let [checksums, signature, public_key, artifact] = options(
        args,
        ["--checksums", "--signature", "--public-key", "--artifact"],
    )?
    .map(Path::new);
    let (key_id, entries) = verify_manifest(checksums, signature, public_key)?;
    let filename = artifact_filename(artifact)?;
    let entry = entries
        .iter()
        .find(|entry| entry.filename == filename)
        .with_context(|| format!("artifact `{filename}` is missing from the signed checksums"))?;

    ensure!(
        fs::metadata(artifact)?.is_file(),
        "artifact `{filename}` is not a regular file"
    );
    verify_file_sha256(artifact, &entry.sha256)?;
    println!(
        "Verified `{filename}` (minisign key {key_id}, SHA-256 {})",
        entry.sha256
    );
    Ok(())
}

fn verify_all(args: &[String]) -> Result<()> {
    let (flags, artifacts) = artifact_options(args)?;
    let [checksums, signature, public_key] =
        options(flags, ["--checksums", "--signature", "--public-key"])?.map(Path::new);
    let (key_id, entries) = verify_manifest(checksums, signature, public_key)?;
    verify_artifacts(&entries, artifacts)?;
    println!(
        "Verified all {} signed artifacts (minisign key {key_id})",
        entries.len()
    );
    Ok(())
}

fn artifact_options(args: &[String]) -> Result<(&[String], &[String])> {
    let artifacts_start = args
        .iter()
        .position(|argument| argument == "--artifacts")
        .context("--artifacts is required")?;
    let artifacts = &args[artifacts_start + 1..];
    ensure!(
        !artifacts.is_empty(),
        "--artifacts requires at least one file"
    );
    Ok((&args[..artifacts_start], artifacts))
}

fn verify_artifacts(entries: &[ChecksumEntry], artifacts: &[String]) -> Result<()> {
    let mut signed: HashMap<_, _> = entries
        .iter()
        .map(|entry| (entry.filename.as_str(), None))
        .collect();
    for artifact in artifacts.iter().map(Path::new) {
        let filename = artifact_filename(artifact)?;
        let supplied = signed.get_mut(filename).with_context(|| {
            format!("artifact `{filename}` is missing from the signed checksums")
        })?;
        ensure!(
            supplied.replace(artifact).is_none(),
            "artifact `{filename}` was specified more than once"
        );
    }
    let artifact_paths = entries
        .iter()
        .map(|entry| {
            signed[entry.filename.as_str()]
                .with_context(|| format!("signed artifact `{}` was not supplied", entry.filename))
        })
        .collect::<Result<Vec<_>>>()?;
    for (entry, artifact) in entries.iter().zip(artifact_paths) {
        let metadata = fs::symlink_metadata(artifact)
            .with_context(|| format!("inspect artifact `{}`", entry.filename))?;
        ensure!(
            metadata.is_file(),
            "artifact `{}` is not a regular file",
            entry.filename
        );
        verify_file_sha256(artifact, &entry.sha256)?;
    }
    Ok(())
}

fn verify_manifest(
    checksums: &Path,
    signature: &Path,
    public_key: &Path,
) -> Result<(String, Vec<ChecksumEntry>)> {
    let checksums = read_metadata(checksums, MAX_CHECKSUMS)?;
    let signature = read_metadata(signature, MAX_SIGNATURE)?;
    verify_manifest_bytes(public_key, &checksums, &signature)
}

fn verify_manifest_bytes(
    public_key: &Path,
    checksums: &[u8],
    signature: &[u8],
) -> Result<(String, Vec<ChecksumEntry>)> {
    let key = read_metadata(public_key, MAX_PUBLIC_KEY)?;
    let key = std::str::from_utf8(&key).context("public key is not valid UTF-8")?;
    let key_id = fg_release_sig::verify(&[key], checksums, signature)
        .context("verify release checksum signature")?;

    let checksums = std::str::from_utf8(checksums).context("checksum file is not valid UTF-8")?;
    Ok((key_id, fg_release_sig::verify_checksums_file(checksums)?))
}

fn artifact_filename(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .context("artifact path must have a UTF-8 filename")
}

fn read_metadata(path: &Path, limit: u64) -> Result<Vec<u8>> {
    open_regular_file(path)
        .and_then(|(file, _)| read_bounded(file, limit))
        .with_context(|| format!("read {}", path.display()))
}

fn open_regular_file(path: &Path) -> Result<(File, fs::Metadata)> {
    ensure!(
        fs::metadata(path)?.is_file(),
        "input must be a regular file"
    );
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "input must be a regular file");
    Ok((file, metadata))
}

fn read_bounded(file: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= limit, "input exceeds {limit} bytes");
    Ok(data)
}

#[cfg(unix)]
fn read_private_file(path: &Path, label: &str) -> Result<Vec<u8>> {
    use std::os::unix::fs::PermissionsExt;

    let (file, metadata) = open_regular_file(path).with_context(|| format!("open {label}"))?;
    ensure!(
        metadata.permissions().mode() & 0o077 == 0,
        "{label} must have no group or other permissions"
    );
    read_bounded(file, 4 << 10).with_context(|| format!("read {label}"))
}

#[cfg(not(unix))]
fn read_private_file(_path: &Path, _label: &str) -> Result<Vec<u8>> {
    bail!("local release signing currently requires Unix private file permissions")
}

fn parse_password(bytes: &[u8]) -> Result<&str> {
    let password = std::str::from_utf8(bytes).context("password file is not valid UTF-8")?;
    let password = password.strip_suffix('\n').unwrap_or(password);
    let password = password.strip_suffix('\r').unwrap_or(password);
    ensure!(
        !password.is_empty() && !password.contains(['\n', '\r', '\0']),
        "password file must contain one non-empty line"
    );
    Ok(password)
}

fn require_new_file(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => bail!("{} already exists", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("stat {}", path.display())),
    }
}

fn write_new_file(path: &Path, contents: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(dir)?;
    staged.write_all(contents)?;
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(path)
        .with_context(|| format!("create {} without overwriting", path.display()))?;
    Ok(())
}
