use std::{
    fs::{File, Metadata},
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::Args;
use fg_admin::update::{MAX_CHECKSUMS_BODY, MAX_SIGNATURE_BODY};

#[derive(Args)]
pub(super) struct VerifyReleaseArgs {
    /// The local release artifact to verify.
    artifact: PathBuf,
    /// Signed checksums.txt file.
    #[arg(long)]
    checksums: PathBuf,
    /// Detached Minisign signature of the checksum file.
    #[arg(long)]
    signature: PathBuf,
    /// Independently trusted public key file. Defaults to the build's trusted keys.
    #[arg(long, value_name = "FILE")]
    public_key: Option<PathBuf>,
}

pub(super) fn run(args: VerifyReleaseArgs) -> Result<()> {
    let name = args
        .artifact
        .file_name()
        .and_then(|name| name.to_str())
        .context("release artifact filename must be UTF-8")?;
    fg_release_sig::artifact_name_key(name)?;
    let checksums = read_metadata(&args.checksums, MAX_CHECKSUMS_BODY)?;
    let signature = read_metadata(&args.signature, MAX_SIGNATURE_BODY)?;
    let explicit_key = args
        .public_key
        .as_deref()
        .map(|path| {
            String::from_utf8(read_metadata(path, 4 << 10)?)
                .context("public key is not valid UTF-8")
        })
        .transpose()?;
    let keys = match explicit_key.as_deref() {
        Some(key) => vec![key],
        None => fg_release_sig::trusted_keys(),
    };
    let (key_id, entries) = fg_release_sig::verify_manifest(&keys, &checksums, &signature)?;
    let entry = entries
        .into_iter()
        .find(|entry| entry.filename == name)
        .with_context(|| format!("artifact {name:?} is missing from the signed checksums"))?;
    let digest = read_regular(&args.artifact, |file, size| {
        let limit = size
            .checked_add(1)
            .context("release artifact size is out of range")?;
        let mut bounded = file.take(limit);
        let digest = fg_release_sig::sha256_reader(&mut bounded)?;
        ensure!(
            bounded.limit() == 1,
            "release artifact length changed while reading"
        );
        Ok(digest)
    })?;
    ensure!(
        digest == entry.sha256,
        "SHA-256 mismatch for artifact {name:?}"
    );
    println!("Verified {name:?} (minisign key {key_id}, SHA-256 {digest})");
    Ok(())
}

fn read_metadata(path: &Path, limit: u64) -> Result<Vec<u8>> {
    read_regular(path, |file, size| {
        ensure!(size <= limit, "release metadata exceeds {limit} bytes");
        let mut bytes = Vec::with_capacity(size as usize);
        file.take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == size,
            "release metadata length changed while reading"
        );
        Ok(bytes)
    })
}

fn read_regular<T>(path: &Path, read: impl FnOnce(&mut File, u64) -> Result<T>) -> Result<T> {
    let initial = path
        .symlink_metadata()
        .with_context(|| format!("inspect {}", path.display()))?;
    ensure!(
        initial.is_file(),
        "{} is not a regular file",
        path.display()
    );
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{self, Mode, OFlags};
        File::from(
            fs::open(
                path,
                OFlags::RDONLY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC
                    | OFlags::NOCTTY,
                Mode::empty(),
            )
            .with_context(|| format!("open {}", path.display()))?,
        )
    };
    #[cfg(not(unix))]
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    ensure!(
        same_revision(&initial, &file.metadata()?),
        "{} changed while opening",
        path.display()
    );
    let result =
        read(&mut file, initial.len()).with_context(|| format!("read {}", path.display()))?;
    ensure!(
        same_revision(&initial, &file.metadata()?)
            && same_revision(&initial, &path.symlink_metadata()?),
        "{} changed during verification",
        path.display()
    );
    Ok(result)
}

fn same_revision(before: &Metadata, after: &Metadata) -> bool {
    let same = after.is_file()
        && before.len() == after.len()
        && before.modified().ok() == after.modified().ok();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        same && (
            before.dev(),
            before.ino(),
            before.ctime(),
            before.ctime_nsec(),
        ) == (after.dev(), after.ino(), after.ctime(), after.ctime_nsec())
    }
    #[cfg(not(unix))]
    same
}
