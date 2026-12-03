use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use crate::{install::verify::parse_digest, resolve::trusted_executable};

#[cfg(unix)]
const MAX_BYTES: u64 = 128 * 1024 * 1024;

/// A private copy retained for the lifetime of a checksum-pinned supervisor.
#[derive(Debug)]
pub struct PinnedExecutable {
    path: PathBuf,
    _directory: tempfile::TempDir,
}

impl PinnedExecutable {
    /// Verifies an explicit trusted executable and creates a private copy on Unix.
    pub fn prepare(
        configured: &Path,
        config_dir: &Path,
        program: &str,
        digest: &str,
    ) -> Result<Self> {
        let executable =
            trusted_executable(configured, config_dir).context("validate managed programPath")?;
        let expected = parse_digest(digest)
            .filter(|_| digest.len() == 64)
            .context("managed programSha256 must be 64 hexadecimal characters")?;
        Self::snapshot(configured, &executable, config_dir, program, expected)
    }

    /// Absolute executable path to use for initial launch and every restart.
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    fn snapshot(
        configured: &Path,
        executable: &Path,
        config_dir: &Path,
        program: &str,
        expected: [u8; 32],
    ) -> Result<Self> {
        use std::{
            fs,
            io::Read as _,
            os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
        };

        use anyhow::ensure;
        use rustix::fs::{Mode, OFlags};

        ensure!(
            !program.is_empty()
                && program
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "invalid private program filename"
        );
        let entry = fs::symlink_metadata(configured).context("inspect pinned programPath")?;
        ensure!(
            entry.is_file(),
            "managed programSha256 requires a regular programPath without a symlink"
        );
        let source = fs::File::from(
            rustix::fs::open(
                executable,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .context("open pinned program")?,
        );
        let metadata = source.metadata().context("inspect pinned program")?;
        ensure!(
            entry.dev() == metadata.dev() && entry.ino() == metadata.ino(),
            "managed pinned program changed while opening"
        );
        ensure!(
            metadata.is_file() && (1..=MAX_BYTES).contains(&metadata.len()),
            "managed pinned program must be a nonempty regular file of at most 128 MiB"
        );

        let directory = tempfile::Builder::new()
            .prefix(&format!(".{program}-program-"))
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(config_dir)
            .context("create private program directory")?;
        let path = directory.path().join(program);
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .context("create private program snapshot")?;
        let copied = std::io::copy(&mut source.take(MAX_BYTES + 1), &mut output)
            .context("copy pinned program")?;
        ensure!(
            copied == metadata.len(),
            "managed pinned program size changed while copying"
        );
        output
            .set_permissions(fs::Permissions::from_mode(0o500))
            .context("secure program snapshot")?;
        drop(output);
        let resolved =
            trusted_executable(&path, config_dir).context("validate private program path")?;
        ensure!(resolved == path, "private program path changed");
        let actual = crate::install::verify::sha256_file(&path).context("hash program snapshot")?;
        ensure!(
            actual == expected,
            "managed program SHA-256 does not match programSha256"
        );
        Ok(Self {
            path,
            _directory: directory,
        })
    }

    #[cfg(not(unix))]
    fn snapshot(
        _configured: &Path,
        _executable: &Path,
        _config_dir: &Path,
        _program: &str,
        _expected: [u8; 32],
    ) -> Result<Self> {
        anyhow::bail!("managed programSha256 requires Unix")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt as _, symlink},
    };

    use super::*;
    use crate::install::verify::sha256_file;

    #[test]
    fn snapshot_rejects_untrusted_programs_and_cleans_up_on_failure() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = directory.path().canonicalize()?;
        let source = parent.join("source");
        let alias = parent.join("alias");
        fs::write(&source, b"original")?;
        symlink(&source, &alias)?;
        let digest = sha256_file(&source)?;
        let snapshot = |path: &Path, executable: &Path, digest| {
            PinnedExecutable::snapshot(path, executable, &parent, "fixture", digest)
                .unwrap_err()
                .to_string()
        };
        assert!(snapshot(&alias, &source, digest).contains("without a symlink"));
        assert!(snapshot(&source, &source, [0; 32]).contains("does not match programSha256"));
        assert!(snapshot(&parent, &parent, digest).contains("regular programPath"));
        let file = fs::File::create(&source)?;
        for len in [0, MAX_BYTES + 1] {
            file.set_len(len)?;
            assert!(snapshot(&source, &source, digest).contains("at most 128 MiB"));
        }
        assert_eq!(fs::read_dir(&parent)?.count(), 2);
        Ok(())
    }

    #[test]
    fn snapshot_rejects_a_writable_config_ancestor() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = directory.path().canonicalize()?;
        let shared = parent.join("shared");
        fs::create_dir(&shared)?;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777))?;
        let store = fg_config::ConfigStore::open(&shared.join("store"))?;
        let source = parent.join("source");
        fs::write(&source, b"original")?;
        let error = PinnedExecutable::snapshot(
            &source,
            &source,
            store.dir(),
            "fixture",
            sha256_file(&source)?,
        )
        .unwrap_err();
        assert!(error.to_string().contains("validate private program path"));
        assert_eq!(fs::read_dir(store.dir())?.count(), 0);
        Ok(())
    }
}
