//! Local-only preparation for the directory-mode Samba supervisor.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::io::AsyncWriteExt;

use crate::{
    shares::ShareSpec,
    smbconf::{render_bundle, write_bundle},
    validate::EffectiveAccount,
    {Settings, limits},
};

const PASSWORD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_USERS: usize = 64;
const MAX_SHARES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 4096;

pub(crate) fn trusted_executable(path: &Path, config_dir: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "configured Samba binary path must be absolute"
    );
    let canonical = path
        .canonicalize()
        .context("resolve configured Samba binary")?;
    ensure!(
        canonical.is_file(),
        "configured Samba binary must be a regular file"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let owner = config_dir.metadata()?.uid();
        for component in canonical.ancestors() {
            let metadata = component.metadata()?;
            let mode = metadata.mode();
            let sticky_dir = metadata.is_dir() && mode & 0o1000 != 0;
            ensure!(
                (metadata.uid() == 0 || metadata.uid() == owner)
                    && (mode & 0o022 == 0 || sticky_dir)
                    && (!metadata.is_file() || (mode & 0o111 != 0 && mode & 0o6000 == 0)),
                "configured Samba binary path is not trusted"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = config_dir;

    Ok(canonical)
}

pub(crate) fn prepare_bundle(
    settings: &Settings,
    accounts: &[EffectiveAccount],
    shares: &mut [ShareSpec],
    data_dir: &Path,
) -> Result<(PathBuf, Vec<Arc<Path>>)> {
    ensure!(
        accounts.len() <= MAX_USERS && shares.len() <= MAX_SHARES,
        "managed SMB exceeds its user or share limit"
    );
    ensure!(
        accounts.iter().all(|account| {
            !account.name.starts_with('-')
                && account.password != limits::SECRET_MASK
                && account.password.len() <= MAX_PASSWORD_BYTES
        }),
        "managed SMB requires valid account names and stored passwords"
    );
    let roots = shares
        .iter_mut()
        .map(|share| {
            let path = share
                .path
                .canonicalize()
                .context("resolve Samba share root")?;
            ensure!(path.is_dir(), "Samba share root is not a directory");
            ensure!(
                !path.to_string_lossy().contains('%'),
                "Samba share paths cannot contain substitution markers"
            );
            let root = fg_core::fsperm::publish_static_root(&path)
                .context("Samba share overlaps protected configuration")?;
            share.path = path;
            share.follow_symlinks = false;
            Ok(root)
        })
        .collect::<Result<Vec<_>>>()?;

    for sub in [
        "", "private", "lock", "state", "cache", "run", "ncalrpc", "users",
    ] {
        match fs::symlink_metadata(data_dir.join(sub)) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "Samba state path must be a real directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect Samba state directory"),
        }
    }
    match fs::symlink_metadata(data_dir.join("private/passdb.tdb")) {
        Ok(metadata) => ensure!(metadata.is_file(), "Samba passdb must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect Samba passdb"),
    }

    let bundle = render_bundle(settings, shares, data_dir, limits::DEFAULT_WORKGROUP)
        .context("render smb.conf")?;
    let path = write_bundle(data_dir, &bundle)?;
    Ok((path, roots))
}

pub(crate) async fn sync_password(
    helper: &Path,
    username: &str,
    password: &str,
    conf_path: &Path,
) -> Result<()> {
    use std::process::Stdio;

    let result = tokio::time::timeout(PASSWORD_TIMEOUT, async {
        let mut child = tokio::process::Command::new(helper)
            .arg("-c")
            .arg(conf_path)
            .args(["-s", "-a", username])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("start configured smbpasswd")?;
        let mut stdin = child.stdin.take().context("open smbpasswd input")?;
        for _ in 0..2 {
            stdin.write_all(password.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
        }
        drop(stdin);
        let status = child.wait().await.context("wait for smbpasswd")?;
        ensure!(status.success(), "configured smbpasswd rejected an account");
        Ok::<_, anyhow::Error>(())
    })
    .await;
    result.context("configured smbpasswd timed out")?
}
