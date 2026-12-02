use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use fg_core::fsperm::overlap;

use super::model::{Deploy, DeployKind, FileConfig};
use crate::cert_deploy::{checked_directory, valid_file_pair};

/// Validate the local targets selected for startup from the saved configuration.
pub(crate) async fn preflight_local(
    config: &FileConfig,
    config_dir: &Path,
    static_roots: &[&Path],
) -> Result<bool> {
    let mut directories = Vec::new();
    for (cert_index, cert) in config.certs.iter().enumerate() {
        if !cert.enable {
            continue;
        }
        for (index, target) in cert.deploys.iter().enumerate() {
            let legacy_placeholder = target.kind.is_none()
                && target.dir.is_empty()
                && target.cert_name.is_empty()
                && target.key_name.is_empty();
            if !target.enable || legacy_placeholder {
                continue;
            }
            let directory = preflight_target(target, config_dir, static_roots, &directories)
                .await
                .with_context(|| format!("ssl.json certs[{cert_index}].deploys[{index}]"))?;
            directories.push(directory);
        }
    }
    Ok(!directories.is_empty())
}

async fn preflight_target(
    target: &Deploy,
    config_dir: &Path,
    static_roots: &[&Path],
    approved: &[PathBuf],
) -> Result<PathBuf> {
    ensure!(
        target.kind == Some(DeployKind::Local),
        "local deployment requires type = local"
    );
    let path = Path::new(&target.dir);
    ensure!(path.is_absolute(), "local deployment dir must be absolute");
    ensure!(
        (target.cert_name.is_empty() && target.key_name.is_empty())
            || valid_file_pair(&target.cert_name, &target.key_name),
        "local deployment certName and keyName must be distinct simple names and supplied together"
    );
    let path = checked_directory(path).await?;
    ensure!(
        !overlap(&path, config_dir),
        "local deployment directory overlaps the configuration directory"
    );
    ensure!(
        !static_roots.iter().any(|root| overlap(&path, root)),
        "local deployment directory overlaps a configured static site"
    );
    ensure!(
        !approved.iter().any(|old| overlap(&path, old)),
        "local deployment directories must be separate"
    );
    Ok(path)
}
