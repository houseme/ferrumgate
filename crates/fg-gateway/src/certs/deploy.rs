use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use fg_core::fsperm::overlap;

use super::model::{Deploy, DeployKind, FileConfig};
use crate::cert_deploy::{DeployTarget, checked_directory, valid_file_pair};

/// Validate the local targets selected for startup from the saved configuration.
pub(crate) async fn preflight_local<'a>(
    config: &'a FileConfig,
    config_dir: &Path,
    static_roots: &[&Path],
) -> Result<Vec<(&'a str, DeployTarget)>> {
    let mut targets = Vec::new();
    for (cert_index, cert) in config.certs.iter().enumerate() {
        if !cert.enable {
            continue;
        }
        let mut active = 0;
        for (index, target) in cert.deploys.iter().enumerate() {
            let legacy_placeholder = target.kind.is_none()
                && target.dir.is_empty()
                && target.cert_name.is_empty()
                && target.key_name.is_empty();
            if !target.enable || legacy_placeholder {
                continue;
            }
            active += 1;
            ensure!(
                active <= crate::acme::MAX_DEPLOY_TARGETS,
                "each certificate supports up to {} active local deployment targets",
                crate::acme::MAX_DEPLOY_TARGETS
            );
            let directory = preflight_target(target, config_dir, static_roots, &targets)
                .await
                .with_context(|| format!("ssl.json certs[{cert_index}].deploys[{index}]"))?;
            targets.push((
                cert.key.as_str(),
                DeployTarget::from_directory(directory, target),
            ));
        }
    }
    Ok(targets)
}

async fn preflight_target(
    target: &Deploy,
    config_dir: &Path,
    static_roots: &[&Path],
    approved: &[(&str, DeployTarget)],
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
        !approved
            .iter()
            .any(|(_, old)| overlap(&path, &old.directory)),
        "local deployment directories must be separate"
    );
    Ok(path)
}
