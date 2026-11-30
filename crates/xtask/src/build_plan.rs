//! Offline WP-96 build options and previews from the module and packaging metadata.

use std::{io::Read, path::Path};

use anyhow::{Context, Result, anyhow, ensure};
use fg_release_sig::artifact_name_key;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{
    modules::{
        generate::render_modules_json,
        implemented_modules,
        manifest::Manifest,
        resolve::{ResolveOptions, Resolved, resolve, version_ok},
    },
    package::{
        fpk::{FpkPlatform, fpk_filename},
        openwrt::{convert_version, find_openwrt_arch, package_filenames},
        targets::{Kind, Target, local_asset_name, parse_targets},
        tools::sha256_bytes,
    },
};

const MAX_REQUEST_BYTES: u64 = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildRequest {
    #[serde(default, deserialize_with = "present")]
    modules: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    preset: Option<String>,
    #[serde(default, deserialize_with = "present")]
    lang: Option<String>,
    #[serde(default, deserialize_with = "present")]
    targets: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    version: Option<String>,
}

/// Explicit fields must use their type. An omitted field gets the resolver default.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Serialize)]
struct BuildPlan {
    #[serde(flatten)]
    selection: Resolved,
    locales: Vec<String>,
    targets: Vec<&'static Target>,
    /// Identity of an artifact request, including its release and target set.
    #[serde(rename = "artifactKey", skip_serializing_if = "Option::is_none")]
    artifact_key: Option<String>,
    /// Predicted filenames produced by the local tar packaging path.
    #[serde(rename = "tarArchives", skip_serializing_if = "Option::is_none")]
    tar_archives: Option<Vec<PlannedArtifact>>,
    /// Predicted filenames for selected local fnOS and OpenWrt installers.
    #[serde(skip_serializing_if = "Option::is_none")]
    installers: Option<Vec<PlannedArtifact>>,
}

#[derive(Serialize)]
struct PlannedArtifact {
    target: &'static str,
    filename: String,
}

impl BuildRequest {
    fn resolve(self, manifest: &Manifest, implemented: &[String]) -> Result<BuildPlan> {
        if let Some(version) = &self.version {
            ensure!(
                version_ok(version),
                "version must be a numeric release tag such as v1.2.3"
            );
        }
        if let Some(modules) = &self.modules {
            ensure!(
                modules.len() <= manifest.optional().count(),
                "too many module entries"
            );
            ensure!(
                modules.iter().all(|id| manifest.module(id).is_some()),
                "modules must contain individual manifest module IDs"
            );
        }
        if let Some(targets) = &self.targets {
            ensure!(
                !targets.is_empty() && targets.len() <= manifest.target.len(),
                "targets must select between one and the number of manifest targets"
            );
            ensure!(
                targets
                    .iter()
                    .all(|id| manifest.target_ids().any(|target| target == id)),
                "targets must contain individual manifest target IDs"
            );
        }
        if let Some(preset) = &self.preset {
            ensure!(manifest.preset(preset).is_some(), "unknown preset ID");
        }
        if let Some(lang) = &self.lang {
            ensure!(
                manifest.language(lang).is_some(),
                "unknown language tier ID"
            );
        }

        let target_spec = manifest
            .target_ids()
            .filter(|id| {
                self.targets
                    .as_ref()
                    .is_none_or(|selected| selected.iter().any(|target| *id == target))
            })
            .collect::<Vec<_>>()
            .join(",");
        let targets = parse_targets(&target_spec)?;
        let options = ResolveOptions {
            modules: self.modules.map(|modules| modules.join(",")),
            preset: self.preset,
            lang: self.lang,
            targets: Some(target_spec),
        };
        let selection = resolve(manifest, &options, implemented)?;
        let locales = manifest
            .language(&selection.lang)
            .context("resolved language is not in the manifest")?
            .locales
            .clone();
        let (artifact_key, tar_archives, installers) = if let Some(version) = self.version {
            let mut tar_archives = Vec::new();
            let mut installers = Vec::new();
            for target in &targets {
                let (filenames, artifacts) = match target.kind {
                    Kind::Tar => (
                        [
                            Some(local_asset_name(&version, &selection.profile, target.id)),
                            None,
                        ],
                        &mut tar_archives,
                    ),
                    Kind::Fpk => (
                        [
                            Some(fpk_filename(
                                &version,
                                FpkPlatform::from_target_id(target.id)?,
                            )),
                            None,
                        ],
                        &mut installers,
                    ),
                    Kind::Openwrt => {
                        let arch =
                            find_openwrt_arch(target.id).context("unknown OpenWrt target")?;
                        let files = package_filenames(&convert_version(&version)?, arch);
                        ([Some(files.ipk), Some(files.apk)], &mut installers)
                    }
                    Kind::Docker => continue,
                };
                for filename in filenames.into_iter().flatten() {
                    let portable = artifact_name_key(&filename);
                    if target.kind == Kind::Tar {
                        portable.context("invalid release archive name")?;
                    } else if portable.is_err() {
                        // Installer previews are additive. Keep existing plan and key
                        // output when the selected version cannot name an installer.
                        continue;
                    }
                    artifacts.push(PlannedArtifact {
                        target: target.id,
                        filename,
                    });
                }
            }
            let mut modules: Vec<_> = selection.included.iter().map(String::as_str).collect();
            let mut target_ids: Vec<_> = targets.iter().map(|target| target.id).collect();
            modules.sort_unstable();
            target_ids.sort_unstable();
            let material = format!(
                "version={version};lang={};modules={};targets={}",
                selection.lang,
                modules.join(","),
                target_ids.join(",")
            );
            (
                Some(sha256_bytes(material.as_bytes())),
                Some(tar_archives),
                Some(installers),
            )
        } else {
            (None, None, None)
        };
        Ok(BuildPlan {
            selection,
            locales,
            targets,
            artifact_key,
            tar_archives,
            installers,
        })
    }
}

fn build_options(root: &Path) -> Result<()> {
    let manifest = Manifest::load(&root.join("features.toml"))?;
    let mut catalog: Value = serde_json::from_str(&render_modules_json(&manifest)?)?;
    let options = catalog.as_object_mut().context("invalid module catalog")?;
    let target_spec = manifest.target_ids().collect::<Vec<_>>().join(",");
    options.remove("$comment");
    options.insert(
        "targets".into(),
        serde_json::to_value(parse_targets(&target_spec)?)?,
    );
    options.insert(
        "defaultLanguage".into(),
        serde_json::to_value(&manifest.default_language().id)?,
    );
    options.insert(
        "implementedOptionalModules".into(),
        serde_json::to_value(implemented_modules(root, &manifest))?,
    );
    println!("{}", serde_json::to_string(&catalog)?);
    Ok(())
}

pub(super) fn run(root: &Path, args: &[String]) -> Result<()> {
    if matches!(args, [flag] if matches!(flag.as_str(), "-h" | "--help")) {
        println!(concat!(
            "Usage: cargo xtask build-plan < request.json\n",
            "       cargo xtask build-plan --options\n\n",
            "Request fields: modules (ID array) or preset (ID), lang (ID), targets (ID array).\n",
            "Set version (release tag, e.g. v1.2.3) to include artifactKey, tarArchives and installers."
        ));
        return Ok(());
    }
    if matches!(args, [flag] if flag == "--options") {
        return build_options(root);
    }
    ensure!(
        args.is_empty(),
        "build-plan reads a JSON request from stdin"
    );

    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read build request from stdin")?;
    ensure!(
        bytes.len() as u64 <= MAX_REQUEST_BYTES,
        "build request exceeds the 16 KiB input limit"
    );
    let request: BuildRequest = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow!(
            "invalid build request JSON at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    let manifest = Manifest::load(&root.join("features.toml"))?;
    let implemented = implemented_modules(root, &manifest);
    let plan = request.resolve(&manifest, &implemented)?;
    println!("{}", serde_json::to_string(&plan)?);
    Ok(())
}
