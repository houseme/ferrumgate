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
#[cfg(unix)]
const BINDING_FILE: &str = "build-plan.json";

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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactBinding<'a> {
    schema: u8,
    artifact_key: &'a str,
    profile: &'a str,
    artifacts: Vec<&'a PlannedArtifact>,
}

enum OutputMode {
    Preview,
    Binding,
    #[cfg(unix)]
    Verify {
        directory: std::path::PathBuf,
        public_key: std::path::PathBuf,
    },
}

impl BuildPlan {
    fn binding(&self) -> Result<ArtifactBinding<'_>> {
        let artifact_key = self
            .artifact_key
            .as_deref()
            .context("a build plan binding requires a release version")?;
        let mut expected_artifact_count = 0;
        for target in &self.targets {
            expected_artifact_count += match target.kind {
                Kind::Tar | Kind::Fpk => 1,
                Kind::Openwrt => 2,
                Kind::Docker => {
                    anyhow::bail!("Docker images require a separate verification workflow")
                }
            };
        }
        let artifacts: Vec<_> = self
            .tar_archives
            .as_deref()
            .unwrap_or_default()
            .iter()
            .chain(self.installers.as_deref().unwrap_or_default())
            .collect();
        ensure!(
            artifacts.len() == expected_artifact_count,
            "the build plan requires a portable artifact name for every selected package"
        );
        Ok(ArtifactBinding {
            schema: 1,
            artifact_key,
            profile: &self.selection.profile,
            artifacts,
        })
    }
}

impl ArtifactBinding<'_> {
    fn document(&self) -> Result<String> {
        let mut document = serde_json::to_string(self)?;
        document.push('\n');
        Ok(document)
    }

    #[cfg(unix)]
    fn verify(&self, directory: &Path, public_key: &Path) -> Result<()> {
        use std::collections::HashSet;

        let binding_digest = sha256_bytes(self.document()?.as_bytes());
        let (signer_key_id, _) = crate::sign::verify_directory(directory, public_key, |entries| {
            let mut expected: HashSet<_> = self
                .artifacts
                .iter()
                .map(|artifact| artifact.filename.as_str())
                .chain([BINDING_FILE])
                .collect();
            for entry in entries {
                ensure!(
                    expected.remove(entry.filename.as_str()),
                    "signed file `{}` is outside the requested build plan",
                    entry.filename
                );
                if entry.filename == BINDING_FILE {
                    ensure!(
                        entry.sha256 == binding_digest,
                        "signed build-plan.json does not match the resolved plan"
                    );
                }
            }
            if let Some(name) = expected.into_iter().min() {
                anyhow::bail!("file `{name}` is missing from the signed build plan bundle");
            }
            Ok(())
        })?;
        println!(
            "{}",
            serde_json::json!({
                "artifactKey": self.artifact_key,
                "signerKeyId": signer_key_id,
                "verifiedArtifacts": self.artifacts.len(),
            })
        );
        Ok(())
    }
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
            "       cargo xtask build-plan --options\n",
            "       cargo xtask build-plan --binding < request.json > build-plan.json\n",
            "       cargo xtask build-plan --verify-dir DIR --public-key KEY < request.json (Unix)\n\n",
            "Request fields: modules (ID array) or preset (ID), lang (ID), targets (ID array).\n",
            "Set version (release tag, e.g. v1.2.3) to include artifactKey, tarArchives and installers.\n",
            "Bundle verification requires the signed build-plan.json and exactly its planned local files."
        ));
        return Ok(());
    }
    if matches!(args, [flag] if flag == "--options") {
        return build_options(root);
    }
    let output = match args {
        [] => OutputMode::Preview,
        [flag] if flag == "--binding" => OutputMode::Binding,
        _ if args
            .iter()
            .any(|flag| flag == "--verify-dir" || flag == "--public-key") =>
        {
            #[cfg(unix)]
            {
                let [directory, public_key] =
                    crate::sign::options(args, ["--verify-dir", "--public-key"])?;
                OutputMode::Verify {
                    directory: directory.into(),
                    public_key: public_key.into(),
                }
            }
            #[cfg(not(unix))]
            anyhow::bail!("build plan directory verification requires a Unix host")
        }
        _ => anyhow::bail!("build-plan reads a JSON request from stdin"),
    };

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
    match output {
        OutputMode::Preview => println!("{}", serde_json::to_string(&plan)?),
        OutputMode::Binding => print!("{}", plan.binding()?.document()?),
        #[cfg(unix)]
        OutputMode::Verify {
            directory,
            public_key,
        } => plan.binding()?.verify(&directory, &public_key)?,
    }
    Ok(())
}
