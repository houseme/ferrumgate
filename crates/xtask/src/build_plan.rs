//! Offline WP-96 request preview using the module resolver and the packaging matrix.

use std::{io::Read, path::Path};

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    modules::{
        implemented_modules,
        manifest::Manifest,
        resolve::{ResolveOptions, Resolved, resolve},
    },
    package::targets::{Target, parse_targets},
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
}

impl BuildRequest {
    fn resolve(self, manifest: &Manifest, implemented: &[String]) -> Result<BuildPlan> {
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
        Ok(BuildPlan {
            selection,
            locales,
            targets,
        })
    }
}

pub(super) fn run(root: &Path, args: &[String]) -> Result<()> {
    if matches!(args, [flag] if matches!(flag.as_str(), "-h" | "--help")) {
        println!(
            "Usage: cargo xtask build-plan < request.json\n\
             Request fields: modules (ID array) or preset (ID), lang (ID), targets (ID array)."
        );
        return Ok(());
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
