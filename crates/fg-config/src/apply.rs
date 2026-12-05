//! Declarative configuration: on every start, copy the first-level
//! `<name>.json` files of a directory over the configuration store.
//!
//! Everything is validated before anything is written: a rejected file
//! leaves earlier valid files untouched instead of re-applying half the
//! directory on each start. This tightens the upstream behavior (which
//! writes until it hits the error) and keeps semantics otherwise identical.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{ConfigStore, MAX_BYTES, check_size, open_config, read_limited};

/// Credentials and tokens are managed only through login sessions.
const FORBIDDEN: [&str; 2] = ["account", "tokens"];
const PLAN_MAX_FILES: usize = 128;
const PLAN_MAX_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct ApplyReport {
    pub applied: usize,
    pub skipped: usize,
    pub names: Vec<String>,
}

/// A content-bound, metadata-only preview of a declarative apply.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyPlan {
    /// SHA-256 binding candidate bytes and current target bytes for every listed file.
    pub plan_sha256: String,
    /// Applicable configuration names in deterministic order.
    pub files: Vec<ApplyPlanFile>,
}

/// The projected action for a named configuration document.
#[derive(Debug, Serialize)]
pub struct ApplyPlanFile {
    /// Basename without the `.json` suffix.
    pub name: String,
    /// Expected effect on the target document.
    pub action: ApplyAction,
}

/// How applying a candidate would affect the current target document.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ApplyAction {
    /// No target document is present.
    Create,
    /// The target bytes differ from the candidate.
    Replace,
    /// The target already contains the staged bytes.
    Unchanged,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CandidateLimit {
    Startup,
    Plan,
}

/// Applies `dir` into `store`. Any invalid file is an error the caller uses
/// to refuse startup; files already applied by an earlier, valid run stay.
pub fn apply_config_dir(store: &ConfigStore, dir: &Path) -> Result<ApplyReport> {
    fg_core::fsperm::protect(dir);
    let staged = read_candidates(dir, CandidateLimit::Startup)?;
    let mut report = ApplyReport::default();
    for (name, bytes) in staged {
        if store.load_raw(&name)?.as_deref() == Some(bytes.as_slice()) {
            report.skipped += 1;
            continue;
        }
        store.write_raw(&name, &bytes)?;
        report.applied += 1;
        report.names.push(name);
    }
    Ok(report)
}

/// Previews declarative changes without creating or securing either directory.
///
/// # Errors
/// Returns an error for invalid or oversized candidates or unreadable target files.
pub fn plan_config_dir(target: &Path, source: &Path) -> Result<ApplyPlan> {
    match fs::metadata(target) {
        Ok(metadata) => ensure!(metadata.is_dir(), "apply target must be a directory"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect declarative apply target"),
    }
    let staged = read_candidates(source, CandidateLimit::Plan)?;
    build_plan(target, &staged)
}

/// Applies the exact staged bytes after matching a previously reviewed apply plan.
///
/// The store lock spans target verification and publication. Writes retain the
/// regular per-file history and durability semantics.
///
/// # Errors
/// Returns an error on drift before publishing a declarative file, or when a configuration
/// file cannot be read, validated or written.
pub fn apply_config_dir_with_plan(
    store: &ConfigStore,
    source: &Path,
    expected: &str,
) -> Result<ApplyReport> {
    fg_core::fsperm::protect(source);
    let staged = read_candidates(source, CandidateLimit::Plan)?;
    let mut history = store.lock.lock().expect("config store lock poisoned");
    let plan = build_plan(store.dir(), &staged)?;
    ensure!(
        plan.plan_sha256.eq_ignore_ascii_case(expected),
        "declarative apply plan changed since preview"
    );
    let mut report = ApplyReport::default();
    for ((name, bytes), file) in staged.into_iter().zip(plan.files) {
        if file.action == ApplyAction::Unchanged {
            report.skipped += 1;
            continue;
        }
        let path = store.path(&name)?;
        store.write_locked(&name, &path, &bytes, &mut history)?;
        report.applied += 1;
        report.names.push(name);
    }
    Ok(report)
}

fn build_plan(target: &Path, staged: &[(String, Vec<u8>)]) -> Result<ApplyPlan> {
    let mut digest = Sha256::new();
    digest.update(b"ferrumgate/declarative-apply-plan/v1\0");
    digest.update((staged.len() as u64).to_be_bytes());
    let mut files = Vec::with_capacity(staged.len());
    let mut remaining_target = PLAN_MAX_BYTES;
    for (name, candidate) in staged {
        let path = target.join(format!("{name}.json"));
        let previous = open_config(&path)
            .and_then(|file| {
                file.map(|file| read_limited(file, remaining_target.min(MAX_BYTES)))
                    .transpose()
            })
            .with_context(|| {
                format!("read apply target {name}.json (limits 64 MiB per file and 128 MiB total)")
            })?;
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name.as_bytes());
        digest.update(Sha256::digest(candidate));
        let action = if let Some(previous) = previous {
            remaining_target -= previous.len();
            digest.update([1]);
            digest.update(Sha256::digest(&previous));
            if previous.as_slice() == candidate.as_slice() {
                ApplyAction::Unchanged
            } else {
                ApplyAction::Replace
            }
        } else {
            digest.update([0]);
            ApplyAction::Create
        };
        files.push(ApplyPlanFile {
            name: name.clone(),
            action,
        });
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut plan_sha256 = String::with_capacity(64);
    for byte in digest.finalize() {
        plan_sha256.push(char::from(HEX[usize::from(byte >> 4)]));
        plan_sha256.push(char::from(HEX[usize::from(byte & 15)]));
    }
    Ok(ApplyPlan { plan_sha256, files })
}

fn read_candidates(dir: &Path, limit: CandidateLimit) -> Result<Vec<(String, Vec<u8>)>> {
    let candidates = collect(dir, limit)?;
    let mut staged = Vec::new();
    let mut total = 0;
    for (name, path) in candidates {
        let file = open_config(&path)
            .with_context(|| format!("open declarative file {name}.json"))?
            .with_context(|| format!("declarative file {name}.json disappeared"))?;
        let available = if limit == CandidateLimit::Plan {
            (PLAN_MAX_BYTES - total).min(MAX_BYTES)
        } else {
            MAX_BYTES
        };
        let mut bytes = read_limited(file, available).with_context(|| {
            if available < MAX_BYTES {
                format!("read declarative file {name}.json (limit 128 MiB per plan)")
            } else {
                format!("read declarative file {name}.json (limit 64 MiB)")
            }
        })?;
        if !bytes.ends_with(b"\n") {
            // Count the newline in preflight, before any earlier file can
            // be published. The store enforces the size of the final bytes.
            check_size(&name, bytes.len() + 1)
                .with_context(|| format!("normalize declarative file {name}.json"))?;
            bytes.push(b'\n');
        }
        if limit == CandidateLimit::Plan {
            total += bytes.len();
            ensure!(
                total <= PLAN_MAX_BYTES,
                "declarative apply plan exceeds 128 MiB of candidate bytes"
            );
        }
        let checked = staged.len() + 1;
        serde_json::from_slice::<serde_json::Value>(&bytes).map_err(|error| {
            anyhow!(
                "declarative file {name}.json is not valid JSON after {checked} candidate file(s) \
                 were checked (line {}, column {})",
                error.line(),
                error.column()
            )
        })?;
        staged.push((name, bytes));
    }
    Ok(staged)
}

/// Lists the applicable files, sorted by configuration name so runs are
/// deterministic regardless of directory order.
fn collect(dir: &Path, limit: CandidateLimit) -> Result<Vec<(String, PathBuf)>> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("read declarative directory {}", dir.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("list {}", dir.display()))?;
        let path = entry.path();
        if !entry.metadata().is_ok_and(|metadata| metadata.is_file()) {
            continue;
        }
        let Some(file) = path.file_name().and_then(|file| file.to_str()) else {
            continue;
        };
        if file.starts_with('.') {
            continue;
        }
        let Some(name) = file.strip_suffix(".json") else {
            continue;
        };
        crate::validate_name(name)
            .map_err(|_| anyhow!("declarative file {file:?} is not a valid configuration name"))?;
        ensure!(
            !FORBIDDEN.contains(&name),
            "declarative file {file} must not manage the account or API tokens"
        );
        if limit == CandidateLimit::Plan {
            ensure!(
                files.len() < PLAN_MAX_FILES,
                "declarative apply plan exceeds {PLAN_MAX_FILES} candidate files"
            );
        }
        files.push((name.to_owned(), path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}
