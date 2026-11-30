//! Storage usage: sizes of the configuration directory grouped by purpose.
//! Symlinks are never followed; the log directory, when outside the
//! configuration directory, is reported separately.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json,
    http::{Method, StatusCode},
};
use schemars::JsonSchema;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::{ApiError, ApiRouter, RouteModels, http::run_blocking};

#[derive(Clone, Debug, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    pub key: &'static str,
    pub bytes: u64,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FilesystemUsage {
    pub total_bytes: u64,
    /// Bytes available without using reserved blocks.
    pub available_bytes: u64,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StorageUsage {
    pub total_bytes: u64,
    pub categories: Vec<Usage>,
    /// Capacity of the filesystem holding the configuration directory, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<FilesystemUsage>,
    /// The log directory when it lives outside the configuration directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_dir: Option<Usage>,
}

/// Directory names mapped to stable usage keys.
const CATEGORIES: [(&str, &str); 12] = [
    ("history", "history"),
    ("logs", "logs"),
    ("visitors", "visitors"),
    ("guard", "guard"),
    ("notify", "notify"),
    ("bin", "bin"),
    ("compose", "compose"),
    ("iplists", "iplists"),
    ("geoip", "geoip"),
    ("filebrowser", "filebrowser"),
    ("backup", "backup"),
    ("certs", "certs"),
];
const MAX_SCAN_ENTRIES: usize = 100_000;
const MAX_SCAN_DEPTH: usize = 64;

pub(super) fn mount(router: ApiRouter, config_dir: PathBuf, log_dir: Option<PathBuf>) -> ApiRouter {
    let worker = Arc::new(Semaphore::new(1));
    router.modeled_route(
        Method::GET,
        "/api/system/storage",
        "Get storage usage by category",
        RouteModels::default().response::<StorageUsage>(),
        move || async move {
            run_blocking(
                &worker,
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "storage usage scan is busy",
                ),
                move || {
                    scan_usage(
                        &config_dir,
                        log_dir.as_deref(),
                        MAX_SCAN_ENTRIES,
                        MAX_SCAN_DEPTH,
                    )
                    .map(Json)
                    .ok_or(ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "storage usage exceeds scan limits",
                    ))
                },
            )
            .await?
        },
    )
}

fn scan_usage(
    dir: &Path,
    log_dir: Option<&Path>,
    mut remaining: usize,
    depth: usize,
) -> Option<StorageUsage> {
    let mut categories: Vec<Usage> = Vec::new();
    let mut remainder = 0u64;
    for (name, key) in CATEGORIES {
        let path = dir.join(name);
        // symlink_metadata does not follow links: a symlinked category
        // directory is skipped entirely.
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }
        let bytes = scan_directory(&path, &mut remaining, depth.checked_sub(1)?)?;
        if bytes > 0 {
            categories.push(Usage { key, bytes });
        }
    }
    // Everything else at the top level (configuration files and unknown
    // directories).
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries {
            remaining = remaining.checked_sub(1)?;
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let known = CATEGORIES
                .iter()
                .any(|(name, _)| path.file_name().is_some_and(|n| n == *name));
            if known {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            // Symlinks contribute their own metadata length only.
            let bytes = if file_type.is_dir() {
                scan_directory(&path, &mut remaining, depth.checked_sub(1)?)?
            } else {
                entry_len(&path)
            };
            remainder = remainder.saturating_add(bytes);
        }
    }
    if remainder > 0 {
        categories.push(Usage {
            key: "other",
            bytes: remainder,
        });
    }
    let total = categories
        .iter()
        .fold(0u64, |total, usage| total.saturating_add(usage.bytes));
    let log_dir = log_dir.filter(|path| !dir.starts_with(path) && !path.starts_with(dir));
    let log_dir = match log_dir {
        Some(path) => Some(Usage {
            key: "logs",
            bytes: scan_directory(path, &mut remaining, depth)?,
        }),
        None => None,
    };
    Some(StorageUsage {
        total_bytes: total,
        categories,
        #[cfg(unix)]
        filesystem: filesystem_usage(dir),
        #[cfg(not(unix))]
        filesystem: None,
        log_dir,
    })
}

#[cfg(unix)]
pub(super) fn filesystem_usage(dir: &Path) -> Option<FilesystemUsage> {
    use rustix::fs::{Mode, OFlags, fstatvfs, open};

    let fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let stats = fstatvfs(fd).ok()?;
    if stats.f_frsize == 0 || stats.f_bavail > stats.f_blocks {
        return None;
    }
    Some(FilesystemUsage {
        total_bytes: stats.f_frsize.checked_mul(stats.f_blocks)?,
        available_bytes: stats.f_frsize.checked_mul(stats.f_bavail)?,
    })
}

/// Recursively sizes a directory without following symlinks.
fn scan_directory(dir: &Path, remaining: &mut usize, depth: usize) -> Option<u64> {
    if !fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.is_dir()) {
        return Some(0);
    }
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return Some(0);
    };
    for entry in entries {
        *remaining = remaining.checked_sub(1)?;
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if file_type.is_symlink() {
            continue;
        }
        let bytes = if file_type.is_dir() {
            scan_directory(&path, remaining, depth.checked_sub(1)?)?
        } else {
            entry_len(&path)
        };
        total = total.saturating_add(bytes);
    }
    Some(total)
}

fn entry_len(path: &Path) -> u64 {
    fs::symlink_metadata(path).map_or(0, |meta| meta.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn filesystem_capacity_skips_a_symlinked_config_directory() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("config");
        std::os::unix::fs::symlink(dir.path(), &link)?;

        assert!(filesystem_usage(&link).is_none());
        Ok(())
    }

    #[test]
    fn usage_categorizes_and_skips_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("history")).unwrap();
        std::fs::write(dir.path().join("history/v1.json"), "x".repeat(100)).unwrap();
        std::fs::create_dir(dir.path().join("logs")).unwrap();
        std::fs::write(dir.path().join("logs/app.log"), "y".repeat(50)).unwrap();
        std::fs::write(dir.path().join("ddns.json"), "z".repeat(20)).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("web.log"), "w".repeat(70)).unwrap();

        let report = scan_usage(dir.path(), Some(outside.path()), 100, 8).unwrap();
        assert_eq!(report.total_bytes, 100 + 50 + 20);
        let find = |key: &str| {
            report
                .categories
                .iter()
                .find(|usage| usage.key == key)
                .map(|usage| usage.bytes)
        };
        assert_eq!(find("history"), Some(100));
        assert_eq!(find("logs"), Some(50));
        assert_eq!(find("other"), Some(20));
        assert_eq!(report.log_dir.as_ref().map(|usage| usage.bytes), Some(70));

        // A symlinked subdirectory is never followed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), dir.path().join("visitors")).unwrap();
            let report = scan_usage(dir.path(), None, 100, 8).unwrap();
            assert!(
                !report
                    .categories
                    .iter()
                    .any(|usage| usage.key == "visitors"),
                "symlink directories stay out of the total"
            );
        }
    }

    #[test]
    fn scan_limits_include_external_logs_and_nested_directories() -> std::io::Result<()> {
        let config = tempfile::tempdir()?;
        let logs = tempfile::tempdir()?;
        let nested = config.path().join("history/nested");
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("record"), b"history")?;
        fs::write(logs.path().join("run.log"), b"log")?;
        assert!(scan_usage(config.path(), Some(logs.path()), 3, 64).is_none());
        assert!(scan_usage(config.path(), Some(logs.path()), 10, 1).is_none());
        let report = scan_usage(config.path(), Some(logs.path()), 4, 2).unwrap();
        assert_eq!(report.total_bytes, 7);
        assert_eq!(report.log_dir.unwrap().bytes, 3);
        Ok(())
    }
}
