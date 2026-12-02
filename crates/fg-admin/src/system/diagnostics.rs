//! Local diagnostic preview and download built from explicitly selected runtime facts.

use std::{
    io::{Cursor, Write},
    sync::Arc,
    time::SystemTime,
};

use axum::{
    Json,
    extract::Query,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use fg_config::{ConfigStore, confirm::GuardedRollbackPhase};
use fg_core::{
    features::LOCALES,
    sysstat::{Procfs, Sysstat},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Semaphore;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

use super::{SummarySource, Uptime};
use crate::{ApiError, ApiRouter, RouteModels, http::run_blocking};

const MAX_INFLIGHT: usize = 2;
const MAX_CONTENT_BYTES: usize = 16 * 1024;
const MAX_ARCHIVE_BYTES: usize = 32 * 1024;
const README: &str = "FerrumGate diagnostics\n\n\
    summary.json describes the build, process start time, current process counters, and module totals.\n\
    When available, configFilesystem reports the configuration volume's total and available bytes.\n\
    guardedChange reports the phase of a guarded write without its revision or contents.\n\
    modules.json lists individual module states.\n\
    The bundle is generated locally from selected runtime facts.\n";

#[derive(Deserialize, JsonSchema)]
struct DiagnosticsQuery {
    /// Use 0 to download a ZIP or 1 to preview the same files as JSON.
    preview: Option<u8>,
}

#[derive(Serialize, JsonSchema)]
struct DiagnosticsPreview {
    files: Vec<DiagnosticsFile>,
}

#[derive(Serialize, JsonSchema)]
struct DiagnosticsFile {
    name: &'static str,
    size: usize,
    content: String,
}

impl DiagnosticsFile {
    fn new(name: &'static str, content: String) -> Self {
        Self {
            name,
            size: content.len(),
            content,
        }
    }
}

/// Both formats share the route's administrator session and audit policy.
pub(super) fn mount(
    router: ApiRouter,
    source: Arc<SummarySource>,
    store: Arc<ConfigStore>,
    uptime: Uptime,
) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let mut models = RouteModels::default()
        .query::<DiagnosticsQuery>()
        .response::<DiagnosticsPreview>();
    if let Some(ref mut content) = models.response {
        content["application/zip"] = json!({"schema": {"type": "string", "format": "binary"}});
    }
    router.modeled_route(
        Method::GET,
        "/api/system/diagnostics",
        "Preview the diagnostic files or download a ZIP with preview=0",
        models,
        move |Query(query): Query<DiagnosticsQuery>| async move {
            let preview = query.is_preview()?;
            run_blocking(
                &workers,
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "diagnostics busy"),
                move || respond(&source, &store, preview, uptime.seconds()),
            )
            .await?
        },
    )
}

impl DiagnosticsQuery {
    fn is_preview(&self) -> Result<bool, ApiError> {
        match self.preview {
            None | Some(1) => Ok(true),
            Some(0) => Ok(false),
            _ => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "preview must be 0 or 1",
            )),
        }
    }
}

fn respond(
    source: &SummarySource,
    store: &ConfigStore,
    preview: bool,
    uptime_seconds: u64,
) -> Result<Response, ApiError> {
    let bundle = collect(source, store, uptime_seconds)?;
    if preview {
        return Ok(Json(bundle).into_response());
    }

    let archive = archive(bundle)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"ferrumgate-diagnostics.zip\"",
            ),
        ],
        archive,
    )
        .into_response())
}

fn collect(
    source: &SummarySource,
    store: &ConfigStore,
    uptime_seconds: u64,
) -> Result<DiagnosticsPreview, ApiError> {
    let modules = source.module_states();
    let count = |status| {
        modules
            .iter()
            .filter(|module| module.status == status)
            .count()
    };
    // Read aggregate counters only. No process paths, descriptor names,
    // configuration contents, or log contents are serialized.
    let process = Procfs.proc();
    let mut summary = json!({
        "generatedAt": OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default(),
        "startedAt": source.started_at_rfc3339(),
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "uptimeSeconds": uptime_seconds,
        "procRssBytes": process.rss_bytes,
        "locales": LOCALES,
        "moduleCounts": {
            "enabled": count("enabled"),
            "disabled": count("disabled"),
            "absent": count("absent"),
        },
        "modules": &modules,
    });
    if process.threads != 0 {
        summary["procThreads"] = json!(process.threads);
    }
    if let Some(open_fds) = process.open_fds {
        summary["procOpenFds"] = json!(open_fds);
    }
    match store.guarded_rollback_summary(SystemTime::now()) {
        Ok(Some(change)) => {
            let phase = match change.phase {
                GuardedRollbackPhase::AwaitingRestart => "awaitingRestart",
                GuardedRollbackPhase::AwaitingConfirmation => "awaitingConfirmation",
                GuardedRollbackPhase::Expired => "expired",
            };
            summary["guardedChange"] = json!({
                "config": change.config.name(),
                "phase": phase,
                "rollbackScheduled": change.scheduled,
                "restartRequested": change.restart_requested,
            });
        }
        Ok(None) => {}
        Err(_) => summary["guardedChange"] = json!({"phase": "unavailable"}),
    }
    #[cfg(unix)]
    if let Some(filesystem) = super::storage::filesystem_usage(&source.config_dir) {
        summary["configFilesystem"] = json!(filesystem);
    }
    let files = vec![
        DiagnosticsFile::new("README.txt", README.to_owned()),
        DiagnosticsFile::new(
            "summary.json",
            serde_json::to_string_pretty(&summary).map_err(|_| ApiError::internal())?,
        ),
        DiagnosticsFile::new(
            "modules.json",
            serde_json::to_string_pretty(&modules).map_err(|_| ApiError::internal())?,
        ),
    ];
    if files.iter().map(|file| file.size).sum::<usize>() > MAX_CONTENT_BYTES {
        return Err(ApiError::internal());
    }
    Ok(DiagnosticsPreview { files })
}

fn archive(bundle: DiagnosticsPreview) -> Result<Vec<u8>, ApiError> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for file in bundle.files {
        writer
            .start_file(file.name, options)
            .map_err(|_| ApiError::internal())?;
        writer
            .write_all(file.content.as_bytes())
            .map_err(|_| ApiError::internal())?;
    }
    let bytes = writer
        .finish()
        .map_err(|_| ApiError::internal())?
        .into_inner();
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(ApiError::internal());
    }
    Ok(bytes)
}
