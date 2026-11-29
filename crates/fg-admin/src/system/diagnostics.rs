//! Local diagnostic preview and download built from explicitly selected runtime facts.

use std::{
    io::{Cursor, Write},
    sync::Arc,
};

use axum::{
    Json,
    extract::Query,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

use super::SummarySource;
use crate::{ApiError, ApiRouter, RouteModels};

const MAX_CONTENT_BYTES: usize = 16 * 1024;
const MAX_ARCHIVE_BYTES: usize = 32 * 1024;
const README: &str = "FerrumGate diagnostics\n\n\
    summary.json describes the build and process. modules.json lists module states.\n\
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
pub(super) fn mount(router: ApiRouter, source: Arc<SummarySource>) -> ApiRouter {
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
        move |Query(query): Query<DiagnosticsQuery>| async move { respond(&source, query) },
    )
}

fn respond(source: &SummarySource, query: DiagnosticsQuery) -> Result<Response, ApiError> {
    let preview = match query.preview {
        None | Some(1) => true,
        Some(0) => false,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "preview must be 0 or 1",
            ));
        }
    };
    let bundle = collect(source)?;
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

fn collect(source: &SummarySource) -> Result<DiagnosticsPreview, ApiError> {
    let modules = source.module_states();
    let summary = json!({
        "generatedAt": OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default(),
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "uptimeSeconds": source.uptime_seconds(),
        "procRssBytes": source.proc_rss_bytes,
        "modules": &modules,
    });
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
