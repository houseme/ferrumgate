//! `POST /api/import/lucky`: a Lucky configuration upload — single `.lkcf`
//! or JSON files, or the zip a full-site backup exports — planned per
//! document for every module that imports from Lucky. WP-30 covers the Web
//! service part.

use std::sync::Arc;

use axum::{
    Json,
    extract::{FromRequest, Request},
    http::Method,
    response::{IntoResponse, Response},
};
use fg_admin::{ApiError, ApiJson, ApiRouter};
use fg_auth::token::TokenIdentity;
use fg_config::ConfigStore;
use fg_gateway::web::{
    FileConfig,
    import::{
        lucky::{LuckyImportRequest, LuckyUpload, parse_uploads},
        nginx::{ImportError, NginxImportReport},
        plan_lucky,
    },
};
use serde::Serialize;
use tokio::sync::Semaphore;

use super::nginx_import::{
    acquire_worker, cert_domains, commit_import, import_error, operation_failed, read_config,
};

const MODULE: &str = "webservice";
const TITLE: &str = "Web 服务";
const MODULE_DISABLED: &str = "该功能模块已关闭，未导入；开启并重启后可重新导入";
const TOKEN_ENABLE_DROPPED: &str =
    "通过 API 令牌导入时不保留 Lucky 的启用状态（全部停用导入）；需要启用请在管理界面中操作";
const RELOAD_NOTE: &str =
    "reload FerrumGate to activate imported site rules; listener changes require a restart";

/// One module's result for one document (the shape of every Lucky importer).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ModuleReport {
    module: &'static str,
    title: &'static str,
    found: usize,
    imported: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    /// The listener/site plan; absent while the module is switched off.
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<NginxImportReport>,
}

/// One configuration file's results.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileReport {
    file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
    reports: Vec<ModuleReport>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportResponse {
    files: Vec<FileReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    applied: bool,
}

/// The request as planned on the blocking pool.
struct Planned {
    files: Vec<FileReport>,
    candidate: Option<FileConfig>,
    /// The raw configuration the candidate was planned against.
    expected: Option<Vec<u8>>,
}

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(1));
    router.route(
        Method::POST,
        "/api/import/lucky",
        "Preview or save a Lucky configuration import",
        move |request: Request| async move {
            import_lucky(store.clone(), workers.clone(), request).await
        },
    )
}

async fn import_lucky(
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    request: Request,
) -> Result<Response, ApiError> {
    let permit = acquire_worker(workers)?;
    // Read before the body extractor consumes the request.
    let via_token = request.extensions().get::<TokenIdentity>().is_some();
    let ApiJson(LuckyImportRequest {
        files,
        apply,
        enable: requested,
    }) = ApiJson::<LuckyImportRequest>::from_request(request, &()).await?;
    // An API token holds only `import:write`: keeping Lucky's enabled state
    // is left to administrator sessions.
    let enable = requested && !via_token;
    let mut warnings = Vec::new();
    if requested && !enable {
        warnings.push(TOKEN_ENABLE_DROPPED.to_owned());
    }
    let certs = cert_domains(&store).await?;
    let plan_store = store.clone();
    let (planned, permit) = tokio::task::spawn_blocking(move || {
        (
            plan_files(&files, &plan_store, &certs, enable, apply),
            permit,
        )
    })
    .await
    .map_err(|_| operation_failed())?;
    let mut planned = match planned? {
        Ok(planned) => planned,
        Err(error) => return Ok(import_error(error)),
    };
    let applied = commit_import(
        store.clone(),
        planned.expected.take(),
        planned.candidate.take().filter(|_| apply),
        enable,
        permit,
    )
    .await?;
    if applied && enable {
        warnings.push(RELOAD_NOTE.to_owned());
    }
    // A plan marked `applied` is part of the candidate; it only landed when
    // the candidate was saved.
    for module in planned
        .files
        .iter_mut()
        .flat_map(|file| &mut file.reports)
        .filter_map(|module| module.detail.as_mut())
    {
        module.applied &= applied;
    }
    Ok(Json(ImportResponse {
        files: planned.files,
        warnings,
        applied,
    })
    .into_response())
}

/// Plans every uploaded file. Each file gets its own result — one that
/// cannot be parsed is reported in place and does not fail the whole upload.
/// The Web service candidate accumulates across documents, so one save
/// lands them all. The inner `Err` is an upload-level failure (empty, over
/// the file limit, too large after inflation) reported with its own message.
fn plan_files(
    files: &[LuckyUpload],
    store: &ConfigStore,
    certs: &[String],
    enable: bool,
    apply: bool,
) -> Result<Result<Planned, ImportError>, ApiError> {
    let parsed = match parse_uploads(files) {
        Ok(parsed) => parsed,
        Err(error) => return Ok(Err(error)),
    };
    let (mut config, expected) = read_config(store, apply)?;
    let module_enabled = config.settings.enable;
    let mut planned = Planned {
        files: Vec::with_capacity(parsed.len()),
        candidate: None,
        expected,
    };
    let mut wrote = false;
    for entry in parsed {
        let mut report = FileReport {
            file: entry.name,
            error: None,
            notes: Vec::new(),
            reports: Vec::new(),
        };
        match entry.result {
            Err(error) => report.error = Some(error.to_string()),
            Ok(document) => match plan_lucky(
                &document,
                config.clone(),
                certs,
                enable,
                module_enabled,
                apply,
            ) {
                Err(error) => report.error = Some(error.to_string()),
                Ok(plan) => {
                    if !plan.unhandled.is_empty() {
                        report.notes.push(format!(
                            "未处理的配置项：{}（由对应模块的 Lucky 导入处理）",
                            plan.unhandled.join("、")
                        ));
                    }
                    if !plan.proxy_trusted_sources.is_empty() {
                        report.notes.push(
                            "PROXY 协议可信来源（ProxyProtocolTrustedCIDRs）在 FerrumGate 没有对应设置，未导入"
                                .to_owned(),
                        );
                    }
                    let found = plan.found;
                    if found > 0 {
                        if plan.module_disabled {
                            report.reports.push(ModuleReport {
                                module: MODULE,
                                title: TITLE,
                                found,
                                imported: 0,
                                warnings: vec![MODULE_DISABLED.to_owned()],
                                detail: None,
                            });
                        } else {
                            let imported = plan.imported_listeners();
                            let mut detail = plan.report;
                            if let Some(candidate) = plan.candidate {
                                detail.applied = true;
                                config = candidate;
                                wrote = true;
                            }
                            report.reports.push(ModuleReport {
                                module: MODULE,
                                title: TITLE,
                                found,
                                imported,
                                warnings: Vec::new(),
                                detail: Some(detail),
                            });
                        }
                    }
                }
            },
        }
        planned.files.push(report);
    }
    planned.candidate = wrote.then_some(config);
    Ok(Ok(planned))
}
