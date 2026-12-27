use std::{sync::Arc, time::SystemTime};

use axum::{
    Json,
    extract::{FromRequest, Request},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use fg_admin::{ApiError, ApiJson, ApiRouter};
use fg_config::ConfigStore;
use fg_gateway::web::{
    FileConfig,
    import::{
        check_nginx_candidate,
        nginx::{
            ImportError, MAX_HTTP_IMPORT_BYTES, NginxImportReport, NginxImportRequest, parse_nginx,
            parse_nginx_bundle,
        },
        npm::parse_npm,
        plan_nginx, plan_npm,
    },
};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(super) const WEB_CONFIG: &str = "webservice";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NpmImportRequest {
    config: String,
    #[serde(default)]
    apply: bool,
    #[serde(default)]
    enable: bool,
    listener: Option<String>,
}

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(1));
    let nginx_store = store.clone();
    let nginx_workers = workers.clone();
    router
        .route(
            Method::POST,
            "/api/webservice/import/nginx",
            "Preview or save an Nginx configuration import",
            move |request: Request| async move {
                import_nginx(nginx_store, nginx_workers, request).await
            },
        )
        .route(
            Method::POST,
            "/api/webservice/import/npm",
            "Preview or save a Nginx Proxy Manager JSON import",
            move |request: Request| async move { import_npm(store, workers, request).await },
        )
}

async fn import_nginx(
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    request: Request,
) -> Result<Response, ApiError> {
    let permit = acquire_worker(workers)?;
    let ApiJson(NginxImportRequest {
        config,
        bundle,
        apply,
        enable,
    }) = ApiJson::<NginxImportRequest>::from_request(request, &()).await?;
    let read_store = store.clone();
    let (parsed, current, permit) = tokio::task::spawn_blocking(move || {
        let parsed = match bundle {
            Some(bundle) if config.is_empty() => {
                parse_nginx_bundle(&bundle.entry, &bundle.files, MAX_HTTP_IMPORT_BYTES).and_then(
                    |parsed| {
                        if enable && !parsed.includes.is_empty() {
                            return Err(ImportError::InvalidInput(
                                "bundle has unresolved includes; review before enabling".to_owned(),
                            ));
                        }
                        Ok(parsed)
                    },
                )
            }
            Some(_) => Err(ImportError::InvalidInput(
                "provide either config text or a bundle".to_owned(),
            )),
            None => parse_nginx(&config),
        };
        let current = read_config(&read_store, apply);
        (parsed, current, permit)
    })
    .await
    .map_err(|_| operation_failed())?;
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(error) => return Ok(import_error(error)),
    };
    let (current, expected) = current?;
    let certs = if parsed
        .servers
        .iter()
        .flat_map(|server| &server.listens)
        .any(|listen| listen.ssl)
    {
        cert_domains(&store).await?
    } else {
        Vec::new()
    };
    let (planned, permit) =
        tokio::task::spawn_blocking(move || (plan_nginx(&parsed, current, &certs, enable), permit))
            .await
            .map_err(|_| operation_failed())?;
    finish_import(
        store,
        expected,
        planned.map_err(invalid_candidate)?,
        apply,
        enable,
        permit,
    )
    .await
}

async fn import_npm(
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    request: Request,
) -> Result<Response, ApiError> {
    let permit = acquire_worker(workers)?;
    let ApiJson(NpmImportRequest {
        config,
        apply,
        enable,
        listener,
    }) = ApiJson::<NpmImportRequest>::from_request(request, &()).await?;
    let read_store = store.clone();
    let (export, current, permit) = tokio::task::spawn_blocking(move || {
        let export = parse_npm(&config);
        let current = read_config(&read_store, apply);
        (export, current, permit)
    })
    .await
    .map_err(|_| operation_failed())?;
    let export = match export {
        Ok(export) => export,
        Err(error) => return Ok(import_error(error)),
    };
    let (current, expected) = current?;
    let has_certs = export
        .proxy_hosts
        .iter()
        .any(|host| host.certificate_id.is_some())
        || export
            .redirection_hosts
            .iter()
            .any(|host| host.certificate_id.is_some());
    let certs = if has_certs {
        cert_domains(&store).await?
    } else {
        Vec::new()
    };
    let (planned, permit) = tokio::task::spawn_blocking(move || {
        (
            plan_npm(&export, current, &certs, enable, listener.as_deref()),
            permit,
        )
    })
    .await
    .map_err(|_| operation_failed())?;
    finish_import(
        store,
        expected,
        planned.map_err(invalid_candidate)?,
        apply,
        enable,
        permit,
    )
    .await
}

async fn finish_import(
    store: Arc<ConfigStore>,
    expected: Option<Vec<u8>>,
    (mut report, candidate): (NginxImportReport, Option<FileConfig>),
    apply: bool,
    enable: bool,
    permit: OwnedSemaphorePermit,
) -> Result<Response, ApiError> {
    report.applied =
        commit_import(store, expected, candidate.filter(|_| apply), enable, permit).await?;
    if report.applied && enable {
        report.warnings.push(
            "reload FerrumGate to activate imported site rules; listener changes require a restart"
                .to_owned(),
        );
    }
    Ok(Json(report).into_response())
}

/// Saves `candidate` when it is `Some`. A candidate that enables anything
/// must pass the serving checks first, and the save only lands on the
/// configuration that was read (`expected`). Returns whether it was saved.
pub(super) async fn commit_import(
    store: Arc<ConfigStore>,
    expected: Option<Vec<u8>>,
    candidate: Option<FileConfig>,
    enable: bool,
    permit: OwnedSemaphorePermit,
) -> Result<bool, ApiError> {
    let Some(candidate) = candidate else {
        return Ok(false);
    };
    if enable {
        check_nginx_candidate(&candidate, store.dir())
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "import would create an invalid enabled Web configuration",
                )
            })?;
    }
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store.save_if_unchanged(WEB_CONFIG, expected.as_deref(), &candidate)
    })
    .await
    .map_err(|_| operation_failed())?
    .map_err(|_| operation_failed())?
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "Web configuration changed while planning the import; retry the import",
        )
    })
    .map(|saved| saved.changed)
}

pub(super) fn acquire_worker(workers: Arc<Semaphore>) -> Result<OwnedSemaphorePermit, ApiError> {
    workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "a Web import is already running",
        )
    })
}

pub(super) fn read_config(
    store: &ConfigStore,
    apply: bool,
) -> Result<(FileConfig, Option<Vec<u8>>), ApiError> {
    let expected = store.load_raw(WEB_CONFIG).map_err(|_| operation_failed())?;
    let current = expected
        .as_deref()
        .map(serde_json::from_slice::<FileConfig>)
        .transpose()
        .map_err(|_| operation_failed())?
        .unwrap_or_default();
    Ok((current, if apply { expected } else { None }))
}

pub(super) async fn cert_domains(store: &ConfigStore) -> Result<Vec<String>, ApiError> {
    Ok(fg_gateway::certs::load(store.dir())
        .await
        .map_err(|_| operation_failed())?
        .valid_domain_names(SystemTime::now()))
}

pub(super) fn import_error(error: ImportError) -> Response {
    let status = match error {
        ImportError::TooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::BAD_REQUEST,
    };
    (status, Json(json!({"error": error.to_string()}))).into_response()
}

pub(super) fn invalid_candidate(_: anyhow::Error) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid Web import configuration")
}

pub(super) fn operation_failed() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "configuration operation failed",
    )
}
