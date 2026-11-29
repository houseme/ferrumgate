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
        nginx::{ImportError, NginxImportRequest, parse_nginx},
        plan_nginx,
    },
};
use serde_json::json;
use tokio::sync::Semaphore;

const WEB_CONFIG: &str = "webservice";

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(1));
    router.route(
        Method::POST,
        "/api/webservice/import/nginx",
        "Preview or save an Nginx configuration import",
        move |request: Request| {
            let store = store.clone();
            let workers = workers.clone();
            async move { import(store, workers, request).await }
        },
    )
}

async fn import(
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    request: Request,
) -> Result<Response, ApiError> {
    let permit = workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "a Web import is already running",
        )
    })?;
    let ApiJson(NginxImportRequest {
        config,
        apply,
        enable,
    }) = ApiJson::<NginxImportRequest>::from_request(request, &()).await?;
    let read_store = store.clone();
    let (parsed, current, permit) = tokio::task::spawn_blocking(move || {
        let parsed = parse_nginx(&config);
        let current = read_store.load_raw(WEB_CONFIG).and_then(|expected| {
            let current = expected
                .as_deref()
                .map(serde_json::from_slice::<FileConfig>)
                .transpose()?
                .unwrap_or_default();
            Ok((current, if apply { expected } else { None }))
        });
        (parsed, current, permit)
    })
    .await
    .map_err(|_| operation_failed())?;
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            let status = match error {
                ImportError::TooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::BAD_REQUEST,
            };
            return Ok((status, Json(json!({"error": error.to_string()}))).into_response());
        }
    };
    let (current, expected) = current.map_err(|_| operation_failed())?;
    let certs = if parsed
        .servers
        .iter()
        .flat_map(|server| &server.listens)
        .any(|listen| listen.ssl)
    {
        fg_gateway::certs::load(store.dir())
            .await
            .map_err(|_| operation_failed())?
            .valid_domain_names(SystemTime::now())
    } else {
        Vec::new()
    };
    let (planned, permit) =
        tokio::task::spawn_blocking(move || (plan_nginx(&parsed, current, &certs, enable), permit))
            .await
            .map_err(|_| operation_failed())?;
    let (mut report, candidate) = planned
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid Web import configuration"))?;
    if let Some(candidate) = candidate.filter(|_| apply) {
        if enable {
            check_nginx_candidate(&candidate).await.map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "import would create an invalid enabled Web configuration",
                )
            })?;
        }
        report.applied = tokio::task::spawn_blocking(move || {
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
        })?
        .changed;
        if report.applied && enable {
            report.warnings.push("reload FerrumGate to activate imported site rules; listener changes require a restart".to_owned());
        }
    }
    Ok(Json(report).into_response())
}

fn operation_failed() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "configuration operation failed",
    )
}
