//! Revision-bound activation for saved DDNS tasks.

use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header::CACHE_CONTROL},
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_config::ConfigStore;
use hmac::Mac;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::{
    remote, revision, save_task_enable, unique_managed_task, validate_staged_task,
    with_managed_config,
};
use crate::{
    model::{Settings, Task},
    validate::SECRET_MASK,
};

const PATH: &str = "/api/ddns/tasks/{key}/enable-conditional";
const DOMAIN: &[u8] = b"ferrumgate:ddns-task-activation:v1";

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct Observation {
    enable: bool,
    /// Whether the task passes offline validation for activation in this build.
    can_enable: bool,
    /// Opaque revision of this task and the exact saved DDNS document.
    revision: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Update {
    enable: bool,
    /// Revision from a successful activation inspection of the same task.
    revision: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Receipt {
    enable: bool,
}

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
) -> ApiRouter {
    let key = revision::new_key();
    let read_store = store.clone();
    let read_worker = worker.clone();
    router
        .modeled_route(
            Method::GET,
            PATH,
            "Inspect the saved DDNS task activation and its revision",
            RouteModels::default()
                .response::<Observation>()
                .response_header("cache-control", "Revision responses are not cached"),
            move |Path(task_key): Path<String>| async move {
                let key = revision::operation_key(key, &task_key)?;
                let (mut headers, view) =
                    with_managed_config(read_store, read_worker, move |_, raw, config| {
                        let (_, task) = unique_managed_task(config.tasks, &task_key)?;
                        let revision = BASE64URL_NOPAD.encode(
                            revision::authenticator(DOMAIN, &key, &task_key, raw)
                                .finalize()
                                .into_bytes()
                                .as_slice(),
                        );
                        Ok((
                            Observation {
                                enable: task.enable,
                                can_enable: validate_activation(config.settings, task).is_ok(),
                                revision,
                            },
                            false,
                        ))
                    })
                    .await?;
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                Ok::<_, ApiError>((headers, view))
            },
        )
        .modeled_upload_route(
            Method::PUT,
            PATH,
            "Conditionally stage DDNS task activation for the next restart",
            1024,
            RouteModels::default()
                .request::<Update>()
                .response::<Receipt>()
                .response_header(
                    "x-ferrumgate-activation",
                    "Restart is required if activation changed",
                )
                .error_response(
                    StatusCode::BAD_REQUEST,
                    "Invalid revision or task configuration",
                )
                .error_response(
                    StatusCode::CONFLICT,
                    "The saved task is ambiguous or the file changed during the save",
                )
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "The DDNS document changed since inspection",
                ),
            move |Path(task_key): Path<String>, ApiJson(edit): ApiJson<Update>| {
                update(store, worker, key, task_key, edit)
            },
        )
}

async fn update(
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
    key: Option<[u8; 32]>,
    task_key: String,
    edit: Update,
) -> Result<(HeaderMap, Json<Receipt>), ApiError> {
    let key = revision::operation_key(key, &task_key)?;
    let tag = revision::decode(&edit.revision, "invalid DDNS activation revision")?;
    with_managed_config(store, worker, move |store, raw, config| {
        let (index, task) = unique_managed_task(config.tasks, &task_key)?;
        if revision::authenticator(DOMAIN, &key, &task_key, raw)
            .verify_slice(&tag)
            .is_err()
        {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "DDNS configuration changed; inspect the saved task again",
            ));
        }
        let receipt = Receipt {
            enable: edit.enable,
        };
        if task.enable == edit.enable {
            return Ok((receipt, false));
        }
        if edit.enable {
            validate_activation(config.settings, task)?;
        }
        let changed = save_task_enable(store, raw, index, edit.enable)?;
        Ok((receipt, changed))
    })
    .await
}

fn validate_activation(settings: Settings, mut task: Task) -> Result<(), ApiError> {
    if remote::meta_for(task.provider.trim()).is_none()
        || [&task.credentials.id, &task.credentials.secret]
            .into_iter()
            .chain(task.credentials.extra.values())
            .any(|value| value.trim() == SECRET_MASK)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS provider or credentials",
        ));
    }
    task.enable = true;
    validate_staged_task(settings, task)
}
