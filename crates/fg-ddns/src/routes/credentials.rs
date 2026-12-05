//! Revision-bound edits for disabled, saved DDNS tasks.

use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header::CACHE_CONTROL},
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_config::ConfigStore;
use hmac::{KeyInit, Mac, SimpleHmac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::Semaphore;

use super::{
    ManagedCredentials, remote, stage_credentials, unique_managed_task, valid_key,
    with_managed_config,
};
use crate::model::Task;

const PATH: &str = "/api/ddns/tasks/{key}/credentials/conditional";
const MAX_BODY: u64 = 16 * 1024;

#[derive(Serialize, schemars::JsonSchema)]
struct CredentialRevision {
    provider: String,
    /// Opaque revision of this task and the exact saved DDNS document.
    revision: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ConditionalReplacement {
    /// Revision from the last successful inspection of the same task.
    revision: String,
    /// Full replacement, using the inspected provider.
    replacement: ManagedCredentials,
}

#[derive(Serialize, schemars::JsonSchema)]
struct ReplacementReceipt {
    ok: bool,
}

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
) -> ApiRouter {
    let mut key = [0; 32];
    let revision_key = getrandom::fill(&mut key).ok().map(|_| key);
    let read_store = store.clone();
    let read_worker = worker.clone();
    router
        .modeled_route(
            Method::GET,
            PATH,
            "Inspect the saved provider and revision of a disabled DDNS task",
            RouteModels::default()
                .response::<CredentialRevision>()
                .response_header("cache-control", "Revision responses are not cached")
                .error_response(
                    StatusCode::CONFLICT,
                    "The saved task is ineligible for credential staging",
                ),
            move |Path(task_key): Path<String>| async move {
                let revision_key = operation_key(revision_key, &task_key)?;
                let (mut headers, view) =
                    with_managed_config(read_store, read_worker, move |_, raw, config| {
                        let (_, task) = unique_managed_task(config.tasks, &task_key)?;
                        check_eligible(&task)?;
                        let revision = BASE64URL_NOPAD.encode(
                            authenticator(&revision_key, &task_key, raw)
                                .finalize()
                                .into_bytes()
                                .as_slice(),
                        );
                        Ok((
                            CredentialRevision {
                                provider: task.provider.trim().to_owned(),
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
            "Conditionally stage credentials on a disabled saved DDNS task",
            MAX_BODY,
            RouteModels::default()
                .request::<ConditionalReplacement>()
                .response::<ReplacementReceipt>()
                .response_header(
                    "x-ferrumgate-activation",
                    "Restart is required if the saved credentials changed",
                )
                .error_response(
                    StatusCode::CONFLICT,
                    "The saved task is ineligible or the file changed during the save",
                )
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "The DDNS document changed since inspection",
                ),
            move |Path(task_key): Path<String>, ApiJson(edit): ApiJson<ConditionalReplacement>| {
                replace(store, worker, revision_key, task_key, edit)
            },
        )
}

async fn replace(
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
    revision_key: Option<[u8; 32]>,
    task_key: String,
    edit: ConditionalReplacement,
) -> Result<(HeaderMap, Json<ReplacementReceipt>), ApiError> {
    let revision_key = operation_key(revision_key, &task_key)?;
    let mut revision = [0; 32];
    if edit.revision.len() != 43
        || BASE64URL_NOPAD
            .decode_mut(edit.revision.as_bytes(), &mut revision)
            .is_err()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS credentials revision",
        ));
    }
    with_managed_config(store, worker, move |store, raw, config| {
        let (index, task) = unique_managed_task(config.tasks, &task_key)?;
        check_eligible(&task)?;
        if authenticator(&revision_key, &task_key, raw)
            .verify_slice(&revision)
            .is_err()
        {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "DDNS configuration changed; inspect the saved task again",
            ));
        }
        let changed = stage_credentials(store, raw, index, task, edit.replacement)?;
        Ok((ReplacementReceipt { ok: true }, changed))
    })
    .await
}

fn operation_key(key: Option<[u8; 32]>, task_key: &str) -> Result<[u8; 32], ApiError> {
    if !valid_key(task_key) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
    }
    key.ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "DDNS revision service is unavailable",
        )
    })
}

fn check_eligible(task: &Task) -> Result<(), ApiError> {
    if task.enable || remote::meta_for(task.provider.trim()).is_none() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "credential staging requires a disabled task with a supported provider",
        ));
    }
    Ok(())
}

fn authenticator(key: &[u8; 32], task_key: &str, raw: &[u8]) -> SimpleHmac<Sha256> {
    let mut mac = SimpleHmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"ferrumgate:ddns-credentials:v1\0");
    mac.update(task_key.as_bytes());
    mac.update(b"\0");
    mac.update(raw);
    mac
}
