use std::sync::Arc;

use anyhow::Result;
#[cfg(unix)]
use axum::extract::{Query, rejection::QueryRejection};
use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_backup::{ManagerError, Module, model::LocalSettingsUpdate};
#[cfg(unix)]
use fg_backup::{
    RestoreOptions,
    model::{
        ArchiveVerificationReceipt, LocalAutomaticBackupPolicyPreview, LocalBackupPolicy,
        LocalBackupPolicyPreview,
    },
    runtime::LocalBackupFields,
};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use serde_json::json;

const SETTINGS_PATH: &str = "/api/backup/settings";

#[derive(schemars::JsonSchema, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ManualRunReceipt {
    /// Opaque identifier also reported by backup status while this run is active or latest.
    run_id: String,
    started_at: String,
}

#[cfg(unix)]
const PREFLIGHT_PATH: &str = "/api/backup/local/{name}/preflight";

#[cfg(unix)]
const PREFLIGHT_RECHECK_PATH: &str = "/api/backup/local/{name}/preflight/recheck";

#[cfg(unix)]
const UPLOAD_PREFLIGHT_PATH: &str = "/api/system/restore/preflight";

#[cfg(unix)]
const UPLOAD_PREFLIGHT_RECHECK_PATH: &str = "/api/system/restore/preflight/recheck";

#[cfg(unix)]
const RESTORE_CANDIDATE_PATH: &str = "/api/system/restore/candidate";

#[cfg(unix)]
const RESTORE_LOCAL_CANDIDATE_PATH: &str = "/api/system/restore/candidate/local/{name}";

#[cfg(unix)]
const RESTORE_CANDIDATE_RECHECK_PATH: &str = "/api/system/restore/candidate/recheck";

#[cfg(unix)]
const RESTORE_CANDIDATE_RETENTION_PATH: &str =
    "/api/system/restore/candidate/apply-backup-retention";

#[cfg(unix)]
const RESTORE_CANDIDATE_SCHEDULE_PATH: &str = "/api/system/restore/candidate/apply-backup-schedule";

#[cfg(unix)]
const RESTORE_CANDIDATE_SCHEDULE_AND_RETENTION_PATH: &str =
    "/api/system/restore/candidate/apply-backup-schedule-and-retention";

#[cfg(unix)]
const RESTORE_CANDIDATE_POLICY_PREVIEW_PATH: &str =
    "/api/system/restore/candidate/preview-backup-schedule-and-retention";

#[cfg(unix)]
const RESTORE_CANDIDATE_RETENTION_PREVIEW_PATH: &str =
    "/api/system/restore/candidate/preview-backup-retention";

#[cfg(unix)]
const RESTORE_CANDIDATE_SCHEDULE_PREVIEW_PATH: &str =
    "/api/system/restore/candidate/preview-backup-schedule";

#[cfg(unix)]
const RESTORE_CANDIDATE_AUTOMATIC_PREVIEW_PATH: &str =
    "/api/system/restore/candidate/preview-backup-local-policy";

#[cfg(unix)]
const RESTORE_CANDIDATE_AUTOMATIC_PATH: &str =
    "/api/system/restore/candidate/apply-backup-local-policy";

#[cfg(unix)]
const UPLOAD_PREFLIGHT_PASSWORD: &str = "x-backup-password";

#[cfg(unix)]
const RETENTION_PATH: &str = "/api/backup/retention-preview";

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EncryptedPreflight {
    #[serde(default)]
    password: String,
    /// Preserve the current account and token files.
    #[serde(default = "default_keep_account")]
    keep_account: bool,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalPreflightQuery {
    /// Preserve the current account and token files.
    #[serde(default = "default_keep_account")]
    keep_account: bool,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalPreflightRecheck {
    /// SHA-256 of the original archive bytes from the preview.
    archive_sha256: String,
    /// Configuration target revision from the same preview.
    configuration_revision: String,
    /// Account preservation policy selected for the preview.
    keep_account: bool,
    /// Decryption password for an encrypted archive.
    password: Option<String>,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalRestoreCandidate {
    /// Exact archive revision from the local backup listing.
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    archive_revision: String,
    /// SHA-256 from the local keep-account preflight.
    archive_sha256: String,
    /// Configuration revision from the same preflight.
    configuration_revision: String,
    /// Decryption password for an encrypted archive.
    password: Option<String>,
}

#[cfg(unix)]
fn default_keep_account() -> bool {
    RestoreOptions::default().keep_account
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ArchiveVerification {
    /// Expected SHA-256 as 64 hexadecimal characters.
    sha256: String,
    /// Size from the selected archive listing, checked before hashing.
    expected_bytes: Option<u64>,
    /// Opaque metadata revision from the selected archive listing, checked before hashing.
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    expected_revision: Option<String>,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalDownloadQuery {
    /// Archive revision from the local listing, checked before streaming.
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    expected_revision: Option<String>,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UploadPreflightQuery {
    /// Compare the validated archive with the current configuration.
    #[serde(default)]
    compare: bool,
    /// Preserve the current account and token files.
    #[serde(default = "default_keep_account")]
    keep_account: bool,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UploadPreflightRecheckQuery {
    /// SHA-256 of the original archive bytes from the comparison.
    archive_sha256: String,
    /// Configuration target revision from the same comparison.
    configuration_revision: String,
    /// Account preservation policy selected for the comparison.
    keep_account: bool,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreCandidateQuery {
    candidate_id: String,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreCandidateRetention {
    candidate_id: String,
    archive_sha256: String,
    configuration_revision: String,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Serialize)]
struct SingleBackupPolicyPreview<T> {
    current: T,
    archived: T,
}

#[cfg(unix)]
impl<T: From<LocalBackupPolicy>> From<LocalBackupPolicyPreview> for SingleBackupPolicyPreview<T> {
    fn from(preview: LocalBackupPolicyPreview) -> Self {
        Self {
            current: preview.current.into(),
            archived: preview.archived.into(),
        }
    }
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupRetentionFields {
    keep_count: u32,
    keep_days: u32,
}

#[cfg(unix)]
impl From<LocalBackupPolicy> for BackupRetentionFields {
    fn from(policy: LocalBackupPolicy) -> Self {
        Self {
            keep_count: policy.keep_count,
            keep_days: policy.keep_days,
        }
    }
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Serialize)]
struct BackupScheduleFields {
    schedule: String,
}

#[cfg(unix)]
impl From<LocalBackupPolicy> for BackupScheduleFields {
    fn from(policy: LocalBackupPolicy) -> Self {
        Self {
            schedule: policy.schedule,
        }
    }
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Serialize)]
struct RestoreCandidateReceipt {
    changed: bool,
}

#[cfg(unix)]
#[derive(schemars::JsonSchema, serde::Deserialize)]
struct RetentionPreviewQuery {
    /// Include metadata and the policy limits exceeded by each selected archive.
    #[serde(default)]
    details: bool,
}

#[cfg(unix)]
impl RetentionPreviewQuery {
    fn details_requested(query: Result<Query<Self>, QueryRejection>) -> Result<bool, ApiError> {
        query
            .map(|Query(query)| query.details)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid retention preview query"))
    }
}

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    events: EventBus,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "backup")
    {
        return Ok(None);
    }
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    #[cfg(unix)]
    let router = {
        let manager = module.manager();
        let preview = manager.clone();
        let propose = manager.clone();
        let export = manager.clone();
        let router = router
            .stream_route(
                Method::GET,
                "/api/system/backup",
                "Download the current configuration as a private ZIP archive",
                fg_admin::StreamPolicy::WritersOnly,
                move || async move {
                    fg_backup::routes::download_current(&export)
                        .await
                        .map_err(api_error)
                },
            )
            .modeled_route(
                Method::GET,
                RETENTION_PATH,
                "Preview local backup retention",
                RouteModels::default().query::<RetentionPreviewQuery>(),
                move |query: Result<Query<RetentionPreviewQuery>, QueryRejection>| async move {
                    let result = if RetentionPreviewQuery::details_requested(query)? {
                        preview.detailed_local_retention_preview().await
                    } else {
                        preview.local_retention_preview().await
                    };
                    result.map(Json).map_err(retention_error)
                },
            )
            .modeled_upload_route(
                Method::POST,
                RETENTION_PATH,
                "Preview proposed local backup retention without saving it",
                1024,
                RouteModels::default().query::<RetentionPreviewQuery>(),
                move |query: Result<Query<RetentionPreviewQuery>, QueryRejection>,
                      ApiJson(policy): ApiJson<fg_backup::RetentionPolicy>| async move {
                    let result = if RetentionPreviewQuery::details_requested(query)? {
                        propose
                            .detailed_proposed_local_retention_preview(policy)
                            .await
                    } else {
                        propose.proposed_local_retention_preview(policy).await
                    };
                    result.map(Json).map_err(retention_error)
                },
            );
        let preflight = manager.clone();
        let encrypted_preflight = manager.clone();
        let recheck = manager.clone();
        let verify = manager.clone();
        let upload_preflight = manager.clone();
        let upload_recheck = manager.clone();
        let router = router
            .modeled_route(
                Method::GET,
                PREFLIGHT_PATH,
                "Check a local backup archive without restoring it",
                RouteModels::default().query::<LocalPreflightQuery>(),
                move |axum::extract::Path(name): axum::extract::Path<String>,
                      query: Result<Query<LocalPreflightQuery>, QueryRejection>| async move {
                    let Query(query) = query.map_err(|_| invalid_preflight_query())?;
                    preflight
                        .local_restore_preflight(
                            name,
                            RestoreOptions {
                                password: None,
                                keep_account: query.keep_account,
                            },
                        )
                        .await
                        .map(Json)
                        .map_err(preflight_error)
                },
            )
            .modeled_upload_route(
                Method::POST,
                PREFLIGHT_PATH,
                "Check an encrypted local backup without restoring it",
                4 * 1024,
                RouteModels::default().request::<EncryptedPreflight>(),
                move |axum::extract::Path(name): axum::extract::Path<String>,
                      ApiJson(body): ApiJson<EncryptedPreflight>| async move {
                    encrypted_preflight
                        .local_restore_preflight(
                            name,
                            RestoreOptions {
                                password: Some(body.password),
                                keep_account: body.keep_account,
                            },
                        )
                        .await
                        .map(Json)
                        .map_err(preflight_error)
                },
            )
            .modeled_upload_route(
                Method::POST,
                PREFLIGHT_RECHECK_PATH,
                "Recheck a local restore preview without restoring the archive",
                4 * 1024,
                RouteModels::default()
                    .request::<LocalPreflightRecheck>()
                    .response_status(StatusCode::NO_CONTENT),
                move |axum::extract::Path(name): axum::extract::Path<String>,
                      ApiJson(body): ApiJson<LocalPreflightRecheck>| async move {
                    validate_preview_identities(
                        &body.archive_sha256,
                        &body.configuration_revision,
                    )?;
                    let matches = recheck
                        .recheck_local_restore(
                            name,
                            RestoreOptions {
                                password: body.password,
                                keep_account: body.keep_account,
                            },
                            &body.archive_sha256,
                            &body.configuration_revision,
                        )
                        .await
                        .map_err(preflight_error)?;
                    recheck_status(matches)
                },
            )
            .modeled_upload_route(
                Method::POST,
                "/api/backup/local/{name}/verify",
                "Compare a local backup archive with an expected SHA-256 digest",
                1024,
                RouteModels::default()
                    .request::<ArchiveVerification>()
                    .response::<ArchiveVerificationReceipt>()
                    .response_header("cache-control", "Verification receipts are not stored")
                    .error_response(
                        StatusCode::CONFLICT,
                        "The archive changed or verification is busy",
                    ),
                move |axum::extract::Path(name): axum::extract::Path<String>,
                      ApiJson(body): ApiJson<ArchiveVerification>| async move {
                    let mut expected = [0; 32];
                    if body.sha256.len() != 64
                        || !body.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
                    {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "sha256 must contain 64 hexadecimal digits",
                        ));
                    }
                    if body
                        .expected_revision
                        .as_deref()
                        .is_some_and(|revision| !valid_archive_revision(revision))
                    {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "expectedRevision must contain 64 lowercase hexadecimal digits",
                        ));
                    }
                    let (digit_pairs, _) = body.sha256.as_bytes().as_chunks::<2>();
                    for (digit_pair, byte) in digit_pairs.iter().zip(&mut expected) {
                        let digits = std::str::from_utf8(digit_pair).expect("validated ASCII hex");
                        *byte = u8::from_str_radix(digits, 16).expect("validated hex byte");
                    }
                    verify
                        .verify_local_archive(
                            name,
                            expected,
                            body.expected_bytes,
                            body.expected_revision,
                        )
                        .await
                        .map(|receipt| {
                            (
                                [(axum::http::header::CACHE_CONTROL, "no-store")],
                                Json(receipt),
                            )
                        })
                        .map_err(preflight_error)
                },
            )
            .modeled_upload_route(
                Method::POST,
                UPLOAD_PREFLIGHT_PATH,
                "Check a plain or encrypted backup upload without restoring it",
                fg_backup::model::limits::MAX_UPLOAD_BYTES as u64,
                RouteModels::default().query::<UploadPreflightQuery>(),
                move |query: Result<Query<UploadPreflightQuery>, QueryRejection>,
                      headers: HeaderMap,
                      body: axum::body::Body| async move {
                    let Query(query) = query.map_err(|_| invalid_preflight_query())?;
                    let password = upload_preflight_password(&headers)?;
                    upload_preflight
                        .uploaded_restore_preflight(
                            body,
                            query.compare,
                            RestoreOptions {
                                password,
                                keep_account: query.keep_account,
                            },
                        )
                        .await
                        .map(Json)
                        .map_err(preflight_error)
                },
            )
            .modeled_upload_route(
                Method::POST,
                UPLOAD_PREFLIGHT_RECHECK_PATH,
                "Recheck a compared backup upload without restoring the archive",
                fg_backup::model::limits::MAX_UPLOAD_BYTES as u64,
                RouteModels::default()
                    .query::<UploadPreflightRecheckQuery>()
                    .response_status(StatusCode::NO_CONTENT),
                move |query: Result<Query<UploadPreflightRecheckQuery>, QueryRejection>,
                      headers: HeaderMap,
                      body: axum::body::Body| async move {
                    let Query(query) = query.map_err(|_| invalid_preflight_query())?;
                    validate_preview_identities(
                        &query.archive_sha256,
                        &query.configuration_revision,
                    )?;
                    let password = upload_preflight_password(&headers)?;
                    let matches = upload_recheck
                        .recheck_uploaded_restore(
                            body,
                            RestoreOptions {
                                password,
                                keep_account: query.keep_account,
                            },
                            &query.archive_sha256,
                            &query.configuration_revision,
                        )
                        .await
                        .map_err(preflight_error)?;
                    recheck_status(matches)
                },
            );
        mount_restore_candidates(router, &manager).modeled_route(
            Method::GET,
            "/api/backup/local/{name}",
            "Download a local configuration archive",
            RouteModels::default()
                .query::<LocalDownloadQuery>()
                .stream(
                    fg_admin::StreamPolicy::WritersOnly,
                    &["application/zip", "application/octet-stream"],
                )
                .response_header("cache-control", "Backup downloads are not stored")
                .error_response(
                    StatusCode::CONFLICT,
                    "The archive changed or downloads are busy",
                ),
            move |axum::extract::Path(name): axum::extract::Path<String>,
                  query: Result<Query<LocalDownloadQuery>, QueryRejection>| async move {
                let no_store = [(axum::http::header::CACHE_CONTROL, "no-store")];
                let expected_revision = match query {
                    Ok(Query(query))
                        if query
                            .expected_revision
                            .as_deref()
                            .is_none_or(valid_archive_revision) =>
                    {
                        query.expected_revision
                    }
                    _ => {
                        return (
                            no_store,
                            Err(ApiError::new(
                                StatusCode::BAD_REQUEST,
                                "expectedRevision must contain 64 lowercase hexadecimal digits",
                            )),
                        );
                    }
                };
                let result = fg_backup::routes::local_download(&manager, &name, expected_revision)
                    .await
                    .map_err(|error| match error {
                        ManagerError::BadRequest(_) => {
                            ApiError::new(StatusCode::BAD_REQUEST, "invalid backup archive request")
                        }
                        ManagerError::NotFound(_) => {
                            ApiError::new(StatusCode::NOT_FOUND, "backup not found")
                        }
                        ManagerError::Forbidden(_) => {
                            ApiError::new(StatusCode::FORBIDDEN, "backup not accessible")
                        }
                        ManagerError::ArchiveRevisionChanged => {
                            ApiError::new(StatusCode::CONFLICT, "backup archive revision changed")
                        }
                        other => api_error(other),
                    });
                (no_store, result)
            },
        )
    };
    let settings = module.manager();
    let stage = settings.clone();
    let status = settings.clone();
    let list = settings.clone();
    let run = settings.clone();
    let start_run = settings.clone();
    router
        .route(
            Method::GET,
            SETTINGS_PATH,
            "Get masked backup settings",
            move || async move {
                settings
                    .staged_local_settings()
                    .await
                    .map(Json)
                    .map_err(settings_error)
            },
        )
        .route(
            Method::PUT,
            SETTINGS_PATH,
            "Stage local backup schedule and retention settings",
            move |ApiJson(update): ApiJson<LocalSettingsUpdate>| async move {
                let (settings, changed) = stage
                    .stage_local_settings(update)
                    .await
                    .map_err(settings_error)?;
                let mut headers = HeaderMap::new();
                if changed {
                    headers.insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("restart"),
                    );
                }
                Ok::<_, ApiError>((headers, Json(settings)))
            },
        )
        .route(
            Method::GET,
            "/api/backup/status",
            "Get local backup status",
            move || async move {
                (
                    [(
                        axum::http::header::CACHE_CONTROL,
                        HeaderValue::from_static("no-store"),
                    )],
                    Json(status.status()),
                )
            },
        )
        .route(
            Method::GET,
            "/api/backup/list",
            "List local backup metadata",
            move || async move {
                let entries = list.local_metadata().await.map_err(api_error)?;
                Ok::<_, ApiError>(Json(json!({
                    "backups": entries,
                    "localDownloadAvailable": cfg!(unix),
                })))
            },
        )
        .route(
            Method::POST,
            "/api/backup/run",
            "Create a local configuration backup",
            move || async move { run.run_managed_backup().await.map(Json).map_err(api_error) },
        )
        .modeled_route(
            Method::POST,
            "/api/backup/run-async",
            "Start a local backup and observe its result through backup status",
            RouteModels::default()
                .response::<ManualRunReceipt>()
                .response_status(StatusCode::ACCEPTED)
                .response_header("cache-control", "The receipt is not cacheable")
                .error_response(StatusCode::CONFLICT, "Backup runtime is busy or draining"),
            move || async move {
                let admitted = start_run.start_manual_backup().map_err(api_error)?;
                let receipt = ManualRunReceipt {
                    run_id: admitted.run_id,
                    started_at: admitted.started_at,
                };
                Ok::<_, ApiError>((
                    StatusCode::ACCEPTED,
                    [(
                        axum::http::header::CACHE_CONTROL,
                        HeaderValue::from_static("no-store"),
                    )],
                    Json(receipt),
                ))
            },
        )
}

#[cfg(unix)]
fn mount_restore_candidates(
    router: ApiRouter,
    manager: &Arc<fg_backup::BackupManager>,
) -> ApiRouter {
    let router = mount_backup_policy_preview::<LocalBackupPolicyPreview>(
        router,
        manager,
        RESTORE_CANDIDATE_POLICY_PREVIEW_PATH,
        "Compare the saved and archived local backup schedule and retention settings",
        LocalBackupFields::ScheduleAndRetention,
    );
    let router = mount_backup_policy_preview::<SingleBackupPolicyPreview<BackupRetentionFields>>(
        router,
        manager,
        RESTORE_CANDIDATE_RETENTION_PREVIEW_PATH,
        "Compare only the saved and archived local backup retention settings",
        LocalBackupFields::Retention,
    );
    let router = mount_backup_policy_preview::<SingleBackupPolicyPreview<BackupScheduleFields>>(
        router,
        manager,
        RESTORE_CANDIDATE_SCHEDULE_PREVIEW_PATH,
        "Compare only the saved and archived local backup schedules",
        LocalBackupFields::Schedule,
    );
    let stage = manager.clone();
    let stage_local = manager.clone();
    let inspect = manager.clone();
    let discard = manager.clone();
    let recheck = manager.clone();
    let retain = manager.clone();
    let schedule = manager.clone();
    let schedule_and_retention = manager.clone();
    let preview_automatic = manager.clone();
    let apply_automatic = manager.clone();
    router
        .modeled_upload_route(
            Method::POST,
            RESTORE_CANDIDATE_PATH,
            "Stage a validated restore archive in memory for up to five minutes",
            fg_backup::model::limits::MAX_RESTORE_CANDIDATE_BYTES as u64,
            RouteModels::default()
                .query::<UploadPreflightRecheckQuery>()
                .binary_request()
                .response_status(StatusCode::CREATED),
            move |query: Result<Query<UploadPreflightRecheckQuery>, QueryRejection>,
                  headers: HeaderMap,
                  body: axum::body::Body| async move {
                let Query(query) = query.map_err(|_| invalid_preflight_query())?;
                if !query.keep_account {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "restore candidates must preserve current accounts",
                    ));
                }
                validate_preview_identities(&query.archive_sha256, &query.configuration_revision)?;
                let password = upload_preflight_password(&headers)?;
                let candidate = stage
                    .stage_uploaded_restore(
                        body,
                        password,
                        &query.archive_sha256,
                        &query.configuration_revision,
                    )
                    .await
                    .map_err(candidate_error)?;
                Ok((StatusCode::CREATED, Json(candidate)))
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTORE_LOCAL_CANDIDATE_PATH,
            "Stage an observed local backup archive in memory for up to five minutes",
            4 * 1024,
            RouteModels::default()
                .request::<LocalRestoreCandidate>()
                .response::<fg_backup::RestoreCandidate>()
                .response_status(StatusCode::CREATED)
                .error_response(StatusCode::CONFLICT, "The archive, preview or candidate slot changed")
                .error_response(StatusCode::PAYLOAD_TOO_LARGE, "The archive exceeds the restore candidate size limit")
                .error_response(StatusCode::UNPROCESSABLE_ENTITY, "The archive requires a decryption password"),
            move |axum::extract::Path(name): axum::extract::Path<String>,
                  ApiJson(body): ApiJson<LocalRestoreCandidate>| async move {
                validate_preview_identities(&body.archive_sha256, &body.configuration_revision)?;
                if !valid_archive_revision(&body.archive_revision) {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "archiveRevision must contain 64 lowercase hexadecimal digits",
                    ));
                }
                let candidate = stage_local
                    .stage_local_restore(
                        name,
                        body.archive_revision,
                        body.password,
                        &body.archive_sha256,
                        &body.configuration_revision,
                    )
                    .await
                    .map_err(candidate_error)?;
                Ok((StatusCode::CREATED, Json(candidate)))
            },
        )
        .route(
            Method::GET,
            RESTORE_CANDIDATE_PATH,
            "Read metadata for the active in-memory restore candidate",
            move || async move {
                inspect
                    .restore_candidate()
                    .map(Json)
                    .map_err(candidate_error)
            },
        )
        .modeled_route(
            Method::DELETE,
            RESTORE_CANDIDATE_PATH,
            "Discard the identified in-memory restore candidate",
            RouteModels::default()
                .query::<RestoreCandidateQuery>()
                .response_status(StatusCode::NO_CONTENT),
            move |query: Result<Query<RestoreCandidateQuery>, QueryRejection>| async move {
                let Query(request) = query.map_err(|_| invalid_preflight_query())?;
                validate_candidate_id(&request.candidate_id)?;
                discard
                    .discard_restore_candidate(&request.candidate_id)
                    .map_err(candidate_error)?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTORE_CANDIDATE_RECHECK_PATH,
            "Check the staged restore archive against the current configuration",
            1024,
            RouteModels::default()
                .request::<RestoreCandidateQuery>()
                .response_status(StatusCode::NO_CONTENT),
            move |headers: HeaderMap, ApiJson(request): ApiJson<RestoreCandidateQuery>| async move {
                validate_candidate_id(&request.candidate_id)?;
                let password = upload_preflight_password(&headers)?;
                let matches = recheck
                    .recheck_restore_candidate(&request.candidate_id, password)
                    .await
                    .map_err(candidate_error)?;
                recheck_status(matches)
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTORE_CANDIDATE_RETENTION_PATH,
            "Restore only the local backup retention settings after rechecking the selected candidate",
            1024,
            RouteModels::default()
                .request::<RestoreCandidateRetention>()
                .response::<RestoreCandidateReceipt>()
                .response_header("x-ferrumgate-activation", "Changed retention settings take effect after restart")
                .error_response(StatusCode::CONFLICT, "Candidate or configuration changed, or a transaction is pending"),
            move |headers: HeaderMap, ApiJson(request): ApiJson<RestoreCandidateRetention>| async move {
                validate_candidate_id(&request.candidate_id)?;
                validate_preview_identities(&request.archive_sha256, &request.configuration_revision)?;
                let password = upload_preflight_password(&headers)?;
                let changed = retain
                    .restore_candidate_retention(
                        request.candidate_id,
                        password,
                        &request.archive_sha256,
                        &request.configuration_revision,
                    )
                    .await
                    .map_err(candidate_error)?;
                Ok::<_, ApiError>(restore_candidate_receipt(changed))
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTORE_CANDIDATE_SCHEDULE_PATH,
            "Restore only the local backup schedule after rechecking the selected candidate",
            1024,
            RouteModels::default()
                .request::<RestoreCandidateRetention>()
                .response::<RestoreCandidateReceipt>()
                .response_header("x-ferrumgate-activation", "Changed schedules take effect after restart")
                .error_response(StatusCode::CONFLICT, "Candidate or configuration changed, or a transaction is pending"),
            move |headers: HeaderMap, ApiJson(request): ApiJson<RestoreCandidateRetention>| async move {
                validate_candidate_id(&request.candidate_id)?;
                validate_preview_identities(&request.archive_sha256, &request.configuration_revision)?;
                let password = upload_preflight_password(&headers)?;
                let changed = schedule
                    .restore_candidate_schedule(
                        request.candidate_id,
                        password,
                        &request.archive_sha256,
                        &request.configuration_revision,
                    )
                    .await
                    .map_err(candidate_error)?;
                Ok::<_, ApiError>(restore_candidate_receipt(changed))
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTORE_CANDIDATE_SCHEDULE_AND_RETENTION_PATH,
            "Restore the local backup schedule and retention settings together after rechecking the selected candidate",
            1024,
            RouteModels::default()
                .request::<RestoreCandidateRetention>()
                .response::<RestoreCandidateReceipt>()
                .response_header("x-ferrumgate-activation", "Changed schedule and retention settings take effect after restart")
                .error_response(StatusCode::CONFLICT, "Candidate or configuration changed, or a transaction is pending"),
            move |headers: HeaderMap, ApiJson(request): ApiJson<RestoreCandidateRetention>| async move {
                validate_candidate_id(&request.candidate_id)?;
                validate_preview_identities(&request.archive_sha256, &request.configuration_revision)?;
                let password = upload_preflight_password(&headers)?;
                let changed = schedule_and_retention
                    .restore_candidate_schedule_and_retention(
                        request.candidate_id,
                        password,
                        &request.archive_sha256,
                        &request.configuration_revision,
                    )
                    .await
                    .map_err(candidate_error)?;
                Ok::<_, ApiError>(restore_candidate_receipt(changed))
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTORE_CANDIDATE_AUTOMATIC_PREVIEW_PATH,
            "Compare saved and archived local backup enablement, schedule and retention settings",
            1024,
            RouteModels::default()
                .request::<RestoreCandidateRetention>()
                .response::<LocalAutomaticBackupPolicyPreview>()
                .response_header("cache-control", "Policy preview responses are not stored")
                .error_response(StatusCode::CONFLICT, "Candidate or configuration changed, or a transaction is pending"),
            move |headers: HeaderMap, ApiJson(request): ApiJson<RestoreCandidateRetention>| async move {
                validate_candidate_id(&request.candidate_id)?;
                validate_preview_identities(&request.archive_sha256, &request.configuration_revision)?;
                let password = upload_preflight_password(&headers)?;
                let policy = preview_automatic
                    .preview_candidate_automatic_policy(
                        request.candidate_id,
                        password,
                        &request.archive_sha256,
                        &request.configuration_revision,
                    )
                    .await
                    .map_err(candidate_error)?;
                Ok::<_, ApiError>(([(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"))], Json(policy)))
            },
        )
        .modeled_upload_route(
            Method::POST,
            RESTORE_CANDIDATE_AUTOMATIC_PATH,
            "Restore local backup enablement, schedule and retention after rechecking the candidate",
            1024,
            RouteModels::default()
                .request::<RestoreCandidateRetention>()
                .response::<RestoreCandidateReceipt>()
                .response_header("x-ferrumgate-activation", "Changed backup policy takes effect after restart")
                .error_response(StatusCode::CONFLICT, "Candidate or configuration changed, or a transaction is pending"),
            move |headers: HeaderMap, ApiJson(request): ApiJson<RestoreCandidateRetention>| async move {
                validate_candidate_id(&request.candidate_id)?;
                validate_preview_identities(&request.archive_sha256, &request.configuration_revision)?;
                let password = upload_preflight_password(&headers)?;
                let changed = apply_automatic
                    .restore_candidate_automatic_policy(
                        request.candidate_id,
                        password,
                        &request.archive_sha256,
                        &request.configuration_revision,
                    )
                    .await
                    .map_err(candidate_error)?;
                Ok::<_, ApiError>(restore_candidate_receipt(changed))
            },
        )
}

#[cfg(unix)]
fn mount_backup_policy_preview<T>(
    router: ApiRouter,
    manager: &Arc<fg_backup::BackupManager>,
    path: &str,
    summary: &'static str,
    fields: LocalBackupFields,
) -> ApiRouter
where
    T: From<LocalBackupPolicyPreview> + schemars::JsonSchema + serde::Serialize + 'static,
{
    let manager = manager.clone();
    router.modeled_upload_route(
        Method::POST,
        path,
        summary,
        1024,
        RouteModels::default()
            .request::<RestoreCandidateRetention>()
            .response::<T>()
            .response_header("cache-control", "Policy preview responses are not stored")
            .error_response(
                StatusCode::CONFLICT,
                "Candidate or configuration changed, or a transaction is pending",
            ),
        move |headers: HeaderMap, ApiJson(request): ApiJson<RestoreCandidateRetention>| async move {
            validate_candidate_id(&request.candidate_id)?;
            validate_preview_identities(&request.archive_sha256, &request.configuration_revision)?;
            let password = upload_preflight_password(&headers)?;
            let policy = manager
                .preview_candidate_local_policy(
                    request.candidate_id,
                    password,
                    &request.archive_sha256,
                    &request.configuration_revision,
                    fields,
                )
                .await
                .map_err(candidate_error)?;
            Ok::<_, ApiError>((
                [(
                    axum::http::header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store"),
                )],
                Json(T::from(policy)),
            ))
        },
    )
}

#[cfg(unix)]
fn restore_candidate_receipt(changed: bool) -> (HeaderMap, Json<RestoreCandidateReceipt>) {
    let mut headers = HeaderMap::new();
    if changed {
        headers.insert(
            "x-ferrumgate-activation",
            HeaderValue::from_static("restart"),
        );
    }
    (headers, Json(RestoreCandidateReceipt { changed }))
}

#[cfg(unix)]
fn validate_candidate_id(id: &str) -> Result<(), ApiError> {
    if id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid restore candidate identity",
        ))
    }
}

#[cfg(unix)]
fn candidate_error(error: ManagerError) -> ApiError {
    match error {
        ManagerError::NotFound(_) => {
            ApiError::new(StatusCode::NOT_FOUND, "restore candidate is unavailable")
        }
        ManagerError::Conflict(_) => ApiError::new(
            StatusCode::CONFLICT,
            "restore candidate is busy or its preview has changed",
        ),
        other => preflight_error(other),
    }
}

#[cfg(unix)]
fn retention_error(error: ManagerError) -> ApiError {
    match error {
        ManagerError::BadRequest(_) => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "backup directory exceeds scan limit",
        ),
        ManagerError::Forbidden(_) | ManagerError::NotFound(_) => {
            ApiError::new(StatusCode::FORBIDDEN, "backup directory not accessible")
        }
        error @ ManagerError::Validation(_) => settings_error(error),
        other => api_error(other),
    }
}

#[cfg(unix)]
fn upload_preflight_password(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all(UPLOAD_PREFLIGHT_PASSWORD).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid backup preflight password header",
        )
    };
    if values.next().is_some()
        || value.as_bytes().len() > fg_backup::model::limits::MAX_PASSWORD_LEN
    {
        return Err(invalid());
    }
    let value = std::str::from_utf8(value.as_bytes()).map_err(|_| invalid())?;
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

#[cfg(unix)]
fn invalid_preflight_query() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid backup preflight query")
}

#[cfg(unix)]
fn validate_preview_identities(
    archive_sha256: &str,
    configuration_revision: &str,
) -> Result<(), ApiError> {
    if [archive_sha256, configuration_revision]
        .into_iter()
        .all(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "restore preview identities must contain 64 hexadecimal digits",
        ))
    }
}

#[cfg(unix)]
fn valid_archive_revision(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(unix)]
fn recheck_status(matches: bool) -> Result<StatusCode, ApiError> {
    matches
        .then_some(StatusCode::NO_CONTENT)
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "restore preview has changed"))
}

#[cfg(unix)]
fn preflight_error(error: ManagerError) -> ApiError {
    use fg_backup::{RestoreError, archive::ArchiveError};

    let (status, message) = match error {
        ManagerError::BadRequest(_) => (StatusCode::BAD_REQUEST, "invalid backup archive request"),
        ManagerError::NotFound(_) => (StatusCode::NOT_FOUND, "backup not found"),
        ManagerError::Forbidden(_) => (StatusCode::FORBIDDEN, "backup not accessible"),
        ManagerError::ArchiveSizeChanged => (StatusCode::CONFLICT, "backup archive size changed"),
        ManagerError::ArchiveRevisionChanged => {
            (StatusCode::CONFLICT, "backup archive revision changed")
        }
        ManagerError::UploadTimedOut => (StatusCode::REQUEST_TIMEOUT, "backup upload timed out"),
        ManagerError::Restore(RestoreError::PayloadTooLarge { .. }) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup exceeds preflight size limit",
        ),
        ManagerError::Restore(RestoreError::Archive(ArchiveError::EntryCountExceeded {
            ..
        })) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup exceeds preflight entry count limit",
        ),
        ManagerError::Restore(RestoreError::Archive(ArchiveError::SingleFileTooLarge {
            ..
        })) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup entry exceeds preflight size limit",
        ),
        ManagerError::Restore(RestoreError::Archive(ArchiveError::TotalSizeTooLarge {
            ..
        })) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup exceeds expanded preflight size limit",
        ),
        ManagerError::Restore(RestoreError::PasswordRequired) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "encrypted backup preflight requires decryption",
        ),
        ManagerError::Restore(RestoreError::MissingAccountConfig) => (
            StatusCode::BAD_REQUEST,
            "backup archive does not contain account.json",
        ),
        ManagerError::Restore(_) => (StatusCode::BAD_REQUEST, "invalid backup archive"),
        other => return api_error(other),
    };
    ApiError::new(status, message)
}

fn settings_error(error: ManagerError) -> ApiError {
    match error {
        ManagerError::Validation(problems) => {
            let message = match problems.first().map(|problem| problem.field.as_str()) {
                Some("schedule") => "invalid backup schedule",
                Some("keepCount") => "invalid backup keepCount",
                Some("keepDays") => "invalid backup keepDays",
                _ => "invalid backup settings",
            };
            ApiError::new(StatusCode::BAD_REQUEST, message)
        }
        ManagerError::BadRequest(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "backup encryption and destination must be managed separately",
        ),
        ManagerError::Conflict(_) => ApiError::new(
            StatusCode::CONFLICT,
            "backup configuration is busy or has changed",
        ),
        ManagerError::NotFound(_) => {
            ApiError::new(StatusCode::NOT_FOUND, "backup configuration is missing")
        }
        other => api_error(other),
    }
}

fn api_error(error: ManagerError) -> ApiError {
    match error {
        ManagerError::Conflict(_) => ApiError::new(StatusCode::CONFLICT, "backup runtime is busy"),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "local backup operation failed",
        ),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use fg_backup::{RestoreError, archive::ArchiveError, model::limits};

    #[test]
    fn preflight_reports_capacity_without_exposing_archive_details() {
        for (error, status, message) in [
            (
                ArchiveError::EntryCountExceeded {
                    max: limits::MAX_ARCHIVE_ENTRIES,
                },
                StatusCode::PAYLOAD_TOO_LARGE,
                "backup exceeds preflight entry count limit",
            ),
            (
                ArchiveError::SingleFileTooLarge {
                    name: "private-entry.json".into(),
                    max: limits::MAX_SINGLE_FILE_BYTES,
                },
                StatusCode::PAYLOAD_TOO_LARGE,
                "backup entry exceeds preflight size limit",
            ),
            (
                ArchiveError::TotalSizeTooLarge {
                    max: limits::MAX_ARCHIVE_BYTES,
                },
                StatusCode::PAYLOAD_TOO_LARGE,
                "backup exceeds expanded preflight size limit",
            ),
            (
                ArchiveError::InvalidConfigName("private-entry.json".into()),
                StatusCode::BAD_REQUEST,
                "invalid backup archive",
            ),
        ] {
            let response = preflight_error(ManagerError::Restore(RestoreError::Archive(error)));
            assert_eq!(response.status, status);
            assert_eq!(response.message, message);
        }
    }
}
