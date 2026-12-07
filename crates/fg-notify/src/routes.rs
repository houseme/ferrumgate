//! Notify management routes (WP-68 §4): the channel and rule collections,
//! test-send, the event-type catalog, recent deliveries, the pending queue
//! and the settings. The rule collection and diagnostic operations are
//! also registered on the authenticated management API.
//!
//! Endpoints (permission domain `notify`; upstream carries 32 operations
//! for this path prefix including the 4 generic log endpoints
//! `GET|DELETE /api/notify/logs`, `GET /api/notify/logs/export`,
//! `GET /api/notify/logs/sources`, which are served by fg-admin and not
//! mounted here):
//!
//! | Method | Path | Request | Response |
//! |---|---|---|---|
//! | GET | `/api/notify/channels` | — | `[Channel]` (normalized, secrets `********`) |
//! | POST | `/api/notify/channels` | `Channel` | created `Channel` (masked) |
//! | POST | `/api/notify/channels` (managed API) | `{"name","kind":"webhook","config":{"url"},"group"?,"remark"?}` | disabled Webhook draft (masked) |
//! | POST | `/api/notify/channels-delete` | `{"keys":[…]}` | `{"removed":N}` |
//! | PUT | `/api/notify/channels-enable` | `{"keys":[…],"enable":bool}` | `{"changed":N}` (disabling also drops the backlog) |
//! | PUT | `/api/notify/channels-group` | `{"keys":[…],"group":"…"}` | `{"ok":true}` |
//! | PUT | `/api/notify/channels-order` | `{"keys":[…]}` full ordered list | `{"ok":true}` |
//! | PUT | `/api/notify/channels/{key}` | `Channel` | replaced `Channel` (`********`/empty secrets keep the stored ones) |
//! | DELETE | `/api/notify/channels/{key}` | — | `{"removed":1}` (backlog dropped too) |
//! | POST | `/api/notify/channels/{key}/copy` | `Channel` | created `Channel` (fresh key, secrets filled from the source) |
//! | PUT | `/api/notify/channels/{key}/enable` | `{"enable":bool}` | `{"ok":true}` |
//! | PUT | `/api/notify/channels/{key}/metadata` (managed API) | `{"name":string,"remark":string}` | trimmed name and remark |
//! | GET | `/api/notify/channels/{key}/webhook-endpoint` (managed API) | — | masked endpoint and opaque revision of a disabled Webhook draft |
//! | PUT | `/api/notify/channels/{key}/webhook-endpoint` (managed API) | `{"url":string,"revision":string}` | conditionally replace the draft URL, return only masked endpoint and updated revision |
//! | GET | `/api/notify/channels/{key}/webhook-bearer` (managed API) | — | credential presence and opaque draft revision |
//! | PUT | `/api/notify/channels/{key}/webhook-bearer` (managed API) | `{"token":string\|null,"revision":string}` | conditionally replace or clear the credential on a disabled HTTPS draft |
//! | GET | `/api/notify/channels/{key}/webhook-timeout` (managed API) | — | millisecond deadline override and opaque draft revision |
//! | PUT | `/api/notify/channels/{key}/webhook-timeout` (managed API) | `{"timeoutMs":250..10000\|null,"revision":string}` | conditionally shorten the HTTPS draft deadline or restore the default with `null` |
//! | GET | `/api/notify/channels/{key}/secrets` | — | `{"config.<field>": value, …}` unmasked |
//! | POST | `/api/notify/channels/{key}/test` | — | `{"ok":true}` or `500 {"error":…}`; single send, no retry/pending |
//! | GET | `/api/notify/rules` | — | `[Rule]` (normalized) |
//! | POST | `/api/notify/rules` | `Rule` | created `Rule` |
//! | POST | `/api/notify/rules-delete` | `{"keys":[…]}` | `{"removed":N}` |
//! | PUT | `/api/notify/rules-enable` | `{"keys":[…],"enable":bool}` | `{"changed":N}` |
//! | PUT | `/api/notify/rules-group` | `{"keys":[…],"group":"…"}` | `{"ok":true}` |
//! | PUT | `/api/notify/rules-order` | `{"keys":[…]}` | `{"ok":true}` |
//! | PUT | `/api/notify/rules/{key}` | `Rule` | replaced `Rule` |
//! | DELETE | `/api/notify/rules/{key}` | — | `{"removed":1}` |
//! | POST | `/api/notify/rules/{key}/copy` | `Rule` | created `Rule` (fresh key, after the source) |
//! | PUT | `/api/notify/rules/{key}/enable` | `{"enable":bool}` | `{"ok":true}` |
//! | PUT | `/api/notify/rules/{key}/metadata` (managed API) | `{"name":string,"remark":string}` | trimmed name and remark for a disabled rule |
//! | POST | `/api/notify/rules/{key}/preview` (managed API) | `{"event":string,"level"?:string}` | `{"event","level","matched"}` without delivery |
//! | GET | `/api/notify/event-types` | — | `[{"name","defaultLevel","titleKey"}]` (fg-core kinds) |
//! | GET | `/api/notify/history` | optional `event`, `outcome`, `limit` (1–200) | `[{"at","event","channel","outcome","attempts","error"}]` with fixed failure text |
//! | GET | `/api/notify/channels/{key}/delivery-summary` (managed API) | optional `limit` of 5, 10, or 20 (default 20) | counts and latest result, excluding test sends. Explicit limits are returned as `sampleLimit` |
//! | GET | `/api/notify/pending` | — | `{"channels":[{key,count,waitSeconds,nextAttempt,messages}],"total":N}` (read identities may view) |
//! | GET | `/api/notify/pending?summary=true` | — | `{"channels":[{key,name,count,nextAttempt,retryDelaySeconds?}],"total":N,"unconfiguredCount":M}` with the configured total and a count for unconfigured channels |
//! | DELETE | `/api/notify/pending` | — | `{"ok":true,"cleared":N}` after checkpoint, `409` during backfill, or `503` on checkpoint failure |
//! | GET | `/api/notify/pending/channels/{key}` (managed API) | — | metadata-only count and opaque revision for the channel |
//! | POST | `/api/notify/pending/channels/{key}/discard` (managed API) | `{"revision":string}` | conditionally discard the observed backlog and checkpoint the change |
//! | GET | `/api/notify/settings` | — | normalized `Settings` (custom proxy masked) |
//! | PUT | `/api/notify/settings` | `Settings` (masked custom proxy keeps the stored URL) | normalized `Settings` (custom proxy masked) |
//!
//! Every mutation runs normalize → validate → apply → persist → on_change;
//! validation problems are returned as `400` with the collected list
//! (`{"error":…,"problems":[{"field":…,"reason":…}]}`). Batch bodies carry
//! at most 500 keys and all must exist before anything is saved. Keys
//! follow the fg-admin collection convention: 12 lowercase hex characters
//! generated on create/copy; a client-supplied valid unique key is kept on
//! create and always regenerated on copy.
//!
//! Authentication is NOT performed here: [`mount`] routes are meant to be
//! mounted under the management router whose authorize layer maps
//! `/api/notify/…` to domain `notify` (GET → `notify:read`, every mutation
//! → `notify:write`).

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, rejection::PathRejection},
    http::{Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use hmac::{KeyInit, Mac, SimpleHmac};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{RwLock, Semaphore};

use crate::{
    Dispatcher,
    deliver::{ChannelBacklog, SaveError},
    model::{
        Channel, ChannelConfig, ChannelKind, FileConfig, Rule, Settings, SettingsProxy, limits,
    },
    rfc3339,
    validate::{SECRET_MASK, is_masked, merge_channel, normalize, validate},
};

/// Persists a candidate against the live base. Returns false on a conflict.
pub type PersistFn = Arc<dyn Fn(&FileConfig, &FileConfig) -> anyhow::Result<bool> + Send + Sync>;

/// Shared state behind the notify management routes.
pub struct RoutesState {
    /// The live desired snapshot (already normalized once loaded).
    pub config: Arc<RwLock<FileConfig>>,
    pub writer: Arc<Semaphore>,
    pub persist: PersistFn,
    pub on_change: Arc<dyn Fn() + Send + Sync>,
    /// Answers history/pending reads and the test send.
    pub dispatcher: Arc<Dispatcher>,
}

/// Adds the notify management routes to `router`. See the module docs for
/// the endpoint contract and the authentication assumption.
pub fn mount(router: axum::Router, state: Arc<RoutesState>) -> axum::Router {
    let (channels_list, channels_create) = (state.clone(), state.clone());
    let (channel_replace, channel_remove) = (state.clone(), state.clone());
    let (channel_copy, channel_enable) = (state.clone(), state.clone());
    let (channel_secrets, channel_test) = (state.clone(), state.clone());
    let (channels_order, channels_enable) = (state.clone(), state.clone());
    let (channels_group, channels_delete) = (state.clone(), state.clone());
    let (rules_list, rules_create) = (state.clone(), state.clone());
    let (rule_replace, rule_remove) = (state.clone(), state.clone());
    let (rule_copy, rule_enable) = (state.clone(), state.clone());
    let (rules_order, rules_enable) = (state.clone(), state.clone());
    let (rules_group, rules_delete) = (state.clone(), state.clone());
    let history = state.clone();
    let (pending, pending_clear) = (state.clone(), state.clone());
    let (settings_get, settings_put) = (state.clone(), state.clone());
    router
        .route(
            "/api/notify/channels",
            get(move || async move { collection_list(channels_list, Which::Channels).await }).post(
                move |body: Bytes| async move {
                    collection_create(channels_create, body, Which::Channels).await
                },
            ),
        )
        .route(
            "/api/notify/channels/{key}",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    collection_replace(channel_replace, path, body, Which::Channels).await
                },
            )
            .delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    collection_delete(channel_remove, path, Which::Channels).await
                },
            ),
        )
        .route(
            "/api/notify/channels/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    collection_copy(channel_copy, path, body, Which::Channels).await
                },
            ),
        )
        .route(
            "/api/notify/channels/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    collection_enable(channel_enable, path, body, Which::Channels).await
                },
            ),
        )
        .route(
            "/api/notify/channels/{key}/secrets",
            get(
                move |path: Result<Path<String>, PathRejection>| async move {
                    channel_secrets_view(channel_secrets, path).await
                },
            ),
        )
        .route(
            "/api/notify/channels/{key}/test",
            post(
                move |path: Result<Path<String>, PathRejection>| async move {
                    channel_test_send(channel_test, path).await
                },
            ),
        )
        .route(
            "/api/notify/channels-order",
            put(move |body: Bytes| async move {
                collection_order(channels_order, body, Which::Channels).await
            }),
        )
        .route(
            "/api/notify/channels-enable",
            put(move |body: Bytes| async move {
                collection_batch_enable(channels_enable, body, Which::Channels).await
            }),
        )
        .route(
            "/api/notify/channels-group",
            put(move |body: Bytes| async move {
                collection_group(channels_group, body, Which::Channels).await
            }),
        )
        .route(
            "/api/notify/channels-delete",
            post(move |body: Bytes| async move {
                collection_batch_delete(channels_delete, body, Which::Channels).await
            }),
        )
        .route(
            "/api/notify/rules",
            get(move || async move { collection_list(rules_list, Which::Rules).await }).post(
                move |body: Bytes| async move {
                    collection_create(rules_create, body, Which::Rules).await
                },
            ),
        )
        .route(
            "/api/notify/rules/{key}",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    collection_replace(rule_replace, path, body, Which::Rules).await
                },
            )
            .delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    collection_delete(rule_remove, path, Which::Rules).await
                },
            ),
        )
        .route(
            "/api/notify/rules/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    collection_copy(rule_copy, path, body, Which::Rules).await
                },
            ),
        )
        .route(
            "/api/notify/rules/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    collection_enable(rule_enable, path, body, Which::Rules).await
                },
            ),
        )
        .route(
            "/api/notify/rules-order",
            put(move |body: Bytes| async move {
                collection_order(rules_order, body, Which::Rules).await
            }),
        )
        .route(
            "/api/notify/rules-enable",
            put(move |body: Bytes| async move {
                collection_batch_enable(rules_enable, body, Which::Rules).await
            }),
        )
        .route(
            "/api/notify/rules-group",
            put(move |body: Bytes| async move {
                collection_group(rules_group, body, Which::Rules).await
            }),
        )
        .route(
            "/api/notify/rules-delete",
            post(move |body: Bytes| async move {
                collection_batch_delete(rules_delete, body, Which::Rules).await
            }),
        )
        .route("/api/notify/event-types", get(event_types_view))
        .route(
            "/api/notify/history",
            get(move |uri: Uri| history_view(history, uri)),
        )
        .route(
            "/api/notify/pending",
            get(move |uri: Uri| pending_view(pending, uri))
                .delete(move || async move { pending_clear_view(pending_clear).await }),
        )
        .route(
            "/api/notify/settings",
            get(move || settings_view(settings_get)).put(move |body: Bytes| async move {
                match serde_json::from_slice::<Settings>(&body) {
                    Ok(settings) => settings_save(settings_put, settings).await,
                    Err(_) => decode_error(),
                }
            }),
        )
}

/// Exposes channel management, settings, rules, diagnostics and test deliveries.
pub(crate) fn mount_admin(
    router: ApiRouter,
    state: Arc<RoutesState>,
    endpoint_revision_key: [u8; 32],
) -> ApiRouter {
    let (channels, rules) = (state.clone(), state.clone());
    let draft = state.clone();
    let (endpoint_get, endpoint_put) = (state.clone(), state.clone());
    let (bearer_get, bearer_put) = (state.clone(), state.clone());
    let (timeout_get, timeout_put) = (state.clone(), state.clone());
    let (history, pending) = (state.clone(), state.clone());
    let clear = state.clone();
    let (pending_review, pending_discard) = (state.clone(), state.clone());
    let (settings_get, settings_put) = (state.clone(), state.clone());
    router
        .route(
            Method::GET,
            "/api/notify/channels",
            "List notification channels",
            move || managed_channels_view(channels),
        )
        .upload_route(
            Method::POST,
            "/api/notify/channels",
            "Create a disabled Webhook notification channel",
            8 * 1024,
            move |ApiJson(input): ApiJson<WebhookDraft>| create_webhook_draft(draft, input),
        )
        .route(
            Method::GET,
            "/api/notify/channels/{key}/webhook-endpoint",
            "Read the masked endpoint and revision of a disabled Webhook draft",
            move |path: Result<Path<String>, PathRejection>| {
                webhook_endpoint_view(endpoint_get, path, endpoint_revision_key)
            },
        )
        .upload_route(
            Method::PUT,
            "/api/notify/channels/{key}/webhook-endpoint",
            "Conditionally replace the endpoint of a disabled Webhook draft",
            8 * 1024,
            move |path: Result<Path<String>, PathRejection>,
                  ApiJson(input): ApiJson<WebhookEndpointUpdate>| {
                replace_webhook_endpoint(endpoint_put, path, endpoint_revision_key, input)
            },
        )
        .route(
            Method::GET,
            "/api/notify/channels/{key}/webhook-bearer",
            "Read the Bearer credential status and revision of a disabled HTTPS Webhook draft",
            move |path: Result<Path<String>, PathRejection>| {
                webhook_bearer_view(bearer_get, path, endpoint_revision_key)
            },
        )
        .upload_route(
            Method::PUT,
            "/api/notify/channels/{key}/webhook-bearer",
            "Conditionally replace or clear a disabled HTTPS Webhook draft Bearer credential",
            4 * 1024,
            move |path: Result<Path<String>, PathRejection>,
                  ApiJson(input): ApiJson<WebhookBearerUpdate>| {
                replace_webhook_bearer(bearer_put, path, endpoint_revision_key, input)
            },
        )
        .route(
            Method::GET,
            "/api/notify/channels/{key}/webhook-timeout",
            "Read the timeout override and revision of a disabled HTTPS Webhook draft",
            move |path: Result<Path<String>, PathRejection>| {
                webhook_timeout_view(timeout_get, path, endpoint_revision_key)
            },
        )
        .upload_route(
            Method::PUT,
            "/api/notify/channels/{key}/webhook-timeout",
            "Conditionally replace or clear a disabled HTTPS Webhook draft timeout override",
            1024,
            move |path: Result<Path<String>, PathRejection>,
                  ApiJson(input): ApiJson<WebhookTimeoutUpdate>| {
                replace_webhook_timeout(timeout_put, path, endpoint_revision_key, input)
            },
        )
        .route(
            Method::PUT,
            "/api/notify/channels/{key}/enable",
            "Set notification channel enabled state",
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                    collection_enable(state, path, body, Which::Channels)
                }
            },
        )
        .route(
            Method::PUT,
            "/api/notify/channels/{key}/metadata",
            "Replace notification channel display metadata",
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>,
                      ApiJson(metadata): ApiJson<DisplayMetadata>| {
                    display_metadata(state, path, metadata, Which::Channels)
                }
            },
        )
        .route(
            Method::PUT,
            "/api/notify/channels-enable",
            "Set notification channels enabled state",
            {
                let state = state.clone();
                move |body: Bytes| collection_batch_enable(state, body, Which::Channels)
            },
        )
        .route(
            Method::PUT,
            "/api/notify/channels-group",
            "Set notification channel group",
            {
                let state = state.clone();
                move |body: Bytes| collection_group(state, body, Which::Channels)
            },
        )
        .route(
            Method::PUT,
            "/api/notify/channels-order",
            "Reorder notification channels",
            {
                let state = state.clone();
                move |body: Bytes| collection_order(state, body, Which::Channels)
            },
        )
        .route(
            Method::GET,
            "/api/notify/rules",
            "List notification rules",
            move || collection_list(rules, Which::Rules),
        )
        .route(
            Method::POST,
            "/api/notify/rules",
            "Create notification rule",
            {
                let state = state.clone();
                move |body: Bytes| collection_create(state, body, Which::Rules)
            },
        )
        .route(
            Method::PUT,
            "/api/notify/rules/{key}",
            "Replace notification rule",
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                    collection_replace(state, path, body, Which::Rules)
                }
            },
        )
        .route(
            Method::DELETE,
            "/api/notify/rules/{key}",
            "Delete notification rule",
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>| {
                    collection_delete(state, path, Which::Rules)
                }
            },
        )
        .route(
            Method::POST,
            "/api/notify/rules/{key}/copy",
            "Copy notification rule",
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                    collection_copy(state, path, body, Which::Rules)
                }
            },
        )
        .route(
            Method::PUT,
            "/api/notify/rules/{key}/enable",
            "Set notification rule enabled state",
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                    collection_enable(state, path, body, Which::Rules)
                }
            },
        )
        .upload_route(
            Method::PUT,
            "/api/notify/rules/{key}/metadata",
            "Replace disabled notification rule display metadata",
            8 * 1024,
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>,
                      ApiJson(metadata): ApiJson<DisplayMetadata>| {
                    display_metadata(state, path, metadata, Which::Rules)
                }
            },
        )
        .upload_route(
            Method::POST,
            "/api/notify/rules/{key}/preview",
            "Check whether a notification rule matches an event without delivery",
            1024,
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>,
                      ApiJson(input): ApiJson<RulePreview>| {
                    rule_preview(state, path, input)
                }
            },
        )
        .route(
            Method::PUT,
            "/api/notify/rules-order",
            "Reorder notification rules",
            {
                let state = state.clone();
                move |body: Bytes| collection_order(state, body, Which::Rules)
            },
        )
        .route(
            Method::PUT,
            "/api/notify/rules-enable",
            "Set notification rules enabled state",
            {
                let state = state.clone();
                move |body: Bytes| collection_batch_enable(state, body, Which::Rules)
            },
        )
        .route(
            Method::PUT,
            "/api/notify/rules-group",
            "Set notification rule group",
            {
                let state = state.clone();
                move |body: Bytes| collection_group(state, body, Which::Rules)
            },
        )
        .route(
            Method::POST,
            "/api/notify/rules-delete",
            "Delete notification rules",
            {
                let state = state.clone();
                move |body: Bytes| collection_batch_delete(state, body, Which::Rules)
            },
        )
        .route(
            Method::GET,
            "/api/notify/event-types",
            "List notification event types",
            event_types_view,
        )
        .route(
            Method::GET,
            "/api/notify/history",
            "List recent notification deliveries",
            move |uri: Uri| history_view(history, uri),
        )
        .route(
            Method::GET,
            "/api/notify/channels/{key}/delivery-summary",
            "Summarize recent delivery records for one notification channel (limit: 5, 10, or 20; default 20)",
            {
                let state = state.clone();
                move |path: Result<Path<String>, PathRejection>, uri: Uri| {
                    channel_delivery_summary(state, path, uri)
                }
            },
        )
        .route(
            Method::GET,
            "/api/notify/pending",
            "List pending notification deliveries",
            move |uri: Uri| pending_view(pending, uri),
        )
        .modeled_route(
            Method::DELETE,
            "/api/notify/pending",
            "Clear pending notification deliveries",
            RouteModels::default()
                .error_response(StatusCode::CONFLICT, "A notification backfill attempt is in flight")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "Notification queue checkpoint could not be saved"),
            move || pending_clear_view(clear),
        )
        .route(
            Method::GET,
            "/api/notify/pending/channels/{key}",
            "Inspect a channel backlog without message content",
            move |path: Result<Path<String>, PathRejection>| {
                pending_channel_review(pending_review, path, endpoint_revision_key)
            },
        )
        .modeled_upload_route(
            Method::POST,
            "/api/notify/pending/channels/{key}/discard",
            "Conditionally discard an observed notification channel backlog",
            1024,
            RouteModels::default()
                .error_response(StatusCode::CONFLICT, "A notification backfill attempt is in flight")
                .error_response(StatusCode::PRECONDITION_FAILED, "Observed notification backlog changed")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "Notification queue is busy or its checkpoint could not be saved"),
            move |path: Result<Path<String>, PathRejection>,
                  ApiJson(input): ApiJson<PendingDiscard>| {
                discard_pending_channel(pending_discard, path, endpoint_revision_key, input)
            },
        )
        .route(
            Method::GET,
            "/api/notify/settings",
            "Read notification settings",
            move || settings_view(settings_get),
        )
        .route(
            Method::PUT,
            "/api/notify/settings",
            "Replace notification settings",
            move |ApiJson(settings): ApiJson<Settings>| settings_save(settings_put, settings),
        )
        .route(
            Method::POST,
            "/api/notify/channels/{key}/test",
            "Send one test notification",
            move |path: Result<Path<String>, PathRejection>| channel_test_send(state, path),
        )
}

/// Which collection a handler works on; keeps the shared handlers generic
/// over channels vs rules without traits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Channels,
    Rules,
}

impl Which {
    /// The list as JSON values (channels masked, rules verbatim).
    fn get(self, config: &FileConfig) -> Vec<serde_json::Value> {
        match self {
            Which::Channels => config
                .channels
                .iter()
                .map(|channel| channel.masked_value())
                .collect(),
            Which::Rules => config
                .rules
                .iter()
                .map(|rule| serde_json::to_value(rule).expect("rule serializes"))
                .collect(),
        }
    }
}

/// A failed mutation: either a plain status/message pair shaped like the
/// fg-admin `ApiError` body, or the collected validation problems.
enum Failure {
    Api(StatusCode, String),
    Problems(Vec<crate::validate::Problem>),
}

impl From<Failure> for Response {
    fn from(failure: Failure) -> Response {
        match failure {
            Failure::Api(status, message) => {
                (status, Json(json!({ "error": message }))).into_response()
            }
            Failure::Problems(problems) => (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid notify configuration",
                    "problems": problems
                        .iter()
                        .map(|problem| json!({"field": problem.field, "reason": problem.reason}))
                        .collect::<Vec<_>>(),
                })),
            )
                .into_response(),
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        self.into()
    }
}

type Change<T> = Result<(T, bool), Failure>;

/// The blocking job owns the write permit through persistence and publication.
/// Dispatcher reads can continue while the candidate is being saved.
#[allow(clippy::result_large_err)]
async fn mutate<T: Send + 'static>(
    state: &Arc<RoutesState>,
    change: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
) -> Result<T, Response> {
    mutate_config(state, change, true).await
}

#[allow(clippy::result_large_err)]
async fn mutate_config<T: Send + 'static>(
    state: &Arc<RoutesState>,
    change: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
    wake_dispatcher: bool,
) -> Result<T, Response> {
    let permit = state.writer.clone().try_acquire_owned().map_err(|_| {
        Failure::Api(
            StatusCode::SERVICE_UNAVAILABLE,
            "notification configuration is busy".into(),
        )
        .into_response()
    })?;
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let current = state.config.blocking_read();
        let mut candidate = current.clone();
        let (value, changed) = change(&mut candidate)?;
        if !changed || candidate == *current {
            return Ok(value);
        }
        let committed = (state.persist)(&current, &candidate).map_err(|error| {
            tracing::warn!(%error, "persisting notify.json failed");
            Failure::Api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "configuration operation failed".into(),
            )
        })?;
        if !committed {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "notification configuration changed on disk".into(),
            ));
        }
        let dropped = if current.channels != candidate.channels {
            let enabled: HashMap<_, _> = candidate
                .channels
                .iter()
                .map(|channel| (channel.key.as_str(), channel.enable))
                .collect();
            current
                .channels
                .iter()
                .filter(|channel| {
                    enabled
                        .get(channel.key.as_str())
                        .is_none_or(|next| channel.enable && !next)
                })
                .map(|channel| channel.key.clone())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        drop(current);
        // Deliveries check the live config before enqueuing. Holding the write
        // guard here prevents a delivery from recreating a purged backlog.
        let mut live = state.config.blocking_write();
        state
            .dispatcher
            .drop_channels_backlog(dropped.iter().map(String::as_str));
        *live = candidate;
        drop(live);
        if wake_dispatcher {
            (state.on_change)();
        }
        Ok(value)
    })
    .await
    .map_err(|_| internal())?
    .map_err(Response::from)
}

fn internal() -> Response {
    Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "configuration operation failed".into(),
    )
    .into_response()
}

/// Applies defaults and collects every validation problem.
fn settle(config: &mut FileConfig) -> Result<(), Failure> {
    *config = normalize(std::mem::take(config));
    let problems = validate(config);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Failure::Problems(problems))
    }
}

fn item_key(path: Result<Path<String>, PathRejection>) -> Result<String, Failure> {
    match path {
        Ok(Path(key)) if valid_key(&key) => Ok(key),
        _ => Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "invalid item key".into(),
        )),
    }
}

/// Same key contract as the fg-admin collections: short, URL-safe, and
/// not colliding with batch-style path suffixes.
fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn batch_keys(mut keys: Vec<String>) -> Result<Vec<String>, Failure> {
    if keys.is_empty() || keys.len() > 500 || !keys.iter().all(|key| valid_key(key)) {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    keys.retain(|key| seen.insert(key.clone()));
    Ok(keys)
}

fn missing_item() -> Failure {
    Failure::Api(StatusCode::NOT_FOUND, "item not found".into())
}

/// 12 lowercase hex characters, unique within the collection — the same
/// shape the fg-admin collections generate.
fn random_key(existing: &[&str]) -> Result<String, Failure> {
    for _ in 0..8 {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes[2..]).map_err(|_| {
            Failure::Api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "key generation failed".into(),
            )
        })?;
        let candidate = format!("{:012x}", u64::from_be_bytes(bytes));
        if !existing.contains(&candidate.as_str()) {
            return Ok(candidate);
        }
    }
    Err(Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "unable to generate a unique key".into(),
    ))
}

fn item_keys(config: &FileConfig, which: Which) -> Vec<&str> {
    match which {
        Which::Channels => config
            .channels
            .iter()
            .map(|channel| channel.key.as_str())
            .collect(),
        Which::Rules => config.rules.iter().map(|rule| rule.key.as_str()).collect(),
    }
}

fn locate(config: &FileConfig, which: Which, key: &str) -> Result<usize, Failure> {
    let position = match which {
        Which::Channels => config.channels.iter().position(|item| item.key == key),
        Which::Rules => config.rules.iter().position(|item| item.key == key),
    };
    position.ok_or_else(missing_item)
}

/// Maps requested keys (each once) onto positions in `items`; `None` when
/// a key is unknown or duplicated.
fn find_indices(items: &[&str], keys: &[String]) -> Option<Vec<usize>> {
    let mut slots: HashMap<_, _> = keys
        .iter()
        .enumerate()
        .map(|(slot, key)| (key.as_str(), slot))
        .collect();
    if slots.len() != keys.len() {
        return None;
    }
    let mut indices = vec![0; keys.len()];
    for (index, item) in items.iter().enumerate() {
        if let Some(slot) = slots.remove(item) {
            indices[slot] = index;
            if slots.is_empty() {
                break;
            }
        }
    }
    slots.is_empty().then_some(indices)
}

/// Removes every occurrence (channel or rule) with one of the keys.
fn remove_items(config: &mut FileConfig, which: Which, keys: &std::collections::HashSet<&str>) {
    match which {
        Which::Channels => config
            .channels
            .retain(|channel| !keys.contains(channel.key.as_str())),
        Which::Rules => config
            .rules
            .retain(|rule| !keys.contains(rule.key.as_str())),
    }
}

fn decode_error() -> Response {
    Failure::Api(StatusCode::BAD_REQUEST, "invalid JSON body".into()).into_response()
}

async fn collection_list(state: Arc<RoutesState>, which: Which) -> Response {
    let config = state.config.read().await;
    Json(which.get(&config)).into_response()
}

/// Copies only the normalized channel snapshot and masks values that may
/// contain credentials supplied in webhook templates or custom endpoints.
async fn managed_channels_view(state: Arc<RoutesState>) -> Response {
    let config = state.config.read().await;
    let channels: Vec<_> = config
        .channels
        .iter()
        .map(|channel| {
            let mut view = channel.masked_value();
            for key in [
                "url",
                "server",
                "body",
                "token",
                "deviceKey",
                "password",
                "user",
                "sendKey",
                "key",
                "accessToken",
                "secret",
            ] {
                if view["config"][key]
                    .as_str()
                    .is_some_and(|value| !value.is_empty())
                {
                    view["config"][key] = json!(crate::validate::SECRET_MASK);
                }
            }
            if !channel.config.headers.is_empty() {
                view["config"]["headers"] = json!([crate::validate::SECRET_MASK]);
            }
            if matches!(channel.proxy, crate::ChannelProxy::Custom(_)) {
                view["proxy"]["custom"] = json!(crate::validate::SECRET_MASK);
            }
            view
        })
        .collect();
    Json(channels).into_response()
}

async fn create_webhook_draft(state: Arc<RoutesState>, draft: WebhookDraft) -> Response {
    if draft.kind != ChannelKind::Webhook {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "only Webhook drafts can be created",
        )
        .into_response();
    }
    let Some(url) = webhook_endpoint(&draft.config.url) else {
        return invalid_webhook_endpoint().into_response();
    };
    let mut channel = Channel {
        name: draft.name,
        group: draft.group,
        remark: draft.remark,
        kind: ChannelKind::Webhook,
        config: ChannelConfig {
            url: url.to_owned(),
            ..ChannelConfig::default()
        },
        ..Channel::default()
    };
    match mutate_config(
        &state,
        move |config| {
            channel.key = random_key(&item_keys(config, Which::Channels))?;
            config.channels.push(channel);
            settle(config)?;
            Ok((Json(Which::Channels.view_last(config)?), true))
        },
        false,
    )
    .await
    {
        Ok(saved) => (StatusCode::CREATED, saved).into_response(),
        Err(response) => response,
    }
}

fn webhook_endpoint(value: &str) -> Option<&str> {
    let url = value.trim();
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || url.contains(['\\', '#'])
        || url.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || !url::Url::parse(url).is_ok_and(|url| {
            url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.port() != Some(0)
        })
    {
        return None;
    }
    Some(url)
}

fn invalid_webhook_endpoint() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid Webhook endpoint")
}

fn webhook_draft_index(
    config: &FileConfig,
    key: &str,
    allowed: impl FnOnce(&ChannelConfig) -> bool,
) -> Result<usize, Failure> {
    let index = locate(config, Which::Channels, key)?;
    let channel = &config.channels[index];
    if channel.kind != ChannelKind::Webhook
        || channel.enable
        || channel.config.method != "POST"
        || !channel.config.body.is_empty()
        || channel.config.insecure_skip_verify
        || !allowed(&channel.config)
    {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "channel must be a disabled Webhook draft with default delivery settings".into(),
        ));
    }
    Ok(index)
}

fn endpoint_mac(revision_key: &[u8; 32], channel: &Channel) -> SimpleHmac<sha2::Sha256> {
    let mut mac =
        SimpleHmac::<sha2::Sha256>::new_from_slice(revision_key).expect("HMAC accepts any key");
    mac.update(&serde_json::to_vec(channel).expect("channel serializes"));
    mac
}

fn draft_revision(revision_key: &[u8; 32], channel: &Channel) -> String {
    URL_SAFE_NO_PAD.encode(endpoint_mac(revision_key, channel).finalize().into_bytes())
}

fn decode_draft_revision(revision: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD
        .decode(revision)
        .ok()
        .filter(|revision| revision.len() == 32)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid Webhook revision"))
}

fn check_draft_change(
    revision_key: &[u8; 32],
    channel: &Channel,
    revision: &[u8],
    changed: bool,
    dispatcher: &Dispatcher,
) -> Result<(), Failure> {
    if endpoint_mac(revision_key, channel)
        .verify_slice(revision)
        .is_err()
    {
        return Err(Failure::Api(
            StatusCode::PRECONDITION_FAILED,
            "Webhook draft changed since inspection".into(),
        ));
    }
    if changed && dispatcher.has_channel_backlog(&channel.key) {
        return Err(Failure::Api(
            StatusCode::CONFLICT,
            "Webhook draft has pending deliveries".into(),
        ));
    }
    Ok(())
}

fn masked_endpoint(revision_key: &[u8; 32], channel: &Channel) -> Json<serde_json::Value> {
    Json(json!({ "url": SECRET_MASK, "revision": draft_revision(revision_key, channel) }))
}

async fn webhook_endpoint_view(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
) -> Result<Json<serde_json::Value>, Failure> {
    let key = item_key(path)?;
    let config = state.config.read().await;
    let index = webhook_draft_index(&config, &key, |config| config.headers.is_empty())?;
    Ok(masked_endpoint(&revision_key, &config.channels[index]))
}

async fn replace_webhook_endpoint(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
    input: WebhookEndpointUpdate,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    let Some(url) = webhook_endpoint(&input.url).map(str::to_owned) else {
        return invalid_webhook_endpoint().into_response();
    };
    let revision = match decode_draft_revision(&input.revision) {
        Ok(revision) => revision,
        Err(error) => return error.into_response(),
    };
    let dispatcher = Arc::clone(&state.dispatcher);
    match mutate_config(
        &state,
        move |config| {
            // Clear the credential before moving its destination.
            let index = webhook_draft_index(config, &key, |config| config.headers.is_empty())?;
            let channel = &mut config.channels[index];
            let changed = channel.config.url != url;
            check_draft_change(&revision_key, channel, &revision, changed, &dispatcher)?;
            channel.config.url = url;
            Ok((masked_endpoint(&revision_key, channel), changed))
        },
        false,
    )
    .await
    {
        Ok(saved) => saved.into_response(),
        Err(response) => response,
    }
}

const BEARER_HEADER_PREFIX: &str = "Authorization: Bearer ";

fn valid_webhook_bearer(token: &str) -> bool {
    let unpadded = token.trim_end_matches('=');
    token.len() <= 2048
        && !unpadded.is_empty()
        && unpadded.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn static_https_webhook_draft(config: &ChannelConfig) -> bool {
    webhook_endpoint(&config.url)
        .is_some_and(|url| url.starts_with("https://") && !url.contains(['{', '}']))
        && match config.headers.as_slice() {
            [] => true,
            [header] => header
                .strip_prefix(BEARER_HEADER_PREFIX)
                .is_some_and(valid_webhook_bearer),
            _ => false,
        }
}

fn masked_bearer(revision_key: &[u8; 32], channel: &Channel) -> Json<serde_json::Value> {
    Json(json!({
        "configured": !channel.config.headers.is_empty(),
        "revision": draft_revision(revision_key, channel),
    }))
}

async fn webhook_bearer_view(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
) -> Result<Json<serde_json::Value>, Failure> {
    let key = item_key(path)?;
    let config = state.config.read().await;
    let index = webhook_draft_index(&config, &key, static_https_webhook_draft)?;
    Ok(masked_bearer(&revision_key, &config.channels[index]))
}

async fn replace_webhook_bearer(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
    input: WebhookBearerUpdate,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    if input
        .token
        .as_deref()
        .is_some_and(|token| !valid_webhook_bearer(token))
    {
        return ApiError::new(StatusCode::BAD_REQUEST, "invalid Webhook Bearer credential")
            .into_response();
    }
    let revision = match decode_draft_revision(&input.revision) {
        Ok(revision) => revision,
        Err(error) => return error.into_response(),
    };
    let headers = input
        .token
        .map(|token| format!("{BEARER_HEADER_PREFIX}{token}"))
        .into_iter()
        .collect::<Vec<_>>();
    let dispatcher = Arc::clone(&state.dispatcher);
    match mutate_config(
        &state,
        move |config| {
            let index = webhook_draft_index(config, &key, static_https_webhook_draft)?;
            let channel = &mut config.channels[index];
            let changed = channel.config.headers != headers;
            check_draft_change(&revision_key, channel, &revision, changed, &dispatcher)?;
            channel.config.headers = headers;
            Ok((masked_bearer(&revision_key, channel), changed))
        },
        false,
    )
    .await
    {
        Ok(saved) => saved.into_response(),
        Err(response) => response,
    }
}

fn timeout_view(revision_key: &[u8; 32], channel: &Channel) -> Json<serde_json::Value> {
    Json(json!({
        "timeoutMs": channel.config.timeout_ms,
        "revision": draft_revision(revision_key, channel),
    }))
}

async fn webhook_timeout_view(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
) -> Result<Json<serde_json::Value>, Failure> {
    let key = item_key(path)?;
    let config = state.config.read().await;
    let index = webhook_draft_index(&config, &key, static_https_webhook_draft)?;
    Ok(timeout_view(&revision_key, &config.channels[index]))
}

async fn replace_webhook_timeout(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
    input: WebhookTimeoutUpdate,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    if input
        .timeout_ms
        .is_some_and(|timeout_ms| !limits::WEBHOOK_TIMEOUT_MS.contains(&timeout_ms))
    {
        return ApiError::new(StatusCode::BAD_REQUEST, "invalid Webhook timeout override")
            .into_response();
    }
    let revision = match decode_draft_revision(&input.revision) {
        Ok(revision) => revision,
        Err(error) => return error.into_response(),
    };
    let dispatcher = Arc::clone(&state.dispatcher);
    match mutate_config(
        &state,
        move |config| {
            let index = webhook_draft_index(config, &key, static_https_webhook_draft)?;
            let channel = &mut config.channels[index];
            let changed = channel.config.timeout_ms != input.timeout_ms;
            check_draft_change(&revision_key, channel, &revision, changed, &dispatcher)?;
            channel.config.timeout_ms = input.timeout_ms;
            Ok((timeout_view(&revision_key, channel), changed))
        },
        false,
    )
    .await
    {
        Ok(saved) => saved.into_response(),
        Err(response) => response,
    }
}

async fn display_metadata(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    metadata: DisplayMetadata,
    which: Which,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    let name = metadata.name.trim().to_owned();
    let remark = metadata.remark.trim().to_owned();
    if name.is_empty() || name.chars().count() > limits::NAME_MAX_CHARS {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "name must contain 1 to {} characters",
                limits::NAME_MAX_CHARS
            ),
        )
        .into_response();
    }
    if remark.chars().count() > limits::REMARK_MAX_CHARS {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "remark must contain at most {} characters",
                limits::REMARK_MAX_CHARS
            ),
        )
        .into_response();
    }
    match mutate_config(
        &state,
        move |config| {
            let index = locate(config, which, &key)?;
            let (saved_name, saved_remark) = match which {
                Which::Channels => {
                    let channel = &mut config.channels[index];
                    (&mut channel.name, &mut channel.remark)
                }
                Which::Rules => {
                    let rule = &mut config.rules[index];
                    if rule.enable {
                        return Err(Failure::Api(
                            StatusCode::CONFLICT,
                            "notification rule must be disabled".into(),
                        ));
                    }
                    (&mut rule.name, &mut rule.remark)
                }
            };
            let changed = *saved_name != name || *saved_remark != remark;
            saved_name.clone_from(&name);
            saved_remark.clone_from(&remark);
            Ok((Json(json!({ "name": name, "remark": remark })), changed))
        },
        matches!(which, Which::Channels),
    )
    .await
    {
        Ok(saved) => saved.into_response(),
        Err(response) => response,
    }
}

async fn collection_create(state: Arc<RoutesState>, body: Bytes, which: Which) -> Response {
    let parsed = match which {
        Which::Channels => serde_json::from_slice::<Channel>(&body)
            .map(|channel| Parsed::Channel(Box::new(channel))),
        Which::Rules => serde_json::from_slice::<Rule>(&body).map(Parsed::Rule),
    };
    let mut item = match parsed {
        Ok(item) => item,
        Err(_) => return decode_error(),
    };
    match mutate(&state, move |config| {
        let keys = item_keys(config, which);
        // A client-supplied valid unique key is kept; anything else gets a
        // generated one (fg-admin collection behavior on create).
        if !valid_key(item.key()) || keys.contains(&item.key()) {
            let generated = random_key(&keys)?;
            item.set_key(generated);
        }
        match (item, which) {
            (Parsed::Channel(channel), Which::Channels) => config.channels.push(*channel),
            (Parsed::Rule(rule), Which::Rules) => config.rules.push(rule),
            _ => unreachable!("parsed per collection"),
        }
        settle(config)?;
        let view = which.view_last(config)?;
        Ok((Json(view), true))
    })
    .await
    {
        Ok(created) => created.into_response(),
        Err(response) => response,
    }
}

/// A parsed collection item of either kind (the channel is boxed: the
/// fat config would otherwise dominate the enum size).
enum Parsed {
    Channel(Box<Channel>),
    Rule(Rule),
}

impl Parsed {
    fn key(&self) -> &str {
        match self {
            Parsed::Channel(channel) => &channel.key,
            Parsed::Rule(rule) => &rule.key,
        }
    }

    fn set_key(&mut self, key: String) {
        match self {
            Parsed::Channel(channel) => channel.key = key,
            Parsed::Rule(rule) => rule.key = key,
        }
    }
}

impl Which {
    fn view_last(&self, config: &FileConfig) -> Result<serde_json::Value, Failure> {
        let view = match self {
            Which::Channels => config.channels.last().map(|channel| channel.masked_value()),
            Which::Rules => config
                .rules
                .last()
                .map(|rule| serde_json::to_value(rule).expect("rule serializes")),
        };
        view.ok_or_else(|| Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, "item missing".into()))
    }

    fn view_at(&self, config: &FileConfig, index: usize) -> Result<serde_json::Value, Failure> {
        let view = match self {
            Which::Channels => config
                .channels
                .get(index)
                .map(|channel| channel.masked_value()),
            Which::Rules => config
                .rules
                .get(index)
                .map(|rule| serde_json::to_value(rule).expect("rule serializes")),
        };
        view.ok_or_else(|| Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, "item missing".into()))
    }
}

async fn collection_replace(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
    which: Which,
) -> Response {
    let parse = match which {
        Which::Channels => serde_json::from_slice::<Channel>(&body)
            .map(|channel| Parsed::Channel(Box::new(channel))),
        Which::Rules => serde_json::from_slice::<Rule>(&body).map(Parsed::Rule),
    };
    let mut item = match parse {
        Ok(item) => item,
        Err(_) => return decode_error(),
    };
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    match mutate(&state, move |config| {
        let index = locate(config, which, &key)?;
        item.set_key(key.clone());
        match (&mut item, which) {
            (Parsed::Channel(channel), Which::Channels) => {
                // Masked or empty secrets keep the stored values.
                let mut merged = std::mem::take(channel);
                merge_channel(&config.channels[index], &mut merged);
                config.channels[index] = *merged;
            }
            (Parsed::Rule(rule), Which::Rules) => {
                config.rules[index] = std::mem::take(rule);
            }
            _ => {
                return Err(Failure::Api(
                    StatusCode::BAD_REQUEST,
                    "kind mismatch".into(),
                ));
            }
        }
        settle(config)?;
        let view = which.view_at(config, index)?;
        Ok((Json(view), true))
    })
    .await
    {
        Ok(replaced) => replaced.into_response(),
        Err(response) => response,
    }
}

async fn collection_delete(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    which: Which,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    match mutate(&state, move |config| {
        let index = locate(config, which, &key)?;
        match which {
            Which::Channels => {
                config.channels.remove(index);
            }
            Which::Rules => {
                config.rules.remove(index);
            }
        }
        Ok((Json(json!({ "removed": 1 })), true))
    })
    .await
    {
        Ok(removed) => removed.into_response(),
        Err(response) => response,
    }
}

async fn collection_copy(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
    which: Which,
) -> Response {
    let parse = match which {
        Which::Channels => serde_json::from_slice::<Channel>(&body)
            .map(|channel| Parsed::Channel(Box::new(channel))),
        Which::Rules => serde_json::from_slice::<Rule>(&body).map(Parsed::Rule),
    };
    let item = match parse {
        Ok(item) => item,
        Err(_) => return decode_error(),
    };
    let Ok(source) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    match mutate(&state, move |config| {
        let index = locate(config, which, &source)?;
        let keys = item_keys(config, which);
        match (item, which) {
            (Parsed::Channel(mut copy), Which::Channels) => {
                // Copies always receive a generated key and resolve masked
                // secrets against the source (fg-admin collection
                // behavior on copy).
                let stored = config.channels[index].clone();
                merge_channel(&stored, &mut copy);
                copy.key = random_key(&keys)?;
                config.channels.insert(index + 1, *copy);
            }
            (Parsed::Rule(mut copy), Which::Rules) => {
                copy.key = random_key(&keys)?;
                config.rules.insert(index + 1, copy);
            }
            _ => unreachable!("parsed per collection"),
        }
        settle(config)?;
        let view = which.view_at(config, index + 1)?;
        Ok((Json(view), true))
    })
    .await
    {
        Ok(created) => created.into_response(),
        Err(response) => response,
    }
}

async fn collection_enable(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
    which: Which,
) -> Response {
    let Ok(Enable { enable }) = serde_json::from_slice::<Enable>(&body) else {
        return decode_error();
    };
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    match mutate(&state, move |config| {
        let index = locate(config, which, &key)?;
        let changed = *enable_of(which, config, index) != enable;
        *enable_of(which, config, index) = enable;
        Ok((Json(json!({ "ok": true })), changed))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
        Err(response) => response,
    }
}

/// The enable flag of an item, per collection (a free fn keeps one
/// lifetime for the returned reference).
fn enable_of(which: Which, config: &mut FileConfig, index: usize) -> &mut bool {
    match which {
        Which::Channels => &mut config.channels[index].enable,
        Which::Rules => &mut config.rules[index].enable,
    }
}

async fn collection_batch_enable(state: Arc<RoutesState>, body: Bytes, which: Which) -> Response {
    let Ok(BatchEnable { keys, enable }) = serde_json::from_slice::<BatchEnable>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        )
        .into();
    };
    match mutate(&state, move |config| {
        let indices = find_indices(&item_keys(config, which), &keys).ok_or_else(missing_item)?;
        let mut changed = 0;
        for index in indices {
            if *enable_of(which, config, index) != enable {
                *enable_of(which, config, index) = enable;
                changed += 1;
            }
        }
        Ok((Json(json!({ "changed": changed })), changed > 0))
    })
    .await
    {
        Ok(changed) => changed.into_response(),
        Err(response) => response,
    }
}

async fn collection_order(state: Arc<RoutesState>, body: Bytes, which: Which) -> Response {
    let Ok(Keys { keys }) = serde_json::from_slice::<Keys>(&body) else {
        return decode_error();
    };
    match mutate(&state, move |config| {
        let total = match which {
            Which::Channels => config.channels.len(),
            Which::Rules => config.rules.len(),
        };
        if keys.len() != total {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "order must include every item once".into(),
            ));
        }
        let Some(indices) = find_indices(&item_keys(config, which), &keys) else {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "order contains an unknown or duplicate key".into(),
            ));
        };
        let unchanged = indices.iter().enumerate().all(|(index, &old)| index == old);
        if unchanged {
            return Ok((Json(json!({ "ok": true })), false));
        }
        let mut destination = vec![0; indices.len()];
        for (new, old) in indices.into_iter().enumerate() {
            destination[old] = new;
        }
        for index in 0..destination.len() {
            while destination[index] != index {
                let new = destination[index];
                match which {
                    Which::Channels => config.channels.swap(index, new),
                    Which::Rules => config.rules.swap(index, new),
                }
                destination.swap(index, new);
            }
        }
        Ok((Json(json!({ "ok": true })), true))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
        Err(response) => response,
    }
}

async fn collection_group(state: Arc<RoutesState>, body: Bytes, which: Which) -> Response {
    let Ok(Group { keys, group }) = serde_json::from_slice::<Group>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        )
        .into();
    };
    let name = group.trim().to_owned();
    if name.chars().count() > limits::GROUP_MAX_CHARS {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "group name must have at most {} characters",
                limits::GROUP_MAX_CHARS
            ),
        )
        .into();
    }
    match mutate(&state, move |config| {
        let indices = find_indices(&item_keys(config, which), &keys).ok_or_else(missing_item)?;
        let mut changed = false;
        for index in indices {
            let field = match which {
                Which::Channels => &mut config.channels[index].group,
                Which::Rules => &mut config.rules[index].group,
            };
            if *field != name {
                field.clone_from(&name);
                changed = true;
            }
        }
        Ok((Json(json!({ "ok": true })), changed))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
        Err(response) => response,
    }
}

async fn collection_batch_delete(state: Arc<RoutesState>, body: Bytes, which: Which) -> Response {
    let Ok(Keys { keys }) = serde_json::from_slice::<Keys>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        )
        .into();
    };
    match mutate(&state, move |config| {
        // Every requested key must exist, mirroring the fg-admin batch
        // delete: no partial removals.
        find_indices(&item_keys(config, which), &keys).ok_or_else(missing_item)?;
        let removed: std::collections::HashSet<_> = keys.iter().map(String::as_str).collect();
        remove_items(config, which, &removed);
        let count = keys.len();
        Ok((Json(json!({ "removed": count })), true))
    })
    .await
    {
        Ok(removed) => removed.into_response(),
        Err(response) => response,
    }
}

/// The unmasked secret fields of one channel (fg-admin `secrets` view).
async fn channel_secrets_view(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    let config = state.config.read().await;
    let Some(channel) = config.channels.iter().find(|channel| channel.key == key) else {
        return missing_item().into();
    };
    let value = serde_json::to_value(&channel.config).expect("config serializes");
    let mut secrets = std::collections::BTreeMap::new();
    if let Some(fields) = value.as_object() {
        for field in channel.secret_fields() {
            if let Some(item) = fields.get(*field) {
                secrets.insert(format!("config.{field}"), item.clone());
            }
        }
    }
    Json(secrets).into_response()
}

/// One test send (no retry, no pending; the outcome is recorded).
async fn channel_test_send(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    // The stored config carries the real secrets (the masked form exists
    // only in API output), so the test send uses it as-is.
    let channel = {
        let config = state.config.read().await;
        config
            .channels
            .iter()
            .find(|channel| channel.key == key)
            .cloned()
    };
    let Some(channel) = channel else {
        return missing_item().into();
    };
    match state.dispatcher.test_send(&channel).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(error) => Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

/// The event-type catalog (fg-core kinds).
async fn event_types_view() -> Response {
    let kinds: Vec<serde_json::Value> = fg_core::events::KINDS
        .iter()
        .map(|info| {
            json!({
                "name": info.name,
                "defaultLevel": crate::model::level_json::label(info.default_level),
                "titleKey": info.title_key,
            })
        })
        .collect();
    Json(kinds).into_response()
}

async fn rule_preview(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    input: RulePreview,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    let Some(kind) = fg_core::events::KINDS
        .iter()
        .find(|info| info.name == input.event.as_str())
    else {
        return ApiError::new(StatusCode::BAD_REQUEST, "unknown notification event")
            .into_response();
    };
    let mut event = fg_core::events::Event::new(kind.kind, "notify");
    if let Some(level) = &input.level {
        let Some(level) = crate::model::level_json::parse(level) else {
            return ApiError::new(StatusCode::BAD_REQUEST, "invalid notification event level")
                .into_response();
        };
        event.level = level;
    }
    let config = state.config.read().await;
    let Some(rule) = config.rules.iter().find(|rule| rule.key == key) else {
        return missing_item().into_response();
    };
    Json(json!({
        "event": kind.name,
        "level": crate::model::level_json::label(event.level),
        "matched": crate::rule_matches(rule, &event),
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    event: Option<String>,
    outcome: Option<String>,
    limit: Option<usize>,
}

fn public_history_event(event: &str) -> &str {
    if event == "notify.test" || fg_core::events::KINDS.iter().any(|kind| kind.name == event) {
        event
    } else {
        "unknown"
    }
}

fn public_history_channel(key: &str) -> &str {
    if !matches!(key, "" | "." | ".." | "batch-delete")
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        key
    } else {
        "unknown"
    }
}

/// Returns the latest matching records in their original order.
async fn history_view(state: Arc<RoutesState>, uri: Uri) -> Response {
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid notification history query",
        )
        .into_response()
    };
    if uri.query().is_some_and(|query| query.len() > 256) {
        return invalid();
    }
    let Ok(Query(query)) = Query::<HistoryQuery>::try_from_uri(&uri) else {
        return invalid();
    };
    let event = query.event.as_deref();
    let outcome = query.outcome.as_deref();
    let limit = query.limit.unwrap_or(limits::DELIVERIES_MAX);
    if event.is_some_and(|event| public_history_event(event) != event)
        || outcome.is_some_and(|outcome| !matches!(outcome, "sent" | "pending" | "dropped"))
        || !(1..=limits::DELIVERIES_MAX).contains(&limit)
    {
        return invalid();
    }

    let records: Vec<serde_json::Value> = state
        .dispatcher
        .history_matching(limit, |record| {
            event.is_none_or(|event| event == public_history_event(&record.event))
                && outcome.is_none_or(|outcome| outcome == record.outcome.as_str())
        })
        .into_iter()
        .map(|record| {
            json!({
                "at": rfc3339(record.at),
                "event": public_history_event(&record.event),
                "channel": public_history_channel(&record.channel),
                "outcome": record.outcome.as_str(),
                "attempts": record.attempts,
                "error": record.error.as_ref().map(|_| "notification delivery failed"),
            })
        })
        .collect();
    Json(records).into_response()
}

const CHANNEL_DELIVERY_SAMPLE: usize = 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelDeliveryQuery {
    limit: Option<usize>,
}

async fn channel_delivery_summary(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    uri: Uri,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    let invalid_query = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid notification delivery summary query",
        )
        .into_response()
    };
    if uri.query().is_some_and(|query| query.len() > 64) {
        return invalid_query();
    }
    let Ok(Query(query)) = Query::<ChannelDeliveryQuery>::try_from_uri(&uri) else {
        return invalid_query();
    };
    let limit = match query.limit {
        Some(limit @ (5 | 10 | CHANNEL_DELIVERY_SAMPLE)) => limit,
        None => CHANNEL_DELIVERY_SAMPLE,
        Some(_) => return invalid_query(),
    };
    let config = state.config.read().await;
    if !config.channels.iter().any(|channel| channel.key == key) {
        return missing_item().into_response();
    }
    let records = state.dispatcher.history_matching(limit, |record| {
        record.channel == key && record.event != "notify.test"
    });
    drop(config);

    let (mut sent, mut pending, mut dropped) = (0, 0, 0);
    for record in &records {
        match record.outcome {
            crate::Outcome::Sent => sent += 1,
            crate::Outcome::Pending => pending += 1,
            crate::Outcome::Dropped(_) => dropped += 1,
        }
    }
    let last = records.last().map(|record| {
        json!({
            "at": rfc3339(record.at),
            "outcome": record.outcome.as_str(),
            "attempts": record.attempts,
        })
    });
    let mut summary = json!({
        "key": key,
        "count": records.len(),
        "sent": sent,
        "pending": pending,
        "dropped": dropped,
        "last": last,
    });
    if query.limit.is_some() {
        summary["sampleLimit"] = json!(limit);
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(summary)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingQuery {
    #[serde(default)]
    summary: bool,
}

/// The pending queue view, with an optional metadata-only projection.
async fn pending_view(state: Arc<RoutesState>, uri: Uri) -> Response {
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid pending notification query",
        )
        .into_response()
    };
    if uri.query().is_some_and(|query| query.len() > 64) {
        return invalid();
    }
    let Ok(Query(query)) = Query::<PendingQuery>::try_from_uri(&uri) else {
        return invalid();
    };
    if !query.summary {
        return Json(state.dispatcher.pending_view()).into_response();
    }
    let config = state.config.read().await;
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(state.dispatcher.pending_summary(&config.channels)),
    )
        .into_response()
}

/// Checkpoints the bulk discard before acknowledging it.
async fn pending_clear_view(state: Arc<RoutesState>) -> Result<impl IntoResponse, ApiError> {
    let cleared = tokio::task::spawn_blocking(move || {
        let dispatcher = &state.dispatcher;
        let _attempt = dispatcher.backfill_attempt.try_lock().map_err(|_| {
            ApiError::new(
                StatusCode::CONFLICT,
                "a notification backfill attempt is in flight",
            )
        })?;
        dispatcher.clear_pending().map_err(|error| {
            tracing::warn!(%error, "persisting notification bulk discard failed");
            let message = match error {
                SaveError::DirectorySync(_) => "notification backlog discard could not be synced",
                _ => "notification backlog discard could not be saved",
            };
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, message)
        })
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "notification backlog discard failed",
        )
    })??;
    Ok(Json(json!({ "ok": true, "cleared": cleared })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingDiscard {
    revision: String,
}

fn pending_channel_mac(
    key: &[u8; 32],
    channel: &Channel,
    backlog: &ChannelBacklog,
) -> Result<SimpleHmac<sha2::Sha256>, ApiError> {
    let mut mac = SimpleHmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key");
    mac.update(b"ferrumgate/notify/pending-channel/v1\0");
    let bytes = serde_json::to_vec(&(channel, backlog)).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "notification queue inspection failed",
        )
    })?;
    mac.update(&bytes);
    Ok(mac)
}

fn configured_pending_channel<'a>(
    config: &'a FileConfig,
    key: &str,
) -> Result<&'a Channel, ApiError> {
    config
        .channels
        .iter()
        .find(|channel| channel.key == key)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "notification channel not found"))
}

async fn pending_channel_review(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
) -> Result<impl IntoResponse, ApiError> {
    let key =
        item_key(path).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"))?;
    let config = state.config.read().await;
    let channel = configured_pending_channel(&config, &key)?;
    let dispatch = state.dispatcher.lock();
    let view = match dispatch
        .pending
        .channels
        .get(&key)
        .filter(|backlog| !backlog.messages.is_empty())
    {
        Some(backlog) => {
            let revision = URL_SAFE_NO_PAD.encode(
                pending_channel_mac(&revision_key, channel, backlog)?
                    .finalize()
                    .into_bytes(),
            );
            json!({"count": backlog.messages.len(), "revision": revision})
        }
        None => json!({"count": 0, "revision": null}),
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(view)))
}

async fn discard_pending_channel(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    revision_key: [u8; 32],
    input: PendingDiscard,
) -> Result<impl IntoResponse, ApiError> {
    let key =
        item_key(path).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"))?;
    let revision = URL_SAFE_NO_PAD
        .decode(input.revision)
        .ok()
        .filter(|tag| tag.len() == 32)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid pending notification revision",
            )
        })?;
    let busy = || {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "notification queue is busy",
        )
    };
    let permit = state
        .writer
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    let count = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let dispatcher = &state.dispatcher;
        let _attempt = dispatcher.backfill_attempt.try_lock().map_err(|_| {
            ApiError::new(
                StatusCode::CONFLICT,
                "a notification backfill attempt is in flight",
            )
        })?;
        let config = state.config.blocking_read();
        let channel = configured_pending_channel(&config, &key)?;
        let mut dispatch = dispatcher.lock();
        if dispatch.pending_dirty {
            return Err(busy());
        }
        let stale = || {
            ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "notification backlog changed since inspection",
            )
        };
        let backlog = dispatch
            .pending
            .channels
            .get_mut(&key)
            .filter(|backlog| !backlog.messages.is_empty())
            .ok_or_else(stale)?;
        pending_channel_mac(&revision_key, channel, backlog)?
            .verify_slice(&revision)
            .map_err(|_| stale())?;
        let replacement = ChannelBacklog {
            provider_not_before: backlog.provider_not_before,
            ..Default::default()
        };
        let discarded = std::mem::replace(backlog, replacement);
        if discarded.provider_not_before.is_none() {
            dispatch.pending.channels.remove(&key);
        }
        let count = discarded.messages.len();
        let saved = dispatch.pending.save(&dispatcher.pending_path);
        if let Err(error) = &saved {
            tracing::warn!(%error, "persisting notification backlog discard failed");
            if !matches!(error, SaveError::DirectorySync(_)) {
                dispatch.pending.channels.insert(key, discarded);
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "notification backlog discard could not be saved",
                ));
            }
            dispatch.pending_dirty = true;
            dispatcher.kick.notify_one();
        }
        for message in discarded.messages {
            dispatcher.record(
                &mut dispatch,
                &key,
                &message.event,
                crate::Outcome::Dropped(0),
                0,
                Some("手动放弃渠道待补推".to_owned()),
            );
        }
        saved.map(|()| count).map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "notification backlog discard could not be synced",
            )
        })
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "notification backlog discard failed",
        )
    })??;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"ok": true, "cleared": count})),
    ))
}

async fn settings_view(state: Arc<RoutesState>) -> Response {
    Json(mask_settings(state.config.read().await.settings.clone())).into_response()
}

fn mask_settings(mut settings: Settings) -> Settings {
    if let SettingsProxy::Custom(url) = &mut settings.proxy {
        SECRET_MASK.clone_into(url);
    }
    settings
}

/// Replaces settings and returns the same masked view as GET.
async fn settings_save(state: Arc<RoutesState>, mut settings: Settings) -> Response {
    match mutate(&state, move |config| {
        if let (SettingsProxy::Custom(submitted), SettingsProxy::Custom(stored)) =
            (&mut settings.proxy, &config.settings.proxy)
            && is_masked(submitted)
        {
            submitted.clone_from(stored);
        }
        if settings.proxy != config.settings.proxy
            && let SettingsProxy::Custom(url) = &settings.proxy
            && !crate::proxy::parse_proxy(url)
                .is_ok_and(|proxy| !proxy.host.is_empty() && proxy.port != 0)
        {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "invalid notification proxy URL".into(),
            ));
        }
        let current = std::mem::replace(&mut config.settings, settings);
        settle(config)?;
        let changed = config.settings != current;
        Ok((Json(mask_settings(config.settings.clone())), changed))
    })
    .await
    {
        Ok(saved) => saved.into_response(),
        Err(response) => response,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enable {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayMetadata {
    name: String,
    remark: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookDraft {
    name: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    remark: String,
    kind: ChannelKind,
    config: WebhookDraftConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookDraftConfig {
    url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookEndpointUpdate {
    url: String,
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookBearerUpdate {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    token: Option<String>,
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WebhookTimeoutUpdate {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    timeout_ms: Option<u32>,
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulePreview {
    event: String,
    level: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEnable {
    keys: Vec<String>,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    keys: Vec<String>,
    group: String,
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::body::Body;
    use serde_json::json;
    use tokio::sync::RwLock;

    use super::*;

    #[tokio::test]
    async fn managed_pending_clear_waits_for_a_durable_discard() -> anyhow::Result<()> {
        use std::time::{Duration, SystemTime};

        const PATH: &str = "/api/notify/pending";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        store.save("notify", &FileConfig::default())?;
        let path = directory.path().join("notify/pending.json");
        let now = SystemTime::now();
        let deadline = now + Duration::from_secs(120);
        let mut queue = crate::PendingQueue::default();
        for key in ["ops", "audit"] {
            queue.push(
                key,
                crate::PendingMessage {
                    enqueued_at: now,
                    event: "upstream.down".into(),
                    title: "fixture title".into(),
                    body: "fixture body".into(),
                },
            );
            queue.on_failure(key, now);
        }
        queue.hold_for_provider("ops", deadline);
        queue.save(&path)?;
        let module = crate::Module::configured(store, Default::default(), Default::default())?
            .expect("notification fixture configured");
        let router = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "writer" => "notify:write",
                    _ => return None,
                };
                Some(fg_admin::Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish()
            .router;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let clear = |identity| send_request(addr, "DELETE", PATH, identity, None);
        assert_eq!(clear("reader").await.0, StatusCode::FORBIDDEN);
        {
            let _attempt = module.dispatcher.backfill_attempt.lock().await;
            assert_eq!(clear("writer").await.0, StatusCode::CONFLICT);
            assert_eq!(module.dispatcher.pending_total(), 2);
        }

        let saved = path.with_extension("fixture");
        std::fs::rename(&path, &saved)?;
        std::fs::create_dir(&path)?;
        assert_eq!(clear("writer").await.0, StatusCode::SERVICE_UNAVAILABLE);
        let (status, pending) = send_request(addr, "GET", PATH, "reader", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pending["total"], 2);
        assert!(module.dispatcher.history().is_empty());
        std::fs::remove_dir(&path)?;
        std::fs::rename(&saved, &path)?;
        assert_eq!(crate::PendingQueue::load(&path)?, queue);

        assert_eq!(
            clear("writer").await,
            (StatusCode::OK, json!({"ok": true, "cleared": 2})),
        );
        assert_eq!(module.dispatcher.pending_total(), 0);
        assert_eq!(module.dispatcher.history().len(), 2);
        let persisted = crate::PendingQueue::load(&path)?;
        assert_eq!(persisted.channels.len(), 1);
        assert_eq!(
            persisted.channels["ops"],
            ChannelBacklog {
                provider_not_before: Some(deadline),
                ..Default::default()
            }
        );
        assert_eq!(
            clear("writer").await,
            (StatusCode::OK, json!({"ok": true, "cleared": 0})),
        );
        assert_eq!(module.dispatcher.history().len(), 2);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn managed_pending_discard_rechecks_and_checkpoints_one_channel() -> anyhow::Result<()> {
        use fg_admin::Principal;
        use std::time::{Duration, SystemTime};

        const REVIEW: &str = "/api/notify/pending/channels/ops";
        const DISCARD: &str = "/api/notify/pending/channels/ops/discard";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        store.save("notify", &json!({"channels": [
            {"key":"ops","name":"Operations","kind":"webhook","config":{"url":"http://127.0.0.1:1/ops"}},
            {"key":"audit","name":"Audit","kind":"webhook","config":{"url":"http://127.0.0.1:1/audit"}},
        ]}))?;
        let path = directory.path().join("notify/pending.json");
        let mut queue = crate::PendingQueue::default();
        let message = crate::PendingMessage {
            title: "private-title".into(),
            body: "private-body".into(),
            event: "upstream.down".into(),
            enqueued_at: SystemTime::now(),
        };
        queue.push("ops", message.clone());
        queue.push("ops", message.clone());
        queue.push("audit", message);
        let deadline = SystemTime::now() + Duration::from_secs(120);
        queue.channels.get_mut("ops").unwrap().provider_not_before = Some(deadline);
        queue.save(&path)?;
        let module = crate::Module::configured(store, Default::default(), Default::default())?
            .expect("notification fixture configured");
        let router = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "writer" => "notify:write",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish()
            .router;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let inspect = || send_request(addr, "GET", REVIEW, "reader", None);
        let discard = |identity, revision: serde_json::Value| {
            send_request(
                addr,
                "POST",
                DISCARD,
                identity,
                Some(json!({"revision": revision})),
            )
        };

        let (status, first) = inspect().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["count"], 2);
        assert_eq!(first.as_object().unwrap().len(), 2);
        assert_eq!(first["revision"].as_str().unwrap().len(), 43);
        assert_eq!(
            discard("reader", first["revision"].clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            discard("writer", json!("invalid")).await.0,
            StatusCode::BAD_REQUEST
        );
        let (_, audit) = send_request(
            addr,
            "GET",
            "/api/notify/pending/channels/audit",
            "reader",
            None,
        )
        .await;
        assert_eq!(
            discard("writer", audit["revision"].clone()).await.0,
            StatusCode::PRECONDITION_FAILED
        );

        {
            let mut dispatch = module.dispatcher.lock();
            dispatch
                .pending
                .channels
                .get_mut("ops")
                .unwrap()
                .messages
                .front_mut()
                .unwrap()
                .body = "replacement-private-body".into();
            dispatch.pending.save(&path)?;
        }
        assert_eq!(
            discard("writer", first["revision"].clone()).await.0,
            StatusCode::PRECONDITION_FAILED
        );
        let (_, second) = inspect().await;
        assert_eq!(second["count"], 2);
        let revision = second["revision"].clone();
        assert_ne!(revision, first["revision"]);
        {
            let _attempt = module.dispatcher.backfill_attempt.lock().await;
            assert_eq!(
                discard("writer", revision.clone()).await.0,
                StatusCode::CONFLICT
            );
        }

        let saved = path.with_extension("fixture");
        std::fs::rename(&path, &saved)?;
        std::fs::create_dir(&path)?;
        assert_eq!(
            discard("writer", revision.clone()).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(inspect().await.1, second);
        assert!(module.dispatcher.history_matching(10, |_| true).is_empty());
        std::fs::remove_dir(&path)?;
        std::fs::rename(&saved, &path)?;

        assert_eq!(
            discard("writer", revision.clone()).await,
            (StatusCode::OK, json!({"ok":true,"cleared":2}))
        );
        assert_eq!(
            discard("writer", revision).await.0,
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(inspect().await.1, json!({"count":0,"revision":null}));
        let persisted = crate::PendingQueue::load(&path)?;
        assert_eq!(persisted.total(), 1);
        assert_eq!(persisted.backlog("audit"), 1);
        assert_eq!(
            persisted.channels["ops"].provider_not_before,
            Some(deadline)
        );
        assert_eq!(module.dispatcher.history_matching(10, |_| true).len(), 2);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn channel_activation_preserves_configuration_and_drops_only_affected_backlog()
    -> anyhow::Result<()> {
        use std::time::SystemTime;

        let dir = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(dir.path())?;
        let fg_config::Loaded::Found(original) = ({
            store.save(
                "notify",
                &json!({
                    "channels": [
                        {"key":"first","name":"  preserved  ","enable":true,"kind":"webhook",
                         "config":{"url":"http://127.0.0.1:1/local-fixture","method":" post "}},
                        {"key":"second","name":"other","enable":true,"kind":"webhook",
                         "config":{"url":"http://127.0.0.1:1/other-fixture"}}
                    ],
                    "settings":{"serverName":"  local fixture  "}
                }),
            )?;
            store.load::<FileConfig>("notify")?
        }) else {
            anyhow::bail!("missing fixture config");
        };
        store.enable_history(4, &[]);
        let pending_path = dir.path().join("notify/pending.json");
        std::fs::create_dir_all(pending_path.parent().expect("pending parent"))?;
        let mut pending = crate::PendingQueue::default();
        for key in ["first", "second"] {
            assert!(
                pending
                    .push(
                        key,
                        crate::PendingMessage {
                            enqueued_at: SystemTime::now(),
                            event: "test.event".into(),
                            title: "fixture title".into(),
                            body: "fixture body".into(),
                        },
                    )
                    .is_none()
            );
        }
        pending.save(&pending_path)?;
        let module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        let batch = |body| collection_batch_enable(module.state.clone(), body, Which::Channels);

        let missing = batch(Bytes::from_static(
            br#"{"keys":["first","missing"],"enable":false}"#,
        ))
        .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(module.dispatcher.pending_total(), 2);
        assert!(store.versions("notify")?.is_empty());

        let disable = Bytes::from_static(br#"{"keys":["first"],"enable":false}"#);
        assert_eq!(batch(disable.clone()).await.status(), StatusCode::OK);
        assert_eq!(batch(disable).await.status(), StatusCode::OK);
        assert_eq!(store.versions("notify")?.len(), 1);
        let mut expected = original;
        expected.channels[0].enable = false;
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == expected
        ));
        let live = module.config();
        assert!(!live.read().await.channels[0].enable);
        assert!(live.read().await.channels[1].enable);
        let reopened = crate::PendingQueue::load(&pending_path)?;
        assert_eq!(reopened.backlog("first"), 0);
        assert_eq!(reopened.backlog("second"), 1);
        assert_eq!(module.dispatcher.history().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn channel_metadata_uses_cas_and_preserves_delivery_configuration() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(dir.path())?;
        store.save(
            "notify",
            &json!({
                "channels":[{
                    "key":"first", "name":"Before", "remark":"old", "group":"ops", "enable":true,
                    "kind":"webhook", "proxy":"direct",
                    "config":{"url":" http://127.0.0.1:1/fixture ", "method":" post ",
                              "headers":[" X-Fixture: local-value "]}
                }],
                "settings":{"serverName":" Local fixture "}
            }),
        )?;
        let fg_config::Loaded::Found(mut expected) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("missing fixture config");
        };
        store.enable_history(4, &[]);
        let module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        let edit = |name: String, remark: String| {
            display_metadata(
                module.state.clone(),
                Ok(Path("first".into())),
                DisplayMetadata { name, remark },
                Which::Channels,
            )
        };
        assert_eq!(
            edit("甲".repeat(limits::NAME_MAX_CHARS + 1), String::new())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(store.versions("notify")?.is_empty());

        for _ in 0..2 {
            assert_eq!(
                edit(" After ".into(), " note ".into()).await.status(),
                StatusCode::OK
            );
        }
        expected.channels[0].name = "After".into();
        expected.channels[0].remark = "note".into();
        assert_eq!(store.versions("notify")?.len(), 1);
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == expected
        ));

        expected.settings.server_name = "external edit".into();
        store.save("notify", &expected)?;
        assert_eq!(
            edit("Conflict".into(), String::new()).await.status(),
            StatusCode::CONFLICT
        );
        let config = module.config();
        assert_eq!(config.read().await.channels[0].name, "After");
        assert_eq!(store.versions("notify")?.len(), 2);
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == expected
        ));
        Ok(())
    }

    #[tokio::test]
    async fn channel_grouping_validates_every_key_before_saving() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(dir.path())?;
        store.save(
            "notify",
            &json!({
                "channels":[
                    {"key":"first","name":" First ","group":"old-a","enable":true,"kind":"webhook",
                     "config":{"url":" http://127.0.0.1:1/first ","headers":[" X-Fixture: one "]}},
                    {"key":"second","name":"Second","group":"old-b","enable":false,"kind":"webhook",
                     "config":{"url":"http://127.0.0.1:1/second"}},
                    {"key":"untouched","name":"Untouched","group":" other ","enable":true,"kind":"webhook",
                     "config":{"url":"http://127.0.0.1:1/other"}}
                ]
            }),
        )?;
        let fg_config::Loaded::Found(mut expected) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("missing fixture config");
        };
        let original = store.load_raw("notify")?;
        store.enable_history(4, &[]);
        let module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        let group = |body| collection_group(module.state.clone(), body, Which::Channels);
        let live = module.config();
        assert_eq!(
            group(Bytes::from_static(
                br#"{"keys":["first","missing","second"],"group":"new"}"#
            ))
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(store.load_raw("notify")?, original);
        assert!(store.versions("notify")?.is_empty());
        assert_eq!(live.read().await.channels[0].group, "old-a");
        assert_eq!(live.read().await.channels[1].group, "old-b");

        let body = Bytes::from_static(br#"{"keys":["first","second"],"group":" new "}"#);
        assert_eq!(group(body.clone()).await.status(), StatusCode::OK);
        assert_eq!(group(body).await.status(), StatusCode::OK);
        for channel in &mut expected.channels[..2] {
            channel.group = "new".into();
        }
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == expected
        ));
        assert_eq!(*live.read().await, normalize(expected));
        assert_eq!(store.versions("notify")?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn channel_order_preserves_stored_delivery_configuration() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(dir.path())?;
        store.save(
            "notify",
            &json!({
                "channels":[
                    {"key":"first","name":" First ","enable":true,"kind":"webhook",
                     "config":{"url":" http://127.0.0.1:1/first ","method":" post ",
                               "headers":[" X-Fixture: one "]}},
                    {"key":"second","name":"Second","enable":false,"kind":"webhook",
                     "config":{"url":"http://127.0.0.1:1/second"}}
                ]
            }),
        )?;
        let fg_config::Loaded::Found(mut expected) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("missing fixture config");
        };
        let original = store.load_raw("notify")?;
        store.enable_history(4, &[]);
        let module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        let order = |body| collection_order(module.state.clone(), body, Which::Channels);
        for invalid in [
            br#"{"keys":["first"]}"#.as_slice(),
            br#"{"keys":["first","first"]}"#,
            br#"{"keys":["first","unknown"]}"#,
        ] {
            assert_eq!(
                order(Bytes::from_static(invalid)).await.status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(store.load_raw("notify")?, original);
            assert!(store.versions("notify")?.is_empty());
        }

        let permuted = Bytes::from_static(br#"{"keys":["second","first"]}"#);
        assert_eq!(order(permuted.clone()).await.status(), StatusCode::OK);
        assert_eq!(order(permuted).await.status(), StatusCode::OK);
        expected.channels.swap(0, 1);
        assert_eq!(store.versions("notify")?.len(), 1);
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == expected
        ));
        assert_eq!(*module.config().read().await, normalize(expected));
        Ok(())
    }

    /// A mounted router over an in-memory store, counting persist calls.
    struct Harness {
        addr: std::net::SocketAddr,
        persists: Arc<AtomicUsize>,
        dispatcher: Arc<Dispatcher>,
    }

    #[tokio::test]
    async fn managed_history_limits_matching_metadata_without_disclosing_details()
    -> anyhow::Result<()> {
        use std::time::SystemTime;

        use fg_admin::Principal;

        const PATH: &str = "/api/notify/history";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let module = crate::Module::new(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?;
        for (attempts, event, channel, outcome, error) in [
            (1, "auth.failed", "first", crate::Outcome::Sent, None),
            (
                2,
                "auth.failed",
                "ops.eu",
                crate::Outcome::Dropped(2),
                Some("provider fixture-secret"),
            ),
            (3, "backup.done", "second", crate::Outcome::Sent, None),
            (4, "auth.failed", "third", crate::Outcome::Dropped(4), None),
            (
                5,
                "fixture-secret",
                "https://fixture-secret",
                crate::Outcome::Pending,
                None,
            ),
        ] {
            module
                .dispatcher
                .lock()
                .history
                .push(crate::DeliveryRecord {
                    at: SystemTime::UNIX_EPOCH,
                    event: event.into(),
                    channel: channel.into(),
                    outcome,
                    attempts,
                    error: error.map(str::to_owned),
                });
        }
        let before = module.dispatcher.history();
        let router = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "other" => "status:read",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish()
            .router;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });

        for (identity, expected) in [
            ("", StatusCode::UNAUTHORIZED),
            ("other", StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                send_request(addr, "GET", PATH, identity, None).await.0,
                expected
            );
        }
        let (status, all) = send_request(addr, "GET", PATH, "reader", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(all.as_array().expect("history array").len(), 5);
        assert_eq!(all[1]["error"], "notification delivery failed");
        assert_eq!(all[1]["channel"], "ops.eu");
        assert_eq!(all[4]["event"], "unknown");
        assert_eq!(all[4]["channel"], "unknown");
        assert!(!all.to_string().contains("fixture-secret"));

        for (query, expected) in [
            ("event=auth.failed&outcome=dropped", json!([all[1], all[3]])),
            ("event=auth.failed&outcome=dropped&limit=1", json!([all[3]])),
            ("event=unknown&outcome=pending", json!([all[4]])),
            ("limit=2", json!([all[3], all[4]])),
        ] {
            let path = format!("{PATH}?{query}");
            assert_eq!(
                send_request(addr, "GET", &path, "reader", None).await,
                (StatusCode::OK, expected)
            );
        }
        for query in [
            "event=fixture-secret",
            "outcome=failed",
            "limit=0",
            "limit=201",
            "limit=1&limit=2",
            "other=1",
            &format!("event={}", "x".repeat(256)),
        ] {
            let path = format!("{PATH}?{query}");
            let (status, body) = send_request(addr, "GET", &path, "reader", None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body, json!({"error":"invalid notification history query"}));
        }
        assert_eq!(module.dispatcher.history(), before);
        assert!(store.load_raw(crate::CONFIG_NAME)?.is_none());
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn managed_channel_delivery_summary_uses_only_configured_recent_non_test_records()
    -> anyhow::Result<()> {
        use std::time::{Duration, SystemTime};

        use crate::{DeliveryRecord, Outcome};
        use fg_admin::Principal;

        const OLD_PATH: &str = "/api/notify/channels/deleted/delivery-summary";
        const PATH: &str = "/api/notify/channels/ops/delivery-summary";
        const QUIET_PATH: &str = "/api/notify/channels/quiet/delivery-summary";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let config = serde_json::from_value::<FileConfig>(json!({
            "channels": [
                {"key":"ops","name":"Operations","kind":"webhook",
                 "config":{"url":"https://example.invalid/ops","token":"private-credential"}},
                {"key":"quiet","name":"Quiet","kind":"webhook",
                 "config":{"url":"https://example.invalid/quiet"}}
            ]
        }))?;
        store.save("notify", &config)?;
        let module = crate::Module::configured(
            store,
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        let record = |channel: &str, event: &str, outcome, attempts| DeliveryRecord {
            at: SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(attempts)),
            event: event.into(),
            channel: channel.into(),
            outcome,
            attempts,
            error: Some("private-error-text".into()),
        };
        {
            let mut state = module.dispatcher.lock();
            state
                .history
                .push(record("ops", "private-event", Outcome::Pending, 1));
            for _ in 0..18 {
                state
                    .history
                    .push(record("ops", "private-event", Outcome::Sent, 2));
            }
            state
                .history
                .push(record("ops", "private-event", Outcome::Dropped(3), 3));
            state
                .history
                .push(record("ops", "private-event", Outcome::Pending, 4));
            state
                .history
                .push(record("ops", "notify.test", Outcome::Sent, 5));
            state
                .history
                .push(record("deleted", "private-event", Outcome::Sent, 6));
        }
        let before = module.dispatcher.history();
        let router = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "other" => "status:read",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish()
            .router;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let get = async |path: &str, identity: &str| {
            send_request(addr, "GET", path, identity, None).await
        };
        for (identity, expected) in [
            ("", StatusCode::UNAUTHORIZED),
            ("other", StatusCode::FORBIDDEN),
        ] {
            assert_eq!(get(PATH, identity).await.0, expected);
        }
        assert_eq!(
            get(PATH, "reader").await,
            (
                StatusCode::OK,
                json!({
                    "key":"ops","count":20,"sent":18,"pending":1,"dropped":1,
                    "last":{"at":"1970-01-01T00:00:04Z","outcome":"pending","attempts":4}
                })
            )
        );
        assert_eq!(
            get(QUIET_PATH, "reader").await,
            (
                StatusCode::OK,
                json!({
                    "key":"quiet","count":0,"sent":0,"pending":0,"dropped":0,"last":null
                })
            )
        );
        for (limit, sent) in [(5, 3), (10, 8), (20, 18)] {
            assert_eq!(
                get(&format!("{PATH}?limit={limit}"), "reader").await,
                (
                    StatusCode::OK,
                    json!({
                        "key":"ops","sampleLimit":limit,"count":limit,
                        "sent":sent,"pending":1,"dropped":1,
                        "last":{"at":"1970-01-01T00:00:04Z","outcome":"pending","attempts":4}
                    })
                )
            );
        }
        assert_eq!(
            get(&format!("{QUIET_PATH}?limit=5"), "reader").await,
            (
                StatusCode::OK,
                json!({
                    "key":"quiet","sampleLimit":5,"count":0,
                    "sent":0,"pending":0,"dropped":0,"last":null
                })
            )
        );
        for query in [
            "limit=0",
            "limit=11",
            "limit=21",
            "limit=-5",
            "limit=ten",
            "limit=5&limit=10",
            "limit=5&unknown=1",
        ] {
            assert_eq!(
                get(&format!("{PATH}?{query}"), "reader").await,
                (
                    StatusCode::BAD_REQUEST,
                    json!({"error":"invalid notification delivery summary query"})
                )
            );
        }
        assert_eq!(get(OLD_PATH, "reader").await.0, StatusCode::NOT_FOUND);
        assert_eq!(
            get(
                "/api/notify/channels/ops%2Fother/delivery-summary",
                "reader"
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(module.dispatcher.history(), before);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn managed_pending_summary_aggregates_unconfigured_channels_without_message_details()
    -> anyhow::Result<()> {
        use std::time::{Duration, SystemTime};

        use fg_admin::Principal;

        const PATH: &str = "/api/notify/pending";
        const SUMMARY: &str = "/api/notify/pending?summary=true";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let config = serde_json::from_value::<FileConfig>(json!({
            "channels": [
                {"key":"ops","name":"Operations","kind":"webhook",
                 "config":{"url":"https://example.invalid/fixture","token":"private-credential"}},
                {"key":"quiet","name":"Quiet","kind":"webhook",
                 "config":{"url":"https://example.invalid/quiet"}}
            ]
        }))?;
        store.save("notify", &config)?;
        let module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        let before = {
            let mut state = module.dispatcher.lock();
            for key in ["ops", "unconfigured-a", "unconfigured-b"] {
                state.pending.push(
                    key,
                    crate::PendingMessage {
                        event: "private-event".into(),
                        title: "private-title".into(),
                        body: "private-body".into(),
                        ..crate::PendingMessage::default()
                    },
                );
            }
            state.pending.on_failure("ops", SystemTime::UNIX_EPOCH);
            state.pending.clone()
        };
        let router = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "other" => "status:read",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish()
            .router;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });

        for (identity, expected) in [
            ("", StatusCode::UNAUTHORIZED),
            ("other", StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                send_request(addr, "GET", SUMMARY, identity, None).await.0,
                expected
            );
        }
        let (status, summary) = send_request(addr, "GET", SUMMARY, "reader", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            summary,
            json!({
                "channels": [{
                    "key": "ops",
                    "name": "Operations",
                    "count": 1,
                    "nextAttempt": rfc3339(SystemTime::UNIX_EPOCH + Duration::from_secs(60)),
                    "retryDelaySeconds": 0,
                }],
                "total": 1,
                "unconfiguredCount": 2
            })
        );

        let (status, existing) = send_request(addr, "GET", PATH, "reader", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(existing["total"], 3);
        assert_eq!(
            existing["channels"][0]["messages"][0]["title"],
            "private-title"
        );
        assert!(existing["channels"][0].get("retryDelaySeconds").is_none());
        assert_eq!(
            send_request(
                addr,
                "GET",
                &format!("{PATH}?summary=false"),
                "reader",
                None
            )
            .await,
            (StatusCode::OK, existing)
        );
        for query in [
            "summary=invalid",
            "summary=true&summary=false",
            "other=true",
            &format!("summary={}", "x".repeat(64)),
        ] {
            let path = format!("{PATH}?{query}");
            assert_eq!(
                send_request(addr, "GET", &path, "reader", None).await,
                (
                    StatusCode::BAD_REQUEST,
                    json!({"error":"invalid pending notification query"})
                )
            );
        }
        assert_eq!(module.dispatcher.lock().pending, before);
        let deadline = {
            let mut state = module.dispatcher.lock();
            state.pending.drop_channel("unconfigured-a");
            state.pending.drop_channel("unconfigured-b");
            state
                .pending
                .push("quiet", crate::PendingMessage::default());
            let deadline = SystemTime::now() + Duration::from_millis(300_500);
            state.pending.channels.get_mut("ops").unwrap().next_attempt = Some(deadline);
            deadline
        };
        let before_read = SystemTime::now();
        let (status, summary) = send_request(addr, "GET", SUMMARY, "reader", None).await;
        let after_read = SystemTime::now();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(summary["total"], 2);
        assert_eq!(summary["unconfiguredCount"], 0);
        let delay = summary["channels"][0]["retryDelaySeconds"]
            .as_u64()
            .unwrap();
        let minimum = deadline
            .duration_since(after_read)?
            .as_nanos()
            .div_ceil(1_000_000_000);
        let maximum = deadline
            .duration_since(before_read)?
            .as_nanos()
            .div_ceil(1_000_000_000);
        assert!(delay > 0 && (minimum..=maximum).contains(&u128::from(delay)));
        assert_eq!(summary["channels"][0]["nextAttempt"], rfc3339(deadline));
        assert!(summary["channels"][1]["nextAttempt"].is_null());
        assert!(summary["channels"][1].get("retryDelaySeconds").is_none());
        server.abort();
        Ok(())
    }

    async fn harness() -> Harness {
        let persists = Arc::new(AtomicUsize::new(0));
        let config = Arc::new(RwLock::new(FileConfig::default()));
        let dispatcher = Dispatcher::for_tests(config.clone());
        let count_persist = persists.clone();
        let persist: PersistFn = Arc::new(move |_, config| {
            serde_json::to_vec_pretty(config)?;
            count_persist.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        });
        let on_change: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let state = Arc::new(RoutesState {
            config,
            writer: Arc::new(Semaphore::new(1)),
            persist,
            on_change,
            dispatcher: Arc::clone(&dispatcher),
        });
        let app = mount(axum::Router::new(), state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        Harness {
            addr,
            persists,
            dispatcher,
        }
    }

    #[tokio::test]
    async fn cancelling_a_rule_request_does_not_cancel_publication() -> anyhow::Result<()> {
        use std::{sync::Condvar, sync::Mutex, time::Duration};
        use tokio::{sync::Notify, time::timeout};

        let config = Arc::new(RwLock::new(FileConfig::default()));
        let dispatcher = Dispatcher::for_tests(config.clone());
        let started = Arc::new(Notify::new());
        let published = Arc::new(Notify::new());
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let state = Arc::new(RoutesState {
            config: config.clone(),
            writer: Arc::new(Semaphore::new(1)),
            persist: {
                let started = started.clone();
                let gate = gate.clone();
                Arc::new(move |_, _| {
                    started.notify_one();
                    let (unblock, condition) = &*gate;
                    let (released, _) = condition
                        .wait_timeout_while(
                            unblock.lock().unwrap(),
                            Duration::from_secs(5),
                            |released| !*released,
                        )
                        .unwrap();
                    anyhow::ensure!(*released, "writer was not released by the fixture");
                    Ok(true)
                })
            },
            on_change: {
                let published = published.clone();
                Arc::new(move || published.notify_one())
            },
            dispatcher,
        });
        let request = tokio::spawn({
            let state = state.clone();
            async move {
                mutate(&state, |config| {
                    config.rules.push(Rule {
                        key: "cancelled-request".into(),
                        ..Rule::default()
                    });
                    Ok(((), true))
                })
                .await
            }
        });
        timeout(Duration::from_secs(5), started.notified()).await?;
        assert!(
            timeout(Duration::from_secs(1), config.read())
                .await?
                .rules
                .is_empty()
        );
        let busy = mutate(&state, |_| Ok(((), false))).await.unwrap_err();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        *gate.0.lock().unwrap() = true;
        gate.1.notify_one();
        timeout(Duration::from_secs(5), published.notified()).await?;
        assert_eq!(config.read().await.rules[0].key, "cancelled-request");
        Ok(())
    }

    #[tokio::test]
    async fn rule_save_preserves_unrelated_disk_values_and_rejects_conflicts() -> anyhow::Result<()>
    {
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let original = json!({
            "channels": [{
                "key":"fixture",
                "name":"  fixture whitespace  ",
                "kind":"webhook",
                "config":{"url":"http://127.0.0.1:1/notify"}
            }],
            "rules": [{
                "key":"rule",
                "name":"notification",
                "channels":["fixture"],
                "events":["upstream.down"]
            }],
            "settings":{"serverName":"  fixture server  "}
        });
        store.save("notify", &original)?;
        store.enable_history(4, &[]);
        let module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");

        let set_group = |config: &mut FileConfig| {
            "on-call".clone_into(&mut config.rules[0].group);
            Ok(((), true))
        };
        assert!(mutate(&module.state, set_group).await.is_ok());
        let fg_config::Loaded::Found(mut saved) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("notify settings missing");
        };
        assert_eq!(saved.channels[0].name, "  fixture whitespace  ");
        assert_eq!(saved.settings.server_name, "  fixture server  ");
        assert_eq!(saved.rules[0].group, "on-call");
        assert_eq!(store.versions("notify")?.len(), 1);

        saved.rules[0].enable = !saved.rules[0].enable;
        store.save("notify", &saved)?;
        let active = module.config().read().await.rules[0].clone();
        let conflict = mutate(&module.state, |config| {
            config.rules.clear();
            Ok(((), true))
        })
        .await
        .unwrap_err();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        assert_eq!(module.config().read().await.rules, vec![active]);
        let reloaded = store.load::<FileConfig>("notify")?;
        assert!(matches!(reloaded, fg_config::Loaded::Found(reread) if reread == saved));
        assert_eq!(store.versions("notify")?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn managed_webhook_draft_is_disabled_masked_and_conflict_safe() -> anyhow::Result<()> {
        use fg_admin::Principal;

        const PATH: &str = "/api/notify/channels";
        const SECRET_URL: &str = "https://hooks.example.test/fixture?key=private-fixture-key";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let original = json!({
            "channels":[{
                "key":"original", "name":" Original channel ", "kind":"webhook",
                "enable":true, "proxy":"direct",
                "config":{"url":" https://hooks.example.test/original ", "method":" post ",
                          "headers":[" X-Fixture: original-credential "]}
            }],
            "settings":{"serverName":" Local fixture "}
        });
        store.save("notify", &original)?;
        let original_bytes = store.load_raw("notify")?.expect("saved config");
        let original: FileConfig = serde_json::from_value(original)?;
        store.enable_history(4, &[]);
        let mut module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        Arc::get_mut(&mut module.state)
            .expect("only the fixture owns routes state")
            .on_change = Arc::new(|| panic!("a disabled draft must not wake the dispatcher"));
        let admin = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "writer" => "notify:write",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish();
        let operation = &admin.document()["paths"][PATH]["post"];
        assert_eq!(operation["x-required-scope"], "notify:write");
        assert_eq!(operation["x-upload-max-bytes"], 8192);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, admin.router).await });
        let post = |identity, body| send_request(addr, "POST", PATH, identity, Some(body));
        let draft = json!({
            "name":" Fixture draft ", "group":" Test ", "remark":" Staged ",
            "kind":"webhook", "config":{"url":SECRET_URL}
        });
        assert_eq!(post("", draft.clone()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(post("reader", draft.clone()).await.0, StatusCode::FORBIDDEN);
        for (field, value) in [("enable", json!(true)), ("kind", json!("slack"))] {
            let mut invalid = draft.clone();
            invalid[field] = value;
            let (status, error) = post("writer", invalid).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!error.to_string().contains(SECRET_URL));
        }
        for url in [
            "file:///tmp/fixture",
            "https://",
            "https://fixture:private-password@hooks.example.test/fixture",
            "https://hooks.example.test/fixture#fragment",
            "https://hooks.example.test:0/fixture",
        ] {
            let mut invalid = draft.clone();
            invalid["config"]["url"] = json!(url);
            let (status, error) = post("writer", invalid).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!error.to_string().contains(url));
        }
        let mut too_large = draft.clone();
        too_large["config"]["url"] = json!("x".repeat(8192));
        assert_eq!(
            post("writer", too_large).await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert!(store.versions("notify")?.is_empty());

        let (status, saved) = post("writer", draft.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["enable"], false);
        assert_eq!(saved["name"], "Fixture draft");
        assert_eq!(saved["group"], "Test");
        assert_eq!(saved["remark"], "Staged");
        assert_eq!(saved["kind"], "webhook");
        assert_eq!(saved["config"]["url"], SECRET_MASK);
        assert_eq!(saved["config"]["method"], "POST");
        let key = saved["key"].as_str().expect("draft key");
        assert!(key.len() == 12 && key.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let (status, inventory) = send_request(addr, "GET", PATH, "reader", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(inventory[1], saved);
        assert!(!inventory.to_string().contains("private-fixture-key"));
        assert!(!inventory.to_string().contains("original-credential"));
        assert!(module.dispatcher.history().is_empty());

        let fg_config::Loaded::Found(mut persisted) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("notification config missing after draft creation");
        };
        assert_eq!(persisted.channels[0], original.channels[0]);
        assert_eq!(persisted.settings, original.settings);
        assert_eq!(persisted.channels[1].key, key);
        assert_eq!(persisted.channels[1].config.url, SECRET_URL);
        assert!(persisted.channels[1].config.headers.is_empty());
        assert!(persisted.channels[1].config.body.is_empty());
        let versions = store.versions("notify")?;
        assert_eq!(versions.len(), 1);
        assert_eq!(
            store.read_version("notify", &versions[0].id)?,
            original_bytes
        );

        persisted.settings.server_name = "external edit".into();
        store.save("notify", &persisted)?;
        assert_eq!(post("writer", draft).await.0, StatusCode::CONFLICT);
        assert_eq!(module.config().read().await.channels.len(), 2);
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == persisted
        ));
        assert_eq!(store.versions("notify")?.len(), 2);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn managed_webhook_endpoint_update_is_masked_conditional_and_disabled_only()
    -> anyhow::Result<()> {
        use fg_admin::Principal;

        const PATH: &str = "/api/notify/channels/draft/webhook-endpoint";
        const OLD_URL: &str = "https://hooks.example.test/fixture?key=old-private";
        const NEW_URL: &str = "https://hooks.example.test/replacement?key=new-private";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let original = json!({
            "channels": [
                {"key": "draft", "kind": "webhook", "name": " Draft ", "enable": false,
                 "config": {"url": OLD_URL, "method": " post "}},
                {"key": "active", "kind": "webhook", "name": " Active ", "enable": true,
                 "config": {"url": OLD_URL}},
                {"key": "custom", "kind": "webhook", "name": " Custom ", "enable": false,
                 "config": {"url": OLD_URL, "headers": [" X-Fixture: old-credential "]}},
                {"key": "another", "kind": "webhook", "name": " Another ", "enable": false,
                 "config": {"url": OLD_URL}}
            ],
            "settings": {"serverName": " Original server name "}
        });
        let original: FileConfig = serde_json::from_value(original)?;
        store.save("notify", &original)?;
        store.enable_history(4, &[]);
        let mut module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        Arc::get_mut(&mut module.state)
            .expect("fixture owns routes state")
            .on_change = Arc::new(|| panic!("a disabled endpoint edit must not wake delivery"));
        let admin = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "writer" => "notify:write",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish();
        let route = "/api/notify/channels/{key}/webhook-endpoint";
        let document = admin.document();
        assert_eq!(
            document["paths"][route]["get"]["x-required-scope"],
            "notify:read"
        );
        assert_eq!(
            document["paths"][route]["put"]["x-required-scope"],
            "notify:write"
        );
        assert_eq!(document["paths"][route]["put"]["x-upload-max-bytes"], 8192);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, admin.router).await });
        let get = |path, identity| send_request(addr, "GET", path, identity, None);
        let put = |path, identity, url, revision| {
            send_request(
                addr,
                "PUT",
                path,
                identity,
                Some(json!({"url": url, "revision": revision})),
            )
        };

        assert_eq!(get(PATH, "").await.0, StatusCode::UNAUTHORIZED);
        let (status, viewed) = get(PATH, "reader").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(viewed["url"], SECRET_MASK);
        assert!(!viewed.to_string().contains(OLD_URL));
        let revision = viewed["revision"].as_str().expect("opaque revision");
        assert_eq!(URL_SAFE_NO_PAD.decode(revision)?.len(), 32);
        assert_eq!(
            put(PATH, "reader", NEW_URL, revision).await.0,
            StatusCode::FORBIDDEN
        );
        for key in ["active", "custom"] {
            let path = format!("/api/notify/channels/{key}/webhook-endpoint");
            assert_eq!(
                send_request(addr, "GET", &path, "reader", None).await.0,
                StatusCode::CONFLICT
            );
            let (status, body) = send_request(
                addr,
                "PUT",
                &path,
                "writer",
                Some(json!({"url": NEW_URL, "revision": revision})),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(!body.to_string().contains("old-credential"));
        }
        assert_eq!(
            put(PATH, "writer", NEW_URL, "invalid").await.0,
            StatusCode::BAD_REQUEST
        );
        let another = "/api/notify/channels/another/webhook-endpoint";
        assert_eq!(
            put(another, "writer", NEW_URL, revision).await.0,
            StatusCode::PRECONDITION_FAILED
        );
        let invalid_url = "https://fixture:private-password@hooks.example.test/fixture";
        let (status, body) = put(PATH, "writer", invalid_url, revision).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!body.to_string().contains("private-password"));
        assert_eq!(
            put(PATH, "writer", OLD_URL, revision).await,
            (StatusCode::OK, viewed.clone())
        );
        assert!(
            module
                .dispatcher
                .lock()
                .pending
                .push(
                    "draft",
                    crate::PendingMessage {
                        enqueued_at: std::time::SystemTime::now(),
                        ..crate::PendingMessage::default()
                    },
                )
                .is_none()
        );
        assert_eq!(
            put(PATH, "writer", NEW_URL, revision).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(module.dispatcher.pending_total(), 1);
        assert!(store.versions("notify")?.is_empty());
        module.dispatcher.lock().pending.drop_channel("draft");

        let (status, saved) = put(PATH, "writer", NEW_URL, revision).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved["url"], SECRET_MASK);
        assert_ne!(saved["revision"], viewed["revision"]);
        assert!(!saved.to_string().contains(NEW_URL));
        assert_eq!(get(PATH, "reader").await, (StatusCode::OK, saved.clone()));
        assert_eq!(
            put(PATH, "writer", OLD_URL, revision).await.0,
            StatusCode::PRECONDITION_FAILED
        );
        let fg_config::Loaded::Found(mut disk) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("notification config missing after endpoint update");
        };
        let mut expected = original;
        NEW_URL.clone_into(&mut expected.channels[0].config.url);
        assert_eq!(disk, expected);
        assert_eq!(store.versions("notify")?.len(), 1);
        assert!(module.dispatcher.history().is_empty());

        disk.settings.server_name = "external edit".into();
        store.save("notify", &disk)?;
        let saved_revision = saved["revision"].as_str().expect("updated revision");
        assert_eq!(
            put(PATH, "writer", OLD_URL, saved_revision).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(get(PATH, "reader").await, (StatusCode::OK, saved));
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == disk
        ));
        assert_eq!(store.versions("notify")?.len(), 2);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn managed_webhook_bearer_is_masked_and_conditionally_changed_by_a_session()
    -> anyhow::Result<()> {
        use fg_admin::Principal;

        const PATH: &str = "/api/notify/channels/draft/webhook-bearer";
        const ENDPOINT: &str = "/api/notify/channels/draft/webhook-endpoint";
        const URL: &str = "https://hooks.example.test/fixture";
        const TOKEN: &str = "fixture-bearer_ABC+=";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let original = serde_json::from_value::<FileConfig>(json!({
            "channels": [
                {"key":"draft","name":"Draft","kind":"webhook","config":{"url": URL}},
                {"key":"active","name":"Active","kind":"webhook","enable":true,"config":{"url": URL}},
                {"key":"plain","name":"Plain","kind":"webhook","config":{"url":"http://hooks.example.test/fixture"}},
                {"key":"template","name":"Template","kind":"webhook","config":{"url":"https://hooks.example.test/{site}"}},
                {"key":"custom","name":"Custom","kind":"webhook","config":{"url":URL,"headers":["X-Test: stored-private"]}},
                {"key":"insecure","name":"Insecure","kind":"webhook","config":{"url":URL,"insecureSkipVerify":true}}
            ],
            "settings": {"serverName": " Original server name "}
        }))?;
        store.save("notify", &original)?;
        store.enable_history(4, &[]);
        let mut module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        Arc::get_mut(&mut module.state)
            .expect("fixture owns routes state")
            .on_change = Arc::new(|| panic!("a disabled credential edit must not wake delivery"));
        let admin = module
            .mount_admin(ApiRouter::new(|headers| {
                match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => Some(Principal::Token {
                        scopes: vec!["notify:read".into()],
                    }),
                    "writer" => Some(Principal::Token {
                        scopes: vec!["notify:write".into()],
                    }),
                    "readonly" => Some(Principal::Session { read_only: true }),
                    "admin" => Some(Principal::Session { read_only: false }),
                    _ => None,
                }
            }))
            .finish();
        let document = admin.document();
        let route = "/api/notify/channels/{key}/webhook-bearer";
        assert_eq!(
            document["paths"][route]["get"]["x-required-scope"],
            "notify:read"
        );
        assert_eq!(document["paths"][route]["put"]["x-token-allowed"], false);
        assert_eq!(document["paths"][route]["put"]["x-upload-max-bytes"], 4096);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, admin.router).await });
        let get = |identity| send_request(addr, "GET", PATH, identity, None);
        let put = |identity, body| send_request(addr, "PUT", PATH, identity, Some(body));

        assert_eq!(get("").await.0, StatusCode::UNAUTHORIZED);
        let (status, viewed) = get("reader").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(viewed["configured"], false);
        let revision = viewed["revision"].as_str().expect("opaque revision");
        for identity in ["reader", "writer", "readonly"] {
            assert_eq!(
                put(identity, json!({"token":TOKEN,"revision":revision}))
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
        }
        for key in ["active", "plain", "template", "custom", "insecure"] {
            let path = format!("/api/notify/channels/{key}/webhook-bearer");
            let (status, info) = send_request(addr, "GET", &path, "reader", None).await;
            assert_eq!(status, StatusCode::CONFLICT, "{key}");
            assert!(!info.to_string().contains("stored-private"));
            assert_eq!(
                send_request(
                    addr,
                    "PUT",
                    &path,
                    "admin",
                    Some(json!({
                        "token":TOKEN,"revision":revision
                    }))
                )
                .await
                .0,
                StatusCode::CONFLICT,
                "{key}"
            );
        }
        for body in [
            json!({"revision":revision}),
            json!({"token":"", "revision":revision}),
            json!({"token":"fixture\r\nX-Private: value","revision":revision}),
            json!({"token":"{title}","revision":revision}),
            json!({"token":"not=trailing","revision":revision}),
            json!({"token":"x".repeat(2049),"revision":revision}),
            json!({"token":TOKEN,"revision":"bad"}),
        ] {
            let (status, error) = put("admin", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
            assert!(!error.to_string().contains("X-Private"));
        }
        assert!(
            module
                .dispatcher
                .lock()
                .pending
                .push(
                    "draft",
                    crate::PendingMessage {
                        enqueued_at: std::time::SystemTime::now(),
                        ..crate::PendingMessage::default()
                    }
                )
                .is_none()
        );
        let set = || json!({"token":TOKEN,"revision":revision});
        assert_eq!(put("admin", set()).await.0, StatusCode::CONFLICT);
        assert!(store.versions("notify")?.is_empty());
        module.dispatcher.lock().pending.drop_channel("draft");

        let (status, saved) = put("admin", set()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved["configured"], true);
        assert_ne!(saved["revision"], viewed["revision"]);
        assert!(!saved.to_string().contains(TOKEN));
        assert_eq!(get("reader").await, (StatusCode::OK, saved.clone()));
        assert_eq!(put("admin", set()).await.0, StatusCode::PRECONDITION_FAILED);
        let (_, channels) = send_request(addr, "GET", "/api/notify/channels", "reader", None).await;
        assert!(!channels.to_string().contains(TOKEN));
        assert_eq!(
            send_request(addr, "GET", ENDPOINT, "reader", None).await.0,
            StatusCode::CONFLICT
        );
        let fg_config::Loaded::Found(disk) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("notification config missing after credential update");
        };
        let mut expected = original.clone();
        expected.channels[0]
            .config
            .headers
            .push(format!("{BEARER_HEADER_PREFIX}{TOKEN}"));
        assert_eq!(disk, expected);

        let current = saved["revision"].as_str().expect("updated revision");
        assert_eq!(
            put("admin", json!({"token":TOKEN,"revision":current})).await,
            (StatusCode::OK, saved.clone())
        );
        let (status, cleared) = put("admin", json!({"token":null,"revision":current})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cleared["configured"], false);
        assert_eq!(
            send_request(addr, "GET", ENDPOINT, "reader", None).await.0,
            StatusCode::OK
        );
        assert!(
            matches!(store.load::<FileConfig>("notify")?, fg_config::Loaded::Found(found) if found == original)
        );
        assert_eq!(store.versions("notify")?.len(), 2);
        assert!(module.dispatcher.history().is_empty());
        let mut drift = original;
        drift.settings.server_name = "external edit".into();
        store.save("notify", &drift)?;
        let cleared_revision = cleared["revision"].as_str().expect("updated revision");
        assert_eq!(
            put("admin", json!({"token":TOKEN,"revision":cleared_revision}))
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == drift
        ));
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn managed_rule_metadata_edits_only_disabled_rule_labels() -> anyhow::Result<()> {
        use fg_admin::Principal;

        const PATH: &str = "/api/notify/rules/fixture/metadata";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        store.save(
            "notify",
            &json!({
                "channels":[{"key":"local","name":"Local","kind":"webhook",
                             "config":{"url":"http://127.0.0.1:1/fixture"}}],
                "rules":[
                    {"key":"fixture","name":"Before","enable":false,"channels":[" local "],
                     "events":[" upstream.down "],"template":" {event} ","remark":"before"},
                    {"key":"active","name":" Active ","enable":true,"channels":["local"],
                     "events":["upstream.down"],"remark":" untouched "}
                ]
            }),
        )?;
        let original = store.load_raw("notify")?.expect("saved fixture");
        let mut expected: FileConfig = serde_json::from_slice(&original)?;
        store.enable_history(4, &[]);
        let mut module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        Arc::get_mut(&mut module.state)
            .expect("only the fixture owns routes state")
            .on_change = Arc::new(|| panic!("label edits must not wake the dispatcher"));
        let app = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "writer" => "notify:write",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish()
            .router;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let request = |path, identity, body| send_request(addr, "PUT", path, identity, Some(body));
        let edit = json!({"name":" After ","remark":" note "});
        assert_eq!(
            request(PATH, "", edit.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(PATH, "reader", edit.clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request("/api/notify/rules/active/metadata", "writer", edit.clone())
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request(
                PATH,
                "writer",
                json!({"name":"After","remark":"","enable":true})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            request(
                PATH,
                "writer",
                json!({"name":"甲".repeat(limits::NAME_MAX_CHARS + 1),"remark":""})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            request(
                PATH,
                "writer",
                json!({"name":"After","remark":"x".repeat(8 * 1024)})
            )
            .await
            .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert!(store.versions("notify")?.is_empty());
        assert_eq!(
            store.load_raw("notify")?.as_deref(),
            Some(original.as_slice())
        );

        for _ in 0..2 {
            assert_eq!(
                request(PATH, "writer", edit.clone()).await,
                (StatusCode::OK, json!({"name":"After","remark":"note"}))
            );
        }
        expected.rules[0].name = "After".into();
        expected.rules[0].remark = "note".into();
        assert!(matches!(
            store.load::<FileConfig>("notify")?,
            fg_config::Loaded::Found(found) if found == expected
        ));
        let versions = store.versions("notify")?;
        assert_eq!(versions.len(), 1);
        assert_eq!(store.read_version("notify", &versions[0].id)?, original);
        assert_eq!(*module.config().read().await, normalize(expected.clone()));

        expected.rules[0].enable = true;
        store.save("notify", &expected)?;
        assert_eq!(
            request(PATH, "writer", json!({"name":"Conflict","remark":""}))
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert!(!module.config().read().await.rules[0].enable);
        assert_eq!(store.versions("notify")?.len(), 2);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn managed_settings_writes_masked_cas_and_preserve_collections() -> anyhow::Result<()> {
        use fg_admin::Principal;

        const PATH: &str = "/api/notify/settings";
        const CUSTOM_PROXY: &str = "http://fixture:local-test-password@127.0.0.1:3128";
        const CHANGED_PROXY: &str = "socks5://fixture:rotated-test-password@127.0.0.1:1080";
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let original = json!({
            "channels": [{
                "key":"fixture",
                "name":"  channel whitespace  ",
                "kind":"webhook",
                "config":{"url":"http://127.0.0.1:1/notify"}
            }],
            "rules": [{
                "key":"rule",
                "name":"  rule whitespace  ",
                "channels":["fixture"],
                "events":["upstream.down"]
            }],
            "settings":{"proxy":{"custom":CUSTOM_PROXY}}
        });
        store.save("notify", &original)?;
        store.enable_history(4, &[]);
        let module = crate::Module::configured(
            store.clone(),
            fg_core::events::EventBus::default(),
            crate::Deps::default(),
        )?
        .expect("configured notify");
        let app = module
            .mount_admin(ApiRouter::new(|headers| {
                let scope = match headers.get("x-notify-test-id")?.to_str().ok()? {
                    "reader" => "notify:read",
                    "writer" => "notify:write",
                    _ => return None,
                };
                Some(Principal::Token {
                    scopes: vec![scope.into()],
                })
            }))
            .finish()
            .router;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let request = |method, identity, body| send_request(addr, method, PATH, identity, body);

        let (status, mut settings) = request("GET", "reader", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(settings["proxy"], json!({"custom": SECRET_MASK}));
        assert_eq!(
            request("PUT", "", Some(settings.clone())).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request("PUT", "reader", Some(settings.clone())).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request("PUT", "writer", Some(settings.clone())).await,
            (StatusCode::OK, settings.clone())
        );
        assert!(store.versions("notify")?.is_empty());

        settings["serverName"] = json!("  new fixture server  ");
        let (status, saved) = request("PUT", "writer", Some(settings.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved["serverName"], "new fixture server");
        assert_eq!(saved["proxy"], json!({"custom": SECRET_MASK}));
        assert_eq!(
            module.config().read().await.settings.proxy,
            SettingsProxy::Custom(CUSTOM_PROXY.into())
        );

        settings["proxy"] = json!({"custom": CHANGED_PROXY});
        let (status, saved) = request("PUT", "writer", Some(settings.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(saved["proxy"], json!({"custom": SECRET_MASK}));
        assert_eq!(
            module.config().read().await.settings.proxy,
            SettingsProxy::Custom(CHANGED_PROXY.into())
        );
        let fg_config::Loaded::Found(mut disk) = store.load::<FileConfig>("notify")? else {
            anyhow::bail!("missing notify settings");
        };
        assert_eq!(
            disk.settings.proxy,
            SettingsProxy::Custom(CHANGED_PROXY.into())
        );
        assert_eq!(disk.channels[0].name, "  channel whitespace  ");
        assert_eq!(disk.rules[0].name, "  rule whitespace  ");
        assert_eq!(store.versions("notify")?.len(), 2);

        settings["proxy"] = json!({"custom":"socks5://fixture:do-not-echo@"});
        let (status, reason) = request("PUT", "writer", Some(settings)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(reason, json!({"error":"invalid notification proxy URL"}));
        assert_eq!(store.versions("notify")?.len(), 2);

        disk.rules[0].enable = !disk.rules[0].enable;
        store.save("notify", &disk)?;
        let mut next = saved.clone();
        next["retries"] = json!(7);
        assert_eq!(
            request("PUT", "writer", Some(next)).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            request("GET", "reader", None).await,
            (StatusCode::OK, saved)
        );
        assert!(
            matches!(store.load::<FileConfig>("notify")?, fg_config::Loaded::Found(reread) if reread == disk)
        );
        assert_eq!(store.versions("notify")?.len(), 3);
        server.abort();
        Ok(())
    }

    async fn send_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        identity: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let builder = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("x-notify-test-id", identity);
        let request = match body {
            Some(body) => builder.body(Body::from(body.to_string())).expect("body"),
            None => builder.body(Body::empty()).expect("body"),
        };
        let response = sender.send_request(request).await.expect("send");
        let status = response.status();
        let bytes = http_body_util::BodyExt::collect(response.into_body())
            .await
            .expect("collect")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    impl Harness {
        async fn send(
            &self,
            method: &str,
            path: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, serde_json::Value) {
            send_request(self.addr, method, path, "", body).await
        }

        async fn create(&self, item: serde_json::Value) -> serde_json::Value {
            let (status, body) = self.send("POST", "/api/notify/channels", Some(item)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    }

    fn telegram(key: &str) -> serde_json::Value {
        json!({
            "key": key,
            "name": "ops",
            "enable": true,
            "kind": "telegram",
            "config": { "token": "secret-token", "chatId": "-42" },
        })
    }

    fn is_generated_key(key: &str) -> bool {
        key.len() == 12
            && key
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }

    #[tokio::test]
    async fn secrets_masked_in_api() {
        let app = harness().await;
        let created = app.create(telegram("chan000000001")).await;
        // The created view masks the token; the key is kept.
        assert_eq!(created["key"], "chan000000001");
        assert_eq!(created["config"]["token"], "********", "{created}");
        assert_eq!(created["config"]["chatId"], "-42");
        // The list masks too.
        let (_, list) = app.send("GET", "/api/notify/channels", None).await;
        assert_eq!(list[0]["config"]["token"], "********");
        // The secrets view reveals the stored value.
        let (status, secrets) = app
            .send("GET", "/api/notify/channels/chan000000001/secrets", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(secrets["config.token"], "secret-token", "{secrets}");
        // A masked submission keeps the stored token; a new value replaces
        // it.
        let mut update = telegram("ignored");
        update["config"]["chatId"] = "-43".into();
        let (status, replaced) = app
            .send("PUT", "/api/notify/channels/chan000000001", Some(update))
            .await;
        assert_eq!(status, StatusCode::OK, "{replaced}");
        assert_eq!(replaced["config"]["token"], "********");
        let (_, secrets) = app
            .send("GET", "/api/notify/channels/chan000000001/secrets", None)
            .await;
        assert_eq!(secrets["config.token"], "secret-token", "mask keeps stored");
        let (_, list) = app.send("GET", "/api/notify/channels", None).await;
        assert_eq!(
            list[0]["config"]["chatId"], "-43",
            "non-secret fields are updated"
        );
        let mut update = telegram("ignored");
        update["config"]["token"] = "rotated-token".into();
        let _ = app
            .send("PUT", "/api/notify/channels/chan000000001", Some(update))
            .await;
        let (_, secrets) = app
            .send("GET", "/api/notify/channels/chan000000001/secrets", None)
            .await;
        assert_eq!(secrets["config.token"], "rotated-token");
    }

    #[tokio::test]
    async fn collection_contract_for_channels() {
        let app = harness().await;
        // Create with a valid unique key keeps it; a duplicate is
        // regenerated.
        let created = app.create(telegram("chan000000001")).await;
        assert_eq!(created["key"], "chan000000001");
        let clash = app.create(telegram("chan000000001")).await;
        assert!(is_generated_key(clash["key"].as_str().expect("key")));
        let generated = app.create(telegram("")).await;
        assert!(is_generated_key(generated["key"].as_str().expect("key")));
        // Copy inserts after the source with a fresh key, secrets filled
        // from the source.
        let (status, copied) = app
            .send(
                "POST",
                "/api/notify/channels/chan000000001/copy",
                Some(telegram("chan000000001")),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{copied}");
        let copied_key = copied["key"].as_str().expect("key").to_owned();
        assert!(is_generated_key(&copied_key));
        assert_eq!(copied["config"]["token"], "********");
        let (_, secrets) = app
            .send(
                "GET",
                &format!("/api/notify/channels/{copied_key}/secrets"),
                None,
            )
            .await;
        assert_eq!(
            secrets["config.token"], "secret-token",
            "copy fills from source"
        );
        // Enable single + batch semantics.
        let (status, body) = app
            .send(
                "PUT",
                "/api/notify/channels/chan000000001/enable",
                Some(json!({ "enable": false })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        let (_, body) = app
            .send(
                "PUT",
                "/api/notify/channels-enable",
                Some(json!({ "keys": [copied_key], "enable": false })),
            )
            .await;
        assert_eq!(body["changed"], 1);
        // Order requires every key once.
        let (_, list) = app.send("GET", "/api/notify/channels", None).await;
        let keys: Vec<String> = list
            .as_array()
            .expect("array")
            .iter()
            .map(|item| item["key"].as_str().expect("key").to_owned())
            .collect();
        let mut reversed = keys.clone();
        reversed.reverse();
        let (status, body) = app
            .send(
                "PUT",
                "/api/notify/channels-order",
                Some(json!({ "keys": reversed })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = app
            .send(
                "PUT",
                "/api/notify/channels-order",
                Some(json!({ "keys": [keys[0].clone()] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "order must include every item once");
        // Group + batch delete (the order was reversed above, so apply to
        // the whole current list and expect every entry grouped).
        let (_, list) = app.send("GET", "/api/notify/channels", None).await;
        let current: Vec<String> = list
            .as_array()
            .expect("array")
            .iter()
            .map(|item| item["key"].as_str().expect("key").to_owned())
            .collect();
        let (status, body) = app
            .send(
                "PUT",
                "/api/notify/channels-group",
                Some(json!({ "keys": current, "group": "运维" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, list) = app.send("GET", "/api/notify/channels", None).await;
        assert!(
            list.as_array()
                .expect("array")
                .iter()
                .all(|item| item["group"] == "运维"),
            "{list}"
        );
        let (status, _) = app
            .send(
                "POST",
                "/api/notify/channels-delete",
                Some(json!({ "keys": [keys[0], "ghost"] })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "no partial removals");
        let (status, body) = app
            .send(
                "POST",
                "/api/notify/channels-delete",
                Some(json!({ "keys": [keys[0], keys[1], keys[2]] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 3);
        // Unknown fields are rejected.
        let (status, body) = app
            .send("POST", "/api/notify/channels", Some(json!({ "nope": 1 })))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid JSON body");
    }

    #[tokio::test]
    async fn rule_collection_and_validation_problems() {
        let app = harness().await;
        app.create(telegram("chan000000001")).await;
        let rule = json!({
            "name": "auth",
            "enable": true,
            "events": ["auth.*"],
            "minLevel": "warn",
            "channels": ["chan000000001"],
        });
        let (status, created) = app.send("POST", "/api/notify/rules", Some(rule)).await;
        assert_eq!(status, StatusCode::OK, "{created}");
        let key = created["key"].as_str().expect("key").to_owned();
        assert!(is_generated_key(&key));
        assert_eq!(created["minLevel"], "warn");
        // A rule referencing an unknown channel is rejected with problems.
        let bad = json!({
            "name": "bad",
            "events": ["*"],
            "channels": ["ghost"],
        });
        let (status, body) = app.send("POST", "/api/notify/rules", Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid notify configuration");
        let problems = body["problems"].as_array().expect("problems");
        assert!(
            problems
                .iter()
                .any(|problem| problem["field"].as_str().unwrap().contains("channels")),
            "{problems:?}"
        );
        // Replace + enable + delete on the rule.
        let mut replacement = json!({
            "name": "renamed",
            "events": ["*"],
            "minLevel": "error",
            "channels": ["chan000000001"],
        });
        replacement["name"] = "renamed".into();
        let (status, replaced) = app
            .send(
                "PUT",
                &format!("/api/notify/rules/{key}"),
                Some(replacement),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{replaced}");
        assert_eq!(replaced["key"], key);
        assert_eq!(replaced["name"], "renamed");
        let (status, _) = app
            .send(
                "PUT",
                &format!("/api/notify/rules/{key}/enable"),
                Some(json!({ "enable": false })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = app
            .send("DELETE", &format!("/api/notify/rules/{key}"), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 1);
    }

    #[tokio::test]
    async fn settings_and_read_endpoints() {
        let app = harness().await;
        let (_, settings) = app.send("GET", "/api/notify/settings", None).await;
        assert_eq!(settings["retries"], serde_json::Value::Null);
        assert_eq!(settings["proxy"], "none");
        let (status, saved) = app
            .send(
                "PUT",
                "/api/notify/settings",
                Some(json!({
                    "language": "zh-CN",
                    "serverName": " home-gate ",
                    "retries": 5,
                    "pendingHours": 48,
                    "proxy": { "custom": "http://gate:8080" },
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["serverName"], "home-gate", "normalized");
        assert_eq!(saved["retries"], 5);
        // Out-of-range values are rejected with problems.
        let (status, body) = app
            .send(
                "PUT",
                "/api/notify/settings",
                Some(json!({ "retries": 99 })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().expect("error").contains("notify"));
        // Event types list the fg-core kinds.
        let (_, kinds) = app.send("GET", "/api/notify/event-types", None).await;
        let kinds = kinds.as_array().expect("kinds array");
        assert_eq!(kinds.len(), fg_core::events::KINDS.len());
        assert!(kinds.iter().any(|kind| kind["name"] == "auth.failed"));
        // History and pending start empty; pending clear is a no-op.
        let (_, history) = app.send("GET", "/api/notify/history", None).await;
        assert_eq!(history, serde_json::json!([]));
        let (_, pending) = app.send("GET", "/api/notify/pending", None).await;
        assert_eq!(pending["total"], 0);
        let (status, cleared) = app.send("DELETE", "/api/notify/pending", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cleared["ok"], true);
        assert_eq!(cleared["cleared"], 0);
        // Unknown channel: 404 on secrets and test.
        let (status, body) = app
            .send("GET", "/api/notify/channels/ghost/secrets", None)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "item not found");
        let (status, _) = app
            .send("POST", "/api/notify/channels/ghost/test", None)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Invalid item keys are rejected before lookup.
        let (status, _) = app
            .send("DELETE", "/api/notify/channels/batch-delete", None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn channel_delete_clears_backlog_state() {
        // Deleting a channel leaves no dangling dispatcher state and
        // persists the config change exactly once.
        let app = harness().await;
        let created = app
            .send(
                "POST",
                "/api/notify/channels",
                Some(json!({
                    "name": "hook",
                    "enable": true,
                    "kind": "webhook",
                    "config": { "url": "https://example.com/hook" },
                })),
            )
            .await
            .1;
        let key = created["key"].as_str().expect("key").to_owned();
        let (status, body) = app
            .send("DELETE", &format!("/api/notify/channels/{key}"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["removed"], 1);
        assert_eq!(app.dispatcher.pending_total(), 0);
        assert!(app.dispatcher.history().is_empty());
        assert_eq!(
            app.persists.load(Ordering::SeqCst),
            2,
            "create + delete each persist"
        );
        let (_, list) = app.send("GET", "/api/notify/channels", None).await;
        assert_eq!(list.as_array().expect("array").len(), 0);
    }
}
