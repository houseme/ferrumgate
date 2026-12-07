//! Management HTTP routes for storage mounts and online file management (WP-67 §4).
//!
//! Mount collection endpoints (permission domain `storage`):
//! - `GET|POST /api/storage/mounts`
//! - `PUT|DELETE /api/storage/mounts/{key}`
//! - `POST /api/storage/mounts/{key}/copy`
//! - `PUT /api/storage/mounts/{key}/enable`
//! - `GET /api/storage/mounts/{key}/secrets`
//! - `POST /api/storage/mounts/{key}/test`
//! - `POST /api/storage/mounts/{key}/webdav-check` (fixed HTTPS collection check)
//! - `POST /api/storage/mounts/{key}/webdav-list` (read-only fixed HTTPS collection members)
//! - `POST /api/storage/mounts/{key}/webdav-list-child` (read-only direct members of a bounded descendant collection)
//! - `POST /api/storage/mounts/{key}/webdav-file-stat` (metadata for one file under the trusted root)
//! - `POST /api/storage/mounts/{key}/webdav-file-download` (bounded attachment for one file under the trusted root)
//! - `POST /api/storage/mounts/{key}/webdav-file-range` (bounded attachment for one exact, strongly validated byte range)
//! - `POST /api/storage/mounts/{key}/webdav-file-sha256` (bounded checksum for one file under the trusted root)
//! - `POST /api/storage/mounts/test`
//! - `POST /api/storage/mounts-delete`
//! - `PUT /api/storage/mounts-enable`
//! - `PUT /api/storage/mounts-group`
//! - `PUT /api/storage/mounts-order`
//!
//! Online file manager endpoints (mounted under both `/api/storage/mounts/{key}/*`
//! and upstream `/api/storage/files/{key}/*` paths):
//! - `GET  /api/storage/{mounts,files}/{key}/list?path=...`
//! - `GET  /api/storage/{mounts,files}/{key}/download?path=...` (streaming + HTTP `Range`)
//! - `GET  /api/storage/files/{key}/webdav-stream?path=...&expectedSize=...&expectedRevision=...` (version-checked attachment with optional single HTTP range)
//! - `POST /api/storage/files/{key}/sha256` (confined local regular file, read-only on disk)
//! - `POST /api/storage/{mounts,files}/{key}/upload?path=...` (constant-memory streaming)
//!   Directory-mode local uploads accept `X-FerrumGate-Content-SHA256` for verification before publication.
//! - `POST /api/storage/{mounts,files}/{key}/mkdir`
//! - `POST /api/storage/{mounts,files}/{key}/rename`
//! - `POST /api/storage/files/{key}/copy` (create only, optional `expectedSha256`)
//! - `DELETE /api/storage/mounts/{key}/delete` & `DELETE /api/storage/files/{key}`

use std::{
    collections::HashSet,
    io,
    ops::Range,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{Path, Query, rejection::PathRejection},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode, Uri,
        header::{
            ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
            CONTENT_TYPE, ETAG, IF_RANGE, RANGE, X_CONTENT_TYPE_OPTIONS,
        },
    },
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use fg_admin::{ApiJson, ApiRouter, RouteModels, StreamPolicy};
use fg_core::settings::Settings;
use hyper::body::{Body as HttpBody, Frame};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::json;
use tokio::{
    io::{AsyncRead, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
};

use crate::{
    fs::{
        ByteRange, ChannelAsyncReader, FsError, join_segments, normalize_rel_path,
        resolve_byte_range, suffix_range,
        webdav::{
            MANAGED_COLLECTION_DEPTH, ManagedDavStream, STREAM_FILE_LIMIT, valid_managed_child_name,
        },
    },
    manager::{ManagerError, StorageManager},
    model::{Mount, MountKind, limits},
    validate,
};

const WEBDAV_FILE_RANGE: &str = "x-ferrumgate-file-range";
const WEBDAV_FILE_REVISION: &str = "x-ferrumgate-file-revision";
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
const UPLOAD_SHA256: &str = "x-ferrumgate-content-sha256";
// Covers the maximum number of names, JSON escaping and range parameters.
const WEBDAV_PATH_BODY_LIMIT: u64 = 8192;
const WEBDAV_STREAM_QUERY_LIMIT: usize = 8192;
const WEBDAV_STREAM_DEADLINE: Duration = Duration::from_secs(300);
const WEBDAV_STREAM_IDLE: Duration = Duration::from_secs(15);

/// The production surface includes confined local operations and fixed WebDAV root reads.
pub(crate) fn mount_admin(
    router: ApiRouter,
    manager: Arc<StorageManager>,
    outbound: Option<watch::Receiver<Arc<Settings>>>,
) -> ApiRouter {
    let budget = Arc::new(Semaphore::new(limits::MAX_MANAGED_READS));
    let inventory = manager.clone();
    let listing = manager.clone();
    let list_budget = budget.clone();
    let mut router = router;
    for (path, description, operation) in [
        (
            "/api/storage/mounts/{key}/webdav-check",
            "Check an enabled read-only mount's configured HTTPS WebDAV collection",
            WebDavOperation::Check,
        ),
        (
            "/api/storage/mounts/{key}/webdav-list",
            "List direct members of an enabled read-only mount's configured HTTPS WebDAV root",
            WebDavOperation::List(None),
        ),
    ] {
        let remote = manager.clone();
        let remote_budget = budget.clone();
        let outbound = outbound.clone();
        router = router.upload_route(
            Method::POST,
            path,
            description,
            1,
            move |path: Result<Path<String>, PathRejection>, uri: Uri, body: Bytes| async move {
                if uri.query().is_some() || !body.is_empty() {
                    return bad_request("WebDAV check accepts only the configured mount key");
                }
                managed_webdav(remote, remote_budget, outbound, path, operation).await
            },
        );
    }
    let remote = manager.clone();
    let remote_budget = budget.clone();
    let child_outbound = outbound.clone();
    let router = router.modeled_upload_route(
        Method::POST,
        "/api/storage/mounts/{key}/webdav-list-child",
        "List direct members of a directory up to eight levels below the read-only HTTPS WebDAV root",
        WEBDAV_PATH_BODY_LIMIT,
        RouteModels::default().request::<WebDavChild>(),
        move |path: Result<Path<String>, PathRejection>,
              uri: Uri,
              ApiJson(child): ApiJson<WebDavChild>| async move {
            let Some(mut target) = WebDavTarget::new(child.name, child.ancestors, child.parent, None)
                .filter(|target| uri.query().is_none() && target.ancestors.len() < MANAGED_COLLECTION_DEPTH)
            else {
                return bad_request("WebDAV child listing requires valid directory names");
            };
            target.ancestors.push(target.name);
            managed_webdav(
                remote,
                remote_budget,
                child_outbound,
                path,
                WebDavOperation::List(Some(target.ancestors)),
            )
            .await
        },
    );
    let remote = manager.clone();
    let remote_budget = budget.clone();
    let stat_outbound = outbound.clone();
    let router = router.modeled_upload_route(
        Method::POST,
        "/api/storage/mounts/{key}/webdav-file-stat",
        "Read metadata for one file in the read-only HTTPS WebDAV root or up to eight named directories below it",
        WEBDAV_PATH_BODY_LIMIT,
        RouteModels::default()
            .request::<WebDavFile>()
            .response::<WebDavFileMetadata>(),
        move |path: Result<Path<String>, PathRejection>,
              uri: Uri,
              ApiJson(file): ApiJson<WebDavFile>| async move {
            let Some(file) = file.into_target().filter(|_| uri.query().is_none()) else {
                return bad_request("WebDAV file metadata requires valid file and parent names");
            };
            managed_webdav(
                remote,
                remote_budget,
                stat_outbound,
                path,
                WebDavOperation::FileStat(file),
            )
            .await
        },
    );
    let remote = manager.clone();
    let remote_budget = budget.clone();
    let download_outbound = outbound.clone();
    let router = router.modeled_upload_route(
        Method::POST,
        "/api/storage/mounts/{key}/webdav-file-download",
        "Download one verified file of at most 1 MiB from the read-only HTTPS WebDAV root or up to eight named directories below it",
        WEBDAV_PATH_BODY_LIMIT,
        RouteModels::default()
            .request::<WebDavFile>()
            .binary_response()
            .response_header("Content-Disposition", "Safe attachment filename")
            .response_header("Cache-Control", "Prevents caching the attachment")
            .error_response(StatusCode::PAYLOAD_TOO_LARGE, "File exceeds 1 MiB"),
        move |path: Result<Path<String>, PathRejection>,
              uri: Uri,
              headers: HeaderMap,
              ApiJson(file): ApiJson<WebDavFile>| async move {
            let Some(file) = file.into_target().filter(|_| uri.query().is_none() && !headers.contains_key(RANGE)) else {
                return bad_request("WebDAV download requires valid file and parent names without a query or range");
            };
            managed_webdav(
                remote,
                remote_budget,
                download_outbound,
                path,
                WebDavOperation::FileDownload(file),
            )
            .await
        },
    );
    let remote = manager.clone();
    let remote_budget = budget.clone();
    let range_outbound = outbound.clone();
    let router = router.modeled_upload_route(
        Method::POST,
        "/api/storage/mounts/{key}/webdav-file-range",
        "Read one strongly validated byte range of at most 1 MiB from the read-only HTTPS WebDAV root or up to eight named directories below it",
        WEBDAV_PATH_BODY_LIMIT,
        RouteModels::default()
            .request::<WebDavFileRange>()
            .binary_response()
            .response_header(WEBDAV_FILE_RANGE, "Verified byte bounds and complete file size")
            .response_header(WEBDAV_FILE_REVISION, "Opaque SHA-256 revision of the verified file")
            .response_header("Content-Disposition", "Safe attachment filename with byte bounds")
            .response_header("Cache-Control", "Prevents caching the attachment")
            .error_response(StatusCode::PAYLOAD_TOO_LARGE, "Range exceeds 1 MiB")
            .error_response(StatusCode::CONFLICT, "File no longer matches the supplied revision")
            .error_response(StatusCode::RANGE_NOT_SATISFIABLE, "Range extends beyond the file")
            .error_response(StatusCode::NOT_IMPLEMENTED, "Upstream size or strong ETag is unavailable"),
        move |path: Result<Path<String>, PathRejection>,
              uri: Uri,
              headers: HeaderMap,
              ApiJson(range): ApiJson<WebDavFileRange>| async move {
            let Some(file) = WebDavTarget::new(range.name, range.ancestors, range.parent, range.grandparent)
                .filter(|_| uri.query().is_none() && !headers.contains_key(RANGE))
            else {
                return bad_request("WebDAV range reads require valid names and a single range in JSON");
            };
            if range.expected_revision.as_deref().is_some_and(|revision| !valid_sha256(revision)) {
                return bad_request("invalid WebDAV file revision");
            }
            let Some(end) = range.offset.checked_add(range.length).filter(|_| range.length != 0) else {
                return bad_request("invalid WebDAV byte range");
            };
            if range.length > crate::fs::webdav::DOWNLOAD_BODY_LIMIT as u64 {
                return fg_admin::ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "WebDAV range exceeds the 1 MiB limit",
                )
                .into_response();
            }
            managed_webdav(
                remote,
                remote_budget,
                range_outbound,
                path,
                WebDavOperation::FileRange(file, range.offset..end, range.expected_revision),
            )
            .await
        },
    );
    let remote = manager.clone();
    let remote_budget = budget.clone();
    let stream_outbound = outbound.clone();
    let router = router.modeled_route(
        Method::GET,
        "/api/storage/files/{key}/webdav-stream",
        "Stream a verified file of at most 1 GiB from a trusted read-only HTTPS WebDAV mount",
        RouteModels::default()
            .query::<WebDavStreamQuery>()
            .optional_header("Range", "One byte range within the observed file size")
            .optional_header(
                "If-Range",
                "Exact strong ETag from a previous response for this revision",
            )
            .stream(StreamPolicy::WritersOnly, &["application/octet-stream"])
            .additional_success_status(StatusCode::PARTIAL_CONTENT)
            .response_header("content-length", "Verified length in bytes")
            .response_header("content-disposition", "Validated file attachment name")
            .response_header("accept-ranges", "Supports one bytes range")
            .response_header("content-range", "Verified byte range on a 206 response")
            .response_header("etag", "Strong ETag representing the opaque file revision")
            .response_header(
                WEBDAV_FILE_REVISION,
                "Opaque SHA-256 revision of the verified file",
            )
            .error_response(
                StatusCode::CONFLICT,
                "Observed file size or revision changed",
            )
            .error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "File exceeds the WebDAV streaming limit",
            )
            .error_response(
                StatusCode::PRECONDITION_FAILED,
                "If-Range does not match the observed revision",
            )
            .error_response(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "Range is invalid or outside the observed file size",
            )
            .error_response(
                StatusCode::NOT_IMPLEMENTED,
                "Upstream size or strong ETag is unavailable",
            ),
        move |key: Result<Path<String>, PathRejection>,
              method: Method,
              uri: Uri,
              headers: HeaderMap| async move {
            if method != Method::GET {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            if !same_origin_webdav_stream(&headers) {
                return fg_admin::ApiError::new(
                    StatusCode::FORBIDDEN,
                    "cross-origin WebDAV download is forbidden",
                )
                .into_response();
            }
            if !uri
                .query()
                .is_some_and(|query| query.len() <= WEBDAV_STREAM_QUERY_LIMIT)
            {
                return bad_request("WebDAV streaming requires a bounded query");
            }
            let Ok(Query(query)) = Query::<WebDavStreamQuery>::try_from_uri(&uri) else {
                return bad_request("invalid WebDAV streaming query");
            };
            let (name, ancestors) = query.path.rsplit_once('/').map_or_else(
                || (query.path.as_str(), Vec::new()),
                |(parents, name)| (name, parents.split('/').map(str::to_owned).collect()),
            );
            let Some(file) = WebDavTarget::new(name.to_owned(), Some(ancestors), None, None) else {
                return bad_request("invalid WebDAV streaming path");
            };
            if query.expected_size == 0 || !valid_sha256(&query.expected_revision) {
                return bad_request("invalid WebDAV file size or revision");
            }
            if query.expected_size > STREAM_FILE_LIMIT {
                return webdav_stream_too_large();
            }
            let range = match webdav_stream_range(
                &headers,
                query.expected_size,
                &query.expected_revision,
            ) {
                Ok(range) => range,
                Err(response) => return response,
            };
            managed_webdav(
                remote,
                remote_budget,
                stream_outbound,
                key,
                WebDavOperation::FileStream {
                    file,
                    expected_size: query.expected_size,
                    expected_revision: query.expected_revision,
                    range,
                },
            )
            .await
        },
    );
    let remote = manager.clone();
    let remote_budget = budget.clone();
    let router = router.modeled_upload_route(
        Method::POST,
        "/api/storage/mounts/{key}/webdav-file-sha256",
        "Compute SHA-256 for one verified file of at most 1 MiB from the read-only HTTPS WebDAV root or up to eight named directories below it",
        WEBDAV_PATH_BODY_LIMIT,
        RouteModels::default()
            .request::<WebDavFile>()
            .response::<WebDavFileDigest>()
            .response_header("Cache-Control", "Prevents caching the digest receipt")
            .error_response(StatusCode::PAYLOAD_TOO_LARGE, "File exceeds 1 MiB"),
        move |path: Result<Path<String>, PathRejection>,
              uri: Uri,
              headers: HeaderMap,
              ApiJson(file): ApiJson<WebDavFile>| async move {
            let Some(file) = file.into_target().filter(|_| uri.query().is_none() && !headers.contains_key(RANGE)) else {
                return bad_request("WebDAV checksum requires valid file and parent names without a query or range");
            };
            managed_webdav(
                remote,
                remote_budget,
                outbound,
                path,
                WebDavOperation::FileSha256(file),
            )
            .await
        },
    );
    #[cfg(unix)]
    let router = {
        use fg_admin::ApiJson;

        let stage = manager.clone();
        let stage_budget = Arc::new(Semaphore::new(1));
        let saved = manager.clone();
        let saved_budget = stage_budget.clone();
        let saved_inventory = manager.clone();
        let saved_inventory_budget = stage_budget.clone();
        let comparison = manager.clone();
        let comparison_budget = stage_budget.clone();
        let enable = manager.clone();
        let enable_budget = stage_budget.clone();
        let remark = manager.clone();
        let remark_budget = stage_budget.clone();
        let name = manager.clone();
        let name_budget = stage_budget.clone();
        let group = manager.clone();
        let group_budget = stage_budget.clone();
        let read_only = manager.clone();
        let read_only_budget = stage_budget.clone();
        let metadata = manager.clone();
        let stat_budget = budget.clone();
        let mount_test = manager.clone();
        let test_budget = budget.clone();
        let create = manager.clone();
        let writes = Arc::new(Semaphore::new(limits::MAX_MANAGED_FILE_WRITES));
        let create_budget = writes.clone();
        let router = router
            .route(
                Method::GET,
                "/api/storage/mounts/saved",
                "List saved metadata of local storage mounts",
                move || async move {
                    managed_saved_storage_read(saved_inventory_budget, move || {
                        saved_inventory.list_saved_local_mounts().map(|mounts| json!({"mounts": mounts}))
                    }).await
                },
            )
            .route(
                Method::GET,
                "/api/storage/mounts/{key}/saved",
                "Read saved metadata of a local storage mount",
                move |path: Result<Path<String>, PathRejection>| async move {
                    managed_saved_local_mount(saved, saved_budget, path, |manager, key| {
                        manager.saved_local_mount(key).map(|mount| json!({"mount": mount}))
                    }).await
                },
            )
            .route(
                Method::GET,
                "/api/storage/mounts/{key}/saved/compare",
                "Compare saved and current settings of a local storage mount",
                move |path: Result<Path<String>, PathRejection>| async move {
                    managed_saved_local_mount(comparison, comparison_budget, path, |manager, key| {
                        manager.compare_saved_local_mount(key).map(|changes| json!({
                            "activeLocal": changes.is_some(),
                            "pendingChanges": changes,
                        }))
                    }).await
                },
            )
            .upload_route(
                Method::POST,
                "/api/storage/mounts",
                "Stage a disabled local storage mount",
                8192,
                move |ApiJson(request): ApiJson<LocalMountDraft>| async move {
                    managed_stage_local_mount(stage, stage_budget, request).await
                },
            )
            .upload_route(
                Method::PUT,
                "/api/storage/mounts/{key}/enable",
                "Stage activation of a local storage mount",
                1024,
                move |Path(key): Path<String>, ApiJson(request): ApiJson<EnableBody>| async move {
                    managed_edit_local_mount(enable, enable_budget, key, move |manager, key| {
                        manager.stage_local_mount_enable(key, request.enable)
                    })
                    .await
                },
            )
            .upload_route(
                Method::PUT,
                "/api/storage/mounts/{key}/remark",
                "Stage the remark of a local storage mount",
                4096,
                move |Path(key): Path<String>, ApiJson(request): ApiJson<LocalMountRemark>| async move {
                    managed_edit_local_mount(remark, remark_budget, key, move |manager, key| {
                        manager.stage_local_mount_remark(key, &request.remark)
                    })
                    .await
                },
            )
            .upload_route(
                Method::PUT,
                "/api/storage/mounts/{key}/name",
                "Stage the display name of a local storage mount",
                4096,
                move |Path(key): Path<String>, ApiJson(request): ApiJson<LocalMountName>| async move {
                    managed_edit_local_mount(name, name_budget, key, move |manager, key| {
                        manager.stage_local_mount_name(key, &request.name)
                    })
                    .await
                },
            )
            .upload_route(
                Method::PUT,
                "/api/storage/mounts/{key}/group",
                "Stage the group of a local storage mount",
                1024,
                move |Path(key): Path<String>, ApiJson(request): ApiJson<LocalMountGroup>| async move {
                    managed_edit_local_mount(group, group_budget, key, move |manager, key| {
                        manager.stage_local_mount_group(key, &request.group)
                    })
                    .await
                },
            )
            .upload_route(
                Method::PUT,
                "/api/storage/mounts/{key}/read-only",
                "Stage the read-only policy of a local storage mount",
                1024,
                move |Path(key): Path<String>, ApiJson(request): ApiJson<LocalMountReadOnly>| async move {
                    managed_edit_local_mount(read_only, read_only_budget, key, move |manager, key| {
                        manager.stage_local_mount_read_only(key, request.read_only)
                    })
                    .await
                },
            )
            .route(
                Method::POST,
                "/api/storage/mounts/{key}/test",
                "Test an enabled local mount by listing its confined root",
                move |path: Result<Path<String>, PathRejection>| async move {
                    managed_test_mount(mount_test, test_budget, path).await
                },
            )
            .route(
                Method::GET,
                "/api/storage/files/{key}/stat",
                "Read metadata of a confined local entry",
                move |path: Result<Path<String>, PathRejection>, uri: Uri| async move {
                    let Ok(permit) = stat_budget.try_acquire_owned() else {
                        return managed_busy();
                    };
                    managed_read(async move {
                        let _permit = permit;
                        managed_stat(metadata, path, parse_path_query(&uri)).await
                    })
                    .await
                },
            )
            .route(
                Method::POST,
                "/api/storage/files/{key}/mkdir",
                "Create a confined local directory",
                move |path: Result<Path<String>, PathRejection>, uri: Uri, body: Bytes| async move {
                    managed_mkdir(create, create_budget, path, parse_path_query(&uri), body).await
                },
            );
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        let router = {
            let rename = manager.clone();
            let upload = manager.clone();
            let copy = manager.clone();
            let digest = manager.clone();
            let digest_budget = budget.clone();
            let uploads = Arc::new(Semaphore::new(limits::MAX_MANAGED_UPLOADS));
            let copy_budget = uploads.clone();
            router
                .upload_route(
                    Method::POST,
                    "/api/storage/files/{key}/rename",
                    "Rename a confined local entry without replacing its destination",
                    limits::MAX_MANAGED_RENAME_BODY_BYTES,
                    move |path: Result<Path<String>, PathRejection>,
                          ApiJson(input): ApiJson<FilePathPair>| {
                        managed_rename(rename, writes, path, input)
                    },
                )
                .modeled_upload_route(
                    Method::POST,
                    "/api/storage/files/{key}/copy",
                    "Copy a confined local file without replacing its destination",
                    limits::MAX_MANAGED_RENAME_BODY_BYTES,
                    RouteModels::default()
                        .request::<LocalCopyRequest>()
                        .response::<LocalCopyReceipt>()
                        .response_status(StatusCode::CREATED)
                        .error_response(StatusCode::CONFLICT, "Destination exists or source did not match the observed content")
                        .error_response(StatusCode::GATEWAY_TIMEOUT, "Verified copy exceeded its 30-second deadline before publication"),
                    move |path: Result<Path<String>, PathRejection>,
                          ApiJson(input): ApiJson<LocalCopyRequest>| {
                        managed_copy(copy, copy_budget, path, input)
                    },
                )
                .modeled_upload_route(
                    Method::POST,
                    "/api/storage/files/{key}/sha256",
                    "Compute SHA-256 for a confined local file up to 64 MiB without reading through links",
                    32 * 1024,
                    RouteModels::default()
                        .request::<PathBody>()
                        .response::<LocalDigestReceipt>()
                        .error_response(StatusCode::CONFLICT, "The source file changed during hashing")
                        .error_response(StatusCode::GATEWAY_TIMEOUT, "The checksum read exceeded five seconds")
                        .error_response(StatusCode::PAYLOAD_TOO_LARGE, "The request or local file exceeds its size limit"),
                    move |path: Result<Path<String>, PathRejection>, ApiJson(input): ApiJson<PathBody>| {
                        managed_digest(digest, digest_budget, path, input)
                    },
                )
                .modeled_upload_route(
                    Method::POST,
                    "/api/storage/files/{key}/upload",
                    "Stream a new confined local file on the configuration filesystem",
                    manager.snapshot().effective_max_upload_bytes(),
                    RouteModels::default()
                        .binary_request()
                        .optional_header(UPLOAD_SHA256, "One lowercase hexadecimal SHA-256 of the complete upload body")
                        .response::<LocalUploadReceipt>()
                        .response_status(StatusCode::CREATED)
                        .error_response(StatusCode::UNPROCESSABLE_ENTITY, "The staged bytes do not match the declared SHA-256"),
                    move |path: Result<Path<String>, PathRejection>, uri: Uri, headers: HeaderMap, body: Body| {
                        managed_upload(upload, uploads, path, parse_path_query(&uri), headers, body)
                    },
                )
        };
        router
    };
    router
        .route(
            Method::GET,
            "/api/storage/mounts",
            "List configured storage mounts",
            move || async move {
                let mut mounts = inventory.list_mounts_masked();
                for mount in &mut mounts {
                    // Connection credentials and parameters aren't needed to browse.
                    mount.url.clear();
                    mount.username.clear();
                    mount.domain.clear();
                    mount.share.clear();
                    if mount.kind != MountKind::Local {
                        mount.path.clear();
                    }
                }
                Json(json!({ "mounts": mounts }))
            },
        )
        .route(
            Method::GET,
            "/api/storage/files/{key}/list",
            "List a confined local directory",
            move |path: Result<Path<String>, PathRejection>, uri: Uri| async move {
                let Ok(permit) = list_budget.try_acquire_owned() else {
                    return managed_busy();
                };
                managed_read(async move {
                    let _permit = permit;
                    file_list(
                        listing, path, parse_path_query(&uri),
                        cfg!(any(target_os = "linux", target_os = "android", target_vendor = "apple")),
                    ).await
                })
                .await
            },
        )
        .stream_route(
            Method::GET,
            "/api/storage/files/{key}/download",
            "Stream a confined local file",
            StreamPolicy::WritersOnly,
            move |path: Result<Path<String>, PathRejection>, uri: Uri, headers: HeaderMap| async move {
                let Ok(permit) = budget.try_acquire_owned() else {
                    return managed_busy();
                };
                managed_read(file_download(manager, path, parse_path_query(&uri), headers, Some(permit))).await
            },
        )
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalMountDraft {
    #[serde(default)]
    key: String,
    name: String,
    path: std::path::PathBuf,
    #[serde(default)]
    group: String,
    #[serde(default)]
    remark: String,
    read_only: Option<bool>,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalMountRemark {
    remark: String,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalMountName {
    name: String,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalMountGroup {
    group: String,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalMountReadOnly {
    read_only: bool,
}

#[cfg(unix)]
async fn managed_stage_local_mount(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    request: LocalMountDraft,
) -> Result<Response, fg_admin::ApiError> {
    use fg_admin::ApiError;

    if request.path.as_os_str().len() > 4096
        || [&request.key, &request.name, &request.group, &request.remark]
            .iter()
            .any(|field| field.chars().any(char::is_control))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid local mount fields",
        ));
    }
    let mount = Mount {
        key: request.key,
        name: request.name,
        path: request.path,
        group: request.group,
        remark: request.remark,
        read_only: request.read_only.unwrap_or(true),
        ..Mount::default()
    };
    let permit = budget.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage configuration is busy",
        )
    })?;
    let key = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        manager.stage_local_mount(mount)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not stage local mount",
        )
    })??;
    let mut response = (StatusCode::CREATED, Json(json!({"key": key}))).into_response();
    response.headers_mut().insert(
        "x-ferrumgate-activation",
        HeaderValue::from_static("restart"),
    );
    Ok(response)
}

#[cfg(unix)]
async fn managed_edit_local_mount(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    key: String,
    edit: impl FnOnce(&StorageManager, &str) -> Result<bool, fg_admin::ApiError> + Send + 'static,
) -> Result<Response, fg_admin::ApiError> {
    use fg_admin::ApiError;

    if !validate::is_valid_key(&key) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid mount key"));
    }
    let permit = budget.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage configuration is busy",
        )
    })?;
    let changed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        edit(&manager, &key)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not stage local mount edit",
        )
    })??;
    let mut response = Json(json!({"ok": true})).into_response();
    if changed {
        response.headers_mut().insert(
            "x-ferrumgate-activation",
            HeaderValue::from_static("restart"),
        );
    }
    Ok(response)
}

#[cfg(unix)]
async fn managed_saved_local_mount(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    path: Result<Path<String>, PathRejection>,
    read: impl FnOnce(&StorageManager, &str) -> Result<serde_json::Value, fg_admin::ApiError>
    + Send
    + 'static,
) -> Response {
    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    managed_saved_storage_read(budget, move || read(&manager, &key)).await
}

#[cfg(unix)]
async fn managed_saved_storage_read(
    budget: Arc<Semaphore>,
    read: impl FnOnce() -> Result<serde_json::Value, fg_admin::ApiError> + Send + 'static,
) -> Response {
    let Ok(permit) = budget.try_acquire_owned() else {
        return managed_busy();
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read()
    })
    .await
    {
        Ok(Ok(result)) => Json(result).into_response(),
        Ok(Err(error)) => error.into_response(),
        Err(_) => fg_admin::ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read saved storage mount",
        )
        .into_response(),
    }
}

#[cfg(unix)]
async fn managed_test_mount(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let Ok(permit) = budget.try_acquire_owned() else {
        return managed_busy();
    };
    match tokio::task::spawn_blocking(move || {
        // A disconnected client must not release capacity before the filesystem call returns.
        let _permit = permit;
        manager.test_local_mount(&key)
    })
    .await
    {
        Ok(Ok(result)) => Json(result).into_response(),
        Ok(Err(error)) if !matches!(error, FsError::Backend(_)) => fs_error_response(error),
        _ => fg_admin::ApiError::new(StatusCode::BAD_GATEWAY, "local storage test failed")
            .into_response(),
    }
}

#[derive(Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WebDavChild {
    /// Basename of the directory whose direct members are requested.
    name: String,
    /// Optional basename of the root's child directory containing `name`.
    parent: Option<String>,
    /// Root-first directory basenames leading to `name`. Omit `parent` when set.
    #[schemars(length(max = 7))]
    ancestors: Option<Vec<String>>,
}

#[derive(Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WebDavFile {
    /// Basename of the requested file.
    name: String,
    /// Optional basename of the file's immediate directory below the root.
    parent: Option<String>,
    /// Optional basename of the root's child directory containing `parent`.
    grandparent: Option<String>,
    /// Root-first directory basenames containing the file. Omit `parent` and `grandparent` when set.
    #[schemars(length(max = 8))]
    ancestors: Option<Vec<String>>,
}

impl WebDavFile {
    fn into_target(self) -> Option<WebDavTarget> {
        WebDavTarget::new(self.name, self.ancestors, self.parent, self.grandparent)
    }
}

#[derive(Clone)]
struct WebDavTarget {
    name: String,
    ancestors: Vec<String>,
}

impl WebDavTarget {
    fn new(
        name: String,
        ancestors: Option<Vec<String>>,
        parent: Option<String>,
        grandparent: Option<String>,
    ) -> Option<Self> {
        let ancestors = match (ancestors, grandparent, parent) {
            (Some(names), None, None) => names,
            (None, None, None) => Vec::new(),
            (None, None, Some(parent)) => vec![parent],
            (None, Some(grandparent), Some(parent)) => vec![grandparent, parent],
            _ => return None,
        };
        (ancestors.len() <= MANAGED_COLLECTION_DEPTH
            && valid_managed_child_name(&name)
            && ancestors.iter().all(|name| valid_managed_child_name(name)))
        .then_some(Self { name, ancestors })
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WebDavFileRange {
    /// Basename of the requested file.
    name: String,
    /// Optional basename of the file's immediate directory below the root.
    parent: Option<String>,
    /// Optional basename of the root's child directory containing `parent`.
    grandparent: Option<String>,
    /// Root-first directory basenames containing the file. Omit `parent` and `grandparent` when set.
    #[schemars(length(max = 8))]
    ancestors: Option<Vec<String>>,
    /// Zero-based offset of the first byte.
    offset: u64,
    /// Number of bytes to read. The entire range must fit within the file.
    #[schemars(range(min = 1, max = 1_048_576))]
    length: u64,
    /// Optional previous revision from the same file's successful range response.
    #[serde(rename = "expectedRevision")]
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    expected_revision: Option<String>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct WebDavFileMetadata {
    kind: &'static str,
    read_only: bool,
    entry: crate::fs::webdav::ManagedDavFile,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WebDavStreamQuery {
    /// Root-relative path made of up to eight observed directory names and one basename.
    path: String,
    /// File size observed in the last metadata response.
    #[schemars(range(min = 1, max = 1_073_741_824))]
    expected_size: u64,
    /// Exact strong revision from the same file's observed metadata.
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    expected_revision: String,
}

fn valid_sha256(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn same_origin_webdav_stream(headers: &HeaderMap) -> bool {
    let mut sites = headers.get_all("sec-fetch-site").iter();
    let valid_site = sites
        .next()
        .is_none_or(|site| matches!(site.as_bytes(), b"same-origin" | b"none"));
    // Native browser GET downloads omit Origin. When present, fetch metadata
    // must point at the management origin or a browser-initiated navigation.
    valid_site && sites.next().is_none() && !headers.contains_key("origin")
}

fn webdav_stream_etag(revision: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{revision}\"")).expect("valid hex revision")
}

fn webdav_stream_range(
    headers: &HeaderMap,
    total_size: u64,
    revision: &str,
) -> Result<Option<Range<u64>>, Response> {
    let mut ranges = headers.get_all(RANGE).iter();
    let Some(value) = ranges.next() else {
        return Ok(None);
    };
    let unsatisfiable = || fs_error_response(FsError::RangeNotSatisfiable { total_size });
    if ranges.next().is_some() || value.len() > 64 {
        return Err(unsatisfiable());
    }
    let span = match value
        .to_str()
        .ok()
        .and_then(|raw| parse_range_header(raw).ok())
    {
        Some(ParsedRange::FromStart(span)) => span,
        Some(ParsedRange::Suffix(length)) => {
            suffix_range(total_size, length).map_err(fs_error_response)?
        }
        None => return Err(unsatisfiable()),
    };
    let (start, end) = resolve_byte_range(span, total_size).map_err(fs_error_response)?;
    let mut validators = headers.get_all(IF_RANGE).iter();
    if let Some(validator) = validators.next()
        && (validators.next().is_some() || validator != webdav_stream_etag(revision))
    {
        // A revision-bound download cannot fall back to a different representation.
        return Err(fg_admin::ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "WebDAV If-Range does not match the observed revision",
        )
        .into_response());
    }
    Ok(Some(start..end + 1))
}

#[cfg(test)]
mod webdav_stream_range_tests {
    use super::*;

    const REVISION: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn stream_resolves_one_suffix_and_checks_all_validator_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(RANGE, HeaderValue::from_static("bytes=-4"));
        headers.insert(IF_RANGE, webdav_stream_etag(REVISION));
        assert_eq!(
            webdav_stream_range(&headers, 20, REVISION).expect("valid suffix request"),
            Some(16..20),
        );

        headers.append(IF_RANGE, webdav_stream_etag(REVISION));
        assert_eq!(
            webdav_stream_range(&headers, 20, REVISION)
                .expect_err("repeated validators must be rejected")
                .status(),
            StatusCode::PRECONDITION_FAILED,
        );
        headers.remove(IF_RANGE);
        headers.append(RANGE, HeaderValue::from_static("bytes=2-3"));
        assert_eq!(
            webdav_stream_range(&headers, 20, REVISION)
                .expect_err("repeated ranges must be rejected")
                .status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
        );
    }
}

#[derive(serde::Serialize, schemars::JsonSchema)]
struct WebDavFileDigest {
    name: String,
    size: usize,
    sha256: String,
}

#[derive(Clone)]
enum WebDavOperation {
    Check,
    List(Option<Vec<String>>),
    FileStat(WebDavTarget),
    FileDownload(WebDavTarget),
    FileRange(WebDavTarget, Range<u64>, Option<String>),
    FileStream {
        file: WebDavTarget,
        expected_size: u64,
        expected_revision: String,
        range: Option<Range<u64>>,
    },
    FileSha256(WebDavTarget),
}

fn managed_webdav_attachment(
    bytes: Vec<u8>,
    filename: &str,
    permit: OwnedSemaphorePermit,
) -> Response {
    let length = bytes.len();
    let body = Body::new(AsyncReadHttpBody::new(
        Box::new(io::Cursor::new(bytes)),
        Some(permit),
    ));
    webdav_attachment_response(body, length as u64, filename)
}

fn webdav_attachment_response(body: Body, length: u64, filename: &str) -> Response {
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    headers.insert(CONTENT_DISPOSITION, file_attachment(filename));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

fn webdav_stream_too_large() -> Response {
    fg_admin::ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "WebDAV file exceeds the 1 GiB streaming limit",
    )
    .into_response()
}

fn webdav_stream_attachment(
    stream: ManagedDavStream,
    filename: &str,
    mut policy: watch::Receiver<Arc<Settings>>,
    permit: OwnedSemaphorePermit,
) -> Response {
    let ManagedDavStream {
        response,
        length,
        content_range,
        revision,
    } = stream;
    let (tx, rx) = mpsc::channel(limits::STREAM_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        let result = tokio::select! {
            biased;
            _ = tx.closed() => return,
            _ = policy.wait_for(|settings| settings.restrict_outbound) => Err(io::Error::other("outbound WebDAV streaming is restricted")),
            result = tokio::time::timeout(WEBDAV_STREAM_DEADLINE, pump_webdav_stream(response, length, &tx)) => {
                result.unwrap_or_else(|_| Err(io::Error::other("WebDAV stream deadline elapsed")))
            }
        };
        if let Err(error) = result {
            // Dropping the sender still ends a full channel with a short body.
            let _ = tx.try_send(Err(error));
        }
    });
    let body = Body::new(AsyncReadHttpBody::new(
        Box::new(ChannelAsyncReader::new(rx)),
        Some(permit),
    ));
    let mut response = webdav_attachment_response(body, length, filename);
    if let Some(content_range) = content_range {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        response.headers_mut().insert(
            CONTENT_RANGE,
            HeaderValue::from_str(&content_range).expect("valid numeric range"),
        );
    }
    let headers = response.headers_mut();
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(ETAG, webdav_stream_etag(&revision));
    headers.insert(
        WEBDAV_FILE_REVISION,
        HeaderValue::from_str(&revision).expect("valid hex revision"),
    );
    response
}

async fn pump_webdav_stream(
    mut response: reqwest::Response,
    mut remaining: u64,
    tx: &mpsc::Sender<io::Result<Bytes>>,
) -> io::Result<()> {
    let mut last_byte = None;
    loop {
        let chunk = tokio::time::timeout(WEBDAV_STREAM_IDLE, response.chunk())
            .await
            .map_err(|_| io::Error::other("WebDAV stream read timed out"))?
            .map_err(|_| io::Error::other("WebDAV stream read failed"))?;
        let Some(chunk) = chunk else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .ok_or_else(|| io::Error::other("WebDAV stream exceeds its verified length"))?;
        let body = if remaining == 0 {
            // Verify the upstream end before sending the last byte of the
            // announced downstream Content-Length, including chunked origins.
            last_byte = chunk.last().copied();
            &chunk[..chunk.len() - 1]
        } else {
            &chunk[..]
        };
        for part in body.chunks(limits::STREAM_CHUNK_BYTES) {
            if tx.send(Ok(Bytes::copy_from_slice(part))).await.is_err() {
                return Ok(());
            }
        }
    }
    let last_byte = last_byte.ok_or_else(|| io::Error::other("WebDAV stream ended early"))?;
    let _ = tx.send(Ok(Bytes::copy_from_slice(&[last_byte]))).await;
    Ok(())
}

async fn managed_webdav(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    outbound: Option<watch::Receiver<Arc<Settings>>>,
    path: Result<Path<String>, PathRejection>,
    operation: WebDavOperation,
) -> Response {
    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let (mount, max_entries) = match manager.managed_webdav_mount(&key) {
        Ok(mount) => mount,
        Err(error) => return fs_error_response(error),
    };
    let restricted = || {
        fg_admin::ApiError::new(StatusCode::FORBIDDEN, "outbound WebDAV check is restricted")
            .into_response()
    };
    let Some(mut policy) = outbound else {
        return fg_admin::ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "outbound policy is unavailable",
        )
        .into_response();
    };
    if policy.has_changed().is_err() || policy.borrow_and_update().restrict_outbound {
        return restricted();
    }
    let Ok(permit) = budget.try_acquire_owned() else {
        return managed_busy();
    };
    let stream_policy = policy.clone();
    let request = async {
        use crate::fs::webdav::{
            check_managed_root, download_managed_file, download_managed_range,
            list_managed_collection, open_managed_stream, stat_managed_file,
        };
        match &operation {
            WebDavOperation::Check => {
                check_managed_root(&mount).await?;
                Ok(Json(json!({"ok": true, "kind": "webdav", "readOnly": true})).into_response())
            }
            WebDavOperation::List(child) => {
                let entries = list_managed_collection(
                    &mount,
                    child.as_deref().unwrap_or_default(),
                    max_entries,
                )
                .await?;
                Ok(
                    Json(json!({"kind": "webdav", "readOnly": true, "entries": entries}))
                        .into_response(),
                )
            }
            WebDavOperation::FileStat(file) => {
                let entry = stat_managed_file(&mount, &file.ancestors, &file.name).await?;
                Ok(Json(WebDavFileMetadata {
                    kind: "webdav",
                    read_only: true,
                    entry,
                })
                .into_response())
            }
            WebDavOperation::FileDownload(file) => {
                let bytes = download_managed_file(&mount, &file.ancestors, &file.name).await?;
                Ok(managed_webdav_attachment(bytes, &file.name, permit))
            }
            WebDavOperation::FileRange(file, range, expected_revision) => {
                let verified = download_managed_range(
                    &mount,
                    &file.ancestors,
                    &file.name,
                    range,
                    expected_revision.as_deref(),
                )
                .await?;
                let filename = format!("{}.bytes-{}-{}", file.name, range.start, range.end - 1);
                let mut response = managed_webdav_attachment(verified.bytes, &filename, permit);
                let headers = response.headers_mut();
                headers.insert(
                    WEBDAV_FILE_RANGE,
                    HeaderValue::from_str(&verified.content_range).expect("valid numeric range"),
                );
                headers.insert(
                    WEBDAV_FILE_REVISION,
                    HeaderValue::from_str(&verified.revision).expect("valid hex revision"),
                );
                Ok(response)
            }
            WebDavOperation::FileStream {
                file,
                expected_size,
                expected_revision,
                range,
            } => {
                let stream = open_managed_stream(
                    &mount,
                    &file.ancestors,
                    &file.name,
                    *expected_size,
                    expected_revision,
                    range.as_ref(),
                )
                .await?;
                Ok(webdav_stream_attachment(
                    stream,
                    &file.name,
                    stream_policy,
                    permit,
                ))
            }
            WebDavOperation::FileSha256(file) => {
                use std::fmt::Write as _;

                use sha2::{Digest, Sha256};

                let bytes = download_managed_file(&mount, &file.ancestors, &file.name).await?;
                let mut sha256 = String::with_capacity(64);
                for byte in Sha256::digest(&bytes) {
                    write!(sha256, "{byte:02x}").expect("writing to a String cannot fail");
                }
                Ok((
                    [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                    Json(WebDavFileDigest {
                        name: file.name.clone(),
                        size: bytes.len(),
                        sha256,
                    }),
                )
                    .into_response())
            }
        }
    };
    tokio::select! {
        biased;
        _ = policy.wait_for(|settings| settings.restrict_outbound) => restricted(),
        result = tokio::time::timeout(Duration::from_secs(5), request) => match result {
            Ok(Ok(response)) => response,
            Ok(Err(FsError::TooLarge { .. })) if matches!(operation, WebDavOperation::FileDownload(_) | WebDavOperation::FileRange(..) | WebDavOperation::FileSha256(_)) => {
                let message = match operation {
                    WebDavOperation::FileSha256(_) => "WebDAV file exceeds the 1 MiB checksum limit",
                    WebDavOperation::FileRange(..) => "WebDAV range exceeds the 1 MiB limit",
                    _ => "WebDAV file exceeds the 1 MiB download limit",
                };
                fg_admin::ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, message).into_response()
            }
            Ok(Err(FsError::TooLarge { .. })) if matches!(operation, WebDavOperation::FileStream { .. }) => webdav_stream_too_large(),
            Ok(Err(FsError::SourceChanged)) if matches!(operation, WebDavOperation::FileRange(..) | WebDavOperation::FileStream { .. }) => {
                fg_admin::ApiError::new(StatusCode::CONFLICT, "WebDAV file revision changed").into_response()
            }
            Ok(Err(error)) => fs_error_response(error),
            Err(_) => {
                let message = match operation {
                    WebDavOperation::Check => "WebDAV root check timed out",
                    WebDavOperation::List(None) => "WebDAV root listing timed out",
                    WebDavOperation::List(Some(_)) => "WebDAV child listing timed out",
                    WebDavOperation::FileStat(_) => "WebDAV file metadata timed out",
                    WebDavOperation::FileDownload(_) => "WebDAV file download timed out",
                    WebDavOperation::FileRange(..) => "WebDAV range read timed out",
                    WebDavOperation::FileStream { .. } => "WebDAV stream preflight timed out",
                    WebDavOperation::FileSha256(_) => "WebDAV file checksum timed out",
                };
                fg_admin::ApiError::new(StatusCode::GATEWAY_TIMEOUT, message).into_response()
            }
        },
    }
}

#[cfg(unix)]
async fn managed_stat(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    query: PathQuery,
) -> Response {
    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let path = query.path.unwrap_or_default();
    if path.len() > limits::MAX_MANAGED_STAT_PATH_BYTES {
        return bad_request("path exceeds 4096 bytes");
    }
    let clean = match normalize_rel_path(&path) {
        Ok(segments) => join_segments(&segments),
        Err(error) => return fs_error_response(error),
    };
    match tokio::task::spawn_blocking(move || manager.stat_local(&key, &clean)).await {
        Ok(Ok((entry, read_only))) => {
            Json(json!({"entry": entry, "readOnly": read_only})).into_response()
        }
        Ok(Err(error)) => fs_error_response(error),
        Err(_) => fs_error_response(FsError::Backend("metadata lookup task failed".into())),
    }
}

#[cfg(unix)]
async fn managed_mkdir(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    path: Result<Path<String>, PathRejection>,
    query: PathQuery,
    body: Bytes,
) -> Response {
    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let raw = match mkdir_target(query, &body) {
        Ok(path) => path,
        Err(message) => return bad_request(message),
    };
    if raw.len() > limits::MAX_MANAGED_MKDIR_PATH_BYTES {
        return bad_request("path exceeds 4096 bytes");
    }
    let segments = match normalize_rel_path(&raw) {
        Ok(segments) if segments.is_empty() => return bad_request("path is required"),
        Ok(segments) => segments,
        Err(error) => return fs_error_response(error),
    };
    let clean = join_segments(&segments);
    let Ok(permit) = budget.try_acquire_owned() else {
        return fg_admin::ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "directory creation is busy",
        )
        .into_response();
    };
    match tokio::task::spawn_blocking(move || {
        // The permit stays with the filesystem call if the client disconnects.
        let _permit = permit;
        manager.create_local_directory(&key, &clean)?;
        Ok::<_, FsError>(clean)
    })
    .await
    {
        Ok(Ok(path)) => Json(json!({ "ok": true, "path": path })).into_response(),
        Ok(Err(error)) if !matches!(error, FsError::Backend(_)) => fs_error_response(error),
        _ => fg_admin::ApiError::new(StatusCode::BAD_GATEWAY, "local directory creation failed")
            .into_response(),
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn managed_rename(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    path: Result<Path<String>, PathRejection>,
    input: FilePathPair,
) -> Response {
    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    if [input.from.len(), input.to.len()]
        .into_iter()
        .any(|len| len > limits::MAX_MANAGED_RENAME_PATH_BYTES)
    {
        return bad_request("rename path exceeds 4096 bytes");
    }
    let FilePathPair { from, to } = match input.normalize() {
        Ok(paths) => paths,
        Err(response) => return response,
    };
    let Ok(permit) = budget.try_acquire_owned() else {
        return fg_admin::ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "local storage writes are busy",
        )
        .into_response();
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        manager.rename_local_entry(&key, &from, &to)?;
        Ok::<_, FsError>((from, to))
    })
    .await
    {
        Ok(Ok((from, to))) => Json(json!({"ok": true, "from": from, "to": to})).into_response(),
        Ok(Err(error)) if !matches!(error, FsError::Backend(_)) => fs_error_response(error),
        _ => fg_admin::ApiError::new(StatusCode::BAD_GATEWAY, "local storage rename failed")
            .into_response(),
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalCopyRequest {
    from: String,
    to: String,
    /// Require the staged bytes to match this observed SHA-256 before publication.
    #[schemars(length(min = 64, max = 64), regex(pattern = "^[0-9a-f]{64}$"))]
    expected_sha256: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[derive(schemars::JsonSchema, serde::Serialize)]
struct LocalCopyReceipt {
    from: String,
    to: String,
    size: u64,
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn managed_copy(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    path: Result<Path<String>, PathRejection>,
    input: LocalCopyRequest,
) -> Response {
    use tokio_util::sync::CancellationToken;

    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    if input.from.len() > limits::MAX_MANAGED_RENAME_PATH_BYTES
        || input.to.len() > limits::MAX_MANAGED_RENAME_PATH_BYTES
    {
        return bad_request("copy path exceeds 4096 bytes");
    }
    if input
        .expected_sha256
        .as_deref()
        .is_some_and(|digest| !valid_sha256(digest))
    {
        return bad_request("expectedSha256 must be 64 lowercase hexadecimal characters");
    }
    let paths = FilePathPair {
        from: input.from,
        to: input.to,
    };
    let FilePathPair { from, to } = match paths.normalize() {
        Ok(paths) => paths,
        Err(response) => return response,
    };
    let Ok(permit) = budget.try_acquire_owned() else {
        return fg_admin::ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "local storage copies are busy",
        )
        .into_response();
    };
    let cancelled = CancellationToken::new();
    let _cancel_on_drop = cancelled.clone().drop_guard();
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let size = manager.copy_local_file(
            &key,
            &from,
            &to,
            input.expected_sha256.as_deref(),
            &cancelled,
        )?;
        Ok::<_, FsError>(LocalCopyReceipt { from, to, size })
    })
    .await
    {
        Ok(Ok(receipt)) => (StatusCode::CREATED, Json(receipt)).into_response(),
        Ok(Err(error)) if !matches!(error, FsError::Backend(_)) => fs_error_response(error),
        _ => fg_admin::ApiError::new(StatusCode::BAD_GATEWAY, "local storage copy failed")
            .into_response(),
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[derive(schemars::JsonSchema, serde::Serialize)]
struct LocalDigestReceipt {
    path: String,
    size: u64,
    sha256: String,
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn managed_digest(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    path: Result<Path<String>, PathRejection>,
    input: PathBody,
) -> Response {
    use std::time::Duration;

    use tokio_util::sync::CancellationToken;

    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    if input.path.len() > limits::MAX_MANAGED_STAT_PATH_BYTES {
        return bad_request("checksum path exceeds 4096 bytes");
    }
    if input.path.starts_with('/') {
        return bad_request("checksum path must be relative to the mount");
    }
    let clean = match normalize_rel_path(&input.path) {
        Ok(segments) if !segments.is_empty() => join_segments(&segments),
        Ok(_) => return bad_request("checksum path is required"),
        Err(error) => return fs_error_response(error),
    };
    let Ok(permit) = budget.try_acquire_owned() else {
        return managed_busy();
    };
    let cancelled = CancellationToken::new();
    let _cancel_on_drop = cancelled.clone().drop_guard();
    let task = tokio::task::spawn_blocking(move || {
        // Timeout releases the response, but this blocking worker retains its
        // read permit until the in-progress filesystem operation has stopped.
        let _permit = permit;
        let (size, sha256) = manager.sha256_local_file(&key, &clean, &cancelled)?;
        Ok::<_, FsError>(LocalDigestReceipt {
            path: clean,
            size,
            sha256,
        })
    });
    match tokio::time::timeout(Duration::from_secs(5), task).await {
        Ok(Ok(Ok(receipt))) => Json(receipt).into_response(),
        Ok(Ok(Err(FsError::SourceChanged))) => {
            fg_admin::ApiError::new(StatusCode::CONFLICT, "checksum source changed").into_response()
        }
        Ok(Ok(Err(FsError::TooLarge { limit }))) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "file exceeds the checksum size limit", "limit": limit})),
        )
            .into_response(),
        Ok(Ok(Err(error))) if !matches!(error, FsError::Backend(_)) => fs_error_response(error),
        Ok(_) => fg_admin::ApiError::new(StatusCode::BAD_GATEWAY, "local checksum read failed")
            .into_response(),
        Err(_) => {
            fg_admin::ApiError::new(StatusCode::GATEWAY_TIMEOUT, "local checksum read timed out")
                .into_response()
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[derive(schemars::JsonSchema, serde::Serialize)]
struct LocalUploadReceipt {
    ok: bool,
    path: String,
    size: u64,
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn managed_upload(
    manager: Arc<StorageManager>,
    budget: Arc<Semaphore>,
    path: Result<Path<String>, PathRejection>,
    query: PathQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    use sha2::{Digest, Sha256};
    use tokio::{io::AsyncReadExt, sync::mpsc};

    let key = match extract_key(path) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let raw = query.path.unwrap_or_default();
    if raw.len() > limits::MAX_MANAGED_UPLOAD_PATH_BYTES {
        return bad_request("upload path exceeds 4096 bytes");
    }
    let clean = match normalize_rel_path(&raw) {
        Ok(segments) if !segments.is_empty() => join_segments(&segments),
        Ok(_) => return bad_request("upload path is required"),
        Err(error) => return fs_error_response(error),
    };
    let mut declared_digests = headers.get_all(UPLOAD_SHA256).iter();
    let expected_sha256 = match declared_digests.next() {
        Some(value) => match value.to_str() {
            Ok(digest) if valid_sha256(digest) && declared_digests.next().is_none() => {
                Some(digest.to_owned())
            }
            _ => {
                return bad_request(
                    "x-ferrumgate-content-sha256 must contain one 64-character lowercase hexadecimal digest",
                );
            }
        },
        None => None,
    };
    let Ok(permit) = budget.try_acquire_owned() else {
        return fg_admin::ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "local uploads are busy")
            .into_response();
    };

    // A disconnected or rejected body drops the sender without a commit message.
    enum Part {
        Data(Bytes),
        Commit,
    }
    let (sender, mut chunks) = mpsc::channel(limits::STREAM_CHANNEL_CAPACITY);
    let mut writer = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut upload = manager.stage_local_upload(&key, &clean)?;
        let mut verification = expected_sha256.map(|expected| (expected, Sha256::new()));
        let mut size = 0;
        while let Some(part) = chunks.blocking_recv() {
            match part {
                Part::Data(bytes) => {
                    upload
                        .write_all(&bytes)
                        .map_err(|error| FsError::Backend(error.to_string()))?;
                    if let Some((_, hasher)) = &mut verification {
                        hasher.update(&bytes);
                    }
                    size += bytes.len() as u64;
                }
                Part::Commit => {
                    if verification.is_some_and(|(expected, hasher)| {
                        expected != crate::manager::encode_sha256(&hasher.finalize())
                    }) {
                        return Err(FsError::SourceChanged);
                    }
                    upload
                        .publish()
                        .map_err(crate::manager::local_upload_error)?;
                    return Ok((clean, size));
                }
            }
        }
        Err(FsError::Backend(
            "upload stopped before the body ended".into(),
        ))
    });

    let read = async move {
        let mut reader = AxumBodyAsyncReader::new(body);
        let mut buffer = vec![0u8; limits::STREAM_CHUNK_BYTES];
        while let Ok(size) = reader.read(&mut buffer).await {
            if size == 0 {
                let _ = sender.send(Part::Commit).await;
                break;
            }
            if sender
                .send(Part::Data(Bytes::copy_from_slice(&buffer[..size])))
                .await
                .is_err()
            {
                break;
            }
        }
    };
    let result = tokio::select! {
        result = &mut writer => result,
        () = read => writer.await,
    };
    match result {
        Ok(Ok((path, size))) => (
            StatusCode::CREATED,
            Json(LocalUploadReceipt {
                ok: true,
                path,
                size,
            }),
        )
            .into_response(),
        Ok(Err(FsError::SourceChanged)) => fg_admin::ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "local storage upload SHA-256 does not match",
        )
        .into_response(),
        Ok(Err(error)) if !matches!(error, FsError::Backend(_)) => fs_error_response(error),
        _ => fg_admin::ApiError::new(StatusCode::BAD_GATEWAY, "local storage upload failed")
            .into_response(),
    }
}

async fn managed_read(
    future: impl std::future::Future<Output = Response> + Send + 'static,
) -> Response {
    // The bounded operation owns its permit even if the client disconnects
    // while a blocking file operation is in progress.
    match tokio::spawn(future).await {
        Ok(response) if response.status() != StatusCode::BAD_GATEWAY => response,
        _ => fg_admin::ApiError::new(StatusCode::BAD_GATEWAY, "local storage read failed")
            .into_response(),
    }
}

fn managed_busy() -> Response {
    fg_admin::ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage reads are busy")
        .into_response()
}

/// Mounts all storage collection and online file management routes onto `router`.
pub fn mount(router: Router, manager: Arc<StorageManager>) -> Router {
    let m_list = Arc::clone(&manager);
    let m_create = Arc::clone(&manager);
    let m_replace = Arc::clone(&manager);
    let m_remove = Arc::clone(&manager);
    let m_copy = Arc::clone(&manager);
    let m_enable = Arc::clone(&manager);
    let m_secrets = Arc::clone(&manager);
    let m_test_key = Arc::clone(&manager);
    let m_test_body = Arc::clone(&manager);
    let m_batch_del = Arc::clone(&manager);
    let m_batch_en = Arc::clone(&manager);
    let m_order = Arc::clone(&manager);
    let m_group = Arc::clone(&manager);

    // File manager clones (mounted under both `/api/storage/mounts/{key}/*` and `/api/storage/files/{key}/*`).
    let fm_list_1 = Arc::clone(&manager);
    let fm_dl_1 = Arc::clone(&manager);
    let fm_ul_1 = Arc::clone(&manager);
    let fm_ul_1_put = Arc::clone(&manager);
    let fm_mkdir_1 = Arc::clone(&manager);
    let fm_rename_1 = Arc::clone(&manager);
    let fm_del_1 = Arc::clone(&manager);
    let fm_del_1_post = Arc::clone(&manager);

    let fm_list_2 = Arc::clone(&manager);
    let fm_dl_2 = Arc::clone(&manager);
    let fm_ul_2 = Arc::clone(&manager);
    let fm_ul_2_put = Arc::clone(&manager);
    let fm_mkdir_2 = Arc::clone(&manager);
    let fm_rename_2 = Arc::clone(&manager);
    let fm_del_2 = manager;

    router
        // Mount collection routes.
        .route(
            "/api/storage/mounts",
            get(move || async move { list_mounts(m_list).await })
                .post(move |body: Bytes| async move { create_mount(m_create, body).await }),
        )
        .route(
            "/api/storage/mounts/test",
            post(move |body: Bytes| async move { test_mount_payload(m_test_body, body).await }),
        )
        .route(
            "/api/storage/mounts/{key}",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    replace_mount(m_replace, path, body).await
                },
            )
            .delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    remove_mount(m_remove, path).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>| async move {
                    copy_mount(m_copy, path).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    enable_mount(m_enable, path, body).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/secrets",
            get(
                move |path: Result<Path<String>, PathRejection>| async move {
                    mount_secrets(m_secrets, path).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/test",
            post(
                move |path: Result<Path<String>, PathRejection>| async move {
                    test_mount_by_key(m_test_key, path).await
                },
            ),
        )
        .route(
            "/api/storage/mounts-delete",
            post(move |body: Bytes| async move { batch_delete(m_batch_del, body).await }),
        )
        .route(
            "/api/storage/mounts-enable",
            put(move |body: Bytes| async move { batch_enable(m_batch_en, body).await }),
        )
        .route(
            "/api/storage/mounts-order",
            put(move |body: Bytes| async move { reorder_mounts(m_order, body).await }),
        )
        .route(
            "/api/storage/mounts-group",
            put(move |body: Bytes| async move { regroup_mounts(m_group, body).await }),
        )
        // Online file manager under `/api/storage/mounts/{key}/*`.
        .route(
            "/api/storage/mounts/{key}/list",
            get(
                move |path: Result<Path<String>, PathRejection>, uri: Uri| async move {
                    file_list(fm_list_1, path, parse_path_query(&uri), false).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/download",
            get(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      headers: HeaderMap| async move {
                    file_download(fm_dl_1, path, parse_path_query(&uri), headers, None).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/upload",
            post(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      headers: HeaderMap,
                      body: Body| async move {
                    file_upload(fm_ul_1, path, parse_path_query(&uri), headers, body).await
                },
            )
            .put(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      headers: HeaderMap,
                      body: Body| async move {
                    file_upload(fm_ul_1_put, path, parse_path_query(&uri), headers, body).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/mkdir",
            post(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      body: Bytes| async move {
                    file_mkdir(fm_mkdir_1, path, parse_path_query(&uri), body).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/rename",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    file_rename(fm_rename_1, path, body).await
                },
            ),
        )
        .route(
            "/api/storage/mounts/{key}/delete",
            delete(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      body: Bytes| async move {
                    file_delete(fm_del_1, path, parse_delete_query(&uri), body).await
                },
            )
            .post(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      body: Bytes| async move {
                    file_delete(fm_del_1_post, path, parse_delete_query(&uri), body).await
                },
            ),
        )
        // Online file manager under upstream `/api/storage/files/{key}/*` (WP-67 §4).
        .route(
            "/api/storage/files/{key}/list",
            get(
                move |path: Result<Path<String>, PathRejection>, uri: Uri| async move {
                    file_list(fm_list_2, path, parse_path_query(&uri), false).await
                },
            ),
        )
        .route(
            "/api/storage/files/{key}/download",
            get(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      headers: HeaderMap| async move {
                    file_download(fm_dl_2, path, parse_path_query(&uri), headers, None).await
                },
            ),
        )
        .route(
            "/api/storage/files/{key}/upload",
            post(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      headers: HeaderMap,
                      body: Body| async move {
                    file_upload(fm_ul_2, path, parse_path_query(&uri), headers, body).await
                },
            )
            .put(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      headers: HeaderMap,
                      body: Body| async move {
                    file_upload(fm_ul_2_put, path, parse_path_query(&uri), headers, body).await
                },
            ),
        )
        .route(
            "/api/storage/files/{key}/mkdir",
            post(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      body: Bytes| async move {
                    file_mkdir(fm_mkdir_2, path, parse_path_query(&uri), body).await
                },
            ),
        )
        .route(
            "/api/storage/files/{key}/rename",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    file_rename(fm_rename_2, path, body).await
                },
            ),
        )
        .route(
            "/api/storage/files/{key}",
            delete(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      body: Bytes| async move {
                    file_delete(fm_del_2, path, parse_delete_query(&uri), body).await
                },
            ),
        )
}

// ---------------------------------------------------------------------------
// Mount collection handlers
// ---------------------------------------------------------------------------

async fn list_mounts(manager: Arc<StorageManager>) -> Response {
    let mounts = manager.list_mounts_masked();
    Json(json!({ "mounts": mounts })).into_response()
}

async fn create_mount(manager: Arc<StorageManager>, body: Bytes) -> Response {
    let incoming: Mount = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(err) => return bad_request(&format!("invalid mount payload: {err}")),
    };
    match manager
        .mutate(true, move |cfg| {
            let mut m = incoming;
            validate::normalize_mount(&mut m);
            let key = m.key.clone();
            cfg.mounts.push(m);
            Ok((key, true))
        })
        .await
    {
        Ok(key) => Json(json!({ "key": key, "ok": true })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn replace_mount(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let incoming: Mount = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(err) => return bad_request(&format!("invalid mount payload: {err}")),
    };
    match manager
        .mutate(true, move |cfg| {
            let idx = locate(&cfg.mounts, &key)?;
            let mut updated = incoming;
            updated.key = key;
            validate::normalize_mount(&mut updated);
            validate::merge_mount_secrets(&mut updated, &cfg.mounts[idx]);
            cfg.mounts[idx] = updated;
            Ok(((), true))
        })
        .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn remove_mount(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    match manager
        .mutate(false, move |cfg| {
            let idx = locate(&cfg.mounts, &key)?;
            cfg.mounts.remove(idx);
            Ok(((), true))
        })
        .await
    {
        Ok(()) => Json(json!({ "removed": 1 })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn copy_mount(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    match manager
        .mutate(false, move |cfg| {
            let idx = locate(&cfg.mounts, &key)?;
            let mut cloned = cfg.mounts[idx].clone();
            cloned.key = String::new();
            cloned.name = format!("{}-copy", cfg.mounts[idx].name);
            cloned.enable = false;
            validate::normalize_mount(&mut cloned);
            let new_key = cloned.key.clone();
            cfg.mounts.push(cloned);
            Ok((new_key, true))
        })
        .await
    {
        Ok(new_key) => Json(json!({ "key": new_key, "ok": true })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn enable_mount(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let payload: EnableBody = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => return bad_request("invalid enable payload"),
    };
    match manager
        .mutate(false, move |cfg| {
            let idx = locate(&cfg.mounts, &key)?;
            let changed = cfg.mounts[idx].enable != payload.enable;
            cfg.mounts[idx].enable = payload.enable;
            Ok(((), changed))
        })
        .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn mount_secrets(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    match manager.get_mount(&key) {
        Some(m) => Json(json!({
            "key": m.key,
            "username": m.username,
            "password": m.password,
        }))
        .into_response(),
        None => not_found("mount not found"),
    }
}

async fn test_mount_by_key(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let Some(mount) = manager.get_mount(&key) else {
        return not_found("mount not found");
    };
    match manager.test_mount(&mount).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => fs_error_response(err),
    }
}

async fn test_mount_payload(manager: Arc<StorageManager>, body: Bytes) -> Response {
    let mut mount: Mount = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(err) => return bad_request(&format!("invalid mount payload: {err}")),
    };
    if !mount.key.is_empty()
        && let Some(existing) = manager.get_mount(&mount.key)
    {
        validate::merge_mount_secrets(&mut mount, &existing);
    }
    match manager.test_mount(&mount).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => fs_error_response(err),
    }
}

async fn batch_delete(manager: Arc<StorageManager>, body: Bytes) -> Response {
    let KeysBody { keys } = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return bad_request("invalid keys payload"),
    };
    let keys = match validate_batch_keys(keys) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    match manager
        .mutate(false, move |cfg| {
            for key in &keys {
                locate(&cfg.mounts, key)?;
            }
            let set: HashSet<&str> = keys.iter().map(String::as_str).collect();
            cfg.mounts.retain(|m| !set.contains(m.key.as_str()));
            Ok((keys.len(), true))
        })
        .await
    {
        Ok(removed) => Json(json!({ "removed": removed })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn batch_enable(manager: Arc<StorageManager>, body: Bytes) -> Response {
    let EnableKeysBody { keys, enable } = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return bad_request("invalid batch enable payload"),
    };
    let keys = match validate_batch_keys(keys) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    match manager
        .mutate(false, move |cfg| {
            for key in &keys {
                locate(&cfg.mounts, key)?;
            }
            let set: HashSet<&str> = keys.iter().map(String::as_str).collect();
            let mut changed = 0usize;
            for mount in &mut cfg.mounts {
                if set.contains(mount.key.as_str()) && mount.enable != enable {
                    mount.enable = enable;
                    changed += 1;
                }
            }
            Ok((changed, changed > 0))
        })
        .await
    {
        Ok(changed) => Json(json!({ "changed": changed })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn reorder_mounts(manager: Arc<StorageManager>, body: Bytes) -> Response {
    let KeysBody { keys } = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return bad_request("invalid order payload"),
    };
    match manager
        .mutate(false, move |cfg| {
            if keys.len() != cfg.mounts.len() {
                return Err(ManagerError::BadRequest(
                    "order must include every mount key once".to_string(),
                ));
            }
            let mut seen = HashSet::with_capacity(keys.len());
            let mut reordered = Vec::with_capacity(keys.len());
            for key in &keys {
                if !seen.insert(key.as_str()) {
                    return Err(ManagerError::BadRequest(
                        "duplicate key in order list".to_string(),
                    ));
                }
                let idx = locate(&cfg.mounts, key)?;
                reordered.push(cfg.mounts[idx].clone());
            }
            let changed = reordered
                .iter()
                .zip(cfg.mounts.iter())
                .any(|(a, b)| a.key != b.key);
            if changed {
                cfg.mounts = reordered;
            }
            Ok(((), changed))
        })
        .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

async fn regroup_mounts(manager: Arc<StorageManager>, body: Bytes) -> Response {
    let GroupKeysBody { keys, group } = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return bad_request("invalid group payload"),
    };
    let keys = match validate_batch_keys(keys) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let group = group.trim().to_string();
    match manager
        .mutate(false, move |cfg| {
            for key in &keys {
                locate(&cfg.mounts, key)?;
            }
            let set: HashSet<&str> = keys.iter().map(String::as_str).collect();
            let mut changed = 0usize;
            for mount in &mut cfg.mounts {
                if set.contains(mount.key.as_str()) && mount.group != group {
                    mount.group = group.clone();
                    changed += 1;
                }
            }
            Ok((changed, changed > 0))
        })
        .await
    {
        Ok(changed) => Json(json!({ "changed": changed })).into_response(),
        Err(err) => manager_error_response(err),
    }
}

// ---------------------------------------------------------------------------
// Online file manager handlers
// ---------------------------------------------------------------------------

async fn open_for_read(
    manager: Arc<StorageManager>,
    key: String,
) -> Result<Arc<dyn crate::StorageFs>, FsError> {
    tokio::task::spawn_blocking(move || manager.open_mount(&key))
        .await
        .map_err(|_| FsError::Backend("mount opening task failed".into()))?
}

async fn file_list(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    q: PathQuery,
    atomic_local_writes: bool,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let rel = q.path.unwrap_or_default();
    let clean = match normalize_rel_path(&rel) {
        Ok(segs) => join_segments(&segs),
        Err(err) => return fs_error_response(err),
    };
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    let upload_probe =
        (atomic_local_writes && clean.is_empty()).then(|| (manager.clone(), key.clone()));
    let fs = match open_for_read(manager, key).await {
        Ok(fs) => fs,
        Err(err) => return fs_error_response(err),
    };
    let read_only = fs.read_only();
    match fs.list(&clean).await {
        Ok(entries) => {
            let rename_available = atomic_local_writes && !clean.contains('/') && !read_only;
            #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
            let upload_max_bytes = if let Some((manager, key)) = upload_probe.filter(|_| !read_only)
            {
                tokio::task::spawn_blocking(move || manager.root_upload_max_bytes(&key))
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
            let upload_max_bytes = Option::<u64>::None;
            Json(json!({
                "path": clean,
                "readOnly": read_only,
                "renameAvailable": rename_available,
                "copyAvailable": upload_max_bytes.is_some(),
                "uploadMaxBytes": upload_max_bytes,
                "entries": entries,
            }))
            .into_response()
        }
        Err(err) => fs_error_response(err),
    }
}

async fn file_download(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    q: PathQuery,
    headers: HeaderMap,
    permit: Option<OwnedSemaphorePermit>,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let rel = q.path.unwrap_or_default();
    let segments = match normalize_rel_path(&rel) {
        Ok(s) => s,
        Err(err) => return fs_error_response(err),
    };
    let Some(filename) = segments.last().cloned() else {
        return fs_error_response(FsError::IsADirectory("/".to_string()));
    };
    let clean = join_segments(&segments);
    let fs = match open_for_read(manager, key).await {
        Ok(fs) => fs,
        Err(err) => return fs_error_response(err),
    };

    let stream = if let Some(raw_range) = headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        match parse_range_header(raw_range) {
            Ok(ParsedRange::FromStart(range)) => fs.read_stream(&clean, Some(range)).await,
            Ok(ParsedRange::Suffix(length)) => fs.read_suffix_stream(&clean, length).await,
            Err(()) => {
                return (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    Json(json!({ "error": "invalid Range header" })),
                )
                    .into_response();
            }
        }
    } else {
        fs.read_stream(&clean, None).await
    };

    let stream = match stream {
        Ok(s) => s,
        Err(err) => return fs_error_response(err),
    };

    let status = if stream.range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };

    let body = Body::new(AsyncReadHttpBody::new(stream.reader, permit));
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(ct) = stream
        .content_type
        .as_deref()
        .and_then(|v| HeaderValue::from_str(v).ok())
    {
        h.insert(CONTENT_TYPE, ct);
    } else {
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    if let Some(cl) = stream.content_length
        && let Ok(val) = HeaderValue::from_str(&cl.to_string())
    {
        h.insert(CONTENT_LENGTH, val);
    }
    if let Some((start, end)) = stream.range {
        let total = stream
            .total_size
            .map_or_else(|| "*".to_string(), |t| t.to_string());
        if let Ok(val) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
            h.insert(CONTENT_RANGE, val);
        }
    }
    h.insert(CONTENT_DISPOSITION, file_attachment(&filename));
    resp
}

fn file_attachment(filename: &str) -> HeaderValue {
    let safe_name: String = filename
        .chars()
        .map(|c| match c {
            ' '..='~' if !matches!(c, '"' | '\\' | '%') => c,
            _ => '_',
        })
        .collect();
    let mut disposition = format!("attachment; filename=\"{safe_name}\"");
    if safe_name != filename {
        // RFC 8187 permits percent-encoding any character outside attr-char.
        const FILENAME_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'.').remove(b'-').remove(b'_');
        disposition.push_str("; filename*=UTF-8''");
        disposition.extend(utf8_percent_encode(filename, FILENAME_ESCAPE));
    }
    HeaderValue::from_str(&disposition).unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

async fn file_upload(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    q: PathQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let rel = q.path.unwrap_or_default();
    let segments = match normalize_rel_path(&rel) {
        Ok(s) => s,
        Err(err) => return fs_error_response(err),
    };
    if segments.is_empty() {
        return bad_request("upload path is required");
    }
    let clean = join_segments(&segments);
    let fs = match manager.open_mount(&key) {
        Ok(fs) => fs,
        Err(err) => return fs_error_response(err),
    };
    if fs.read_only() {
        return fs_error_response(FsError::ReadOnly);
    }

    let max_bytes = manager.snapshot().effective_max_upload_bytes();
    let content_len = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    let reader = Box::new(AxumBodyAsyncReader::new(body));
    match fs
        .write_stream(&clean, reader, content_len, Some(max_bytes))
        .await
    {
        Ok(size) => Json(json!({
            "ok": true,
            "path": clean,
            "size": size,
        }))
        .into_response(),
        Err(err) => fs_error_response(err),
    }
}

async fn file_mkdir(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    q: PathQuery,
    body: Bytes,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let target_raw = match mkdir_target(q, &body) {
        Ok(path) => path,
        Err(message) => return bad_request(message),
    };

    let segments = match normalize_rel_path(&target_raw) {
        Ok(s) => s,
        Err(err) => return fs_error_response(err),
    };
    if segments.is_empty() {
        return bad_request("path is required");
    }
    let clean = join_segments(&segments);
    let fs = match manager.open_mount(&key) {
        Ok(fs) => fs,
        Err(err) => return fs_error_response(err),
    };
    match fs.mkdir(&clean).await {
        Ok(()) => Json(json!({ "ok": true, "path": clean })).into_response(),
        Err(err) => fs_error_response(err),
    }
}

fn mkdir_target(query: PathQuery, body: &[u8]) -> Result<String, &'static str> {
    if let Some(path) = query.path.filter(|path| !path.is_empty()) {
        return Ok(path);
    }
    if body.is_empty() {
        return Err("path is required");
    }
    serde_json::from_slice::<PathBody>(body)
        .map(|payload| payload.path)
        .map_err(|_| "invalid mkdir payload")
}

async fn file_rename(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let input: FilePathPair = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return bad_request("invalid rename payload"),
    };
    let FilePathPair { from, to } = match input.normalize() {
        Ok(paths) => paths,
        Err(response) => return response,
    };
    let fs = match manager.open_mount(&key) {
        Ok(fs) => fs,
        Err(err) => return fs_error_response(err),
    };
    match fs.rename(&from, &to).await {
        Ok(()) => Json(json!({ "ok": true, "from": from, "to": to })).into_response(),
        Err(err) => fs_error_response(err),
    }
}

async fn file_delete(
    manager: Arc<StorageManager>,
    path: Result<Path<String>, PathRejection>,
    q: DeleteQuery,
    body: Bytes,
) -> Response {
    let key = match extract_key(path) {
        Ok(k) => k,
        Err(resp) => return resp,
    };

    let (target_raw, recursive) = if let Some(p) = q.path.filter(|s| !s.is_empty()) {
        (p, q.recursive.unwrap_or(true))
    } else if !body.is_empty() {
        match serde_json::from_slice::<DeleteBody>(&body) {
            Ok(db) => (db.path, db.recursive.unwrap_or(true)),
            Err(_) => return bad_request("invalid delete payload"),
        }
    } else {
        return bad_request("path is required");
    };

    let segments = match normalize_rel_path(&target_raw) {
        Ok(s) => s,
        Err(err) => return fs_error_response(err),
    };
    if segments.is_empty() {
        return bad_request("cannot delete mount root");
    }
    let clean = join_segments(&segments);
    let fs = match manager.open_mount(&key) {
        Ok(fs) => fs,
        Err(err) => return fs_error_response(err),
    };
    match fs.remove(&clean, recursive).await {
        Ok(()) => Json(json!({ "ok": true, "path": clean })).into_response(),
        Err(err) => fs_error_response(err),
    }
}

// ---------------------------------------------------------------------------
// Streaming body adapters (constant-memory request upload & response download)
// ---------------------------------------------------------------------------

/// Constant-memory [`AsyncRead`] adapter over an incoming Axum [`Body`].
struct AxumBodyAsyncReader {
    body: Body,
    current: Bytes,
}

impl AxumBodyAsyncReader {
    fn new(body: Body) -> Self {
        Self {
            body,
            current: Bytes::new(),
        }
    }
}

impl AsyncRead for AxumBodyAsyncReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.current.is_empty() {
                let n = self.current.len().min(buf.remaining());
                let chunk = self.current.split_to(n);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        self.current = data;
                    }
                }
            }
        }
    }
}

/// Constant-memory [`hyper::body::Body`] adapter over a boxed [`AsyncRead`].
struct AsyncReadHttpBody {
    reader: Box<dyn AsyncRead + Send + Unpin>,
    buf: Vec<u8>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl AsyncReadHttpBody {
    fn new(
        reader: Box<dyn AsyncRead + Send + Unpin>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            reader,
            buf: vec![0u8; limits::STREAM_CHUNK_BYTES],
            _permit: permit,
        }
    }
}

impl HttpBody for AsyncReadHttpBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let mut read_buf = ReadBuf::new(&mut this.buf);
        match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(
                        read_buf.filled(),
                    )))))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Request payloads, Range parsing, and error mapping
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PathQuery {
    path: Option<String>,
}

#[derive(Default)]
struct DeleteQuery {
    path: Option<String>,
    recursive: Option<bool>,
}

fn parse_path_query(uri: &Uri) -> PathQuery {
    let mut out = PathQuery::default();
    if let Some(q) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            if k == "path" {
                out.path = Some(v.into_owned());
            }
        }
    }
    out
}

fn parse_delete_query(uri: &Uri) -> DeleteQuery {
    let mut out = DeleteQuery::default();
    if let Some(q) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            match k.as_ref() {
                "path" => out.path = Some(v.into_owned()),
                "recursive" => {
                    out.recursive = match v.as_ref() {
                        "true" | "1" => Some(true),
                        "false" | "0" => Some(false),
                        _ => None,
                    };
                }
                _ => {}
            }
        }
    }
    out
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PathBody {
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteBody {
    path: String,
    #[serde(default)]
    recursive: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FilePathPair {
    from: String,
    to: String,
}

impl FilePathPair {
    #[allow(clippy::result_large_err)]
    fn normalize(self) -> Result<Self, Response> {
        #[allow(clippy::result_large_err)]
        fn clean(path: &str, empty_error: &str) -> Result<String, Response> {
            match normalize_rel_path(path) {
                Ok(segments) if segments.is_empty() => Err(bad_request(empty_error)),
                Ok(segments) => Ok(join_segments(&segments)),
                Err(error) => Err(fs_error_response(error)),
            }
        }
        Ok(Self {
            from: clean(&self.from, "source path is required")?,
            to: clean(&self.to, "destination path is required")?,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnableBody {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeysBody {
    keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnableKeysBody {
    keys: Vec<String>,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupKeysBody {
    keys: Vec<String>,
    group: String,
}

enum ParsedRange {
    FromStart(ByteRange),
    Suffix(u64),
}

fn parse_range_header(raw: &str) -> Result<ParsedRange, ()> {
    let spec = raw.trim().strip_prefix("bytes=").ok_or(())?;
    // Multi-range requests are rejected cleanly; single range is supported.
    if spec.contains(',') {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix = end_s.parse::<u64>().map_err(|_| ())?;
        return Ok(ParsedRange::Suffix(suffix));
    }
    let start = start_s.parse::<u64>().map_err(|_| ())?;
    let end = if end_s.is_empty() {
        None
    } else {
        let e = end_s.parse::<u64>().map_err(|_| ())?;
        if e < start {
            return Err(());
        }
        Some(e)
    };
    Ok(ParsedRange::FromStart(ByteRange { start, end }))
}

#[allow(clippy::result_large_err)]
fn extract_key(path: Result<Path<String>, PathRejection>) -> Result<String, Response> {
    let Ok(Path(key)) = path else {
        return Err(bad_request("invalid mount key"));
    };
    if !validate::is_valid_key(&key) {
        return Err(bad_request("invalid mount key"));
    }
    Ok(key)
}

#[allow(clippy::result_large_err)]
fn validate_batch_keys(keys: Vec<String>) -> Result<Vec<String>, Response> {
    if keys.is_empty() || keys.len() > limits::MAX_BATCH_KEYS {
        return Err(bad_request("expected between 1 and 500 valid keys"));
    }
    let mut seen = HashSet::with_capacity(keys.len());
    for key in &keys {
        if !validate::is_valid_key(key) || !seen.insert(key.as_str()) {
            return Err(bad_request("expected between 1 and 500 unique valid keys"));
        }
    }
    Ok(keys)
}

fn locate(mounts: &[Mount], key: &str) -> Result<usize, ManagerError> {
    mounts
        .iter()
        .position(|m| m.key == key)
        .ok_or_else(|| ManagerError::NotFound(format!("mount {key:?} not found")))
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
}

fn not_found(message: &str) -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": message }))).into_response()
}

fn manager_error_response(err: ManagerError) -> Response {
    match err {
        ManagerError::NotFound(msg) => not_found(&msg),
        ManagerError::BadRequest(msg) => bad_request(&msg),
        ManagerError::Validation(problems) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid storage configuration",
                "problems": problems,
            })),
        )
            .into_response(),
        ManagerError::Persist(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

fn fs_error_response(err: FsError) -> Response {
    match err {
        FsError::NotFound(msg) => not_found(&msg),
        FsError::ReadOnly => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "mount is read-only" })),
        )
            .into_response(),
        FsError::Protected => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "access to protected configuration directory is denied" })),
        )
            .into_response(),
        FsError::PathTraversal(msg) => {
            (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response()
        }
        FsError::AlreadyExists(msg) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": format!("already exists: {msg}") })),
        )
            .into_response(),
        FsError::SourceChanged => {
            fg_admin::ApiError::new(StatusCode::CONFLICT, "copy source changed").into_response()
        }
        FsError::CopyTimedOut => {
            fg_admin::ApiError::new(StatusCode::GATEWAY_TIMEOUT, "verified copy timed out")
                .into_response()
        }
        FsError::NotADirectory(msg) => bad_request(&format!("not a directory: {msg}")),
        FsError::IsADirectory(msg) => bad_request(&format!("is a directory: {msg}")),
        FsError::TooLarge { limit } => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "error": format!("payload exceeds maximum upload size of {limit} bytes"),
                "limit": limit,
            })),
        )
            .into_response(),
        FsError::RangeNotSatisfiable { total_size } => {
            let mut resp = (
                StatusCode::RANGE_NOT_SATISFIABLE,
                Json(json!({ "error": "range not satisfiable" })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                resp.headers_mut().insert(CONTENT_RANGE, val);
            }
            resp
        }
        FsError::Disabled(key) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("mount {key:?} is disabled") })),
        )
            .into_response(),
        FsError::Unsupported(msg) => {
            (StatusCode::NOT_IMPLEMENTED, Json(json!({ "error": msg }))).into_response()
        }
        FsError::Backend(msg) => {
            (StatusCode::BAD_GATEWAY, Json(json!({ "error": msg }))).into_response()
        }
    }
}
