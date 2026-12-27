//! WP-26 GeoIP management: database status, upload (`.mmdb`,
//! `.mmdb.gz`, `.tar.gz`, at most 257 MiB), URL download and removal —
//! each import validates readability before an atomic replace, and a
//! failure keeps the previous database. The lookup endpoint answers
//! from the local database only.
#![allow(dead_code)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use flate2::read::GzDecoder;
use hyper::{StatusCode, header::CONTENT_TYPE};
use serde_json::{Value, json};

use crate::web::access::admin::{error, reply};

/// The database file beside the configuration.
pub const DATABASE_FILE: &str = "geoip.mmdb";
/// The upload/download ceiling (§3.4: 上传 ≤257 MB, 数据库 ≤256 MiB).
pub const MAX_UPLOAD_BYTES: usize = 257 * 1024 * 1024;
pub const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;

pub struct GeoIpAdminState {
    pub config_dir: PathBuf,
    /// The gateway's live database (None: the data plane is not
    /// running; file operations still work).
    pub holder: Option<Arc<fg_net::geoip::GeoIpHolder>>,
}

fn database_path(dir: &Path) -> PathBuf {
    dir.join(DATABASE_FILE)
}

/// `GET /api/webservice/geoip` — presence, size and modification time.
pub async fn geoip_status(state: Arc<GeoIpAdminState>) -> hyper::Response<axum::body::Body> {
    let path = database_path(&state.config_dir);
    let meta = std::fs::metadata(&path).ok();
    reply(
        StatusCode::OK,
        json!({
            "present": meta.is_some(),
            "bytes": meta.as_ref().map(|meta| meta.len()),
            "modifiedAt": meta.as_ref().and_then(|meta| meta.modified().ok())
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|left| left.as_secs()),
        }),
    )
}

/// `DELETE /api/webservice/geoip` — removes the file and the live
/// database (the country filters then see no country and admit).
pub async fn geoip_remove(state: Arc<GeoIpAdminState>) -> hyper::Response<axum::body::Body> {
    match std::fs::remove_file(database_path(&state.config_dir)) {
        Ok(()) => {}
        Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => {}
        Err(failure) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("删除 GeoIP 数据库失败：{failure}"),
            );
        }
    }
    if let Some(holder) = &state.holder {
        holder.clear();
    }
    reply(StatusCode::OK, json!({"ok": true}))
}

/// `POST /api/webservice/geoip/upload` — the raw body is the database
/// (optionally gzip or tar.gz); an unreadable answer keeps the old file.
pub async fn geoip_upload(
    state: Arc<GeoIpAdminState>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    if body.len() > MAX_UPLOAD_BYTES {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "上传超过 257 MB 上限");
    }
    import_bytes(&state, &body)
}

/// `POST /api/webservice/geoip/download` — body `{"url": "..."}`;
/// the fetch respects the 257 MiB ceiling.
pub async fn geoip_download(
    state: Arc<GeoIpAdminState>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(request) = serde_json::from_slice::<DownloadRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "下载请求格式无效");
    };
    if !request.url.starts_with("https://") && !request.url.starts_with("http://") {
        return error(StatusCode::BAD_REQUEST, "下载地址必须是 http(s) URL");
    }
    let Ok(http) = fg_dns::OutboundHttp::new() else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "出站客户端不可用");
    };
    let http = http.with_body_cap(MAX_UPLOAD_BYTES);
    let url = request.url.clone();
    let fetched = http
        .send(hyper::Method::GET, &url, &[], None)
        .await
        .map(|reply| reply.body.to_vec())
        .map_err(|fail| fail.detail());
    let bytes = match fetched {
        Ok(bytes) => bytes,
        Err(reason) => return error(StatusCode::BAD_GATEWAY, &format!("下载失败：{reason}")),
    };
    import_bytes(&state, &bytes)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DownloadRequest {
    url: String,
}

/// Decodes (gzip / tar.gz / raw), validates and installs the database.
fn import_bytes(state: &GeoIpAdminState, bytes: &[u8]) -> hyper::Response<axum::body::Body> {
    let payload = match decode_archive(bytes) {
        Ok(payload) => payload,
        Err(reason) => return error(StatusCode::BAD_REQUEST, &reason),
    };
    if payload.len() as u64 > MAX_DATABASE_BYTES {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "解压后超过 256 MiB 上限");
    }
    let temp = state
        .config_dir
        .join(format!("geoip.mmdb.new-{}", std::process::id()));
    if let Err(failure) = std::fs::write(&temp, &payload) {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("写入临时文件失败：{failure}"),
        );
    }
    // 保存时校验可读，失败不覆盖已有文件（§3.3）。
    if let Err(reason) = fg_net::geoip::GeoIp::open(&temp) {
        let _ = std::fs::remove_file(&temp);
        return error(
            StatusCode::BAD_REQUEST,
            &format!("数据库无法解析：{reason}"),
        );
    }
    let path = database_path(&state.config_dir);
    if let Err(failure) = std::fs::rename(&temp, &path) {
        let _ = std::fs::remove_file(&temp);
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("替换数据库失败：{failure}"),
        );
    }
    // 0600：数据库与凭据同等对待。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    if let Some(holder) = &state.holder
        && holder.load(&path).is_err()
    {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "数据库装载失败");
    }
    reply(
        StatusCode::CREATED,
        json!({"ok": true, "bytes": payload.len()}),
    )
}

/// `.mmdb` 原样、`.mmdb.gz` 解 gzip、`.tar.gz` 解 gzip 后取第一个
/// `.mmdb` 成员（上游接受的三种形状）。
fn decode_archive(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = GzDecoder::new(bytes);
        let mut plain = Vec::new();
        decoder
            .read_to_end(&mut plain)
            .map_err(|reason| format!("解 gzip 失败：{reason}"))?;
        if let Some(member) = tar_member(&plain) {
            return Ok(member);
        }
        return Ok(plain);
    }
    Ok(bytes.to_vec())
}

/// The first `.mmdb` member of an uncompressed tar archive.
fn tar_member(plain: &[u8]) -> Option<Vec<u8>> {
    let mut archive = tar::Archive::new(plain);
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        let name = entry.path().ok()?.to_string_lossy().into_owned();
        if name.ends_with(".mmdb") {
            let mut payload = Vec::new();
            entry.read_to_end(&mut payload).ok()?;
            return Some(payload);
        }
    }
    None
}

/// `GET /api/geoip/lookup?ip=&lang=` — the local database only; local
/// addresses answer 内网 without a lookup.
pub async fn geoip_lookup(
    state: Arc<GeoIpAdminState>,
    query: Option<String>,
) -> hyper::Response<axum::body::Body> {
    let query = query.unwrap_or_default();
    let param = |name: &str| {
        query.split('&').find_map(|pair| {
            pair.split_once('=')
                .filter(|(key, _)| *key == name)
                .map(|(_, value)| crate::web::auth::login_page::decode_percent(value, false))
        })
    };
    let text = match param("ip") {
        Some(text) => text,
        None => return error(StatusCode::BAD_REQUEST, "缺少 ip 参数"),
    };
    let Ok(address) = text.parse::<std::net::IpAddr>() else {
        return error(StatusCode::BAD_REQUEST, "ip 参数不是有效地址");
    };
    if fg_net::geoip::is_local(address) {
        return reply(StatusCode::OK, json!({"ip": text, "locality": "内网"}));
    }
    let Some(holder) = &state.holder else {
        return reply(StatusCode::OK, json!({"ip": text, "present": false}));
    };
    let Some(database) = holder.get() else {
        return reply(StatusCode::OK, json!({"ip": text, "present": false}));
    };
    let lang = param("lang").unwrap_or_else(|| "zh-CN".to_owned());
    match database.lookup(address, &lang) {
        Some(record) => reply(
            StatusCode::OK,
            json!({
                "ip": text,
                "present": true,
                "country": record.country,
                "countryName": record.country_name,
                "province": record.province,
                "city": record.city,
            }),
        ),
        None => reply(StatusCode::OK, json!({"ip": text, "present": false})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fgnet-geoip-admin-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn state_of(dir: &Path) -> Arc<GeoIpAdminState> {
        Arc::new(GeoIpAdminState {
            config_dir: dir.to_path_buf(),
            holder: Some(Arc::new(fg_net::geoip::GeoIpHolder::new())),
        })
    }

    /// Runs the handler and the body collection in one runtime (plain
    /// tests: no outer tokio context may exist).
    fn block(
        future: impl std::future::Future<Output = hyper::Response<axum::body::Body>>,
    ) -> (StatusCode, serde_json::Value) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async move {
                let response = future.await;
                let status = response.status();
                let body = http_body_util::BodyExt::collect(response.into_body())
                    .await
                    .ok()
                    .map(|collected| collected.to_bytes())
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_default();
                let value = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                (status, value)
            })
    }

    #[test]
    fn status_and_remove_roundtrip_without_a_database() {
        let dir = temp_dir("status");
        let state = state_of(&dir);
        let (status, value) = block(geoip_status(state.clone()));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["present"], false);
        // DELETE tolerates an absent file.
        let (status, value) = block(geoip_remove(state));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["ok"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn garbage_imports_are_refused_and_keep_the_old_file() {
        let dir = temp_dir("garbage");
        let state = state_of(&dir);
        // A previous database file survives a failed import.
        std::fs::write(dir.join(DATABASE_FILE), b"old but valid-looking").expect("old file");
        let (status, _) = block(geoip_upload(
            state.clone(),
            Bytes::from_static(b"not a database at all"),
        ));
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            std::fs::read(dir.join(DATABASE_FILE)).expect("old file kept"),
            b"old but valid-looking"
        );
        // No stray temp files remain.
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains("new-"))
            .collect();
        assert!(strays.is_empty(), "temp file left behind");
        // The holder stays empty (nothing loaded).
        assert!(state.holder.as_ref().expect("holder").get().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookup_answers_local_and_missing_database() {
        let dir = temp_dir("lookup");
        let state = state_of(&dir);
        // 内网 addresses never reach a database.
        let (status, value) = block(geoip_lookup(
            state.clone(),
            Some("ip=192.168.1.5".to_owned()),
        ));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["locality"], "内网");
        // No database loaded: present=false, no network touched.
        let (status, value) = block(geoip_lookup(
            state.clone(),
            Some("ip=8.8.8.8&lang=zh-CN".to_owned()),
        ));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["present"], false);
        // Bad addresses and missing parameters are client errors.
        let (status, _) = block(geoip_lookup(state.clone(), Some("ip=not-an-ip".to_owned())));
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = block(geoip_lookup(state, None));
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
