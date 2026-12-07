use std::time::Duration;

use leptos::prelude::set_timeout_with_handle;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    Request, RequestCredentials, RequestInit, RequestMode, RequestRedirect, Response, Url,
};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub username: String,
    pub role: Role,
    #[serde(default)]
    pub default_password: bool,
    #[serde(default)]
    pub password_issue: String,
}

impl Session {
    pub fn requires_password_change(&self) -> bool {
        self.role == Role::Admin && (self.default_password || !self.password_issue.is_empty())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Readonly,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Admin => "管理员",
            Self::Readonly => "只读",
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub version: String,
    #[serde(default, deserialize_with = "read_utc_timestamp")]
    pub started_at: Option<String>,
    pub uptime_seconds: u64,
    pub proc_rss_bytes: Option<u64>,
    pub os: String,
    pub arch: String,
    pub timezone: String,
    pub modules: Vec<Module>,
}

pub(crate) fn read_utc_timestamp<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(value) => Ok(utc_timestamp(&value).is_some().then_some(value)),
        _ => Ok(None),
    }
}

pub(crate) fn utc_timestamp(value: &str) -> Option<&str> {
    if !(20..=35).contains(&value.len()) {
        return None;
    }
    let timestamp = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))?;
    let (whole, fraction) = timestamp
        .split_once('.')
        .map_or((timestamp, None), |(whole, fraction)| {
            (whole, Some(fraction))
        });
    if whole.len() != 19
        || !whole.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            10 => byte == b'T',
            13 | 16 => byte == b':',
            _ => byte.is_ascii_digit(),
        })
        || fraction.is_some_and(|digits| {
            !(1..=9).contains(&digits.len()) || !digits.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return None;
    }
    let year = whole[..4].parse::<u16>().ok()?;
    let month = whole[5..7].parse::<u8>().ok()?;
    let day = whole[8..10].parse::<u8>().ok()?;
    let hour = whole[11..13].parse::<u8>().ok()?;
    let minute = whole[14..16].parse::<u8>().ok()?;
    let second = whole[17..19].parse::<u8>().ok()?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u8::from(leap),
        _ => return None,
    };
    (year != 0 && (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60)
        .then_some(value)
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct Module {
    pub id: String,
    pub group: String,
    pub status: ModuleStatus,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ModuleStatus {
    Enabled,
    Disabled,
    Absent,
    #[serde(other)]
    Unknown,
}

impl ModuleStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Enabled => "已启用",
            Self::Disabled => "已停用",
            Self::Absent => "未编译",
            Self::Unknown => "未知",
        }
    }

    pub fn class(self) -> &'static str {
        match self {
            Self::Enabled => "module-status enabled",
            _ => "module-status",
        }
    }
}

#[derive(Serialize)]
pub struct Credentials<'a> {
    pub username: &'a str,
    pub password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewCredentials<'a> {
    pub username: &'a str,
    pub old_password: &'a str,
    pub new_password: &'a str,
}

#[derive(Debug)]
pub enum Error {
    BadResponse,
    Connection,
    Http(u16),
    TotpRequired,
}

impl Error {
    pub fn notice(&self) -> &'static str {
        match self {
            Self::Connection => "无法连接管理服务。请重试。",
            Self::BadResponse => "管理服务返回了无法识别的响应。",
            Self::Http(401) => "用户名或密码不正确。",
            Self::Http(403) => "当前请求无权限。",
            Self::Http(429) => "请求过于频繁。请稍后再试。",
            Self::TotpRequired => "请输入密码及验证器显示的六位验证码。",
            Self::Http(_) => "管理服务未能完成请求。请重试。",
        }
    }
}

pub async fn session() -> Result<Session, Error> {
    get("api/session").await
}

pub async fn status() -> Result<Status, Error> {
    get("api/status").await
}

pub(crate) async fn get<T: DeserializeOwned>(path: &str) -> Result<T, Error> {
    json(&checked("GET", path, None, None).await?).await
}

pub(crate) async fn get_with_signal<T: DeserializeOwned>(
    path: &str,
    signal: web_sys::AbortSignal,
) -> Result<T, Error> {
    json(
        &checked(
            "GET",
            path,
            Some(RequestBody::EmptyWithSignal(signal)),
            None,
        )
        .await?,
    )
    .await
}

pub(crate) async fn get_with_header<T: DeserializeOwned>(
    path: &str,
    name: &str,
) -> Result<(T, Option<String>), Error> {
    let (value, [header]) = get_with_headers(path, [name]).await?;
    Ok((value, header))
}

pub(crate) async fn get_with_headers<T: DeserializeOwned, const N: usize>(
    path: &str,
    names: [&str; N],
) -> Result<(T, [Option<String>; N]), Error> {
    let response = checked("GET", path, None, None).await?;
    let headers = response.headers();
    let mut values = [const { None }; N];
    for (value, name) in values.iter_mut().zip(names) {
        *value = headers.get(name).map_err(|_| Error::BadResponse)?;
    }
    Ok((json(&response).await?, values))
}

pub(crate) async fn post_if_match<T: DeserializeOwned>(path: &str, id: &str) -> Result<T, Error> {
    json(&checked("POST", path, None, Some(id)).await?).await
}

pub(crate) async fn post_without_body<T: DeserializeOwned>(path: &str) -> Result<T, Error> {
    json(&checked("POST", path, None, None).await?).await
}

pub(crate) async fn post_no_content(path: &str) -> Result<(), Error> {
    let response = checked("POST", path, None, None).await?;
    if response.status() != 204 {
        return Err(Error::BadResponse);
    }
    Ok(())
}

pub(crate) async fn post<T: DeserializeOwned>(
    path: &str,
    data: &impl Serialize,
) -> Result<T, Error> {
    json(&checked("POST", path, Some(encode(data)?), None).await?).await
}

pub(crate) async fn post_accepted<T: DeserializeOwned>(
    path: &str,
    data: &impl Serialize,
) -> Result<T, Error> {
    accepted(path, Some(encode(data)?)).await
}

pub(crate) async fn post_accepted_without_body<T: DeserializeOwned>(
    path: &str,
) -> Result<T, Error> {
    accepted(path, None).await
}

async fn accepted<T: DeserializeOwned>(path: &str, body: Option<RequestBody>) -> Result<T, Error> {
    let response = checked("POST", path, body, None).await?;
    if response.status() != 202 {
        return Err(Error::BadResponse);
    }
    json(&response).await
}

pub(crate) async fn post_with_signal<T: DeserializeOwned>(
    path: &str,
    data: &impl Serialize,
    signal: web_sys::AbortSignal,
) -> Result<T, Error> {
    let body = serde_json::to_string(data).map_err(|_| Error::BadResponse)?;
    let response = checked(
        "POST",
        path,
        Some(RequestBody::Json(body, Some(signal), None)),
        None,
    )
    .await?;
    json(&response).await
}

pub(crate) const MAX_WEBDAV_DOWNLOAD_BYTES: u64 = 1024 * 1024;

/// Downloads a local blob under a filename chosen by the caller.
pub(crate) fn save_blob(blob: &web_sys::Blob, name: &str) -> Result<(), Error> {
    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or(Error::Connection)?;
    let anchor = document
        .create_element("a")
        .map_err(|_| Error::Connection)?
        .dyn_into::<web_sys::HtmlElement>()
        .map_err(|_| Error::Connection)?;
    let url = Url::create_object_url_with_blob(blob).map_err(|_| Error::Connection)?;
    let save = || {
        let revoke = url.clone();
        set_timeout_with_handle(
            move || {
                let _ = Url::revoke_object_url(&revoke);
            },
            Duration::from_secs(1),
        )
        .map_err(|_| Error::Connection)?;
        anchor
            .set_attribute("href", &url)
            .and_then(|_| anchor.set_attribute("download", name))
            .map_err(|_| Error::Connection)?;
        anchor.set_hidden(true);
        document
            .body()
            .ok_or(Error::Connection)?
            .append_child(&anchor)
            .map_err(|_| Error::Connection)?;
        anchor.click();
        anchor.remove();
        Ok(())
    };
    let result = save();
    if result.is_err() {
        let _ = Url::revoke_object_url(&url);
    }
    result
}

pub(crate) async fn post_webdav_download(
    path: &str,
    data: &impl Serialize,
    expected_size: Option<u64>,
    expected_range: Option<&str>,
    expected_revision: Option<&str>,
    signal: Option<web_sys::AbortSignal>,
) -> Result<(web_sys::Blob, Option<String>), Error> {
    let body = serde_json::to_string(data).map_err(|_| Error::BadResponse)?;
    let response = checked(
        "POST",
        path,
        Some(RequestBody::Json(body, signal, None)),
        None,
    )
    .await?;
    let headers = response.headers();
    let get = |name| headers.get(name).map_err(|_| Error::BadResponse);
    check_webdav_download_range(expected_range, get("x-ferrumgate-file-range")?.as_deref())?;
    let revision = check_webdav_download_revision(
        expected_range.is_some(),
        expected_revision,
        get("x-ferrumgate-file-revision")?,
    )?;
    let length = webdav_download_length(
        response.status(),
        get("Content-Type")?.as_deref(),
        get("Content-Encoding")?.as_deref(),
        get("Content-Length")?.as_deref(),
        expected_size,
    )?;
    let blob = JsFuture::from(response.blob().map_err(|_| Error::BadResponse)?)
        .await
        .map_err(|_| Error::Connection)?
        .dyn_into::<web_sys::Blob>()
        .map_err(|_| Error::BadResponse)?;
    if blob.size() != f64::from(length) {
        return Err(Error::BadResponse);
    }
    Ok((blob, revision))
}

fn check_webdav_download_revision(
    ranged: bool,
    expected: Option<&str>,
    received: Option<String>,
) -> Result<Option<String>, Error> {
    if (!ranged && received.is_some())
        || expected.is_some_and(|expected| received.as_deref() != Some(expected))
        || received.as_ref().is_some_and(|value| {
            value.len() != 64
                || !value
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
    {
        return Err(Error::BadResponse);
    }
    Ok(received)
}

fn check_webdav_download_range(
    expected: Option<&str>,
    received: Option<&str>,
) -> Result<(), Error> {
    if expected == received {
        Ok(())
    } else {
        Err(Error::BadResponse)
    }
}

fn webdav_download_length(
    status: u16,
    mime: Option<&str>,
    encoding: Option<&str>,
    length: Option<&str>,
    expected_size: Option<u64>,
) -> Result<u32, Error> {
    let length = length
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(Error::BadResponse)?;
    if status != 200
        || !mime.is_some_and(|mime| mime.eq_ignore_ascii_case("application/octet-stream"))
        || encoding.is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
        || u64::from(length) > MAX_WEBDAV_DOWNLOAD_BYTES
        || expected_size.is_some_and(|size| size != u64::from(length))
    {
        return Err(Error::BadResponse);
    }
    Ok(length)
}

const PROTOCOL_LISTENER_PREVIEW: &str = "x-ferrumgate-protoroute-preview";
const WEB_LISTENER_PREVIEW: &str = "x-ferrumgate-web-listener-preview";

pub(crate) async fn preview_protocol_listener(
    path: &str,
    port: u16,
    live: bool,
) -> Result<Option<String>, Error> {
    preview_listener_port(
        path,
        &protocol_listener_body(port, live),
        PROTOCOL_LISTENER_PREVIEW,
    )
    .await
}

pub(crate) async fn preview_web_listener_port(
    path: &str,
    port: u16,
) -> Result<Option<String>, Error> {
    preview_listener_port(
        path,
        &serde_json::json!({"port": port}),
        WEB_LISTENER_PREVIEW,
    )
    .await
}

async fn preview_listener_port(
    path: &str,
    data: &impl Serialize,
    header: &str,
) -> Result<Option<String>, Error> {
    let response = checked("POST", path, Some(encode(data)?), None).await?;
    let findings = json::<Vec<serde::de::IgnoredAny>>(&response).await?;
    if !findings.is_empty() {
        return Ok(None);
    }
    let receipt = response
        .headers()
        .get(header)
        .map_err(|_| Error::BadResponse)?
        .filter(|value| {
            value.len() == 43
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
        .ok_or(Error::BadResponse)?;
    Ok(Some(receipt))
}

pub(crate) async fn stage_protocol_listener(
    path: &str,
    port: u16,
    live: bool,
    receipt: String,
) -> Result<(), Error> {
    let body = RequestBody::Json(
        protocol_listener_body(port, live).to_string(),
        None,
        Some(RequestHeader::ProtocolListenerPreview(receipt)),
    );
    let response = checked("POST", path, Some(body), None).await?;
    listener_port_saved(response, if live { "live" } else { "restart" }).await
}

pub(crate) async fn stage_web_listener_port(
    path: &str,
    port: u16,
    receipt: String,
) -> Result<(), Error> {
    let body = RequestBody::Json(
        serde_json::json!({"port": port}).to_string(),
        None,
        Some(RequestHeader::WebListenerPreview(receipt)),
    );
    let response = checked("PUT", path, Some(body), None).await?;
    if response.status() != 200 {
        return Err(Error::BadResponse);
    }
    listener_port_saved(response, "restart").await
}

async fn listener_port_saved(response: Response, expected_activation: &str) -> Result<(), Error> {
    #[derive(Deserialize)]
    struct Saved {
        ok: bool,
    }

    let activation = response
        .headers()
        .get("x-ferrumgate-activation")
        .map_err(|_| Error::BadResponse)?;
    if !json::<Saved>(&response).await?.ok || activation.as_deref() != Some(expected_activation) {
        return Err(Error::BadResponse);
    }
    Ok(())
}

fn protocol_listener_body(port: u16, live: bool) -> serde_json::Value {
    if live {
        serde_json::json!({"port": port, "live": true})
    } else {
        serde_json::json!({"port": port})
    }
}

#[cfg(test)]
#[test]
fn protocol_listener_body_preserves_the_legacy_restart_shape() {
    assert_eq!(
        protocol_listener_body(1234, false),
        serde_json::json!({"port": 1234})
    );
    assert_eq!(
        protocol_listener_body(1234, true),
        serde_json::json!({"port": 1234, "live": true})
    );
}

pub(crate) async fn upload_backup_preflight<T: DeserializeOwned>(
    file: web_sys::File,
    signal: web_sys::AbortSignal,
    password: Option<BackupPassword>,
) -> Result<T, Error> {
    let response = checked(
        "POST",
        "api/system/restore/preflight?compare=true",
        Some(backup_body(file, signal, password)),
        None,
    )
    .await?;
    json(&response).await
}

pub(crate) async fn recheck_uploaded_backup(
    path: &str,
    file: web_sys::File,
    signal: web_sys::AbortSignal,
    password: Option<BackupPassword>,
) -> Result<(), Error> {
    let response = checked(
        "POST",
        path,
        Some(backup_body(file, signal, password)),
        None,
    )
    .await?;
    if response.status() != 204 {
        return Err(Error::BadResponse);
    }
    Ok(())
}

pub(crate) async fn stage_uploaded_backup<T: DeserializeOwned>(
    path: &str,
    file: web_sys::File,
    signal: web_sys::AbortSignal,
    password: Option<BackupPassword>,
) -> Result<T, Error> {
    let response = checked(
        "POST",
        path,
        Some(backup_body(file, signal, password)),
        None,
    )
    .await?;
    if response.status() != 201 {
        return Err(Error::BadResponse);
    }
    json(&response).await
}

pub(crate) async fn recheck_restore_candidate(
    data: &impl Serialize,
    password: Option<BackupPassword>,
) -> Result<(), Error> {
    let json_body = serde_json::to_string(data).map_err(|_| Error::BadResponse)?;
    let response = checked(
        "POST",
        "api/system/restore/candidate/recheck",
        Some(RequestBody::Json(
            json_body,
            None,
            password.map(RequestHeader::BackupPassword),
        )),
        None,
    )
    .await?;
    if response.status() != 204 {
        return Err(Error::BadResponse);
    }
    Ok(())
}

pub(crate) async fn preview_backup_policy<T: DeserializeOwned>(
    field: BackupRestoreField,
    data: &impl Serialize,
    password: Option<&BackupPassword>,
) -> Result<T, Error> {
    let path = match field {
        BackupRestoreField::Retention => "api/system/restore/candidate/preview-backup-retention",
        BackupRestoreField::Schedule => "api/system/restore/candidate/preview-backup-schedule",
        BackupRestoreField::ScheduleAndRetention => {
            "api/system/restore/candidate/preview-backup-schedule-and-retention"
        }
    };
    let json_body = serde_json::to_string(data).map_err(|_| Error::BadResponse)?;
    let response = checked(
        "POST",
        path,
        Some(RequestBody::Json(
            json_body,
            None,
            password
                .map(|password| RequestHeader::BackupPassword(BackupPassword(password.0.clone()))),
        )),
        None,
    )
    .await?;
    if response.status() != 200 {
        return Err(Error::BadResponse);
    }
    json(&response).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupRestoreField {
    Retention,
    Schedule,
    ScheduleAndRetention,
}

pub(crate) async fn apply_restore_candidate(
    field: BackupRestoreField,
    data: &impl Serialize,
    password: Option<BackupPassword>,
) -> Result<bool, Error> {
    #[derive(Deserialize)]
    struct Receipt {
        changed: bool,
    }

    let path = match field {
        BackupRestoreField::Retention => "api/system/restore/candidate/apply-backup-retention",
        BackupRestoreField::Schedule => "api/system/restore/candidate/apply-backup-schedule",
        BackupRestoreField::ScheduleAndRetention => {
            "api/system/restore/candidate/apply-backup-schedule-and-retention"
        }
    };
    let json_body = serde_json::to_string(data).map_err(|_| Error::BadResponse)?;
    let response = checked(
        "POST",
        path,
        Some(RequestBody::Json(
            json_body,
            None,
            password.map(RequestHeader::BackupPassword),
        )),
        None,
    )
    .await?;
    if response.status() != 200 {
        return Err(Error::BadResponse);
    }
    let Receipt { changed } = json(&response).await?;
    let activation = response
        .headers()
        .get("x-ferrumgate-activation")
        .map_err(|_| Error::BadResponse)?;
    if activation.as_deref() != changed.then_some("restart") {
        return Err(Error::BadResponse);
    }
    Ok(changed)
}

pub(crate) async fn discard_restore_candidate(path: &str) -> Result<(), Error> {
    if checked("DELETE", path, None, None).await?.status() != 204 {
        return Err(Error::BadResponse);
    }
    Ok(())
}

pub(crate) struct BackupPassword(String);

impl BackupPassword {
    pub(crate) fn from_input(password: &str) -> Option<Self> {
        let bytes = password.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 512
            || bytes.first().is_some_and(u8::is_ascii_whitespace)
            || bytes.last().is_some_and(u8::is_ascii_whitespace)
            || bytes
                .iter()
                .any(|byte| byte.is_ascii_control() && *byte != b'\t')
        {
            return None;
        }
        // Fetch Headers uses a ByteString. Preserve the UTF-8 bytes expected
        // by the server when JavaScript converts each code point to one byte.
        Some(Self(bytes.iter().copied().map(char::from).collect()))
    }
}

fn backup_body(
    file: web_sys::File,
    signal: web_sys::AbortSignal,
    password: Option<BackupPassword>,
) -> RequestBody {
    let content_type = if password.is_some() {
        "application/octet-stream"
    } else {
        "application/zip"
    };
    RequestBody::File(
        file,
        signal,
        content_type,
        password.map(RequestHeader::BackupPassword),
    )
}

const ARTIFACT_PROOF: &str = "x-ferrumgate-artifact-proof";
const BACKUP_PASSWORD: &str = "x-backup-password";
pub(crate) const RELEASE_ARTIFACT_STAGE: &str = "api/system/upgrade/artifact/stage";

#[derive(Clone, Copy)]
pub(crate) enum ReleaseUpload {
    Verify,
    Stage,
}

pub(crate) async fn prepare_release_artifact<T: DeserializeOwned>(
    data: &impl Serialize,
    signal: web_sys::AbortSignal,
) -> Result<(T, String), Error> {
    let json_body = serde_json::to_string(data).map_err(|_| Error::BadResponse)?;
    let response = checked(
        "POST",
        "api/system/upgrade/checksums/preflight",
        Some(RequestBody::Json(json_body, Some(signal), None)),
        None,
    )
    .await?;
    if response.status() != 200 {
        return Err(Error::BadResponse);
    }
    let proof = response
        .headers()
        .get(ARTIFACT_PROOF)
        .map_err(|_| Error::BadResponse)?
        .filter(|proof| {
            !proof.is_empty()
                && proof.len() <= 512
                && proof.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or(Error::BadResponse)?;
    Ok((json(&response).await?, proof))
}

pub(crate) async fn upload_release_artifact<T: DeserializeOwned>(
    operation: ReleaseUpload,
    file: web_sys::File,
    signal: web_sys::AbortSignal,
    proof: String,
) -> Result<T, Error> {
    let (path, status) = match operation {
        ReleaseUpload::Verify => ("api/system/upgrade/artifact/verify", 200),
        ReleaseUpload::Stage => (RELEASE_ARTIFACT_STAGE, 201),
    };
    let response = checked(
        "POST",
        path,
        Some(RequestBody::File(
            file,
            signal,
            "application/octet-stream",
            Some(RequestHeader::ArtifactProof(proof)),
        )),
        None,
    )
    .await?;
    if response.status() != status {
        return Err(Error::BadResponse);
    }
    json(&response).await
}

pub(crate) async fn discard_staged_release_artifact(id: &str) -> Result<(), Error> {
    let path = format!("{RELEASE_ARTIFACT_STAGE}?id={id}");
    if checked("DELETE", &path, None, None).await?.status() != 204 {
        return Err(Error::BadResponse);
    }
    Ok(())
}

pub(crate) async fn upload_storage_file<T: DeserializeOwned>(
    key: &str,
    file: web_sys::File,
    signal: web_sys::AbortSignal,
    sha256: String,
) -> Result<T, Error> {
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::BadResponse);
    }
    let name = String::from(web_sys::js_sys::encode_uri_component(&file.name()));
    let path = format!("api/storage/files/{key}/upload?path={name}");
    let response = checked(
        "POST",
        &path,
        Some(RequestBody::File(
            file,
            signal,
            "application/octet-stream",
            Some(RequestHeader::StorageUploadSha256(sha256)),
        )),
        None,
    )
    .await?;
    if response.status() != 201 {
        return Err(Error::BadResponse);
    }
    json(&response).await
}

pub(crate) async fn put<T: DeserializeOwned>(
    path: &str,
    data: &impl Serialize,
) -> Result<T, Error> {
    json(&checked("PUT", path, Some(encode(data)?), None).await?).await
}

pub(crate) async fn delete<T: DeserializeOwned>(path: &str) -> Result<T, Error> {
    json(&checked("DELETE", path, None, None).await?).await
}

pub(crate) async fn delete_if_match<T: DeserializeOwned>(
    path: &str,
    revision: &str,
) -> Result<T, Error> {
    json(&checked("DELETE", path, None, Some(revision)).await?).await
}

pub(crate) async fn delete_json<T: DeserializeOwned>(
    path: &str,
    data: &impl Serialize,
) -> Result<T, Error> {
    json(&checked("DELETE", path, Some(encode(data)?), None).await?).await
}

pub async fn log_in(credentials: &Credentials<'_>) -> Result<(), Error> {
    let response = fetch("POST", "api/login", Some(encode(credentials)?), None).await?;
    match response.status() {
        401 => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct LoginChallenge {
                #[serde(default)]
                totp_required: bool,
            }
            if json::<LoginChallenge>(&response)
                .await
                .is_ok_and(|body| body.totp_required)
            {
                Err(Error::TotpRequired)
            } else {
                Err(Error::Http(401))
            }
        }
        _ => acknowledgement(response).await,
    }
}

pub async fn log_out() -> Result<(), Error> {
    acknowledgement(checked("POST", "api/logout", None, None).await?).await
}

pub(crate) async fn finish_passkey_login(assertion: &impl Serialize) -> Result<(), Error> {
    let response = checked(
        "POST",
        "api/login/passkey/finish",
        Some(encode(assertion)?),
        None,
    )
    .await?;
    acknowledgement(response).await
}

pub async fn change_password(credentials: &NewCredentials<'_>) -> Result<(), Error> {
    let response = checked("PUT", "api/account", Some(encode(credentials)?), None).await?;
    acknowledgement(response).await
}

async fn acknowledgement(response: Response) -> Result<(), Error> {
    if !response.ok() {
        return Err(Error::Http(response.status()));
    }
    // Reject non-API responses (for example, an HTML fallback for the wrong route).
    json::<serde_json::Value>(&response).await?;
    Ok(())
}

enum RequestBody {
    EmptyWithSignal(web_sys::AbortSignal),
    Json(String, Option<web_sys::AbortSignal>, Option<RequestHeader>),
    File(
        web_sys::File,
        web_sys::AbortSignal,
        &'static str,
        Option<RequestHeader>,
    ),
}

enum RequestHeader {
    ArtifactProof(String),
    BackupPassword(BackupPassword),
    ProtocolListenerPreview(String),
    StorageUploadSha256(String),
    WebListenerPreview(String),
}

fn encode(value: &impl Serialize) -> Result<RequestBody, Error> {
    serde_json::to_string(value)
        .map(|value| RequestBody::Json(value, None, None))
        .map_err(|_| Error::BadResponse)
}

async fn checked(
    method: &str,
    path: &str,
    body: Option<RequestBody>,
    expected_id: Option<&str>,
) -> Result<Response, Error> {
    let response = fetch(method, path, body, expected_id).await?;
    if response.ok() {
        Ok(response)
    } else {
        Err(Error::Http(response.status()))
    }
}

async fn fetch(
    method: &str,
    path: &str,
    body: Option<RequestBody>,
    expected_id: Option<&str>,
) -> Result<Response, Error> {
    let window = web_sys::window().ok_or(Error::Connection)?;
    let base = window
        .document()
        .ok_or(Error::BadResponse)?
        .base_uri()
        .map_err(|_| Error::BadResponse)?
        .ok_or(Error::BadResponse)?;
    let url = Url::new_with_base(path, &base).map_err(|_| Error::BadResponse)?;
    let origin = window.location().origin().map_err(|_| Error::BadResponse)?;
    if url.origin() != origin || !url.username().is_empty() || !url.password().is_empty() {
        return Err(Error::BadResponse);
    }

    let options = RequestInit::new();
    options.set_method(method);
    options.set_mode(RequestMode::SameOrigin);
    options.set_credentials(RequestCredentials::SameOrigin);
    options.set_redirect(RequestRedirect::Error);
    let (content_type, header) = match body {
        Some(RequestBody::EmptyWithSignal(signal)) => {
            options.set_signal(Some(&signal));
            (None, None)
        }
        Some(RequestBody::Json(value, signal, header)) => {
            options.set_body(&JsValue::from(value));
            options.set_signal(signal.as_ref());
            (Some("application/json"), header)
        }
        Some(RequestBody::File(file, signal, content_type, header)) => {
            options.set_body(&JsValue::from(file));
            options.set_signal(Some(&signal));
            (Some(content_type), header)
        }
        None => (None, None),
    };
    let request =
        Request::new_with_str_and_init(&url.href(), &options).map_err(|_| Error::BadResponse)?;
    let headers = request.headers();
    headers
        .set("X-Gately-Page", "1")
        .map_err(|_| Error::BadResponse)?;
    headers
        .set("Accept", "application/json")
        .map_err(|_| Error::BadResponse)?;
    if let Some(content_type) = content_type {
        headers
            .set("Content-Type", content_type)
            .map_err(|_| Error::BadResponse)?;
    }
    if let Some(id) = expected_id {
        headers
            .set("If-Match", &format!("\"{id}\""))
            .map_err(|_| Error::BadResponse)?;
    }
    if let Some(header) = header {
        if matches!(
            header,
            RequestHeader::ProtocolListenerPreview(_) | RequestHeader::WebListenerPreview(_)
        ) {
            headers
                .set("x-gately-confirm", "1")
                .map_err(|_| Error::BadResponse)?;
        }
        let (name, value) = match header {
            RequestHeader::ArtifactProof(value) => (ARTIFACT_PROOF, value),
            RequestHeader::BackupPassword(BackupPassword(value)) => (BACKUP_PASSWORD, value),
            RequestHeader::ProtocolListenerPreview(value) => (PROTOCOL_LISTENER_PREVIEW, value),
            RequestHeader::StorageUploadSha256(value) => ("X-FerrumGate-Content-SHA256", value),
            RequestHeader::WebListenerPreview(value) => (WEB_LISTENER_PREVIEW, value),
        };
        headers.set(name, &value).map_err(|_| Error::BadResponse)?;
    }
    JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| Error::Connection)?
        .dyn_into()
        .map_err(|_| Error::BadResponse)
}

async fn json<T: DeserializeOwned>(response: &Response) -> Result<T, Error> {
    let mime = response.headers().get("Content-Type").ok().flatten();
    if !mime.as_deref().is_some_and(|mime| {
        mime.split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return Err(Error::BadResponse);
    }
    let body = JsFuture::from(response.text().map_err(|_| Error::BadResponse)?)
        .await
        .map_err(|_| Error::Connection)?
        .as_string()
        .ok_or(Error::BadResponse)?;
    serde_json::from_str(&body).map_err(|_| Error::BadResponse)
}

#[cfg(test)]
mod tests {
    use super::{
        BackupPassword, check_webdav_download_range, check_webdav_download_revision,
        webdav_download_length,
    };

    #[test]
    fn webdav_range_revision_does_not_silently_downgrade() {
        let first = "af".repeat(32);
        let other = "0b".repeat(32);
        assert_eq!(
            check_webdav_download_revision(true, None, None).unwrap(),
            None
        );
        assert_eq!(
            check_webdav_download_revision(true, None, Some(first.clone())).unwrap(),
            Some(first.clone())
        );
        assert_eq!(
            check_webdav_download_revision(true, Some(&first), Some(first.clone())).unwrap(),
            Some(first.clone())
        );
        assert!(check_webdav_download_revision(true, Some(&first), None).is_err());
        assert!(check_webdav_download_revision(true, Some(&first), Some(other)).is_err());
        for invalid in [
            first.to_uppercase(),
            first[..63].to_owned(),
            format!("{first}, {first}"),
        ] {
            assert!(check_webdav_download_revision(true, None, Some(invalid)).is_err());
        }
        assert!(check_webdav_download_revision(false, None, Some(first)).is_err());
    }

    #[test]
    fn webdav_range_response_must_echo_the_exact_requested_extent_and_total() {
        let expected = Some("bytes 4-7/120");
        assert!(check_webdav_download_range(expected, expected).is_ok());
        for received in [
            None,
            Some("bytes 5-8/120"),
            Some("bytes 4-7/121"),
            Some("bytes 4-7/120, bytes 4-7/120"),
        ] {
            assert!(check_webdav_download_range(expected, received).is_err());
        }
        assert!(check_webdav_download_range(None, Some("bytes 0-0/1")).is_err());
        assert!(check_webdav_download_range(None, None).is_ok());
    }

    #[test]
    fn webdav_download_requires_a_bounded_matching_octet_stream() {
        let octets = Some("application/octet-stream");
        let length =
            |content, expected| webdav_download_length(200, octets, None, content, expected);
        assert_eq!(length(Some("0"), Some(0)).unwrap(), 0);
        assert_eq!(length(Some("1048576"), None).unwrap(), 1_048_576);
        for bad_length in [None, Some("+1"), Some("1, 2"), Some("1048577")] {
            assert!(length(bad_length, None).is_err());
        }
        assert!(length(Some("12"), Some(13)).is_err());
        assert!(webdav_download_length(206, octets, None, Some("12"), None).is_err());
        assert!(webdav_download_length(200, None, None, Some("12"), None).is_err());
        assert!(webdav_download_length(200, octets, Some("gzip"), Some("12"), None).is_err());
    }

    #[test]
    fn backup_password_preserves_utf8_header_bytes_without_trimming() {
        let fixture = "合成口令 with\tspaces";
        let value = BackupPassword::from_input(fixture).unwrap();
        let wire: Vec<u8> = value.0.chars().map(|character| character as u8).collect();
        assert_eq!(wire, fixture.as_bytes());
        assert!(BackupPassword::from_input(&"a".repeat(512)).is_some());
        for value in ["", " leading", "trailing\t", "new\nline", "null\0byte"] {
            assert!(BackupPassword::from_input(value).is_none());
        }
        assert!(BackupPassword::from_input(&"界".repeat(171)).is_none());
    }
}
