use serde::{Deserialize, Serialize, de::DeserializeOwned};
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
    pub uptime_seconds: u64,
    pub proc_rss_bytes: Option<u64>,
    pub os: String,
    pub arch: String,
    pub timezone: String,
    pub modules: Vec<Module>,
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

pub(crate) async fn get_with_header<T: DeserializeOwned>(
    path: &str,
    name: &str,
) -> Result<(T, Option<String>), Error> {
    let response = checked("GET", path, None, None).await?;
    let value = response
        .headers()
        .get(name)
        .map_err(|_| Error::BadResponse)?;
    Ok((json(&response).await?, value))
}

pub(crate) async fn post_if_match<T: DeserializeOwned>(path: &str, id: &str) -> Result<T, Error> {
    json(&checked("POST", path, None, Some(id)).await?).await
}

pub(crate) async fn post_without_body<T: DeserializeOwned>(path: &str) -> Result<T, Error> {
    json(&checked("POST", path, None, None).await?).await
}

pub(crate) async fn post<T: DeserializeOwned>(
    path: &str,
    data: &impl Serialize,
) -> Result<T, Error> {
    json(&checked("POST", path, Some(encode(data)?), None).await?).await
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

fn encode(value: &impl Serialize) -> Result<String, Error> {
    serde_json::to_string(value).map_err(|_| Error::BadResponse)
}

async fn checked(
    method: &str,
    path: &str,
    body: Option<String>,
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
    body: Option<String>,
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
    let body = body.map(JsValue::from);
    if let Some(value) = &body {
        options.set_body(value);
    }
    let request =
        Request::new_with_str_and_init(&url.href(), &options).map_err(|_| Error::BadResponse)?;
    let headers = request.headers();
    headers
        .set("X-Gately-Page", "1")
        .map_err(|_| Error::BadResponse)?;
    headers
        .set("Accept", "application/json")
        .map_err(|_| Error::BadResponse)?;
    if body.is_some() {
        headers
            .set("Content-Type", "application/json")
            .map_err(|_| Error::BadResponse)?;
    }
    if let Some(id) = expected_id {
        headers
            .set("If-Match", &format!("\"{id}\""))
            .map_err(|_| Error::BadResponse)?;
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
