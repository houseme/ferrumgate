use std::{collections::BTreeMap, fs::DirBuilder, path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use fg_auth::{AccountManager, MAX_SESSION_HOURS, third_login::ThirdLoginConfig};
use fg_config::{
    ConfigStore, Loaded,
    confirm::{GuardedRollback, valid_guarded_id},
};
use fg_core::{
    registry::{CATALOG, Registry},
    settings::{Effect, Settings, ThirdLoginSettings, management_bind_address},
};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use tokio::sync::{Semaphore, watch};
use url::Url;

use crate::{
    ApiError, ApiRouter, RouteModels, SECRET_MASK,
    access::listener::TcpAcceptedAt,
    confirm::{ACTIVE_ROLLBACK_PREFIX, CONFIRM_HEADER, forwarded_request, writable_session},
    http::{JsonBody, confirmation_origin_matches, invalid_json, run_blocking, single_header},
    item_json, keep_secret,
    login::{COOKIE_NAME, cookie},
};

const FILE: &str = "ferrumgate";
const PATH: &str = "/api/system/settings";
const VIEW_ONLY: &[&str] = &[
    "sessionHours",
    "restartRequired",
    "gatewayAvailable",
    "modules",
    "effects",
];

/// Owns the desired settings snapshot for one management service.
pub struct SettingsState {
    store: Arc<ConfigStore>,
    registry: Registry,
    started: Arc<Settings>,
    current: watch::Sender<Arc<Settings>>,
    third_login: watch::Sender<Arc<ThirdLoginSettings>>,
    origin: Option<Url>,
    guarded_http_listener: bool,
    writer: Arc<Semaphore>,
    modules: Arc<Vec<ModuleOption>>,
    effects: Arc<BTreeMap<String, Effect>>,
}

impl SettingsState {
    /// Opens settings after the startup migrations have run.
    pub fn open(store: Arc<ConfigStore>, registry: Registry) -> Result<Self> {
        Self::open_with_origin(store, registry, None)
    }

    pub fn open_with_origin(
        store: Arc<ConfigStore>,
        registry: Registry,
        origin: Option<Url>,
    ) -> Result<Self> {
        let raw = store.load_raw(FILE)?;
        let mut settings: Settings = match &raw {
            Some(raw) => serde_json::from_slice(raw).map_err(|error| {
                anyhow::anyhow!(
                    "parse configuration {FILE} at line {}, column {}",
                    error.line(),
                    error.column()
                )
            })?,
            None => Settings::default(),
        };
        ensure!(
            settings.legacy_api_token.is_empty(),
            "legacy API token must be migrated before loading settings"
        );
        let has_third_login = settings.third_login != ThirdLoginSettings::default()
            || raw.as_ref().is_some_and(|raw| {
                serde_json::from_slice::<ThirdLoginPresence>(raw).is_ok_and(|fields| fields.present)
            });
        if !has_third_login
            && let Loaded::Found(legacy) = store.load::<ThirdLoginConfig>("third-login")?
        {
            settings.third_login = legacy.into_settings(
                origin
                    .as_ref()
                    .context("third-party login requires --admin-origin")?,
            );
        }
        settings.normalize();
        settings.validate(&registry).map_err(|errors| {
            let details = errors
                .into_iter()
                .map(|error| format!("{}: {}", error.field, error.message))
                .collect::<Vec<_>>();
            anyhow::anyhow!("invalid global settings: {}", details.join(", "))
        })?;
        ensure!(
            matches_origin(&settings.third_login, origin.as_ref()),
            "thirdLogin.callbackBase must match --admin-origin"
        );
        let modules = CATALOG
            .iter()
            .filter(|module| !registry.absent().any(|absent| absent.id == module.id))
            .map(|module| ModuleOption {
                id: module.id.to_owned(),
                title: module.title.en.to_owned(),
                requires: registry.requires(module.id).map(str::to_owned).collect(),
            })
            .collect();
        let started = Arc::new(settings);
        Ok(Self {
            store,
            registry,
            third_login: watch::Sender::new(Arc::new(started.third_login.clone())),
            current: watch::Sender::new(started.clone()),
            started,
            origin,
            guarded_http_listener: false,
            writer: Arc::new(Semaphore::new(1)),
            modules: Arc::new(modules),
            effects: Arc::new(
                Settings::effects()
                    .map(|(field, effect)| (field.into(), effect))
                    .collect(),
            ),
        })
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<Settings>> {
        self.current.subscribe()
    }

    /// Enables listener staging when the daemon can re-execute itself and
    /// actually uses the on-disk listener setting on restart.
    pub fn with_guarded_http_listener(mut self, enabled: bool) -> Self {
        self.guarded_http_listener = enabled;
        self
    }

    pub fn subscribe_third_login(&self) -> watch::Receiver<Arc<ThirdLoginSettings>> {
        self.third_login.subscribe()
    }

    pub fn snapshot(&self) -> Arc<Settings> {
        self.current.borrow().clone()
    }

    pub fn directory(&self) -> &Path {
        self.store.dir()
    }

    fn view(&self, current: &Settings, accounts: &AccountManager) -> SettingsView {
        let mut settings = current.clone();
        for provider in &mut settings.third_login.providers {
            if !provider.client_secret.is_empty() {
                provider.client_secret = SECRET_MASK.into();
            }
            if Url::parse(&provider.proxy)
                .is_ok_and(|url| !url.username().is_empty() || url.password().is_some())
            {
                provider.proxy = SECRET_MASK.into();
            }
        }
        SettingsView {
            restart_required: current.changed_with_effect(&self.started, Effect::NeedsRestart),
            settings,
            session_hours: accounts.session_hours(),
            gateway_available: false,
            modules: self.modules.clone(),
            effects: self.effects.clone(),
        }
    }

    fn direct_confirmation_session(
        &self,
        accepted: Option<Extension<TcpAcceptedAt>>,
        source: Option<Extension<fg_net::ClientAddr>>,
        uri: &Uri,
        headers: &HeaderMap,
        accounts: &AccountManager,
    ) -> bool {
        self.origin.is_none()
            && accepted.is_some_and(|Extension(accepted)| {
                confirmation_origin_matches(headers, uri, accepted.listener())
            })
            && !forwarded_request(headers, source.map(|Extension(source)| source))
            && !headers.contains_key(header::AUTHORIZATION)
            && cookie(headers, COOKIE_NAME)
                .is_some_and(|session| writable_session(accounts, session))
    }

    fn rollback_guarded_settings(
        &self,
        expected_id: Option<&str>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        let outcome = self
            .store
            .rollback_settings_wait_restart(expected_id, |original| {
                // Restore only the fields eligible for guarded staging.
                let mut restored: Settings = match original {
                    Some(contents) => serde_json::from_str(contents)?,
                    None => Settings::default(),
                };
                restored.normalize();
                let mut current = self.snapshot().as_ref().clone();
                current.disabled_modules = restored.disabled_modules;
                current.listen = restored.listen;
                self.current.send_replace(Arc::new(current));
                Ok(())
            })
            .map_err(|_| ApiError::internal())?;
        match outcome {
            GuardedRollback::None => Ok(Json(serde_json::json!({"result":"none"}))),
            GuardedRollback::Restored => Ok(Json(serde_json::json!({"result":"rolledBack"}))),
            GuardedRollback::Conflict => Err(ApiError::new(
                StatusCode::CONFLICT,
                "only an unchanged guarded settings save awaiting restart can be rolled back",
            )),
        }
    }

    fn check_guarded_http_listener(old: &Settings, next: &Settings) -> Result<(), ApiError> {
        let valid =
            |address: &std::net::SocketAddr| address.ip().is_loopback() && address.port() != 0;
        let current = management_bind_address(&old.listen).ok().filter(valid);
        let candidate = management_bind_address(&next.listen).ok().filter(valid);
        let (Some(current), Some(candidate)) = (current, candidate) else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "save confirmation requires fixed loopback HTTP listeners",
            ));
        };
        if current == candidate {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "save confirmation requires a different listener address",
            ));
        }
        fg_net::bind::bind_tcp_candidate(candidate)
            .map(drop)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "candidate management listener cannot currently bind",
                )
            })
    }

    fn save(
        &self,
        mut next: Settings,
        session_hours: u64,
        accounts: &AccountManager,
        guarded: bool,
    ) -> Response {
        if session_hours > MAX_SESSION_HOURS && session_hours != accounts.session_hours() {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "sessionHours must be zero or between 1 and 8760",
            )
            .into_response();
        }
        let old = self.snapshot();
        next.legacy_api_token.clear();
        next.ui_language.clone_from(&old.ui_language);
        self.registry
            .keep_absent_disabled(&old.disabled_modules, &mut next.disabled_modules);
        next.normalize();
        for provider in &mut next.third_login.providers {
            let previous = old
                .third_login
                .providers
                .iter()
                .find(|previous| previous.key == provider.key);
            let credential_owner = previous.filter(|previous| {
                previous.kind == provider.kind
                    && previous.client_id == provider.client_id
                    && (provider.kind != "oidc" || previous.issuer == provider.issuer)
            });
            keep_secret(
                credential_owner.map_or("", |previous| &previous.client_secret),
                &mut provider.client_secret,
            );
            if provider.proxy == SECRET_MASK {
                provider.proxy =
                    previous.map_or_else(String::new, |previous| previous.proxy.clone());
            }
        }
        if let Err(errors) = next.validate(&self.registry) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid global settings", "fields": errors })),
            )
                .into_response();
        }
        if !matches_origin(&next.third_login, self.origin.as_ref()) {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "thirdLogin.callbackBase must match --admin-origin",
            )
            .into_response();
        }
        let changed = next != *old;
        let guarded_timeout = if guarded {
            let mut comparable = old.as_ref().clone();
            let listener_changed = next.listen != old.listen;
            if listener_changed {
                comparable.listen.clone_from(&next.listen);
            } else {
                comparable
                    .disabled_modules
                    .clone_from(&next.disabled_modules);
            }
            if comparable != next
                || (session_hours != 0 && session_hours != accounts.session_hours())
            {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "save confirmation supports a listener-only or disabledModules-only change",
                )
                .into_response();
            }
            let Some(timeout) = old.confirm_timeout() else {
                return ApiError::new(StatusCode::BAD_REQUEST, "save confirmation is disabled")
                    .into_response();
            };
            if listener_changed && !self.guarded_http_listener {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "guarded HTTP listener staging is unavailable for this launch",
                )
                .into_response();
            }
            // The rollback archive must describe the running access posture
            // and startup inputs, even for a module-only candidate.
            if changed
                && (old.changed_with_effect(&self.started, Effect::NeedsRestart)
                    || old.changed_with_effect(&self.started, Effect::NeedsConfirm)
                    || old.upstream_ca_file != self.started.upstream_ca_file
                    || old.shutdown_timeout_ms != self.started.shutdown_timeout_ms)
            {
                return ApiError::new(
                    StatusCode::CONFLICT,
                    "apply or undo the previously saved management access or restart settings first",
                )
                .into_response();
            }
            if listener_changed && let Err(error) = Self::check_guarded_http_listener(&old, &next) {
                return error.into_response();
            }
            Some(timeout)
        } else {
            None
        };
        if !next.disable_log_persist
            && !next.log_dir.is_empty()
            && (next.log_dir != old.log_dir || old.disable_log_persist)
            && check_log_directory(Path::new(&next.log_dir), self.store.dir()).is_err()
        {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "logDir must be writable and separate from static roots and the configuration directory",
            )
            .into_response();
        }
        let next = if changed {
            let Ok(mut bytes) = serde_json::to_vec_pretty(&next) else {
                return ApiError::internal().into_response();
            };
            bytes.push(b'\n');
            let saved = if let Some(timeout) = guarded_timeout {
                let Ok(expected) = self.store.load_raw(FILE) else {
                    return ApiError::internal().into_response();
                };
                let mut persisted: Settings = match expected.as_deref() {
                    Some(raw) => match serde_json::from_slice(raw) {
                        Ok(value) => value,
                        Err(_) => return settings_conflict(),
                    },
                    None => Settings::default(),
                };
                persisted.normalize();
                if persisted != *old {
                    return settings_conflict();
                }
                match self
                    .store
                    .save_settings_wait_restart(expected.as_deref(), &bytes, timeout)
                {
                    Ok(Some(saved)) => Ok(saved),
                    Ok(None) => return settings_conflict(),
                    Err(error) => Err(error),
                }
            } else {
                self.store.write_raw(FILE, &bytes)
            };
            let next = Arc::new(next);
            // A directory sync error can occur after the new file becomes visible.
            if saved.is_ok() || self.store.load_raw(FILE).ok().flatten().as_deref() == Some(&bytes)
            {
                if next.third_login != old.third_login {
                    self.third_login
                        .send_replace(Arc::new(next.third_login.clone()));
                }
                self.current.send_replace(next.clone());
            }
            if saved.is_err() {
                return ApiError::internal().into_response();
            }
            next
        } else {
            old
        };
        let change_hours = session_hours != 0 && session_hours != accounts.session_hours();
        if change_hours && accounts.set_session_hours(session_hours).is_err() {
            let message = if changed {
                "global settings saved; sessionHours update failed"
            } else {
                "sessionHours update failed"
            };
            return ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message).into_response();
        }
        if changed || change_hours {
            tracing::info!(target: "fg_core::settings", "global settings updated");
        }
        Json(self.view(&next, accounts)).into_response()
    }
}

fn settings_conflict() -> Response {
    ApiError::new(
        StatusCode::CONFLICT,
        "settings changed or confirmation is already pending",
    )
    .into_response()
}

#[derive(Deserialize)]
struct ThirdLoginPresence {
    #[serde(default, rename = "thirdLogin", deserialize_with = "present")]
    present: bool,
}

fn present<'de, D: Deserializer<'de>>(value: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(value).map(|_| true)
}

fn matches_origin(settings: &ThirdLoginSettings, origin: Option<&Url>) -> bool {
    !settings.enable
        || origin.is_none_or(|origin| {
            Url::parse(&settings.callback_base).is_ok_and(|base| base == *origin)
        })
}

impl ApiRouter {
    pub fn with_settings(
        self,
        state: Arc<SettingsState>,
        accounts: Arc<AccountManager>,
        on_guarded_restart: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let get = state.clone();
        let get_accounts = accounts.clone();
        let put = state.clone();
        let rollback = state.clone();
        let rollback_accounts = accounts.clone();
        self.modeled_route(
            Method::GET,
            PATH,
            "Get global settings",
            RouteModels::default().response::<SettingsView>(),
            move || async move {
                let settings = get.snapshot();
                Json(get.view(&settings, &get_accounts))
            },
        )
        .modeled_route(
            Method::PUT,
            PATH,
            "Save global settings",
            RouteModels::default()
                .request::<Settings>()
                .ignored_request_fields(VIEW_ONLY)
                .response::<SettingsView>(),
            move |accepted: Option<Extension<TcpAcceptedAt>>,
                  source: Option<Extension<fg_net::ClientAddr>>,
                  uri: Uri,
                  headers: HeaderMap,
                  JsonBody(bytes): JsonBody| async move {
                let mut flags = headers.get_all(CONFIRM_HEADER).iter();
                let guarded = match (flags.next(), flags.next()) {
                    (None, None) => false,
                    (Some(flag), None) if flag == "0" => false,
                    (Some(flag), None) if flag == "1" => true,
                    _ => {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid save confirmation header",
                        ));
                    }
                };
                let writer = put.writer.clone();
                run_blocking(
                    &writer,
                    ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "global settings writes are busy",
                    ),
                    move || {
                        if guarded
                            && !put.direct_confirmation_session(
                                accepted, source, &uri, &headers, &accounts,
                            )
                        {
                            return ApiError::new(
                                StatusCode::FORBIDDEN,
                                "direct administrator session required for save confirmation",
                            )
                            .into_response();
                        }
                        let Ok(input) = item_json::decode(&bytes, VIEW_ONLY) else {
                            return invalid_json().into_response();
                        };
                        let Ok(session) = serde_json::from_slice::<SessionUpdate>(&bytes) else {
                            return invalid_json().into_response();
                        };
                        put.save(input, session.session_hours, &accounts, guarded)
                    },
                )
                .await
            },
        )
        .route(
            Method::POST,
            "/api/system/confirm/rollback",
            "Roll back a guarded settings save",
            move |accepted: Option<Extension<TcpAcceptedAt>>,
                  source: Option<Extension<fg_net::ClientAddr>>,
                  uri: Uri,
                  headers: HeaderMap| async move {
                let writer = rollback.writer.clone();
                run_blocking(
                    &writer,
                    ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "global settings writes are busy",
                    ),
                    move || {
                        if !rollback.direct_confirmation_session(
                            accepted,
                            source,
                            &uri,
                            &headers,
                            &rollback_accounts,
                        ) {
                            return Err(ApiError::new(
                                StatusCode::FORBIDDEN,
                                "direct administrator session required for save cancellation",
                            ));
                        }
                        let expected_id = single_header(&headers, header::IF_MATCH)
                            .map(|header| {
                                header
                                    .and_then(|tag| tag.strip_prefix('"'))
                                    .and_then(|tag| tag.strip_suffix('"'))
                                    .filter(|id| {
                                        valid_guarded_id(
                                            id.strip_prefix(ACTIVE_ROLLBACK_PREFIX).unwrap_or(id),
                                        )
                                    })
                                    .ok_or_else(|| {
                                        ApiError::new(
                                            StatusCode::BAD_REQUEST,
                                            "invalid save cancellation version",
                                        )
                                    })
                            })
                            .transpose()?;
                        if let Some(id) =
                            expected_id.and_then(|id| id.strip_prefix(ACTIVE_ROLLBACK_PREFIX))
                        {
                            if let Some(restart) = on_guarded_restart
                                && rollback
                                    .store
                                    .schedule_active_guarded_rollback(id)
                                    .map_err(|_| ApiError::internal())?
                            {
                                restart();
                                return Ok(Json(serde_json::json!({"result":"restartScheduled"})));
                            }
                            return Err(ApiError::new(
                                StatusCode::CONFLICT,
                                "no matching active guarded settings save",
                            ));
                        }
                        rollback.rollback_guarded_settings(expected_id)
                    },
                )
                .await?
            },
        )
        .modeled_route(
            Method::GET,
            "/api/system/settings/secrets",
            "Get third-party login client secrets",
            RouteModels::default().response::<BTreeMap<String, String>>(),
            move || async move {
                let settings = state.snapshot();
                Json(
                    settings
                        .third_login
                        .providers
                        .iter()
                        .map(|provider| (provider.key.clone(), provider.client_secret.clone()))
                        .collect::<BTreeMap<_, _>>(),
                )
            },
        )
    }
}

#[derive(Deserialize)]
struct SessionUpdate {
    #[serde(default, rename = "sessionHours")]
    session_hours: u64,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SettingsView {
    #[serde(flatten)]
    settings: Settings,
    session_hours: u64,
    restart_required: bool,
    gateway_available: bool,
    modules: Arc<Vec<ModuleOption>>,
    effects: Arc<BTreeMap<String, Effect>>,
}

#[derive(Serialize, JsonSchema)]
struct ModuleOption {
    id: String,
    title: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    requires: Vec<String>,
}

fn check_log_directory(directory: &Path, config: &Path) -> Result<()> {
    fg_core::fsperm::check_log_directory(directory)?;
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)?;
    ensure!(
        std::fs::symlink_metadata(directory)?.is_dir(),
        "expected a regular log directory"
    );
    let directory = directory.canonicalize()?;
    ensure!(
        directory != config && directory.parent().is_some(),
        "invalid log directory"
    );
    tempfile::NamedTempFile::new_in(directory)?
        .close()
        .context("remove log directory write probe")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Principal;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, body::Bytes, client::conn::http1};
    use hyper_util::rt::TokioIo;
    use serde_json::json;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn invalid_confirm_headers_bypass_busy_settings_writer() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let (accounts, _) = AccountManager::open(store.clone(), None)?;
        let settings = Arc::new(SettingsState::open(store.clone(), Registry::new(&[]))?);
        let router = ApiRouter::new(|_| Some(Principal::Session { read_only: false }))
            .with_settings(settings.clone(), Arc::new(accounts), None)
            .finish()
            .router;
        let _permit = settings.writer.try_acquire()?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let (mut client, connection) =
            http1::handshake(TokioIo::new(TcpStream::connect(address).await?)).await?;
        tokio::spawn(connection);

        let invalid = "invalid save confirmation header";
        for (flags, status, error) in [
            (&["1", "0"][..], StatusCode::BAD_REQUEST, invalid),
            (&["fixture"][..], StatusCode::BAD_REQUEST, invalid),
            (
                &["1"][..],
                StatusCode::SERVICE_UNAVAILABLE,
                "global settings writes are busy",
            ),
        ] {
            let mut request = Request::put(PATH)
                .header(header::HOST, address.to_string())
                .header(header::ORIGIN, format!("http://{address}"))
                .header(header::CONTENT_TYPE, "application/json");
            for flag in flags {
                request = request.header(CONFIRM_HEADER, *flag);
            }
            let response = client
                .send_request(request.body(Full::new(Bytes::from_static(b"{}")))?)
                .await?;
            let actual = response.status();
            let body = response.into_body().collect().await?.to_bytes();
            assert_eq!(actual, status, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body)?,
                json!({"error": error})
            );
        }
        server.abort();
        assert!(store.load_raw(FILE)?.is_none());
        assert!(store.pending_generation()?.is_none());
        Ok(())
    }
}
