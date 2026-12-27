mod api;
mod audit_view;
mod access_view;
mod oauth_settings;
use oauth_settings::OAuthSettings;
mod backup_view;
mod cert_view;
mod changeset_view;
mod confirm_view;
mod cron_view;
mod ddns_view;
mod diagnostics_view;
mod docker_view;
mod file_services_view;
mod filebrowser_view;
mod forward_view;
mod history_view;
mod list;
mod listen_preview_view;
mod log_sources_view;
mod mesh_view;
mod mounts_view;
mod nettools_view;
mod notify_view;
mod onboarding_view;
mod openapi_view;
mod passkeys_view;
mod perf_view;
mod protocol_view;
mod public_address_view;
mod readonly_accounts_view;
mod runtime_settings_view;
mod security_view;
mod shared_users_view;
mod storage_view;
mod stun_view;
mod system_view;
mod tokens_view;
mod tunnel_status_view;
mod two_factor_view;
mod update_state_view;
mod web_view;
mod webauthn;
mod webterminal_view;
mod wol_view;

use leptos::{html, prelude::*};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

use api::{Credentials, Error, ModuleStatus, NewCredentials, Role, Session, Status};

const LANGUAGE_KEY: &str = "ferrumgate-ui-navigation-language";

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum UiLanguage {
    #[default]
    Chinese,
    English,
}

impl UiLanguage {
    fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "en" => Some(Self::English),
            "zh-CN" => Some(Self::Chinese),
            _ => None,
        }
    }

    fn preferred(saved: Option<&str>, document: Option<&str>) -> Self {
        saved
            .and_then(Self::from_tag)
            .or_else(|| document.and_then(Self::from_tag))
            .unwrap_or_default()
    }

    fn tag(self) -> &'static str {
        self.text("zh-CN", "en")
    }

    fn text(self, chinese: &'static str, english: &'static str) -> &'static str {
        match self {
            Self::Chinese => chinese,
            Self::English => english,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LocalizedText(pub(crate) &'static str, pub(crate) &'static str);

impl LocalizedText {
    fn in_language(self, language: UiLanguage) -> &'static str {
        language.text(self.0, self.1)
    }
}

impl From<&Error> for LocalizedText {
    fn from(error: &Error) -> Self {
        let english = match error {
            Error::Connection => "Unable to connect to the management service. Try again.",
            Error::BadResponse => "The management service returned an unrecognized response.",
            Error::Http(401) => "The username or password is incorrect.",
            Error::Http(403) => "You don't have permission for this request.",
            Error::Http(429) => "Too many requests. Try again shortly.",
            Error::TotpRequired => {
                "Enter your password and the six-digit code from your authenticator."
            }
            Error::Http(_) => "The management service couldn't complete the request. Try again.",
        };
        Self(error.notice(), english)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Route {
    #[default]
    Overview,
    Ddns,
    Web,
    Certificates,
    Forward,
    Protocol,
    Performance,
    Docker,
    FileBrowser,
    FileServices,
    Mounts,
    Cron,
    Notify,
    WebTerminal,
    Wol,
    Stun,
    Mesh,
    Tunnels,
    System,
    Backup,
    ApiDocs,
    ApiTokens,
    History,
    Audit,
    AccessControl,
}

impl Route {
    const ALL: [Self; 25] = [
        Self::Overview,
        Self::Ddns,
        Self::Web,
        Self::Certificates,
        Self::Forward,
        Self::Protocol,
        Self::Performance,
        Self::Docker,
        Self::FileBrowser,
        Self::FileServices,
        Self::Mounts,
        Self::Cron,
        Self::Notify,
        Self::WebTerminal,
        Self::Wol,
        Self::Stun,
        Self::Mesh,
        Self::Tunnels,
        Self::System,
        Self::Backup,
        Self::ApiDocs,
        Self::ApiTokens,
        Self::History,
        Self::Audit,
        Self::AccessControl,
    ];

    fn path(self) -> &'static str {
        match self {
            Self::Overview => "#/overview",
            Self::Ddns => "#/ddns",
            Self::Web => "#/web",
            Self::Certificates => "#/certificates",
            Self::Forward => "#/forward",
            Self::Protocol => "#/protocol-routing",
            Self::Performance => "#/performance",
            Self::Docker => "#/docker",
            Self::FileBrowser => "#/filebrowser",
            Self::FileServices => "#/file-services",
            Self::Mounts => "#/mounts",
            Self::Cron => "#/cron",
            Self::Notify => "#/notify",
            Self::WebTerminal => "#/webterminal",
            Self::Wol => "#/wol",
            Self::Stun => "#/stun",
            Self::Mesh => "#/mesh",
            Self::Tunnels => "#/tunnels",
            Self::System => "#/system",
            Self::Backup => "#/backup",
            Self::ApiDocs => "#/api-docs",
            Self::ApiTokens => "#/api-tokens",
            Self::History => "#/history",
            Self::Audit => "#/audit",
            Self::AccessControl => "#/access-control",
        }
    }

    fn label(self, language: UiLanguage) -> &'static str {
        let (chinese, english) = match self {
            Self::Overview => ("总览", "Overview"),
            Self::Ddns => ("动态域名", "Dynamic DNS"),
            Self::Web => ("Web 服务", "Web services"),
            Self::Certificates => ("SSL 证书", "TLS certificates"),
            Self::Forward => ("端口转发", "Port forwarding"),
            Self::Protocol => ("协议分流", "Protocol routing"),
            Self::Performance => ("站点性能", "Site performance"),
            Self::Docker => ("Docker", "Docker"),
            Self::FileBrowser => ("File Browser", "File Browser"),
            Self::FileServices => ("文件服务", "File services"),
            Self::Mounts => ("存储挂载", "Storage mounts"),
            Self::Cron => ("计划任务", "Scheduled tasks"),
            Self::Notify => ("通知历史", "Notification history"),
            Self::WebTerminal => ("Web 终端配置", "Web Terminal configuration"),
            Self::Wol => ("网络唤醒", "Wake on LAN"),
            Self::Stun => ("STUN 状态", "STUN status"),
            Self::Mesh => ("组网状态", "Mesh status"),
            Self::Tunnels => ("隧道状态", "Tunnel status"),
            Self::System => ("系统", "System"),
            Self::Backup => ("备份", "Backups"),
            Self::ApiDocs => ("API 文档", "API documentation"),
            Self::ApiTokens => ("API 令牌", "API tokens"),
            Self::History => ("配置历史", "Configuration history"),
            Self::Audit => ("操作审计", "Audit log"),
            Self::AccessControl => ("访问控制", "Access control"),
        };
        language.text(chinese, english)
    }

    fn requires_admin(self) -> bool {
        matches!(self, Self::Audit | Self::History | Self::ApiTokens)
    }

    fn parse(hash: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|route| route.path() == hash)
    }
}

#[derive(Clone)]
enum Screen {
    Loading,
    SignIn,
    ChangePassword(Session),
    Overview(Session, Status),
    Unavailable,
}

impl Screen {
    fn allowed_page(&self, page: Route) -> Route {
        if let Self::Overview(session, _) = self
            && page.requires_admin()
            && session.role != Role::Admin
        {
            return Route::Overview;
        }
        page
    }

    fn route(&self, page: Route) -> &'static str {
        match self {
            Self::SignIn => "#/login",
            Self::ChangePassword(_) => "#/account/password",
            Self::Overview(..) => page.path(),
            _ => "",
        }
    }
}

#[derive(Clone, Copy)]
struct AppState {
    screen: RwSignal<Screen>,
    busy: RwSignal<bool>,
    notice: RwSignal<Option<LocalizedText>>,
    totp: RwSignal<bool>,
    route: RwSignal<Route>,
    language: RwSignal<UiLanguage>,
    module_query: RwSignal<String>,
    module_page: RwSignal<usize>,
}

impl AppState {
    fn text(self, chinese: &'static str, english: &'static str) -> &'static str {
        self.language.get().text(chinese, english)
    }

    fn transition(self, screen: Screen) {
        let previous = self.route.get_untracked();
        let page = screen.allowed_page(previous);
        replace_hash(screen.route(page));
        batch(move || {
            if page != previous {
                self.route.set(page);
            }
            if matches!(screen, Screen::SignIn | Screen::ChangePassword(_)) {
                self.module_query.set(String::new());
                self.module_page.set(1);
            }
            self.screen.set(screen);
        });
    }

    fn location_changed(self) {
        let selected = Route::parse(&location_hash());
        self.screen.with_untracked(|screen| {
            let previous = self.route.get_untracked();
            let page = screen.allowed_page(selected.unwrap_or(previous));
            if previous != page {
                self.route.set(page);
            }
            replace_hash(screen.route(page));
        });
    }

    fn begin(self) -> bool {
        if self.busy.get_untracked() {
            return false;
        }
        self.busy.set(true);
        self.notice.set(None);
        true
    }

    async fn load_session(self) {
        let screen = match api::session().await {
            Ok(session) if session.requires_password_change() => Screen::ChangePassword(session),
            Ok(session) => match api::status().await {
                Ok(status) => Screen::Overview(session, status),
                Err(Error::Http(401)) => Screen::SignIn,
                Err(error) => {
                    self.notice.set(Some((&error).into()));
                    Screen::Unavailable
                }
            },
            Err(Error::Http(401)) => Screen::SignIn,
            Err(error) => {
                self.notice.set(Some((&error).into()));
                Screen::Unavailable
            }
        };
        self.transition(screen);
    }

    fn refresh(self) {
        if self.begin() {
            spawn_local(async move {
                self.load_session().await;
                self.busy.set(false);
            });
        }
    }

    fn log_out(self) {
        if self.begin() {
            spawn_local(async move {
                match api::log_out().await {
                    Ok(()) | Err(Error::Http(401)) => {
                        self.totp.set(false);
                        self.route.set(Route::Overview);
                        self.transition(Screen::SignIn);
                    }
                    Err(error) => self.notice.set(Some((&error).into())),
                }
                self.busy.set(false);
            });
        }
    }
}

fn location_hash() -> String {
    web_sys::window()
        .and_then(|window| window.location().hash().ok())
        .unwrap_or_default()
}

fn replace_hash(route: &str) {
    if !route.is_empty()
        && location_hash() != route
        && let Some(window) = web_sys::window()
        && let Some(url) = url_with_hash(route)
    {
        let _ = window.location().replace(&url);
    }
}

fn url_with_hash(route: &str) -> Option<String> {
    // Keep the document path and query. The server's <base> is for API URLs.
    let current = web_sys::window()?.location().href().ok()?;
    let url = web_sys::Url::new(&current).ok()?;
    url.set_hash(route);
    Some(url.href())
}

#[component]
fn App() -> impl IntoView {
    let document = web_sys::window().and_then(|window| window.document());
    let document_element = document
        .as_ref()
        .and_then(web_sys::Document::document_element);
    let document_language = document_element
        .as_ref()
        .and_then(|element| element.get_attribute("lang"));
    let saved_language =
        list::local_storage().and_then(|storage| storage.get_item(LANGUAGE_KEY).ok().flatten());
    let app = AppState {
        screen: RwSignal::new(Screen::Loading),
        busy: RwSignal::new(false),
        notice: RwSignal::new(None),
        totp: RwSignal::new(false),
        route: RwSignal::new(Route::parse(&location_hash()).unwrap_or_default()),
        language: RwSignal::new(UiLanguage::preferred(
            saved_language.as_deref(),
            document_language.as_deref(),
        )),
        module_query: RwSignal::new(String::new()),
        module_page: RwSignal::new(1),
    };
    window_event_listener(leptos::ev::hashchange, move |_| app.location_changed());
    Effect::new(move |_| {
        let language = app.language.get();
        if let Some(document) = &document {
            document.set_title(language.text("FerrumGate 管理台", "FerrumGate Management"));
        }
        if let Some(element) = &document_element {
            let _ = element.set_attribute("lang", language.tag());
        }
    });
    app.refresh();

    view! {
        <header class="masthead" lang=move || app.language.get().tag()>
            <span class="wordmark">"FerrumGate"</span>
            <div class="session">
                <label for="navigation-language">{move || app.text("界面语言", "Interface language")}</label>
                <select id="navigation-language" prop:value=move || app.language.get().tag()
                    on:change=move |event| {
                        let Some(language) = UiLanguage::from_tag(&event_target_value(&event)) else {
                            return;
                        };
                        app.language.set(language);
                        if let Some(storage) = list::local_storage() {
                            let _ = storage.set_item(LANGUAGE_KEY, language.tag());
                        }
                    }>
                    <option value="zh-CN" lang="zh-CN">"简体中文"</option>
                    <option value="en" lang="en">"English"</option>
                </select>
                {move || match app.screen.get() {
                    Screen::ChangePassword(session) | Screen::Overview(session, _) => {
                        let role = session.role;
                        view! {
                            <span class="account-name">{session.username}</span>
                            <span class="account-role">{move || app.text(role.label(), match role {
                                Role::Admin => "Administrator",
                                Role::Readonly => "Read only",
                            })}</span>
                            <button type="button" class="quiet" disabled=move || app.busy.get()
                                on:click=move |_| app.log_out()>{move || app.text("退出登录", "Sign out")}</button>
                        }.into_any()
                    }
                    _ => ().into_any()
                }}
            </div>
        </header>
        <div class="layout" lang="zh-CN">
            <div class="notice" role="status" lang=move || app.language.get().tag()>
                {move || app.notice.get().map(|notice| notice.in_language(app.language.get()))}
            </div>
            {move || match app.screen.get() {
                Screen::Loading => view! {
                    <section class="auth-panel" lang=move || app.language.get().tag()>
                        <h1>{move || app.text("连接管理服务", "Connecting to the management service")}</h1>
                    </section>
                }.into_any(),
                Screen::SignIn => view! { <SignIn app/> }.into_any(),
                Screen::ChangePassword(session) => view! {
                    <ChangePassword app username=session.username/>
                }.into_any(),
                Screen::Overview(session, status) => {
                    view! { <Workspace app status administrator={session.role == Role::Admin}/> }.into_any()
                },
                Screen::Unavailable => view! {
                    <section class="auth-panel" lang=move || app.language.get().tag()>
                        <h1>{move || app.text("管理服务暂不可用", "Management service unavailable")}</h1>
                        <button type="button" disabled=move || app.busy.get()
                            on:click=move |_| app.refresh()>{move || app.text("重试", "Retry")}</button>
                    </section>
                }.into_any(),
            }}
        </div>
    }
}

fn take_secret(input: NodeRef<html::Input>) -> Option<String> {
    let field = input.get_untracked()?;
    let value = field.value();
    field.set_value("");
    Some(value)
}

#[component]
fn SignIn(app: AppState) -> impl IntoView {
    let username = NodeRef::<html::Input>::new();
    let password = NodeRef::<html::Input>::new();
    let code = NodeRef::<html::Input>::new();
    let passkey_available = webauthn::available(webauthn::Ceremony::Authentication);
    let sign_in_passkey = move |_| {
        if !app.begin() {
            return;
        }
        app.notice.set(Some(LocalizedText(
            "请完成 Passkey 验证。",
            "Complete passkey verification.",
        )));
        spawn_local(async move {
            match webauthn::sign_in().await {
                Ok(_) => {
                    app.notice.set(None);
                    app.totp.set(false);
                    app.load_session().await;
                }
                Err(message) => app.notice.set(Some(message)),
            }
            app.busy.set(false);
        });
    };
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if !app.begin() {
            return;
        }
        let username = username.get_untracked().map(|field| field.value());
        let password = take_secret(password);
        let code = app
            .totp
            .get_untracked()
            .then(|| take_secret(code))
            .flatten();
        spawn_local(async move {
            if let (Some(username), Some(password)) = (username, password) {
                let result = api::log_in(&Credentials {
                    username: &username,
                    password: &password,
                    code: code.as_deref(),
                })
                .await;
                drop(password);
                drop(code);
                match result {
                    Ok(()) => {
                        app.totp.set(false);
                        app.load_session().await;
                    }
                    Err(error) => {
                        if matches!(error, Error::TotpRequired) {
                            app.totp.set(true);
                        }
                        let notice =
                            if matches!(error, Error::Http(401)) && app.totp.get_untracked() {
                                LocalizedText(
                                    "用户名、密码或验证码不正确。",
                                    "The username, password, or verification code is incorrect.",
                                )
                            } else {
                                (&error).into()
                            };
                        app.notice.set(Some(notice));
                    }
                }
            }
            app.busy.set(false);
        });
    };

    view! {
        <section class="auth-panel" lang=move || app.language.get().tag()>
            <h1>{move || app.text("登录", "Sign in")}</h1>
            <form method="post" on:submit=submit>
                <label for="login-username">{move || app.text("用户名", "Username")}</label>
                <input id="login-username" name="username" autocomplete="username"
                    node_ref=username required disabled=move || app.busy.get()/>
                <label for="login-password">{move || app.text("密码", "Password")}</label>
                <input id="login-password" name="password" type="password" autocomplete="current-password"
                    node_ref=password required disabled=move || app.busy.get()/>
                <Show when=move || app.totp.get()>
                    <label for="login-code">{move || app.text("两步验证码", "Verification code")}</label>
                    <input id="login-code" name="code" type="text" autocomplete="one-time-code"
                        inputmode="numeric" pattern="[0-9]{6}" maxlength="6" node_ref=code required
                        disabled=move || app.busy.get()/>
                </Show>
                <div class="overview-heading">
                    <button type="submit" disabled=move || app.busy.get()>
                        {move || if app.busy.get() { app.text("正在登录…", "Signing in…") } else { app.text("登录", "Sign in") }}
                    </button>
                    {passkey_available.then(|| view! {
                        <button class="quiet" type="button" disabled=move || app.busy.get()
                            on:click=sign_in_passkey>{move || app.text("使用 Passkey 登录", "Sign in with a passkey")}</button>
                    })}
                </div>
            </form>
        </section>
    }
}

#[component]
fn ChangePassword(app: AppState, username: String) -> impl IntoView {
    let current = NodeRef::<html::Input>::new();
    let new = NodeRef::<html::Input>::new();
    let confirm = NodeRef::<html::Input>::new();
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if !app.begin() {
            return;
        }
        let (Some(old_password), Some(new_password), Some(confirmation)) =
            (take_secret(current), take_secret(new), take_secret(confirm))
        else {
            app.busy.set(false);
            return;
        };
        if new_password != confirmation {
            app.notice.set(Some(LocalizedText(
                "两次输入的新密码不一致。",
                "The new passwords do not match.",
            )));
            app.busy.set(false);
            return;
        }
        let username = username.clone();
        spawn_local(async move {
            let result = api::change_password(&NewCredentials {
                username: &username,
                old_password: &old_password,
                new_password: &new_password,
            })
            .await;
            drop(old_password);
            drop(new_password);
            match result {
                Ok(()) => {
                    app.transition(Screen::SignIn);
                    app.notice.set(Some(LocalizedText(
                        "密码已修改。请重新登录。",
                        "Password changed. Sign in again.",
                    )));
                }
                Err(Error::Http(401)) => app.transition(Screen::SignIn),
                Err(Error::Http(400)) => app
                    .notice
                    .set(Some(LocalizedText(
                        "请确认当前密码正确，并使用符合强度要求的新密码。",
                        "Check your current password and choose a new password that meets the strength requirements.",
                    ))),
                Err(error) => app.notice.set(Some((&error).into())),
            }
            app.busy.set(false);
        });
    };

    view! {
        <section class="auth-panel" lang=move || app.language.get().tag()>
            <h1>{move || app.text("修改密码", "Change password")}</h1>
            <p class="help">{move || app.text("当前密码需要更新后才能继续管理。", "Change your password to continue.")}</p>
            <form method="post" on:submit=submit>
                <label for="current-password">{move || app.text("当前密码", "Current password")}</label>
                <input id="current-password" type="password" autocomplete="current-password"
                    node_ref=current required disabled=move || app.busy.get()/>
                <label for="new-password">{move || app.text("新密码", "New password")}</label>
                <input id="new-password" type="password" autocomplete="new-password"
                    node_ref=new required disabled=move || app.busy.get()/>
                <label for="confirm-password">{move || app.text("确认新密码", "Confirm new password")}</label>
                <input id="confirm-password" type="password" autocomplete="new-password"
                    node_ref=confirm required disabled=move || app.busy.get()/>
                <button type="submit" disabled=move || app.busy.get()>{move || app.text("修改密码", "Change password")}</button>
            </form>
        </section>
    }
}

#[component]
fn Workspace(app: AppState, status: Status, administrator: bool) -> impl IntoView {
    let nettools_enabled = status
        .modules
        .iter()
        .any(|module| module.id == "nettools" && module.status == ModuleStatus::Enabled);
    let status = StoredValue::new(status);
    let on_factor_changed = Callback::new(move |enabled| {
        app.totp.set(enabled);
        let notice = if enabled {
            LocalizedText(
                "两步验证已启用。现有会话已失效，请重新登录。",
                "Two-factor authentication enabled. Existing sessions expired. Sign in again.",
            )
        } else {
            LocalizedText(
                "两步验证已停用。现有会话已失效，请重新登录。",
                "Two-factor authentication disabled. Existing sessions expired. Sign in again.",
            )
        };
        app.notice.set(Some(notice));
        app.transition(Screen::SignIn);
    });
    let links = Route::ALL
        .into_iter()
        .filter(|route| administrator || !route.requires_admin())
        .map(|route| {
            view! {
                <a href=url_with_hash(route.path()).unwrap_or_else(|| route.path().to_owned())
                    aria-current=move || (app.route.get() == route).then_some("page")>
                    {move || route.label(app.language.get())}
                </a>
            }
        })
        .collect_view();
    view! {
        <nav class="workspace-nav" lang=move || app.language.get().tag()
            aria-label=move || app.text("管理页面", "Management pages")>
            {links}
        </nav>
        {move || match app.route.get() {
            Route::Audit if administrator => view! { <audit_view::AuditView/> }.into_any(),
            Route::History if administrator => view! { <history_view::HistoryView/> }.into_any(),
            Route::ApiTokens if administrator => view! { <tokens_view::TokensView/> }.into_any(),
            Route::Overview | Route::Audit | Route::History | Route::ApiTokens => view! { <Overview app status=status.get_value()/> }.into_any(),
            Route::Ddns => view! { <ddns_view::DdnsView administrator/> }.into_any(),
            Route::Web => view! {
                <web_view::WebView administrator/>
                <OAuthSettings administrator/>
            }
            .into_any(),
            Route::Certificates => view! { <cert_view::CertView administrator/> }.into_any(),
            Route::Forward => view! { <forward_view::ForwardView administrator/> }.into_any(),
            Route::Protocol => view! { <protocol_view::ProtocolView administrator/> }.into_any(),
            Route::Performance => view! { <perf_view::PerfView/> }.into_any(),
            Route::Docker => view! { <docker_view::DockerView administrator/> }.into_any(),
            Route::FileBrowser => view! { <filebrowser_view::FileBrowserView administrator/> }.into_any(),
            Route::FileServices => view! { <file_services_view::FileServicesView administrator/> }.into_any(),
            Route::Mounts => view! { <mounts_view::MountsView administrator/> }.into_any(),
            Route::Cron => view! { <cron_view::CronView administrator/> }.into_any(),
            Route::Notify => view! { <notify_view::NotifyView administrator/> }.into_any(),
            Route::WebTerminal => view! { <webterminal_view::WebTerminalView administrator/> }.into_any(),
            Route::Wol => view! { <wol_view::WolView administrator/> }.into_any(),
            Route::Stun => view! { <stun_view::StunView/> }.into_any(),
            Route::Mesh => view! { <mesh_view::MeshView administrator/> }.into_any(),
            Route::Tunnels => view! { <tunnel_status_view::TunnelStatusView administrator/> }.into_any(),
            Route::System => view! { <system_view::SystemView administrator on_factor_changed nettools_enabled/> }.into_any(),
            Route::Backup => view! { <backup_view::BackupView administrator/> }.into_any(),
            Route::ApiDocs => view! { <openapi_view::OpenApiView/> }.into_any(),
            Route::AccessControl => view! { <access_view::AccessView/> }.into_any(),
        }}
    }
}

#[component]
fn Overview(app: AppState, status: Status) -> impl IntoView {
    let enabled = status
        .modules
        .iter()
        .filter(|module| module.status == ModuleStatus::Enabled)
        .count();
    let platform = format!("{} / {}", status.os, status.arch);
    let started_at = status.started_at.map_or_else(
        || (move || app.text("未记录", "Not recorded")).into_any(),
        |timestamp| {
            let text = timestamp[..19].replace('T', " ");
            view! { <time datetime=timestamp>{text}</time> }.into_any()
        },
    );
    view! {
        <section class="overview" lang=move || app.language.get().tag()>
            <div class="overview-heading">
                <h1>{move || app.text("总览", "Overview")}</h1>
                <button class="quiet" type="button" disabled=move || app.busy.get()
                    on:click=move |_| app.refresh()>
                    {move || if app.busy.get() { app.text("正在刷新…", "Refreshing…") } else { app.text("刷新状态", "Refresh status") }}
                </button>
            </div>
            <dl class="metrics">
                <div><dt>{move || app.text("已启用模块", "Enabled modules")}</dt><dd>{enabled}</dd></div>
                <div><dt>{move || app.text("运行时间", "Uptime")}</dt>
                    <dd>{move || format_uptime_in(status.uptime_seconds, app.language.get())}</dd></div>
                <div><dt>{move || app.text("进程启动时间（UTC）", "Process start time (UTC)")}</dt>
                    <dd id="overview-started-at">{started_at}</dd></div>
                <div><dt>{move || app.text("进程常驻内存（RSS）", "Process resident memory (RSS)")}</dt>
                    <dd>{move || format_rss(status.proc_rss_bytes, app.language.get())}</dd></div>
                <div><dt>{move || app.text("服务版本", "Service version")}</dt><dd>{status.version}</dd></div>
            </dl>
            <p class="platform"><span>{platform}</span><span>{status.timezone}</span></p>
            <ModuleList modules=status.modules query=app.module_query page=app.module_page language=app.language/>
        </section>
    }
}

#[component]
fn ModuleList(
    modules: Vec<api::Module>,
    query: RwSignal<String>,
    page: RwSignal<usize>,
    language: RwSignal<UiLanguage>,
) -> impl IntoView {
    const MODULE_PAGE_SIZE: usize = 10;
    let filtered = Memo::new(move |_| {
        list::filter_sorted(
            &modules,
            &query.get(),
            |row| {
                [
                    row.id.as_str(),
                    row.group.as_str(),
                    row.status.label(),
                    module_status_english(row.status),
                ]
            },
            |left, right| left.id.cmp(&right.id),
        )
        .into_iter()
        .cloned()
        .collect::<Vec<_>>()
    });
    Effect::new(move |_| {
        let requested = page.get_untracked();
        let clamped =
            filtered.with(|rows| list::paginate(rows, requested, MODULE_PAGE_SIZE).number);
        if clamped != requested {
            page.set(clamped);
        }
    });
    view! {
        <section class="module-panel">
            <h2>{move || language.get().text("模块状态", "Module status")}</h2>
            <div class="list-toolbar">
                <label for="module-filter">{move || language.get().text("筛选模块", "Filter modules")}</label>
                <input id="module-filter" type="search" maxlength="128"
                    prop:value=move || query.get()
                    on:input=move |event| {
                        batch(move || {
                            query.set(event_target_value(&event));
                            page.set(1);
                        });
                    }/>
            </div>
            {move || filtered.with(|rows| {
                let language = language.get();
                if rows.is_empty() {
                    return view! { <p class="list-empty" role="status">{language.text("没有匹配的模块", "No matching modules")}</p> }.into_any();
                }
                let window = list::paginate(rows, page.get(), MODULE_PAGE_SIZE);
                let current = window.number;
                let pages = window.count;
                let count = match language {
                    UiLanguage::Chinese => format!("第 {current} / {pages} 页，共 {} 项", rows.len()),
                    UiLanguage::English => format!("Page {current} of {pages} ({} total)", rows.len()),
                };
                let items = window.rows.iter().map(|module| {
                    view! {
                        <tr>
                            <th scope="row">{module.id.clone()}</th>
                            <td>{module.group.clone()}</td>
                            <td><span class=module.status.class()>{language.text(module.status.label(), module_status_english(module.status))}</span></td>
                        </tr>
                    }
                }).collect_view();
                view! {
                    <div class="table-scroll">
                        <table>
                            <thead><tr>
                                <th scope="col">{language.text("模块", "Module")}</th>
                                <th scope="col">{language.text("分组", "Group")}</th>
                                <th scope="col">{language.text("状态", "Status")}</th>
                            </tr></thead>
                            <tbody>{items}</tbody>
                        </table>
                    </div>
                    <div class="list-pagination">
                        <span role="status">{count}</span>
                        <button class="quiet" type="button" disabled=current == 1
                            on:click=move |_| page.set(current.saturating_sub(1))>{language.text("上一页", "Previous")}</button>
                        <button class="quiet" type="button" disabled={current >= pages}
                            on:click=move |_| page.set(current.saturating_add(1))>{language.text("下一页", "Next")}</button>
                    </div>
                }.into_any()
            })}
        </section>
    }
}

fn module_status_english(status: ModuleStatus) -> &'static str {
    match status {
        ModuleStatus::Enabled => "Enabled",
        ModuleStatus::Disabled => "Disabled",
        ModuleStatus::Absent => "Not built",
        ModuleStatus::Unknown => "Unknown",
    }
}

fn format_uptime(seconds: u64) -> String {
    format_uptime_in(seconds, UiLanguage::Chinese)
}

fn format_uptime_in(seconds: u64, language: UiLanguage) -> String {
    let (day, hour, minute, second) = match language {
        UiLanguage::Chinese => (" 天", " 小时", " 分钟", " 秒"),
        UiLanguage::English => ("d", "h", "m", "s"),
    };
    if seconds >= 86_400 {
        format!("{}{day} {}{hour}", seconds / 86_400, seconds / 3_600 % 24)
    } else if seconds >= 3_600 {
        format!("{}{hour} {}{minute}", seconds / 3_600, seconds / 60 % 60)
    } else if seconds >= 60 {
        format!("{}{minute}", seconds / 60)
    } else {
        format!("{seconds}{second}")
    }
}

fn format_rss(bytes: Option<u64>, language: UiLanguage) -> String {
    match bytes {
        Some(bytes) if bytes > 0 => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
        _ => language.text("暂无采样", "No sample yet").to_owned(),
    }
}

fn main() {
    let mount = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.get_element_by_id("ferrumgate-ui"))
        .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok());
    if let Some(mount) = mount {
        mount.set_text_content(None);
        leptos::mount::mount_to(mount, App).forget();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_language_prefers_supported_saved_values_and_preserves_routes() {
        let english = UiLanguage::preferred(Some("en"), Some("zh-CN"));
        assert_eq!(english.tag(), "en");
        assert_eq!(Route::Audit.label(english), "Audit log");
        assert_eq!(
            UiLanguage::preferred(Some("zh-CN"), Some("en")).tag(),
            "zh-CN"
        );
        assert_eq!(UiLanguage::preferred(None, Some("en")).tag(), "en");
        for stored in ["", "zh-TW", "not-a-supported-language"] {
            let fallback = UiLanguage::preferred(Some(stored), Some("ja"));
            assert_eq!(fallback.tag(), "zh-CN");
            assert_eq!(Route::Audit.label(fallback), "操作审计");
            assert_eq!(UiLanguage::preferred(Some(stored), Some("en")).tag(), "en");
        }
        for route in Route::ALL {
            assert!(Route::parse(route.path()) == Some(route));
            assert!(!route.label(english).is_empty());
            assert!(!route.label(UiLanguage::default()).is_empty());
        }
    }

    #[test]
    fn session_notices_can_be_rendered_in_either_language() {
        for error in [
            Error::Connection,
            Error::BadResponse,
            Error::Http(401),
            Error::Http(403),
            Error::Http(429),
            Error::TotpRequired,
            Error::Http(500),
        ] {
            let notice = LocalizedText::from(&error);
            assert_eq!(notice.in_language(UiLanguage::Chinese), error.notice());
            assert!(notice.in_language(UiLanguage::English).is_ascii());
        }
    }

    #[test]
    fn overview_formats_rss_and_accepts_older_status_without_a_sample() {
        let mut payload = serde_json::json!({
            "version": "0.1.0", "uptimeSeconds": 90, "os": "linux",
            "arch": "aarch64", "timezone": "UTC", "modules": []
        });
        let legacy: Status = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(
            format_rss(legacy.proc_rss_bytes, UiLanguage::Chinese),
            "暂无采样"
        );
        assert_eq!(
            format_rss(legacy.proc_rss_bytes, UiLanguage::English),
            "No sample yet"
        );
        assert_eq!(format_uptime(90), "1 分钟");
        assert_eq!(format_uptime_in(90, UiLanguage::English), "1m");

        for (bytes, label) in [(0, "暂无采样"), (1_572_864, "1.5 MiB")] {
            payload["procRssBytes"] = bytes.into();
            let status: Status = serde_json::from_value(payload.clone()).unwrap();
            assert_eq!(
                format_rss(status.proc_rss_bytes, UiLanguage::Chinese),
                label
            );
        }
    }

    #[test]
    fn overview_status_accepts_only_bounded_utc_start_times() {
        let mut payload = serde_json::json!({
            "version": "0.1.0", "uptimeSeconds": 90, "os": "linux",
            "arch": "aarch64", "timezone": "UTC", "modules": [],
            "configDir": "/fixture-private"
        });
        let legacy: Status = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(legacy.started_at, None);
        for (timestamp, expected) in [
            (
                "2026-12-02T10:12:40.123456789Z",
                Some("2026-12-02T10:12:40.123456789Z"),
            ),
            ("2024-02-29T00:00:00Z", Some("2024-02-29T00:00:00Z")),
            (
                "2026-12-02T10:12:40+00:00",
                Some("2026-12-02T10:12:40+00:00"),
            ),
            ("2026-02-29T00:00:00Z", None),
            ("2026-12-01T24:00:00Z", None),
            ("2026-12-01T10:12:40.1234567890Z", None),
            ("2026-12-01T10:12:40+08:00", None),
            ("/fixture-private", None),
            ("", None),
        ] {
            payload["startedAt"] = timestamp.into();
            let status: Status = serde_json::from_value(payload.clone()).unwrap();
            assert_eq!(status.started_at.as_deref(), expected);
            assert_eq!(status.uptime_seconds, 90);
        }
        payload["startedAt"] = 42.into();
        let unsupported: Status = serde_json::from_value(payload).unwrap();
        assert_eq!(unsupported.started_at, None);
        assert_eq!(unsupported.uptime_seconds, 90);
    }
}
