mod api;

use leptos::{html, prelude::*};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

use api::{Credentials, Error, ModuleStatus, NewCredentials, Session, Status};

#[derive(Clone)]
enum Screen {
    Loading,
    SignIn,
    ChangePassword(Session),
    Overview(Session, Status),
    Unavailable,
}

impl Screen {
    fn route(&self) -> &'static str {
        match self {
            Self::SignIn => "#/login",
            Self::ChangePassword(_) => "#/account/password",
            Self::Overview(..) => "#/overview",
            _ => "",
        }
    }
}

#[derive(Clone, Copy)]
struct AppState {
    screen: RwSignal<Screen>,
    busy: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
    totp: RwSignal<bool>,
}

impl AppState {
    fn transition(self, screen: Screen) {
        sync_hash(&screen);
        self.screen.set(screen);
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
                    self.notice.set(Some(error.notice()));
                    Screen::Unavailable
                }
            },
            Err(Error::Http(401)) => Screen::SignIn,
            Err(error) => {
                self.notice.set(Some(error.notice()));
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
                        self.transition(Screen::SignIn);
                    }
                    Err(error) => self.notice.set(Some(error.notice())),
                }
                self.busy.set(false);
            });
        }
    }
}

fn sync_hash(screen: &Screen) {
    if let Some(window) = web_sys::window() {
        let route = screen.route();
        let location = window.location();
        if !route.is_empty() && location.hash().ok().as_deref() != Some(route) {
            let _ = location.replace(route);
        }
    }
}

#[component]
fn App() -> impl IntoView {
    let app = AppState {
        screen: RwSignal::new(Screen::Loading),
        busy: RwSignal::new(false),
        notice: RwSignal::new(None),
        totp: RwSignal::new(false),
    };
    window_event_listener(leptos::ev::hashchange, move |_| {
        app.screen.with_untracked(sync_hash);
    });
    app.refresh();

    view! {
        <header class="masthead">
            <span class="wordmark">"FerrumGate"</span>
            <div class="session">
                {move || match app.screen.get() {
                    Screen::ChangePassword(session) | Screen::Overview(session, _) => view! {
                        <span class="account-name">{session.username}</span>
                        <span class="account-role">{session.role.label()}</span>
                        <button type="button" class="quiet" disabled=move || app.busy.get()
                            on:click=move |_| app.log_out()>"退出登录"</button>
                    }.into_any(),
                    _ => ().into_any()
                }}
            </div>
        </header>
        <div class="layout">
            <div class="notice" role="status">{move || app.notice.get()}</div>
            {move || match app.screen.get() {
                Screen::Loading => view! {
                    <section class="auth-panel">
                        <h1>"连接管理服务"</h1>
                    </section>
                }.into_any(),
                Screen::SignIn => view! { <SignIn app/> }.into_any(),
                Screen::ChangePassword(session) => view! {
                    <ChangePassword app username=session.username/>
                }.into_any(),
                Screen::Overview(_, status) => view! { <Overview app status/> }.into_any(),
                Screen::Unavailable => view! {
                    <section class="auth-panel">
                        <h1>"管理服务暂不可用"</h1>
                        <button type="button" disabled=move || app.busy.get()
                            on:click=move |_| app.refresh()>"重试"</button>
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
                                "用户名、密码或验证码不正确。"
                            } else {
                                error.notice()
                            };
                        app.notice.set(Some(notice));
                    }
                }
            }
            app.busy.set(false);
        });
    };

    view! {
        <section class="auth-panel">
            <h1>"登录"</h1>
            <form method="post" on:submit=submit>
                <label for="login-username">"用户名"</label>
                <input id="login-username" name="username" autocomplete="username"
                    node_ref=username required disabled=move || app.busy.get()/>
                <label for="login-password">"密码"</label>
                <input id="login-password" name="password" type="password" autocomplete="current-password"
                    node_ref=password required disabled=move || app.busy.get()/>
                <Show when=move || app.totp.get()>
                    <label for="login-code">"两步验证码"</label>
                    <input id="login-code" name="code" type="text" autocomplete="one-time-code"
                        inputmode="numeric" pattern="[0-9]{6}" maxlength="6" node_ref=code required
                        disabled=move || app.busy.get()/>
                </Show>
                <button type="submit" disabled=move || app.busy.get()>
                    {move || if app.busy.get() { "正在登录…" } else { "登录" }}
                </button>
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
            app.notice.set(Some("两次输入的新密码不一致。"));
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
                    app.notice.set(Some("密码已修改。请重新登录。"));
                }
                Err(Error::Http(401)) => app.transition(Screen::SignIn),
                Err(Error::Http(400)) => app
                    .notice
                    .set(Some("请确认当前密码正确，并使用符合强度要求的新密码。")),
                Err(error) => app.notice.set(Some(error.notice())),
            }
            app.busy.set(false);
        });
    };

    view! {
        <section class="auth-panel">
            <h1>"修改密码"</h1>
            <p class="help">"当前密码需要更新后才能继续管理。"</p>
            <form method="post" on:submit=submit>
                <label for="current-password">"当前密码"</label>
                <input id="current-password" type="password" autocomplete="current-password"
                    node_ref=current required disabled=move || app.busy.get()/>
                <label for="new-password">"新密码"</label>
                <input id="new-password" type="password" autocomplete="new-password"
                    node_ref=new required disabled=move || app.busy.get()/>
                <label for="confirm-password">"确认新密码"</label>
                <input id="confirm-password" type="password" autocomplete="new-password"
                    node_ref=confirm required disabled=move || app.busy.get()/>
                <button type="submit" disabled=move || app.busy.get()>"修改密码"</button>
            </form>
        </section>
    }
}

#[component]
fn Overview(app: AppState, status: Status) -> impl IntoView {
    let enabled = status
        .modules
        .iter()
        .filter(|module| module.status == ModuleStatus::Enabled)
        .count();
    let modules = status
        .modules
        .into_iter()
        .map(|module| {
            view! {
                <tr>
                    <th scope="row">{module.id}</th>
                    <td>{module.group}</td>
                    <td><span class=module.status.class()>{module.status.label()}</span></td>
                </tr>
            }
        })
        .collect_view();
    let platform = format!("{} / {}", status.os, status.arch);
    view! {
        <section class="overview">
            <div class="overview-heading">
                <h1>"总览"</h1>
                <button class="quiet" type="button" disabled=move || app.busy.get()
                    on:click=move |_| app.refresh()>
                    {move || if app.busy.get() { "正在刷新…" } else { "刷新状态" }}
                </button>
            </div>
            <dl class="metrics">
                <div><dt>"已启用模块"</dt><dd>{enabled}</dd></div>
                <div><dt>"运行时间"</dt><dd>{format_uptime(status.uptime_seconds)}</dd></div>
                <div><dt>"服务版本"</dt><dd>{status.version}</dd></div>
            </dl>
            <p class="platform"><span>{platform}</span><span>{status.timezone}</span></p>
            <section class="module-panel">
                <h2>"模块状态"</h2>
                <table>
                    <thead><tr><th scope="col">"模块"</th><th scope="col">"分组"</th><th scope="col">"状态"</th></tr></thead>
                    <tbody>{modules}</tbody>
                </table>
            </section>
        </section>
    }
}

fn format_uptime(seconds: u64) -> String {
    if seconds >= 86_400 {
        format!("{} 天 {} 小时", seconds / 86_400, seconds / 3_600 % 24)
    } else if seconds >= 3_600 {
        format!("{} 小时 {} 分钟", seconds / 3_600, seconds / 60 % 60)
    } else if seconds >= 60 {
        format!("{} 分钟", seconds / 60)
    } else {
        format!("{seconds} 秒")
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
