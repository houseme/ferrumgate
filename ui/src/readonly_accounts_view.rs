use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error, Role},
    take_secret,
};

const ACCOUNTS_PATH: &str = "api/account/users";
const MAX_ACCOUNTS: usize = 20;
const MAX_USERNAME_BYTES: usize = 64;
const MIN_PASSWORD_CHARS: usize = 10;
const MAX_PASSWORD_BYTES: usize = 72;
const PASSWORD_NOTICE: &str = "密码至少需 10 个字符，最多 72 个 UTF-8 字节，且不能包含控制字符。";

#[derive(Deserialize)]
struct Account {
    username: String,
    role: Role,
}

#[derive(Serialize)]
struct CreateAccount<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicAccount {
    username: String,
    role: Role,
}

#[derive(Serialize)]
struct ResetPassword<'a> {
    password: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetResult {
    ok: bool,
}

enum AccountAction {
    Create,
    Reset(String),
    Delete(String),
}

fn valid_username(username: &str) -> bool {
    username.len() <= MAX_USERNAME_BYTES
        && !username.trim().is_empty()
        && !username.chars().any(char::is_control)
}

fn valid_password(password: &str) -> bool {
    password.len() <= MAX_PASSWORD_BYTES
        && password.chars().count() >= MIN_PASSWORD_CHARS
        && !password.chars().any(char::is_control)
}

fn valid_account_target(names: &[String], username: &str) -> bool {
    valid_username(username)
        && !matches!(username, "." | "..")
        && !username.contains(['/', '\\', '%'])
        && names
            .iter()
            .filter(|name| name.as_str() == username)
            .count()
            == 1
}

fn account_path(names: &[String], username: &str) -> Option<String> {
    if !valid_account_target(names, username) {
        return None;
    }
    let mut path = format!("{ACCOUNTS_PATH}/");
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in username.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            path.push(char::from(byte));
        } else {
            path.push('%');
            path.push(char::from(HEX[usize::from(byte >> 4)]));
            path.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    Some(path)
}

fn display_names(accounts: Vec<Account>) -> Vec<String> {
    accounts
        .into_iter()
        .filter(|account| account.role == Role::Readonly && valid_username(&account.username))
        .take(MAX_ACCOUNTS)
        .map(|account| account.username)
        .collect()
}

fn public_names(accounts: Vec<PublicAccount>) -> Option<Vec<String>> {
    if accounts.len() > MAX_ACCOUNTS {
        return None;
    }
    let mut names = Vec::with_capacity(accounts.len());
    for account in accounts {
        if account.role != Role::Readonly
            || !valid_username(&account.username)
            || names.contains(&account.username)
        {
            return None;
        }
        names.push(account.username);
    }
    Some(names)
}

fn created_names(accounts: Vec<PublicAccount>, username: &str) -> Option<Vec<String>> {
    public_names(accounts).filter(|names| names.iter().any(|name| name == username))
}

fn deleted_names(accounts: Vec<PublicAccount>, username: &str) -> Option<Vec<String>> {
    public_names(accounts).filter(|names| names.iter().all(|name| name != username))
}

#[component]
pub fn ReadonlyAccountsView() -> impl IntoView {
    let accounts = Action::new_local(|_: &()| async {
        api::get::<Vec<Account>>(ACCOUNTS_PATH)
            .await
            .map(display_names)
    });
    let account_list = accounts.value();
    let requested = RwSignal::new(false);
    let editor = RwSignal::new(None::<AccountAction>);
    let submitting = RwSignal::new(false);
    let notice = RwSignal::new(None::<&'static str>);
    let username_input = NodeRef::<html::Input>::new();
    let password_input = NodeRef::<html::Input>::new();
    let reset_password = NodeRef::<html::Input>::new();
    let reset_confirmation = NodeRef::<html::Input>::new();
    let busy = move || submitting.get() || accounts.pending().get();
    let disable_actions = Memo::new(move |_| busy() || editor.with(Option::is_some));
    let selected_account = |action: &Option<AccountAction>| {
        matches!(
            action,
            Some(AccountAction::Reset(_) | AccountAction::Delete(_))
        )
    };
    let select_action = Callback::new(move |action: AccountAction| {
        if disable_actions.get_untracked() {
            return;
        }
        let allowed = match &action {
            AccountAction::Create => true,
            AccountAction::Reset(username) | AccountAction::Delete(username) => {
                account_list.with_untracked(|result| {
                    matches!(result, Some(Ok(names)) if valid_account_target(names, username))
                })
            }
        };
        if allowed {
            notice.set(None);
            editor.set(Some(action));
        }
    });

    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if editor.try_with_untracked(|action| matches!(action, Some(AccountAction::Create)))
            != Some(true)
            || submitting.get_untracked()
            || accounts.pending().get_untracked()
        {
            return;
        }
        let password = take_secret(password_input).unwrap_or_default();
        let username = username_input
            .get_untracked()
            .map_or_else(String::new, |field| field.value());
        let username = username.trim();
        if !valid_username(username) {
            notice.set(Some("请输入有效用户名，最多 64 个 UTF-8 字节。"));
            return;
        }
        if !valid_password(&password) {
            notice.set(Some(PASSWORD_NOTICE));
            return;
        }
        let username = username.to_owned();
        submitting.set(true);
        notice.set(None);
        spawn_local(async move {
            let result = api::post::<Vec<PublicAccount>>(
                ACCOUNTS_PATH,
                &CreateAccount {
                    username: &username,
                    password: &password,
                },
            )
            .await
            .and_then(|accounts| created_names(accounts, &username).ok_or(Error::BadResponse));
            drop(password);
            let message = match result {
                Ok(names) => {
                    let _ = account_list.try_set(Some(Ok(names)));
                    let _ = requested.try_set(true);
                    let _ = editor.try_set(None);
                    "只读账号已创建。"
                }
                Err(Error::Http(400)) => "无法创建只读账号。请检查用户名、密码强度和账号数量。",
                Err(Error::Http(401)) => {
                    let _ = account_list.try_set(None);
                    "会话已失效，请重新登录。"
                }
                Err(Error::Http(403)) => "当前会话或管理入口不允许创建只读账号。",
                Err(Error::Http(429)) => "请求过于频繁，请稍后再试。",
                Err(_) => "无法确认创建结果，请先刷新只读账号清单。",
            };
            let _ = notice.try_set(Some(message));
            let _ = submitting.try_set(false);
        });
    };

    let submit_reset = Callback::new(move |username: String| {
        if submitting.get_untracked()
            || accounts.pending().get_untracked()
            || editor.try_with_untracked(|action| {
                matches!(action, Some(AccountAction::Reset(target)) if *target == username)
            }) != Some(true)
        {
            return;
        }
        let password = take_secret(reset_password).unwrap_or_default();
        let confirmation = take_secret(reset_confirmation).unwrap_or_default();
        if !valid_password(&password) {
            notice.set(Some(PASSWORD_NOTICE));
            return;
        }
        if password != confirmation {
            notice.set(Some("两次输入的新密码不一致。"));
            return;
        }
        drop(confirmation);
        let path = account_list.with_untracked(|result| match result {
            Some(Ok(names)) => account_path(names, &username),
            _ => None,
        });
        let Some(path) = path else {
            editor.set(None);
            notice.set(Some("无法确认重置目标，请刷新只读账号清单。"));
            return;
        };
        submitting.set(true);
        notice.set(None);
        spawn_local(async move {
            let result = api::put::<ResetResult>(
                &path,
                &ResetPassword {
                    password: &password,
                },
            )
            .await;
            drop(password);
            let message = match result {
                Ok(ResetResult { ok: true }) => {
                    let _ = editor.try_set(None);
                    "只读账号密码已重置。该账号的现有会话已失效。"
                }
                Err(Error::Http(400)) => "无法重置密码。请检查新密码强度。",
                Err(Error::Http(401)) => {
                    let _ = account_list.try_set(None);
                    let _ = editor.try_set(None);
                    "会话已失效，请重新登录。"
                }
                Err(Error::Http(403)) => "当前会话或管理入口不允许重置只读账号密码。",
                Err(Error::Http(404)) => {
                    let _ = account_list.try_set(None);
                    let _ = editor.try_set(None);
                    "该只读账号已不存在，请刷新清单。"
                }
                Err(Error::Http(429)) => "请求过于频繁，请稍后再试。",
                _ => {
                    let _ = editor.try_set(None);
                    "无法确认密码重置结果，请让该账号重新登录核对。"
                }
            };
            let _ = notice.try_set(Some(message));
            let _ = submitting.try_set(false);
        });
    });

    let submit_delete = Callback::new(move |username: String| {
        if submitting.get_untracked()
            || accounts.pending().get_untracked()
            || editor.try_with_untracked(|action| {
                matches!(action, Some(AccountAction::Delete(target)) if *target == username)
            }) != Some(true)
        {
            return;
        }
        let path = account_list.with_untracked(|result| match result {
            Some(Ok(names)) => account_path(names, &username),
            _ => None,
        });
        let Some(path) = path else {
            editor.set(None);
            notice.set(Some("无法确认删除目标，请刷新只读账号清单。"));
            return;
        };
        submitting.set(true);
        notice.set(None);
        spawn_local(async move {
            let result = api::delete::<Vec<PublicAccount>>(&path)
                .await
                .and_then(|accounts| deleted_names(accounts, &username).ok_or(Error::BadResponse));
            let message = match result {
                Ok(names) => {
                    let _ = account_list.try_set(Some(Ok(names)));
                    "只读账号已删除。该账号的现有会话已失效。"
                }
                Err(Error::Http(401)) => {
                    let _ = account_list.try_set(None);
                    "会话已失效，请重新登录。"
                }
                Err(Error::Http(403)) => "当前会话或管理入口不允许删除只读账号。",
                Err(Error::Http(404)) => {
                    let _ = account_list.try_set(None);
                    "该只读账号已不存在，请刷新清单。"
                }
                Err(Error::Http(429)) => "请求过于频繁，请稍后再试。",
                _ => {
                    let _ = account_list.try_set(None);
                    "无法确认删除结果，请刷新只读账号清单。"
                }
            };
            let _ = editor.try_set(None);
            let _ = notice.try_set(Some(message));
            let _ = submitting.try_set(false);
        });
    });

    view! {
        <section id="readonly-accounts-panel" class="module-panel configuration-panel"
            aria-labelledby="readonly-accounts-heading" aria-busy=move || busy().to_string()>
            <div class="overview-heading">
                <h2 id="readonly-accounts-heading">"只读账号"</h2>
                <button type="button" class="quiet" disabled=move || busy() || editor.with(selected_account)
                    on:click=move |_| {
                        if !submitting.get_untracked() && !accounts.pending().get_untracked()
                            && !editor.with_untracked(selected_account)
                        {
                            notice.set(None);
                            requested.set(true);
                            accounts.dispatch(());
                        }
                    }>{move || if requested.get() { "刷新只读账号" } else { "查看只读账号" }}</button>
            </div>
            {move || if editor.with(|action| matches!(action, Some(AccountAction::Create))) {
                view! {
                    <form class="perf-card-body" method="post" autocomplete="off" on:submit=submit>
                        <label for="readonly-account-username">"用户名"</label>
                        <input id="readonly-account-username" type="text" autocomplete="off"
                            node_ref=username_input required disabled=busy/>
                        <label for="readonly-account-password">"初始密码"</label>
                        <input id="readonly-account-password" type="password" autocomplete="off"
                            node_ref=password_input required disabled=busy/>
                        <div class="overview-heading">
                            <button type="submit" disabled=busy>"创建只读账号"</button>
                            <button type="button" class="quiet" disabled=move || submitting.get()
                                on:click=move |_| {
                                    if !submitting.get_untracked() {
                                        drop(take_secret(password_input));
                                        editor.set(None);
                                        notice.set(None);
                                    }
                                }>"取消创建"</button>
                        </div>
                    </form>
                }.into_any()
            } else {
                view! {
                    <div class="list-toolbar">
                        <button type="button" class="quiet" disabled=move || disable_actions.get()
                            on:click=move |_| select_action.run(AccountAction::Create)>"新建只读账号"</button>
                    </div>
                }.into_any()
            }}
            {move || notice.get().map(|message| view! { <p class="list-empty" role="status">{message}</p> })}
            {move || {
                if accounts.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取只读账号…"</p>
                    }.into_any();
                }
                account_list.with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => view! {
                        <p class="list-empty" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(names)) if names.is_empty() => view! {
                        <p class="list-empty" role="status">"暂无只读账号。"</p>
                    }.into_any(),
                    Some(Ok(names)) => account_names(names, select_action, disable_actions).into_any(),
                })
            }}
            {move || editor.with(|action| {
                let Some(AccountAction::Reset(username)) = action else {
                    return None;
                };
                let target = username.clone();
                let submit_name = target.clone();
                Some(view! {
                    <form id="readonly-account-reset" class="perf-card-body configuration-panel"
                        method="post" autocomplete="off" aria-labelledby="readonly-reset-heading"
                        on:submit=move |event: leptos::ev::SubmitEvent| {
                            event.prevent_default();
                            submit_reset.run(submit_name.clone());
                        }>
                        <h3 id="readonly-reset-heading">"重置只读账号密码"</h3>
                        <dl class="metrics">
                            <div><dt>"目标账号"</dt><dd><pre><bdi id="readonly-reset-target">{target}</bdi></pre></dd></div>
                        </dl>
                        <p class="help">"重置后，该账号的现有会话将失效。"</p>
                        <label for="readonly-reset-password">"新密码"</label>
                        <input id="readonly-reset-password" type="password" maxlength="72"
                            autocomplete="off" node_ref=reset_password required disabled=busy/>
                        <label for="readonly-reset-confirmation">"确认新密码"</label>
                        <input id="readonly-reset-confirmation" type="password" maxlength="72"
                            autocomplete="off" node_ref=reset_confirmation required disabled=busy/>
                        <div class="overview-heading">
                            <button type="submit" disabled=busy>"确认重置密码"</button>
                            <button type="button" class="quiet" disabled=move || submitting.get()
                                on:click=move |_| {
                                    if !submitting.get_untracked() {
                                        drop(take_secret(reset_password));
                                        drop(take_secret(reset_confirmation));
                                        editor.set(None);
                                        notice.set(None);
                                    }
                                }>"取消重置"</button>
                        </div>
                    </form>
                })
            })}
            {move || editor.with(|action| {
                let Some(AccountAction::Delete(username)) = action else {
                    return None;
                };
                let target = username.clone();
                let submit_name = target.clone();
                Some(view! {
                    <section id="readonly-account-delete" class="configuration-panel"
                        aria-labelledby="readonly-delete-heading">
                        <h3 id="readonly-delete-heading">"删除只读账号"</h3>
                        <dl class="metrics">
                            <div><dt>"目标账号"</dt><dd><pre><bdi id="readonly-delete-target">{target}</bdi></pre></dd></div>
                        </dl>
                        <p class="help">"删除后，该账号将从清单中移除，现有会话会失效。"</p>
                        <div class="overview-heading">
                            <button type="button" disabled=busy
                                on:click=move |_| submit_delete.run(submit_name.clone())>"确认删除只读账号"</button>
                            <button type="button" class="quiet" disabled=move || submitting.get()
                                on:click=move |_| {
                                    if !submitting.get_untracked() {
                                        editor.set(None);
                                        notice.set(None);
                                    }
                                }>"取消删除"</button>
                        </div>
                    </section>
                })
            })}
        </section>
    }
}

fn account_names(
    names: &[String],
    select_action: Callback<AccountAction>,
    disabled: Memo<bool>,
) -> impl IntoView + use<> {
    let rows = names
        .iter()
        .map(|name| {
            let action = valid_account_target(names, name).then(|| {
                let reset_name = name.clone();
                let delete_name = name.clone();
                let reset_label = format!("重置密码 · {name}");
                let delete_label = format!("删除 · {name}");
                view! {
                    <button type="button" class="quiet" aria-label=reset_label disabled=move || disabled.get()
                        on:click=move |_| select_action.run(AccountAction::Reset(reset_name.clone()))>"重置密码"</button>
                    <button type="button" class="quiet" aria-label=delete_label disabled=move || disabled.get()
                        on:click=move |_| select_action.run(AccountAction::Delete(delete_name.clone()))>"删除"</button>
                }
            });
            let name = name.clone();
            view! { <tr><td><bdi>{name}</bdi></td><td>{action}</td></tr> }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="已配置的只读账号">
                <thead><tr><th scope="col">"用户名"</th><th scope="col">"操作"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "只有管理员可以查看只读账号清单。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_names_follow_production_role_and_byte_limits() {
        let accounts: Vec<Account> = serde_json::from_value(serde_json::json!([
            {"username":"viewer","role":"readonly","passwordHash":"private","id":"private","ip":"192.0.2.1"},
            {"username":"监控","role":"readonly","note":"private"},
            {"username":"operator","role":"admin"},
            {"username":"  ","role":"readonly"},
            {"username":"line\nbreak","role":"readonly"},
            {"username":"测".repeat(22),"role":"readonly"}
        ]))
        .unwrap();
        assert_eq!(display_names(accounts), ["viewer", "监控"]);

        let accounts = (0..=MAX_ACCOUNTS)
            .map(|index| Account {
                username: format!("viewer-{index}"),
                role: Role::Readonly,
            })
            .collect();
        assert_eq!(display_names(accounts).len(), MAX_ACCOUNTS);
    }

    #[test]
    fn creation_uses_exact_fields_and_requires_the_new_readonly_account() {
        assert_eq!(
            serde_json::to_value(CreateAccount {
                username: "viewer",
                password: "fixture-password",
            })
            .unwrap(),
            serde_json::json!({"username":"viewer","password":"fixture-password"}),
        );
        let parse = |json| serde_json::from_value::<Vec<PublicAccount>>(json).unwrap();
        let names = created_names(
            parse(serde_json::json!([
                {"username":"viewer","role":"readonly"}
            ])),
            "viewer",
        );
        assert_eq!(names.as_deref(), Some(["viewer".to_owned()].as_slice()));
        assert!(created_names(parse(serde_json::json!([])), "viewer").is_none());
        assert!(
            created_names(
                parse(serde_json::json!([
                    {"username":"viewer","role":"admin"}
                ])),
                "viewer"
            )
            .is_none()
        );
        assert!(
            serde_json::from_value::<PublicAccount>(serde_json::json!({
                "username":"viewer","role":"readonly","password":"unexpected",
            }))
            .is_err()
        );
    }

    #[test]
    fn account_paths_encode_exact_case_sensitive_unique_names() {
        let names = [
            "Viewer",
            "viewer",
            "QA 监控?#",
            " legacy ",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a%2Fb",
            "duplicate",
            "duplicate",
        ]
        .map(str::to_owned);
        assert_eq!(
            account_path(&names, "Viewer").as_deref(),
            Some("api/account/users/Viewer")
        );
        assert_eq!(
            account_path(&names, "viewer").as_deref(),
            Some("api/account/users/viewer")
        );
        assert_eq!(
            account_path(&names, "QA 监控?#").as_deref(),
            Some("api/account/users/QA%20%E7%9B%91%E6%8E%A7%3F%23")
        );
        assert_eq!(
            account_path(&names, " legacy ").as_deref(),
            Some("api/account/users/%20legacy%20")
        );
        for unsafe_or_unlisted in [".", "..", "a/b", "a\\b", "a%2Fb", "duplicate", "VIEWER"] {
            assert_eq!(account_path(&names, unsafe_or_unlisted), None);
        }
    }

    #[test]
    fn reset_uses_exact_password_body_and_acknowledgement() {
        assert_eq!(
            serde_json::to_value(ResetPassword {
                password: "fixture-password"
            })
            .unwrap(),
            serde_json::json!({"password":"fixture-password"})
        );
        assert!(
            serde_json::from_str::<ResetResult>(r#"{"ok":true}"#)
                .unwrap()
                .ok
        );
        assert!(
            !serde_json::from_str::<ResetResult>(r#"{"ok":false}"#)
                .unwrap()
                .ok
        );
        assert!(serde_json::from_str::<ResetResult>(r#"{"ok":true,"extra":true}"#).is_err());
    }

    #[test]
    fn deletion_requires_the_full_valid_list_and_exact_target_absence() {
        let parse = |json| serde_json::from_value::<Vec<PublicAccount>>(json).unwrap();
        let viewer = serde_json::json!({"username":"viewer","role":"readonly"});
        let same_list = || parse(serde_json::json!([viewer]));
        assert_eq!(
            deleted_names(same_list(), "Viewer"),
            Some(vec!["viewer".to_owned()])
        );
        assert_eq!(deleted_names(same_list(), "viewer"), None);
        assert_eq!(deleted_names(Vec::new(), "viewer"), Some(Vec::new()));
        assert_eq!(
            deleted_names(parse(serde_json::json!([viewer, viewer])), "Viewer"),
            None
        );
        assert_eq!(
            deleted_names(
                parse(serde_json::json!([{"username":"operator","role":"admin"}])),
                "viewer"
            ),
            None
        );
        let too_many = (0..=MAX_ACCOUNTS)
            .map(|i| PublicAccount {
                username: format!("viewer-{i}"),
                role: Role::Readonly,
            })
            .collect();
        assert_eq!(deleted_names(too_many, "viewer"), None);
        assert!(
            serde_json::from_value::<Vec<PublicAccount>>(serde_json::json!([
                {"username":"viewer","role":"readonly","passwordHash":"unexpected"}
            ]))
            .is_err()
        );
    }
}
