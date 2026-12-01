mod password_login;
mod registration;

use std::sync::Arc;

use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    take_secret,
    webauthn::{self, Ceremony, Proof, valid_id},
};

const MAX_PASSKEYS: usize = 10;
const MAX_NAME_CHARS: usize = 40;
const MAX_PASSWORD_BYTES: usize = 72;
const PASSKEYS_PATH: &str = "api/account/passkeys";

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Passkey {
    id: String,
    name: String,
    created_at: String,
}

impl Passkey {
    fn name(&self) -> &str {
        let name = self.name.trim();
        if valid_name(name) {
            name
        } else {
            "名称不可显示"
        }
    }

    fn created_at(&self) -> Option<&str> {
        let date = self.created_at.as_str();
        ((20..=35).contains(&date.len())
            && date.as_bytes()[10] == b'T'
            && date
                .bytes()
                .all(|byte| byte.is_ascii_digit() || b"-T:.+Z".contains(&byte)))
        .then_some(date)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().take(MAX_NAME_CHARS + 1).count() <= MAX_NAME_CHARS
        && !name.chars().any(char::is_control)
}

fn unique_key<'a>(keys: &'a [Passkey], id: &str) -> Option<&'a Passkey> {
    if !valid_id(id) {
        return None;
    }
    let mut matching = keys.iter().filter(|key| key.id == id);
    let key = matching.next()?;
    matching.next().is_none().then_some(key)
}

fn bounded(keys: Vec<Passkey>) -> Result<Vec<Passkey>, Error> {
    (keys.len() <= MAX_PASSKEYS)
        .then_some(keys)
        .ok_or(Error::BadResponse)
}

#[derive(Deserialize)]
struct PasswordStatus {
    disabled: bool,
    passkeys: usize,
}

#[derive(Clone)]
enum Edit {
    Register(Arc<Proof>),
    Remove(Passkey),
    Password(password_login::Change),
}

impl Edit {
    fn same_target(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Register(first), Self::Register(second)) => Arc::ptr_eq(first, second),
            (Self::Remove(first), Self::Remove(second)) => first == second,
            (Self::Password(first), Self::Password(second)) => first == second,
            _ => false,
        }
    }
}

struct Submission {
    edit: Edit,
    name: String,
    password: String,
}

enum Saved {
    Registration(Vec<Passkey>),
    Removal,
    Password(PasswordStatus),
}

#[derive(Serialize)]
struct Password<'a> {
    password: &'a str,
}

fn write_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "请求已拒绝。请核对管理员密码和当前 Passkey 状态后重试。",
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前管理入口或会话不允许管理 Passkey。",
        Error::Http(404) => "此管理入口未提供所请求的 Passkey 操作。",
        Error::Http(429) => error.notice(),
        _ => "无法确认 Passkey 操作结果，请刷新状态核对。",
    }
}

fn snapshot_notice(
    passkeys: &Result<Vec<Passkey>, Error>,
    password: &Result<PasswordStatus, Error>,
) -> Option<&'static str> {
    if matches!(passkeys, Err(Error::Http(401))) || matches!(password, Err(Error::Http(401))) {
        Some("会话已失效，请重新登录。")
    } else if matches!(passkeys, Err(Error::Http(403))) || matches!(password, Err(Error::Http(403)))
    {
        Some("读取管理员 Passkey 状态需要管理员会话。")
    } else if matches!(passkeys, Err(Error::Http(404))) && matches!(password, Err(Error::Http(404)))
    {
        Some("此实例未配置 Passkey 管理入口。")
    } else {
        None
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="list-empty" role="status">{message}</p> }
}

#[component]
pub fn PasskeysView() -> impl IntoView {
    let passkeys = Action::new_local(|_: &()| async { bounded(api::get(PASSKEYS_PATH).await?) });
    let password = Action::new_local(|_: &()| api::get::<PasswordStatus>(password_login::PATH));
    let edit = RwSignal::new(None::<Edit>);
    let writing = RwSignal::new(false);
    let notice = RwSignal::new(None::<&'static str>);
    let busy = move || passkeys.pending().get() || password.pending().get() || writing.get();
    let action_disabled = Signal::derive(move || busy() || edit.with(Option::is_some));
    let requested = RwSignal::new(false);
    let offered = webauthn::available(Ceremony::Registration);
    let can_verify = webauthn::available(Ceremony::Authentication);
    let can_write = move |candidate: Option<&Edit>| {
        if passkeys.pending().get_untracked()
            || password.pending().get_untracked()
            || writing.get_untracked()
        {
            return false;
        }
        password.value().with_untracked(|status| {
            let Some(Ok(status)) = status else {
                return false;
            };
            passkeys.value().with_untracked(|keys| {
                if let Some(Edit::Password(change)) = candidate {
                    return change
                        .permits(status, keys.as_ref().and_then(|keys| keys.as_deref().ok()));
                }
                let Some(Ok(keys)) = keys else {
                    return false;
                };
                if keys.len() != status.passkeys {
                    return false;
                }
                match candidate {
                    Some(Edit::Remove(key)) => {
                        !status.disabled && unique_key(keys, &key.id) == Some(key)
                    }
                    Some(Edit::Register(proof)) => {
                        keys.len() < MAX_PASSKEYS && !keys.iter().any(|key| key.id == proof.id)
                    }
                    Some(Edit::Password(_)) => false,
                    None => keys.len() < MAX_PASSKEYS,
                }
            })
        })
    };
    let remove = Callback::new(move |key: Passkey| {
        let next = Edit::Remove(key);
        if edit.with_untracked(Option::is_none) && can_write(Some(&next)) {
            notice.set(None);
            edit.set(Some(next));
        }
    });
    let start = move |_| {
        if !offered || !edit.with_untracked(Option::is_none) || !can_write(None) {
            return;
        }
        writing.set(true);
        notice.set(Some("正在等待 Passkey 验证器…"));
        spawn_local(async move {
            match registration::begin().await {
                Ok(proof) => {
                    let _ = edit.try_set(Some(Edit::Register(Arc::new(proof))));
                    let _ = notice.try_set(None);
                }
                Err(message) => {
                    let _ = notice.try_set(Some(message));
                }
            }
            let _ = writing.try_set(false);
        });
    };
    let start_enable = move |_| {
        let next = Edit::Password(password_login::Change::Enable);
        if edit.with_untracked(Option::is_none) && can_write(Some(&next)) {
            notice.set(None);
            edit.set(Some(next));
        }
    };
    let start_disable = move |_| {
        if !can_verify
            || !edit.with_untracked(Option::is_none)
            || passkeys.pending().get_untracked()
            || password.pending().get_untracked()
            || writing.get_untracked()
        {
            return;
        }
        let ready = password.value().with_untracked(|value| {
            passkeys.value().with_untracked(|rows| match (value, rows) {
                (Some(Ok(value)), Some(Ok(rows))) => can_verify_disable(value, rows),
                _ => false,
            })
        });
        if !ready {
            return;
        }
        writing.set(true);
        notice.set(Some("请在当前管理入口完成 Passkey 验证。"));
        spawn_local(async move {
            match password_login::verify_disable().await {
                Ok(key) => {
                    let _ = notice.try_set(None);
                    let _ =
                        edit.try_set(Some(Edit::Password(password_login::Change::Disable(key))));
                }
                Err(message) => {
                    let _ = notice.try_set(Some(message));
                }
            }
            let _ = writing.try_set(false);
        });
    };
    let submit = Callback::new(move |submission: Submission| {
        if !edit.with_untracked(|edit| {
            edit.as_ref()
                .is_some_and(|current| current.same_target(&submission.edit))
        }) || !can_write(Some(&submission.edit))
        {
            return;
        }
        let Submission {
            edit: operation,
            name,
            password: typed_password,
        } = submission;
        edit.set(None);
        writing.set(true);
        notice.set(Some(match &operation {
            Edit::Register(_) => "正在保存 Passkey…",
            Edit::Remove(_) => "正在删除 Passkey…",
            Edit::Password(_) => "正在切换密码登录…",
        }));
        spawn_local(async move {
            let result = match operation {
                Edit::Register(proof) => {
                    registration::save::<Vec<Passkey>>(&proof, &name, &typed_password)
                        .await
                        .and_then(bounded)
                        .and_then(|keys| {
                            unique_key(&keys, &proof.id)
                                .filter(|key| key.name == name)
                                .ok_or(Error::BadResponse)?;
                            Ok(Saved::Registration(keys))
                        })
                }
                Edit::Remove(key) => {
                    let path = format!("{PASSKEYS_PATH}/{}", key.id);
                    api::delete_json::<Vec<Passkey>>(
                        &path,
                        &Password {
                            password: &typed_password,
                        },
                    )
                    .await
                    .and_then(bounded)
                    .and_then(|keys| {
                        (!keys.iter().any(|remaining| remaining.id == key.id))
                            .then_some(Saved::Removal)
                            .ok_or(Error::BadResponse)
                    })
                }
                Edit::Password(change) => password_login::save(&change, &typed_password)
                    .await
                    .map(Saved::Password),
            };
            drop(typed_password);
            let refresh_session = matches!(&result, Ok(Saved::Password(saved)) if !saved.disabled)
                && api::session().await.map_or(true, |session| {
                    session.role != api::Role::Admin || session.requires_password_change()
                });
            if writing.try_set(false).is_some() {
                return;
            }
            if refresh_session {
                let _ = passkeys.value().try_set(None);
                let _ = password.value().try_set(None);
                let _ = notice.try_set(Some("密码登录已恢复。正在重新核对管理员会话…"));
                if let Some(window) = web_sys::window() {
                    let _ = window.location().reload();
                }
                return;
            }
            match result {
                Ok(Saved::Removal) => {
                    let _ = passkeys.value().try_set(None);
                    let _ = password.value().try_set(None);
                    let _ = notice.try_set(Some("Passkey 已删除，会话已失效。请重新登录。"));
                    if let Some(window) = web_sys::window() {
                        let _ = window.location().reload();
                    }
                }
                Ok(Saved::Registration(keys)) => {
                    let _ = passkeys.value().try_set(Some(Ok(keys)));
                    let _ = notice.try_set(Some("Passkey 已登记。"));
                    password.dispatch(());
                }
                Ok(Saved::Password(saved)) => {
                    let message = if saved.disabled {
                        "密码登录已停用。"
                    } else {
                        "密码登录已恢复。"
                    };
                    let _ = password.value().try_set(Some(Ok(saved)));
                    let _ = notice.try_set(Some(message));
                }
                Err(error) => {
                    if !matches!(&error, Error::Http(400 | 403 | 429)) {
                        let _ = passkeys.value().try_set(None);
                        let _ = password.value().try_set(None);
                    }
                    let _ = notice.try_set(Some(write_notice(&error)));
                }
            }
        });
    });

    view! {
        <section id="passkeys-panel" class="module-panel configuration-panel"
            aria-labelledby="passkeys-heading" aria-busy=move || busy().to_string()>
            <div class="overview-heading">
                <h2 id="passkeys-heading">"管理员 Passkey"</h2>
                <button type="button" class="quiet" disabled=busy on:click=move |_| {
                    if !passkeys.pending().get_untracked() && !password.pending().get_untracked() && !writing.get_untracked() {
                        requested.set(true);
                        edit.set(None);
                        notice.set(None);
                        passkeys.dispatch(());
                        password.dispatch(());
                    }
                }>{move || if requested.get() { "刷新 Passkey 状态" } else { "读取 Passkey 状态" }}</button>
            </div>
            {move || {
                if passkeys.pending().get() || password.pending().get() {
                    return status("正在读取 Passkey 状态…").into_any();
                }
                passkeys.value().with(|keys| password.value().with(|password_status| {
                    let (Some(keys), Some(password_status)) = (keys.as_ref(), password_status.as_ref()) else {
                        return ().into_any();
                    };
                    if let Some(notice) = snapshot_notice(keys, password_status) {
                        return status(notice).into_any();
                    }
                    let consistent = match (keys, password_status) {
                        (Ok(keys), Ok(password)) => keys.len() == password.passkeys,
                        _ => false,
                    };
                    let show_register = consistent
                        && matches!(keys, Ok(keys) if keys.len() < MAX_PASSKEYS);
                    let allow_remove = consistent
                        && matches!(password_status, Ok(status) if !status.disabled);
                    let allow_enable = matches!(password_status, Ok(status) if status.disabled);
                    let allow_disable = can_verify && matches!(
                        (password_status, keys), (Ok(password), Ok(keys)) if can_verify_disable(password, keys)
                    );
                    let password_status = match password_status {
                        Ok(password_status) => password_details(password_status).into_any(),
                        Err(Error::Http(404)) => status("密码登录状态不可用。").into_any(),
                        Err(error) => status(error.notice()).into_any(),
                    };
                    let inventory = match keys {
                        Ok(keys) if keys.is_empty() => status("当前管理入口暂无 Passkey。").into_any(),
                        Ok(keys) => passkey_table(keys, allow_remove.then_some(remove), action_disabled).into_any(),
                        Err(Error::Http(404)) => status("Passkey 清单不可用。").into_any(),
                        Err(error) => status(error.notice()).into_any(),
                    };
                    view! {
                        {password_status}
                        {inventory}
                        {(consistent && !allow_remove).then(|| status(
                            "密码登录已停用。删除会使当前会话失效，请先恢复密码登录。"
                        ))}
                        {allow_enable.then(|| view! {
                            <button type="button" class="quiet" disabled=move || action_disabled.get()
                                on:click=start_enable>"恢复密码登录"</button>
                        })}
                        {allow_disable.then(|| view! {
                            <button type="button" class="quiet" disabled=move || action_disabled.get()
                                on:click=start_disable>"验证 Passkey 后停用密码登录"</button>
                        })}
                        {(show_register && offered).then(|| view! {
                            <button class="quiet" type="button"
                                disabled=move || busy() || edit.with(Option::is_some)
                                on:click=start>"登记 Passkey"</button>
                        })}
                        {(show_register && !offered).then(|| status("登记 Passkey 需要支持 WebAuthn 的浏览器和安全地址。"))}
                    }.into_any()
                }))
            }}
            {move || edit.with(|current| current.as_ref().cloned().map(|operation| {
                credentials_form(operation, submit, Callback::new(move |_| edit.set(None)))
            }))}
            {move || notice.get().map(status)}
        </section>
    }
}

fn can_verify_disable(password: &PasswordStatus, keys: &[Passkey]) -> bool {
    !password.disabled
        && keys.len() == password.passkeys
        && keys.iter().any(|key| unique_key(keys, &key.id).is_some())
}

fn password_details(password: &PasswordStatus) -> impl IntoView + use<> {
    let label = if password.disabled {
        "已停用"
    } else {
        "已启用"
    };
    let count = password.passkeys;
    view! {
        <dl class="metrics system-details">
            <div><dt>"密码登录"</dt><dd>{label}</dd></div>
            <div><dt>"已登记 Passkey 数量"</dt><dd>{count}</dd></div>
        </dl>
    }
}

fn credentials_form(
    operation: Edit,
    submit: Callback<Submission>,
    cancel: Callback<()>,
) -> impl IntoView {
    let name = NodeRef::<html::Input>::new();
    let password = NodeRef::<html::Input>::new();
    let notice = RwSignal::new(None);
    let (heading, button, detail) =
        match &operation {
            Edit::Register(_) => ("保存新 Passkey", "保存 Passkey", ().into_any()),
            Edit::Remove(key) => {
                let name = key.name().to_owned();
                ("确认删除 Passkey", "删除 Passkey", view! {
                <p>"目标 Passkey "<bdi>{name}</bdi>"。删除后现有会话会失效，需要重新登录。"</p>
            }.into_any())
            }
            Edit::Password(password_login::Change::Enable) => (
                "确认恢复密码登录",
                "恢复密码登录",
                view! {
                    <p>"恢复后可以使用管理员密码登录，现有 Passkey 仍可使用。"</p>
                }
                .into_any(),
            ),
            Edit::Password(password_login::Change::Disable(key)) => {
                let name = key.name().to_owned();
                ("确认停用密码登录", "停用密码登录", view! {
                <p>"当前入口已验证 "<bdi>{name}</bdi>"。停用后请保留此 Passkey 用于登录。"</p>
            }.into_any())
            }
        };
    let registering = matches!(operation, Edit::Register(_));
    view! {
        <form class="configuration-panel" method="post" aria-labelledby="passkey-edit-heading"
            on:submit=move |event: leptos::ev::SubmitEvent| {
                event.prevent_default();
                let typed_password = take_secret(password).unwrap_or_default();
                let name = name.get_untracked().map_or_else(String::new, |field| field.value());
                let name = name.trim();
                if registering && !valid_name(name) {
                    notice.set(Some("请输入最多 40 个字符的 Passkey 名称。"));
                    return;
                }
                if typed_password.is_empty() || typed_password.len() > MAX_PASSWORD_BYTES {
                    notice.set(Some("请输入当前管理员密码。"));
                    return;
                }
                submit.run(Submission {
                    edit: operation.clone(),
                    name: name.to_owned(),
                    password: typed_password,
                });
            }>
            <h3 id="passkey-edit-heading">{heading}</h3>
            {detail}
            {registering.then(|| view! {
                <label for="passkey-name">"Passkey 名称"</label>
                <input id="passkey-name" type="text" maxlength="80" node_ref=name required/>
            })}
            <label for="passkey-edit-password">"当前管理员密码"</label>
            <input id="passkey-edit-password" type="password" maxlength="72"
                autocomplete="current-password" node_ref=password required/>
            <div class="overview-heading">
                <button type="submit">{button}</button>
                <button type="button" class="quiet" on:click=move |_| cancel.run(())>"取消"</button>
            </div>
            {move || notice.get().map(status)}
        </form>
    }
}

fn passkey_table(
    passkeys: &[Passkey],
    remove: Option<Callback<Passkey>>,
    disabled: Signal<bool>,
) -> impl IntoView + use<> {
    let actions = remove.is_some();
    let rows = passkeys
        .iter()
        .map(|key| {
            let name = key.name().to_owned();
            let created = key.created_at().map(str::to_owned);
            let created = created.map_or_else(
                || view! { <span>"登记时间不可显示"</span> }.into_any(),
                |created| {
                    let datetime = created.clone();
                    view! { <time datetime=datetime>{created}</time> }.into_any()
                },
            );
            let action = actions.then(|| {
                let button = remove
                    .filter(|_| unique_key(passkeys, &key.id).is_some())
                    .map(|remove| {
                        let key = key.clone();
                        let label = format!("删除 Passkey · {name}");
                        view! {
                            <button type="button" class="quiet" aria-label=label
                                disabled=move || disabled.get()
                                on:click=move |_| remove.run(key.clone())>"删除"</button>
                        }
                    });
                view! { <td>{button}</td> }
            });
            view! { <tr><th scope="row"><bdi>{name}</bdi></th><td>{created}</td>{action}</tr> }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="当前管理入口的 Passkey">
                <thead><tr><th scope="col">"名称"</th><th scope="col">"登记时间"</th>
                    {actions.then(|| view! { <th scope="col">"操作"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkey_display_uses_only_bounded_safe_labels_and_dates() {
        let mut key: Passkey = serde_json::from_value(serde_json::json!({
            "id": "credential-id", "name": " 日常验证器 ",
            "createdAt": "2026-12-01T00:00:00.123456789+05:45",
        }))
        .unwrap();
        assert_eq!(key.name(), "日常验证器");
        assert!(key.created_at().is_some());
        key.name = "工作 / 参考\\验证器".to_owned();
        assert_eq!(key.name(), "工作 / 参考\\验证器");
        for name in ["line\nbreak".to_owned(), "密".repeat(41)] {
            key.name = name;
            assert_eq!(key.name(), "名称不可显示");
        }
        key.created_at = "2026-12-01T00:00:00Z/private".to_owned();
        assert!(key.created_at().is_none());
    }

    #[test]
    fn expired_session_and_unmounted_routes_are_not_empty_inventories() {
        let keys = Ok(Vec::new());
        let expiry = Err(Error::Http(401));
        assert_eq!(
            snapshot_notice(&keys, &expiry),
            Some("会话已失效，请重新登录。")
        );
        assert_eq!(
            snapshot_notice(&Err(Error::Http(404)), &Err(Error::Http(404))),
            Some("此实例未配置 Passkey 管理入口。"),
        );
        let password: PasswordStatus =
            serde_json::from_str(r#"{"disabled":false,"passkeys":0}"#).unwrap();
        assert!(!password.disabled);
        assert_eq!(password.passkeys, 0);
        assert!(snapshot_notice(&keys, &Ok(password)).is_none());
    }

    #[test]
    fn privileged_edit_accepts_only_unique_url_safe_passkey_identifiers() {
        let mut keys = vec![Passkey {
            id: "tool-encoded_A".to_owned(),
            name: "钥匙".to_owned(),
            created_at: "2026-12-02T00:00:00Z".to_owned(),
        }];
        assert_eq!(unique_key(&keys, "tool-encoded_A").unwrap().name(), "钥匙");
        for invalid in ["", "A", "../other", "key/abc", "%61z", "key="] {
            assert!(!valid_id(invalid), "{invalid}");
        }
        keys.push(keys[0].clone());
        assert!(unique_key(&keys, "tool-encoded_A").is_none());
        assert!(bounded(vec![keys[0].clone(); MAX_PASSKEYS + 1]).is_err());
    }
}
