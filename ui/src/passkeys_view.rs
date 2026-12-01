use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

const MAX_PASSKEYS: usize = 10;
const MAX_NAME_CHARS: usize = 40;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Passkey {
    name: String,
    created_at: String,
}

impl Passkey {
    fn name(&self) -> &str {
        let name = self.name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            "名称不可显示"
        } else {
            name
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

#[derive(Deserialize)]
struct PasswordStatus {
    disabled: bool,
    passkeys: usize,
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
    let passkeys = Action::new_local(|_: &()| async {
        let mut keys = api::get::<Vec<Passkey>>("api/account/passkeys").await?;
        keys.truncate(MAX_PASSKEYS);
        Ok::<_, Error>(keys)
    });
    let password =
        Action::new_local(|_: &()| api::get::<PasswordStatus>("api/account/password-login"));
    let busy = move || passkeys.pending().get() || password.pending().get();
    let requested = RwSignal::new(false);

    view! {
        <section id="passkeys-panel" class="module-panel configuration-panel"
            aria-labelledby="passkeys-heading" aria-busy=move || busy().to_string()>
            <div class="overview-heading">
                <h2 id="passkeys-heading">"管理员 Passkey"</h2>
                <button type="button" class="quiet" disabled=busy on:click=move |_| {
                    if !passkeys.pending().get_untracked() && !password.pending().get_untracked() {
                        requested.set(true);
                        passkeys.dispatch(());
                        password.dispatch(());
                    }
                }>{move || if requested.get() { "刷新 Passkey 状态" } else { "读取 Passkey 状态" }}</button>
            </div>
            {move || {
                if busy() {
                    return status("正在读取 Passkey 状态…").into_any();
                }
                passkeys.value().with(|keys| password.value().with(|password_status| {
                    let (Some(keys), Some(password_status)) = (keys.as_ref(), password_status.as_ref()) else {
                        return ().into_any();
                    };
                    if let Some(notice) = snapshot_notice(keys, password_status) {
                        return status(notice).into_any();
                    }
                    let password_status = match password_status {
                        Ok(password_status) => password_details(password_status).into_any(),
                        Err(Error::Http(404)) => status("密码登录状态不可用。").into_any(),
                        Err(error) => status(error.notice()).into_any(),
                    };
                    let inventory = match keys {
                        Ok(keys) if keys.is_empty() => status("当前管理入口暂无 Passkey。").into_any(),
                        Ok(keys) => passkey_table(keys).into_any(),
                        Err(Error::Http(404)) => status("Passkey 清单不可用。").into_any(),
                        Err(error) => status(error.notice()).into_any(),
                    };
                    view! { {password_status} {inventory} }.into_any()
                }))
            }}
        </section>
    }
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

fn passkey_table(passkeys: &[Passkey]) -> impl IntoView + use<> {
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
            view! { <tr><th scope="row"><bdi>{name}</bdi></th><td>{created}</td></tr> }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="当前管理入口的 Passkey">
                <thead><tr><th scope="col">"名称"</th><th scope="col">"登记时间"</th></tr></thead>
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
}
