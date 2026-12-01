use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error, Role};

const MAX_ACCOUNTS: usize = 20;
const MAX_USERNAME_BYTES: usize = 64;

#[derive(Deserialize)]
struct Account {
    username: String,
    role: Role,
}

fn display_names(accounts: Vec<Account>) -> Vec<String> {
    accounts
        .into_iter()
        .filter(|account| {
            account.role == Role::Readonly
                && account.username.len() <= MAX_USERNAME_BYTES
                && !account.username.trim().is_empty()
                && !account.username.chars().any(char::is_control)
        })
        .take(MAX_ACCOUNTS)
        .map(|account| account.username)
        .collect()
}

#[component]
pub fn ReadonlyAccountsView() -> impl IntoView {
    let accounts = Action::new_local(|_: &()| async {
        api::get::<Vec<Account>>("api/account/users")
            .await
            .map(display_names)
    });
    let requested = RwSignal::new(false);

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="readonly-accounts-heading"
            aria-busy=move || accounts.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="readonly-accounts-heading">"只读账号"</h2>
                <button type="button" class="quiet" disabled=move || accounts.pending().get()
                    on:click=move |_| {
                        if !accounts.pending().get_untracked() {
                            requested.set(true);
                            accounts.dispatch(());
                        }
                    }>{move || if requested.get() { "刷新只读账号" } else { "查看只读账号" }}</button>
            </div>
            {move || {
                if accounts.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取只读账号…"</p>
                    }.into_any();
                }
                accounts.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => view! {
                        <p class="list-empty" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(names)) if names.is_empty() => view! {
                        <p class="list-empty" role="status">"暂无只读账号。"</p>
                    }.into_any(),
                    Some(Ok(names)) => account_names(names).into_any(),
                })
            }}
        </section>
    }
}

fn account_names(names: &[String]) -> impl IntoView + use<> {
    let rows = names
        .iter()
        .cloned()
        .map(|name| view! { <tr><td>{name}</td></tr> })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="已配置的只读账号">
                <thead><tr><th scope="col">"用户名"</th></tr></thead>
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
}
