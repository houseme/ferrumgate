use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpStatus {
    enabled: bool,
}

#[component]
pub fn TwoFactorView() -> impl IntoView {
    let status = Action::new_local(|_: &()| api::get::<TotpStatus>("api/account/totp"));

    view! {
        <section id="two-factor-panel" class="module-panel configuration-panel"
            aria-labelledby="two-factor-heading" aria-busy=move || status.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="two-factor-heading">"两步验证（TOTP）"</h2>
                <button type="button" class="quiet" disabled=move || status.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() {
                            status.dispatch(());
                        }
                    }>{move || if status.value().with(Option::is_some) {
                        "刷新两步验证状态"
                    } else {
                        "读取两步验证状态"
                    }}</button>
            </div>
            {move || {
                if status.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取两步验证状态…"</p>
                    }.into_any();
                }
                status.value().with(|value| match value.as_ref() {
                    None => ().into_any(),
                    Some(Ok(status)) => {
                        let enabled = status.enabled;
                        view! {
                            <p class="list-empty" role="status">
                                <span class="module-status" class:enabled=enabled>
                                    {if enabled { "已启用" } else { "未启用" }}
                                </span>
                            </p>
                        }.into_any()
                    }
                    Some(Err(error)) => {
                        let message = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            Error::Http(403) => "读取两步验证状态需要管理员会话。",
                            Error::Http(404) => "此实例未提供两步验证状态接口。",
                            _ => error.notice(),
                        };
                        view! { <p class="list-empty" role="status">{message}</p> }.into_any()
                    }
                })
            }}
        </section>
    }
}
