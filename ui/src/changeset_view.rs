use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

#[derive(Deserialize)]
struct HoldStatus {
    active: bool,
    pending: Vec<serde::de::IgnoredAny>,
}

#[component]
pub fn ChangesetView() -> impl IntoView {
    let status = Action::new_local(|_: &()| api::get::<HoldStatus>("api/system/access-path"));
    view! {
        <section class="module-panel" aria-labelledby="changeset-heading"
            aria-busy=move || if status.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="changeset-heading">"批量变更暂缓状态"</h2>
                <button class="quiet" type="button" disabled=move || status.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() {
                            status.dispatch(());
                        }
                    }>
                    {move || if status.version().get() == 0 { "查看暂缓状态" } else { "刷新暂缓状态" }}
                </button>
            </div>
            {move || {
                if status.pending().get() {
                    return view! { <p class="help" role="status">"正在读取暂缓状态…"</p> }.into_any();
                }
                status.value().with(|value| match value {
                    None => ().into_any(),
                    Some(Ok(status)) => {
                        let label = if status.active { "暂缓已开启" } else { "暂缓未开启" };
                        let pending = status.pending.len();
                        view! {
                            <dl class="metrics system-details">
                                <div><dt>"暂缓状态"</dt><dd>{label}</dd></div>
                                <div><dt>"待处理项"</dt><dd>{pending}</dd></div>
                            </dl>
                        }.into_any()
                    }
                    Some(Err(error)) => {
                        let message = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            _ => error.notice(),
                        };
                        view! { <p class="help" role="status">{message}</p> }.into_any()
                    }
                })
            }}
        </section>
    }
}
