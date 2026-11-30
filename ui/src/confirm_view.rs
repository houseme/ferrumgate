use std::net::IpAddr;

use leptos::prelude::*;
use serde::Deserialize;
use web_sys::Url;

use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Confirmation {
    active: bool,
    status: Phase,
    id: String,
    deadline: String,
    seconds_left: u64,
    modules: Vec<String>,
    rollback_origin: Option<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Phase {
    None,
    WaitRestart,
    Hold,
    Applying,
    Expired,
    RollingBack,
    #[serde(other)]
    Unknown,
}

impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::None => "当前没有待确认的配置变更。",
            Self::WaitRestart => "配置变更等待重启。",
            Self::Hold => "配置变更暂缓生效。",
            Self::Applying => "配置变更正在等待确认。",
            Self::Expired => "确认时限已过。",
            Self::RollingBack => "正在回退配置变更。",
            Self::Unknown => "配置确认状态未知。",
        }
    }
}

#[derive(Deserialize)]
struct Rollback {
    result: RollbackResult,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum RollbackResult {
    None,
    RolledBack,
}

#[component]
pub fn ConfirmView() -> impl IntoView {
    let read = Action::new_local(|_: &()| api::get::<Confirmation>("api/system/confirm"));
    let rollback = Action::new_local(|id: &String| {
        let id = id.clone();
        async move { api::post_if_match::<Rollback>("api/system/confirm/rollback", &id).await }
    });
    let armed = RwSignal::new(false);
    let busy = move || read.pending().get() || rollback.pending().get();
    read.dispatch(());

    view! {
        <section class="module-panel" aria-busy=move || if busy() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2>"配置确认"</h2>
                <button class="quiet" type="button" disabled=busy
                    on:click=move |_| {
                        if !read.pending().get_untracked() && !rollback.pending().get_untracked() {
                            armed.set(false);
                            rollback.value().set(None);
                            read.dispatch(());
                        }
                    }>"刷新确认状态"</button>
            </div>
            {move || {
                if read.pending().get() {
                    return view! { <p class="help" role="status">"正在读取配置确认状态…"</p> }.into_any();
                }
                if rollback.pending().get() {
                    return view! { <p class="help" role="status">"正在撤销配置变更…"</p> }.into_any();
                }
                if let Some(notice) = rollback.value().with(|value| value.as_ref().map(rollback_notice)) {
                    return view! { <p class="help" role="status">{notice}</p> }.into_any();
                }
                read.value().with(|value| match value.as_ref() {
                    None => view! {
                        <p class="help" role="status">"正在读取配置确认状态…"</p>
                    }.into_any(),
                    Some(Err(error)) => view! {
                        <p class="help" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(confirmation)) => {
                        let eligible = confirmation.active
                            && confirmation.status == Phase::WaitRestart
                            && !confirmation.id.is_empty()
                            && confirmation.rollback_origin.as_deref().is_some_and(is_direct_origin);
                        let id = confirmation.id.clone();
                        view! {
                            {confirmation_details(confirmation)}
                            {eligible.then(|| view! {
                                {move || if armed.get() {
                                    let id = id.clone();
                                    view! {
                                        <p class="help">"撤销这项待重启的设置将恢复此次保存前的模块开关。"</p>
                                        <div class="overview-heading">
                                            <button class="quiet" type="button"
                                                on:click=move |_| armed.set(false)>"取消"</button>
                                            <button type="button" on:click=move |_| {
                                                if armed.get_untracked()
                                                    && !read.pending().get_untracked()
                                                    && !rollback.pending().get_untracked()
                                                {
                                                    armed.set(false);
                                                    rollback.dispatch(id.clone());
                                                }
                                            }>"确认撤销"</button>
                                        </div>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button class="quiet" type="button"
                                            on:click=move |_| armed.set(true)>"撤销待重启变更"</button>
                                    }.into_any()
                                }}
                            })}
                        }.into_any()
                    }
                })
            }}
        </section>
    }
}

fn is_direct_origin(expected: &str) -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Some(base) = window
        .document()
        .and_then(|document| document.base_uri().ok().flatten())
        .and_then(|base| Url::new(&base).ok())
    else {
        return false;
    };
    let hostname = base.hostname();
    let ip = hostname
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&hostname);
    base.protocol() == "http:"
        && base.pathname() == "/"
        && ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        && base.origin() == expected
        && window
            .location()
            .origin()
            .is_ok_and(|origin| origin == expected)
}

fn confirmation_details(confirmation: &Confirmation) -> impl IntoView + use<> {
    let phase = if confirmation.active == (confirmation.status != Phase::None) {
        confirmation.status
    } else {
        Phase::Unknown
    };
    let modules = [
        ("ferrumgate", "全局设置"),
        ("portforward", "端口转发"),
        ("protoroute", "协议路由"),
        ("webservice", "Web 服务"),
    ]
    .into_iter()
    .filter_map(|(id, label)| {
        confirmation
            .modules
            .iter()
            .any(|module| module == id)
            .then_some(label)
    })
    .collect::<Vec<_>>()
    .join("、");
    let timed = matches!(phase, Phase::Applying | Phase::Expired)
        && !confirmation.deadline.is_empty()
        && confirmation.deadline.len() <= 48;
    let deadline = confirmation.deadline.clone();
    let deadline_attribute = deadline.clone();
    let remaining = confirmation.seconds_left;
    view! {
        <p class="help" role="status">{phase.label()}</p>
        {(!matches!(phase, Phase::None | Phase::Unknown) && (!modules.is_empty() || timed)).then(|| view! {
            <dl class="metrics system-details">
                {(!modules.is_empty()).then(|| view! { <div><dt>"涉及配置"</dt><dd>{modules}</dd></div> })}
                {timed.then(|| view! {
                    <div><dt>"确认截止时间"</dt><dd><time datetime=deadline_attribute>{deadline}</time></dd></div>
                    <div><dt>"读取时剩余秒数"</dt><dd>{remaining}</dd></div>
                })}
            </dl>
        })}
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        _ => error.notice(),
    }
}

fn rollback_notice(result: &Result<Rollback, Error>) -> &'static str {
    match result {
        Ok(Rollback {
            result: RollbackResult::RolledBack,
        }) => "已撤销待重启的配置变更。",
        Ok(Rollback {
            result: RollbackResult::None,
        }) => "这项变更已不存在，请刷新确认状态。",
        Err(Error::Http(409)) => "当前变更无法撤销，请刷新确认状态。",
        Err(error) => read_notice(error),
    }
}
