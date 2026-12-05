use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{Load, site_stats::valid_key, status};
use crate::api::{self, Error};

const MAX_SECONDS: u32 = 3_600;

#[derive(Deserialize)]
struct Saved {
    seconds: u32,
    revision: Option<String>,
}

#[derive(Serialize)]
struct Update {
    seconds: u32,
    revision: String,
}

#[derive(Deserialize)]
struct Receipt {
    seconds: u32,
}

fn parse_seconds(value: &str) -> Option<u32> {
    value.parse().ok().filter(|seconds| *seconds <= MAX_SECONDS)
}

async fn inspect(path: &str) -> Result<Saved, Error> {
    let saved: Saved = api::get(path).await?;
    if saved.seconds > MAX_SECONDS
        || saved.revision.as_deref().is_some_and(|revision| {
            revision.len() != 43
                || !revision
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        return Err(Error::BadResponse);
    }
    Ok(saved)
}

fn display_seconds(seconds: u32) -> String {
    if seconds == 0 {
        "关闭".into()
    } else {
        format!("{seconds} 秒")
    }
}

#[component]
pub(super) fn UpstreamReadIdle(
    listener: String,
    site: String,
    name: String,
    administrator: bool,
) -> impl IntoView {
    if !valid_key(&listener) || !valid_key(&site) {
        return status("无法读取此站点的上游读空闲超时。").into_any();
    }
    let path = format!("api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle");
    let details = RwSignal::new(Load::<Saved>::Pending);
    let busy = RwSignal::new(false);
    let draft = RwSignal::new(String::new());
    let proposed = RwSignal::new(None::<u32>);
    let notice = RwSignal::new(None::<&'static str>);
    let publish = move |observed: Result<Saved, Error>, message| {
        batch(|| {
            if let Ok(saved) = &observed {
                let _ = draft.try_set(saved.seconds.to_string());
            }
            let detail = observed.map_or_else(|error| Load::Failed(error.notice()), Load::Ready);
            let _ = details.try_set(detail);
            let _ = notice.try_set(message);
            let _ = busy.try_set(false);
        });
    };
    let read_path = path.clone();
    let load = move || {
        if busy.get_untracked() {
            return;
        }
        batch(|| {
            busy.set(true);
            details.set(Load::Pending);
            proposed.set(None);
            notice.set(None);
        });
        let path = read_path.clone();
        spawn_local(async move {
            publish(inspect(&path).await, None);
        });
    };
    load();
    let review = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if !administrator || busy.get_untracked() {
            return;
        }
        let Some(seconds) = draft.with_untracked(|value| parse_seconds(value)) else {
            notice.set(Some("请输入 0–3600 秒的整数。"));
            return;
        };
        if details.with_untracked(|state| {
            matches!(state, Load::Ready(saved) if saved.revision.is_some() && saved.seconds != seconds)
        }) {
            notice.set(None);
            proposed.set(Some(seconds));
        }
    };
    let save = move |_| {
        if !administrator || busy.get_untracked() {
            return;
        }
        let Some(seconds) = proposed.get_untracked() else {
            return;
        };
        let revision = details.with_untracked(|state| match state {
            Load::Ready(saved) if saved.seconds != seconds => saved.revision.clone(),
            _ => None,
        });
        let Some(revision) = revision else { return };
        busy.set(true);
        proposed.set(None);
        let path = path.clone();
        spawn_local(async move {
            let saved = api::put::<Receipt>(&path, &Update { seconds, revision }).await;
            let observed = inspect(&path).await;
            let message = match saved {
                Ok(receipt)
                    if receipt.seconds == seconds
                        && matches!(&observed, Ok(current) if current.seconds == seconds) =>
                {
                    "已保存并核对。重载或重启后生效。"
                }
                Err(Error::Http(409)) => "配置已变化。请核对重新读取的值后再确认。",
                Err(Error::Http(401 | 403)) => "当前会话无权修改上游读空闲超时。",
                _ => "无法确认保存结果。请核对重新读取的值。",
            };
            publish(observed, Some(message));
        });
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="web-upstream-read-idle-heading">
            <div class="list-toolbar">
                <h3 id="web-upstream-read-idle-heading">"上游读空闲超时 · "{name}</h3>
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| load()>"重新读取"</button>
            </div>
            {move || notice.get().map(status)}
            {move || details.with(|state| match state {
                Load::Pending => status("正在读取已保存的超时…").into_any(),
                Load::Failed(message) => status(message).into_any(),
                Load::Ready(saved) => {
                    let saved_value = display_seconds(saved.seconds);
                    let editable = administrator && saved.revision.is_some();
                    let save = save.clone();
                    view! {
                        <p>"已保存 "{saved_value}</p>
                        {move || editable.then(|| match proposed.get() {
                            Some(seconds) => view! {
                                <p>"确认保存 "{display_seconds(seconds)}"？重载或重启后生效。"</p>
                                <button type="button" disabled=move || busy.get() on:click=save.clone()>"确认保存"</button>
                                <button type="button" class="quiet" on:click=move |_| proposed.set(None)>"取消"</button>
                            }.into_any(),
                            None => view! {
                                <form class="configuration-toolbar" on:submit=review>
                                    <label for="web-upstream-read-idle-seconds">"响应体读空闲超时（秒，0 为关闭）"</label>
                                    <input id="web-upstream-read-idle-seconds" type="number" min="0" max="3600" step="1"
                                        prop:value=move || draft.get() disabled=move || busy.get()
                                        on:input=move |event| draft.set(event_target_value(&event))/>
                                    <button type="submit" disabled=move || busy.get()>"核对设置"</button>
                                </form>
                            }.into_any(),
                        })}
                    }.into_any()
                }
            })}
        </section>
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::parse_seconds;

    #[test]
    fn timeout_draft_requires_an_integer_in_range() {
        assert_eq!(parse_seconds("0"), Some(0));
        assert_eq!(parse_seconds("3600"), Some(3_600));
        for invalid in ["", "-1", "3601", "2.5", "1e2"] {
            assert_eq!(parse_seconds(invalid), None, "{invalid}");
        }
    }
}
