use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{Load, site_stats::valid_key, status};
use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedCa {
    ca_file: String,
    revision: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    ca_file: String,
    revision: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    ca_file: String,
}

fn valid_file(file: &str) -> bool {
    file.is_empty()
        || file.strip_suffix(".pem").is_some_and(|stem| {
            (1..=60).contains(&stem.len())
                && stem
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn ca_path(listener: &str, site: &str) -> Option<String> {
    (valid_key(listener) && valid_key(site))
        .then(|| format!("api/webservice/listeners/{listener}/sites/{site}/upstream-ca"))
}

impl SavedCa {
    fn validate(self) -> Result<Self, Error> {
        if !valid_file(&self.ca_file)
            || self.revision.as_deref().is_some_and(|revision| {
                revision.len() != 43
                    || !revision
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(404 | 405) => "站点已变化，或此版本尚未提供上游 CA 设置。",
        Error::Http(409) => "已保存站点须是启用证书校验的 HTTPS 代理。",
        Error::Http(401) => "会话已失效。请重新登录。",
        Error::Http(403) => "当前会话无权查看上游 CA 设置。",
        _ => error.notice(),
    }
}

async fn inspect(path: &str) -> Result<SavedCa, Error> {
    api::get::<SavedCa>(path).await?.validate()
}

fn save_notice(
    saved: Result<Receipt, Error>,
    observed: &Result<SavedCa, Error>,
    expected: &str,
) -> &'static str {
    match saved {
        Ok(receipt)
            if receipt.ca_file == expected
                && matches!(observed, Ok(current) if current.ca_file == expected) =>
        {
            "已保存并核对上游 CA。请重载或重启 Web 服务以应用。"
        }
        Err(Error::Http(409)) => "配置已变化。请核对重新读取的值后再确认。",
        Err(Error::Http(400)) => "保存校验失败。请核对配置目录中的 PEM 文件。",
        Err(Error::Http(401 | 403)) => "当前会话无权修改上游 CA 设置。",
        _ => "无法确认保存结果。请核对重新读取的值。",
    }
}

fn show_value(file: &str) -> &str {
    if file.is_empty() {
        "网关默认上游 TLS 信任"
    } else {
        file
    }
}

#[component]
pub(super) fn UpstreamCa(
    listener: String,
    site: String,
    name: String,
    administrator: bool,
) -> impl IntoView {
    let Some(path) = ca_path(&listener, &site) else {
        return status("无法读取此站点的上游 CA 设置。").into_any();
    };
    let details = RwSignal::new(Load::<SavedCa>::Pending);
    let busy = RwSignal::new(false);
    let draft = RwSignal::new(String::new());
    let proposed = RwSignal::new(None::<String>);
    let notice = RwSignal::new(None::<&'static str>);
    let publish = move |observed: Result<SavedCa, Error>, message| {
        batch(|| {
            if let Ok(ca) = &observed {
                let _ = draft.try_set(ca.ca_file.clone());
            }
            let detail =
                observed.map_or_else(|error| Load::Failed(read_notice(&error)), Load::Ready);
            let _ = details.try_set(detail);
            let _ = notice.try_set(message);
            let _ = busy.try_set(false);
        })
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
        let file = draft.with_untracked(|value| value.trim().to_owned());
        if !valid_file(&file) {
            notice.set(Some("请输入配置目录中的 PEM 文件名，或留空使用默认信任。"));
            return;
        }
        if details.with_untracked(
            |state| matches!(state, Load::Ready(ca) if ca.revision.is_some() && ca.ca_file != file),
        ) {
            notice.set(None);
            proposed.set(Some(file));
        }
    };
    let save = move |_| {
        if !administrator || busy.get_untracked() {
            return;
        }
        let Some(ca_file) = proposed.get_untracked() else {
            return;
        };
        let revision = details.with_untracked(|state| match state {
            Load::Ready(ca) if ca.ca_file != ca_file => ca.revision.clone(),
            _ => None,
        });
        let Some(revision) = revision else { return };
        batch(|| {
            busy.set(true);
            proposed.set(None);
            notice.set(None);
        });
        let path = path.clone();
        spawn_local(async move {
            let update = Update { ca_file, revision };
            let saved = api::put(&path, &update).await;
            let observed = inspect(&path).await;
            let message = save_notice(saved, &observed, &update.ca_file);
            publish(observed, Some(message));
        });
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="web-upstream-ca-heading">
            <div class="list-toolbar">
                <h3 id="web-upstream-ca-heading">"上游 CA · "{name}</h3>
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| load()>"重新读取上游 CA"</button>
            </div>
            {move || notice.get().map(status)}
            {move || details.with(|state| match state {
                Load::Pending => status("正在读取已保存的上游 CA…").into_any(),
                Load::Failed(message) => status(message).into_any(),
                Load::Ready(ca) => {
                    let value = show_value(&ca.ca_file).to_owned();
                    let editable = administrator && ca.revision.is_some();
                    let save = save.clone();
                    view! {
                        <p>"已保存的信任设置 "{value}</p>
                        {move || editable.then(|| match proposed.get() {
                            Some(file) => view! {
                                <p>"确认保存 "{show_value(&file).to_owned()}"？重载或重启后应用。"</p>
                                <button type="button" disabled=move || busy.get() on:click=save.clone()>"确认保存上游 CA"</button>
                                <button type="button" class="quiet" on:click=move |_| proposed.set(None)>"取消"</button>
                            }.into_any(),
                            None => view! {
                                <form class="configuration-toolbar" on:submit=review>
                                    <label for="web-upstream-ca-file">"配置目录 PEM 文件名"</label>
                                    <input id="web-upstream-ca-file" type="text" maxlength="64"
                                        prop:value=move || draft.get() disabled=move || busy.get()
                                        on:input=move |event| draft.set(event_target_value(&event))/>
                                    <button type="submit" disabled=move || busy.get()>"核对上游 CA"</button>
                                </form>
                                <p class="help">"自定义 CA 为此站点提供独立信任。留空使用网关默认上游 TLS 信任。"</p>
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
    use super::*;

    #[test]
    fn accepts_only_a_local_pem_basename_or_default_trust() {
        for file in ["", "Private_CA-1.pem"] {
            assert!(valid_file(file));
        }
        for file in [
            "../ca.pem",
            "/ca.pem",
            ".pem",
            "a.b.pem",
            "a%2Fb.pem",
            "a.PEM",
            " ca.pem",
        ] {
            assert!(!valid_file(file));
        }
        assert!(ca_path("listener", "site_1").is_some());
        assert!(ca_path("x/other", "site").is_none());
    }

    #[test]
    fn save_confirmation_requires_matching_receipt_and_readback() {
        let observed = Ok(SavedCa {
            ca_file: "test.pem".into(),
            revision: None,
        });
        assert!(
            save_notice(
                Ok(Receipt {
                    ca_file: "test.pem".into()
                }),
                &observed,
                "test.pem"
            )
            .contains("已保存并核对")
        );
        assert!(
            !save_notice(Ok(Receipt { ca_file: "".into() }), &observed, "test.pem")
                .contains("已保存并核对")
        );
    }
}
