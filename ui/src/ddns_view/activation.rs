use leptos::prelude::*;
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

use super::{
    Load, SavedTasksPage, TASKS_PATH, Task, ddns_notice, saved_task_path, status, valid_task_key,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Observation {
    enable: bool,
    can_enable: bool,
    revision: String,
}

impl Observation {
    fn validate(self) -> Result<Self, Error> {
        if self.revision.len() == 43
            && self
                .revision
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }
}

#[derive(Deserialize)]
struct Receipt {
    enable: bool,
}

#[component]
pub(super) fn SavedTaskActivation(
    task_key: String,
    saved_enabled: bool,
    busy: Memo<bool>,
    pending: RwSignal<bool>,
    loaded: RwSignal<Option<Load<Task>>>,
    list: RwSignal<Option<Load<SavedTasksPage>>>,
    notice: RwSignal<Option<(String, &'static str)>>,
) -> impl IntoView {
    let path = StoredValue::new(saved_task_path(&task_key));
    let endpoint = StoredValue::new(
        valid_task_key(&task_key).then(|| format!("{TASKS_PATH}/{task_key}/enable-conditional")),
    );
    let task_key = StoredValue::new(task_key);
    let observation = RwSignal::new(None::<Observation>);
    let message = RwSignal::new(None::<&'static str>);
    let review = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(endpoint) = endpoint.get_value() else {
            return;
        };
        message.set(None);
        pending.set(true);
        spawn_local(async move {
            match api::get::<Observation>(&endpoint)
                .await
                .and_then(Observation::validate)
            {
                Ok(response) if response.enable != saved_enabled => {
                    batch(|| {
                        let _ = pending.try_set(false);
                        let _ = list.try_set(None);
                        let _ = notice.try_set(Some((
                            task_key.get_value(),
                            "任务启用状态已变化，请重新读取。",
                        )));
                        let _ = loaded.try_set(None);
                    });
                    return;
                }
                Ok(response) if !response.enable && !response.can_enable => {
                    let _ = message.try_set(Some(
                        "已保存任务未通过离线启用检查，请核对提供商、凭据及记录设置。",
                    ));
                }
                Ok(response) => {
                    let _ = observation.try_set(Some(response));
                }
                Err(error) => {
                    let _ = message.try_set(Some(ddns_notice(error, "此实例未提供条件启停。")));
                }
            }
            let _ = pending.try_set(false);
        });
    };
    let submit = move |_| {
        if busy.get_untracked() {
            return;
        }
        let (Some(path), Some(endpoint)) = (path.get_value(), endpoint.get_value()) else {
            return;
        };
        let Some((enable, revision)) = observation.with_untracked(|state| {
            state
                .as_ref()
                .map(|observed| (!observed.enable, observed.revision.clone()))
        }) else {
            return;
        };
        let key = task_key.get_value();
        observation.set(None);
        pending.set(true);
        spawn_local(async move {
            let response =
                api::put::<Receipt>(&endpoint, &json!({"enable":enable, "revision":revision}))
                    .await;
            let (observed, outcome) = match response {
                Ok(receipt) if receipt.enable == enable => match api::get::<Task>(&path).await {
                    Ok(task) if task.key == key && task.enable == enable => {
                        (Some(Load::Ready(task)), "已回读保存状态，重启后生效。")
                    }
                    _ => (None, "服务器已接受变更，回读未能确认保存状态，请重新读取。"),
                },
                Ok(_) => (None, Error::BadResponse.notice()),
                Err(Error::Http(409 | 412)) => (None, "已保存任务发生变化，请重新读取后再确认。"),
                Err(error) => (None, ddns_notice(error, "已保存任务不存在或无法修改。")),
            };
            batch(|| {
                let _ = pending.try_set(false);
                let _ = list.try_set(None);
                let _ = notice.try_set(Some((key, outcome)));
                let _ = loaded.try_set(observed);
            });
        });
    };

    view! {
        <section aria-labelledby="ddns-activation-heading">
            <h4 id="ddns-activation-heading">"任务启停"</h4>
            {move || {
                if observation.with(Option::is_some) {
                    view! {
                        <p class="help">{if saved_enabled { "下次重启后停用此任务。" } else { "下次重启后启用此任务。" }}</p>
                        <button type="button" class="quiet" disabled=move || busy.get() on:click=submit>"确认暂存"</button>
                        <button type="button" class="quiet" disabled=move || busy.get() on:click=move |_| observation.set(None)>"取消"</button>
                    }.into_any()
                } else {
                    view! {
                        <button type="button" class="quiet" disabled=move || busy.get() on:click=review>
                            {if saved_enabled { "检查停用" } else { "检查启用" }}
                        </button>
                    }.into_any()
                }
            }}
            {move || message.get().map(status)}
        </section>
    }
}
