use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{
    Load, MetadataField, SavedTasksPage, TASKS_PATH, Task, ddns_notice,
    provider_catalog::PROVIDER_NAMES, status, valid_task_key,
};
use crate::api::{self, Error};

#[derive(Clone, Default, Serialize)]
pub(super) struct TaskDraft {
    key: String,
    name: String,
    provider: String,
}

impl TaskDraft {
    fn validate(mut self) -> Result<Self, &'static str> {
        if !valid_task_key(&self.key) {
            return Err("任务标识须为 1 至 64 个字母、数字、下划线或连字符。");
        }
        self.name = MetadataField::Name
            .normalize(&self.name)
            .ok_or("请输入名称，最多 128 个字符，且不可包含控制字符。")?
            .to_owned();
        if !PROVIDER_NAMES.contains(&self.provider.as_str()) {
            return Err("请选择 DNS 提供商。");
        }
        Ok(self)
    }

    fn saved_differences(&self, task: &Task) -> Option<Vec<&'static str>> {
        if task.key != self.key {
            return None;
        }
        Some(
            [
                (task.name != self.name, "名称"),
                (task.provider != self.provider, "DNS 提供商"),
                (task.enable, "停用状态"),
                (task.record_count != 0, "记录数"),
            ]
            .into_iter()
            .filter_map(|(differs, label)| differs.then_some(label))
            .collect(),
        )
    }

    pub(super) fn verification_view(&self, task: &Task) -> AnyView {
        let Some(differences) = self.saved_differences(task) else {
            return ().into_any();
        };
        view! {
            <section aria-labelledby="ddns-draft-verification-heading">
                <h4 id="ddns-draft-verification-heading">"草稿公开配置核对"</h4>
                {if differences.is_empty() {
                    status("已保存的名称、提供商、停用状态和记录数与提交一致。")
                } else {
                    view! {
                        <p class="configuration-message" role="status">"已保存的公开配置与本次提交不同。"</p>
                        <ul aria-label="与草稿提交不同的字段">
                            {differences.into_iter().map(|label| view! { <li>{label}</li> }).collect_view()}
                        </ul>
                    }.into_any()
                }}
            </section>
        }.into_any()
    }
}

#[derive(Deserialize)]
struct DraftReceipt {
    key: String,
}

impl DraftReceipt {
    fn confirm(self, key: &str) -> Result<(), Error> {
        if self.key == key {
            Ok(())
        } else {
            Err(Error::BadResponse)
        }
    }
}

enum DraftEdit {
    Closed,
    Editing,
    Review(TaskDraft),
    Saving,
}

#[component]
pub(super) fn TaskDraftView(
    busy: Memo<bool>,
    saving: RwSignal<bool>,
    list: RwSignal<Option<Load<SavedTasksPage>>>,
    loaded: RwSignal<Option<Load<Task>>>,
    notice: RwSignal<Option<(String, &'static str)>>,
    verification: RwSignal<Option<TaskDraft>>,
) -> impl IntoView {
    let edit = RwSignal::new(DraftEdit::Closed);
    let draft = RwSignal::new(TaskDraft::default());
    let validation = RwSignal::new(None::<&'static str>);
    let review = move |event: SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() || !edit.with_untracked(|state| matches!(state, DraftEdit::Editing))
        {
            return;
        }
        match draft.get_untracked().validate() {
            Ok(draft) => edit.set(DraftEdit::Review(draft)),
            Err(reason) => validation.set(Some(reason)),
        }
    };
    let create = move |_| {
        if saving.get_untracked() || busy.get_untracked() {
            return;
        }
        let Some(request) = edit.with_untracked(|state| match state {
            DraftEdit::Review(draft) => Some(draft.clone()),
            _ => None,
        }) else {
            return;
        };
        batch(|| {
            notice.set(None);
            saving.set(true);
            edit.set(DraftEdit::Saving);
        });
        spawn_local(async move {
            let outcome = api::post::<DraftReceipt>(TASKS_PATH, &request)
                .await
                .and_then(|receipt| receipt.confirm(&request.key));
            let can_verify = matches!(
                outcome,
                Ok(()) | Err(Error::Connection | Error::BadResponse | Error::Http(409 | 500..=599))
            );
            let message = match outcome {
                Ok(()) => "停用草稿已保存。请按同一任务标识读取核对。",
                Err(Error::Http(409)) => "任务标识已占用，或配置已变更。请先按该标识读取核对。",
                Err(Error::Http(403)) => "当前会话无权创建任务草稿。",
                Err(Error::Http(400)) => "草稿未保存。请核对任务标识、名称和提供商。",
                Err(Error::Connection | Error::BadResponse | Error::Http(500..=599)) => {
                    "无法确认草稿是否保存。请先按同一任务标识读取核对。"
                }
                Err(error) => ddns_notice(error, "此实例未提供 DDNS 草稿创建。"),
            };
            batch(|| {
                let _ = loaded.try_set(None);
                let _ = list.try_set(None);
                let key = request.key.clone();
                let _ = verification.try_set(can_verify.then_some(request));
                let _ = notice.try_set(Some((key, message)));
                let _ = edit.try_set(DraftEdit::Closed);
                let _ = saving.try_set(false);
            });
        });
    };

    view! {
        {move || edit.with(|state| match state {
            DraftEdit::Closed => view! {
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| {
                        if !busy.get_untracked() {
                            batch(|| {
                                draft.set(TaskDraft::default());
                                validation.set(None);
                                edit.set(DraftEdit::Editing);
                            });
                        }
                    }>"新建停用任务草稿"</button>
            }.into_any(),
            DraftEdit::Editing => view! {
                <form class="perf-card-body" on:submit=review>
                    <label for="ddns-draft-key">"任务标识"</label>
                    <input id="ddns-draft-key" type="text" maxlength="64" required
                        pattern=r"[A-Za-z0-9_\-]{1,64}" autocomplete="off" spellcheck="false"
                        prop:value=move || draft.with(|draft| draft.key.clone())
                        on:input=move |event| {
                            draft.update(|draft| draft.key = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <label for="ddns-draft-name">"名称"</label>
                    <input id="ddns-draft-name" type="text" maxlength="256" required
                        prop:value=move || draft.with(|draft| draft.name.clone())
                        on:input=move |event| {
                            draft.update(|draft| draft.name = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <label for="ddns-draft-provider">"DNS 提供商"</label>
                    <select id="ddns-draft-provider" required
                        prop:value=move || draft.with(|draft| draft.provider.clone())
                        on:change=move |event| {
                            draft.update(|draft| draft.provider = event_target_value(&event));
                            validation.set(None);
                        }>
                        <option value="">"选择提供商"</option>
                        {PROVIDER_NAMES.into_iter().map(|provider| {
                            let selected = draft.with_untracked(|draft| draft.provider == provider);
                            view! { <option value=provider selected=selected>{provider}</option> }
                        }).collect_view()}
                    </select>
                    {move || validation.get().map(status)}
                    <button type="submit" disabled=move || busy.get()>"核对停用草稿"</button>
                    <button type="button" class="quiet" on:click=move |_| edit.set(DraftEdit::Closed)>"取消"</button>
                </form>
            }.into_any(),
            DraftEdit::Review(draft) => {
                let TaskDraft { key, name, provider } = draft.clone();
                view! {
                    <dl class="metrics">
                        <div><dt>"任务标识"</dt><dd>{key}</dd></div>
                        <div><dt>"名称"</dt><dd>{name}</dd></div>
                        <div><dt>"DNS 提供商"</dt><dd>{provider}</dd></div>
                        <div><dt>"初始状态"</dt><dd>"停用"</dd></div>
                    </dl>
                    <button type="button" disabled=move || busy.get() on:click=create>"确认创建停用草稿"</button>
                    <button type="button" class="quiet" on:click=move |_| edit.set(DraftEdit::Editing)>"返回编辑"</button>
                }.into_any()
            }
            DraftEdit::Saving => status("正在创建停用任务草稿…"),
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn draft_request_is_bounded_to_public_fields_and_requires_an_exact_receipt() {
        let draft = |key: &str, name: &str, provider: &str| TaskDraft {
            key: key.into(),
            name: name.into(),
            provider: provider.into(),
        };
        let request = draft("wan-backup", "  备用网关  ", "cloudflare")
            .validate()
            .unwrap();
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({"key":"wan-backup","name":"备用网关","provider":"cloudflare"})
        );
        for invalid in [
            draft("batch-delete", "WAN", "cloudflare"),
            draft("wan/back", "WAN", "cloudflare"),
            draft(" wan ", "WAN", "cloudflare"),
            draft("wan", " ", "cloudflare"),
            draft("wan", &"界".repeat(129), "cloudflare"),
            draft("wan", "名称\n第二行", "cloudflare"),
            draft("wan", "WAN", "unknown"),
        ] {
            assert!(invalid.validate().is_err());
        }
        let receipt = |key: &str| DraftReceipt {
            key: key.to_owned(),
        };
        assert!(receipt("wan-backup").confirm("wan-backup").is_ok());
        assert!(matches!(
            receipt("other").confirm("wan-backup"),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn draft_readback_compares_only_visible_fields_for_the_exact_key() {
        let draft = TaskDraft {
            key: "wan-backup".into(),
            name: "备用网关".into(),
            provider: "cloudflare".into(),
        };
        let mut response = json!({
            "key":"wan-backup","name":"备用网关","provider":"cloudflare","group":"",
            "enable":false,"recordCount":0,
        });
        let decode =
            |value: &serde_json::Value| -> Task { serde_json::from_value(value.clone()).unwrap() };
        assert_eq!(draft.saved_differences(&decode(&response)), Some(vec![]));

        response["name"] = json!("Another gateway");
        response["provider"] = json!("dynv6");
        response["enable"] = json!(true);
        response["recordCount"] = json!(1);
        assert_eq!(
            draft.saved_differences(&decode(&response)),
            Some(vec!["名称", "DNS 提供商", "停用状态", "记录数"])
        );
        response["key"] = json!("other");
        assert_eq!(draft.saved_differences(&decode(&response)), None);
    }
}
