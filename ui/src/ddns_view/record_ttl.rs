use leptos::{html, prelude::*};
use serde::Serialize;
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{
    DNS_RECORD_TYPES, Error, MetadataAck, Record, RecordInventory, api, ddns_notice,
    finish_record_inventory, records_path, status, valid_task_key,
};

#[derive(Clone, Copy)]
pub(super) struct Editor {
    step: RwSignal<Step>,
    draft: RwSignal<String>,
    notice: RwSignal<Option<&'static str>>,
    busy: Memo<bool>,
}

enum Step {
    Closed,
    Edit(Record),
    Review(Record, u32),
    Saving,
}

#[derive(Serialize)]
struct TtlUpdate<'a> {
    expected: &'a Record,
    ttl: u32,
}

impl Editor {
    pub(super) fn new(busy: Memo<bool>) -> Self {
        Self {
            step: RwSignal::new(Step::Closed),
            draft: RwSignal::new(String::new()),
            notice: RwSignal::new(None),
            busy,
        }
    }

    pub(super) fn clear(self) {
        batch(|| {
            self.step.set(Step::Closed);
            self.notice.set(None);
        });
    }

    pub(super) fn action(self, record: &Record) -> AnyView {
        if !valid_task_key(&record.key) || !DNS_RECORD_TYPES.contains(&record.typ.as_str()) {
            return ().into_any();
        }
        let record = record.clone();
        let label = format!("修改记录 {} 的 TTL", record.key);
        view! {
            <button type="button" class="quiet" aria-label=label
                disabled=move || self.busy.get()
                on:click=move |_| {
                    if !self.busy.get_untracked() {
                        batch(|| {
                            self.draft.set(record.ttl.to_string());
                            self.notice.set(None);
                            self.step.set(Step::Edit(record.clone()));
                        });
                    }
                }>"修改 TTL"</button>
        }
        .into_any()
    }

    pub(super) fn view(
        self,
        task_key: String,
        inventory_path: String,
        inventory: RwSignal<RecordInventory>,
        pending: RwSignal<bool>,
        page: RwSignal<usize>,
        count_matches: impl Fn(&[Record]) -> usize + Copy + Send + 'static,
    ) -> AnyView {
        let task_key = StoredValue::new(task_key);
        let inventory_path = StoredValue::new(inventory_path);
        let review = move |event: SubmitEvent| {
            event.prevent_default();
            if self.busy.get_untracked() {
                return;
            }
            let Some(record) = self.step.with_untracked(|step| match step {
                Step::Edit(record) => Some(record.clone()),
                _ => None,
            }) else {
                return;
            };
            let Some(ttl) = self.draft.with_untracked(|draft| parse_ttl(draft)) else {
                self.notice
                    .set(Some("请输入 0 至 4294967295 之间的整数秒数。"));
                return;
            };
            if ttl == record.ttl {
                self.notice.set(Some("TTL 尚未修改。"));
                return;
            }
            self.notice.set(None);
            self.step.set(Step::Review(record, ttl));
        };
        let save = move |_| {
            if self.busy.get_untracked() {
                return;
            }
            let Some((record, ttl)) = self.step.with_untracked(|step| match step {
                Step::Review(record, ttl) => Some((record.clone(), *ttl)),
                _ => None,
            }) else {
                return;
            };
            let Some(path) = task_key.with_value(|key| ttl_path(key, &record.key)) else {
                return;
            };
            if !inventory.with_untracked(|state| {
                state.error.is_none()
                    && state
                        .snapshot
                        .as_ref()
                        .is_some_and(|records| observes_record(records, &record))
            }) {
                self.step.set(Step::Closed);
                self.notice
                    .set(Some("已保存的记录已变化，请刷新记录后再编辑。"));
                return;
            }
            let read_path = inventory_path.get_value();
            batch(|| {
                pending.set(true);
                inventory.update(|state| {
                    state.reading = true;
                    state.snapshot = None;
                });
                self.step.set(Step::Saving);
            });
            spawn_local(async move {
                let outcome = api::put::<MetadataAck>(
                    &path,
                    &TtlUpdate {
                        expected: &record,
                        ttl,
                    },
                )
                .await;
                let response = api::get::<Vec<Record>>(&read_path).await;
                let message = write_notice(outcome, &response, &Record { ttl, ..record });
                batch(|| {
                    let _ = self.step.try_set(Step::Closed);
                    let _ = self.notice.try_set(Some(message));
                    finish_record_inventory(inventory, pending, page, response, count_matches);
                });
            });
        };
        view! {
            {move || self.notice.get().map(status)}
            {move || self.step.with(|step| match step {
                Step::Closed => ().into_any(),
                Step::Saving => status("正在保存 TTL 并重新读取记录…"),
                Step::Edit(record) | Step::Review(record, _) => {
                    let sub = if record.sub.is_empty() { "@" } else { &record.sub };
                    let target = format!("记录 {}（{}，{}，{}）", record.key, record.zone, sub, record.typ);
                    let current = record.ttl;
                    let body = match step {
                        Step::Edit(_) => {
                            let input = NodeRef::<html::Input>::new();
                            input.on_load(|input| {
                                let _ = input.focus();
                            });
                            view! {
                                <form class="configuration-toolbar" on:submit=review>
                                    <label for="ddns-saved-ttl">"新 TTL（秒）"</label>
                                    <input id="ddns-saved-ttl" node_ref=input type="text" inputmode="numeric"
                                        required maxlength="10" prop:value=move || self.draft.get()
                                        disabled=move || self.busy.get()
                                        on:input=move |event| {
                                            self.draft.set(event_target_value(&event));
                                            self.notice.set(None);
                                        }/>
                                    <button type="submit" disabled=move || self.busy.get()>"核对修改"</button>
                                </form>
                                <p class="help">"输入 0 使用 DNS 提供商的默认 TTL。"</p>
                            }.into_any()
                        }
                        Step::Review(_, ttl) => view! {
                            <p>"将已保存的 TTL 从 "{current}" 秒改为 "{*ttl}" 秒，重启后生效。"</p>
                            <button type="button" disabled=move || self.busy.get()
                                on:click=save>"确认保存 TTL"</button>
                        }.into_any(),
                        _ => unreachable!(),
                    };
                    view! {
                        <div class="configuration-panel" aria-labelledby="ddns-saved-ttl-heading">
                            <h4 id="ddns-saved-ttl-heading">{target}</h4>
                            {body}
                            <button type="button" class="quiet" disabled=move || self.busy.get()
                                on:click=move |_| self.clear()>"取消"</button>
                        </div>
                    }.into_any()
                }
            })}
        }
        .into_any()
    }
}

fn ttl_path(task: &str, record: &str) -> Option<String> {
    let prefix = records_path(task)?;
    valid_task_key(record).then(|| format!("{prefix}/{record}/ttl"))
}

fn parse_ttl(raw: &str) -> Option<u32> {
    if raw.len() > 10 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn observes_record(records: &[Record], expected: &Record) -> bool {
    let mut matches = records.iter().filter(|record| record.key == expected.key);
    matches.next() == Some(expected) && matches.next().is_none()
}

fn write_notice(
    outcome: Result<MetadataAck, Error>,
    readback: &Result<Vec<Record>, Error>,
    expected: &Record,
) -> &'static str {
    match outcome {
        Ok(ack) if ack.ok => match readback {
            Ok(records)
                if records.len() <= super::RECORD_LIMIT && observes_record(records, expected) =>
            {
                "TTL 已保存并核对，将在重启后生效。"
            }
            Ok(_) => "服务已确认保存。刷新后未能核对该 TTL，请查看当前记录。",
            Err(_) => "服务已确认保存。请重新读取记录核对已保存的 TTL。",
        },
        Ok(_) | Err(Error::BadResponse | Error::Connection | Error::Http(500..=599)) => {
            "保存结果未确认，请核对已保存记录后再编辑。"
        }
        Err(Error::Http(409)) => "已保存的记录或配置已变化，请核对刷新后的记录再编辑。",
        Err(Error::Http(403)) => "当前会话无权保存记录 TTL。",
        Err(error) => ddns_notice(error, "记录不存在，或此实例未提供 TTL 编辑接口。"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn submits_only_the_exact_public_record_and_integer_ttl() {
        let expected = json!({
            "key":"edge", "enable":true, "zone":"example.test", "sub":"@",
            "typ":"A", "ttl":60, "group":"ops"
        });
        let mut response = expected.clone();
        response["remoteId"] = json!("ignored");
        let record: Record = serde_json::from_value(response).unwrap();
        assert_eq!(
            serde_json::to_value(TtlUpdate {
                expected: &record,
                ttl: 0
            })
            .unwrap(),
            json!({"expected":expected, "ttl":0})
        );
        assert_eq!(
            ttl_path("home-1", "edge_2").as_deref(),
            Some("api/ddns/tasks/home-1/records/edge_2/ttl")
        );
        for key in ["", "batch-delete", "a/b", "r%2f", "a?b", "../x"] {
            assert!(ttl_path(key, "edge").is_none());
            assert!(ttl_path("home", key).is_none());
        }
        assert_eq!(parse_ttl("0"), Some(0));
        assert_eq!(parse_ttl("4294967295"), Some(u32::MAX));
        for raw in [
            "",
            "4294967296",
            "00000000001",
            "-1",
            "+1",
            "1.0",
            "1e3",
            " 1",
        ] {
            assert_eq!(parse_ttl(raw), None, "{raw}");
        }
    }

    #[test]
    fn requires_one_matching_saved_record_before_reporting_verified_write() {
        let record = serde_json::from_value::<Record>(json!({
            "key":"edge", "enable":true, "zone":"example.test", "sub":"@",
            "typ":"A", "ttl":120, "group":"ops"
        }))
        .unwrap();
        let ack = || Ok(MetadataAck { ok: true });
        let verified = write_notice(ack(), &Ok(vec![record.clone()]), &record);
        assert!(verified.contains("已保存并核对"));
        assert_ne!(
            write_notice(ack(), &Ok(vec![record.clone(), record.clone()]), &record),
            verified
        );
        let old = Record {
            ttl: 60,
            ..record.clone()
        };
        assert_ne!(write_notice(ack(), &Ok(vec![old]), &record), verified);
        assert!(
            write_notice(Err(Error::Http(409)), &Ok(vec![record.clone()]), &record)
                .contains("已变化")
        );
    }
}
