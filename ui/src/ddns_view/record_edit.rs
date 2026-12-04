use leptos::{html, prelude::*};
use serde::Serialize;
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{
    DNS_RECORD_TYPES, Error, MetadataAck, Record, RecordInventory, TASK_GROUP_MAX_CHARS, api,
    ddns_notice, finish_record_inventory, records_path, status, valid_task_key,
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
    Edit(Record, Field),
    Review(Record, Change),
    Saving(Change),
}

#[derive(Clone, Copy)]
enum Field {
    Ttl,
    Group,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
enum Change {
    Ttl(u32),
    Enable(bool),
    Group(String),
}

impl Change {
    fn updated(&self, mut record: Record) -> Record {
        match self {
            Self::Ttl(ttl) => record.ttl = *ttl,
            Self::Enable(enable) => record.enable = *enable,
            Self::Group(group) => record.group.clone_from(group),
        }
        record
    }
}

#[derive(Serialize)]
struct RecordEdit<'a> {
    expected: &'a Record,
    #[serde(flatten)]
    change: &'a Change,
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
        let enable = !record.enable;
        let action = if enable { "启用" } else { "停用" };
        let enable_label = format!("{action}记录 {}", record.key);
        let activation_record = record.clone();
        let group_label = format!("修改记录 {} 的分组", record.key);
        let group_record = record.clone();
        view! {
            <button type="button" class="quiet" aria-label=label
                disabled=move || self.busy.get()
                on:click=move |_| {
                    if !self.busy.get_untracked() {
                        batch(|| {
                            self.draft.set(record.ttl.to_string());
                            self.notice.set(None);
                            self.step.set(Step::Edit(record.clone(), Field::Ttl));
                        });
                    }
                }>"修改 TTL"</button>
            <button type="button" class="quiet" aria-label=group_label
                disabled=move || self.busy.get()
                on:click=move |_| {
                    if !self.busy.get_untracked() {
                        batch(|| {
                            self.draft.set(group_record.group.clone());
                            self.notice.set(None);
                            self.step.set(Step::Edit(group_record.clone(), Field::Group));
                        });
                    }
                }>"修改分组"</button>
            <button type="button" class="quiet" aria-label=enable_label
                disabled=move || self.busy.get()
                on:click=move |_| {
                    if !self.busy.get_untracked() {
                        batch(|| {
                            self.notice.set(None);
                            self.step.set(Step::Review(activation_record.clone(), Change::Enable(enable)));
                        });
                    }
                }>{action}</button>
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
            let Some((record, field)) = self.step.with_untracked(|step| match step {
                Step::Edit(record, field) => Some((record.clone(), *field)),
                _ => None,
            }) else {
                return;
            };
            let change = match field {
                Field::Ttl => {
                    let Some(ttl) = self.draft.with_untracked(|draft| parse_ttl(draft)) else {
                        self.notice
                            .set(Some("请输入 0 至 4294967295 之间的整数秒数。"));
                        return;
                    };
                    if ttl == record.ttl {
                        self.notice.set(Some("TTL 尚未修改。"));
                        return;
                    }
                    Change::Ttl(ttl)
                }
                Field::Group => {
                    let Some(group) = self.draft.with_untracked(|draft| parse_group(draft)) else {
                        self.notice
                            .set(Some("分组最多可包含 64 个字符，且不能包含控制字符。"));
                        return;
                    };
                    if group == record.group {
                        self.notice.set(Some("分组尚未修改。"));
                        return;
                    }
                    Change::Group(group)
                }
            };
            self.notice.set(None);
            self.step.set(Step::Review(record, change));
        };
        let save = move |_| {
            if self.busy.get_untracked() {
                return;
            }
            let Some((record, change)) = self.step.with_untracked(|step| match step {
                Step::Review(record, change) => Some((record.clone(), change.clone())),
                _ => None,
            }) else {
                return;
            };
            let Some(path) = task_key.with_value(|key| edit_path(key, &record.key, &change)) else {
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
                self.step.set(Step::Saving(change.clone()));
            });
            spawn_local(async move {
                let outcome = api::put::<MetadataAck>(
                    &path,
                    &RecordEdit {
                        expected: &record,
                        change: &change,
                    },
                )
                .await;
                let response = api::get::<Vec<Record>>(&read_path).await;
                let message = write_notice(&change, outcome, &response, &change.updated(record));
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
                Step::Saving(Change::Ttl(_)) => status("正在保存 TTL 并重新读取记录…"),
                Step::Saving(Change::Enable(_)) => status("正在保存启用状态并重新读取记录…"),
                Step::Saving(Change::Group(_)) => status("正在保存分组并重新读取记录…"),
                Step::Edit(record, _) | Step::Review(record, _) => {
                    let sub = if record.sub.is_empty() { "@" } else { &record.sub };
                    let target = format!("记录 {}（{}，{}，{}）", record.key, record.zone, sub, record.typ);
                    let current = record.ttl;
                    let body = match step {
                        Step::Edit(_, field) => {
                            let (id, label, mode, help, max_length, required) = match field {
                                Field::Ttl => ("ddns-saved-ttl", "新 TTL（秒）", "numeric", "输入 0 使用 DNS 提供商的默认 TTL。", 10, true),
                                Field::Group => ("ddns-saved-record-group", "新分组", "text", "留空可清除分组。", TASK_GROUP_MAX_CHARS * 2, false),
                            };
                            let input = NodeRef::<html::Input>::new();
                            input.on_load(|input| {
                                let _ = input.focus();
                            });
                            view! {
                                <form class="configuration-toolbar" on:submit=review>
                                    <label for=id>{label}</label>
                                    <input id=id node_ref=input type="text" inputmode=mode
                                        required=required maxlength=max_length prop:value=move || self.draft.get()
                                        disabled=move || self.busy.get()
                                        on:input=move |event| {
                                            self.draft.set(event_target_value(&event));
                                            self.notice.set(None);
                                        }/>
                                    <button type="submit" disabled=move || self.busy.get()>"核对修改"</button>
                                </form>
                                <p class="help">{help}</p>
                            }.into_any()
                        }
                        Step::Review(_, Change::Ttl(ttl)) => view! {
                            <p>"将已保存的 TTL 从 "{current}" 秒改为 "{*ttl}" 秒，重启后生效。"</p>
                            <button type="button" disabled=move || self.busy.get()
                                on:click=save>"确认保存 TTL"</button>
                        }.into_any(),
                        Step::Review(_, Change::Enable(enable)) => {
                            let action = if *enable { "启用" } else { "停用" };
                            view! {
                                <p>{format!("确认{action}已保存的记录？重启后生效。")}</p>
                                <button type="button" disabled=move || self.busy.get()
                                    on:click=save>{format!("确认{action}")}</button>
                            }.into_any()
                        }
                        Step::Review(_, Change::Group(group)) => {
                            let description = if group.is_empty() {
                                "清除此记录的分组，重启后生效。".to_owned()
                            } else {
                                format!("将此记录移至分组“{group}”，重启后生效。")
                            };
                            view! {
                                <p>{description}</p>
                                <button type="button" disabled=move || self.busy.get()
                                    on:click=save>"确认保存分组"</button>
                            }.into_any()
                        }
                        _ => unreachable!(),
                    };
                    view! {
                        <div class="configuration-panel" aria-labelledby="ddns-saved-record-edit-heading">
                            <h4 id="ddns-saved-record-edit-heading">{target}</h4>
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

fn edit_path(task: &str, record: &str, change: &Change) -> Option<String> {
    let prefix = records_path(task)?;
    let operation = match change {
        Change::Ttl(_) => "ttl",
        Change::Enable(_) => "enable-conditional",
        Change::Group(_) => "group",
    };
    valid_task_key(record).then(|| format!("{prefix}/{record}/{operation}"))
}

fn parse_ttl(raw: &str) -> Option<u32> {
    if raw.len() > 10 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn parse_group(raw: &str) -> Option<String> {
    (raw.chars().count() <= TASK_GROUP_MAX_CHARS && !raw.chars().any(char::is_control))
        .then(|| raw.trim().to_owned())
}

fn observes_record(records: &[Record], expected: &Record) -> bool {
    let mut matches = records.iter().filter(|record| record.key == expected.key);
    matches.next() == Some(expected) && matches.next().is_none()
}

fn write_notice(
    change: &Change,
    outcome: Result<MetadataAck, Error>,
    readback: &Result<Vec<Record>, Error>,
    expected: &Record,
) -> &'static str {
    match outcome {
        Ok(ack) if ack.ok => match readback {
            Ok(records)
                if records.len() <= super::RECORD_LIMIT && observes_record(records, expected) =>
            {
                match change {
                    Change::Ttl(_) => "TTL 已保存并核对，将在重启后生效。",
                    Change::Enable(_) => "启用状态已保存并核对，将在重启后生效。",
                    Change::Group(_) => "分组已保存并核对，将在重启后生效。",
                }
            }
            Ok(_) => "服务已确认保存。刷新后未能核对修改，请查看当前记录。",
            Err(_) => "服务已确认保存。请重新读取记录核对保存结果。",
        },
        Ok(_) | Err(Error::BadResponse | Error::Connection | Error::Http(500..=599)) => {
            "保存结果未确认，请核对已保存记录后再编辑。"
        }
        Err(Error::Http(409)) => "已保存的记录或配置已变化，请核对刷新后的记录再编辑。",
        Err(Error::Http(403)) => "当前会话无权编辑记录。",
        Err(Error::Http(404 | 405)) => match change {
            Change::Ttl(_) => "记录不存在，或此实例未提供 TTL 编辑接口。",
            Change::Enable(_) => "记录不存在，或此实例未提供条件启停接口。",
            Change::Group(_) => "记录不存在，或此实例未提供分组编辑接口。",
        },
        Err(error) => ddns_notice(error, "记录不存在。"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn submits_only_the_exact_public_record_and_one_change() {
        let expected = json!({
            "key":"edge", "enable":true, "zone":"example.test", "sub":"@",
            "typ":"A", "ttl":60, "group":"ops"
        });
        let mut response = expected.clone();
        response["remoteId"] = json!("ignored");
        let record: Record = serde_json::from_value(response).unwrap();
        for (change, body, path) in [
            (
                Change::Ttl(0),
                json!({"expected":expected, "ttl":0}),
                "api/ddns/tasks/home-1/records/edge_2/ttl",
            ),
            (
                Change::Enable(false),
                json!({"expected":expected, "enable":false}),
                "api/ddns/tasks/home-1/records/edge_2/enable-conditional",
            ),
            (
                Change::Group("网络".into()),
                json!({"expected":expected, "group":"网络"}),
                "api/ddns/tasks/home-1/records/edge_2/group",
            ),
        ] {
            assert_eq!(
                serde_json::to_value(RecordEdit {
                    expected: &record,
                    change: &change,
                })
                .unwrap(),
                body
            );
            assert_eq!(
                edit_path("home-1", "edge_2", &change).as_deref(),
                Some(path)
            );
            for key in ["", "batch-delete", "a/b", "r%2f", "a?b", "../x"] {
                assert!(edit_path(key, "edge", &change).is_none());
                assert!(edit_path("home", key, &change).is_none());
            }
        }
    }

    #[test]
    fn ttl_accepts_only_unsigned_integer_seconds() {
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
    fn group_accepts_unicode_and_clear_with_bounded_input() {
        assert_eq!(parse_group(" 家庭 ").as_deref(), Some("家庭"));
        assert_eq!(parse_group("  ").as_deref(), Some(""));
        assert!(parse_group(&"🦀".repeat(TASK_GROUP_MAX_CHARS)).is_some());
        assert!(parse_group(&"🦀".repeat(TASK_GROUP_MAX_CHARS + 1)).is_none());
        assert!(parse_group("bad\n").is_none());
    }

    #[test]
    fn requires_one_matching_saved_record_before_reporting_verified_write() {
        let record = serde_json::from_value::<Record>(json!({
            "key":"edge", "enable":true, "zone":"example.test", "sub":"@",
            "typ":"A", "ttl":120, "group":"ops"
        }))
        .unwrap();
        let ack = || Ok(MetadataAck { ok: true });
        for change in [
            Change::Ttl(60),
            Change::Enable(false),
            Change::Group(String::new()),
        ] {
            let expected = change.updated(record.clone());
            let verified = write_notice(&change, ack(), &Ok(vec![expected.clone()]), &expected);
            assert!(verified.contains("已保存并核对"));
            assert_ne!(
                write_notice(
                    &change,
                    ack(),
                    &Ok(vec![expected.clone(), expected.clone()]),
                    &expected
                ),
                verified
            );
            assert_ne!(
                write_notice(&change, ack(), &Ok(vec![record.clone()]), &expected),
                verified
            );
            assert!(
                write_notice(
                    &change,
                    Err(Error::Http(409)),
                    &Ok(vec![expected.clone()]),
                    &expected
                )
                .contains("已变化")
            );
            for status in [404, 405] {
                assert!(
                    write_notice(
                        &change,
                        Err(Error::Http(status)),
                        &Ok(vec![expected.clone()]),
                        &expected
                    )
                    .contains("未提供")
                );
            }
        }
    }
}
