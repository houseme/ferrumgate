use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::INSTANCES_PATH;
use crate::api::{self, Error};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    disable_web_dav: bool,
    token_hours: u32,
}

impl Policy {
    fn label(self) -> String {
        let web_dav = if self.disable_web_dav {
            "停用"
        } else {
            "启用"
        };
        format!("WebDAV {web_dav}，会话有效期 {} 小时", self.token_hours)
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
struct Snapshot {
    saved: Policy,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    loaded: Option<Policy>,
}

#[derive(Serialize)]
struct Update {
    expected: Policy,
    policy: Policy,
}

#[derive(Deserialize)]
struct Receipt {
    ok: bool,
    policy: Policy,
}

#[derive(Clone, Copy)]
enum Step {
    Idle,
    Reading,
    Ready(Snapshot),
    Review(Snapshot, Policy),
    Saving,
}

impl Step {
    fn busy(self) -> bool {
        matches!(self, Self::Reading | Self::Saving)
    }
}

#[derive(Clone, Copy)]
pub(super) struct PolicyEditor {
    step: RwSignal<Step>,
    web_dav: RwSignal<bool>,
    hours: RwSignal<String>,
    notice: RwSignal<Option<&'static str>>,
}

impl PolicyEditor {
    pub(super) fn new() -> Self {
        Self {
            step: RwSignal::new(Step::Idle),
            web_dav: RwSignal::new(false),
            hours: RwSignal::new(String::new()),
            notice: RwSignal::new(None),
        }
    }

    pub(super) fn busy(self) -> bool {
        self.step.get().busy()
    }

    pub(super) fn reset(self) {
        batch(|| {
            self.step.set(Step::Idle);
            self.notice.set(None);
        });
    }

    fn finish(self, result: Result<Snapshot, Error>, notice: Option<&'static str>) {
        batch(|| {
            let step = match result {
                Ok(snapshot) => {
                    let _ = self.web_dav.try_set(!snapshot.saved.disable_web_dav);
                    let _ = self.hours.try_set(snapshot.saved.token_hours.to_string());
                    Step::Ready(snapshot)
                }
                Err(_) => Step::Idle,
            };
            let _ = self.notice.try_set(notice);
            let _ = self.step.try_set(step);
        });
    }

    fn read(self, path: String) {
        if self.step.get_untracked().busy() {
            return;
        }
        batch(|| {
            self.notice.set(None);
            self.step.set(Step::Reading);
        });
        spawn_local(async move {
            let result = read_policy(&path).await;
            let notice = result.as_ref().err().map(read_notice);
            self.finish(result, notice);
        });
    }

    fn review(self) {
        let Step::Ready(snapshot) = self.step.get_untracked() else {
            return;
        };
        let Some(token_hours) = self.hours.with_untracked(|hours| parse_hours(hours)) else {
            self.notice.set(Some("请输入正整数小时数。"));
            return;
        };
        let policy = Policy {
            disable_web_dav: !self.web_dav.get_untracked(),
            token_hours,
        };
        if policy == snapshot.saved {
            self.notice.set(Some("运行策略尚未修改。"));
            return;
        }
        self.notice.set(None);
        self.step.set(Step::Review(snapshot, policy));
    }

    fn save(self, path: String) {
        let Step::Review(snapshot, policy) = self.step.get_untracked() else {
            return;
        };
        self.step.set(Step::Saving);
        spawn_local(async move {
            let fresh = read_policy(&path).await;
            if !matches!(self.step.try_get_untracked(), Some(Step::Saving)) {
                return;
            }
            match fresh {
                Ok(current) if current.saved == snapshot.saved => {}
                Ok(current) => {
                    self.finish(Ok(current), Some("已保存策略发生变化，请重新核对。"));
                    return;
                }
                Err(error) => {
                    let notice = read_notice(&error);
                    self.finish(Err(error), Some(notice));
                    return;
                }
            }
            let outcome = api::put::<Receipt>(
                &path,
                &Update {
                    expected: snapshot.saved,
                    policy,
                },
            )
            .await;
            let readback = read_policy(&path).await;
            let notice = save_notice(outcome, &readback, policy);
            self.finish(readback, Some(notice));
        });
    }

    pub(super) fn view(self, key: &str, administrator: bool) -> impl IntoView + use<> {
        let path = StoredValue::new(format!("{INSTANCES_PATH}/{key}/runtime-policy"));
        view! {
            <section aria-labelledby="filebrowser-runtime-policy">
                <h3 id="filebrowser-runtime-policy">"运行策略"</h3>
                <button type="button" class="quiet" disabled=move || self.busy()
                    on:click=move |_| self.read(path.get_value())>
                    {move || match self.step.get() {
                        Step::Idle | Step::Reading => "读取运行策略",
                        _ => "重新读取运行策略",
                    }}
                </button>
                {move || self.notice.get().map(|text| view! { <p role="status">{text}</p> })}
                {move || {
                    let step = self.step.get();
                    let snapshot = match step {
                        Step::Ready(snapshot) | Step::Review(snapshot, _) => snapshot,
                        Step::Idle => return ().into_any(),
                        Step::Reading => return view! { <p role="status">"正在读取运行策略…"</p> }.into_any(),
                        Step::Saving => return view! { <p role="status">"正在核对、保存并回读运行策略…"</p> }.into_any(),
                    };
                    let loaded = snapshot.loaded.map(Policy::label)
                        .unwrap_or_else(|| "尚未加载".to_owned());
                    let controls = administrator.then(|| match step {
                        Step::Review(_, policy) => view! {
                            <p>"确认保存 "{policy.label()}"。重新启动 FerrumGate 后生效。"</p>
                            <button type="button" on:click=move |_| self.save(path.get_value())>
                                "确认保存运行策略"
                            </button>
                            <button type="button" class="quiet"
                                on:click=move |_| self.step.set(Step::Ready(snapshot))>
                                "返回编辑"
                            </button>
                        }.into_any(),
                        _ => view! {
                            <form class="configuration-toolbar" on:submit=move |event: web_sys::SubmitEvent| {
                                event.prevent_default();
                                self.review();
                            }>
                                <label>
                                    <input type="checkbox" prop:checked=move || self.web_dav.get()
                                        on:change=move |event| self.web_dav.set(event_target_checked(&event))/>
                                    "启用 WebDAV"
                                </label>
                                <label for="filebrowser-session-hours">"会话有效期（小时）"</label>
                                <input id="filebrowser-session-hours" type="text" inputmode="numeric"
                                    required maxlength="10" prop:value=move || self.hours.get()
                                    on:input=move |event| self.hours.set(event_target_value(&event))/>
                                <button type="submit">"核对运行策略"</button>
                            </form>
                        }.into_any(),
                    });
                    view! {
                        <dl class="metrics">
                            <div><dt>"已保存策略"</dt><dd>{snapshot.saved.label()}</dd></div>
                            <div><dt>"已加载策略"</dt><dd>{loaded}</dd></div>
                        </dl>
                        {controls}
                    }.into_any()
                }}
            </section>
        }
    }
}

fn parse_hours(hours: &str) -> Option<u32> {
    hours
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| hours.parse::<u32>().ok().filter(|hours| *hours > 0))
        .flatten()
}

async fn read_policy(path: &str) -> Result<Snapshot, Error> {
    let snapshot: Snapshot = api::get(path).await?;
    if snapshot.saved.token_hours == 0 || snapshot.loaded.is_some_and(|p| p.token_hours == 0) {
        return Err(Error::BadResponse);
    }
    Ok(snapshot)
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取运行策略。",
        Error::Http(404 | 405) => "此实例未提供运行策略接口。",
        _ => error.notice(),
    }
}

fn save_notice(
    outcome: Result<Receipt, Error>,
    readback: &Result<Snapshot, Error>,
    desired: Policy,
) -> &'static str {
    match outcome {
        Ok(receipt) if receipt.ok && receipt.policy == desired => {
            if readback
                .as_ref()
                .is_ok_and(|snapshot| snapshot.saved == desired)
            {
                "运行策略已保存并核对，重启 FerrumGate 后生效。"
            } else {
                "服务已确认保存，请重新读取策略核对结果。"
            }
        }
        Err(Error::Http(401)) => "会话已失效，请重新登录。",
        Err(Error::Http(403)) => "当前会话无权保存运行策略。",
        Err(Error::Http(404 | 405)) => "此实例未提供运行策略写入接口。",
        Err(Error::Http(409 | 412)) => "策略或配置已变化，请按重新读取的内容核对。",
        _ => "无法确认保存结果，请核对重新读取的策略。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policy_request_carries_only_the_observed_and_confirmed_fields() {
        let saved = json!({"disableWebDav": false, "tokenHours": 2});
        let desired = json!({"disableWebDav": true, "tokenHours": 6});
        let snapshot: Snapshot = serde_json::from_value(json!({
            "saved": saved,
            "loaded": null
        }))
        .unwrap();
        assert!(snapshot.loaded.is_none());
        assert!(serde_json::from_value::<Snapshot>(json!({"saved": saved})).is_err());
        assert_eq!(
            serde_json::to_value(Update {
                expected: snapshot.saved,
                policy: serde_json::from_value(desired.clone()).unwrap(),
            })
            .unwrap(),
            json!({"expected": saved, "policy": desired})
        );
    }

    #[test]
    fn input_requires_a_positive_integer_in_the_protocol_range() {
        assert_eq!(parse_hours("2"), Some(2));
        assert_eq!(parse_hours("4294967295"), Some(u32::MAX));
        for invalid in ["", "0", "+2", "-1", "2.5", "4294967296", "２"] {
            assert_eq!(parse_hours(invalid), None);
        }
    }

    #[test]
    fn success_requires_both_an_exact_receipt_and_the_saved_readback() {
        let old = Policy {
            disable_web_dav: false,
            token_hours: 2,
        };
        let desired = Policy {
            disable_web_dav: true,
            token_hours: 6,
        };
        let readback = Ok(Snapshot {
            saved: desired,
            loaded: Some(old),
        });
        let receipt = |policy| Ok(Receipt { ok: true, policy });
        assert_eq!(
            save_notice(receipt(desired), &readback, desired),
            "运行策略已保存并核对，重启 FerrumGate 后生效。"
        );
        assert_eq!(
            save_notice(receipt(old), &readback, desired),
            "无法确认保存结果，请核对重新读取的策略。"
        );
        assert_eq!(
            save_notice(receipt(desired), &Err(Error::Connection), desired),
            "服务已确认保存，请重新读取策略核对结果。"
        );
        assert_eq!(
            save_notice(Err(Error::Http(409)), &readback, desired),
            "策略或配置已变化，请按重新读取的内容核对。"
        );
    }
}
