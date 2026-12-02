use std::collections::HashSet;

use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{Load, site_stats::valid_key, status};
use crate::api::{self, Error};

const INSTANCES_PATH: &str = "api/waf/instances";
const MAX_INSTANCES: usize = 500;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Instance {
    key: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    enable: bool,
    #[serde(default)]
    active: bool,
    safeline_configured: Option<bool>,
}

fn native_instances(instances: Vec<Instance>) -> Result<Vec<Instance>, Error> {
    if instances.len() > MAX_INSTANCES {
        return Err(Error::BadResponse);
    }
    let mut keys = HashSet::new();
    if !instances.iter().all(|instance| {
        valid_key(&instance.key)
            && instance.key != "batch-delete"
            && keys.insert(&instance.key)
            && instance.name.chars().count() <= 128
            && !instance.name.chars().any(char::is_control)
    }) {
        return Err(Error::BadResponse);
    }
    Ok(instances
        .into_iter()
        .filter(|instance| {
            instance.enable && instance.active && instance.safeline_configured == Some(false)
        })
        .collect())
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Mode {
    Detect,
    Block,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::Detect => "检测",
            Self::Block => "拦截",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Modes {
    saved_mode: Mode,
    loaded_mode: Mode,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
struct Inspection {
    #[serde(flatten)]
    modes: Modes,
    revision: String,
}

impl Inspection {
    fn validate(self) -> Result<Self, Error> {
        if self.revision.len() == 43
            && self
                .revision
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }

    fn change(&self, administrator: bool) -> Option<Change> {
        if !administrator {
            return None;
        }
        match (self.modes.saved_mode, self.modes.loaded_mode) {
            (Mode::Detect, _) => Some(Change::Stage),
            (Mode::Block, Mode::Detect) => Some(Change::Apply),
            (Mode::Block, Mode::Block) => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Change {
    Stage,
    Apply,
}

impl Change {
    fn labels(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Stage => (
                "暂存拦截",
                "确认将已保存模式从检测改为拦截？重启后生效。",
                "确认暂存拦截",
            ),
            Self::Apply => (
                "热应用拦截",
                "确认将此实例当前运行的模式从检测切换为已保存的拦截？",
                "确认热应用拦截",
            ),
        }
    }
}

#[derive(Serialize)]
struct StageBlock<'a> {
    mode: &'static str,
    revision: &'a str,
}

#[derive(Serialize)]
struct ApplyBlock<'a> {
    revision: &'a str,
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请重新登录。",
        Error::Http(403) => "当前会话无权读取 WAF 防护策略。",
        Error::Http(404 | 405) => "此服务未提供该 WAF 防护策略，或实例当前不可用。",
        Error::Http(409 | 412) => "已保存策略与运行配置不一致。请核对并重新读取。",
        _ => error.notice(),
    }
}

async fn inspect(path: &str) -> Result<Inspection, Error> {
    api::get::<Inspection>(path).await?.validate()
}

fn stage_notice(
    staged: &Result<Modes, Error>,
    observed: &Result<Inspection, Error>,
) -> &'static str {
    match staged {
        Ok(receipt) if receipt.saved_mode == Mode::Block => {
            if let Ok(current) = observed
                && current.modes.saved_mode == Mode::Block
            {
                if current.modes.loaded_mode == Mode::Block {
                    "拦截策略已保存并加载。"
                } else {
                    "拦截策略已暂存并核对。"
                }
            } else {
                "服务已确认保存。请重新读取核对当前策略。"
            }
        }
        Err(Error::Http(409 | 412)) => "WAF 配置已变化。请按重新读取的策略核对并确认。",
        Err(Error::Http(401 | 403)) => "当前会话无法保存 WAF 防护策略。",
        Err(Error::Http(404 | 405)) => "此服务未提供该 WAF 策略写入，或实例当前不可用。",
        _ => "无法确认保存结果。请核对重新读取的策略。",
    }
}

fn apply_notice(
    applied: &Result<Modes, Error>,
    observed: &Result<Inspection, Error>,
) -> &'static str {
    match applied {
        Ok(receipt) if receipt.saved_mode == Mode::Block && receipt.loaded_mode == Mode::Block => {
            if matches!(observed, Ok(current) if current.modes == *receipt) {
                "拦截策略已热应用并核对。"
            } else {
                "服务已返回热应用回执。请重新读取核对运行模式。"
            }
        }
        Err(Error::Http(409 | 412)) => "WAF 配置或运行模式已变化。请重新核对和确认。",
        Err(Error::Http(401)) => "会话已失效。请重新登录。",
        Err(Error::Http(403)) => "当前会话无权热应用 WAF 防护策略。",
        Err(Error::Http(404 | 405)) => "此服务未提供 WAF 热应用，或实例当前不可用。",
        _ => "无法确认热应用结果。请核对重新读取的运行模式。",
    }
}

fn detail_state(result: Result<Inspection, Error>) -> Load<Inspection> {
    match result {
        Ok(policy) => Load::Ready(policy),
        Err(error) => Load::Failed(read_notice(&error)),
    }
}

#[component]
pub(super) fn WafPolicy(administrator: bool) -> impl IntoView {
    let inventory = RwSignal::new(None::<Load<Vec<Instance>>>);
    let key = RwSignal::new(String::new());
    let detail = RwSignal::new(None::<Load<Inspection>>);
    let busy = RwSignal::new(false);
    let confirming = RwSignal::new(false);
    let notice = RwSignal::new(None::<&'static str>);

    let load_inventory = move |_| {
        if busy.get_untracked() {
            return;
        }
        batch(|| {
            busy.set(true);
            key.set(String::new());
            confirming.set(false);
            detail.set(None);
            notice.set(None);
            inventory.set(Some(Load::Pending));
        });
        spawn_local(async move {
            let result = match api::get(INSTANCES_PATH).await.and_then(native_instances) {
                Ok(rows) => Load::Ready(rows),
                Err(error) => Load::Failed(read_notice(&error)),
            };
            let _ = inventory.try_set(Some(result));
            let _ = busy.try_set(false);
        });
    };
    let load_policy = move |selected: String| {
        if busy.get_untracked() {
            return;
        }
        let available = inventory.with_untracked(|state| {
            matches!(state, Some(Load::Ready(rows)) if rows.iter().any(|row| row.key == selected))
        });
        batch(|| {
            confirming.set(false);
            notice.set(None);
            key.set(if available {
                selected.clone()
            } else {
                String::new()
            });
            detail.set(available.then_some(Load::Pending));
        });
        if available {
            busy.set(true);
            spawn_local(async move {
                let path = format!("{INSTANCES_PATH}/{selected}/enforcement");
                let _ = detail.try_set(Some(detail_state(inspect(&path).await)));
                let _ = busy.try_set(false);
            });
        }
    };
    let save_policy = move |_| {
        if busy.get_untracked() || !confirming.get_untracked() {
            return;
        }
        let expected = detail.with_untracked(|state| match state {
            Some(Load::Ready(policy)) => policy
                .change(administrator)
                .map(|change| (policy.clone(), change)),
            _ => None,
        });
        let Some((expected, change)) = expected else {
            return;
        };
        let path = format!("{INSTANCES_PATH}/{}/enforcement", key.get_untracked());
        batch(|| {
            busy.set(true);
            confirming.set(false);
            notice.set(None);
        });
        spawn_local(async move {
            let fresh = inspect(&path).await;
            if busy.try_get_untracked().is_none() {
                return;
            }
            let (message, observed) = if matches!(&fresh, Ok(current) if *current == expected) {
                let receipt = match change {
                    Change::Stage => {
                        api::put(
                            &path,
                            &StageBlock {
                                mode: "block",
                                revision: &expected.revision,
                            },
                        )
                        .await
                    }
                    Change::Apply => {
                        api::post(
                            &format!("{path}/apply"),
                            &ApplyBlock {
                                revision: &expected.revision,
                            },
                        )
                        .await
                    }
                };
                let observed = inspect(&path).await;
                let message = match change {
                    Change::Stage => stage_notice(&receipt, &observed),
                    Change::Apply => apply_notice(&receipt, &observed),
                };
                (message, observed)
            } else {
                let message = match &fresh {
                    Ok(_) => "WAF 配置已变化。请按当前策略重新确认。",
                    Err(error) => read_notice(error),
                };
                (message, fresh)
            };
            batch(|| {
                let _ = detail.try_set(Some(detail_state(observed)));
                let _ = notice.try_set(Some(message));
                let _ = busy.try_set(false);
            });
        });
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="web-waf-policy-heading">
            <div class="list-toolbar">
                <h2 id="web-waf-policy-heading">"WAF 防护策略"</h2>
                <button class="quiet" type="button" disabled=move || busy.get() on:click=load_inventory>
                    {move || if inventory.with(Option::is_none) { "读取 WAF 实例" } else { "刷新 WAF 实例" }}
                </button>
            </div>
            {move || inventory.with(|state| state.as_ref().map(|state| match state {
                Load::Pending => status("正在读取 WAF 实例…").into_any(),
                Load::Failed(message) => status(message).into_any(),
                Load::Ready(rows) if rows.is_empty() => status("当前没有可用的原生 WAF 实例。").into_any(),
                Load::Ready(rows) => view! {
                    <div class="configuration-toolbar">
                        <label for="web-waf-policy-instance">"WAF 实例"</label>
                        <select id="web-waf-policy-instance" prop:value=move || key.get()
                            disabled=move || busy.get()
                            on:change=move |event| load_policy(event_target_value(&event))>
                            <option value="">"选择 WAF 实例"</option>
                            {rows.iter().map(|row| {
                                let label = if row.name.is_empty() || row.name == row.key {
                                    row.key.clone()
                                } else {
                                    format!("{}（{}）", row.name, row.key)
                                };
                                view! { <option value=row.key.clone()>{label}</option> }
                            }).collect_view()}
                        </select>
                        <button type="button" class="quiet" disabled=move || busy.get() || key.with(String::is_empty)
                            on:click=move |_| load_policy(key.get_untracked())>"重新读取策略"</button>
                    </div>
                }.into_any(),
            }))}
            {move || detail.with(|state| state.as_ref().map(|state| match state {
                Load::Pending => status("正在读取 WAF 防护策略…").into_any(),
                Load::Failed(message) if notice.get() != Some(*message) => status(message).into_any(),
                Load::Failed(_) => ().into_any(),
                Load::Ready(policy) => {
                    let saved = policy.modes.saved_mode.label();
                    let loaded = policy.modes.loaded_mode.label();
                    let pending_restart = policy.modes.saved_mode != policy.modes.loaded_mode;
                    view! {
                        <dl class="metrics system-details">
                            <div><dt>"已保存模式"</dt><dd>{saved}</dd></div>
                            <div><dt>"已加载模式"</dt><dd>{loaded}</dd></div>
                        </dl>
                        {pending_restart.then(|| status("已保存模式将在重启后加载。"))}
                        {policy.change(administrator).map(|change| {
                            let (label, prompt, confirmation) = change.labels();
                            view! {
                            {move || if confirming.get() {
                                view! {
                                    <p>{prompt}</p>
                                    <div class="configuration-toolbar">
                                        <button type="button" disabled=move || busy.get() on:click=save_policy>{confirmation}</button>
                                        <button type="button" class="quiet" on:click=move |_| confirming.set(false)>"取消"</button>
                                    </div>
                                }.into_any()
                            } else {
                                view! {
                                    <button type="button" class="quiet" disabled=move || busy.get()
                                        on:click=move |_| confirming.set(true)>{label}</button>
                                }.into_any()
                            }}
                            }
                        })}
                    }.into_any()
                }
            }))}
            {move || notice.get().map(status)}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(saved: &str, loaded: &str) -> Result<Inspection, Error> {
        serde_json::from_value::<Inspection>(json!({
            "savedMode": saved,
            "loadedMode": loaded,
            "revision": "A".repeat(43),
        }))
        .map_err(|_| Error::BadResponse)?
        .validate()
    }

    #[test]
    fn inventory_requires_explicit_native_and_active_metadata() {
        let instances = serde_json::from_value(json!([
            {"key":"native", "enable":true, "active":true, "safelineConfigured":false},
            {"key":"external", "enable":true, "active":true, "safelineConfigured":true},
            {"key":"disabled", "active":true, "safelineConfigured":false},
            {"key":"old_inventory", "enable":true},
            {"key":"without_engine", "enable":true, "active":true}
        ]))
        .unwrap();
        let instances = native_instances(instances).unwrap();
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].key, "native");
        for keys in [
            ["duplicate", "duplicate"],
            ["valid", "../invalid"],
            ["valid", "batch-delete"],
        ] {
            let rows = keys.map(|key| json!({"key":key, "active":true}));
            assert!(native_instances(serde_json::from_value(json!(rows)).unwrap()).is_err());
        }
    }

    #[test]
    fn only_an_administrator_can_confirm_detect_to_block() {
        let detection = policy("detect", "detect").unwrap();
        assert!(matches!(detection.change(true), Some(Change::Stage)));
        assert!(detection.change(false).is_none());
        assert!(policy("legacy", "detect").is_err());

        assert_eq!(
            serde_json::to_value(StageBlock {
                mode: "block",
                revision: &detection.revision
            })
            .unwrap(),
            json!({"mode":"block", "revision":"A".repeat(43)})
        );
        let invalid = Inspection {
            revision: "/".repeat(43),
            ..detection
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn apply_requires_admin_and_saved_block_with_loaded_detect() {
        let pending = policy("block", "detect").unwrap();
        assert!(matches!(pending.change(true), Some(Change::Apply)));
        assert!(pending.change(false).is_none());
        assert!(policy("block", "block").unwrap().change(true).is_none());
        assert_eq!(
            serde_json::to_value(ApplyBlock {
                revision: &pending.revision
            })
            .unwrap(),
            json!({"revision":"A".repeat(43)})
        );
    }

    #[test]
    fn reports_effective_apply_only_after_matching_receipt_and_readback() {
        let pending = || policy("block", "detect");
        let blocking = || policy("block", "block");
        let receipt = Ok(blocking().unwrap().modes);
        assert_eq!(
            apply_notice(&receipt, &blocking()),
            "拦截策略已热应用并核对。"
        );
        for observed in [pending(), Err(Error::Connection)] {
            assert!(!apply_notice(&receipt, &observed).contains("已热应用"));
        }
        for failed in [
            Error::Connection,
            Error::Http(401),
            Error::Http(403),
            Error::Http(404),
            Error::Http(405),
            Error::Http(409),
            Error::Http(412),
        ] {
            assert!(!apply_notice(&Err(failed), &blocking()).contains("已热应用"));
        }
    }

    #[test]
    fn reports_staging_and_loaded_modes_from_readback() {
        let staged = Ok(policy("block", "detect").unwrap().modes);
        assert_eq!(
            stage_notice(&staged, &policy("block", "detect")),
            "拦截策略已暂存并核对。"
        );
        assert_eq!(
            stage_notice(&staged, &policy("block", "block")),
            "拦截策略已保存并加载。"
        );
        assert_eq!(
            stage_notice(&staged, &policy("detect", "detect")),
            "服务已确认保存。请重新读取核对当前策略。"
        );
        assert_eq!(
            stage_notice(&Err(Error::Http(412)), &policy("detect", "detect")),
            "WAF 配置已变化。请按重新读取的策略核对并确认。"
        );
        assert_eq!(
            stage_notice(&Err(Error::Connection), &policy("block", "detect")),
            "无法确认保存结果。请核对重新读取的策略。"
        );
    }
}
