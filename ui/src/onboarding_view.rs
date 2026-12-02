use std::collections::HashSet;

use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

const MAX_DONE: usize = 32;
const PATH: &str = "api/system/onboarding";
const SCENES_PATH: &str = "api/system/onboarding/scenes";
const DISMISS_PATH: &str = "api/system/onboarding/dismiss";
const DONE_PATH: &str = "api/system/onboarding/done";
const NETWORK_CHECK: &str = "network-check";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Onboarding {
    pending: bool,
    scene_pending: bool,
    scenes: Vec<Scene>,
    done: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Scene {
    Web,
    Forward,
    Ddns,
    Mesh,
    Files,
    Vps,
    All,
    #[serde(other)]
    Unknown,
}

const SCENES: [(Scene, &str); 7] = [
    (Scene::Web, "Web 服务"),
    (Scene::Forward, "端口转发"),
    (Scene::Ddns, "动态域名"),
    (Scene::Mesh, "异地组网"),
    (Scene::Files, "文件共享"),
    (Scene::Vps, "VPS 入口"),
    (Scene::All, "全部功能"),
];

impl Onboarding {
    fn awaiting_scenes(&self) -> bool {
        self.pending && self.scene_pending
    }

    fn confirms_scenes(&self, chosen: &[Scene]) -> bool {
        self.pending && !self.scene_pending && self.scenes == chosen
    }

    fn checklist_visible(&self) -> bool {
        self.pending && !self.scene_pending
    }

    fn network_check_done(&self) -> bool {
        self.done.iter().any(|item| item == NETWORK_CHECK)
    }

    fn scene_labels(&self) -> Vec<&'static str> {
        SCENES
            .into_iter()
            .filter_map(|(scene, label)| self.scenes.contains(&scene).then_some(label))
            .collect()
    }

    fn completed_count(&self) -> usize {
        let mut unique = HashSet::new();
        self.done
            .iter()
            .filter(|id| {
                id.len() <= 32
                    && id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    && id.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
                    && unique.insert(id.as_str())
            })
            .take(MAX_DONE)
            .count()
    }
}

#[derive(Clone, Copy, Default)]
struct Selection(u8);

impl Selection {
    fn contains(self, index: usize) -> bool {
        self.0 & (1 << index) != 0
    }

    fn set(&mut self, index: usize, checked: bool) {
        let bit = 1 << index;
        const ALL: u8 = 1 << (SCENES.len() - 1);
        if !checked {
            self.0 &= !bit;
        } else if bit == ALL {
            self.0 = ALL;
        } else {
            self.0 = (self.0 & !ALL) | bit;
        }
    }

    fn chosen(self) -> Vec<Scene> {
        SCENES
            .into_iter()
            .enumerate()
            .filter_map(|(index, (scene, _))| self.contains(index).then_some(scene))
            .collect()
    }
}

#[derive(Serialize)]
struct Scenes<'a> {
    scenes: &'a [Scene],
}

#[derive(Serialize)]
struct Done {
    item: &'static str,
}

enum Change {
    Scenes(Vec<Scene>),
    NetworkCheck,
    Dismiss,
}

impl Change {
    fn applicable(&self, state: &Onboarding) -> bool {
        match self {
            Self::Scenes(_) => state.awaiting_scenes(),
            Self::NetworkCheck => state.checklist_visible() && !state.network_check_done(),
            Self::Dismiss => state.pending,
        }
    }

    fn confirmed(&self, state: &Onboarding) -> bool {
        match self {
            Self::Scenes(chosen) => state.confirms_scenes(chosen),
            Self::NetworkCheck => state.checklist_visible() && state.network_check_done(),
            Self::Dismiss => !state.pending && !state.scene_pending,
        }
    }

    async fn apply(&self) -> Result<Onboarding, Error> {
        let state = match self {
            Self::Scenes(chosen) => api::post(SCENES_PATH, &Scenes { scenes: chosen }).await?,
            Self::NetworkCheck => {
                api::post(
                    DONE_PATH,
                    &Done {
                        item: NETWORK_CHECK,
                    },
                )
                .await?
            }
            Self::Dismiss => api::post_without_body(DISMISS_PATH).await?,
        };
        self.confirmed(&state)
            .then_some(state)
            .ok_or(Error::BadResponse)
    }

    fn completion(&self, saved: bool) -> &'static str {
        match self {
            Self::Dismiss if saved => "已关闭首次运行引导。",
            Self::NetworkCheck if saved => "已记录本机自检完成。",
            Self::NetworkCheck => "引导清单已变化，已刷新当前状态。",
            Self::Dismiss => "引导已在其他操作中关闭，已刷新当前状态。",
            Self::Scenes(_) if !saved => "场景选择已在其他操作中结束，已刷新当前引导状态。",
            Self::Scenes(chosen) if chosen.is_empty() => "已跳过场景选择。",
            Self::Scenes(_) => "已记录使用场景。",
        }
    }
}

#[component]
pub fn OnboardingView() -> impl IntoView {
    let load = Action::new_local(|_: &()| api::get::<Onboarding>(PATH));
    let current = load.value();
    let selection = RwSignal::new(Selection::default());
    let saving = RwSignal::new(false);
    let reviewing_dismiss = RwSignal::new(false);
    let notice = RwSignal::new(None::<&'static str>);
    let busy = move || load.pending().get() || saving.get();
    let save = Callback::new(move |change: Change| {
        let dismissing = matches!(&change, Change::Dismiss);
        if load.pending().get_untracked()
            || saving.get_untracked()
            || reviewing_dismiss.get_untracked() != dismissing
            || !current.with_untracked(
                |state| matches!(state, Some(Ok(state)) if change.applicable(state)),
            )
        {
            return;
        }
        saving.set(true);
        notice.set(Some(match &change {
            Change::Dismiss => "正在关闭首次运行引导…",
            Change::NetworkCheck => "正在记录本机自检完成…",
            Change::Scenes(_) => "正在保存场景选择…",
        }));
        spawn_local(async move {
            let result = match api::get::<Onboarding>(PATH).await {
                Ok(state) if !change.applicable(&state) => Ok((state, false)),
                Ok(_) if saving.try_get_untracked() == Some(true) => {
                    change.apply().await.map(|saved| (saved, true))
                }
                Ok(_) => return,
                Err(error) => Err(error),
            };
            if saving.try_set(false).is_some() {
                return;
            }
            let _ = reviewing_dismiss.try_set(false);
            match result {
                Ok((state, saved)) => {
                    let _ = current.try_set(Some(Ok(state)));
                    let _ = selection.try_set(Selection::default());
                    let _ = notice.try_set(Some(change.completion(saved)));
                }
                Err(error) => {
                    let _ = current.try_set(None);
                    let message = match error {
                        Error::Http(401) => "会话已失效，请重新登录。",
                        Error::Http(403) => "当前会话或管理入口不允许更新引导。",
                        Error::Http(409) => "引导状态已变化，请刷新后再试。",
                        _ => "无法确认引导更新结果，请刷新引导状态。",
                    };
                    let _ = notice.try_set(Some(message));
                }
            }
        });
    });

    view! {
        <section id="onboarding-state-panel" class="module-panel configuration-panel"
            aria-labelledby="onboarding-state-heading" aria-busy=move || busy().to_string()>
            <div class="overview-heading">
                <h2 id="onboarding-state-heading">"首次运行引导"</h2>
                <button type="button" class="quiet" disabled=busy
                    on:click=move |_| {
                        if !load.pending().get_untracked() && !saving.get_untracked() {
                            notice.set(None);
                            reviewing_dismiss.set(false);
                            load.dispatch(());
                        }
                    }>{move || if load.value().with(Option::is_some) {
                        "刷新引导状态"
                    } else {
                        "查看引导状态"
                    }}</button>
            </div>
            {move || {
                if load.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取引导状态…"</p>
                    }.into_any();
                }
                load.value().with(|value| match value.as_ref() {
                    None => ().into_any(),
                    Some(Ok(state)) => {
                        let pending = state.pending;
                        let awaiting = state.awaiting_scenes();
                        let checklist = state.checklist_visible();
                        let network_check_done = state.network_check_done();
                        view! {
                            {details(state)}
                            {move || (awaiting && !reviewing_dismiss.get()).then(|| scene_picker(selection, saving, save))}
                            {move || (checklist && !reviewing_dismiss.get()).then(|| network_check_item(network_check_done, saving, save))}
                            {pending.then(|| dismiss_controls(reviewing_dismiss, saving, save))}
                        }.into_any()
                    },
                    Some(Err(error)) => {
                        let notice = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            Error::Http(403) => "查看引导状态需要管理员会话。",
                            Error::Http(404) => "此实例未提供引导状态接口。",
                            Error::Http(503) => "引导状态服务繁忙，请稍后重试。",
                            _ => error.notice(),
                        };
                        view! { <p class="list-empty" role="status">{notice}</p> }.into_any()
                    }
                })
            }}
            {move || notice.get().map(|message| view! { <p class="list-empty" role="status">{message}</p> })}
        </section>
    }
}

fn scene_picker(
    selection: RwSignal<Selection>,
    saving: RwSignal<bool>,
    save: Callback<Change>,
) -> impl IntoView {
    let options = SCENES.into_iter().enumerate().map(|(index, (_, label))| view! {
        <label>
            <input type="checkbox" prop:checked=move || selection.get().contains(index)
                style:width="auto" style:min-height="0" style:margin-inline-end=".35rem"
                on:change=move |event| {
                    if !saving.get_untracked() {
                        selection.update(|value| value.set(index, event_target_checked(&event)));
                    }
                }/>
            {label}
        </label>
    }).collect_view();
    view! {
        <form class="perf-card-body" on:submit=move |event: leptos::ev::SubmitEvent| {
            event.prevent_default();
            let chosen = selection.get_untracked().chosen();
            if !chosen.is_empty() {
                save.run(Change::Scenes(chosen));
            }
        }>
            <fieldset disabled=move || saving.get()>
                <legend>"选择使用场景"</legend>
                <div class="list-toolbar">{options}</div>
            </fieldset>
            <div class="overview-heading">
                <button type="submit" disabled=move || saving.get() || selection.get().0 == 0>"保存场景"</button>
                <button type="button" class="quiet" disabled=move || saving.get()
                    on:click=move |_| save.run(Change::Scenes(Vec::new()))>"跳过场景选择"</button>
            </div>
        </form>
    }
}

fn network_check_item(done: bool, saving: RwSignal<bool>, save: Callback<Change>) -> impl IntoView {
    view! {
        <section class="perf-card-body" aria-labelledby="onboarding-checklist-heading">
            <h3 id="onboarding-checklist-heading">"开始使用"</h3>
            <div class="overview-heading">
                <span>"本机自检"</span>
                {if done {
                    view! { <span class="module-status enabled">"已完成"</span> }.into_any()
                } else {
                    view! {
                        <button type="button" class="quiet" disabled=move || saving.get()
                            on:click=move |_| save.run(Change::NetworkCheck)>"标记自检已完成"</button>
                    }.into_any()
                }}
            </div>
        </section>
    }
}

fn dismiss_controls(
    reviewing: RwSignal<bool>,
    saving: RwSignal<bool>,
    save: Callback<Change>,
) -> impl IntoView {
    move || {
        if reviewing.get() {
            view! {
                <section class="perf-card-body" aria-labelledby="onboarding-dismiss-heading">
                    <h3 id="onboarding-dismiss-heading">"确认关闭首次运行引导"</h3>
                    <p>"关闭后，待选场景和待完成引导项将停止提示。"</p>
                    <div class="overview-heading">
                        <button type="button" class="quiet" disabled=move || saving.get()
                            on:click=move |_| reviewing.set(false)>"取消"</button>
                        <button type="button" disabled=move || saving.get()
                            on:click=move |_| save.run(Change::Dismiss)>"确认关闭"</button>
                    </div>
                </section>
            }
            .into_any()
        } else {
            view! {
                <button type="button" class="quiet" disabled=move || saving.get()
                    on:click=move |_| reviewing.set(true)>"关闭首次运行引导"</button>
            }
            .into_any()
        }
    }
}

fn details(state: &Onboarding) -> impl IntoView + use<> {
    let pending = if state.pending {
        "引导待完成"
    } else {
        "当前无需引导"
    };
    let scene_pending = if state.scene_pending {
        "待选择"
    } else {
        "无待选场景"
    };
    let scene_labels = state.scene_labels();
    let scenes = if scene_labels.is_empty() {
        "暂无已记录场景".to_owned()
    } else {
        scene_labels.join("、")
    };
    let completed = state.completed_count();

    view! {
        <dl class="metrics system-details">
            <div><dt>"引导状态"</dt><dd>{pending}</dd></div>
            <div><dt>"场景选择"</dt><dd>{scene_pending}</dd></div>
            <div><dt>"已记录完成项"</dt><dd>{completed}</dd></div>
            <div><dt>"已记录场景"</dt><dd>{scenes}</dd></div>
        </dl>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_self_check_requires_an_open_checklist_and_the_exact_completion_record() {
        let change = Change::NetworkCheck;
        let mut state = Onboarding {
            pending: true,
            scene_pending: true,
            scenes: vec![Scene::Web],
            done: vec!["network-check-other".to_owned()],
        };
        assert!(!change.applicable(&state));
        state.scene_pending = false;
        assert!(change.applicable(&state));
        assert!(!change.confirmed(&state));
        state.done.push(NETWORK_CHECK.to_owned());
        assert!(!change.applicable(&state));
        assert!(change.confirmed(&state));
        state.pending = false;
        assert!(!change.confirmed(&state));
        assert_eq!(
            serde_json::to_value(Done {
                item: NETWORK_CHECK
            })
            .unwrap(),
            serde_json::json!({"item": "network-check"}),
        );
    }

    #[test]
    fn dismiss_requires_pending_onboarding_and_confirms_both_flags_are_cleared() {
        let mut state = Onboarding {
            pending: true,
            scene_pending: true,
            scenes: vec![],
            done: vec![],
        };
        assert!(Change::Dismiss.applicable(&state));
        assert!(!Change::Dismiss.confirmed(&state));
        state.scene_pending = false;
        assert!(Change::Dismiss.applicable(&state));
        assert!(!Change::Dismiss.confirmed(&state));
        state.pending = false;
        assert!(!Change::Dismiss.applicable(&state));
        assert!(Change::Dismiss.confirmed(&state));
        state.scene_pending = true;
        assert!(!Change::Dismiss.confirmed(&state));
    }

    #[test]
    fn scenario_selection_preserves_known_order_and_all_is_exclusive() {
        let mut selection = Selection::default();
        selection.set(4, true);
        selection.set(0, true);
        assert_eq!(selection.chosen(), [Scene::Web, Scene::Files]);
        selection.set(6, true);
        assert_eq!(selection.chosen(), [Scene::All]);
        selection.set(2, true);
        assert_eq!(
            serde_json::to_value(Scenes {
                scenes: &selection.chosen()
            })
            .unwrap(),
            serde_json::json!({"scenes":["ddns"]})
        );
        selection.set(2, false);
        assert!(selection.chosen().is_empty());
    }

    #[test]
    fn completed_selection_requires_pending_onboarding_and_exact_saved_scenes() {
        let mut state = Onboarding {
            pending: true,
            scene_pending: true,
            scenes: vec![Scene::Web],
            done: vec![],
        };
        assert!(state.awaiting_scenes());
        assert!(!state.confirms_scenes(&[Scene::Web]));
        state.scene_pending = false;
        assert!(state.confirms_scenes(&[Scene::Web]));
        assert!(!state.confirms_scenes(&[Scene::Unknown]));
        assert!(!state.confirms_scenes(&[]));
        state.pending = false;
        assert!(!state.confirms_scenes(&[Scene::Web]));
    }

    #[test]
    fn onboarding_displays_only_known_scenes_and_counts_valid_distinct_records() {
        let state: Onboarding = serde_json::from_value(serde_json::json!({
            "pending": true,
            "scenePending": false,
            "scenes": ["files", "web", "web", "/private/config"],
            "done": ["network-check", "network-check", "/private/import", "Bad_Item"],
        }))
        .unwrap();
        assert!(state.pending);
        assert!(!state.scene_pending);
        assert_eq!(state.scene_labels(), ["Web 服务", "文件共享"]);
        assert_eq!(state.completed_count(), 1);
    }

    #[test]
    fn completed_count_is_bounded_even_for_preexisting_state() {
        let mut state = Onboarding {
            pending: false,
            scene_pending: false,
            scenes: Vec::new(),
            done: Vec::new(),
        };
        assert!(state.scene_labels().is_empty());
        assert_eq!(state.completed_count(), 0);
        state.done = (0..(MAX_DONE + 2))
            .map(|index| format!("item-{index}"))
            .collect();
        assert_eq!(state.completed_count(), MAX_DONE);
    }
}
