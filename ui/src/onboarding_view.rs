use std::collections::HashSet;

use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

const MAX_DONE: usize = 32;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Onboarding {
    pending: bool,
    scene_pending: bool,
    scenes: Vec<Scene>,
    done: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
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

#[component]
pub fn OnboardingView() -> impl IntoView {
    let load = Action::new_local(|_: &()| api::get::<Onboarding>("api/system/onboarding"));

    view! {
        <section id="onboarding-state-panel" class="module-panel configuration-panel"
            aria-labelledby="onboarding-state-heading" aria-busy=move || load.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="onboarding-state-heading">"首次运行引导"</h2>
                <button type="button" class="quiet" disabled=move || load.pending().get()
                    on:click=move |_| {
                        if !load.pending().get_untracked() {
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
                    Some(Ok(state)) => details(state).into_any(),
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
        </section>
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
