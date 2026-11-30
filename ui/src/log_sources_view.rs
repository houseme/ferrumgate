use leptos::prelude::*;

use crate::api::{self, Error};

const SOURCE_LABELS: [(&str, &str); 7] = [
    ("fgate", "管理进程"),
    ("server", "网关运行"),
    ("dir_config", "网关配置"),
    ("fg_core::auth", "身份验证"),
    ("fg_core::cron", "计划任务"),
    ("fg_core::events", "内部事件"),
    ("fg_core::settings", "全局设置"),
];

struct ObservedSources {
    known: [bool; SOURCE_LABELS.len()],
    other: usize,
}

impl ObservedSources {
    fn from_names(sources: Vec<String>) -> Self {
        // Persisted source entries can contain arbitrary strings. Keep
        // only the presence of known sources and the count of other entries.
        let mut result = Self {
            known: [false; SOURCE_LABELS.len()],
            other: 0,
        };
        for source in sources {
            if let Some(index) = SOURCE_LABELS.iter().position(|(id, _)| *id == source) {
                result.known[index] = true;
            } else {
                result.other += 1;
            }
        }
        result
    }

    fn labels(&self) -> impl Iterator<Item = &'static str> + '_ {
        SOURCE_LABELS
            .iter()
            .zip(&self.known)
            .filter_map(|(&(_, label), &seen)| seen.then_some(label))
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无日志来源读取权限。",
        Error::Http(404) => "此实例未提供日志来源清单。",
        _ => error.notice(),
    }
}

#[component]
pub fn LogSourcesView() -> impl IntoView {
    let sources = Action::new_local(|_: &()| async {
        api::get::<Vec<String>>("api/logs/sources")
            .await
            .map(ObservedSources::from_names)
    });

    view! {
        <section class="module-panel log-sources-view" aria-labelledby="log-sources-heading"
            aria-busy=move || sources.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="log-sources-heading">"日志来源"</h2>
                <button type="button" class="quiet" disabled=move || sources.pending().get()
                    on:click=move |_| {
                        if !sources.pending().get_untracked() {
                            sources.dispatch(());
                        }
                    }>
                    {move || if sources.value().with(Option::is_some) {
                        "刷新日志来源"
                    } else {
                        "查看日志来源"
                    }}
                </button>
            </div>
            {move || {
                if sources.pending().get() {
                    return status("正在读取日志来源…").into_any();
                }
                sources.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => status(notice(error)).into_any(),
                    Some(Ok(sources)) => source_table(sources),
                })
            }}
        </section>
    }
}

fn source_table(sources: &ObservedSources) -> AnyView {
    let mut labels = sources.labels().peekable();
    if labels.peek().is_none() && sources.other == 0 {
        return status("暂无已观测的日志来源。").into_any();
    }
    let rows = labels
        .map(|label| view! { <tr><th scope="row">{label}</th><td>"1"</td></tr> })
        .collect_view();
    let other = sources.other;
    view! {
        <div class="table-scroll">
            <table aria-label="已观测的日志来源">
                <thead><tr><th scope="col">"来源"</th><th scope="col">"已观测来源数"</th></tr></thead>
                <tbody>
                    {rows}
                    {(other > 0).then(|| view! { <tr><th scope="row">"其他来源"</th><td>{other}</td></tr> })}
                </tbody>
            </table>
        </div>
    }
    .into_any()
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="help" role="status">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_contains_only_fixed_labels_and_a_count_of_other_sources() {
        let names: Vec<String> = serde_json::from_str(
            r#"["fg_core::cron","/private/service/logs",
                "https://user:fixture-secret@example.test","fg_core::auth",
                "fg_core::cron::unlisted_target","gtl_fixture_hidden"]"#,
        )
        .unwrap();
        let display = ObservedSources::from_names(names);
        assert_eq!(
            display.labels().collect::<Vec<_>>(),
            ["身份验证", "计划任务"]
        );
        assert_eq!(display.other, 4);
    }
}
