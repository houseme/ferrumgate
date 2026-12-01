use leptos::prelude::*;
use serde::Deserialize;
use web_sys::js_sys::Date;

use crate::api::{self, Error};

// Matches the production STUN rule limit.
const MAX_RULES: usize = 64;
const STATE_LABELS: [&str; ChannelState::Unknown as usize + 1] = [
    "已停用",
    "已停止",
    "正在绑定",
    "已获映射",
    "正在检查",
    "已就绪",
    "已丢失映射",
    "未知",
];

#[derive(Deserialize)]
struct Rule {
    enable: bool,
    status: Status,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    state: ChannelState,
    nat_consistent: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(usize)]
enum ChannelState {
    Disabled,
    Stopped,
    Binding,
    Mapped,
    Checking,
    Ready,
    Lost,
    #[serde(other)]
    Unknown,
}

#[derive(Default)]
struct Summary {
    rules: usize,
    enabled: usize,
    states: [usize; STATE_LABELS.len()],
    nat_consistent: usize,
    nat_inconsistent: usize,
}

impl Summary {
    fn from_rules(rules: Vec<Rule>) -> Result<Self, Error> {
        if rules.len() > MAX_RULES {
            return Err(Error::BadResponse);
        }
        let mut summary = Self {
            rules: rules.len(),
            ..Self::default()
        };
        for rule in rules {
            summary.enabled += usize::from(rule.enable);
            summary.states[rule.status.state as usize] += 1;
            match rule.status.nat_consistent {
                Some(true) => summary.nat_consistent += 1,
                Some(false) => summary.nat_inconsistent += 1,
                None => {}
            }
        }
        Ok(summary)
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无 STUN 状态读取权限。",
        Error::Http(404) => "此实例未提供 STUN 规则状态。",
        _ => error.notice(),
    }
}

#[component]
pub fn StunView() -> impl IntoView {
    let status = Action::new_local(|_: &()| async {
        let summary = Summary::from_rules(api::get("api/stun/rules").await?)?;
        let read_at = Date::new_0()
            .to_iso_string()
            .as_string()
            .ok_or(Error::BadResponse)?;
        Ok::<_, Error>((summary, read_at))
    });

    view! {
        <section class="overview configuration-view stun-view" aria-labelledby="stun-status-heading"
            aria-busy=move || status.pending().get().to_string()>
            <div class="overview-heading">
                <h1 id="stun-status-heading">"STUN 状态"</h1>
                <button type="button" class="quiet" disabled=move || status.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() {
                            status.dispatch(());
                        }
                    }>
                    {move || if status.value().with(Option::is_some) {
                        "刷新 STUN 状态"
                    } else {
                        "读取 STUN 状态"
                    }}
                </button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"通道状态汇总"</h2>
                <p class="help">"根据已读取的规则状态在本页汇总。"</p>
                {move || {
                    if status.pending().get() {
                        return message("正在读取 STUN 状态…").into_any();
                    }
                    status.value().with(|result| match result.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => message(notice(error)).into_any(),
                        Some(Ok((summary, read_at))) => details(summary, read_at).into_any(),
                    })
                }}
            </section>
        </section>
    }
}

fn details(summary: &Summary, read_at: &str) -> impl IntoView + use<> {
    let (rules, enabled) = (summary.rules, summary.enabled);
    let (consistent, inconsistent) = (summary.nat_consistent, summary.nat_inconsistent);
    let read_text = read_at
        .split('.')
        .next()
        .unwrap_or(read_at)
        .replace('T', " ");
    let read_at = read_at.to_owned();
    let states = STATE_LABELS
        .into_iter()
        .zip(summary.states)
        .filter(|&(_, count)| count != 0)
        .map(|(label, count)| {
            view! {
                <tr><th scope="row">{label}</th><td>{count}</td></tr>
            }
        })
        .collect_view();
    view! {
        <dl class="metrics system-details">
            <div><dt>"规则总数"</dt><dd>{rules}</dd></div>
            <div><dt>"配置启用"</dt><dd>{enabled}</dd></div>
            <div><dt>"映射一致的规则"</dt><dd>{consistent}</dd></div>
            <div><dt>"映射不一致的规则"</dt><dd>{inconsistent}</dd></div>
            <div><dt>"读取时间（UTC）"</dt><dd><time datetime=read_at>{read_text}</time></dd></div>
        </dl>
        {if rules == 0 {
            message("暂无 STUN 规则。").into_any()
        } else {
            view! {
                <div class="configuration-table">
                    <table aria-label="STUN 通道状态">
                        <thead><tr><th scope="col">"状态"</th><th scope="col">"规则数"</th></tr></thead>
                        <tbody>{states}</tbody>
                    </table>
                </div>
            }.into_any()
        }}
    }
}

fn message(text: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{text}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_snapshot_states_and_nat_consistency() {
        let rules: Vec<Rule> = serde_json::from_str(
            r#"[
                {"name":"fixture-private","enable":false,"status":{"state":"disabled","natConsistent":null}},
                {"enable":true,"status":{"state":"stopped","natConsistent":null}},
                {"enable":true,"status":{"state":"ready","publicAddr":"192.0.2.1:42","natConsistent":true}},
                {"enable":true,"status":{"state":"new-state","lastError":"fixture-error","natConsistent":false}}
            ]"#,
        )
        .unwrap();
        let report = Summary::from_rules(rules).unwrap();
        assert_eq!(report.rules, 4);
        assert_eq!(report.enabled, 3);
        assert_eq!(report.states, [1, 1, 0, 0, 0, 1, 0, 1]);
        assert_eq!(report.nat_consistent, 1);
        assert_eq!(report.nat_inconsistent, 1);
    }
}
