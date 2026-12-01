use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecuritySummary {
    score: u8,
    level: Level,
    exposed: bool,
    password_issue: PasswordIssue,
    items: Vec<ScoreItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Good,
    Warn,
    Risk,
    #[serde(other)]
    Unknown,
}

impl Level {
    fn label(&self) -> &'static str {
        match self {
            Self::Good => "良好",
            Self::Warn => "警告",
            Self::Risk => "风险",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum PasswordIssue {
    #[serde(rename = "")]
    None,
    Default,
    Weak,
    #[serde(other)]
    Unknown,
}

impl PasswordIssue {
    fn notice(&self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Default => Some("管理员仍使用默认密码。"),
            Self::Weak => Some("管理员密码未达到服务端强度要求。"),
            Self::Unknown => Some("密码检查状态未知。"),
        }
    }
}

#[derive(Deserialize)]
struct ScoreItem {
    id: ItemId,
    status: ItemStatus,
    points: u8,
    max: u8,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum ItemId {
    Password,
    TwoFactor,
    Entry,
    Https,
    Lockout,
    GlobalLimit,
    Username,
    #[serde(other)]
    Unknown,
}

const ITEMS: [(ItemId, &str); 7] = [
    (ItemId::Password, "管理员密码"),
    (ItemId::TwoFactor, "两步验证"),
    (ItemId::Entry, "管理入口"),
    (ItemId::Https, "HTTPS"),
    (ItemId::Lockout, "登录失败锁定"),
    (ItemId::GlobalLimit, "陌生地址限制"),
    (ItemId::Username, "管理员名称"),
];

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ItemStatus {
    Ok,
    Warn,
    Risk,
    #[serde(other)]
    Unknown,
}

impl ItemStatus {
    fn label(&self) -> &'static str {
        match self {
            Self::Ok => "未扣分",
            Self::Warn => "需关注",
            Self::Risk => "风险",
            Self::Unknown => "未知",
        }
    }
}

impl SecuritySummary {
    fn visible_items(&self) -> impl Iterator<Item = (&'static str, &ScoreItem)> {
        ITEMS.into_iter().filter_map(|(id, label)| {
            let row = self.items.iter().find(|row| {
                row.id == id && (1..=100).contains(&row.max) && row.points <= row.max
            })?;
            Some((label, row))
        })
    }
}

#[component]
pub fn SecurityView() -> impl IntoView {
    let summary = Action::new_local(|_: &()| async {
        let summary = api::get::<SecuritySummary>("api/system/security").await?;
        if summary.score > 100 {
            return Err(Error::BadResponse);
        }
        Ok(summary)
    });
    let requested = RwSignal::new(false);

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="security-score-heading"
            aria-busy=move || summary.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="security-score-heading">"安全评分"</h2>
                <button type="button" class="quiet" disabled=move || summary.pending().get()
                    on:click=move |_| {
                        if !summary.pending().get_untracked() {
                            requested.set(true);
                            summary.dispatch(());
                        }
                    }>{move || if requested.get() { "刷新安全评分" } else { "查看安全评分" }}</button>
            </div>
            {move || {
                if summary.pending().get() {
                    return view! { <p class="list-empty" role="status">"正在读取安全评分…"</p> }.into_any();
                }
                summary.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => view! {
                        <p class="list-empty" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(summary)) => score_details(summary).into_any(),
                })
            }}
        </section>
    }
}

fn score_details(summary: &SecuritySummary) -> impl IntoView + use<> {
    let score = format!("{} / 100", summary.score);
    let level = summary.level.label();
    let exposure = if summary.exposed {
        "可能暴露"
    } else {
        "未标记为暴露"
    };
    let password_notice = summary.password_issue.notice();
    let mut items = summary.visible_items().peekable();
    let has_items = items.peek().is_some();
    let rows = items
        .map(|(label, row)| {
            let status = row.status.label();
            let deduction = format!("{} / {}", row.points, row.max);
            view! {
                <tr><th scope="row">{label}</th><td>{status}</td><td>{deduction}</td></tr>
            }
        })
        .collect_view();
    view! {
        <dl class="metrics system-details">
            <div><dt>"评分"</dt><dd>{score}</dd></div>
            <div><dt>"风险级别"</dt><dd>{level}</dd></div>
            <div><dt>"入口暴露判断（配置）"</dt><dd>{exposure}</dd></div>
        </dl>
        {password_notice.map(|message| view! { <p class="help" role="status">{message}</p> })}
        {if has_items {
            view! {
                <div class="table-scroll">
                    <table aria-label="安全评分明细">
                        <thead><tr>
                            <th scope="col">"项目"</th><th scope="col">"状态"</th><th scope="col">"扣分"</th>
                        </tr></thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
            }.into_any()
        } else {
            view! { <p class="list-empty" role="status">"暂无可显示的评分项。"</p> }.into_any()
        }}
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取安全评分。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_summary_projects_fixed_rows_and_valid_deductions() {
        let summary: SecuritySummary = serde_json::from_str(
            r#"{"score":90,"level":"good","exposed":false,"passwordIssue":"","path":"/private",
                "items":[{"id":"lockout","status":"ok","points":0,"max":10},
                         {"id":"twoFactor","status":"warn","points":10,"max":20},
                         {"id":"/private","status":"risk","points":50,"max":50},
                         {"id":"https","status":"ok","points":25,"max":10},
                         {"id":"twoFactor","status":"risk","points":20,"max":20}]}"#,
        )
        .unwrap();
        assert_eq!(summary.level.label(), "良好");
        assert!(!summary.exposed);
        assert!(summary.password_issue.notice().is_none());
        assert_eq!(
            summary
                .visible_items()
                .map(|(label, row)| (label, row.status.label(), row.points, row.max))
                .collect::<Vec<_>>(),
            [
                ("两步验证", "需关注", 10, 20),
                ("登录失败锁定", "未扣分", 0, 10)
            ]
        );
    }
}
