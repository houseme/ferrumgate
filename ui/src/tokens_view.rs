mod issuance;

use std::cmp::Ordering;

use leptos::prelude::*;
use serde::{Deserialize, Deserializer};

use crate::{
    api::{self, Error},
    list,
};

const MAX_TOKENS: usize = 100;
const MAX_SCOPES: usize = 128;
const MAX_SCOPE_DOMAINS: usize = 64;
const PAGE_SIZE: usize = 20;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenRow {
    #[serde(deserialize_with = "decode_name")]
    name: String,
    #[serde(deserialize_with = "decode_scopes")]
    scopes: String,
    disabled: bool,
    expired: bool,
    expires_at: Option<String>,
    last_used_at: Option<String>,
}

#[derive(Clone, Copy, Default)]
enum UsageFilter {
    #[default]
    All,
    Recorded,
    Unrecorded,
}

impl UsageFilter {
    fn matches(self, row: &TokenRow) -> bool {
        match self {
            Self::All => true,
            Self::Recorded => row.last_used_at.as_deref().is_some_and(valid_timestamp),
            Self::Unrecorded => row.last_used_at.is_none(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScopeDomain {
    id: String,
    title: String,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    write_only: bool,
    #[serde(default)]
    can_exec: bool,
    #[serde(default)]
    can_files: bool,
}

impl ScopeDomain {
    fn grants(&self) -> String {
        if self.read_only {
            format!("{}:read", self.id)
        } else if self.write_only {
            format!("{}:write", self.id)
        } else {
            format!("{}:read、{}:write", self.id, self.id)
        }
    }

    fn capabilities(&self) -> &'static str {
        match (self.can_exec, self.can_files) {
            (true, true) => "涉及命令执行、文件操作",
            (true, false) => "涉及命令执行",
            (false, true) => "涉及文件操作",
            (false, false) => "—",
        }
    }
}

fn bounded_domains(domains: Vec<ScopeDomain>) -> Vec<ScopeRow> {
    domains
        .into_iter()
        .filter(|domain| valid_scope_domain(&domain.id) && !(domain.read_only && domain.write_only))
        .take(MAX_SCOPE_DOMAINS)
        .map(|mut domain| {
            let title = &domain.title;
            if title.chars().take(81).count() > 80
                || title.chars().any(char::is_control)
                || contains_token_material(title)
            {
                domain.title.clear();
            }
            let grants = domain.grants();
            let capabilities = domain.capabilities();
            let can_read = !domain.write_only;
            ScopeRow {
                id: domain.id,
                title: domain.title,
                grants,
                capabilities,
                can_read,
            }
        })
        .collect()
}

fn contains_token_material(value: &str) -> bool {
    value
        .as_bytes()
        .windows(52)
        .any(|bytes| bytes.starts_with(b"gtl_") && bytes[4..].iter().all(u8::is_ascii_hexdigit))
}

fn valid_token_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().take(65).count() <= 64
        && !name.chars().any(char::is_control)
        && !contains_token_material(name)
}

fn decode_name<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let name = String::deserialize(decoder)?;
    Ok(if valid_token_name(&name) {
        name
    } else {
        "名称不可显示".into()
    })
}

fn decode_scopes<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let mut scopes = Vec::<String>::deserialize(decoder)?;
    scopes.retain(|scope| valid_scope(scope));
    let truncated = scopes.len() > MAX_SCOPES;
    scopes.truncate(MAX_SCOPES);
    let mut label = scopes.join("、");
    if truncated {
        label.push('…');
    }
    Ok(label)
}

fn valid_scope(scope: &str) -> bool {
    scope == "*"
        || scope.split_once(':').is_some_and(|(domain, access)| {
            matches!(access, "read" | "write") && (domain == "*" || valid_scope_domain(domain))
        })
}

fn valid_scope_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 64
        && domain.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
        && !contains_token_material(domain)
}

fn valid_timestamp(value: &str) -> bool {
    (20..=35).contains(&value.len())
        && value.as_bytes()[10] == b'T'
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b"-:.+TZ".contains(&byte))
}

#[component]
pub fn TokensView() -> impl IntoView {
    let tokens = Action::new_local(|_: &()| async {
        let mut rows = api::get::<Vec<TokenRow>>("api/tokens").await?;
        rows.truncate(MAX_TOKENS);
        Ok::<_, Error>(rows)
    });
    let query = RwSignal::new(String::new());
    let page = RwSignal::new(1_usize);
    let usage = RwSignal::new(UsageFilter::default());
    let issue_state = RwSignal::new(issuance::State::Closed);
    let busy = move || tokens.pending().get() || issue_state.with(issuance::State::submitting);
    let token_list = tokens.value();
    let can_issue = Memo::new(move |_| {
        !tokens.pending().get() && token_list.with(|list| matches!(list, Some(Ok(_))))
    });
    let issued = Callback::new(move |row| {
        let _ = token_list.try_update(|result| {
            if let Some(Ok(rows)) = result {
                rows.insert(0, row);
                rows.truncate(MAX_TOKENS);
            }
        });
        let _ = page.try_set(1);
    });
    let hide_on_leave = window_event_listener_untyped("pagehide", move |_| {
        let _ = issue_state.try_set(issuance::State::Closed);
    });
    on_cleanup(move || hide_on_leave.remove());
    tokens.dispatch(());

    view! {
        <section class="overview" aria-labelledby="tokens-heading">
            <div class="overview-heading">
                <h1 id="tokens-heading">"API 令牌"</h1>
                <button class="quiet" type="button" disabled=busy
                    on:click=move |_| {
                        if !tokens.pending().get_untracked()
                            && !issue_state.with_untracked(issuance::State::submitting)
                        {
                            issue_state.set(issuance::State::Closed);
                            page.set(1);
                            tokens.dispatch(());
                        }
                    }>"刷新令牌"</button>
            </div>
            <section class="module-panel configuration-panel" aria-busy=move || tokens.pending().get().to_string()>
                <div class="list-toolbar">
                    <label for="tokens-filter">"筛选令牌"</label>
                    <input id="tokens-filter" type="search" maxlength="128" placeholder="名称或权限"
                        on:input=move |event| {
                            query.set(event_target_value(&event).chars().take(128).collect());
                            page.set(1);
                        }/>
                    <label for="tokens-usage-filter">"最近使用"</label>
                    <select id="tokens-usage-filter" on:change=move |event| {
                        usage.set(match event_target_value(&event).as_str() {
                            "recorded" => UsageFilter::Recorded,
                            "unrecorded" => UsageFilter::Unrecorded,
                            _ => UsageFilter::All,
                        });
                        page.set(1);
                    }>
                        <option value="">"全部"</option>
                        <option value="recorded">"有使用记录"</option>
                        <option value="unrecorded">"暂无使用记录"</option>
                    </select>
                </div>
                {move || {
                    if tokens.pending().get() {
                        return view! { <p class="list-empty" role="status">"正在读取 API 令牌…"</p> }.into_any();
                    }
                    tokens.value().with(|value| match value.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{read_notice(error)}</p>
                        }.into_any(),
                        Some(Ok(rows)) if rows.is_empty() => view! {
                            <p class="list-empty" role="status">"暂无 API 令牌。"</p>
                        }.into_any(),
                        Some(Ok(rows)) => token_table(rows, &query.get(), usage.get(), page).into_any(),
                    })
                }}
            </section>
            <ScopeCatalog issue_state issued can_issue/>
        </section>
    }
}

#[component]
fn ScopeCatalog(
    issue_state: RwSignal<issuance::State>,
    issued: Callback<TokenRow>,
    can_issue: Memo<bool>,
) -> impl IntoView {
    let domains = Action::new_local(|_: &()| async {
        api::get_with_header::<Vec<ScopeDomain>>("api/tokens/scopes", "Date")
            .await
            .map(|(domains, date)| Catalog {
                rows: bounded_domains(domains),
                deadline: date.as_deref().and_then(issuance::expiry_from_date),
            })
    });
    let query = RwSignal::new(String::new());
    let requested = RwSignal::new(false);
    let show_filter = move || {
        !domains.pending().get()
            && domains
                .value()
                .with(|result| matches!(result, Some(Ok(catalog)) if !catalog.rows.is_empty()))
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="token-scopes-heading"
            aria-busy=move || domains.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="token-scopes-heading">"权限目录"</h2>
                <button type="button" class="quiet"
                    disabled=move || domains.pending().get() || issue_state.with(issuance::State::submitting)
                    on:click=move |_| {
                        if !domains.pending().get_untracked()
                            && !issue_state.with_untracked(issuance::State::submitting)
                        {
                            issue_state.set(issuance::State::Closed);
                            requested.set(true);
                            domains.dispatch(());
                        }
                    }>{move || if requested.get() { "刷新权限目录" } else { "查看权限目录" }}</button>
            </div>
            {move || show_filter().then(|| view! {
                <div class="list-toolbar">
                    <label for="token-scopes-filter">"筛选权限域"</label>
                    <input type="search" id="token-scopes-filter" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| {
                            query.set(event_target_value(&event).chars().take(128).collect());
                        }/>
                </div>
            })}
            {move || {
                if domains.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取令牌权限目录…"</p>
                    }.into_any();
                }
                domains.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => view! {
                        <p class="list-empty" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(catalog)) if catalog.rows.is_empty() => view! {
                        <p class="list-empty" role="status">"暂无可用的权限域。"</p>
                    }.into_any(),
                    Some(Ok(catalog)) => scope_table(&catalog.rows, &query.get()),
                })
            }}
            {move || {
                if !can_issue.get() || domains.pending().get() {
                    return None;
                }
                domains.value().with(|result| {
                    let catalog = result.as_ref()?.as_ref().ok()?;
                    let scopes = catalog.readonly_scopes();
                    let deadline = catalog.deadline.clone()?;
                    (!scopes.is_empty()).then(|| view! {
                        <issuance::TokenIssuer scopes deadline state=issue_state issued/>
                    })
                })
            }}
        </section>
    }
}

struct Catalog {
    rows: Vec<ScopeRow>,
    deadline: Option<String>,
}

impl Catalog {
    fn readonly_scopes(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|row| {
                row.can_read && self.rows.iter().filter(|other| other.id == row.id).count() == 1
            })
            .map(|row| format!("{}:read", row.id))
            .collect()
    }
}

struct ScopeRow {
    id: String,
    title: String,
    grants: String,
    capabilities: &'static str,
    can_read: bool,
}

fn scope_table(domains: &[ScopeRow], query: &str) -> AnyView {
    let matching = list::filter_sorted(
        domains,
        query,
        |domain| {
            [
                domain.id.as_str(),
                domain.title.as_str(),
                domain.grants.as_str(),
            ]
        },
        |_, _| Ordering::Equal,
    );
    if matching.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的权限域。"</p> }.into_any();
    }
    let rows = matching
        .into_iter()
        .map(|domain| {
            let (id, title, grants) = (
                domain.id.clone(),
                domain.title.clone(),
                domain.grants.clone(),
            );
            let capabilities = domain.capabilities;
            view! {
                <tr>
                    <th scope="row"><code>{id}</code>" "{title}</th>
                    <td><code>{grants}</code></td>
                    <td>{capabilities}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="API 令牌权限目录">
                <thead><tr>
                    <th scope="col">"权限域"</th><th scope="col">"可用权限"</th><th scope="col">"能力"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

fn token_table(
    rows: &[TokenRow],
    query: &str,
    usage: UsageFilter,
    page: RwSignal<usize>,
) -> impl IntoView + use<> {
    let mut matching = list::filter_sorted(
        rows,
        query,
        |row| [row.name.as_str(), row.scopes.as_str()],
        |_, _| Ordering::Equal,
    );
    matching.retain(|row| usage.matches(row));
    if matching.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的令牌。"</p> }.into_any();
    }
    let window = list::paginate(&matching, page.get(), PAGE_SIZE);
    let current = window.number;
    let pages = window.count;
    let pagination = format!("第 {current} / {pages} 页，共 {} 项", matching.len());
    let visible = window
        .rows
        .iter()
        .map(|row| {
            let name = row.name.clone();
            let scopes = if row.scopes.is_empty() {
                "—".to_owned()
            } else {
                row.scopes.clone()
            };
            let enable = if row.disabled {
                "已停用"
            } else {
                "已启用"
            };
            let class = if row.disabled {
                "module-status"
            } else {
                "module-status enabled"
            };
            let expiry = expiry_view(row);
            let last_used = last_used_view(row);
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td><span class=class>{enable}</span></td>
                    <td>{expiry}</td>
                    <td>{last_used}</td>
                    <td>{scopes}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="API 令牌状态">
                <thead><tr>
                    <th scope="col">"名称"</th><th scope="col">"启停"</th>
                    <th scope="col">"有效期"</th><th scope="col">"最近使用"</th>
                    <th scope="col">"权限"</th>
                </tr></thead>
                <tbody>{visible}</tbody>
            </table>
        </div>
        <div class="list-pagination">
            <span role="status">{pagination}</span>
            <button class="quiet" type="button" disabled={current <= 1}
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button class="quiet" type="button" disabled={current >= pages}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </div>
    }
    .into_any()
}

fn expiry_view(row: &TokenRow) -> AnyView {
    let expired = row.expired;
    match row.expires_at.as_deref() {
        Some(value) if valid_timestamp(value) => {
            let date = value.to_owned();
            let datetime = date.clone();
            view! {
                {expired.then_some("已过期 · ")}
                <time datetime=datetime>{date}</time>
            }
            .into_any()
        }
        _ if expired => "已过期".into_any(),
        Some(_) => "到期时间不可用".into_any(),
        None => "长期有效".into_any(),
    }
}

fn last_used_view(row: &TokenRow) -> AnyView {
    match row.last_used_at.as_deref() {
        Some(value) if valid_timestamp(value) => {
            let date = value.to_owned();
            let datetime = date.clone();
            view! { <time datetime=datetime>{date}</time> }.into_any()
        }
        Some(_) => "记录时间不可用".into_any(),
        None => "暂无使用记录".into_any(),
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "API 令牌列表仅供管理员查看。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_catalog_projects_only_valid_domains_and_allowed_grants() {
        let domains: Vec<ScopeDomain> = serde_json::from_value(serde_json::json!([
            {"id":"status","title":"System status","builtin":true,"readOnly":true},
            {"id":"import","title":"Lucky configuration import","builtin":true,"writeOnly":true},
            {"id":"fileusers","title":"Shared file-service users","builtin":true,"canFiles":true},
            {"id":"cron","title":"Cron","builtin":false,"canExec":true},
            {"id":"../private","title":"unsafe"},
            {"id":"invalid","title":"invalid","readOnly":true,"writeOnly":true}
        ]))
        .unwrap();
        let bounded = bounded_domains(domains);
        assert_eq!(bounded.len(), 4);
        assert_eq!(bounded[0].grants, "status:read");
        assert_eq!(bounded[1].grants, "import:write");
        assert_eq!(bounded[2].grants, "fileusers:read、fileusers:write");
        assert_eq!(bounded[2].capabilities, "涉及文件操作");
        assert_eq!(bounded[3].capabilities, "涉及命令执行");
        let catalog = Catalog {
            rows: bounded,
            deadline: None,
        };
        assert_eq!(
            catalog.readonly_scopes(),
            ["status:read", "fileusers:read", "cron:read"]
        );
    }

    #[test]
    fn token_projection_keeps_safe_labels_and_status() {
        let disguised = format!("gtl_{}", "a".repeat(48));
        let rows: Vec<TokenRow> = serde_json::from_value(serde_json::json!([
            {"id":"private-id","name":"日报","hint":"private-hint","token":"secret",
             "lastUsedAt":"2026-11-30T07:08:09.123Z","lastUsedIP":"192.0.2.1",
             "group":"private-group","scopes":["logs:read","bad:exec","*"],
             "disabled":false,"expired":true,"expiresAt":"2026-12-01T00:00:00Z"},
            {"name":disguised,"scopes":[format!("{disguised}:read"),"*:write","protoroute:read"],
             "disabled":true,"expired":false,"expiresAt":null}
        ]))
        .unwrap();
        assert_eq!(rows[0].name, "日报");
        assert_eq!(rows[0].scopes, "logs:read、*");
        assert!(!rows[0].disabled);
        assert!(rows[0].expired);
        assert!(rows[0].expires_at.as_deref().is_some_and(valid_timestamp));
        assert!(UsageFilter::Recorded.matches(&rows[0]));
        assert!(!UsageFilter::Unrecorded.matches(&rows[0]));
        assert_eq!(rows[1].name, "名称不可显示");
        assert_eq!(rows[1].scopes, "*:write、protoroute:read");
        assert!(rows[1].disabled);
        assert!(!rows[1].expired);
        assert!(rows[1].expires_at.is_none());
        assert!(UsageFilter::Unrecorded.matches(&rows[1]));
        assert!(!UsageFilter::Recorded.matches(&rows[1]));
    }

    #[test]
    fn malformed_usage_time_is_kept_out_of_both_specific_filters() {
        let row: TokenRow = serde_json::from_value(serde_json::json!({
            "name":"fixture","scopes":["logs:read"],"disabled":false,"expired":false,
            "expiresAt":null,"lastUsedAt":"2026-11-30T07:08:09Z/private"
        }))
        .unwrap();
        assert!(UsageFilter::All.matches(&row));
        assert!(!UsageFilter::Recorded.matches(&row));
        assert!(!UsageFilter::Unrecorded.matches(&row));
    }
}
