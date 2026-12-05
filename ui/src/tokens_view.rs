mod issuance;
mod revoke;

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
    id: Option<String>,
    #[serde(deserialize_with = "decode_name")]
    name: Option<String>,
    #[serde(deserialize_with = "decode_scopes")]
    scopes: TokenScopes,
    disabled: bool,
    expired: bool,
    legacy: Option<bool>,
    created_at: Option<String>,
    expires_at: Option<String>,
    last_used_at: Option<String>,
    rotation_revision: Option<String>,
    update_revision: Option<String>,
}

impl TokenRow {
    fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or("名称不可显示")
    }
}

struct TokenScopes {
    display: String,
    readonly: Option<String>,
    grants: Box<[String]>,
    truncated: bool,
}

impl TokenScopes {
    fn from_grants(mut grants: Vec<String>) -> Self {
        let readonly = match grants.as_slice() {
            [scope] if issuance::read_scope(scope) => Some(scope.clone()),
            _ => None,
        };
        grants.retain(|scope| valid_scope(scope));
        let truncated = grants.len() > MAX_SCOPES;
        grants.truncate(MAX_SCOPES);
        let mut display = grants.join("、");
        if truncated {
            display.push('…');
        }
        Self {
            display,
            readonly,
            grants: grants.into_boxed_slice(),
            truncated,
        }
    }

    fn matches_grant(&self, domain: &str, level: GrantFilter) -> bool {
        if domain.is_empty() && matches!(level, GrantFilter::Any) {
            return true;
        }
        self.grants.iter().any(|scope| {
            scope == "*"
                || scope.split_once(':').is_some_and(|(granted, access)| {
                    (domain.is_empty() || granted == "*" || granted == domain)
                        && (!matches!(level, GrantFilter::Write) || access == "write")
                })
        })
    }
}

struct TokenList {
    rows: Vec<TokenRow>,
    clock: Option<issuance::Clock>,
}

impl TokenList {
    fn unique_token(&self, id: &str) -> Option<&TokenRow> {
        if !valid_token_id(id) {
            return None;
        }
        let mut rows = self.rows.iter().filter(|row| row.id.as_deref() == Some(id));
        let row = rows.next()?;
        rows.next().is_none().then_some(row)
    }

    fn rotation(&self, id: &str) -> Option<issuance::Rotation> {
        issuance::Rotation::eligible(self.unique_token(id)?, self.clock?.now()?)
    }

    fn revocation(&self, id: &str) -> Option<revoke::Target> {
        let row = self.unique_token(id)?;
        let revision = match (row.legacy, row.update_revision.as_deref()) {
            (Some(true), None) => None,
            (Some(false), Some(revision)) if issuance::lower_hex(revision, 64) => {
                Some(revision.to_owned())
            }
            _ => return None,
        };
        Some(revoke::Target {
            id: id.to_owned(),
            name: row.name.as_ref()?.clone(),
            revision,
        })
    }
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

#[derive(Clone, Copy, Default)]
enum GrantFilter {
    #[default]
    Any,
    Read,
    Write,
}

struct TokenFilters<'a> {
    query: &'a str,
    usage: UsageFilter,
    domain: &'a str,
    grant: GrantFilter,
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

fn decode_name<'de, D: Deserializer<'de>>(decoder: D) -> Result<Option<String>, D::Error> {
    let name = String::deserialize(decoder)?;
    Ok(valid_token_name(&name).then_some(name))
}

fn decode_scopes<'de, D: Deserializer<'de>>(decoder: D) -> Result<TokenScopes, D::Error> {
    Vec::<String>::deserialize(decoder).map(TokenScopes::from_grants)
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

fn valid_token_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[component]
pub fn TokensView() -> impl IntoView {
    let tokens = Action::new_local(|_: &()| async {
        let (mut rows, date) = api::get_with_header::<Vec<TokenRow>>("api/tokens", "Date").await?;
        rows.truncate(MAX_TOKENS);
        Ok::<_, Error>(TokenList {
            rows,
            clock: date.as_deref().and_then(issuance::Clock::from_date),
        })
    });
    let query = RwSignal::new(String::new());
    let page = RwSignal::new(1_usize);
    let usage = RwSignal::new(UsageFilter::default());
    let domain = RwSignal::new(String::new());
    let grant = RwSignal::new(GrantFilter::default());
    let issue_state = RwSignal::new(issuance::State::Closed);
    let busy = move || tokens.pending().get() || issue_state.with(issuance::State::submitting);
    let token_list = tokens.value();
    let can_issue = Memo::new(move |_| {
        !tokens.pending().get() && token_list.with(|list| matches!(list, Some(Ok(_))))
    });
    let issued = Callback::new(move |row| {
        let _ = token_list.try_update(|result| {
            if let Some(Ok(list)) = result {
                list.rows.insert(0, row);
                list.rows.truncate(MAX_TOKENS);
            }
        });
        let _ = page.try_set(1);
    });
    let rotate_open = Callback::new(move |id: String| {
        if tokens.pending().get_untracked() || !issue_state.with_untracked(issuance::State::idle) {
            return;
        }
        if let Some(target) =
            token_list.with_untracked(|result| result.as_ref()?.as_ref().ok()?.rotation(&id))
        {
            issue_state.set(issuance::State::Rotate(target));
        }
    });
    let rotated = Callback::new(move |row: TokenRow| {
        let _ = token_list.try_update(|result| {
            if let Some(Ok(list)) = result
                && let Some(old) = list.rows.iter_mut().find(|old| old.id == row.id)
            {
                *old = row;
            }
        });
    });
    let rotate = Callback::new(move |target: issuance::Rotation| {
        if tokens.pending().get_untracked()
            || !issue_state.with_untracked(
                |state| matches!(state, issuance::State::Rotate(current) if current == &target),
            )
        {
            return;
        }
        let clock = token_list.with_untracked(|result| {
            let list = result.as_ref()?.as_ref().ok()?;
            (list.rotation(target.id()).as_ref() == Some(&target))
                .then_some(list.clock)
                .flatten()
        });
        let Some(clock) = clock else {
            issue_state.set(issuance::State::Failed(
                "令牌状态或版本已变化，请刷新清单后重新核对。",
            ));
            return;
        };
        issuance::rotate_token(target, clock, issue_state, rotated);
    });
    let revoke_open = Callback::new(move |id: String| {
        if tokens.pending().get_untracked() || !issue_state.with_untracked(issuance::State::idle) {
            return;
        }
        if let Some(target) =
            token_list.with_untracked(|result| result.as_ref()?.as_ref().ok()?.revocation(&id))
        {
            issue_state.set(issuance::State::Revoke(target));
        }
    });
    let revoke = Callback::new(move |target: revoke::Target| {
        if tokens.pending().get_untracked()
            || !issue_state.with_untracked(
                |state| matches!(state, issuance::State::Revoke(current) if current == &target),
            )
        {
            return;
        }
        let same_target = token_list.with_untracked(|result| {
            result
                .as_ref()
                .and_then(|list| list.as_ref().ok())
                .and_then(|list| list.revocation(&target.id))
                .as_ref()
                == Some(&target)
        });
        if !same_target {
            issue_state.set(issuance::State::Failed(
                "令牌清单已变化，请刷新后重新核对。",
            ));
            return;
        }
        revoke::submit(target, issue_state, token_list);
    });
    let hide_on_leave = window_event_listener_untyped("pagehide", move |_| {
        if issue_state.try_with_untracked(|state| matches!(state, issuance::State::Revoking(_)))
            == Some(true)
        {
            let _ = token_list.try_set(None);
        }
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
                    <label for="tokens-grant-domain">"授权域（精确匹配）"</label>
                    <input id="tokens-grant-domain" type="search" maxlength="64"
                        placeholder="留空不限，* 表示全域授权"
                        on:input=move |event| {
                            domain.set(event_target_value(&event).trim().to_owned());
                            page.set(1);
                        }/>
                    <label for="tokens-grant-level">"授权级别"</label>
                    <select id="tokens-grant-level" on:change=move |event| {
                        grant.set(match event_target_value(&event).as_str() {
                            "read" => GrantFilter::Read,
                            "write" => GrantFilter::Write,
                            _ => GrantFilter::Any,
                        });
                        page.set(1);
                    }>
                        <option value="">"全部"</option>
                        <option value="read">"涵盖读取"</option>
                        <option value="write">"包含写授权"</option>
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
                        Some(Ok(list)) if list.rows.is_empty() => view! {
                            <p class="list-empty" role="status">"暂无 API 令牌。"</p>
                        }.into_any(),
                        Some(Ok(list)) => token_table(
                            list,
                            TokenFilters { query: &query.get(), usage: usage.get(), domain: &domain.get(), grant: grant.get() },
                            page, rotate_open, revoke_open, issue_state,
                        ),
                    })
                }}
            </section>
            <issuance::RotationView state=issue_state rotate/>
            <revoke::RevokeView state=issue_state revoke/>
            <issuance::TokenResult state=issue_state/>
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
    tokens: &TokenList,
    filters: TokenFilters<'_>,
    page: RwSignal<usize>,
    rotate_open: Callback<String>,
    revoke_open: Callback<String>,
    state: RwSignal<issuance::State>,
) -> AnyView {
    if !filters.domain.is_empty() && filters.domain != "*" && !valid_scope_domain(filters.domain) {
        return view! { <p class="list-empty" role="status">"请输入小写权限域，或使用 * 匹配全域授权。"</p> }.into_any();
    }
    let mut matching = list::filter_sorted(
        &tokens.rows,
        filters.query,
        |row| [row.display_name(), row.scopes.display.as_str()],
        |_, _| Ordering::Equal,
    );
    let grant_filter_active =
        !filters.domain.is_empty() || !matches!(filters.grant, GrantFilter::Any);
    let mut incomplete = false;
    matching.retain(|row| {
        if !filters.usage.matches(row) {
            return false;
        }
        incomplete |= grant_filter_active && row.scopes.truncated;
        row.scopes.matches_grant(filters.domain, filters.grant)
    });
    if matching.is_empty() {
        let message = if incomplete {
            "在可核对的权限中没有找到匹配令牌。"
        } else {
            "没有匹配的令牌。"
        };
        return view! { <p class="list-empty" role="status">{message}</p> }.into_any();
    }
    let window = list::paginate(&matching, page.get(), PAGE_SIZE);
    let current = window.number;
    let pages = window.count;
    let pagination = format!("第 {current} / {pages} 页，共 {} 项", matching.len());
    let visible = window
        .rows
        .iter()
        .map(|row| {
            let name = row.display_name().to_owned();
            let scopes = if row.scopes.display.is_empty() {
                "—".to_owned()
            } else {
                row.scopes.display.clone()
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
            let rotate = row.id.as_ref().and_then(|id| {
                tokens.rotation(id).map(|_| {
                    let id = id.clone();
                    let label = format!("轮换令牌 · {name}");
                    view! {
                        <button class="quiet" type="button" aria-label=label
                            disabled=move || !state.with(issuance::State::idle)
                            on:click=move |_| rotate_open.run(id.clone())>"轮换令牌"</button>
                    }
                })
            });
            let revoke = row
                .id
                .as_ref()
                .filter(|id| tokens.revocation(id).is_some())
                .map(|id| {
                    let id = id.clone();
                    let label = format!("撤销令牌 · {name}");
                    view! {
                        <button class="quiet" type="button" aria-label=label
                            disabled=move || !state.with(issuance::State::idle)
                            on:click=move |_| revoke_open.run(id.clone())>"撤销令牌"</button>
                    }
                });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td><span class=class>{enable}</span></td>
                    <td>{expiry}</td>
                    <td>{last_used}</td>
                    <td>{scopes}</td>
                    <td><div class="overview-heading">{rotate}{revoke}</div></td>
                </tr>
            }
        })
        .collect_view();
    view! {
        {incomplete.then(|| view! { <p class="list-empty" role="status">"部分令牌的权限清单已截断，只按可核对项筛选。"</p> })}
        <div class="table-scroll">
            <table aria-label="API 令牌状态">
                <thead><tr>
                    <th scope="col">"名称"</th><th scope="col">"启停"</th>
                    <th scope="col">"有效期"</th><th scope="col">"最近使用"</th>
                    <th scope="col">"权限"</th><th scope="col">"操作"</th>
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
        assert_eq!(rows[0].display_name(), "日报");
        assert_eq!(rows[0].scopes.display, "logs:read、*");
        assert!(rows[0].scopes.readonly.is_none());
        assert!(!rows[0].disabled);
        assert!(rows[0].expired);
        assert!(rows[0].expires_at.as_deref().is_some_and(valid_timestamp));
        assert!(UsageFilter::Recorded.matches(&rows[0]));
        assert!(!UsageFilter::Unrecorded.matches(&rows[0]));
        assert_eq!(rows[1].display_name(), "名称不可显示");
        assert_eq!(rows[1].scopes.display, "*:write、protoroute:read");
        assert!(rows[1].disabled);
        assert!(!rows[1].expired);
        assert!(rows[1].expires_at.is_none());
        assert!(UsageFilter::Unrecorded.matches(&rows[1]));
        assert!(!UsageFilter::Recorded.matches(&rows[1]));
    }

    #[test]
    fn exact_grant_filter_keeps_domain_and_access_bound_to_the_same_grant() {
        let grants = |values: &[&str]| {
            TokenScopes::from_grants(values.iter().map(|value| (*value).into()).collect())
        };
        let combined = grants(&["webservice:read", "storage:write", "webservice-extra:write"]);
        assert!(combined.matches_grant("webservice", GrantFilter::Read));
        assert!(!combined.matches_grant("webservice", GrantFilter::Write));
        assert!(combined.matches_grant("storage", GrantFilter::Read));
        assert!(combined.matches_grant("storage", GrantFilter::Write));
        assert!(!combined.matches_grant("web", GrantFilter::Any));
        assert!(!combined.matches_grant("*", GrantFilter::Any));
        assert!(combined.matches_grant("", GrantFilter::Write));

        let full_read = grants(&["*:read", "webservice:write"]);
        assert!(full_read.matches_grant("*", GrantFilter::Read));
        assert!(full_read.matches_grant("other-domain", GrantFilter::Read));
        assert!(!full_read.matches_grant("*", GrantFilter::Write));
        assert!(!full_read.matches_grant("other-domain", GrantFilter::Write));
        assert!(full_read.matches_grant("webservice", GrantFilter::Write));

        for scope in ["*", "*:write"] {
            let global = grants(&[scope]);
            assert!(global.matches_grant("*", GrantFilter::Write));
            assert!(global.matches_grant("another-domain", GrantFilter::Read));
            assert!(global.matches_grant("another-domain", GrantFilter::Write));
        }

        let invalid = grants(&["bad:exec", "webservice:write:read"]);
        assert!(invalid.matches_grant("", GrantFilter::Any));
        assert!(!invalid.matches_grant("", GrantFilter::Read));
        assert!(!invalid.matches_grant("webservice", GrantFilter::Any));
    }

    #[test]
    fn grant_filter_does_not_promote_incomplete_or_secret_shaped_scope_data() {
        let secret_scope = format!("gtl_{}:write", "a".repeat(48));
        let mut grants = vec!["logs:read".to_owned(); MAX_SCOPES];
        grants.extend([secret_scope, "storage:write".into()]);
        let scopes = TokenScopes::from_grants(grants);
        assert!(scopes.truncated);
        assert_eq!(scopes.grants.len(), MAX_SCOPES);
        assert!(scopes.display.ends_with('…'));
        assert!(!scopes.display.contains("gtl_"));
        assert!(scopes.matches_grant("logs", GrantFilter::Read));
        assert!(!scopes.matches_grant("storage", GrantFilter::Write));
        assert!(!scopes.matches_grant("*", GrantFilter::Write));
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

    #[test]
    fn revocation_checks_identity_and_requires_a_generated_token_revision() {
        let revision = "a".repeat(64);
        let mut rows: Vec<TokenRow> = serde_json::from_value(serde_json::json!([
            {"id":"aaaaaaaabbbb","name":"临时监控","scopes":["status:read"],"disabled":false,"expired":false,"legacy":false,"updateRevision":revision},
            {"id":"aaaaaaaa%2Fb","name":"无效标识","scopes":["status:read"],"disabled":false,"expired":false},
            {"id":"aaaaaaaaaaaa","name":" ","scopes":["status:read"],"disabled":false,"expired":false},
            {"id":"bbbbbbbbbbbb","name":"旧式令牌","scopes":["status:read"],"disabled":false,"expired":false,"legacy":true},
            {"id":"cccccccccccc","name":"缺少修订","scopes":["status:read"],"disabled":false,"expired":false,"legacy":false},
            {"id":"dddddddddddd","name":"无效修订","scopes":["status:read"],"disabled":false,"expired":false,"legacy":false,"updateRevision":"*"},
            {"id":"aaaaaaaabbbb","name":"重复项","scopes":["status:read"],"disabled":true,"expired":true}
        ])).unwrap();
        let duplicate = rows.pop().unwrap();
        let mut list = TokenList { rows, clock: None };
        let target = list.revocation("aaaaaaaabbbb").unwrap();
        assert_eq!(target.id, "aaaaaaaabbbb");
        assert_eq!(target.name, "临时监控");
        assert_eq!(target.revision.as_deref(), Some(revision.as_str()));
        assert!(list.revocation("aaaaaaaa%2Fb").is_none());
        assert!(list.revocation("aaaaaaaaaaaa").is_none());
        assert_eq!(list.revocation("bbbbbbbbbbbb").unwrap().revision, None);
        assert!(list.revocation("cccccccccccc").is_none());
        assert!(list.revocation("dddddddddddd").is_none());
        list.rows.push(duplicate);
        assert!(list.revocation("aaaaaaaabbbb").is_none());
    }
}
