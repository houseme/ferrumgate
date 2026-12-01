use std::{sync::Arc, time::Duration};

use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::js_sys::Date;

use super::{TokenRow, valid_scope_domain, valid_timestamp, valid_token_name};
use crate::api::{self, Error};

const DAY_MS: f64 = 86_400_000.0;
const DISPLAY_MS: f64 = 60_000.0;

pub(super) enum State {
    Closed,
    Editing,
    Review(Plan),
    Submitting(Arc<()>),
    Revealed(Secret),
    Failed(&'static str),
}

impl State {
    pub(super) fn submitting(&self) -> bool {
        matches!(self, Self::Submitting(_))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Plan {
    name: String,
    scope: String,
    expiry: String,
}

pub(super) struct Secret {
    value: String,
    marker: Arc<()>,
    lifetime: Duration,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Create<'a> {
    name: &'a str,
    scopes: [&'a str; 1],
    expires_at: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    token: IssuedToken,
    secret: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssuedToken {
    name: String,
    scopes: Vec<String>,
    created_at: String,
    expires_at: Option<String>,
    disabled: bool,
    expired: bool,
    legacy: bool,
}

impl Issued {
    fn matches(&self, plan: &Plan) -> bool {
        self.token.name == plan.name
            && self.token.scopes.as_slice() == [plan.scope.as_str()]
            && self.token.expires_at.as_deref() == Some(plan.expiry.as_str())
            && valid_timestamp(&self.token.created_at)
            && !self.token.disabled
            && !self.token.expired
            && !self.token.legacy
            && self.secret.strip_prefix("gtl_").is_some_and(|hex| {
                hex.len() == 48
                    && hex
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
    }

    fn take_secret(self, plan: &Plan, marker: Arc<()>) -> Result<(TokenRow, Secret), Error> {
        if !self.matches(plan) {
            return Err(Error::BadResponse);
        }
        let lifetime = reveal_lifetime(
            Date::parse(&self.token.created_at),
            Date::parse(&plan.expiry),
        )
        .ok_or(Error::BadResponse)?;
        let row = TokenRow {
            name: self.token.name,
            scopes: plan.scope.clone(),
            disabled: false,
            expired: false,
            expires_at: self.token.expires_at,
            last_used_at: None,
        };
        Ok((
            row,
            Secret {
                value: self.secret,
                marker,
                lifetime,
            },
        ))
    }
}

fn read_scope(scope: &str) -> bool {
    scope.strip_suffix(":read").is_some_and(valid_scope_domain)
}

pub(super) fn expiry_from_date(date: &str) -> Option<String> {
    if date.len() != 29 || !date.ends_with(" GMT") {
        return None;
    }
    let expiry = Date::parse(date) + DAY_MS;
    if !expiry.is_finite() || expiry <= 0.0 {
        return None;
    }
    let iso = Date::new(&JsValue::from_f64(expiry))
        .to_iso_string()
        .as_string()?;
    let seconds = iso.strip_suffix(".000Z")?;
    Some(format!("{seconds}Z"))
}

fn reveal_lifetime(created: f64, expiry: f64) -> Option<Duration> {
    let duration = expiry - created;
    (1.0..=DAY_MS)
        .contains(&duration)
        .then(|| Duration::from_millis(duration.min(DISPLAY_MS) as u64))
}

#[component]
pub(super) fn TokenIssuer(
    scopes: Vec<String>,
    deadline: String,
    state: RwSignal<State>,
    issued: Callback<TokenRow>,
) -> impl IntoView {
    let scopes = StoredValue::new(scopes);
    let deadline = StoredValue::new(deadline);
    let name_input = NodeRef::<html::Input>::new();
    let scope_input = NodeRef::<html::Select>::new();
    let form_notice = RwSignal::new(None);

    let prepare = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if state.try_with_untracked(|state| matches!(state, State::Editing)) != Some(true) {
            return;
        }
        let Some(name) = name_input
            .get_untracked()
            .map(|input| input.value().trim().to_owned())
        else {
            return;
        };
        let Some(scope) = scope_input.get_untracked().map(|input| input.value()) else {
            return;
        };
        if !valid_token_name(&name) {
            form_notice.set(Some("请输入有效名称，最多 64 个字符。"));
        } else if !read_scope(&scope) || !scopes.with_value(|scopes| scopes.contains(&scope)) {
            form_notice.set(Some("请选择目录中的一个只读权限。"));
        } else {
            form_notice.set(None);
            state.set(State::Review(Plan {
                name,
                scope,
                expiry: deadline.get_value(),
            }));
        }
    };
    let confirm = move |plan: Plan| {
        if state
            .try_with_untracked(|state| matches!(state, State::Review(current) if *current == plan))
            != Some(true)
            || !read_scope(&plan.scope)
            || !scopes.with_value(|scopes| scopes.contains(&plan.scope))
        {
            return;
        }
        let marker = Arc::new(());
        state.set(State::Submitting(marker.clone()));
        spawn_local(async move {
            let result = api::post::<Issued>(
                "api/tokens",
                &Create {
                    name: &plan.name,
                    scopes: [&plan.scope],
                    expires_at: &plan.expiry,
                },
            )
            .await;
            if state.try_with_untracked(|state| {
                matches!(state, State::Submitting(current) if Arc::ptr_eq(current, &marker))
            }) != Some(true) {
                return;
            }
            match result.and_then(|response| response.take_secret(&plan, marker)) {
                Ok((row, secret)) => {
                    let _ = issued.try_run(row);
                    let _ = state.try_set(State::Revealed(secret));
                }
                Err(error) => {
                    let message = match error {
                        Error::Http(400) => {
                            "签发请求未通过校验，请刷新权限目录后核对名称、权限和到期时间。"
                        }
                        Error::Http(401) => "会话已失效，请重新登录。",
                        Error::Http(403) => "当前会话或管理入口不允许签发 API 令牌。",
                        _ => "无法确认签发结果，请刷新令牌列表核对。",
                    };
                    let _ = state.try_set(State::Failed(message));
                }
            }
        });
    };

    view! {
        <div class="configuration-panel">
            {move || state.with(|current| match current {
                State::Closed => view! {
                    <button class="quiet" type="button" on:click=move |_| {
                        if state.try_with_untracked(|state| matches!(state, State::Closed)) == Some(true) {
                            form_notice.set(None);
                            state.set(State::Editing);
                        }
                    }>"签发只读令牌"</button>
                }.into_any(),
                State::Editing => {
                    let options = scopes.with_value(|scopes| scopes.iter().map(|scope| {
                        let label = scope.clone();
                        let value = scope.clone();
                        view! { <option value=value>{label}</option> }
                    }).collect_view());
                    view! {
                        <form id="token-issue-form" class="perf-card-body" method="post"
                            autocomplete="off" on:submit=prepare>
                            <label for="token-issue-name">"令牌名称"</label>
                            <input id="token-issue-name" maxlength="64" autocomplete="off"
                                node_ref=name_input required/>
                            <label for="token-issue-scope">"只读权限"</label>
                            <select id="token-issue-scope" node_ref=scope_input required>
                                <option value="">"请选择一个权限"</option>
                                {options}
                            </select>
                            {move || form_notice.get().map(|message| view! {
                                <p class="help" role="status">{message}</p>
                            })}
                            <div class="overview-heading">
                                <button type="submit">"核对签发信息"</button>
                                <button class="quiet" type="button" on:click=move |_| state.set(State::Closed)>
                                    "取消签发"
                                </button>
                            </div>
                        </form>
                    }.into_any()
                }
                State::Review(plan) => {
                    let name = plan.name.clone();
                    let scope = plan.scope.clone();
                    let expiry = plan.expiry.clone();
                    let datetime = expiry.clone();
                    let plan = plan.clone();
                    view! {
                        <section id="token-issue-review" aria-labelledby="token-issue-review-heading">
                            <h3 id="token-issue-review-heading">"核对签发信息"</h3>
                            <dl class="metrics system-details">
                                <div><dt>"名称"</dt><dd>{name}</dd></div>
                                <div><dt>"只读权限"</dt><dd><code>{scope}</code></dd></div>
                                <div><dt>"到期时间（UTC）"</dt><dd>
                                    <time id="token-issue-expiry" datetime=datetime>{expiry}</time>
                                </dd></div>
                            </dl>
                            <div class="overview-heading">
                                <button type="button" on:click=move |_| confirm(plan.clone())>"确认签发只读令牌"</button>
                                <button class="quiet" type="button" on:click=move |_| state.set(State::Closed)>
                                    "取消签发"
                                </button>
                            </div>
                        </section>
                    }.into_any()
                }
                State::Submitting(_) => view! {
                    <p class="help" role="status">"正在签发只读令牌…"</p>
                }.into_any(),
                State::Revealed(secret) => {
                    let value = secret.value.clone();
                    let lifetime = secret.lifetime;
                    let marker = secret.marker.clone();
                    view! { <SecretView value lifetime marker state/> }.into_any()
                }
                State::Failed(message) => {
                    let message = *message;
                    view! { <p class="help" role="status">{message}</p> }.into_any()
                }
            })}
        </div>
    }
}

#[component]
fn SecretView(
    value: String,
    lifetime: Duration,
    marker: Arc<()>,
    state: RwSignal<State>,
) -> impl IntoView {
    let clear = move || {
        if state.try_with_untracked(|state| {
            matches!(state, State::Revealed(secret) if Arc::ptr_eq(&secret.marker, &marker))
        }) == Some(true) {
            state.set(State::Closed);
        }
    };
    let expire = clear.clone();
    let Ok(timer) = set_timeout_with_handle(expire, lifetime) else {
        queue_microtask(clear);
        return ().into_any();
    };
    on_cleanup(move || timer.clear());
    view! {
        <section id="issued-token-panel" aria-labelledby="issued-token-heading">
            <h3 id="issued-token-heading">"只读令牌已签发"</h3>
            <p class="help">"令牌明文仅在此显示一次，最多保留 60 秒。"</p>
            <p class="help"><code id="issued-token-secret">{value}</code></p>
            <button type="button" class="quiet" on:click=move |_| clear()>"关闭令牌明文"</button>
        </section>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        Plan {
            name: "监控".into(),
            scope: "cron:read".into(),
            expiry: "2026-12-02T12:00:00Z".into(),
        }
    }

    #[test]
    fn issuance_sends_exactly_one_read_scope_with_absolute_deadline() {
        let plan = plan();
        let payload = Create {
            name: &plan.name,
            scopes: [&plan.scope],
            expires_at: &plan.expiry,
        };
        assert_eq!(
            serde_json::to_value(payload).unwrap(),
            serde_json::json!({"name":"监控","scopes":["cron:read"],"expiresAt":"2026-12-02T12:00:00Z"})
        );
        assert!(read_scope("cron:read"));
        for rejected in ["*", "*:read", "cron:write", "cron:read,logs:read"] {
            assert!(!read_scope(rejected));
        }
    }

    #[test]
    fn issuance_accepts_only_the_selected_claims_and_secret_shape() {
        let plan = plan();
        let mut payload = serde_json::json!({"token":{
            "name":"监控","scopes":["cron:read"],"createdAt":"2026-12-01T12:00:01Z",
            "expiresAt":plan.expiry,"disabled":false,"expired":false,"legacy":false,"hint":"ignored"
        },"secret":format!("gtl_{}", "a".repeat(48))});
        assert!(
            serde_json::from_value::<Issued>(payload.clone())
                .unwrap()
                .matches(&plan)
        );
        payload["token"]["scopes"] = serde_json::json!(["cron:read", "logs:read"]);
        assert!(
            !serde_json::from_value::<Issued>(payload.clone())
                .unwrap()
                .matches(&plan)
        );
        payload["token"]["scopes"] = serde_json::json!(["cron:read"]);
        payload["token"]["expiresAt"] = serde_json::json!(null);
        assert!(
            !serde_json::from_value::<Issued>(payload.clone())
                .unwrap()
                .matches(&plan)
        );
        payload["token"]["expiresAt"] = serde_json::json!(plan.expiry);
        payload["secret"] = serde_json::json!(format!("gtl_{}", "A".repeat(48)));
        assert!(
            !serde_json::from_value::<Issued>(payload.clone())
                .unwrap()
                .matches(&plan)
        );
        payload["duplicate"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Issued>(payload).is_err());
    }

    #[test]
    fn secret_lifetime_is_bounded_by_both_deadlines() {
        assert_eq!(
            reveal_lifetime(1.0, DAY_MS + 1.0),
            Some(Duration::from_secs(60))
        );
        assert_eq!(reveal_lifetime(1.0, 9.0), Some(Duration::from_millis(8)));
        assert_eq!(reveal_lifetime(1.0, DAY_MS + 2.0), None);
        assert_eq!(reveal_lifetime(1.0, 1.0), None);
        assert_eq!(reveal_lifetime(f64::NAN, 1.0), None);
    }
}
