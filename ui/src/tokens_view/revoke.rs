use std::sync::Arc;

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{TokenList, issuance::State};
use crate::api::{self, Error};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Target {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) revision: Option<String>,
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
}

impl Reply {
    fn confirmed(self) -> Result<(), Error> {
        self.ok.then_some(()).ok_or(Error::BadResponse)
    }
}

fn rejection(error: Error) -> (&'static str, bool) {
    match error {
        Error::Http(401) => ("会话已失效，请重新登录。", true),
        Error::Http(403) => ("当前会话或管理入口不允许撤销 API 令牌。", false),
        Error::Http(404) => ("该令牌已不存在，请刷新令牌清单。", true),
        Error::Http(412) => ("令牌版本已变化，请刷新清单后重新核对。", true),
        Error::Http(429) => ("请求过于频繁，请稍后再试。", false),
        _ => ("无法确认撤销结果，请刷新令牌清单核对。", true),
    }
}

pub(super) fn submit(
    target: Target,
    state: RwSignal<State>,
    list: MappedSignal<Option<Result<TokenList, Error>>>,
) {
    let marker = Arc::new(());
    state.set(State::Revoking(marker.clone()));
    spawn_local(async move {
        let path = format!("api/tokens/{}", target.id);
        let result = match target.revision.as_deref() {
            Some(revision) => api::delete_if_match::<Reply>(&path, revision).await,
            None => api::delete::<Reply>(&path).await,
        }
        .and_then(Reply::confirmed);
        if state.try_with_untracked(
            |state| matches!(state, State::Revoking(current) if Arc::ptr_eq(current, &marker)),
        ) != Some(true)
        {
            return;
        }
        match result {
            Ok(()) => {
                let _ = list.try_update(|result| {
                    if let Some(Ok(list)) = result {
                        list.rows
                            .retain(|row| row.id.as_deref() != Some(&target.id));
                    }
                });
                let _ = state.try_set(State::Revoked);
            }
            Err(error) => {
                let (message, invalidate) = rejection(error);
                if invalidate {
                    let _ = list.try_set(None);
                }
                let _ = state.try_set(State::Failed(message));
            }
        }
    });
}

#[component]
pub(super) fn RevokeView(state: RwSignal<State>, revoke: Callback<Target>) -> impl IntoView {
    view! {
        {move || state.with(|current| {
            let State::Revoke(target) = current else { return None; };
            let name = target.name.clone();
            let id = target.id.clone();
            let help = if target.revision.is_some() {
                "撤销时会核对当前令牌版本。若令牌已修改或轮换，请刷新清单后重新确认。"
            } else {
                "旧式令牌按标识撤销，撤销时有效的凭据会立即失效。"
            };
            let target = target.clone();
            Some(view! {
                <section class="module-panel configuration-panel" aria-labelledby="token-revoke-heading">
                    <h2 id="token-revoke-heading">"核对撤销信息"</h2>
                    <dl class="metrics system-details">
                        <div><dt>"名称"</dt><dd>{name}</dd></div>
                        <div><dt>"令牌标识"</dt><dd><code>{id}</code></dd></div>
                    </dl>
                    <p class="help">{help}</p>
                    <div class="overview-heading">
                        <button type="button" on:click=move |_| revoke.run(target.clone())>"确认撤销令牌"</button>
                        <button class="quiet" type="button" on:click=move |_| {
                            if state.with_untracked(|state| matches!(state, State::Revoke(_))) {
                                state.set(State::Closed);
                            }
                        }>"取消撤销"</button>
                    </div>
                </section>
            })
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_requires_a_boolean_true_acknowledgement() {
        let reply: Reply = serde_json::from_str(r#"{"ok":true}"#).unwrap();
        assert!(reply.confirmed().is_ok());
        let reply: Reply = serde_json::from_str(r#"{"ok":false}"#).unwrap();
        assert!(matches!(reply.confirmed(), Err(Error::BadResponse)));
        for payload in [r#"{}"#, r#"{"ok":null}"#, r#"{"ok":"true"}"#] {
            assert!(serde_json::from_str::<Reply>(payload).is_err(), "{payload}");
        }
    }

    #[test]
    fn ambiguous_or_obsolete_results_invalidate_the_snapshot() {
        for error in [
            Error::Connection,
            Error::BadResponse,
            Error::Http(401),
            Error::Http(404),
            Error::Http(412),
            Error::Http(500),
        ] {
            assert!(rejection(error).1);
        }
        assert!(!rejection(Error::Http(403)).1);
        assert!(!rejection(Error::Http(429)).1);
    }
}
