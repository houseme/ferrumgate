//! 第三方登录（WP-25）：OAuth 提供方的管理面板。数据来自
//! `/api/webservice/settings` 的 oauthProviders/oauthCallbackBase 字段
//! （客户密钥以掩码回传，提交掩码保留存量）；密钥明文经
//! `/api/webservice/settings/secrets/oauth` 按需揭示。
use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

const SETTINGS_PATH: &str = "api/webservice/settings";
const SECRETS_PATH: &str = "api/webservice/settings/secrets/oauth";
#[cfg(test)]
const KINDS: [&str; 4] = ["github", "google", "qq", "oidc"];

#[derive(Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
struct Provider {
    key: String,
    name: String,
    kind: String,
    client_id: String,
    client_secret: String,
    issuer: String,
}

impl Provider {
    /// kind 在四类之内；oidc 需要 https issuer，其余留空即可。
    #[cfg(test)]
    fn problems(&self) -> Vec<&'static str> {
        let mut problems = Vec::new();
        if !KINDS.contains(&self.kind.as_str()) {
            problems.push("kind 必须是 github/google/qq/oidc");
        }
        if self.key.is_empty()
            || self.key.len() > 64
            || !self
                .key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            problems.push("键只能包含字母、数字、- 和 _");
        }
        if self.client_id.is_empty() || self.client_secret.is_empty() {
            problems.push("clientId 与 clientSecret 必填");
        }
        if self.kind == "oidc" && !self.issuer.trim_end_matches('/').starts_with("https://") {
            problems.push("oidc 提供方需要 https issuer");
        }
        problems
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct WebSettings {
    oauth_providers: Vec<Provider>,
    oauth_callback_base: String,
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Connection => "无法连接管理服务",
        Error::TotpRequired => "需要两步验证",
        Error::Http(status) if *status == 403 => "权限不足（揭示密钥需要写权限）",
        Error::Http(_) => "管理服务返回错误",
        Error::BadResponse => "管理服务响应无法解析",
    }
}

/// 视图组件沿用各视图的大驼峰命名约定。
#[component]
pub fn OAuthSettings(administrator: bool) -> impl IntoView {
    let settings =
        Action::new_local(|_: &()| async move { api::get::<WebSettings>(SETTINGS_PATH).await });
    settings.dispatch(());

    let feedback = RwSignal::new(None::<String>);
    let revealed = RwSignal::new(None::<String>);
    let (callback_base, set_callback_base) = signal(String::new());

    // 载入后把快照铺进编辑字段。
    Effect::new(move |_| {
        settings.value().with(|result| {
            if let Some(Ok(snapshot)) = result.as_ref()
                && callback_base.get_untracked().is_empty()
            {
                set_callback_base.set(snapshot.oauth_callback_base.clone());
            }
        });
    });

    let save = Action::new_local(move |_: &()| {
        let payload = serde_json::json!({
            "oauthCallbackBase": callback_base.get_untracked(),
        });
        async move {
            match api::put::<serde_json::Value>(SETTINGS_PATH, &payload).await {
                Ok(_) => feedback.set(Some("回调基址已保存".to_owned())),
                Err(error) => feedback.set(Some(error.notice().to_owned())),
            }
        }
    });

    view! {
        <section class="module-panel configuration-panel oauth-settings" aria-busy=move || {
            settings.pending().get().to_string()
        }>
            <h2>"第三方登录（OAuth）"</h2>
            <p class="help">
                "提供方键即身份前缀（如 github:octocat）；客户密钥以掩码保存，揭示需要写权限。"
            </p>
            {move || {
                if settings.pending().get() {
                    return message("正在读取提供方…").into_any();
                }
                settings.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => message(notice(error)).into_any(),
                    Some(Ok(snapshot)) => providers_view(snapshot).into_any(),
                })
            }}
            {move || revealed.get().map(|text| view! {
                <details class="help oauth-secrets">
                    <summary>"已揭示的客户密钥（用完请收起）"</summary>
                    <pre>{text}</pre>
                </details>
            })}
            {move || feedback.get().map(|text| view! { <p class="help">{text}</p> })}
            {administrator.then(|| {
                let reveal = move |_| {
                    let revealed = revealed;
                    spawn_local(async move {
                        match api::get::<serde_json::Value>(SECRETS_PATH).await {
                            Ok(value) => {
                                let text = serde_json::to_string_pretty(&value)
                                    .unwrap_or_else(|_| value.to_string());
                                revealed.set(Some(text));
                            }
                            Err(error) => {
                                feedback.set(Some(error.notice().to_owned()));
                            }
                        }
                    });
                };
                view! {
                    <button type="button" class="quiet" on:click=reveal>
                        "揭示客户密钥"
                    </button>
                    <form class="inline-form" on:submit=move |event| {
                        event.prevent_default();
                        save.dispatch(());
                    }>
                        <label>"回调基址"
                            <input name="callbackBase" type="url"
                                placeholder="https://gate.example.com"
                                value=move || callback_base.get()
                                on:input=move |event| {
                                    set_callback_base.set(event_target_value(&event))
                                }/>
                        </label>
                        <button type="submit" disabled=move || save.pending().get()>
                            "保存回调基址"
                        </button>
                    </form>
                }
            })}
        </section>
    }
}

fn providers_view(snapshot: &WebSettings) -> impl IntoView {
    let empty = snapshot.oauth_providers.is_empty();
    let rows = snapshot
        .oauth_providers
        .iter()
        .map(|provider| {
            let kind = provider.kind.clone();
            let secret_state = if provider.client_secret.is_empty() {
                "未设置"
            } else {
                "已保存"
            };
            view! {
                <tr>
                    <th scope="row">{provider.key.clone()}</th>
                    <td>{provider.name.clone()}</td>
                    <td>{kind}</td>
                    <td>{provider.client_id.clone()}</td>
                    <td>{secret_state}</td>
                    <td>{provider.issuer.clone()}</td>
                </tr>
            }
        })
        .collect_view();
    if empty {
        message("尚无提供方；在 webservice.json 或设置编辑面添加。").into_any()
    } else {
        view! {
            <div class="configuration-table">
                <table>
                    <thead><tr><th scope="col">"键"</th><th scope="col">"名称"</th>
                        <th scope="col">"类型"</th><th scope="col">"ClientId"</th>
                        <th scope="col">"ClientSecret"</th><th scope="col">"Issuer"</th>
                    </tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        }
        .into_any()
    }
}

fn message(text: impl Into<String>) -> impl IntoView {
    let owned = text.into();
    view! { <p class="help">{owned}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_problems_enforce_the_plan_constraints() {
        let mut provider = Provider {
            key: "github".to_owned(),
            name: "GitHub".to_owned(),
            kind: "github".to_owned(),
            client_id: "id".to_owned(),
            client_secret: "secret".to_owned(),
            issuer: String::new(),
        };
        assert!(provider.problems().is_empty(), "{:?}", provider.problems());
        // oidc 需要 https issuer。
        provider.kind = "oidc".to_owned();
        assert!(
            provider
                .problems()
                .iter()
                .any(|text| text.contains("https issuer"))
        );
        provider.issuer = "https://idp.example.com".to_owned();
        assert!(provider.problems().is_empty());
        // 缺凭据被拒。
        provider.client_secret = String::new();
        assert!(
            provider
                .problems()
                .iter()
                .any(|text| text.contains("clientId"))
        );
        // 键形状被拒。
        provider.kind = "github".to_owned();
        provider.client_secret = "secret".to_owned();
        provider.key = "bad:key".to_owned();
        assert!(provider.problems().iter().any(|text| text.contains("键")));
    }

    #[test]
    fn web_settings_parse_the_round_trip_shape() {
        let parsed: WebSettings = serde_json::from_str(
            r#"{"oauthProviders":[{"key":"github","name":"GitHub","kind":"github",
                "clientId":"id","clientSecret":"[masked]","issuer":""}],
                "oauthCallbackBase":"https://gate.example.com",
                "authSecret":"[masked]","enable":true}"#,
        )
        .expect("parse");
        assert_eq!(parsed.oauth_providers.len(), 1);
        assert_eq!(parsed.oauth_providers[0].client_secret, "[masked]");
        assert_eq!(parsed.oauth_callback_base, "https://gate.example.com");
    }

    #[test]
    fn kinds_cover_the_documented_providers() {
        assert_eq!(KINDS, ["github", "google", "qq", "oidc"]);
    }
}
