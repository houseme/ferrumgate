use leptos::{html, prelude::*};
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use crate::api::{self, Error};

use super::{ddns_notice, status, valid_task_key};

#[derive(Deserialize)]
struct Observation {
    provider: String,
    revision: String,
}

impl Observation {
    fn validated_revision(self) -> Result<String, Error> {
        if self.provider == "cloudflare"
            && self.revision.len() == 43
            && self
                .revision
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            Ok(self.revision)
        } else {
            Err(Error::BadResponse)
        }
    }
}

#[derive(Deserialize)]
struct Receipt {
    ok: bool,
}

#[component]
pub(super) fn CloudflareCredentials(
    task_key: String,
    busy: Memo<bool>,
    pending: RwSignal<bool>,
) -> impl IntoView {
    let path = StoredValue::new(
        valid_task_key(&task_key)
            .then(|| format!("api/ddns/tasks/{task_key}/credentials/conditional")),
    );
    let revision = RwSignal::new(None::<String>);
    let notice = RwSignal::new(None::<&'static str>);
    let id = NodeRef::<html::Input>::new();
    let secret = NodeRef::<html::Input>::new();
    let proxy = NodeRef::<html::Select>::new();

    let inspect = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(path) = path.get_value() else { return };
        revision.set(None);
        notice.set(None);
        pending.set(true);
        spawn_local(async move {
            match api::get::<Observation>(&path)
                .await
                .and_then(Observation::validated_revision)
            {
                Ok(observed) => {
                    let _ = revision.try_set(Some(observed));
                }
                Err(Error::Http(409)) => {
                    let _ = notice.try_set(Some("任务已启用或提供商已变更，请重新读取任务。"));
                }
                Err(error) => {
                    let _ = notice.try_set(Some(ddns_notice(error, "无法读取凭据修订。")));
                }
            }
            let _ = pending.try_set(false);
        });
    };
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let (Some(path), Some(observed), Some(id), Some(secret), Some(proxy)) = (
            path.get_value(),
            revision.get_untracked(),
            id.get_untracked(),
            secret.get_untracked(),
            proxy.get_untracked(),
        ) else {
            return;
        };
        let secret_value = secret.value();
        let id = id.value();
        if secret_value.trim().is_empty()
            || secret_value.trim() == "********"
            || [&secret_value, &id]
                .into_iter()
                .any(|value| value.len() > 4096 || value.chars().any(char::is_control))
        {
            notice.set(Some("请输入有效的 Cloudflare 凭据。"));
            return;
        }
        let extra = match proxy.value().as_str() {
            "" => json!({}),
            state @ ("true" | "false") => json!({"proxied":state}),
            _ => return,
        };
        secret.set_value("");
        let request = json!({
            "revision":observed,
            "replacement": {"provider":"cloudflare", "credentials":{"id":id,"secret":secret_value,"extra":extra}},
        });
        revision.set(None);
        notice.set(None);
        pending.set(true);
        spawn_local(async move {
            let result = match api::put::<Receipt>(&path, &request).await {
                Ok(Receipt { ok: true }) => "凭据已保存，重启后生效。",
                Ok(_) => Error::BadResponse.notice(),
                Err(Error::Http(409 | 412)) => "已保存配置发生变更，请重新读取凭据修订。",
                Err(error) => ddns_notice(error, "凭据暂存失败，请重新读取凭据修订。"),
            };
            let _ = notice.try_set(Some(result));
            let _ = pending.try_set(false);
        });
    };

    view! {
        <section aria-labelledby="ddns-credentials-heading">
            <h4 id="ddns-credentials-heading">"Cloudflare 凭据"</h4>
            <button type="button" class="quiet" disabled=move || busy.get() on:click=inspect>
                "读取凭据修订"
            </button>
            {move || revision.with(|current| current.is_some()).then(|| view! {
                <form class="configuration-toolbar" method="post" on:submit=submit>
                    <label for="ddns-credentials-id">"账号邮箱（使用 API Token 时留空）"</label>
                    <input id="ddns-credentials-id" node_ref=id type="email" maxlength="254" autocomplete="off"/>
                    <label for="ddns-credentials-secret">"API Token 或 Global API Key"</label>
                    <input id="ddns-credentials-secret" node_ref=secret type="password" maxlength="4096" required autocomplete="new-password"/>
                    <label for="ddns-credentials-proxy">"代理状态"</label>
                    <select id="ddns-credentials-proxy" node_ref=proxy>
                        <option value="">"不管理"</option>
                        <option value="true">"开启"</option>
                        <option value="false">"关闭"</option>
                    </select>
                    <button type="submit" class="quiet" disabled=move || busy.get()>"替换已保存凭据"</button>
                </form>
            })}
            {move || notice.get().map(status)}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_cloudflare_revision_shape() {
        let revision = "x".repeat(43);
        let observed = |provider: &str, revision: String| Observation {
            provider: provider.to_owned(),
            revision,
        };
        assert!(
            observed("route53", revision.clone())
                .validated_revision()
                .is_err()
        );
        assert!(
            observed("cloudflare", "x".repeat(42))
                .validated_revision()
                .is_err()
        );
        assert!(
            observed("cloudflare", "/".repeat(43))
                .validated_revision()
                .is_err()
        );
        assert_eq!(
            observed("cloudflare", revision.clone())
                .validated_revision()
                .ok(),
            Some(revision)
        );
    }
}
