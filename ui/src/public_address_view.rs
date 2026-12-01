use std::net::{Ipv4Addr, Ipv6Addr};

use leptos::prelude::*;
use serde::{Deserialize, de::IgnoredAny};

use crate::api::{self, Error};

const CACHE_PATH: &str = "api/system/public-ip";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedResult {
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    checked_at: Option<IgnoredAny>,
}

struct Availability {
    ipv4: bool,
    ipv6: bool,
    cached: bool,
}

impl From<CachedResult> for Availability {
    fn from(result: CachedResult) -> Self {
        let ipv4 = result.ipv4.is_some();
        let ipv6 = result.ipv6.is_some();
        Self {
            ipv4,
            ipv6,
            cached: result.checked_at.is_some() || ipv4 || ipv6,
        }
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取公网地址缓存。",
        Error::Http(404) => "此实例未提供公网地址缓存接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn PublicAddressView() -> impl IntoView {
    let cache = Action::new_local(|_: &()| async {
        api::get::<CachedResult>(CACHE_PATH)
            .await
            .map(Availability::from)
    });

    view! {
        <section class="module-panel" aria-labelledby="public-address-heading"
            aria-busy=move || if cache.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="public-address-heading">"公网地址缓存"</h2>
                <button class="quiet" type="button" disabled=move || cache.pending().get()
                    on:click=move |_| {
                        if !cache.pending().get_untracked() {
                            cache.dispatch(());
                        }
                    }>"读取公网地址缓存"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if cache.pending().get() {
                        return Some(view! { <p class="help">"正在读取缓存…"</p> }.into_any());
                    }
                    cache.value().with(|value| value.as_ref().map(|result| match result {
                        Ok(availability) => cache_details(availability).into_any(),
                        Err(error) => view! { <p class="help">{notice(error)}</p> }.into_any(),
                    }))
                }}
            </div>
        </section>
    }
}

fn cache_details(availability: &Availability) -> impl IntoView + use<> {
    let address = |present| if present { "已缓存" } else { "未缓存" };
    let ipv4 = address(availability.ipv4);
    let ipv6 = address(availability.ipv6);
    let status = if availability.cached {
        "有查询记录"
    } else {
        "暂无缓存"
    };
    view! {
        <dl class="metrics">
            <div><dt>"缓存状态"</dt><dd>{status}</dd></div>
            <div><dt>"IPv4 地址"</dt><dd>{ipv4}</dd></div>
            <div><dt>"IPv6 地址"</dt><dd>{ipv6}</dd></div>
        </dl>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_projection_keeps_only_presence_by_family() {
        let read = |body| Availability::from(serde_json::from_str::<CachedResult>(body).unwrap());
        let empty = read("{}");
        assert!(!empty.cached && !empty.ipv4 && !empty.ipv6);

        let partial = read(
            r#"{"ipv4":"192.0.2.42","checkedAt":"2026-12-01T00:00:00Z",
            "errors":{"ipv6":"fixture.example.invalid: unreachable"}}"#,
        );
        assert!(partial.cached && partial.ipv4 && !partial.ipv6);

        let failed = read(
            r#"{"checkedAt":"2026-12-01T00:00:00Z",
            "errors":{"ipv4":"fixture","ipv6":"fixture"}}"#,
        );
        assert!(failed.cached && !failed.ipv4 && !failed.ipv6);
        assert!(serde_json::from_str::<CachedResult>(r#"{"ipv6":"192.0.2.42"}"#).is_err());
    }
}
