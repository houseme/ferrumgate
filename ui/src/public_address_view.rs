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
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    checked_at: Option<String>,
    errors: Option<CachedErrors>,
}

#[derive(Deserialize)]
struct CachedErrors {
    ipv4: Option<IgnoredAny>,
    ipv6: Option<IgnoredAny>,
}

#[derive(Debug, PartialEq, Eq)]
enum FamilyAvailability {
    Cached,
    Unavailable,
    Unrecorded,
}

impl FamilyAvailability {
    fn from_result(cached: bool, reported_error: bool) -> Self {
        if cached {
            Self::Cached
        } else if reported_error {
            Self::Unavailable
        } else {
            Self::Unrecorded
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Cached => "已缓存",
            Self::Unavailable => "上次刷新未取得地址",
            Self::Unrecorded => "暂无记录",
        }
    }
}

struct Availability {
    ipv4: FamilyAvailability,
    ipv6: FamilyAvailability,
    cached: bool,
    checked_at: Option<String>,
}

impl From<CachedResult> for Availability {
    fn from(result: CachedResult) -> Self {
        let errors = result.errors.as_ref();
        let ipv4 = FamilyAvailability::from_result(
            result.ipv4.is_some(),
            errors.is_some_and(|errors| errors.ipv4.is_some()),
        );
        let ipv6 = FamilyAvailability::from_result(
            result.ipv6.is_some(),
            errors.is_some_and(|errors| errors.ipv6.is_some()),
        );
        Self {
            cached: result.checked_at.is_some()
                || ipv4 != FamilyAvailability::Unrecorded
                || ipv6 != FamilyAvailability::Unrecorded,
            ipv4,
            ipv6,
            checked_at: result.checked_at,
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
    let ipv4 = availability.ipv4.label();
    let ipv6 = availability.ipv6.label();
    let status = if availability.cached {
        "有查询记录"
    } else {
        "暂无缓存"
    };
    let checked_at = availability.checked_at.clone().map_or_else(
        || "未记录".into_any(),
        |timestamp| {
            let text = timestamp[..19].replace('T', " ");
            view! { <time datetime=timestamp>{text}</time> }.into_any()
        },
    );
    view! {
        <dl class="metrics">
            <div><dt>"缓存状态"</dt><dd>{status}</dd></div>
            <div><dt>"上次查询时间（UTC）"</dt><dd id="public-address-checked-at">{checked_at}</dd></div>
            <div><dt>"IPv4 地址"</dt><dd>{ipv4}</dd></div>
            <div><dt>"IPv6 地址"</dt><dd>{ipv6}</dd></div>
        </dl>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_projection_distinguishes_cached_missing_and_unrecorded_families() {
        let read =
            |body: &str| Availability::from(serde_json::from_str::<CachedResult>(body).unwrap());
        let empty = read("{}");
        assert!(!empty.cached);
        assert_eq!(empty.checked_at, None);
        assert_eq!(empty.ipv4, FamilyAvailability::Unrecorded);
        assert_eq!(empty.ipv6, FamilyAvailability::Unrecorded);

        let partial = read(
            r#"{"ipv4":"192.0.2.42","checkedAt":"2026-12-01T00:00:00Z",
            "errors":{"ipv6":"fixture.example.invalid: unreachable"}}"#,
        );
        assert!(partial.cached);
        assert_eq!(partial.checked_at.as_deref(), Some("2026-12-01T00:00:00Z"));
        assert_eq!(partial.ipv4, FamilyAvailability::Cached);
        assert_eq!(partial.ipv6, FamilyAvailability::Unavailable);

        let failed = read(
            r#"{"checkedAt":"2026-12-01T00:00:00.123456789Z",
            "errors":{"ipv4":"fixture","ipv6":"fixture"}}"#,
        );
        assert!(failed.cached);
        assert_eq!(
            failed.checked_at.as_deref(),
            Some("2026-12-01T00:00:00.123456789Z")
        );
        assert_eq!(failed.ipv4, FamilyAvailability::Unavailable);
        assert_eq!(failed.ipv6, FamilyAvailability::Unavailable);

        let ignored = read(r#"{"errors":{"other":"fixture.example.invalid"}}"#);
        assert!(!ignored.cached);
        assert_eq!(ignored.ipv4, FamilyAvailability::Unrecorded);
        assert_eq!(ignored.ipv6, FamilyAvailability::Unrecorded);

        let legacy = read(r#"{"ipv6":"2001:db8::1"}"#);
        assert!(legacy.cached);
        assert_eq!(legacy.checked_at, None);
        assert_eq!(legacy.ipv4, FamilyAvailability::Unrecorded);
        assert_eq!(legacy.ipv6, FamilyAvailability::Cached);
        assert!(serde_json::from_str::<CachedResult>(r#"{"ipv6":"192.0.2.42"}"#).is_err());

        for malformed in [
            r#""2026-02-29T00:00:00Z""#,
            r#""2026-12-01T00:00:00+08:00""#,
            r#""query error at fixture.example.invalid""#,
            r#"{"private":"fixture"}"#,
        ] {
            let timestamp_only = read(&format!(r#"{{"checkedAt":{malformed}}}"#));
            assert!(!timestamp_only.cached);
            assert_eq!(timestamp_only.checked_at, None);

            let with_family = read(&format!(
                r#"{{"ipv6":"2001:db8::1","checkedAt":{malformed}}}"#
            ));
            assert!(with_family.cached);
            assert_eq!(with_family.ipv6, FamilyAvailability::Cached);
            assert_eq!(with_family.checked_at, None);
        }
    }
}
