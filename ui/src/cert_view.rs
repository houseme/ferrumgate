use std::cmp::Ordering;

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen::JsValue;
use web_sys::js_sys::Date;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const DOMAIN_PREVIEW: usize = 6;
const RENEWAL_SETTINGS_PATH: &str = "api/ssl/settings";

#[derive(Deserialize)]
struct CertList {
    certs: Vec<Certificate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RenewalPolicy {
    enable: bool,
    renew_before_days: u32,
    short_lived_renew_hours: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Certificate {
    key: String,
    remark: String,
    source: Source,
    enable: bool,
    domains: Vec<String>,
    not_after: String,
    days_remaining: Option<u64>,
    needs_renewal: bool,
    acme_renewal: Option<AcmeRenewal>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeRenewal {
    automatic_enabled: bool,
    issuer_available: bool,
    reason: Option<RenewalReason>,
}

impl AcmeRenewal {
    fn automation_status(&self) -> &'static str {
        if !self.automatic_enabled {
            "自动续签已停用"
        } else if !self.issuer_available {
            "目录签发暂不可用"
        } else {
            "自动续签已启用"
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum RenewalReason {
    NotIssued,
    InvalidCertificate,
    IdentifiersChanged,
    ProfileChanged,
    InvalidValidity,
    NotYetValid,
    Expired,
    ExpiresSoon,
    #[serde(other)]
    Unknown,
}

impl RenewalReason {
    fn label(&self) -> &'static str {
        match self {
            Self::NotIssued => "尚未签发",
            Self::InvalidCertificate => "证书无法解析",
            Self::IdentifiersChanged => "证书域名或 IP 与配置不一致",
            Self::ProfileChanged => "签发配置档已变更",
            Self::InvalidValidity => "证书有效期无效",
            Self::NotYetValid => "证书尚未生效",
            Self::Expired => "已过期",
            Self::ExpiresSoon => "已进入续签窗口",
            Self::Unknown => "需续签",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Source {
    Acme,
    Upload,
    File,
    FnOS,
    #[serde(other)]
    Unknown,
}

impl Source {
    fn label(&self) -> &'static str {
        match self {
            Self::Acme => "ACME",
            Self::Upload => "上传",
            Self::File => "本地文件",
            Self::FnOS => "飞牛系统",
            Self::Unknown => "未知",
        }
    }
}

impl Certificate {
    fn label(&self) -> &str {
        match (self.remark.trim(), self.key.trim()) {
            ("", "") => "未命名证书",
            ("", key) => key,
            (remark, _) => remark,
        }
    }

    fn search_fields(&self) -> [&str; DOMAIN_PREVIEW + 2] {
        let mut fields = [""; DOMAIN_PREVIEW + 2];
        fields[0] = self.label();
        fields[1] = self.source.label();
        for (field, domain) in fields[2..].iter_mut().zip(&self.domains) {
            *field = domain;
        }
        fields
    }

    fn domain_preview(&self) -> String {
        if self.domains.is_empty() {
            return "未提供".into();
        }
        let shown = self.domains.len().min(DOMAIN_PREVIEW);
        let mut preview = self.domains[..shown].join("、");
        if shown < self.domains.len() {
            preview.push_str(&format!(" 等 {} 项", self.domains.len()));
        }
        preview
    }

    fn expiry_status(&self) -> Option<&'static str> {
        if self.expired() {
            Some("已过期")
        } else if let Some(reason) = self
            .acme_renewal
            .as_ref()
            .and_then(|renewal| renewal.reason.as_ref())
        {
            Some(reason.label())
        } else if self.needs_renewal {
            Some("需续签")
        } else {
            None
        }
    }

    fn expired(&self) -> bool {
        self.days_remaining.is_none() && self.not_after.parse::<u64>().is_ok()
    }

    fn renewal_due(&self) -> bool {
        matches!(self.source, Source::Acme)
            && (self.needs_renewal
                || self
                    .acme_renewal
                    .as_ref()
                    .is_some_and(|renewal| renewal.reason.is_some()))
    }
}

#[derive(Clone, Copy)]
enum RenewalFilter {
    All,
    Due,
    IssuerUnavailable,
    Expired,
}

impl RenewalFilter {
    fn from_key(key: &str) -> Self {
        match key {
            "due" => Self::Due,
            "issuer-unavailable" => Self::IssuerUnavailable,
            "expired" => Self::Expired,
            _ => Self::All,
        }
    }

    fn includes(self, certificate: &Certificate) -> bool {
        match self {
            Self::All => true,
            Self::Due => certificate.renewal_due(),
            Self::IssuerUnavailable => {
                certificate.renewal_due()
                    && certificate.acme_renewal.as_ref().is_some_and(|renewal| {
                        renewal.automatic_enabled && !renewal.issuer_available
                    })
            }
            Self::Expired => certificate.expired(),
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct RenewalCounts {
    all: usize,
    due: usize,
    issuer_unavailable: usize,
    expired: usize,
}

impl RenewalCounts {
    fn from_certificates(certificates: &[Certificate]) -> Self {
        let mut counts = Self {
            all: certificates.len(),
            ..Self::default()
        };
        for certificate in certificates {
            counts.due += usize::from(RenewalFilter::Due.includes(certificate));
            counts.issuer_unavailable +=
                usize::from(RenewalFilter::IssuerUnavailable.includes(certificate));
            counts.expired += usize::from(RenewalFilter::Expired.includes(certificate));
        }
        counts
    }
}

fn expiry_date(seconds: &str) -> Option<String> {
    // The list API supplies Unix seconds as a string. Zero can also
    // represent a pre-epoch date, and ECMAScript Date has a finite range.
    let seconds = seconds.parse::<u64>().ok()?;
    (seconds != 0 && seconds <= 8_640_000_000_000)
        .then(|| Date::new(&JsValue::from_f64(seconds as f64 * 1000.0)))
        .and_then(|date| date.to_iso_string().as_string())
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
        Error::Http(403) => "SSL 模块未启用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供证书条目接口。",
        Error::Http(503) => "证书配置读取繁忙。请稍后重试。",
        _ => error.notice(),
    }
}

#[component]
pub fn CertView() -> impl IntoView {
    let certificates =
        Action::new_local(|_: &()| async { api::get::<CertList>("api/ssl/certs").await });
    let query = RwSignal::new(String::new());
    let renewal_filter = RwSignal::new(RenewalFilter::All);
    let requested = RwSignal::new(1_usize);
    let counts = Memo::new(move |_| {
        certificates.value().with(|snapshot| match snapshot {
            Some(Ok(list)) => RenewalCounts::from_certificates(&list.certs),
            _ => RenewalCounts::default(),
        })
    });
    certificates.dispatch(());

    view! {
        <section class="overview configuration-view cert-view" aria-labelledby="cert-heading">
            <div class="overview-heading">
                <h1 id="cert-heading">"SSL 证书"</h1>
                <button type="button" class="quiet" disabled=move || certificates.pending().get()
                    on:click=move |_| {
                        if !certificates.pending().get_untracked() {
                            certificates.dispatch(());
                        }
                    }>"刷新证书"</button>
            </div>
            <section class="module-panel configuration-panel" aria-labelledby="cert-list-heading"
                aria-busy=move || if certificates.pending().get() { "true" } else { "false" }>
                <h2 id="cert-list-heading">"证书条目"</h2>
                <div class="configuration-toolbar">
                    <label for="cert-filter">"筛选证书"</label>
                    <input id="cert-filter" type="search" maxlength="128"
                        on:input=move |event| {
                            query.set(event_target_value(&event));
                            requested.set(1);
                        }/>
                    <label for="cert-renewal-filter">"续签状态"</label>
                    <select id="cert-renewal-filter"
                        disabled=move || !certificates.value().with(|value| matches!(value, Some(Ok(_))))
                        on:change=move |event| {
                            let key = event_target::<web_sys::HtmlSelectElement>(&event).value();
                            batch(|| {
                                renewal_filter.set(RenewalFilter::from_key(&key));
                                requested.set(1);
                            });
                        }>
                        <option value="">{move || format!("全部证书（{}）", counts.get().all)}</option>
                        <option value="due">{move || format!("需续签（{}）", counts.get().due)}</option>
                        <option value="issuer-unavailable">{move || format!(
                            "需续签且签发不可用（{}）", counts.get().issuer_unavailable
                        )}</option>
                        <option value="expired">{move || format!("已过期（{}）", counts.get().expired)}</option>
                    </select>
                </div>
                {move || certificates.value().with(|snapshot| match snapshot.as_ref() {
                    None => status("正在读取证书条目…").into_any(),
                    Some(Err(error)) => status(notice(error)).into_any(),
                    Some(Ok(list)) if list.certs.is_empty() => status("暂无证书条目。").into_any(),
                    Some(Ok(list)) => certificate_table(&list.certs, &query.get(), renewal_filter.get(), requested),
                })}
            </section>
            <RenewalPolicyPanel/>
        </section>
    }
}

#[component]
fn RenewalPolicyPanel() -> impl IntoView {
    let policy = Action::new_local(|_: &()| async {
        api::get::<RenewalPolicy>(RENEWAL_SETTINGS_PATH).await
    });

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cert-renewal-heading"
            aria-busy=move || if policy.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="cert-renewal-heading">"续签策略"</h2>
                <button type="button" class="quiet" disabled=move || policy.pending().get()
                    on:click=move |_| {
                        if !policy.pending().get_untracked() {
                            policy.dispatch(());
                        }
                    }>"读取续签策略"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if policy.pending().get() {
                        return Some(status("正在读取续签策略…").into_any());
                    }
                    policy.value().with(|value| value.as_ref().map(|result| match result {
                        Ok(policy) => renewal_details(policy).into_any(),
                        Err(Error::Http(404)) => status("此实例未提供证书续签策略接口。").into_any(),
                        Err(error) => status(notice(error)).into_any(),
                    }))
                }}
            </div>
        </section>
    }
}

fn renewal_details(policy: &RenewalPolicy) -> impl IntoView + use<> {
    let enabled = if policy.enable {
        "已启用"
    } else {
        "已停用"
    };
    let days = policy.renew_before_days;
    let hours = policy.short_lived_renew_hours;
    view! {
        <dl class="metrics">
            <div><dt>"自动续签"</dt><dd>{enabled}</dd></div>
            <div><dt>"常规证书续签阈值"</dt><dd>{days}" 天"</dd></div>
            <div><dt>"短期证书续签阈值"</dt><dd>{hours}" 小时"</dd></div>
        </dl>
    }
}

fn certificate_table(
    certificates: &[Certificate],
    query: &str,
    renewal: RenewalFilter,
    requested: RwSignal<usize>,
) -> AnyView {
    let mut matching = filter_sorted(certificates, query, Certificate::search_fields, |_, _| {
        Ordering::Equal
    });
    matching.retain(|certificate| renewal.includes(certificate));
    if matching.is_empty() {
        return status("没有匹配的证书。").into_any();
    }
    let page = paginate(&matching, requested.get(), DEFAULT_PAGE_SIZE);
    let (number, count) = (page.number, page.count);
    let rows = page
        .rows
        .iter()
        .map(|cert| {
            let name = cert.label().to_owned();
            let source = cert.source.label();
            let domains = cert.domain_preview();
            let date = expiry_date(&cert.not_after);
            let expiry_status = cert.expiry_status();
            let automation_status = cert
                .acme_renewal
                .as_ref()
                .map(AcmeRenewal::automation_status);
            let enabled = cert.enable;
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{source}</td>
                    <td>{domains}</td>
                    <td>
                        {if let Some(date) = date {
                            let text = date.trim_end_matches(".000Z").replace('T', " ");
                            view! { <time datetime=date>{text}</time> }.into_any()
                        } else {
                            "未提供".into_any()
                        }}
                        {expiry_status.map(|status| view! { <div class="help">{status}</div> })}
                    </td>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span>
                        {automation_status.map(|status| view! { <div class="help">{status}</div> })}
                    </td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="configuration-table">
            <table>
                <thead><tr><th scope="col">"名称"</th><th scope="col">"来源"</th>
                    <th scope="col">"证书域名或 IP"</th><th scope="col">"到期时间（UTC）"</th>
                    <th scope="col">"配置状态"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {(count > 1).then(|| view! {
            <nav aria-label="证书分页" class="list-pagination">
                <button type="button" class="quiet" disabled={number <= 1}
                    on:click=move |_| requested.set(number.saturating_sub(1))>"上一页"</button>
                <span role="status">{format!("第 {number}/{count} 页")}</span>
                <button type="button" class="quiet" disabled={number >= count}
                    on:click=move |_| requested.set(number.saturating_add(1))>"下一页"</button>
            </nav>
        })}
    }
    .into_any()
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_policy_projects_only_the_switch_and_thresholds() {
        let policy: RenewalPolicy = serde_json::from_str(
            r#"{"enable":false,"renewBeforeDays":11,"shortLivedRenewHours":80,
                "defaultEmail":"private-fixture@example.invalid","endpoint":"ignored"}"#,
        )
        .unwrap();
        assert!(!policy.enable);
        assert_eq!(policy.renew_before_days, 11);
        assert_eq!(policy.short_lived_renew_hours, 80);
    }

    #[test]
    fn renewal_filters_distinguish_due_certificates_without_inventing_issuer_state() {
        let list: CertList = serde_json::from_str(
            r#"{"certs":[
                {"key":"disabled","remark":"","source":"acme","enable":false,"domains":[],
                 "notAfter":"","daysRemaining":null,"needsRenewal":true,
                 "acmeRenewal":{"automaticEnabled":false,"issuerAvailable":false,"reason":"notIssued"}},
                {"key":"unavailable","remark":"","source":"acme","enable":true,"domains":[],
                 "notAfter":"1800000000","daysRemaining":0,"needsRenewal":true,
                 "acmeRenewal":{"automaticEnabled":true,"issuerAvailable":false,"reason":"expiresSoon"}},
                {"key":"legacy","remark":"","source":"acme","enable":true,"domains":[],
                 "notAfter":"","daysRemaining":null,"needsRenewal":true},
                {"key":"ready","remark":"","source":"acme","enable":true,"domains":[],
                 "notAfter":"1800000000","daysRemaining":100,"needsRenewal":false,
                 "acmeRenewal":{"automaticEnabled":true,"issuerAvailable":false,"reason":null}},
                {"key":"expired","remark":"","source":"upload","enable":true,"domains":[],
                 "notAfter":"1700000000","daysRemaining":null,"needsRenewal":false},
                {"key":"missing","remark":"","source":"file","enable":true,"domains":[],
                 "notAfter":"","daysRemaining":null,"needsRenewal":false}
            ]}"#,
        )
        .unwrap();
        let counts = RenewalCounts::from_certificates(&list.certs);
        assert_eq!(
            (
                counts.all,
                counts.due,
                counts.issuer_unavailable,
                counts.expired
            ),
            (6, 3, 1, 1)
        );
        let unavailable = RenewalFilter::from_key("issuer-unavailable");
        assert!(!unavailable.includes(&list.certs[0]));
        assert!(unavailable.includes(&list.certs[1]));
        assert!(!unavailable.includes(&list.certs[2]));
        assert!(!unavailable.includes(&list.certs[3]));
        assert!(RenewalFilter::Expired.includes(&list.certs[4]));
        assert!(!RenewalFilter::Expired.includes(&list.certs[5]));
    }

    #[test]
    fn certificate_list_projects_public_metadata() {
        let response: CertList = serde_json::from_str(
            r#"{"certs":[
                {"key":"source-cert","remark":"","source":"fnOS","enable":false,
                 "notAfter":"","daysRemaining":null,"needsRenewal":false,"domains":[],
                 "keyFile":"ignored-path","keyPem":"[masked]","acme":{"email":"ignored"}},
                {"key":"old-cert","remark":"expired","source":"upload","enable":true,
                 "notAfter":"1700000000","daysRemaining":null,"needsRenewal":false,
                 "domains":["certificate.test","192.0.2.8"]},
                {"key":"same-day","remark":"same-day","source":"acme","enable":true,
                 "notAfter":"1800000000","daysRemaining":0,"needsRenewal":true,"domains":[],
                 "acmeRenewal":{"automaticEnabled":true,"issuerAvailable":false,"reason":"profileChanged"}}
            ]}"#,
        )
        .unwrap();
        let [file, expired, same_day] = &response.certs[..] else {
            panic!("expected three certificate entries");
        };
        assert_eq!(file.label(), "source-cert");
        assert_eq!(file.source.label(), "飞牛系统");
        assert_eq!(file.domain_preview(), "未提供");
        assert_eq!(file.expiry_status(), None);
        assert_eq!(expired.domain_preview(), "certificate.test、192.0.2.8");
        assert_eq!(expired.expiry_status(), Some("已过期"));
        assert_eq!(same_day.expiry_status(), Some("签发配置档已变更"));
        assert_eq!(
            same_day.acme_renewal.as_ref().unwrap().automation_status(),
            "目录签发暂不可用"
        );
    }
}
