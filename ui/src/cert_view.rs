use std::{cmp::Ordering, fmt, net::IpAddr};

use leptos::prelude::*;
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, SeqAccess, Visitor},
};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::js_sys::Date;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const DOMAIN_PREVIEW: usize = 6;
const CERTIFICATES_PATH: &str = "api/ssl/certs";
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
    acme: Option<AcmeIdentifiers>,
}

#[derive(Deserialize)]
struct AcmeIdentifiers {
    domains: Option<ConfiguredIdentifiers>,
}

#[derive(Default)]
struct ConfiguredIdentifiers {
    shown: Vec<String>,
    total: usize,
}

impl ConfiguredIdentifiers {
    fn preview(&self) -> String {
        let mut preview = self.shown.join("、");
        if self.total > self.shown.len() {
            preview.push_str(&format!(" 等 {} 项", self.total));
        }
        preview
    }
}

impl<'de> Deserialize<'de> for ConfiguredIdentifiers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IdentifiersVisitor;

        impl<'de> Visitor<'de> for IdentifiersVisitor {
            type Value = ConfiguredIdentifiers;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a list of configured certificate identifiers")
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut values: S) -> Result<Self::Value, S::Error> {
                let mut preview = ConfiguredIdentifiers::default();
                while let Some(value) = values.next_element::<String>()? {
                    if let Some(identifier) = configured_identifier(&value) {
                        preview.total += 1;
                        if preview.shown.len() < DOMAIN_PREVIEW {
                            preview.shown.push(identifier.to_owned());
                        }
                    }
                }
                Ok(preview)
            }
        }
        deserializer.deserialize_seq(IdentifiersVisitor)
    }
}

fn configured_identifier(value: &str) -> Option<&str> {
    let identifier = value.trim();
    if identifier.len() > 255 {
        return None;
    }
    if let Some(inner) = identifier
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
    {
        return inner
            .parse::<std::net::Ipv6Addr>()
            .is_ok()
            .then_some(identifier);
    }
    if identifier.parse::<IpAddr>().is_ok() {
        return Some(identifier);
    }
    let host = identifier.strip_prefix("*.").unwrap_or(identifier);
    let host = host.strip_suffix('.').unwrap_or(host);
    let (_, suffix) = host.rsplit_once('.')?;
    (host.len() <= 253
        && suffix.bytes().any(|byte| byte.is_ascii_alphabetic())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }))
    .then_some(identifier)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeRenewal {
    automatic_enabled: Option<bool>,
    issuer_available: Option<bool>,
    reason: Option<RenewalReason>,
}

impl AcmeRenewal {
    fn automation_status(&self) -> &'static str {
        match self.automatic_enabled {
            Some(true) => "已配置自动续签",
            Some(false) => "自动续签已停用",
            None => "自动续签配置未知",
        }
    }

    fn issuer_status(&self) -> &'static str {
        match self.issuer_available {
            Some(true) => "目录签发器可用",
            Some(false) => "目录签发暂不可用",
            None => "目录签发器状态未知",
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

    fn configured_domain_preview(&self) -> Option<String> {
        matches!(self.source, Source::Acme).then(|| {
            self.acme
                .as_ref()
                .and_then(|acme| acme.domains.as_ref())
                .filter(|identifiers| identifiers.total > 0)
                .map_or_else(|| "未提供".to_owned(), ConfiguredIdentifiers::preview)
        })
    }

    fn expiry_status(&self) -> Option<&'static str> {
        self.expired().then_some("已过期")
    }

    fn renewal_reason(&self) -> Option<&RenewalReason> {
        self.acme_renewal
            .as_ref()
            .and_then(|renewal| renewal.reason.as_ref())
    }

    fn renewal_status(&self) -> Option<&'static str> {
        self.renewal_reason()
            .map(RenewalReason::label)
            .or(self.needs_renewal.then_some("需续签"))
    }

    fn expired(&self) -> bool {
        !matches!(
            self.renewal_reason(),
            Some(RenewalReason::InvalidValidity | RenewalReason::NotYetValid)
        ) && self.days_remaining.is_none()
            && expiry_seconds(&self.not_after).is_some()
    }

    fn renewal_due(&self) -> bool {
        matches!(self.source, Source::Acme)
            && (self.needs_renewal || self.renewal_reason().is_some())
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
                        renewal.automatic_enabled == Some(true)
                            && renewal.issuer_available == Some(false)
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

fn expiry_seconds(seconds: &str) -> Option<u64> {
    // The list API supplies Unix seconds as a string. Zero can also
    // represent a pre-epoch date, and ECMAScript Date has a finite range.
    seconds
        .parse::<u64>()
        .ok()
        .filter(|seconds| (1..=8_640_000_000_000).contains(seconds))
}

fn expiry_date(seconds: &str) -> Option<String> {
    let seconds = expiry_seconds(seconds)?;
    Date::new(&JsValue::from_f64(seconds as f64 * 1000.0))
        .to_iso_string()
        .as_string()
}

fn notice(error: &Error, not_found: &'static str) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
        Error::Http(403) => "SSL 模块未启用，或当前会话无读取权限。",
        Error::Http(404) => not_found,
        Error::Http(503) => "证书配置读取繁忙。请稍后重试。",
        _ => error.notice(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadState {
    Idle,
    Pending,
    Ready,
    Failed(&'static str),
}

fn read_snapshot<T: DeserializeOwned + Send + Sync + 'static>(
    snapshot: RwSignal<Option<T>>,
    read: RwSignal<ReadState>,
    path: &'static str,
    not_found: &'static str,
) {
    if read.get_untracked() == ReadState::Pending {
        return;
    }
    read.set(ReadState::Pending);
    spawn_local(async move {
        finish_snapshot(snapshot, read, api::get(path).await, not_found);
    });
}

fn finish_snapshot<T: Send + Sync + 'static>(
    snapshot: RwSignal<Option<T>>,
    read: RwSignal<ReadState>,
    result: Result<T, Error>,
    not_found: &'static str,
) {
    batch(|| {
        let next = match result {
            Ok(value) => {
                let _ = snapshot.try_set(Some(value));
                ReadState::Ready
            }
            Err(error) => {
                if !matches!(error, Error::Connection | Error::Http(429 | 500..=599)) {
                    let _ = snapshot.try_set(None);
                }
                ReadState::Failed(notice(&error, not_found))
            }
        };
        let _ = read.try_set(next);
    });
}

fn snapshot_status(
    read: ReadState,
    has_snapshot: bool,
    loading: &'static str,
) -> Option<impl IntoView> {
    let message = match read {
        ReadState::Pending => loading,
        ReadState::Failed(reason) => reason,
        ReadState::Idle | ReadState::Ready => return None,
    };
    Some(view! {
        <p class="configuration-message" role="status">
            {message}{has_snapshot.then_some(" 当前显示上次成功读取的结果。")}
        </p>
    })
}

#[component]
pub fn CertView() -> impl IntoView {
    let certificates = RwSignal::new(None::<CertList>);
    let read = RwSignal::new(ReadState::Idle);
    let query = RwSignal::new(String::new());
    let renewal_filter = RwSignal::new(RenewalFilter::All);
    let requested = RwSignal::new(1_usize);
    let counts = Memo::new(move |_| {
        certificates.with(|snapshot| {
            snapshot
                .as_ref()
                .map_or_else(RenewalCounts::default, |list| {
                    RenewalCounts::from_certificates(&list.certs)
                })
        })
    });
    let refresh = move || {
        read_snapshot(
            certificates,
            read,
            CERTIFICATES_PATH,
            "此实例未提供证书条目接口。",
        )
    };
    refresh();

    view! {
        <section class="overview configuration-view cert-view" aria-labelledby="cert-heading">
            <div class="overview-heading">
                <h1 id="cert-heading">"SSL 证书"</h1>
                <button type="button" class="quiet" disabled=move || read.get() == ReadState::Pending
                    on:click=move |_| refresh()>"刷新证书"</button>
            </div>
            <section class="module-panel configuration-panel" aria-labelledby="cert-list-heading"
                aria-busy=move || (read.get() == ReadState::Pending).to_string()>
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
                        disabled=move || certificates.with(Option::is_none)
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
                {move || snapshot_status(read.get(), certificates.with(Option::is_some), "正在读取证书条目…")}
                {move || certificates.with(|snapshot| snapshot.as_ref().map(|list| {
                    if list.certs.is_empty() {
                        status("暂无证书条目。").into_any()
                    } else {
                        certificate_table(&list.certs, &query.get(), renewal_filter.get(), requested)
                    }
                }))}
            </section>
            <RenewalPolicyPanel/>
        </section>
    }
}

#[component]
fn RenewalPolicyPanel() -> impl IntoView {
    let policy = RwSignal::new(None::<RenewalPolicy>);
    let read = RwSignal::new(ReadState::Idle);

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cert-renewal-heading"
            aria-busy=move || (read.get() == ReadState::Pending).to_string()>
            <div class="overview-heading">
                <h2 id="cert-renewal-heading">"续签策略"</h2>
                <button type="button" class="quiet" disabled=move || read.get() == ReadState::Pending
                    on:click=move |_| read_snapshot(
                        policy, read, RENEWAL_SETTINGS_PATH, "此实例未提供证书续签策略接口。",
                    )>"读取续签策略"</button>
            </div>
            <div aria-live="polite">
                {move || snapshot_status(read.get(), policy.with(Option::is_some), "正在读取续签策略…")}
                {move || policy.with(|value| value.as_ref().map(renewal_details))}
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
            let configured = cert.configured_domain_preview();
            let date = expiry_date(&cert.not_after);
            let expiry_status = cert.expiry_status();
            let renewal_status = cert.renewal_status().filter(|reason| Some(*reason) != expiry_status);
            let automation = cert.acme_renewal.as_ref().map(|renewal| {
                let configured = renewal.automation_status();
                let issuer = renewal.issuer_status();
                view! {
                    <div class="help">{configured}</div>
                    <div class="help">{issuer}</div>
                }
            });
            let enabled = cert.enable;
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{source}</td>
                    <td>
                        {domains}
                        {configured.map(|identifiers| view! {
                            <details class="help cert-configured-identifiers">
                                <summary>"已配置域名或 IP"</summary>
                                <p>{identifiers}</p>
                            </details>
                        })}
                    </td>
                    <td>
                        {if let Some(date) = date {
                            let text = date.trim_end_matches(".000Z").replace('T', " ");
                            view! { <time datetime=date>{text}</time> }.into_any()
                        } else {
                            "未提供".into_any()
                        }}
                        {expiry_status.map(|status| view! { <div class="help">{status}</div> })}
                        {renewal_status.map(|reason| view! { <div class="help">"续签原因 · "{reason}</div> })}
                    </td>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span>
                        {automation}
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
    fn configured_identifiers_project_only_bounded_dns_and_ip_metadata() {
        let mut payload = serde_json::json!({
            "key":"fixture","remark":"","source":"acme","enable":false,
            "domains":["issued.fixture.test"],"notAfter":"","needsRenewal":true,
            "acme":{"domains":[
                " First.fixture.test. ","*.fixture.test","192.0.2.1","[2001:db8::1]",
                "xn--example.fixture.test","last-shown.test","seventh.test",
                "https://private.fixture.test","user@fixture.test","*.192.0.2.1","bad..test"
            ], "email":"fixture-private", "directoryUrl":"https://ignored.test"}
        });
        let certificate: Certificate = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(certificate.domain_preview(), "issued.fixture.test");
        assert_eq!(
            certificate.configured_domain_preview().as_deref(),
            Some(
                "First.fixture.test.、*.fixture.test、192.0.2.1、[2001:db8::1]、xn--example.fixture.test、last-shown.test 等 7 项"
            )
        );
        payload["acme"] = serde_json::Value::Null;
        let legacy: Certificate = serde_json::from_value(payload.clone()).unwrap();
        assert_eq!(
            legacy.configured_domain_preview().as_deref(),
            Some("未提供")
        );
        payload["source"] = "upload".into();
        let upload: Certificate = serde_json::from_value(payload).unwrap();
        assert_eq!(upload.configured_domain_preview(), None);
    }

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
                 "notAfter":"","daysRemaining":null,"needsRenewal":false},
                {"key":"unknown-issuer","remark":"","source":"acme","enable":true,"domains":[],
                 "notAfter":"","daysRemaining":null,"needsRenewal":true,
                 "acmeRenewal":{"automaticEnabled":true,"reason":"notIssued"}}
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
            (7, 4, 1, 1)
        );
        let unavailable = RenewalFilter::from_key("issuer-unavailable");
        assert!(!unavailable.includes(&list.certs[0]));
        assert!(unavailable.includes(&list.certs[1]));
        assert!(!unavailable.includes(&list.certs[2]));
        assert!(!unavailable.includes(&list.certs[3]));
        assert!(!unavailable.includes(&list.certs[6]));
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
        assert_eq!(same_day.expiry_status(), None);
        assert_eq!(same_day.renewal_status(), Some("签发配置档已变更"));
        let renewal = same_day.acme_renewal.as_ref().unwrap();
        assert_eq!(renewal.automation_status(), "已配置自动续签");
        assert_eq!(renewal.issuer_status(), "目录签发暂不可用");
    }

    #[test]
    fn certificate_expiry_does_not_mask_renewal_reason_or_issuer_availability() {
        let certificate = |reason| -> Certificate {
            serde_json::from_value(serde_json::json!({
                "key":"fixture","remark":"","source":"acme","enable":false,
                "notAfter":"1700000000","daysRemaining":null,"needsRenewal":true,"domains":[],
                "acmeRenewal":{"automaticEnabled":false,"issuerAvailable":false,"reason":reason}
            }))
            .unwrap()
        };
        let expired = certificate("identifiersChanged");
        assert_eq!(expired.expiry_status(), Some("已过期"));
        assert_eq!(expired.renewal_status(), Some("证书域名或 IP 与配置不一致"));
        let renewal = expired.acme_renewal.unwrap();
        assert_eq!(renewal.automation_status(), "自动续签已停用");
        assert_eq!(renewal.issuer_status(), "目录签发暂不可用");
        let invalid = certificate("invalidValidity");
        assert_eq!(invalid.expiry_status(), None);
        assert_eq!(invalid.renewal_status(), Some("证书有效期无效"));
        let legacy: AcmeRenewal = serde_json::from_str(r#"{"automaticEnabled":false}"#).unwrap();
        assert_eq!(legacy.issuer_status(), "目录签发器状态未知");
    }

    #[test]
    fn certificate_snapshot_retains_transient_data_and_clears_inaccessible_data() {
        Owner::new().with(|| {
            let snapshot = RwSignal::new(Some(10));
            let read = RwSignal::new(ReadState::Pending);
            for error in [Error::Connection, Error::Http(429), Error::Http(503)] {
                finish_snapshot(snapshot, read, Err(error), "fixture");
                assert_eq!(snapshot.get_untracked(), Some(10));
                assert!(matches!(read.get_untracked(), ReadState::Failed(_)));
            }
            finish_snapshot(snapshot, read, Ok(20), "fixture");
            assert_eq!(snapshot.get_untracked(), Some(20));
            for error in [
                Error::Http(401),
                Error::Http(403),
                Error::Http(404),
                Error::BadResponse,
            ] {
                snapshot.set(Some(20));
                finish_snapshot(snapshot, read, Err(error), "fixture");
                assert_eq!(snapshot.get_untracked(), None);
            }
        });
    }
}
