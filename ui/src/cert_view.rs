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

mod deployment;
mod rotation;

const DOMAIN_PREVIEW: usize = 6;
const SAN_PAGE_SIZE: usize = 20;
const MAX_LOCAL_DEPLOY_TARGETS: usize = 16;
const CERTIFICATES_PATH: &str = "api/ssl/certs";

/// WP-32 立即续期: the entry's renew endpoint, rejecting unsafe keys.
fn renew_path(key: &str) -> Option<String> {
    (!key.is_empty()
        && key.len() <= 64
        && key != "."
        && key != ".."
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    .then(|| format!("{CERTIFICATES_PATH}/{key}/renew"))
}
const CERTIFICATES_UNAVAILABLE: &str = "此实例未提供证书条目接口。";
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
    #[serde(default, deserialize_with = "read_remaining_days")]
    days_remaining: RemainingDays,
    needs_renewal: bool,
    acme_renewal: Option<AcmeRenewal>,
    acme: Option<AcmeIdentifiers>,
    local_deployment: Option<LocalDeployment>,
}

#[derive(Deserialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum LocalDeployment {
    Unavailable,
    ConfigurationChanged,
    Pending,
    Checked {
        targets: usize,
        verified: usize,
        checked_at_unix: Option<i64>,
        fingerprint: Option<String>,
        target_results: Option<serde_json::Value>,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
enum LocalTargetResult {
    Verified,
    RetryPending,
    Unavailable,
}

impl LocalTargetResult {
    fn label(self) -> &'static str {
        match self {
            Self::Verified => "核对通过",
            Self::RetryPending => "等待重试",
            Self::Unavailable => "不可用",
        }
    }
}

impl LocalDeployment {
    fn label(&self) -> Option<String> {
        Some(match self {
            Self::Unavailable => "本机部署不可用".into(),
            Self::ConfigurationChanged => "本机部署配置待生效".into(),
            Self::Pending => "本机部署待核对".into(),
            Self::Checked {
                targets, verified, ..
            } if valid_deployment_counts(*targets, *verified) => {
                format!("本机部署最近核对通过 {verified}/{targets} 项")
            }
            _ => return None,
        })
    }

    fn target_results(&self) -> Option<Vec<LocalTargetResult>> {
        let Self::Checked {
            targets,
            verified,
            target_results: Some(raw),
            ..
        } = self
        else {
            return None;
        };
        let raw = raw.as_array()?;
        if !valid_deployment_counts(*targets, *verified) || raw.len() != *targets {
            return None;
        }
        let results: Vec<_> = raw
            .iter()
            .map(|item| match item.as_str()? {
                "verified" => Some(LocalTargetResult::Verified),
                "retryPending" => Some(LocalTargetResult::RetryPending),
                "unavailable" => Some(LocalTargetResult::Unavailable),
                _ => None,
            })
            .collect::<Option<_>>()?;
        (results
            .iter()
            .filter(|result| **result == LocalTargetResult::Verified)
            .count()
            == *verified)
            .then_some(results)
    }
}

fn valid_deployment_counts(targets: usize, verified: usize) -> bool {
    (1..=MAX_LOCAL_DEPLOY_TARGETS).contains(&targets) && verified <= targets
}

fn deployment_target_list(results: Vec<LocalTargetResult>) -> impl IntoView {
    let rows = results
        .into_iter()
        .map(|result| view! { <li>{result.label()}</li> })
        .collect_view();
    view! { <ol aria-label="本机部署目标">{rows}</ol> }
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn key_is_unambiguous(certificates: &[Certificate], key: &str) -> bool {
    (1..=128).contains(&key.len())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && certificates
            .iter()
            .filter(|entry| entry.key.trim() == key)
            .count()
            == 1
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
                    if let Some(identifier) = certificate_identifier(&value, false) {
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

fn certificate_identifier(value: &str, allow_single_label: bool) -> Option<&str> {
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
    let wildcard = identifier.strip_prefix("*.");
    let host = wildcard.unwrap_or(identifier);
    let host = host.strip_suffix('.').unwrap_or(host);
    let suffix = match host.rsplit_once('.') {
        Some((_, suffix)) => suffix,
        None if allow_single_label && wildcard.is_none() => host,
        None => return None,
    };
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

#[derive(Default)]
enum RemainingDays {
    #[default]
    Unreported,
    Elapsed,
    Remaining,
}

fn read_remaining_days<'de, D: Deserializer<'de>>(value: D) -> Result<RemainingDays, D::Error> {
    Ok(if Option::<u64>::deserialize(value)?.is_some() {
        RemainingDays::Remaining
    } else {
        RemainingDays::Elapsed
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpiryState {
    NotExpired,
    NotYetValid,
    Expired,
    Unknown,
}

impl ExpiryState {
    const FILTERS: [(&'static str, Self, &'static str); 4] = [
        ("not-expired", Self::NotExpired, "未到期"),
        ("not-yet-valid", Self::NotYetValid, "尚未生效"),
        ("expired", Self::Expired, "已过期"),
        ("unknown", Self::Unknown, "到期状态未知"),
    ];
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

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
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
    const FILTERS: [(&'static str, Self, &'static str); 5] = [
        ("acme", Self::Acme, "ACME"),
        ("upload", Self::Upload, "上传"),
        ("file", Self::File, "本地文件"),
        ("fnos", Self::FnOS, "飞牛系统"),
        ("unknown", Self::Unknown, "未知来源"),
    ];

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
        (self.expiry_state() == ExpiryState::Expired).then_some("已过期")
    }

    fn expiry_state(&self) -> ExpiryState {
        match self.renewal_reason() {
            Some(RenewalReason::NotYetValid) => ExpiryState::NotYetValid,
            Some(RenewalReason::Expired) => ExpiryState::Expired,
            Some(RenewalReason::ExpiresSoon) => ExpiryState::NotExpired,
            Some(
                RenewalReason::InvalidValidity
                | RenewalReason::InvalidCertificate
                | RenewalReason::NotIssued,
            ) => ExpiryState::Unknown,
            _ if expiry_seconds(&self.not_after).is_some() => match self.days_remaining {
                RemainingDays::Remaining => ExpiryState::NotExpired,
                RemainingDays::Elapsed => ExpiryState::Expired,
                RemainingDays::Unreported => ExpiryState::Unknown,
            },
            _ => ExpiryState::Unknown,
        }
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
}

impl RenewalFilter {
    fn from_key(key: &str) -> Self {
        match key {
            "due" => Self::Due,
            "issuer-unavailable" => Self::IssuerUnavailable,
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
            counts.expired += usize::from(certificate.expiry_state() == ExpiryState::Expired);
        }
        counts
    }
}

fn counted_label(label: &str, count: Option<usize>) -> String {
    count.map_or_else(|| label.to_owned(), |count| format!("{label}（{count}）"))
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
pub fn CertView(administrator: bool) -> impl IntoView {
    let certificates = RwSignal::new(None::<CertList>);
    let read = RwSignal::new(ReadState::Idle);
    let query = RwSignal::new(String::new());
    let source = RwSignal::new(None::<Source>);
    let expiry = RwSignal::new(None::<ExpiryState>);
    let renewal_filter = RwSignal::new(RenewalFilter::All);
    let requested = RwSignal::new(1_usize);
    let selected_rotation = RwSignal::new(None::<(String, String)>);
    let deployment = deployment::Editor::direct(administrator, certificates, read);
    let counts = Memo::new(move |_| {
        certificates.with(|snapshot| {
            snapshot
                .as_ref()
                .map(|list| RenewalCounts::from_certificates(&list.certs))
        })
    });
    let matching = Memo::new(move |_| {
        certificates.with(|snapshot| {
            snapshot.as_ref().map(|list| {
                query.with(|query| {
                    matching_certificates(
                        &list.certs,
                        query,
                        source.get(),
                        expiry.get(),
                        renewal_filter.get(),
                    )
                })
            })
        })
    });
    Effect::new(move |_| {
        matching.with(|matched| {
            if let Some(matched) = matched {
                let current = requested.get_untracked();
                let page = paginate(matched, current, DEFAULT_PAGE_SIZE).number;
                if current != page {
                    requested.set(page);
                }
            }
        });
    });
    Effect::new(move |_| {
        let Some((key, _)) = selected_rotation.get() else {
            return;
        };
        let visible = matching.with(|matched| {
            certificates.with(|snapshot| {
                matched
                    .as_ref()
                    .zip(snapshot.as_ref())
                    .is_some_and(|(matched, list)| {
                        paginate(matched, requested.get(), DEFAULT_PAGE_SIZE)
                            .rows
                            .iter()
                            .any(|&index| {
                                rotation::eligible(&list.certs, index) == Some(key.as_str())
                            })
                    })
            })
        });
        if !visible {
            selected_rotation.set(None);
        }
    });
    if let Some(deployment) = deployment {
        Effect::new(move |_| {
            deployment.retain_visible(|key| {
                matching.with(|matched| {
                    certificates.with(|snapshot| {
                        matched
                            .as_ref()
                            .zip(snapshot.as_ref())
                            .is_some_and(|(matched, list)| {
                                paginate(matched, requested.get(), DEFAULT_PAGE_SIZE)
                                    .rows
                                    .iter()
                                    .any(|&index| list.certs[index].key == key)
                            })
                    })
                })
            });
        });
    }
    let refresh = move || {
        if let Some(deployment) = deployment {
            deployment.dismiss();
        }
        selected_rotation.set(None);
        read_snapshot(
            certificates,
            read,
            CERTIFICATES_PATH,
            CERTIFICATES_UNAVAILABLE,
        )
    };
    refresh();
    // WP-32 立即续期: a row-level renew bumps the tick and the page
    // re-reads the entries.
    let renew_reload = RwSignal::new(0u32);
    Effect::new(move |_| {
        let tick = renew_reload.get();
        if tick != 0 {
            refresh();
        }
    });

    view! {
        <section class="overview configuration-view cert-view" aria-labelledby="cert-heading">
            <div class="overview-heading">
                <h1 id="cert-heading">"SSL 证书"</h1>
                <button type="button" class="quiet" disabled=move || read.get() == ReadState::Pending || deployment.is_some_and(deployment::Editor::busy)
                    on:click=move |_| refresh()>"刷新证书"</button>
            </div>
            <section class="module-panel configuration-panel" aria-labelledby="cert-list-heading"
                aria-busy=move || (read.get() == ReadState::Pending).to_string()>
                <h2 id="cert-list-heading">"证书条目"</h2>
                <div class="configuration-toolbar">
                    <label for="cert-filter">"筛选证书"</label>
                    <input id="cert-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| batch(|| {
                            query.set(event_target_value(&event));
                            requested.set(1);
                        })/>
                    {certificate_filter("cert-source", "证书来源", "全部来源", &Source::FILTERS, source, requested, |_| None)}
                    {certificate_filter("cert-expiry", "到期状态", "全部到期状态", &ExpiryState::FILTERS, expiry, requested,
                        move |state| {
                            if state == ExpiryState::Expired {
                                counts.get().map(|counts| counts.expired)
                            } else {
                                None
                            }
                        })}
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
                        <option value="">{move || counted_label("全部续签状态", counts.get().map(|counts| counts.all))}</option>
                        <option value="due">{move || counted_label("需续签", counts.get().map(|counts| counts.due))}</option>
                        <option value="issuer-unavailable">{move || counted_label(
                            "需续签且签发不可用", counts.get().map(|counts| counts.issuer_unavailable)
                        )}</option>
                    </select>
                </div>
                {move || snapshot_status(read.get(), certificates.with(Option::is_some), "正在读取证书条目…")}
                {move || matching.with(|matched| certificates.with(|snapshot| snapshot.as_ref().map(|list| {
                    if list.certs.is_empty() {
                        status("暂无证书条目。").into_any()
                    } else {
                        certificate_table(&list.certs, matched.as_deref().unwrap_or_default(), requested, certificates, administrator.then_some(selected_rotation), deployment, renew_reload)
                    }
                })))}
            </section>
            {move || selected_rotation.with(|target| {
                target.as_ref().map(|(key, label)| rotation::panel(key.clone(), label.clone(), selected_rotation))
            })}
            {deployment.map(deployment::Editor::panel)}
            <RenewalPolicyPanel/>
        </section>
    }
}

fn certificate_filter<T: Copy + PartialEq + Send + Sync + 'static>(
    id: &'static str,
    label: &'static str,
    all: &'static str,
    options: &'static [(&'static str, T, &'static str)],
    selected: RwSignal<Option<T>>,
    requested: RwSignal<usize>,
    count: impl Fn(T) -> Option<usize> + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let choices = options
        .iter()
        .map(|&(tag, value, label)| {
            view! { <option value=tag>{move || counted_label(label, count(value))}</option> }
        })
        .collect_view();
    view! {
        <label for=id>{label}</label>
        <select id=id prop:value=move || {
            let current = selected.get();
            options.iter().find_map(|&(tag, value, _)| (Some(value) == current).then_some(tag)).unwrap_or("")
        } on:change=move |event| {
            let tag = event_target_value(&event);
            let next = options.iter().find_map(|&(key, value, _)| (key == tag.as_str()).then_some(value));
            batch(|| {
                selected.set(next);
                requested.set(1);
            });
        }>
            <option value="">{all}</option>
            {choices}
        </select>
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

fn matching_certificates(
    certificates: &[Certificate],
    query: &str,
    source: Option<Source>,
    expiry: Option<ExpiryState>,
    renewal: RenewalFilter,
) -> Vec<usize> {
    let candidates = certificates
        .iter()
        .enumerate()
        .filter(|(_, cert)| {
            source.is_none_or(|source| cert.source == source)
                && expiry.is_none_or(|expiry| cert.expiry_state() == expiry)
                && renewal.includes(cert)
        })
        .collect::<Vec<_>>();
    filter_sorted(
        &candidates,
        query,
        |(_, cert)| cert.search_fields(),
        |_, _| Ordering::Equal,
    )
    .into_iter()
    .map(|(index, _)| *index)
    .collect()
}

fn certificate_table(
    certificates: &[Certificate],
    matching: &[usize],
    requested: RwSignal<usize>,
    snapshot: RwSignal<Option<CertList>>,
    selection: Option<RwSignal<Option<(String, String)>>>,
    deployment_editor: Option<deployment::Editor>,
    renew_reload: RwSignal<u32>,
) -> AnyView {
    if matching.is_empty() {
        return status("没有匹配的证书。").into_any();
    }
    let page = paginate(matching, requested.get(), DEFAULT_PAGE_SIZE);
    let (number, count) = (page.number, page.count);
    let rows = page
        .rows
        .iter()
        .map(|&index| {
            let cert = &certificates[index];
            let name = cert.label().to_owned();
            let source = cert.source.label();
            let domains = cert.domain_preview();
            let additional = (cert.domains.len() > DOMAIN_PREVIEW)
                .then(|| issued_san_details(snapshot, index, cert.key.clone()));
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
            let deployment = cert.local_deployment.as_ref().and_then(LocalDeployment::label);
            let target_results = cert.local_deployment.as_ref().and_then(LocalDeployment::target_results);
            let enabled = cert.enable;
            let renew = (matches!(cert.source, Source::Acme)).then(|| cert.key.clone());
            let renew_key = renew.clone().unwrap_or_default();
            let rotate = selection
                .zip(rotation::eligible(certificates, index))
                .map(|(selection, key)| {
                    let target = (key.to_owned(), name.clone());
                    let label = format!("轮换证书 · {name}");
                    view! {
                        <button type="button" class="quiet" aria-label=label
                            on:click=move |_| selection.set(Some(target.clone()))>"轮换证书"</button>
                    }
                });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{source}</td>
                    <td>
                        {domains}
                        {additional}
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
                        {renew.map(|_| {
                            let reload = renew_reload;
                            view! {
                                <button type="button" class="quiet"
                                    on:click=move |_| {
                                        let Some(path) = renew_path(&renew_key) else { return };
                                        spawn_local(async move {
                                            let _ = api::post::<serde_json::Value>(
                                                &path,
                                                &serde_json::json!({}),
                                            ).await;
                                            reload.set(reload.get_untracked().wrapping_add(1));
                                        });
                                    }>
                                    "立即续期"
                                </button>
                            }
                        })}
                        {deployment.map(|label| view! { <div class="help">{label}</div> })}
                        {target_results.map(|results| view! {
                            <details class="help">
                                <summary>"逐项核对结果"</summary>
                                {deployment_target_list(results)}
                            </details>
                        })}
                    </td>
                    {selection.map(|_| view! { <td>{rotate}{deployment_editor.and_then(|editor| editor.button(certificates, index))}</td> })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="configuration-table">
            <table>
                <thead><tr><th scope="col">"名称"</th><th scope="col">"来源"</th>
                    <th scope="col">"证书域名或 IP"</th><th scope="col">"到期时间（UTC）"</th>
                    <th scope="col">"配置状态"</th>
                    {selection.map(|_| view! { <th scope="col">"操作"</th> })}
                </tr></thead>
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

fn additional_issued_identifiers(domains: &[String]) -> Vec<String> {
    domains
        .iter()
        .skip(DOMAIN_PREVIEW)
        .filter_map(|domain| certificate_identifier(domain, true).map(str::to_owned))
        .collect()
}

fn issued_san_details(
    snapshot: RwSignal<Option<CertList>>,
    index: usize,
    key: String,
) -> impl IntoView {
    let identifiers = RwSignal::new(None::<Vec<String>>);
    let requested = RwSignal::new(1_usize);
    view! {
        <details class="help cert-issued-identifiers" on:toggle=move |event| {
            let element = event_target::<web_sys::Element>(&event);
            let names = if element.has_attribute("open") {
                snapshot.try_with_untracked(|snapshot| {
                    snapshot.as_ref()?.certs.get(index)
                        .filter(|certificate| certificate.key == key)
                        .map(|certificate| additional_issued_identifiers(&certificate.domains))
                }).flatten()
            } else {
                None
            };
            batch(|| {
                let _ = requested.try_set(1);
                let _ = identifiers.try_set(names);
            });
        }>
            <summary>"更多已签发域名或 IP"</summary>
            {move || identifiers.with(|names| names.as_deref().map(|names| issued_san_page(names, requested)))}
        </details>
    }
}

fn issued_san_page(names: &[String], requested: RwSignal<usize>) -> AnyView {
    if names.is_empty() {
        return view! { <p>"暂无其他有效标识。"</p> }.into_any();
    }
    let page = paginate(names, requested.get(), SAN_PAGE_SIZE);
    let (number, count) = (page.number, page.count);
    let summary = format!("第 {number} / {count} 页，共 {} 项", names.len());
    let rows = page
        .rows
        .iter()
        .map(|identifier| view! { <li>{identifier.clone()}</li> })
        .collect_view();
    view! {
        <ul aria-label="其他已签发域名或 IP">{rows}</ul>
        {(count > 1).then(|| view! {
            <nav aria-label="已签发域名或 IP 分页" class="list-pagination">
                <button type="button" class="quiet" disabled={number <= 1}
                    on:click=move |_| requested.set(number.saturating_sub(1))>"上一页"</button>
                <span role="status">{summary}</span>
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
    fn renew_paths_accept_only_safe_keys() {
        assert_eq!(
            renew_path("le-1"),
            Some("api/ssl/certs/le-1/renew".into())
        );
        for invalid in ["", "x/y", "..", "x?y", "键"] {
            assert_eq!(renew_path(invalid), None, "{invalid} must be rejected");
        }
    }

    #[test]
    fn local_deployment_label_distinguishes_checks_from_configuration_changes() {
        let label = |json| {
            serde_json::from_str::<LocalDeployment>(json)
                .expect("deployment view")
                .label()
        };
        assert_eq!(
            label(r#"{"state":"checked","targets":2,"verified":1,"checkedAtUnix":42}"#).as_deref(),
            Some("本机部署最近核对通过 1/2 项")
        );
        assert_eq!(
            label(r#"{"state":"configurationChanged","targets":2}"#).as_deref(),
            Some("本机部署配置待生效")
        );
        assert_eq!(
            label(r#"{"state":"checked","targets":1,"verified":2}"#),
            None
        );
        assert_eq!(label(r#"{"state":"future"}"#), None);
    }

    #[test]
    fn local_deployment_details_require_ordered_known_results_and_matching_counts() {
        use serde_json::json;

        let decode = |target_results| {
            let mut report = json!({"state":"checked", "targets":3, "verified":1});
            if let Some(details) = target_results {
                report["targetResults"] = details;
            }
            serde_json::from_value::<LocalDeployment>(report).expect("deployment view")
        };
        let result = decode(Some(json!(["retryPending", "verified", "unavailable"])));
        assert_eq!(
            result.target_results(),
            Some(vec![
                LocalTargetResult::RetryPending,
                LocalTargetResult::Verified,
                LocalTargetResult::Unavailable,
            ])
        );
        for details in [
            None,
            Some(json!(null)),
            Some(json!(["verified"])),
            Some(json!(["verified", "unavailable", "verified"])),
            Some(json!(["verified", "futureStatus", "unavailable"])),
            Some(json!(["verified", {"path":"private"}, "unavailable"])),
            Some(json!({"status":"verified"})),
        ] {
            let report = decode(details);
            assert_eq!(report.target_results(), None);
            assert_eq!(
                report.label().as_deref(),
                Some("本机部署最近核对通过 1/3 项")
            );
        }
    }

    #[test]
    fn issued_identifier_details_page_only_the_validated_tail_of_the_san_report() {
        let mut report = (1..=26)
            .map(|index| format!("name-{index}.fixture.test"))
            .collect::<Vec<_>>();
        report.extend(
            [
                "https://private.fixture.test",
                "localhost",
                "::1",
                "*.fixture.test",
                "@ignored",
            ]
            .map(str::to_owned),
        );
        let details = additional_issued_identifiers(&report);
        assert_eq!(details.len(), 23);
        assert_eq!(paginate(&details, 1, SAN_PAGE_SIZE).rows, &report[6..26]);
        assert_eq!(
            paginate(&details, 2, SAN_PAGE_SIZE).rows,
            ["localhost", "::1", "*.fixture.test"]
        );
        assert!(additional_issued_identifiers(&report[..6]).is_empty());
    }

    #[test]
    fn certificate_filters_compose_exact_metadata_and_distinguish_unreported_expiry() {
        let list: CertList = serde_json::from_str(r#"{"certs":[
            {"key":"acme-soon","remark":"","source":"acme","enable":true,"domains":["example.test"],
             "notAfter":"1800000000","needsRenewal":true,"acmeRenewal":{"reason":"expiresSoon"}},
            {"key":"upload-expired","remark":"","source":"upload","enable":true,"domains":["example.test"],
             "notAfter":"1700000000","daysRemaining":null,"needsRenewal":false},
            {"key":"file-today","remark":"","source":"file","enable":true,"domains":[],
             "notAfter":"1800000000","daysRemaining":0,"needsRenewal":false},
            {"key":"upload-legacy","remark":"","source":"upload","enable":true,"domains":[],
             "notAfter":"1800000000","needsRenewal":false},
            {"key":"acme-future","remark":"","source":"acme","enable":true,"domains":[],
             "notAfter":"1800000000","daysRemaining":10,"needsRenewal":true,
             "acmeRenewal":{"reason":"notYetValid"}},
            {"key":"fnos-empty","remark":"","source":"fnOS","enable":true,"domains":[],
             "notAfter":"","daysRemaining":null,"needsRenewal":false}
        ]}"#).unwrap();
        let rows = &list.certs;
        let matching = |query, source, expiry| {
            matching_certificates(rows, query, source, expiry, RenewalFilter::All)
        };
        assert_eq!(matching("", None, None), [0, 1, 2, 3, 4, 5]);
        assert_eq!(
            matching(
                " EXAMPLE ",
                Some(Source::Upload),
                Some(ExpiryState::Expired)
            ),
            [1]
        );
        assert_eq!(matching("", None, Some(ExpiryState::NotExpired)), [0, 2]);
        assert_eq!(
            matching("", Some(Source::Acme), Some(ExpiryState::NotYetValid)),
            [4]
        );
        assert_eq!(matching("", None, Some(ExpiryState::Unknown)), [3, 5]);
        assert_eq!(
            matching_certificates(
                rows,
                "example",
                Some(Source::Acme),
                Some(ExpiryState::NotExpired),
                RenewalFilter::Due
            ),
            [0]
        );
        assert!(
            matching_certificates(
                rows,
                "example",
                Some(Source::Acme),
                Some(ExpiryState::NotExpired),
                RenewalFilter::IssuerUnavailable
            )
            .is_empty()
        );
        assert!(matching("file", Some(Source::Upload), None).is_empty());
        assert_eq!(rows[3].expiry_status(), None);
    }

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
        assert!(list.certs[4].expiry_state() == ExpiryState::Expired);
        assert!(list.certs[5].expiry_state() == ExpiryState::Unknown);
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
