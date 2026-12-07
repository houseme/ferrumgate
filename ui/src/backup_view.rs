use std::{
    cmp::{Ordering, Reverse},
    collections::HashSet,
    sync::Arc,
    time::Duration,
};

use leptos::{html, prelude::*};
use serde::{Deserialize, Deserializer, Serialize};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{AbortController, File, SubmitEvent};

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

mod restore_candidate;
use restore_candidate::{CandidatePanel, CandidateState};

const MAX_PREFLIGHT_ENTRIES: usize = 256;
const MAX_PREFLIGHT_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;
const RECHECK_NOTICE_LIFETIME: Duration = Duration::from_secs(30);
const LOCAL_ARCHIVE_PATH: &str = "api/backup/local/";
const MANUAL_BACKUP_PATH: &str = "api/backup/run";
const SETTINGS_PATH: &str = "api/backup/settings";
const RETENTION_PREVIEW_PATH: &str = "api/backup/retention-preview?details=true";
const MAX_RETENTION_CANDIDATES: usize = 4096;
const MAX_RETENTION_COUNT: u32 = 365;
const MAX_RETENTION_DAYS: u32 = 3650;
const MAX_RECENT_RUNS: usize = 32;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupStatus {
    enabled: bool,
    running: bool,
    target: Option<BackupTarget>,
    schedule: Option<String>,
    #[serde(default)]
    next_run_at: BackupDeadline,
    last_run: Option<BackupRun>,
    #[serde(default)]
    recent_runs: Vec<BackupRun>,
}

impl BackupStatus {
    fn local_idle(&self) -> bool {
        self.target == Some(BackupTarget::Local) && !self.running
    }

    fn deadline(&self) -> &BackupDeadline {
        if self.enabled {
            &self.next_run_at
        } else {
            &BackupDeadline::Disabled
        }
    }

    fn recent_run_summaries(&self) -> impl Iterator<Item = String> + '_ {
        self.recent_runs
            .iter()
            .take(MAX_RECENT_RUNS)
            .map(BackupRun::summary)
    }
}

#[derive(Default)]
enum BackupDeadline {
    #[default]
    Unavailable,
    Unarmed,
    Armed(String),
    Disabled,
}

impl<'de> Deserialize<'de> for BackupDeadline {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        if value.is_null() {
            return Ok(Self::Unarmed);
        }
        api::read_utc_timestamp(value)
            .map(|timestamp| timestamp.map_or(Self::Unavailable, Self::Armed))
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedBackupSettings {
    enable: bool,
    schedule: String,
    keep_count: u32,
    keep_days: u32,
    target: Option<BackupTarget>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum BackupTarget {
    Local,
    #[serde(other)]
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct RetentionPolicy {
    keep_count: u32,
    keep_days: u32,
}

impl SavedBackupSettings {
    fn local_retention_policy(&self) -> Option<RetentionPolicy> {
        (self.target == Some(BackupTarget::Local)
            && (1..=MAX_RETENTION_COUNT).contains(&self.keep_count)
            && self.keep_days <= MAX_RETENTION_DAYS)
            .then_some(RetentionPolicy {
                keep_count: self.keep_count,
                keep_days: self.keep_days,
            })
    }

    fn differing_fields(
        &self,
        active_plan: Option<(bool, Option<&str>)>,
        active_retention: Option<(u32, u32)>,
    ) -> [Option<&'static str>; 4] {
        [
            active_plan
                .is_some_and(|(enabled, _)| enabled != self.enable)
                .then_some("启停状态"),
            active_plan
                .and_then(|(_, schedule)| schedule)
                .is_some_and(|schedule| schedule.trim() != self.schedule.trim())
                .then_some("UTC 计划"),
            active_retention
                .is_some_and(|(count, _)| count != self.keep_count)
                .then_some("保留份数"),
            active_retention
                .is_some_and(|(_, days)| days != self.keep_days)
                .then_some("保留天数"),
        ]
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum BackupTrigger {
    Manual,
    Scheduled,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupRun {
    ok: bool,
    trigger: Option<BackupTrigger>,
    finished_at: String,
    pruned: Option<usize>,
}

impl BackupRun {
    fn summary(&self) -> String {
        let outcome = if self.ok { "成功" } else { "失败" };
        let trigger = match self.trigger {
            Some(BackupTrigger::Manual) => "手动 · ",
            Some(BackupTrigger::Scheduled) => "定时 · ",
            _ => "",
        };
        if self.ok
            && let Some(pruned) = self.pruned
        {
            format!(
                "{trigger}{outcome} · {} · 清理 {pruned} 份",
                self.finished_at
            )
        } else {
            format!("{trigger}{outcome} · {}", self.finished_at)
        }
    }
}

#[derive(Deserialize)]
struct ManualBackupResult {
    ok: bool,
    trigger: BackupTrigger,
    entry: Option<BackupEntry>,
    pruned: usize,
}

impl ManualBackupResult {
    fn into_summary(self) -> Result<String, Error> {
        let entry = self.entry.filter(|entry| {
            entry.target == Some(BackupTarget::Local)
                && canonical_archive_name(&entry.name)
                && entry.encrypted == entry.name.ends_with(".enc")
        });
        let Some(entry) = entry else {
            return Err(Error::BadResponse);
        };
        if !self.ok || !matches!(self.trigger, BackupTrigger::Manual) {
            return Err(Error::BadResponse);
        }
        Ok(format!(
            "已创建本地备份 {}，清理 {} 份旧归档。",
            entry.name, self.pruned
        ))
    }
}

enum ManualBackup {
    Idle,
    Review,
    Running,
    Finished(Result<String, Error>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupList {
    backups: Vec<BackupEntry>,
    #[serde(default)]
    local_download_available: bool,
}

impl BackupList {
    fn matching(&self, query: &ArchiveQuery) -> Vec<&BackupEntry> {
        let mut matches = filter_sorted(
            &self.backups,
            &query.name,
            |entry| [entry.name.as_str()],
            |_, _| Ordering::Equal,
        );
        matches.retain(|entry| query.encrypted.is_none_or(|state| entry.encrypted == state));
        matches
    }
}

#[derive(Clone)]
struct ArchiveQuery {
    page: usize,
    encrypted: Option<bool>,
    name: String,
    order: ArchiveOrder,
}

#[derive(Clone, Copy)]
enum ArchiveOrder {
    Server,
    Smallest,
    Largest,
}

impl ArchiveOrder {
    fn sort(self, entries: &mut [&BackupEntry]) {
        match self {
            Self::Server => {}
            Self::Smallest => entries.sort_by_key(|entry| entry.size),
            Self::Largest => entries.sort_by_key(|entry| Reverse(entry.size)),
        }
    }
}

#[derive(Default)]
struct ArchiveInventory {
    snapshot: Option<BackupList>,
    error: Option<Error>,
}

impl ArchiveInventory {
    fn apply(&mut self, result: Result<BackupList, Error>, query: &ArchiveQuery) -> usize {
        match result {
            Ok(mut list) => {
                list.backups.retain(|entry| safe_archive_name(&entry.name));
                let pages = list
                    .matching(query)
                    .len()
                    .div_ceil(DEFAULT_PAGE_SIZE)
                    .max(1);
                self.snapshot = Some(list);
                self.error = None;
                query.page.clamp(1, pages)
            }
            Err(error) => {
                if !matches!(
                    error,
                    Error::Connection | Error::Http(408 | 409 | 429 | 500..=599)
                ) {
                    self.snapshot = None;
                }
                self.error = Some(error);
                if self.snapshot.is_some() {
                    query.page
                } else {
                    1
                }
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupEntry {
    name: String,
    size: u64,
    created_at: String,
    encrypted: bool,
    target: Option<BackupTarget>,
    archive_revision: Option<String>,
}

impl BackupEntry {
    fn local_download_href(&self, base: Option<&str>) -> Option<String> {
        let base = base.filter(|_| self.target == Some(BackupTarget::Local))?;
        let mut href = local_download_href(base, &self.name)?;
        if let Some(revision) = &self.archive_revision {
            if !valid_archive_revision(revision) {
                return None;
            }
            href.push_str("?expectedRevision=");
            href.push_str(revision);
        }
        Some(href)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetentionPreview {
    evaluated_at: String,
    keep_count: u32,
    keep_days: u32,
    candidates: Vec<String>,
    candidate_bytes: Option<u64>,
    candidate_details: Option<Vec<RetentionCandidateDetail>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetentionCandidateDetail {
    name: String,
    over_count: bool,
    over_age: bool,
}

impl RetentionCandidateDetail {
    fn reason(&self) -> Option<&'static str> {
        match (self.over_count, self.over_age) {
            (true, true) => Some("超过保留份数和天数"),
            (true, false) => Some("超过保留份数"),
            (false, true) => Some("超过保留天数"),
            (false, false) => None,
        }
    }
}

struct RetentionQuery {
    name: String,
    encrypted: Option<bool>,
    page: usize,
}

impl Default for RetentionQuery {
    fn default() -> Self {
        Self {
            name: String::new(),
            encrypted: None,
            page: 1,
        }
    }
}

impl RetentionPreview {
    fn validate_policy(self, policy: RetentionPolicy) -> Result<Self, Error> {
        if self.keep_count != policy.keep_count || self.keep_days != policy.keep_days {
            return Err(Error::BadResponse);
        }
        self.validate()
    }

    fn validate(self) -> Result<Self, Error> {
        if self.candidates.len() > MAX_RETENTION_CANDIDATES
            || !self.candidates.iter().all(|name| {
                name.starts_with("ferrumgate-backup-")
                    && !name.contains(['/', '\\'])
                    && !name.chars().any(char::is_control)
                    && (name.ends_with(".zip") || name.ends_with(".zip.enc"))
            })
            || self.candidate_details.as_ref().is_some_and(|details| {
                details.len() != self.candidates.len()
                    || details
                        .iter()
                        .zip(&self.candidates)
                        .any(|(detail, name)| detail.name != *name || detail.reason().is_none())
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }

    fn matching(&self, query: &RetentionQuery) -> Vec<(usize, &String)> {
        let search = query.name.trim().to_lowercase();
        let ascii = search.is_ascii();
        self.candidates
            .iter()
            .enumerate()
            .filter(|(_, name)| {
                query
                    .encrypted
                    .is_none_or(|encrypted| name.ends_with(".zip.enc") == encrypted)
                    && (search.is_empty()
                        || if ascii && name.is_ascii() {
                            name.as_bytes()
                                .windows(search.len())
                                .any(|window| window.eq_ignore_ascii_case(search.as_bytes()))
                        } else {
                            name.to_lowercase().contains(&search)
                        })
            })
            .collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RetentionComparison {
    active_only: usize,
    saved_only: usize,
    common: usize,
}

impl RetentionComparison {
    fn by_name(active: &[String], saved: &[String]) -> Self {
        let active = active.iter().map(String::as_str).collect::<HashSet<_>>();
        let saved = saved.iter().map(String::as_str).collect::<HashSet<_>>();
        let common = active.intersection(&saved).count();
        Self {
            active_only: active.len() - common,
            saved_only: saved.len() - common,
            common,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestorePreflight {
    entry_count: usize,
    has_account: bool,
    changes: RestoreChanges,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadComparison {
    #[serde(flatten)]
    preview: RestorePreflight,
    archive_sha256: Option<String>,
    configuration_revision: Option<String>,
    keep_account: Option<bool>,
}

impl UploadComparison {
    fn identities(&self) -> Option<(&str, &str)> {
        let archive = self
            .archive_sha256
            .as_deref()
            .filter(|value| valid_sha256(value))?;
        let revision = self
            .configuration_revision
            .as_deref()
            .filter(|value| valid_sha256(value))?;
        (self.keep_account == Some(true)).then_some((archive, revision))
    }

    fn identity_query(&self) -> Option<String> {
        self.identities().map(|(archive, revision)| {
            format!("archiveSha256={archive}&configurationRevision={revision}&keepAccount=true")
        })
    }
}

struct UploadPreview {
    name: String,
    comparison: RestorePreflight,
    identity_query: Option<String>,
    recheck_available: bool,
}

#[derive(Clone, Deserialize)]
struct RestoreChanges {
    added: Vec<String>,
    replaced: Vec<String>,
    unchanged: Vec<String>,
    preserved: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreflightChange {
    Added,
    Replaced,
    Unchanged,
    Preserved,
}

impl PreflightChange {
    const ALL: [Self; 4] = [
        Self::Added,
        Self::Replaced,
        Self::Unchanged,
        Self::Preserved,
    ];

    fn tag(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Replaced => "replaced",
            Self::Unchanged => "unchanged",
            Self::Preserved => "preserved",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Added => "新增",
            Self::Replaced => "替换",
            Self::Unchanged => "相同",
            Self::Preserved => "保留账户",
        }
    }
}

impl RestoreChanges {
    fn groups(&self) -> [(PreflightChange, &[String]); 4] {
        [
            (PreflightChange::Added, &self.added),
            (PreflightChange::Replaced, &self.replaced),
            (PreflightChange::Unchanged, &self.unchanged),
            (PreflightChange::Preserved, &self.preserved),
        ]
    }

    fn entries(
        &self,
        selected: Option<PreflightChange>,
    ) -> impl Iterator<Item = (PreflightChange, &str)> {
        self.groups()
            .into_iter()
            .filter(move |(change, _)| selected.is_none_or(|selected| selected == *change))
            .flat_map(|(change, names)| names.iter().map(move |name| (change, name.as_str())))
    }
}

impl RestorePreflight {
    fn validate(self) -> Result<Self, Error> {
        let groups = self.changes.groups();
        if self.entry_count == 0
            || self.entry_count > MAX_PREFLIGHT_ENTRIES
            || groups
                .iter()
                .map(|(_, entries)| entries.len())
                .sum::<usize>()
                != self.entry_count
            || !self
                .changes
                .entries(None)
                .all(|(_, name)| safe_configuration_name(name))
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

struct ArchivePreflight {
    name: String,
    result: Option<Result<RestorePreflight, Error>>,
}

#[derive(Clone)]
struct ArchiveToVerify {
    name: String,
    path: String,
    size: u64,
    revision: Option<String>,
}

#[derive(Clone, Copy)]
struct VerificationState {
    archive: RwSignal<Option<ArchiveToVerify>>,
    running: RwSignal<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerificationRequest {
    sha256: String,
    expected_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_revision: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationResult {
    matches: bool,
    bytes: Option<u64>,
    archive_revision: Option<String>,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    checked_at: Option<String>,
}

impl VerificationResult {
    fn validate(self, expected_bytes: u64, expected_revision: Option<&str>) -> Result<Self, Error> {
        if self.bytes.is_some_and(|bytes| bytes != expected_bytes)
            || self.archive_revision.as_deref().is_some_and(|revision| {
                !valid_archive_revision(revision)
                    || expected_revision.is_some_and(|expected| expected != revision)
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

fn safe_archive_name(name: &str) -> bool {
    name.len() <= 128
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.contains("..")
        && !name.chars().any(char::is_control)
        && (name.ends_with(".zip") || name.ends_with(".zip.enc"))
}

fn canonical_plain_archive_name(name: &str) -> bool {
    name.strip_prefix("ferrumgate-backup-")
        .and_then(|name| name.strip_suffix(".zip"))
        .is_some_and(|timestamp| {
            timestamp.len() == 15
                && timestamp.bytes().enumerate().all(|(index, byte)| {
                    if index == 8 {
                        byte == b'-'
                    } else {
                        byte.is_ascii_digit()
                    }
                })
        })
}

fn preflight_path(entry: &BackupEntry) -> Option<String> {
    (!entry.encrypted && canonical_plain_archive_name(&entry.name))
        .then(|| format!("{LOCAL_ARCHIVE_PATH}{}/preflight", entry.name))
}

fn canonical_archive_name(name: &str) -> bool {
    // Canonical archive names comprise only unreserved URL segment characters.
    canonical_plain_archive_name(name.strip_suffix(".enc").unwrap_or(name))
}

fn verification_path(name: &str) -> Option<String> {
    canonical_archive_name(name).then(|| format!("{LOCAL_ARCHIVE_PATH}{name}/verify"))
}

fn local_download_base() -> Option<String> {
    let window = web_sys::window()?;
    let base = window.document()?.base_uri().ok()??;
    let url = web_sys::Url::new_with_base(LOCAL_ARCHIVE_PATH, &base).ok()?;
    (url.origin() == window.location().origin().ok()?
        && url.username().is_empty()
        && url.password().is_empty())
    .then(|| url.href())
}

fn local_download_href(base: &str, name: &str) -> Option<String> {
    canonical_archive_name(name).then(|| format!("{base}{name}"))
}

fn local_download_link(href: String, name: &str) -> impl IntoView + use<> {
    let label = format!("下载归档 · {name}");
    view! {
        <a href=href rel="noopener noreferrer" target="_blank" aria-label=label>
            "下载归档"
        </a>
    }
}

fn valid_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_archive_revision(revision: &str) -> bool {
    revision.len() == 64
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn safe_configuration_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    let is_alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut bytes = stem.bytes();
    stem.len() <= 64
        && bytes.next().is_some_and(is_alnum)
        && bytes.all(|byte| is_alnum(byte) || matches!(byte, b'_' | b'-'))
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "备份模块未启用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供备份接口。",
        _ => error.notice(),
    }
}

fn manual_backup_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权创建本地备份。",
        Error::Http(404 | 405) => "此实例未提供手动备份接口。",
        Error::Http(409) => "备份服务繁忙，请刷新备份后再试。",
        Error::Http(429) => "请求过于频繁，请稍后刷新备份。",
        _ => "未能确认手动备份结果。请刷新备份并核对归档后再试。",
    }
}

fn preflight_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "归档未通过预检。",
        Error::Http(403) => "当前会话无预检权限，或无法读取此归档。",
        Error::Http(404) => "归档不存在，或此实例未提供归档预检。",
        Error::Http(409) => "预检繁忙，或归档、当前配置已变化。请重试。",
        Error::Http(413) => "归档超过预检的大小或条目数上限。",
        Error::Http(422) => "此归档需要解密。",
        _ => read_notice(error),
    }
}

fn verification_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "核验参数无效。请检查归档名称和 SHA-256。",
        Error::Http(403) => "当前会话无权核验此归档，或归档无法读取。",
        Error::Http(404) => "归档不存在，或此实例未提供 SHA-256 核验。",
        Error::Http(409) => "归档已变化或备份服务繁忙。请刷新归档列表后重新选择。",
        Error::Http(413) => "归档超过核验大小限制。",
        _ => read_notice(error),
    }
}

fn retention_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "保留份数或天数无效。",
        Error::Http(403) => "当前会话无预览权限，或备份目录无法读取。",
        Error::Http(404) => "此实例未提供本地保留策略预览。",
        Error::Http(409) => "备份服务繁忙，请稍后重试。",
        Error::Http(503) => "备份目录条目超过预览上限。",
        other => read_notice(other),
    }
}

fn load_preflight(
    selection: RwSignal<Option<ArchivePreflight>>,
    running: RwSignal<bool>,
    name: String,
    path: String,
) {
    running.set(true);
    selection.set(Some(ArchivePreflight { name, result: None }));
    spawn_local(async move {
        let result = api::get::<RestorePreflight>(&path)
            .await
            .and_then(RestorePreflight::validate);
        let _ = selection.try_update(|selection| {
            if let Some(selection) = selection {
                selection.result = Some(result);
            }
        });
        let _ = running.try_set(false);
    });
}

#[component]
pub fn BackupView(administrator: bool) -> impl IntoView {
    let status =
        Action::new_local(|_: &()| async { api::get::<BackupStatus>("api/backup/status").await });
    let active_plan = Memo::new(move |_| {
        if status.pending().get() {
            return None;
        }
        status.value().with(|result| {
            let status = result.as_ref()?.as_ref().ok()?;
            Some((status.enabled, status.schedule.clone()))
        })
    });
    let archive_query = RwSignal::new(ArchiveQuery {
        page: 1,
        encrypted: None,
        name: String::new(),
        order: ArchiveOrder::Server,
    });
    let inventory = RwSignal::new(ArchiveInventory::default());
    let archives = Action::new_local(move |_: &()| async move {
        let result = api::get::<BackupList>("api/backup/list").await;
        let Some(query) = archive_query.try_get_untracked() else {
            return;
        };
        batch(|| {
            if let Some(next_page) = inventory.try_update(|list| list.apply(result, &query)) {
                let _ = archive_query.try_update(|query| query.page = next_page);
            }
        });
    });
    let selection = RwSignal::new(None);
    let preflight_running = RwSignal::new(false);
    let upload_busy = RwSignal::new(false);
    let upload_generation = RwSignal::new(0_u64);
    let verification = VerificationState {
        archive: RwSignal::new(None),
        running: RwSignal::new(false),
    };
    let manual = RwSignal::new(ManualBackup::Idle);
    let manual_running = move || manual.with(|state| matches!(state, ManualBackup::Running));
    let manual_blocks_archives = move || {
        manual.with(|state| {
            matches!(
                state,
                ManualBackup::Running | ManualBackup::Finished(Err(_))
            )
        })
    };
    let can_create = Memo::new(move |_| {
        administrator
            && !status.pending().get()
            && status.value().with(|outcome| {
                outcome
                    .as_ref()
                    .and_then(|outcome| outcome.as_ref().ok())
                    .is_some_and(BackupStatus::local_idle)
            })
            && !archives.pending().get()
            && inventory.with(|inventory| inventory.snapshot.is_some() && inventory.error.is_none())
            && !preflight_running.get()
            && !verification.running.get()
            && !manual_blocks_archives()
    });
    status.dispatch(());
    archives.dispatch(());

    view! {
        <section class="overview" aria-labelledby="backup-heading">
            <div class="overview-heading">
                <h1 id="backup-heading">"备份"</h1>
                <button type="button" class="quiet"
                    disabled=move || status.pending().get() || archives.pending().get() || manual_running() || upload_busy.get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() && !archives.pending().get_untracked()
                            && !upload_busy.get_untracked()
                            && !manual.with_untracked(|state| matches!(state, ManualBackup::Running))
                        {
                            selection.set(None);
                            verification.archive.set(None);
                            upload_generation.update(|generation| *generation = generation.wrapping_add(1));
                            status.dispatch(());
                            archives.dispatch(());
                            if manual.with_untracked(|state| matches!(state, ManualBackup::Review | ManualBackup::Finished(Err(_)))) {
                                manual.set(ManualBackup::Idle);
                            }
                        }
                    }
                >"刷新备份"</button>
            </div>
            {move || {
                if status.pending().get() {
                    return view! { <p class="help" role="status">"正在读取备份状态…"</p> }.into_any();
                }
                status.value().with(|value| match value.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => view! {
                        <p class="help" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(status)) => status_details(status, manual_running()).into_any(),
                })
            }}

            {administrator.then(|| view! {
                <section class="module-panel configuration-panel" aria-labelledby="backup-run-heading"
                    aria-busy=move || manual_running().to_string()>
                    <div class="overview-heading">
                        <h2 id="backup-run-heading">"手动备份"</h2>
                        <button type="button" class="quiet" disabled=move || !can_create.get()
                            || manual.with(|state| matches!(state, ManualBackup::Review))
                            on:click=move |_| {
                                if can_create.get_untracked() {
                                    manual.set(ManualBackup::Review);
                                }
                            }>"创建本地备份"</button>
                    </div>
                    <div aria-live="polite">
                        {move || manual.with(|state| match state {
                            ManualBackup::Idle => ().into_any(),
                            ManualBackup::Review => view! {
                                <div class="configuration-toolbar">
                                    <p class="help">"按当前生效的加密与保留策略创建本地归档。保留策略可能清理旧归档。"</p>
                                    <button type="button" disabled=move || !can_create.get()
                                        on:click=move |_| {
                                            if !can_create.get_untracked()
                                                || !manual.with_untracked(|state| matches!(state, ManualBackup::Review))
                                            {
                                                return;
                                            }
                                            batch(|| {
                                                manual.set(ManualBackup::Running);
                                                selection.set(None);
                                                verification.archive.set(None);
                                            });
                                            spawn_local(async move {
                                                let outcome = api::post_without_body::<ManualBackupResult>(MANUAL_BACKUP_PATH)
                                                    .await.and_then(ManualBackupResult::into_summary);
                                                let succeeded = outcome.is_ok();
                                                batch(|| {
                                                    if manual.try_set(ManualBackup::Finished(outcome)).is_none() && succeeded {
                                                        status.dispatch(());
                                                        archives.dispatch(());
                                                    }
                                                });
                                            });
                                        }>"确认创建备份"</button>
                                    <button type="button" class="quiet"
                                        on:click=move |_| manual.set(ManualBackup::Idle)>"取消"</button>
                                </div>
                            }.into_any(),
                            ManualBackup::Running => view! {
                                <p class="help" role="status">"正在创建本地备份…"</p>
                            }.into_any(),
                            ManualBackup::Finished(Ok(summary)) => view! {
                                <p class="help" role="status">{summary.clone()}</p>
                            }.into_any(),
                            ManualBackup::Finished(Err(error)) => view! {
                                <p class="help" role="status">{manual_backup_notice(error)}</p>
                            }.into_any(),
                        })}
                    </div>
                </section>
            })}

            <BackupPolicies active_plan administrator/>
            {administrator.then(|| view! { <UploadedPreflight busy=upload_busy generation=upload_generation/> })}
            <section class="module-panel configuration-panel" aria-labelledby="backup-archive-heading"
                aria-busy=move || if archives.pending().get() { "true" } else { "false" }>
                <h2 id="backup-archive-heading">"本地归档"</h2>
                <div class="configuration-toolbar">
                    <label for="backup-archive-name-filter">"归档名称"</label>
                    <input id="backup-archive-name-filter" type="search" maxlength="128"
                        prop:value=move || archive_query.with(|query| query.name.clone())
                        on:input=move |event| {
                            let name = event_target_value(&event);
                            batch(|| {
                                archive_query.update(|query| {
                                    query.name = name;
                                    query.page = 1;
                                });
                                selection.set(None);
                                verification.archive.set(None);
                            });
                        }/>
                    <label for="backup-archive-encryption">"加密状态"</label>
                    <select id="backup-archive-encryption" prop:value=move || match archive_query.with(|query| query.encrypted) {
                        Some(true) => "encrypted",
                        Some(false) => "plain",
                        None => "",
                    } on:change=move |event| {
                        let encrypted = match event_target_value(&event).as_str() {
                            "encrypted" => Some(true),
                            "plain" => Some(false),
                            _ => None,
                        };
                        batch(|| {
                            archive_query.update(|query| {
                                query.encrypted = encrypted;
                                query.page = 1;
                            });
                            selection.set(None);
                            verification.archive.set(None);
                        });
                    }>
                        <option value="">"全部"</option>
                        <option value="encrypted">"已加密"</option>
                        <option value="plain">"未加密"</option>
                    </select>
                    <label for="backup-archive-order">"归档大小排序"</label>
                    <select id="backup-archive-order" prop:value=move || match archive_query.with(|query| query.order) {
                        ArchiveOrder::Server => "",
                        ArchiveOrder::Smallest => "smallest",
                        ArchiveOrder::Largest => "largest",
                    } on:change=move |event| {
                        let order = match event_target_value(&event).as_str() {
                            "smallest" => ArchiveOrder::Smallest,
                            "largest" => ArchiveOrder::Largest,
                            _ => ArchiveOrder::Server,
                        };
                        batch(|| {
                            archive_query.update(|query| {
                                query.order = order;
                                query.page = 1;
                            });
                            selection.set(None);
                            verification.archive.set(None);
                        });
                    }>
                        <option value="">"服务端顺序"</option>
                        <option value="smallest">"从小到大"</option>
                        <option value="largest">"从大到小"</option>
                    </select>
                </div>
                {move || inventory.with(|inventory| {
                    let pending = archives.pending().get();
                    let fresh = !pending && inventory.error.is_none();
                    let stale = inventory.snapshot.is_some() && !fresh;
                    let message = if pending || (inventory.snapshot.is_none() && inventory.error.is_none()) {
                        Some("正在读取归档…")
                    } else {
                        inventory.error.as_ref().map(read_notice)
                    };
                    let content = inventory.snapshot.as_ref().map(|list| {
                        if list.backups.is_empty() {
                            let text = if stale { "上次读取时暂无本地归档。" } else { "暂无本地归档。" };
                            view! { <p class="list-empty" role="status">{text}</p> }.into_any()
                        } else {
                            archive_table(
                                list, archive_query, administrator && fresh && !manual_blocks_archives(), selection, preflight_running,
                                archives.pending(), verification,
                            ).into_any()
                        }
                    });
                    view! {
                        {message.map(|message| view! {
                            <p class="list-empty" role="status">
                                {message}{stale.then_some("当前显示上次成功读取的清单。")}
                            </p>
                        })}
                        {content}
                    }
                })}
            </section>
            {move || selection.with(|selection| selection.as_ref().map(preflight_panel))}
            {move || verification.archive.get().map(|archive| view! {
                <VerificationPanel archive verification refresh_archives=archives/>
            })}
        </section>
    }
}

fn status_details(status: &BackupStatus, manual_running: bool) -> impl IntoView + use<> {
    let enabled = if status.enabled {
        "已启用"
    } else {
        "已停用"
    };
    let schedule = status
        .schedule
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("未配置")
        .to_owned();
    let running = if status.running || manual_running {
        "备份进行中"
    } else {
        "空闲"
    };
    let next = match status.deadline() {
        BackupDeadline::Armed(at) => {
            let text = at.clone();
            let datetime = text.clone();
            view! { <time datetime=datetime>{text}</time> }.into_any()
        }
        BackupDeadline::Disabled => "计划已停用".into_any(),
        BackupDeadline::Unarmed => "尚未排定".into_any(),
        BackupDeadline::Unavailable => "时间不可用".into_any(),
    };
    let last = status
        .last_run
        .as_ref()
        .map_or_else(|| "暂无记录".into(), BackupRun::summary);
    let recent = (!status.recent_runs.is_empty()).then(|| {
        let runs = status
            .recent_run_summaries()
            .map(|run| view! { <li>{run}</li> })
            .collect_view();
        view! {
            <details>
                <summary>"最近备份运行记录"</summary>
                <ol>{runs}</ol>
            </details>
        }
    });
    view! {
        <dl class="metrics">
            <div><dt>"生效的备份计划"</dt><dd>{enabled}</dd></div>
            <div><dt>"运行状态"</dt><dd>{running}</dd></div>
            <div><dt>"Cron 表达式（UTC）"</dt><dd><code>{schedule}</code></dd></div>
            <div><dt>"下次计划运行（读取时，UTC）"</dt><dd>{next}</dd></div>
            <div><dt>"最近一次"</dt><dd>{last}</dd></div>
        </dl>
        {recent}
    }
}

#[component]
fn BackupPolicies(
    active_plan: Memo<Option<(bool, Option<String>)>>,
    administrator: bool,
) -> impl IntoView {
    let settings = Action::new_local(|_: &()| api::get::<SavedBackupSettings>(SETTINGS_PATH));
    let preview = Action::new_local(|_: &()| async {
        api::get::<RetentionPreview>(RETENTION_PREVIEW_PATH)
            .await?
            .validate()
            .map(Arc::new)
    });
    let proposed = Action::new_local(|policy: &RetentionPolicy| {
        let policy = *policy;
        async move {
            api::post::<RetentionPreview>(RETENTION_PREVIEW_PATH, &policy)
                .await?
                .validate_policy(policy)
                .map(Arc::new)
        }
    });
    let active_query = RwSignal::new(RetentionQuery::default());
    let proposed_query = RwSignal::new(RetentionQuery::default());
    let settings_busy = move || settings.pending().get();
    let preview_busy = move || preview.pending().get();
    let proposed_busy = move || proposed.pending().get();
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="backup-saved-heading"
            aria-busy=move || if settings_busy() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="backup-saved-heading">"已保存设置（下次启动读取）"</h2>
                <button class="quiet" type="button"
                    disabled=move || settings_busy() || proposed_busy() on:click=move |_| {
                    if !settings.pending().get_untracked() && !proposed.pending().get_untracked() {
                        proposed.value().set(None);
                        settings.dispatch(());
                    }
                }>"读取已保存设置"</button>
            </div>
            {move || {
                if settings_busy() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取已保存设置…"</p>
                    }.into_any();
                }
                settings.value().with(|result| match result {
                    None => ().into_any(),
                    Some(Err(error)) => {
                        let message = match error {
                            Error::Http(404) => "此实例没有可读取的已保存备份设置。",
                            Error::Http(409) => "备份设置读取繁忙，请稍后重试。",
                            other => read_notice(other),
                        };
                        view! { <p class="list-empty" role="status">{message}</p> }.into_any()
                    }
                    Some(Ok(saved)) => {
                        let enabled = if saved.enable { "已启用" } else { "已停用" };
                        let schedule = saved.schedule.clone();
                        let count = retention_value(saved.keep_count, "份");
                        let days = retention_value(saved.keep_days, "天");
                        let policy = saved.local_retention_policy().filter(|_| administrator);
                        let active_retention = if preview_busy() {
                            None
                        } else {
                            preview.value().with(|result| {
                                let preview = result.as_ref()?.as_ref().ok()?;
                                Some((preview.keep_count, preview.keep_days))
                            })
                        };
                        let changes = active_plan.with(|active| {
                            let plan = active.as_ref().map(|(enabled, schedule)| {
                                (*enabled, schedule.as_deref())
                            });
                            saved.differing_fields(plan, active_retention)
                                .into_iter()
                                .flatten()
                                .collect::<Vec<_>>()
                                .join("、")
                        });
                        view! {
                            <dl class="metrics">
                                <div><dt>"计划备份"</dt><dd>{enabled}</dd></div>
                                <div><dt>"Cron 表达式（UTC）"</dt><dd><code>{schedule}</code></dd></div>
                                <div><dt>"最多保留"</dt><dd>{count}</dd></div>
                                <div><dt>"保留时间"</dt><dd>{days}</dd></div>
                            </dl>
                            {(!changes.is_empty()).then(|| view! {
                                <p class="list-empty" role="status">
                                    {changes}"与当前生效设置不同，下次启动加载已保存值。"
                                </p>
                            })}
                            {policy.map(|policy| view! {
                                <div class="configuration-toolbar">
                                    <button class="quiet" type="button"
                                        disabled=move || proposed_busy() || preview_busy() || settings_busy()
                                        on:click=move |_| {
                                            if !proposed.pending().get_untracked()
                                                && !preview.pending().get_untracked()
                                                && !settings.pending().get_untracked()
                                            {
                                                proposed_query.set(RetentionQuery::default());
                                                proposed.dispatch(policy);
                                            }
                                        }>"按已保存策略预览清理候选"</button>
                                </div>
                                {move || {
                                    if proposed_busy() {
                                        return view! { <p class="list-empty" role="status">"正在按已保存策略计算…"</p> }.into_any();
                                    }
                                    proposed.value().with(|result| match result {
                                        None => ().into_any(),
                                        Some(Ok(result)) => retention_details(
                                            Arc::clone(result), proposed_query, "已保存策略的清理候选", administrator
                                        ).into_any(),
                                        Some(Err(error)) => view! {
                                            <p class="list-empty" role="status">{retention_notice(error)}</p>
                                        }.into_any(),
                                    })
                                }}
                            })}
                        }.into_any()
                    }
                })
            }}
        </section>
        <section class="module-panel configuration-panel" aria-labelledby="backup-retention-heading"
            aria-busy=move || if preview_busy() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="backup-retention-heading">"生效的本地保留策略"</h2>
                <button class="quiet" type="button"
                    disabled=move || preview_busy() || proposed_busy() on:click=move |_| {
                    if !preview.pending().get_untracked() && !proposed.pending().get_untracked() {
                        active_query.set(RetentionQuery::default());
                        preview.dispatch(());
                    }
                }>"预览清理候选"</button>
            </div>
            {move || {
                if preview_busy() {
                    return view! { <p class="list-empty" role="status">"正在计算清理候选…"</p> }.into_any();
                }
                preview.value().with(|result| match result {
                    None => ().into_any(),
                    Some(Ok(result)) => retention_details(
                        Arc::clone(result), active_query, "生效策略的清理候选", administrator
                    ).into_any(),
                    Some(Err(error)) => view! {
                        <p class="list-empty" role="status">{retention_notice(error)}</p>
                    }.into_any(),
                })
            }}
        </section>
        {move || {
            if !administrator || settings_busy() || preview_busy() || proposed_busy() {
                return None;
            }
            preview.value().with(|active| {
                let active = active.as_ref()?.as_ref().ok()?;
                proposed.value().with(|saved| {
                    let saved = saved.as_ref()?.as_ref().ok()?;
                    Some(RetentionComparison::by_name(&active.candidates, &saved.candidates))
                })
            }).map(|comparison| view! {
                <section class="module-panel configuration-panel"
                    aria-labelledby="backup-retention-comparison-heading">
                    <h2 id="backup-retention-comparison-heading">"清理候选对照"</h2>
                    <p class="help">"按归档名称对照两次预览。归档可能在两次读取之间发生变化。"</p>
                    <dl class="metrics">
                        <div><dt>"仅在生效预览中"</dt><dd>{comparison.active_only}" 项"</dd></div>
                        <div><dt>"仅在已保存预览中"</dt><dd>{comparison.saved_only}" 项"</dd></div>
                        <div><dt>"两份预览共有"</dt><dd>{comparison.common}" 项"</dd></div>
                    </dl>
                </section>
            })
        }}
    }
}

fn archive_table(
    list: &BackupList,
    query: RwSignal<ArchiveQuery>,
    administrator: bool,
    selection: RwSignal<Option<ArchivePreflight>>,
    preflight_running: RwSignal<bool>,
    archives_pending: Memo<bool>,
    verification: VerificationState,
) -> impl IntoView + use<> {
    let (mut entries, requested, order) =
        query.with(|query| (list.matching(query), query.page, query.order));
    if entries.is_empty() {
        return view! { <p class="list-empty" role="status">"暂无匹配的归档。"</p> }.into_any();
    }
    order.sort(&mut entries);
    let window = paginate(&entries, requested, DEFAULT_PAGE_SIZE);
    let current = window.number;
    let count = window.count;
    let page_status = format!("第 {current} / {count} 页，共 {} 项", entries.len());
    let download_base = (administrator && list.local_download_available)
        .then(local_download_base)
        .flatten();
    let can_download = download_base.is_some();
    let rows = window
        .rows
        .iter()
        .map(|entry| {
            let preflight_action = administrator.then(|| {
                preflight_path(entry).map(|path| {
                    let name = entry.name.clone();
                    let label = format!("预检归档 · {name}");
                    view! {
                        <button class="quiet" type="button" aria-label=label
                            disabled=move || preflight_running.get() || archives_pending.get()
                            on:click=move |_| {
                                if !preflight_running.get_untracked() && !archives_pending.get_untracked() {
                                    load_preflight(selection, preflight_running, name.clone(), path.clone());
                                }
                            }>"预检归档"</button>
                    }
                })
            }).flatten();
            let valid_revision = entry.archive_revision.as_deref().is_none_or(valid_archive_revision);
            let verify_action = (administrator && valid_revision).then(|| {
                verification_path(&entry.name).map(|path| {
                    let archive = ArchiveToVerify {
                        name: entry.name.clone(),
                        path,
                        size: entry.size,
                        revision: entry.archive_revision.clone(),
                    };
                    let label = format!("核验 SHA-256 · {}", archive.name);
                    view! {
                        <button class="quiet" type="button" aria-label=label
                            disabled=move || verification.running.get() || archives_pending.get()
                            on:click=move |_| {
                                if !verification.running.get_untracked() && !archives_pending.get_untracked() {
                                    verification.archive.set(Some(archive.clone()));
                                }
                            }>"核验 SHA-256"</button>
                    }
                })
            }).flatten();
            let download = entry
                .local_download_href(download_base.as_deref())
                .map(|href| local_download_link(href, &entry.name));
            view! {
                <tr>
                    <th scope="row">{entry.name.clone()}</th>
                    <td>{entry.created_at.clone()}</td>
                    <td>{entry.size}</td>
                    <td>{if entry.encrypted { "已加密" } else { "未加密" }}</td>
                    {administrator.then(|| view! { <td>{preflight_action}</td><td>{verify_action}</td> })}
                    {can_download.then(|| view! { <td>{download}</td> })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="configuration-table">
            <table aria-label="本地备份归档">
                <thead><tr>
                    <th scope="col">"归档名称"</th><th scope="col">"创建时间"</th>
                    <th scope="col">"大小（字节）"</th><th scope="col">"加密状态"</th>
                    {administrator.then(|| view! { <th scope="col">"恢复预检"</th><th scope="col">"完整性核验"</th> })}
                    {can_download.then(|| view! { <th scope="col">"下载"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <div class="list-pagination">
            <span role="status">{page_status}</span>
            <button class="quiet" type="button" disabled=current == 1
                on:click=move |_| batch(|| {
                    verification.archive.set(None);
                    query.update(|query| query.page = current.saturating_sub(1));
                })>"上一页"</button>
            <button class="quiet" type="button" disabled={current >= count}
                on:click=move |_| batch(|| {
                    verification.archive.set(None);
                    query.update(|query| query.page = current.saturating_add(1));
                })>"下一页"</button>
        </div>
    }
    .into_any()
}

fn retention_value(limit: u32, unit: &str) -> String {
    match limit {
        0 => "不限".to_owned(),
        value => format!("{value} {unit}"),
    }
}

fn retention_details(
    result: Arc<RetentionPreview>,
    query: RwSignal<RetentionQuery>,
    label: &'static str,
    administrator: bool,
) -> impl IntoView + use<> {
    let at = result.evaluated_at.clone();
    let keep_count = retention_value(result.keep_count, "份");
    let keep_days = retention_value(result.keep_days, "天");
    let candidate_bytes = result
        .candidate_bytes
        .map_or_else(|| "未知".into(), |bytes| format!("{bytes} 字节"));
    let total = result.candidates.len();
    let time_text = at.clone();
    view! {
        <section aria-label=label>
            <dl class="metrics">
                <div><dt>"最多保留"</dt><dd>{keep_count}</dd></div>
                <div><dt>"保留时间"</dt><dd>{keep_days}</dd></div>
                <div><dt>"评估时间"</dt><dd><time datetime=at>{time_text}</time></dd></div>
                <div><dt>"全部候选归档的总大小"</dt><dd>{candidate_bytes}</dd></div>
            </dl>
            {if total == 0 {
                view! { <p class="list-empty" role="status">"当前没有清理候选。"</p> }.into_any()
            } else {
                let download_base = administrator.then(local_download_base).flatten();
                view! {
                    <div class="configuration-toolbar">
                        <label>"候选归档名称"
                            <input type="search" maxlength="128"
                                prop:value=move || query.with(|query| query.name.clone())
                                on:input=move |event| {
                                    let name = event_target_value(&event).chars().take(128).collect();
                                    query.update(|query| {
                                        query.name = name;
                                        query.page = 1;
                                    });
                                }/>
                        </label>
                        <label>"候选归档加密状态"
                            <select prop:value=move || match query.with(|query| query.encrypted) {
                                Some(true) => "encrypted",
                                Some(false) => "plain",
                                None => "",
                            } on:change=move |event| {
                                let encrypted = match event_target_value(&event).as_str() {
                                    "encrypted" => Some(true),
                                    "plain" => Some(false),
                                    _ => None,
                                };
                                query.update(|query| {
                                    query.encrypted = encrypted;
                                    query.page = 1;
                                });
                            }>
                                <option value="">"全部"</option>
                                <option value="encrypted">"已加密"</option>
                                <option value="plain">"未加密"</option>
                            </select>
                        </label>
                    </div>
                    {move || retention_table(&result, query, label, download_base.as_deref())}
                }.into_any()
            }}
        </section>
    }
}

fn retention_table(
    result: &RetentionPreview,
    query: RwSignal<RetentionQuery>,
    label: &'static str,
    download_base: Option<&str>,
) -> impl IntoView + use<> {
    let (matches, requested) = query.with(|query| (result.matching(query), query.page));
    let total = result.candidates.len();
    if matches.is_empty() {
        return view! {
            <p class="list-empty" role="status">"没有匹配的清理候选（共 "{total}" 项）。"</p>
        }
        .into_any();
    }
    let window = paginate(&matches, requested, DEFAULT_PAGE_SIZE);
    let current = window.number;
    let pages = window.count;
    let summary = format!(
        "第 {current} / {pages} 页，匹配 {} / {total} 项",
        matches.len()
    );
    let can_download = download_base.is_some();
    let details = result.candidate_details.as_deref();
    let rows = window
        .rows
        .iter()
        .map(|&(index, name)| {
            let download = download_base
                .and_then(|base| local_download_href(base, name))
                .map(|href| local_download_link(href, name));
            let encryption = if name.ends_with(".zip.enc") {
                "已加密"
            } else {
                "未加密"
            };
            let reason = details
                .and_then(|details| details.get(index))
                .and_then(RetentionCandidateDetail::reason);
            view! {
                <tr>
                    <th scope="row">{name.clone()}</th>
                    <td>{encryption}</td>
                    {reason.map(|reason| view! { <td>{reason}</td> })}
                    {can_download.then(|| view! { <td>{download}</td> })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="configuration-table">
            <table aria-label=label>
                <thead><tr>
                    <th scope="col">"候选归档（最旧优先）"</th>
                    <th scope="col">"加密状态"</th>
                    {details.is_some().then(|| view! { <th scope="col">"清理原因"</th> })}
                    {can_download.then(|| view! { <th scope="col">"下载"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <div class="list-pagination">
            <span role="status">{summary}</span>
            <button class="quiet" type="button" disabled=current == 1
                on:click=move |_| query.update(|query| query.page = current.saturating_sub(1))>"上一页"</button>
            <button class="quiet" type="button" disabled={current >= pages}
                on:click=move |_| query.update(|query| query.page = current.saturating_add(1))>"下一页"</button>
        </div>
    }
    .into_any()
}

#[component]
fn VerificationPanel(
    archive: ArchiveToVerify,
    verification: VerificationState,
    refresh_archives: Action<(), ()>,
) -> impl IntoView {
    let verifying = verification.running;
    let digest = NodeRef::<html::Input>::new();
    let result = RwSignal::new(None::<Result<VerificationResult, &'static str>>);
    let needs_refresh = RwSignal::new(false);
    let active = StoredValue::new_local(None::<AbortController>);
    let selected_version = archive.revision.is_some();
    digest.on_load(|input| {
        let _ = input.focus();
    });
    let cancel = move || {
        if let Some(controller) = active.try_update_value(Option::take).flatten() {
            controller.abort();
            let _ = verifying.try_set(false);
        }
    };
    on_cleanup(cancel);

    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        if verifying.get_untracked() || needs_refresh.get_untracked() {
            return;
        }
        let Some(input) = digest.get_untracked() else {
            return;
        };
        let sha256 = input.value();
        if !valid_sha256(&sha256) {
            return;
        }
        let Ok(controller) = AbortController::new() else {
            result.set(Some(Err("此浏览器无法启动可取消的核验请求。")));
            return;
        };
        let signal = controller.signal();
        batch(|| {
            active.set_value(Some(controller));
            verifying.set(true);
            result.set(None);
        });
        let path = archive.path.clone();
        let request = VerificationRequest {
            sha256,
            expected_bytes: archive.size,
            expected_revision: archive.revision.clone(),
        };
        spawn_local(async move {
            let response =
                api::post_with_signal::<VerificationResult>(&path, &request, signal.clone())
                    .await
                    .and_then(|receipt| {
                        receipt
                            .validate(request.expected_bytes, request.expected_revision.as_deref())
                    });
            if signal.aborted() || active.try_update_value(Option::take).flatten().is_none() {
                return;
            }
            batch(|| {
                let _ = needs_refresh.try_set(matches!(&response, Err(Error::Http(409))));
                let _ = result.try_set(Some(response.map_err(|error| verification_notice(&error))));
                let _ = verifying.try_set(false);
            });
        });
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="backup-verification-heading">
            <h2 id="backup-verification-heading">"SHA-256 核验 · "{archive.name}</h2>
            <form class="configuration-toolbar" method="post" on:submit=submit>
                <label for="backup-expected-sha256">"预期 SHA-256（64 个十六进制字符）"</label>
                <input id="backup-expected-sha256" type="text" node_ref=digest required
                    pattern="[0-9A-Fa-f]{64}" autocomplete="off" spellcheck="false"
                    readonly=move || verifying.get() || needs_refresh.get()
                    on:input=move |_| result.set(None)/>
                <button type="submit" class="quiet"
                    disabled=move || verifying.get() || needs_refresh.get()>"开始核验"</button>
                {move || verifying.get().then(|| view! {
                    <button type="button" class="quiet" on:click=move |_| batch(|| {
                        cancel();
                        result.set(Some(Err("已取消核验。")));
                    })>"取消核验"</button>
                })}
                <button type="button" class="quiet" on:click=move |_| {
                    verification.archive.set(None);
                }>"关闭核验"</button>
                {move || needs_refresh.get().then(|| view! {
                    <button type="button" class="quiet" on:click=move |_| batch(|| {
                        verification.archive.set(None);
                        refresh_archives.dispatch(());
                    })>"刷新归档列表"</button>
                })}
            </form>
            {move || {
                if verifying.get() {
                    return view! { <p class="help" role="status">"正在核验归档…"</p> }.into_any();
                }
                match result.get() {
                    Some(Ok(receipt)) => view! {
                        <p class="help" role="status">
                            {if receipt.matches { "SHA-256 匹配。" } else { "SHA-256 不匹配。" }}
                            {receipt.bytes.map(|bytes| format!(" 本次核验读取 {bytes} 字节。"))}
                            {match (selected_version, receipt.archive_revision.is_some()) {
                                (true, true) => Some(" 回执版本与所选归档一致。"),
                                (_, false) => Some(" 回执版本信息不可用。"),
                                (false, true) => None,
                            }}
                            {receipt.checked_at.map(|time| {
                                let datetime = time.clone();
                                view! { " 核验完成时间（UTC） " <time datetime=datetime>{time}</time> }
                            })}
                        </p>
                    }.into_any(),
                    Some(Err(message)) => view! { <p class="help" role="status">{message}</p> }.into_any(),
                    None => ().into_any(),
                }
            }}
        </section>
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UploadFormat {
    Zip,
    Encrypted,
}

fn upload_format(name: &str, size: f64) -> Option<UploadFormat> {
    if !(1.0..=MAX_PREFLIGHT_UPLOAD_BYTES as f64).contains(&size) || size.fract() != 0.0 {
        return None;
    }
    let (stem, extension) = name.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    if extension.eq_ignore_ascii_case("zip") {
        return Some(UploadFormat::Zip);
    }
    if extension.eq_ignore_ascii_case("enc")
        && stem.rsplit_once('.').is_some_and(|(stem, extension)| {
            !stem.is_empty() && extension.eq_ignore_ascii_case("zip")
        })
    {
        return Some(UploadFormat::Encrypted);
    }
    None
}

fn encrypted_backup_header(bytes: &[u8]) -> bool {
    bytes.starts_with(b"FGBK\x01") || bytes.starts_with(b"GATELYBK1")
}

async fn check_encrypted_header(file: &File) -> Result<(), &'static str> {
    let prefix = file
        .slice_with_f64_and_f64(0.0, 9.0)
        .map_err(|_| "无法读取归档。请重新选择文件。")?;
    let buffer = JsFuture::from(prefix.array_buffer())
        .await
        .map_err(|_| "无法读取归档。请重新选择文件。")?;
    encrypted_backup_header(&web_sys::js_sys::Uint8Array::new(&buffer).to_vec())
        .then_some(())
        .ok_or("请选择 FerrumGate 或 Gately 支持的加密备份。")
}

fn clear_password(input: NodeRef<html::Input>) {
    if let Some(input) = input.try_get_untracked().flatten() {
        input.set_value("");
    }
}

fn take_password(
    input: NodeRef<html::Input>,
    required: bool,
) -> Result<Option<api::BackupPassword>, &'static str> {
    if !required {
        return Ok(None);
    }
    let input = input
        .try_get_untracked()
        .flatten()
        .ok_or("请输入本次操作的归档解密口令。")?;
    let value = input.value();
    input.set_value("");
    if value.is_empty() {
        return Err("请输入本次操作的归档解密口令。");
    }
    api::BackupPassword::from_input(&value)
        .map(Some)
        .ok_or("解密口令超过 512 字节，或含请求头无法保留的空白或控制字符。")
}

fn upload_notice(error: &Error) -> &'static str {
    match error {
        Error::Connection => "未收到预检结果。重新选择文件后可再次确认上传。",
        Error::Http(404) => "此实例未提供上传归档预检。",
        Error::Http(408) => "接收归档超时。请重新选择文件后重试。",
        Error::Http(422) => "此归档需要口令。请以 .zip.enc 文件重新选择。",
        other => preflight_notice(other),
    }
}

fn upload_recheck_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(404 | 405) => "此实例未提供上传归档复验。",
        Error::Http(409) => "归档或当前配置已变化，或备份服务繁忙。请重新预检。",
        Error::Connection => "未收到复验结果。请重新预检。",
        other => upload_notice(other),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadOperation {
    Preflight,
    Recheck,
    Stage,
}

impl UploadOperation {
    fn progress(self) -> &'static str {
        match self {
            Self::Preflight => "正在上传并预检归档…",
            Self::Recheck => "正在上传并复验归档…",
            Self::Stage => "正在上传并暂存恢复候选…",
        }
    }

    fn cancel(self) -> &'static str {
        match self {
            Self::Preflight => "取消预检",
            Self::Recheck => "取消复验",
            Self::Stage => "取消暂存上传",
        }
    }
}

#[component]
fn UploadedPreflight(busy: RwSignal<bool>, generation: RwSignal<u64>) -> impl IntoView {
    let input = NodeRef::<html::Input>::new();
    let password_input = NodeRef::<html::Input>::new();
    let password_notice = RwSignal::new(None::<&'static str>);
    let selected = RwSignal::new_local(None::<File>);
    let active = StoredValue::new_local(None::<AbortController>);
    let result = RwSignal::new(None::<Result<UploadPreview, &'static str>>);
    let uploading = RwSignal::new(None::<UploadOperation>);
    let candidate = CandidateState::new();
    let staging_supported = RwSignal::new(true);
    let confirmed = RwSignal::new(false);
    let expiry = StoredValue::new(None::<TimeoutHandle>);
    let clear_confirmation = move || {
        if let Some(timer) = expiry.try_update_value(Option::take).flatten() {
            timer.clear();
        }
        let _ = confirmed.try_set(false);
    };
    Effect::new(move |_| {
        generation.track();
        clear_password(password_input);
        password_notice.set(None);
        clear_confirmation();
        candidate.clear(None);
        result.set(None);
    });
    on_cleanup(move || {
        clear_password(password_input);
        clear_confirmation();
        candidate.clear(None);
        if let Some(Some(controller)) = active.try_update_value(Option::take) {
            controller.abort();
        }
    });

    let select_file = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(input) = input.get_untracked() else {
            return;
        };
        let file = input
            .files()
            .filter(|files| files.length() == 1)
            .and_then(|files| files.get(0));
        batch(|| {
            clear_password(password_input);
            password_notice.set(None);
            clear_confirmation();
            candidate.clear(None);
            result.set(None);
            if file
                .as_ref()
                .is_some_and(|file| upload_format(&file.name(), file.size()).is_none())
            {
                selected.set(None);
                input.set_value("");
                result.set(Some(Err("请选择非空的 ZIP 或加密 ZIP.ENC，最大 64 MiB。")));
            } else {
                selected.set(file);
            }
        });
    };
    let get_password = move |encrypted: bool| match take_password(password_input, encrypted) {
        Ok(password) => {
            password_notice.set(None);
            Ok(password)
        }
        Err(error) => {
            password_notice.set(Some(error));
            Err(())
        }
    };

    let submit = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(file) = selected.get_untracked() else {
            return;
        };
        let encrypted = upload_format(&file.name(), file.size()) == Some(UploadFormat::Encrypted);
        let Ok(password) = get_password(encrypted) else {
            return;
        };
        clear_confirmation();
        candidate.clear(None);
        let Ok(controller) = AbortController::new() else {
            result.set(Some(Err("此浏览器无法开始归档预检。")));
            return;
        };
        let signal = controller.signal();
        active.set_value(Some(controller));
        batch(|| {
            busy.set(true);
            uploading.set(Some(UploadOperation::Preflight));
            result.set(None);
        });
        spawn_local(async move {
            let outcome = async {
                if encrypted {
                    check_encrypted_header(&file).await?;
                    if signal.aborted() {
                        return Err("已取消本次预检。");
                    }
                }
                let name = file.name();
                let upload = api::upload_backup_preflight::<UploadComparison>(
                    file,
                    signal.clone(),
                    password,
                )
                .await
                .map_err(|error| match error {
                    Error::Http(400) if encrypted => "无法解密或验证此备份。请检查文件与口令。",
                    other => upload_notice(&other),
                })?;
                let identity_query = upload.identity_query();
                Ok(UploadPreview {
                    name,
                    comparison: upload
                        .preview
                        .validate()
                        .map_err(|error| upload_notice(&error))?,
                    recheck_available: identity_query.is_some(),
                    identity_query,
                })
            }
            .await;
            let outcome = if signal.aborted() {
                Err("已取消本次预检。")
            } else {
                outcome
            };
            let _ = active.try_update_value(Option::take);
            batch(|| {
                let _ = result.try_set(Some(outcome));
                let _ = uploading.try_set(None);
                let _ = busy.try_set(false);
            });
        });
    };

    let recheck = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(query) = result.with_untracked(|state| {
            let preview = state.as_ref()?.as_ref().ok()?;
            preview.recheck_available.then_some(())?;
            preview.identity_query.clone()
        }) else {
            return;
        };
        let Some(file) = selected.get_untracked() else {
            return;
        };
        let encrypted = upload_format(&file.name(), file.size()) == Some(UploadFormat::Encrypted);
        let Ok(password) = get_password(encrypted) else {
            return;
        };
        let Ok(controller) = AbortController::new() else {
            result.set(Some(Err("此浏览器无法开始归档复验。")));
            return;
        };
        let signal = controller.signal();
        let path = format!("api/system/restore/preflight/recheck?{query}");
        active.set_value(Some(controller));
        batch(|| {
            busy.set(true);
            uploading.set(Some(UploadOperation::Recheck));
        });
        spawn_local(async move {
            let outcome = api::recheck_uploaded_backup(&path, file, signal.clone(), password).await;
            let _ = active.try_update_value(Option::take);
            batch(|| {
                if signal.aborted() {
                    let _ = result.try_set(Some(Err("已取消本次复验。请重新预检。")));
                } else if let Err(error) = outcome {
                    if encrypted && matches!(error, Error::Http(400 | 422)) {
                        let _ =
                            password_notice.try_set(Some("无法复验加密备份。请重新输入正确口令。"));
                    } else {
                        let _ = result.try_set(Some(Err(upload_recheck_notice(&error))));
                    }
                } else if result
                    .try_update(|state| {
                        if let Some(Ok(preview)) = state {
                            preview.recheck_available = false;
                        }
                    })
                    .is_some()
                    && let Ok(timer) = set_timeout_with_handle(
                        move || {
                            let _ = confirmed.try_set(false);
                        },
                        RECHECK_NOTICE_LIFETIME,
                    )
                {
                    expiry.set_value(Some(timer));
                    let _ = confirmed.try_set(true);
                }
                let _ = uploading.try_set(None);
                let _ = busy.try_set(false);
            });
        });
    };

    let stage = move |_| {
        if busy.get_untracked() || !staging_supported.get_untracked() {
            return;
        }
        let Some(query) =
            result.with_untracked(|state| state.as_ref()?.as_ref().ok()?.identity_query.clone())
        else {
            return;
        };
        let Some(file) = selected
            .get_untracked()
            .filter(|file| restore_candidate::eligible_size(file.size()))
        else {
            return;
        };
        let encrypted = upload_format(&file.name(), file.size()) == Some(UploadFormat::Encrypted);
        let Ok(password) = get_password(encrypted) else {
            return;
        };
        let (Some(requested_at), Ok(controller)) =
            (restore_candidate::monotonic_now(), AbortController::new())
        else {
            candidate.clear(Some("此浏览器无法开始候选暂存。"));
            return;
        };
        let signal = controller.signal();
        let path = format!("{}?{query}", restore_candidate::PATH);
        active.set_value(Some(controller));
        batch(|| {
            clear_confirmation();
            candidate.clear(None);
            busy.set(true);
            uploading.set(Some(UploadOperation::Stage));
        });
        spawn_local(async move {
            let outcome = api::stage_uploaded_backup(&path, file, signal.clone(), password).await;
            let _ = active.try_update_value(Option::take);
            batch(|| {
                if signal.aborted() {
                    candidate.clear(Some("已取消上传。请读取当前候选以核对暂存结果。"));
                    let _ = result.try_set(None);
                } else {
                    match outcome {
                        Ok(receipt) => {
                            candidate.show(
                                receipt,
                                Some(&query),
                                requested_at,
                                encrypted,
                                "已暂存恢复候选。",
                            );
                            let _ = result.try_set(None);
                        }
                        Err(Error::Http(400 | 422)) if encrypted => {
                            let _ = password_notice
                                .try_set(Some("无法暂存加密备份。请重新输入正确口令。"));
                        }
                        Err(error) => {
                            candidate.clear(Some(restore_candidate::stage_notice(&error)));
                            if matches!(error, Error::Http(404 | 405)) {
                                let _ = staging_supported.try_set(false);
                            } else {
                                let _ = result.try_set(None);
                            }
                        }
                    }
                }
                let _ = uploading.try_set(None);
                let _ = busy.try_set(false);
            });
        });
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="backup-upload-preflight-heading"
            aria-busy=move || busy.get().to_string()>
            <h2 id="backup-upload-preflight-heading">"上传归档预检"</h2>
            <p class="help" id="backup-upload-preflight-help">
                "确认后将 ZIP 或加密 ZIP.ENC（最大 64 MiB）发送至当前管理服务，查看归档与当前配置的差异。"
            </p>
            <div class="configuration-toolbar">
                <label for="backup-preflight-file">"备份 ZIP 或 ZIP.ENC"</label>
                <input id="backup-preflight-file" type="file" accept=".zip,.enc,application/zip"
                    aria-describedby="backup-upload-preflight-help"
                    node_ref=input disabled=move || busy.get() on:change=select_file/>
                <button class="quiet" type="button" disabled=move || busy.get() || selected.with(Option::is_none)
                    on:click=submit>"确认上传并预检"</button>
                {move || uploading.get().map(|operation| view! {
                    <button class="quiet" type="button" on:click=move |_| {
                        clear_password(password_input);
                        active.with_value(|controller| {
                            if let Some(controller) = controller { controller.abort(); }
                        });
                    }>{operation.cancel()}</button>
                })}
            </div>
            {move || selected.with(|selection| selection.as_ref().is_some_and(|file| {
                upload_format(&file.name(), file.size()) == Some(UploadFormat::Encrypted)
            })).then(|| view! {
                <div class="configuration-toolbar">
                    <label for="backup-upload-password">"归档解密口令"</label>
                    <input id="backup-upload-password" type="password" autocomplete="off"
                        node_ref=password_input disabled=move || busy.get()/>
                    <p class="help">"预检、复验和暂存均需重新输入口令。"</p>
                </div>
            })}
            {move || password_notice.get().map(|notice| view! { <p class="help" role="status">{notice}</p> })}
            {move || {
                if let Some(operation) = uploading.get() {
                    return view! { <p class="help" role="status">{operation.progress()}</p> }.into_any();
                }
                result.with(|result| match result {
                    None => ().into_any(),
                    Some(Ok(preview)) => view! {
                        <h3>"预检结果 · "{preview.name.clone()}</h3>
                        {preflight_details(&preview.comparison, "backup-upload-preflight-category")}
                        {preview.recheck_available.then(|| view! {
                            <p class="help">"复验将再次上传同一归档，核对预检时的归档内容和配置，并保留当前账号及令牌。"</p>
                            <button class="quiet" type="button" disabled=move || busy.get()
                                on:click=recheck>"确认重新上传并复验"</button>
                        })}
                        {(preview.identity_query.is_some()
                            && staging_supported.get()
                            && selected.with(|file| file.as_ref().is_some_and(|file| restore_candidate::eligible_size(file.size())))).then(|| view! {
                            <p class="help">"可再次上传同一归档，并暂存为内存恢复候选。暂存上限为 16 MiB。"</p>
                            <button class="quiet" type="button" disabled=move || busy.get() || candidate.has_candidate()
                                on:click=stage>"确认暂存恢复候选"</button>
                        })}
                        {move || confirmed.get().then(|| view! {
                            <p class="help" role="status">"本次复验通过，归档和配置在复验时一致。"</p>
                        })}
                    }.into_any(),
                    Some(Err(notice)) => view! { <p class="help" role="status">{*notice}</p> }.into_any(),
                })
            }}
        </section>
        <CandidatePanel state=candidate busy=busy generation=generation/>
    }
}

fn preflight_panel(selection: &ArchivePreflight) -> impl IntoView + use<> {
    let name = selection.name.clone();
    let pending = selection.result.is_none();
    let result = match &selection.result {
        None => view! { <p class="help" role="status">"正在比较归档与当前配置…"</p> }.into_any(),
        Some(Err(error)) => view! {
            <p class="help" role="status">{preflight_notice(error)}</p>
        }
        .into_any(),
        Some(Ok(preview)) => preflight_details(preview, "backup-preflight-category").into_any(),
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="backup-preflight-heading"
            aria-busy=if pending { "true" } else { "false" } aria-live="polite">
            <h2 id="backup-preflight-heading">"恢复预检 · "{name}</h2>
            {result}
        </section>
    }
}

fn preflight_details(
    preview: &RestorePreflight,
    category_id: &'static str,
) -> impl IntoView + use<> {
    let entry_count = preview.entry_count;
    let has_account = if preview.has_account { "有" } else { "无" };
    let groups = preview
        .changes
        .groups()
        .into_iter()
        .map(|(change, entries)| {
            let count = entries.len();
            view! {
                <div>
                    <dt>{change.label()}</dt>
                    <dd>{count}" 项"</dd>
                </div>
            }
        })
        .collect_view();
    let changes = preview.changes.clone();
    view! {
        <dl class="metrics">
            <div><dt>"归档配置条目"</dt><dd>{entry_count}</dd></div>
            <div><dt>"归档含账户配置"</dt><dd>{has_account}</dd></div>
            {groups}
        </dl>
        <PreflightEntries changes category_id/>
    }
}

#[component]
fn PreflightEntries(changes: RestoreChanges, category_id: &'static str) -> impl IntoView {
    let changes = StoredValue::new(changes);
    let category = RwSignal::new(None::<PreflightChange>);
    let page = RwSignal::new(1_usize);
    view! {
        <div class="configuration-toolbar">
            <label for=category_id>"预检分类"</label>
            <select id=category_id
                prop:value=move || category.get().map_or("", PreflightChange::tag)
                on:change=move |event| {
                    let value = event_target_value(&event);
                    batch(|| {
                        category.set(PreflightChange::ALL.into_iter().find(|change| change.tag() == value));
                        page.set(1);
                    });
                }>
                <option value="">"全部"</option>
                {PreflightChange::ALL.into_iter().map(|change| view! {
                    <option value=change.tag()>{change.label()}</option>
                }).collect_view()}
            </select>
        </div>
        {move || changes.with_value(|changes| {
            let entries = changes.entries(category.get()).collect::<Vec<_>>();
            if entries.is_empty() {
                return view! {
                    <p class="list-empty" role="status">"此分类暂无配置条目。"</p>
                }.into_any();
            }
            let window = paginate(&entries, page.get(), DEFAULT_PAGE_SIZE);
            let current = window.number;
            let count = window.count;
            let rows = window
                .rows
                .iter()
                .map(|(change, name)| view! {
                    <tr><th scope="row">{(*name).to_owned()}</th><td>{change.label()}</td></tr>
                })
                .collect_view();
            view! {
                <div class="configuration-table">
                    <table aria-label="恢复预检配置条目">
                        <thead><tr><th scope="col">"配置文件"</th><th scope="col">"预检结果"</th></tr></thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
                {(count > 1).then(|| view! {
                    <nav class="list-pagination" aria-label="恢复预检条目分页">
                        <span role="status">{format!("第 {current} / {count} 页")}</span>
                        <button class="quiet" type="button" disabled=current == 1
                            on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
                        <button class="quiet" type="button" disabled=current >= count
                            on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
                    </nav>
                })}
            }.into_any()
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_retention_candidates_by_distinct_exact_names() {
        let active = [
            "prefix-a.zip",
            "prefix-A.zip",
            "prefix-b.zip",
            "prefix-b.zip",
        ]
        .map(String::from);
        let saved = ["prefix-A.zip", "prefix-c.zip", "prefix-A.zip"].map(String::from);
        assert_eq!(
            RetentionComparison::by_name(&active, &saved),
            RetentionComparison {
                active_only: 2,
                saved_only: 1,
                common: 1
            }
        );
        assert_eq!(
            RetentionComparison::by_name(&[], &saved),
            RetentionComparison {
                active_only: 0,
                saved_only: 2,
                common: 0
            }
        );
    }

    #[test]
    fn upload_selection_accepts_only_bounded_plain_and_encrypted_names() {
        assert_eq!(upload_format("backup.zip", 1.0), Some(UploadFormat::Zip));
        assert_eq!(
            upload_format("备份.ZIP.EnC", MAX_PREFLIGHT_UPLOAD_BYTES as f64),
            Some(UploadFormat::Encrypted)
        );
        assert_eq!(upload_format("empty.zip", 0.0), None);
        assert_eq!(upload_format("backup.zip.enc.exe", 1024.0), None);
        assert_eq!(upload_format("backup.enc", 1024.0), None);
        assert_eq!(upload_format(".zip", 1024.0), None);
        assert_eq!(upload_format(".zip.enc", 1024.0), None);
        assert_eq!(upload_format("backup.zip", 1.5), None);
        assert_eq!(
            upload_format("backup.zip.enc", MAX_PREFLIGHT_UPLOAD_BYTES as f64 + 1.0),
            None
        );
        assert_eq!(upload_format("backup.zip", f64::NAN), None);
    }

    #[test]
    fn encrypted_upload_requires_a_supported_envelope_before_sending_the_password() {
        assert!(encrypted_backup_header(b"FGBK\x01\xff\0\0\0"));
        assert!(encrypted_backup_header(b"GATELYBK1"));
        assert!(!encrypted_backup_header(b"FGBK\x02"));
        assert!(!encrypted_backup_header(b"GATELYBK"));
        assert!(!encrypted_backup_header(b"PK\x03\x04"));
    }

    #[test]
    fn manual_creation_requires_active_local_capability_and_a_safe_manual_result() {
        use serde_json::json;

        let local_idle = |value| {
            serde_json::from_value::<BackupStatus>(value)
                .unwrap()
                .local_idle()
        };
        assert!(local_idle(
            json!({"enabled":false,"running":false,"target":"local"})
        ));
        assert!(!local_idle(
            json!({"enabled":true,"running":true,"target":"local"})
        ));
        assert!(!local_idle(
            json!({"enabled":true,"running":false,"target":"mount"})
        ));
        assert!(!local_idle(json!({"enabled":true,"running":false})));

        let mut response = json!({"ok":true,"trigger":"manual","pruned":2,
            "entry":{"name":"ferrumgate-backup-20261202-000000.zip.enc","encrypted":true,
            "target":"local","size":42,"createdAt":"2026-12-02T00:00:00Z","sha256":"ignored"}});
        let summary = |value| {
            serde_json::from_value::<ManualBackupResult>(value)
                .unwrap()
                .into_summary()
        };
        assert_eq!(
            summary(response.clone()).unwrap(),
            "已创建本地备份 ferrumgate-backup-20261202-000000.zip.enc，清理 2 份旧归档。"
        );
        response["trigger"] = json!("scheduled");
        assert!(matches!(summary(response.clone()), Err(Error::BadResponse)));
        response["trigger"] = json!("manual");
        response["entry"]["name"] = json!("/private/ferrumgate-backup-20261202-000000.zip.enc");
        assert!(matches!(summary(response), Err(Error::BadResponse)));
        assert_eq!(
            manual_backup_notice(&Error::Http(500)),
            "未能确认手动备份结果。请刷新备份并核对归档后再试。"
        );
    }

    #[test]
    fn retention_download_links_keep_candidates_inside_the_local_archive_route() {
        let base = "https://example.test/management/api/backup/local/";
        for name in [
            "ferrumgate-backup-20261201-000000.zip",
            "ferrumgate-backup-20261201-000001.zip.enc",
        ] {
            assert_eq!(
                local_download_href(base, name),
                Some(format!("{base}{name}"))
            );
        }
        for name in [
            "legacy.zip",
            "../ferrumgate-backup-20261201-000001.zip",
            "//example.test/ferrumgate-backup-20261201-000001.zip",
            "ferrumgate-backup-20261201-000001%2f.zip",
            "ferrumgate-backup-20261201-000001.zip?token=x",
            "ferrumgate-backup-20261201-000001.zip#other",
        ] {
            assert!(local_download_href(base, name).is_none(), "{name}");
        }
    }

    #[test]
    fn detects_only_changes_in_loaded_backup_policy_snapshots() {
        let saved = SavedBackupSettings {
            enable: true,
            schedule: "9 3 * * *".into(),
            keep_count: 4,
            keep_days: 14,
            target: None,
        };
        assert_eq!(saved.differing_fields(None, None), [None; 4]);
        assert_eq!(
            saved.differing_fields(Some((false, None)), None),
            [Some("启停状态"), None, None, None]
        );
        assert_eq!(
            saved.differing_fields(Some((true, Some(" 9 3 * * * "))), Some((4, 14))),
            [None; 4]
        );
        assert_eq!(
            saved.differing_fields(Some((false, Some("0 3 * * *"))), Some((7, 0))),
            [
                Some("启停状态"),
                Some("UTC 计划"),
                Some("保留份数"),
                Some("保留天数")
            ]
        );
    }

    #[test]
    fn saved_backup_settings_projects_schedule_and_retention() {
        let SavedBackupSettings {
            enable,
            schedule,
            keep_count,
            keep_days,
            ..
        } = serde_json::from_str(
            r#"{
                "enable":true,"schedule":"17 4 * * *","keepCount":3,"keepDays":0,
                "target":"mount","mountKey":"private-mount","remoteDir":"private-path",
                "password":"********"
            }"#,
        )
        .unwrap();
        assert!(enable);
        assert_eq!(schedule, "17 4 * * *");
        assert_eq!(retention_value(keep_count, "份"), "3 份");
        assert_eq!(retention_value(keep_days, "天"), "不限");
    }

    #[test]
    fn local_retention_proposal_uses_only_bounds_checked_keep_values() {
        let mut saved: SavedBackupSettings = serde_json::from_str(
            r#"{
                "enable":true,"schedule":"0 3 * * *","keepCount":365,"keepDays":3650,
                "target":"local","password":"********","mountKey":"private"
            }"#,
        )
        .unwrap();
        let policy = saved.local_retention_policy().unwrap();
        assert_eq!(
            serde_json::to_value(policy).unwrap(),
            serde_json::json!({"keepCount":365,"keepDays":3650})
        );
        let preview = |count| RetentionPreview {
            evaluated_at: "2026-12-01T00:00:00Z".into(),
            keep_count: count,
            keep_days: 3650,
            candidates: Vec::new(),
            candidate_bytes: None,
            candidate_details: None,
        };
        assert!(preview(365).validate_policy(policy).is_ok());
        assert!(matches!(
            preview(7).validate_policy(policy),
            Err(Error::BadResponse)
        ));
        saved.keep_days += 1;
        assert!(saved.local_retention_policy().is_none());
        saved.keep_days = 0;
        saved.keep_count = 0;
        assert!(saved.local_retention_policy().is_none());
        saved.keep_count = 365;
        saved.target = Some(BackupTarget::Other);
        assert!(saved.local_retention_policy().is_none());
        saved.target = None;
        assert!(saved.local_retention_policy().is_none());
    }

    #[test]
    fn backup_deadline_requires_an_enabled_status_and_a_valid_utc_timestamp() {
        let status = |enabled, next_run_at| {
            serde_json::from_value::<BackupStatus>(serde_json::json!({
                "enabled": enabled,
                "running": false,
                "nextRunAt": next_run_at
            }))
            .unwrap()
        };
        for valid in ["2026-12-02T12:34:56Z", "2028-02-29T12:34:56.1234+00:00"] {
            let snapshot = status(true, serde_json::json!(valid));
            assert!(
                matches!(snapshot.deadline(), BackupDeadline::Armed(timestamp) if timestamp == valid)
            );
            let disabled = status(false, serde_json::json!(valid));
            assert!(matches!(disabled.deadline(), BackupDeadline::Disabled));
        }
        let unarmed = status(true, serde_json::Value::Null);
        assert!(matches!(unarmed.deadline(), BackupDeadline::Unarmed));
        let legacy: BackupStatus =
            serde_json::from_str(r#"{"enabled":true,"running":false}"#).unwrap();
        assert!(matches!(legacy.deadline(), BackupDeadline::Unavailable));
        for invalid in [
            serde_json::json!("2026-02-29T01:00:00Z"),
            serde_json::json!("2026-12-02T00:00:00+01:00"),
            serde_json::json!(""),
            serde_json::json!(1764662400_u64),
        ] {
            assert!(matches!(
                status(true, invalid).deadline(),
                BackupDeadline::Unavailable
            ));
        }
    }

    #[test]
    fn backup_status_summarizes_run_without_details_from_archive_or_error() {
        let status: BackupStatus = serde_json::from_str(
            r#"{
                "enabled":true,"running":false,"schedule":"0 3 * * *","target":"local",
                "lastRun":{
                    "ok":true,"trigger":"scheduled","finishedAt":"2026-12-01T03:00:05Z",
                    "pruned":2,"entry":{"name":"archive-private-detail.zip"},
                    "error":"private-path"
                }
            }"#,
        )
        .unwrap();
        assert_eq!(status.schedule.as_deref(), Some("0 3 * * *"));
        assert_eq!(status.recent_run_summaries().count(), 0);
        let mut run = status.last_run.unwrap();
        assert_eq!(
            run.summary(),
            "定时 · 成功 · 2026-12-01T03:00:05Z · 清理 2 份"
        );
        run.ok = false;
        run.trigger = Some(BackupTrigger::Manual);
        assert_eq!(run.summary(), "手动 · 失败 · 2026-12-01T03:00:05Z");
    }

    #[test]
    fn backup_status_displays_bounded_completion_order_without_private_details() {
        let mut recent = vec![
            serde_json::json!({
                "ok": false, "trigger": "manual", "finishedAt": "2026-12-08T03:00:05Z",
                "entry": null, "error": "private-path"
            }),
            serde_json::json!({
                "ok": true, "trigger": "scheduled", "finishedAt": "2026-12-08T03:00:06Z",
                "pruned": 1, "entry": {"name": "private-archive.zip"}
            }),
        ];
        recent.resize(MAX_RECENT_RUNS + 1, recent[1].clone());
        let status: BackupStatus = serde_json::from_value(serde_json::json!({
            "enabled": true, "running": false, "recentRuns": recent
        }))
        .unwrap();
        let summaries: Vec<_> = status.recent_run_summaries().collect();
        assert_eq!(summaries.len(), MAX_RECENT_RUNS);
        assert_eq!(summaries[0], "手动 · 失败 · 2026-12-08T03:00:05Z");
        assert_eq!(
            summaries[1],
            "定时 · 成功 · 2026-12-08T03:00:06Z · 清理 1 份"
        );
    }

    #[test]
    fn retention_matches_name_and_encryption_in_snapshot_order() {
        let first = "ferrumgate-backup-20261101-000000.zip";
        let second = "ferrumgate-backup-20261102-000000.zip.enc";
        let third = "ferrumgate-backup-20261103-000000.zip";
        let legacy = "ferrumgate-backup-旧归档.zip.enc";
        let result = RetentionPreview {
            evaluated_at: "2026-12-01T00:00:00Z".into(),
            keep_count: 1,
            keep_days: 0,
            candidates: [legacy, first, second, third].map(String::from).to_vec(),
            candidate_bytes: Some(42),
            candidate_details: None,
        }
        .validate()
        .unwrap();
        let rows = |query: RetentionQuery| {
            result
                .matching(&query)
                .into_iter()
                .map(|(_, name)| name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            rows(RetentionQuery::default()),
            [legacy, first, second, third]
        );
        assert_eq!(
            rows(RetentionQuery {
                name: "  BACKUP-202611  ".into(),
                encrypted: Some(false),
                page: 1,
            }),
            [first, third],
        );
        assert_eq!(
            rows(RetentionQuery {
                encrypted: Some(true),
                ..RetentionQuery::default()
            }),
            [legacy, second],
        );
        assert!(
            rows(RetentionQuery {
                name: "旧归档".into(),
                encrypted: Some(false),
                page: 1,
            })
            .is_empty()
        );
        assert_eq!(result.candidate_bytes, Some(42));
    }

    #[test]
    fn retention_reason_details_require_exact_candidate_order_and_supported_flags() {
        let first = "ferrumgate-backup-20261101-000000.zip";
        let second = "ferrumgate-backup-20261102-000000.zip.enc";
        let third = "ferrumgate-backup-20261103-000000.zip";
        let mut payload = serde_json::json!({
            "evaluatedAt": "2026-12-01T00:00:00Z", "keepCount": 1, "keepDays": 10,
            "candidates": [first, second, third], "candidateBytes": 42,
        });
        let read = |payload: &serde_json::Value| {
            serde_json::from_value::<RetentionPreview>(payload.clone())
                .unwrap()
                .validate()
        };
        assert!(read(&payload).unwrap().candidate_details.is_none());
        let valid = serde_json::json!([
            {"name": first, "overCount": true, "overAge": true},
            {"name": second, "overCount": true, "overAge": false},
            {"name": third, "overCount": false, "overAge": true},
        ]);
        payload["candidateDetails"] = valid.clone();
        let preview = read(&payload).unwrap();
        let details = preview.candidate_details.as_deref().unwrap();
        assert_eq!(
            details
                .iter()
                .filter_map(RetentionCandidateDetail::reason)
                .collect::<Vec<_>>(),
            ["超过保留份数和天数", "超过保留份数", "超过保留天数"]
        );
        let encrypted_rows = preview.matching(&RetentionQuery {
            encrypted: Some(true),
            ..RetentionQuery::default()
        });
        assert_eq!(encrypted_rows, [(1, &preview.candidates[1])]);
        assert_eq!(details[encrypted_rows[0].0].reason(), Some("超过保留份数"));

        payload["candidateDetails"] = serde_json::json!([]);
        assert!(matches!(read(&payload), Err(Error::BadResponse)));
        payload["candidateDetails"] = valid.clone();
        payload["candidateDetails"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(matches!(read(&payload), Err(Error::BadResponse)));
        payload["candidateDetails"] = valid;
        payload["candidateDetails"][1]["overCount"] = false.into();
        assert!(matches!(read(&payload), Err(Error::BadResponse)));
    }

    #[test]
    fn retention_candidates_require_bounded_local_archive_names() {
        let preview = |candidates| RetentionPreview {
            evaluated_at: "2026-12-01T00:00:00Z".into(),
            keep_count: 7,
            keep_days: 0,
            candidates,
            candidate_bytes: None,
            candidate_details: None,
        };
        assert!(
            preview(vec!["ferrumgate-backup-旧归档.zip.enc".into()])
                .validate()
                .is_ok()
        );
        for name in [
            "/backup/ferrumgate-backup-archive.zip",
            "ferrumgate-backup-folder/archive.zip",
            "ferrumgate-backup-archive\n.zip",
            "gately-backup-archive.zip",
        ] {
            assert!(matches!(
                preview(vec![name.into()]).validate(),
                Err(Error::BadResponse)
            ));
        }
        assert!(matches!(
            preview(vec![
                "ferrumgate-backup-archive.zip".into();
                MAX_RETENTION_CANDIDATES + 1
            ])
            .validate(),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn archives_accept_safe_names_without_using_private_metadata() {
        let mut list: BackupList = serde_json::from_str(
            r#"{"backups":[
                {"name":"归档.zip.enc","size":32,"createdAt":"2026-12-01T00:00:00Z","encrypted":true,"sha256":"discarded","target":"local"},
                {"name":"/private/archive.zip","size":32,"createdAt":"2026-12-01T00:00:00Z","encrypted":false},
                {"name":"sub\\archive.zip","size":32,"createdAt":"2026-12-01T00:00:00Z","encrypted":false}
            ]}"#,
        )
        .unwrap();
        assert!(!list.local_download_available);
        list.backups.retain(|entry| safe_archive_name(&entry.name));
        assert_eq!(list.backups.len(), 1);
        assert_eq!(list.backups[0].name, "归档.zip.enc");
        assert!(list.backups[0].encrypted);
        assert!(!safe_archive_name("x\ny.zip"));
    }

    #[test]
    fn archive_download_requires_local_list_entries_and_available_route() {
        let mut list: BackupList = serde_json::from_str(
            r#"{
                "localDownloadAvailable":true,
                "backups":[
                    {"name":"ferrumgate-backup-20261201-000000.zip","size":32,
                     "createdAt":"2026-12-01T00:00:00Z","encrypted":false,"target":"local"},
                    {"name":"ferrumgate-backup-20261201-000001.zip.enc","size":32,
                     "createdAt":"2026-12-01T00:00:01Z","encrypted":true,"target":"mount"},
                    {"name":"ferrumgate-backup-20261201-000002.zip","size":32,
                     "createdAt":"2026-12-01T00:00:02Z","encrypted":false}
                ]
            }"#,
        )
        .unwrap();
        let base = "https://example.test/prefix/api/backup/local/";
        assert!(list.local_download_available);
        assert_eq!(
            list.backups[0].local_download_href(Some(base)),
            Some(format!("{base}ferrumgate-backup-20261201-000000.zip"))
        );
        assert!(list.backups[0].local_download_href(None).is_none());
        assert!(list.backups[1].local_download_href(Some(base)).is_none());
        assert!(list.backups[2].local_download_href(Some(base)).is_none());

        let revision = "ab".repeat(32);
        list.backups[0].archive_revision = Some(revision.clone());
        assert_eq!(
            list.backups[0].local_download_href(Some(base)),
            Some(format!(
                "{base}ferrumgate-backup-20261201-000000.zip?expectedRevision={revision}"
            ))
        );
        list.backups[0].archive_revision = Some("has&query=delimiter".to_owned());
        assert!(list.backups[0].local_download_href(Some(base)).is_none());
    }

    #[test]
    fn archive_inventory_combines_name_and_encryption_and_clamps_after_refresh() {
        let list = |length| BackupList {
            backups: (0..length)
                .rev()
                .map(|index| BackupEntry {
                    name: format!("archive-{index:03}.zip"),
                    size: 32,
                    created_at: "2026-12-01T00:00:00Z".into(),
                    encrypted: index % 2 == 0,
                    target: Some(BackupTarget::Local),
                    archive_revision: None,
                })
                .collect(),
            local_download_available: true,
        };
        let mut inventory = ArchiveInventory::default();
        let query = ArchiveQuery {
            page: 2,
            encrypted: Some(true),
            name: " ARCHIVE- ".into(),
            order: ArchiveOrder::Largest,
        };
        let size = DEFAULT_PAGE_SIZE * 4;
        assert_eq!(inventory.apply(Ok(list(size)), &query), 2);
        assert_eq!(inventory.apply(Err(Error::Http(503)), &query), 2);
        assert!(matches!(inventory.error, Some(Error::Http(503))));
        let saved = inventory.snapshot.as_ref().unwrap();
        let encrypted = saved.matching(&query);
        assert_eq!(encrypted.len(), size / 2);
        assert_eq!(
            encrypted.first().unwrap().name,
            format!("archive-{:03}.zip", size - 2)
        );
        assert_eq!(encrypted.last().unwrap().name, "archive-000.zip");
        let plain = ArchiveQuery {
            encrypted: Some(false),
            ..query.clone()
        };
        assert_eq!(saved.matching(&plain).len(), size / 2);
        let exact = ArchiveQuery {
            name: "ARCHIVE-000.ZIP".into(),
            ..query.clone()
        };
        assert_eq!(saved.matching(&exact).len(), 1);
        assert!(
            saved
                .matching(&ArchiveQuery {
                    encrypted: Some(false),
                    ..exact.clone()
                })
                .is_empty()
        );
        assert_eq!(inventory.apply(Ok(list(size)), &exact), 1);
        assert_eq!(inventory.apply(Ok(list(DEFAULT_PAGE_SIZE * 2)), &query), 1);
        assert!(inventory.error.is_none());
        for error in [
            Error::Http(401),
            Error::Http(403),
            Error::Http(404),
            Error::BadResponse,
        ] {
            assert_eq!(inventory.apply(Ok(list(size)), &query), 2);
            assert_eq!(inventory.apply(Err(error), &query), 1);
            assert!(inventory.snapshot.is_none());
        }
    }

    #[test]
    fn archive_size_order_is_numeric_and_preserves_ties() {
        let entries = [
            ("archive-first.zip", 10),
            ("archive-second.zip", 2),
            ("archive-third.zip", 10),
            ("archive-fourth.zip", u64::MAX),
            ("archive-fifth.zip", 0),
        ]
        .map(|(name, size)| BackupEntry {
            name: name.into(),
            size,
            created_at: "2026-12-02T00:00:00Z".into(),
            encrypted: false,
            target: Some(BackupTarget::Local),
            archive_revision: None,
        });
        let ordered_names = |order: ArchiveOrder| {
            let mut rows = entries.each_ref();
            order.sort(&mut rows);
            rows.map(|row| row.name.as_str())
        };
        assert_eq!(
            ordered_names(ArchiveOrder::Server),
            entries.each_ref().map(|row| row.name.as_str())
        );
        assert_eq!(
            ordered_names(ArchiveOrder::Smallest),
            [
                "archive-fifth.zip",
                "archive-second.zip",
                "archive-first.zip",
                "archive-third.zip",
                "archive-fourth.zip",
            ]
        );
        assert_eq!(
            ordered_names(ArchiveOrder::Largest),
            [
                "archive-fourth.zip",
                "archive-first.zip",
                "archive-third.zip",
                "archive-second.zip",
                "archive-fifth.zip",
            ]
        );
    }

    #[test]
    fn preflight_only_targets_listed_plain_archives_with_canonical_names() {
        let mut entry = BackupEntry {
            name: "ferrumgate-backup-20261201-000000.zip".into(),
            size: 32,
            created_at: "2026-12-01T00:00:00Z".into(),
            encrypted: false,
            target: Some(BackupTarget::Local),
            archive_revision: None,
        };
        assert_eq!(
            preflight_path(&entry).as_deref(),
            Some("api/backup/local/ferrumgate-backup-20261201-000000.zip/preflight")
        );
        entry.encrypted = true;
        assert!(preflight_path(&entry).is_none());
        entry.encrypted = false;
        for name in [
            "ferrumgate-backup-20261201-000000.zip.enc",
            "ferrumgate-backup-20261201-000000.zip?extra.zip",
            "ferrumgate-backup-20261201-00%2F0.zip",
            "ferrumgate-backup-20261201/000000.zip",
            "归档.zip",
        ] {
            entry.name = name.into();
            assert!(preflight_path(&entry).is_none(), "{name}");
        }
    }

    #[test]
    fn verification_accepts_both_local_archive_suffixes_as_safe_segments() {
        for name in [
            "ferrumgate-backup-20261201-000000.zip",
            "ferrumgate-backup-20261201-000000.zip.enc",
        ] {
            assert_eq!(
                verification_path(name).unwrap(),
                format!("api/backup/local/{name}/verify")
            );
        }
        for name in [
            "../ferrumgate-backup-20261201-000000.zip",
            "ferrumgate-backup-20261201-00000%2f.zip",
            "ferrumgate-backup-20261201-000000.zip#fragment",
            "ferrumgate-backup-20261201-000000.zip?query",
            "归档.zip",
        ] {
            assert!(verification_path(name).is_none(), "{name}");
        }
    }

    #[test]
    fn verification_requires_exactly_64_ascii_hex_digits() {
        assert!(valid_sha256(&"09aF".repeat(16)));
        assert!(!valid_sha256(&"a".repeat(63)));
        assert!(!valid_sha256(&"A".repeat(65)));
        assert!(!valid_sha256(&"z".repeat(64)));
        assert!(!valid_sha256(&"é".repeat(32)));
        assert!(!valid_sha256(&format!("{} ", "a".repeat(63))));
    }

    #[test]
    fn verification_receipt_displays_only_reported_size_and_valid_utc_time() {
        let legacy: VerificationResult = serde_json::from_str(r#"{"matches":true}"#).unwrap();
        assert!(legacy.matches);
        assert_eq!(legacy.bytes, None);
        assert_eq!(legacy.checked_at, None);
        assert!(legacy.validate(12, Some(&"a".repeat(64))).is_ok());

        let complete: VerificationResult = serde_json::from_str(
            r#"{"matches":false,"bytes":0,"checkedAt":"2026-12-03T04:05:06Z"}"#,
        )
        .unwrap();
        assert!(!complete.matches);
        assert_eq!(complete.bytes, Some(0));
        assert_eq!(complete.checked_at.as_deref(), Some("2026-12-03T04:05:06Z"));
        assert!(complete.clone().validate(0, None).is_ok());
        assert!(matches!(
            complete.validate(12, None),
            Err(Error::BadResponse)
        ));

        let revision = "b".repeat(64);
        let versioned = |archive_revision| {
            serde_json::from_value::<VerificationResult>(serde_json::json!({
                "matches": true, "bytes": 12, "archiveRevision": archive_revision,
            }))
            .unwrap()
        };
        assert!(
            versioned(revision.clone())
                .validate(12, Some(&revision))
                .is_ok()
        );
        assert!(versioned(revision.clone()).validate(12, None).is_ok());
        for invalid in ["a".repeat(64), "B".repeat(64), "b".repeat(63)] {
            assert!(matches!(
                versioned(invalid).validate(12, Some(&revision)),
                Err(Error::BadResponse)
            ));
        }

        assert_eq!(
            serde_json::to_value(VerificationRequest {
                sha256: "a".repeat(64),
                expected_bytes: 12,
                expected_revision: None,
            })
            .unwrap(),
            serde_json::json!({"sha256": "a".repeat(64), "expectedBytes": 12})
        );
        assert_eq!(
            serde_json::to_value(VerificationRequest {
                sha256: "a".repeat(64),
                expected_bytes: 12,
                expected_revision: Some("b".repeat(64)),
            })
            .unwrap(),
            serde_json::json!({
                "sha256": "a".repeat(64),
                "expectedBytes": 12,
                "expectedRevision": "b".repeat(64)
            })
        );

        let invalid: VerificationResult = serde_json::from_str(
            r#"{"matches":true,"bytes":12,"checkedAt":"2026-02-30T04:05:06Z"}"#,
        )
        .unwrap();
        assert_eq!(invalid.checked_at, None);
    }

    #[test]
    fn preflight_requires_bounded_classification_with_safe_configuration_names() {
        let response = r#"{"entryCount":4,"hasAccount":true,"changes":{
            "added":["new.json"],"replaced":["changed.json"],"unchanged":["same.json"],
            "preserved":["account.json"]},"extra":"ignored"}"#;
        let parse = |body: &str| serde_json::from_str::<RestorePreflight>(body).unwrap();
        let preview = parse(response).validate().unwrap();
        assert!(preview.has_account);
        assert_eq!(preview.changes.replaced, ["changed.json"]);

        for body in [
            response.replace("new.json", "../new.json"),
            response.replace("new.json", &format!("{}.json", "a".repeat(65))),
            response.replace("\"entryCount\":4", "\"entryCount\":257"),
            response.replace("\"entryCount\":4", "\"entryCount\":3"),
        ] {
            assert!(matches!(parse(&body).validate(), Err(Error::BadResponse)));
        }
    }

    #[test]
    fn uploaded_recheck_requires_both_preflight_identities_and_the_preserve_policy() {
        let archive = "a".repeat(64);
        let revision = "F".repeat(64);
        let mut response = serde_json::json!({
            "entryCount": 1,
            "hasAccount": true,
            "changes": {"added": [], "replaced": [], "unchanged": [], "preserved": ["account.json"]},
            "archiveSha256": archive,
            "configurationRevision": revision,
            "keepAccount": true,
        });
        let path = |response: &serde_json::Value| {
            let comparison: UploadComparison = serde_json::from_value(response.clone()).unwrap();
            comparison.identity_query()
        };
        assert_eq!(
            path(&response).unwrap(),
            format!("archiveSha256={archive}&configurationRevision={revision}&keepAccount=true")
        );

        response["configurationRevision"] =
            serde_json::json!(format!("{revision}&keepAccount=false"));
        assert!(path(&response).is_none());
        response["configurationRevision"] = serde_json::json!(revision);
        response["keepAccount"] = serde_json::json!(false);
        assert!(path(&response).is_none());
        response["keepAccount"] = serde_json::json!(true);
        response.as_object_mut().unwrap().remove("archiveSha256");
        assert!(path(&response).is_none());
    }

    #[test]
    fn preflight_entries_filter_and_paginate_validated_groups_in_order() {
        let changes = RestoreChanges {
            added: (0..=DEFAULT_PAGE_SIZE)
                .map(|index| format!("added-{index:03}.json"))
                .collect(),
            replaced: vec!["changed.json".into()],
            unchanged: vec!["existing.json".into()],
            preserved: vec!["account.json".into()],
        };
        let preview = RestorePreflight {
            entry_count: DEFAULT_PAGE_SIZE + 4,
            has_account: true,
            changes,
        }
        .validate()
        .unwrap();
        let entries = preview.changes.entries(None).collect::<Vec<_>>();
        let first = paginate(&entries, 1, DEFAULT_PAGE_SIZE);
        assert_eq!(first.count, 2);
        assert_eq!(first.rows.len(), DEFAULT_PAGE_SIZE);
        assert_eq!(first.rows[0], (PreflightChange::Added, "added-000.json"));
        let second = paginate(&entries, 2, DEFAULT_PAGE_SIZE);
        assert_eq!(
            second.rows,
            [
                (PreflightChange::Added, "added-050.json"),
                (PreflightChange::Replaced, "changed.json"),
                (PreflightChange::Unchanged, "existing.json"),
                (PreflightChange::Preserved, "account.json"),
            ]
        );
        let replacements = preview
            .changes
            .entries(Some(PreflightChange::Replaced))
            .collect::<Vec<_>>();
        let filtered = paginate(&replacements, 2, DEFAULT_PAGE_SIZE);
        assert_eq!(filtered.number, 1);
        assert_eq!(filtered.rows, [(PreflightChange::Replaced, "changed.json")]);
    }
}
