use super::{
    MAX_RETENTION_COUNT, MAX_RETENTION_DAYS, RestorePreflight, RetentionPolicy, SETTINGS_PATH,
    SavedBackupSettings, UploadComparison, clear_password, preflight_details, retention_value,
    take_password,
};
use crate::api::{self, BackupRestoreField, Error};
use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use wasm_bindgen_futures::spawn_local;

pub(super) const PATH: &str = "api/system/restore/candidate";
const MAX_CANDIDATE_BYTES: f64 = 16.0 * 1024.0 * 1024.0;
const MAX_LEASE_SECONDS: u64 = 300;
const MAX_SCHEDULE_BYTES: usize = 128;
const EXPIRED: &str = "恢复候选已过期。请重新读取或预检。";

pub(super) fn eligible_size(size: f64) -> bool {
    (1.0..=MAX_CANDIDATE_BYTES).contains(&size) && size.fract() == 0.0
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Receipt {
    candidate_id: String,
    expires_in_seconds: u64,
    #[serde(flatten)]
    comparison: UploadComparison,
}

struct Candidate {
    binding: ApplyBinding,
    preview: RestorePreflight,
    expires_at: f64,
    requires_password: bool,
}

impl Receipt {
    fn validate(self, expected: Option<&str>, requested_at: f64) -> Result<Candidate, Error> {
        let (archive, revision) = self.comparison.identities().ok_or(Error::BadResponse)?;
        if !requested_at.is_finite()
            || !(1..=MAX_LEASE_SECONDS).contains(&self.expires_in_seconds)
            || !valid_id(&self.candidate_id)
            || expected.is_some_and(|expected| {
                self.comparison
                    .identity_query()
                    .is_none_or(|query| !query.eq_ignore_ascii_case(expected))
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(Candidate {
            binding: ApplyBinding {
                candidate_id: self.candidate_id,
                archive_sha256: archive.to_ascii_lowercase(),
                configuration_revision: revision.to_ascii_lowercase(),
            },
            preview: self.comparison.preview.validate()?,
            // The server rounds remaining seconds up. Start at request dispatch
            // and use the lower end of the reported interval.
            expires_at: requested_at + self.expires_in_seconds.saturating_sub(1) as f64 * 1_000.0,
            requires_password: false,
        })
    }
}

impl Candidate {
    fn has_existing_backup_config(&self) -> bool {
        self.preview
            .changes
            .replaced
            .iter()
            .chain(&self.preview.changes.unchanged)
            .any(|name| name == "backup.json")
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn monotonic_now() -> Option<f64> {
    Some(web_sys::window()?.performance()?.now())
}

fn remaining(expires_at: f64, now: Option<f64>) -> Option<Duration> {
    let remaining = expires_at - now?;
    (remaining.is_finite() && remaining > 0.0)
        .then(|| Duration::from_millis(remaining.ceil() as u64))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Selection<'a> {
    candidate_id: &'a str,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplyBinding {
    candidate_id: String,
    archive_sha256: String,
    configuration_revision: String,
}

enum CandidateApply {
    Idle,
    Review(ApplyBinding, PolicyReview),
    Readback(SavedPolicy),
}

#[derive(Clone, PartialEq, Eq)]
struct PolicyReview {
    current: SavedPolicy,
    archived: SavedPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyPreview {
    current: PreviewFields,
    archived: PreviewFields,
}

impl PolicyPreview {
    fn validate(self, field: BackupRestoreField) -> Result<PolicyReview, Error> {
        Ok(PolicyReview {
            current: self.current.validate(field)?,
            archived: self.archived.validate(field)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase", deny_unknown_fields)]
enum PreviewFields {
    ScheduleAndRetention {
        schedule: String,
        keep_count: u32,
        keep_days: u32,
    },
    Retention {
        keep_count: u32,
        keep_days: u32,
    },
    Schedule {
        schedule: String,
    },
}

impl PreviewFields {
    fn validate(self, field: BackupRestoreField) -> Result<SavedPolicy, Error> {
        match (self, field) {
            (
                Self::Retention {
                    keep_count,
                    keep_days,
                },
                BackupRestoreField::Retention,
            ) => Ok(SavedPolicy::Retention(preview_retention(
                keep_count, keep_days,
            )?)),
            (Self::Schedule { schedule }, BackupRestoreField::Schedule) => {
                Ok(SavedPolicy::Schedule(preview_schedule(schedule)?))
            }
            (
                Self::ScheduleAndRetention {
                    schedule,
                    keep_count,
                    keep_days,
                },
                BackupRestoreField::ScheduleAndRetention,
            ) => Ok(SavedPolicy::ScheduleAndRetention {
                schedule: preview_schedule(schedule)?,
                retention: preview_retention(keep_count, keep_days)?,
            }),
            _ => Err(Error::BadResponse),
        }
    }
}

fn preview_schedule(schedule: String) -> Result<String, Error> {
    if schedule.is_empty()
        || schedule.len() > MAX_SCHEDULE_BYTES
        || schedule.trim() != schedule
        || !schedule.chars().all(|character| {
            character.is_whitespace()
                || character.is_ascii_alphanumeric()
                || matches!(character, '@' | '*' | '-' | ',' | '/' | '+')
        })
    {
        return Err(Error::BadResponse);
    }
    Ok(schedule)
}

fn preview_retention(keep_count: u32, keep_days: u32) -> Result<RetentionPolicy, Error> {
    if !(1..=MAX_RETENTION_COUNT).contains(&keep_count) || keep_days > MAX_RETENTION_DAYS {
        return Err(Error::BadResponse);
    }
    Ok(RetentionPolicy {
        keep_count,
        keep_days,
    })
}

async fn preview_policy(
    field: BackupRestoreField,
    binding: &ApplyBinding,
    password: Option<&api::BackupPassword>,
) -> Result<PolicyReview, Error> {
    api::preview_backup_policy::<PolicyPreview>(field, binding, password)
        .await?
        .validate(field)
}

#[derive(Clone, PartialEq, Eq)]
enum SavedPolicy {
    Retention(RetentionPolicy),
    Schedule(String),
    ScheduleAndRetention {
        schedule: String,
        retention: RetentionPolicy,
    },
}

impl SavedPolicy {
    fn field(&self) -> BackupRestoreField {
        match self {
            Self::Retention(_) => BackupRestoreField::Retention,
            Self::Schedule(_) => BackupRestoreField::Schedule,
            Self::ScheduleAndRetention { .. } => BackupRestoreField::ScheduleAndRetention,
        }
    }

    fn from_settings(settings: SavedBackupSettings, field: BackupRestoreField) -> Option<Self> {
        let local_schedule = || {
            let schedule = settings.schedule.trim();
            (settings.target == Some(super::BackupTarget::Local) && !schedule.is_empty())
                .then(|| schedule.to_owned())
        };
        match field {
            BackupRestoreField::Retention => settings.local_retention_policy().map(Self::Retention),
            BackupRestoreField::Schedule => local_schedule().map(Self::Schedule),
            BackupRestoreField::ScheduleAndRetention => Some(Self::ScheduleAndRetention {
                retention: settings.local_retention_policy()?,
                schedule: local_schedule()?,
            }),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Retention(_) => "保留设置",
            Self::Schedule(_) => "UTC 调度",
            Self::ScheduleAndRetention { .. } => "UTC 调度和保留设置",
        }
    }

    fn display(&self) -> String {
        let retention_display = |retention: &RetentionPolicy| {
            format!(
                "{}、{}",
                retention_value(retention.keep_count, "份"),
                retention_value(retention.keep_days, "天")
            )
        };
        match self {
            Self::Retention(retention) => retention_display(retention),
            Self::Schedule(schedule) => schedule.clone(),
            Self::ScheduleAndRetention {
                schedule,
                retention,
            } => format!("{schedule}，保留 {}", retention_display(retention)),
        }
    }

    fn confirmation(&self) -> (&'static str, &'static str) {
        match self {
            Self::Retention(_) => (
                "确认恢复备份保留设置",
                "确认后将从所选候选恢复保留数量和天数，可能改变重启后的备份清理范围。可以从配置历史回滚。",
            ),
            Self::Schedule(_) => (
                "确认恢复备份调度",
                "确认后将从所选候选恢复 UTC 调度。重启后按当前备份启停状态加载。可以从配置历史回滚。",
            ),
            Self::ScheduleAndRetention { .. } => (
                "确认同时恢复备份调度与保留设置",
                "确认后将一次恢复 UTC 调度、保留数量及天数。重启后按当前备份启停状态加载，清理范围可能变化。可以从配置历史回滚。",
            ),
        }
    }
}

async fn saved_policy(field: BackupRestoreField) -> Result<SavedPolicy, Error> {
    let settings = api::get::<SavedBackupSettings>(SETTINGS_PATH).await?;
    SavedPolicy::from_settings(settings, field).ok_or(Error::BadResponse)
}

#[derive(Clone, Copy)]
pub(super) struct CandidateState {
    candidate: RwSignal<Option<Candidate>>,
    notice: RwSignal<Option<&'static str>>,
    timer: StoredValue<Option<TimeoutHandle>>,
    apply: RwSignal<CandidateApply>,
}

impl CandidateState {
    pub(super) fn new() -> Self {
        Self {
            candidate: RwSignal::new(None),
            notice: RwSignal::new(None),
            timer: StoredValue::new(None),
            apply: RwSignal::new(CandidateApply::Idle),
        }
    }

    pub(super) fn clear(self, notice: Option<&'static str>) {
        if let Some(timer) = self.timer.try_update_value(Option::take).flatten() {
            timer.clear();
        }
        batch(|| {
            let _ = self.candidate.try_set(None);
            let _ = self.notice.try_set(notice);
            let _ = self.apply.try_set(CandidateApply::Idle);
        });
    }

    pub(super) fn has_candidate(self) -> bool {
        self.candidate.with(Option::is_some)
    }

    fn selected_id(self) -> Option<String> {
        self.candidate
            .try_with_untracked(|state| {
                let candidate = state.as_ref()?;
                remaining(candidate.expires_at, monotonic_now())?;
                Some(candidate.binding.candidate_id.clone())
            })
            .flatten()
    }

    fn apply_selection(self) -> Option<(ApplyBinding, bool)> {
        self.candidate
            .try_with_untracked(|state| {
                let candidate = state.as_ref()?;
                remaining(candidate.expires_at, monotonic_now())?;
                candidate
                    .has_existing_backup_config()
                    .then(|| (candidate.binding.clone(), candidate.requires_password))
            })
            .flatten()
    }

    fn matches_apply(self, binding: &ApplyBinding) -> bool {
        self.apply_selection()
            .is_some_and(|(current, _)| &current == binding)
    }

    fn require_password(self) {
        let _ = self.candidate.try_update(|candidate| {
            if let Some(candidate) = candidate {
                candidate.requires_password = true;
            }
        });
    }

    pub(super) fn show(
        self,
        receipt: Receipt,
        expected: Option<&str>,
        requested_at: f64,
        requires_password: bool,
        notice: &'static str,
    ) {
        let requires_password = requires_password
            || self
                .candidate
                .try_with_untracked(|current| {
                    current.as_ref().is_some_and(|candidate| {
                        candidate.binding.candidate_id == receipt.candidate_id
                            && candidate.requires_password
                    })
                })
                .unwrap_or_default();
        self.clear(None);
        let Ok(mut candidate) = receipt.validate(expected, requested_at) else {
            let _ = self
                .notice
                .try_set(Some("无法核对恢复候选回执。请重新读取。"));
            return;
        };
        candidate.requires_password = requires_password;
        let Some(delay) = remaining(candidate.expires_at, monotonic_now()) else {
            let _ = self.notice.try_set(Some(EXPIRED));
            return;
        };
        let Ok(timer) = set_timeout_with_handle(move || self.clear(Some(EXPIRED)), delay) else {
            let _ = self
                .notice
                .try_set(Some("无法跟踪恢复候选期限。请重新读取。"));
            return;
        };
        if self.candidate.try_set(Some(candidate)).is_some() {
            timer.clear();
            return;
        }
        self.timer.set_value(Some(timer));
        let _ = self.notice.try_set(Some(notice));
    }
}

pub(super) fn stage_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(404 | 405) => "此实例未提供恢复候选暂存。",
        Error::Http(409) => "已有候选、服务繁忙或预检已变化。请读取候选或重新预检。",
        Error::Http(413) => "恢复候选最大为 16 MiB。",
        Error::Http(408) => "暂存上传超时。请重新预检。",
        Error::Connection | Error::BadResponse => "无法确认暂存结果。请读取当前候选。",
        other => other.notice(),
    }
}

#[derive(Clone, Copy)]
enum Operation {
    Inspect,
    Recheck,
    Discard,
}

fn candidate_notice(error: &Error, operation: Operation) -> &'static str {
    match (error, operation) {
        (Error::Http(404), Operation::Inspect) => "当前没有恢复候选，或此实例未提供候选接口。",
        (Error::Http(404), _) => "所选恢复候选已过期或已丢弃。请重新读取。",
        (Error::Http(405), _) => "此实例未提供恢复候选操作。",
        (Error::Http(409), _) => "当前配置已变化或服务繁忙。请重新读取候选。",
        (Error::Connection | Error::BadResponse, _) => "无法确认候选操作结果。请重新读取。",
        (other, _) => other.notice(),
    }
}

fn apply_result(
    outcome: Result<bool, Error>,
    previous: &SavedPolicy,
    archived: &SavedPolicy,
    actual: Option<&SavedPolicy>,
) -> &'static str {
    let matches_preview = actual == Some(archived);
    match outcome {
        Ok(true) if matches_preview && archived != previous => match previous {
            SavedPolicy::Retention(_) => "备份保留设置已恢复并回读。重启后生效，可从配置历史回滚。",
            SavedPolicy::Schedule(_) => "备份调度已恢复并回读。重启后生效，可从配置历史回滚。",
            SavedPolicy::ScheduleAndRetention { .. } => {
                "备份调度和保留设置已恢复并回读。重启后生效，可从配置历史回滚。"
            }
        },
        Ok(false) if matches_preview && archived == previous => match previous {
            SavedPolicy::Retention(_) => "归档保留设置与已保存值一致，候选已消费。",
            SavedPolicy::Schedule(_) => "归档调度与已保存值一致，候选已消费。",
            SavedPolicy::ScheduleAndRetention { .. } => {
                "归档调度和保留设置与已保存值一致，候选已消费。"
            }
        },
        Ok(_) => "服务已返回恢复回执，请重新读取备份设置核对实际保存值。",
        Err(Error::Http(404 | 405)) => "恢复接口不可用，或候选已过期。请重新读取候选。",
        Err(Error::Http(409 | 412)) => "候选、配置或事务状态已变化。请重新读取并复验候选。",
        Err(Error::Connection | Error::BadResponse) => {
            "无法确认恢复结果。请核对已保存设置及当前候选。"
        }
        Err(error) => error.notice(),
    }
}

fn preview_notice(error: &Error, provided_password: bool) -> &'static str {
    match error {
        Error::Http(404 | 405) => {
            "本次恢复预览不可用，或候选已过期。请重新读取候选并检查服务版本。"
        }
        Error::Http(409 | 412) => "候选、配置或事务状态已变化。请重新读取并复验候选。",
        Error::Http(422) => "此恢复候选需要解密。请输入口令后重新预览。",
        Error::Http(400) if provided_password => "无法核对加密归档或备份设置。请检查口令和候选。",
        Error::Http(400) => "归档或当前备份设置缺少本次恢复所需的有效字段。",
        Error::BadResponse => "无法核对恢复预览。请重新读取候选。",
        error => error.notice(),
    }
}

fn policy_comparison(current: &SavedPolicy, archived: &SavedPolicy) -> AnyView {
    let (label, schedule, retention) = match (current, archived) {
        (SavedPolicy::Retention(current), SavedPolicy::Retention(archived)) => {
            ("备份保留设置对照", None, Some((*current, *archived)))
        }
        (SavedPolicy::Schedule(current), SavedPolicy::Schedule(archived)) => (
            "备份调度对照",
            Some((current.clone(), archived.clone())),
            None,
        ),
        (
            SavedPolicy::ScheduleAndRetention {
                schedule: current_schedule,
                retention: current,
            },
            SavedPolicy::ScheduleAndRetention {
                schedule: archived_schedule,
                retention: archived,
            },
        ) => (
            "备份调度和保留设置对照",
            Some((current_schedule.clone(), archived_schedule.clone())),
            Some((*current, *archived)),
        ),
        _ => return ().into_any(),
    };
    view! {
        <table aria-label=label>
            <thead>
                <tr><th scope="col">"设置"</th><th scope="col">"当前保存值"</th><th scope="col">"归档目标值"</th></tr>
            </thead>
            <tbody>
                {schedule.map(|(current_schedule, archived_schedule)| view! {
                <tr><th scope="row">"UTC 调度"</th>
                    <td><code style="white-space: pre-wrap">{current_schedule}</code></td>
                    <td><code style="white-space: pre-wrap">{archived_schedule}</code></td>
                </tr>
                })}
                {retention.map(|(current, archived)| view! {
                <tr><th scope="row">"保留份数"</th>
                    <td>{retention_value(current.keep_count, "份")}</td>
                    <td>{retention_value(archived.keep_count, "份")}</td>
                </tr>
                <tr><th scope="row">"保留天数"</th>
                    <td>{retention_value(current.keep_days, "天")}</td>
                    <td>{retention_value(archived.keep_days, "天")}</td>
                </tr>
                })}
            </tbody>
        </table>
    }.into_any()
}

#[component]
pub(super) fn CandidatePanel(
    state: CandidateState,
    busy: RwSignal<bool>,
    generation: RwSignal<u64>,
) -> impl IntoView {
    let password_input = NodeRef::<html::Input>::new();
    Effect::new(move |_| {
        state.candidate.track();
        clear_password(password_input);
    });
    on_cleanup(move || clear_password(password_input));
    let start = move |operation| {
        if busy.get_untracked() {
            return;
        }
        let Some(requested_at) = monotonic_now() else {
            state.clear(Some("无法跟踪恢复候选期限。请重新读取。"));
            return;
        };
        let selected = match operation {
            Operation::Inspect => None,
            _ => match state.selected_id() {
                Some(id) => Some(id),
                None => {
                    state.clear(Some(EXPIRED));
                    return;
                }
            },
        };
        let password = if matches!(operation, Operation::Recheck) {
            let required = state.candidate.with_untracked(|candidate| {
                candidate
                    .as_ref()
                    .is_some_and(|candidate| candidate.requires_password)
            });
            match take_password(password_input, required) {
                Ok(password) => password,
                Err(error) => {
                    state.notice.set(Some(error));
                    return;
                }
            }
        } else {
            clear_password(password_input);
            None
        };
        let provided_password = password.is_some();
        busy.set(true);
        state.notice.set(None);
        state.apply.set(CandidateApply::Idle);
        spawn_local(async move {
            match selected {
                None => match api::get(PATH).await {
                    Ok(receipt) => {
                        state.show(receipt, None, requested_at, false, "已读取当前恢复候选。");
                    }
                    Err(error) => state.clear(Some(candidate_notice(&error, operation))),
                },
                Some(id) => {
                    let outcome = match operation {
                        Operation::Recheck => {
                            api::recheck_restore_candidate(
                                &Selection { candidate_id: &id },
                                password,
                            )
                            .await
                        }
                        Operation::Discard => {
                            api::discard_restore_candidate(&format!("{PATH}?candidateId={id}"))
                                .await
                        }
                        Operation::Inspect => unreachable!(),
                    };
                    if state.selected_id().as_deref() == Some(&id) {
                        match (outcome, operation) {
                            (Ok(()), Operation::Discard) => {
                                state.clear(Some("已丢弃恢复候选。"));
                            }
                            (Ok(()), _) => {
                                let _ = state
                                    .notice
                                    .try_set(Some("本次复验通过，归档和配置在复验时一致。"));
                            }
                            (Err(Error::Http(422)), Operation::Recheck) => {
                                state.require_password();
                                let _ = state
                                    .notice
                                    .try_set(Some("此恢复候选需要解密。请重新输入口令并复验。"));
                            }
                            (Err(Error::Http(400)), Operation::Recheck) if provided_password => {
                                let _ = state
                                    .notice
                                    .try_set(Some("无法复验加密备份。请重新输入正确口令。"));
                            }
                            (Err(error), _) => {
                                state.clear(Some(candidate_notice(&error, operation)))
                            }
                        }
                    }
                }
            }
            let _ = busy.try_set(false);
        });
    };
    let prepare_apply = move |field| {
        if busy.get_untracked() {
            return;
        }
        let Some((binding, required)) = state.apply_selection() else {
            return;
        };
        let password = match take_password(password_input, required) {
            Ok(password) => password,
            Err(error) => {
                state.notice.set(Some(error));
                return;
            }
        };
        let provided_password = password.is_some();
        let current_generation = generation.get_untracked();
        busy.set(true);
        state.apply.set(CandidateApply::Idle);
        state.notice.set(None);
        spawn_local(async move {
            let policy = preview_policy(field, &binding, password.as_ref()).await;
            if generation.try_get_untracked() == Some(current_generation)
                && state.matches_apply(&binding)
            {
                match policy {
                    Ok(policy) => {
                        let _ = state.apply.try_set(CandidateApply::Review(binding, policy));
                    }
                    Err(error) => {
                        if matches!(error, Error::Http(422)) {
                            state.require_password();
                        }
                        let _ = state
                            .notice
                            .try_set(Some(preview_notice(&error, provided_password)));
                    }
                }
            }
            let _ = busy.try_set(false);
        });
    };
    let apply = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some((binding, required)) = state.apply_selection() else {
            state.clear(Some(EXPIRED));
            return;
        };
        let Some(review) = state.apply.with_untracked(|apply| match apply {
            CandidateApply::Review(reviewed, policy) if reviewed == &binding => {
                Some(policy.clone())
            }
            _ => None,
        }) else {
            return;
        };
        let Some(requested_at) = monotonic_now() else {
            state.clear(Some(EXPIRED));
            return;
        };
        let password = match take_password(password_input, required) {
            Ok(password) => password,
            Err(error) => {
                state.notice.set(Some(error));
                return;
            }
        };
        let provided_password = password.is_some();
        let current_generation = generation.get_untracked();
        busy.set(true);
        state.apply.set(CandidateApply::Idle);
        state.notice.set(None);
        spawn_local(async move {
            let current = api::get::<Receipt>(PATH)
                .await
                .and_then(|receipt| receipt.validate(None, requested_at));
            let verified = current.is_ok_and(|candidate| {
                candidate.binding == binding
                    && candidate.has_existing_backup_config()
                    && remaining(candidate.expires_at, monotonic_now()).is_some()
            });
            if generation.try_get_untracked() != Some(current_generation)
                || !state.matches_apply(&binding)
            {
                let _ = busy.try_set(false);
                return;
            }
            if !verified {
                state.clear(Some("无法核对当前候选。请重新读取并确认。"));
                let _ = busy.try_set(false);
                return;
            }
            let field = review.current.field();
            let fresh_preview = preview_policy(field, &binding, password.as_ref()).await;
            if generation.try_get_untracked() != Some(current_generation)
                || !state.matches_apply(&binding)
            {
                let _ = busy.try_set(false);
                return;
            }
            let notice = match fresh_preview {
                Ok(fresh) if fresh == review => None,
                Ok(_) => Some("当前或归档设置已变化。请重新预览并确认。"),
                Err(error) => {
                    if matches!(error, Error::Http(422)) {
                        state.require_password();
                    }
                    Some(preview_notice(&error, provided_password))
                }
            };
            if let Some(notice) = notice {
                let _ = state.notice.try_set(Some(notice));
                let _ = busy.try_set(false);
                return;
            }
            let outcome = api::apply_restore_candidate(field, &binding, password).await;
            let actual = saved_policy(field).await.ok();
            if generation.try_get_untracked() == Some(current_generation) {
                match &outcome {
                    Err(Error::Http(422)) if state.matches_apply(&binding) => {
                        state.require_password();
                        let _ = state
                            .notice
                            .try_set(Some("此恢复候选需要解密。请重新确认恢复并输入口令。"));
                    }
                    Err(Error::Http(400)) if provided_password && state.matches_apply(&binding) => {
                        let _ = state.notice.try_set(Some(
                            "无法核对加密归档或备份设置。请检查口令和候选后重新确认。",
                        ));
                    }
                    _ => {
                        state.clear(Some(apply_result(
                            outcome,
                            &review.current,
                            &review.archived,
                            actual.as_ref(),
                        )));
                        if let Some(policy) = actual {
                            let _ = state.apply.try_set(CandidateApply::Readback(policy));
                        }
                    }
                }
            }
            let _ = busy.try_set(false);
        });
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="backup-candidate-heading">
            <h2 id="backup-candidate-heading">"内存恢复候选"</h2>
            <button type="button" class="quiet" disabled=move || busy.get()
                on:click=move |_| start(Operation::Inspect)>"读取当前恢复候选"</button>
            {move || state.notice.get().map(|notice| view! { <p class="help" role="status">{notice}</p> })}
            {move || state.candidate.with(|candidate| candidate.as_ref().map(|candidate| view! {
                {preflight_details(&candidate.preview, "backup-candidate-category")}
                <p class="help">"候选仅保留在进程内，最多五分钟，保留当前账号和令牌。"</p>
                {candidate.requires_password.then(|| view! {
                    <div class="configuration-toolbar">
                        <label for="backup-candidate-password">"候选解密口令"</label>
                        <input id="backup-candidate-password" type="password" autocomplete="off"
                            node_ref=password_input disabled=move || busy.get()/>
                    </div>
                })}
                <div class="configuration-toolbar">
                    <button type="button" class="quiet" disabled=move || busy.get()
                        on:click=move |_| start(Operation::Recheck)>"复验恢复候选"</button>
                    <button type="button" class="quiet" disabled=move || busy.get()
                        on:click=move |_| start(Operation::Discard)>"丢弃恢复候选"</button>
                    {candidate.has_existing_backup_config().then(|| view! {
                        <button type="button" class="quiet"
                            disabled=move || busy.get() || state.apply.with(|value| matches!(value, CandidateApply::Review(..)))
                            on:click=move |_| prepare_apply(BackupRestoreField::Retention)>"准备恢复备份保留设置"</button>
                        <button type="button" class="quiet"
                            disabled=move || busy.get() || state.apply.with(|value| matches!(value, CandidateApply::Review(..)))
                            on:click=move |_| prepare_apply(BackupRestoreField::Schedule)>"准备恢复备份调度"</button>
                        <button type="button" class="quiet"
                            disabled=move || busy.get() || state.apply.with(|value| matches!(value, CandidateApply::Review(..)))
                            on:click=move |_| prepare_apply(BackupRestoreField::ScheduleAndRetention)>"准备同时恢复调度与保留设置"</button>
                    })}
                </div>
            }))}
            {move || state.apply.with(|current| match current {
                CandidateApply::Idle => None,
                CandidateApply::Review(_, review) => {
                    let (confirm, description) = review.current.confirmation();
                    Some(view! {
                    <div class="configuration-panel" role="group" aria-label=confirm>
                        {policy_comparison(&review.current, &review.archived)}
                        <p>{description}</p>
                        {state.candidate.with(|candidate| candidate.as_ref().is_some_and(|item| item.requires_password)).then(|| view! {
                            <p class="help">"请重新输入本次恢复的归档解密口令。"</p>
                        })}
                        <button type="button" disabled=move || busy.get()
                            on:click=apply>{confirm}</button>
                        <button type="button" class="quiet" disabled=move || busy.get()
                            on:click=move |_| {
                                if !busy.get_untracked() {
                                    clear_password(password_input);
                                    state.apply.set(CandidateApply::Idle);
                                }
                            }>"取消恢复确认"</button>
                    </div>
                    }.into_any())
                },
                CandidateApply::Readback(policy) => Some(view! {
                    <p>"回读的已保存"{policy.label()}"为 "{policy.display()}"。"</p>
                }.into_any()),
            })}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn candidate_receipt_binds_original_upload_and_expires_conservatively() {
        let archive = "a".repeat(64);
        let revision = "b".repeat(64);
        let receipt = json!({
            "candidateId": "a".repeat(32), "expiresInSeconds": 300,
            "archiveSha256": archive, "configurationRevision": revision, "keepAccount": true,
            "entryCount": 1, "hasAccount": false,
            "changes": {"added": ["example.json"], "replaced": [], "unchanged": [], "preserved": []},
        });
        let bind =
            format!("archiveSha256={archive}&configurationRevision={revision}&keepAccount=true");
        let parse = |value, expected| {
            serde_json::from_value::<Receipt>(value)
                .unwrap()
                .validate(expected, 1_000.0)
        };
        let ready = parse(receipt.clone(), Some(&bind)).unwrap();
        assert_eq!(ready.expires_at, 300_000.0);
        assert_eq!(
            remaining(ready.expires_at, Some(299_999.0)),
            Some(Duration::from_millis(1))
        );
        assert_eq!(remaining(ready.expires_at, Some(300_000.0)), None);
        assert!(parse(receipt.clone(), Some("another upload")).is_err());
        for (key, value) in [
            ("candidateId", json!("A".repeat(32))),
            ("candidateId", json!("candidate&candidateId=other")),
            ("expiresInSeconds", json!(301)),
            ("expiresInSeconds", json!(0)),
            ("keepAccount", json!(false)),
            ("archiveSha256", json!("missing")),
        ] {
            let mut invalid = receipt.clone();
            invalid[key] = value;
            assert!(parse(invalid, None).is_err(), "{key}");
        }
    }

    #[test]
    fn candidate_upload_limit_is_distinct_from_preflight() {
        assert!(eligible_size(MAX_CANDIDATE_BYTES));
        assert!(!eligible_size(MAX_CANDIDATE_BYTES + 1.0));
        assert!(!eligible_size(0.0));
        assert!(!eligible_size(f64::NAN));
        assert!(!eligible_size(1.5));
    }

    #[test]
    fn retention_request_binds_existing_backup_config_and_full_identities() {
        let value = json!({
            "candidateId": "a".repeat(32), "expiresInSeconds": 300,
            "archiveSha256": "B".repeat(64), "configurationRevision": "C".repeat(64),
            "keepAccount": true, "entryCount": 1, "hasAccount": false,
            "changes": {"added": [], "replaced": ["backup.json"], "unchanged": [], "preserved": []},
        });
        let parse = |value| {
            serde_json::from_value::<Receipt>(value)
                .unwrap()
                .validate(None, 0.0)
                .unwrap()
        };
        let candidate = parse(value.clone());
        assert!(candidate.has_existing_backup_config());
        assert_eq!(
            serde_json::to_value(&candidate.binding).unwrap(),
            json!({
                "candidateId": "a".repeat(32),
                "archiveSha256": "b".repeat(64),
                "configurationRevision": "c".repeat(64),
            })
        );
        let mut new_file = value.clone();
        new_file["changes"]["added"] = json!(["backup.json"]);
        new_file["changes"]["replaced"] = json!([]);
        assert!(!parse(new_file).has_existing_backup_config());
        let mut new_revision = value;
        new_revision["configurationRevision"] = json!("d".repeat(64));
        assert!(parse(new_revision).binding != candidate.binding);
    }

    #[test]
    fn retention_result_requires_readback_consistent_with_the_receipt() {
        let old = SavedPolicy::Retention(RetentionPolicy {
            keep_count: 2,
            keep_days: 10,
        });
        let new = SavedPolicy::Retention(RetentionPolicy {
            keep_count: 4,
            keep_days: 10,
        });
        assert!(apply_result(Ok(true), &old, &new, Some(&new)).contains("已恢复并回读"));
        assert!(apply_result(Ok(false), &old, &old, Some(&old)).contains("候选已消费"));
        assert!(!apply_result(Ok(true), &old, &new, None).contains("已恢复并回读"));
        assert!(!apply_result(Ok(true), &old, &new, Some(&old)).contains("已恢复并回读"));
        assert!(!apply_result(Ok(false), &old, &new, Some(&new)).contains("一致"));
        assert!(apply_result(Err(Error::Http(409)), &old, &new, Some(&new)).contains("重新读取"));
    }

    #[test]
    fn schedule_selection_reads_only_the_saved_local_schedule() {
        let settings = |target, schedule| {
            serde_json::from_value::<SavedBackupSettings>(json!({
                "target": target, "enable": false, "schedule": schedule,
                "keepCount": 3, "keepDays": 0
            }))
            .unwrap()
        };
        let field = BackupRestoreField::Schedule;
        let policy = SavedPolicy::from_settings(settings("local", " 0 3 * * * "), field).unwrap();
        assert!(policy.field() == field);
        assert_eq!(policy.display(), "0 3 * * *");
        assert_eq!(policy.confirmation().0, "确认恢复备份调度");
        assert!(SavedPolicy::from_settings(settings("local", " "), field).is_none());
        assert!(SavedPolicy::from_settings(settings("remote", "0 3 * * *"), field).is_none());
    }

    #[test]
    fn schedule_receipt_requires_a_schedule_readback() {
        let old = SavedPolicy::Schedule("0 3 * * *".into());
        let new = SavedPolicy::Schedule("0 5 * * *".into());
        let retention = SavedPolicy::Retention(RetentionPolicy {
            keep_count: 3,
            keep_days: 0,
        });
        let unexpected = SavedPolicy::Schedule("0 7 * * *".into());
        assert!(apply_result(Ok(true), &old, &new, Some(&new)).contains("调度已恢复并回读"));
        assert!(apply_result(Ok(false), &old, &old, Some(&old)).contains("候选已消费"));
        assert!(!apply_result(Ok(true), &old, &new, Some(&unexpected)).contains("已恢复"));
        assert!(!apply_result(Ok(true), &old, &new, Some(&retention)).contains("已恢复"));
    }

    #[test]
    fn combined_selection_requires_all_saved_local_fields() {
        let settings = |target, schedule, count, days| {
            serde_json::from_value::<SavedBackupSettings>(json!({
                "target": target, "enable": false, "schedule": schedule,
                "keepCount": count, "keepDays": days
            }))
            .unwrap()
        };
        let field = BackupRestoreField::ScheduleAndRetention;
        let policy =
            SavedPolicy::from_settings(settings("local", " 0 3 * * * ", 3, 0), field).unwrap();
        assert!(policy.field() == field);
        assert_eq!(policy.display(), "0 3 * * *，保留 3 份、不限");
        assert_eq!(policy.confirmation().0, "确认同时恢复备份调度与保留设置");
        for invalid in [
            settings("remote", "0 3 * * *", 3, 0),
            settings("local", " ", 3, 0),
            settings("local", "0 3 * * *", 0, 0),
            settings("local", "0 3 * * *", 3, 3651),
        ] {
            assert!(SavedPolicy::from_settings(invalid, field).is_none());
        }
    }

    #[test]
    fn combined_receipt_checks_the_whole_policy_even_when_a_single_field_changes() {
        let policy = |schedule: &str, count, days| SavedPolicy::ScheduleAndRetention {
            schedule: schedule.into(),
            retention: RetentionPolicy {
                keep_count: count,
                keep_days: days,
            },
        };
        let old = policy("0 3 * * *", 3, 0);
        let archived = policy("0 4 * * *", 4, 7);
        assert!(apply_result(Ok(false), &old, &old, Some(&old)).contains("候选已消费"));
        assert!(apply_result(Ok(true), &old, &archived, Some(&archived)).contains("已恢复并回读"));
        assert!(!apply_result(Ok(true), &old, &archived, Some(&old)).contains("已恢复并回读"));
        assert!(!apply_result(Ok(false), &old, &archived, Some(&old)).contains("候选已消费"));
        for changed in [
            policy("0 4 * * *", 3, 0),
            policy("0 3 * * *", 4, 0),
            policy("0 3 * * *", 3, 7),
        ] {
            assert!(
                apply_result(Ok(true), &old, &changed, Some(&changed)).contains("已恢复并回读")
            );
            assert!(
                !apply_result(Ok(true), &old, &archived, Some(&changed)).contains("已恢复并回读")
            );
            assert!(
                !apply_result(Ok(false), &old, &changed, Some(&changed)).contains("候选已消费")
            );
        }
        let partial = SavedPolicy::Schedule("0 4 * * *".into());
        assert!(!apply_result(Ok(true), &old, &archived, Some(&partial)).contains("已恢复并回读"));
        assert!(!apply_result(Ok(true), &old, &archived, None).contains("已恢复并回读"));
    }

    #[test]
    fn combined_preview_requires_two_bounded_policies_and_fresh_agreement() {
        let parse = |value| {
            serde_json::from_value::<PolicyPreview>(value)
                .map_err(|_| Error::BadResponse)?
                .validate(BackupRestoreField::ScheduleAndRetention)
        };
        let fixture = json!({
            "current": {"schedule": "0 3 * * *", "keepCount": 3, "keepDays": 0},
            "archived": {"schedule": "@every 2h", "keepCount": 4, "keepDays": 3650},
        });
        let reviewed = parse(fixture.clone()).unwrap();
        assert_eq!(reviewed.current.display(), "0 3 * * *，保留 3 份、不限");
        assert_eq!(reviewed.archived.display(), "@every 2h，保留 4 份、3650 天");
        assert!(parse(fixture.clone()).unwrap() == reviewed);
        for side in ["current", "archived"] {
            let mut drifted = fixture.clone();
            drifted[side]["keepCount"] = json!(365);
            assert!(parse(drifted).unwrap() != reviewed);
            for (field, invalid) in [
                ("schedule", json!("")),
                ("schedule", json!(" 0 3 * * * ")),
                ("schedule", json!("a".repeat(129))),
                ("schedule", json!("0 3 * * *\u{0000}")),
                ("keepCount", json!(0)),
                ("keepCount", json!(366)),
                ("keepDays", json!(3651)),
                ("password", json!("unexpected")),
            ] {
                let mut response = fixture.clone();
                response[side][field] = invalid;
                assert!(parse(response).is_err(), "{side}.{field}");
            }
            let mut incomplete = fixture.clone();
            incomplete.as_object_mut().unwrap().remove(side);
            assert!(parse(incomplete).is_err(), "{side}");
        }
    }

    #[test]
    fn single_previews_require_exactly_the_selected_fields_on_both_sides() {
        let parse = |field, value| {
            serde_json::from_value::<PolicyPreview>(value)
                .map_err(|_| Error::BadResponse)?
                .validate(field)
        };
        let retention = BackupRestoreField::Retention;
        let schedule = BackupRestoreField::Schedule;
        let retention_reply = json!({
            "current": {"keepCount": 2, "keepDays": 0},
            "archived": {"keepCount": 5, "keepDays": 10},
        });
        let schedule_reply = json!({
            "current": {"schedule": "0 3 * * *"},
            "archived": {"schedule": "@every 1h"},
        });
        let retained = parse(retention, retention_reply.clone()).unwrap();
        let scheduled = parse(schedule, schedule_reply.clone()).unwrap();
        assert!(retained.current.field() == retention);
        assert_eq!(retained.archived.display(), "5 份、10 天");
        assert!(scheduled.current.field() == schedule);
        assert_eq!(scheduled.archived.display(), "@every 1h");
        assert!(parse(schedule, retention_reply.clone()).is_err());
        assert!(parse(retention, schedule_reply.clone()).is_err());
        for side in ["current", "archived"] {
            let mut mixed = retention_reply.clone();
            mixed[side] = schedule_reply[side].clone();
            assert!(parse(retention, mixed).is_err());

            for (field, value) in [
                ("keepCount", json!(0)),
                ("keepDays", json!(3651)),
                ("schedule", json!("0 3 * * *")),
                ("unexpected", json!("not part of this preview")),
            ] {
                let mut reply = retention_reply.clone();
                reply[side][field] = value;
                assert!(parse(retention, reply).is_err(), "{side}.{field}");
            }
            for (field, value) in [("schedule", json!(" ")), ("keepCount", json!(1))] {
                let mut reply = schedule_reply.clone();
                reply[side][field] = value;
                assert!(parse(schedule, reply).is_err(), "{side}.{field}");
            }
        }
    }
}
