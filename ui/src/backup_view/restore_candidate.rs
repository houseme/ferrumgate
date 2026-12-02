use super::{RestorePreflight, UploadComparison, clear_password, preflight_details, take_password};
use crate::api::{self, Error};
use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use wasm_bindgen_futures::spawn_local;

pub(super) const PATH: &str = "api/system/restore/candidate";
const MAX_CANDIDATE_BYTES: f64 = 16.0 * 1024.0 * 1024.0;
const MAX_LEASE_SECONDS: u64 = 300;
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
    id: String,
    preview: RestorePreflight,
    expires_at: f64,
    requires_password: bool,
}

impl Receipt {
    fn validate(self, expected: Option<&str>, requested_at: f64) -> Result<Candidate, Error> {
        let binding = self.comparison.identity_query().ok_or(Error::BadResponse)?;
        if !requested_at.is_finite()
            || !(1..=MAX_LEASE_SECONDS).contains(&self.expires_in_seconds)
            || !valid_id(&self.candidate_id)
            || expected.is_some_and(|expected| !binding.eq_ignore_ascii_case(expected))
        {
            return Err(Error::BadResponse);
        }
        Ok(Candidate {
            id: self.candidate_id,
            preview: self.comparison.preview.validate()?,
            // The server rounds remaining seconds up. Start at request dispatch
            // and use the lower end of the reported interval.
            expires_at: requested_at + self.expires_in_seconds.saturating_sub(1) as f64 * 1_000.0,
            requires_password: false,
        })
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

#[derive(Clone, Copy)]
pub(super) struct CandidateState {
    candidate: RwSignal<Option<Candidate>>,
    notice: RwSignal<Option<&'static str>>,
    timer: StoredValue<Option<TimeoutHandle>>,
}

impl CandidateState {
    pub(super) fn new() -> Self {
        Self {
            candidate: RwSignal::new(None),
            notice: RwSignal::new(None),
            timer: StoredValue::new(None),
        }
    }

    pub(super) fn clear(self, notice: Option<&'static str>) {
        if let Some(timer) = self.timer.try_update_value(Option::take).flatten() {
            timer.clear();
        }
        batch(|| {
            let _ = self.candidate.try_set(None);
            let _ = self.notice.try_set(notice);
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
                Some(candidate.id.clone())
            })
            .flatten()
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
                        candidate.id == receipt.candidate_id && candidate.requires_password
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

#[component]
pub(super) fn CandidatePanel(state: CandidateState, busy: RwSignal<bool>) -> impl IntoView {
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
                                let _ = state.candidate.try_update(|current| {
                                    if let Some(candidate) = current {
                                        candidate.requires_password = true;
                                    }
                                });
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
                </div>
            }))}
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
}
