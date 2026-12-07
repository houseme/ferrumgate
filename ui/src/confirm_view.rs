use std::{net::IpAddr, time::Duration};

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen::{JsCast, closure::Closure};
use wasm_bindgen_futures::spawn_local;
use web_sys::{MessageEvent, Url, WebSocket, Window};

use crate::api::{self, Error};

const CONFIRM_TIMEOUT_MS: i32 = 10_000;
const MAX_OFFER_SECONDS: u64 = 600;
const OFFER_EXPIRED: &str = "待确认候选的时限已到，请重新准备确认。";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Confirmation {
    active: bool,
    status: Phase,
    id: String,
    deadline: String,
    seconds_left: u64,
    modules: Vec<String>,
    rollback_origin: Option<String>,
    confirmation_origin: Option<String>,
}

impl Confirmation {
    fn direct_confirmation_origin(&self) -> Option<&str> {
        if self.active && self.status == Phase::Applying {
            self.confirmation_origin
                .as_deref()
                .filter(|origin| is_direct_origin(origin))
        } else {
            None
        }
    }

    fn rollback_version(&self) -> Option<&str> {
        if !self.active {
            return None;
        }
        let id = match self.status {
            Phase::WaitRestart => self.id.as_str(),
            Phase::Applying | Phase::Expired | Phase::RollingBack => {
                self.id.strip_prefix("active-")?
            }
            _ => return None,
        };
        ((16..=48).contains(&id.len())
            && id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(self.id.as_str())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Phase {
    None,
    WaitRestart,
    Hold,
    Applying,
    Expired,
    RollingBack,
    #[serde(other)]
    Unknown,
}

impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::None => "当前没有待确认的配置变更。",
            Self::WaitRestart => "配置变更等待重启。",
            Self::Hold => "配置变更暂缓生效。",
            Self::Applying => "配置变更正在等待确认。",
            Self::Expired => "确认时限已过。",
            Self::RollingBack => "正在回退配置变更。",
            Self::Unknown => "配置确认状态未知。",
        }
    }
}

#[derive(Deserialize)]
struct Rollback {
    result: RollbackResult,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum RollbackResult {
    None,
    RolledBack,
    RestartScheduled,
}

#[derive(Deserialize)]
struct Offer {
    #[serde(flatten)]
    confirmation: Confirmation,
    #[serde(rename = "confirmationProof")]
    proof: String,
}

impl Offer {
    fn presents_candidate(&self) -> bool {
        valid_proof(&self.proof)
            && displayable_deadline(&self.confirmation.deadline)
            && visible_modules(&self.confirmation).next().is_some()
    }
}

fn monotonic_now() -> Option<f64> {
    Some(web_sys::window()?.performance()?.now())
}

fn offer_expiry(requested_at: f64, seconds_left: u64) -> f64 {
    requested_at + seconds_left.min(MAX_OFFER_SECONDS) as f64 * 1_000.0
}

fn offer_remaining(expires_at: f64, now: Option<f64>) -> Option<Duration> {
    let remaining = expires_at - now?;
    (remaining.is_finite() && remaining > 0.0)
        .then(|| Duration::from_millis(remaining.ceil() as u64))
}

#[derive(Deserialize)]
struct ConfirmationReply {
    result: ConfirmationOutcome,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum ConfirmationOutcome {
    Confirmed,
    Applying,
    None,
    Expired,
    RolledBack,
    RollingBack,
    Hold,
    WaitRestart,
    Stale,
    #[serde(other)]
    Unknown,
}

impl ConfirmationOutcome {
    fn notice(self) -> &'static str {
        match self {
            Self::Confirmed => "已确认并保留此次配置变更。",
            Self::Applying => "服务端尚未接受此连接的确认。",
            Self::None => "该候选已不在待确认状态。",
            Self::Expired => "该候选已过确认时限。",
            Self::RolledBack => "该候选已回退。",
            Self::RollingBack => "该候选正在回退。",
            Self::Hold => "该候选暂缓生效。",
            Self::WaitRestart => "该候选仍在等待重启。",
            Self::Stale => "待确认候选已变化，请核对当前状态。",
            Self::Unknown => "无法判断确认结果，已请求重新读取配置确认状态。",
        }
    }
}

#[component]
pub fn ConfirmView() -> impl IntoView {
    let scheduled_rollback = RwSignal::new(None::<String>);
    let read = Action::new_local(move |_: &()| async move {
        let result = api::get::<Confirmation>("api/system/confirm").await;
        if matches!(&result, Err(Error::Http(401 | 403))) {
            let _ = scheduled_rollback.try_set(None);
        }
        result
    });
    let rollback = Action::new_local(move |id: &String| {
        let id = id.clone();
        async move {
            let result = api::post_if_match::<Rollback>("api/system/confirm/rollback", &id).await;
            match &result {
                Ok(Rollback {
                    result: RollbackResult::RestartScheduled,
                }) => {
                    let _ = scheduled_rollback.try_set(Some(id));
                }
                Err(Error::Http(401 | 403)) => {
                    let _ = scheduled_rollback.try_set(None);
                }
                _ => {}
            }
            result
        }
    });
    let armed = RwSignal::new(false);
    let active_busy = RwSignal::new(false);
    let active_notice = RwSignal::new(None);
    let busy = move || read.pending().get() || rollback.pending().get() || active_busy.get();
    let reread = Callback::new(move |()| {
        read.value().set(None);
        read.dispatch(());
    });
    read.dispatch(());

    view! {
        <section class="module-panel" aria-busy=move || if busy() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2>"配置确认"</h2>
                <button class="quiet" type="button" disabled=busy
                    on:click=move |_| {
                        if !read.pending().get_untracked() && !rollback.pending().get_untracked()
                            && !active_busy.get_untracked()
                        {
                            armed.set(false);
                            active_notice.set(None);
                            read.value().set(None);
                            rollback.value().set(None);
                            read.dispatch(());
                        }
                    }>"刷新确认状态"</button>
            </div>
            {move || active_notice.get().map(|notice| view! { <p class="help" role="status">{notice}</p> })}
            {move || {
                if read.pending().get() {
                    return view! { <p class="help" role="status">"正在读取配置确认状态…"</p> }.into_any();
                }
                if rollback.pending().get() {
                    return view! { <p class="help" role="status">"正在撤销配置变更…"</p> }.into_any();
                }
                if let Some(notice) = rollback.value().with(|value| value.as_ref().map(rollback_notice)) {
                    return view! { <p class="help" role="status">{notice}</p> }.into_any();
                }
                read.value().with(|value| match value.as_ref() {
                    None => view! {
                        <p class="help" role="status">"正在读取配置确认状态…"</p>
                    }.into_any(),
                    Some(Err(error)) => view! {
                        <p class="help" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(confirmation)) => {
                        let eligible_id = confirmation
                            .rollback_version()
                            .filter(|_| confirmation.rollback_origin.as_deref().is_some_and(is_direct_origin));
                        let scheduled_id = scheduled_rollback.get();
                        let review = scheduled_id.as_deref().map(|id| rollback_review(confirmation, eligible_id, id));
                        let rollback_id = eligible_id
                            .filter(|id| Some(*id) != scheduled_id.as_deref())
                            .map(str::to_owned);
                        let before_restart = confirmation.status == Phase::WaitRestart;
                        let rollback_label = if before_restart { "撤销待重启变更" } else { "回退并重启" };
                        let rollback_prompt = if before_restart {
                            "撤销这项待重启的变更将恢复此次保存前的设置。"
                        } else {
                            "服务将排空现有连接并重启，恢复此次保存前的设置。"
                        };
                        let active_origin = confirmation.direct_confirmation_origin().map(str::to_owned);
                        view! {
                            {confirmation_details(confirmation)}
                            {review.map(|notice| view! { <p id="confirm-rollback-review" class="help" role="status">{notice}</p> })}
                            {move || (!armed.get()).then(|| active_origin.clone()).flatten().map(|origin| view! {
                                <ActiveConfirmation origin busy=active_busy notice=active_notice reread/>
                            })}
                            {rollback_id.map(|id| view! {
                                {move || if armed.get() {
                                    let id = id.clone();
                                    view! {
                                        <p class="help">{rollback_prompt}</p>
                                        <div class="overview-heading">
                                            <button class="quiet" type="button"
                                                on:click=move |_| armed.set(false)>"取消"</button>
                                            <button type="button" on:click=move |_| {
                                                if armed.get_untracked()
                                                    && !read.pending().get_untracked()
                                                    && !rollback.pending().get_untracked()
                                                    && !active_busy.get_untracked()
                                                {
                                                    armed.set(false);
                                                    rollback.dispatch(id.clone());
                                                }
                                            }>"确认回退"</button>
                                        </div>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button class="quiet" type="button" disabled=busy
                                            on:click=move |_| {
                                                if !busy() {
                                                    armed.set(true);
                                                }
                                            }>{rollback_label}</button>
                                    }.into_any()
                                }}
                            })}
                        }.into_any()
                    }
                })
            }}
        </section>
    }
}

#[component]
fn ActiveConfirmation(
    origin: String,
    busy: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
    reread: Callback<()>,
) -> impl IntoView {
    let eligible_origin = StoredValue::new(origin);
    let offer = Action::new_local(move |_: &()| {
        let origin = eligible_origin.get_value();
        async move {
            let result = async {
                let requested_at = monotonic_now().ok_or(Error::BadResponse)?;
                let offer = api::get::<Offer>("api/system/confirm/offer").await?;
                if offer.confirmation.direct_confirmation_origin() == Some(origin.as_str())
                    && offer.presents_candidate()
                {
                    // Start with the server's whole-second budget and include
                    // request latency so the review never extends that budget.
                    let expires_at = offer_expiry(requested_at, offer.confirmation.seconds_left);
                    Ok((offer, expires_at))
                } else {
                    Err(Error::BadResponse)
                }
            }
            .await;
            let _ = busy.try_set(false);
            result
        }
    });
    let offer_version = offer.version();
    let expiry_timer = StoredValue::new(None::<TimeoutHandle>);
    let expire = move |version| {
        if offer_version.try_get_untracked() == Some(version)
            && offer
                .value()
                .try_update(|value| value.take_if(|result| result.is_ok()).is_some())
                == Some(true)
        {
            let _ = notice.try_set(Some(OFFER_EXPIRED));
        }
    };
    Effect::new(move |_| {
        if let Some(timer) = expiry_timer.try_update_value(Option::take).flatten() {
            timer.clear();
        }
        let Some(expires_at) = offer.value().with(|value| match value.as_ref() {
            Some(Ok((_, expires_at))) => Some(*expires_at),
            _ => None,
        }) else {
            return;
        };
        let version = offer_version.get_untracked();
        let clear = move || expire(version);
        if let Some(remaining) = offer_remaining(expires_at, monotonic_now())
            && let Ok(timer) = set_timeout_with_handle(clear, remaining)
        {
            expiry_timer.set_value(Some(timer));
        } else {
            queue_microtask(clear);
        }
    });
    let socket = StoredValue::new_local(None::<ConfirmationSocket>);
    let submitting = RwSignal::new(false);
    on_cleanup(move || {
        if let Some(timer) = expiry_timer.try_update_value(Option::take).flatten() {
            timer.clear();
        }
        drop(socket.try_update_value(Option::take));
    });

    let finish = move |outcome: ConfirmationOutcome| {
        notice.set(Some(outcome.notice()));
        submitting.set(false);
        busy.set(false);
        reread.run(());
    };
    let submit = move |selected: Offer| {
        let origin = eligible_origin.get_value();
        if selected.confirmation.direct_confirmation_origin() != Some(origin.as_str()) {
            finish(ConfirmationOutcome::Unknown);
            return;
        }
        busy.set(true);
        submitting.set(true);
        let complete = move |outcome| {
            // Detach and drop the handlers after the current JS callback returns.
            spawn_local(async move {
                if let Some(connection) = socket.try_update_value(Option::take).flatten() {
                    drop(connection);
                    finish(outcome);
                }
            });
        };
        if let Some(connection) = ConfirmationSocket::open(&origin, selected.proof, complete) {
            socket.set_value(Some(connection));
        } else {
            finish(ConfirmationOutcome::Unknown);
        }
    };

    view! {
        {move || {
            if submitting.get() {
                return view! { <p class="help" role="status">"正在确认此候选…"</p> }.into_any();
            }
            if offer.pending().get() {
                return view! { <p class="help" role="status">"正在读取待确认候选…"</p> }.into_any();
            }
            offer.value().with(|value| match value.as_ref() {
                Some(Ok((candidate, expires_at))) => {
                    let seen = offer_version.get_untracked();
                    let expires_at = *expires_at;
                    view! {
                        <div id="confirmation-offer" class="configuration-panel">
                            <h3>"待确认候选"</h3>
                            {confirmation_details(&candidate.confirmation)}
                            <div class="overview-heading">
                                <button class="quiet" type="button" on:click=move |_| {
                                    if busy.try_get_untracked() == Some(false)
                                        && offer_version.try_get_untracked() == Some(seen)
                                    {
                                        offer.value().set(None);
                                    }
                                }>"取消确认"</button>
                                <button type="button" on:click=move |_| {
                                    if busy.try_get_untracked() != Some(false)
                                        || offer_version.try_get_untracked() != Some(seen)
                                    {
                                        return;
                                    }
                                    // A background tab can delay the timeout callback.
                                    if offer_remaining(expires_at, monotonic_now()).is_none() {
                                        expire(seen);
                                        return;
                                    }
                                    if let Some(Ok((selected, _))) = offer.value().try_update(Option::take).flatten() {
                                        submit(selected);
                                    }
                                }>"确认保留此配置"</button>
                            </div>
                        </div>
                    }.into_any()
                }
                other => {
                    let error = other.and_then(|value| value.as_ref().err()).map(|error| match error {
                        Error::Http(409) => "待确认候选已变化，请刷新确认状态。",
                        _ => read_notice(error),
                    });
                    view! {
                        {error.map(|error| view! { <p class="help" role="status">{error}</p> })}
                        <button class="quiet" type="button" on:click=move |_| {
                            if busy.try_get_untracked() == Some(false)
                                && eligible_origin.try_with_value(|origin| is_direct_origin(origin))
                                    == Some(true)
                            {
                                notice.set(None);
                                busy.set(true);
                                offer.dispatch(());
                            }
                        }>"准备确认"</button>
                    }.into_any()
                }
            })
        }}
    }
}

struct ConfirmationSocket {
    socket: WebSocket,
    window: Window,
    timeout: i32,
    _open: Closure<dyn FnMut()>,
    _message: Closure<dyn FnMut(MessageEvent)>,
    _failure: Closure<dyn FnMut()>,
}

impl ConfirmationSocket {
    fn open(
        origin: &str,
        proof: String,
        complete: impl Fn(ConfirmationOutcome) + Copy + 'static,
    ) -> Option<Self> {
        let endpoint = socket_endpoint(origin)?;
        let window = web_sys::window()?;
        let socket = WebSocket::new(&endpoint).ok()?;
        let mut proof = Some(proof);
        let sender = socket.clone();
        let open = Closure::<dyn FnMut()>::own_aborting(move || {
            if let Some(proof) = proof.take()
                && sender.send_with_str(&format!("confirm:{proof}")).is_err()
            {
                complete(ConfirmationOutcome::Unknown);
            }
        });
        let message =
            Closure::<dyn FnMut(MessageEvent)>::own_aborting(move |event: MessageEvent| {
                let outcome = event
                    .data()
                    .as_string()
                    .filter(|value| value.len() <= 256)
                    .and_then(|value| serde_json::from_str::<ConfirmationReply>(&value).ok())
                    .map_or(ConfirmationOutcome::Unknown, |reply| reply.result);
                complete(outcome);
            });
        let failure = Closure::<dyn FnMut()>::own_aborting(move || {
            complete(ConfirmationOutcome::Unknown);
        });
        let failure_callback = failure.as_ref().unchecked_ref();
        let Ok(timeout) = window.set_timeout_with_callback_and_timeout_and_arguments_0(
            failure_callback,
            CONFIRM_TIMEOUT_MS,
        ) else {
            let _ = socket.close();
            return None;
        };
        socket.set_onopen(Some(open.as_ref().unchecked_ref()));
        socket.set_onmessage(Some(message.as_ref().unchecked_ref()));
        socket.set_onerror(Some(failure_callback));
        socket.set_onclose(Some(failure_callback));
        Some(Self {
            socket,
            window,
            timeout,
            _open: open,
            _message: message,
            _failure: failure,
        })
    }
}

impl Drop for ConfirmationSocket {
    fn drop(&mut self) {
        self.window.clear_timeout_with_handle(self.timeout);
        self.socket.set_onopen(None);
        self.socket.set_onmessage(None);
        self.socket.set_onerror(None);
        self.socket.set_onclose(None);
        let _ = self.socket.close();
    }
}

fn valid_proof(proof: &str) -> bool {
    proof.len() == 64
        && proof
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn socket_endpoint(origin: &str) -> Option<String> {
    if !is_direct_origin(origin) {
        return None;
    }
    let authority = origin.strip_prefix("http://")?;
    Some(format!(
        "ws://{authority}/api/system/confirm/connect-versioned"
    ))
}

pub(crate) fn is_direct_origin(expected: &str) -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Some(base) = window
        .document()
        .and_then(|document| document.base_uri().ok().flatten())
        .and_then(|base| Url::new(&base).ok())
    else {
        return false;
    };
    let hostname = base.hostname();
    let ip = hostname
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&hostname);
    base.protocol() == "http:"
        && base.pathname() == "/"
        && ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        && base.origin() == expected
        && window
            .location()
            .origin()
            .is_ok_and(|origin| origin == expected)
}

fn visible_modules(confirmation: &Confirmation) -> impl Iterator<Item = &'static str> + '_ {
    [
        ("ferrumgate", "全局设置"),
        ("portforward", "端口转发"),
        ("protoroute", "协议路由"),
        ("webservice", "Web 服务"),
    ]
    .into_iter()
    .filter_map(move |(id, label)| {
        confirmation
            .modules
            .iter()
            .any(|module| module == id)
            .then_some(label)
    })
}

fn displayable_deadline(deadline: &str) -> bool {
    (20..=48).contains(&deadline.len())
        && deadline.as_bytes()[10] == b'T'
        && deadline
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b"-T:.+Z".contains(&byte))
}

fn confirmation_details(confirmation: &Confirmation) -> impl IntoView + use<> {
    let phase = if confirmation.active == (confirmation.status != Phase::None) {
        confirmation.status
    } else {
        Phase::Unknown
    };
    let modules = visible_modules(confirmation).collect::<Vec<_>>().join("、");
    let timed = matches!(phase, Phase::Applying | Phase::Expired)
        && displayable_deadline(&confirmation.deadline);
    let deadline = confirmation.deadline.clone();
    let deadline_attribute = deadline.clone();
    let remaining = confirmation.seconds_left;
    view! {
        <p class="help" role="status">{phase.label()}</p>
        {(!matches!(phase, Phase::None | Phase::Unknown) && (!modules.is_empty() || timed)).then(|| view! {
            <dl class="metrics system-details">
                {(!modules.is_empty()).then(|| view! { <div><dt>"涉及配置"</dt><dd>{modules}</dd></div> })}
                {timed.then(|| view! {
                    <div><dt>"确认截止时间"</dt><dd><time datetime=deadline_attribute>{deadline}</time></dd></div>
                    <div><dt>"读取时剩余秒数"</dt><dd>{remaining}</dd></div>
                })}
            </dl>
        })}
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        _ => error.notice(),
    }
}

fn rollback_notice(result: &Result<Rollback, Error>) -> &'static str {
    match result {
        Ok(Rollback {
            result: RollbackResult::RolledBack,
        }) => "已撤销待重启的配置变更。",
        Ok(Rollback {
            result: RollbackResult::RestartScheduled,
        }) => "已安排重启以回退此次配置变更。重启后可刷新确认状态。",
        Ok(Rollback {
            result: RollbackResult::None,
        }) => "这项变更已不存在，请刷新确认状态。",
        Err(Error::Http(409)) => "当前变更无法撤销，请刷新确认状态。",
        Err(error) => read_notice(error),
    }
}

fn rollback_review(
    confirmation: &Confirmation,
    eligible_id: Option<&str>,
    scheduled_id: &str,
) -> &'static str {
    match eligible_id {
        Some(id) if id == scheduled_id && confirmation.status == Phase::RollingBack => {
            "本次回退仍在等待重启恢复。"
        }
        Some(id) if id == scheduled_id => "原候选仍处于待确认状态，请稍后刷新确认状态。",
        Some(_) => "当前有另一项待确认的配置变更，本页无法核实上一次回退是否完成。",
        None if !confirmation.active && confirmation.status == Phase::None => {
            "当前没有待确认的配置变更，本页无法核实本次回退是否完成。"
        }
        None => "当前状态无法与本次回退关联。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_review_budget_includes_request_latency_and_uses_a_bounded_deadline() {
        let expires_at = offer_expiry(1_000.0, 3);
        assert_eq!(
            offer_remaining(expires_at, Some(1_750.0)),
            Some(Duration::from_millis(2_250))
        );
        assert_eq!(
            offer_remaining(expires_at, Some(3_999.5)),
            Some(Duration::from_millis(1))
        );
        assert_eq!(offer_remaining(expires_at, Some(4_000.0)), None);
        assert_eq!(
            offer_remaining(offer_expiry(1_000.0, 0), Some(1_000.0)),
            None
        );
        assert_eq!(offer_expiry(1_000.0, u64::MAX), 601_000.0);
        assert_eq!(offer_remaining(expires_at, None), None);
    }

    #[test]
    fn offer_uses_only_bounded_candidate_details_and_exact_proof_format() {
        let mut payload = serde_json::json!({
            "active":true,"status":"applying","id":"",
            "deadline":"2026-12-01T01:23:45Z","secondsLeft":90,
            "modules":["ferrumgate","/private/configuration"],
            "confirmationOrigin":"http://127.0.0.1:12345","confirmationProof":"a".repeat(64)
        });
        let offer: Offer = serde_json::from_value(payload.clone()).unwrap();
        assert!(offer.presents_candidate());
        assert_eq!(
            visible_modules(&offer.confirmation).collect::<Vec<_>>(),
            ["全局设置"]
        );
        payload["confirmationProof"] = serde_json::json!("F".repeat(64));
        assert!(
            !serde_json::from_value::<Offer>(payload)
                .unwrap()
                .presents_candidate()
        );
        assert_eq!(
            serde_json::from_str::<ConfirmationReply>(r#"{"result":"confirmed"}"#)
                .unwrap()
                .result
                .notice(),
            "已确认并保留此次配置变更。"
        );
    }

    #[test]
    fn rollback_revision_distinguishes_staged_and_activated_settings() {
        let mut confirmation = Confirmation {
            active: true,
            status: Phase::WaitRestart,
            id: "0".repeat(16),
            deadline: String::new(),
            seconds_left: 0,
            modules: vec!["ferrumgate".to_owned()],
            rollback_origin: None,
            confirmation_origin: None,
        };
        assert_eq!(
            confirmation.rollback_version(),
            Some(confirmation.id.as_str())
        );
        confirmation.status = Phase::Applying;
        assert_eq!(confirmation.rollback_version(), None);
        confirmation.id.insert_str(0, "active-");
        assert_eq!(
            confirmation.rollback_version(),
            Some(confirmation.id.as_str())
        );
        confirmation.status = Phase::WaitRestart;
        assert_eq!(confirmation.rollback_version(), None);
        let response = serde_json::from_str::<Rollback>(r#"{"result":"restartScheduled"}"#);
        assert_eq!(
            rollback_notice(&response.map_err(|_| Error::BadResponse)),
            "已安排重启以回退此次配置变更。重启后可刷新确认状态。"
        );
    }

    #[test]
    fn scheduled_rollback_review_never_infers_recovery_from_disappearance() {
        let mut confirmation: Confirmation = serde_json::from_str(
            r#"{"active":true,"status":"rollingBack","id":"active-1234567890abcdef","deadline":"","secondsLeft":0,"modules":["ferrumgate"]}"#,
        )
        .unwrap();
        let scheduled_id = confirmation.id.clone();
        assert_eq!(
            rollback_review(
                &confirmation,
                confirmation.rollback_version(),
                &scheduled_id
            ),
            "本次回退仍在等待重启恢复。"
        );
        assert_eq!(
            rollback_review(&confirmation, None, &scheduled_id),
            "当前状态无法与本次回退关联。"
        );
        confirmation.id = "active-fedcba0987654321".to_owned();
        assert_eq!(
            rollback_review(
                &confirmation,
                confirmation.rollback_version(),
                &scheduled_id
            ),
            "当前有另一项待确认的配置变更，本页无法核实上一次回退是否完成。"
        );
        confirmation.active = false;
        confirmation.status = Phase::None;
        assert_eq!(
            rollback_review(
                &confirmation,
                confirmation.rollback_version(),
                &scheduled_id
            ),
            "当前没有待确认的配置变更，本页无法核实本次回退是否完成。"
        );
    }
}
