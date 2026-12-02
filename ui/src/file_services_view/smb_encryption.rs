use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::smb_encryption_label;
use crate::api::{self, Error};

const PATH: &str = "api/smb/settings/encryption";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Policy {
    saved_require_encryption: bool,
    loaded_require_encryption: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    expected_require_encryption: bool,
    require_encryption: bool,
}

#[derive(Clone, Copy)]
enum Step {
    Idle,
    Reading,
    Ready(Policy),
    Review(Policy),
    Saving,
}

impl Step {
    fn busy(self) -> bool {
        matches!(self, Self::Reading | Self::Saving)
    }
}

fn finish(
    step: RwSignal<Step>,
    notice: RwSignal<Option<&'static str>>,
    result: Result<Policy, Error>,
    message: Option<&'static str>,
) {
    batch(|| {
        let _ = step.try_set(result.map(Step::Ready).unwrap_or(Step::Idle));
        let _ = notice.try_set(message);
    });
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(404 | 405) => "此实例未提供 SMB 加密要求接口，或配置已移除。",
        _ => super::saved_policy_notice(error),
    }
}

fn save_notice(outcome: Result<Policy, Error>, readback: &Result<Policy, Error>) -> &'static str {
    match outcome {
        Ok(policy)
            if policy.saved_require_encryption
                && readback
                    .as_ref()
                    .is_ok_and(|current| current.saved_require_encryption) =>
        {
            "SMB 加密要求已保存并核对。"
        }
        Err(Error::Http(409 | 412)) => "SMB 配置已变化，请核对重新读取的策略后再操作。",
        Err(error @ Error::Http(401 | 403 | 404 | 405 | 503)) => read_notice(&error),
        _ => "无法确认加密要求的保存结果，请重新读取核对。",
    }
}

#[component]
pub(super) fn EncryptionPanel(administrator: bool) -> impl IntoView {
    let step = RwSignal::new(Step::Idle);
    let notice = RwSignal::new(None::<&'static str>);
    let read = move |_| {
        if step.get_untracked().busy() {
            return;
        }
        batch(|| {
            notice.set(None);
            step.set(Step::Reading);
        });
        spawn_local(async move {
            let result = api::get::<Policy>(PATH).await;
            let message = result.as_ref().err().map(read_notice);
            finish(step, notice, result, message);
        });
    };
    let save = move |_| {
        let Step::Review(observed) = step.get_untracked() else {
            return;
        };
        step.set(Step::Saving);
        spawn_local(async move {
            let fresh = api::get::<Policy>(PATH).await;
            if !matches!(step.try_get_untracked(), Some(Step::Saving)) {
                return;
            }
            match fresh {
                Ok(current) if current == observed => {}
                Ok(current) => {
                    finish(
                        step,
                        notice,
                        Ok(current),
                        Some("SMB 加密策略已变化，请重新核对。"),
                    );
                    return;
                }
                Err(error) => {
                    let message = read_notice(&error);
                    finish(step, notice, Err(error), Some(message));
                    return;
                }
            }
            let outcome = api::put::<Policy>(
                PATH,
                &Update {
                    expected_require_encryption: observed.saved_require_encryption,
                    require_encryption: true,
                },
            )
            .await;
            let readback = api::get::<Policy>(PATH).await;
            let message = save_notice(outcome, &readback);
            finish(step, notice, readback, Some(message));
        });
    };
    view! {
        <section class="configuration-panel" aria-labelledby="file-service-smb-encryption-heading"
            aria-busy=move || step.get().busy().to_string()>
            <div class="overview-heading">
                <h3 id="file-service-smb-encryption-heading">"SMB 加密要求"</h3>
                <button type="button" class="quiet" disabled=move || step.get().busy()
                    on:click=read>"读取 SMB 加密策略"</button>
            </div>
            <div aria-live="polite">
                {move || notice.get().map(|message| view! { <p class="help">{message}</p> })}
                {move || {
                    let current = step.get();
                    let policy = match current {
                        Step::Idle => return ().into_any(),
                        Step::Reading => return view! { <p class="help">"正在读取加密策略…"</p> }.into_any(),
                        Step::Saving => return view! { <p class="help">"正在核对、保存及回读加密策略…"</p> }.into_any(),
                        Step::Ready(policy) | Step::Review(policy) => policy,
                    };
                    let label = smb_encryption_label;
                    view! {
                        <dl class="metrics">
                            <div><dt>"已保存"</dt><dd>{label(policy.saved_require_encryption)}</dd></div>
                            <div><dt>"已加载"</dt><dd>{label(policy.loaded_require_encryption)}</dd></div>
                        </dl>
                        {(policy.saved_require_encryption && !policy.loaded_require_encryption)
                            .then(|| view! { <p class="help">"重启 FerrumGate 后要求加密。"</p> })}
                        {(administrator && !policy.saved_require_encryption).then(|| match current {
                            Step::Review(_) => view! {
                                <p class="help">"确认要求 SMB 3 传输加密。重启 FerrumGate 后生效。"</p>
                                <button type="button" on:click=save>"确认强制 SMB 加密"</button>
                                <button type="button" class="quiet"
                                    on:click=move |_| step.set(Step::Ready(policy))>"取消"</button>
                            }.into_any(),
                            _ => view! {
                                <button type="button" class="quiet" on:click=move |_| {
                                    batch(|| {
                                        notice.set(None);
                                        step.set(Step::Review(policy));
                                    });
                                }>"要求 SMB 加密"</button>
                            }.into_any(),
                        })}
                    }.into_any()
                }}
            </div>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_saved_and_loaded_requirements_independently() {
        let snapshot: Policy = serde_json::from_value(
            json!({"savedRequireEncryption":true,"loadedRequireEncryption":false}),
        )
        .unwrap();
        assert!(snapshot.saved_require_encryption && !snapshot.loaded_require_encryption);
        assert!(serde_json::from_value::<Policy>(json!({"savedRequireEncryption":true})).is_err());
    }

    #[test]
    fn sends_only_the_observed_requirement_and_strengthening_intent() {
        let update = Update {
            expected_require_encryption: false,
            require_encryption: true,
        };
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            json!({"expectedRequireEncryption":false,"requireEncryption":true})
        );
    }

    #[test]
    fn success_requires_both_receipt_and_saved_readback() {
        let saved = Policy {
            saved_require_encryption: true,
            loaded_require_encryption: false,
        };
        let before = Policy {
            saved_require_encryption: false,
            ..saved
        };
        let confirmed = "SMB 加密要求已保存并核对。";
        assert_eq!(save_notice(Ok(saved), &Ok(saved)), confirmed);
        assert_ne!(save_notice(Ok(saved), &Ok(before)), confirmed);
        assert_ne!(save_notice(Ok(before), &Ok(saved)), confirmed);
        assert_ne!(save_notice(Ok(saved), &Err(Error::Connection)), confirmed);
        assert_ne!(save_notice(Err(Error::Connection), &Ok(saved)), confirmed);
        assert!(save_notice(Err(Error::Http(409)), &Ok(saved)).contains("配置已变化"));
    }
}
