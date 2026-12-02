use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::api::{self, Error};

const PATH: &str = "api/cloudflared/settings/activation";

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Activation {
    saved_manage_tunnel: bool,
    loaded_manage_tunnel: bool,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
struct Inspection {
    #[serde(flatten)]
    state: Activation,
    revision: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Update<'a> {
    manage_tunnel: bool,
    revision: &'a str,
}

struct Observation {
    snapshot: Result<Inspection, Error>,
    notice: Option<&'static str>,
}

async fn read_activation() -> Result<Inspection, Error> {
    let inspection: Inspection = api::get(PATH).await?;
    if !valid_revision(&inspection.revision) {
        return Err(Error::BadResponse);
    }
    Ok(inspection)
}

fn valid_revision(revision: &str) -> bool {
    revision.len() == 43
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn confirmed_update<'a>(expected: &Inspection, fresh: &'a Inspection) -> Option<Update<'a>> {
    (expected == fresh).then(|| Update {
        manage_tunnel: !fresh.state.saved_manage_tunnel,
        revision: &fresh.revision,
    })
}

async fn read_or_stage(expected: Option<Inspection>, review: RwSignal<bool>) -> Observation {
    let snapshot = read_activation().await;
    let Some(expected) = expected else {
        return Observation {
            snapshot,
            notice: None,
        };
    };
    // The page may have been left while the comparison request was pending.
    if review.try_get_untracked().is_none() {
        return Observation {
            snapshot,
            notice: None,
        };
    }
    let Some(update) = snapshot
        .as_ref()
        .ok()
        .and_then(|fresh| confirmed_update(&expected, fresh))
    else {
        return Observation {
            snapshot,
            notice: Some("托管设置已变化或无法核对。请重新读取后再确认。"),
        };
    };
    let outcome = api::put::<Activation>(PATH, &update).await;
    let readback = read_activation().await;
    let wanted = Activation {
        saved_manage_tunnel: update.manage_tunnel,
        loaded_manage_tunnel: expected.state.loaded_manage_tunnel,
    };
    Observation {
        notice: Some(save_notice(outcome, &readback, wanted)),
        snapshot: readback,
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取托管设置。",
        Error::Http(404 | 405) => "实例配置或托管设置接口不可用。",
        _ => error.notice(),
    }
}

fn save_notice(
    outcome: Result<Activation, Error>,
    readback: &Result<Inspection, Error>,
    wanted: Activation,
) -> &'static str {
    match outcome {
        Ok(receipt)
            if receipt == wanted && readback.as_ref().is_ok_and(|state| state.state == wanted) =>
        {
            "托管设置已保存并核对，重启 FerrumGate 后生效。"
        }
        Err(Error::Http(401)) => "会话已失效，请重新登录。",
        Err(Error::Http(403)) => "当前会话无权保存托管设置。",
        Err(Error::Http(404 | 405)) => "实例配置或托管设置写入接口不可用。",
        Err(Error::Http(409 | 412)) => "配置已变化或正等待确认，请核对重新读取的托管设置。",
        _ => "无法确认保存结果，请核对重新读取的托管设置。",
    }
}

fn activation_label(enabled: bool) -> &'static str {
    if enabled { "启用" } else { "停用" }
}

#[component]
pub(super) fn ActivationPanel(administrator: bool) -> impl IntoView {
    let review = RwSignal::new(false);
    let activation = Action::new_local(move |expected: &Option<Inspection>| {
        read_or_stage(expected.clone(), review)
    });
    let pending = activation.pending();
    let value = activation.value();
    let dispatch = move |expected| {
        if !pending.get_untracked() {
            review.set(false);
            activation.dispatch(expected);
        }
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cloudflare-activation-heading"
            aria-busy=move || pending.get().to_string()>
            <h2 id="cloudflare-activation-heading">"Cloudflare Tunnel 托管设置"</h2>
            <button type="button" class="quiet" disabled=move || pending.get()
                on:click=move |_| dispatch(None)>
                {move || if value.with(Option::is_some) { "重新读取托管设置" } else { "读取托管设置" }}
            </button>
            {move || {
                if pending.get() {
                    return view! { <p role="status">"正在核对托管设置…"</p> }.into_any();
                }
                value.with(|result| {
                    let Some(result) = result else {
                        return ().into_any();
                    };
                    let notice = result.notice.or_else(|| result.snapshot.as_ref().err().map(read_notice));
                    let snapshot = result.snapshot.as_ref().ok().cloned();
                    view! {
                        {notice.map(|text| view! { <p role="status">{text}</p> })}
                        {snapshot.map(|snapshot| {
                            let state = snapshot.state;
                            let desired = activation_label(!state.saved_manage_tunnel);
                            view! {
                                <dl class="metrics">
                                    <div><dt>"已保存设置"</dt><dd>{activation_label(state.saved_manage_tunnel)}</dd></div>
                                    <div><dt>"已加载设置"</dt><dd>{activation_label(state.loaded_manage_tunnel)}</dd></div>
                                </dl>
                                {administrator.then(|| {
                                    if review.get() {
                                        view! {
                                            <p>"确认保存为 "{desired}"，重启 FerrumGate 后生效。"</p>
                                            <button type="button" on:click=move |_| {
                                                if review.get_untracked() {
                                                    dispatch(Some(snapshot.clone()));
                                                }
                                            }>"确认保存托管设置"</button>
                                            <button type="button" class="quiet"
                                                on:click=move |_| review.set(false)>"取消"</button>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <button type="button" class="quiet"
                                                on:click=move |_| review.set(true)>
                                                {format!("核对{desired}托管")}
                                            </button>
                                        }.into_any()
                                    }
                                })}
                            }
                        })}
                    }.into_any()
                })
            }}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn inspection() -> Inspection {
        serde_json::from_value(json!({
            "savedManageTunnel": false,
            "loadedManageTunnel": true,
            "revision": "A".repeat(43),
        }))
        .unwrap()
    }

    #[test]
    fn requires_an_exact_fresh_inspection_and_sends_only_the_staged_state_and_revision() {
        let expected = inspection();
        let mut fresh = inspection();
        assert_eq!(
            serde_json::to_value(confirmed_update(&expected, &fresh).unwrap()).unwrap(),
            json!({"manageTunnel": true, "revision": "A".repeat(43)})
        );
        fresh.revision = "B".repeat(43);
        assert!(confirmed_update(&expected, &fresh).is_none());
        fresh.revision = expected.revision.clone();
        fresh.state.loaded_manage_tunnel = false;
        assert!(confirmed_update(&expected, &fresh).is_none());
        fresh.state = expected.state;
        fresh.state.saved_manage_tunnel = true;
        assert!(confirmed_update(&expected, &fresh).is_none());
        assert!(valid_revision(&expected.revision));
        assert!(!valid_revision(&"=".repeat(43)));
        assert!(!valid_revision("revision"));
    }

    #[test]
    fn reports_only_matching_receipt_and_readback_as_verified() {
        let mut current = inspection();
        current.state.saved_manage_tunnel = true;
        let wanted = current.state;
        let readback = Ok(current.clone());
        assert_eq!(
            save_notice(Ok(wanted), &readback, wanted),
            "托管设置已保存并核对，重启 FerrumGate 后生效。"
        );
        assert_eq!(
            save_notice(Err(Error::Http(412)), &readback, wanted),
            "配置已变化或正等待确认，请核对重新读取的托管设置。"
        );
        current.state.loaded_manage_tunnel = false;
        assert_eq!(
            save_notice(Ok(wanted), &Ok(current), wanted),
            "无法确认保存结果，请核对重新读取的托管设置。"
        );
    }
}
