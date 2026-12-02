use std::collections::HashMap;

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::api::{self, Error};

const CLIENTS_PATH: &str = "api/frp/clients";
const MAX_CLIENTS: usize = 500;

#[derive(Deserialize)]
struct Client {
    key: String,
    name: String,
    enable: bool,
}

fn selectable_clients(mut clients: Vec<Client>) -> Result<Vec<Client>, Error> {
    if clients.len() > MAX_CLIENTS {
        return Err(Error::BadResponse);
    }
    let mut counts = HashMap::new();
    for client in &clients {
        *counts.entry(client.key.clone()).or_insert(0) += 1;
    }
    clients.retain(|client| {
        // The inventory clips identities to 128 characters. Exclude values at that
        // boundary because the original identity may have been longer.
        !client.key.is_empty()
            && client.key.len() < 128
            && client
                .key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && counts[&client.key] == 1
    });
    Ok(clients)
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
struct Inspection {
    enable: bool,
    revision: String,
}

#[derive(Serialize)]
struct Update<'a> {
    enable: bool,
    revision: &'a str,
}

#[derive(Deserialize)]
struct Receipt {
    enable: bool,
}

struct Observation {
    saved: Result<Inspection, Error>,
    notice: Option<&'static str>,
}

fn validate_inspection(inspection: Inspection) -> Result<Inspection, Error> {
    if inspection.revision.len() != 43
        || !inspection
            .revision
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::BadResponse);
    }
    Ok(inspection)
}

async fn inspect(path: &str) -> Result<Inspection, Error> {
    api::get(path).await.and_then(validate_inspection)
}

fn confirmed_update<'a>(previous: &Inspection, fresh: &'a Inspection) -> Option<Update<'a>> {
    (previous == fresh).then_some(Update {
        enable: !fresh.enable,
        revision: &fresh.revision,
    })
}

async fn observe_client(
    key: String,
    expected: Option<Inspection>,
    selected: RwSignal<String>,
) -> Observation {
    let path = format!("{CLIENTS_PATH}/{key}/enabled");
    let saved = inspect(&path).await;
    let Some(expected) = expected else {
        return Observation {
            saved,
            notice: None,
        };
    };
    // Selection may no longer exist if the administrator left the page during the GET.
    if selected
        .try_get_untracked()
        .is_none_or(|value| value != key)
    {
        return Observation {
            saved,
            notice: None,
        };
    }
    let Some(update) = saved
        .as_ref()
        .ok()
        .and_then(|value| confirmed_update(&expected, value))
    else {
        let notice = Some(match &saved {
            Ok(_) => "客户端设置已变化，请按当前值重新确认。",
            Err(error) => read_notice(error),
        });
        return Observation { saved, notice };
    };
    let outcome = api::put(&path, &update).await;
    let readback = inspect(&path).await;
    Observation {
        notice: Some(save_notice(outcome, &readback, &update)),
        saved: readback,
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(404 | 405) => "客户端配置或启停接口不可用。",
        Error::Http(409) => "托管客户端未启用，或保存的客户端配置无法核对。",
        _ => error.notice(),
    }
}

fn save_notice(
    outcome: Result<Receipt, Error>,
    readback: &Result<Inspection, Error>,
    update: &Update<'_>,
) -> &'static str {
    match outcome {
        Ok(receipt)
            if receipt.enable == update.enable
                && readback.as_ref().is_ok_and(|saved| {
                    saved.enable == update.enable && saved.revision != update.revision
                }) =>
        {
            "客户端设置已保存并核对，重启 FerrumGate 后生效。"
        }
        Err(Error::Http(401)) => "会话已失效，请重新登录。",
        Err(Error::Http(403)) => "当前会话无权保存客户端设置。",
        Err(Error::Http(404 | 405)) => "客户端配置或启停写入接口不可用。",
        Err(Error::Http(409 | 412)) => "配置已变化或正等待确认，请核对重新读取的设置。",
        _ => "无法确认保存结果，请核对重新读取的设置。",
    }
}

fn enable_label(enable: bool) -> &'static str {
    if enable { "启用" } else { "停用" }
}

#[component]
pub(super) fn ClientActivationPanel(administrator: bool) -> impl IntoView {
    let selected = RwSignal::new(String::new());
    let confirming = RwSignal::new(false);
    let clients = Action::new_local(|_: &()| async {
        api::get(CLIENTS_PATH).await.and_then(selectable_clients)
    });
    let detail = Action::new_local(move |(key, expected): &(String, Option<Inspection>)| {
        observe_client(key.clone(), expected.clone(), selected)
    });
    let busy = Signal::derive(move || clients.pending().get() || detail.pending().get());
    let select = move |key: String| {
        if busy.get_untracked() {
            return;
        }
        let available = clients.value().with_untracked(
            |result| matches!(result, Some(Ok(rows)) if rows.iter().any(|row| row.key == key)),
        );
        confirming.set(false);
        detail.value().set(None);
        if available {
            selected.set(key.clone());
            detail.dispatch((key, None));
        } else {
            selected.set(String::new());
        }
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="frp-client-activation-heading"
            aria-busy=move || busy.get().to_string()>
            <h2 id="frp-client-activation-heading">"FRP 客户端启停"</h2>
            <button type="button" class="quiet" disabled=move || busy.get() on:click=move |_| {
                if !busy.get_untracked() {
                    select(String::new());
                    clients.dispatch(());
                }
            }>
                {move || if clients.value().with(Option::is_some) { "刷新 FRP 客户端" } else { "读取 FRP 客户端" }}
            </button>
            {move || {
                if clients.pending().get() {
                    return view! { <p role="status">"正在读取客户端…"</p> }.into_any();
                }
                clients.value().with(|result| match result {
                    None => ().into_any(),
                    Some(Err(error)) => view! { <p role="status">{read_notice(error)}</p> }.into_any(),
                    Some(Ok(rows)) if rows.is_empty() => view! {
                        <p role="status">"当前清单没有可唯一识别的客户端。"</p>
                    }.into_any(),
                    Some(Ok(rows)) => view! {
                            <div class="configuration-toolbar">
                                <label for="frp-activation-client">"客户端"</label>
                                <select id="frp-activation-client" prop:value=move || selected.get()
                                    disabled=move || busy.get()
                                    on:change=move |event| select(event_target_value(&event))>
                                    <option value="">"选择 FRP 客户端"</option>
                                    {rows.iter().map(|row| {
                                        let label = if row.name.is_empty() || row.name == row.key {
                                            row.key.clone()
                                        } else {
                                            format!("{}（{}）", row.name, row.key)
                                        };
                                        view! { <option value=row.key.clone()>{label}</option> }
                                    }).collect_view()}
                                </select>
                                <button type="button" class="quiet"
                                    disabled=move || busy.get() || selected.with(String::is_empty)
                                    on:click=move |_| select(selected.get_untracked())>"重新读取启停设置"</button>
                            </div>
                    }.into_any(),
                })
            }}
            {move || {
                let key = selected.get();
                let loaded = clients.value().with(|result| {
                    result.as_ref().and_then(|value| value.as_ref().ok())
                        .and_then(|rows| rows.iter().find(|row| row.key == key))
                        .map(|row| row.enable)
                });
                loaded.map(|enable| view! { <p>"启动清单状态 "{enable_label(enable)}</p> })
            }}
            {move || {
                if detail.pending().get() {
                    return view! { <p role="status">"正在核对客户端设置…"</p> }.into_any();
                }
                detail.value().with(|result| {
                    let Some(result) = result else { return ().into_any(); };
                    let notice = result.notice.or_else(|| result.saved.as_ref().err().map(read_notice));
                    let saved = result.saved.as_ref().ok().cloned();
                    view! {
                        {notice.map(|message| view! { <p role="status">{message}</p> })}
                        {saved.map(|saved| {
                            let key = selected.get();
                            let wanted = enable_label(!saved.enable);
                            view! {
                                <p>"已保存启停 "{enable_label(saved.enable)}</p>
                                {administrator.then(|| if confirming.get() {
                                    view! {
                                        <p>"确认将客户端 "{key.clone()}" 保存为 "{wanted}"，重启后生效。"</p>
                                        <button type="button" on:click=move |_| {
                                            if !busy.get_untracked() && confirming.get_untracked() && selected.get_untracked() == key {
                                                confirming.set(false);
                                                detail.dispatch((key.clone(), Some(saved.clone())));
                                            }
                                        }>"确认保存客户端启停"</button>
                                        <button type="button" class="quiet" on:click=move |_| confirming.set(false)>"取消"</button>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button type="button" class="quiet" on:click=move |_| confirming.set(true)>
                                            {format!("核对{wanted}客户端")}
                                        </button>
                                    }.into_any()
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

    fn client(key: &str) -> Client {
        Client {
            key: key.to_owned(),
            name: String::new(),
            enable: true,
        }
    }

    #[test]
    fn only_offers_unique_keys_that_cannot_have_been_clipped_or_escape_the_segment() {
        let clients = selectable_clients(vec![
            client("unique_2"),
            client("duplicate"),
            client("duplicate"),
            client("."),
            client("abc%2fdef"),
            client("../def"),
            client(""),
            client(&"x".repeat(128)),
        ])
        .unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].key, "unique_2");
        assert!(selectable_clients((0..=MAX_CLIENTS).map(|_| client("test")).collect()).is_err());
    }

    #[test]
    fn requires_the_original_state_and_an_opaque_revision() {
        let inspected = Inspection {
            enable: false,
            revision: "A".repeat(43),
        };
        let fresh = inspected.clone();
        let update = confirmed_update(&inspected, &fresh).unwrap();
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            json!({"enable": true, "revision": inspected.revision})
        );
        assert!(
            confirmed_update(
                &inspected,
                &Inspection {
                    enable: true,
                    ..fresh.clone()
                }
            )
            .is_none()
        );
        assert!(
            confirmed_update(
                &inspected,
                &Inspection {
                    revision: "B".repeat(43),
                    ..fresh.clone()
                }
            )
            .is_none()
        );
        assert!(
            validate_inspection(Inspection {
                revision: "?".repeat(43),
                ..fresh
            })
            .is_err()
        );
    }

    #[test]
    fn write_success_requires_both_receipt_and_readback() {
        let original = "A".repeat(43);
        let update = Update {
            enable: true,
            revision: &original,
        };
        let saved = Ok(Inspection {
            enable: true,
            revision: "B".repeat(43),
        });
        assert!(
            save_notice(Ok(Receipt { enable: true }), &saved, &update).contains("已保存并核对")
        );
        assert!(!save_notice(Err(Error::Http(412)), &saved, &update).contains("已保存并核对"));
        assert!(
            !save_notice(Ok(Receipt { enable: false }), &saved, &update).contains("已保存并核对")
        );
        let unchanged = Ok(Inspection {
            enable: true,
            revision: original.clone(),
        });
        assert!(
            !save_notice(Ok(Receipt { enable: true }), &unchanged, &update)
                .contains("已保存并核对")
        );
    }
}
