use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{Load, site_stats::valid_key, status};
use crate::api::{self, Error};

const POLICIES: [(&str, &str); 4] = [
    ("round_robin", "轮询"),
    ("random", "随机"),
    ("ip_hash", "来源 IP 哈希"),
    ("least_conn", "最少连接"),
];

#[derive(Deserialize)]
struct Saved {
    policy: String,
    backends: Vec<Backend>,
    revision: Option<String>,
}

#[derive(Deserialize)]
struct Backend {
    address: String,
    #[serde(flatten)]
    policy: BackendPolicy,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct BackendPolicy {
    weight: u32,
    backup: bool,
}

struct RowDraft {
    weight: String,
    backup: bool,
}

#[derive(Serialize)]
struct SaveRequest {
    policy: String,
    backends: Vec<BackendPolicy>,
    revision: String,
}

#[derive(Deserialize)]
struct Receipt {
    changed: bool,
}

fn policy_label(policy: &str) -> Option<&'static str> {
    POLICIES
        .iter()
        .find_map(|&(value, label)| (value == policy).then_some(label))
}

fn policies(draft: &[RowDraft]) -> Option<Vec<BackendPolicy>> {
    if !draft.iter().any(|row| !row.backup) {
        return None;
    }
    draft
        .iter()
        .map(|row| {
            let weight = row.weight.parse::<u32>().ok()?;
            (1..=100).contains(&weight).then_some(BackendPolicy {
                weight,
                backup: row.backup,
            })
        })
        .collect()
}

async fn inspect(path: &str) -> Result<Saved, Error> {
    let saved: Saved = api::get(path).await?;
    if policy_label(&saved.policy).is_none()
        || !(1..=32).contains(&saved.backends.len())
        || saved
            .backends
            .iter()
            .any(|row| row.address.is_empty() || !(1..=100).contains(&row.policy.weight))
        || saved.revision.as_deref().is_some_and(|revision| {
            revision.len() != 43
                || !revision
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        return Err(Error::BadResponse);
    }
    Ok(saved)
}

#[component]
pub(super) fn UpstreamBalancing(
    listener: String,
    site: String,
    name: String,
    administrator: bool,
) -> impl IntoView {
    if !valid_key(&listener) || !valid_key(&site) {
        return status("无法读取此站点的负载均衡设置。").into_any();
    }
    let path = format!("api/webservice/listeners/{listener}/sites/{site}/upstream-balancing");
    let saved = RwSignal::new(Load::<Saved>::Pending);
    let busy = RwSignal::new(false);
    let draft_policy = RwSignal::new(String::new());
    let draft_rows = RwSignal::new(Vec::<RowDraft>::new());
    let reviewed = RwSignal::new(None::<SaveRequest>);
    let notice = RwSignal::new(None::<&str>);
    let publish = move |observed: Result<Saved, Error>, message| {
        batch(|| {
            if let Ok(row) = &observed {
                let _ = draft_policy.try_set(row.policy.clone());
                let _ = draft_rows.try_set(
                    row.backends
                        .iter()
                        .map(|backend| RowDraft {
                            weight: backend.policy.weight.to_string(),
                            backup: backend.policy.backup,
                        })
                        .collect(),
                );
            }
            let _ =
                saved.try_set(observed.map_or_else(|err| Load::Failed(err.notice()), Load::Ready));
            let _ = notice.try_set(message);
            let _ = busy.try_set(false);
        });
    };
    let read_path = path.clone();
    let read = move || {
        if busy.get_untracked() {
            return;
        }
        batch(|| {
            busy.set(true);
            saved.set(Load::Pending);
            reviewed.set(None);
            notice.set(None);
        });
        let path = read_path.clone();
        spawn_local(async move { publish(inspect(&path).await, None) });
    };
    read();

    let review = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if !administrator || busy.get_untracked() {
            return;
        }
        let policy = draft_policy.get_untracked();
        let Some(backends) = draft_rows.with_untracked(|rows| policies(rows)) else {
            notice.set(Some("权重须为 1–100，且至少保留一个主用后端。"));
            return;
        };
        let revision = saved.with_untracked(|state| match state {
            Load::Ready(saved)
                if saved.policy != policy
                    || !saved.backends.iter().map(|row| &row.policy).eq(&backends) =>
            {
                saved.revision.clone()
            }
            _ => None,
        });
        if let Some(revision) = revision {
            notice.set(None);
            reviewed.set(Some(SaveRequest {
                policy,
                backends,
                revision,
            }));
        }
    };
    let confirm = move |_| {
        if !administrator || busy.get_untracked() {
            return;
        }
        let Some(update) = reviewed.try_update(Option::take).flatten() else {
            return;
        };
        busy.set(true);
        let path = path.clone();
        spawn_local(async move {
            let result = api::put::<Receipt>(&path, &update).await;
            let observed = inspect(&path).await;
            let message = match result {
                Ok(receipt)
                    if receipt.changed
                        && matches!(&observed, Ok(current) if current.policy == update.policy
                            && current.backends.iter().map(|row| &row.policy).eq(&update.backends)) =>
                {
                    "已保存并核对。重载或重启后生效。"
                }
                Err(Error::Http(409)) => "配置已变化。请核对重新读取的值后再确认。",
                Err(Error::Http(401 | 403)) => "当前会话无权修改此站点的负载均衡。",
                _ => "无法确认保存结果。请核对重新读取的值。",
            };
            publish(observed, Some(message));
        });
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="web-balancing-heading">
            <div class="list-toolbar">
                <h3 id="web-balancing-heading">"上游负载均衡 · "{name}</h3>
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| read()>"重新读取"</button>
            </div>
            {move || notice.get().map(status)}
            {move || saved.with(|state| match state {
                Load::Pending => status("正在读取已保存的负载均衡设置…").into_any(),
                Load::Failed(message) => status(message).into_any(),
                Load::Ready(saved) => {
                    let editable = administrator && saved.revision.is_some();
                    let policy = policy_label(&saved.policy).unwrap_or_default();
                    let rows = saved.backends.iter().enumerate().map(|(index, backend)| {
                        let address = backend.address.clone();
                        let weight = backend.policy.weight;
                        let role = if backend.policy.backup { "备用" } else { "主用" };
                        view! {
                            <tr>
                                <th scope="row">{address}</th>
                                <td>{weight}</td><td>{role}</td>
                                {editable.then(|| view! {
                                    <td><input type="number" min="1" max="100" step="1" required
                                        aria-label=format!("后端 {} 的权重", index + 1)
                                        prop:value=move || draft_rows.with(|rows| rows.get(index).map(|row| row.weight.clone()).unwrap_or_default())
                                        disabled=move || busy.get() || reviewed.with(Option::is_some)
                                        on:input=move |event| draft_rows.update(|rows| {
                                            if let Some(row) = rows.get_mut(index) { row.weight = event_target_value(&event); }
                                        })/></td>
                                    <td><input type="checkbox" aria-label=format!("后端 {} 设为备用", index + 1)
                                        prop:checked=move || draft_rows.with(|rows| rows.get(index).is_some_and(|row| row.backup))
                                        disabled=move || busy.get() || reviewed.with(Option::is_some)
                                        on:change=move |event| draft_rows.update(|rows| {
                                            if let Some(row) = rows.get_mut(index) { row.backup = event_target_checked(&event); }
                                        })/></td>
                                })}
                            </tr>
                        }
                    }).collect_view();
                    let confirm = confirm.clone();
                    view! {
                        <p>"已保存策略 "{policy}</p>
                        <form on:submit=review>
                            {editable.then(|| view! {
                                <label for="web-balancing-policy">"新策略"</label>
                                <select id="web-balancing-policy" prop:value=move || draft_policy.get()
                                    disabled=move || busy.get() || reviewed.with(Option::is_some)
                                    on:change=move |event| draft_policy.set(event_target_value(&event))>
                                    {POLICIES.into_iter().map(|(value, label)| view! { <option value=value>{label}</option> }).collect_view()}
                                </select>
                            })}
                            <div class="configuration-table">
                                <table>
                                    <thead><tr><th>"后端地址"</th><th>"已保存权重"</th><th>"已保存角色"</th>
                                        {editable.then(|| view! { <th>"新权重"</th><th>"设为备用"</th> })}
                                    </tr></thead>
                                    <tbody>{rows}</tbody>
                                </table>
                            </div>
                            {move || editable.then(|| if reviewed.with(Option::is_some) {
                                view! {
                                    <p>"确认保存以上设置？重载或重启后生效。"</p>
                                    <button type="button" disabled=move || busy.get() on:click=confirm.clone()>"确认保存"</button>
                                    <button type="button" class="quiet" on:click=move |_| reviewed.set(None)>"取消"</button>
                                }.into_any()
                            } else {
                                view! { <button type="submit" disabled=move || busy.get()>"核对设置"</button> }.into_any()
                            })}
                        </form>
                    }.into_any()
                }
            })}
        </section>
    }.into_any()
}
