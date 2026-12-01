use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

const MODULES: [(&str, &str); 3] = [
    ("Tailscale", "api/tailscale/status"),
    ("NetBird", "api/netbird/status"),
    ("EasyTier", "api/easytier/status"),
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InventoryStatus {
    configured: bool,
    read_only: bool,
    runtime_available: bool,
}

fn labels(status: Option<&Result<InventoryStatus, Error>>) -> [&'static str; 3] {
    match status {
        Some(Ok(status)) => [
            if status.configured {
                "已配置"
            } else {
                "未配置"
            },
            if status.read_only {
                "只读"
            } else {
                "未标记"
            },
            if status.runtime_available {
                "可用"
            } else {
                "未接入"
            },
        ],
        Some(Err(Error::Http(401))) => ["会话已失效", "—", "—"],
        Some(Err(Error::Http(403))) => ["无读取权限", "—", "—"],
        Some(Err(Error::Http(404))) => ["接口未提供", "—", "—"],
        Some(Err(error)) => [error.notice(), "—", "—"],
        None => ["尚未读取", "—", "—"],
    }
}

#[component]
pub fn MeshView() -> impl IntoView {
    let modules = MODULES.map(|(name, path)| {
        let status = Action::new_local(move |_: &()| api::get::<InventoryStatus>(path));
        (name, status)
    });
    let requested = RwSignal::new(false);
    let pending = move || modules.iter().any(|(_, status)| status.pending().get());

    view! {
        <section class="overview configuration-view mesh-view" aria-labelledby="mesh-heading"
            aria-busy=move || pending().to_string()>
            <div class="overview-heading">
                <h1 id="mesh-heading">"组网状态"</h1>
                <button type="button" class="quiet" disabled=pending
                    on:click=move |_| {
                        if !modules.iter().any(|(_, status)| status.pending().get_untracked()) {
                            requested.set(true);
                            for (_, status) in modules {
                                status.dispatch(());
                            }
                        }
                    }>
                    {move || if requested.get() { "刷新组网状态" } else { "读取组网状态" }}
                </button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"启动清单"</h2>
                {move || {
                    if !requested.get() {
                        return ().into_any();
                    }
                    let rows = modules.iter().map(|&(name, status)| {
                        let [configured, mode, runtime] = if status.pending().get() {
                            ["正在读取…", "—", "—"]
                        } else {
                            status.value().with(|result| labels(result.as_ref()))
                        };
                        view! {
                            <tr>
                                <th scope="row">{name}</th>
                                <td>{configured}</td>
                                <td>{mode}</td>
                                <td>{runtime}</td>
                            </tr>
                        }
                    }).collect_view();
                    view! {
                        <div class="configuration-table">
                            <table aria-label="组网模块状态">
                                <thead><tr><th scope="col">"模块"</th><th scope="col">"启动配置"</th>
                                    <th scope="col">"清单模式"</th><th scope="col">"运行能力"</th></tr></thead>
                                <tbody>{rows}</tbody>
                            </table>
                        </div>
                    }.into_any()
                }}
            </section>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_inventory_capabilities_from_the_common_status_contract() {
        let status = serde_json::from_str::<InventoryStatus>(
            r#"{"configured":true,"readOnly":true,"runtimeAvailable":false,
                "instanceCount":1,"enabledCount":1}"#,
        )
        .unwrap();
        assert_eq!(labels(Some(&Ok(status))), ["已配置", "只读", "未接入"]);
        assert_eq!(
            labels(Some(&Err(Error::Http(404)))),
            ["接口未提供", "—", "—"]
        );
    }
}
