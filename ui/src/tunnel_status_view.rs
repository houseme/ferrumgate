use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

mod cloudflare_activation;
mod frp_activation;

type Labels = [&'static str; 3];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Inventory {
    configured: bool,
    read_only: bool,
}

impl Inventory {
    fn labels(self, runtime: &'static str) -> Labels {
        [
            if self.configured {
                "已配置"
            } else {
                "未配置"
            },
            if self.read_only {
                "只读"
            } else {
                "未标记"
            },
            runtime,
        ]
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FrpStatus {
    #[serde(flatten)]
    inventory: Inventory,
    runtime_available: bool,
}

impl FrpStatus {
    fn labels(self) -> Labels {
        self.inventory.labels(if self.runtime_available {
            "可运行"
        } else {
            "未接入"
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudflareStatus {
    #[serde(flatten)]
    inventory: Inventory,
    runtime_active: bool,
}

impl CloudflareStatus {
    fn labels(self) -> Labels {
        self.inventory.labels(if self.runtime_active {
            "运行中"
        } else {
            "未运行"
        })
    }
}

fn result_labels(result: Option<&Result<Labels, Error>>) -> Labels {
    match result {
        Some(Ok(labels)) => *labels,
        Some(Err(Error::Http(401))) => ["会话已失效", "—", "—"],
        Some(Err(Error::Http(403))) => ["无读取权限", "—", "—"],
        Some(Err(Error::Http(404))) => ["接口未提供", "—", "—"],
        Some(Err(error)) => [error.notice(), "—", "—"],
        None => ["尚未读取", "—", "—"],
    }
}

#[component]
pub fn TunnelStatusView(administrator: bool) -> impl IntoView {
    let frp = Action::new_local(|_: &()| async {
        api::get::<FrpStatus>("api/frp/status")
            .await
            .map(FrpStatus::labels)
    });
    let cloudflare = Action::new_local(|_: &()| async {
        api::get::<CloudflareStatus>("api/cloudflared/status")
            .await
            .map(CloudflareStatus::labels)
    });
    let modules = [("FRP", frp), ("Cloudflare Tunnel", cloudflare)];
    let requested = RwSignal::new(false);
    let pending = move || modules.iter().any(|(_, status)| status.pending().get());

    view! {
        <section class="overview configuration-view tunnel-status-view"
            aria-labelledby="tunnel-status-heading" aria-busy=move || pending().to_string()>
            <div class="overview-heading">
                <h1 id="tunnel-status-heading">"隧道状态"</h1>
                <button type="button" class="quiet" disabled=pending
                    on:click=move |_| {
                        if !modules.iter().any(|(_, status)| status.pending().get_untracked()) {
                            requested.set(true);
                            for (_, status) in modules {
                                status.dispatch(());
                            }
                        }
                    }>
                    {move || if requested.get() { "刷新隧道状态" } else { "读取隧道状态" }}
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
                            status.value().with(|result| result_labels(result.as_ref()))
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
                            <table aria-label="隧道模块状态">
                                <thead><tr><th scope="col">"模块"</th><th scope="col">"启动配置"</th>
                                    <th scope="col">"清单模式"</th><th scope="col">"运行"</th></tr></thead>
                                <tbody>{rows}</tbody>
                            </table>
                        </div>
                    }.into_any()
                }}
            </section>
            <frp_activation::ClientActivationPanel administrator/>
            <cloudflare_activation::ActivationPanel administrator/>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_runtime_availability_from_activity() {
        let frp: FrpStatus =
            serde_json::from_str(r#"{"configured":true,"readOnly":true,"runtimeAvailable":false}"#)
                .unwrap();
        let cloudflare: CloudflareStatus =
            serde_json::from_str(r#"{"configured":true,"readOnly":true,"runtimeActive":false}"#)
                .unwrap();
        assert_eq!(frp.labels(), ["已配置", "只读", "未接入"]);
        assert_eq!(cloudflare.labels(), ["已配置", "只读", "未运行"]);
        assert_eq!(
            result_labels(Some(&Err(Error::Http(404)))),
            ["接口未提供", "—", "—"]
        );
    }
}
