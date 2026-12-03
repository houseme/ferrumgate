use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

mod cloudflare_activation;
mod frp_activation;

// Matches the production Cloudflare Tunnel inventory ceiling.
const MAX_CLOUDFLARE_TUNNELS: usize = 256;
const CLOUDFLARE_MODES: [&str; 3] = ["令牌隧道", "Quick Tunnel", "未知模式"];

type Labels = [&'static str; 4];

#[derive(Deserialize)]
struct CloudflareTunnel {
    enable: bool,
    mode: Option<CloudflareMode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum CloudflareMode {
    Token,
    Quick,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ConfiguredTunnels {
    enabled: usize,
    disabled: usize,
}

fn cloudflare_startup_counts(
    tunnels: Vec<CloudflareTunnel>,
) -> Result<[ConfiguredTunnels; 3], Error> {
    if tunnels.len() > MAX_CLOUDFLARE_TUNNELS {
        return Err(Error::BadResponse);
    }
    let mut counts = [ConfiguredTunnels::default(); 3];
    for tunnel in tunnels {
        let mode = match tunnel.mode {
            Some(CloudflareMode::Token) => 0,
            Some(CloudflareMode::Quick) => 1,
            Some(CloudflareMode::Unknown) | None => 2,
        };
        if tunnel.enable {
            counts[mode].enabled += 1;
        } else {
            counts[mode].disabled += 1;
        }
    }
    Ok(counts)
}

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
            "—",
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
    connector: Option<ConnectorStatus>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ConnectorStatus {
    Collected(ConnectorProgramStatus),
    Unknown(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorProgramStatus {
    running: Option<bool>,
    pid: Option<u32>,
    failed: Option<bool>,
    program_pin_configured: Option<bool>,
    running_program_verified: Option<bool>,
}

impl CloudflareStatus {
    fn labels(self) -> Labels {
        let program = match self.connector {
            None => "—",
            Some(ConnectorStatus::Collected(connector)) if self.inventory.configured => {
                match (
                    self.runtime_active,
                    connector.running,
                    connector.pid,
                    connector.failed,
                    connector.program_pin_configured,
                    connector.running_program_verified,
                ) {
                    (true, Some(true), Some(1..), None | Some(false), Some(true), Some(true)) => {
                        "进程由已校验副本启动"
                    }
                    (true, Some(true), Some(1..), None | Some(false), Some(false), Some(false)) => {
                        "进程启动时未校验"
                    }
                    (false, Some(false), None, _, Some(true), Some(false)) => {
                        "已配置摘要校验，当前无运行进程"
                    }
                    (false, Some(false), None, _, Some(false), Some(false)) => {
                        "未配置摘要校验，当前无运行进程"
                    }
                    _ => "运行程序校验状态未知",
                }
            }
            _ => "运行程序校验状态未知",
        };
        let mut labels = self.inventory.labels(if self.runtime_active {
            "运行中"
        } else {
            "未运行"
        });
        labels[3] = program;
        labels
    }
}

fn result_labels(result: Option<&Result<Labels, Error>>) -> Labels {
    match result {
        Some(Ok(labels)) => *labels,
        Some(Err(Error::Http(401))) => ["会话已失效", "—", "—", "—"],
        Some(Err(Error::Http(403))) => ["无读取权限", "—", "—", "—"],
        Some(Err(Error::Http(404))) => ["接口未提供", "—", "—", "—"],
        Some(Err(error)) => [error.notice(), "—", "—", "—"],
        None => ["尚未读取", "—", "—", "—"],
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
                        let [configured, mode, runtime, program] = if status.pending().get() {
                            ["正在读取…", "—", "—", "—"]
                        } else {
                            status.value().with(|result| result_labels(result.as_ref()))
                        };
                        view! {
                            <tr>
                                <th scope="row">{name}</th>
                                <td>{configured}</td>
                                <td>{mode}</td>
                                <td>{runtime}</td>
                                <td>{program}</td>
                            </tr>
                        }
                    }).collect_view();
                    view! {
                        <div class="configuration-table">
                            <table aria-label="隧道模块状态">
                                <thead><tr><th scope="col">"模块"</th><th scope="col">"启动配置"</th>
                                    <th scope="col">"清单模式"</th><th scope="col">"运行"</th>
                                    <th scope="col">"程序校验"</th></tr></thead>
                                <tbody>{rows}</tbody>
                            </table>
                        </div>
                    }.into_any()
                }}
            </section>
            <frp_activation::ClientActivationPanel administrator/>
            <CloudflareStartupPanel/>
            <cloudflare_activation::ActivationPanel administrator/>
        </section>
    }
}

#[component]
fn CloudflareStartupPanel() -> impl IntoView {
    let inventory = Action::new_local(|_: &()| async {
        api::get("api/cloudflared/tunnels")
            .await
            .and_then(cloudflare_startup_counts)
    });
    let pending = inventory.pending();
    let result = inventory.value();
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cloudflare-startup-heading"
            aria-busy=move || pending.get().to_string()>
            <h2 id="cloudflare-startup-heading">"Cloudflare Tunnel 启动配置"</h2>
            <button type="button" class="quiet" disabled=move || pending.get()
                on:click=move |_| {
                    if !pending.get_untracked() {
                        inventory.dispatch(());
                    }
                }>
                {move || if result.with(Option::is_some) { "刷新 Cloudflare 启动配置" } else { "读取 Cloudflare 启动配置" }}
            </button>
            {move || {
                if pending.get() {
                    return view! { <p role="status">"正在读取启动配置…"</p> }.into_any();
                }
                result.with(|value| match value {
                    None => ().into_any(),
                    Some(Err(error)) => {
                        let notice = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            Error::Http(403) => "当前会话无权读取启动配置。",
                            Error::Http(404 | 405) => "启动配置接口不可用。",
                            _ => error.notice(),
                        };
                        view! { <p role="status">{notice}</p> }.into_any()
                    }
                    Some(Ok(counts)) if *counts == [ConfiguredTunnels::default(); 3] => {
                        view! { <p role="status">"暂无已加载的隧道配置。"</p> }.into_any()
                    }
                    Some(Ok(counts)) => {
                        let rows = CLOUDFLARE_MODES.into_iter().zip(*counts)
                            .filter(|(_, count)| *count != ConfiguredTunnels::default())
                            .map(|(mode, count)| view! {
                                <tr><th scope="row">{mode}</th><td>{count.enabled}</td><td>{count.disabled}</td></tr>
                            }).collect_view();
                        view! {
                            <div class="configuration-table">
                                <table aria-label="Cloudflare Tunnel 启动配置统计">
                                    <thead><tr><th scope="col">"隧道模式"</th><th scope="col">"配置启用"</th>
                                        <th scope="col">"配置停用"</th></tr></thead>
                                    <tbody>{rows}</tbody>
                                </table>
                            </div>
                        }.into_any()
                    }
                })
            }}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflare_startup_counts_project_only_fixed_modes_and_switches() {
        let entries = serde_json::from_str(
            r#"[
            {"mode":"token","enable":true,"name":"https://private.example","key":"fixture"},
            {"mode":"token","enable":false,"group":"private group"},
            {"mode":"quick","enable":true,"runtimeActive":false},
            {"mode":"future","enable":true,"quickUrl":"https://private.example"},
            {"enable":false}
        ]"#,
        )
        .unwrap();
        assert_eq!(
            cloudflare_startup_counts(entries).unwrap(),
            [
                ConfiguredTunnels {
                    enabled: 1,
                    disabled: 1
                },
                ConfiguredTunnels {
                    enabled: 1,
                    disabled: 0
                },
                ConfiguredTunnels {
                    enabled: 1,
                    disabled: 1
                },
            ]
        );
        assert_eq!(
            cloudflare_startup_counts(Vec::new()).unwrap(),
            [ConfiguredTunnels::default(); 3]
        );
    }

    #[test]
    fn cloudflare_startup_counts_require_a_bounded_typed_inventory() {
        for malformed in [
            r#"{}"#,
            r#"[{"enable":"true","mode":"token"}]"#,
            r#"[{"mode":"token"}]"#,
            r#"[{"enable":false,"mode":1}]"#,
        ] {
            assert!(serde_json::from_str::<Vec<CloudflareTunnel>>(malformed).is_err());
        }
        let entries = (0..=MAX_CLOUDFLARE_TUNNELS)
            .map(|_| CloudflareTunnel {
                enable: true,
                mode: Some(CloudflareMode::Token),
            })
            .collect();
        assert!(matches!(
            cloudflare_startup_counts(entries),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn distinguishes_runtime_availability_from_activity() {
        let frp: FrpStatus =
            serde_json::from_str(r#"{"configured":true,"readOnly":true,"runtimeAvailable":false}"#)
                .unwrap();
        let cloudflare: CloudflareStatus =
            serde_json::from_str(r#"{"configured":true,"readOnly":true,"runtimeActive":false}"#)
                .unwrap();
        assert_eq!(frp.labels(), ["已配置", "只读", "未接入", "—"]);
        assert_eq!(cloudflare.labels(), ["已配置", "只读", "未运行", "—"]);
        assert_eq!(
            result_labels(Some(&Err(Error::Http(404)))),
            ["接口未提供", "—", "—", "—"]
        );
    }

    #[test]
    fn cloudflare_program_label_requires_consistent_managed_evidence() {
        use serde_json::json;

        let labels = |active, connector| {
            serde_json::from_value::<CloudflareStatus>(json!({
                "configured": true,
                "readOnly": true,
                "runtimeActive": active,
                "connector": connector,
            }))
            .unwrap()
            .labels()
        };
        let mut connector = json!({
            "running": true,
            "pid": 7,
            "failed": false,
            "programPinConfigured": true,
            "runningProgramVerified": true,
            "quickUrl": "https://private.example",
        });
        assert_eq!(
            labels(true, connector.clone()),
            ["已配置", "只读", "运行中", "进程由已校验副本启动"]
        );
        let unknown = "运行程序校验状态未知";
        assert_eq!(labels(false, connector.clone())[3], unknown);
        for (field, invalid_value) in [
            ("pid", json!(0)),
            ("failed", json!(true)),
            ("programPinConfigured", json!(false)),
            ("runningProgramVerified", json!(false)),
            ("runningProgramVerified", json!("true")),
        ] {
            let mut inconsistent = connector.clone();
            inconsistent[field] = invalid_value;
            assert_eq!(
                labels(true, inconsistent),
                ["已配置", "只读", "运行中", unknown]
            );
        }
        assert_eq!(labels(true, json!({"running": true, "pid": 7}))[3], unknown);

        connector["programPinConfigured"] = json!(false);
        connector["runningProgramVerified"] = json!(false);
        assert_eq!(labels(true, connector)[3], "进程启动时未校验");
        assert_eq!(
            labels(
                false,
                json!({
                    "running": false,
                    "programPinConfigured": true,
                    "runningProgramVerified": false,
                }),
            )[3],
            "已配置摘要校验，当前无运行进程"
        );
    }
}
