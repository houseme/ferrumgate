use std::collections::BTreeMap;

use leptos::prelude::*;
use serde::Deserialize;

use super::{Load, Task, ddns_notice, status};
use crate::api::{self, Error};

const PROVIDERS_PATH: &str = "api/ddns/providers";

// These are the public identifiers in fg_dns::ALL_NAMES.
pub(super) const PROVIDER_NAMES: [&str; 36] = [
    "alidns",
    "aliesa",
    "baiducloud",
    "bunny",
    "callback",
    "cloudflare",
    "cloudns",
    "desec",
    "dnsla",
    "dnspod",
    "dnspodcom",
    "duckdns",
    "dynadot",
    "dyndns2",
    "dynv6",
    "edgeone",
    "eranet",
    "gandi",
    "gcore",
    "godaddy",
    "hipmdnsmgr",
    "huaweicloud",
    "namecheap",
    "namecom",
    "namesilo",
    "nowcn",
    "ns1",
    "ovh",
    "porkbun",
    "rainyun",
    "route53",
    "spaceship",
    "tencentcloud",
    "tnethk",
    "trafficroute",
    "vercel",
];

const CAPABILITIES: [&str; 4] = ["ACME DNS-01", "远端记录删除", "解析线路", "记录备注"];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProviderReply {
    name: String,
    available: bool,
    supports_acme: Option<bool>,
    supports_delete: Option<bool>,
    supports_line: Option<bool>,
    supports_remark: Option<bool>,
}

struct Provider {
    name: &'static str,
    capabilities: Option<[bool; CAPABILITIES.len()]>,
}

fn project_catalog(response: Vec<ProviderReply>) -> Result<Vec<Provider>, Error> {
    let mut seen = [false; PROVIDER_NAMES.len()];
    let mut providers = Vec::with_capacity(response.len().min(PROVIDER_NAMES.len()));
    for item in response {
        let Some(index) = PROVIDER_NAMES.iter().position(|&name| name == item.name) else {
            continue;
        };
        if std::mem::replace(&mut seen[index], true) {
            return Err(Error::BadResponse);
        }
        let capabilities = if item.available {
            Some([
                item.supports_acme.ok_or(Error::BadResponse)?,
                item.supports_delete.ok_or(Error::BadResponse)?,
                item.supports_line.ok_or(Error::BadResponse)?,
                item.supports_remark.ok_or(Error::BadResponse)?,
            ])
        } else {
            None
        };
        providers.push(Provider {
            name: PROVIDER_NAMES[index],
            capabilities,
        });
    }
    Ok(providers)
}

fn enabled_task_counts(tasks: &Load<Vec<Task>>) -> Option<BTreeMap<&'static str, usize>> {
    let Load::Ready(tasks) = tasks else {
        return None;
    };
    let mut counts = BTreeMap::new();
    for task in tasks {
        if task.enable
            && let Some(&name) = PROVIDER_NAMES.iter().find(|&&name| name == task.provider)
        {
            *counts.entry(name).or_default() += 1;
        }
    }
    Some(counts)
}

#[component]
pub(super) fn ProviderCatalog(tasks: RwSignal<Load<Vec<Task>>>) -> impl IntoView {
    let catalog = Action::new_local(|_: &()| async {
        api::get::<Vec<ProviderReply>>(PROVIDERS_PATH)
            .await
            .and_then(project_catalog)
            .map_err(|error| match error {
                Error::Http(403) => "DDNS 模块未启用，或当前会话无读取权限。",
                _ => ddns_notice(error, "此实例未提供 DNS 提供商清单。"),
            })
    });
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="ddns-provider-catalog-heading"
            aria-busy=move || catalog.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="ddns-provider-catalog-heading">"DNS 提供商能力"</h2>
                <button class="quiet" type="button" disabled=move || catalog.pending().get()
                    on:click=move |_| {
                        if !catalog.pending().get_untracked() {
                            catalog.dispatch(());
                        }
                    }>"读取提供商能力"</button>
            </div>
            {move || {
                if catalog.pending().get() {
                    return status("正在读取 DNS 提供商清单…");
                }
                catalog.value().with(|value| match value.as_ref() {
                    None => ().into_any(),
                    Some(Err(reason)) => status(reason),
                    Some(Ok(providers)) if providers.is_empty() => status("暂无已识别的 DNS 提供商。"),
                    Some(Ok(providers)) => {
                        let counts = tasks.with(enabled_task_counts);
                        catalog_table(providers, counts.as_ref()).into_any()
                    }
                })
            }}
        </section>
    }
}

fn catalog_table(
    providers: &[Provider],
    counts: Option<&BTreeMap<&'static str, usize>>,
) -> impl IntoView + use<> {
    let rows = providers
        .iter()
        .map(|provider| {
            let name = provider.name;
            let compiled = provider.capabilities.is_some();
            let enabled_tasks = counts.map_or_else(
                || "不可用".to_owned(),
                |counts| counts.get(name).copied().unwrap_or(0).to_string(),
            );
            let capabilities = match provider.capabilities {
                Some(caps) => {
                    let labels = CAPABILITIES
                        .into_iter()
                        .zip(caps)
                        .filter_map(|(label, supported)| supported.then_some(label))
                        .collect::<Vec<_>>();
                    if labels.is_empty() {
                        "无附加能力".into()
                    } else {
                        labels.join("、")
                    }
                }
                None => "—".into(),
            };
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{if compiled { "已编译" } else { "未编译" }}</td>
                    <td>{capabilities}</td>
                    <td>{enabled_tasks}</td>
                </tr>
            }
        })
        .collect_view();
    let compiled = providers
        .iter()
        .filter(|row| row.capabilities.is_some())
        .count();
    let summary = format!("已编译 {compiled} 种，共 {} 种。", providers.len());
    view! {
        <p class="configuration-message" role="status">{summary}</p>
        <div class="configuration-table">
            <table aria-label="DNS 提供商能力清单">
                <thead><tr><th scope="col">"提供商"</th><th scope="col">"编译状态"</th>
                    <th scope="col">"支持的能力"</th>
                    <th scope="col">"配置已启用的任务数"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_enabled_current_tasks_for_recognized_providers_only() {
        let task = |key, provider, enable| {
            serde_json::from_value::<Task>(serde_json::json!({
                "key": key,
                "name": key,
                "enable": enable,
                "group": "",
                "provider": provider,
                "recordCount": 0,
            }))
            .unwrap()
        };
        let tasks = Load::Ready(vec![
            task("wan", "cloudflare", true),
            task("backup", "cloudflare", true),
            task("draft", "cloudflare", false),
            task("disabled", "dnspod", false),
            task("unknown", "https://private.invalid/", true),
            task("disabled-build", "route53", true),
        ]);
        assert_eq!(
            enabled_task_counts(&tasks),
            Some(BTreeMap::from([("cloudflare", 2), ("route53", 1)]))
        );
        assert_eq!(
            enabled_task_counts(&Load::Ready(Vec::new())),
            Some(BTreeMap::new())
        );
        assert_eq!(enabled_task_counts(&Load::Pending), None);
        assert_eq!(enabled_task_counts(&Load::Failed("fixture")), None);
    }

    #[test]
    fn projects_the_compiled_and_omitted_provider_wire_shapes() {
        let parse = |body| serde_json::from_str::<Vec<ProviderReply>>(body).unwrap();
        let rows = project_catalog(parse(
            r#"[
            {"name":"cloudflare","available":true,"supportsAcme":true,"supportsDelete":true,
                "supportsLine":false,"supportsRemark":true,"title":"fixture heading",
                "docUrl":"https://private.invalid/","extra":[{"placeholder":"fixture credential"}]},
            {"name":"route53","available":false},
            {"name":"https://private.invalid/","available":true}
        ]"#,
        ))
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "cloudflare");
        assert_eq!(rows[0].capabilities, Some([true, true, false, true]));
        assert_eq!(rows[1].name, "route53");
        assert_eq!(rows[1].capabilities, None);

        let all = serde_json::Value::Array(
            PROVIDER_NAMES
                .into_iter()
                .map(|name| serde_json::json!({"name":name,"available":false}))
                .collect(),
        );
        let all = serde_json::from_value(all).unwrap();
        assert_eq!(project_catalog(all).unwrap().len(), 36);
        for malformed in [
            r#"[{"name":"route53","available":false},{"name":"route53","available":false}]"#,
            r#"[{"name":"cloudflare","available":true,"supportsAcme":true}]"#,
        ] {
            assert!(matches!(
                project_catalog(parse(malformed)),
                Err(Error::BadResponse)
            ));
        }
    }
}
