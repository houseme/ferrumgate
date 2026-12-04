use std::{
    collections::{BTreeSet, HashSet},
    net::SocketAddr,
};

use leptos::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{self, Error};
use crate::list::Pager;

const MAX_BATCH_KEYS: usize = 500;
const MAX_LISTENER_FINDINGS: usize = 128;
const MAX_COMBINED_REQUEST: usize = 32 * 1024;

#[derive(Deserialize)]
struct HoldStatus {
    active: bool,
    pending: Vec<serde::de::IgnoredAny>,
}

#[component]
pub fn ChangesetView() -> impl IntoView {
    let status = Action::new_local(|_: &()| api::get::<HoldStatus>("api/system/access-path"));
    view! {
        <section class="module-panel" aria-labelledby="changeset-heading"
            aria-busy=move || if status.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="changeset-heading">"批量变更暂缓状态"</h2>
                <button class="quiet" type="button" disabled=move || status.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() {
                            status.dispatch(());
                        }
                    }>
                    {move || if status.version().get() == 0 { "查看暂缓状态" } else { "刷新暂缓状态" }}
                </button>
            </div>
            {move || {
                if status.pending().get() {
                    return view! { <p class="help" role="status">"正在读取暂缓状态…"</p> }.into_any();
                }
                status.value().with(|value| match value {
                    None => ().into_any(),
                    Some(Ok(status)) => {
                        let label = if status.active { "暂缓已开启" } else { "暂缓未开启" };
                        let pending = status.pending.len();
                        view! {
                            <dl class="metrics system-details">
                                <div><dt>"暂缓状态"</dt><dd>{label}</dd></div>
                                <div><dt>"待处理项"</dt><dd>{pending}</dd></div>
                            </dl>
                        }.into_any()
                    }
                    Some(Err(error)) => {
                        let message = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            _ => error.notice(),
                        };
                        view! { <p class="help" role="status">{message}</p> }.into_any()
                    }
                })
            }}
            <ListenerBatchPreview/>
        </section>
    }
}

#[derive(Deserialize)]
struct SavedListener {
    key: String,
    name: String,
    enable: bool,
}

fn valid_rule_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn selectable_listeners(rules: &[SavedListener]) -> Vec<&SavedListener> {
    let mut keys = HashSet::new();
    let mut duplicates = HashSet::new();
    for rule in rules {
        if !keys.insert(rule.key.as_str()) {
            duplicates.insert(rule.key.as_str());
        }
    }
    rules
        .iter()
        .filter(|rule| {
            !rule.enable && valid_rule_key(&rule.key) && !duplicates.contains(rule.key.as_str())
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Module {
    Webservice,
    Portforward,
}

impl Module {
    const ALL: [Self; 2] = [Self::Webservice, Self::Portforward];

    fn name(self) -> &'static str {
        match self {
            Self::Webservice => "webservice",
            Self::Portforward => "portforward",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Webservice => "Web 监听器",
            Self::Portforward => "端口转发规则",
        }
    }

    fn inventory_path(self) -> &'static str {
        match self {
            Self::Webservice => "api/webservice/listeners",
            Self::Portforward => "api/portforward/rules",
        }
    }

    fn enable_path(self) -> &'static str {
        match self {
            Self::Webservice => "/api/webservice/listeners-enable",
            Self::Portforward => "/api/portforward/rules-enable",
        }
    }
}

#[derive(Clone, Debug)]
enum PreviewRequest {
    Single(Module, Value),
    Combined(Value),
}

fn batch_candidate(
    web: &BTreeSet<String>,
    forward: &BTreeSet<String>,
) -> Result<PreviewRequest, Error> {
    for keys in [web, forward] {
        if keys.len() > MAX_BATCH_KEYS || !keys.iter().all(|key| valid_rule_key(key)) {
            return Err(Error::Http(400));
        }
    }
    let single = |module: Module, keys: &BTreeSet<String>| {
        PreviewRequest::Single(
            module,
            json!({
                "method": "PUT",
                "path": module.enable_path(),
                "body": {"keys": keys, "enable": true},
            }),
        )
    };
    match (web.is_empty(), forward.is_empty()) {
        (true, true) => Err(Error::Http(400)),
        (true, false) => Ok(single(Module::Portforward, forward)),
        (false, true) => Ok(single(Module::Webservice, web)),
        (false, false) => {
            let body = json!({
                "scope": "combinedCandidates",
                "candidates": [
                    {"module": "webservice", "keys": web, "enable": true},
                    {"module": "portforward", "keys": forward, "enable": true},
                ]
            });
            if serde_json::to_vec(&body)
                .map_err(|_| Error::BadResponse)?
                .len()
                > MAX_COMBINED_REQUEST
            {
                return Err(Error::Http(413));
            }
            Ok(PreviewRequest::Combined(body))
        }
    }
}

#[derive(Deserialize)]
struct Risk {
    kind: String,
    module: String,
    addr: String,
    error: String,
}

struct ListenerFinding {
    transport: &'static str,
    address: SocketAddr,
}

fn listener_findings(module: Module, risks: Vec<Risk>) -> Option<Vec<ListenerFinding>> {
    if risks.len() > MAX_LISTENER_FINDINGS {
        return None;
    }
    risks
        .into_iter()
        .map(|risk| {
            if risk.kind != "listenUnavailable" || risk.module != module.name() {
                return None;
            }
            let transport = match risk.error.split_once(": ")?.0 {
                "TCP" => "TCP",
                "UDP" if module == Module::Portforward => "UDP",
                _ => return None,
            };
            Some(ListenerFinding {
                transport,
                address: risk.addr.parse().ok()?,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct CombinedResponse {
    scope: String,
    results: Vec<ModuleResult>,
}

#[derive(Deserialize)]
struct ModuleResult {
    module: Module,
    #[serde(flatten)]
    outcome: Outcome,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
enum Outcome {
    Checked,
    Findings { risks: Vec<Risk> },
    Missing,
    ConfigurationChanged,
    Invalid,
    Unavailable,
}

struct PreviewResult {
    module: Module,
    result: Result<Vec<ListenerFinding>, &'static str>,
}

fn combined_preview(response: CombinedResponse) -> Result<Vec<PreviewResult>, Error> {
    let Ok([first, second]) = <[_; 2]>::try_from(response.results) else {
        return Err(Error::BadResponse);
    };
    if response.scope != "combinedCandidates" || [first.module, second.module] != Module::ALL {
        return Err(Error::BadResponse);
    }
    [first, second]
        .into_iter()
        .map(|ModuleResult { module, outcome }| {
            let result = match outcome {
                Outcome::Checked => Ok(Vec::new()),
                Outcome::Findings { risks } if !risks.is_empty() => {
                    Ok(listener_findings(module, risks).ok_or(Error::BadResponse)?)
                }
                Outcome::Findings { .. } => return Err(Error::BadResponse),
                Outcome::Missing | Outcome::ConfigurationChanged => return Err(Error::Http(409)),
                Outcome::Invalid => Err("候选配置无法验证，请核对已保存配置。"),
                Outcome::Unavailable => Err("暂时无法预检此模块。"),
            };
            Ok(PreviewResult { module, result })
        })
        .collect()
}

async fn check_candidate(request: PreviewRequest) -> Result<Vec<PreviewResult>, Error> {
    match request {
        PreviewRequest::Combined(body) => {
            let response = api::post("api/system/changeset/listeners/preflight", &body).await?;
            combined_preview(response)
        }
        PreviewRequest::Single(module, body) => {
            let risks = api::post("api/system/access-path/check", &body).await?;
            let findings = listener_findings(module, risks).ok_or(Error::BadResponse)?;
            Ok(vec![PreviewResult {
                module,
                result: Ok(findings),
            }])
        }
    }
}

type Inventory = Action<(), Result<Vec<SavedListener>, Error>>;
type Selection = RwSignal<BTreeSet<String>>;

fn invalidate_stale_listeners(
    error: &Error,
    inventories: [Inventory; 2],
    selections: [Selection; 2],
) {
    if matches!(error, Error::Http(409)) {
        batch(|| {
            for (inventory, selection) in inventories.into_iter().zip(selections) {
                let _ = inventory.value().try_set(None);
                let _ = selection.try_update(BTreeSet::clear);
            }
        });
    }
}

#[component]
fn ListenerBatchPreview() -> impl IntoView {
    let inventories = Module::ALL.map(|module| {
        Action::new_local(move |_: &()| api::get::<Vec<SavedListener>>(module.inventory_path()))
    });
    let selections = [(); 2].map(|()| RwSignal::new(BTreeSet::new()));
    let preview = Action::new_local(move |request: &PreviewRequest| {
        let request = request.clone();
        async move {
            check_candidate(request)
                .await
                .inspect_err(|error| invalidate_stale_listeners(error, inventories, selections))
        }
    });
    let input_error = RwSignal::new(None);
    let pagers = [
        Pager::new("ferrumgate-web-batch-page-size"),
        Pager::new("ferrumgate-portforward-batch-page-size"),
    ];
    let busy = move || {
        inventories
            .iter()
            .any(|inventory| inventory.pending().get())
            || preview.pending().get()
    };

    view! {
        <section class="configuration-panel" aria-labelledby="listener-batch-preflight-heading"
            aria-busy=move || busy().to_string()>
            <div class="configuration-toolbar">
                <h3 id="listener-batch-preflight-heading">"监听批量启用预检"</h3>
                <button type="button" class="quiet" disabled=busy on:click=move |_| {
                    if !busy() {
                        batch(|| {
                            for ((inventory, selection), pager) in inventories.into_iter().zip(selections).zip(pagers) {
                                inventory.value().set(None);
                                selection.update(BTreeSet::clear);
                                pager.reset();
                                inventory.dispatch(());
                            }
                            preview.value().set(None);
                            input_error.set(None);
                        });
                    }
                }>{move || if inventories[0].version().get() == 0 { "读取停用监听" } else { "刷新停用监听" }}</button>
            </div>
            <p class="help">"选择已保存的停用项。两组各选至少一项时会同时试绑新增监听。"</p>
            {Module::ALL.into_iter().zip(inventories).zip(selections).zip(pagers).map(|(((module, inventory), selection), pager)| {
                let table_label = format!("可预检的停用{}", module.label());
                let pager_label = match module {
                    Module::Webservice => "Web 监听器预检分页",
                    Module::Portforward => "端口转发规则预检分页",
                };
                view! {
                    <div>
                    {move || inventory.value().with(|result| match result {
                    None => ().into_any(),
                    Some(Err(error)) => message(preview_error(error)).into_any(),
                    Some(Ok(loaded)) => {
                        let available = selectable_listeners(loaded);
                        if available.is_empty() {
                            return view! { <p class="help">{format!("没有可预检的停用{}。", module.label())}</p> }.into_any();
                        }
                        let page = pager.page(&available);
                        let rows = page.rows.iter().map(|rule| {
                            let key = rule.key.clone();
                            let checked_key = key.clone();
                            let limit_key = key.clone();
                            let label = rule.name.trim().chars().take(80).collect::<String>();
                            let label = if label.is_empty() { "未命名".to_owned() } else { label };
                            let aria_label = format!("选择 {label}（{key}）");
                            view! {
                                <tr>
                                    <td><input type="checkbox" aria-label=aria_label
                                        prop:checked=move || selection.with(|keys| keys.contains(&checked_key))
                                        disabled=move || busy() || selection.with(|keys|
                                            keys.len() >= MAX_BATCH_KEYS && !keys.contains(&limit_key))
                                        on:change=move |event| {
                                            if !busy() {
                                                selection.update(|keys| {
                                                    if !event_target_checked(&event) {
                                                        keys.remove(&key);
                                                    } else if keys.len() < MAX_BATCH_KEYS {
                                                        keys.insert(key.clone());
                                                    }
                                                });
                                                preview.value().set(None);
                                                input_error.set(None);
                                            }
                                        }/></td>
                                    <th scope="row">{label}</th><td><code>{rule.key.clone()}</code></td>
                                </tr>
                            }
                        }).collect_view();
                        view! {
                            <h4>{module.label()}</h4>
                            <div class="table-scroll">
                                <table aria-label=table_label.clone()>
                                    <thead><tr><th scope="col">"选择"</th><th scope="col">"名称"</th>
                                        <th scope="col">"标识"</th></tr></thead>
                                    <tbody>{rows}</tbody>
                                </table>
                            </div>
                            {pager.controls(pager_label, available.len(), page.number, page.count)}
                        }.into_any()
                    }
                })}
                </div>
                }
            }).collect_view()}
            <div class="configuration-toolbar">
                <span role="status">{move || format!("已选 Web {} 项，端口转发 {} 项", selections[0].with(BTreeSet::len), selections[1].with(BTreeSet::len))}</span>
                <button type="button" class="quiet"
                    disabled=move || busy() || selections.iter().all(|selection| selection.with(BTreeSet::is_empty))
                    on:click=move |_| {
                        if !busy() {
                            let result = selections[0].with_untracked(|web| {
                                selections[1].with_untracked(|forward| batch_candidate(web, forward))
                            });
                            preview.value().set(None);
                            match result {
                                Ok(request) => {
                                    input_error.set(None);
                                    preview.dispatch(request);
                                }
                                Err(error) => input_error.set(Some(preview_error(&error))),
                            }
                        }
                    }>"预检所选监听"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if inventories.iter().any(|inventory| inventory.pending().get()) {
                        return message("正在读取已保存的监听…").into_any();
                    }
                    if preview.pending().get() {
                        return message("正在预检新增监听…").into_any();
                    }
                    if let Some(error) = input_error.get() {
                        return message(error).into_any();
                    }
                    preview.value().with(|result| match result {
                        None => ().into_any(),
                        Some(Err(error)) => message(preview_error(error)).into_any(),
                        Some(Ok(results)) => results.iter().map(|result| {
                            let outcome = match &result.result {
                                Err(error) => message(error).into_any(),
                                Ok(findings) if findings.is_empty() => message("本次预检未报告新增监听冲突。").into_any(),
                                Ok(findings) => findings_table(findings),
                            };
                            view! { <div><h4>{result.module.label()}</h4>{outcome}</div> }
                        }).collect_view().into_any(),
                    })
                }}
            </div>
        </section>
    }
}

fn preview_error(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "所选监听或当前配置无法预检，请刷新清单后核对。",
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话或管理入口无权预检。",
        Error::Http(404) => "监听或预检接口不可用，请刷新清单。",
        Error::Http(409) => "监听配置已变化，请刷新清单后重新选择。",
        Error::Http(413) => "预检请求超过大小限制，请减少选择数量。",
        Error::Http(503) => "暂时无法预检所选监听，请稍后重试。",
        _ => error.notice(),
    }
}

fn message(text: &'static str) -> impl IntoView {
    view! { <p class="help" role="status">{text}</p> }
}

fn findings_table(findings: &[ListenerFinding]) -> AnyView {
    let rows = findings.iter().map(|finding| {
        let address = finding.address.to_string();
        let label = if finding.address.port() == 0 { "动态端口无法验证" } else { "临时绑定不可用" };
        view! { <tr><td>{finding.transport}</td><th scope="row">{address}</th><td>{label}</td></tr> }
    }).collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="不可用的候选监听">
                <thead><tr><th scope="col">"协议"</th><th scope="col">"候选监听"</th>
                    <th scope="col">"预检结果"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_preview_discards_both_saved_lists_and_selections() {
        Owner::new().with(|| {
            let inventories = ["old-web", "old-forward"].map(|key| {
                Action::new_local_with_value(
                    Some(Ok(vec![SavedListener {
                        key: key.to_owned(),
                        name: "previously saved".to_owned(),
                        enable: false,
                    }])),
                    |_: &()| async { unreachable!("invalidation must not reread inventories") },
                )
            });
            let selections = ["old-web", "old-forward"]
                .map(|key| RwSignal::new(BTreeSet::from([key.to_owned()])));

            for error in [Error::Http(404), Error::Http(503), Error::Connection] {
                invalidate_stale_listeners(&error, inventories, selections);
                assert!(
                    inventories
                        .iter()
                        .all(|inventory| inventory.value().with_untracked(Option::is_some))
                );
                assert!(
                    selections
                        .iter()
                        .all(|selection| !selection.with_untracked(BTreeSet::is_empty))
                );
            }

            let stale = Error::Http(409);
            invalidate_stale_listeners(&stale, inventories, selections);
            assert!(inventories.iter().all(|inventory| {
                inventory.value().with_untracked(Option::is_none)
                    && inventory.version().get_untracked() == 0
            }));
            assert!(
                selections
                    .iter()
                    .all(|selection| selection.with_untracked(BTreeSet::is_empty))
            );
            assert_eq!(
                preview_error(&stale),
                "监听配置已变化，请刷新清单后重新选择。"
            );
        });
    }

    #[test]
    fn preview_only_selects_unique_disabled_rules_with_valid_keys() {
        let rules: Vec<SavedListener> = serde_json::from_value(json!([
            {"key":"open","name":"enabled","enable": true},
            {"key":"a_01","name":"candidate","enable": false,"target_addresses":["hidden"]},
            {"key":"duplicate","name":"same key","enable": false},
            {"key":"duplicate","name":"same key","enable": true},
            {"key":"bad/key","name":"invalid","enable": false},
            {"key":"batch-delete","name":"reserved","enable": false}
        ]))
        .unwrap();

        assert_eq!(
            selectable_listeners(&rules)
                .iter()
                .map(|rule| rule.key.as_str())
                .collect::<Vec<_>>(),
            ["a_01"]
        );
        let empty = BTreeSet::new();
        let forward = BTreeSet::from(["a_01".to_owned()]);
        let web = BTreeSet::from(["landing".to_owned()]);
        let PreviewRequest::Single(Module::Portforward, single) =
            batch_candidate(&empty, &forward).unwrap()
        else {
            panic!("expected independent port forwarding request")
        };
        assert_eq!(
            single,
            json!({"method":"PUT","path":"/api/portforward/rules-enable",
                "body":{"keys":["a_01"],"enable":true}})
        );
        let PreviewRequest::Combined(joint) = batch_candidate(&web, &forward).unwrap() else {
            panic!("expected combined preflight request")
        };
        assert_eq!(
            joint,
            json!({"scope":"combinedCandidates","candidates":[
                {"module":"webservice","keys":["landing"],"enable":true},
                {"module":"portforward","keys":["a_01"],"enable":true}
            ]})
        );
        assert!(batch_candidate(&empty, &empty).is_err());
        assert!(batch_candidate(&BTreeSet::from(["other/path".to_owned()]), &forward).is_err());
        let limit: BTreeSet<_> = (0..MAX_BATCH_KEYS).map(|n| n.to_string()).collect();
        assert!(batch_candidate(&limit, &limit).is_ok());
        let excessive = limit.into_iter().chain(["extra".to_owned()]).collect();
        assert!(batch_candidate(&excessive, &forward).is_err());
        let long_keys: BTreeSet<_> = (0..MAX_BATCH_KEYS)
            .map(|number| format!("{number:064}"))
            .collect();
        assert!(matches!(
            batch_candidate(&long_keys, &long_keys),
            Err(Error::Http(413))
        ));
    }

    #[test]
    fn listener_preflight_limits_and_projects_only_known_finding_metadata() {
        let risk = |kind, module, addr, error| Risk {
            kind,
            module,
            addr,
            error,
        };
        let tcp = || {
            risk(
                "listenUnavailable".into(),
                "portforward".into(),
                "127.0.0.1:43210".into(),
                "TCP: private operating system error".into(),
            )
        };
        let udp = risk(
            "listenUnavailable".into(),
            "portforward".into(),
            "[::1]:0".into(),
            "UDP: not verified".into(),
        );
        let findings = listener_findings(Module::Portforward, vec![tcp(), udp]).unwrap();
        assert_eq!(
            (findings[0].transport, findings[0].address.port()),
            ("TCP", 43_210)
        );
        assert_eq!(
            (findings[1].transport, findings[1].address.port()),
            ("UDP", 0)
        );
        assert!(
            listener_findings(Module::Portforward, Vec::new())
                .unwrap()
                .is_empty()
        );
        assert!(
            listener_findings(
                Module::Portforward,
                (0..=MAX_LISTENER_FINDINGS).map(|_| tcp()).collect()
            )
            .is_none()
        );
        for altered in [
            Risk {
                kind: "futureRisk".into(),
                ..tcp()
            },
            Risk {
                module: "other".into(),
                ..tcp()
            },
            Risk {
                addr: "/private/path".into(),
                ..tcp()
            },
            Risk {
                error: "unknown: private diagnostic".into(),
                ..tcp()
            },
        ] {
            assert!(listener_findings(Module::Portforward, vec![tcp(), altered]).is_none());
        }
    }

    #[test]
    fn combined_response_distinguishes_conflicts_from_stale_or_unrecognized_snapshots() {
        let parse = |results| {
            serde_json::from_value::<CombinedResponse>(json!({
                "scope":"combinedCandidates","results":results
            }))
        };
        let web = json!({"module":"webservice","status":"checked"});
        let forward = json!({"module":"portforward","status":"findings","risks":[{
            "module":"portforward","kind":"listenUnavailable","addr":"127.0.0.1:1234",
            "error":"TCP: untrusted diagnostic"
        }]});
        let result = combined_preview(parse(json!([web, forward])).unwrap()).unwrap();
        assert_eq!(result[0].module, Module::Webservice);
        assert!(result[0].result.as_ref().unwrap().is_empty());
        assert_eq!(result[1].module, Module::Portforward);
        assert_eq!(result[1].result.as_ref().unwrap()[0].address.port(), 1234);

        for status in ["missing", "configurationChanged"] {
            let response = parse(json!([web, {"module":"portforward","status":status}])).unwrap();
            assert!(matches!(combined_preview(response), Err(Error::Http(409))));
        }
        for malformed in [json!([forward, web]), json!([web, web]), json!([web])] {
            assert!(matches!(
                combined_preview(parse(malformed).unwrap()),
                Err(Error::BadResponse)
            ));
        }
        assert!(
            parse(json!([web, {"module":"portforward","status":"ready","receipt":"opaque"}]))
                .is_err()
        );
    }
}
