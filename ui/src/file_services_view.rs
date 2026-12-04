use leptos::prelude::*;
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::Value;

use crate::api::{self, Error};

mod ftp_connection_limit;
mod ftp_timeouts;
mod smb_encryption;

#[derive(Clone, Copy)]
enum Service {
    Ftp,
    Webdav,
    Smb,
}

impl Service {
    fn card(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Ftp => (
                "FTP",
                "file-service-ftp-heading",
                "file-service-ftp-policy-heading",
            ),
            Self::Webdav => (
                "WebDAV",
                "file-service-webdav-heading",
                "file-service-webdav-policy-heading",
            ),
            Self::Smb => (
                "SMB",
                "file-service-smb-heading",
                "file-service-smb-policy-heading",
            ),
        }
    }

    async fn read(self) -> Result<Snapshot, Error> {
        let path = match self {
            Self::Ftp => "api/ftp/status",
            Self::Webdav => "api/webdav/status",
            Self::Smb => "api/smb/status",
        };
        let status = api::get::<RuntimeStatus>(path).await?;
        self.snapshot(status)
    }

    async fn read_saved_policy(self) -> Result<SavedPolicy, Error> {
        match self {
            Self::Ftp => api::get("api/ftp/settings").await.map(SavedPolicy::Ftp),
            Self::Webdav => api::get("api/webdav/settings")
                .await
                .map(SavedPolicy::Webdav),
            Self::Smb => api::get("api/smb/settings").await.map(SavedPolicy::Smb),
        }
    }

    fn snapshot(self, status: RuntimeStatus) -> Result<Snapshot, Error> {
        let (security, count_label, count, restarts) = match self {
            Self::Ftp => (
                ftp_tls_label(status.tls_mode.ok_or(Error::BadResponse)?),
                "活动连接",
                status.active_connections,
                None,
            ),
            Self::Webdav => (
                webdav_tls_label(status.tls.ok_or(Error::BadResponse)?),
                "活动连接",
                status.active_connections,
                None,
            ),
            Self::Smb => (
                smb_encryption_label(status.require_encryption.ok_or(Error::BadResponse)?),
                "活动共享",
                status.active_shares,
                Some(status.restarts.ok_or(Error::BadResponse)?),
            ),
        };
        let state = runtime_label(status.running, status.last_error);
        // The runtime samples the data counters independently of the control count.
        let ftp_data = match (
            self,
            status.active_data_transfers,
            status.data_idle_timeouts,
        ) {
            (Self::Ftp, Some(active), Some(idle_timeouts))
                if active <= u64::from(ftp_connection_limit::MAX_CONNECTIONS) =>
            {
                Some(FtpDataTransfers {
                    active,
                    idle_timeouts,
                })
            }
            (Self::Ftp, None, None) | (Self::Webdav | Self::Smb, _, _) => None,
            (Self::Ftp, _, _) => return Err(Error::BadResponse),
        };
        let ftp_control_tls = match (
            self,
            status.control_tls_handshake_failures,
            status.control_tls_handshake_timeouts,
        ) {
            (Self::Ftp, Some(failures), Some(timeouts)) => matches!(status.tls_mode, Some(0..=2))
                .then_some(FtpControlTls { failures, timeouts }),
            (Self::Ftp, None, None) | (Self::Webdav | Self::Smb, _, _) => None,
            (Self::Ftp, _, _) => return Err(Error::BadResponse),
        };
        let ftp_payload = match (self, status.data_bytes_received, status.data_bytes_sent) {
            (Self::Ftp, Some(received), Some(sent)) => Some(FtpPayloadBytes { received, sent }),
            (Self::Ftp, None, None) | (Self::Webdav | Self::Smb, _, _) => None,
            (Self::Ftp, _, _) => return Err(Error::BadResponse),
        };
        Ok(Snapshot {
            state,
            security,
            count_label,
            count: count.ok_or(Error::BadResponse)?,
            restarts,
            ftp_data,
            ftp_control_tls,
            ftp_payload,
            smb_program: matches!(self, Self::Smb).then(|| status.smb_program_labels()),
        })
    }
}

fn runtime_label(running: bool, has_error: bool) -> &'static str {
    match (running, has_error) {
        (true, _) => "运行中",
        (false, true) => "运行异常",
        (false, false) => "未运行",
    }
}

fn ftp_tls_label(mode: u8) -> &'static str {
    match mode {
        0 => "TLS 可选",
        1 => "显式 FTPS",
        2 => "隐式 FTPS",
        _ => "未知",
    }
}

fn webdav_tls_label(enabled: bool) -> &'static str {
    if enabled {
        "启用 TLS"
    } else {
        "未启用 TLS"
    }
}

fn smb_encryption_label(required: bool) -> &'static str {
    if required {
        "要求加密"
    } else {
        "未要求加密"
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeStatus {
    running: bool,
    #[serde(default, deserialize_with = "error_present")]
    last_error: bool,
    active_connections: Option<u64>,
    #[serde(default, deserialize_with = "present_counter")]
    active_data_transfers: Option<u64>,
    #[serde(default, deserialize_with = "present_counter")]
    data_idle_timeouts: Option<u64>,
    #[serde(default, deserialize_with = "present_counter")]
    control_tls_handshake_failures: Option<u64>,
    #[serde(default, deserialize_with = "present_counter")]
    control_tls_handshake_timeouts: Option<u64>,
    #[serde(default, deserialize_with = "present_counter")]
    data_bytes_received: Option<u64>,
    #[serde(default, deserialize_with = "present_counter")]
    data_bytes_sent: Option<u64>,
    tls_mode: Option<u8>,
    tls: Option<bool>,
    require_encryption: Option<bool>,
    active_shares: Option<u64>,
    restarts: Option<u64>,
    pid: Option<Value>,
    program_pin_configured: Option<Value>,
    running_program_verified: Option<Value>,
}

impl RuntimeStatus {
    fn smb_program_labels(&self) -> (&'static str, &'static str) {
        let configured = self
            .program_pin_configured
            .as_ref()
            .and_then(Value::as_bool);
        let verified = self
            .running_program_verified
            .as_ref()
            .and_then(Value::as_bool);
        let has_valid_pid = self
            .pid
            .as_ref()
            .and_then(Value::as_u64)
            .is_some_and(|pid| (1..=u64::from(u32::MAX)).contains(&pid));
        let pin = match configured {
            Some(true) => "启动时已配置摘要校验",
            Some(false) => "启动时未配置摘要校验",
            None => "启动时的摘要配置未知",
        };
        let evidence = match (self.running, configured, verified) {
            (true, Some(true), Some(true)) if has_valid_pid && !self.last_error => {
                "进程由已校验副本启动"
            }
            (true, Some(false), Some(false)) if has_valid_pid && !self.last_error => {
                "进程启动时未校验"
            }
            (false, Some(_), Some(false)) if self.pid.is_none() => "无运行进程",
            _ => "运行程序校验状态未知",
        };
        (pin, evidence)
    }
}

fn error_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(Option::<IgnoredAny>::deserialize(deserializer)?.is_some())
}

fn present_counter<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FtpDataTransfers {
    active: u64,
    idle_timeouts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FtpControlTls {
    failures: u64,
    timeouts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FtpPayloadBytes {
    received: u64,
    sent: u64,
}

struct Snapshot {
    state: &'static str,
    security: &'static str,
    count_label: &'static str,
    count: u64,
    restarts: Option<u64>,
    ftp_data: Option<FtpDataTransfers>,
    ftp_control_tls: Option<FtpControlTls>,
    ftp_payload: Option<FtpPayloadBytes>,
    smb_program: Option<(&'static str, &'static str)>,
}

enum SavedPolicy {
    Ftp(FtpPolicy),
    Webdav(WebdavPolicy),
    Smb(SmbPolicy),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FtpPolicy {
    enable: bool,
    tls_mode: u8,
    shared_users: bool,
    disable_active_mode: bool,
    idle_timeout: u32,
    connection_timeout: u32,
    status: Option<ListenerStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebdavPolicy {
    enable: bool,
    tls: bool,
    shared_users: bool,
    status: Option<ListenerStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmbPolicy {
    enable: bool,
    require_encryption: bool,
    shared_users: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListenerStatus {
    running: Option<bool>,
    #[serde(default, deserialize_with = "error_present")]
    last_error: bool,
    tls_mode: Option<u8>,
    tls: Option<bool>,
}

struct PolicyComparison {
    state: &'static str,
    transport: Option<&'static str>,
    matching: Option<bool>,
}

fn policy_comparison(policy: &SavedPolicy) -> Option<PolicyComparison> {
    let (runtime, saved_transport, active_transport) = match policy {
        SavedPolicy::Ftp(policy) => {
            let runtime = policy.status.as_ref()?;
            (
                runtime,
                (policy.tls_mode <= 2).then(|| ftp_tls_label(policy.tls_mode)),
                runtime
                    .tls_mode
                    .filter(|&mode| mode <= 2)
                    .map(ftp_tls_label),
            )
        }
        SavedPolicy::Webdav(policy) => {
            let runtime = policy.status.as_ref()?;
            (
                runtime,
                Some(webdav_tls_label(policy.tls)),
                runtime.tls.map(webdav_tls_label),
            )
        }
        SavedPolicy::Smb(_) => return None,
    };
    let running = runtime.running?;
    Some(PolicyComparison {
        state: runtime_label(running, runtime.last_error),
        transport: running.then_some(active_transport.unwrap_or("未知")),
        matching: active_transport
            .filter(|_| running)
            .zip(saved_transport)
            .map(|(active, saved)| active == saved),
    })
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "模块未配置或已停用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供该服务的状态接口。",
        _ => error.notice(),
    }
}

fn saved_policy_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(404) => "此实例未提供该服务的已保存策略，或配置已移除。",
        Error::Http(503) => "配置读取繁忙，请稍后重试。",
        _ => notice(error),
    }
}

#[component]
pub fn FileServicesView(administrator: bool) -> impl IntoView {
    view! {
        <section class="system-page" aria-labelledby="file-services-heading">
            <h1 id="file-services-heading">"文件服务"</h1>
            <ServiceCard service=Service::Ftp administrator/>
            <ServiceCard service=Service::Webdav/>
            <ServiceCard service=Service::Smb administrator/>
            <crate::shared_users_view::SharedUsersView/>
        </section>
    }
}

#[component]
fn ServiceCard(service: Service, #[prop(default = false)] administrator: bool) -> impl IntoView {
    let (name, heading, policy_heading) = service.card();
    let button_label = format!("读取 {name} 状态");
    let status = Action::new_local(move |_: &()| async move { service.read().await });
    view! {
        <section class="module-panel" aria-labelledby=heading
            aria-busy=move || if status.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id=heading>{name}</h2>
                <button type="button" class="quiet" aria-label=button_label disabled=move || status.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() {
                            status.dispatch(());
                        }
                    }>"读取状态"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if status.pending().get() {
                        return view! { <p class="help">"正在读取状态…"</p> }.into_any();
                    }
                    status.value().with(|value| match value {
                        None => view! { <p class="help">"尚未读取状态。"</p> }.into_any(),
                        Some(Err(error)) => view! { <p class="help">{notice(error)}</p> }.into_any(),
                        Some(Ok(snapshot)) => snapshot_details(service, snapshot).into_any(),
                    })
                }}
            </div>
            <SavedPolicyPanel service name heading=policy_heading/>
            {matches!(service, Service::Ftp).then(|| view! {
                <ftp_connection_limit::ConnectionLimitPanel administrator/>
                <ftp_timeouts::TimeoutPanel administrator/>
            })}
            {matches!(service, Service::Smb).then(|| view! {
                <smb_encryption::EncryptionPanel administrator/>
            })}
        </section>
    }
}

fn snapshot_details(service: Service, snapshot: &Snapshot) -> impl IntoView + use<> {
    let Snapshot {
        state,
        security,
        count_label,
        count,
        restarts,
        ftp_data,
        ftp_control_tls,
        ftp_payload,
        smb_program,
    } = *snapshot;
    view! {
        <dl class="metrics">
            <div><dt>"运行状态"</dt><dd>{state}</dd></div>
            <div><dt>"传输安全"</dt><dd>{security}</dd></div>
            <div><dt>{count_label}</dt><dd>{count}</dd></div>
            {restarts.map(|count| view! { <div><dt>"重启次数"</dt><dd>{count}</dd></div> })}
            {smb_program.map(|(pin, evidence)| view! {
                <div><dt>"启动摘要策略"</dt><dd>{pin}</dd></div>
                <div><dt>"运行程序校验"</dt><dd>{evidence}</dd></div>
            })}
            {matches!(service, Service::Ftp).then(|| match ftp_data {
                Some(data) => view! {
                    <div><dt>"活动数据传输"</dt><dd>{data.active}</dd></div>
                    <div><dt>"运行期数据通道空闲超时次数"</dt><dd>{data.idle_timeouts}</dd></div>
                }.into_any(),
                None => view! {
                    <div><dt>"数据传输统计"</dt><dd>"不可用"</dd></div>
                }.into_any(),
            })}
            {matches!(service, Service::Ftp).then(|| match ftp_control_tls {
                Some(tls) => view! {
                    <div><dt>"运行期控制连接 TLS 握手失败次数"</dt><dd>{tls.failures}</dd></div>
                    <div><dt>"运行期控制连接 TLS 握手超时次数"</dt><dd>{tls.timeouts}</dd></div>
                }.into_any(),
                None => view! {
                    <div><dt>"控制连接 TLS 握手统计"</dt><dd>"不可用"</dd></div>
                }.into_any(),
            })}
            {matches!(service, Service::Ftp).then(|| match ftp_payload {
                Some(bytes) => view! {
                    <div><dt>"运行期数据载荷累计接收"</dt><dd>{format!("{} 字节", bytes.received)}</dd></div>
                    <div><dt>"运行期数据载荷累计发送"</dt><dd>{format!("{} 字节", bytes.sent)}</dd></div>
                }.into_any(),
                None => view! {
                    <div><dt>"数据载荷累计字节"</dt><dd>"不可用"</dd></div>
                }.into_any(),
            })}
        </dl>
    }
}

#[component]
fn SavedPolicyPanel(service: Service, name: &'static str, heading: &'static str) -> impl IntoView {
    let button_label = format!("读取 {name} 已保存策略");
    let policy = Action::new_local(move |_: &()| async move { service.read_saved_policy().await });
    view! {
        <section class="configuration-panel" aria-labelledby=heading
            aria-busy=move || if policy.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h3 id=heading>"已保存监听策略"</h3>
                <button type="button" class="quiet" aria-label=button_label
                    disabled=move || policy.pending().get()
                    on:click=move |_| {
                        if !policy.pending().get_untracked() {
                            policy.dispatch(());
                        }
                    }>"读取已保存策略"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if policy.pending().get() {
                        return Some(view! { <p class="help">"正在读取已保存策略…"</p> }.into_any());
                    }
                    policy.value().with(|value| value.as_ref().map(|result| match result {
                        Ok(policy) => saved_policy_details(policy).into_any(),
                        Err(error) => view! { <p class="help">{saved_policy_notice(error)}</p> }.into_any(),
                    }))
                }}
            </div>
        </section>
    }
}

fn saved_policy_details(policy: &SavedPolicy) -> impl IntoView + use<> {
    let (enable, shared_users, security, ftp_details) = match policy {
        SavedPolicy::Ftp(policy) => {
            let active_mode = if policy.disable_active_mode {
                "已禁用"
            } else {
                "未禁用"
            };
            let idle = policy.idle_timeout;
            let connect = policy.connection_timeout;
            let details = view! {
                <div><dt>"主动模式"</dt><dd>{active_mode}</dd></div>
                <div><dt>"空闲超时"</dt><dd>{idle}" 秒"</dd></div>
                <div><dt>"连接超时"</dt><dd>{connect}" 秒"</dd></div>
            };
            (
                policy.enable,
                policy.shared_users,
                ftp_tls_label(policy.tls_mode),
                Some(details),
            )
        }
        SavedPolicy::Webdav(policy) => (
            policy.enable,
            policy.shared_users,
            webdav_tls_label(policy.tls),
            None,
        ),
        SavedPolicy::Smb(policy) => (
            policy.enable,
            policy.shared_users,
            smb_encryption_label(policy.require_encryption),
            None,
        ),
    };
    let comparison = policy_comparison(policy);
    view! {
        <dl class="metrics">
            <div><dt>"监听启停"</dt><dd>{if enable { "已启用" } else { "已停用" }}</dd></div>
            <div><dt>"传输安全"</dt><dd>{security}</dd></div>
            <div><dt>"共享账号"</dt><dd>{if shared_users { "已启用" } else { "已停用" }}</dd></div>
            {ftp_details}
        </dl>
        {comparison.map(|comparison| view! {
            <section aria-label="运行与保存策略对照">
                <h4>"同次读取的运行状态"</h4>
                <dl class="metrics">
                    <div><dt>"运行状态"</dt><dd>{comparison.state}</dd></div>
                    {comparison.transport.map(|mode| view! { <div><dt>"运行传输安全"</dt><dd>{mode}</dd></div> })}
                    {comparison.matching.map(|matching| view! {
                        <div><dt>"与已保存传输策略"</dt><dd>{if matching { "一致" } else { "不同" }}</dd></div>
                    })}
                </dl>
            </section>
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_projection_uses_only_the_protocols_public_runtime_fields() {
        let parse = |body| serde_json::from_str::<RuntimeStatus>(body).unwrap();
        let ftp = Service::Ftp
            .snapshot(parse(
                r#"{"running":true,"activeConnections":3,"tlsMode":2,"listen":"127.0.0.1:2121"}"#,
            ))
            .unwrap();
        assert_eq!(
            (ftp.state, ftp.security, ftp.count),
            ("运行中", "隐式 FTPS", 3)
        );
        assert_eq!(ftp.ftp_data, None);
        assert_eq!(ftp.ftp_control_tls, None);
        assert_eq!(ftp.ftp_payload, None);
        assert_eq!(ftp.smb_program, None);
        let dav = Service::Webdav
            .snapshot(parse(
                r#"{"running":false,"activeConnections":0,"tls":true,"lastError":"/private/config",
                    "dataBytesReceived":9,"dataBytesSent":10}"#,
            ))
            .unwrap();
        assert_eq!((dav.state, dav.security), ("运行异常", "启用 TLS"));
        assert_eq!(dav.ftp_payload, None);
        assert_eq!(dav.smb_program, None);
        let smb = Service::Smb
            .snapshot(parse(
                r#"{"running":false,"activeShares":7,"requireEncryption":true,"restarts":2,
                    "lastError":null,"skippedSharedUsers":[{"username":"private"}]}"#,
            ))
            .unwrap();
        assert_eq!((smb.state, smb.count, smb.restarts), ("未运行", 7, Some(2)));
        assert_eq!(
            smb.smb_program,
            Some(("启动时的摘要配置未知", "运行程序校验状态未知"))
        );
        assert!(matches!(
            Service::Smb.snapshot(parse(
                r#"{"running":true,"tls":false,"activeConnections":2}"#
            )),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn smb_program_requires_consistent_managed_process_evidence() {
        let labels = |evidence: &str| {
            let status = serde_json::from_str(&format!(
                r#"{{"activeShares":3,"requireEncryption":true,"restarts":1,{evidence}}}"#
            ))
            .unwrap();
            let snapshot = Service::Smb.snapshot(status).unwrap();
            assert_eq!((snapshot.security, snapshot.count), ("要求加密", 3));
            snapshot.smb_program.unwrap()
        };
        assert_eq!(
            labels(
                r#""running":true,"pid":12,"programPinConfigured":true,"runningProgramVerified":true"#
            ),
            ("启动时已配置摘要校验", "进程由已校验副本启动")
        );
        assert_eq!(
            labels(
                r#""running":true,"pid":12,"programPinConfigured":false,"runningProgramVerified":false"#
            ),
            ("启动时未配置摘要校验", "进程启动时未校验")
        );
        assert_eq!(
            labels(r#""running":false,"programPinConfigured":true,"runningProgramVerified":false"#),
            ("启动时已配置摘要校验", "无运行进程")
        );
        for evidence in [
            r#""running":true,"programPinConfigured":true,"runningProgramVerified":true"#,
            r#""running":true,"pid":0,"programPinConfigured":true,"runningProgramVerified":true"#,
            r#""running":true,"pid":"12","programPinConfigured":true,"runningProgramVerified":true"#,
            r#""running":true,"pid":4294967296,"programPinConfigured":true,"runningProgramVerified":true"#,
            r#""running":true,"pid":12,"programPinConfigured":true,"runningProgramVerified":"true""#,
            r#""running":true,"pid":12,"programPinConfigured":true"#,
            r#""running":true,"pid":12,"programPinConfigured":false,"runningProgramVerified":true"#,
            r#""running":true,"pid":12,"programPinConfigured":true,"runningProgramVerified":true,"lastError":"managed SMB failed""#,
            r#""running":false,"pid":12,"programPinConfigured":true,"runningProgramVerified":false"#,
            r#""running":false,"programPinConfigured":true,"runningProgramVerified":true"#,
        ] {
            assert_eq!(labels(evidence).1, "运行程序校验状态未知", "{evidence}");
        }
    }

    #[test]
    fn ftp_data_counters_keep_zero_and_do_not_use_the_control_connection_sample() {
        let parse = |body| serde_json::from_str::<RuntimeStatus>(body).unwrap();
        let stopped = Service::Ftp
            .snapshot(parse(
                r#"{"running":false,"activeConnections":0,"tlsMode":0,
                    "activeDataTransfers":0,"dataIdleTimeouts":0}"#,
            ))
            .unwrap();
        assert_eq!(stopped.state, "未运行");
        assert_eq!(
            stopped.ftp_data,
            Some(FtpDataTransfers {
                active: 0,
                idle_timeouts: 0,
            })
        );

        let sampled = Service::Ftp
            .snapshot(parse(
                r#"{"running":true,"activeConnections":1,"tlsMode":1,
                    "activeDataTransfers":2,"dataIdleTimeouts":18446744073709551615}"#,
            ))
            .unwrap();
        assert_eq!(
            sampled.ftp_data,
            Some(FtpDataTransfers {
                active: 2,
                idle_timeouts: u64::MAX,
            })
        );
        assert_eq!(sampled.state, "运行中");
    }

    #[test]
    fn ftp_data_counters_require_a_complete_bounded_integer_pair() {
        for fields in [
            r#""activeDataTransfers":1"#,
            r#""dataIdleTimeouts":2"#,
            r#""activeDataTransfers":513,"dataIdleTimeouts":2"#,
        ] {
            let status = serde_json::from_str(&format!(
                r#"{{"running":true,"activeConnections":1,"tlsMode":0,{fields}}}"#,
            ))
            .unwrap();
            assert!(matches!(
                Service::Ftp.snapshot(status),
                Err(Error::BadResponse)
            ));
        }
        for fields in [
            r#""activeDataTransfers":null,"dataIdleTimeouts":2"#,
            r#""activeDataTransfers":-1,"dataIdleTimeouts":2"#,
            r#""activeDataTransfers":1.5,"dataIdleTimeouts":2"#,
            r#""activeDataTransfers":1,"dataIdleTimeouts":"2""#,
            r#""activeDataTransfers":1,"dataIdleTimeouts":18446744073709551616"#,
        ] {
            assert!(
                serde_json::from_str::<RuntimeStatus>(&format!(
                    r#"{{"running":true,"activeConnections":1,"tlsMode":0,{fields}}}"#,
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn ftp_control_tls_counters_keep_zero_for_known_tls_modes() {
        for (mode, security) in [(0, "TLS 可选"), (1, "显式 FTPS"), (2, "隐式 FTPS")] {
            let status = serde_json::from_str(&format!(
                r#"{{"running":false,"activeConnections":0,"tlsMode":{mode},
                    "controlTlsHandshakeFailures":0,"controlTlsHandshakeTimeouts":18446744073709551615}}"#
            ))
            .unwrap();
            let snapshot = Service::Ftp.snapshot(status).unwrap();
            assert_eq!((snapshot.state, snapshot.security), ("未运行", security));
            assert_eq!(snapshot.ftp_data, None);
            assert_eq!(
                snapshot.ftp_control_tls,
                Some(FtpControlTls {
                    failures: 0,
                    timeouts: u64::MAX,
                })
            );
        }

        let status = serde_json::from_str(
            r#"{"running":true,"activeConnections":1,"tlsMode":3,
                "activeDataTransfers":0,"dataIdleTimeouts":2,
                "controlTlsHandshakeFailures":4,"controlTlsHandshakeTimeouts":5}"#,
        )
        .unwrap();
        let snapshot = Service::Ftp.snapshot(status).unwrap();
        assert_eq!((snapshot.state, snapshot.security), ("运行中", "未知"));
        assert_eq!(
            snapshot.ftp_data,
            Some(FtpDataTransfers {
                active: 0,
                idle_timeouts: 2,
            })
        );
        assert_eq!(snapshot.ftp_control_tls, None);
    }

    #[test]
    fn ftp_control_tls_counters_require_an_exact_unsigned_integer_pair() {
        for fields in [
            r#""controlTlsHandshakeFailures":0"#,
            r#""controlTlsHandshakeTimeouts":0"#,
        ] {
            let status = serde_json::from_str(&format!(
                r#"{{"running":true,"activeConnections":1,"tlsMode":0,{fields}}}"#
            ))
            .unwrap();
            assert!(matches!(
                Service::Ftp.snapshot(status),
                Err(Error::BadResponse)
            ));
        }
        for fields in [
            r#""controlTlsHandshakeFailures":null,"controlTlsHandshakeTimeouts":0"#,
            r#""controlTlsHandshakeFailures":-1,"controlTlsHandshakeTimeouts":0"#,
            r#""controlTlsHandshakeFailures":1.5,"controlTlsHandshakeTimeouts":0"#,
            r#""controlTlsHandshakeFailures":0,"controlTlsHandshakeTimeouts":"2""#,
            r#""controlTlsHandshakeFailures":0,"controlTlsHandshakeTimeouts":18446744073709551616"#,
        ] {
            assert!(
                serde_json::from_str::<RuntimeStatus>(&format!(
                    r#"{{"running":true,"activeConnections":1,"tlsMode":0,{fields}}}"#
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn ftp_payload_counts_keep_zero_and_exact_integers_independent_of_other_statistics() {
        let status = serde_json::from_str(
            r#"{"running":true,"activeConnections":1,"tlsMode":1,
                "activeDataTransfers":0,"dataIdleTimeouts":2,
                "controlTlsHandshakeFailures":4,"controlTlsHandshakeTimeouts":5,
                "dataBytesReceived":9007199254740993,"dataBytesSent":18446744073709551615}"#,
        )
        .unwrap();
        let snapshot = Service::Ftp.snapshot(status).unwrap();
        assert_eq!(snapshot.state, "运行中");
        assert_eq!(
            snapshot.ftp_payload,
            Some(FtpPayloadBytes {
                received: 9_007_199_254_740_993,
                sent: u64::MAX,
            })
        );
        assert_eq!(
            snapshot.ftp_data,
            Some(FtpDataTransfers {
                active: 0,
                idle_timeouts: 2,
            })
        );
        assert_eq!(
            snapshot.ftp_control_tls,
            Some(FtpControlTls {
                failures: 4,
                timeouts: 5,
            })
        );

        let status = serde_json::from_str(
            r#"{"running":false,"activeConnections":0,"tlsMode":0,
                "dataBytesReceived":0,"dataBytesSent":0}"#,
        )
        .unwrap();
        let snapshot = Service::Ftp.snapshot(status).unwrap();
        assert_eq!(snapshot.state, "未运行");
        assert_eq!(
            snapshot.ftp_payload,
            Some(FtpPayloadBytes {
                received: 0,
                sent: 0,
            })
        );
        assert_eq!(snapshot.ftp_data, None);
        assert_eq!(snapshot.ftp_control_tls, None);
    }

    #[test]
    fn ftp_payload_counts_require_a_complete_unsigned_integer_pair() {
        for fields in [r#""dataBytesReceived":0"#, r#""dataBytesSent":0"#] {
            let status = serde_json::from_str(&format!(
                r#"{{"running":true,"activeConnections":1,"tlsMode":0,{fields}}}"#,
            ))
            .unwrap();
            assert!(matches!(
                Service::Ftp.snapshot(status),
                Err(Error::BadResponse)
            ));
        }
        for fields in [
            r#""dataBytesReceived":null,"dataBytesSent":0"#,
            r#""dataBytesReceived":-1,"dataBytesSent":0"#,
            r#""dataBytesReceived":1.5,"dataBytesSent":0"#,
            r#""dataBytesReceived":0,"dataBytesSent":"2""#,
            r#""dataBytesReceived":0,"dataBytesSent":18446744073709551616"#,
        ] {
            assert!(
                serde_json::from_str::<RuntimeStatus>(&format!(
                    r#"{{"running":true,"activeConnections":1,"tlsMode":0,{fields}}}"#,
                ))
                .is_err(),
                "{fields}",
            );
        }
    }

    #[test]
    fn saved_policy_projects_top_level_settings_independently_of_runtime_status() {
        let ftp: FtpPolicy = serde_json::from_str(
            r#"{"enable":false,"tlsMode":1,"idleTimeout":60,"connectionTimeout":5,
                "disableActiveMode":true,"sharedUsers":true,"listenIp":"127.0.0.1","port":2121,
                "users":[{"name":"fixture-account","password":"********","root":"/private/root"}],
                "status":{"running":true,"tlsMode":0,"activeConnections":17}}"#,
        )
        .unwrap();
        assert!(!ftp.enable && ftp.shared_users && ftp.disable_active_mode);
        assert_eq!(ftp_tls_label(ftp.tls_mode), "显式 FTPS");
        assert_eq!((ftp.idle_timeout, ftp.connection_timeout), (60, 5));

        let dav: WebdavPolicy = serde_json::from_str(
            r#"{"enable":true,"tls":true,"sharedUsers":false,"trustedProxies":["192.0.2.1"],
                "status":{"running":false,"tls":false,"lastError":"/private/root"}}"#,
        )
        .unwrap();
        assert!(dav.enable && !dav.shared_users);
        assert_eq!(webdav_tls_label(dav.tls), "启用 TLS");

        let smb: SmbPolicy = serde_json::from_str(
            r#"{"enable":false,"requireEncryption":true,"sharedUsers":true,"port":445,"mdns":false,
                "smbdPath":"/private/smbd","users":[{"name":"fixture-account","password":"********",
                    "root":"/private/share"}]}"#,
        )
        .unwrap();
        assert!(!smb.enable && smb.shared_users);
        assert_eq!(smb_encryption_label(smb.require_encryption), "要求加密");
    }

    #[test]
    fn saved_ftp_policy_compares_known_transport_modes_from_the_same_response() {
        let payload = r#"{"enable":true,"tlsMode":1,"idleTimeout":60,"connectionTimeout":5,
            "disableActiveMode":true,"sharedUsers":true,"status":{"running":true,
                "tlsMode":2,"listen":"127.0.0.1:2121","activeConnections":7,"lastError":"/private/root"}}"#;
        for (payload, mode, matching) in [
            (payload.to_owned(), "隐式 FTPS", Some(false)),
            (
                payload.replace("\"tlsMode\":2", "\"tlsMode\":1"),
                "显式 FTPS",
                Some(true),
            ),
            (
                payload.replace("\"tlsMode\":2", "\"tlsMode\":9"),
                "未知",
                None,
            ),
        ] {
            let policy = SavedPolicy::Ftp(serde_json::from_str(&payload).unwrap());
            let observed = policy_comparison(&policy).unwrap();
            assert_eq!(
                (observed.state, observed.transport, observed.matching),
                ("运行中", Some(mode), matching)
            );
        }
    }

    #[test]
    fn saved_webdav_policy_reports_stopped_or_missing_runtime_without_comparing_transport() {
        for (payload, expected) in [
            (
                r#"{"enable":true,"tls":true,"sharedUsers":false,"status":{"running":true,"tls":false}}"#,
                Some(("运行中", Some("未启用 TLS"), Some(false))),
            ),
            (
                r#"{"enable":true,"tls":true,"sharedUsers":false,"status":{"running":false,"tls":true,"lastError":"/private/root"}}"#,
                Some(("运行异常", None, None)),
            ),
            (
                r#"{"enable":false,"tls":true,"sharedUsers":false,"status":{"running":false,"tls":false}}"#,
                Some(("未运行", None, None)),
            ),
            (r#"{"enable":true,"tls":true,"sharedUsers":false}"#, None),
            (
                r#"{"enable":true,"tls":true,"sharedUsers":false,"status":{"tls":true}}"#,
                None,
            ),
        ] {
            let policy = SavedPolicy::Webdav(serde_json::from_str(payload).unwrap());
            assert_eq!(
                policy_comparison(&policy).map(|observed| (
                    observed.state,
                    observed.transport,
                    observed.matching
                )),
                expected
            );
        }
    }
}
