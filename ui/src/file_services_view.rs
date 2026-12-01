use leptos::prelude::*;
use serde::{Deserialize, Deserializer, de::IgnoredAny};

use crate::api::{self, Error};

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
        let state = match (status.running, status.last_error) {
            (true, _) => "运行中",
            (false, true) => "运行异常",
            (false, false) => "未运行",
        };
        Ok(Snapshot {
            state,
            security,
            count_label,
            count: count.ok_or(Error::BadResponse)?,
            restarts,
        })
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
    tls_mode: Option<u8>,
    tls: Option<bool>,
    require_encryption: Option<bool>,
    active_shares: Option<u64>,
    restarts: Option<u64>,
}

fn error_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(Option::<IgnoredAny>::deserialize(deserializer)?.is_some())
}

struct Snapshot {
    state: &'static str,
    security: &'static str,
    count_label: &'static str,
    count: u64,
    restarts: Option<u64>,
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
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebdavPolicy {
    enable: bool,
    tls: bool,
    shared_users: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmbPolicy {
    enable: bool,
    require_encryption: bool,
    shared_users: bool,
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
pub fn FileServicesView() -> impl IntoView {
    view! {
        <section class="system-page" aria-labelledby="file-services-heading">
            <h1 id="file-services-heading">"文件服务"</h1>
            <ServiceCard service=Service::Ftp/>
            <ServiceCard service=Service::Webdav/>
            <ServiceCard service=Service::Smb/>
            <crate::shared_users_view::SharedUsersView/>
        </section>
    }
}

#[component]
fn ServiceCard(service: Service) -> impl IntoView {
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
                        Some(Ok(snapshot)) => snapshot_details(snapshot).into_any(),
                    })
                }}
            </div>
            <SavedPolicyPanel service name heading=policy_heading/>
        </section>
    }
}

fn snapshot_details(snapshot: &Snapshot) -> impl IntoView + use<> {
    let Snapshot {
        state,
        security,
        count_label,
        count,
        restarts,
    } = *snapshot;
    view! {
        <dl class="metrics">
            <div><dt>"运行状态"</dt><dd>{state}</dd></div>
            <div><dt>"传输安全"</dt><dd>{security}</dd></div>
            <div><dt>{count_label}</dt><dd>{count}</dd></div>
            {restarts.map(|count| view! { <div><dt>"重启次数"</dt><dd>{count}</dd></div> })}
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
    view! {
        <dl class="metrics">
            <div><dt>"监听启停"</dt><dd>{if enable { "已启用" } else { "已停用" }}</dd></div>
            <div><dt>"传输安全"</dt><dd>{security}</dd></div>
            <div><dt>"共享账号"</dt><dd>{if shared_users { "已启用" } else { "已停用" }}</dd></div>
            {ftp_details}
        </dl>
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
        let dav = Service::Webdav
            .snapshot(parse(
                r#"{"running":false,"activeConnections":0,"tls":true,"lastError":"/private/config"}"#,
            ))
            .unwrap();
        assert_eq!((dav.state, dav.security), ("运行异常", "启用 TLS"));
        let smb = Service::Smb
            .snapshot(parse(
                r#"{"running":false,"activeShares":7,"requireEncryption":true,"restarts":2,
                    "lastError":null,"skippedSharedUsers":[{"username":"private"}]}"#,
            ))
            .unwrap();
        assert_eq!((smb.state, smb.count, smb.restarts), ("未运行", 7, Some(2)));
        assert!(matches!(
            Service::Smb.snapshot(parse(
                r#"{"running":true,"tls":false,"activeConnections":2}"#
            )),
            Err(Error::BadResponse)
        ));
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
}
