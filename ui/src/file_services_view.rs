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
    fn card(self) -> (&'static str, &'static str) {
        match self {
            Self::Ftp => ("FTP", "file-service-ftp-heading"),
            Self::Webdav => ("WebDAV", "file-service-webdav-heading"),
            Self::Smb => ("SMB", "file-service-smb-heading"),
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

    fn snapshot(self, status: RuntimeStatus) -> Result<Snapshot, Error> {
        let (security, count_label, count, restarts) = match self {
            Self::Ftp => (
                match status.tls_mode.ok_or(Error::BadResponse)? {
                    0 => "TLS 可选",
                    1 => "显式 FTPS",
                    2 => "隐式 FTPS",
                    _ => "未知",
                },
                "活动连接",
                status.active_connections,
                None,
            ),
            Self::Webdav => (
                if status.tls.ok_or(Error::BadResponse)? {
                    "启用 TLS"
                } else {
                    "未启用 TLS"
                },
                "活动连接",
                status.active_connections,
                None,
            ),
            Self::Smb => (
                if status.require_encryption.ok_or(Error::BadResponse)? {
                    "要求加密"
                } else {
                    "未要求加密"
                },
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

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "模块未配置或已停用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供该服务的状态接口。",
        _ => error.notice(),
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
    let (name, heading) = service.card();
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
}
