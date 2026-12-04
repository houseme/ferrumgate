use std::{cmp::Ordering, collections::BTreeSet};

use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    list::{Pager, filter_sorted},
};

const CONNECTIONS_PATH: &str = "api/webterminal/connections";
// Matches the production Web Terminal inventory limits.
const MAX_CONNECTIONS: usize = 500;
const MAX_NAME_CHARS: usize = 128;
const MAX_SFTP_ENTRIES: usize = 128;
const MAX_SFTP_NAME_BYTES: usize = 255;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Connection {
    key: Option<String>,
    name: String,
    kind: Kind,
    enable: bool,
    ssh_prerequisites: Option<Prerequisite>,
    auth_kind: Option<AuthKind>,
    trusted: Option<bool>,
    sftp_directory_configured: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Ssh,
    Telnet,
    Local,
    #[serde(other)]
    Unknown,
}

impl Kind {
    fn label(&self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Telnet => "Telnet",
            Self::Local => "本地",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Prerequisite {
    Configured,
    Disabled,
    UnsupportedProtocol,
    InvalidTarget,
    InvalidProxy,
    MissingHostKey,
    InvalidHostKey,
    InvalidPreset,
    MissingUsername,
    IncompleteCredential,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum AuthKind {
    Password,
    Key,
    Preset,
    #[serde(other)]
    Unknown,
}

impl Connection {
    fn prerequisite_label(&self) -> &'static str {
        match (&self.kind, self.enable, &self.ssh_prerequisites) {
            (_, false, _) => "已停用",
            (Kind::Telnet | Kind::Local, true, _) => "不适用",
            (Kind::Ssh, true, Some(Prerequisite::Configured)) => "SSH 前置配置齐全",
            (Kind::Ssh, true, Some(Prerequisite::InvalidTarget)) => "目标地址无效",
            (Kind::Ssh, true, Some(Prerequisite::InvalidProxy)) => "代理地址无效",
            (Kind::Ssh, true, Some(Prerequisite::MissingHostKey)) => "缺少主机密钥指纹",
            (Kind::Ssh, true, Some(Prerequisite::InvalidHostKey)) => "主机密钥指纹无效",
            (Kind::Ssh, true, Some(Prerequisite::InvalidPreset)) => "凭据预设无效",
            (Kind::Ssh, true, Some(Prerequisite::MissingUsername)) => "缺少用户名",
            (Kind::Ssh, true, Some(Prerequisite::IncompleteCredential)) => "凭据配置不完整",
            (Kind::Ssh | Kind::Unknown, true, _) => "配置状态未知",
        }
    }

    fn ssh_details(&self) -> Option<(&'static str, &'static str)> {
        if !matches!(self.kind, Kind::Ssh) {
            return None;
        }
        let auth = match &self.auth_kind {
            Some(AuthKind::Password) => "密码认证",
            Some(AuthKind::Key) => "密钥认证",
            Some(AuthKind::Preset) => "凭据预设",
            Some(AuthKind::Unknown) | None => "未知",
        };
        let host_key = match (&self.ssh_prerequisites, self.trusted) {
            (Some(Prerequisite::MissingHostKey), Some(true))
            | (Some(Prerequisite::Configured), Some(false)) => "声明状态未知",
            (Some(Prerequisite::MissingHostKey), _) => "缺少指纹",
            (Some(Prerequisite::InvalidHostKey), _) => "指纹格式无效",
            (_, Some(true)) => "已登记指纹",
            (_, Some(false)) => "未报告可用指纹",
            (_, None) => "声明状态未知",
        };
        Some((auth, host_key))
    }
}

fn inventory(mut connections: Vec<Connection>) -> Result<Vec<Connection>, Error> {
    if connections.len() > MAX_CONNECTIONS {
        return Err(Error::BadResponse);
    }
    for connection in &mut connections {
        let name: String = connection
            .name
            .chars()
            .filter(|&character| !character.is_control())
            .take(MAX_NAME_CHARS)
            .collect();
        connection.name = if name.trim().is_empty() {
            "未命名连接".to_owned()
        } else {
            name.trim().to_owned()
        };
    }
    Ok(connections)
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403..=405) => "Web 终端配置清单不可用，请核对模块配置和读取权限。",
        _ => error.notice(),
    }
}

fn sftp_key(connection: &Connection, connections: &[Connection]) -> Option<String> {
    let key = connection.key.as_ref()?;
    (connection.enable
        && matches!(connection.kind, Kind::Ssh)
        && connection.sftp_directory_configured == Some(true)
        && !key.is_empty()
        && key.len() <= MAX_NAME_CHARS
        && key
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
        && connections
            .iter()
            .filter(|row| row.key.as_ref() == Some(key))
            .count()
            == 1)
        .then(|| key.clone())
}

#[component]
pub fn WebTerminalView(administrator: bool) -> impl IntoView {
    let read = Action::new_local(|_: &()| async { inventory(api::get(CONNECTIONS_PATH).await?) });
    let query = RwSignal::new(String::new());
    let pager = Pager::new("gately.pageSize.webterminal.connections");

    view! {
        <section class="overview configuration-view" aria-labelledby="webterminal-heading"
            aria-busy=move || read.pending().get().to_string()>
            <div class="overview-heading">
                <h1 id="webterminal-heading">"Web 终端配置"</h1>
                <button type="button" class="quiet" disabled=move || read.pending().get()
                    on:click=move |_| {
                        if !read.pending().get_untracked() {
                            pager.reset();
                            read.dispatch(());
                        }
                    }>{move || if read.value().with(Option::is_some) { "刷新连接配置" } else { "读取连接配置" }}</button>
            </div>
            <p class="help">"前置条件来自读取时的配置快照，实际连接状态未知。"</p>
            {move || {
                if read.pending().get() {
                    return message("正在读取连接配置…").into_any();
                }
                read.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => message(notice(error)).into_any(),
                    Some(Ok(connections)) if connections.is_empty() => message("尚未配置终端连接。").into_any(),
                    Some(Ok(connections)) => view! {
                        <section class="module-panel configuration-panel" aria-label="连接配置清单">
                            <div class="list-toolbar">
                                <label for="webterminal-filter">"筛选连接名称"</label>
                                <input id="webterminal-filter" type="search" maxlength=MAX_NAME_CHARS
                                    prop:value=move || query.get()
                                    on:input=move |event| {
                                        query.set(event_target_value(&event));
                                        pager.reset();
                                    }/>
                            </div>
                            {connection_table(connections, &query.get(), pager, administrator)}
                        </section>
                    }.into_any(),
                })
            }}
        </section>
    }
}

fn message(text: &'static str) -> impl IntoView {
    view! { <p class="help" role="status">{text}</p> }
}

fn connection_table(
    connections: &[Connection],
    query: &str,
    pager: Pager,
    administrator: bool,
) -> AnyView {
    let matching = filter_sorted(
        connections,
        query,
        |row| [&row.name],
        |_, _| Ordering::Equal,
    );
    if matching.is_empty() {
        return message("没有匹配的终端连接。").into_any();
    }
    let page = pager.page(&matching);
    let rows = page
        .rows
        .iter()
        .map(|row| {
            let name = row.name.clone();
            let kind = row.kind.label();
            let enabled = if row.enable { "已启用" } else { "已停用" };
            let prerequisites = row.prerequisite_label();
            let ssh_details = row.ssh_details();
            let sftp = administrator.then(|| sftp_key(row, connections)).flatten();
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{kind}</td><td>{enabled}</td>
                    <td>
                        {prerequisites}
                        {ssh_details.map(|(auth, host_key)| view! {
                            <details>
                                <summary>"查看 SSH 配置详情"</summary>
                                <dl>
                                    <dt>"配置的认证方式"</dt><dd>{auth}</dd>
                                    <dt>"配置的主机密钥声明"</dt><dd>{host_key}</dd>
                                </dl>
                            </details>
                        })}
                        {sftp.map(|key| view! { <SftpDirectory key/> })}
                    </td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="终端连接及 SSH 前置条件">
                <thead><tr><th scope="col">"名称"</th><th scope="col">"协议"</th>
                    <th scope="col">"配置状态"</th><th scope="col">"SSH 前置条件"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {pager.controls("终端连接分页", matching.len(), page.number, page.count)}
    }
    .into_any()
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum EntryKind {
    Directory,
    File,
    Symlink,
    Other,
}

impl EntryKind {
    fn label(self) -> &'static str {
        match self {
            Self::Directory => "目录",
            Self::File => "文件",
            Self::Symlink => "符号链接",
            Self::Other => "其他",
        }
    }
}

#[derive(Deserialize)]
struct SftpEntry {
    name: String,
    kind: EntryKind,
}

#[derive(Deserialize)]
struct SftpListing {
    entries: Vec<SftpEntry>,
}

#[derive(Deserialize)]
struct SftpFile {
    name: String,
    kind: EntryKind,
    size: u64,
}

fn valid_entry_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() <= MAX_SFTP_NAME_BYTES
        && !name
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
}

fn validate_listing(listing: SftpListing) -> Result<SftpListing, Error> {
    let mut seen = BTreeSet::new();
    if listing.entries.len() > MAX_SFTP_ENTRIES
        || listing
            .entries
            .iter()
            .any(|entry| !valid_entry_name(&entry.name) || !seen.insert(&entry.name))
    {
        return Err(Error::BadResponse);
    }
    Ok(listing)
}

fn can_inspect(entry: &SftpEntry) -> bool {
    entry.kind == EntryKind::File
        && valid_entry_name(&entry.name)
        && !entry.name.contains(':')
        && !entry.name.ends_with('.')
        && entry.name.trim() == entry.name
}

fn validate_file(file: SftpFile, name: &str) -> Result<SftpFile, Error> {
    if file.kind == EntryKind::File && file.name == name {
        Ok(file)
    } else {
        Err(Error::BadResponse)
    }
}

fn sftp_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(403) => "SFTP 读取受权限或出站策略限制。",
        Error::Http(404) => "配置的目录或所选文件不可用。",
        Error::Http(409) => "连接配置或主机密钥已变化。",
        _ => error.notice(),
    }
}

#[component]
fn SftpDirectory(key: String) -> impl IntoView {
    let list_path = format!("api/webterminal/security/sftp-directory-list/{key}");
    let stat_path = format!("api/webterminal/security/sftp-file-stat/{key}");
    let list = Action::new_local(move |_: &()| {
        let path = list_path.clone();
        async move { validate_listing(api::post_without_body(&path).await?) }
    });
    let stat = Action::new_local(move |name: &String| {
        let path = stat_path.clone();
        let name = name.clone();
        async move {
            let file = api::post(&path, &serde_json::json!({"name": name})).await?;
            validate_file(file, &name)
        }
    });
    let busy = move || list.pending().get() || stat.pending().get();

    view! {
        <details>
            <summary>"SFTP 目录"</summary>
            <button type="button" class="quiet" disabled=busy on:click=move |_| {
                if !busy() {
                    stat.value().set(None);
                    list.value().set(None);
                    list.dispatch(());
                }
            }>"读取目录"</button>
            {move || list.pending().get().then(|| message("正在读取 SFTP 目录…"))}
            {move || list.value().with(|result| match result.as_ref() {
                None => ().into_any(),
                Some(Err(error)) => message(sftp_notice(error)).into_any(),
                Some(Ok(listing)) if listing.entries.is_empty() => message("目录为空。").into_any(),
                Some(Ok(listing)) => view! {
                    <ul>
                        {listing.entries.iter().map(|entry| {
                            let name = entry.name.clone();
                            let label = entry.kind.label();
                            let inspect = can_inspect(entry).then(|| {
                                let name = name.clone();
                                view! {
                                    <button type="button" class="quiet" disabled=busy
                                        aria-label=format!("读取 {name} 的文件信息")
                                        on:click=move |_| {
                                            if !busy() {
                                                stat.value().set(None);
                                                stat.dispatch(name.clone());
                                            }
                                        }>"文件信息"</button>
                                }
                            });
                            view! { <li><bdi>{name}</bdi> " · " {label} {inspect}</li> }
                        }).collect_view()}
                    </ul>
                }.into_any(),
            })}
            {move || stat.pending().get().then(|| message("正在读取文件信息…"))}
            {move || stat.value().with(|result| match result.as_ref() {
                None => ().into_any(),
                Some(Err(error)) => message(sftp_notice(error)).into_any(),
                Some(Ok(file)) => view! {
                    <p class="help" role="status"><bdi>{file.name.clone()}</bdi> " · " {file.size} " 字节"</p>
                }.into_any(),
            })}
        </details>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn directory_action_requires_an_unambiguous_route_safe_configured_target() {
        let row = |key, configured| {
            json!({
                "key": key, "name": "target", "kind": "ssh", "enable": true,
                "sftpDirectoryConfigured": configured
            })
        };
        let connections: Vec<Connection> = serde_json::from_value(json!([
            row("ready_1", true),
            row("../other", true),
            row("old", false),
            row("duplicate", true),
            row("duplicate", false),
        ]))
        .unwrap();
        assert_eq!(
            sftp_key(&connections[0], &connections).as_deref(),
            Some("ready_1")
        );
        for connection in &connections[1..] {
            assert!(sftp_key(connection, &connections).is_none());
        }
    }

    #[test]
    fn directory_observations_offer_only_safe_regular_names_for_metadata() {
        let listing = serde_json::from_value(json!({"entries":[
            {"name":"report.txt", "kind":"file"},
            {"name":"nested", "kind":"directory"},
            {"name":"report-link.txt", "kind":"symlink"},
            {"name":"drive:alias", "kind":"file"}
        ]}))
        .unwrap();
        let listing = validate_listing(listing).unwrap();
        assert!(can_inspect(&listing.entries[0]));
        assert!(listing.entries[1..].iter().all(|entry| !can_inspect(entry)));
        let invalid = json!({"name":"../secret", "kind":"file"});
        let duplicate = json!({"name":"report.txt", "kind":"file"});
        let excessive = vec![duplicate.clone(); MAX_SFTP_ENTRIES + 1];
        for entries in [vec![invalid], vec![duplicate.clone(), duplicate], excessive] {
            let listing = serde_json::from_value(json!({"entries": entries})).unwrap();
            assert!(matches!(validate_listing(listing), Err(Error::BadResponse)));
        }
        let file =
            serde_json::from_value(json!({"name":"other.txt", "kind":"file", "size":1})).unwrap();
        assert!(matches!(
            validate_file(file, "report.txt"),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn static_state_requires_ssh_and_enabled_and_accepts_older_inventory() {
        let connections = serde_json::from_value(json!([
            {"name":"ready","enable":true,"kind":"ssh","sshPrerequisites":"configured"},
            {"name":"host pin","enable":true,"kind":"ssh","sshPrerequisites":"missingHostKey"},
            {"name":"legacy","enable":true,"kind":"ssh","trusted":true},
            {"name":"disabled","enable":false,"kind":"ssh","sshPrerequisites":"configured"},
            {"name":"non-ssh","enable":true,"kind":"telnet","sshPrerequisites":"configured"},
            {"name":"future","enable":true,"kind":"ssh","sshPrerequisites":"futureState"},
            {"name":"future protocol","enable":true,"kind":"future","sshPrerequisites":"configured"},
            {"name":"conflicting flag","enable":true,"kind":"ssh","sshPrerequisites":"disabled"},
        ])).unwrap();
        let connections = inventory(connections).unwrap();
        assert_eq!(
            connections
                .iter()
                .map(Connection::prerequisite_label)
                .collect::<Vec<_>>(),
            [
                "SSH 前置配置齐全",
                "缺少主机密钥指纹",
                "配置状态未知",
                "已停用",
                "不适用",
                "配置状态未知",
                "配置状态未知",
                "配置状态未知"
            ]
        );
    }

    #[test]
    fn inventory_bounds_rows_and_projects_only_cleaned_labels() {
        let wire = json!({"name":" local\u{0000} inventory ","kind":"local","enable":false,
            "host":"internal.test","username":"fake-private","port":22,"authKind":"password"});
        let connections =
            inventory(serde_json::from_value(json!([wire.clone()])).unwrap()).unwrap();
        assert_eq!(connections[0].name, "local inventory");
        let excessive = serde_json::from_value(json!(vec![wire; MAX_CONNECTIONS + 1])).unwrap();
        assert!(matches!(inventory(excessive), Err(Error::BadResponse)));
    }

    #[test]
    fn ssh_details_use_only_known_declared_authentication_and_trust() {
        let wire = json!([
            {"name":"password","kind":"ssh","enable":true,"authKind":"password","trusted":true,"sshPrerequisites":"configured","host":"internal.test","password":"secret-fixture"},
            {"name":"invalid pin","kind":"ssh","enable":true,"authKind":"key","trusted":true,"sshPrerequisites":"invalidHostKey"},
            {"name":"disabled","kind":"ssh","enable":false,"authKind":"preset","trusted":false,"sshPrerequisites":"disabled"},
            {"name":"legacy","kind":"ssh","enable":true},
            {"name":"future auth","kind":"ssh","enable":true,"authKind":"future","trusted":false,"sshPrerequisites":"configured"},
            {"name":"conflicting missing pin","kind":"ssh","enable":true,"trusted":true,"sshPrerequisites":"missingHostKey"},
            {"name":"telnet","kind":"telnet","enable":true,"authKind":"password","trusted":true},
        ]);
        let result = inventory(serde_json::from_value(wire).unwrap()).unwrap();
        assert_eq!(
            result
                .iter()
                .map(Connection::ssh_details)
                .collect::<Vec<_>>(),
            [
                Some(("密码认证", "已登记指纹")),
                Some(("密钥认证", "指纹格式无效")),
                Some(("凭据预设", "未报告可用指纹")),
                Some(("未知", "声明状态未知")),
                Some(("未知", "声明状态未知")),
                Some(("未知", "声明状态未知")),
                None,
            ],
        );
    }
}
