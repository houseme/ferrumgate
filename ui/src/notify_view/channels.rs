use std::cmp::Ordering;

use leptos::prelude::*;
use serde::Deserialize;

use super::{CHANNEL_LIMIT, CHANNELS_PATH, valid_item_key, webhook_timeout::Editor};
use crate::{
    api::{self, Error},
    list::{Pager, filter_sorted},
};

#[derive(Deserialize)]
struct Channel {
    #[serde(default)]
    key: String,
    name: String,
    #[serde(default)]
    group: String,
    kind: ChannelKind,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ChannelKind {
    Webhook,
    Telegram,
    Bark,
    Ntfy,
    Gotify,
    Pushover,
    Discord,
    Slack,
    ServerChan,
    PushPlus,
    WeCom,
    DingTalk,
    Feishu,
    Email,
    #[serde(other)]
    Unknown,
}

impl ChannelKind {
    fn label(&self) -> &'static str {
        match self {
            Self::Webhook => "Webhook",
            Self::Telegram => "Telegram",
            Self::Bark => "Bark",
            Self::Ntfy => "ntfy",
            Self::Gotify => "Gotify",
            Self::Pushover => "Pushover",
            Self::Discord => "Discord",
            Self::Slack => "Slack",
            Self::ServerChan => "Server酱",
            Self::PushPlus => "PushPlus",
            Self::WeCom => "企业微信",
            Self::DingTalk => "钉钉",
            Self::Feishu => "飞书",
            Self::Email => "邮件",
            Self::Unknown => "未知类型",
        }
    }
}

fn display_label(value: String, maximum: usize, empty: &'static str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        empty.into()
    } else if trimmed.len() > maximum * 4
        || trimmed.chars().count() > maximum
        || trimmed.contains(['/', '\\'])
        || trimmed.chars().any(char::is_control)
    {
        "内容不可显示".into()
    } else if trimmed.len() == value.len() {
        value
    } else {
        trimmed.to_owned()
    }
}

fn project_channels(channels: Vec<Channel>) -> Result<Vec<Channel>, Error> {
    if channels.len() > CHANNEL_LIMIT {
        return Err(Error::BadResponse);
    }
    Ok(channels
        .into_iter()
        .map(|channel| Channel {
            name: display_label(channel.name, 128, "未命名渠道"),
            group: display_label(channel.group, 64, ""),
            ..channel
        })
        .collect())
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取通知渠道。",
        Error::Http(404) => "当前实例未提供通知渠道清单。",
        _ => error.notice(),
    }
}

fn editable_webhook<'a>(channels: &'a [Channel], key: &str) -> Option<&'a Channel> {
    if !valid_item_key(key) {
        return None;
    }
    let mut matching = channels.iter().filter(|channel| channel.key == key);
    let channel = matching.next()?;
    (matching.next().is_none() && !channel.enable && matches!(channel.kind, ChannelKind::Webhook))
        .then_some(channel)
}

#[component]
pub(super) fn NotifyChannels(administrator: bool) -> impl IntoView {
    let channels = Action::new_local(|_: &()| async {
        api::get(CHANNELS_PATH).await.and_then(project_channels)
    });
    let query = RwSignal::new(String::new());
    let page = Pager::new("fg-notify-channels-page-size");
    let editor = administrator.then(Editor::new);
    let edit = editor.map(|editor| {
        Callback::new(move |key: String| {
            if channels.pending().get_untracked() || editor.busy_untracked() {
                return;
            }
            let name = channels.value().with_untracked(|result| {
                let channels = result.as_ref()?.as_ref().ok()?;
                editable_webhook(channels, &key).map(|channel| channel.name.clone())
            });
            if let Some(name) = name {
                editor.open(key, name);
            }
        })
    });

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="notify-channels-heading">
            <div class="overview-heading">
                <h2 id="notify-channels-heading">"通知渠道"</h2>
                <button type="button" class="quiet"
                    disabled=move || channels.pending().get() || editor.is_some_and(Editor::busy)
                    on:click=move |_| {
                        if !channels.pending().get_untracked()
                            && !editor.is_some_and(Editor::busy_untracked)
                        {
                            if let Some(editor) = editor {
                                editor.close();
                            }
                            page.reset();
                            channels.dispatch(());
                        }
                    }>
                    {move || if channels.value().with(Option::is_some) { "刷新通知渠道" } else { "读取通知渠道" }}
                </button>
            </div>
            {move || channels.value().with(|value| matches!(value, Some(Ok(_)))).then(|| view! {
                <div class="list-toolbar">
                    <label for="notify-channel-filter">"筛选渠道名称、类型或分组"</label>
                    <input id="notify-channel-filter" type="search" maxlength="128"
                        prop:value=move || query.get()
                        on:input=move |event| batch(|| {
                            query.set(event_target_value(&event));
                            page.reset();
                        })/>
                </div>
            })}
            {move || {
                if channels.pending().get() {
                    return status("正在读取通知渠道…");
                }
                channels.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Ok(channels)) if channels.is_empty() => status("暂无通知渠道。"),
                    Some(Ok(channels)) => channel_table(channels, &query.get(), page, editor.zip(edit)),
                    Some(Err(error)) => status(notice(error)),
                })
            }}
            {editor.map(Editor::view)}
        </section>
    }
}

fn channel_table(
    channels: &[Channel],
    query: &str,
    page: Pager,
    editor: Option<(Editor, Callback<String>)>,
) -> AnyView {
    let matched = filter_sorted(
        channels,
        query,
        |channel| {
            [
                channel.name.as_str(),
                channel.kind.label(),
                channel.group.as_str(),
            ]
        },
        |_, _| Ordering::Equal,
    );
    if matched.is_empty() {
        return status("没有匹配的通知渠道。");
    }
    let window = page.page(&matched);
    let rows = window
        .rows
        .iter()
        .map(|channel| {
            let name = channel.name.clone();
            let group = (!channel.group.is_empty()).then(|| channel.group.clone());
            let kind = channel.kind.label();
            let enabled = channel.enable;
            let edit = editor.map(|(editor, choose)| {
                editable_webhook(channels, &channel.key).map(|_| {
                    let key = channel.key.clone();
                    let label = format!("编辑 Webhook 超时 · {name}");
                    view! {
                        <button type="button" class="quiet" aria-label=label
                            aria-controls="notify-webhook-timeout" disabled=move || editor.busy()
                            on:click=move |_| choose.run(key.clone())>"编辑超时"</button>
                    }
                })
            });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{kind}</td>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span></td>
                    <td>{group.unwrap_or_else(|| "—".to_owned())}</td>
                    {edit.map(|button| view! { <td>{button}</td> })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="通知渠道">
                <thead><tr><th scope="col">"名称"</th><th scope="col">"类型"</th>
                    <th scope="col">"启用状态"</th><th scope="col">"分组"</th>
                    {editor.is_some().then(|| view! { <th scope="col">"操作"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {page.controls("通知渠道分页", matched.len(), window.number, window.count)}
    }
    .into_any()
}

fn status(message: &'static str) -> AnyView {
    view! { <p class="list-empty" role="status">{message}</p> }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_projects_safe_labels_in_saved_order() {
        let channels = serde_json::from_str(
            r#"[
                {"key":"first","name":" Zeta ","group":"ops","kind":"dingtalk","enable":true,
                 "config":{"url":"ignored","body":"ignored","secret":"ignored"},"remark":"ignored"},
                {"key":"second","name":"Alpha","group":"/private/fixture","kind":"wecom","enable":false},
                {"key":"third","name":" ","kind":"unrecognized","enable":false}
            ]"#,
        )
        .unwrap();
        let projected = project_channels(channels).unwrap();
        assert_eq!(
            projected
                .iter()
                .map(|channel| (
                    channel.name.as_str(),
                    channel.group.as_str(),
                    channel.kind.label(),
                    channel.enable
                ))
                .collect::<Vec<_>>(),
            [
                ("Zeta", "ops", "钉钉", true),
                ("Alpha", "内容不可显示", "企业微信", false),
                ("未命名渠道", "", "未知类型", false),
            ],
        );
    }

    #[test]
    fn rejects_inventory_larger_than_the_channel_contract() {
        let channels = (0..=CHANNEL_LIMIT)
            .map(|_| Channel {
                key: String::new(),
                name: "fixture".into(),
                group: String::new(),
                kind: ChannelKind::Webhook,
                enable: false,
            })
            .collect();
        assert!(project_channels(channels).is_err());
    }

    #[test]
    fn timeout_edit_requires_an_unambiguous_disabled_webhook_key() {
        let channels: Vec<Channel> = serde_json::from_str(
            r#"[
                {"key":"draft","name":"Draft","kind":"webhook","enable":false},
                {"key":"live","name":"Live","kind":"webhook","enable":true},
                {"key":"email","name":"Email","kind":"email","enable":false},
                {"key":"dup","name":"Duplicate","kind":"webhook","enable":false},
                {"key":"dup","name":"Other","kind":"email","enable":false},
                {"name":"Legacy","kind":"webhook","enable":false}
            ]"#,
        )
        .unwrap();
        assert_eq!(editable_webhook(&channels, "draft").unwrap().name, "Draft");
        for key in ["live", "email", "dup", "", "../draft", "batch-delete"] {
            assert!(editable_webhook(&channels, key).is_none(), "{key}");
        }
    }
}
