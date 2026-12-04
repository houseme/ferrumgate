use std::net::IpAddr;

use leptos::prelude::*;
use serde::Deserialize;

use super::{notice, status};
use crate::api::{self, Error};

#[derive(Deserialize)]
struct Inventory {
    addresses: Vec<InterfaceAddress>,
    truncated: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InterfaceAddress {
    name: String,
    address: IpAddr,
    prefix_length: u8,
    index: Option<u32>,
    loopback: bool,
    state: State,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Up,
    Down,
    #[serde(other)]
    Unknown,
}

impl Inventory {
    fn checked(self) -> Result<Self, Error> {
        if self.addresses.len() > 256 || self.addresses.iter().any(|entry| !entry.valid()) {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

impl InterfaceAddress {
    fn valid(&self) -> bool {
        self.prefix_length <= if self.address.is_ipv4() { 32 } else { 128 }
            && !self.name.is_empty()
            && self.name.len() <= 128
            && !self.name.chars().any(char::is_control)
            && self.loopback == self.address.is_loopback()
            && self.index != Some(0)
    }
}

#[component]
pub(super) fn InterfacesView() -> impl IntoView {
    let read = Action::new_local(|_: &()| async move {
        api::get::<Inventory>("api/nettools/interfaces")
            .await?
            .checked()
    });
    view! {
        <section class="configuration-panel" aria-labelledby="nettools-interfaces-heading"
            aria-busy=move || read.pending().get().to_string()>
            <div class="configuration-toolbar">
                <h3 id="nettools-interfaces-heading">"本机网卡地址"</h3>
                <button type="button" class="quiet" disabled=move || read.pending().get()
                    on:click=move |_| {
                        if !read.pending().get_untracked() {
                            read.dispatch(());
                        }
                    }>
                    {move || if read.value().with(Option::is_some) { "刷新网卡地址" } else { "读取网卡地址" }}
                </button>
            </div>
            <div aria-live="polite">
                {move || {
                    if read.pending().get() {
                        return status("正在读取本机网卡地址…").into_any();
                    }
                    read.value().with(|snapshot| match snapshot.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => status(notice(error, "此实例未提供网卡地址查询。")).into_any(),
                        Some(Ok(inventory)) => rows(inventory),
                    })
                }}
            </div>
        </section>
    }
}

fn rows(inventory: &Inventory) -> AnyView {
    if inventory.addresses.is_empty() {
        return status("暂无本机网卡地址。").into_any();
    }
    let entries = inventory
        .addresses
        .iter()
        .map(|entry| {
            let name = entry.name.clone();
            let address = format!("{}/{}", entry.address, entry.prefix_length);
            let state = match entry.state {
                State::Up => "已启用",
                State::Down => "已停用",
                State::Unknown => "状态未知",
            };
            let index = entry.index.map(|index| format!("接口编号 {index}"));
            let loopback = entry.loopback.then_some("回环");
            view! {
                <li>
                    <strong>{name}</strong> " " <code>{address}</code> " " <span>{state}</span>
                    {index.map(|index| view! { " " <span>{index}</span> })}
                    {loopback.map(|label| view! { " " <span>{label}</span> })}
                </li>
            }
        })
        .collect_view();
    view! {
        <ul>{entries}</ul>
        {inventory.truncated.then(|| status("仅显示排序后的前 256 条地址。"))}
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_rejects_inconsistent_loopback_and_out_of_range_prefix() {
        let decode = |prefix, loopback| {
            serde_json::from_value::<Inventory>(serde_json::json!({
                "addresses": [{"name": "lo", "address": "::1", "prefixLength": prefix,
                    "index": 1, "loopback": loopback, "state": "up"}], "truncated": false
            }))
            .expect("inventory fixture")
            .checked()
        };
        assert!(decode(128, true).is_ok());
        assert!(decode(129, true).is_err());
        assert!(decode(128, false).is_err());
    }
}
