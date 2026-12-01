use leptos::prelude::*;
use serde::Deserialize;

use super::status;
use crate::api::{self, Error};

const MAX_BACKEND_ROWS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Window {
    Hour,
    SixHours,
    Day,
}

impl Window {
    const ALL: [Self; 3] = [Self::Hour, Self::SixHours, Self::Day];

    fn tag(self) -> &'static str {
        match self {
            Self::Hour => "1h",
            Self::SixHours => "6h",
            Self::Day => "24h",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Hour => "最近 1 小时",
            Self::SixHours => "最近 6 小时",
            Self::Day => "最近 24 小时",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    listener: String,
    site: String,
    range: String,
    summary: Summary,
    backends: Vec<Backend>,
    backends_truncated: bool,
}

impl Snapshot {
    fn validate(self, listener: &str, site: &str, window: Window) -> Result<Self, Error> {
        if self.listener == listener
            && self.site == site
            && self.range == window.tag()
            && self.backends.len() <= MAX_BACKEND_ROWS
        {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }

    fn healthy_backends(&self) -> usize {
        self.backends.iter().filter(|row| row.healthy).count()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    requests: u64,
    errors4xx: u64,
    errors5xx: u64,
    bytes_out: u64,
    overall_p95_ms: Option<f64>,
}

#[derive(Deserialize)]
struct Backend {
    healthy: bool,
}

pub(super) fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn stats_path(listener: &str, site: &str, window: Window) -> Option<String> {
    (valid_key(listener) && valid_key(site)).then(|| {
        format!(
            "api/webservice/stats?listener={listener}&site={site}&range={}",
            window.tag()
        )
    })
}

async fn read_snapshot(listener: &str, site: &str, window: Window) -> Result<Snapshot, Error> {
    let path = stats_path(listener, site, window).ok_or(Error::BadResponse)?;
    api::get::<Snapshot>(&path)
        .await?
        .validate(listener, site, window)
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
        Error::Http(403) => "当前会话无权读取站点统计。",
        Error::Http(404) => "当前站点暂无运行统计。请核对站点及统计设置是否已启用并生效。",
        _ => error.notice(),
    }
}

#[component]
pub(super) fn SiteStats(listener: String, site: String, name: String) -> impl IntoView {
    let window = RwSignal::new(Window::Hour);
    let read = Action::new_local(move |window: &Window| {
        let window = *window;
        let listener = listener.clone();
        let site = site.clone();
        async move { read_snapshot(&listener, &site, window).await }
    });
    // This component is mounted only after an explicit site selection.
    read.dispatch(Window::Hour);
    let windows = Window::ALL
        .into_iter()
        .map(|choice| {
            view! {
                <button class="quiet" type="button" disabled=move || read.pending().get()
                    aria-pressed=move || (window.get() == choice).to_string()
                    on:click=move |_| {
                        if !read.pending().get_untracked() && window.get_untracked() != choice {
                            window.set(choice);
                            read.dispatch(choice);
                        }
                    }>{choice.label()}</button>
            }
        })
        .collect_view();
    view! {
        <section id="site-statistics" class="configuration-panel" aria-labelledby="site-statistics-heading">
            <div class="list-toolbar">
                <h3 id="site-statistics-heading">"站点统计"</h3>
                <span>{name}</span>
            </div>
            <div class="list-toolbar" role="group" aria-label="统计时间窗口">
                {windows}
                <button class="quiet" type="button" disabled=move || read.pending().get()
                    on:click=move |_| {
                        if !read.pending().get_untracked() {
                            read.dispatch(window.get_untracked());
                        }
                    }>"刷新统计"</button>
            </div>
            {move || if read.pending().get() {
                status("正在读取站点统计…").into_any()
            } else {
                read.value().with(|result| match result {
                    Some(Ok(snapshot)) => show_snapshot(snapshot).into_any(),
                    Some(Err(error)) => status(read_notice(error)).into_any(),
                    None => status("正在读取站点统计…").into_any(),
                })
            }}
        </section>
    }
}

fn show_snapshot(snapshot: &Snapshot) -> impl IntoView + use<> {
    let summary = &snapshot.summary;
    let requests = summary.requests;
    let errors4xx = summary.errors4xx;
    let errors5xx = summary.errors5xx;
    let bytes_out = summary.bytes_out;
    let p95 = summary
        .overall_p95_ms
        .filter(|ms| ms.is_finite() && *ms >= 0.0)
        .map_or_else(|| "暂无采样".to_owned(), |ms| format!("{ms:.2} 毫秒"));
    let backends = if snapshot.backends.is_empty() {
        "暂无后端记录".to_owned()
    } else {
        format!(
            "{} / {}",
            snapshot.healthy_backends(),
            snapshot.backends.len()
        )
    };
    let truncated = snapshot.backends_truncated;
    view! {
        <div class="perf-card-body">
            <dl class="perf-readings">
                <div><dt>"请求数"</dt><dd>{requests}</dd></div>
                <div><dt>"4xx 请求"</dt><dd>{errors4xx}</dd></div>
                <div><dt>"5xx 请求"</dt><dd>{errors5xx}</dd></div>
                <div><dt>"已发送响应字节"</dt><dd>{bytes_out}</dd></div>
                <div><dt>"P95 响应头延迟"</dt><dd>{p95}</dd></div>
                <div><dt>"健康 / 已采集后端项"</dt><dd>{backends}</dd></div>
            </dl>
            {truncated.then(|| status("当前快照仅含部分后端统计项。"))}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_query_accepts_only_known_windows_and_unambiguous_keys() {
        for window in Window::ALL {
            assert_eq!(
                stats_path("edge-1", "site_2", window),
                Some(format!(
                    "api/webservice/stats?listener=edge-1&site=site_2&range={}",
                    window.tag()
                ))
            );
        }
        for key in ["", "a&range=24h", "b#other", "site%20two", "a/b", ".."] {
            assert!(stats_path(key, "site", Window::Hour).is_none());
            assert!(stats_path("edge", key, Window::Hour).is_none());
        }
    }

    #[test]
    fn stats_projection_checks_the_selected_identity_window_and_bound() {
        let response = r#"{
            "listener":"edge","site":"site","siteName":"unneeded","range":"6h",
            "summary":{"requests":0,"errors4xx":0,"errors5xx":0,"bytesOut":0,
                "overallP95Ms":null,"topIps":["unneeded"]},
            "backends":[{"healthy":true,"domainIndex":1},{"healthy":false,"url":"unneeded"}],
            "backendsTruncated":true
        }"#;
        let snapshot = serde_json::from_str::<Snapshot>(response)
            .unwrap()
            .validate("edge", "site", Window::SixHours)
            .unwrap();
        assert_eq!(snapshot.summary.requests, 0);
        assert_eq!(snapshot.summary.overall_p95_ms, None);
        assert_eq!(snapshot.healthy_backends(), 1);
        assert!(snapshot.backends_truncated);

        let mut snapshot: Snapshot = serde_json::from_str(response).unwrap();
        snapshot
            .backends
            .resize_with(MAX_BACKEND_ROWS + 1, || Backend { healthy: true });
        assert!(snapshot.validate("edge", "site", Window::SixHours).is_err());
        for (listener, site, window) in [
            ("different", "site", Window::SixHours),
            ("edge", "different", Window::SixHours),
            ("edge", "site", Window::Hour),
        ] {
            let snapshot: Snapshot = serde_json::from_str(response).unwrap();
            assert!(snapshot.validate(listener, site, window).is_err());
        }
    }
}
