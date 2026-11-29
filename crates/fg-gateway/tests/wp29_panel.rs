//! Comprehensive unit & HTTP integration tests for WP-29 (Navigation Panel).
//!
//! Covers every test case specified in `docs/plan/WP-29-web-panel.md` §6 plus
//! URL scheme safety, HTML/CSS escaping, multi-theme rendering, auto-site
//! discovery, HTML bookmark import, and full Axum management routes over
//! `tokio::io::duplex` + `TowerToHyperService` (no OS loopback bind required).

use std::io::Write as _;
use std::net::IpAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use flate2::{Compression, write::DeflateEncoder};
use http_body_util::{BodyExt, Full};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde_json::{Value, json};

use fg_gateway::web::identity::Visitor;
use fg_gateway::web::model::{Listener, Site};
use fg_gateway::web::panel::{
    AltClick, BUILTIN_ICONS, ImportError, PANEL_CSP, Panel, PanelAlt, PanelBackground, PanelEngine,
    PanelIcon, PanelLink, PanelServeRequest, PanelStore, PanelStyle, PanelTheme, RenderCtx,
    build_auto_sites, escape_css_for_style_tag, extract_favicon_candidates_from_html,
    generate_favicon_from_icon, import_html_bookmarks, import_sunpanel_bytes, is_lan_ip, limits,
    mount_panel_routes, normalize_panel, render_html, serve_panel, validate_panel, validate_panels,
    validate_safe_url,
};
use fg_gateway::web::site::redirect::StunPart;

// ---------------------------------------------------------------------------
// HTTP/1.1 over tokio::io::duplex test harness (sandbox-safe)
// ---------------------------------------------------------------------------

async fn send_http(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
) -> (StatusCode, HeaderMap, Bytes) {
    let (client_io, server_io) = tokio::io::duplex(512 * 1024);
    let svc = TowerToHyperService::new(app.clone());
    tokio::spawn(async move {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), svc)
            .await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(body.into())).expect("build request");
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let resp_body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, resp_headers, resp_body)
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let body = payload.map(|v| v.to_string()).unwrap_or_default();
    let (status, _, bytes) = send_http(
        app,
        method,
        path,
        &[("content-type", "application/json")],
        body,
    )
    .await;
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn sample_panel(key: &str, name: &str) -> Panel {
    Panel {
        key: key.to_owned(),
        name: name.to_owned(),
        title: format!("{name} Title"),
        subtitle: "Fast homelab gateway".to_owned(),
        icon: "home".to_owned(),
        links: vec![PanelLink {
            name: "Docs".to_owned(),
            group: "Tools".to_owned(),
            description: "Internal documentation".to_owned(),
            url: "https://docs.example.com".to_owned(),
            lan_url: "http://192.168.10.20:8080".to_owned(),
            icon: "bookmark".to_owned(),
            ..PanelLink::default()
        }],
        ..Panel::default()
    }
}

fn make_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for &(name, raw, deflate) in entries {
        let offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let (method, data): (u16, Vec<u8>) = if deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(raw).expect("deflate write");
            (8, enc.finish().expect("deflate finish"))
        } else {
            (0, raw.to_vec())
        };
        let comp_size = data.len() as u32;
        let uncomp_size = raw.len() as u32;

        // Local file header
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&comp_size.to_le_bytes());
        out.extend_from_slice(&uncomp_size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&data);

        // Central directory header
        central.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&comp_size.to_le_bytes());
        central.extend_from_slice(&uncomp_size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// 1. Validation & Limits (WP-29 §6: panel_limits_validated)
// ---------------------------------------------------------------------------

#[test]
fn panel_limits_validated() {
    // 50 panels OK, 51 rejected.
    let fifty: Vec<Panel> = (0..limits::MAX_PANELS)
        .map(|i| Panel {
            key: format!("p{i:02}"),
            name: format!("Panel {i}"),
            ..Panel::default()
        })
        .collect();
    assert!(validate_panels(&fifty).is_empty());

    let mut fifty_one = fifty.clone();
    fifty_one.push(Panel {
        key: "p50".into(),
        name: "Panel 50".into(),
        ..Panel::default()
    });
    assert!(
        validate_panels(&fifty_one)
            .iter()
            .any(|p| p.field == "panels")
    );

    // 500 links OK, 501 rejected.
    let mut p = Panel {
        name: "Links".into(),
        links: (0..limits::MAX_LINKS_PER_PANEL)
            .map(|i| PanelLink {
                name: format!("L{i}"),
                url: format!("https://example.com/{i}"),
                ..PanelLink::default()
            })
            .collect(),
        ..Panel::default()
    };
    assert!(validate_panel(&p).is_empty());
    p.links.push(PanelLink {
        name: "Overflow".into(),
        url: "https://example.com/overflow".into(),
        ..PanelLink::default()
    });
    assert!(validate_panel(&p).iter().any(|pr| pr.field == "links"));

    // Name 64 vs 65, title 100 vs 101, text 200 vs 201, URL 2048 vs 2049.
    let mut ok = Panel {
        name: "a".repeat(limits::MAX_NAME_CHARS),
        title: "t".repeat(limits::MAX_TITLE_CHARS),
        subtitle: "s".repeat(limits::MAX_TEXT_CHARS),
        description: "d".repeat(limits::MAX_TEXT_CHARS),
        footer: "f".repeat(limits::MAX_TEXT_CHARS),
        remark: "r".repeat(limits::MAX_TEXT_CHARS),
        columns: limits::MAX_COLUMNS,
        mobile_columns: limits::MAX_MOBILE_COLUMNS,
        bg_dim: limits::MAX_BG_DIM,
        bg_blur: limits::MAX_BG_BLUR,
        background: Some(PanelBackground::Bytes(vec![
            0u8;
            limits::MAX_BACKGROUND_BYTES
        ])),
        custom_css: " ".repeat(limits::MAX_CUSTOM_CSS_BYTES),
        engines: (0..limits::MAX_ENGINES)
            .map(|i| PanelEngine {
                name: "e".repeat(limits::MAX_ENGINE_NAME_CHARS),
                url: format!("https://search.example.com/{i}?q={{q}}"),
            })
            .collect(),
        lan_cidrs: vec!["100.64.0.0/10".into(), "198.51.100.1".into()],
        auth_groups: vec!["g".repeat(limits::MAX_GROUP_CHARS)],
        links: vec![PanelLink {
            name: "n".repeat(limits::MAX_NAME_CHARS),
            url: format!(
                "https://example.com/{}",
                "x".repeat(limits::MAX_URL_BYTES - 20)
            ),
            icon: format!("text:{}", "A".repeat(limits::MAX_TEXT_ICON_CHARS)),
            alts: (0..limits::MAX_ALTS_PER_LINK)
                .map(|i| PanelAlt {
                    name: "a".repeat(limits::MAX_ALT_NAME_CHARS),
                    url: format!("https://alt{i}.example.com"),
                })
                .collect(),
            ..PanelLink::default()
        }],
        ..Panel::default()
    };
    assert!(
        validate_panel(&ok).is_empty(),
        "boundary values must pass: {:?}",
        validate_panel(&ok)
    );

    // Push every boundary over by 1.
    ok.name.push('x');
    ok.title.push('x');
    ok.subtitle.push('x');
    ok.description.push('x');
    ok.footer.push('x');
    ok.columns = limits::MAX_COLUMNS + 1;
    ok.mobile_columns = limits::MAX_MOBILE_COLUMNS + 1;
    ok.bg_dim = limits::MAX_BG_DIM + 1;
    ok.bg_blur = limits::MAX_BG_BLUR + 1;
    ok.background = Some(PanelBackground::Bytes(vec![
        0u8;
        limits::MAX_BACKGROUND_BYTES + 1
    ]));
    ok.custom_css.push('x');
    ok.engines.push(PanelEngine {
        name: "e".repeat(limits::MAX_ENGINE_NAME_CHARS + 1),
        url: "https://search.example.com/extra".into(),
    });
    ok.auth_groups.push("g".repeat(limits::MAX_GROUP_CHARS + 1));
    ok.links[0].url.push('x');
    ok.links[0].icon = format!("text:{}", "A".repeat(limits::MAX_TEXT_ICON_CHARS + 1));
    ok.links[0].alts.push(PanelAlt {
        name: "a".repeat(limits::MAX_ALT_NAME_CHARS + 1),
        url: "https://alt-overflow.example.com".into(),
    });
    let problems = validate_panel(&ok);
    for expected in [
        "name",
        "title",
        "subtitle",
        "description",
        "footer",
        "columns",
        "mobileColumns",
        "bgDim",
        "bgBlur",
        "background",
        "customCss",
        "engines",
        "authGroups[1]",
        "links[0].url",
        "links[0].icon",
        "links[0].alts",
    ] {
        assert!(
            problems.iter().any(|p| p.field == expected),
            "expected problem on '{expected}', got: {problems:?}"
        );
    }

    // Inline icons: single 96 KiB limit & 3 MiB combined limit.
    let chunk_96k = format!(
        "data:image/png;base64,{}",
        BASE64_STANDARD.encode(vec![0u8; limits::MAX_INLINE_ICON_BYTES])
    );
    let chunk_over_96k = format!(
        "data:image/png;base64,{}",
        BASE64_STANDARD.encode(vec![0u8; limits::MAX_INLINE_ICON_BYTES + 1])
    );

    let mut single_over = sample_panel("s1", "Single");
    single_over.links[0].icon = chunk_over_96k;
    assert!(
        validate_panel(&single_over)
            .iter()
            .any(|p| p.field == "links[0].icon")
    );

    // 32 * 96 KiB = 3072 KiB (exact 3 MiB) -> OK; 33 * 96 KiB -> rejected!
    let mut total_panel = Panel {
        name: "Icons".into(),
        links: (0..32)
            .map(|i| PanelLink {
                name: format!("I{i}"),
                url: format!("https://example.com/{i}"),
                icon: chunk_96k.clone(),
                ..PanelLink::default()
            })
            .collect(),
        ..Panel::default()
    };
    assert!(validate_panel(&total_panel).is_empty());
    total_panel.links.push(PanelLink {
        name: "I32".into(),
        url: "https://example.com/32".into(),
        icon: chunk_96k,
        ..PanelLink::default()
    });
    assert!(
        validate_panel(&total_panel)
            .iter()
            .any(|p| p.reason.contains("combined inline icons"))
    );
}

#[test]
fn url_scheme_safety_and_html_css_escaping() {
    for evil in [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(document.cookie)",
        "java\tscript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
    ] {
        assert!(validate_safe_url(evil, true).is_err(), "must reject {evil}");
    }

    let mut panel = sample_panel("sec", "Security");
    panel.links.push(PanelLink {
        name: "Evil".into(),
        url: "javascript:alert(1)".into(),
        ..PanelLink::default()
    });
    assert!(
        validate_panel(&panel)
            .iter()
            .any(|p| p.field == "links[1].url")
    );

    // Rendering escapes all HTML and `<` inside custom CSS.
    let clean_panel = Panel {
        name: "Safe".into(),
        title: "<img src=x onerror=alert(1)>".into(),
        subtitle: "A & B < C".into(),
        custom_css: ".card { color: red; }</style><script>alert(1)</script>".into(),
        footer: "<b>Footer</b>".into(),
        footer_url: "https://example.com/?x=1&y=2".into(),
        links: vec![PanelLink {
            name: "<script>bad</script>".into(),
            description: r#""quoted" & <tag>"#.into(),
            url: "https://example.com/?a=1&b=2".into(),
            ..PanelLink::default()
        }],
        ..Panel::default()
    };
    let escaped_css = escape_css_for_style_tag(&clean_panel.custom_css);
    assert!(!escaped_css.contains('<'));

    let visitor = Visitor::default();
    let html = render_html(&RenderCtx::simple(
        &clean_panel,
        false,
        false,
        &visitor,
        "en",
    ));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<img src=x"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("&lt;script&gt;bad&lt;/script&gt;"));
    assert!(html.contains("\\3c /style>\\3c script>alert(1)\\3c /script>"));
    assert!(html.contains("https://example.com/?a=1&amp;b=2"));
}

#[test]
fn multi_theme_and_style_rendering_snapshots() {
    let visitor = Visitor::default();
    for style in PanelStyle::ALL {
        for theme in [PanelTheme::Auto, PanelTheme::Light, PanelTheme::Dark] {
            let mut panel = sample_panel("t1", "ThemeTest");
            panel.skin = style.as_str().to_owned();
            panel.theme = theme.as_str().to_owned();
            panel.show_lang = true;
            panel.engines = vec![
                PanelEngine {
                    name: "DuckDuckGo".into(),
                    url: "https://duckduckgo.com/?q={q}".into(),
                },
                PanelEngine {
                    name: "GitHub".into(),
                    url: "https://github.com/search?q={q}".into(),
                },
            ];

            let html_en = render_html(&RenderCtx::simple(&panel, false, false, &visitor, "en-US"));
            assert!(html_en.contains(&format!(r#"data-skin="{}""#, style.as_str())));
            assert!(html_en.contains(&format!(r#"data-theme="{}""#, theme.as_str())));
            assert!(html_en.contains(r#"lang="en""#));
            assert!(html_en.contains(r#"href="https://docs.example.com""#));
            assert!(html_en.contains(r#"class="search-form""#));
            assert!(html_en.contains("data-engines="));
            assert!(!html_en.contains("<script"), "must work without JS");

            let html_zh = render_html(&RenderCtx::simple(&panel, false, false, &visitor, "zh-CN"));
            assert!(html_zh.contains(r#"lang="zh-CN""#));
            assert!(html_zh.contains("搜索"));
            assert!(html_zh.contains("公网"));
        }
    }
}

// ---------------------------------------------------------------------------
// 2. LAN, Auth, AuthGroups, Hidden, Alts, Variables (WP-29 §6)
// ---------------------------------------------------------------------------

#[test]
fn lan_visitor_gets_lan_url() {
    let mut panel = sample_panel("lan", "Home");
    panel.lan_cidrs = vec!["100.64.0.0/10".into()];

    // Tailscale CGNAT IP matches `lanCidrs`.
    let ts_ip: IpAddr = "100.64.10.5".parse().unwrap();
    assert!(is_lan_ip(ts_ip, &panel.lan_cidrs));

    let store = PanelStore::new(vec![panel]);
    let uri: Uri = "/".parse().unwrap();
    let headers = HeaderMap::new();
    let visitor = Visitor::default();

    let resp = serve_panel(
        &store,
        "lan",
        &PanelServeRequest {
            method: &Method::GET,
            uri: &uri,
            headers: &headers,
            host: "home.example.com",
            port: 443,
            client_ip: ts_ip,
            remote_ip: None,
            authed: false,
            identity: &visitor,
            wildcard_capture: None,
            stun_lookup: None,
        },
    );
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(PANEL_CSP)
    );

    let lan_panel = store.get("lan").unwrap();
    let ctx = RenderCtx::simple(&lan_panel, true, false, &visitor, "en");
    let html = render_html(&ctx);
    assert!(html.contains(r#"class="link-primary" href="http://192.168.10.20:8080""#));
    assert!(html.contains(r#"data-network="lan""#));
}

#[test]
fn non_lan_visitor_gets_public_url() {
    let mut panel = sample_panel("wan", "Home");
    panel.lan_cidrs = vec!["100.64.0.0/10".into()];

    let public_ip: IpAddr = "203.0.113.42".parse().unwrap();
    assert!(!is_lan_ip(public_ip, &panel.lan_cidrs));

    let visitor = Visitor::default();
    let ctx = RenderCtx::simple(&panel, false, false, &visitor, "en");
    let html = render_html(&ctx);

    assert!(html.contains(r#"href="https://docs.example.com""#));
    // Must NEVER leak the internal LAN address to non-LAN visitors!
    assert!(
        !html.contains("192.168.10.20"),
        "LAN URL leaked to public visitor: {html}"
    );
    assert!(html.contains(r#"data-network="wan""#));
}

#[test]
fn auth_only_link_absent_from_html_for_anonymous() {
    let mut panel = sample_panel("auth", "Portal");
    panel.links.push(PanelLink {
        name: "Secret Admin Console".into(),
        group: "Admin".into(),
        description: "Super secret backend".into(),
        url: "https://secret-admin.internal.example.com".into(),
        auth_only: true,
        ..PanelLink::default()
    });

    let anon = Visitor::default();
    let html = render_html(&RenderCtx::simple(&panel, false, false, &anon, "en"));

    assert!(html.contains("Docs"));
    assert!(!html.contains("Secret Admin Console"));
    assert!(!html.contains("Super secret backend"));
    assert!(!html.contains("secret-admin.internal.example.com"));
}

#[test]
fn auth_only_link_shown_for_authed_visitor() {
    let mut panel = sample_panel("auth", "Portal");
    panel.links.push(PanelLink {
        name: "Secret Admin Console".into(),
        group: "Admin".into(),
        url: "https://secret-admin.example.com".into(),
        auth_only: true,
        ..PanelLink::default()
    });

    let alice = Visitor {
        user: "alice".into(),
        display_name: "Alice".into(),
        groups: vec!["staff".into()],
        ..Visitor::default()
    };
    let html = render_html(&RenderCtx::simple(&panel, false, true, &alice, "en"));

    assert!(html.contains("Secret Admin Console"));
    assert!(html.contains("https://secret-admin.example.com"));
    assert!(html.contains("Alice"));
}

#[test]
fn auth_groups_filter_links() {
    let mut panel = sample_panel("grp", "Portal");
    panel.auth_groups = vec!["ops".into()];
    panel.links.push(PanelLink {
        name: "Ops Panel".into(),
        group: "Ops".into(),
        url: "https://ops.example.com".into(),
        auth_only: true,
        ..PanelLink::default()
    });
    panel.links.push(PanelLink {
        name: "Dev CI".into(),
        group: "Dev".into(),
        url: "https://ci.example.com".into(),
        auth_groups: vec!["dev".into()],
        ..PanelLink::default()
    });

    let guest = Visitor {
        user: "guest".into(),
        groups: vec!["viewer".into()],
        ..Visitor::default()
    };
    let html_guest = render_html(&RenderCtx::simple(&panel, false, true, &guest, "en"));
    assert!(html_guest.contains("Docs"));
    assert!(!html_guest.contains("Ops Panel"));
    assert!(!html_guest.contains("Dev CI"));

    let ops = Visitor {
        user: "bob".into(),
        groups: vec!["ops".into()],
        ..Visitor::default()
    };
    let html_ops = render_html(&RenderCtx::simple(&panel, false, true, &ops, "en"));
    assert!(html_ops.contains("Ops Panel"));
    assert!(!html_ops.contains("Dev CI"));

    let dev = Visitor {
        user: "carol".into(),
        groups: vec!["dev".into()],
        ..Visitor::default()
    };
    let html_dev = render_html(&RenderCtx::simple(&panel, false, true, &dev, "en"));
    assert!(!html_dev.contains("Ops Panel"));
    assert!(html_dev.contains("Dev CI"));
}

#[test]
fn hidden_link_never_rendered() {
    let mut panel = sample_panel("hid", "Portal");
    panel.links.push(PanelLink {
        name: "Archived App".into(),
        url: "https://archived.example.com".into(),
        hide: true,
        ..PanelLink::default()
    });

    let admin = Visitor {
        user: "admin".into(),
        groups: vec!["admin".into()],
        ..Visitor::default()
    };
    let html = render_html(&RenderCtx::simple(&panel, true, true, &admin, "en"));
    assert!(!html.contains("Archived App"));
    assert!(!html.contains("archived.example.com"));
}

#[test]
fn alt_addresses_rendered_as_selector() {
    let mut panel = sample_panel("alt", "MultiAddr");
    panel.alt_badge = true;
    panel.alt_click = AltClick::Menu;
    panel.links[0].alts = vec![
        PanelAlt {
            name: "IPv6".into(),
            url: "https://v6.docs.example.com".into(),
        },
        PanelAlt {
            name: "Mirror".into(),
            url: "https://mirror.docs.example.com".into(),
        },
    ];

    let visitor = Visitor::default();
    let html = render_html(&RenderCtx::simple(&panel, false, false, &visitor, "en"));
    assert!(html.contains(r#"<details class="alt-selector" open>"#));
    assert!(html.contains(r#"<summary class="alt-badge">Alternates (2)</summary>"#));
    assert!(html.contains(r#"href="https://v6.docs.example.com""#));
    assert!(html.contains(r#"href="https://mirror.docs.example.com""#));
}

#[test]
fn link_url_supports_stun_and_redirect_vars() {
    let panel = Panel {
        name: "Dynamic".into(),
        links: vec![
            PanelLink {
                name: "STUN Service".into(),
                url: "https://{host}:{STUN_home_PORT}/app".into(),
                alts: vec![PanelAlt {
                    name: "Direct".into(),
                    url: "http://{STUN_home_ADDR}/status".into(),
                }],
                ..PanelLink::default()
            },
            PanelLink {
                name: "Subdomain App".into(),
                url: "https://{1}.svc.example.com:{port}/from/{ClientIP}".into(),
                ..PanelLink::default()
            },
        ],
        ..Panel::default()
    };

    let visitor = Visitor::default();
    let stun = |rule: &str, part: StunPart| -> Option<String> {
        if rule == "home" {
            match part {
                StunPart::Port => Some("54321".into()),
                StunPart::Ip => Some("198.51.100.7".into()),
                StunPart::Addr => Some("198.51.100.7:54321".into()),
            }
        } else {
            None
        }
    };
    let ctx = RenderCtx {
        panel: &panel,
        visitor_lan: false,
        authed: false,
        identity: &visitor,
        lang: "en",
        host: "nav.example.com:443",
        port: 8443,
        path: "/",
        args: "",
        client_ip: Some("203.0.113.9".parse().unwrap()),
        remote_ip: None,
        wildcard_capture: Some("alpha"),
        auto_links: &[],
        stun_lookup: &stun,
    };

    let html = render_html(&ctx);
    assert!(html.contains(r#"href="https://nav.example.com:54321/app""#));
    assert!(html.contains(r#"href="http://198.51.100.7:54321/status""#));
    assert!(html.contains(r#"href="https://alpha.svc.example.com:8443/from/203.0.113.9""#));
}

#[tokio::test]
async fn disabled_panel_referenced_by_site() {
    let mut disabled = sample_panel("off01", "Maintenance Nav");
    disabled.enable = false;
    let store = PanelStore::new(vec![disabled]);
    let uri: Uri = "/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("zh-CN"));
    let visitor = Visitor::default();

    let resp = serve_panel(
        &store,
        "off01",
        &PanelServeRequest {
            method: &Method::GET,
            uri: &uri,
            headers: &headers,
            host: "nav.example.com",
            port: 443,
            client_ip: "203.0.113.1".parse().unwrap(),
            remote_ip: None,
            authed: false,
            identity: &visitor,
            wildcard_capture: None,
            stun_lookup: None,
        },
    );
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(PANEL_CSP)
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("面板已停用"));
    assert!(html.contains(r#"data-panel-status="disabled""#));

    // Missing panel returns 404.
    let missing = serve_panel(
        &store,
        "does-not-exist",
        &PanelServeRequest {
            method: &Method::GET,
            uri: &uri,
            headers: &headers,
            host: "nav.example.com",
            port: 443,
            client_ip: "203.0.113.1".parse().unwrap(),
            remote_ip: None,
            authed: false,
            identity: &visitor,
            wildcard_capture: None,
            stun_lookup: None,
        },
    );
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// 3. Delete reference guard, favicon, preview, Sun-Panel, CRUD over duplex
// ---------------------------------------------------------------------------

#[tokio::test]
async fn referenced_panel_cannot_be_deleted() {
    let store = Arc::new(
        PanelStore::new(vec![
            sample_panel("p_used", "Used Panel"),
            sample_panel("p_free", "Free Panel"),
        ])
        .with_site_refs(Arc::new(|key| {
            if key == "p_used" {
                vec![
                    "listener:web / site:portal (portal.example.com)".to_owned(),
                    "listener:lan / site:home".to_owned(),
                ]
            } else {
                Vec::new()
            }
        })),
    );
    let app = mount_panel_routes(Router::new(), store.clone());

    let (status, body) =
        send_json(&app, Method::DELETE, "/api/webservice/panels/p_used", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let err = body["error"].as_str().unwrap_or("");
    assert!(
        err.contains("portal.example.com"),
        "error must list referrer: {body}"
    );
    assert_eq!(body["references"].as_array().unwrap().len(), 2);
    assert!(store.get("p_used").is_some());

    // Batch delete including a referenced key must fail atomically without deleting `p_free`.
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/webservice/panels-delete",
        Some(json!({ "keys": ["p_free", "p_used"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("p_used"));
    assert!(store.get("p_free").is_some());
}

#[tokio::test]
async fn unreferenced_panel_deletable() {
    let store = Arc::new(PanelStore::new(vec![sample_panel("p_free", "Free Panel")]));
    let app = mount_panel_routes(Router::new(), store.clone());

    let (status, body) =
        send_json(&app, Method::DELETE, "/api/webservice/panels/p_free", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["removed"], 1);
    assert!(store.get("p_free").is_none());
}

#[tokio::test]
async fn favicon_generated_from_icon() {
    let icon = generate_favicon_from_icon("server", "Cluster", "#0ea5e9");
    assert!(icon.image.starts_with("data:image/svg+xml;base64,"));
    assert_eq!(icon.bg_color, "#0ea5e9");

    let store = Arc::new(PanelStore::new(vec![]));
    let app = mount_panel_routes(Router::new(), store);

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/webservice/panels/favicon",
        Some(json!({
            "icon": "home",
            "title": "My Gateway",
            "bgColor": "#10b981",
            "baseUrl": "https://service.example.com",
            "html": r#"<link rel="icon" href="/small.ico"><link rel="icon" type="image/svg+xml" href="/logo.svg">"#
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["favicon"]["image"]
            .as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    let candidates = body["candidates"].as_array().unwrap();
    assert_eq!(candidates[0]["url"], "https://service.example.com/logo.svg");

    let cands = extract_favicon_candidates_from_html("<title>No icon</title>", "https://a.test");
    assert_eq!(cands[0].url, "https://a.test/favicon.ico");
}

#[tokio::test]
async fn preview_does_not_modify_config() {
    let persists = Arc::new(AtomicUsize::new(0));
    let restarts = Arc::new(AtomicUsize::new(0));
    let p_count = persists.clone();
    let r_count = restarts.clone();

    let original = sample_panel("p1", "Original Name");
    let store = Arc::new(
        PanelStore::new(vec![original.clone()])
            .with_persist(Arc::new(move |_| {
                p_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
            .with_on_restart(Arc::new(move || {
                r_count.fetch_add(1, Ordering::SeqCst);
            })),
    );
    let app = mount_panel_routes(Router::new(), store.clone());

    // 1. Unsaved panel preview (`POST /api/webservice/panels/preview`)
    let mut unsaved = sample_panel("p1", "Unsaved Preview");
    unsaved.title = "Live Draft Title".into();
    let (status, headers, body) = send_http(
        &app,
        Method::POST,
        "/api/webservice/panels/preview?lang=zh&lan=1&authed=1&user=admin",
        &[("content-type", "application/json")],
        serde_json::to_vec(&unsaved).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(PANEL_CSP)
    );
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("Live Draft Title"));
    assert!(html.contains("http://192.168.10.20:8080"));
    assert!(html.contains("已登录"));

    // 2. Stored panel preview (`POST /api/webservice/panels/{key}/preview`)
    let (status2, _, body2) = send_http(
        &app,
        Method::POST,
        "/api/webservice/panels/p1/preview?lang=en",
        &[],
        Bytes::new(),
    )
    .await;
    assert_eq!(status2, StatusCode::OK);
    assert!(
        String::from_utf8(body2.to_vec())
            .unwrap()
            .contains("Original Name Title")
    );

    // Store untouched, zero persists, zero restarts.
    assert_eq!(store.get("p1").unwrap().name, "Original Name");
    assert_eq!(persists.load(Ordering::SeqCst), 0);
    assert_eq!(restarts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn sunpanel_v1_and_v2_import() {
    // Sun-Panel 1.x JSON export
    let v1_json = json!({
        "appName": "Sun-Panel-Config",
        "version": 1,
        "title": "Homelab V1",
        "description": "Migrated from 1.3",
        "customJs": "console.log('ignored')",
        "icons": [
            {
                "title": "Media",
                "children": [
                    {
                        "title": "Jellyfin",
                        "url": "https://jellyfin.example.com",
                        "lanUrl": "http://192.168.1.50:8096",
                        "description": "Movies & TV",
                        "openMethod": 1,
                        "icon": { "itemType": 1, "text": "JF", "backgroundColor": "#7c3aed" }
                    },
                    {
                        "title": "Bad Link",
                        "url": "javascript:alert(1)"
                    }
                ]
            }
        ]
    });
    let r1 = import_sunpanel_bytes(v1_json.to_string().as_bytes(), Some("v1.json"))
        .expect("v1 import succeeds");
    assert!(!r1.panel.enable, "imported panel must start disabled");
    assert!(r1.panel.name.contains("Sun-Panel"));
    assert_eq!(r1.imported_links, 1);
    assert_eq!(r1.imported_groups, 1);
    assert_eq!(r1.panel.links[0].name, "Jellyfin");
    assert_eq!(r1.panel.links[0].group, "Media");
    assert_eq!(r1.panel.links[0].lan_url, "http://192.168.1.50:8096");
    assert_eq!(r1.panel.links[0].icon, "text:JF");
    assert_eq!(r1.panel.links[0].color, "#7c3aed");
    assert!(r1.panel.links[0].same_tab);
    assert!(r1.unmapped_fields.iter().any(|f| f == "customJs"));
    assert_eq!(r1.warnings.len(), 1);

    // Sun-Panel 2.x ZIP export with deflate-compressed config.json + PNG image asset
    let v2_config = json!({
        "version": "2.0",
        "title": "Homelab V2",
        "widgets": ["clock"],
        "groups": [
            {
                "name": "Infra",
                "items": [
                    {
                        "name": "Proxmox",
                        "url": "https://pve.example.com",
                        "lanUrl": "https://10.0.0.10:8006",
                        "icon": { "src": "uploads/pve.png" }
                    },
                    {
                        "name": "Grafana",
                        "url": "https://grafana.example.com",
                        "icon": "mdi:chart"
                    }
                ]
            }
        ]
    });
    let fake_png: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-bytes";
    let zip_bytes = make_zip(&[
        ("config.json", v2_config.to_string().as_bytes(), true),
        ("uploads/pve.png", fake_png, true),
    ]);

    let store = Arc::new(PanelStore::new(vec![]));
    let app = mount_panel_routes(Router::new(), store.clone());

    let (status, _, resp_bytes) = send_http(
        &app,
        Method::POST,
        "/api/webservice/panels/sunpanel?filename=export-v2.zip",
        &[("content-type", "application/zip")],
        zip_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let report: Value = serde_json::from_slice(&resp_bytes).expect("json report");
    assert_eq!(report["importedLinks"], 2);
    assert_eq!(report["importedGroups"], 1);
    assert_eq!(report["panel"]["enable"], false);
    assert!(
        report["panel"]["links"][0]["icon"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64,")
    );
    assert_eq!(report["panel"]["links"][1]["icon"], "chart");
    assert!(
        report["unmappedFields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "widgets")
    );

    // Persisted into store as disabled panel.
    let key = report["panel"]["key"].as_str().unwrap();
    let saved = store.get(key).expect("imported panel stored");
    assert!(!saved.enable);
    assert_eq!(saved.links.len(), 2);
}

#[test]
fn sunpanel_zip_limits_enforced() {
    // 1. Path traversal rejected
    for evil_name in [
        "../config.json",
        "foo/../../etc/passwd",
        "/etc/passwd",
        r"uploads\evil.png",
        "C:config.json",
    ] {
        let zip = make_zip(&[(evil_name, b"{}", false)]);
        assert!(
            matches!(
                import_sunpanel_bytes(&zip, None),
                Err(ImportError::PathTraversal(_))
            ),
            "must reject path traversal '{evil_name}'"
        );
    }

    // 2. Entry count > 4096 rejected
    let names: Vec<String> = (0..=limits::MAX_SUNPANEL_ZIP_ENTRIES)
        .map(|i| format!("entry_{i}.txt"))
        .collect();
    let entries: Vec<(&str, &[u8], bool)> = names
        .iter()
        .map(|n| (n.as_str(), &b""[..], false))
        .collect();
    let too_many_zip = make_zip(&entries);
    assert!(matches!(
        import_sunpanel_bytes(&too_many_zip, None),
        Err(ImportError::TooManyZipEntries { .. })
    ));

    // 3. Extracted JSON > 4 MiB rejected (compressed inside ZIP so archive is tiny!)
    let huge_json = vec![b' '; limits::MAX_SUNPANEL_JSON_BYTES + 1024];
    let bomb_zip = make_zip(&[("config.json", &huge_json, true)]);
    assert!(matches!(
        import_sunpanel_bytes(&bomb_zip, None),
        Err(ImportError::JsonTooLarge { .. })
    ));

    // 4. Upload > 16 MiB rejected
    let huge_upload = vec![0u8; limits::MAX_SUNPANEL_UPLOAD_BYTES + 1];
    assert!(matches!(
        import_sunpanel_bytes(&huge_upload, None),
        Err(ImportError::PayloadTooLarge { .. })
    ));

    // 5. > 500 links rejected
    let many_items: Vec<Value> = (0..=limits::MAX_LINKS_PER_PANEL)
        .map(|i| json!({ "title": format!("App {i}"), "url": format!("https://a{i}.example.com") }))
        .collect();
    let over_links = json!({
        "version": 1,
        "icons": [{ "title": "All", "children": many_items }]
    });
    assert!(matches!(
        import_sunpanel_bytes(over_links.to_string().as_bytes(), None),
        Err(ImportError::TooManyLinks { .. })
    ));
}

#[tokio::test]
async fn panel_group_and_order_do_not_restart() {
    let persists = Arc::new(AtomicUsize::new(0));
    let restarts = Arc::new(AtomicUsize::new(0));
    let p_count = persists.clone();
    let r_count = restarts.clone();

    let store = Arc::new(
        PanelStore::new(vec![
            sample_panel("p1", "First"),
            sample_panel("p2", "Second"),
            sample_panel("p3", "Third"),
        ])
        .with_persist(Arc::new(move |_| {
            p_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
        .with_on_restart(Arc::new(move || {
            r_count.fetch_add(1, Ordering::SeqCst);
        })),
    );
    let app = mount_panel_routes(Router::new(), store.clone());

    // Reorder: persists, updates ArcSwap snapshot, zero restarts!
    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/webservice/panels-order",
        Some(json!({ "keys": ["p3", "p1", "p2"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let order: Vec<String> = store.snapshot().iter().map(|p| p.key.clone()).collect();
    assert_eq!(order, vec!["p3", "p1", "p2"]);
    assert_eq!(persists.load(Ordering::SeqCst), 1);
    assert_eq!(restarts.load(Ordering::SeqCst), 0);

    // Batch group change: persists, updates snapshot, zero restarts!
    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/webservice/panels-group",
        Some(json!({ "keys": ["p1", "p2"], "group": "Production" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], 2);
    assert_eq!(store.get("p1").unwrap().group, "Production");
    assert_eq!(store.get("p2").unwrap().group, "Production");
    assert_eq!(persists.load(Ordering::SeqCst), 2);
    assert_eq!(restarts.load(Ordering::SeqCst), 0);

    // Contrast: enabling/disabling DOES trigger restart.
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/webservice/panels/p1/enable",
        Some(json!({ "enable": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restarts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn panel_crud_copy_batch_icons_and_unified_import_routes() {
    let saved_log: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    let log_clone = saved_log.clone();

    let listeners = vec![Listener {
        key: "https".into(),
        name: "Edge HTTPS".into(),
        enable: true,
        port: 443,
        tls: true,
        sites: vec![
            Site {
                key: "blog".into(),
                name: "Blog".into(),
                enable: true,
                group: "Public".into(),
                domains: vec!["blog.example.com".into()],
                site_type: "static".into(),
                remark: "Personal blog".into(),
                ..Site::default()
            },
            Site {
                key: "admin".into(),
                name: "Admin".into(),
                enable: true,
                group: "Ops".into(),
                domains: vec!["admin.example.com".into()],
                site_type: "proxy".into(),
                web_auth: true,
                ..Site::default()
            },
        ],
        ..Listener::default()
    }];
    let auto_links = build_auto_sites(&listeners);
    assert_eq!(auto_links.len(), 2);
    assert_eq!(auto_links[0].url, "https://blog.example.com");
    assert!(!auto_links[0].auth_only);
    assert_eq!(auto_links[1].url, "https://admin.example.com");
    assert!(auto_links[1].auth_only);

    let store = Arc::new(
        PanelStore::new(vec![])
            .with_persist(Arc::new(move |panels| {
                log_clone.lock().unwrap().push(panels.len());
                Ok(())
            }))
            .with_listeners_provider(Arc::new(move || listeners.clone())),
    );
    let app = mount_panel_routes(Router::new(), store.clone());

    // 1. Built-in icons list
    let (status, icons) = send_json(&app, Method::GET, "/api/webservice/panels/icons", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(icons.as_array().unwrap().len(), BUILTIN_ICONS.len());

    // 2. Create panel with custom favicon
    let mut create_payload = normalize_panel(sample_panel("", "Main Nav"));
    create_payload.favicon = Some(PanelIcon {
        image: "home".into(),
        text: "MN".into(),
        bg_color: "#2563eb".into(),
        tile: false,
    });
    let (status, created) = send_json(
        &app,
        Method::POST,
        "/api/webservice/panels",
        Some(serde_json::to_value(&create_payload).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let key = created["key"].as_str().unwrap().to_owned();
    assert_eq!(key.len(), 12);

    // 3. Copy panel clears system-maintained favicon and assigns fresh key
    let (status, copied) = send_json(
        &app,
        Method::POST,
        &format!("/api/webservice/panels/{key}/copy"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{copied}");
    let copy_key = copied["key"].as_str().unwrap().to_owned();
    assert_ne!(copy_key, key);
    assert!(copied["favicon"].is_null(), "copy must clear favicon");

    // 4. Update panel
    let mut updated = store.get(&key).unwrap();
    updated.title = "Updated Title".into();
    let (status, resp) = send_json(
        &app,
        Method::PUT,
        &format!("/api/webservice/panels/{key}"),
        Some(serde_json::to_value(&updated).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["title"], "Updated Title");

    // 5. Batch enable
    let (status, resp) = send_json(
        &app,
        Method::PUT,
        "/api/webservice/panels-enable",
        Some(json!({ "keys": [&key, &copy_key], "enable": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["changed"], 2);

    // 6. Unified import: HTML bookmarks & auto-sites
    let bookmark_html =
        r#"<DL><DT><H3>Dev</H3><DL><DT><A HREF="https://rust-lang.org">Rust</A></DL></DL>"#;
    let direct_bm = import_html_bookmarks(bookmark_html, "Direct").unwrap();
    assert_eq!(direct_bm.imported_links, 1);

    let (status, _, bm_bytes) = send_http(
        &app,
        Method::POST,
        "/api/webservice/panels/import?format=bookmarks&name=Browser%20Bookmarks",
        &[("content-type", "text/html")],
        bookmark_html,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bm_report: Value = serde_json::from_slice(&bm_bytes).unwrap();
    assert_eq!(bm_report["panel"]["name"], "Browser Bookmarks");
    assert_eq!(bm_report["panel"]["enable"], false);
    assert_eq!(bm_report["importedLinks"], 1);

    let (status, _, auto_bytes) = send_http(
        &app,
        Method::POST,
        "/api/webservice/panels/import?format=auto-sites&name=Discovered",
        &[],
        Bytes::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auto_report: Value = serde_json::from_slice(&auto_bytes).unwrap();
    assert_eq!(auto_report["importedLinks"], 2);
    assert_eq!(auto_report["panel"]["enable"], false);

    // 7. GET list returns all 4 panels
    let (status, list) = send_json(&app, Method::GET, "/api/webservice/panels", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 4);
    assert!(!saved_log.lock().unwrap().is_empty());
}
