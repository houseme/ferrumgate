use super::*;

async fn reload_panel(
    pid: &str,
    lines: &mut tokio::io::Lines<BufReader<ChildStderr>>,
) -> Result<()> {
    assert!(
        Command::new("kill")
            .args(["-HUP", pid])
            .status()
            .await?
            .success()
    );
    timeout(DEADLINE, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("configuration reloaded") {
                return Ok(());
            }
        }
        anyhow::bail!("gateway stopped while reloading")
    })
    .await?
}

#[tokio::test]
async fn panel_preview_only_renders_an_unsaved_plain_draft() -> Result<()> {
    const PREVIEW: &str = "/api/webservice/panels-preview";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    store.save(
        "webservice",
        &json!({
            "settings":{"enable":true},
            "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,
                          "sites":[{"key":"fixture","domains":["preview.test"],"siteType":"text",
                                    "textBody":"panel preview fixture"}]}],
            "panels":[{"key":"saved","name":"Saved", "links":[
                {"name":"Private","url":"https://private.invalid/","authOnly":true}
            ]}],
        }),
    )?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    let before = store.load_raw("webservice")?;
    let history_len = store.versions("webservice")?.len();
    let draft = json!({
        "name":"Draft <script>&",
        "links":[{"name":"<b>Open</b>","url":"https://draft.invalid/docs"}],
    });

    for (auth, body, expected) in [
        (None, draft.clone(), StatusCode::UNAUTHORIZED),
        (Some(read.as_str()), draft.clone(), StatusCode::FORBIDDEN),
        (
            Some(write.as_str()),
            json!({"name":" "}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","customCss":"p {}"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","links":[{"name":"Link","url":"https://draft.invalid/","authOnly":true}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","links":[{"name":"Link","url":"https://draft.invalid/?token=fixture"}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"x".repeat(128 * 1024)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let mut admin = http_client(connect(address).await?).await?;
        let (status, activation, _) = api(&mut admin, Method::POST, PREVIEW, auth, body).await?;
        assert_eq!(status, expected);
        assert!(!activation);
    }

    let mut admin = http_client(connect(address).await?).await?;
    let (status, activation, response) =
        api(&mut admin, Method::POST, PREVIEW, Some(&write), draft).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    let html = response["html"]
        .as_str()
        .context("panel preview document")?;
    assert!(html.contains(concat!(
        "<head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"",
        "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
    )));
    assert!(html.contains("<title>Draft &lt;script&gt;&amp;</title>"));
    assert!(html.contains("&lt;b&gt;Open&lt;/b&gt;"));
    assert!(html.contains("href=\"https://draft.invalid/docs\""));
    assert!(!html.contains("<script"));
    assert!(!html.contains("private.invalid"));
    assert_eq!(store.load_raw("webservice")?, before);
    assert_eq!(store.versions("webservice")?.len(), history_len);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn panel_links_read_requires_admin_session_and_preserves_plain_draft() -> Result<()> {
    use fg_auth::AccountManager;
    use fg_gateway::web::panel::limits::{MAX_LINKS_PER_PANEL, MAX_NAME_CHARS, MAX_URL_BYTES};

    async fn read(
        address: SocketAddr,
        path: &str,
        cookie: Option<&str>,
        token: Option<&str>,
    ) -> Result<(StatusCode, Value)> {
        let mut client = http_client(connect(address).await?).await?;
        let mut req = request(Method::GET, path, "localhost", full(""));
        if let Some(cookie) = cookie {
            req.headers_mut().insert(header::COOKIE, cookie.parse()?);
        }
        if let Some(token) = token {
            req.headers_mut()
                .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        }
        let response = send(&mut client, req).await?;
        let status = response.status();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!response.headers().contains_key(ACTIVATION));
        let raw = response.into_body().collect().await?.to_bytes();
        Ok((status, serde_json::from_slice(&raw)?))
    }

    const LINKS: &str = "/api/webservice/panels/plain/links";
    const APPEARANCE: &str = "/api/webservice/panels/plain/appearance";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-panel$123"))?;
    accounts.change_credentials("Fixture-panel$123", "operator", "Local-panel$Fixture123")?;
    let session = accounts
        .login("operator", "Local-panel$Fixture123")?
        .context("administrator session")?;
    accounts.add_readonly_user(&session.token, "viewer", "Local-snapshot$Fixture123")?;
    let readonly = accounts
        .login("viewer", "Local-snapshot$Fixture123")?
        .context("read-only session")?;
    let admin_cookie = format!("gately_token={}", session.token);
    let viewer_cookie = format!("gately_token={}", readonly.token);
    drop(accounts);

    let port = free_tcp_ports(1)?[0];
    let edge = "https://docs.invalid/";
    let ordered = json!([
        {"name":"Zulu","url":"https://docs.invalid/zulu"},
        {"name":"工".repeat(MAX_NAME_CHARS),"url":format!("{edge}{}", "a".repeat(MAX_URL_BYTES - edge.len()))}
    ]);
    let mut config = json!({
        "settings":{"enable":true},
        "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,
            "sites":[{"key":"fixture","domains":["panel-links.test"],"siteType":"text","textBody":"fixture"}]}],
        "panels":[
            {"key":"plain","name":"Plain","enable":false,"links":ordered.clone()},
            {"key":"empty","name":"Empty","enable":false},
            {"key":"active","name":"Active","enable":true,"links":ordered.clone()},
            {"key":"rich","name":"Rich","enable":false,"links":[
                {"name":"Visible","url":"https://visible.invalid/"},
                {"name":"Restricted","url":"https://restricted.invalid/?token=fixture",
                 "lanUrl":"http://10.0.0.1/fixture-private","authOnly":true}
            ]},
            {"key":"grouped","name":"Grouped","enable":false,"groups":[
                {"name":"Tools","items":[{"name":"Group link","url":"https://grouped.invalid/"}]}
            ]}
        ]
    });
    store.save("webservice", &config)?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    config["panels"]
        .as_array_mut()
        .context("fixture panels")?
        .extend([
            json!({"key":"padded","name":"Padded","enable":false,
                "links":[{"name":" Trimmed by writes ","url":"https://legacy.invalid/"}]}),
            json!({"key":"bad-name","name":"Bad name","enable":false,
                "links":[{"name":"工".repeat(MAX_NAME_CHARS + 1),"url":"https://legacy.invalid/"}]}),
            json!({"key":"oversized","name":"Oversized","enable":false,
                "links":vec![json!({"name":"Repeated","url":"https://legacy.invalid/"});MAX_LINKS_PER_PANEL + 1]}),
        ]);
    store.save("webservice", &config)?;
    let before = store.load_raw("webservice")?;
    let history_len = store.versions("webservice")?.len();

    for (cookie, token, expected) in [
        (None, None, StatusCode::UNAUTHORIZED),
        (Some(viewer_cookie.as_str()), None, StatusCode::FORBIDDEN),
        (None, Some(reader.as_str()), StatusCode::FORBIDDEN),
        (None, Some(writer.as_str()), StatusCode::FORBIDDEN),
        (
            Some(admin_cookie.as_str()),
            Some(writer.as_str()),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, body) = read(address, LINKS, cookie, token).await?;
        assert_eq!(status, expected);
        assert!(body.get("links").is_none());
    }
    for (key, expected) in [
        ("preview", StatusCode::BAD_REQUEST),
        ("missing", StatusCode::NOT_FOUND),
        ("active", StatusCode::CONFLICT),
        ("rich", StatusCode::CONFLICT),
        ("grouped", StatusCode::CONFLICT),
        ("padded", StatusCode::CONFLICT),
        ("bad-name", StatusCode::CONFLICT),
        ("oversized", StatusCode::CONFLICT),
    ] {
        let path = format!("/api/webservice/panels/{key}/links");
        let (status, body) = read(address, &path, Some(&admin_cookie), None).await?;
        assert_eq!(status, expected, "{key}: {body}");
        assert!(body.get("links").is_none());
        let body = body.to_string();
        assert!(!body.contains(".invalid"));
        assert!(!body.contains("fixture-private"));
    }
    let (status, links) = read(address, LINKS, Some(&admin_cookie), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(links, json!({"links":ordered}));
    let (status, body) = read(
        address,
        "/api/webservice/panels/empty/links",
        Some(&admin_cookie),
        None,
    )
    .await?;
    assert_eq!((status, body), (StatusCode::OK, json!({"links":[]})));

    for (path, cookie, token, eligible) in [
        (APPEARANCE, Some(admin_cookie.as_str()), None, Some(true)),
        (
            "/api/webservice/panels/rich/appearance",
            Some(admin_cookie.as_str()),
            None,
            Some(false),
        ),
        (
            "/api/webservice/panels/padded/appearance",
            Some(admin_cookie.as_str()),
            None,
            Some(false),
        ),
        (APPEARANCE, Some(viewer_cookie.as_str()), None, None),
        (APPEARANCE, None, Some(writer.as_str()), None),
    ] {
        let (status, body) = read(address, path, cookie, token).await?;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert_eq!(
            body.get("plainLinksEditable").cloned(),
            eligible.map(Value::Bool)
        );
        assert!(body.get("links").is_none());
    }
    assert_eq!(store.load_raw("webservice")?, before);
    assert_eq!(store.versions("webservice")?.len(), history_len);

    let mut client = http_client(connect(address).await?).await?;
    let (status, activation, _) =
        api(&mut client, Method::PUT, LINKS, Some(&writer), links).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    assert_eq!(store.load_raw("webservice")?, before);
    assert_eq!(store.versions("webservice")?.len(), history_len);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn panel_links_revision_guards_the_read_and_replace_cycle() -> Result<()> {
    use fg_auth::AccountManager;
    use fg_gateway::web::panel::limits::MAX_URL_BYTES;

    const LINKS: &str = "/api/webservice/panels/draft/links";
    const REVISION: &str = "x-ferrumgate-panel-links-revision";

    async fn read_revision(
        address: SocketAddr,
        path: &str,
        cookie: &str,
        gzip: bool,
    ) -> Result<String> {
        let mut client = http_client(connect(address).await?).await?;
        let mut req = request(Method::GET, path, "localhost", full(""));
        req.headers_mut().insert(header::COOKIE, cookie.parse()?);
        if gzip {
            req.headers_mut()
                .insert(header::ACCEPT_ENCODING, "gzip".parse()?);
        }
        let response = send(&mut client, req).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            gzip.then_some("gzip")
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let revision = response.headers()[REVISION].to_str()?.to_owned();
        let _ = response.into_body().collect().await?;
        Ok(revision)
    }

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    let (accounts, _) = AccountManager::open(store.clone(), Some("Fixture-links$123"))?;
    accounts.change_credentials("Fixture-links$123", "operator", "Local-links$Fixture123")?;
    let session = accounts
        .login("operator", "Local-links$Fixture123")?
        .context("administrator session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let prefix = "https://docs.invalid/";
    let first = json!({"name":"工🧪","url":format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()))});
    let second = json!({"name":"Alpha","url":"https://docs.invalid/alpha"});
    let ordered = json!([first.clone(), second.clone()]);
    let reversed = json!([second, first]);
    store.save(
        "webservice",
        &json!({
            "panels":[
                {"key":"draft","name":"Draft","enable":false,"links":ordered.clone()},
                {"key":"other","name":"Other","enable":false,"links":ordered.clone()},
                {"key":"active","name":"Active","enable":true,"links":ordered.clone()}
            ]
        }),
    )?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    let original = read_revision(address, LINKS, &cookie, false).await?;
    assert_eq!(
        original,
        "b2020a3feedb8d8987894c11a5da348876bf82637885e6bbbca9ccc36c2014e7"
    );
    assert_eq!(
        read_revision(address, LINKS, &cookie, true).await?,
        original
    );
    assert_ne!(
        read_revision(
            address,
            "/api/webservice/panels/other/links",
            &cookie,
            false
        )
        .await?,
        original
    );

    let mut client = http_client(connect(address).await?).await?;
    let (status, _, _) = api(
        &mut client,
        Method::PUT,
        "/api/webservice/panels/draft",
        Some(&writer),
        json!({"name":"Renamed"}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        read_revision(address, LINKS, &cookie, false).await?,
        original
    );
    let prior = store.load_raw("webservice")?.context("renamed draft")?;
    let history_len = store.versions("webservice")?.len();
    let (status, activation, _) = api(
        &mut client,
        Method::PUT,
        LINKS,
        Some(&writer),
        json!({"links":reversed,"revision":original}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    let revision = read_revision(address, LINKS, &cookie, false).await?;
    assert_ne!(revision, original);
    let saved = store.load_raw("webservice")?.context("reordered draft")?;
    let config: fg_gateway::web::FileConfig = serde_json::from_slice(&saved)?;
    assert_eq!(config.panels[0].name, "Renamed");
    assert_eq!(config.panels[0].links[0].name, "Alpha");
    assert_eq!(config.panels[0].links[1].name, "工🧪");
    let versions = store.versions("webservice")?;
    assert_eq!(versions.len(), history_len + 1);
    assert!(versions.iter().any(|version| {
        store
            .read_version("webservice", &version.id)
            .is_ok_and(|raw| raw == prior)
    }));

    for (path, supplied, expected) in [
        (LINKS, json!(original), StatusCode::PRECONDITION_FAILED),
        (
            "/api/webservice/panels/other/links",
            json!(original),
            StatusCode::PRECONDITION_FAILED,
        ),
        (LINKS, json!("ABC123"), StatusCode::BAD_REQUEST),
        (LINKS, Value::Null, StatusCode::BAD_REQUEST),
        (
            "/api/webservice/panels/active/links",
            json!(revision),
            StatusCode::CONFLICT,
        ),
    ] {
        let (status, activation, body) = api(
            &mut client,
            Method::PUT,
            path,
            Some(&writer),
            json!({"links":ordered,"revision":supplied}),
        )
        .await?;
        assert_eq!(status, expected, "{path}: {body}");
        assert!(!activation);
    }
    let (status, activation, _) = api(
        &mut client,
        Method::PUT,
        LINKS,
        Some(&writer),
        json!({"links":reversed,"revision":revision}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    assert_eq!(store.load_raw("webservice")?, Some(saved));
    assert_eq!(store.versions("webservice")?.len(), versions.len());
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn panel_appearance_revision_checks_only_submitted_fields_on_the_same_draft() -> Result<()> {
    const APPEARANCE: &str = "/api/webservice/panels/draft/appearance";
    const ACTIVE: &str = "/api/webservice/panels/active/appearance";
    const REVISION: &str = "x-ferrumgate-panel-appearance-revision";

    async fn read(address: SocketAddr, path: &str, token: &str) -> Result<(Option<String>, Value)> {
        let mut client = http_client(connect(address).await?).await?;
        let mut request = request(Method::GET, path, "localhost", full(""));
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse()?);
        let response = send(&mut client, request).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let revision = response
            .headers()
            .get(REVISION)
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?;
        let bytes = response.into_body().collect().await?.to_bytes();
        Ok((revision, serde_json::from_slice(&bytes)?))
    }

    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);
    store.save(
        "webservice",
        &json!({
            "panels":[
                {"key":"draft","name":"Draft","enable":false,"title":"Original","subtitle":"Before"},
                {"key":"other","name":"Other","enable":false,"title":"Original","subtitle":"Before"},
                {"key":"active","name":"Active","enable":true,"title":"Original","subtitle":"Before"}
            ]
        }),
    )?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    let (revision, original) = read(address, APPEARANCE, &reader).await?;
    let revision = revision.context("disabled appearance revision")?;
    assert_eq!(revision.len(), 324);
    assert!(original.get("revision").is_none());
    assert!(read(address, ACTIVE, &reader).await?.0.is_none());
    let (other, _) = read(address, "/api/webservice/panels/other/appearance", &reader).await?;
    assert_ne!(other.as_deref(), Some(revision.as_str()));

    let mut client = http_client(connect(address).await?).await?;
    for input in [
        json!({"subtitle":"Updated by peer"}),
        json!({"title":"新标题","revision":revision}),
        json!({"mobileColumns":3,"revision":revision}),
    ] {
        let (status, activation, body) =
            api(&mut client, Method::PUT, APPEARANCE, Some(&writer), input).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(activation);
    }
    let saved = store
        .load_raw("webservice")?
        .context("updated appearance")?;
    let versions = store.versions("webservice")?;
    for (path, input, expected) in [
        (
            APPEARANCE,
            json!({"title":"Stale","columns":8,"revision":revision}),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            "/api/webservice/panels/other/appearance",
            json!({"title":"Wrong panel","revision":revision}),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            ACTIVE,
            json!({"title":"Active panel","revision":revision}),
            StatusCode::CONFLICT,
        ),
        (
            APPEARANCE,
            json!({"title":"Invalid revision","revision":"a".repeat(324)}),
            StatusCode::BAD_REQUEST,
        ),
        (
            APPEARANCE,
            json!({"title":"Null revision","revision":null}),
            StatusCode::BAD_REQUEST,
        ),
        (
            APPEARANCE,
            json!({"revision":revision}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, activation, body) =
            api(&mut client, Method::PUT, path, Some(&writer), input).await?;
        assert_eq!(status, expected, "{path}: {body}");
        assert!(!activation);
    }
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(saved.as_slice())
    );
    assert_eq!(store.versions("webservice")?.len(), versions.len());
    let (current_revision, current) = read(address, APPEARANCE, &reader).await?;
    let current_revision = current_revision.context("current appearance revision")?;
    assert_eq!(current["title"], "新标题");
    assert_eq!(current["subtitle"], "Updated by peer");
    assert_eq!(current["mobileColumns"], 3);
    assert_eq!(current["columns"], original["columns"]);
    let changed: Vec<_> = revision
        .split('.')
        .zip(current_revision.split('.'))
        .map(|(previous, current)| previous != current)
        .collect();
    assert_eq!(changed, [true, true, false, false, true]);
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn panel_delete_requires_disabled_unreferenced_draft() -> Result<()> {
    use fg_gateway::web::FileConfig;

    const DRAFT: &str = "/api/webservice/panels/draft";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let ports = free_tcp_ports(2)?;
    store.save(
        "webservice",
        &json!({
            "settings":{"enable":true},
            "listeners":[
                {"key":"edge","enable":true,"listenIp":"127.0.0.1","port":ports[0],
                    "sites":[{"key":"live","domains":["live.test"],"siteType":"panel","panel":" referenced "}]},
                {"key":"paused","enable":false,"listenIp":"127.0.0.1","port":ports[1],
                    "sites":[{"key":"paused-site","enable":false,"domains":["paused.test"],
                              "siteType":"panel","panel":"dormant"}]}
            ],
            "panels":[
                {"key":"active","name":"Active","enable":true},
                {"key":"referenced","name":"Referenced","enable":false},
                {"key":"dormant","name":"Dormant","enable":false},
                {"key":"draft","name":"Draft","enable":false,"links":[
                    {"name":"Private","url":"https://private.invalid/docs","authOnly":true}
                ]}
            ]
        }),
    )?;
    let before = store.load_raw("webservice")?.context("saved panels")?;
    let mut expected: FileConfig = serde_json::from_slice(&before)?;
    expected.panels.retain(|panel| panel.key != "draft");
    let (mut child, _lines, address) = start(directory.path()).await?;
    let versions_before = store.versions("webservice")?.len();

    for (path, auth, expected_status) in [
        (DRAFT, None, StatusCode::UNAUTHORIZED),
        (DRAFT, Some(read.as_str()), StatusCode::FORBIDDEN),
        (
            "/api/webservice/panels/preview",
            Some(write.as_str()),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/webservice/panels/missing",
            Some(write.as_str()),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/webservice/panels/active",
            Some(write.as_str()),
            StatusCode::CONFLICT,
        ),
        (
            "/api/webservice/panels/referenced",
            Some(write.as_str()),
            StatusCode::CONFLICT,
        ),
        (
            "/api/webservice/panels/dormant",
            Some(write.as_str()),
            StatusCode::CONFLICT,
        ),
    ] {
        let mut admin = http_client(connect(address).await?).await?;
        let (status, activation, response) =
            api(&mut admin, Method::DELETE, path, auth, Value::Null).await?;
        assert_eq!(status, expected_status, "{path}: {response}");
        assert!(!activation);
        assert_eq!(store.load_raw("webservice")?.as_deref(), Some(&before[..]));
        assert_eq!(store.versions("webservice")?.len(), versions_before);
    }

    let mut admin = http_client(connect(address).await?).await?;
    let (status, activation, response) =
        api(&mut admin, Method::DELETE, DRAFT, Some(&write), Value::Null).await?;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert!(activation);
    assert_eq!(response, json!({"removed":1}));
    let saved = store.load_raw("webservice")?.context("updated panels")?;
    assert_eq!(serde_json::from_slice::<FileConfig>(&saved)?, expected);
    let versions = store.versions("webservice")?;
    assert_eq!(versions.len(), versions_before + 1);
    assert!(versions.iter().any(|version| {
        store
            .read_version("webservice", &version.id)
            .is_ok_and(|raw| raw == before)
    }));

    let (status, activation, _) =
        api(&mut admin, Method::DELETE, DRAFT, Some(&write), Value::Null).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!activation);
    assert_eq!(store.load_raw("webservice")?, Some(saved));
    assert_eq!(store.versions("webservice")?.len(), versions.len());
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn panel_copy_stages_a_disabled_draft_with_independent_rich_fields() -> Result<()> {
    use fg_gateway::web::{
        FileConfig,
        panel::{
            Panel,
            limits::{MAX_NAME_CHARS, MAX_PANELS},
        },
    };

    const COPY: &str = "/api/webservice/panels/source/copy";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    store.save(
        "webservice",
        &json!({
            "settings":{"enable":true},
            "listeners":[{"key":"edge","enable":true,"listenIp":"127.0.0.1","port":port,
                "sites":[{"key":"site","domains":["copy.test"],"siteType":"panel","panel":"source"}]}],
            "panels":[{
                "key":"source","name":"工".repeat(MAX_NAME_CHARS),"enable":true,
                "title":"Shared tools","group":"Operations","favicon":{"text":"A"},
                "groups":[{"name":"Staff","authOnly":true,"items":[
                    {"name":"Notebook","url":"https://private-copy.invalid/notebook"}
                ]}],
                "links":[{"name":"Guide","url":"https://docs.invalid/guide",
                    "lanUrl":"http://127.0.0.1/guide","authOnly":true},
                    {"name":"Example","url":"https://docs.invalid/example"}]
            },{"key":"other","name":"Other","enable":false}]
        }),
    )?;
    let before = store.load_raw("webservice")?.context("saved panels")?;
    let mut expected: FileConfig = serde_json::from_slice(&before)?;
    let (mut child, _lines, address) = start(directory.path()).await?;
    let versions_before = store.versions("webservice")?.len();

    for (path, auth, body, expected_status) in [
        (COPY, None, json!({}), StatusCode::UNAUTHORIZED),
        (COPY, Some(read.as_str()), json!({}), StatusCode::FORBIDDEN),
        (
            "/api/webservice/panels/missing/copy",
            Some(write.as_str()),
            json!({}),
            StatusCode::NOT_FOUND,
        ),
        (
            COPY,
            Some(write.as_str()),
            json!({"enable":true}),
            StatusCode::BAD_REQUEST,
        ),
        (
            COPY,
            Some(write.as_str()),
            json!([]),
            StatusCode::BAD_REQUEST,
        ),
        (
            COPY,
            Some(write.as_str()),
            Value::Null,
            StatusCode::BAD_REQUEST,
        ),
        (
            COPY,
            Some(write.as_str()),
            json!({"name":"x".repeat(1024)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let mut client = http_client(connect(address).await?).await?;
        let (status, activation, response) =
            api(&mut client, Method::POST, path, auth, body).await?;
        assert_eq!(status, expected_status, "{path}: {response}");
        assert!(!activation);
    }
    assert_eq!(store.load_raw("webservice")?.as_deref(), Some(&before[..]));
    assert_eq!(store.versions("webservice")?.len(), versions_before);

    let mut admin = http_client(connect(address).await?).await?;
    let mut request = request(Method::POST, COPY, "localhost", full(""));
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {write}").parse()?);
    let response = send(&mut admin, request).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[ACTIVATION], "reload-or-restart");
    let summary: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    let key = summary["key"].as_str().context("copied panel key")?;
    assert_ne!(key, "source");
    assert_ne!(key, "other");
    assert_eq!(key.len(), 12);
    assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let name = format!("{} (copy)", "工".repeat(MAX_NAME_CHARS - " (copy)".len()));
    assert_eq!(
        summary,
        json!({"key":key,"name":name,"group":"Operations","enable":false})
    );
    expected.panels.insert(
        1,
        Panel {
            key: key.to_owned(),
            name,
            enable: false,
            favicon: None,
            ..expected.panels[0].clone()
        },
    );
    let saved = store
        .load_raw("webservice")?
        .context("copied configuration")?;
    assert_eq!(serde_json::from_slice::<FileConfig>(&saved)?, expected);
    let versions = store.versions("webservice")?;
    assert_eq!(versions.len(), versions_before + 1);
    assert!(versions.iter().any(|version| {
        store
            .read_version("webservice", &version.id)
            .is_ok_and(|raw| raw == before)
    }));

    let (status, _, _) = api(
        &mut admin,
        Method::PUT,
        &format!("/api/webservice/panels/{key}/appearance"),
        Some(&write),
        json!({"title":"Copy only"}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    expected.panels[1].title = "Copy only".into();
    let saved = store.load_raw("webservice")?.context("edited copy")?;
    assert_eq!(serde_json::from_slice::<FileConfig>(&saved)?, expected);

    while expected.panels.len() < MAX_PANELS {
        let index = expected.panels.len();
        expected.panels.push(Panel {
            key: format!("extra-{index}"),
            name: format!("Extra {index}"),
            enable: false,
            ..Panel::default()
        });
    }
    store.save("webservice", &expected)?;
    let full_config = store
        .load_raw("webservice")?
        .context("full panel library")?;
    let full_history = store.versions("webservice")?.len();
    let (status, activation, _) =
        api(&mut admin, Method::POST, COPY, Some(&write), json!({})).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!activation);
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(&full_config[..])
    );
    assert_eq!(store.versions("webservice")?.len(), full_history);

    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn panel_inventory_hides_destinations_and_activation_preserves_references() -> Result<()> {
    const PANELS: &str = "/api/webservice/panels";
    const ICONS: &str = "/api/webservice/panels/icons";
    const EDIT: &str = "/api/webservice/panels/home";
    const ORDER: &str = "/api/webservice/panels-order";
    const ENABLE: &str = "/api/webservice/panels/home/enable";
    const HOST: &str = "panel.test";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    store.save(
        "webservice",
        &json!({
            "settings": {"enable": true},
            "listeners": [{"key": "edge", "enable": true, "listenIp": "127.0.0.1", "port": port,
                           "sites": [{"key": "launch", "domains": [HOST], "siteType": "panel", "panel": "home"}]}],
            "panels": [{"key": "home", "name": "Home", "group": "Launch", "enable": true,
                        "links": [
                            {"name": "Public", "url": "https://public.invalid/"},
                            {"name": "Private", "url": "https://private.invalid/?token=panel-fixture", "authOnly": true},
                            {"name": "Hidden", "url": "https://hidden.invalid/", "hide": true}
                        ]},
                       {"key":"secondary", "name":"Secondary", "group":"Drafts", "enable":false}],
        }),
    )?;
    let initial = store.load_raw("webservice")?;
    let (child, mut lines, address) = start(directory.path()).await?;
    let pid = child.id().context("fgate pid")?.to_string();
    let mut admin = http_client(connect(address).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    let (status, body) = get(&mut web, HOST, "/").await?;
    assert_eq!(status, 200);
    let html = std::str::from_utf8(&body)?;
    assert!(html.contains("<title>Home</title>"));
    assert!(html.contains("public.invalid"));
    assert!(!html.contains("private.invalid"));
    assert!(!html.contains("hidden.invalid"));

    for path in [PANELS, ICONS] {
        let (status, _, _) = api(&mut admin, Method::GET, path, None, Value::Null).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, panels) =
        api(&mut admin, Method::GET, PANELS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        panels,
        json!([
            {"key":"home","name":"Home","group":"Launch","enable":true},
            {"key":"secondary","name":"Secondary","group":"Drafts","enable":false}
        ])
    );
    let (status, _, icons) = api(&mut admin, Method::GET, ICONS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(
        icons
            .as_array()
            .unwrap()
            .iter()
            .any(|icon| icon["name"] == "home")
    );

    for (path, grant, request_body, expected) in [
        (
            ORDER,
            None,
            json!({"keys":["secondary","home"]}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            ORDER,
            Some(read.as_str()),
            json!({"keys":["secondary","home"]}),
            StatusCode::FORBIDDEN,
        ),
        (
            ORDER,
            Some(write.as_str()),
            json!({"keys":["home"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            ORDER,
            Some(write.as_str()),
            json!({"keys":["secondary","secondary"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            ORDER,
            Some(write.as_str()),
            json!({"keys":["secondary","missing"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            EDIT,
            None,
            json!({"name": "Operations"}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            EDIT,
            Some(read.as_str()),
            json!({"name": "Operations"}),
            StatusCode::FORBIDDEN,
        ),
        (
            EDIT,
            Some(write.as_str()),
            json!({"links": []}),
            StatusCode::BAD_REQUEST,
        ),
        (
            EDIT,
            Some(write.as_str()),
            json!({"name": "  "}),
            StatusCode::BAD_REQUEST,
        ),
        (
            EDIT,
            Some(write.as_str()),
            json!({"remark": "字".repeat(201)}),
            StatusCode::BAD_REQUEST,
        ),
        (
            EDIT,
            Some(write.as_str()),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/webservice/panels/missing",
            Some(write.as_str()),
            json!({"name": "Operations"}),
            StatusCode::NOT_FOUND,
        ),
        (
            ENABLE,
            None,
            json!({"enable": false}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            ENABLE,
            Some(read.as_str()),
            json!({"enable": false}),
            StatusCode::FORBIDDEN,
        ),
        (
            ENABLE,
            Some(write.as_str()),
            json!({"enable": false, "links": []}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/webservice/panels/missing/enable",
            Some(write.as_str()),
            json!({"enable": false}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (status, activated, _) =
            api(&mut admin, Method::PUT, path, grant, request_body).await?;
        assert_eq!(status, expected);
        assert!(!activated);
    }
    assert_eq!(store.load_raw("webservice")?, initial);
    assert!(store.versions("webservice")?.is_empty());

    for (input, activation, saved_versions) in [
        (json!({"remark": "  fixture internal note  "}), false, 1),
        (json!({"remark": "fixture internal note"}), false, 1),
        (
            json!({"name": "  Operations  ", "remark": "fixture internal note"}),
            true,
            2,
        ),
        (json!({"name": "Operations"}), false, 2),
    ] {
        let (status, activated, body) =
            api(&mut admin, Method::PUT, EDIT, Some(&write), input).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(activated, activation);
        assert_eq!(body, json!({"ok":true}));
        assert_eq!(store.versions("webservice")?.len(), saved_versions);
    }
    let raw = store
        .load_raw("webservice")?
        .context("edited web configuration")?;
    let saved: fg_gateway::web::FileConfig = serde_json::from_slice(&raw)?;
    let mut expected: fg_gateway::web::FileConfig =
        serde_json::from_slice(initial.as_deref().context("original web configuration")?)?;
    expected.panels[0].name = "Operations".into();
    expected.panels[0].remark = "fixture internal note".into();
    assert_eq!(saved, expected);
    let (status, _, panels) =
        api(&mut admin, Method::GET, PANELS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        panels,
        json!([
            {"key":"home","name":"Operations","group":"Launch","enable":true},
            {"key":"secondary","name":"Secondary","group":"Drafts","enable":false}
        ])
    );
    let (status, before_reload) = get(&mut web, HOST, "/").await?;
    assert_eq!(status, 200);
    assert!(std::str::from_utf8(&before_reload)?.contains("<title>Home</title>"));
    reload_panel(&pid, &mut lines).await?;
    let (status, after_reload) = get(&mut web, HOST, "/").await?;
    assert_eq!(status, 200);
    let html = std::str::from_utf8(&after_reload)?;
    assert!(html.contains("<title>Operations</title>"));
    assert!(html.contains("public.invalid"));
    for excluded in ["private.invalid", "hidden.invalid", "fixture internal note"] {
        assert!(!html.contains(excluded));
    }

    for (keys, saved_versions) in [
        (["home", "secondary"], 2),
        (["secondary", "home"], 3),
        (["secondary", "home"], 3),
    ] {
        let (status, activation, body) = api(
            &mut admin,
            Method::PUT,
            ORDER,
            Some(&write),
            json!({"keys":keys}),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!activation);
        assert_eq!(body, json!({"ok":true}));
        assert_eq!(store.versions("webservice")?.len(), saved_versions);
    }
    let versions = store.versions("webservice")?;
    assert_eq!(store.read_version("webservice", &versions[0].id)?, raw);
    let reordered = store
        .load_raw("webservice")?
        .context("reordered web configuration")?;
    expected.panels.swap(0, 1);
    assert_eq!(
        serde_json::from_slice::<fg_gateway::web::FileConfig>(&reordered)?,
        expected
    );
    let (status, _, panels) =
        api(&mut admin, Method::GET, PANELS, Some(&read), Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        panels,
        json!([
            {"key":"secondary","name":"Secondary","group":"Drafts","enable":false},
            {"key":"home","name":"Operations","group":"Launch","enable":true}
        ])
    );
    assert_eq!(get(&mut web, HOST, "/").await?, (200, after_reload));

    for activated in [true, false] {
        let (status, activation, response) = api(
            &mut admin,
            Method::PUT,
            ENABLE,
            Some(&write),
            json!({"enable": false}),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(activation, activated);
        assert_eq!(response, json!({"ok": true}));
        assert_eq!(store.versions("webservice")?.len(), 4);
    }
    let from_disk = store
        .load_raw("webservice")?
        .context("staged web configuration")?;
    let staged: Value = serde_json::from_slice(&from_disk)?;
    assert_eq!(staged["listeners"][0]["sites"][0]["panel"], "home");
    assert_eq!(staged["panels"][1]["key"], "home");
    assert_eq!(staged["panels"][1]["enable"], false);
    assert_eq!(
        staged["panels"][1]["links"][1]["url"],
        "https://private.invalid/?token=panel-fixture"
    );
    assert_eq!(get(&mut web, HOST, "/").await?.0, 200);

    reload_panel(&pid, &mut lines).await?;
    let (status, body) = get(&mut web, HOST, "/").await?;
    assert_eq!(status, 503);
    let html = std::str::from_utf8(&body)?;
    assert!(html.contains(r#"data-panel-status="disabled""#));
    assert!(!html.contains(".invalid"));
    Ok(())
}

#[tokio::test]
async fn panel_create_accepts_only_plain_links_and_appends_a_disabled_draft() -> Result<()> {
    const PANELS: &str = "/api/webservice/panels";
    const DRAFT_LINKS: &str = "/api/webservice/panels/draft/links";
    const APPEARANCE: &str = "/api/webservice/panels/second/appearance";
    const HOST: &str = "draft.test";
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let read = token(&tokens, "read")?;
    let write = token(&tokens, "write")?;
    drop(tokens);
    let port = free_tcp_ports(1)?[0];
    store.save(
        "webservice",
        &json!({
            "settings": {"enable":true},
            "listeners": [{"key":"edge", "enable":true, "listenIp":"127.0.0.1","port":port,
                           "sites":[{"key":"site","domains":[HOST],"siteType":"panel","panel":"draft"}]}],
            "panels":[{"key":"saved","name":"Saved","group":"Original","links":[
                {"name":"Private","url":"https://private.invalid/?token=panel-fixture","authOnly":true}
            ]},{"key":"second","name":"Second","enable":false,"links":[
                {"name":"Restricted","url":"https://restricted.invalid/","authOnly":true}
            ],"groups":[
                {"name":"Members","authOnly":true,"items":[{"name":"Group link","url":"https://members.invalid/"}]}
            ]}]
        }),
    )?;
    let initial = store
        .load_raw("webservice")?
        .context("initial configuration")?;
    let original: fg_gateway::web::FileConfig = serde_json::from_slice(&initial)?;
    let (child, mut lines, address) = start(directory.path()).await?;
    let pid = child.id().context("fgate pid")?.to_string();
    let mut admin = http_client(connect(address).await?).await?;
    let mut web = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    assert_eq!(get(&mut web, HOST, "/").await?.0, 404);

    let (_, _, manifest) = api(
        &mut admin,
        Method::GET,
        "/api/openapi.json",
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(
        manifest["paths"][PANELS]["post"]["x-required-scope"],
        "webservice:write"
    );
    let link_routes = &manifest["paths"]["/api/webservice/panels/{key}/links"];
    assert_eq!(
        link_routes["get"]["security"],
        json!([{"sessionCookie":[]}])
    );
    assert_eq!(link_routes["get"]["x-token-allowed"], false);
    assert_eq!(link_routes["put"]["x-required-scope"], "webservice:write");
    let link_update = &link_routes["put"]["requestBody"]["content"]["application/json"]["schema"];
    let revision = &link_update["properties"]["revision"];
    assert_eq!(link_update["required"], json!(["links"]));
    assert_eq!(revision["type"], "string");
    assert_eq!(revision["pattern"], "^[0-9a-f]{64}$");
    assert!(revision.get("nullable").is_none());
    assert_eq!(
        manifest["paths"]["/api/webservice/panels/{key}/appearance"]["put"]["x-required-scope"],
        "webservice:write"
    );
    assert_eq!(
        manifest["paths"]["/api/webservice/panels/{key}/appearance"]["get"]["x-required-scope"],
        "webservice:read"
    );

    for (auth, input, expected) in [
        (None, json!({"name":"Draft"}), StatusCode::UNAUTHORIZED),
        (
            Some(read.as_str()),
            json!({"name":"Draft"}),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","enable":true}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","customCss":"panel-fixture"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","links":[{"name":"Link","url":"https://example.invalid","authOnly":true}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","links":[{"name":"Link","url":"https://user:panel-fixture@example.invalid/"}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","links":[{"name":"Link","url":"https://example.invalid/?token=panel-fixture"}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","links":[{"name":"Link","url":"https://example.invalid/{host}"}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"Draft","links":[{"name":"Link","url":"javascript:void(0)"}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"name":"  "}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"key":"icons","name":"Draft"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(write.as_str()),
            json!({"key":"saved","name":"Draft"}),
            StatusCode::CONFLICT,
        ),
    ] {
        let (status, activation, body) = api(&mut admin, Method::POST, PANELS, auth, input).await?;
        assert_eq!(status, expected, "{body}");
        assert!(!activation);
        assert!(!body.to_string().contains("panel-fixture"));
    }
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(initial.as_slice())
    );
    assert!(store.versions("webservice")?.is_empty());

    let request_body = json!({
        "key":"draft","name":"  Draft  ","group":"Ops","remark":"panel-fixture",
        "links":[{"name":"Docs","url":"https://docs.invalid/guides"}]
    });
    let summary = json!({"key":"draft","name":"Draft","group":"Ops","enable":false});
    for activation in [true, false] {
        let (status, activated, body) = api(
            &mut admin,
            Method::POST,
            PANELS,
            Some(&write),
            request_body.clone(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(activated, activation);
        assert_eq!(body, summary);
        assert_eq!(store.versions("webservice")?.len(), 1);
    }
    let versions = store.versions("webservice")?;
    assert_eq!(store.read_version("webservice", &versions[0].id)?, initial);
    let draft = store.load_raw("webservice")?.context("saved draft")?;
    let saved: fg_gateway::web::FileConfig = serde_json::from_slice(&draft)?;
    assert_eq!(saved.settings, original.settings);
    assert_eq!(saved.listeners, original.listeners);
    assert_eq!(&saved.panels[..2], &original.panels);
    assert_eq!(saved.panels[2].links[0].url, "https://docs.invalid/guides");
    let (_, _, panels) = api(&mut admin, Method::GET, PANELS, Some(&read), Value::Null).await?;
    assert_eq!(panels[0]["key"], "saved");
    assert_eq!(panels[1]["key"], "second");
    assert_eq!(panels[2], summary);
    assert!(!panels.to_string().contains(".invalid"));
    assert!(!panels.to_string().contains("panel-fixture"));

    let replacement = json!({"links":[
        {"name":"  Guide  ","url":"  https://guide.invalid/intro  "},
        {"name":"Help","url":"http://help.invalid/"}
    ]});
    for (target, auth, body, expected) in [
        (
            DRAFT_LINKS,
            None,
            replacement.clone(),
            StatusCode::UNAUTHORIZED,
        ),
        (
            DRAFT_LINKS,
            Some(read.as_str()),
            replacement.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/webservice/panels/missing/links",
            Some(write.as_str()),
            replacement.clone(),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/webservice/panels/saved/links",
            Some(write.as_str()),
            replacement.clone(),
            StatusCode::CONFLICT,
        ),
        (
            "/api/webservice/panels/second/links",
            Some(write.as_str()),
            replacement.clone(),
            StatusCode::CONFLICT,
        ),
        (
            DRAFT_LINKS,
            Some(write.as_str()),
            json!({"links":[],"name":"Changed"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            DRAFT_LINKS,
            Some(write.as_str()),
            json!({"links":[{"name":"Guide","url":"https://guide.invalid/?secret=panel-fixture"}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            DRAFT_LINKS,
            Some(write.as_str()),
            json!({"links":[{"name":"Guide","url":"https://guide.invalid/","authOnly":true}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            DRAFT_LINKS,
            Some(write.as_str()),
            json!({"links":vec![json!({"name":"Guide","url":"https://guide.invalid/"}); 501]}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut request_client = http_client(connect(address).await?).await?;
        let (status, activation, response) =
            api(&mut request_client, Method::PUT, target, auth, body).await?;
        assert_eq!(status, expected, "{target}: {response}");
        assert!(!activation);
        assert!(!response.to_string().contains("panel-fixture"));
    }
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(draft.as_slice())
    );
    assert_eq!(store.versions("webservice")?.len(), 1);

    for activation in [true, false] {
        let (status, activated, body) = api(
            &mut admin,
            Method::PUT,
            DRAFT_LINKS,
            Some(&write),
            replacement.clone(),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(activated, activation);
        assert_eq!(body, summary);
        assert_eq!(store.versions("webservice")?.len(), 2);
    }
    let versions = store.versions("webservice")?;
    let archived = versions
        .iter()
        .map(|version| store.read_version("webservice", &version.id))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(archived.contains(&draft));
    let mut expected = saved;
    expected.panels[2].links = serde_json::from_value(json!([
        {"name":"Guide","url":"https://guide.invalid/intro"},
        {"name":"Help","url":"http://help.invalid/"}
    ]))?;
    let edited: fg_gateway::web::FileConfig =
        serde_json::from_slice(&store.load_raw("webservice")?.context("edited draft")?)?;
    assert_eq!(edited, expected);

    let appearance = json!({
        "title":"  Member tools  ", "subtitle":"  Quick links  ",
        "description":"  Tools for the team  ", "columns":4, "mobileColumns":2
    });
    let before_appearance = store
        .load_raw("webservice")?
        .context("appearance baseline")?;
    for (path, auth, expected) in [
        (APPEARANCE, None, StatusCode::UNAUTHORIZED),
        (
            "/api/webservice/panels/icons/appearance",
            Some(read.as_str()),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/webservice/panels/missing/appearance",
            Some(read.as_str()),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let mut client = http_client(connect(address).await?).await?;
        let (status, activation, body) =
            api(&mut client, Method::GET, path, auth, Value::Null).await?;
        assert_eq!(status, expected, "{path}: {body}");
        assert!(!activation);
    }
    for (path, auth, input, expected) in [
        (
            APPEARANCE,
            None,
            appearance.clone(),
            StatusCode::UNAUTHORIZED,
        ),
        (
            APPEARANCE,
            Some(read.as_str()),
            appearance.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/webservice/panels/saved/appearance",
            Some(write.as_str()),
            appearance.clone(),
            StatusCode::CONFLICT,
        ),
        (
            APPEARANCE,
            Some(write.as_str()),
            json!({}),
            StatusCode::BAD_REQUEST,
        ),
        (
            APPEARANCE,
            Some(write.as_str()),
            json!({"columns":13}),
            StatusCode::BAD_REQUEST,
        ),
        (
            APPEARANCE,
            Some(write.as_str()),
            json!({"mobileColumns":0}),
            StatusCode::BAD_REQUEST,
        ),
        (
            APPEARANCE,
            Some(write.as_str()),
            json!({"customCss":"invalid"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            APPEARANCE,
            Some(write.as_str()),
            json!({"title":"x".repeat(8192)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let mut client = http_client(connect(address).await?).await?;
        let (status, activation, body) = api(&mut client, Method::PUT, path, auth, input).await?;
        assert_eq!(status, expected, "{path}: {body}");
        assert!(!activation);
    }
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(&before_appearance[..])
    );
    assert_eq!(store.versions("webservice")?.len(), 2);

    let (status, activation, body) = api(
        &mut admin,
        Method::PUT,
        APPEARANCE,
        Some(&write),
        appearance.clone(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(activation);
    assert_eq!(
        body,
        json!({"key":"second","name":"Second","group":"","enable":false})
    );
    let after_appearance = store.load_raw("webservice")?.context("saved appearance")?;
    let saved_appearance: fg_gateway::web::FileConfig = serde_json::from_slice(&after_appearance)?;
    let panel = &mut expected.panels[1];
    panel.title = "Member tools".into();
    panel.subtitle = "Quick links".into();
    panel.description = "Tools for the team".into();
    panel.columns = 4;
    panel.mobile_columns = 2;
    assert_eq!(saved_appearance, expected);

    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        APPEARANCE,
        Some(&write),
        appearance,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(&after_appearance[..])
    );
    let versions = store.versions("webservice")?;
    assert_eq!(versions.len(), 3);
    assert!(versions.iter().any(|version| {
        store
            .read_version("webservice", &version.id)
            .is_ok_and(|raw| raw == before_appearance)
    }));
    let (status, activation, body) = api(
        &mut admin,
        Method::GET,
        APPEARANCE,
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!activation);
    assert_eq!(
        body,
        json!({
            "title":"Member tools", "subtitle":"Quick links",
            "description":"Tools for the team", "columns":4, "mobileColumns":2
        })
    );
    assert_eq!(
        store.load_raw("webservice")?.as_deref(),
        Some(&after_appearance[..])
    );
    assert_eq!(store.versions("webservice")?.len(), versions.len());

    reload_panel(&pid, &mut lines).await?;
    assert_eq!(get(&mut web, HOST, "/").await?.0, 503);
    let (status, activation, _) = api(
        &mut admin,
        Method::PUT,
        "/api/webservice/panels/draft/enable",
        Some(&write),
        json!({"enable":true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    reload_panel(&pid, &mut lines).await?;
    let (status, page) = get(&mut web, HOST, "/").await?;
    assert_eq!(status, 200);
    let html = std::str::from_utf8(&page)?;
    let first = html
        .find("https://guide.invalid/intro")
        .context("first edited link")?;
    let second = html
        .find("http://help.invalid/")
        .context("second edited link")?;
    assert!(first < second);
    assert!(!html.contains("https://docs.invalid/guides"));
    assert!(!html.contains("panel-fixture"));

    let (status, activation, generated) = api(
        &mut admin,
        Method::POST,
        PANELS,
        Some(&write),
        json!({"name":"Empty draft"}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(activation);
    let key = generated["key"].as_str().context("generated panel key")?;
    assert_eq!(key.len(), 12);
    assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(generated["enable"], false);

    // A manual edit can bypass the candidate validator. The read projection
    // must reject oversized stored appearance text and ambiguous keys.
    let raw = store
        .load_raw("webservice")?
        .context("saved configuration")?;
    let mut invalid: Value = serde_json::from_slice(&raw)?;
    let panels = invalid["panels"].as_array_mut().context("saved panels")?;
    let second = panels[1].clone();
    panels[1]["title"] = json!("invalid-appearance-fixture".repeat(30));
    store.save("webservice", &invalid)?;
    let (status, _, body) = api(
        &mut admin,
        Method::GET,
        APPEARANCE,
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!body.to_string().contains("invalid-appearance-fixture"));

    let panels = invalid["panels"].as_array_mut().context("saved panels")?;
    panels[1] = second.clone();
    panels.push(second);
    store.save("webservice", &invalid)?;
    let (status, _, _) = api(
        &mut admin,
        Method::GET,
        APPEARANCE,
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);

    std::fs::write(directory.path().join("webservice.json"), b"{")?;
    let (status, _, _) = api(
        &mut admin,
        Method::GET,
        "/api/webservice/panels/icons/appearance",
        Some(&read),
        Value::Null,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}
