use super::*;
use fg_auth::AccountManager;

const PASSWORD_PATH: &str = "/api/webservice/auth-users/fixture-user/password";
const OLD: &str = "retired-test-password";
const FIRST: &str = "current-test-password-a";
const SECOND: &str = "current-test-password-b";

async fn password_reset(
    address: SocketAddr,
    method: Method,
    credentials: Option<(header::HeaderName, &str)>,
    origin: &str,
    body: Value,
) -> Result<(StatusCode, Option<String>, Value)> {
    let mut conn = http_client(connect(address).await?).await?;
    let mut request = request(method, PASSWORD_PATH, "localhost", full(body.to_string()));
    request
        .headers_mut()
        .insert(header::ORIGIN, origin.parse()?);
    request
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse()?);
    if let Some((name, value)) = credentials {
        request.headers_mut().insert(name, value.parse()?);
    }
    let response = send(&mut conn, request).await?;
    let activation = response
        .headers()
        .get(ACTIVATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let status = response.status();
    let body = response.into_body().collect().await?.to_bytes();
    Ok((
        status,
        activation,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    ))
}

async fn site_login(port: u16, host: &str, password: &str) -> Result<(StatusCode, Option<String>)> {
    let mut conn = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    let mut req = request(
        Method::POST,
        "/__gately_auth",
        host,
        full(format!("username=reader&password={password}&next=%2F")),
    );
    req.headers_mut()
        .insert(header::ORIGIN, format!("http://{host}").parse()?);
    req.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse()?,
    );
    let response = send(&mut conn, req).await?;
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|cookie| cookie.to_str().ok())
        .and_then(|cookie| cookie.split(';').next())
        .map(str::to_owned);
    let status = response.status();
    response.into_body().collect().await?;
    Ok((status, cookie))
}

async fn site_visit(port: u16, host: &str, cookie: &str) -> Result<StatusCode> {
    let mut conn = http_client(connect(([127, 0, 0, 1], port).into()).await?).await?;
    let mut req = request(Method::GET, "/", host, full(""));
    req.headers_mut().insert(header::COOKIE, cookie.parse()?);
    let response = send(&mut conn, req).await?;
    let status = response.status();
    response.into_body().collect().await?;
    Ok(status)
}

#[tokio::test]
async fn shared_web_password_reset_is_admin_only_conditional_and_applies_at_restart() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Bootstrap-reset$47!"))?;
    accounts.change_credentials("Bootstrap-reset$47!", "operator", "Local-management$658!")?;
    let admin = accounts
        .login("operator", "Local-management$658!")?
        .context("admin session")?;
    accounts.add_readonly_user(&admin.token, "observer", "Restricted-session$913!")?;
    let readonly = accounts
        .login("observer", "Restricted-session$913!")?
        .context("read-only session")?;
    let admin_cookie = format!("gately_token={}", admin.token);
    let readonly_cookie = format!("gately_token={}", readonly.token);
    drop(accounts);
    let tokens = TokenManager::open(store.clone(), ["webservice".into()], Instant::now())?;
    let bearer = format!("Bearer {}", token(&tokens, "write")?);
    drop(tokens);

    let ports = free_tcp_ports(2)?;
    let hosts = ["first.test", "second.test"];
    let listeners: Vec<_> = ports.iter().zip(hosts).enumerate().map(|(index, (port, host))| json!({
        "key":format!("listener-{index}"), "enable":true, "listenIp":"127.0.0.1", "port":port,
        "sites":[{"key":"secured","siteType":"panel","domains":[host],"panel":"home","webAuth":true,"sharedUsers":true}]
    })).collect();
    let original = json!({
        "settings": {"enable":true,"authSecret":"shared-web-reset-fixture-stable-session-key",
            "authUsers":[{"id":"fixture-user","name":"reader","password":bcrypt::hash(OLD, 4)?,"groups":["ops"],"remark":"participant"},
                         {"id":"different","name":"other","password":bcrypt::hash("different-password", 4)?,"totpSecret":"GEZDGNBVGY3TQOJQ"}]},
        "listeners":listeners,
        "panels":[{"key":"home","name":"Home","enable":true}]
    });
    store.save("webservice", &original)?;
    let (mut child, _logs, address) = start(directory.path()).await?;
    let mut cookies = Vec::new();
    for (port, host) in ports.iter().zip(hosts) {
        let (status, cookie) = site_login(*port, host, OLD).await?;
        assert!(status.is_redirection());
        cookies.push(cookie.context("shared site session cookie")?);
    }
    let identity = Some((header::COOKIE, admin_cookie.as_str()));
    let origin = "http://localhost";
    let before = store.load_raw("webservice")?;
    for blocked in [
        None,
        Some((header::COOKIE, readonly_cookie.as_str())),
        Some((header::AUTHORIZATION, bearer.as_str())),
    ] {
        let response =
            password_reset(address, Method::GET, blocked.clone(), origin, Value::Null).await?;
        assert!(matches!(
            response.0,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ));
        let response = password_reset(
            address,
            Method::PUT,
            blocked,
            origin,
            json!({"revision":"a".repeat(64),"password":FIRST}),
        )
        .await?;
        assert!(matches!(
            response.0,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ));
    }
    assert_eq!(store.load_raw("webservice")?, before);
    let (status, _, metadata) =
        password_reset(address, Method::GET, identity.clone(), origin, Value::Null).await?;
    assert_eq!(status, StatusCode::OK);
    let revision = metadata["revision"].as_str().context("password revision")?;
    assert_eq!(revision.len(), 64);
    assert_eq!(
        metadata,
        json!({"id":"fixture-user","revision":revision,"totpEnabled":false})
    );
    let (status, _, body) = password_reset(
        address,
        Method::PUT,
        identity.clone(),
        origin,
        json!({"revision":revision,"password":"长".repeat(25)}),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().is_some());
    let rejected = password_reset(
        address,
        Method::PUT,
        identity.clone(),
        "http://different.test",
        json!({"revision":revision,"password":FIRST}),
    )
    .await?;
    assert_eq!(rejected.0, StatusCode::FORBIDDEN);
    assert_eq!(store.load_raw("webservice")?, before);

    let (first, second) = tokio::join!(
        password_reset(
            address,
            Method::PUT,
            identity.clone(),
            origin,
            json!({"revision":revision,"password":FIRST})
        ),
        password_reset(
            address,
            Method::PUT,
            identity.clone(),
            origin,
            json!({"revision":revision,"password":SECOND})
        ),
    );
    let (first, second) = (first?, second?);
    let (winner, loser, new) = if first.0 == StatusCode::OK {
        (first, second, FIRST)
    } else {
        (second, first, SECOND)
    };
    assert_eq!(
        winner,
        (
            StatusCode::OK,
            Some("restart".to_owned()),
            json!({"id":"fixture-user"})
        )
    );
    assert!(matches!(
        loser.0,
        StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT
    ));
    let stale = password_reset(
        address,
        Method::PUT,
        identity,
        origin,
        json!({"revision":revision,"password":FIRST}),
    )
    .await?;
    assert_eq!(stale.0, StatusCode::PRECONDITION_FAILED);

    let saved: Value = serde_json::from_slice(
        &store
            .load_raw("webservice")?
            .context("saved Web configuration")?,
    )?;
    let saved_password = saved["settings"]["authUsers"][0]["password"]
        .as_str()
        .context("new hash")?;
    assert!(bcrypt::verify(new, saved_password)?);
    assert!(!bcrypt::verify(OLD, saved_password)?);
    assert_eq!(
        saved["settings"]["authUsers"][0]["groups"],
        original["settings"]["authUsers"][0]["groups"]
    );
    assert_eq!(
        saved["settings"]["authUsers"][1]["password"],
        original["settings"]["authUsers"][1]["password"]
    );
    assert_eq!(
        saved["settings"]["authUsers"][1]["totpSecret"],
        original["settings"]["authUsers"][1]["totpSecret"]
    );
    for ((port, host), cookie) in ports.iter().zip(hosts).zip(&cookies) {
        assert_eq!(site_visit(*port, host, cookie).await?, StatusCode::OK);
    }

    child.kill().await?;
    let (mut child, _logs, _address) = start(directory.path()).await?;
    for ((port, host), cookie) in ports.iter().zip(hosts).zip(&cookies) {
        assert_eq!(
            site_visit(*port, host, cookie).await?,
            StatusCode::UNAUTHORIZED
        );
        assert!(site_login(*port, host, OLD).await?.1.is_none());
        assert!(site_login(*port, host, new).await?.0.is_redirection());
    }
    child.kill().await?;
    Ok(())
}
