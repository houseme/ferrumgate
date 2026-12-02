#![cfg(unix)]

use std::{
    fs::{self, File},
    io::Read,
    net::{SocketAddr, TcpListener},
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};

const POLL: Duration = Duration::from_millis(25);
const LOG_LIMIT: u64 = 64 * 1024;
const DOM_LIMIT: u64 = 512 * 1024;

struct FixtureProcess {
    child: Child,
    group: bool,
}

impl FixtureProcess {
    fn spawn(command: &mut Command, group: bool) -> Result<Self> {
        if group {
            command.process_group(0);
        }
        Ok(Self {
            child: command.spawn()?,
            group,
        })
    }
}

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            if self.group {
                // Chrome has renderer and utility children in the fixture's process group.
                let _ = Command::new("/bin/kill")
                    .arg("-KILL")
                    .arg(format!("-{}", self.child.id()))
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn read_limited(path: &Path, limit: u64) -> Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "fixture output exceeded its limit"
    );
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn admin_address(server: &mut FixtureProcess, log: &Path) -> Result<SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let output = read_limited(log, LOG_LIMIT)?;
        if let Some(address) = output
            .lines()
            .find(|line| line.contains("management ready"))
            .and_then(|line| {
                line.split_ascii_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
            })
        {
            let address: SocketAddr = address
                .parse()
                .context("parse fixture administrator address")?;
            ensure!(
                address.ip().is_loopback() && address.port() != 0,
                "fixture administrator address must be loopback"
            );
            return Ok(address);
        }
        if let Some(status) = server.child.try_wait()? {
            bail!("fixture fgate exited before readiness ({status}): {output}");
        }
        ensure!(
            Instant::now() < deadline,
            "fixture fgate did not become ready: {output}"
        );
        thread::sleep(POLL);
    }
}

fn wait_for_browser(browser: &mut FixtureProcess, dom: &Path, log: &Path) -> Result<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if let Some(status) = browser.child.try_wait()? {
            return Ok(status);
        }
        ensure!(
            fs::metadata(dom)?.len() <= DOM_LIMIT && fs::metadata(log)?.len() <= LOG_LIMIT,
            "browser fixture exceeded its output limit"
        );
        ensure!(Instant::now() < deadline, "browser fixture timed out");
        thread::sleep(POLL);
    }
}

#[test]
#[ignore = "requires Chrome or Chromium and a built UI bundle; run cargo xtask ci ui --browser"]
fn browser_renders_the_login_form_from_the_built_wasm() -> Result<()> {
    let chrome =
        std::env::var_os("FGATE_CHROME").context("set FGATE_CHROME to Chrome or Chromium")?;
    let assets = std::env::var_os("FGATE_BROWSER_UI_ASSETS")
        .context("set FGATE_BROWSER_UI_ASSETS to the built UI directory")?;
    let fixture = tempfile::tempdir()?;
    let config = fixture.path().join("config");
    fs::create_dir(&config)?;
    fs::write(
        config.join("ferrumgate.json"),
        br#"{"restrictOutbound":true}"#,
    )?;
    let fgate_log = fixture.path().join("fgate.log");
    let mut server = FixtureProcess::spawn(
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .args(["run", "-c"])
            .arg(&config)
            .arg("--admin-ui-dir")
            .arg(assets)
            .args(["--admin-listen", "127.0.0.1:0", "--log-level", "info"])
            .env_remove("FERRUMGATE_APPLY_DIR")
            .env_remove("FERRUMGATE_DEMO")
            .env("FERRUMGATE_INITIAL_PASSWORD", "Fixture-ui-test$123")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&fgate_log)?),
        false,
    )
    .context("start fixture fgate")?;
    let address = admin_address(&mut server, &fgate_log)?;

    // The explicit proxy never forwards. Chrome bypasses it only for loopback.
    let closed_proxy = TcpListener::bind("127.0.0.1:0")?;
    let mut profile = std::ffi::OsString::from("--user-data-dir=");
    profile.push(fixture.path().join("chrome"));
    let dom = fixture.path().join("dom.html");
    let chrome_log = fixture.path().join("chrome.log");
    let mut browser = FixtureProcess::spawn(
        Command::new(chrome)
            .args([
                "--headless",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--dump-dom",
                "--virtual-time-budget=10000",
            ])
            .arg(profile)
            .arg(format!(
                "--proxy-server=http://{}",
                closed_proxy.local_addr()?
            ))
            .arg(format!("http://{address}/#/login"))
            .stdin(Stdio::null())
            .stdout(File::create(&dom)?)
            .stderr(File::create(&chrome_log)?),
        true,
    )
    .context("start the executable named by FGATE_CHROME")?;

    let status = wait_for_browser(&mut browser, &dom, &chrome_log).with_context(|| {
        format!(
            "browser output: {}",
            read_limited(&chrome_log, LOG_LIMIT).unwrap_or_default()
        )
    })?;
    ensure!(
        status.success(),
        "Chrome exited with {status}: {}",
        read_limited(&chrome_log, LOG_LIMIT)?
    );
    let rendered = read_limited(&dom, DOM_LIMIT)?;
    // These IDs are emitted by the Wasm login view, absent from static index.html.
    ensure!(
        rendered.contains(r#"id="ferrumgate-ui""#)
            && rendered.contains(r#"id="login-username""#)
            && rendered.contains(r#"id="login-password""#)
            && rendered.contains(r#"type="submit""#),
        "Chrome did not render the Wasm login form: {rendered}"
    );
    Ok(())
}
