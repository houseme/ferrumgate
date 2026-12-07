//! Small executable fixture standing in for the official `cloudflared`
//! (conventions §4: Rust fixtures, no shell scripts). Compiled with rustc
//! by the test harness; see `tests/common/mod.rs`.
//!
//! Behavior:
//! - When `FGCLOUDFLARED_RECORD` is set, records the process arguments and
//!   the `TUNNEL_TOKEN` environment value to that file as JSON, so tests
//!   can assert the token travels through the environment only.
//! - `--version` (anywhere in argv) prints a version banner (the probe
//!   takes the first line).
//! - `die` anywhere in argv: sleep 300 ms, then exit 1 — exercises the
//!   auto-restart backoff.
//! - `--url …` in argv (quick tunnel): prints a trycloudflare public
//!   address line and a registered-connection line. With a managed config file,
//!   it waits for local markers to report disconnection and reconnection.
//! - Otherwise (token tunnel): prints a registered-connection line and
//!   idles until stopped.

use std::{
    env, process, thread,
    time::{Duration, Instant},
};

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn record(path: &std::path::Path, args: &[String], token: &str) {
    let mut body = String::from("{\"args\":[");
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        body.push('"');
        body.push_str(&json_escape(arg));
        body.push('"');
    }
    body.push_str("],\"tunnelToken\":\"");
    body.push_str(&json_escape(token));
    body.push_str("\",\"inheritedEnvironment\":");
    body.push_str(if env::var_os("FERRUMGATE_FIXTURE_INHERITED").is_some() {
        "true"
    } else {
        "false"
    });
    body.push('}');
    // Readers use the final file's existence as the readiness signal.
    let staged = path.with_extension(format!("{}.tmp", process::id()));
    std::fs::write(&staged, body).expect("write complete fixture record");
    std::fs::rename(staged, path).expect("publish complete fixture record");
}

fn idle() {
    thread::sleep(Duration::from_secs(60));
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let token = env::var("TUNNEL_TOKEN").unwrap_or_default();
    if let Ok(path) = env::var("FGCLOUDFLARED_RECORD") {
        record(std::path::Path::new(&path), &args, &token);
    }
    if let Some(config) = args.windows(2).find(|pair| pair[0] == "--config") {
        record(
            &std::path::Path::new(&config[1]).with_extension("fixture.json"),
            &args,
            &token,
        );
    }
    if args.iter().any(|arg| arg == "--version") {
        println!("cloudflared 2026.1.0 (fixture)");
        return;
    }
    if args.iter().any(|arg| arg == "die") {
        thread::sleep(Duration::from_millis(300));
        process::exit(1);
    }
    if args.iter().any(|arg| arg == "--url") {
        println!("INF |  https://random-words-here.trycloudflare.com  |");
        println!("2026-01-01T00:00:00Z INF Registered tunnel connection connIndex=0");
        if let Some(config) = args.windows(2).find(|pair| pair[0] == "--config") {
            let config = std::path::Path::new(&config[1]);
            let deadline = Instant::now() + Duration::from_secs(60);
            for (suffix, line) in [
                (
                    "fixture-edge-down",
                    "2026-01-01T00:00:01Z INF Unregistered tunnel connection connIndex=0",
                ),
                (
                    "fixture-edge-up",
                    r#"{"level":"info","connIndex":0,"message":"Registered tunnel connection"}"#,
                ),
            ] {
                let trigger = config.with_extension(suffix);
                while !trigger.is_file() {
                    if Instant::now() >= deadline {
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                println!("{line}");
            }
        }
        idle();
        return;
    }
    println!("INF Registered tunnel connection connIndex=0");
    idle();
}
