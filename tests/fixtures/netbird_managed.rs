//! Foreground NetBird fixture for process, configuration and credential isolation.
use std::{env, path::PathBuf, thread, time::Duration};

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args[0], "up");
    assert_eq!(args[1], "--foreground-mode");
    assert_eq!(args[4], "--config");
    let state = PathBuf::from(env::var_os("NB_STATE_DIR").unwrap());
    assert_eq!(PathBuf::from(&args[5]), state.join("default.json"));
    assert_eq!(env::current_dir().unwrap(), state);
    assert_eq!(env::var("NB_SETUP_KEY").unwrap(), "fixture-netbird-setup-key");
    assert_eq!(env::var("NB_USE_NETSTACK_MODE").unwrap(), "true");
    assert_eq!(env::var("NB_NETSTACK_SKIP_PROXY").unwrap(), "true");
    assert!(args.iter().all(|arg| arg != "fixture-netbird-setup-key"));
    assert!(env::var_os("FERRUMGATE_FIXTURE_INHERITED").is_none());
    println!("sensitive test output fixture-netbird-setup-key");
    std::fs::write(state.join("fixture-ready"), b"ready").unwrap();
    thread::sleep(Duration::from_secs(30));
}
