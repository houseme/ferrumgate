//! A bounded local fixture that exercises the daemon's launch contract.

use std::{
    env,
    io::{ErrorKind, Write as _},
    os::unix::net::UnixListener,
    time::{Duration, Instant},
};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    assert_eq!(
        args,
        [
            "--state=./tailscaled.state",
            "--socket=./tailscaled.sock",
            "--tun=userspace-networking",
            "--no-logs-no-support",
        ],
    );
    assert!(env::var_os("TS_AUTHKEY").is_none());
    assert!(env::var_os("FERRUMGATE_FIXTURE_INHERITED").is_none());
    assert_eq!(
        std::fs::read("./tailscaled.state").expect("read preserved state"),
        b"fixture-private-state",
    );
    let socket = UnixListener::bind("./tailscaled.sock").expect("bind local control socket");
    socket.set_nonblocking(true).expect("set nonblocking");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match socket.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("accept local fixture request: {error}"),
        }
    };
    stream.write_all(b"ready").expect("write fixture readiness");
    std::thread::sleep(Duration::from_secs(30));
}
