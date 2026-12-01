//! Local fixture for the fixed EasyTier startup profile. Reads no user data
//! and talks only to the explicit loopback listener created by the test.

use std::{
    env,
    io::Write as _,
    net::{SocketAddr, TcpStream},
    time::Duration,
};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    assert_eq!(
        args[..args.len() - 1],
        [
            "--no-tun",
            "--no-listener",
            "--private-mode=true",
            "--disable-p2p",
            "--disable-udp-hole-punching",
            "--disable-tcp-hole-punching",
            "--disable-upnp",
            "--accept-dns=false",
            "--rpc-portal=127.0.0.1:0",
            "--rpc-portal-whitelist",
            "127.0.0.1/32,::1/128",
            "--relay-network-whitelist",
            "--stun-servers",
            "--stun-servers-v6",
            "--peers",
        ]
    );
    assert_eq!(env::var("ET_NETWORK_NAME").as_deref(), Ok("fixture-mesh"));
    assert_eq!(
        env::var("ET_NETWORK_SECRET").as_deref(),
        Ok("fixture-mesh-secret")
    );
    assert!(env::var_os("FERRUMGATE_FIXTURE_INHERITED").is_none());
    let endpoint: SocketAddr = args
        .last()
        .and_then(|peer| peer.strip_prefix("tcp://"))
        .expect("TCP peer")
        .parse()
        .expect("numeric peer");
    assert!(endpoint.ip().is_loopback());
    let mut stream =
        TcpStream::connect_timeout(&endpoint, Duration::from_secs(2)).expect("connect fake peer");
    stream.write_all(b"ready").expect("write fixture result");
    std::thread::sleep(Duration::from_secs(30));
}
