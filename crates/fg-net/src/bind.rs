//! TCP bind trials for configuration changes.

use std::{io, net::SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};

/// Reserves the candidate address until the returned socket is dropped.
/// The socket never enters the listening state or accepts connections.
pub fn bind_tcp_candidate(address: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.bind(&address.into())?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, TcpListener, TcpStream},
        time::Duration,
    };

    use super::*;

    #[test]
    fn tcp_candidate_holds_the_port_without_listening() -> io::Result<()> {
        let probe = bind_tcp_candidate((Ipv4Addr::LOCALHOST, 0).into())?;
        let address = probe.local_addr()?.as_socket().expect("bound TCP address");
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        let failed = TcpStream::connect_timeout(&address, Duration::from_millis(100))
            .expect_err("a bound candidate does not accept connections");
        assert!(matches!(
            failed.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut
        ));
        drop(probe);
        let _listener = TcpListener::bind(address)?;
        Ok(())
    }
}
