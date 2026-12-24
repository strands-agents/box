use std::net::{TcpListener, TcpStream};

/// A loopback port that refuses every connection, and the connection that keeps other tests off it.
pub(crate) fn refusing_port() -> (u16, impl Sized) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let address = listener.local_addr().expect("its address");
    // not a bound socket that never listens: macOS lets its callers time out
    let client = TcpStream::connect(address).expect("connect to the port");
    let (server, _) = listener.accept().expect("accept the connection");
    (address.port(), (client, server))
}
