//! The stub resolver with HTTPS records on the sockets of Tokio: [`Resolver`] does each lookup in
//! the task of its caller, with a UDP socket for each address family of the lookup, and a TCP
//! connection for a cut answer. The tasks of the runtime share one resolver and its cache.

use core::net::SocketAddr;
use std::io;

use rsnetwork::bind::dns;
use rsnetwork::dns::Exchange;
use rsnetwork::host::Connection;
use tokio::net::TcpStream;

use crate::Socket;
use crate::udp::Udp;

/// The stub resolver on Tokio, which the tasks of the runtime share with its cache. Clones share
/// it. Make it with `Resolver::new(config, pools)`, and look up a name with
/// [`lookup`](dns::Resolver::lookup).
pub type Resolver = dns::Resolver<Udp>;

impl dns::Socket for Udp {
    type Tcp = Socket<Connection<Exchange>>;

    async fn bind(local: SocketAddr) -> io::Result<Self> {
        Self::new(std::net::UdpSocket::bind(local)?)
    }

    async fn connect(peer: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(peer).await
    }
}
