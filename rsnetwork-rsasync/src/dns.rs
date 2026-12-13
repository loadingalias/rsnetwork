//! The stub resolver with HTTPS records on the sockets of rsasync: [`Resolver`] does each lookup
//! in the task of its caller, with a UDP socket for each address family of the lookup, and a TCP
//! connection for a cut answer, in the mode of its UDP socket. The tasks of one local worker, or of
//! the movable pool, share one resolver and its cache.

use core::net::SocketAddr;
use std::io;

use rsasync::driver::UdpOptions;
use rsnetwork::bind::dns;
use rsnetwork::dns::Exchange;
use rsnetwork::host::Connection;

use crate::quic::Socket;
use crate::udp::Udp;

/// The stub resolver on rsasync, in the mode of `S`: [`rsasync::local::UdpSocket`] or
/// [`rsasync::movable::UdpSocket`]. Clones share it with its cache. Make it with
/// `Resolver::new(config, pools)`, and look up a name with [`lookup`](dns::Resolver::lookup).
pub type Resolver<S> = dns::Resolver<Socket<S>>;

impl<S: Udp> dns::Socket for Socket<S> {
    type Tcp = crate::Socket<S::Stream, Connection<Exchange>>;

    /// Binds with the packet metadata, which a socket of the unspecified address needs to learn
    /// the local address of each answer, and with no coalesced receive.
    async fn bind(local: SocketAddr) -> io::Result<Self> {
        let options = UdpOptions {
            metadata: true,
            ..UdpOptions::default()
        };
        let bound = S::bind(local, options)
            .await
            .map_err(|_| io::Error::other("the worker refused the bind"))??;
        Ok(Self::adopt(bound))
    }

    fn connect(peer: SocketAddr) -> impl Future<Output = io::Result<S::Stream>> {
        S::connect(peer)
    }
}
