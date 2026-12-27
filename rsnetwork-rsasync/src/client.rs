//! The clients: the calls of [`rsnetwork::client::Http1`] and [`rsnetwork::client::Http2`], each
//! of which awaits the progress that it needs. The calls are those of
//! [`rsnetwork::bind::client`] on the rsasync [`Socket`].

use rsasync::task::JoinHandle;
use rsnetwork::bind::client::{Carry, Driver, Spawn};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::shared::Streams;

use crate::Socket;

impl<S: crate::Tcp, C> Spawn for Socket<S, C>
where
    C: Carry<rsnetwork::client::Http2> + Streams + Send + 'static,
{
    type Task = JoinHandle<Result<(), Error>>;

    fn spawn(driver: Driver<Self>) -> Result<Self::Task, Error> {
        S::spawn_client(driver)
    }

    fn cancel(task: &Self::Task) {
        task.cancel();
    }

    async fn join(task: &mut Self::Task) -> Result<(), Error> {
        task.await
            .unwrap_or(Err(Error::new(Kind::Cancelled, "the HTTP/2 driver stopped")))
    }
}

/// One HTTP/1.1 client connection on a TCP stream `S` of rsasync: a local stream, or a movable
/// stream, with which the client is `Send` ([`Tcp`](crate::Tcp)).
///
/// It has the calls of [`rsnetwork::client::Http1`], with its rules. One deadline covers the TLS
/// handshake, the response head, and each byte of the body. An unread body drains before the
/// next request, or the connection closes. Make it with `Http1::new(client, stream, pools)`:
/// `client` is a client of the core made with [`Clock::domain`](crate::Clock::domain).
/// `stream` is a TCP stream connected to the server: of the local worker of this thread, or
/// movable. Each call awaits its own progress, so a body read moves its own bytes. A future that
/// you drop changes nothing: the next call goes on from the state of the connection. A client
/// that drops before its close resets the connection.
pub type Http1<S> = rsnetwork::bind::client::Http1<Socket<S, rsnetwork::client::Http1>>;

/// One HTTP/2 client connection on a TCP stream `S` of rsasync, which many tasks share. `S` is a
/// local stream, or a movable stream, with which each handle is `Send` ([`Tcp`](crate::Tcp)).
///
/// It has the calls of [`rsnetwork::client::Http2`], with its rules. Make it with
/// `Http2::new(client, stream, pools)`, as [`Http1`]. A clone is one more handle of the same
/// connection. `send` gives an [`Exchange`], the handle of one stream, which can go to a task of
/// its own. One driver on the caller's runtime moves the bytes of every stream, even while
/// the client is idle. Call `close` to join the driver. If the last client or exchange drops
/// first, it cancels the driver and resets the socket.
pub type Http2<S> = rsnetwork::bind::client::Http2<Socket<S, rsnetwork::client::Http2>>;

/// One exchange of an [`Http2`] connection: a request and its response on one stream.
///
/// An exchange that drops leaves its stream: when its exchange did not end, the stream resets
/// with `CANCEL`, and the connection goes on.
pub type Exchange<S> = rsnetwork::bind::client::Exchange<Socket<S, rsnetwork::client::Http2>>;

/// One gRPC call of an [`Http2`] connection, which `Http2::call` gives.
///
/// A call that drops leaves its stream: when the stream did not end, it resets with `CANCEL`, and
/// the connection goes on.
#[cfg(feature = "grpc")]
pub type GrpcCall<S> = rsnetwork::bind::grpc::Call<Socket<S, rsnetwork::client::Http2>>;

/// One HTTP/1.1 and HTTP/2 client connection over TLS on a TCP stream `S` of rsasync, before the
/// server selected its version with ALPN.
///
/// Make it with `Http::new(client, stream, pools)`, where `client` is a
/// [`rsnetwork::client::Http`]. `select` awaits the TLS handshake, and gives the
/// [`Selected::Http1`] or the [`Selected::Http2`] client of that version, with the calls of
/// [`Http1`] or [`Http2`].
pub type Http<S> = rsnetwork::bind::client::Http<Socket<S, rsnetwork::client::Http>>;

/// The client of the version that the server selected on an [`Http`].
pub type Selected<S> = rsnetwork::bind::client::Selected<Socket<S, rsnetwork::client::Http>>;

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub use auto::*;

/// The automatic client on rsasync.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
mod auto {
    use core::net::SocketAddr;
    use std::io;

    use rsnetwork::bind;
    use rsnetwork::client::establish::{ConnectError, Dial, Operation};

    use crate::quic::{Endpoint, Socket as Datagram};
    use crate::{Blocking, Clock, Udp};

    /// The effects of rsasync for the automatic [`Client`], in the mode of the UDP socket `S`: TCP
    /// connects of that mode, host lookups on the blocking service or on a stub resolver, and the
    /// QUIC endpoint of the client.
    pub struct Dialer<S: Udp> {
        blocking: Blocking,
        endpoint: Option<Endpoint<S>>,
        #[cfg(feature = "dns")]
        resolver: Option<crate::dns::Resolver<S>>,
    }

    impl<S: Udp> Clone for Dialer<S> {
        fn clone(&self) -> Self {
            Self {
                blocking: self.blocking.clone(),
                endpoint: self.endpoint.clone(),
                #[cfg(feature = "dns")]
                resolver: self.resolver.clone(),
            }
        }
    }

    impl<S: Udp> core::fmt::Debug for Dialer<S> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Dialer").finish_non_exhaustive()
        }
    }

    impl<S: Udp> Dialer<S> {
        /// Makes the effects of a client: `blocking` runs its lookups, and `endpoint`, a client
        /// endpoint of [`Endpoint::client`], carries its HTTP/3 connections. With no endpoint,
        /// the client uses TCP only.
        pub fn new(blocking: Blocking, endpoint: Option<Endpoint<S>>) -> Self {
            Self {
                blocking,
                endpoint,
                #[cfg(feature = "dns")]
                resolver: None,
            }
        }

        /// Sends each lookup of the client to `resolver`, which also gives the HTTPS records of
        /// each origin: its first connection can then use HTTP/3.
        #[cfg(feature = "dns")]
        #[must_use]
        pub fn with_resolver(mut self, resolver: crate::dns::Resolver<S>) -> Self {
            self.resolver = Some(resolver);
            self
        }
    }

    impl<S: Udp> bind::auto::Dialer for Dialer<S> {
        type Udp = Datagram<S>;
        type Tcp = crate::Socket<S::Stream, rsnetwork::client::Http>;

        fn connect(&self, peer: SocketAddr) -> impl Future<Output = io::Result<S::Stream>> {
            S::connect(peer)
        }

        async fn lookup(
            &self,
            host: &str,
            port: u16,
            dial: &Dial,
            operation: &mut Operation,
        ) -> Result<Vec<SocketAddr>, ConnectError> {
            let lookup = self
                .blocking
                .lookup_with(host, port, dial.addresses_max, || operation.attempt(Clock.now()));
            let (addresses, _place) = lookup.await?.map_err(|error| ConnectError::Io(error.kind()))?;
            Ok(addresses)
        }

        fn endpoint(&self) -> Option<&bind::quic::Endpoint<Datagram<S>>> {
            self.endpoint.as_deref()
        }

        #[cfg(feature = "dns")]
        fn resolve(
            &self,
            name: &rsnetwork::dns::wire::NameBuf,
            records: rsnetwork::dns::Records,
            deadline: rsnetwork::time::Deadline,
        ) -> Option<impl Future<Output = Result<rsnetwork::dns::Resolution, rsnetwork::drive::Error>>> {
            Some(self.resolver.as_ref()?.lookup(name, records, deadline))
        }
    }

    /// The automatic client on rsasync, in the mode of the UDP socket `S`: one request call over
    /// HTTP/1.1, HTTP/2, and HTTP/3, with its pool and its selection policy, as
    /// [`rsnetwork::bind::auto`] says. Make it with `Client::new(dialer, config, pools)` in a task
    /// of that mode. Clones share the pool and its HTTP/2 drivers.
    pub type Client<S> = bind::auto::Client<Dialer<S>>;

    /// One request of a [`Client`] in flight, across its redirects and its attempts, with the
    /// calls of each version.
    pub type Sent<'a, S> = bind::auto::Sent<'a, Dialer<S>>;

    /// A WebSocket that [`Client::websocket`](bind::auto::Client::websocket) opened, on a connection
    /// of each version.
    #[cfg(feature = "websocket")]
    pub type WebSocket<S> = bind::websocket::Socket<bind::auto::Upgraded<Dialer<S>>>;
}
