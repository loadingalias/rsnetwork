//! QUIC on the Tokio runtime of the application: an endpoint on each UDP socket, its
//! connections, and their streams.
//!
//! An [`Endpoint`] owns one task on the runtime of the caller: the driver of its socket, which
//! receives each datagram, drives each connection, and sends its batches, also when no call
//! waits. [`Endpoint::close`] closes each connection and joins that task. Each other type is a
//! handle that shares the state of the endpoint under one lock: the calls are those of
//! [`rsnetwork::bind::quic`].
//!
//! An endpoint that [`Endpoint::http3_server`] makes carries HTTP/3 on each connection:
//! [`Endpoint::accept_http3`] gives each one as an [`Http3`] server, and
//! [`Endpoint::connect_http3`] starts an [`Http3Client`]. [`Endpoint::connect_http3_early`] gives
//! one that can send early data. [`Server::serve_http3`] serves the requests of each connection
//! with the handler of a server.
//!
//! [`Server::serve_http3`]: crate::server::Server::serve_http3
//!
//! [`SendStream`] implements the `AsyncWrite` of Tokio, and [`RecvStream`] its `AsyncRead`. With
//! the `futures-io` feature, they also implement the `AsyncWrite` and `AsyncRead` of `futures-io`.
//! The traits lend the bytes only for the call, so each write copies its bytes one time into a
//! region charged to the budget of the connection, and each read copies the received bytes one
//! time into the buffer of the caller. [`bind::SendStream::write`] sends a region with no copy, and
//! [`bind::RecvStream::next`] gives a view of the received region with no copy.

use core::net::SocketAddr;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};

use rsnetwork::bind::quic as bind;
pub use rsnetwork::bind::quic::http3::Settings;
use rsnetwork::body::Outcome;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::quic::{self, Path};
use tokio::task::JoinHandle;

use crate::Pools;
use crate::udp::Udp;

/// The driver task of an endpoint, which the last clone of the endpoint stops.
#[derive(Debug)]
struct Task(Mutex<Option<JoinHandle<Result<(), Error>>>>);

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(task) = crate::with(&self.0, Option::take) {
            task.abort();
        }
    }
}

/// The endpoint of UDP sockets: a QUIC server or client, with its driver task. A client has one
/// socket, and a server has one or more. Clones share the endpoint. It derefs to
/// [`bind::Endpoint`], whose calls give the handles of the core with no Tokio traits.
///
/// When the last clone drops before [`close`](Self::close), the driver task stops at once: each
/// connection ends with no close frame, and its peer finds out at its idle timeout.
#[derive(Clone, Debug)]
pub struct Endpoint {
    inner: bind::Endpoint<Udp>,
    task: Arc<Task>,
}

impl Deref for Endpoint {
    type Target = bind::Endpoint<Udp>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl Endpoint {
    /// A client endpoint on `socket`, a bound UDP socket, which receives into the regions of
    /// `pools`. Its driver runs in a task of the runtime of the caller. [`connect`](Self::connect)
    /// starts each connection. The endpoint keeps the latest address token of each server name
    /// for the next connection to it, as [`keep_tokens`](Self::keep_tokens) says.
    ///
    /// Refuses with the error of the socket when it cannot set its options or register with the
    /// runtime, and with [`Kind::Overload`] when the allocator refuses the output of the driver.
    pub fn client(socket: UdpSocket, pools: Pools) -> Result<Self, Error> {
        Self::start(bind::Endpoint::client(Udp::new(socket).map_err(socket_error)?, pools))
    }

    /// A server endpoint on `socket`, a bound UDP socket, with `listener`, which receives into the
    /// regions of `pools`. Its driver runs in a task of the runtime of the caller.
    /// [`accept`](Self::accept) gives each connection.
    ///
    /// Refuses as [`client`](Self::client) does, and with [`Kind::Overload`] when the budget of
    /// the listener refuses the state of its connections.
    pub fn server(socket: UdpSocket, listener: quic::Endpoint, pools: Pools) -> Result<Self, Error> {
        let udp = Udp::new(socket).map_err(socket_error)?;
        Self::start(bind::Endpoint::server(udp, listener, pools))
    }

    /// A server endpoint on `socket` with `listener` in the group `workers`, as
    /// [`bind::Endpoint::server_in`] gives: the endpoints of the other worker numbers of its keys
    /// give it the datagrams of its connections, and it gives them theirs.
    ///
    /// Refuses as [`server`](Self::server) and `server_in` do.
    pub fn server_in(
        socket: UdpSocket,
        listener: quic::Endpoint,
        workers: &bind::Workers,
        pools: Pools,
    ) -> Result<Self, Error> {
        let udp = Udp::new(socket).map_err(socket_error)?;
        Self::start(bind::Endpoint::server_in(udp, listener, workers, pools))
    }

    /// A server endpoint on `socket` with `listener`, as [`server`](Self::server) gives, whose
    /// connections carry HTTP/3 with `settings`. Offer the ALPN name `h3` in the TLS
    /// configuration of `listener`.
    ///
    /// Refuses as [`server`](Self::server) does.
    pub fn http3_server(
        socket: UdpSocket,
        listener: quic::Endpoint,
        settings: Settings,
        pools: Pools,
    ) -> Result<Self, Error> {
        let udp = Udp::new(socket).map_err(socket_error)?;
        Self::start(bind::Endpoint::http3_server(udp, listener, settings, pools))
    }

    fn start(started: Result<(bind::Endpoint<Udp>, bind::Driver<Udp>), Error>) -> Result<Self, Error> {
        let (inner, driver) = started?;
        let task = tokio::spawn(driver.run());
        Ok(Self {
            inner,
            task: Arc::new(Task(Mutex::new(Some(task)))),
        })
    }

    /// The path from the socket of the endpoint to `peer`, as [`bind::Endpoint::path`] gives it:
    /// give it to [`quic::Connection::client`].
    ///
    /// Refuses with the error of the host when it has no route to `peer`.
    pub fn path(&self, peer: SocketAddr) -> io::Result<Path> {
        self.inner.path(peer)
    }

    /// Starts `connection`, a client connection of the core made with [`Clock`](crate::Clock) on
    /// the [`path`](Self::path) of its server, and waits until its handshake completes.
    ///
    /// Refuses as [`bind::Endpoint::connect`] does.
    pub async fn connect(&self, connection: quic::Connection) -> Result<Connection, Error> {
        self.inner.connect(connection).await.map(Connection)
    }

    /// Starts `connection`, as [`connect`](Self::connect) does, and gives it at once, so it can
    /// send early data, as [`bind::Endpoint::connect_early`] says.
    pub fn connect_early(&self, connection: quic::Connection) -> Result<Connection, Error> {
        self.inner.connect_early(connection).map(Connection)
    }

    /// Waits for the next connection, as [`bind::Endpoint::accept`] does.
    pub async fn accept(&self) -> Result<Connection, Error> {
        self.inner.accept().await.map(Connection)
    }

    /// Waits for the next HTTP/3 connection, as [`bind::Endpoint::accept_http3`] does.
    pub async fn accept_http3(&self) -> Result<Http3, Error> {
        self.inner.accept_http3().await
    }

    /// Starts `connection`, a client connection of the core with the ALPN name `h3`, with the
    /// HTTP/3 limits of `settings`, as [`bind::Endpoint::connect_http3`] does.
    pub async fn connect_http3(&self, connection: quic::Connection, settings: Settings) -> Result<Http3Client, Error> {
        self.inner.connect_http3(connection, settings).await
    }

    /// Starts `connection`, as [`connect_http3`](Self::connect_http3) does, and gives its client at
    /// once, so it can send early data, as [`bind::Endpoint::connect_http3_early`] says.
    pub fn connect_http3_early(&self, connection: quic::Connection, settings: Settings) -> Result<Http3Client, Error> {
        self.inner.connect_http3_early(connection, settings)
    }

    /// Adds `socket`, a bound UDP socket, to a server endpoint, as [`bind::Endpoint::add_socket`]
    /// does: its driver task receives on it, and sends from it each batch of a path with its
    /// address. One endpoint then serves IPv4 and IPv6, or the port of a preferred address.
    ///
    /// Refuses with the error of the socket when it cannot set its options or register with the
    /// runtime, and as `add_socket` does.
    pub fn add_socket(&self, socket: UdpSocket) -> Result<(), Error> {
        self.inner.add_socket(Udp::new(socket).map_err(socket_error)?)
    }

    /// Keeps the latest address token of at most `names_max` server names, as
    /// [`bind::Endpoint::keep_tokens`] does. A client endpoint keeps 256 from the start, and 0
    /// keeps none.
    pub fn keep_tokens(&self, names_max: usize) -> Result<(), Error> {
        self.inner.keep_tokens(names_max)
    }

    /// Moves a client endpoint to `socket`, a bound UDP socket, as [`bind::Endpoint::rebind`]
    /// does: each connection validates its new path, and the old socket closes.
    ///
    /// Refuses with the error of the socket when it cannot set its options or register with the
    /// runtime, and as `rebind` does.
    pub fn rebind(&self, socket: UdpSocket) -> Result<(), Error> {
        self.inner.rebind(Udp::new(socket).map_err(socket_error)?)
    }

    /// The local address of the socket of the endpoint.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    /// Closes each connection with the code `code` of the application, stops the accepts and
    /// the connects, and joins the driver task after each connection ended: after the closing
    /// period of three probe timeouts. Gives the outcome of the driver: `Ok`, or the error of the
    /// socket. A second close waits for nothing.
    ///
    /// Refuses with [`Kind::Misuse`] when `code` is above 2^62 - 1.
    pub async fn close(&self, code: u64) -> Result<(), Error> {
        self.inner.close(code)?;
        let task = crate::with(&self.task.0, Option::take);
        match task {
            Some(task) => task.await.unwrap_or(Err(Error::new(
                Kind::Cancelled,
                "the driver task of the QUIC endpoint stopped",
            ))),
            None => Ok(()),
        }
    }
}

/// One HTTP/3 server connection of an endpoint, with the calls of [`bind::http3::Server`].
pub type Http3 = bind::http3::Server<Udp>;

/// One HTTP/3 client connection of an endpoint, with the calls of [`bind::http3::Client`]. Clones
/// share the connection.
pub type Http3Client = bind::http3::Client<Udp>;

/// One request of an [`Http3Client`] in flight, with the calls of [`bind::http3::Sent`].
pub type Http3Request = bind::http3::Sent<Udp>;

/// One end of an attached channel, with the calls of [`bind::Channel`].
pub type Channel = bind::Channel<Udp>;

/// The error of a socket that the binding cannot set up.
fn socket_error(_: io::Error) -> Error {
    Error::new(
        Kind::Unsupported,
        "the UDP socket refused the options of a QUIC endpoint",
    )
}

/// One connection of an endpoint, with the calls of [`bind::Connection`]. Clones share the
/// connection.
///
/// The connection closes with the code 0 when its last handle drops, also each half of its
/// streams.
#[derive(Clone, Debug)]
pub struct Connection(bind::Connection<Udp>);

impl Deref for Connection {
    type Target = bind::Connection<Udp>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Connection {
    /// Opens a bidirectional stream, as [`bind::Connection::open_bi`] does.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), Error> {
        let (send, recv) = self.0.open_bi().await?;
        Ok((SendStream(send), RecvStream(recv)))
    }

    /// Opens a unidirectional stream, as [`bind::Connection::open_uni`] does.
    pub async fn open_uni(&self) -> Result<SendStream, Error> {
        self.0.open_uni().await.map(SendStream)
    }

    /// Opens a bidirectional stream for early data, as [`bind::Connection::open_early_bi`] does.
    pub async fn open_early_bi(&self) -> Result<(SendStream, RecvStream), Error> {
        let (send, recv) = self.0.open_early_bi().await?;
        Ok((SendStream(send), RecvStream(recv)))
    }

    /// Opens a unidirectional stream for early data, as [`bind::Connection::open_early_uni`] does.
    pub async fn open_early_uni(&self) -> Result<SendStream, Error> {
        self.0.open_early_uni().await.map(SendStream)
    }

    /// Waits for the next bidirectional stream of the peer, as [`bind::Connection::accept_bi`]
    /// does.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), Error> {
        let (send, recv) = self.0.accept_bi().await?;
        Ok((SendStream(send), RecvStream(recv)))
    }

    /// Waits for the next unidirectional stream of the peer, as
    /// [`bind::Connection::accept_uni`] does.
    pub async fn accept_uni(&self) -> Result<RecvStream, Error> {
        self.0.accept_uni().await.map(RecvStream)
    }
}

/// The send direction of one stream, with the calls of [`bind::SendStream`] and the write traits.
///
/// A write through a trait copies its bytes one time, at most 64 KiB, into a region charged to
/// the budget of the connection. The flush gives `Ok` at once, because the connection holds each
/// written byte until the peer acknowledges it. The shutdown finishes the stream.
#[derive(Debug)]
pub struct SendStream(bind::SendStream<Udp>);

impl Deref for SendStream {
    type Target = bind::SendStream<Udp>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SendStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// The receive direction of one stream, with the calls of [`bind::RecvStream`] and the read
/// traits.
///
/// A read through a trait copies the received bytes one time into the buffer of the caller. It
/// reads 0 bytes after a complete stream, and refuses after any other end: with
/// [`io::ErrorKind::ConnectionReset`] after a reset of the peer or the end of the connection.
#[derive(Debug)]
pub struct RecvStream(bind::RecvStream<Udp>);

impl Deref for RecvStream {
    type Target = bind::RecvStream<Udp>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RecvStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// The I/O error of `error`.
fn io_error(error: Error) -> io::Error {
    let kind = match error.kind() {
        Kind::Cancelled => io::ErrorKind::ConnectionAborted,
        Kind::Deadline => io::ErrorKind::TimedOut,
        Kind::Misuse => io::ErrorKind::InvalidInput,
        Kind::Malformed => io::ErrorKind::InvalidData,
        Kind::Overload => io::ErrorKind::OutOfMemory,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

impl RecvStream {
    /// Reads into `out` for a read trait: `Ok(0)` only after a complete stream.
    fn poll_read_slice(&mut self, cx: &Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        let read = ready!(self.0.poll_read(cx, out)).map_err(io_error)?;
        if read == 0 && !out.is_empty() {
            return Poll::Ready(match self.0.outcome() {
                Some(Outcome::Complete(_)) | None => Ok(0),
                Some(Outcome::Reset(_)) => Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "the peer reset the QUIC stream, or the connection ended",
                )),
                Some(Outcome::Truncated | Outcome::Cancelled | Outcome::Malformed) => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "the QUIC stream ended before its end",
                )),
            });
        }
        Poll::Ready(Ok(read))
    }
}

impl tokio::io::AsyncRead for RecvStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<io::Result<()>> {
        let read = ready!(self.get_mut().poll_read_slice(cx, buf.initialize_unfilled()))?;
        buf.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for SendStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().0.poll_write(cx, buf).map_err(io_error)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_finish(cx).map_err(io_error)
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncRead for RecvStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.get_mut().poll_read_slice(cx, buf)
    }
}

#[cfg(feature = "futures-io")]
impl futures_io::AsyncWrite for SendStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().0.poll_write(cx, buf).map_err(io_error)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.poll_finish(cx).map_err(io_error)
    }
}
