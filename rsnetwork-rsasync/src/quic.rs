//! QUIC on the workers of rsasync: an endpoint on each UDP socket, its connections, and their
//! streams, in the local and the movable modes.
//!
//! An [`Endpoint`] owns one task on the worker of the caller, or on the movable pool: the driver
//! of its sockets, which receives each datagram, drives each connection, and sends its batches,
//! also when no call waits. [`Endpoint::close`] closes each connection and joins that task. Each
//! other type is a handle that shares the state of the endpoint: the calls are those of
//! [`rsnetwork::bind::quic`].
//!
//! For HTTP/3, start a client with [`Endpoint::client`] and call [`connect_http3`](bind::Endpoint::connect_http3).
//! Start a server with [`Endpoint::http3_server`] and call [`accept_http3`](bind::Endpoint::accept_http3).
//! To serve HTTP over TCP and QUIC together, use [`crate::local::Server::serve_all`] or
//! [`crate::movable::Server::serve_all`].
//!
//! A [`Socket`] receives into the regions of the pools of its endpoint, and the transport opens
//! each region in place, with no copy. Its receive keeps its region while it waits. Each batch goes
//! from the output region of the socket in one operation: a segmented send on Linux (GSO), and
//! one datagram for each segment on macOS. [`Socket::report`] counts each send and receive from
//! the results of the kernel.

use core::mem;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::buffer::{Backing, Lease};
use rsasync::driver::{Datagram, Datagrams, Reason, Refused, UdpOptions};
use rsasync::task::{JoinHandle, Outcome as TaskOutcome};
use rsasync::udp::{BATCH, Refused as Kernel};
pub use rsnetwork::bind::quic::http3::Settings;
use rsnetwork::bind::quic::{self as bind, Outgoing};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::udp::{Arrival, BATCH_BYTES_MAX, Report, SEGMENTS_MAX};
use rsnetwork::host::{Io, Pools};
use rsnetwork::quic;
use rsnetwork::time::{Deadline, Instant};

use crate::Clock;
use crate::socket::{Armed, expired};
use crate::udp::{Udp, bind_error};

pub(crate) mod group;

// The kernel spreads the datagrams of a reuse-port group only on Linux.
#[cfg(target_os = "linux")]
mod server;
#[cfg(target_os = "linux")]
pub use server::Server;

/// The UDP socket of a QUIC endpoint, in the mode of `S`.
#[derive(Debug)]
pub struct Socket<S> {
    socket: S,
    local: SocketAddr,
    report: Report,
    /// The path refused a segmented send: each datagram goes alone.
    emulated: bool,
    /// The datagrams of the send that waits, which the socket keeps between two polls.
    datagrams: Datagrams,
    /// The bytes and the segment size of the send that waits, from its start to its end.
    sending: Option<(usize, usize)>,
    /// The output region that a send holds comes back here when the kernel ends with it.
    home: Arc<Mutex<Option<Vec<u8>>>>,
}

/// `options` with the options of a QUIC socket: the packet metadata, don't-fragment, and on Linux
/// the coalesced receive.
fn quic_options(options: UdpOptions) -> UdpOptions {
    UdpOptions {
        metadata: true,
        dont_fragment: true,
        gro: cfg!(target_os = "linux"),
        ..options
    }
}

/// The output region that a send holds, as the bytes of its datagrams. Its drop gives the region
/// back to the socket.
struct Lent {
    region: Vec<u8>,
    home: Arc<Mutex<Option<Vec<u8>>>>,
}

impl AsRef<[u8]> for Lent {
    fn as_ref(&self) -> &[u8] {
        &self.region
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        *lock(&self.home) = Some(mem::take(&mut self.region));
    }
}

fn lock<X>(mutex: &Mutex<X>) -> std::sync::MutexGuard<'_, X> {
    // Only this module holds the lock, in calls that do not panic.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<S: Udp> Socket<S> {
    /// Binds a UDP socket of the mode of `S` to `address` with `options`, for a QUIC endpoint.
    /// The bind adds the packet metadata and the don't-fragment option of path MTU discovery, and
    /// on Linux the coalesced receive (GRO).
    ///
    /// Refuses when the worker has no room for the bind, or when the system refuses the address
    /// or an option.
    pub async fn bind(address: SocketAddr, options: UdpOptions) -> Result<Self, Error> {
        Ok(Self::adopt(
            S::bind(address, quic_options(options)).await?.map_err(bind_error)?,
        ))
    }

    /// The socket of `socket`, which a bind with the packet metadata made: with [`quic_options`]
    /// for a QUIC endpoint.
    pub(crate) fn adopt(socket: S) -> Self {
        Self {
            local: socket.local_addr(),
            socket,
            report: Report::default(),
            emulated: false,
            datagrams: Datagrams::with_capacity(BATCH),
            sending: None,
            home: Arc::new(Mutex::new(None)),
        }
    }

    /// The counts of the sends and receives of the socket, from the results of the kernel: a
    /// segmented send and a coalesced receive show that the offload ran.
    pub const fn report(&self) -> Report {
        self.report
    }

    /// Starts the send of the datagrams of `out`, with its region: one segmented datagram, or
    /// one datagram for each segment, at most [`BATCH`].
    fn start(&mut self, out: &mut Outgoing) -> io::Result<()> {
        let addresses = out.addresses();
        let waiting = out.waiting();
        let len = waiting.len();
        let segment = addresses.segment.map_or(len, NonZeroUsize::get);
        let segmented = len > segment && bind::Socket::segments(self).get() > 1;
        let size = if segmented {
            Some(u16::try_from(segment).map_err(|_| io::ErrorKind::InvalidInput)?)
        } else {
            None
        };
        let (bytes, step) = if segmented {
            (len.min(segment * SEGMENTS_MAX.get()), len)
        } else {
            (len.min(segment * BATCH), segment)
        };
        let lent = Lent {
            region: out.lend(),
            home: Arc::clone(&self.home),
        };
        // A refused allocation drops `lent`, which gives the region back.
        let Ok(lease) = Lease::from_owner(lent, BATCH_BYTES_MAX) else {
            out.restore(lock(&self.home).take().unwrap_or_default());
            return Err(io::ErrorKind::OutOfMemory.into());
        };
        let transmit = addresses.transmit(&[]);
        for at in (0..bytes).step_by(step) {
            let Some(contents) = lease.view(waiting.start + at..waiting.start + bytes.min(at + step)) else {
                // The batch is not in the region: give the region back, and send nothing.
                drop(lease);
                self.datagrams.clear();
                out.restore(lock(&self.home).take().unwrap_or_default());
                return Err(io::ErrorKind::InvalidInput.into());
            };
            self.datagrams.push(Datagram {
                contents,
                destination: transmit.destination,
                segment_size: size,
                ecn: transmit.ecn,
                source: transmit.source,
            });
        }
        self.sending = Some((bytes, segment));
        Ok(())
    }
}

impl<S: Udp> bind::Socket for Socket<S> {
    type Shared<X> = S::Shared<X>;
    type Timer = Armed;
    type Tcp<C: Io> = crate::Socket<S::Stream, C>;

    fn share<X>(value: X) -> Self::Shared<X> {
        S::share(value)
    }

    fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R {
        S::with(shared, f)
    }

    fn local_addr(&self) -> SocketAddr {
        self.local
    }

    fn segments(&self) -> NonZeroUsize {
        if cfg!(target_os = "linux") && !self.emulated {
            SEGMENTS_MAX
        } else {
            NonZeroUsize::MIN
        }
    }

    /// The receive keeps the region while it waits, and gives it back with its datagrams.
    fn poll_recv(&mut self, cx: &mut Context<'_>, region: &mut Option<Backing>) -> Poll<io::Result<Arrival>> {
        let (received, buffer) = match ready!(self.socket.poll_recv_from(cx, region)) {
            Ok(output) => output,
            Err(refused) => return refused_start(cx, &refused),
        };
        *region = Some(buffer);
        Poll::Ready(self.report.arrival(self.local, &received?))
    }

    /// The send holds the region until the kernel ends with it.
    fn poll_send(&mut self, cx: &mut Context<'_>, out: &mut Outgoing) -> Poll<io::Result<usize>> {
        if self.sending.is_none() {
            self.start(out)?;
        }
        let polled = ready!(self.socket.poll_send_batch(cx, &mut self.datagrams));
        let (bytes, segment) = self.sending.take().unwrap_or_default();
        let segmented = self
            .datagrams
            .datagrams()
            .first()
            .is_some_and(|first| first.segment_size.is_some());
        // The last view of the region drops here, so the region is back at home.
        self.datagrams.clear();
        out.restore(lock(&self.home).take().unwrap_or_default());
        let sent = match polled {
            Ok(sent) => sent,
            Err(refused) => return refused_start(cx, &refused),
        };
        Poll::Ready(match sent {
            Ok(sent) if segmented && sent > 0 => {
                let datagrams = bytes.div_ceil(segment);
                self.report.offloaded_datagrams = self.report.offloaded_datagrams.saturating_add(datagrams as u64);
                out.advance(bytes);
                Ok(datagrams)
            }
            Ok(sent) => {
                let count = if self.emulated || bytes > segment {
                    &mut self.report.emulated_datagrams
                } else {
                    &mut self.report.plain_datagrams
                };
                *count = count.saturating_add(sent as u64);
                out.advance(bytes.min(sent * segment));
                Ok(sent)
            }
            Err(error) if Kernel::of(&error) == Some(Kernel::NoSegmentation) => {
                self.emulated = true;
                Ok(0)
            }
            // The datagram does not go: QUIC counts it as lost (RFC 8899).
            Err(error) if Kernel::of(&error) == Some(Kernel::TooLarge) => {
                self.report.oversized_datagrams = self.report.oversized_datagrams.saturating_add(1);
                out.advance(segment);
                Ok(0)
            }
            Err(error) => Err(error),
        })
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Armed>) -> Result<bool, Error> {
        expired(cx, deadline, timer.get_mut())
    }

    /// The driver lets the other tasks of the worker run after its bounded turns: rsasync has no
    /// budget of its own.
    fn proceed(_: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }

    fn now() -> Instant {
        Clock.now()
    }
}

/// The poll of an operation that the worker refused to start. With no room for it now, the
/// driver polls again in its next turn. Each other reason ends the operation with an error.
fn refused_start<T>(cx: &Context<'_>, refused: &Refused<()>) -> Poll<io::Result<T>> {
    match refused.reason() {
        Reason::Operations | Reason::Queue | Reason::Budget | Reason::Allocation => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        reason => Poll::Ready(Err(io::Error::other(refusal_text(reason)))),
    }
}

/// The text of a refusal that ends a receive or a send.
const fn refusal_text(reason: Reason) -> &'static str {
    match reason {
        Reason::Buffers => "the QUIC driver gave the receive of the socket no region",
        _ => "the worker of the socket stopped, or the socket has another home",
    }
}

/// The driver task of an endpoint, which the last clone of the endpoint cancels.
struct Task(Option<JoinHandle<Result<(), Error>>>);

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.cancel_handle().cancel();
        }
    }
}

/// The endpoint of UDP sockets in the mode of `S`: a QUIC server or client, with its driver task.
/// A client has one socket, and a server has one or more. Clones share the endpoint. It derefs to
/// [`bind::Endpoint`], which has each call of the endpoint other than its start and its close.
///
/// When the last clone drops before [`close`](Self::close), the driver task stops: each
/// connection ends with no close frame, and its peer finds out at its idle timeout.
pub struct Endpoint<S: Udp> {
    inner: bind::Endpoint<Socket<S>>,
    task: S::Shared<Task>,
}

impl<S: Udp> Clone for Endpoint<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            task: self.task.clone(),
        }
    }
}

impl<S: Udp> core::fmt::Debug for Endpoint<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Endpoint")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S: Udp> core::ops::Deref for Endpoint<S> {
    type Target = bind::Endpoint<Socket<S>>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<S: Udp> Endpoint<S> {
    /// A client endpoint on `socket`, which receives into the regions of `pools`. Its driver runs
    /// in a task of the worker of the caller, or of the movable pool. [`connect`] starts each
    /// connection.
    ///
    /// Refuses as [`bind::Endpoint::client`] does, and when the runtime spawns no task.
    ///
    /// [`connect`]: bind::Endpoint::connect
    pub fn client(socket: Socket<S>, pools: Pools) -> Result<Self, Error> {
        let (inner, driver) = bind::Endpoint::client(socket, pools)?;
        Self::start(inner, driver)
    }

    /// A server endpoint on `socket` with `listener`, which receives into the regions of `pools`.
    /// Its driver runs in a task, as for [`client`](Self::client). [`accept`] gives each
    /// connection.
    ///
    /// Refuses as [`bind::Endpoint::server`] does, and when the runtime spawns no task.
    ///
    /// [`accept`]: bind::Endpoint::accept
    pub fn server(socket: Socket<S>, listener: quic::Endpoint, pools: Pools) -> Result<Self, Error> {
        let (inner, driver) = bind::Endpoint::server(socket, listener, pools)?;
        Self::start(inner, driver)
    }

    /// Starts an HTTP/3 server on the worker of `socket` or on the movable pool.
    /// Offer `h3` in the TLS configuration of `listener`.
    /// Call [`accept_http3`](bind::Endpoint::accept_http3) for each connection.
    ///
    /// Returns the same errors as [`server`](Self::server).
    pub fn http3_server(
        socket: Socket<S>,
        listener: quic::Endpoint,
        settings: Settings,
        pools: Pools,
    ) -> Result<Self, Error> {
        let (inner, driver) = bind::Endpoint::http3_server(socket, listener, settings, pools)?;
        Self::start(inner, driver)
    }

    /// A server endpoint on `socket` with `listener` in the group `workers`, as
    /// [`bind::Endpoint::server_in`] gives: the endpoints of the other worker numbers of its keys
    /// give it the datagrams of its connections, and it gives them theirs. Its driver runs in a
    /// task, as for [`client`](Self::client).
    ///
    /// Refuses as `server_in` does, and when the runtime spawns no task.
    pub fn server_in(
        socket: Socket<S>,
        listener: quic::Endpoint,
        workers: &bind::Workers,
        pools: Pools,
    ) -> Result<Self, Error> {
        let (inner, driver) = bind::Endpoint::server_in(socket, listener, workers, pools)?;
        Self::start(inner, driver)
    }

    /// The endpoint of `inner`, with the task of `driver`.
    fn start(inner: bind::Endpoint<Socket<S>>, driver: bind::Driver<Socket<S>>) -> Result<Self, Error> {
        let task = S::spawn(driver)?;
        Ok(Self {
            inner,
            task: S::share(Task(Some(task))),
        })
    }

    /// Closes each connection with the code `code` of the application, stops the accepts and
    /// the connects, and joins the driver task after each connection ended: after the closing
    /// period of three probe timeouts. Gives the outcome of the driver: `Ok`, or the error of the
    /// socket. A second close waits for nothing. Dropping the first close during the join cancels the driver.
    ///
    /// Refuses with [`Kind::Misuse`] when `code` is above 2^62 - 1.
    pub async fn close(&self, code: u64) -> Result<(), Error> {
        self.inner.close(code)?;
        let task = S::with(&self.task, |task| task.0.take());
        match task {
            Some(task) => match crate::server::join(task).await {
                TaskOutcome::Completed(outcome) => outcome,
                _ => Err(Error::new(
                    Kind::Cancelled,
                    "the driver task of the QUIC endpoint stopped",
                )),
            },
            None => Ok(()),
        }
    }
}

/// One connection of an endpoint in the mode of `S`, with the calls of [`bind::Connection`].
/// Clones share the connection.
pub type Connection<S> = bind::Connection<Socket<S>>;

/// One HTTP/3 server connection from [`accept_http3`](bind::Endpoint::accept_http3).
pub type Http3<S> = bind::http3::Server<Socket<S>>;

/// One HTTP/3 client connection from [`connect_http3`](bind::Endpoint::connect_http3).
pub type Http3Client<S> = bind::http3::Client<Socket<S>>;

/// A request and its response on one stream of an [`Http3Client`].
pub type Http3Request<S> = bind::http3::Sent<Socket<S>>;

/// The send direction of one stream, with the calls of [`bind::SendStream`].
pub type SendStream<S> = bind::SendStream<Socket<S>>;

/// The receive direction of one stream, with the calls of [`bind::RecvStream`].
pub type RecvStream<S> = bind::RecvStream<Socket<S>>;

/// One end of an attached channel, with the calls of [`bind::Channel`].
pub type Channel<S> = bind::Channel<Socket<S>>;
