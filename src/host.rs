//! The caller-driven host: one connection that the application drives from its own event loop.
//!
//! The application owns the byte source, for example a nonblocking socket, and its clock. A
//! [`Connection`] owns one engine and its two queues. The application gives it the received bytes
//! and the time, drives it, writes its output to the transport, and acknowledges the bytes that
//! the transport accepted. After each drive, [`Io::wait`] tells when to drive again: now, when the
//! host gives what the engine waits for, or at the next deadline. The connection spawns no task
//! and needs no runtime, and it does not need `Send`.
//!
//! The application keeps driving the connection until its terminal release: the engine ended,
//! and the transport accepted each output. [`Io::release`] tells when that is. A connection that
//! drops before it, through [`Connection::abandon`], reports the output that the transport has
//! not accepted.
//!
//! [`Io`] holds the calls that move the bytes of a connection: of a [`Connection`], and of each
//! connection of the application API. A binding makes them for each connection, so it moves the
//! bytes of each with one loop. With the `tcp` feature, [`Tcp`] is that loop over a nonblocking
//! TCP socket: a std socket, or the socket of a runtime through [`Socket`].
//!
//! ```
//! use core::alloc::Layout;
//! use core::net::{Ipv4Addr, SocketAddr};
//! use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
//!
//! use rsnetwork::buffer::{Backing, Buffer as _, Lease, Pool};
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::drive::{Ecn, Endpoint, Inbound, Outbound, Received};
//! use rsnetwork::h1::{Framing, Server, ServerEvent};
//! use rsnetwork::host::{Connection, Io as _, Wait};
//! use rsnetwork::server;
//! use rsnetwork::time::{ClockDomain, Instant, Suspend};
//! use rsnetwork::value::Status;
//!
//! // The default limits of a server: a head of 16 KiB, and a body that streams.
//! let server::Limits { head: limits, body, turn, .. } = server::Limits::DEFAULT;
//! let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
//! let queue = NonZeroUsize::new(16).expect("not zero");
//! let (inbound, outbound) = (Inbound::new(queue, &budget)?, Outbound::new(queue, &budget)?);
//! let server = Server::new(limits, body, turn, &outbound, &budget)?;
//!
//! // The clock of the host. A real host reads its monotonic clock at each drive.
//! let clock = ClockDomain::new(1, Suspend::Pauses);
//! let now = Some(Instant::new(clock, 0));
//! let mut connection = Connection::new(server, inbound, outbound, Some(clock))?;
//!
//! // The socket received a request.
//! let endpoint = Endpoint {
//!     peer: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 50_000)),
//!     local: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 8080)),
//!     ecn: Ecn::NotEct,
//!     segment: None,
//! };
//! let region = Lease::from(b"GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".to_vec());
//! connection.receive(Received { region, endpoint, capacity: 64 * 1024 }).expect("the queue has space");
//!
//! // Drive until the connection waits, and answer the request.
//! while let Some(event) = connection.drive(now)? {
//!     if let ServerEvent::Request(_) = event {
//!         let (server, outbound) = connection.parts();
//!         let head = Backing::from(Vec::with_capacity(256));
//!         server.respond(outbound, Status::OK, &[], Framing::Length(5), head)?;
//!         server.send(outbound, &Lease::from(b"hello".to_vec()))?;
//!         server.finish(outbound)?;
//!     }
//! }
//! assert_eq!(connection.wait(), Wait::Ended(Ok(())));
//!
//! // Write each output to the socket, and acknowledge the bytes that it accepted. `output` takes
//! // the pool of the host: a TLS connection seals its records into its slots.
//! let mut pool = Pool::new(&budget, NonZeroU32::new(4).expect("not zero"), Layout::array::<u8>(16 * 1024)?)?;
//! let mut sent = Vec::new();
//! while let Some(output) = connection.output(&mut pool) {
//!     sent.extend_from_slice(output.region.bytes());
//!     connection.ack(output.id, output.region.initialized())?;
//! }
//! assert_eq!(sent, b"HTTP/1.1 200 \r\nconnection: close\r\ncontent-length: 5\r\n\r\nhello");
//! assert_eq!(connection.release(), Some(Ok(())));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::task::{Context, Poll};

use rstypes::buffer::{Backing, Lease, Pool};

use crate::drive::{
    AckError, ActionId, Blocked, CapacityWait, Endpoint, Error, Inbound, Kind, Outbound, Output, Outstanding, Progress,
    Received, Turn,
};
use crate::h1::{Client, ClientEvent, Server, ServerEvent};
use crate::time::{ClockDomain, Deadline, Instant};

mod pools;
#[cfg(feature = "os-resolver")]
mod resolver;
pub mod shared;
#[cfg(feature = "tcp")]
mod tcp;
#[cfg(feature = "udp")]
pub mod udp;

pub use pools::{Pools, SlotWait};
#[cfg(feature = "os-resolver")]
pub use resolver::{Blocking, Lookup};
#[cfg(feature = "tcp")]
pub use tcp::{Next, Socket, Tcp};

/// The first `limit` addresses of `source`, in its order: for the operating system resolver,
/// `(host, port)`. Refuses with [`std::io::ErrorKind::OutOfMemory`] when the memory for them is not
/// available. A host runs it on its blocking service.
pub fn addresses(source: impl std::net::ToSocketAddrs, limit: NonZeroUsize) -> std::io::Result<Vec<SocketAddr>> {
    let addresses = source.to_socket_addrs()?.take(limit.get());
    let mut result = Vec::new();
    result
        .try_reserve_exact(addresses.size_hint().0)
        .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
    for address in addresses {
        if result.len() == result.capacity() {
            let grow = result.len().max(1).min(limit.get() - result.len());
            result
                .try_reserve_exact(grow)
                .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        }
        result.push(address);
    }
    Ok(result)
}

/// A protocol engine that a [`Connection`] drives. The engines of this crate implement it.
pub trait Engine: sealed::Sealed {
    /// The event that a drive gives.
    type Event;

    /// Whether the output is bulk payloads of the application ([`Io::BULK`]).
    const BULK: bool = false;

    /// Runs one turn: reads `inbound`, writes into `outbound`, and gives the next event and the
    /// turn. `now` is the time of the host, or `None` when the host has no clock.
    fn drive(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<Self::Event>, Turn);

    /// Whether the engine has a timer, which needs the clock of the host.
    fn timed(&self) -> bool;

    /// Lends the input region of the engine for one receive, or gives `None`: then the host
    /// receives into a region of its own. An engine that needs a region and holds none takes a
    /// slot of `pool`, the receive pool of the host. The host receives into the capacity after
    /// the initialized bytes of the region, and gives it back with [`received`](Self::received).
    fn region(&mut self, _pool: &mut Pool) -> Result<Option<Backing>, Error> {
        Ok(None)
    }

    /// Takes a received region that the host owns: the region that [`region`](Self::region) lent,
    /// with the bytes that the receive added, or a region of the host, for example one that the
    /// kernel selected. The default freezes it and queues it in `inbound`, with no copy. Gives it
    /// back when the engine cannot take it now: drive first.
    fn received(
        &mut self,
        inbound: &mut Inbound,
        region: Backing,
        endpoint: Endpoint,
        capacity: u64,
    ) -> Result<(), Backing> {
        queue(inbound, region, endpoint, capacity)
    }

    /// Seals the next output that waits for the transport into one region, for example a slot of
    /// `pool`, the pool of the host, and queues it in `outbound`, when the host asks for output.
    /// Gives the progress that the seal made: [`Progress::Pending`] after it took plaintext, so the
    /// engine can go on, and [`Progress::Terminal`] when the end of the engine is in the queue. The
    /// default seals nothing: only a TLS engine seals records.
    fn seal(&mut self, _outbound: &mut Outbound, _pool: &mut Pool) -> Option<Progress> {
        None
    }

    /// The bytes that the engine took for output and did not queue in `outbound` yet, and that
    /// can still go: the next [`seal`](Self::seal) queues them. The default holds none: only a
    /// TLS engine seals records.
    fn unqueued_bytes(&self) -> u64 {
        0
    }

    /// Ready when the verdict that the engine waits for came ([`Io::poll_verdict`]). The default
    /// waits for none: only the TLS engine of a client asks the host trust service.
    fn poll_verdict(&self, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }

    /// The wait of the engine for capacity ([`Io::capacity_wait`]), or `None` when it has none. It
    /// has no default: a layer that forgets the wait of its engine leaves the connection asleep.
    fn capacity_wait(&mut self) -> Option<&mut CapacityWait>;
}

/// Freezes a received region of the host and queues it in `inbound`, with no copy. Gives it back
/// when the queue is full.
pub(crate) fn queue(inbound: &mut Inbound, region: Backing, endpoint: Endpoint, capacity: u64) -> Result<(), Backing> {
    if !inbound.room() {
        return Err(region);
    }
    let received = Received {
        region: Lease::from(region),
        endpoint,
        capacity,
    };
    let pushed = inbound.push(received);
    assert!(pushed.is_ok(), "a queue with a free place takes each region");
    Ok(())
}

/// The engines and the connections of this crate are the only ones: a binding drives them, and
/// does not replace them.
mod sealed {
    pub trait Sealed {}

    impl Sealed for crate::h1::Server {}
    impl Sealed for crate::h1::Client {}
    impl Sealed for crate::server::Protocol {}
    impl<X> Sealed for crate::h2::Connection<X> {}
    #[cfg(feature = "dns")]
    impl Sealed for crate::dns::Exchange {}
    #[cfg(feature = "tls")]
    impl<E: super::Engine> Sealed for crate::tls::Tls<E> {}
    #[cfg(feature = "tls")]
    impl Sealed for crate::tls::stream::Raw {}
    #[cfg(feature = "tls")]
    impl Sealed for crate::client::alpn::Idle {}
    #[cfg(feature = "tls")]
    impl Sealed for crate::client::Http {}
    #[cfg(feature = "tls")]
    impl Sealed for crate::quic::attached::Channel {}

    impl<E: super::Engine> Sealed for super::Connection<E> {}
    impl Sealed for crate::client::Http1 {}
    impl Sealed for crate::client::Http2 {}
    impl Sealed for crate::server::Http {}
    #[cfg(feature = "tls")]
    impl Sealed for crate::tls::Stream {}
}

impl Engine for Server {
    type Event = ServerEvent;

    fn drive(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<ServerEvent>, Turn) {
        Self::drive(self, inbound, outbound, now)
    }

    fn timed(&self) -> bool {
        self.has_timer()
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        Self::capacity_wait(self)
    }
}

impl Engine for Client {
    type Event = ClientEvent;

    fn drive(&mut self, inbound: &mut Inbound, _: &mut Outbound, _: Option<Instant>) -> (Option<ClientEvent>, Turn) {
        Self::drive(self, inbound)
    }

    fn timed(&self) -> bool {
        false
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        Self::capacity_wait(self)
    }
}

/// When to drive a [`Connection`] again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// Now: the engine gave an event, or it has more work.
    Now,
    /// When the host gives what `blocked` names, or at `deadline`, whichever comes first:
    ///
    /// - [`Blocked::Input`]: when bytes arrive, or the peer closes its side.
    /// - [`Blocked::Output`]: when the transport accepts output.
    /// - [`Blocked::InputOrOutput`]: at the first of these two. Go on receiving.
    /// - [`Blocked::Capacity`]: when the wait of [`Io::capacity_wait`] is ready, or when that much
    ///   capacity is free again.
    /// - [`Blocked::Streams`]: when the application closes an HTTP/2 stream that a reset ended.
    /// - [`Blocked::Verdict`]: when [`Io::poll_verdict`] is ready.
    /// - [`Blocked::Parent`]: at the first of [`Io::poll_verdict`], received bytes while it reads,
    ///   and accepted output.
    ///
    /// A host that waits only for this cause does not wake for an event that cannot help, for
    /// example a socket that can take output while the engine waits for input. Send each
    /// outstanding output in any wait.
    Until {
        /// What the engine waits for.
        blocked: Blocked,
        /// The next deadline of the engine, or `None` when it has none.
        deadline: Option<Deadline>,
    },
    /// After the output: half-close the transport once, for example with a TCP `shutdown` of
    /// its write side, and then give each received byte as before, until the end of input or
    /// `deadline`. The server reads and discards those bytes, so a reset of the peer does not
    /// discard a response that it has not read yet. Then the end follows. Only
    /// [`server::Http`](crate::server::Http) waits so.
    Linger {
        /// The end of the linger.
        deadline: Deadline,
    },
    /// Never: the engine ended with this result. Send the rest of the output, and then release
    /// the connection.
    Ended(Result<(), Error>),
}

/// The calls that move the bytes of one connection between its transport and its engine.
///
/// A binding, or the application in its own event loop, makes them for each connection: a
/// [`Connection`], a [`client::Http1`](crate::client::Http1), a
/// [`client::Http2`](crate::client::Http2), a [`server::Http`](crate::server::Http), and a
/// `tls::Stream`. So one binding moves the bytes of each. Each implementation tells what it adds to these rules.
pub trait Io: sealed::Sealed {
    /// The end of the connection that [`release`](Self::release) gives.
    type End;

    /// Whether the output is bulk payloads of the application, and the peer tells what it read. Then
    /// a transport can use zero-copy sends, whose last bytes the end of its runtime can cut.
    const BULK: bool = false;

    /// When to call the connection again, from its last turn.
    fn wait(&self) -> Wait;

    /// Drives the connection one turn at `now` with no call of the application: it takes the
    /// bytes that came, moves the TLS handshake and the close, and keeps each event for the next
    /// call. A binding drives with it while a call waits for its output to go, for example a
    /// write whose TLS records wait for the handshake. Refuses as the calls of the connection do.
    fn advance(&mut self, now: Instant) -> Result<(), Error>;

    /// Queues bytes that the transport received. Gives them back when the queue is full: drive
    /// first.
    // `Received` holds pointers, so it is above the threshold of the lint only on 64-bit targets.
    #[cfg_attr(
        target_pointer_width = "64",
        expect(
            clippy::result_large_err,
            reason = "a refusal gives the caller back its region and facts, and a box would make each refusal allocate"
        )
    )]
    fn receive(&mut self, received: Received) -> Result<(), Received>;

    /// Lends the input region of the connection for one receive, or gives `None`: then receive
    /// into a region of the host. A TLS connection that holds no region takes a slot of `pool`,
    /// the receive pool of the host, and keeps it only while received bytes wait in it. Receive
    /// into the capacity after the initialized bytes, and give the region back with
    /// [`received`](Self::received).
    fn region(&mut self, pool: &mut Pool) -> Result<Option<Backing>, Error>;

    /// Gives the connection a received region that the host owns: the region that
    /// [`region`](Self::region) lent, or a region of the host, for example one that the kernel
    /// selected. Gives it back when the connection cannot take it now: drive first.
    fn received(&mut self, region: Backing, endpoint: Endpoint, capacity: u64) -> Result<(), Backing>;

    /// Records that the transport gives no more bytes: the peer closed its side.
    fn end_input(&mut self);

    /// Records that the transport failed, for example with a reset or a refused write: no byte
    /// comes or goes after this.
    fn reset(&mut self);

    /// The next region to give to the transport, after the ones that it gave before. Take several
    /// for one gather write. Report them with [`ack`](Self::ack) or [`admit`](Self::admit), which
    /// name the last one. A TLS connection now seals the next records that wait into one region: a
    /// free slot of `pool`, the pool of the host, or else a region that its budget pays for. Give the
    /// pool from which your sends take their regions, for example a pool slot or a registered buffer.
    fn output(&mut self, pool: &mut Pool) -> Option<Output>;

    /// Acknowledges that the transport accepted the first `accepted` bytes of the offers through
    /// output `id`. The next output gives the bytes after them.
    fn ack(&mut self, id: ActionId, accepted: usize) -> Result<(), AckError>;

    /// Records driver ownership of the whole regions of the offers through output `id`, and returns
    /// their ending byte offset.
    fn admit(&mut self, id: ActionId) -> Result<u64, AckError>;

    /// Reports the total bytes the kernel accepted since the first output on this connection.
    /// For TLS, report ciphertext bytes. The connection counts plaintext through complete records.
    fn accept_through(&mut self, end: u64) -> Result<(), AckError>;

    /// The output that the transport has not accepted.
    fn outstanding(&self) -> Outstanding;

    /// Ready when the connection waits for no verdict ([`Blocked::Verdict`]), or when the verdict
    /// came: drive the connection again. Else the task of `cx` wakes when it comes. The
    /// connection keeps the waker of the latest poll. An attached channel waits so for its parent
    /// ([`Blocked::Parent`]).
    fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()>;

    /// The wait of the connection for capacity of its budget, or `None` when it needs none. Poll it
    /// in each wait of the connection, whatever [`wait`](Self::wait) names: output that waits can
    /// hide [`Blocked::Capacity`]. To keep the connection with no more polls,
    /// [`stop`](CapacityWait::stop) the wait. TLS output waits so when it finds no region: take the
    /// [`output`](Self::output) again when the wait is ready, or when a slot returns to the pool.
    fn capacity_wait(&mut self) -> Option<&mut CapacityWait>;

    /// Gives the end of the connection when it can drop, and `None` before that: drive on, and
    /// send the output.
    fn release(&self) -> Option<Self::End>;
}

/// The calls of [`Io`] that a connection passes on to `$inner`, the connection that it holds.
macro_rules! pass_on {
    ($inner:ident) => {
        fn receive(&mut self, received: $crate::drive::Received) -> Result<(), $crate::drive::Received> {
            self.$inner.receive(received)
        }

        fn region(
            &mut self,
            pool: &mut $crate::buffer::Pool,
        ) -> Result<Option<$crate::buffer::Backing>, $crate::drive::Error> {
            self.$inner.region(pool)
        }

        fn received(
            &mut self,
            region: $crate::buffer::Backing,
            endpoint: $crate::drive::Endpoint,
            capacity: u64,
        ) -> Result<(), $crate::buffer::Backing> {
            self.$inner.received(region, endpoint, capacity)
        }

        fn output(&mut self, pool: &mut $crate::buffer::Pool) -> Option<$crate::drive::Output> {
            self.$inner.output(pool)
        }

        fn ack(&mut self, id: $crate::drive::ActionId, accepted: usize) -> Result<(), $crate::drive::AckError> {
            self.$inner.ack(id, accepted)
        }

        fn admit(&mut self, id: $crate::drive::ActionId) -> Result<u64, $crate::drive::AckError> {
            self.$inner.admit(id)
        }

        fn accept_through(&mut self, end: u64) -> Result<(), $crate::drive::AckError> {
            self.$inner.accept_through(end)
        }

        fn outstanding(&self) -> $crate::drive::Outstanding {
            self.$inner.outstanding()
        }

        fn poll_verdict(&self, cx: &mut core::task::Context<'_>) -> core::task::Poll<()> {
            self.$inner.poll_verdict(cx)
        }

        fn capacity_wait(&mut self) -> Option<&mut $crate::drive::CapacityWait> {
            self.$inner.capacity_wait()
        }
    };
}
pub(crate) use pass_on;

/// One connection that the application drives: an engine and its two queues.
#[derive(Debug)]
pub struct Connection<E: Engine> {
    engine: E,
    inbound: Inbound,
    outbound: Outbound,
    /// The clock of the host, if it has one.
    clock: Option<ClockDomain>,
    wait: Wait,
    /// The transport failed, so no output can go.
    reset: bool,
    /// The event of an [`advance`](Io::advance), until the next drive gives it.
    kept: Kept<E>,
}

/// An event that waits for the next drive. Its `Debug` shows only whether it holds one, because
/// an event can hold the bytes of a body.
struct Kept<E: Engine>(Option<E::Event>);

impl<E: Engine> core::fmt::Debug for Kept<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.0.is_some() { "Some(..)" } else { "None" })
    }
}

impl<E: Engine> Connection<E> {
    /// Makes a connection of `engine` and its queues, for a host whose clock is `clock`, or `None`
    /// when the host has no clock.
    ///
    /// Refuses with [`Kind::Unsupported`] when the engine has a timer and the host has no clock,
    /// because the timer cannot run.
    pub fn new(engine: E, inbound: Inbound, outbound: Outbound, clock: Option<ClockDomain>) -> Result<Self, Error> {
        if engine.timed() && clock.is_none() {
            return Err(Error::new(
                Kind::Unsupported,
                "the engine has a timer, and the host has no clock",
            ));
        }
        Ok(Self {
            engine,
            inbound,
            outbound,
            clock,
            wait: Wait::Now,
            reset: false,
            kept: Kept(None),
        })
    }

    /// Drives the engine for one turn at `now`, and gives its event, if it has one. Then
    /// [`wait`](Io::wait) tells when to drive again, with the deadline of this turn.
    ///
    /// Give the time of the host as `now`, on the clock that [`new`](Self::new) took, or `None`
    /// when the host has no clock. Refuses with [`Kind::Misuse`] when `now` does not match the
    /// clock. An event that [`advance`](Io::advance) kept comes first. After the engine ended,
    /// the drive does nothing.
    pub fn drive(&mut self, now: Option<Instant>) -> Result<Option<E::Event>, Error> {
        if let Some(event) = self.kept.0.take() {
            return Ok(Some(event));
        }
        if matches!(self.wait, Wait::Ended(_)) {
            return Ok(None);
        }
        if now.map(Instant::domain) != self.clock {
            return Err(Error::new(
                Kind::Misuse,
                "the time is not on the clock of the connection",
            ));
        }
        let (event, turn) = self.engine.drive(&mut self.inbound, &mut self.outbound, now);
        self.wait = match turn.progress {
            Progress::Pending => Wait::Now,
            Progress::Blocked(blocked) => Wait::Until {
                blocked,
                deadline: turn.deadline,
            },
            Progress::Terminal(end) => Wait::Ended(end),
        };
        Ok(event)
    }

    /// The engine and the output queue, for the calls of the application, such as a response.
    pub fn parts(&mut self) -> (&mut E, &mut Outbound) {
        (&mut self.engine, &mut self.outbound)
    }

    /// The engine, for a look at its state.
    pub(crate) fn engine(&self) -> &E {
        &self.engine
    }

    /// The last drive needs input, and neither input nor its deadline has arrived.
    pub(crate) fn waits_for_input(&self, now: Instant) -> bool {
        matches!(self.wait, Wait::Until { blocked: Blocked::Input, deadline }
            if deadline.is_none_or(|at| at.is_reached(now) == Ok(false)))
            && self.inbound.front().is_none()
            && !self.inbound.ended()
    }

    /// Runs an exchange that comes before the engine, such as a SOCKS5 handshake, on the queues.
    /// Gives whether it completed. Its wait is the wait of the connection.
    pub(crate) fn open(
        &mut self,
        exchange: impl FnOnce(&mut Inbound, &mut Outbound) -> Result<Option<Blocked>, Error>,
    ) -> Result<bool, Error> {
        let step = exchange(&mut self.inbound, &mut self.outbound);
        self.wait = match step {
            Ok(None) => Wait::Now,
            Ok(Some(blocked)) => Wait::Until {
                blocked,
                deadline: None,
            },
            Err(error) => Wait::Ended(Err(error)),
        };
        step.map(|blocked| blocked.is_none())
    }

    /// The connection with the engine that `map` makes of its engine, and the same queues and
    /// state. An engine with no event keeps none, so nothing is lost.
    #[cfg(feature = "tls")]
    pub(crate) fn map<F: Engine>(self, map: impl FnOnce(E) -> F) -> Connection<F>
    where
        E: Engine<Event = !>,
    {
        Connection {
            engine: map(self.engine),
            kept: Kept(None),
            ..self
        }
    }

    /// The engine and its two queues, for the calls of the application that read a queue.
    #[cfg(feature = "tls")]
    pub(crate) fn queues(&mut self) -> (&mut E, &mut Inbound, &mut Outbound) {
        (&mut self.engine, &mut self.inbound, &mut self.outbound)
    }

    /// The output queue, for a look at its state.
    pub(crate) fn queue(&self) -> &Outbound {
        &self.outbound
    }

    /// Whether the transport failed.
    pub(crate) fn is_reset(&self) -> bool {
        self.reset
    }

    /// Seals the output that waits into its next region, with no offer. After the seal took plaintext, the
    /// connection waits for nothing: drive it again.
    pub(crate) fn seal(&mut self, pool: &mut Pool) {
        if self.reset || matches!(self.wait, Wait::Ended(_)) {
            return;
        }
        match self.engine.seal(&mut self.outbound, pool) {
            Some(Progress::Terminal(end)) => self.wait = Wait::Ended(end),
            Some(_) => self.wait = Wait::Now,
            None => {}
        }
    }

    /// Drops the connection before its terminal release, and reports the output that the
    /// transport has not accepted. The transport keeps its own view of the submitted output until
    /// its terminal event.
    pub fn abandon(self) -> Outstanding {
        Io::outstanding(&self)
    }
}

impl<E: Engine> Io for Connection<E> {
    type End = Result<(), Error>;

    const BULK: bool = E::BULK;

    /// Drives the engine one turn, and keeps its event for the next [`drive`](Connection::drive).
    /// With an event kept, it does nothing. A connection with no clock gets no time.
    fn advance(&mut self, now: Instant) -> Result<(), Error> {
        if self.kept.0.is_none() {
            self.kept.0 = self.drive(self.clock.map(|_| now))?;
        }
        Ok(())
    }

    fn wait(&self) -> Wait {
        self.wait
    }

    fn receive(&mut self, received: Received) -> Result<(), Received> {
        self.inbound.push(received)
    }

    /// A TLS engine lends the tail of its input region, so a record that continues after a
    /// receive joins its first bytes in place. With no region, it lends a slot of `pool`, and it
    /// gives `None` while `pool` has no free slot: wait until a slot returns. Refuses with
    /// [`Kind::Overload`] when the budget cannot pay for a region of its own, and with
    /// [`Kind::Misuse`] while a lent region has not come back.
    fn region(&mut self, pool: &mut Pool) -> Result<Option<Backing>, Error> {
        self.engine.region(pool)
    }

    fn received(&mut self, region: Backing, endpoint: Endpoint, capacity: u64) -> Result<(), Backing> {
        self.engine.received(&mut self.inbound, region, endpoint, capacity)
    }

    fn end_input(&mut self) {
        self.inbound.end();
    }

    /// The engine reads the received bytes, and then an end with no proof: a body ends
    /// [`Outcome::Reset`](crate::body::Outcome::Reset). Output that waits can never go, so
    /// [`release`](Io::release) does not wait for it, and [`outstanding`](Io::outstanding)
    /// reports it. An engine that waits for the application, for example a server with a request
    /// in flight, ends when the application cancels.
    fn reset(&mut self) {
        self.inbound.reset();
        self.reset = true;
        leave_order(self);
    }

    /// When no region waits, a TLS engine seals the next one. Gives `None` after a [`reset`](Io::reset).
    fn output(&mut self, pool: &mut Pool) -> Option<Output> {
        if self.reset {
            return None;
        }
        let waiting = self.outbound.submit();
        if waiting.is_some() {
            return waiting;
        }
        self.seal(pool);
        self.outbound.submit()
    }

    fn ack(&mut self, id: ActionId, accepted: usize) -> Result<(), AckError> {
        self.outbound.ack(id, accepted)
    }

    fn admit(&mut self, id: ActionId) -> Result<u64, AckError> {
        self.outbound.admit(id)
    }

    fn accept_through(&mut self, end: u64) -> Result<(), AckError> {
        self.outbound.accept_through(end)
    }

    fn outstanding(&self) -> Outstanding {
        let mut outstanding = self.outbound.outstanding();
        // After the end or a reset, the connection seals no more, so the engine holds nothing
        // that can go.
        if !self.reset && !matches!(self.wait, Wait::Ended(_)) {
            outstanding.unqueued_bytes = self.engine.unqueued_bytes();
        }
        outstanding
    }

    fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()> {
        self.engine.poll_verdict(cx)
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        self.engine.capacity_wait()
    }

    /// Gives the end after the terminal turn, when the transport accepted each output, or after a
    /// [`reset`](Io::reset).
    fn release(&self) -> Option<Result<(), Error>> {
        match self.wait {
            Wait::Ended(end) if self.reset || self.outbound.outstanding().is_empty() => Some(end),
            _ => None,
        }
    }
}

/// Gives up the place of `connection` in the order of its budget, when no call polls it any more.
pub(crate) fn leave_order(connection: &mut impl Io) {
    if let Some(wait) = connection.capacity_wait() {
        wait.stop();
    }
}

/// A copy of `items` in a new list, or the refusal of the allocator.
#[cfg(any(feature = "tls", feature = "dns"))]
pub(crate) fn try_copy<T: Copy>(items: &[T]) -> Result<Vec<T>, std::collections::TryReserveError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(items.len())?;
    copy.extend_from_slice(items);
    Ok(copy)
}
