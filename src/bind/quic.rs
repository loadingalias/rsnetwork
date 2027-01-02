//! The QUIC endpoint of a runtime binding: one driver for the UDP sockets of each endpoint, and
//! the handles of its connections and streams.
//!
//! An [`Endpoint`] holds the state of its sockets: the listener of a server or the connections of
//! a client, and for each connection the streams and the datagrams that wait for the application.
//! Its [`Driver`] receives each region of each socket, routes each datagram to its connection,
//! drives each connection that has work or a deadline, and sends each batch from the socket of its
//! path. A binding runs the
//! driver in one task of its own, and joins that task at the close of the endpoint. A connection
//! needs this task: it sends its acknowledgements, probes, and keep-alive PINGs, and runs its
//! timers, also when no call of the application waits.
//!
//! The handles, [`Connection`], [`SendStream`], and [`RecvStream`], share the state with the
//! driver under one lock. A call takes the lock for one step, and wakes the driver when it gave
//! the connection work. The driver wakes only the calls whose wait changed.
//!
//! A [`Channel`] is a TCP stream that is attached to a connection, for payloads that the application
//! sealed before. Its bytes do not pass the driver: each call moves them on the TCP stream, and
//! takes the lock only when it tells the connection something.
//!
//! A binding implements [`Socket`] for its UDP socket: the lock of the state, the receive and the
//! send of the socket with their waits, the timer, the clock, and the cooperative yield.
//!
//! Each stream keeps the bytes that wait for a read as an HTTP/2 body does: at most 4 views of
//! received regions, and then one copy charged to the budget of its connection. A write of a slice,
//! as the write traits of a runtime give, copies its bytes one time into a region charged to that
//! budget, because the traits lend the bytes only for the call.

use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker, ready};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::io;

use rscrypto::{SipHashKey, SipRandomState};
use rstypes::buffer::{Backing, Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{Deadline, Instant};

use super::Transport;
use crate::body::{Collect, Inflow, Outcome, Part, Read};
use crate::drive::{Blocked, Endpoint as Addresses, Error, Kind, Progress, Turn, rest};
use crate::host::shared::{Wakes, waking};
use crate::host::udp::{Arrival, BATCH_BYTES_MAX, Batch, Received};
use crate::host::{Io, Pools, SlotWait};
use crate::message::copied;
use crate::quic::frame::Direction;
use crate::quic::packet::ProtectionVersion::V1;
use crate::quic::packet::{Header, Side};
use crate::quic::{
    self, AddressToken, ConnectionId, Event, Path, PeerClose, Priority, RecoveryStats, Route, STREAM_REGIONS_MAX,
    StreamId, Traffic,
};
use crate::server::OUTPUT_TIMEOUT;
use crate::tls::{ExportError, Negotiated};

mod attached;
pub mod http3;
mod workers;

pub use attached::Channel;
pub use workers::{Forwards, Workers};

/// The events that the driver takes from one connection in one step. Then the connection goes on
/// in the next turn of the driver.
const EVENTS_PER_STEP: usize = 256;
/// The bytes of a stateless reply of a listener: a Retry, a Version Negotiation, or a reset.
const REPLY_BYTES: usize = 1200;
/// The most bytes that one write of a slice copies.
const WRITE_BYTES_MAX: usize = 64 * 1024;
/// The most unreliable datagrams that wait for a read on one connection. The oldest one drops
/// first.
const DATAGRAMS_MAX: usize = 64;
/// The views of received regions that the unreliable datagrams of one connection keep. A later
/// datagram is copied, so a slow reader keeps at most this many regions of the socket.
const DATAGRAM_VIEWS: usize = 4;
/// The code of a stream that the application drops before its end: a reset of its send
/// direction, and a STOP_SENDING of its receive direction.
const DROP_CODE: u64 = 0;
/// The most UDP sockets of one endpoint: for example an IPv4 and an IPv6 socket, each also on the
/// port of a preferred address.
const SOCKETS_MAX: usize = 8;

const CLOSED: Error = Error::new(Kind::Cancelled, "the QUIC endpoint closed");
const STOPPED: Error = Error::new(Kind::Cancelled, "the peer stopped the QUIC stream");
const SENT_END: Error = Error::new(Kind::Misuse, "this end finished or reset the QUIC stream");
const TOO_LARGE: Error = Error::new(
    Kind::Misuse,
    "the region is larger than the send limit of the QUIC connection",
);
const COPY: Error = Error::new(
    Kind::Overload,
    "the budget refused the copy of a write to a QUIC stream",
);
const NOT_CLIENT: Error = Error::new(
    Kind::Misuse,
    "only a QUIC client endpoint connects, rebinds, and keeps address tokens",
);
const NOT_SERVER: Error = Error::new(Kind::Misuse, "only a QUIC server endpoint accepts and adds sockets");
const SOCKETS: Error = Error::new(Kind::Misuse, "a QUIC endpoint has at most 8 UDP sockets");
const SAME_ADDRESS: Error = Error::new(Kind::Misuse, "another socket of the QUIC endpoint has this address");
const LAYER: Error = Error::new(
    Kind::Misuse,
    "an HTTP/3 endpoint accepts with `accept_http3`, and a raw endpoint with `accept`",
);
const NO_ROOM: Error = Error::new(Kind::Overload, "the budget refused the state of a QUIC stream");
const CID_BYTES: Error = Error::new(
    Kind::Misuse,
    "each connection of a QUIC client endpoint has connection IDs of one length",
);
const SAME_PEER: Error = Error::new(
    Kind::Misuse,
    "a QUIC client endpoint with empty connection IDs has one connection to each address",
);
const PATH: Error = Error::new(
    Kind::Misuse,
    "the QUIC connection does not start on the address of the socket of the endpoint",
);
const NO_SPARE: Error = Error::new(
    Kind::Overload,
    "a QUIC connection has no spare connection ID of its server: wait for one, and rebind again",
);

/// The UDP socket of a binding, with the effects of its runtime.
///
/// A binding implements it for its socket: the lock of the state that the driver and the handles
/// share, the receive and the send with their waits, the timer of the driver, the clock, and the
/// cooperative yield. The driver owns the socket, so no lock covers the socket.
pub trait Socket: Sized {
    /// A value that the driver and the handles share, under its lock: for example
    /// `Arc<Mutex<X>>`, or `Rc<RefCell<X>>` for handles that stay on one thread. A clone is one
    /// more holder of the same value.
    type Shared<X>: Clone;
    /// The timer of the driver. The driver pins it, so a timer of the runtime that must not move
    /// can be it.
    type Timer: Default;
    /// A TCP stream of the binding that moves the bytes of `C`, a connection of the core.
    type Tcp<C: Io>: Transport<Connection = C>;

    /// Shares `value`.
    fn share<X>(value: X) -> Self::Shared<X>;

    /// Calls `f` with the value of `shared` under its lock. `f` does not reach `shared` again.
    fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R;

    /// The address and port of the bound socket. A wildcard socket keeps its wildcard address here.
    fn local_addr(&self) -> SocketAddr;

    /// The most datagrams of one batch on this socket now: 64 with segmentation offload, else 1.
    fn segments(&self) -> NonZeroUsize;

    /// Receives once into the region of `region`, or makes `cx` wake when the socket can read.
    ///
    /// The socket can take the region while its receive waits, for example into a receive of the
    /// kernel. It puts the region back before `Ready`: with the bytes of the datagrams after
    /// [`Arrival::Received`], and with no meaning after [`Arrival::Truncated`] or an error. The
    /// driver gives a region with no byte, unless [`receiving`](Self::receiving) says that the socket
    /// has one.
    fn poll_recv(&mut self, cx: &mut Context<'_>, region: &mut Option<Backing>) -> Poll<io::Result<Arrival>>;

    /// Whether the socket holds the region of a receive that waits, so its next poll needs none. A
    /// socket that receives in its call holds none.
    fn receiving(&self) -> bool;

    /// Sends the first datagrams of `out`, or makes `cx` wake when the socket can write. Gives
    /// the number of datagrams that went, and passes them, and each datagram that the host
    /// refused as too large, with [`Outgoing::advance`].
    ///
    /// A socket that sends in its call uses [`Outgoing::send_with`]. A socket whose send ends in
    /// a later poll takes the region with [`Outgoing::lend`] at its start, and puts it back with
    /// [`Outgoing::restore`] before `Ready`. After an error, the driver drops the rest of the
    /// batch: QUIC counts its datagrams as lost.
    fn poll_send(&mut self, cx: &mut Context<'_>, out: &mut Outgoing) -> Poll<io::Result<usize>>;

    /// Gives the host each datagram that [`poll_send`](Self::poll_send) kept, to send those of several
    /// connections together. The driver calls it at the end of each poll.
    fn flush(&mut self);

    /// Whether `deadline` came: else `cx` wakes at it, through `timer`. Refuses when the runtime
    /// has no timer for it, and the driver then stops with that error.
    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Self::Timer>) -> Result<bool, Error>;

    /// Takes one unit of the cooperative budget of the task, for a turn that does not wait. Gives
    /// `Pending` when the task must let the other tasks run first, after it made `cx` wake.
    fn proceed(cx: &mut Context<'_>) -> Poll<()>;

    /// The time now, on the clock of the connections.
    fn now() -> Instant;
}

/// The batch of datagrams that waits for a socket, in the output region of the socket: the driver
/// builds each batch into the region, and [`Socket::poll_send`] sends it. The region holds 64 KiB,
/// with each byte initialized one time, so no batch fills it again.
#[derive(Debug)]
pub struct Outgoing {
    region: Vec<u8>,
    /// The datagrams that wait are `region[start..end]`.
    start: usize,
    end: usize,
    addresses: Addresses,
}

impl Outgoing {
    /// A batch of the datagrams of `bytes`, as [`Batch::new`] makes it, in a region of its own.
    /// It refuses as `Batch::new` does.
    pub fn new(bytes: Vec<u8>, endpoint: Addresses) -> io::Result<Self> {
        let _valid = Batch::new(&bytes, endpoint)?;
        Ok(Self {
            start: 0,
            end: bytes.len(),
            region: bytes,
            addresses: endpoint,
        })
    }

    /// The output region of a port, with no batch. The port charges it to its budget first.
    fn port() -> Result<Self, Error> {
        let mut region = Vec::new();
        region.try_reserve_exact(BATCH_BYTES_MAX).map_err(|_| NO_ROOM)?;
        region.resize(BATCH_BYTES_MAX, 0);
        Ok(Self {
            region,
            start: 0,
            end: 0,
            addresses: Addresses {
                local: SocketAddr::from(([0, 0, 0, 0], 0)),
                peer: SocketAddr::from(([0, 0, 0, 0], 0)),
                ecn: crate::drive::Ecn::NotEct,
                segment: None,
            },
        })
    }

    /// Whether no datagram waits.
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Whether a send holds the region.
    const fn lent(&self) -> bool {
        self.region.is_empty()
    }

    /// The addresses of the datagrams that wait, and the size of each but the last one: `None`
    /// when one datagram waits.
    pub fn addresses(&self) -> Addresses {
        let len = self.end - self.start;
        Addresses {
            segment: self.addresses.segment.filter(|segment| segment.get() < len),
            ..self.addresses
        }
    }

    /// The bytes of the datagrams that wait, from a datagram boundary. While a send holds the
    /// region, this is the range of those bytes in the region that [`lend`](Self::lend) gave.
    pub const fn waiting(&self) -> core::ops::Range<usize> {
        self.start..self.end
    }

    /// Passes the first `bytes` of the datagrams that wait: they went, or the host refused them.
    pub fn advance(&mut self, bytes: usize) {
        self.start = self.end.min(self.start.saturating_add(bytes));
    }

    /// Sends the datagrams that wait with `send` in this call, as [`Udp::send`](crate::host::udp::Udp::send) sends a
    /// [`Batch`], and passes the bytes that the batch passed.
    pub fn send_with(&mut self, send: impl FnOnce(&mut Batch<'_>) -> io::Result<usize>) -> io::Result<usize> {
        let addresses = self.addresses();
        let mut batch = Batch::new(&self.region[self.start..self.end], addresses)?;
        let sent = send(&mut batch);
        let passed = self.end - self.start - batch.remaining().len();
        self.advance(passed);
        sent
    }

    /// Takes the region for a send that ends in a later poll. The datagrams are at
    /// [`waiting`](Self::waiting) in it. Put it back with [`restore`](Self::restore) before the
    /// poll that ends the send.
    pub fn lend(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.region)
    }

    /// Puts back the region that [`lend`](Self::lend) gave.
    pub fn restore(&mut self, region: Vec<u8>) {
        self.region = region;
    }
}

/// The calls that wait for one change, each waker one time.
#[derive(Debug, Default)]
struct Wakers(Vec<Waker>);

impl Wakers {
    fn add(&mut self, waker: &Waker) {
        if !self.0.iter().any(|known| known.will_wake(waker)) {
            self.0.push(waker.clone());
        }
    }

    fn wake(&mut self, wakes: &mut Wakes) {
        wakes.extend(self.0.drain(..));
    }
}

/// A connection of an endpoint: its slot, and the generation of the slot, so that an old key
/// cannot reach a later connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    index: usize,
    generation: u64,
}

/// The end of an endpoint.
#[derive(Debug)]
enum End {
    /// A listener, which owns its core connections.
    Server(Box<quic::Endpoint>),
    /// The connections of a client, each in its slot, and the address tokens of their servers.
    Client(Tokens),
}

/// The server names whose tokens a client endpoint keeps until [`Endpoint::keep_tokens`].
const TOKEN_NAMES_DEFAULT: usize = 256;

/// The latest unused address token of each server name, the oldest name first, each charged to
/// the budget of the endpoint.
#[derive(Debug)]
struct Tokens {
    tokens: Vec<AddressToken>,
    names_max: usize,
    /// The charge of the room of `tokens`.
    _room: Option<Permit>,
}

impl Tokens {
    /// Keeps `token` as the latest of its server name, charged to `budget`. At `names_max` names,
    /// the oldest name leaves. A budget with no room keeps no token.
    fn keep(&mut self, mut token: AddressToken, budget: &Budget) {
        if self.names_max == 0 || token.charge(budget).is_err() {
            return;
        }
        if let Some(at) = self.at(token.service()) {
            self.tokens.remove(at);
        } else if self.tokens.len() >= self.names_max {
            self.tokens.remove(0);
        }
        if self.tokens.len() == self.tokens.capacity() {
            // Twice the room, at least 4, and at most `names_max`, which is above the length.
            let room = self.tokens.capacity().saturating_mul(2).max(4).min(self.names_max);
            let bytes = room.saturating_mul(size_of::<AddressToken>()) as u64 + Budget::ALLOCATION_BYTES;
            let Ok(permit) = budget.reserve(bytes) else {
                return;
            };
            if self.tokens.try_reserve_exact(room - self.tokens.len()).is_err() {
                return;
            }
            self._room = Some(permit);
        }
        self.tokens.push(token);
    }

    /// Takes the token of the server name `service`.
    fn take(&mut self, service: [u8; 32]) -> Option<AddressToken> {
        self.at(service).map(|at| self.tokens.remove(at))
    }

    fn at(&self, service: [u8; 32]) -> Option<usize> {
        self.tokens.iter().position(|token| token.service() == service)
    }
}

/// Where the core connection of a slot is.
#[derive(Debug)]
enum Place {
    /// In the listener, under this handle.
    Server(quic::Handle),
    /// In the slot.
    Client(Box<Client>),
    /// Nowhere: the connection reached its terminal outcome.
    Left,
}

/// A core connection of a client endpoint.
#[derive(Debug)]
struct Client {
    connection: quic::Connection,
    /// The IDs that the index of the endpoint has for it.
    ids: [Option<ConnectionId>; quic::CONNECTION_IDS_MAX as usize],
    _charge: Permit,
}

/// What the send direction of a stream did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sending {
    Open,
    /// This end gave its end.
    Finished,
    /// This end reset the direction.
    Reset,
    /// The peer stopped the stream with this code, and the connection reset the direction.
    Stopped(u64),
}

/// One stream that the application has, or that waits for an accept.
#[derive(Debug)]
struct Stream {
    id: StreamId,
    /// The receive direction, or `None` for a stream that only sends.
    inflow: Option<Inflow>,
    /// The send direction, or `None` for a stream that only receives.
    sending: Option<Sending>,
    /// The regions that the connection holds and did not put in a packet yet.
    queued: usize,
    /// Early data can be in the bytes that arrived.
    early: bool,
    reader: Wakers,
    writer: Wakers,
    /// The peer opened the stream, and no accept took it yet.
    unaccepted: bool,
    /// The halves that the application holds.
    halves: u8,
    _charge: Permit,
}

/// The state of one connection that the application waits for.
struct Conn<S: Socket> {
    budget: Budget,
    side: Side,
    /// The streams, in the order of their IDs.
    streams: Vec<Stream>,
    /// The unreliable datagrams that wait for a read, each with whether it is a view of a
    /// received region, their bytes, and the bound of those bytes.
    datagrams: VecDeque<(Lease, bool)>,
    datagram_bytes: usize,
    datagram_bytes_max: usize,
    /// For each direction: the calls that wait for a stream of the peer, and for a stream of this
    /// end.
    accepting: [Wakers; 2],
    opening: [Wakers; 2],
    /// The calls that wait for an unreliable datagram, for a spare connection ID, and for the
    /// handshake, an attached channel, or the end.
    reading: Wakers,
    sparing: Wakers,
    watchers: Wakers,
    /// The attached channels that wait for an accept, each with its charge.
    attached: Vec<(attached::Stream<S>, Permit)>,
    /// The time at which the handshake completed.
    established: Option<Instant>,
    /// The end of the connection for the application: the event of its close, or its terminal
    /// outcome.
    end: Option<Result<(), Error>>,
    /// The connection reached its terminal outcome, and left the listener.
    terminal: bool,
    /// How the peer closed the connection, and the statistics of its terminal outcome.
    peer_close: Option<PeerClose>,
    last: Option<(Traffic, RecoveryStats)>,
    /// The next deadline of the connection.
    deadline: Option<Instant>,
    /// The local address of the path of the connection: the socket of this address sends its
    /// batches.
    local: SocketAddr,
    /// The connection has work for the driver: a datagram, a call, a deadline that came, or more
    /// events. It is then in the list of its socket: [`State::with`] puts it there.
    dirty: bool,
    /// The poll of the driver in which a datagram woke a task of the connection, which had no work. The
    /// connection sends in the next poll, so the answer of the task goes in the packet of the ACK.
    woke: u64,
    /// The handshake waits for the verdict of the host trust service, or for capacity.
    waits: bool,
    /// The connection is in [`State::waiting`].
    waiting: bool,
    /// The handles that the application holds: the connection and the halves of its streams.
    holders: usize,
    /// A listener gave the connection, and it waits for an accept.
    queued: bool,
    /// The HTTP/3 layer, which takes each event of the connection in place of its raw streams.
    http: Option<Box<http3::Layer>>,
    _charge: Permit,
}

/// One place for a connection.
struct Slot<S: Socket> {
    generation: u64,
    entry: Option<Box<(Place, Conn<S>)>>,
    /// The next slot of the list that holds this one.
    next: usize,
    /// The place of this slot in the heap of the deadlines, or `usize::MAX`.
    timer: usize,
}

impl<S: Socket> Slot<S> {
    /// The bytes of a slot, of its deadline, and of its wait.
    const BYTES: usize = size_of::<Self>() + size_of::<(Instant, usize)>() + size_of::<Key>();
}

/// A list of slots, in their order. Each slot links to the next one, so it is in one list at most.
#[derive(Clone, Copy, Default)]
struct List {
    first: usize,
    last: usize,
    len: usize,
}

impl List {
    fn push<S: Socket>(&mut self, slots: &mut [Slot<S>], index: usize) {
        if self.len == 0 {
            self.first = index;
        } else {
            slots[self.last].next = index;
        }
        self.last = index;
        self.len += 1;
    }

    fn pop<S: Socket>(&mut self, slots: &[Slot<S>]) -> Option<usize> {
        self.len = self.len.checked_sub(1)?;
        let index = self.first;
        self.first = slots[index].next;
        Some(index)
    }
}

/// One socket of an endpoint, with the output region of its batches and the batch that waits
/// for it.
struct Port<S: Socket> {
    socket: S,
    out: Outgoing,
    _output: Permit,
}

impl<S: Socket> Port<S> {
    /// The port of `socket`, with its output region, charged to `budget` with `bytes` more.
    fn new(socket: S, budget: &Budget, bytes: u64) -> Result<Self, Error> {
        let output = budget
            .reserve(BATCH_BYTES_MAX as u64 + Budget::ALLOCATION_BYTES + bytes)
            .map_err(|_| NO_ROOM)?;
        Ok(Self {
            socket,
            out: Outgoing::port()?,
            _output: output,
        })
    }
}

/// Whether a socket of the address `socket` sends from `local`: its address, or with a wildcard
/// address, an address of its family with its port.
fn covers(socket: SocketAddr, local: SocketAddr) -> bool {
    local == socket
        || (socket.ip().is_unspecified() && socket.is_ipv4() == local.is_ipv4() && local.port() == socket.port())
}

/// The slot of each connection ID of a client endpoint. The endpoint draws each ID at random, so the
/// hash needs no secret key.
type Ids = HashMap<ConnectionId, usize, SipRandomState>;

/// Gives the slot `index` the connection IDs `new` in place of `old`. A datagram of an ID that finds
/// no room here goes to its connection by the address of the server.
fn follow(ids: &mut Ids, index: usize, old: &[Option<ConnectionId>], new: &[Option<ConnectionId>]) {
    for id in old.iter().flatten() {
        ids.remove(id);
    }
    if ids.try_reserve(new.len()).is_ok() {
        let new = new.iter().flatten().filter(|id| !id.as_bytes().is_empty());
        ids.extend(new.map(|&id| (id, index)));
    }
}

/// The state that the driver of one socket and the handles of its connections share.
///
/// A turn of the driver costs the connections that have work, not those that the endpoint holds: it
/// visits the connections of `ready`, and of `timers` those whose deadline came.
pub struct State<S: Socket> {
    end: End,
    slots: Vec<Slot<S>>,
    /// The slots with no connection. A slot of `ready` comes here when the driver passes it.
    free: List,
    /// For each socket: the connections that have work, the one that waits the longest first.
    ready: [List; SOCKETS_MAX],
    /// A binary heap of the deadlines, the earliest one first, each with its slot. A visit of the
    /// driver sets the deadline of a connection.
    timers: Vec<(Instant, usize)>,
    /// The connections whose handshake waits for a verdict or for capacity.
    waiting: Vec<Key>,
    /// The number of connections that did not reach their terminal outcome.
    open: usize,
    /// For a listener: the key of the connection in each slot of the listener.
    by_slot: Vec<Option<Key>>,
    /// For a client: the slot of each connection ID of its connections that is not empty.
    by_id: Ids,
    /// The connections that the listener gave, which wait for an accept, and the calls that wait
    /// for them.
    accepts: VecDeque<Key>,
    accepting: Wakers,
    /// The driver, while it waits.
    driver: Option<Waker>,
    /// A socket that waits for the driver: the endpoint moves to it.
    rebind: Option<S>,
    /// The endpoint closes each connection with this code of the application.
    closing: Option<u64>,
    /// A server endpoint gives each connection the HTTP/3 layer of these settings, with this output timeout.
    http: Option<(http3::Settings, Option<Duration>)>,
    /// The driver ended, with this outcome, and the calls that wait for it.
    stopped: Option<Result<(), Error>>,
    stopping: Wakers,
    /// The bytes of the connection IDs of this end, which the short headers carry.
    cid_bytes: Option<usize>,
    /// The local address of each socket, the first one first.
    locals: Vec<SocketAddr>,
    /// The sockets that a server added, which wait for the driver.
    joining: Vec<Port<S>>,
    /// The budget of the pools: it pays for the output region of each socket, and for the address
    /// tokens of a client.
    budget: Budget,
    /// The forward queues of a server of a group, and the index of the queue of this endpoint.
    group: Option<(Workers, usize)>,
    _slots: Option<Permit>,
}

impl<S: Socket> core::fmt::Debug for State<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("State")
            .field("connections", &self.open)
            .field("closing", &self.closing)
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}

/// The charge of one value of `T` and its allocation.
fn charge<T>(budget: &Budget) -> Result<Permit, Error> {
    budget
        .reserve(size_of::<T>() as u64 + Budget::ALLOCATION_BYTES)
        .map_err(|_| NO_ROOM)
}

/// The error of a connection that ended with `end`.
fn ended(end: Result<(), Error>) -> Error {
    end.err()
        .unwrap_or(Error::new(Kind::Cancelled, "the QUIC connection closed"))
}

impl Stream {
    /// The stream `id` on the end `side`, charged to `budget`.
    fn new(id: StreamId, side: Side, budget: &Budget) -> Result<Self, Error> {
        let both = id.direction() == Direction::Bidirectional;
        let ours = id.initiator() == side;
        Ok(Self {
            id,
            inflow: (both || !ours).then(Inflow::default),
            sending: (both || ours).then_some(Sending::Open),
            queued: 0,
            early: false,
            reader: Wakers::default(),
            writer: Wakers::default(),
            unaccepted: !ours,
            halves: 0,
            _charge: charge::<Self>(budget)?,
        })
    }

    /// Whether the application ended the use of the stream: it holds no half, and no accept
    /// waits for the stream.
    fn done(&self) -> bool {
        self.halves == 0 && !self.unaccepted
    }
}

impl<S: Socket> Conn<S> {
    /// The state of the server connection `connection`, with an HTTP/3 layer when `http` has its settings.
    fn server(
        connection: &mut quic::Connection,
        http: Option<(http3::Settings, Option<Duration>)>,
    ) -> Result<Self, Error> {
        let mut conn = Self::new(connection)?;
        if let Some(http) = http {
            conn.http = Some(http3::Layer::server(connection, http, S::now().domain())?);
        }
        Ok(conn)
    }

    fn new(connection: &quic::Connection) -> Result<Self, Error> {
        let budget = connection.budget().clone();
        let limits = connection.local_limits();
        Ok(Self {
            _charge: charge::<(Place, Self)>(&budget)?,
            side: connection.side(),
            datagram_bytes_max: limits.unreliable_bytes_max.map_or(0, |bytes| bytes as usize),
            budget,
            streams: Vec::new(),
            datagrams: VecDeque::new(),
            datagram_bytes: 0,
            accepting: Default::default(),
            opening: Default::default(),
            reading: Wakers::default(),
            sparing: Wakers::default(),
            watchers: Wakers::default(),
            attached: Vec::new(),
            established: None,
            end: None,
            terminal: false,
            peer_close: None,
            last: None,
            deadline: None,
            local: connection.path().local,
            dirty: false,
            woke: 0,
            waits: false,
            waiting: false,
            holders: 0,
            queued: false,
            http: None,
        })
    }

    fn at(&self, id: StreamId) -> Result<usize, usize> {
        self.streams.binary_search_by_key(&id.get(), |stream| stream.id.get())
    }

    fn stream(&mut self, id: StreamId) -> Option<&mut Stream> {
        let at = self.at(id).ok()?;
        Some(&mut self.streams[at])
    }

    /// Adds the stream `id` that this end opened, with `halves` halves.
    fn opened(&mut self, id: StreamId, halves: u8) -> Result<(), Error> {
        let Err(at) = self.at(id) else {
            return Err(Error::new(Kind::Misuse, "the QUIC stream is open"));
        };
        let mut stream = Stream::new(id, self.side, &self.budget)?;
        stream.halves = halves;
        self.streams.try_reserve(1).map_err(|_| NO_ROOM)?;
        self.streams.insert(at, stream);
        Ok(())
    }

    /// The place of stream `id` of an event, made when the peer opened it. Gives `None` for a stream of
    /// this end that the application closed, and when the budget refuses the state of the stream.
    fn arrived(&mut self, id: StreamId, wakes: &mut Wakes) -> Option<usize> {
        match self.at(id) {
            Ok(at) => Some(at),
            Err(_) if id.initiator() == self.side => None,
            Err(at) => {
                let stream = Stream::new(id, self.side, &self.budget).ok()?;
                self.streams.try_reserve(1).ok()?;
                self.streams.insert(at, stream);
                self.accepting[id.direction() as usize].wake(wakes);
                Some(at)
            }
        }
    }

    /// Wakes each call that waits on the connection, because it ended. Each stream whose data did
    /// not end ends as the reset of the connection.
    fn wake_all(&mut self, wakes: &mut Wakes) {
        for stream in &mut self.streams {
            if let Some(inflow) = &mut stream.inflow {
                inflow.end(Outcome::Reset(None));
            }
            stream.reader.wake(wakes);
            stream.writer.wake(wakes);
        }
        for waits in self.accepting.iter_mut().chain(&mut self.opening) {
            waits.wake(wakes);
        }
        if let Some(layer) = &mut self.http {
            layer.wake_all(wakes);
        }
        self.reading.wake(wakes);
        self.sparing.wake(wakes);
        self.watchers.wake(wakes);
    }

    /// Takes `event` of `connection` at `now`.
    fn event(&mut self, event: Event, connection: &mut quic::Connection, now: Instant, wakes: &mut Wakes) {
        if let Some(layer) = &mut self.http {
            if let Event::Closed(outcome) = event {
                self.end.get_or_insert(outcome);
                self.watchers.wake(wakes);
            }
            layer.event(connection, event, now, wakes);
            return;
        }
        match event {
            Event::Closed(outcome) => {
                self.end.get_or_insert(outcome);
                self.wake_all(wakes);
            }
            Event::Stream {
                stream: id,
                data,
                end,
                early,
            } => {
                let Some(stream) = self.arrived(id, wakes) else {
                    // The state of the stream has no room: the peer sends no more of it.
                    let _refused = connection.stop(id, DROP_CODE);
                    return;
                };
                let Self { streams, budget, .. } = self;
                let stream = &mut streams[stream];
                stream.early |= early;
                stream.reader.wake(wakes);
                let Some(inflow) = &mut stream.inflow else {
                    return;
                };
                // A copy that the budget refuses ends the stream.
                match inflow.data(data, budget) {
                    Err(_) => drop(self.stop(id, DROP_CODE, connection)),
                    Ok(()) if end => inflow.end(Outcome::Complete(None)),
                    Ok(()) => {}
                }
            }
            Event::Reset { stream: id, code } => {
                if let Some(at) = self.arrived(id, wakes) {
                    let stream = &mut self.streams[at];
                    if let Some(inflow) = &mut stream.inflow {
                        inflow.end(Outcome::Reset(Some(code)));
                    }
                    stream.reader.wake(wakes);
                }
            }
            Event::Stopped { stream: id, code } => {
                if let Some(at) = self.arrived(id, wakes) {
                    let stream = &mut self.streams[at];
                    if let Some(sending @ Sending::Open) = &mut stream.sending {
                        *sending = Sending::Stopped(code);
                    }
                    stream.writer.wake(wakes);
                }
            }
            Event::Sent { stream: id } => {
                if let Some(stream) = self.stream(id) {
                    stream.queued = 0;
                    stream.writer.wake(wakes);
                }
            }
            // An acknowledgement frees room of the send limit of the connection.
            Event::Acknowledged { stream: id, .. } => {
                if let Some(stream) = self.stream(id) {
                    stream.writer.wake(wakes);
                }
            }
            Event::Openable(direction) => self.opening[direction as usize].wake(wakes),
            Event::Unreliable(data) => {
                self.datagram(data);
                self.reading.wake(wakes);
            }
            Event::SpareId => self.sparing.wake(wakes),
            Event::ChannelEnded { .. } => self.watchers.wake(wakes),
            Event::SideProbe(_) => {}
        }
    }

    /// Takes an unreliable datagram of the peer. A datagram after the views is copied, and the
    /// oldest one drops when the queue is full.
    fn datagram(&mut self, data: Lease) {
        let len = data.initialized();
        if len > self.datagram_bytes_max {
            return;
        }
        while self.datagrams.len() >= DATAGRAMS_MAX || self.datagram_bytes + len > self.datagram_bytes_max {
            let Some((old, _)) = self.datagrams.pop_front() else {
                break;
            };
            self.datagram_bytes -= old.initialized();
        }
        let views = self.datagrams.iter().filter(|(_, view)| *view).count();
        let kept = if views < DATAGRAM_VIEWS {
            Some((data, true))
        } else {
            copied(data.bytes(), &self.budget).map(|copy| (copy, false))
        };
        if let Some(kept) = kept
            && self.datagrams.try_reserve(1).is_ok()
        {
            self.datagram_bytes += len;
            self.datagrams.push_back(kept);
        }
    }

    /// Resets the send direction of stream `id` with `code`.
    fn reset(&mut self, id: StreamId, code: u64, connection: &mut quic::Connection) -> Result<(), Error> {
        connection.reset(id, code)?;
        if let Some(stream) = self.stream(id) {
            stream.sending = Some(Sending::Reset);
        }
        self.dirty = true;
        Ok(())
    }

    /// Stops the receive direction of stream `id` with `code`: the bytes that wait drop.
    fn stop(&mut self, id: StreamId, code: u64, connection: &mut quic::Connection) -> Result<(), Error> {
        connection.stop(id, code)?;
        if let Some(inflow) = self.stream(id).and_then(|stream| stream.inflow.as_mut()) {
            inflow.cancel();
        }
        self.dirty = true;
        Ok(())
    }

    /// Gives the credit of the bytes that the application read on stream `at` back to the peer.
    fn credit(&mut self, at: usize, connection: Option<&mut quic::Connection>) {
        let stream = &mut self.streams[at];
        if let Some(inflow) = &mut stream.inflow {
            inflow.feed();
            let credit = inflow.take_credit(u64::MAX);
            if credit > 0 && connection.is_some_and(|connection| connection.release(stream.id, credit).is_ok()) {
                self.dirty = true;
            }
        }
    }
}

impl<S: Socket> State<S> {
    fn new(end: End, local: SocketAddr, budget: Budget) -> Result<Self, Error> {
        let mut locals = Vec::new();
        locals.try_reserve_exact(SOCKETS_MAX).map_err(|_| NO_ROOM)?;
        locals.push(local);
        let mut state = Self {
            locals,
            joining: Vec::new(),
            budget,
            group: None,
            end,
            slots: Vec::new(),
            free: List::default(),
            ready: Default::default(),
            timers: Vec::new(),
            waiting: Vec::new(),
            open: 0,
            by_slot: Vec::new(),
            by_id: Ids::with_hasher(SipRandomState::new(SipHashKey::from_bytes([0; 16]))),
            accepts: VecDeque::new(),
            accepting: Wakers::default(),
            driver: None,
            rebind: None,
            closing: None,
            http: None,
            stopped: None,
            stopping: Wakers::default(),
            cid_bytes: None,
            _slots: None,
        };
        if let End::Server(listener) = &state.end {
            let (capacity, budget) = listener.capacity();
            let bytes = capacity.saturating_mul(Slot::<S>::BYTES + size_of::<Option<Key>>());
            let permit = budget
                .reserve(bytes as u64 + 4 * Budget::ALLOCATION_BYTES)
                .map_err(|_| NO_ROOM)?;
            state.reserve(capacity)?;
            state.by_slot.try_reserve_exact(capacity).map_err(|_| NO_ROOM)?;
            state.by_slot.resize(capacity, None);
            state.cid_bytes = Some(quic::LISTENER_CID_BYTES);
            state._slots = Some(permit);
        }
        Ok(state)
    }

    fn conn(&mut self, key: Key) -> Option<&mut Conn<S>> {
        let slot = self.slots.get_mut(key.index)?;
        let (_, conn) = slot
            .entry
            .as_deref_mut()
            .filter(|_| slot.generation == key.generation)?;
        Some(conn)
    }

    /// Calls `f` with the state of the connection of `key` and its core connection. A connection
    /// that `f` gave work goes to the list of its socket. Gives `None` when the core connection left.
    fn with<R>(&mut self, key: Key, f: impl FnOnce(&mut Conn<S>, &mut quic::Connection) -> R) -> Option<R> {
        let slot = self.slots.get_mut(key.index)?;
        let (place, conn) = slot
            .entry
            .as_deref_mut()
            .filter(|_| slot.generation == key.generation)?;
        let listed = conn.dirty;
        let result = match (&mut self.end, place) {
            (_, Place::Client(client)) => {
                let result = f(conn, &mut client.connection);
                if let Some(ids) = client.connection.changed_ids() {
                    follow(&mut self.by_id, key.index, &client.ids, &ids);
                    client.ids = ids;
                }
                result
            }
            (End::Server(listener), Place::Server(handle)) => listener.with_connection(*handle, |c| f(conn, c))?,
            _ => return None,
        };
        if conn.dirty && !listed {
            self.list(key.index);
        }
        Some(result)
    }

    /// Puts the connection in slot `index` at the end of the list of its socket: it has work.
    fn list(&mut self, index: usize) {
        if let Some((_, conn)) = self.slots[index].entry.as_deref_mut() {
            conn.dirty = true;
            let local = conn.local;
            let port = self.port(local);
            self.ready[port].push(&mut self.slots, index);
        }
    }

    /// The key of the connection in slot `index`.
    fn key(&self, index: usize) -> Key {
        Key {
            index,
            generation: self.slots[index].generation,
        }
    }

    /// Room for `count` more slots, each with a deadline and a wait.
    fn reserve(&mut self, count: usize) -> Result<(), Error> {
        let slots = self.slots.len() + count;
        self.slots
            .try_reserve(count)
            .and_then(|()| self.timers.try_reserve(slots - self.timers.len()))
            .and_then(|()| self.waiting.try_reserve(slots.saturating_sub(self.waiting.len())))
            .map_err(|_| NO_ROOM)
    }

    /// Sets the deadline of the slot `index` in the heap: its entry moves up or down to its place.
    fn arm(&mut self, index: usize, deadline: Option<Instant>) {
        let Self { slots, timers, .. } = self;
        let mut at = slots[index].timer.min(timers.len());
        match deadline {
            Some(deadline) if at < timers.len() => timers[at].0 = deadline,
            Some(deadline) => timers.push((deadline, index)),
            None if at < timers.len() => {
                timers.swap_remove(at);
                slots[index].timer = usize::MAX;
            }
            None => {}
        }
        while at < timers.len() {
            let nanos = |at: &usize| timers[*at].0.as_nanos();
            let parent = at.saturating_sub(1) / 2;
            let child = (2 * at + 1..timers.len().min(2 * at + 3)).min_by_key(nanos);
            let to = match child {
                _ if nanos(&at) < nanos(&parent) => parent,
                Some(child) if nanos(&child) < nanos(&at) => child,
                _ => at,
            };
            slots[timers[to].1].timer = at;
            if to == at {
                return;
            }
            timers.swap(at, to);
            at = to;
        }
    }

    /// Gives work to each connection whose deadline came.
    fn expire(&mut self, now: Instant) {
        while let Some(&(at, index)) = self.timers.first()
            && at.as_nanos() <= now.as_nanos()
        {
            self.arm(index, None);
            self.with(self.key(index), |conn, _| conn.dirty = true);
        }
    }

    /// Wakes the driver: a call gave the endpoint work.
    fn wake_driver(&mut self, wakes: &mut Wakes) {
        wakes.extend(self.driver.take());
    }

    /// Wakes the driver when the connection of `key` has work.
    fn wake_for(&mut self, key: Key, wakes: &mut Wakes) {
        if self.conn(key).is_some_and(|conn| conn.dirty) {
            self.wake_driver(wakes);
        }
    }

    /// Puts a connection, which has work, in a free slot, and gives its key.
    fn insert(&mut self, place: Place, conn: Conn<S>) -> Result<Key, Error> {
        let entry = Box::try_new((place, conn)).map_err(|_| NO_ROOM)?;
        let index = match self.free.pop(&self.slots) {
            Some(index) => index,
            None => {
                self.reserve(1)?;
                self.slots.push(Slot {
                    generation: 0,
                    entry: None,
                    next: 0,
                    timer: usize::MAX,
                });
                self.slots.len() - 1
            }
        };
        self.slots[index].entry = Some(entry);
        self.open += 1;
        self.list(index);
        Ok(self.key(index))
    }

    /// Frees the slot of `key` when the connection left, and the application holds no handle of
    /// it.
    fn release(&mut self, key: Key) {
        let Some(slot) = self
            .slots
            .get_mut(key.index)
            .filter(|slot| slot.generation == key.generation)
        else {
            return;
        };
        if let Some((_, conn)) = slot.entry.as_deref()
            && conn.terminal
            && conn.holders == 0
            && !conn.queued
        {
            let listed = conn.dirty;
            slot.entry = None;
            slot.generation = slot.generation.wrapping_add(1);
            if !listed {
                self.free.push(&mut self.slots, key.index);
            }
        }
    }

    /// One step of the connection of `key`: `call` on its core connection, and its event. Gives
    /// whether an event came, and the turn, or `None` when the core connection left. The step that
    /// gives the limits of the peer, at its early data or at the end of the handshake, gives the
    /// connection to the calls that wait for it.
    fn step(
        &mut self,
        key: Key,
        call: impl FnOnce(&mut quic::Connection) -> (Option<Event>, Turn),
        now: Instant,
        wakes: &mut Wakes,
    ) -> Option<(bool, Turn)> {
        let (evented, turn, ready, token) = self.with(key, |conn, connection| {
            let known = connection.peer_parameters().is_some();
            let (event, turn) = call(connection);
            let evented = event.is_some();
            if let Some(event) = event {
                conn.event(event, connection, now, wakes);
            }
            if conn.established.is_none() && connection.negotiated().is_some() {
                conn.established = Some(now);
                conn.watchers.wake(wakes);
            }
            let ready = !known && connection.peer_parameters().is_some();
            conn.peer_close = conn.peer_close.or_else(|| connection.peer_close());
            conn.local = connection.path().local;
            conn.waits = matches!(
                turn.progress,
                Progress::Blocked(Blocked::Verdict | Blocked::Capacity(_))
            );
            if matches!(turn.progress, Progress::Terminal(_)) {
                conn.last = Some((connection.traffic(), connection.recovery()));
            }
            conn.deadline = turn.deadline.map(Deadline::instant);
            (evented, turn, ready, connection.take_address_token())
        })?;
        if let (Some(token), End::Client(tokens)) = (token, &mut self.end) {
            tokens.keep(token, &self.budget);
        }
        if ready && matches!(self.end, End::Server(_)) {
            self.accepts.push_back(key);
            if let Some(conn) = self.conn(key) {
                conn.queued = true;
            }
            self.accepting.wake(wakes);
        }
        if let Progress::Terminal(outcome) = turn.progress {
            self.terminal(key, outcome, wakes);
        }
        Some((evented, turn))
    }

    /// Drives the connection of `key` until it has no event and no work now. Then its HTTP/3
    /// layer drives, because a turn of QUIC can grant credit with no event.
    fn settle(&mut self, key: Key, now: Instant, wakes: &mut Wakes) {
        let mut settled = false;
        for _ in 0..EVENTS_PER_STEP {
            let Some((evented, turn)) = self.step(key, |connection| connection.drive(now), now, wakes) else {
                return;
            };
            if !evented && turn.progress != Progress::Pending {
                settled = true;
                break;
            }
        }
        self.with(key, |conn, connection| {
            if let Some(layer) = conn.http.as_deref_mut().filter(|_| !conn.terminal) {
                layer.drive(connection, now, wakes);
                conn.deadline = [conn.deadline, layer.deadline()]
                    .into_iter()
                    .flatten()
                    .min_by_key(|at| at.as_nanos());
            }
            conn.dirty |= !settled;
        });
    }

    /// The connection of `key` reached its terminal outcome: its core connection drops, with its
    /// memory and its wait for capacity. Its slot frees when the application holds no handle of it.
    fn terminal(&mut self, key: Key, outcome: Result<(), Error>, wakes: &mut Wakes) {
        let Some(slot) = self.slots.get_mut(key.index) else {
            return;
        };
        let Some((place, conn)) = slot.entry.as_deref_mut().filter(|_| slot.generation == key.generation) else {
            return;
        };
        conn.end.get_or_insert(outcome);
        conn.terminal = true;
        conn.attached.clear();
        conn.wake_all(wakes);
        if conn.queued {
            conn.queued = false;
            self.accepts.retain(|queued| *queued != key);
        }
        match (&mut self.end, core::mem::replace(place, Place::Left)) {
            (End::Server(listener), Place::Server(handle)) => {
                listener.remove(handle);
                if let Some(by_slot) = self.by_slot.get_mut(handle.slot()) {
                    *by_slot = None;
                }
            }
            (_, Place::Client(client)) => follow(&mut self.by_id, key.index, &client.ids, &[]),
            _ => {}
        }
        self.open -= 1;
        self.arm(key.index, None);
        self.release(key);
    }

    /// Gives each datagram of a received region to its connection. Gives the length of a
    /// stateless reply in `reply`, and its path, when the listener answers one of them.
    ///
    /// A server of a group gives a region whose first datagram is of a connection of another
    /// worker to that worker, whole: the datagrams of one coalesced receive have one source and
    /// one destination. A datagram of another worker that the endpoint cannot forward drops, and
    /// the endpoint counts it: a later datagram of a region, or one of a forwarded region.
    fn arrive(
        &mut self,
        Arrived {
            region,
            received,
            forwarded,
            ..
        }: Arrived,
        reply: &mut [u8; REPLY_BYTES],
        (poll, now): (u64, Instant),
        wakes: &mut Wakes,
    ) -> Option<(usize, Path)> {
        let cid_bytes = self.cid_bytes?;
        // Route the first datagram while the worker can still give the whole region to its owner.
        let mut first_route = None;
        if let (Some((workers, own)), End::Server(listener)) = (&self.group, &mut self.end)
            && !forwarded
            && received.len != 0
        {
            let bytes = region.bytes().get(..received.len)?;
            let first = received
                .endpoint
                .segment
                .map_or(bytes.len(), |size| size.get().min(bytes.len()));
            let path = Path {
                local: received.endpoint.local,
                peer: received.endpoint.peer,
            };
            let route = listener.route(path, &bytes[..first], reply, now);
            if let Ok(Route::Forward(worker)) = route {
                workers.give(*own, worker, region, received, wakes);
                return None;
            }
            first_route = Some(route);
        }
        let (path, walk) = received.packets(region, cid_bytes).ok()?;
        let mut walk = walk.split();
        let mut answer = None;
        while let Some(bytes) = walk.datagram() {
            let route = match &mut self.end {
                End::Server(listener) => Some(
                    first_route
                        .take()
                        .unwrap_or_else(|| listener.route(path, bytes, reply, now)),
                ),
                End::Client(_) => None,
            };
            let key = match route {
                Some(Ok(Route::Accepted(handle))) => self.accepted(handle),
                Some(Ok(Route::Existing(handle) | Route::Reset(handle))) => {
                    self.by_slot.get(handle.slot()).copied().flatten()
                }
                Some(Ok(Route::Reply(len))) => {
                    answer.get_or_insert((len, path));
                    None
                }
                Some(Ok(Route::Forward(_))) => {
                    if let Some((workers, own)) = &self.group {
                        workers.misrouted(*own);
                    }
                    None
                }
                Some(Ok(Route::Dropped | Route::Refused) | Err(_)) => None,
                None => self.client_route(bytes, path, cid_bytes),
            };
            let Some(key) = key else {
                continue;
            };
            let (worked, woken) = (self.conn(key).is_some_and(|conn| conn.dirty), wakes.count());
            // Each call takes an event that waits, or bytes of the region.
            for _ in 0..EVENTS_PER_STEP + received.len {
                let step = self.step(key, |connection| connection.receive(&mut walk, path, now), now, wakes);
                if step.is_none_or(|(evented, turn)| !evented && turn.progress != Progress::Pending) {
                    break;
                }
            }
            self.with(key, |conn, _| {
                conn.dirty = true;
                if !worked && wakes.count() > woken {
                    conn.woke = poll;
                }
            });
        }
        answer
    }

    /// Takes the connection that the listener accepted under `handle`. Gives `None`, and drops
    /// the connection, when the budget refuses its state or the endpoint closes.
    fn accepted(&mut self, handle: quic::Handle) -> Option<Key> {
        let End::Server(listener) = &mut self.end else {
            return None;
        };
        let http = self.http;
        let conn = listener
            .with_connection(handle, |connection| Conn::server(connection, http))
            .and_then(Result::ok)
            .filter(|_| self.closing.is_none());
        let key = conn.and_then(|conn| self.insert(Place::Server(handle), conn).ok());
        if let (None, End::Server(listener)) = (key, &mut self.end) {
            listener.remove(handle);
        }
        *self.by_slot.get_mut(handle.slot())? = key;
        key
    }

    /// The client connection of a datagram: the connection of its destination ID, or else the
    /// first connection to its peer, which has empty IDs or reads a stateless reset.
    fn client_route(&self, bytes: &[u8], path: Path, cid_bytes: usize) -> Option<Key> {
        let dcid = match Header::parse(V1, bytes, cid_bytes) {
            Ok(Header::Protected { dcid, .. } | Header::Retry { dcid, .. }) => Some(dcid),
            Ok(Header::Negotiation { dcid, .. }) => bytes.get(dcid).and_then(ConnectionId::new),
            _ => None,
        };
        dcid.and_then(|dcid| self.holder(dcid))
            .or_else(|| self.client(|connection| connection.path().peer == path.peer))
    }

    /// The connection that has the connection ID `cid` of this end.
    fn holder(&self, cid: ConnectionId) -> Option<Key> {
        match &self.end {
            End::Server(listener) => *self.by_slot.get(listener.holder(cid)?.slot())?,
            End::Client(_) => Some(self.key(*self.by_id.get(&cid)?)),
        }
    }

    /// The first connection of a client endpoint that `is` selects, and that did not end.
    fn client(&self, is: impl Fn(&quic::Connection) -> bool) -> Option<Key> {
        let index = self.slots.iter().position(|slot| {
            let place = slot.entry.as_deref().map(|(place, _)| place);
            matches!(place, Some(Place::Client(client)) if is(&client.connection))
        })?;
        Some(self.key(index))
    }

    /// Drives the connections of the socket `port` that have work, each one time at most, until one
    /// of them builds a batch into `out`, a region with no batch, for a socket of `segments`. Gives
    /// whether one did. The batch can be for the path of another socket: a probe of a new path.
    fn transmit(
        &mut self,
        port: usize,
        segments: NonZeroUsize,
        out: &mut Outgoing,
        (poll, now): (u64, Instant),
        wakes: &mut Wakes,
    ) -> bool {
        for _ in 0..self.ready[port].len {
            let index = self.ready[port].pop(&self.slots).expect("the list has its length");
            let key = self.key(index);
            let Some(conn) = self.conn(key) else {
                self.free.push(&mut self.slots, index);
                continue;
            };
            conn.dirty = false;
            let (local, terminal, woke) = (conn.local, conn.terminal, conn.woke);
            if terminal {
                continue;
            }
            // Its tasks run first, or its path can be of another socket since it got its work.
            if woke == poll || self.port(local) != port {
                self.list(index);
                continue;
            }
            self.settle(key, now, wakes);
            let len = BATCH_BYTES_MAX.min(out.region.len());
            let region = &mut out.region[..len];
            let sent = self.with(key, |conn, connection| {
                let sent = connection.transmit_ecn(region, segments, now);
                // The deadline of the connection is from before this batch. A probe changes it:
                // the next turn drives the connection again, also when no datagram arrives.
                conn.dirty |= matches!(sent, Ok(Some(_)));
                sent
            });
            if let Some(Ok(Some(sent))) = sent {
                (out.start, out.end) = (0, sent.len);
                out.addresses = Addresses {
                    local: sent.path.local,
                    peer: sent.path.peer,
                    ecn: sent.ecn,
                    segment: NonZeroUsize::new(sent.segment_bytes),
                };
                return true;
            }
            // The events of the packets that went out, and the next deadline.
            self.settle(key, now, wakes);
            if let Some(conn) = self.conn(key).filter(|conn| !conn.terminal) {
                let (deadline, waits) = (conn.deadline, conn.waits && !conn.waiting);
                conn.waiting |= waits;
                self.arm(index, deadline);
                if waits {
                    self.waiting.push(key);
                }
            }
        }
        false
    }

    /// Gives work to each connection whose verdict or capacity came. Else the task of `cx` wakes when
    /// it comes.
    fn poll_waits(&mut self, cx: &mut Context<'_>) {
        let mut waiting = core::mem::take(&mut self.waiting);
        waiting.retain(|&key| {
            let waits = self.with(key, |conn, connection| {
                let came = connection.poll_verdict(cx).is_ready()
                    && connection.capacity_wait().is_none_or(|wait| wait.poll(cx).is_ready());
                conn.dirty |= conn.waits && came;
                conn.waiting = conn.waits && !came;
                conn.waiting
            });
            waits == Some(true)
        });
        self.waiting = waiting;
    }

    /// The socket of the local address `local`: the socket of that address, or else one of a
    /// wildcard address of its family and port, or else the first one.
    fn port(&self, local: SocketAddr) -> usize {
        let at = |rule: fn(SocketAddr, SocketAddr) -> bool| self.locals.iter().position(|&socket| rule(socket, local));
        at(|socket, local| socket == local).or_else(|| at(covers)).unwrap_or(0)
    }

    /// Ends the endpoint with `outcome`: each connection that did not end gets its error, and each
    /// call wakes.
    fn stop(&mut self, outcome: Result<(), Error>, wakes: &mut Wakes) {
        let error = outcome.err().unwrap_or(CLOSED);
        for index in 0..self.slots.len() {
            let key = self.key(index);
            if self.conn(key).is_some_and(|conn| !conn.terminal) {
                self.terminal(key, Err(error), wakes);
            }
        }
        self.stopped = Some(outcome);
        self.accepting.wake(wakes);
        self.stopping.wake(wakes);
    }
}

/// A region that a socket of the driver received, with what the socket said.
struct Arrived {
    port: usize,
    region: Backing,
    received: Received,
    /// The endpoint of another worker received the region, and forwarded it here.
    forwarded: bool,
}

/// The driver of the sockets of one endpoint: it moves the datagrams of each connection of the
/// endpoint. A binding runs [`run`](Self::run) in one task of its own.
pub struct Driver<S: Socket> {
    shared: S::Shared<State<S>>,
    /// The sockets, in the order of the addresses of the state.
    ports: Vec<Port<S>>,
    pools: Pools,
    slot: SlotWait,
    /// The receive region of the next socket that starts a receive. A socket that receives in
    /// its call gives it back at once, so these sockets share it. A socket whose receive waits
    /// keeps its own region until the receive ends.
    spare: Option<Backing>,
    /// The forward queues of a server of a group, and the index of the queue of this endpoint.
    group: Option<(Workers, usize)>,
    reply: [u8; REPLY_BYTES],
    /// The socket that receives first in the next turn.
    next: usize,
    /// The number of this poll, for [`Conn::woke`].
    polls: u64,
}

impl<S: Socket> core::fmt::Debug for Driver<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Driver")
            .field("sockets", &self.ports.len())
            .finish_non_exhaustive()
    }
}

/// A cancelled driver must also wake pending calls and release the forward queue.
impl<S: Socket> Drop for Driver<S> {
    fn drop(&mut self) {
        locked::<S, _>(&self.shared, |state, wakes| {
            if state.stopped.is_none() {
                state.stop(Err(CLOSED), wakes);
            }
        });
        if let Some((workers, own)) = &self.group {
            workers.close(*own);
        }
    }
}

impl<S: Socket> Driver<S> {
    /// Moves the datagrams of the endpoint until its close drained each connection, or until a
    /// socket fails. Gives the outcome: `Ok` after the close, or the error of the socket.
    ///
    /// Drop the future to stop the endpoint at once: each connection ends with no close frame.
    pub async fn run(mut self) -> Result<(), Error> {
        let mut timer = pin!(S::Timer::default());
        let outcome = poll_fn(|cx| {
            let polled = self.poll(cx, timer.as_mut());
            for port in &mut self.ports {
                port.socket.flush();
            }
            polled
        })
        .await;
        locked::<S, _>(&self.shared, |state, wakes| state.stop(outcome, wakes));
        outcome
    }

    fn poll(&mut self, cx: &mut Context<'_>, mut timer: Pin<&mut S::Timer>) -> Poll<Result<(), Error>> {
        self.polls += 1;
        for _ in 0..super::TURNS_PER_POLL {
            let now = S::now();
            let mut moved = false;
            for port in 0..self.ports.len() {
                if !self.ports[port].out.is_empty() && self.flush(cx, port).is_ready() {
                    moved = true;
                }
            }
            let arrived = match self.receive(cx) {
                Poll::Ready(Ok(arrived)) => {
                    moved = true;
                    arrived
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => None,
            };
            let (shared, ports, reply, turn) = (&self.shared, &mut self.ports, &mut self.reply, (self.polls, now));
            let (deadline, answer, waits, done) = waking(|wakes| {
                S::with(shared, |state| {
                    // A send that holds the region of the old socket ends first, so the region
                    // stays with the endpoint.
                    if !ports[0].out.lent()
                        && let Some(rebound) = state.rebind.take()
                    {
                        ports[0].socket = rebound;
                        ports[0].out.start = ports[0].out.end;
                        moved = true;
                    }
                    if !state.joining.is_empty() {
                        // The room of the ports holds `SOCKETS_MAX`, the limit of the addresses.
                        ports.append(&mut state.joining);
                        moved = true;
                    }
                    let answer = arrived.and_then(|arrived| {
                        // A forwarded region came to the socket of another worker at the address of
                        // the group, which a socket of this endpoint has too.
                        let port = if arrived.forwarded {
                            state.port(arrived.received.endpoint.local)
                        } else {
                            arrived.port
                        };
                        Some((port, state.arrive(arrived, reply, turn, wakes)?))
                    });
                    state.driver = Some(cx.waker().clone());
                    state.expire(now);
                    for port in 0..ports.len() {
                        let Port { socket, out, .. } = &mut ports[port];
                        // A region that a send holds is empty, so no batch waits in it, and none
                        // goes into it.
                        if !out.is_empty() || !state.transmit(port, socket.segments(), out, turn, wakes) {
                            continue;
                        }
                        moved = true;
                        let to = state.port(out.addresses.local);
                        if to != port {
                            // The batch leaves from the socket of its path, with its region. Else
                            // the socket of its path has a batch that waits: QUIC counts the
                            // datagrams of this one as lost, as of a send that a socket refuses.
                            let [from, into] = ports.get_disjoint_mut([port, to]).expect("two ports");
                            if into.out.is_empty() {
                                core::mem::swap(&mut from.out, &mut into.out);
                            } else {
                                from.out.start = from.out.end;
                            }
                        }
                    }
                    state.poll_waits(cx);
                    // While a batch waits for a socket, the connections of that socket wait with
                    // their work.
                    let mut lists = ports.iter().zip(&state.ready);
                    let waits = lists.any(|(port, ready)| port.out.is_empty() && ready.len > 0);
                    let done = state.closing.is_some() && state.open == 0;
                    (state.timers.first().map(|&(at, _)| at), answer, waits, done)
                })
            });
            if let Some((port, (len, path))) = answer {
                self.answer(port, len, path);
            }
            if done {
                return Poll::Ready(Ok(()));
            }
            if moved {
                ready!(S::proceed(cx));
                continue;
            }
            // The connections with work wait for the tasks that this poll woke.
            if waits {
                break;
            }
            // The timer of a runtime can take 1 ms for a deadline that is now.
            if let Some(at) = deadline
                && (at.as_nanos() <= now.as_nanos() || S::expired(cx, Deadline::at(at), timer.as_mut())?)
            {
                continue;
            }
            return Poll::Pending;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Sends the datagrams of the batch that waits for the socket `port`. A send that the socket
    /// refuses drops the rest of the batch: QUIC counts its datagrams as lost.
    fn flush(&mut self, cx: &mut Context<'_>, port: usize) -> Poll<()> {
        let Port { socket, out, .. } = &mut self.ports[port];
        if ready!(socket.poll_send(cx, out)).is_err() {
            out.start = out.end;
        }
        Poll::Ready(())
    }

    /// Puts a stateless reply of the listener into the region of the socket `port`, as its next
    /// batch, when no batch waits there. Else the reply drops, as a datagram can.
    fn answer(&mut self, port: usize, len: usize, path: Path) {
        let out = &mut self.ports[port].out;
        if !out.is_empty() || out.lent() {
            return;
        }
        out.region[..len].copy_from_slice(&self.reply[..len]);
        (out.start, out.end) = (0, len);
        out.addresses = Addresses {
            local: path.local,
            peer: path.peer,
            ecn: crate::drive::Ecn::NotEct,
            segment: None,
        };
    }

    /// Takes a region of the pools into `spare`, or waits for one.
    fn spare(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        while self.spare.is_none() {
            match self.pools.pump(&mut self.slot, |pool| pool.acquire())? {
                Ok(region) => self.spare = Some(region),
                Err(_) => {
                    if !self.pools.poll_slot(cx, &mut self.slot)? {
                        return Poll::Pending;
                    }
                    ready!(S::proceed(cx));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Receives one region of a socket, from the socket after the last one that received: gives
    /// the region, or `None` after a receive that the socket truncated or that a peer refused.
    fn receive(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Arrived>, Error>> {
        if let Some((workers, own)) = &self.group
            && let Some((region, received)) = workers.take(*own, cx)
        {
            return Poll::Ready(Ok(Some(Arrived {
                port: 0,
                region,
                received,
                forwarded: true,
            })));
        }
        let count = self.ports.len();
        for offset in 0..count {
            let port = (self.next + offset) % count;
            let receiving = self.ports[port].socket.receiving();
            // With no region in the pools, only the sockets that hold a region receive.
            if !receiving && self.spare(cx)?.is_pending() {
                continue;
            }
            let mut held = None;
            let slot = if receiving { &mut held } else { &mut self.spare };
            let Poll::Ready(received) = self.ports[port].socket.poll_recv(cx, slot) else {
                continue;
            };
            let region = slot.take();
            self.next = port + 1;
            return Poll::Ready(match received {
                Ok(Arrival::Received(received)) => {
                    let region = region.ok_or(Error::new(
                        Kind::Misuse,
                        "a UDP socket of the QUIC endpoint gave no region with its datagrams",
                    ))?;
                    Ok(Some(Arrived {
                        port,
                        region,
                        received,
                        forwarded: false,
                    }))
                }
                Ok(Arrival::Truncated) => {
                    self.keep(region);
                    Ok(None)
                }
                // An ICMP message of a peer refuses one receive on some systems.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    self.keep(region);
                    Ok(None)
                }
                Err(_) => Err(Error::new(Kind::Uncertain, "a UDP socket of the QUIC endpoint failed")),
            });
        }
        Poll::Pending
    }

    /// Keeps the region of a receive that gave no datagram as the spare region, with no byte.
    fn keep(&mut self, region: Option<Backing>) {
        if let Some(mut region) = region
            && self.spare.is_none()
        {
            region.truncate(0);
            self.spare = Some(region);
        }
    }
}

/// Runs `f` with the state under its lock, and then wakes the calls that `f` put in its list.
fn locked<S: Socket, R>(shared: &S::Shared<State<S>>, f: impl FnOnce(&mut State<S>, &mut Wakes) -> R) -> R {
    waking(|wakes| S::with(shared, |state| f(state, wakes)))
}

/// The endpoint of UDP sockets: a QUIC server, which accepts connections, or a client, which
/// starts them. A client has one socket, and a server has one or more. Clones share the endpoint.
///
/// [`client`](Self::client) and [`server`](Self::server) give the endpoint with its [`Driver`].
/// Run the driver in one task of the runtime, and join that task after [`close`](Self::close).
pub struct Endpoint<S: Socket> {
    shared: S::Shared<State<S>>,
}

impl<S: Socket> Clone for Endpoint<S> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl<S: Socket> core::fmt::Debug for Endpoint<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Endpoint").finish_non_exhaustive()
    }
}

impl<S: Socket> Endpoint<S> {
    /// A client endpoint on `socket`, which receives into the regions of `pools`, and its driver.
    /// [`connect`](Self::connect) starts each connection.
    ///
    /// The endpoint keeps the latest address token of each server name, charged to the budget of
    /// `pools`, and gives it to the next connection to that name, as
    /// [`keep_tokens`](Self::keep_tokens) says.
    ///
    /// Refuses with [`Kind::Overload`] when the budget of `pools` or the allocator refuses the
    /// output region of the driver: 64 KiB.
    pub fn client(socket: S, pools: Pools) -> Result<(Self, Driver<S>), Error> {
        let tokens = Tokens {
            tokens: Vec::new(),
            names_max: TOKEN_NAMES_DEFAULT,
            _room: None,
        };
        Self::start(socket, End::Client(tokens), pools, None, None)
    }

    /// A server endpoint on `socket` with `listener`, which receives into the regions of `pools`,
    /// and its driver. [`accept`](Self::accept) gives each connection. The listener charges the
    /// state that the endpoint keeps for each connection.
    /// [`add_socket`](Self::add_socket) gives the endpoint more sockets.
    ///
    /// Refuses with [`Kind::Overload`] when the budget of the listener or the allocator refuses, and with
    /// [`Kind::Misuse`] when [`connection_bytes_max`](quic::EndpointLimits::connection_bytes_max) cannot pay for
    /// the state of this endpoint and the handshake of a connection.
    pub fn server(socket: S, listener: quic::Endpoint, pools: Pools) -> Result<(Self, Driver<S>), Error> {
        let listener = Box::try_new(listener).map_err(|_| NO_ROOM)?;
        Self::start(socket, End::Server(listener), pools, None, None)
    }

    /// A server endpoint on `socket` with `listener`, as [`server`](Self::server) gives, in the
    /// group `workers`: the endpoints of the other worker numbers of the keys of `listener` give
    /// it the datagrams of its connections, and it gives them theirs. Give each endpoint of the
    /// group the address of the group, for example one socket of a reuse-port group on each
    /// thread.
    ///
    /// Refuses as [`server`](Self::server) does, and with [`Kind::Misuse`] when the worker number
    /// of `listener` has no queue in `workers`, or when another endpoint of `workers` has other
    /// keys.
    pub fn server_in(
        socket: S,
        listener: quic::Endpoint,
        workers: &Workers,
        pools: Pools,
    ) -> Result<(Self, Driver<S>), Error> {
        Self::grouped(socket, listener, workers, pools, None)
    }

    /// Join the worker group before the driver can receive a datagram.
    fn grouped(
        socket: S,
        listener: quic::Endpoint,
        workers: &Workers,
        pools: Pools,
        http: Option<http3::Settings>,
    ) -> Result<(Self, Driver<S>), Error> {
        let (worker, keys) = listener.worker();
        let own = workers.join(worker, keys)?;
        let listener = Box::try_new(listener).map_err(|_| NO_ROOM);
        let started = listener
            .and_then(|listener| Self::start(socket, End::Server(listener), pools, http, Some((workers.clone(), own))));
        if started.is_err() {
            workers.close(own);
        }
        started
    }

    fn start(
        socket: S,
        end: End,
        pools: Pools,
        http: Option<http3::Settings>,
        group: Option<(Workers, usize)>,
    ) -> Result<(Self, Driver<S>), Error> {
        let budget = pools.budget().clone();
        let local = socket.local_addr();
        // The room of the ports of the driver and of the addresses of the state.
        let room = SOCKETS_MAX * (size_of::<Port<S>>() + size_of::<SocketAddr>());
        let first = Port::new(socket, &budget, room as u64 + 2 * Budget::ALLOCATION_BYTES)?;
        let mut ports = Vec::new();
        ports.try_reserve_exact(SOCKETS_MAX).map_err(|_| NO_ROOM)?;
        ports.push(first);
        let http = http.map(|settings| (settings, Some(OUTPUT_TIMEOUT)));
        if let End::Server(listener) = &end {
            listener.check_budget(|connection| Conn::<S>::server(connection, http))?;
        }
        let mut state = State::new(end, local, budget)?;
        state.http = http;
        state.group.clone_from(&group);
        let shared = S::share(state);
        let driver = Driver {
            shared: shared.clone(),
            ports,
            pools,
            slot: SlotWait::default(),
            spare: None,
            group,
            reply: [0; REPLY_BYTES],
            next: 0,
            polls: 0,
        };
        Ok((Self { shared }, driver))
    }

    /// Starts `connection`, a client connection of the core on the clock of the binding, and
    /// waits until its handshake completes. Its path has the local address of the socket, or on a
    /// socket of a wildcard address, an address of the host with the port of the socket.
    ///
    /// Refuses with [`Kind::Misuse`] on a server endpoint, for another local address, for a
    /// connection whose connection IDs have another length than those of the connections before
    /// it, and for a second connection to one address when the IDs are empty. Refuses with the error of the connection when its handshake fails, and with
    /// [`Kind::Cancelled`] after the close of the endpoint. Drop the future to give up the
    /// connection: it closes.
    pub async fn connect(&self, connection: quic::Connection) -> Result<Connection<S>, Error> {
        let connection = self.connect_early(connection)?;
        connection.established().await?;
        Ok(connection)
    }

    /// Starts `connection`, as [`connect`](Self::connect) does, and gives it at once, so it can
    /// send early data: [`Connection::open_early_bi`] and [`Connection::open_early_uni`] open its
    /// streams. [`Connection::established`] waits until the handshake completes.
    pub fn connect_early(&self, connection: quic::Connection) -> Result<Connection<S>, Error> {
        self.open(connection, None)
    }

    /// Starts `connection` with its HTTP/3 layer `http`, and gives its handle at once: the driver
    /// runs its handshake.
    fn open(&self, connection: quic::Connection, http: Option<Box<http3::Layer>>) -> Result<Connection<S>, Error> {
        let key = locked::<S, _>(&self.shared, |state, wakes| {
            if !matches!(state.end, End::Client(_)) {
                return Err(NOT_CLIENT);
            }
            if state.closing.is_some() || state.stopped.is_some() {
                return Err(CLOSED);
            }
            if !state.serves(connection.path().local) {
                return Err(PATH);
            }
            let cid_bytes = connection.local_cid().as_bytes().len();
            if *state.cid_bytes.get_or_insert(cid_bytes) != cid_bytes {
                return Err(CID_BYTES);
            }
            let peer = connection.path().peer;
            if cid_bytes == 0 && state.client(|held| held.path().peer == peer).is_some() {
                return Err(SAME_PEER);
            }
            let mut conn = Conn::new(&connection)?;
            conn.http = http;
            conn.holders = 1;
            // The box of the connection, its slot, and its IDs in a table that is 7/16 full at least.
            let ids = usize::from(connection.local_limits().connection_ids_max);
            let ids = ids * (size_of::<(ConnectionId, usize)>() + 1) * 16 / 7;
            let bytes = size_of::<Client>() + Slot::<S>::BYTES + ids;
            let charge = connection
                .budget()
                .reserve(bytes as u64 + Budget::ALLOCATION_BYTES)
                .map_err(|_| NO_ROOM)?;
            let mut client = Box::try_new(Client {
                connection,
                ids: [None; _],
                _charge: charge,
            })
            .map_err(|_| NO_ROOM)?;
            if let End::Client(tokens) = &mut state.end
                && let Some(token) = client
                    .connection
                    .token_service()
                    .and_then(|service| tokens.take(service))
            {
                client.connection.use_address_token(token)?;
            }
            let key = state.insert(Place::Client(client), conn)?;
            state.wake_driver(wakes);
            Ok(key)
        })?;
        Ok(Connection {
            shared: self.shared.clone(),
            key,
        })
    }

    /// Waits for the next connection whose handshake completed, in their order. A listener with
    /// [`early_bytes_max`](quic::EndpointLimits::early_bytes_max) gives a connection as soon as it
    /// accepts its early data: [`RecvStream::is_early`] marks the streams that carry it.
    ///
    /// Refuses with [`Kind::Misuse`] on a client endpoint and on an HTTP/3 endpoint, and with
    /// [`Kind::Cancelled`] after the close of the endpoint.
    pub async fn accept(&self) -> Result<Connection<S>, Error> {
        self.accepted(false).await
    }

    /// Waits for the next connection that is ready, on a server endpoint whose connections carry
    /// HTTP/3 when `http` is true, and raw streams else.
    async fn accepted(&self, http: bool) -> Result<Connection<S>, Error> {
        poll_fn(|cx| {
            locked::<S, _>(&self.shared, |state, _| {
                if !matches!(state.end, End::Server(_)) {
                    return Poll::Ready(Err(NOT_SERVER));
                }
                if state.http.is_some() != http {
                    return Poll::Ready(Err(LAYER));
                }
                while let Some(key) = state.accepts.pop_front() {
                    if let Some(conn) = state.conn(key) {
                        conn.queued = false;
                        conn.holders += 1;
                        return Poll::Ready(Ok(Connection {
                            shared: self.shared.clone(),
                            key,
                        }));
                    }
                }
                if state.closing.is_some() || state.stopped.is_some() {
                    return Poll::Ready(Err(CLOSED));
                }
                state.accepting.add(cx.waker());
                Poll::Pending
            })
        })
        .await
    }

    /// Keeps the latest address token of at most `names_max` server names: 256 from the start.
    /// When a new name passes the limit, the oldest name leaves. [`connect`](Self::connect) gives
    /// the token of its server name to a connection one time, unless the caller gave it one. The
    /// server then starts with a validated address, and its handshake does not wait under the
    /// amplification limit (RFC 9000, section 8.1.3).
    ///
    /// A token lets the server link the new connection to the connection that got the token. Give
    /// 0 to keep no token: then no connection of the endpoint is linked to another by a token.
    ///
    /// Refuses with [`Kind::Misuse`] on a server endpoint.
    pub fn keep_tokens(&self, names_max: usize) -> Result<(), Error> {
        locked::<S, _>(&self.shared, |state, _| {
            let End::Client(tokens) = &mut state.end else {
                return Err(NOT_CLIENT);
            };
            tokens.names_max = names_max;
            let over = tokens.tokens.len().saturating_sub(names_max);
            tokens.tokens.drain(..over);
            Ok(())
        })
    }

    /// Adds `socket` to a server endpoint. The driver receives on it too, and gives each of its
    /// datagrams to the listener with the local address of the socket. Each batch of a path with
    /// that local address leaves from this socket. So one endpoint serves IPv4 and IPv6, and the
    /// port of a preferred address that [`quic::Endpoint::prefer`] gives. An endpoint has at most 8
    /// sockets, each with an output region of 64 KiB that the budget of the pools pays for.
    ///
    /// Refuses with [`Kind::Misuse`] on a client endpoint, at 8 sockets, and for the address of a
    /// socket of the endpoint. Refuses with [`Kind::Overload`] when the budget or the allocator
    /// refuses the output region, and with [`Kind::Cancelled`] after the close of the endpoint.
    pub fn add_socket(&self, socket: S) -> Result<(), Error> {
        let local = socket.local_addr();
        locked::<S, _>(&self.shared, |state, wakes| {
            if !matches!(state.end, End::Server(_)) {
                return Err(NOT_SERVER);
            }
            if state.closing.is_some() || state.stopped.is_some() {
                return Err(CLOSED);
            }
            if state.locals.len() >= SOCKETS_MAX {
                return Err(SOCKETS);
            }
            if state.locals.contains(&local) {
                return Err(SAME_ADDRESS);
            }
            // The output region, and the place of the socket while it waits for the driver.
            let bytes = size_of::<Port<S>>() as u64 + Budget::ALLOCATION_BYTES;
            let port = Port::new(socket, &state.budget, bytes)?;
            state.joining.try_reserve(1).map_err(|_| NO_ROOM)?;
            state.joining.push(port);
            state.locals.push(local);
            state.wake_driver(wakes);
            Ok(())
        })
    }

    /// Moves a client endpoint to `socket`: each connection moves to the local address of the
    /// socket and validates the new path, and the old socket drops. A connection that has no
    /// spare connection ID of its server, or whose handshake is not confirmed, cannot move. Then
    /// the endpoint refuses, and nothing changes: [`Connection::spare_id`] tells when it can.
    ///
    /// Refuses with [`Kind::Misuse`] on a server endpoint and for a connection whose handshake is
    /// not confirmed, with [`Kind::Overload`] when a connection has no spare ID, with
    /// [`Kind::Unsupported`] when a server disabled migration, and with [`Kind::Cancelled`] after
    /// the close of the endpoint. A connection that ends does not move.
    pub fn rebind(&self, socket: S) -> Result<(), Error> {
        let local = socket.local_addr();
        locked::<S, _>(&self.shared, |state, wakes| {
            if !matches!(state.end, End::Client(_)) {
                return Err(NOT_CLIENT);
            }
            if state.closing.is_some() || state.stopped.is_some() {
                return Err(CLOSED);
            }
            let moves = |connection: &quic::Connection| Path {
                local: if local.ip().is_unspecified() {
                    SocketAddr::new(connection.path().local.ip(), local.port())
                } else {
                    local
                },
                peer: connection.path().peer,
            };
            for index in 0..state.slots.len() {
                let Some(key) = state.live(index) else { continue };
                let movable = state.with(key, |_, connection| connection.movable(moves(connection)));
                if !movable.transpose()?.unwrap_or(true) {
                    return Err(NO_SPARE);
                }
            }
            let now = S::now();
            for index in 0..state.slots.len() {
                let Some(key) = state.live(index) else { continue };
                let moved = state.with(key, |conn, connection| {
                    conn.dirty = true;
                    connection.migrate(moves(connection), now)
                });
                assert!(
                    moved.is_none_or(|moved| moved == Ok(true)),
                    "a connection that can move moves"
                );
            }
            state.locals[0] = local;
            state.rebind = Some(socket);
            state.wake_driver(wakes);
            Ok(())
        })
    }

    /// Closes each connection with the code `code` of the application, and stops the accepts and
    /// the connects. The driver ends after each connection ended: join its task.
    ///
    /// Refuses with [`Kind::Misuse`] when `code` is above 2^62 - 1.
    pub fn close(&self, code: u64) -> Result<(), Error> {
        if code > quic::VARINT_MAX {
            return Err(Error::new(
                Kind::Misuse,
                "the error code of a QUIC close is above 2^62 - 1",
            ));
        }
        locked::<S, _>(&self.shared, |state, wakes| {
            if state.closing.is_some() {
                return;
            }
            state.closing = Some(code);
            let now = S::now();
            for index in 0..state.slots.len() {
                let Some(key) = state.live(index) else { continue };
                state.with(key, |conn, connection| {
                    let _closed = connection.close(code, now);
                    conn.dirty = true;
                });
            }
            state.accepting.wake(wakes);
            state.wake_driver(wakes);
        });
        Ok(())
    }

    /// Closes the endpoint of the automatic client, including connections that left its pool.
    pub(super) async fn finish(&self) -> Result<(), Error> {
        self.close(0)?;
        poll_fn(|cx| {
            S::with(&self.shared, |state| {
                if let Some(outcome) = state.stopped {
                    return Poll::Ready(outcome);
                }
                state.stopping.add(cx.waker());
                Poll::Pending
            })
        })
        .await
    }

    /// The local address of the first socket of the endpoint: the one of
    /// [`client`](Self::client) or [`server`](Self::server).
    pub fn local_addr(&self) -> SocketAddr {
        S::with(&self.shared, |state| state.locals[0])
    }

    /// The path from the first socket of the endpoint to `peer`: give it to
    /// [`quic::Connection::client`]. On a socket of a wildcard address, the local address is the
    /// one that the host selects for `peer`, with the port of the socket.
    ///
    /// Refuses with the error of the host when it has no route to `peer`.
    pub fn path(&self, peer: SocketAddr) -> io::Result<Path> {
        let local = self.local_addr();
        if !local.ip().is_unspecified() {
            return Ok(Path { local, peer });
        }
        // A connected socket shows the address that the host selects, and sends nothing.
        let probe = std::net::UdpSocket::bind(SocketAddr::new(local.ip(), 0))?;
        probe.connect(peer)?;
        let mut local = SocketAddr::new(probe.local_addr()?.ip(), local.port());
        if let (SocketAddr::V6(local), SocketAddr::V6(probe)) = (&mut local, probe.local_addr()?) {
            local.set_scope_id(probe.scope_id());
        }
        Ok(Path { local, peer })
    }
}

impl<S: Socket> State<S> {
    /// The key of the connection in slot `index`, when it did not end.
    fn live(&self, index: usize) -> Option<Key> {
        let (_, conn) = self.slots.get(index)?.entry.as_deref()?;
        (!conn.terminal && conn.end.is_none()).then(|| self.key(index))
    }

    /// Whether a socket of the endpoint sends from `local`.
    fn serves(&self, local: SocketAddr) -> bool {
        self.locals.iter().any(|&socket| covers(socket, local))
    }
}

/// When a stream of this end can open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    /// At once: what a client writes before the handshake completes is early data.
    Early,
    /// After the peer gave its limits in the handshake.
    Answered,
}

/// One connection of an endpoint. Clones share the connection.
///
/// The connection closes with the code 0 when its last handle drops, also each handle of its
/// streams.
pub struct Connection<S: Socket> {
    shared: S::Shared<State<S>>,
    key: Key,
}

impl<S: Socket> core::fmt::Debug for Connection<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl<S: Socket> Clone for Connection<S> {
    fn clone(&self) -> Self {
        locked::<S, _>(&self.shared, |state, _| {
            if let Some(conn) = state.conn(self.key) {
                conn.holders += 1;
            }
        });
        Self {
            shared: self.shared.clone(),
            key: self.key,
        }
    }
}

impl<S: Socket> Drop for Connection<S> {
    fn drop(&mut self) {
        let key = self.key;
        locked::<S, _>(&self.shared, |state, wakes| state.let_go(key, wakes));
    }
}

impl<S: Socket> State<S> {
    /// The application dropped one handle of the connection of `key`. After the last one, a
    /// connection that did not end closes with the code 0, and its slot frees after its end.
    fn let_go(&mut self, key: Key, wakes: &mut Wakes) {
        let Some(conn) = self.conn(key) else {
            return;
        };
        conn.holders = conn.holders.saturating_sub(1);
        if conn.holders == 0 && conn.end.is_none() && !conn.terminal {
            let now = S::now();
            self.with(key, |conn, connection| {
                let _closed = connection.close(0, now);
                conn.dirty = true;
            });
        }
        self.release(key);
        self.wake_for(key, wakes);
    }

    /// The error of the connection of `key`, which can take no call.
    fn gone(&mut self, key: Key) -> Error {
        self.conn(key).and_then(|conn| conn.end).map_or(CLOSED, ended)
    }

    /// Calls `f` with the connection of `key` for a call of the application, and wakes the
    /// driver when the connection has work. Refuses with the error of a connection that left.
    fn call<R>(
        &mut self,
        key: Key,
        wakes: &mut Wakes,
        f: impl FnOnce(&mut Conn<S>, &mut quic::Connection, &mut Wakes) -> Result<R, Error>,
    ) -> Result<R, Error> {
        if self.stopped.is_some() || self.conn(key).is_none_or(|conn| conn.terminal) {
            return Err(self.gone(key));
        }
        let result = self.with(key, |conn, connection| f(conn, connection, wakes));
        self.wake_for(key, wakes);
        match result {
            Some(result) => result,
            None => Err(self.gone(key)),
        }
    }

    /// Polls `f` with the connection of `key`, as [`call`](Self::call) does.
    fn poll<R>(
        &mut self,
        key: Key,
        wakes: &mut Wakes,
        f: impl FnOnce(&mut Conn<S>, &mut quic::Connection, &mut Wakes) -> Poll<Result<R, Error>>,
    ) -> Poll<Result<R, Error>> {
        self.call(key, wakes, |conn, connection, wakes| Ok(f(conn, connection, wakes)))
            .unwrap_or_else(|error| Poll::Ready(Err(error)))
    }

    /// Polls `f`, a read of what arrived, as [`poll`](Self::poll) does, also after the core connection left: `f`
    /// then gets none. After the end of the connection, a read that has to wait gets its error.
    fn poll_arrived<R>(
        &mut self,
        key: Key,
        wakes: &mut Wakes,
        f: impl FnOnce(&mut Conn<S>, Option<&mut quic::Connection>, &mut Wakes) -> Poll<Result<R, Error>>,
    ) -> Poll<Result<R, Error>> {
        let read = match self.conn(key).filter(|conn| conn.terminal) {
            Some(conn) => f(conn, None, wakes),
            None => self.poll(key, wakes, |conn, connection, wakes| f(conn, Some(connection), wakes)),
        };
        if read.is_pending()
            && let Some(end) = self.conn(key).and_then(|conn| conn.end)
        {
            return Poll::Ready(Err(ended(end)));
        }
        read
    }
}

impl<S: Socket> Connection<S> {
    fn locked<R>(&self, f: impl FnOnce(&mut State<S>, &mut Wakes) -> R) -> R {
        locked::<S, _>(&self.shared, f)
    }

    /// Runs `f`, a call that does not wait, with the core connection.
    fn call<R>(&self, f: impl FnOnce(&mut Conn<S>, &mut quic::Connection) -> Result<R, Error>) -> Result<R, Error> {
        self.locked(|state, wakes| state.call(self.key, wakes, |conn, connection, _| f(conn, connection)))
    }

    /// Gives the time at which the handshake completed, or the end of the connection before it.
    pub(crate) fn poll_established(&self, cx: &Context<'_>) -> Poll<Result<Instant, Error>> {
        self.locked(|state, _| {
            let Some(conn) = state.conn(self.key) else {
                return Poll::Ready(Err(CLOSED));
            };
            if let Some(at) = conn.established {
                return Poll::Ready(Ok(at));
            }
            if let Some(end) = conn.end {
                return Poll::Ready(Err(ended(end)));
            }
            conn.watchers.add(cx.waker());
            Poll::Pending
        })
    }

    /// Waits until the handshake completes. Then no byte that the connection received is the replay
    /// of an attacker.
    ///
    /// Refuses with the error of a connection that ended before.
    pub async fn established(&self) -> Result<(), Error> {
        poll_fn(|cx| self.poll_established(cx)).await.map(drop)
    }

    fn poll_open(&self, cx: &Context<'_>, direction: Direction, start: Start) -> Poll<Result<StreamId, Error>> {
        let halves = if direction == Direction::Bidirectional { 2 } else { 1 };
        self.locked(|state, wakes| {
            state.poll(self.key, wakes, |conn, connection, _| {
                let opened = match start {
                    Start::Early => connection.open_early(direction),
                    Start::Answered if connection.peer_parameters().is_none() => {
                        conn.watchers.add(cx.waker());
                        return Poll::Pending;
                    }
                    Start::Answered => connection.open(direction),
                };
                match opened {
                    Ok(Some(id)) => {
                        if let Err(error) = conn.opened(id, halves) {
                            // The stream has no state here: it ends at once.
                            let _reset = connection.reset(id, DROP_CODE);
                            let _stopped = connection.stop(id, DROP_CODE);
                            let _closed = connection.close_stream(id);
                            return Poll::Ready(Err(error));
                        }
                        conn.holders += usize::from(halves);
                        conn.dirty = true;
                        Poll::Ready(Ok(id))
                    }
                    Ok(None) => {
                        conn.opening[direction as usize].add(cx.waker());
                        Poll::Pending
                    }
                    Err(error) => Poll::Ready(Err(error)),
                }
            })
        })
    }

    fn poll_accept(&self, cx: &Context<'_>, direction: Direction) -> Poll<Result<StreamId, Error>> {
        let halves = if direction == Direction::Bidirectional { 2 } else { 1 };
        self.locked(|state, _| {
            let Some(conn) = state.conn(self.key) else {
                return Poll::Ready(Err(CLOSED));
            };
            let waiting = conn
                .streams
                .iter_mut()
                .find(|stream| stream.unaccepted && stream.id.direction() == direction);
            if let Some(stream) = waiting {
                stream.unaccepted = false;
                stream.halves = halves;
                let id = stream.id;
                conn.holders += usize::from(halves);
                return Poll::Ready(Ok(id));
            }
            if let Some(end) = conn.end {
                return Poll::Ready(Err(ended(end)));
            }
            conn.accepting[direction as usize].add(cx.waker());
            Poll::Pending
        })
    }

    /// Opens a bidirectional stream, whose bytes are never early data. Waits while the stream limit
    /// of the peer allows no new one, and on a client until the handshake completes.
    ///
    /// Refuses with [`Kind::Overload`] when the budget cannot pay for the stream, and with the
    /// error of a connection that ended.
    pub async fn open_bi(&self) -> Result<(SendStream<S>, RecvStream<S>), Error> {
        let id = poll_fn(|cx| self.poll_open(cx, Direction::Bidirectional, Start::Answered)).await?;
        Ok((self.send_half(id), self.recv_half(id)))
    }

    /// Opens a unidirectional stream, as [`open_bi`](Self::open_bi) does.
    pub async fn open_uni(&self) -> Result<SendStream<S>, Error> {
        let id = poll_fn(|cx| self.poll_open(cx, Direction::Unidirectional, Start::Answered)).await?;
        Ok(self.send_half(id))
    }

    /// Opens a bidirectional stream, as [`quic::Connection::open_early`] does: what a client writes
    /// before the handshake completes is early data, and **an attacker can replay it**. Waits until
    /// the handshake completes when the connection can send no early data, and while the stream
    /// limit of the peer allows no new stream.
    ///
    /// Refuses as [`open_bi`](Self::open_bi) does.
    pub async fn open_early_bi(&self) -> Result<(SendStream<S>, RecvStream<S>), Error> {
        let id = poll_fn(|cx| self.poll_open(cx, Direction::Bidirectional, Start::Early)).await?;
        Ok((self.send_half(id), self.recv_half(id)))
    }

    /// Opens a unidirectional stream, as [`open_early_bi`](Self::open_early_bi) does.
    pub async fn open_early_uni(&self) -> Result<SendStream<S>, Error> {
        let id = poll_fn(|cx| self.poll_open(cx, Direction::Unidirectional, Start::Early)).await?;
        Ok(self.send_half(id))
    }

    /// Waits for the next bidirectional stream that the peer opened, in the order of their IDs.
    ///
    /// Refuses with the error of a connection that ended.
    pub async fn accept_bi(&self) -> Result<(SendStream<S>, RecvStream<S>), Error> {
        let id = poll_fn(|cx| self.poll_accept(cx, Direction::Bidirectional)).await?;
        Ok((self.send_half(id), self.recv_half(id)))
    }

    /// Waits for the next unidirectional stream that the peer opened, as
    /// [`accept_bi`](Self::accept_bi) does.
    pub async fn accept_uni(&self) -> Result<RecvStream<S>, Error> {
        let id = poll_fn(|cx| self.poll_accept(cx, Direction::Unidirectional)).await?;
        Ok(self.recv_half(id))
    }

    fn send_half(&self, id: StreamId) -> SendStream<S> {
        SendStream {
            shared: self.shared.clone(),
            key: self.key,
            id,
        }
    }

    fn recv_half(&self, id: StreamId) -> RecvStream<S> {
        RecvStream {
            shared: self.shared.clone(),
            key: self.key,
            id,
            end: None,
        }
    }

    /// Sends `data` as one unreliable datagram (RFC 9221), as
    /// [`quic::Connection::send_unreliable`] does: it goes out one time, and no loss sends it
    /// again. Refuses as that call does.
    pub fn send_datagram(&self, data: &Lease) -> Result<(), Error> {
        self.call(|conn, connection| {
            connection.send_unreliable(data.clone())?;
            conn.dirty = true;
            Ok(())
        })
    }

    /// The largest unreliable datagram that the connection can send now, or `None` when the peer
    /// takes none.
    pub fn datagram_room(&self) -> Result<Option<usize>, Error> {
        self.call(|_, connection| Ok(connection.unreliable_room()))
    }

    /// Waits for the next unreliable datagram of the peer. The connection keeps at most 64 of
    /// them, and at most [`quic::Limits::unreliable_bytes_max`] bytes: the oldest one drops first.
    ///
    /// Refuses with the error of a connection that ended, after the datagrams that arrived before.
    pub async fn read_datagram(&self) -> Result<Lease, Error> {
        poll_fn(|cx| {
            self.locked(|state, wakes| {
                state.poll_arrived(self.key, wakes, |conn, _, _| {
                    if let Some((data, _)) = conn.datagrams.pop_front() {
                        conn.datagram_bytes -= data.initialized();
                        return Poll::Ready(Ok(data));
                    }
                    conn.reading.add(cx.waker());
                    Poll::Pending
                })
            })
        })
        .await
    }

    /// Closes the connection with the code `code` of the application, as
    /// [`quic::Connection::close`] does. Each stream of the connection ends. A read still gives what
    /// arrived before, and each other call of the connection refuses.
    pub fn close(&self, code: u64) -> Result<(), Error> {
        let now = S::now();
        self.call(|conn, connection| {
            connection.close(code, now)?;
            conn.dirty = true;
            Ok(())
        })
    }

    /// Waits until the connection ends, and gives its outcome: `Ok` for a close of either end
    /// with no error, else the error. [`peer_close`](Self::peer_close) gives the code of a close
    /// of the peer.
    pub async fn closed(&self) -> Result<(), Error> {
        poll_fn(|cx| {
            self.locked(|state, _| {
                let Some(conn) = state.conn(self.key) else {
                    return Poll::Ready(Err(CLOSED));
                };
                if let Some(end) = conn.end {
                    return Poll::Ready(end);
                }
                conn.watchers.add(cx.waker());
                Poll::Pending
            })
        })
        .await
    }

    /// How the peer closed the connection, or `None` when it did not.
    pub fn peer_close(&self) -> Option<PeerClose> {
        self.locked(|state, _| state.conn(self.key)?.peer_close)
    }

    /// The statistics of the connection: from the core connection, or of its terminal outcome.
    fn statistics(&self) -> Result<(Traffic, RecoveryStats), Error> {
        self.locked(|state, wakes| {
            if let Some(last) = state.conn(self.key).and_then(|conn| conn.last) {
                return Ok(last);
            }
            state.call(self.key, wakes, |_, connection, _| {
                Ok((connection.traffic(), connection.recovery()))
            })
        })
    }

    /// The delivery state of the current path: round-trip time, congestion window, bytes in
    /// flight, losses, and ECN counts. After the end of the connection, the state at its end.
    pub fn recovery(&self) -> Result<RecoveryStats, Error> {
        self.statistics().map(|(_, recovery)| recovery)
    }

    /// The datagrams that the connection sent and received since its start. After the end of
    /// the connection, the counts at its end.
    pub fn traffic(&self) -> Result<Traffic, Error> {
        self.statistics().map(|(traffic, _)| traffic)
    }

    /// The path of the connection.
    pub fn path(&self) -> Result<Path, Error> {
        self.call(|_, connection| Ok(connection.path()))
    }

    /// Sends a PING each time the connection had no activity for `interval`, as
    /// [`quic::Connection::keep_alive`] does, so the idle timeout does not end it. `None` stops
    /// the PINGs.
    pub fn keep_alive(&self, interval: Option<Duration>) -> Result<(), Error> {
        self.call(|conn, connection| {
            connection.keep_alive(interval)?;
            conn.dirty = true;
            Ok(())
        })
    }

    /// Moves a client connection to the local address `local` of the socket of its endpoint, as
    /// [`quic::Connection::migrate`] does: on a socket of a wildcard address, `local` can be
    /// another address of the host. Gives false when the server gave no spare connection ID:
    /// [`spare_id`](Self::spare_id) tells when one arrives.
    ///
    /// Refuses with [`Kind::Misuse`] for an address that is not of the socket, and as `migrate`
    /// does.
    pub fn migrate(&self, local: SocketAddr) -> Result<bool, Error> {
        let now = S::now();
        self.locked(|state, wakes| {
            if !state.serves(local) {
                return Err(PATH);
            }
            state.call(self.key, wakes, |conn, connection, _| {
                let path = Path {
                    local,
                    peer: connection.path().peer,
                };
                let moved = connection.migrate(path, now)?;
                conn.dirty = true;
                Ok(moved)
            })
        })
    }

    /// Waits until the client has a spare connection ID of its server, which a move needs: after
    /// [`migrate`](Self::migrate) gave false, or after [`Endpoint::rebind`] refused. Gives at
    /// once when it has one.
    ///
    /// Refuses with the error of a connection that ended.
    pub async fn spare_id(&self) -> Result<(), Error> {
        poll_fn(|cx| {
            self.locked(|state, wakes| {
                state.poll(self.key, wakes, |conn, connection, _| {
                    if connection.has_spare() {
                        return Poll::Ready(Ok(()));
                    }
                    conn.sparing.add(cx.waker());
                    Poll::Pending
                })
            })
        })
        .await
    }

    /// Passes the [TLS report](Negotiated) to `read`, or `None` before the handshake completes.
    /// Returns the result of `read`. The callback has exclusive access to the endpoint state.
    /// Do not call the endpoint or its connections from the callback.
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> Result<T, Error> {
        self.call(|_, connection| Ok(read(connection.negotiated())))
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context`, as
    /// [`quic::Connection::export`] does.
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        let exported = self.call(|_, connection| Ok(connection.export(label, context, output)));
        exported.unwrap_or(Err(ExportError::Closed))
    }
}

/// The send direction of one stream. It holds its connection.
///
/// A send direction that drops before [`finish`](Self::finish) or [`reset`](Self::reset) resets
/// with the code 0, so the peer cannot read a cut as the end.
pub struct SendStream<S: Socket> {
    shared: S::Shared<State<S>>,
    key: Key,
    id: StreamId,
}

impl<S: Socket> core::fmt::Debug for SendStream<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SendStream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<S: Socket> SendStream<S> {
    /// The ID of the stream.
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// One poll of a send, with the end of the stream when `end`. When the stream can take a
    /// region, `region` gives it, charged to `budget` and at most `max` bytes, the send limit of
    /// the connection. It waits while the stream holds 4 regions that did not go out, and while
    /// the send limit has no room.
    fn poll_send(
        &self,
        cx: &Context<'_>,
        end: bool,
        region: impl FnOnce(&Budget, usize) -> Result<Lease, Error>,
    ) -> Poll<Result<(), Error>> {
        let id = self.id;
        locked::<S, _>(&self.shared, |state, wakes| {
            state.poll(self.key, wakes, |conn, connection, _| {
                let Ok(at) = conn.at(id) else {
                    return Poll::Ready(Err(SENT_END));
                };
                if let Some(end) = conn.end {
                    return Poll::Ready(Err(ended(end)));
                }
                let Conn {
                    streams, budget, dirty, ..
                } = conn;
                let stream = &mut streams[at];
                match stream.sending {
                    Some(Sending::Open) => {}
                    // A second finish changes nothing.
                    Some(Sending::Finished) if end => return Poll::Ready(Ok(())),
                    Some(Sending::Stopped(_)) => return Poll::Ready(Err(STOPPED)),
                    Some(Sending::Finished | Sending::Reset) | None => return Poll::Ready(Err(SENT_END)),
                }
                if stream.queued >= STREAM_REGIONS_MAX {
                    stream.writer.add(cx.waker());
                    return Poll::Pending;
                }
                let max = usize::try_from(connection.local_limits().send_bytes_max).unwrap_or(usize::MAX);
                let sent = region(budget, max).and_then(|region| connection.send(id, region, end));
                match sent {
                    Ok(()) => {
                        stream.queued += 1;
                        if end {
                            stream.sending = Some(Sending::Finished);
                        }
                        *dirty = true;
                        Poll::Ready(Ok(()))
                    }
                    // An acknowledgement frees room of the send limit.
                    Err(error) if error.kind() == Kind::Overload => {
                        stream.writer.add(cx.waker());
                        Poll::Pending
                    }
                    Err(error) => Poll::Ready(Err(error)),
                }
            })
        })
    }

    /// Sends `data`, with no copy: the connection keeps a view of it until the peer acknowledged
    /// its bytes. Waits while the stream holds 4 regions that did not go out, and while the send
    /// limit of the connection has no room.
    ///
    /// Refuses with [`Kind::Cancelled`] after the peer stopped the stream:
    /// [`stopped`](Self::stopped) gives its code. Refuses with [`Kind::Misuse`] after
    /// [`finish`](Self::finish) or [`reset`](Self::reset), and for a region larger than
    /// [`quic::Limits::send_bytes_max`], and with the error of a connection that ended.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let len = data.initialized();
        if len == 0 {
            return Ok(());
        }
        poll_fn(|cx| self.poll_send(cx, false, |_, max| (len <= max).then(|| data.clone()).ok_or(TOO_LARGE))).await
    }

    /// Ends the stream after the bytes before it: the peer reads a complete stream. A second
    /// finish changes nothing. Refuses as [`write`](Self::write) does.
    pub async fn finish(&mut self) -> Result<(), Error> {
        poll_fn(|cx| self.poll_finish(cx)).await
    }

    /// Copies the first bytes of `data` into a region charged to the budget of the connection,
    /// at most 64 KiB, and sends them. Gives how many it copied. This is the write of the write
    /// traits of a runtime, which lend the bytes only for the call: [`write`](Self::write) sends
    /// a region with no copy.
    ///
    /// Refuses as `write` does, and with [`Kind::Overload`] when the budget cannot pay for the
    /// copy.
    pub fn poll_write(&mut self, cx: &Context<'_>, data: &[u8]) -> Poll<Result<usize, Error>> {
        let mut len = data.len().min(WRITE_BYTES_MAX);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        let sent = self.poll_send(cx, false, |budget, max| {
            len = len.min(max);
            copied(&data[..len], budget).ok_or(COPY)
        });
        sent.map_ok(|()| len)
    }

    /// One poll of [`finish`](Self::finish), for the write traits of a runtime.
    pub fn poll_finish(&mut self, cx: &Context<'_>) -> Poll<Result<(), Error>> {
        self.poll_send(cx, true, |_, _| Ok(Lease::from(&b""[..])))
    }

    /// Ends the stream early with the code `code` of the application protocol: the regions that
    /// wait drop, and the peer reads a reset, never a complete stream.
    ///
    /// Refuses as [`quic::Connection::reset`] does, and with the error of a connection that
    /// ended.
    pub fn reset(&mut self, code: u64) -> Result<(), Error> {
        let id = self.id;
        locked::<S, _>(&self.shared, |state, wakes| {
            state.call(self.key, wakes, |conn, connection, _| conn.reset(id, code, connection))
        })
    }

    /// Gives the stream the send priority `priority`.
    pub fn set_priority(&mut self, priority: Priority) -> Result<(), Error> {
        let id = self.id;
        locked::<S, _>(&self.shared, |state, wakes| {
            state.call(self.key, wakes, |_, connection, _| {
                connection.set_priority(id, priority)
            })
        })
    }

    /// The code of the STOP_SENDING of the peer, or `None` when the peer did not stop the stream.
    pub fn stopped(&self) -> Option<u64> {
        locked::<S, _>(&self.shared, |state, _| {
            match state.conn(self.key)?.stream(self.id)?.sending {
                Some(Sending::Stopped(code)) => Some(code),
                _ => None,
            }
        })
    }
}

impl<S: Socket> Drop for SendStream<S> {
    fn drop(&mut self) {
        let (key, id) = (self.key, self.id);
        locked::<S, _>(&self.shared, |state, wakes| state.drop_half(key, id, Half::Send, wakes));
    }
}

/// The receive direction of one stream. It holds its connection.
///
/// A receive direction that drops before its end stops the stream with the code 0.
pub struct RecvStream<S: Socket> {
    shared: S::Shared<State<S>>,
    key: Key,
    id: StreamId,
    /// The outcome of the stream, after a read gave it.
    end: Option<Outcome>,
}

impl<S: Socket> core::fmt::Debug for RecvStream<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecvStream")
            .field("id", &self.id)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl<S: Socket> RecvStream<S> {
    /// The ID of the stream.
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// Gives the next bytes of the stream as a view of their received region, or its end with its
    /// outcome: [`Outcome::Complete`] after the end of the peer, [`Outcome::Reset`] with the code
    /// of a reset of the peer, or of the end of the connection with no code.
    pub async fn next(&mut self) -> Result<Part, Error> {
        poll_fn(|cx| poll_read::<S, _>(&self.shared, self.key, self.id, cx, |inflow| inflow.consumer().next())).await
    }

    /// Copies the next bytes of the stream into the free capacity of `region`, or gives its
    /// outcome after its last byte, as [`next`](Self::next) says. It waits until a byte arrives,
    /// so it never gives [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read, Error> {
        let (shared, key, id) = (&self.shared, self.key, self.id);
        let read = poll_fn(|cx| {
            poll_read::<S, _>(shared, key, id, cx, |inflow| {
                inflow.consumer().read_into(region).ended()
            })
        });
        let read = read.await?;
        if let Read::Done(outcome) = &read {
            self.end = Some(outcome.clone());
        }
        Ok(read)
    }

    /// Collects the stream into `region`, whose free capacity bounds it. It waits until the
    /// stream ends or no longer fits, so it never gives [`Collect::More`].
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        let (shared, key, id) = (&self.shared, self.key, self.id);
        poll_fn(|cx| poll_read::<S, _>(shared, key, id, cx, |inflow| inflow.consumer().collect(region).ended())).await
    }

    /// Copies the next bytes of the stream into `out`. Gives how many it copied, or 0 after the
    /// last byte: then [`outcome`](Self::outcome) gives the outcome. This is the read of the read
    /// traits of a runtime.
    pub fn poll_read(&mut self, cx: &Context<'_>, out: &mut [u8]) -> Poll<Result<usize, Error>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut ended = None;
        let read = poll_read::<S, _>(&self.shared, self.key, self.id, cx, |inflow| {
            let copy = |bytes: &[u8]| {
                let len = bytes.len().min(out.len());
                out[..len].copy_from_slice(&bytes[..len]);
                len
            };
            match inflow.consumer().read_with(copy) {
                Read::Bytes(count) => Some(count),
                Read::Done(outcome) => {
                    ended = Some(outcome);
                    Some(0)
                }
                Read::Full | Read::Wait => None,
            }
        });
        if ended.is_some() {
            self.end = ended;
        }
        read
    }

    /// Whether early data can be in the bytes that arrived so far. An attacker can replay early data
    /// until the handshake completes. So ask after the read of a request, and before an action that
    /// must not run two times, wait for [`Connection::established`].
    pub fn is_early(&self) -> bool {
        locked::<S, _>(&self.shared, |state, _| {
            let stream = state.conn(self.key).and_then(|conn| conn.stream(self.id));
            stream.is_none_or(|stream| stream.early)
        })
    }

    /// The outcome of the stream, after a read gave its end.
    pub const fn outcome(&self) -> Option<&Outcome> {
        self.end.as_ref()
    }

    /// Ends the receive direction early with the code `code` of the application protocol: the
    /// bytes that wait drop, and the peer gets a STOP_SENDING.
    ///
    /// Refuses as [`quic::Connection::stop`] does, and with the error of a connection that
    /// ended.
    pub fn stop(&mut self, code: u64) -> Result<(), Error> {
        let id = self.id;
        locked::<S, _>(&self.shared, |state, wakes| {
            state.call(self.key, wakes, |conn, connection, _| conn.stop(id, code, connection))
        })
    }
}

impl<S: Socket> Drop for RecvStream<S> {
    fn drop(&mut self) {
        let (key, id) = (self.key, self.id);
        locked::<S, _>(&self.shared, |state, wakes| state.drop_half(key, id, Half::Recv, wakes));
    }
}

/// One poll of a read that `read` makes from the received bytes of stream `id` of the connection
/// of `key`. Each read gives the credit of the bytes that it took back to the peer, and gives the
/// consumer the next part or the outcome that waits. Then a read that gave no value reads again.
fn poll_read<S: Socket, R>(
    shared: &S::Shared<State<S>>,
    key: Key,
    id: StreamId,
    cx: &Context<'_>,
    mut read: impl FnMut(&mut Inflow) -> Option<R>,
) -> Poll<Result<R, Error>> {
    locked::<S, _>(shared, |state, wakes| {
        state.poll_arrived(key, wakes, |conn, mut connection, _| {
            let Ok(at) = conn.at(id) else {
                return Poll::Ready(Err(Error::new(Kind::Misuse, "the QUIC stream ended")));
            };
            // Each read that gives no value takes a part or the outcome, so a few suffice.
            for _ in 0..4 {
                let Some(inflow) = &mut conn.streams[at].inflow else {
                    return Poll::Ready(Err(Error::new(Kind::Misuse, "the QUIC stream only sends")));
                };
                let value = read(inflow);
                conn.credit(at, connection.as_deref_mut());
                if let Some(value) = value {
                    return Poll::Ready(Ok(value));
                }
                if conn.streams[at].inflow.as_ref().is_none_or(Inflow::waits) {
                    conn.streams[at].reader.add(cx.waker());
                    return Poll::Pending;
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    })
}

/// A half of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Half {
    Send,
    Recv,
}

impl<S: Socket> State<S> {
    /// The application dropped a half of stream `id` of the connection of `key`. A direction that
    /// did not end resets or stops with [`DROP_CODE`]. After the last half, the stream closes.
    fn drop_half(&mut self, key: Key, id: StreamId, half: Half, wakes: &mut Wakes) {
        let last = self.conn(key).and_then(|conn| conn.stream(id)).is_some_and(|stream| {
            stream.halves = stream.halves.saturating_sub(1);
            stream.done()
        });
        self.with(key, |conn, connection| {
            let Some(stream) = conn.stream(id) else {
                return;
            };
            let _ended = match half {
                Half::Send if stream.sending == Some(Sending::Open) => conn.reset(id, DROP_CODE, connection),
                Half::Recv if stream.inflow.as_ref().is_some_and(|inflow| !inflow.ended()) => {
                    conn.stop(id, DROP_CODE, connection)
                }
                Half::Send | Half::Recv => Ok(()),
            };
            if last {
                let _closed = connection.close_stream(id);
            }
            conn.dirty = true;
        });
        // The state of the stream goes also after the core connection left.
        if last
            && let Some(conn) = self.conn(key)
            && let Ok(at) = conn.at(id)
        {
            conn.streams.remove(at);
            // The table gives the memory of a burst of streams back.
            if conn.streams.len() < conn.streams.capacity() / 8 {
                rest(&mut conn.streams);
            }
        }
        self.let_go(key, wakes);
    }
}
