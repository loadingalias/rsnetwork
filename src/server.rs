//! The server: take requests on streams, read their bodies, send their responses, and know when
//! the transport accepted each response.
//!
//! [`Http`] is one server connection over TCP or TLS, with no I/O, for HTTP/1.1 and HTTP/2, and
//! `Http3` has the same calls on one QUIC connection, with the `tls` feature. Over
//! TLS, ALPN selects the version: `h2`, or `http/1.1` and no protocol. Over TCP,
//! [`Limits::cleartext`] selects it. A binding, or the application in a
//! [caller-driven host](crate::host), moves the bytes of the transport with the same calls as a
//! [`Connection`]: [`received`](Http::received) or [`receive`](Http::receive),
//! [`output`](Http::output) and [`ack`](Http::ack), and [`wait`](Http::wait) to know when to call
//! again. The calls of the exchange are the handler interface, and they are the same for each
//! version:
//!
//! 1. [`request`](Http::request) gives the next request head and its [`Stream`]. It also drives
//!    the connection, so call it again each time that [`wait`](Http::wait) says.
//! 2. [`read_into`](Http::read_into), [`next`](Http::next), and [`collect`](Http::collect) read
//!    the request body of a stream.
//! 3. [`respond`](Http::respond) sends the response head, [`write`](Http::write) sends its body,
//!    and [`finish`](Http::finish) ends it. Then the response is finished.
//! 4. [`delivery`](Http::delivery) tells how much of the response the transport accepted.
//! 5. [`close`](Http::close) ends the handler of the stream. Until then, the stream keeps its
//!    place.
//! 6. [`shutdown`](Http::shutdown) closes the connection. [`release`](Http::release) gives its
//!    end when it can drop.
//!
//! - **Streams.** HTTP/2 carries many streams at a time: at most
//!   `SETTINGS_MAX_CONCURRENT_STREAMS`, open or not closed by their handler. HTTP/1.1 carries one:
//!   the next request comes after the handler closed the stream before it and the transport
//!   accepted its response.
//! - **Handler and delivery.** A finished response is not a delivered one. [`Delivery`] names
//!   one event: the transport accepted the bytes. It counts the body bytes, exactly over TCP and
//!   in whole records over TLS. A peer that resets the stream or the connection after the handler
//!   finished makes the delivery [`Delivery::Partial`], with `finished` true.
//! - **Cancel.** [`cancel`](Http::cancel) ends one exchange. On HTTP/2, it resets its stream, and
//!   the connection goes on. On HTTP/1.1, the connection closes, because only the close can end
//!   a response before its end.
//! - **Close.** A close has four steps, and each is its own event. [`shutdown`](Http::shutdown)
//!   refuses new work, and tells the client which requests the server did not process: on
//!   HTTP/1.1 with `connection: close` or `503`, and on HTTP/2 with GOAWAY and `REFUSED_STREAM`.
//!   The streams in flight drain until the deadline. Then the protocol closes: over TLS with
//!   `close_notify`, and then the TCP half-close. The terminal release follows.
//! - **Linger.** After the last output, [`wait`](Http::wait) gives [`Wait::Linger`]: half-close
//!   the transport, and give the bytes that still arrive. The server discards them, up to
//!   [`Linger::bytes`] and [`Linger::time`]. A client that sends a body that the server did not
//!   read then gets no reset before it read the response.
//! - **Report.** [`Closed`] keeps the first failure of the connection. A failure of the drain or
//!   of the close comes after it, as [`Closed::cleanup`], and never replaces it.

mod http1;
mod http2;
#[cfg(feature = "tls")]
mod http3;

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll};
use core::time::Duration;
use std::io::Write as _;
use std::sync::Arc;

use rstypes::buffer::{Backing, Buffer as _, BufferMut, Lease, Pool, WriteLoan};
use rstypes::capacity::Budget;
use rstypes::time::{ClockDomain, Deadline, Instant};

use crate::body::{Collect, Part, Read};
use crate::drive::{
    AckError, ActionId, Blocked, CapacityWait, Endpoint, Error, Inbound, Kind, NOT_OPEN, Outbound, Output, Outstanding,
    Received, Turn, TurnLimits, misuse, queued,
};
use crate::h1::{self, BodyLimits, ServerEvent};
use crate::h2::{self, Message, Role};
use crate::host::{Connection, Engine, Io, Pools, Wait};
use crate::link::{Link, after, earliest, queues};
use crate::message::{RequestHead, Stream};
use crate::priority::Priority;
#[cfg(feature = "tls")]
use crate::tls::{self, Negotiated, ServerConfig, Tls};
use crate::value::{Field, MethodKind, Status};
use crate::watch::{Waits, Watch};

use http1::H1;
use http2::{Exchange, H2};
#[cfg(feature = "tls")]
pub use http3::Http3;

/// The default of [`Http::output_timeout`]: 60 seconds, as the `send_timeout` of nginx.
pub const OUTPUT_TIMEOUT: Duration = Duration::from_secs(60);

/// The end of an output that the client does not take.
const STALLED: Error = Error::new(
    Kind::Deadline,
    "the client took no byte of the output within the output timeout",
);

const CANCELLED: Error = Error::new(Kind::Cancelled, "the application cancelled the response");

/// The `100 Continue` of a request that waits for it before it sends its body (RFC 9110, section
/// 10.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// The request waits for no `100`, or it has its `100` or its final head.
    None,
    /// The request waits, and the application has not accepted its body.
    Waits,
    /// The application accepted the body: the `100` goes at the next drive with room.
    Owed,
}

/// Where the body of a response ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyEnd {
    /// At its declared length: [`Http::respond`].
    Length,
    /// At its finish: [`Http::respond_streaming`].
    Finish,
}

/// The limits of a server connection, which the caller sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The HTTP/1.1 request head. Its `head_bytes` is also the size of the region of each HTTP/1.1
    /// response head and trailer section.
    pub head: h1::Limits,
    /// The HTTP/2 connection: its settings, its header blocks, and its windows.
    pub h2: h2::Limits,
    /// The request body, in each version, and its HTTP/1.1 drain, extensions, and trailers.
    pub body: BodyLimits,
    /// The work of one drive.
    pub turn: TurnLimits,
    /// The regions that each queue of the connection holds.
    pub queue: NonZeroUsize,
    /// The most time to wait for a request head, as [`h1::Server::head_timeout`] sets it, for
    /// example [`h1::HEAD_TIMEOUT`]. On HTTP/2, the most time with no stream, after which the
    /// server closes the connection with GOAWAY. Over TLS, it also bounds the handshake, from the
    /// first call of [`Http::request`]. `None` turns each of them off.
    pub head_timeout: Option<Duration>,
    /// The linger after the last output.
    pub linger: Linger,
    /// The version of a connection over TCP, with no TLS.
    pub cleartext: Cleartext,
}

impl Limits {
    /// The limits of a server, as the server of hyper 1.13 has them. Provisional until a measurement qualifies it.
    ///
    /// - A head of 16 KiB in each version: the HTTP/1.1 head, the HTTP/2 header list, and the
    ///   HTTP/3 field section of `bind::quic::http3::Settings::SERVER`. At most 100 fields.
    /// - HTTP/2: 200 streams, a window of 1 MiB for each stream and for the connection, frames of
    ///   16 KiB, an HPACK table of 4,096 bytes, a header block work of twice the header list, and
    ///   extended CONNECT.
    /// - [`BodyLimits::DEFAULT`], [`TurnLimits::DEFAULT`], and queues of 16 regions.
    /// - The head timeout [`h1::HEAD_TIMEOUT`]. A linger of at most 30 seconds, as the
    ///   `lingering_time` of nginx, and of at most 256 KiB, the drain of [`BodyLimits::DEFAULT`].
    /// - HTTP/1.1 over TCP with no TLS.
    pub const DEFAULT: Self = Self {
        head: h1::Limits {
            head_bytes: 16 * 1024,
            fields: 100,
            name_bytes: 256,
            value_bytes: 16 * 1024,
        },
        h2: h2::Limits {
            settings: h2::Settings {
                header_table_size: 4096,
                max_concurrent_streams: 200,
                initial_window_size: 1 << 20,
                max_frame_size: 16 * 1024,
                max_header_list_size: 16 * 1024,
                enable_connect_protocol: true,
            },
            work: 32 * 1024,
            encoder_table_bytes: 4096,
            connection_window: 1 << 20,
        },
        body: BodyLimits::DEFAULT,
        turn: TurnLimits::DEFAULT,
        queue: NonZeroUsize::new(16).expect("not zero"),
        head_timeout: Some(h1::HEAD_TIMEOUT),
        linger: Linger {
            time: Duration::from_secs(30),
            bytes: BodyLimits::DEFAULT.drain_bytes,
        },
        cleartext: Cleartext::Http1,
    };
}

/// The version of a server connection over TCP, which has no ALPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleartext {
    /// HTTP/1.1, which also answers HTTP/1.0 clients.
    Http1,
    /// HTTP/2 with prior knowledge (RFC 9113, section 3.3): each client sends the HTTP/2 preface
    /// first. RFC 9113 has no upgrade from HTTP/1.1.
    Http2,
}

/// The linger of a connection after its last output: the server reads and discards the bytes
/// that still arrive, so that a reset of the peer does not discard a response that the peer has
/// not read yet. A zero time turns it off.
///
/// nginx lingers for at most 30 seconds in total (`lingering_time`), and for at most 5 seconds
/// with no byte (`lingering_timeout`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Linger {
    /// The most time from the start of the linger to its end.
    pub time: Duration,
    /// The most bytes that the linger discards. More bytes end it.
    pub bytes: u64,
}

/// A response head: its status, its fields, and the length of its body.
#[derive(Clone, Copy, Debug)]
pub struct Response<'a> {
    /// The status, for example `Status::OK`. A status of 1xx refuses, but a 101 to an
    /// HTTP/1.1 request that asks to change the protocol.
    pub status: Status,
    /// The fields, in their order. `content-length` and `transfer-encoding` refuse: the length
    /// gives them. On HTTP/1.1, the server adds `connection: close` when the connection closes
    /// after the response. On HTTP/2, a connection-specific field refuses (RFC 9113, section
    /// 8.2.2).
    pub fields: &'a [Field<'a>],
    /// The length of the body: `Some(0)` for no body, `Some(n)`, or `None` when the length is
    /// not known. On HTTP/1.1, an unknown length goes in chunks, and to an HTTP/1.0 client until
    /// the close. On HTTP/2, the stream ends the body. A response that changes the protocol has
    /// `None`.
    pub length: Option<u64>,
}

impl Response<'_> {
    /// Whether the response to a request with `method` changes the protocol. The bytes of the new
    /// protocol have no length, so refuses one.
    fn switches(&self, method: MethodKind) -> Result<bool, Error> {
        let switches = method.switches(self.status);
        if switches && self.length.is_some() {
            return Err(misuse("a response that changes the protocol has the length `None`"));
        }
        Ok(switches)
    }

    /// Whether the response to a request with `method` has no body, whatever its length says.
    pub(crate) fn bodiless(&self, method: MethodKind) -> bool {
        method == MethodKind::Head || (matches!(self.status.code(), 204 | 304) && !method.switches(self.status))
    }
}

/// How much of a response the transport accepted. `accepted` counts body bytes: exactly over
/// TCP, and in whole records over TLS. "Accepted" is the event of the transport, for example a
/// socket that took the bytes, not a proof that the peer read them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The transport has not accepted each byte of the response yet.
    Sending {
        /// The application finished the response.
        finished: bool,
        /// The body bytes that the transport accepted.
        accepted: u64,
    },
    /// The application finished the response, and the transport accepted each of its bytes.
    Complete {
        /// The body bytes, each of which the transport accepted.
        accepted: u64,
    },
    /// The response ended before the transport accepted each of its bytes.
    Partial {
        /// The application finished the response before it ended.
        finished: bool,
        /// The body bytes that the transport accepted.
        accepted: u64,
        /// Why it ended: for example [`Kind::Partial`] after a reset of the transport or of the
        /// stream.
        error: Error,
    },
}

/// An HTTP/3 endpoint of the server, which the server advertises in the `alt-svc` field of each
/// HTTP/1.1 and HTTP/2 response (RFC 7838; RFC 9114, section 3.1.1): `h3=":<port>"; ma=<max_age>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltSvc {
    /// The UDP port of the HTTP/3 endpoint, on the host of the request.
    pub port: u16,
    /// How long a client keeps the advertisement, in whole seconds. RFC 7838 gives 24 hours when
    /// the field has no `ma`.
    pub max_age: Duration,
}

/// The HTTP/3 endpoint that the connections of a server advertise, or none. They share it, so a change
/// reaches the next response of each one.
#[derive(Debug, Default)]
pub struct Advertisement(AtomicU64);

impl Advertisement {
    /// Advertises `alt_svc` from now on, or no endpoint with `None`. Give an endpoint only while it
    /// accepts connections.
    pub fn set(&self, alt_svc: Option<AltSvc>) {
        // The port has the low 16 bits, and port 0 is no endpoint.
        let word = alt_svc.map_or(0, |AltSvc { port, max_age }| {
            max_age.as_secs().min(u64::MAX >> 16) << 16 | u64::from(port)
        });
        self.0.store(word, Ordering::Relaxed);
    }
}

/// The [`Advertisement`] of a connection, and the `alt-svc` value of its last word: only a change
/// writes the value again.
#[derive(Debug)]
struct Advertised {
    shared: Arc<Advertisement>,
    word: u64,
    /// A port of 5 digits and an age of 15 make 31 bytes.
    value: [u8; 32],
    len: usize,
}

impl Advertised {
    /// The `alt-svc` value for a response with `fields`. Gives `None` with no endpoint, and when the
    /// handler gave its own `alt-svc` field.
    fn value(&mut self, fields: &[Field<'_>]) -> Option<&[u8]> {
        let word = self.shared.0.load(Ordering::Relaxed);
        let port = word & u64::from(u16::MAX);
        if port == 0 || fields.iter().any(|field| field.name.eq_ignore_ascii_case(b"alt-svc")) {
            return None;
        }
        if word != self.word {
            let mut free = &mut self.value[..];
            write!(free, "h3=\":{port}\"; ma={}", word >> 16).expect("the longest value has 31 bytes");
            let free = free.len();
            (self.word, self.len) = (word, self.value.len() - free);
        }
        Some(&self.value[..self.len])
    }
}

/// The end of a connection, which [`Http::release`] gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    /// The first failure of the connection, or `Ok` when it closed with none.
    pub result: Result<(), Error>,
    /// A failure of the drain or of the close, after the result. It never replaces the result.
    pub cleanup: Option<Error>,
}

/// The engine of a server connection and the exchanges that run on it: the version that ALPN or
/// the limits selected, or none yet, while the TLS handshake runs.
#[derive(Debug)]
#[cfg_attr(
    target_pointer_width = "64",
    expect(
        clippy::large_enum_variant,
        reason = "a connection holds its one engine in place, and a box would add an allocation to each connection"
    )
)]
pub(crate) enum Protocol {
    #[cfg_attr(
        not(feature = "tls"),
        expect(
            dead_code,
            reason = "only a TLS connection selects its version after the construction"
        )
    )]
    Pending,
    H1(h1::Server, H1),
    H2(h2::Connection<Exchange>, H2),
}

impl Protocol {
    /// The engine and the exchanges of the selected version, charged to `budget`.
    fn new(h2: bool, limits: &Limits, outbound: &mut Outbound, budget: &Budget) -> Result<Self, Error> {
        if h2 {
            let connection = h2::Connection::held(Role::Server, limits.h2, limits.turn, outbound, budget)?;
            return Ok(Self::H2(connection, H2::new(limits, budget)?));
        }
        let server = h1::Server::new(limits.head, limits.body, limits.turn, outbound, budget)?;
        let h1 = H1::new(limits.head.head_bytes, budget)?;
        Ok(Self::H1(server.head_timeout(limits.head_timeout), h1))
    }
}

impl Engine for Protocol {
    type Event = ServerEvent;

    /// Before the selection, a drive asks for the next one at once: the server selects the version
    /// between them.
    fn drive(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<ServerEvent>, Turn) {
        match self {
            Self::Pending => (
                None,
                Turn {
                    progress: crate::drive::Progress::Pending,
                    deadline: None,
                },
            ),
            Self::H1(server, h1) => {
                let (event, mut turn) = server.drive(inbound, outbound, now);
                turn.deadline = earliest(turn.deadline, h1.rest(server, now));
                (event, turn)
            }
            Self::H2(connection, h2) => {
                h2.now = now;
                let (refused, turn) = connection.drive_with(inbound, outbound, now, |streams, at, event| {
                    h2.event(streams, at, event).err()
                });
                if let Some(refused) = refused {
                    connection.overload(refused);
                }
                if connection.at_rest() && connection.streams.len() == 0 {
                    h2.rest();
                }
                (None, turn)
            }
        }
    }

    fn timed(&self) -> bool {
        true
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        match self {
            Self::Pending => None,
            Self::H1(server, _) => server.capacity_wait(),
            Self::H2(connection, _) => connection.capacity_wait(),
        }
    }
}

/// The linger after the last output.
#[derive(Clone, Copy, Debug)]
struct Lingering {
    deadline: Deadline,
    /// The bytes that the linger discarded.
    bytes: u64,
}

/// One server connection over TCP or TLS, for HTTP/1.1 and HTTP/2, with no I/O.
///
/// See the [module](self) for the calls and their rules.
#[derive(Debug)]
pub struct Http {
    link: Link<Protocol>,
    clock: ClockDomain,
    limits: Limits,
    #[cfg(any(feature = "tls", feature = "websocket"))]
    budget: Budget,
    /// The deadline of the TLS handshake, from the first call.
    handshake: Option<Deadline>,
    /// The TLS handshake completed, or the connection has no TLS.
    secure: bool,
    shutdown: Option<Deadline>,
    lingering: Option<Lingering>,
    output_timeout: Option<Duration>,
    /// What [`Link::taken`] gave when it last changed, and the time. With no output that waits, the
    /// time is that of the last call.
    taken: (Option<u64>, Option<Instant>),
    /// The transport gives no more bytes.
    input_ended: bool,
    /// The transport failed.
    reset: bool,
    /// The HTTP/3 endpoint that each response advertises.
    advertised: Option<Advertised>,
    failure: Option<Error>,
    cleanup: Option<Error>,
    /// The connection can drop.
    closed: bool,
    watch: Watch,
    /// The wait of the response body of the HTTP/1.1 exchange.
    waits: Waits,
}

impl Http {
    /// Makes a server connection over TCP, for a host whose clock is `clock`, of the version that
    /// [`Limits::cleartext`] selects. Each part of the connection is charged to `budget`. Refuses
    /// with [`Kind::Overload`], and allocates nothing, when the budget cannot pay.
    pub fn plain(limits: Limits, clock: ClockDomain, budget: &Budget) -> Result<Self, Error> {
        let (inbound, mut outbound) = queues(limits.queue, budget)?;
        let h2 = limits.cleartext == Cleartext::Http2;
        let engine = Protocol::new(h2, &limits, &mut outbound, budget)?;
        let connection = Connection::new(engine, inbound, outbound, Some(clock))?;
        Ok(Self::new(Link::Plain(connection), (clock, limits, budget)))
    }

    /// Makes a server connection over TLS, with `config`. ALPN selects the version: `h2` for
    /// HTTP/2, and `http/1.1` or no protocol for HTTP/1.1. A client that selects another protocol
    /// ends the connection with [`Kind::Unsupported`]. List `h2` in the protocols of `config` to
    /// serve HTTP/2.
    ///
    /// Refuses as [`Tls::server`] does, and with [`Kind::Overload`] when `budget` cannot pay.
    #[cfg(feature = "tls")]
    pub fn tls(
        config: &ServerConfig,
        (limits, tls): (Limits, tls::Limits),
        clock: ClockDomain,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let (inbound, outbound) = queues(limits.queue, budget)?;
        let tls = Tls::server(config, Protocol::Pending, (inbound, outbound), tls, budget)?;
        let (inbound, outbound) = queues(limits.queue, budget)?;
        let connection = Connection::new(tls, inbound, outbound, Some(clock))?;
        Ok(Self::new(Link::Tls(connection), (clock, limits, budget)))
    }

    fn new(link: Link<Protocol>, (clock, limits, budget): (ClockDomain, Limits, &Budget)) -> Self {
        #[cfg(not(any(feature = "tls", feature = "websocket")))]
        let _ = budget;
        // A connection with no TLS has no handshake.
        let secure = match link {
            Link::Plain(_) => true,
            #[cfg(feature = "tls")]
            Link::Tls(_) => false,
        };
        Self {
            link,
            clock,
            limits,
            #[cfg(any(feature = "tls", feature = "websocket"))]
            budget: budget.clone(),
            handshake: None,
            secure,
            shutdown: None,
            lingering: None,
            output_timeout: Some(OUTPUT_TIMEOUT),
            taken: (None, None),
            input_ended: false,
            reset: false,
            advertised: None,
            failure: None,
            cleanup: None,
            closed: false,
            watch: Watch::new(),
            waits: Waits::new(),
        }
    }

    /// The budget that the connection charges.
    #[cfg(feature = "websocket")]
    pub(crate) fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Gives the next request head and its stream at `now`, or `None` when none is ready: wait as
    /// [`wait`](Self::wait) says, and call again. It drives the connection, also while it closes.
    /// On HTTP/2, it never gives a request that the client reset before this call took it.
    ///
    /// On HTTP/1.1, a request comes after the handler closed the stream before it and the
    /// transport accepted each byte of its response, so [`delivery`](Self::delivery) always
    /// names one response. Refuses with [`Kind::Misuse`] when the time is not on the clock of the
    /// server.
    pub fn request(&mut self, now: Instant) -> Result<Option<(Stream, RequestHead)>, Error> {
        self.check(now)?;
        self.tick(now);
        while !self.closed {
            let next = match self.link.engine_ref() {
                Protocol::Pending => None,
                Protocol::H1(..) => self.h1_next(now)?,
                Protocol::H2(..) => self.h2_next(),
            };
            if next.is_some() {
                return Ok(next);
            }
            if !self.pump(now)? && !self.ready() {
                break;
            }
        }
        self.watch.server(&self.link, self.secure, self.closed);
        Ok(None)
    }

    /// Gives the next request of HTTP/2 that a drive took before, with no drive, while the frames of its
    /// response have room. When the frame slot is full, a TLS seal takes its bytes. Over TCP, the next frames
    /// go into a slot of `pools`, or into a region that its budget pays for.
    pub(crate) fn waiting(&mut self, pools: &Pools) -> Option<(Stream, RequestHead)> {
        if self.ended() || !matches!(self.link.engine_ref(), Protocol::H2(_, h2) if h2.ready()) {
            return None;
        }
        if !self.h2_room(|| None) {
            let more = pools.with(|pool| {
                self.link.seal(pool);
                self.h2_room(|| match pool.acquire() {
                    Ok(slot) => Some(slot),
                    Err(_) => pool.acquire_extra(|budget, units| budget.reserve(units).ok()),
                })
            });
            if more != Ok(true) {
                return None;
            }
        }
        self.h2_next()
    }

    /// Copies the next bytes of the request body of `stream` into the free capacity of `region`,
    /// as many as fit, or gives its outcome after its last byte. [`Read::Wait`] means that no byte
    /// arrived: wait as [`wait`](Self::wait) says, and read again. Refuses with [`Kind::Misuse`]
    /// when the stream is not open.
    pub fn read_into<B: BufferMut>(
        &mut self,
        stream: Stream,
        now: Instant,
        region: &mut WriteLoan<B>,
    ) -> Result<Read, Error> {
        self.fill(stream, now)?;
        let read = match self.link.engine().0 {
            Protocol::H2(connection, h2) => h2.read_into(&mut connection.streams, stream, region)?,
            Protocol::H1(_, h1) => h1.body.read_into(region),
            Protocol::Pending => return Err(NOT_OPEN),
        };
        Ok(read)
    }

    /// Gives the next part of the request body of `stream` as a view of its received region, with
    /// no copy, or its end with its outcome, or `None` when no byte arrived: wait as
    /// [`wait`](Self::wait) says, and call again. Refuses as [`read_into`](Self::read_into) does.
    pub fn next(&mut self, stream: Stream, now: Instant) -> Result<Option<Part>, Error> {
        self.fill(stream, now)?;
        match self.link.engine().0 {
            Protocol::H2(connection, h2) => h2.next(&mut connection.streams, stream),
            Protocol::H1(_, h1) => Ok(h1.body.next()),
            Protocol::Pending => Err(NOT_OPEN),
        }
    }

    /// Collects the request body of `stream` into `region`, whose free capacity bounds it. Gives
    /// [`Collect::More`] while bytes are still to come: wait as [`wait`](Self::wait) says, and
    /// collect again. Only [`Collect::Complete`] holds a complete body. Refuses as
    /// [`read_into`](Self::read_into) does.
    pub fn collect<B: BufferMut>(
        &mut self,
        stream: Stream,
        now: Instant,
        region: &mut WriteLoan<B>,
    ) -> Result<Collect, Error> {
        loop {
            // The fill gives the credit of the bytes that the collect before took, so the check
            // of the wait comes after it: else the peer waits for that credit, and this body for
            // the peer.
            self.fill(stream, now)?;
            if self.body_waits(stream) {
                return Ok(Collect::More);
            }
            let collect = match self.link.engine().0 {
                Protocol::H2(connection, h2) => h2.collect(&mut connection.streams, stream, region)?,
                Protocol::H1(_, h1) => h1.body.collect(region),
                Protocol::Pending => return Err(NOT_OPEN),
            };
            if !matches!(collect, Collect::More) {
                return Ok(collect);
            }
        }
    }

    /// Accepts the request body of `stream` at `now`: a request that waits for `100 Continue`
    /// gets it now, before its response head. The first read of the body accepts it too. A
    /// response head before either refuses such a body on HTTP/1.1, so accept first when you
    /// respond before you read, for example to echo the body. After the head, it sends nothing.
    ///
    /// On HTTP/1.1, gives `false` when the output queue has no room for the `100`: wait as
    /// [`wait`](Self::wait) says, and accept again. On HTTP/2, it gives `true`, and the `100` goes
    /// at the next drive with room, before the final head. Refuses with [`Kind::Misuse`] when the
    /// stream is not open.
    pub fn accept(&mut self, stream: Stream, now: Instant) -> Result<bool, Error> {
        self.writable(now)?;
        match self.link.engine_ref() {
            Protocol::H1(..) => {
                if queued(self.h1_accept(stream))?.is_none() {
                    return Ok(false);
                }
            }
            Protocol::H2(..) => {
                self.h2_accept(stream)?;
            }
            Protocol::Pending => return Err(NOT_OPEN),
        }
        self.pump(now)?;
        Ok(true)
    }

    /// Sends the head of `response` to the request of `stream`, at `now`. A length of `Some(0)`, a
    /// request with HEAD, and a status of 204 or 304 finish the response here. For other responses,
    /// send any body bytes with [`write`](Self::write), then call [`finish`](Self::finish). A
    /// declared length ends the body at its last byte: on HTTP/2, the DATA frame of that byte ends
    /// the stream.
    ///
    /// A 101 response to an HTTP/1.1 request that asks to change the protocol, and a 2xx response
    /// to CONNECT, change the protocol of the connection or the stream. Then the body in each
    /// direction is the bytes of the new protocol, with no framing and no length limit:
    /// [`next`](Self::next) gives them, [`write`](Self::write) sends them, and
    /// [`finish`](Self::finish) ends them. On HTTP/1.1, first read the request body to its end,
    /// and `finish` ends both directions, because the connection has no half-close.
    /// [`RequestHead::protocol`] names the protocol of a CONNECT request on HTTP/2.
    ///
    /// Gives `false` when the output has no room for the head: wait as [`wait`](Self::wait) says,
    /// and respond again. Refuses with [`Kind::Misuse`] when the stream waits for no response, with
    /// a field that the version forbids, and with a length for a response that changes the protocol.
    pub fn respond(&mut self, stream: Stream, response: &Response<'_>, now: Instant) -> Result<bool, Error> {
        self.respond_head(stream, response, (BodyEnd::Length, None), now)
    }

    /// Sends a whole response, as [`respond`](Self::respond) does: its head, with the length of `data`,
    /// and `data` as its body. Then the response is finished. A response to HEAD, or a status of 204 or
    /// 304, sends only its head. Gives `false`, and sends nothing, when the output has no room.
    pub fn respond_with(
        &mut self,
        stream: Stream,
        status: Status,
        fields: &[Field<'_>],
        data: &Lease,
        now: Instant,
    ) -> Result<bool, Error> {
        let length = Some(data.initialized() as u64);
        let response = Response { status, fields, length };
        self.respond_head(stream, &response, (BodyEnd::Length, Some(data)), now)
    }

    /// Sends the head as [`respond`](Self::respond) does. On HTTP/2, the body stays open for
    /// [`finish_with_trailers`](Self::finish_with_trailers) or [`finish`](Self::finish), also at
    /// its declared length. A response to HEAD or a status of 204 or 304 still ends at its head.
    /// On HTTP/1.1, only chunked framing permits trailers.
    pub fn respond_streaming(&mut self, stream: Stream, response: &Response<'_>, now: Instant) -> Result<bool, Error> {
        self.respond_head(stream, response, (BodyEnd::Finish, None), now)
    }

    fn respond_head(
        &mut self,
        stream: Stream,
        response: &Response<'_>,
        (end, body): (BodyEnd, Option<&Lease>),
        now: Instant,
    ) -> Result<bool, Error> {
        self.writable(now)?;
        let sent = match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_respond(stream, response, body, now),
            Protocol::H2(..) => self.h2_respond(stream, response, end, body),
            Protocol::Pending => Err(NOT_OPEN),
        };
        if let Ok(true) = sent {
            self.watch.response_sent(stream, response.status, response.fields);
        }
        sent
    }

    /// Queues `data` as the next bytes of the response body of `stream`, with no copy. Refuses
    /// with [`Kind::Overload`] when the output queue is full also after a drive, so send the
    /// output first, and with [`Kind::Misuse`] when `data` passes the length of the response.
    /// Each call of a response refuses with [`Kind::Partial`] after the transport failed.
    pub fn write(&mut self, stream: Stream, data: &Lease, now: Instant) -> Result<(), Error> {
        self.writable(now)?;
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_write(stream, data, now),
            Protocol::H2(..) => self.h2_write(stream, data, now),
            Protocol::Pending => Err(NOT_OPEN),
        }
    }

    /// Ends the response body of `stream`: the response is finished, and
    /// [`delivery`](Self::delivery) tracks the rest. Refuses as [`write`](Self::write) does, and
    /// with [`Kind::Misuse`] when the body is shorter than the length of the response.
    pub fn finish(&mut self, stream: Stream, now: Instant) -> Result<(), Error> {
        self.writable(now)?;
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_finish(stream, now),
            Protocol::H2(..) => self.h2_finish(stream),
            Protocol::Pending => Err(NOT_OPEN),
        }
    }

    /// Ends the response body of `stream` with `trailers`, as [`finish`](Self::finish) does.
    /// Gives `false` while the output has no room, or, on HTTP/2, while the chunk before waits for
    /// it: wait, and call again. On HTTP/1.1, refuses with [`Kind::Overload`] when the trailer
    /// section is larger than `head_bytes`, and with [`Kind::Misuse`] when the length of the
    /// response is known: only chunks carry trailers. On HTTP/2, refuses with [`Kind::Misuse`]
    /// after the body of [`respond`](Self::respond) ended at its declared length.
    pub fn finish_with_trailers(
        &mut self,
        stream: Stream,
        trailers: &[Field<'_>],
        now: Instant,
    ) -> Result<bool, Error> {
        self.writable(now)?;
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_finish_with_trailers(stream, trailers, now),
            Protocol::H2(..) => self.h2_finish_with_trailers(stream, trailers, now),
            Protocol::Pending => Err(NOT_OPEN),
        }
    }

    /// Cancels the exchange of `stream`, so the client sees an incomplete response, never a
    /// complete one. On HTTP/2, the stream resets with `CANCEL`, and the connection goes on. On
    /// HTTP/1.1, the connection closes after the bytes that it queued, and it ends with
    /// [`Kind::Cancelled`]. Close the stream after it.
    pub fn cancel(&mut self, stream: Stream) {
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_cancel(stream),
            Protocol::H2(..) => self.h2_cancel(stream, CANCELLED),
            Protocol::Pending => {}
        }
    }

    /// Gives the response of `stream` the priority `priority` (RFC 9218, section 8). On HTTP/2,
    /// the send scheduler orders the stream by it from the next frame, and a later PRIORITY_UPDATE
    /// of the client changes it again: the latest signal wins. HTTP/1.1 carries one stream at a
    /// time, so there it changes nothing, and neither does it for a stream whose response ended.
    pub fn prioritize(&mut self, stream: Stream, priority: Priority) {
        if let Protocol::H2(..) = self.link.engine_ref() {
            self.h2_prioritize(stream, priority);
        }
    }

    /// Ends the handler of `stream`. A response that is not finished is cancelled, as
    /// [`cancel`](Self::cancel) does. After the close, [`delivery`](Self::delivery) gives `None`
    /// for the stream on HTTP/2, and the stream frees its place for a new request. On HTTP/1.1,
    /// the delivery stays until the next request.
    pub fn close(&mut self, stream: Stream) {
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_close(stream),
            Protocol::H2(..) => self.h2_close(stream),
            Protocol::Pending => {}
        }
    }

    /// Takes the head of a request back, so the next one needs no allocation. A head that drops frees its memory.
    pub fn recycle(&mut self, head: RequestHead) {
        match self.link.engine().0 {
            Protocol::H1(_, h1) => h1.recycle(head),
            Protocol::H2(connection, _) => connection.recycle(Message::Request(head)),
            Protocol::Pending => {}
        }
    }

    /// How much of the response of `stream` the transport accepted, or `None` before its
    /// response, and for a stream that the server does not know.
    pub fn delivery(&self, stream: Stream) -> Option<Delivery> {
        match self.link.engine_ref() {
            Protocol::H1(_, h1) => h1.delivery(stream, self.link.accepted()),
            Protocol::H2(connection, _) => http2::delivery(&connection.streams, stream),
            Protocol::Pending => None,
        }
    }

    /// Closes the connection at `now`: it refuses new work, drains the streams in flight, and
    /// then closes the protocol and lingers.
    ///
    /// On HTTP/1.1, the response in flight gets `connection: close` when its head is not out yet.
    /// Else the next request whose head arrived whole, which the application does not see, gets
    /// `503` with `connection: close`, as [`h1::Server::shutdown`] says. On HTTP/2, the server
    /// sends GOAWAY and PING, and then GOAWAY with its last stream (RFC 9113, section 6.8). A
    /// request that came before it and that the application did not see gets `REFUSED_STREAM`.
    /// Thus the client can send each request that the server did not process again.
    ///
    /// At `deadline`, the connection ends whatever remains, and [`Closed::cleanup`] reports
    /// [`Kind::Deadline`]. Refuses with [`Kind::Misuse`] when `deadline` or `now` is not on the
    /// clock of the server.
    pub fn shutdown(&mut self, deadline: Deadline, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        if deadline.instant().domain() != self.clock {
            return Err(misuse("the deadline is not on the clock of the server"));
        }
        self.shutdown = earliest(self.shutdown, Some(deadline));
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_shutdown(now),
            Protocol::H2(..) => self.h2_shutdown(now),
            // The selection after the handshake starts the shutdown of the version.
            Protocol::Pending => self.request(now).map(drop),
        }
    }

    /// Sets the most time in which the client takes no byte of an output that waits for it, or no limit
    /// with `None`. The default is [`OUTPUT_TIMEOUT`].
    ///
    /// After this time, and at most after two times this time, the output ends with
    /// [`Kind::Deadline`], and its memory comes back. When the transport takes no byte, the connection
    /// ends. When the client of an HTTP/2 stream gives no credit, the stream resets with `CANCEL`, and
    /// the connection goes on. A stream that waits for the output of other streams does not end.
    pub fn output_timeout(&mut self, timeout: Option<Duration>) {
        self.output_timeout = timeout;
    }

    /// Advertises the HTTP/3 endpoint of `advertisement` in the `alt-svc` field of each later response
    /// head, while it has one. A response whose fields have their own `alt-svc` field keeps it, and
    /// gets no second one.
    pub fn advertise(&mut self, advertisement: Arc<Advertisement>) {
        self.advertised = Some(Advertised {
            shared: advertisement,
            word: 0,
            value: [0; 32],
            len: 0,
        });
    }

    /// Gives each stream whose exchange changed since the last call: a part or the end of its
    /// request body, the output took its last chunk, or the stream ended. A new request changes
    /// its stream too. A binding that shares the connection among handles wakes the handle of
    /// each stream that it gives, and no other. The end of the connection, when
    /// [`wait`](Self::wait) gives [`Wait::Ended`] or [`Wait::Linger`], changes each stream.
    pub fn changed(&mut self, each: impl FnMut(Stream)) {
        match self.link.engine().0 {
            Protocol::H1(_, h1) => h1.changed(each),
            Protocol::H2(connection, h2) => h2.changed(&mut connection.streams, each),
            Protocol::Pending => {}
        }
    }

    /// The record of a shared connection woke the call that takes the requests. The calls of the
    /// other streams wait for their own events, so [`wait`](Io::wait) asks for no more turns for a
    /// request that waits.
    pub(crate) fn woke(&mut self) {
        if let Protocol::H2(_, h2) = self.link.engine().0 {
            h2.woke = true;
        }
    }

    /// What the TLS handshake negotiated, or `None` before it completed and over TCP.
    #[cfg(feature = "tls")]
    pub fn negotiated(&mut self) -> Option<Negotiated<'_>> {
        self.link.negotiated()
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the TLS connection, as [`Tls::export`] says. Over TCP, refuses with
    /// [`ExportError::Unavailable`](tls::ExportError::Unavailable).
    #[cfg(feature = "tls")]
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), tls::ExportError> {
        self.link.export(label, context, output)
    }

    /// Selects the version after the TLS handshake. Gives whether it selected one.
    fn select(&mut self, now: Instant) -> Result<bool, Error> {
        #[cfg(feature = "tls")]
        {
            let Some(negotiated) = self.link.negotiated() else {
                return Ok(false);
            };
            let h2 = match negotiated.protocol {
                None | Some(b"http/1.1") => false,
                Some(b"h2") => true,
                Some(_) => {
                    self.fail(Error::new(
                        Kind::Unsupported,
                        "ALPN selected a protocol other than HTTP/1.1 and HTTP/2",
                    ));
                    self.closed = true;
                    return Ok(false);
                }
            };
            self.secure = true;
            self.handshake = None;
            let (limits, budget) = (self.limits, self.budget.clone());
            let (engine, outbound) = self.link.engine();
            let protocol = match Protocol::new(h2, &limits, outbound, &budget) {
                Ok(made) => made,
                Err(error) => {
                    self.fail(error);
                    self.closed = true;
                    return Ok(false);
                }
            };
            *engine = protocol;
            if self.shutdown.is_some() {
                match self.link.engine_ref() {
                    Protocol::H1(..) => self.h1_shutdown(now)?,
                    Protocol::H2(..) => self.h2_shutdown(now)?,
                    Protocol::Pending => {}
                }
            }
            Ok(true)
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = now;
            Ok(false)
        }
    }

    /// Refuses a call with a time on another clock.
    fn check(&self, now: Instant) -> Result<(), Error> {
        if now.domain() != self.clock {
            return Err(misuse("the time is not on the clock of the server"));
        }
        Ok(())
    }

    /// Refuses a call of the exchange after the end.
    fn writable(&mut self, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        self.tick(now);
        if self.closed {
            return Err(self.failure.unwrap_or_else(|| misuse("the connection ended")));
        }
        // The bytes of a response cannot go after the transport failed.
        if self.link.is_reset() {
            return Err(crate::drive::TRANSPORT_FAILED);
        }
        Ok(())
    }

    /// Drives the connection until the body of `stream` has a part or its end for a read, or
    /// until no event comes.
    fn fill(&mut self, stream: Stream, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        self.tick(now);
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_accept(stream)?,
            Protocol::H2(..) => self.h2_feed(stream)?,
            Protocol::Pending => return Err(NOT_OPEN),
        }
        while self.body_waits(stream) {
            if !self.pump(now)? {
                break;
            }
        }
        Ok(())
    }

    /// Whether the body of `stream` has no part and no end for a read.
    fn body_waits(&self, stream: Stream) -> bool {
        match self.link.engine_ref() {
            Protocol::H1(_, h1) => h1.body.wants_data(),
            Protocol::H2(connection, _) => http2::body_waits(&connection.streams, stream),
            Protocol::Pending => false,
        }
    }

    /// Drives the connection one time, and takes its event. Gives whether it made progress: an
    /// event, the selection of the version, or a turn that has more work behind it.
    fn pump(&mut self, now: Instant) -> Result<bool, Error> {
        if self.lingering.is_some() || (self.closed && !self.reset) {
            return Ok(false);
        }
        match self.link.engine().0 {
            Protocol::H1(..) => self.h1_before_drive(),
            Protocol::H2(connection, h2) => {
                h2.idle_at(&connection.streams, now);
                if h2.has_work() {
                    self.h2_before_drive(now)?;
                } else if !connection.rests() && self.link.waits_for_input(now) {
                    return Ok(false);
                }
            }
            Protocol::Pending => {}
        }
        let event = self.link.drive(now)?;
        let end = self.engine_end();
        if let Some(Err(error)) = end {
            self.fail(error);
        }
        let selected = matches!(self.link.engine_ref(), Protocol::Pending) && self.select(now)?;
        self.watch.server(&self.link, self.secure, self.closed);
        if let Some(event) = event {
            self.h1_event(event);
            return Ok(true);
        }
        if let Protocol::H2(_, h2) = self.link.engine_ref() {
            if end.is_some() {
                self.h2_engine_ended();
            } else if h2.has_work() {
                self.h2_before_drive(now)?;
            }
        }
        self.settle(now);
        Ok(selected || self.link.wait() == Wait::Now)
    }

    /// The end of the engine. The link gives it only when the last output found room: over TLS, when the
    /// transport takes the `close_notify`.
    fn engine_end(&self) -> Option<Result<(), Error>> {
        match (self.link.wait(), self.link.engine_ref()) {
            (Wait::Ended(end), _) => Some(end),
            (_, Protocol::H1(server, _)) => server.end(),
            (_, Protocol::H2(connection, _)) => connection.end(),
            (_, Protocol::Pending) => None,
        }
    }

    /// Applies the deadlines of the TLS handshake, the shutdown, the linger, and the output.
    fn tick(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        let taken = self.link.taken();
        // The handler of an HTTP/2 stream can give the time of the last drive, which is not the time now.
        let last = matches!(self.link.engine_ref(), Protocol::H2(_, h2) if h2.now == Some(now));
        if !last && (taken.is_none() || taken != self.taken.0) {
            self.taken = (taken, Some(now));
        }
        if !self.secure && self.handshake.is_none() {
            self.handshake = after(now, self.limits.head_timeout);
        }
        let reached =
            |deadline: Option<Deadline>| deadline.is_some_and(|deadline| deadline.is_reached(now) == Ok(true));
        if reached(self.handshake) {
            self.fail(Error::new(
                Kind::Deadline,
                "the TLS handshake did not complete before its deadline",
            ));
            self.closed = true;
        } else if reached(self.shutdown) {
            let error = Error::new(
                Kind::Deadline,
                "the shutdown deadline came before the connection closed",
            );
            self.cleanup.get_or_insert(error);
            self.expire(error);
        } else if reached(self.lingering.map(|lingering| lingering.deadline)) {
            self.lingering = None;
            self.closed = true;
        } else if reached(self.output_deadline()) {
            self.fail(STALLED);
            self.expire(STALLED);
        } else {
            if matches!(self.link.engine_ref(), Protocol::H2(_, h2) if reached(h2.look)) {
                self.h2_look(now);
            }
            return;
        }
        self.watch.server(&self.link, self.secure, self.closed);
    }

    /// Ends the connection at a deadline, and each exchange in flight with `error`.
    fn expire(&mut self, error: Error) {
        match self.link.engine_ref() {
            Protocol::H1(..) => self.h1_expire(error),
            Protocol::H2(..) => self.h2_expire(error),
            Protocol::Pending => {}
        }
        self.lingering = None;
        self.closed = true;
    }

    /// The deadline of the output that waits for the transport.
    fn output_deadline(&self) -> Option<Deadline> {
        self.link.taken()?;
        after(self.taken.1?, self.output_timeout)
    }

    /// Starts the linger when the engine ended and the transport accepted each output, or ends
    /// the connection when the linger cannot help.
    fn settle(&mut self, now: Instant) {
        if self.closed || self.lingering.is_some() || !matches!(self.link.wait(), Wait::Ended(_)) {
            return;
        }
        if !self.link.outstanding().is_empty() {
            return;
        }
        match after(now, Some(self.limits.linger.time)) {
            Some(deadline) if !self.input_ended && !self.limits.linger.time.is_zero() => {
                self.lingering = Some(Lingering { deadline, bytes: 0 });
            }
            _ => self.closed = true,
        }
    }

    /// Discards `len` received bytes during the linger, or after the end. Gives whether it did.
    /// The linger ends when it discarded more than its limit.
    fn discard(&mut self, len: usize) -> bool {
        if let Some(lingering) = &mut self.lingering {
            lingering.bytes = lingering.bytes.saturating_add(len as u64);
            if lingering.bytes > self.limits.linger.bytes {
                self.lingering = None;
                self.closed = true;
            }
            return true;
        }
        self.closed && !self.reset
    }

    /// Records `error` as the failure of the connection, unless a failure came before it, and as
    /// the end of each response that the transport has not accepted.
    fn fail(&mut self, error: Error) {
        self.failure.get_or_insert(error);
        let accepted = self.link.accepted();
        match self.link.engine().0 {
            Protocol::H1(_, h1) => h1.fail(error, accepted),
            Protocol::H2(connection, _) => http2::fail(&mut connection.streams, error),
            Protocol::Pending => {}
        }
    }

    fn result(&self) -> Result<(), Error> {
        self.failure.map_or(Ok(()), Err)
    }

    /// No stream waits for a change after the connection ends or starts its linger.
    pub(crate) const fn ended(&self) -> bool {
        self.closed || self.lingering.is_some()
    }

    /// With an I/O owner, a handler needs no clock while the server has no deadline to apply.
    pub(crate) fn h2_time(&self) -> Option<Instant> {
        if let Protocol::H2(_, h2) = self.link.engine_ref()
            && self.shutdown.is_none()
            && !self.ended()
            && h2.idle.is_none()
        {
            return h2.now;
        }
        None
    }

    /// Whether the version has work for the next call with no wait.
    pub(crate) fn ready(&self) -> bool {
        match self.link.engine_ref() {
            Protocol::H1(_, h1) => h1.next.is_some() && h1.delivered(self.link.accepted()),
            Protocol::H2(_, h2) => h2.ready(),
            Protocol::Pending => false,
        }
    }

    /// Whether work waits for output to go: the next request of HTTP/1.1, which comes after the
    /// response before it, or the work of HTTP/2 streams that found no room.
    fn output_waits(&self) -> bool {
        match self.link.engine_ref() {
            Protocol::H1(_, h1) => h1.next.is_some(),
            Protocol::H2(_, h2) => h2.output_full,
            Protocol::Pending => false,
        }
    }

    /// The deadline of the version: of an HTTP/2 connection with no stream, or of a stream that waits.
    fn version_deadline(&self) -> Option<Deadline> {
        match self.link.engine_ref() {
            Protocol::H2(_, h2) => earliest(h2.idle, h2.look),
            Protocol::H1(..) | Protocol::Pending => None,
        }
    }
}

impl Io for Http {
    type End = Closed;

    /// Drives the connection one turn, and refuses as a call of a response does. On HTTP/2, the
    /// calls of a response only queue their frames, so one turn moves the work of each of them.
    fn advance(&mut self, now: Instant) -> Result<(), Error> {
        self.writable(now)?;
        self.pump(now).map(drop)
    }

    /// When to call again: now, when the transport gives what the connection waits for, at a
    /// deadline, during the linger, or never after the end.
    fn wait(&self) -> Wait {
        if self.closed {
            return Wait::Ended(self.result());
        }
        if let Some(lingering) = self.lingering {
            return Wait::Linger {
                deadline: lingering.deadline,
            };
        }
        let now = match self.link.engine_ref() {
            // The transport can take the last output after the reader asked for input.
            Protocol::H2(_, h2) => h2.ready() && !h2.woke || h2.output_full && self.link.outstanding().is_empty(),
            _ => self.ready(),
        };
        if now {
            return Wait::Now;
        }
        let deadline = earliest(
            earliest(self.shutdown, self.handshake),
            earliest(self.version_deadline(), self.output_deadline()),
        );
        match self.link.wait() {
            // The linger starts at the next call, after the last output.
            Wait::Ended(_) if self.link.outstanding().is_empty() => Wait::Now,
            Wait::Ended(_) => Wait::Until {
                blocked: Blocked::Output,
                deadline,
            },
            Wait::Until { blocked, deadline: own } => Wait::Until {
                blocked: if self.output_waits() {
                    blocked.or_output()
                } else {
                    blocked
                },
                deadline: earliest(own, deadline),
            },
            wait => wait,
        }
    }

    /// During the linger, it discards the bytes.
    fn receive(&mut self, received: Received) -> Result<(), Received> {
        if self.discard(received.region.initialized()) {
            return Ok(());
        }
        self.link.receive(received)
    }

    /// During the linger and after the end, it lends none.
    fn region(&mut self, pool: &mut Pool) -> Result<Option<Backing>, Error> {
        if self.lingering.is_some() || self.closed {
            return Ok(None);
        }
        self.link.region(pool)
    }

    /// During the linger, it discards the region.
    fn received(&mut self, region: Backing, endpoint: Endpoint, capacity: u64) -> Result<(), Backing> {
        if self.discard(region.initialized()) {
            return Ok(());
        }
        self.link.received(region, endpoint, capacity)
    }

    /// Records that the transport gives no more bytes. It ends the linger.
    fn end_input(&mut self) {
        self.input_ended = true;
        if self.lingering.take().is_some() {
            self.closed = true;
        } else {
            self.link.end_input();
        }
    }

    /// Each response that the transport has not accepted becomes [`Delivery::Partial`], and the
    /// connection can drop at once: [`outstanding`](Self::outstanding) reports the output that
    /// did not go. The application can still read the request bytes that arrived, and then the
    /// outcome of each body.
    fn reset(&mut self) {
        // A reset during the linger or after the end is no failure.
        let quiet = self.lingering.take().is_some() || self.closed;
        let unsent = matches!(self.link.wait(), Wait::Ended(_)) && !self.link.outstanding().is_empty();
        self.input_ended = true;
        self.reset = true;
        self.link.reset();
        if !quiet {
            let error = Error::new(Kind::Partial, "the transport failed before the connection closed");
            let busy = match self.link.engine_ref() {
                Protocol::H1(_, h1) => h1.busy(self.link.accepted()),
                Protocol::H2(connection, _) => http2::busy(&connection.streams),
                Protocol::Pending => false,
            };
            // A reset before the TLS handshake completed is a failure. The connection closes here,
            // so the TLS layer, which fails an end of input there, is not driven again.
            if !self.secure {
                self.fail(crate::drive::HANDSHAKE_RESET);
            } else if busy {
                self.fail(error);
            } else if unsent {
                // The output of a connection that ended did not go.
                self.cleanup.get_or_insert(error);
            }
            if let Protocol::H2(connection, _) = self.link.engine().0 {
                http2::reset_bodies(&mut connection.streams);
            }
        }
        self.closed = true;
    }

    /// On HTTP/2, the frames that waited for the frame slot go in the same send: a TLS seal took the
    /// bytes of the slot.
    fn output(&mut self, pool: &mut Pool) -> Option<Output> {
        let output = self.link.output(pool);
        if output.is_none() && matches!(self.link.engine_ref(), Protocol::H2(..)) {
            self.h2_send_now();
            return self.link.output(pool);
        }
        output
    }

    /// On HTTP/2, it counts the accepted bytes into the delivery of each stream.
    fn ack(&mut self, id: ActionId, accepted: usize) -> Result<(), AckError> {
        self.link.ack(id, accepted)?;
        self.h2_accepted();
        Ok(())
    }

    fn admit(&mut self, id: ActionId) -> Result<u64, AckError> {
        self.link.admit(id)
    }

    fn accept_through(&mut self, end: u64) -> Result<(), AckError> {
        self.link.accept_through(end)?;
        self.h2_accepted();
        Ok(())
    }

    fn outstanding(&self) -> Outstanding {
        self.link.outstanding()
    }

    fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()> {
        self.link.poll_verdict(cx)
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        self.link.capacity_wait()
    }

    /// Gives the end of the connection when it can drop: after the protocol closed, the transport
    /// accepted each output, and the linger ended. After a reset, or at the deadline of a
    /// shutdown or of the output, it does not wait for the output. Gives `None` before that.
    fn release(&self) -> Option<Closed> {
        self.closed.then(|| Closed {
            result: self.result(),
            cleanup: self.cleanup,
        })
    }
}
