//! The client: send a request with a deadline, read its response head and its body, and close.
//!
//! [`Http1`] is one HTTP/1.1 connection over TCP or TLS, with no I/O, [`Http2`] is one HTTP/2
//! connection, and `Http3`, with the `tls` feature, is one HTTP/3 connection on QUIC. They have the same calls, with the same message, body, deadline, and trust rules.
//! An [`Http2`] carries many streams at a time, so each of its calls names the [`Stream`].
//!
//! [`Stream`]: crate::message::Stream
//!
//! The rest of this page is about [`Http1`]. [`Http2`] says where it differs. A binding, or the
//! application in a [caller-driven host](crate::host), moves the bytes of the transport with the
//! same calls as a [`Connection`]: [`received`](Http1::received) or [`receive`](Http1::receive),
//! [`output`](Http1::output) and [`ack`](Http1::ack), and [`wait`](Http1::wait) to know when to
//! call again. The application makes the calls of the exchange:
//!
//! 1. [`send`](Http1::send) a [`Request`] with its deadline.
//! 2. [`response`](Http1::response) gives the response head.
//! 3. [`read_into`](Http1::read_into) copies the body into regions that the application admits,
//!    [`next`](Http1::next) gives it as views of the received regions with no copy, and
//!    [`collect`](Http1::collect) collects it into one region of a fixed size. Each of them ends
//!    with the terminal outcome of the body, with its trailers.
//! 4. [`close`](Http1::close) ends the connection, or the next `send` reuses it.
//!
//! - **One deadline.** The deadline of a request covers the TLS handshake, the response head, and
//!   each byte of the body until the body ends. At the deadline, the call fails with
//!   [`Kind::Deadline`], [`delivered`](Http1::delivered) tells how much of the body arrived, and
//!   the connection ends. [`wait`](Http1::wait) includes the deadline.
//! - **No second object.** Each call of the exchange drives the connection, so a body read makes
//!   its own progress.
//! - **Reuse.** The connection carries the next request only when HTTP/1.1 lets it persist. A body
//!   that the application leaves unread, through [`cancel`](Http1::cancel) or the next `send`,
//!   drains up to [`BodyLimits::drain_bytes`](crate::h1::BodyLimits::drain_bytes), or the
//!   connection closes. A dirty connection never carries a request.
//! - **One connection.** When the connection ends, the client takes no more requests: make a new
//!   one.

#[cfg(feature = "tls")]
pub(crate) mod alpn;
pub mod establish;
pub mod follow;
mod http2;
#[cfg(feature = "tls")]
mod http3;
pub mod pool;
pub mod proxy;
pub mod select;

pub use establish::{Operation, ResponseDeadline};

use core::mem;
use core::num::NonZeroUsize;

use rstypes::buffer::{Buffer as _, BufferMut, Lease, Pool, WriteLoan};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{ClockDomain, Instant};

use crate::body::{Collect, Consumer, Part, Read};
use crate::drive::{Error, Kind, NO_PLACE, TRANSPORT_FAILED, TurnLimits, misuse, storage};
use crate::h1::{self, BodyLimits, ClientEvent, Framing};
use crate::h2::{self, message::CHUNK_WAITS};
use crate::host::{Connection, Io, Wait, pass_on};
use crate::link::{Link, earliest, heads, queues};
use crate::message::{ResponseHead, Version};
#[cfg(feature = "tls")]
use crate::tls::{self, ClientConfig, Negotiated, Tls};
use crate::value::{Authority, Field, Method, Target};
use crate::watch::{Waits, Watch};

#[cfg(feature = "tls")]
pub use alpn::Http;
pub use http2::Http2;
#[cfg(feature = "tls")]
pub use http3::Http3;

/// The limits of a client connection, which the caller sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The HTTP/1.1 response head. Its `head_bytes` is also the size of the region of each HTTP/1.1
    /// request head and trailer section.
    pub head: h1::Limits,
    /// The HTTP/2 connection of [`Http2`]: its settings, its header blocks, and its windows.
    pub h2: h2::Limits,
    /// The response body, its drain, and its trailers.
    pub body: BodyLimits,
    /// The work of one drive.
    pub turn: TurnLimits,
    /// The regions that each queue of the connection holds.
    pub queue: NonZeroUsize,
}

impl Limits {
    /// The limits of a client, as the client of hyper 1.13 has them. Provisional until a measurement qualifies it.
    ///
    /// - A head of 64 KiB in each version: the HTTP/1.1 head, the HTTP/2 header list, and the
    ///   HTTP/3 field section of `bind::quic::http3::Settings::CLIENT`. So the version of a
    ///   connection does not change the outcome of a response. At most 100 fields.
    /// - HTTP/2: 100 streams, a window of 2 MiB for each stream and of 5 MiB for the connection,
    ///   frames of 16 KiB, an HPACK table of 4,096 bytes, and a header block work of twice the
    ///   header list.
    /// - [`BodyLimits::DEFAULT`], [`TurnLimits::DEFAULT`], and queues of 16 regions.
    pub const DEFAULT: Self = Self {
        head: h1::Limits {
            head_bytes: 64 * 1024,
            fields: 100,
            name_bytes: 256,
            value_bytes: 64 * 1024,
        },
        h2: h2::Limits {
            settings: h2::Settings {
                header_table_size: 4096,
                max_concurrent_streams: 100,
                initial_window_size: 2 << 20,
                max_frame_size: 16 * 1024,
                max_header_list_size: 64 * 1024,
                enable_connect_protocol: false,
            },
            work: 128 * 1024,
            encoder_table_bytes: 4096,
            connection_window: 5 << 20,
        },
        body: BodyLimits::DEFAULT,
        turn: TurnLimits::DEFAULT,
        queue: NonZeroUsize::new(16).expect("not zero"),
    };
}

/// A request: its method, target, authority, fields, and the length of its body.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The method, for example `Method::GET`.
    pub method: Method<'a>,
    /// The request target, for example `/search?q=tls`.
    pub target: Target<'a>,
    /// The authority of the target URI. HTTP/1.1 writes it as the Host field, and HTTP/2 as the
    /// `:authority`.
    pub authority: Authority<'a>,
    /// The other fields, in their order. `host`, `content-length`, and `transfer-encoding`
    /// refuse: the authority and the length give them. On HTTP/2, a connection-specific field
    /// refuses (RFC 9113, section 8.2.2).
    pub fields: &'a [Field<'a>],
    /// The length of the request body: `Some(0)` for no body, `Some(n)`, or `None` when the length
    /// is not known. HTTP/1.1 sends an unknown length in chunks.
    pub length: Option<u64>,
}

/// The failure of a request that the server did not process: it reset the stream with
/// `REFUSED_STREAM` (RFC 9113, section 8.7) or `H3_REQUEST_REJECTED` (RFC 9114, section 4.1.1).
/// Send the request again.
pub const UNPROCESSED: Error = Error::new(Kind::Overload, "the server did not process the request: send it again");

/// The failure of a request that the server did not process: its GOAWAY named a stream below it,
/// or the HTTP/1.1 connection closed before a byte of the request went. Send the request again on a
/// new connection.
pub const UNPROCESSED_AFTER_GOAWAY: Error = Error::new(
    Kind::Overload,
    "the server did not process the request: send it again on a new connection",
);

/// The failure of a request whose connection ended with `end` before the response head. After a close, a cut, or a
/// timeout of the connection, the server may have processed the request. Each other failure tells its own cause.
fn unanswered(end: Result<(), Error>) -> Error {
    match end {
        Ok(()) => Error::new(Kind::Uncertain, "the connection ended before the response"),
        Err(error) if matches!(error.kind(), Kind::Partial | Kind::Deadline) => {
            Error::new(Kind::Uncertain, error.reason())
        }
        Err(error) => error,
    }
}

/// The most informational (1xx) heads that one exchange keeps until `informational` takes them.
/// The client counts each later one, and drops it.
pub const INFORMATIONAL_MAX: usize = 4;

/// What `informational` gives: the next informational (1xx) head of an exchange, in the order of
/// their arrival, or the count of the later heads that the bound dropped.
#[derive(Clone, Debug)]
pub enum Informational {
    /// The next informational head with its fields, for example a `103 Early Hints`.
    Head(ResponseHead),
    /// The client dropped this many later informational heads: they came while
    /// [`INFORMATIONAL_MAX`] heads waited, or the budget refused their place.
    Dropped(u64),
}

/// The informational heads of one exchange that wait for a read. The first one charges the
/// places of [`INFORMATIONAL_MAX`] heads to the budget, so an exchange with none allocates nothing.
#[derive(Debug, Default)]
pub(crate) struct Hints {
    heads: Vec<ResponseHead>,
    _charge: Option<Permit>,
    dropped: u64,
}

impl Hints {
    /// Keeps `head`, or counts it when the bound or `budget` refuses its place.
    pub(crate) fn push(&mut self, head: ResponseHead, budget: &Budget) {
        if self._charge.is_none()
            && let Some((heads, charge)) = storage(INFORMATIONAL_MAX, budget)
        {
            self.heads = heads;
            self._charge = Some(charge);
        }
        if self.heads.len() < INFORMATIONAL_MAX && self._charge.is_some() {
            self.heads.push(head);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The next head that waits, and then the count of the dropped heads.
    pub(crate) fn next(&mut self) -> Option<Informational> {
        if !self.heads.is_empty() {
            return Some(Informational::Head(self.heads.remove(0)));
        }
        (self.dropped > 0).then(|| Informational::Dropped(mem::take(&mut self.dropped)))
    }
}

/// The refusal of a request that opens a tunnel on a stream.
const NO_TUNNEL: Error = Error::new(Kind::Unsupported, "the client opens no tunnel");

/// The refusal of a protocol on a stream that the server did not enable.
pub(crate) const NO_PROTOCOL: Error = Error::new(Kind::Unsupported, "the server did not enable extended CONNECT");

/// The place of the client in the current exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// No exchange is in flight.
    Idle,
    /// The request went out, and its response head has not arrived.
    Head,
    /// The head arrived, and the body arrives.
    Body,
    /// Each byte of the body and its outcome arrived. Some can wait for a read.
    Arrived,
    /// The application left the body unread: the connection drains its rest, or closes.
    Draining,
}

/// One HTTP/1.1 client connection over TCP or TLS, with no I/O.
///
/// It carries one exchange at a time: a request, its response head, and its body. See the
/// [module](self) for the calls and their rules.
#[derive(Debug)]
pub struct Http1 {
    link: Link<h1::Client>,
    route: proxy::Route,
    /// The region of each request head: one slot, which comes back when the transport takes the
    /// head.
    heads: Pool,
    clock: ClockDomain,
    state: State,
    /// The bytes of the plaintext output before the last request.
    start: u64,
    /// The deadline of the exchange in flight.
    deadline: Option<ResponseDeadline>,
    head: Option<ResponseHead>,
    /// The informational heads of the exchange in flight.
    hints: Hints,
    budget: Budget,
    body: Consumer,
    /// The failure that ended the client before its connection did, for example a deadline.
    end: Option<Error>,
    watch: Watch,
    waits: Waits,
}

impl Http1 {
    /// Makes a client connection over TCP, for a host whose clock is `clock`. Each part of the
    /// connection is charged to `budget`. Refuses with [`Kind::Overload`], and allocates nothing,
    /// when the budget cannot pay.
    pub fn plain(limits: Limits, clock: ClockDomain, budget: &Budget) -> Result<Self, Error> {
        let heads = heads(limits.head.head_bytes, budget)?;
        let (inbound, outbound) = queues(limits.queue, budget)?;
        let engine = h1::Client::new(limits.head, limits.body, limits.turn, &outbound, budget)?;
        let connection = Connection::new(engine, inbound, outbound, Some(clock))?;
        Ok(Self::new(Link::Plain(connection), heads, clock, budget))
    }

    /// Makes a client connection over TLS to the server `name`, a DNS name or an IP address. The
    /// ClientHello is ready at once. The server must select ALPN `http/1.1` or no protocol: a
    /// connection to another protocol ends with [`Kind::Unsupported`].
    ///
    /// Refuses as [`Tls::client`] does, and with [`Kind::Overload`] when `budget` cannot pay.
    #[cfg(feature = "tls")]
    pub fn tls(
        config: &ClientConfig,
        name: &str,
        (limits, tls): (Limits, tls::Limits),
        clock: ClockDomain,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let heads = heads(limits.head.head_bytes, budget)?;
        let (inbound, outbound) = queues(limits.queue, budget)?;
        let engine = h1::Client::new(limits.head, limits.body, limits.turn, &outbound, budget)?;
        let tls = Tls::client(config, name, engine, (inbound, outbound), tls, budget)?;
        let (inbound, outbound) = queues(limits.queue, budget)?;
        let connection = Connection::new(tls, inbound, outbound, Some(clock))?;
        Ok(Self::new(Link::Tls(connection), heads, clock, budget))
    }

    fn new(link: Link<h1::Client>, heads: Pool, clock: ClockDomain, budget: &Budget) -> Self {
        Self {
            link,
            route: proxy::Route::Direct,
            heads,
            clock,
            state: State::Idle,
            start: 0,
            deadline: None,
            head: None,
            hints: Hints::default(),
            budget: budget.clone(),
            body: Consumer::new(),
            end: None,
            watch: Watch::new(),
            waits: Waits::new(),
        }
    }

    /// The budget that the connection charges.
    #[cfg(feature = "websocket")]
    pub(crate) fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Sends `request`, with `deadline` for the whole exchange, at `now`. A request with the
    /// length `Some(0)` is complete at once. For another body, send it with
    /// [`write`](Self::write), and end it with [`finish`](Self::finish).
    ///
    /// A body of the exchange before that the application did not read to its end drains first,
    /// or the connection closes. An upload of that exchange with no end closes it. Gives `false`
    /// when the connection cannot take the request yet, for example while it drains or while the
    /// transport holds the last request head: wait as [`wait`](Self::wait) says, and send again.
    /// Refuses with [`Kind::Misuse`] when the response of the request before has no head yet, when
    /// the connection ended, or when the time is not on the clock of the client, and with
    /// [`Kind::Deadline`] at the deadline.
    ///
    /// A 101 response to a request that asks to change the protocol, and a 2xx response to CONNECT,
    /// change the protocol of the connection. Then the body in each direction is the bytes of the
    /// new protocol, with no framing, no length limit, and no deadline. The connection ends with
    /// them. The request must be complete before that response.
    pub fn send(
        &mut self,
        request: &Request<'_>,
        deadline: impl Into<ResponseDeadline>,
        now: Instant,
    ) -> Result<bool, Error> {
        proxy::check(request.fields)?;
        if let Some(destination) = self.route.destination() {
            destination.check(request)?;
        }
        let deadline = deadline.into();
        self.live(now)?;
        if deadline.lifetime().instant().domain() != self.clock {
            return Err(misuse("the deadline is not on the clock of the client"));
        }
        // A connection with no TLS is established before its first exchange.
        self.watch.link(&mut self.link, Version::Http11);
        if self.state == State::Head {
            return Err(misuse("the response of the request before has no head yet"));
        }
        self.reuse();
        self.start = self.link.engine().1.pushed();
        self.deadline = Some(deadline);
        self.expire(now)?;
        if !self.opened(now)? {
            return Ok(false);
        }
        // The end of a drain comes with a drive, and so does the end of the connection.
        while !self.link.engine().0.ready() && self.pump(now)? {}
        let (engine, _) = self.link.engine();
        if !engine.ready() {
            if let Wait::Ended(_) = self.link.wait() {
                return Err(misuse("the connection ended: make a new client"));
            }
            return Ok(false);
        }
        self.state = State::Idle;
        let Ok(head) = self.heads.acquire() else {
            return Ok(false);
        };
        let (engine, outbound) = self.link.engine();
        if let proxy::Route::Forward(proxy) = &self.route {
            if request.method == Method::CONNECT {
                return Err(misuse("use a tunnel for CONNECT"));
            }
            proxy.request(engine, outbound, request, head, &self.budget)?;
        } else {
            let Request {
                method,
                target,
                authority,
                fields,
                length,
            } = *request;
            let body = length.map_or(Framing::Chunked, Framing::Length);
            engine.request(outbound, method, target, authority, fields, body, head)?;
        }
        if request.length == Some(0) {
            engine.finish(outbound)?;
        }
        self.watch.next_exchange();
        self.watch.opened(self.watch.exchange());
        self.watch
            .request_sent(self.watch.exchange(), request.method, request.fields);
        self.state = State::Head;
        self.head = None;
        self.hints = Hints::default();
        self.body = Consumer::new();
        self.body.watch(self.watch.ends(self.watch.exchange()));
        self.pump(now)?;
        Ok(true)
    }

    /// Queues `data` as the next bytes of the request body, with no copy. Refuses as
    /// [`h1::Client::send`] does: with [`Kind::Overload`] when the output queue is full, so send
    /// the output first. After the request failed, refuses with its failure, as [`response`](Self::response) does,
    /// and after the transport failed with [`Kind::Partial`] when the response head arrived. So do
    /// [`finish`](Self::finish) and [`finish_with_trailers`](Self::finish_with_trailers).
    pub fn write(&mut self, data: &Lease, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        self.writable(now)?;
        self.expire(now)?;
        let (engine, outbound) = self.link.engine();
        let sent = engine.send(outbound, data);
        self.waited(&sent);
        // A refusal of a full queue is a wait, so the call drives also after it.
        self.waits(now)?;
        sent
    }

    /// Ends the request body. Refuses as [`h1::Client::finish`] does.
    pub fn finish(&mut self, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        self.writable(now)?;
        self.expire(now)?;
        let (engine, outbound) = self.link.engine();
        let finished = engine.finish(outbound);
        self.waited(&finished);
        // A refusal of a full queue is a wait, so the call drives also after it.
        self.waits(now)?;
        finished
    }

    /// Ends the chunked request body with `trailers`. Gives `false` while the output queue is
    /// full, or while the transport holds the region of the request head: send the output, and
    /// call again. Refuses with [`Kind::Misuse`] when the request has a length, because only
    /// chunks carry trailers, and with [`Kind::Overload`] when the trailer section is larger than
    /// the head region.
    pub fn finish_with_trailers(&mut self, trailers: &[Field<'_>], now: Instant) -> Result<bool, Error> {
        proxy::check(trailers)?;
        self.live(now)?;
        self.writable(now)?;
        self.expire(now)?;
        let region = self
            .link
            .engine()
            .1
            .room(1)
            .then(|| self.heads.acquire().ok())
            .flatten();
        let Some(region) = region else {
            self.waits.refused(&self.watch, self.watch.exchange());
            return self.waits(now).map(|()| false);
        };
        self.waits.went(&self.watch, self.watch.exchange());
        let (engine, outbound) = self.link.engine();
        // The queue has a place, so a refusal is final: the section is larger than the region.
        engine.finish_with_trailers(outbound, trailers, region)?;
        self.pump(now)?;
        Ok(true)
    }

    /// Gives the response head of the request in flight, or `None` when it has not arrived:
    /// wait as [`wait`](Self::wait) says, and call again. An informational (1xx) response does
    /// not count. Refuses with [`Kind::Misuse`] when no request is in flight, with
    /// [`Kind::Deadline`] at the deadline, and with the error of the connection when it ended
    /// first: for example with [`Kind::Uncertain`] when it closed before the head, or with
    /// [`UNPROCESSED_AFTER_GOAWAY`] when it also took no byte of the request. Then no byte of it goes later.
    pub fn response(&mut self, now: Instant) -> Result<Option<ResponseHead>, Error> {
        self.live(now)?;
        if self.state == State::Idle || self.state == State::Draining {
            return Err(misuse("no request is in flight"));
        }
        while self.head.is_none() {
            self.expire(now)?;
            if !self.pump(now)? {
                return self.failed().map(|()| None);
            }
        }
        Ok(self.head.clone())
    }

    /// Gives the next informational (1xx) head of the request in flight, for example a
    /// `103 Early Hints`, in the order of their arrival, or `None` when none waits. After the
    /// final head, `None` means that no more come: [`response`](Self::response) gives that head.
    /// Else wait as [`wait`](Self::wait) says, and call again. The client keeps at most
    /// [`INFORMATIONAL_MAX`] heads that wait, and gives the count of later ones as
    /// [`Informational::Dropped`]. Refuses as [`response`](Self::response) does.
    pub fn informational(&mut self, now: Instant) -> Result<Option<Informational>, Error> {
        self.live(now)?;
        if self.state == State::Idle || self.state == State::Draining {
            return Err(misuse("no request is in flight"));
        }
        loop {
            if let Some(next) = self.hints.next() {
                return Ok(Some(next));
            }
            if self.head.is_some() {
                return Ok(None);
            }
            self.expire(now)?;
            if !self.pump(now)? {
                return self.failed().map(|()| None);
            }
        }
    }

    /// Copies the next bytes of the response body into the free capacity of `region`, as many as
    /// fit, or gives its outcome after its last byte. [`Read::Wait`] means that no byte arrived:
    /// wait as [`wait`](Self::wait) says, and read again. Refuses with [`Kind::Misuse`] when no
    /// response head arrived, and with [`Kind::Deadline`] at the deadline.
    pub fn read_into<B: BufferMut>(&mut self, now: Instant, region: &mut WriteLoan<B>) -> Result<Read, Error> {
        self.fill(now)?;
        Ok(self.body.read_into(region))
    }

    /// Gives the next part of the response body as a view of its received region, with no copy,
    /// or its end with its outcome, or `None` when no byte arrived: wait as
    /// [`wait`](Self::wait) says, and call again. Refuses as [`read_into`](Self::read_into) does.
    pub fn next(&mut self, now: Instant) -> Result<Option<Part>, Error> {
        self.fill(now)?;
        Ok(self.body.next())
    }

    /// Collects the response body into `region`, whose free capacity bounds it. Gives
    /// [`Collect::More`] while bytes are still to come: wait as [`wait`](Self::wait) says, and
    /// collect again. Only [`Collect::Complete`] holds a complete body. Refuses as
    /// [`read_into`](Self::read_into) does.
    pub fn collect<B: BufferMut>(&mut self, now: Instant, region: &mut WriteLoan<B>) -> Result<Collect, Error> {
        loop {
            self.fill(now)?;
            // No part came: the bytes are still to come.
            if self.body.wants_data() {
                return Ok(Collect::More);
            }
            match self.body.collect(region) {
                Collect::More => {}
                collect => return Ok(collect),
            }
        }
    }

    /// The bytes of the response body that the client gave so far, through each read. After a
    /// deadline, this is the part that arrived.
    pub fn delivered(&self) -> u64 {
        self.body.delivered()
    }

    /// Leaves the rest of the response body unread. The connection discards it, up to
    /// [`BodyLimits::drain_bytes`](crate::h1::BodyLimits::drain_bytes), and then carries the next
    /// request, or it closes when the rest is longer or ends only with the close. Before the
    /// response head, the connection closes at once.
    pub fn cancel(&mut self) {
        match self.state {
            State::Head | State::Body => {
                self.watch.reset(self.watch.exchange());
                self.link.engine().0.cancel_response();
                self.state = State::Draining;
            }
            State::Arrived => self.state = State::Idle,
            State::Idle | State::Draining => {}
        }
        self.deadline = None;
        self.body = Consumer::new();
    }

    /// Leaves the exchange in flight, as [`cancel`](Self::cancel) does, also its upload. Gives
    /// whether the connection can carry another request: an upload with no end and a response with
    /// no head end it.
    pub(crate) fn reuse(&mut self) -> bool {
        self.link.engine().0.cancel_upload();
        self.cancel();
        self.link.engine_ref().end().is_none()
    }

    /// Whether the connection ended, and the transport took no byte of the last request and holds none.
    pub(crate) fn unsent(&self) -> bool {
        let held = self.link.outstanding();
        (self.link.is_reset() || self.engine_end().is_some())
            && self.link.accepted().bytes <= self.start
            && held.submitted.is_none()
            && held.admitted_regions == 0
    }

    /// The end of the engine. The link gives it only when the last output found room: over TLS, when the
    /// transport takes the `close_notify`.
    fn engine_end(&self) -> Option<Result<(), Error>> {
        match self.link.wait() {
            Wait::Ended(end) => Some(end),
            _ => self.link.engine_ref().end(),
        }
    }

    /// Ends the connection at `now`: the exchange in flight ends with it, and over TLS the
    /// connection sends `close_notify`. Send the rest of the output, and then
    /// [`release`](Self::release) the client.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.body.cancel();
        self.watch.closed();
        self.link.engine().0.close();
        self.state = State::Idle;
        self.deadline = None;
        self.link_drive(now).map(drop)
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

    /// Drives the connection one time before a call gives a wait. Only the calls drive the
    /// client, so a call that waits with no drive leaves received bytes unread, for example the
    /// flight of the server before the end of the TLS handshake. The output that the call waits
    /// for then never goes, and the wait of the host never ends.
    fn waits(&mut self, now: Instant) -> Result<(), Error> {
        self.pump(now).map(drop)
    }

    /// Refuses a call after the end of the client, and a time on another clock.
    fn live(&self, now: Instant) -> Result<(), Error> {
        if let Some(error) = self.end {
            return Err(error);
        }
        if now.domain() != self.clock {
            return Err(misuse("the time is not on the clock of the client"));
        }
        Ok(())
    }

    /// Refuses a call that queues output after the request or the transport failed: its bytes cannot go. The end of
    /// the client can need one more drive.
    fn writable(&mut self, now: Instant) -> Result<(), Error> {
        self.failed()?;
        if !self.link.is_reset() {
            return Ok(());
        }
        Err(self.response(now)?.map_or(CHUNK_WAITS, |_| TRANSPORT_FAILED))
    }

    /// Refuses with the failure of the request in flight when its connection ended before the response head.
    pub(crate) fn failed(&mut self) -> Result<(), Error> {
        let Some(end) = self.engine_end().filter(|_| self.state == State::Head) else {
            return Ok(());
        };
        let error = unanswered(end);
        if error.kind() != Kind::Uncertain || !self.unsent() {
            return Err(error);
        }
        // The request goes again on another connection, so no byte of it can go on this one.
        self.link.reset();
        self.end = Some(UNPROCESSED_AFTER_GOAWAY);
        Err(UNPROCESSED_AFTER_GOAWAY)
    }

    /// Refuses with [`Kind::Deadline`] when `now` is at the deadline of the exchange. The client
    /// ends, unless no request went out on a clean connection.
    fn expire(&mut self, now: Instant) -> Result<(), Error> {
        let Some(deadline) = self.deadline else {
            return Ok(());
        };
        if !deadline
            .next()
            .is_reached(now)
            .map_err(|_| misuse("the time is not on the clock of the client"))?
        {
            return Ok(());
        }
        self.deadline = None;
        let reason = match self.state {
            State::Idle => {
                return Err(Error::new(
                    Kind::Deadline,
                    "the deadline came before the request went out",
                ));
            }
            State::Draining => "the deadline came before the request went out",
            State::Head => "the deadline came before the response head",
            State::Body => deadline.body_expiry(),
            State::Arrived => "the deadline came before the end of the request",
        };
        let error = Error::new(Kind::Deadline, reason);
        self.end = Some(error);
        // The exchange cannot complete, so the connection ends.
        self.body.cancel();
        self.link.engine().0.close();
        self.link_drive(now)?;
        Err(error)
    }

    /// Drives the connection until the body has a part or its end for a read, or until no event
    /// comes. Checks the deadline while the body arrives.
    fn fill(&mut self, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        match self.state {
            State::Body => self.expire(now)?,
            State::Arrived => {}
            State::Head => return Err(misuse("read the response head first")),
            State::Idle | State::Draining => return Err(misuse("no response body waits")),
        }
        while self.body.wants_data() {
            if !self.pump(now)? {
                return self.engine_end().unwrap_or(Ok(()));
            }
        }
        Ok(())
    }

    /// Drives the connection one time, and takes its event. Gives whether it took one. The
    /// engine holds the body while a part waits for a read, so each part that comes has a place.
    fn pump(&mut self, now: Instant) -> Result<bool, Error> {
        if !self.opened(now)? {
            return Ok(false);
        }
        let hold = !self.body.wants_data();
        self.link.engine().0.hold_body(hold);
        let event = self.link_drive(now)?;
        let progressed = event.is_some();
        match event {
            None => {}
            Some(ClientEvent::Informational(head)) => {
                let head = ResponseHead::h1_form(head).ok_or(NO_PLACE)?;
                self.hints.push(head, &self.budget);
            }
            Some(ClientEvent::Response(head)) => {
                if matches!(self.route, proxy::Route::Forward(_)) && head.head().status().code() == 407 {
                    self.end = Some(proxy::AUTHENTICATION_REQUIRED);
                    return Err(proxy::AUTHENTICATION_REQUIRED);
                }
                let head = ResponseHead::h1_form(head).ok_or(NO_PLACE)?;
                self.watch.response_received(self.watch.exchange(), &head);
                if self.link.engine().0.switches(head.status()) {
                    self.deadline = None;
                } else if let Some(deadline) = &mut self.deadline {
                    deadline.progress(now);
                }
                self.head = Some(head);
                self.state = State::Body;
            }
            Some(ClientEvent::Data(data)) => {
                if data.initialized() != 0
                    && let Some(deadline) = &mut self.deadline
                {
                    deadline.progress(now);
                }
                // The client drives only when the consumer takes a part.
                let taken = self.body.data(data);
                assert!(taken.is_ok(), "the client drives only when the body takes a part");
            }
            // The end of a body that the application cancelled changes nothing: the drain goes on.
            Some(ClientEvent::End(_)) if self.state == State::Draining => {}
            Some(ClientEvent::End(outcome)) => {
                self.body.end(outcome);
                self.state = State::Arrived;
            }
        }
        if self.state == State::Arrived {
            // An early response leaves only the upload under the absolute lifetime.
            self.deadline = self
                .deadline
                .filter(|_| !self.link.engine().0.ready())
                .map(|time| time.lifetime().into());
        }
        Ok(progressed)
    }

    /// Runs the SOCKS5 handshake of a proxy route. Gives whether requests can go.
    fn opened(&mut self, now: Instant) -> Result<bool, Error> {
        if self.route.setup().is_none() {
            return Ok(true);
        }
        self.live(now)?;
        self.route
            .open(&mut self.link, now)
            .inspect_err(|error| self.end = Some(*error))
    }

    /// Drives the connection one time. Over TLS, a server that selected a protocol other than
    /// HTTP/1.1 ends the client.
    fn link_drive(&mut self, now: Instant) -> Result<Option<ClientEvent>, Error> {
        let event = self.link.drive(now)?;
        if let Some(error) = self.link.refused() {
            self.end = Some(error);
            self.watch.closed();
            return Err(error);
        }
        self.watch.link(&mut self.link, Version::Http11);
        Ok(event)
    }

    /// A write that waits for room in the output gives `Blocked`, and the next write that goes
    /// gives `Unblocked`.
    fn waited(&mut self, sent: &Result<(), Error>) {
        match sent {
            Ok(()) => self.waits.went(&self.watch, self.watch.exchange()),
            Err(error) if error.kind() == Kind::Overload => self.waits.refused(&self.watch, self.watch.exchange()),
            Err(_) => {}
        }
    }
}

impl Io for Http1 {
    type End = Result<(), Error>;

    /// Drives the client as each of its calls does after its own work: it applies the deadline of
    /// the exchange, and takes the next event.
    fn advance(&mut self, now: Instant) -> Result<(), Error> {
        self.live(now)?;
        self.expire(now)?;
        self.pump(now).map(drop)
    }

    /// When to call again: now, when the transport gives what the connection waits for, at the
    /// deadline of the exchange, or never after the end.
    fn wait(&self) -> Wait {
        if let Some(error) = self.end {
            return Wait::Ended(Err(error));
        }
        match self.link.wait() {
            Wait::Until { blocked, deadline } => Wait::Until {
                blocked,
                deadline: earliest(
                    earliest(deadline, self.deadline.map(ResponseDeadline::next)),
                    self.route.setup(),
                ),
            },
            wait => wait,
        }
    }

    pass_on!(link);

    fn end_input(&mut self) {
        self.link.end_input();
    }

    /// A body in flight ends [`Outcome::Reset`](crate::body::Outcome::Reset), and the client ends.
    fn reset(&mut self) {
        self.link.reset();
    }

    /// Gives the end of the client when it can drop: after its end, when the transport accepted
    /// each output or failed. Gives `None` before that.
    fn release(&self) -> Option<Result<(), Error>> {
        self.link.release(self.end)
    }
}
