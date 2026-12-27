//! The HTTP/3 client: many requests at a time on one QUIC connection.

use core::mem;

use rstypes::buffer::{Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{ClockDomain, Deadline, Instant};

use super::{Hints, Informational, NO_PROTOCOL, NO_TUNNEL, Request, ResponseDeadline};
use crate::body::{Collect, Inflow, Outcome, Part, Read};
use crate::drive::{Error, Kind, NOT_OPEN, misuse, queued, storage};
use crate::h1;
use crate::h2::message::{self, CHUNK_WAITS, line};
use crate::h3::{self, Code, Event, Step, TURNS_MAX};
use crate::link::earliest;
use crate::message::{ResponseHead, Stream, Version};
use crate::priority::Priority;
use crate::quic::{self, StreamId};
use crate::value::{Field, Method, MethodKind, Scheme};
use crate::watch::{Ends, Waits, Watch};

const MALFORMED: Error = Error::new(Kind::Malformed, "the server sent a malformed response");
const SHORT: Error = misuse("the body is shorter than the length of the request");
const TOO_LARGE: Error = Error::new(Kind::Overload, "the body is longer than its limit");
const HEAD_REFUSED: Error = Error::new(Kind::Overload, "a limit or the budget refused the response head");
const CANCELLED: Error = Error::new(Kind::Cancelled, "the application cancelled the request");
const PARTIAL: Error = Error::new(Kind::Partial, "the stream ended before the end of the request");

/// The request body of an exchange.
#[derive(Clone, Copy, Debug)]
struct Out {
    length: Option<u64>,
    written: u64,
    /// The application finished the body.
    finished: bool,
    /// The end of the stream is in the engine, or the server stopped the body.
    ended: bool,
}

/// One exchange of the connection.
#[derive(Debug)]
struct Exchange {
    id: StreamId,
    waits: Waits,
    deadline: ResponseDeadline,
    out: Out,
    head: Option<ResponseHead>,
    /// The informational heads that wait for a read.
    hints: Hints,
    method: MethodKind,
    inflow: Inflow,
    /// Why the exchange ended before its response.
    error: Option<Error>,
    /// A read gave the error to the application.
    told: bool,
    /// A frame of the stream waits for QUIC.
    chunk: bool,
    /// The client resets the stream at the next drive.
    cancel: bool,
    /// The application left the stream.
    left: bool,
    /// The exchange changed since the last [`Http3::changed`].
    changed: bool,
}

impl Exchange {
    /// Ends the exchange: before the head with `error`, and after it with the outcome `outcome` of
    /// the body.
    fn end(&mut self, error: Error, outcome: Outcome) {
        if self.head.is_none() {
            self.error.get_or_insert(error);
        }
        self.inflow.end(outcome);
        self.changed = true;
    }

    /// Ends the exchange with a reset of the client at the next drive.
    fn refuse(&mut self, error: Error, outcome: Outcome) {
        if !(self.out.ended && self.inflow.ended()) {
            self.cancel = true;
        }
        self.end(error, outcome);
    }

    /// Ends the exchange with [`Kind::Deadline`] when `now` reached its deadline.
    fn lapse(&mut self, now: Instant) -> Result<(), Error> {
        let Some(deadline) = self.timer() else {
            return Ok(());
        };
        let reached = deadline
            .is_reached(now)
            .map_err(|_| misuse("the time is not on the clock of the client"))?;
        if reached {
            let reason = if self.head.is_none() {
                "the deadline came before the response head"
            } else if self.inflow.ended() {
                "the deadline came before the end of the request"
            } else {
                self.deadline.body_expiry()
            };
            let error = Error::new(Kind::Deadline, reason);
            self.refuse(error, Outcome::Cancelled);
            self.error = Some(error);
        }
        Ok(())
    }

    /// Whether a protocol replaced HTTP on the stream. It has its own limits of time and length.
    fn switched(&self) -> bool {
        self.head
            .as_ref()
            .is_some_and(|head| self.method.switches(head.status()))
    }

    /// After an early response, only the absolute lifetime applies to the unfinished upload.
    fn timer(&self) -> Option<Deadline> {
        if self.error.is_some() || self.cancel || self.left || self.switched() {
            None
        } else if !self.inflow.ended() {
            Some(self.deadline.next())
        } else {
            (!self.out.ended).then(|| self.deadline.lifetime())
        }
    }
}

/// One HTTP/3 client connection on one QUIC connection, with no I/O.
///
/// It has the calls and the rules of [`Http2`](super::Http2), on the request streams of one QUIC
/// connection, with the scheme `https`. Each call takes that connection. Give the client each
/// event of the QUIC connection with [`event`](Self::event), and drive it with
/// [`drive`](Self::drive) after each turn of QUIC and at [`deadline`](Self::deadline). The
/// differences:
///
/// - **Streams.** At the stream limit of the server, [`send`](Self::send) gives `None`: wait, and
///   send again.
/// - **Deadline and cancel.** They reset only the stream of the request, with
///   `H3_REQUEST_CANCELLED`, and the connection goes on.
/// - **Reuse.** A request that the server did not process, at or above the identifier of its
///   GOAWAY or with `H3_REQUEST_REJECTED`, ends with [`Kind::Overload`]: send it again.
/// - **Close.** [`close`](Self::close) sends GOAWAY. When the streams drained, the client closes
///   QUIC with `H3_NO_ERROR`, and [`release`](Self::release) gives the end after QUIC ended.
#[derive(Debug)]
pub struct Http3 {
    h3: h3::Connection,
    clock: ClockDomain,
    budget: Budget,
    body_bytes: u64,
    exchanges: Vec<Exchange>,
    _charge: Permit,
    /// The QUIC event that the engine did not take yet.
    input: Option<quic::Event>,
    /// The application closed the client, and QUIC closes after the drain.
    closing: bool,
    /// The server sent GOAWAY.
    goaway: bool,
    /// The end of the QUIC connection, or the failure of the engine.
    end: Option<Result<(), Error>>,
    watch: Watch,
}

impl Http3 {
    /// Makes the client of `transport`, a QUIC client connection with the ALPN name `h3`, for a host
    /// whose clock is `clock`. A response body has at most `body_bytes`. Each part is charged to
    /// `budget`. Refuses as [`h3::Connection::new`] does.
    pub fn new(
        transport: &mut quic::Connection,
        limits: h3::Limits,
        body_bytes: u64,
        clock: ClockDomain,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let h3 = h3::Connection::new(transport, limits, budget)?;
        let (exchanges, charge) = storage(limits.requests, budget).ok_or(Error::new(
            Kind::Overload,
            "the budget or the memory refused the table of the streams",
        ))?;
        Ok(Self {
            h3,
            clock,
            budget: budget.clone(),
            body_bytes,
            exchanges,
            _charge: charge,
            input: None,
            closing: false,
            goaway: false,
            end: None,
            watch: Watch::new(),
        })
    }

    /// Takes `event`, an event of the QUIC connection, and drives the exchanges with it at `now`.
    /// Give the events in the order of QUIC, each at once or after the other events of its datagram.
    /// Refuses with the error that ended the client, and with [`Kind::Misuse`] when the time is not
    /// on the clock of the client.
    pub fn event(&mut self, q: &mut quic::Connection, event: quic::Event, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        match event {
            quic::Event::Closed(result) => self.ended(result),
            event if self.end.is_none() => {
                self.input = Some(event);
                return self.pump(q, now);
            }
            _ => {}
        }
        Ok(())
    }

    /// Drives the exchanges at `now` with no event: after each turn of QUIC, which can grant
    /// credit, and at [`deadline`](Self::deadline). Refuses as [`event`](Self::event) does.
    pub fn drive(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        self.pump(q, now)
    }

    /// The time to drive the client with no event: the earliest deadline of the exchanges in
    /// flight, and the rest of the QPACK encoder.
    pub fn deadline(&self) -> Option<Deadline> {
        if self.end.is_some() {
            return None;
        }
        self.exchanges
            .iter()
            .map(Exchange::timer)
            .fold(self.h3.deadline(), earliest)
    }

    /// Sends `request` on a new stream, with `deadline` for its exchange, at `now`, and gives the
    /// stream, as [`Http2::send`](super::Http2::send) does. Gives `None` while each stream is in
    /// use, before the handshake completes, and while the server allows no new stream.
    pub fn send(
        &mut self,
        q: &mut quic::Connection,
        request: &Request<'_>,
        deadline: impl Into<ResponseDeadline>,
        now: Instant,
    ) -> Result<Option<Stream>, Error> {
        if request.method == Method::CONNECT {
            return Err(NO_TUNNEL);
        }
        self.open(q, request, &[], deadline.into(), now)
    }

    /// Sends `request` as [`send`](Self::send) does, with the fields `front` before its own, as
    /// [`Http2::open`](super::Http2::open) does.
    pub(crate) fn open(
        &mut self,
        q: &mut quic::Connection,
        request: &Request<'_>,
        front: &[Field<'_>],
        deadline: ResponseDeadline,
        now: Instant,
    ) -> Result<Option<Stream>, Error> {
        self.send_on(h3::Connection::open, q, (request, front), deadline, now)
    }

    /// Sends `request` as [`send`](Self::send) does, also before the handshake completes. What
    /// goes before then, also of the body, is early data (RFC 8470): it saves one round trip, and
    /// **an attacker can replay it**. The server can then process the request two times, so send
    /// only a request whose copy does no harm at any later time, for example a read.
    ///
    /// [`quic::Connection::open_early`] says which connection can send early data. Each other one
    /// gives `None` until the handshake completes. When the server refuses the early data, QUIC
    /// sends the request again after the handshake. After a `425 (Too Early)` answer, send the
    /// request again with [`send`](Self::send).
    pub fn send_early(
        &mut self,
        q: &mut quic::Connection,
        request: &Request<'_>,
        deadline: impl Into<ResponseDeadline>,
        now: Instant,
    ) -> Result<Option<Stream>, Error> {
        if request.method == Method::CONNECT {
            return Err(NO_TUNNEL);
        }
        self.h3.start_early();
        self.send_on(h3::Connection::open_early, q, (request, &[]), deadline.into(), now)
    }

    /// Sends `request` on the stream that `open` gives.
    fn send_on(
        &mut self,
        open: fn(&mut h3::Connection, &mut quic::Connection) -> Result<Option<StreamId>, h3::Error>,
        q: &mut quic::Connection,
        (request, front): (&Request<'_>, &[Field<'_>]),
        deadline: ResponseDeadline,
        now: Instant,
    ) -> Result<Option<Stream>, Error> {
        self.live(now)?;
        if deadline.lifetime().instant().domain() != self.clock {
            return Err(misuse("the deadline is not on the clock of the client"));
        }
        if deadline.lifetime().is_reached(now) == Ok(true) {
            return Err(Error::new(
                Kind::Deadline,
                "the deadline came before the request went out",
            ));
        }
        let Request {
            method,
            target,
            authority,
            fields,
            length,
        } = *request;
        super::proxy::check(fields)?;
        message::sendable(fields)?;
        // The input that waits can hold a GOAWAY, which ends the reuse of the connection.
        self.pump(q, now)?;
        self.live(now)?;
        if self.closing || self.goaway {
            return Err(misuse("the connection takes no more requests: make a new client"));
        }
        if method == Method::CONNECT {
            match self.h3.peer_connects() {
                Some(true) => {}
                Some(false) => return Err(NO_PROTOCOL),
                None => return Ok(None),
            }
        }
        if self.exchanges.len() == self.exchanges.capacity() && !self.evict(q)? {
            return Ok(None);
        }
        let Some(id) = open(&mut self.h3, q)? else {
            return Ok(None);
        };
        let mut digits = [0; 20];
        let length_line = length
            .filter(|&length| length > 0)
            .map(|length| line(b"content-length", h1::digits(length, 10, &mut digits)));
        let lines = || {
            [
                line(b":method", method.as_bytes()),
                line(b":scheme", Scheme::HTTPS.as_bytes()),
                line(b":authority", authority.as_bytes()),
                line(b":path", target.as_bytes()),
            ]
            .into_iter()
            .chain(message::lines(front))
            .chain(message::lines(fields))
            .chain(length_line)
        };
        let end = length == Some(0);
        let stream = Stream(id.get());
        let mut new = exchange(id, deadline, length, method, self.watch.ends(stream));
        if let Err(error) = self.h3.lines(id, lines, end) {
            // The stream resets at the next drive, and its place frees.
            new.left = true;
            new.cancel = true;
            self.exchanges.push(new);
            return Err(error.into());
        }
        new.out.ended = end;
        new.out.finished = end;
        self.exchanges.push(new);
        self.watch.opened(stream);
        self.watch.request_sent(stream, method, fields);
        self.pump(q, now)?;
        Ok(Some(stream))
    }

    /// Queues `data` as the next bytes of the request body of `stream`, with no copy. QUIC takes a
    /// region larger than its send limit in parts. Refuses with [`Kind::Overload`] while the frame
    /// before waits for QUIC or the budget is full, so drive first, and with [`Kind::Misuse`] when
    /// `data` passes the length of the request.
    pub fn write(&mut self, q: &mut quic::Connection, stream: Stream, data: &Lease, now: Instant) -> Result<(), Error> {
        let len = data.initialized() as u64;
        let out = self.body(stream, now)?.1;
        if len == 0 {
            return Ok(());
        }
        if out
            .length
            .is_some_and(|length| out.written.saturating_add(len) > length)
        {
            return Err(misuse("the body passes the length of the request"));
        }
        let Some(index) = self.room(q, stream, now)? else {
            self.blocked(stream);
            return Err(CHUNK_WAITS);
        };
        self.h3
            .data(self.exchanges[index].id, data, false)
            .inspect_err(|_| self.blocked(stream))?;
        let exchange = &mut self.exchanges[index];
        exchange.waits.went(&self.watch, stream);
        exchange.chunk = true;
        exchange.out.written += len;
        self.pump(q, now)
    }

    /// Ends the request body of `stream`. While the frame before waits for QUIC, the end goes after
    /// it. Refuses with [`Kind::Misuse`] when the body is shorter than the length of the request.
    pub fn finish(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<(), Error> {
        let (index, out) = self.body(stream, now)?;
        if out.length.is_some_and(|length| out.written < length) {
            return Err(SHORT);
        }
        self.exchanges[index].out.finished = true;
        self.pump(q, now)
    }

    /// Ends the request body of `stream` with `trailers`. Gives `false` while the frame before
    /// waits for QUIC, or while the budget is full and other frames use the reserve of the
    /// connection ([`h3::Limits::control_bytes`]): drive, and call again. Refuses as
    /// [`finish`](Self::finish) does, and with [`Kind::Misuse`] for a connection-specific field.
    pub fn finish_with_trailers(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        trailers: &[Field<'_>],
        now: Instant,
    ) -> Result<bool, Error> {
        let out = self.body(stream, now)?.1;
        if out.length.is_some_and(|length| out.written < length) {
            return Err(SHORT);
        }
        super::proxy::check(trailers)?;
        message::sendable(trailers)?;
        let Some(index) = self.room(q, stream, now)? else {
            self.blocked(stream);
            return Ok(false);
        };
        let exchange = &mut self.exchanges[index];
        if !self.h3.try_lines(exchange.id, || message::lines(trailers), true)? {
            self.blocked(stream);
            return Ok(false);
        }
        exchange.waits.went(&self.watch, stream);
        exchange.chunk = true;
        exchange.out.finished = true;
        exchange.out.ended = true;
        self.pump(q, now)?;
        Ok(true)
    }

    /// Gives the response head of `stream`, or `None` when it has not arrived, as
    /// [`Http2::response`](super::Http2::response) does.
    pub fn response(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        now: Instant,
    ) -> Result<Option<ResponseHead>, Error> {
        self.live(now)?;
        self.pump(q, now)?;
        let index = self.expire(stream, now)?;
        let exchange = &mut self.exchanges[index];
        match (&exchange.head, exchange.error) {
            (Some(head), _) => Ok(Some(head.clone())),
            (None, Some(error)) => {
                exchange.told = true;
                Err(error)
            }
            (None, None) => Ok(None),
        }
    }

    /// Gives the next informational (1xx) head of `stream`, as
    /// [`Http1::informational`](super::Http1::informational) does. Refuses as
    /// [`response`](Self::response) does.
    pub fn informational(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        now: Instant,
    ) -> Result<Option<Informational>, Error> {
        self.live(now)?;
        self.pump(q, now)?;
        let index = self.expire(stream, now)?;
        let exchange = &mut self.exchanges[index];
        match (exchange.hints.next(), exchange.error) {
            (Some(next), _) => Ok(Some(next)),
            (None, Some(error)) if exchange.head.is_none() => {
                exchange.told = true;
                Err(error)
            }
            (None, _) => Ok(None),
        }
    }

    /// Copies the next bytes of the response body of `stream` into the free capacity of `region`,
    /// as [`Http2::read_into`](super::Http2::read_into) does.
    pub fn read_into<B: BufferMut>(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        now: Instant,
        region: &mut WriteLoan<B>,
    ) -> Result<Read<'_>, Error> {
        let index = self.fill(q, stream, now)?;
        Ok(self.exchanges[index].inflow.consumer().read_into(region))
    }

    /// Gives the next part of the response body of `stream` as a view of its received region, as
    /// [`Http2::next`](super::Http2::next) does.
    pub fn next(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<Option<Part>, Error> {
        let index = self.fill(q, stream, now)?;
        Ok(self.exchanges[index].inflow.consumer().next())
    }

    /// Collects the response body of `stream` into `region`, as
    /// [`Http2::collect`](super::Http2::collect) does.
    pub fn collect<B: BufferMut>(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        now: Instant,
        region: &mut WriteLoan<B>,
    ) -> Result<Collect, Error> {
        loop {
            let index = self.fill(q, stream, now)?;
            let inflow = &mut self.exchanges[index].inflow;
            if inflow.waits() {
                return Ok(Collect::More);
            }
            match inflow.consumer().collect(region) {
                Collect::More => {}
                collect => return Ok(collect),
            }
        }
    }

    /// The bytes of the response body of `stream` that the client gave so far, through each read.
    pub fn delivered(&mut self, stream: Stream) -> u64 {
        self.find(stream)
            .map_or(0, |index| self.exchanges[index].inflow.consumer().delivered())
    }

    /// Asks the server to send the response of `stream` with `priority`, in a PRIORITY_UPDATE
    /// (RFC 9218, section 7.2), as [`Http2::prioritize`](super::Http2::prioritize) does. Gives
    /// `false` while the control stream has no room: drive, and call again. A stream whose response
    /// ended changes nothing.
    pub fn prioritize(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        priority: Priority,
        now: Instant,
    ) -> Result<bool, Error> {
        self.live(now)?;
        let index = self.expire(stream, now)?;
        let exchange = &self.exchanges[index];
        if exchange.inflow.ended() || exchange.cancel {
            return Ok(true);
        }
        if queued(self.h3.priority_update(exchange.id, priority).map_err(Error::from))?.is_none() {
            return Ok(false);
        }
        self.pump(q, now)?;
        Ok(true)
    }

    /// Leaves `stream`: the client forgets it. When its exchange did not end, the stream resets at
    /// the next drive, and the connection goes on.
    pub fn cancel(&mut self, stream: Stream) {
        let Some(index) = self.find(stream) else { return };
        let exchange = &mut self.exchanges[index];
        exchange.left = true;
        // A stream resets only when its exchange did not end, as `refuse` says.
        if !(exchange.out.ended && exchange.inflow.ended()) {
            self.watch.reset(stream);
        }
        exchange.refuse(CANCELLED, Outcome::Cancelled);
    }

    /// A write of `stream` waits for the frame before.
    fn blocked(&mut self, stream: Stream) {
        if let Some(index) = self.find(stream) {
            self.exchanges[index].waits.refused(&self.watch, stream);
        }
    }

    /// Closes the client at `now`: each exchange in flight ends with it, and the client sends
    /// GOAWAY. After the drain, it closes QUIC with `H3_NO_ERROR`.
    pub fn close(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        self.closing = true;
        self.watch.closed();
        for exchange in &mut self.exchanges {
            exchange.left = true;
            exchange.refuse(
                Error::new(Kind::Cancelled, "the application closed the client"),
                Outcome::Cancelled,
            );
        }
        self.pump(q, now)
    }

    /// Gives each stream whose exchange changed since the last call: its response head or a
    /// failure arrived, a part or the end of its body, room for its next frame, its deadline came,
    /// or the connection ended.
    pub fn changed(&mut self, mut each: impl FnMut(Stream)) {
        for exchange in &mut self.exchanges {
            if mem::take(&mut exchange.changed) {
                each(Stream(exchange.id.get()));
            }
        }
    }

    /// Gives the end of the client after it closed QUIC, the QUIC connection ended, or the engine
    /// failed, and `None` before. Keep driving QUIC through its closing period.
    pub fn release(&self) -> Option<Result<(), Error>> {
        self.end
    }

    fn check(&self, now: Instant) -> Result<(), Error> {
        if now.domain() != self.clock {
            return Err(misuse("the time is not on the clock of the client"));
        }
        Ok(())
    }

    /// Refuses a call after the end of the client, and a time on another clock.
    fn live(&self, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        match self.end {
            Some(Err(error)) => Err(error),
            Some(Ok(())) => Err(misuse("the connection ended")),
            None => Ok(()),
        }
    }

    fn find(&self, stream: Stream) -> Option<usize> {
        self.exchanges.iter().position(|exchange| exchange.id.get() == stream.0)
    }

    /// The exchange of `stream` that the application did not leave. At its deadline, it ends with
    /// [`Kind::Deadline`].
    fn expire(&mut self, stream: Stream, now: Instant) -> Result<usize, Error> {
        let index = self
            .find(stream)
            .filter(|&index| !self.exchanges[index].left)
            .ok_or(NOT_OPEN)?;
        let exchange = &mut self.exchanges[index];
        exchange.lapse(now)?;
        match exchange.error {
            Some(error) if error.kind() == Kind::Deadline => {
                exchange.told = true;
                Err(error)
            }
            _ => Ok(index),
        }
    }

    /// The request of `stream`, open for its body.
    fn body(&mut self, stream: Stream, now: Instant) -> Result<(usize, Out), Error> {
        self.live(now)?;
        let index = self.expire(stream, now)?;
        let exchange = &self.exchanges[index];
        if exchange.out.finished {
            return Err(misuse("the request is finished"));
        }
        if exchange.out.ended || exchange.cancel {
            return Err(exchange.error.unwrap_or(PARTIAL));
        }
        Ok((index, exchange.out))
    }

    /// The exchange of `stream` when the engine has room for its next frame, after one drive.
    fn room(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<Option<usize>, Error> {
        let index = self.body(stream, now)?.0;
        if self.exchanges[index].chunk {
            self.pump(q, now)?;
        }
        let index = self.body(stream, now)?.0;
        Ok((!self.exchanges[index].chunk).then_some(index))
    }

    /// Drives the body of `stream` for a read: it gives the next part to its consumer.
    fn fill(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<usize, Error> {
        self.check(now)?;
        let index = self.expire(stream, now)?;
        let exchange = &mut self.exchanges[index];
        if exchange.head.is_none() {
            exchange.told = exchange.error.is_some();
            return Err(exchange.error.unwrap_or(misuse("read the response head first")));
        }
        exchange.inflow.feed();
        if self.end.is_none() {
            self.pump(q, now)?;
        }
        self.expire(stream, now)
    }

    /// Frees the place of each exchange that ended and whose end the application read, for a new
    /// request. After an early response, the request goes on. Gives whether it freed one.
    fn evict(&mut self, q: &mut quic::Connection) -> Result<bool, Error> {
        for exchange in &mut self.exchanges {
            exchange.left |= exchange.told || exchange.out.ended && exchange.inflow.consumer().given();
        }
        let before = self.exchanges.len();
        self.settle(q)?;
        Ok(self.exchanges.len() < before)
    }

    /// Drives the engine until it waits: the work of the streams first, then each event.
    fn pump(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
        if self.end.is_some() {
            return Ok(());
        }
        for exchange in &mut self.exchanges {
            exchange.lapse(now)?;
        }
        let result = self.settle(q);
        for _ in 0..TURNS_MAX {
            let step = match result.and_then(|()| self.h3.drive(q, &mut self.input, now).map_err(Error::from)) {
                Ok(step) => step,
                Err(error) => {
                    self.ended(Err(error));
                    return Err(error);
                }
            };
            if q.negotiated().is_some() {
                self.watch.ready(Version::Http3);
            }
            match step {
                Step::Wait => {
                    if self.h3.regained() {
                        self.exchanges.iter_mut().for_each(|exchange| exchange.changed = true);
                    }
                    // QUIC gives this end no event of its own close: the client ends here.
                    if self.closing && self.h3.drained() {
                        let _closed = q.close(Code::NoError as u64, now);
                        self.ended(Ok(()));
                    }
                    return Ok(());
                }
                Step::Again => {}
                Step::Event(event) => self.on(event, now),
            }
        }
        let error = Error::new(Kind::Overload, "the HTTP/3 engine did not reach a wait");
        self.ended(Err(error));
        Err(error)
    }

    /// The work of the streams before a drive: the GOAWAY of a close, the resets of the client,
    /// the credit of the bytes that the application read, the end of a finished body, and the
    /// retire of each stream that the application left.
    fn settle(&mut self, q: &mut quic::Connection) -> Result<(), Error> {
        if self.closing {
            let _started = self.h3.goaway();
        }
        let mut index = 0;
        while index < self.exchanges.len() {
            let Self {
                h3, exchanges, input, ..
            } = self;
            let exchange = &mut exchanges[index];
            let id = exchange.id;
            if exchange.chunk && !h3.sent(id).is_some_and(|(_, queued)| queued) {
                exchange.chunk = false;
                exchange.changed = true;
            }
            if mem::take(&mut exchange.cancel) {
                h3.cancel(q, id)?;
                exchange.out.ended = true;
            }
            let due = if exchange.left {
                exchange.inflow.drop_rest()
            } else {
                exchange.inflow.take_credit(u64::MAX)
            };
            if due > 0 {
                h3.release(q, id, due)?;
            }
            if exchange.out.finished && !exchange.out.ended && !exchange.chunk {
                h3.finish(id)?;
                exchange.out.ended = true;
                exchange.chunk = true;
            }
            if exchange.left && !h3::waits_for(input.as_ref(), id) && h3.retire(q, id)? {
                exchanges.remove(index);
            } else {
                index += 1;
            }
        }
        Ok(())
    }

    /// Takes one event of the engine at `now`.
    fn on(&mut self, event: Event, now: Instant) {
        let (id, response, part) = match event {
            Event::Informational(id, head) => {
                if let Some(index) = self.find(Stream(id.get())) {
                    let exchange = &mut self.exchanges[index];
                    exchange.hints.push(head, &self.budget);
                    exchange.changed = true;
                }
                return;
            }
            Event::Response(id, head) => (id, Some(head), None),
            Event::Body(id, part) => (id, None, Some(part)),
            Event::Stopped(id, _) => (id, None, None),
            Event::GoAway(first) => {
                self.goaway = true;
                for exchange in &mut self.exchanges {
                    if exchange.id.get() >= first {
                        exchange.end(super::UNPROCESSED_AFTER_GOAWAY, Outcome::Reset(None));
                    }
                }
                return;
            }
            Event::Closed(result) => return self.ended(result),
            Event::Settings(_) | Event::Request(..) => return,
        };
        let Some(index) = self.find(Stream(id.get())) else {
            return;
        };
        let body_bytes = self.body_bytes;
        let exchange = &mut self.exchanges[index];
        exchange.changed = true;
        match (response, part) {
            (Some(head), _) => {
                self.watch.response_received(Stream(id.get()), &head);
                if head.length().is_some_and(|length| length > body_bytes) {
                    exchange.refuse(TOO_LARGE, Outcome::Malformed);
                } else {
                    exchange.head = Some(head);
                    exchange.deadline.progress(now);
                }
            }
            (None, Some(Part::Data(data))) => {
                let len = data.initialized() as u64;
                let limit = if exchange.switched() { u64::MAX } else { body_bytes };
                if exchange.left || exchange.cancel || exchange.inflow.ended() {
                    exchange.inflow.discard(data);
                } else if exchange.inflow.received().saturating_add(len) > limit {
                    exchange.inflow.discard(data);
                    exchange.refuse(TOO_LARGE, Outcome::Malformed);
                } else if exchange.inflow.data(data, &self.budget).is_err() {
                    exchange.refuse(
                        Error::new(Kind::Overload, "the budget refused a part of the body"),
                        Outcome::Cancelled,
                    );
                } else if len != 0 {
                    exchange.deadline.progress(now);
                }
            }
            (None, Some(Part::End(outcome))) => {
                let error = match outcome {
                    Outcome::Reset(Some(code)) if code == Code::RequestRejected as u64 => super::UNPROCESSED,
                    Outcome::Reset(_) => Error::new(Kind::Uncertain, "the server reset the stream before the response"),
                    Outcome::Cancelled => HEAD_REFUSED,
                    _ => MALFORMED,
                };
                exchange.end(error, outcome);
            }
            // The server stopped the request body: the response can still come (RFC 9114,
            // section 4.1.1).
            (None, None) => exchange.out.ended = true,
        }
    }

    /// The connection ended with `end`: each exchange in flight ends with it.
    fn ended(&mut self, end: Result<(), Error>) {
        if self.end.is_some() {
            return;
        }
        self.end = Some(end);
        self.watch.closed();
        let error = match end {
            Err(error) => error,
            Ok(()) => Error::new(Kind::Partial, "the connection ended before the response"),
        };
        for exchange in &mut self.exchanges {
            let outcome = if end.is_err() {
                Outcome::Reset(None)
            } else {
                Outcome::Truncated
            };
            exchange.end(error, outcome);
        }
    }
}

/// A new exchange on stream `id`, whose received body ends through `ends`.
fn exchange(id: StreamId, deadline: ResponseDeadline, length: Option<u64>, method: Method<'_>, ends: Ends) -> Exchange {
    let mut exchange = Exchange {
        id,
        waits: Waits::new(),
        deadline,
        out: Out {
            length,
            written: 0,
            finished: false,
            ended: false,
        },
        head: None,
        hints: Hints::default(),
        method: MethodKind::of(method),
        inflow: Inflow::default(),
        error: None,
        told: false,
        chunk: true,
        cancel: false,
        left: false,
        changed: false,
    };
    exchange.inflow.watch(ends);
    exchange
}
