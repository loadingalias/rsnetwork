//! The HTTP/3 client: many requests at a time on one QUIC connection.

use core::mem;

use rstypes::buffer::{Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::capacity::Budget;
use rstypes::time::{ClockDomain, Deadline, Instant};

use super::{Hints, Informational, NO_PROTOCOL, NO_TUNNEL, Request, ResponseDeadline};
use crate::body::{Collect, Inflow, Outcome, Part, Read};
use crate::drive::{Error, Kind, NOT_OPEN, misuse, queued};
use crate::h1;
use crate::h2::message::{self, CHUNK_WAITS};
use crate::h3::{self, Code, Event, Step, TURNS_MAX, each_end};
use crate::hpack::FieldLine;
use crate::link::earliest;
use crate::message::{ResponseHead, Stream, Version};
use crate::priority::Priority;
use crate::quic::{self, StreamId};
use crate::table::{Entry, Listed, Table};
use crate::value::{Field, Method, MethodKind, Scheme};
use crate::watch::{Waits, Watch};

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
    listed: Listed,
}

impl Entry for Exchange {
    const STEP: u64 = 4;

    fn stream(&self) -> Stream {
        Stream(self.id.get())
    }

    fn listed(&mut self) -> &mut Listed {
        &mut self.listed
    }
}

impl Exchange {
    /// Ends the exchange: before the head with `error`, and after it with the outcome `outcome` of
    /// the body.
    fn end(&mut self, error: Error, outcome: Outcome) {
        if self.head.is_none() {
            self.error.get_or_insert(error);
        }
        self.inflow.end(outcome);
    }

    /// Ends the exchange with a reset of the client at the next drive.
    fn refuse(&mut self, error: Error, outcome: Outcome) {
        if !(self.out.ended && self.inflow.ended()) {
            self.cancel = true;
        }
        self.end(error, outcome);
    }

    /// Ends the exchange with [`Kind::Deadline`] when `now` reached its deadline. Gives whether it did.
    fn lapse(&mut self, now: Instant) -> bool {
        let progress = (self.head.is_some(), self.inflow.ended());
        let lapsed = self.deadline.lapsed(self.timer(), now, progress);
        if let Some(error) = lapsed {
            self.refuse(error, Outcome::Cancelled);
            self.error = Some(error);
        }
        lapsed.is_some()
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
    exchanges: Table<Exchange>,
    /// No exchange has an earlier deadline.
    due: Option<Deadline>,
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
        Ok(Self {
            h3,
            clock,
            budget: budget.clone(),
            body_bytes,
            exchanges: Table::new(limits.requests, budget)?,
            due: None,
            input: None,
            closing: false,
            goaway: false,
            end: None,
            watch: Watch::new(),
        })
    }

    #[cfg(feature = "websocket")]
    pub(crate) const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Takes `event`, an event of the QUIC connection, and drives the exchanges with it at `now`.
    /// Give the events in the order of QUIC, each at once or after the other events of its datagram.
    /// Refuses with the error that ended the client, and with [`Kind::Misuse`] when the time is not
    /// on the clock of the client.
    pub fn event(&mut self, q: &mut quic::Connection, event: quic::Event, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        // A stream that the application left goes after the acknowledgement of its end.
        if let quic::Event::Acknowledged { stream, end: true, .. } = event
            && let Some(index) = self.exchanges.find(Stream(stream.get()))
        {
            self.exchanges.mark(index);
        }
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

    /// The time to drive the client with no event: the earliest deadline of the exchanges in
    /// flight, and the rest of the engine.
    pub fn deadline(&self) -> Option<Deadline> {
        if self.end.is_some() {
            return None;
        }
        earliest(self.due, self.h3.deadline())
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

    /// Whether the connection takes a new request: it did not close, the server sent no GOAWAY,
    /// and it did not end.
    pub(crate) fn takes(&self) -> bool {
        self.end.is_none() && !self.closing && !self.goaway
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
        if !self.takes() {
            return Err(misuse("the connection takes no more requests: make a new client"));
        }
        if method == Method::CONNECT {
            match self.h3.peer_connects() {
                Some(true) => {}
                Some(false) => return Err(NO_PROTOCOL),
                None => return Ok(None),
            }
        }
        if !self.exchanges.room() && !self.evict(q)? {
            return Ok(None);
        }
        let Some(id) = open(&mut self.h3, q)? else {
            return Ok(None);
        };
        let mut digits = [0; 20];
        let length_line = length
            .filter(|&length| length > 0)
            .map(|length| FieldLine::new(b"content-length", h1::digits(length, 10, &mut digits)));
        let lines = || {
            [
                FieldLine::new(b":method", method.as_bytes()),
                FieldLine::new(b":scheme", Scheme::HTTPS.as_bytes()),
                FieldLine::new(b":authority", authority.as_bytes()),
                FieldLine::new(b":path", target.as_bytes()),
            ]
            .into_iter()
            .chain(message::lines(front))
            .chain(message::lines(fields))
            .chain(length_line)
        };
        let end = length == Some(0);
        let stream = Stream(id.get());
        let mut new = exchange(id, deadline, length, method);
        if let Err(error) = self.h3.lines(id, lines, end) {
            // The stream resets at the next drive, and its place frees.
            new.left = true;
            new.cancel = true;
            let index = self.exchanges.insert(new);
            self.exchanges.mark(index);
            return Err(error.into());
        }
        new.out.ended = end;
        new.out.finished = end;
        new.inflow.consumer().watch(self.watch.ends(stream));
        self.due = earliest(self.due, new.timer());
        self.exchanges.insert(new);
        self.watch.opened(stream);
        self.watch.request_sent(stream, method, fields);
        self.pump(q, now)?;
        Ok(Some(stream))
    }

    /// Queues `data` as the next bytes of the request body of `stream`, with no copy. QUIC takes a
    /// region larger than its send limit in parts. Refuses with [`Kind::Overload`] while the frame
    /// before waits for QUIC or the budget is full, so drive first, and with [`Kind::Misuse`] when
    /// `data` passes the length of the request. After a failure, each call of a request body refuses as
    /// [`Http2::write`](super::Http2::write) does.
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
        self.exchanges.mark(index);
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
        if !self
            .h3
            .try_lines(exchange.id, || message::lines(trailers), Some(&h3::empty()))?
        {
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
        self.drive(q, now)?;
        self.head(stream, now)
    }

    /// Gives the response head of `stream` that arrived, as [`response`](Self::response) does with no drive.
    pub(crate) fn head(&mut self, stream: Stream, now: Instant) -> Result<Option<ResponseHead>, Error> {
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
        self.drive(q, now)?;
        self.hint(stream, now)
    }

    /// Gives the next informational head of `stream` that arrived, as [`informational`](Self::informational)
    /// does with no drive.
    pub(crate) fn hint(&mut self, stream: Stream, now: Instant) -> Result<Option<Informational>, Error> {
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

    each_end!(
        "Refuses with [`Kind::Misuse`] when no response head arrived, and with [`Kind::Deadline`] at the deadline."
    );

    /// The bytes of the response body of `stream` that the client gave so far, through each read.
    pub fn delivered(&mut self, stream: Stream) -> u64 {
        self.exchanges
            .find(stream)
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
        let Some(index) = self.exchanges.find(stream) else {
            return;
        };
        let exchange = &mut self.exchanges[index];
        if mem::replace(&mut exchange.left, true) {
            return;
        }
        // A stream resets only when its exchange did not end.
        if !(exchange.out.ended && exchange.inflow.ended()) {
            self.watch.reset(stream);
            exchange.refuse(CANCELLED, Outcome::Cancelled);
        }
        self.exchanges.mark(index);
    }

    /// A write of `stream` waits for the frame before.
    fn blocked(&mut self, stream: Stream) {
        if let Some(index) = self.exchanges.find(stream) {
            self.exchanges[index].waits.refused(&self.watch, stream);
        }
    }

    /// Closes the client at `now`: each exchange in flight ends with it, and the client sends
    /// GOAWAY. After the drain, it closes QUIC with `H3_NO_ERROR`.
    pub fn close(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        self.closing = true;
        self.watch.closed();
        self.exchanges.update(|exchange| {
            exchange.left = true;
            exchange.refuse(
                Error::new(Kind::Cancelled, "the application closed the client"),
                Outcome::Cancelled,
            );
            true
        });
        self.pump(q, now)
    }

    /// Gives each stream whose exchange changed since the last call: its response head or a
    /// failure arrived, a part or the end of its body, room for its next frame, its deadline came,
    /// or the connection ended.
    pub fn changed(&mut self, each: impl FnMut(Stream)) {
        self.exchanges.changed(each);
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

    /// The exchange of `stream` that the application did not leave. At its deadline, it ends with
    /// [`Kind::Deadline`].
    fn expire(&mut self, stream: Stream, now: Instant) -> Result<usize, Error> {
        let index = self
            .exchanges
            .find(stream)
            .filter(|&index| !self.exchanges[index].left)
            .ok_or(NOT_OPEN)?;
        if self.exchanges[index].lapse(now) {
            self.exchanges.touch(index);
        }
        let exchange = &mut self.exchanges[index];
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
        self.check(now)?;
        let index = self.expire(stream, now)?;
        let exchange = &self.exchanges[index];
        if exchange.out.finished {
            return Err(misuse("the request is finished"));
        }
        match exchange.error {
            Some(error) => Err(error),
            None if exchange.out.ended || exchange.cancel || self.end.is_some() => Err(PARTIAL),
            None => Ok((index, exchange.out)),
        }
    }

    /// Refuses with the failure of the request of `stream` before its response head.
    #[cfg(feature = "udp")]
    pub(crate) fn failed(&self, stream: Stream) -> Result<(), Error> {
        let index = self.exchanges.find(stream);
        index.and_then(|index| self.exchanges[index].error).map_or(Ok(()), Err)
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

    /// The body of `stream`, for a read: it gives the next part to its consumer. With `q`, it drives first.
    pub(crate) fn fill(
        &mut self,
        q: Option<&mut quic::Connection>,
        stream: Stream,
        now: Instant,
    ) -> Result<&mut Inflow, Error> {
        self.check(now)?;
        let index = self.expire(stream, now)?;
        let exchange = &mut self.exchanges[index];
        if exchange.head.is_none() {
            exchange.told = exchange.error.is_some();
            return Err(exchange.error.unwrap_or(misuse("read the response head first")));
        }
        exchange.inflow.feed();
        if let Some(q) = q {
            self.pump(q, now)?;
        }
        let index = self.expire(stream, now)?;
        // The caller now reads a part: its credit goes back before the next drive.
        self.exchanges.mark(index);
        Ok(&mut self.exchanges[index].inflow)
    }

    /// Frees the place of each exchange that ended and whose end the application read, for a new
    /// request. After an early response, the request goes on. Gives whether it freed one.
    fn evict(&mut self, q: &mut quic::Connection) -> Result<bool, Error> {
        self.exchanges.update(|exchange| {
            exchange.left |= exchange.told || exchange.out.ended && exchange.inflow.consumer().given();
            exchange.left
        });
        let before = self.exchanges.len();
        self.settle(q)?;
        Ok(self.exchanges.len() < before)
    }

    /// Drives the engine until it waits: the work of the streams first, then each event.
    fn pump(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
        if self.end.is_some() {
            return Ok(());
        }
        if self.due.is_some_and(|due| due.is_reached(now) == Ok(true)) {
            self.due = None;
            self.exchanges.update(|exchange| {
                let lapsed = exchange.lapse(now);
                self.due = earliest(self.due, exchange.timer());
                lapsed
            });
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
            if let Some(id) = self.h3.went()
                && let Some(index) = self.exchanges.find(Stream(id.get()))
            {
                self.exchanges[index].chunk = false;
                self.exchanges.touch(index);
            }
            match step {
                Step::Wait => {
                    if self.h3.regained() {
                        self.exchanges.update(|_| true);
                    }
                    if self.h3.at_rest() {
                        self.exchanges.rest();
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
        for _ in 0..self.exchanges.marked() {
            let Some(index) = self.exchanges.next_marked() else {
                continue;
            };
            let Self {
                h3, exchanges, input, ..
            } = self;
            let exchange = &mut exchanges[index];
            let id = exchange.id;
            if mem::take(&mut exchange.cancel) {
                h3.cancel(q, id)?;
                exchange.out.ended = true;
            }
            if exchange.left {
                exchange.inflow.cancel();
            }
            let credit = exchange.inflow.take_credit(u64::MAX);
            if credit > 0 {
                h3.release(q, id, credit)?;
            }
            if exchange.out.finished && !exchange.out.ended && !exchange.chunk {
                h3.finish(id)?;
                exchange.out.ended = true;
                exchange.chunk = true;
            }
            if exchange.left && h3::waits_for(input.as_ref(), id) {
                exchanges.mark(index);
            } else if exchange.left && h3.retire(q, id)? {
                let head = exchanges.remove(index).and_then(|exchange| exchange.head);
                h3.heads.recycle(head.and_then(ResponseHead::into_multiplexed));
            }
        }
        if self.exchanges.is_empty() {
            self.due = None;
        }
        Ok(())
    }

    /// Takes one event of the engine at `now`.
    fn on(&mut self, event: Event, now: Instant) {
        let (id, response, part) = match event {
            Event::Informational(id, head) => {
                if let Some(index) = self.exchanges.find(Stream(id.get())) {
                    self.exchanges[index].hints.push(head, &self.budget);
                    self.exchanges.touch(index);
                }
                return;
            }
            Event::Response(id, head) => (id, Some(head), None),
            Event::Body(id, part) => (id, None, Some(part)),
            Event::Stopped(id, _) => (id, None, None),
            Event::GoAway(first) => {
                self.goaway = true;
                // The server can leave these streams open, so the client resets them (RFC 9114, section 5.2).
                self.exchanges.update(|exchange| {
                    let above = exchange.id.get() >= first;
                    if above {
                        exchange.refuse(super::UNPROCESSED_AFTER_GOAWAY, Outcome::Reset(None));
                    }
                    above
                });
                return;
            }
            Event::Closed(result) => return self.ended(result),
            Event::Settings(_) | Event::Request(..) => return,
        };
        let Some(index) = self.exchanges.find(Stream(id.get())) else {
            return;
        };
        self.exchanges.touch(index);
        let body_bytes = self.body_bytes;
        let exchange = &mut self.exchanges[index];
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
        self.due = earliest(self.due, exchange.timer());
    }

    /// The connection ended with `end`: each exchange in flight ends with it.
    fn ended(&mut self, end: Result<(), Error>) {
        if self.end.is_some() {
            return;
        }
        self.end = Some(end);
        self.watch.closed();
        let error = super::unanswered(end);
        self.exchanges.update(|exchange| {
            let outcome = if end.is_err() {
                Outcome::Reset(None)
            } else {
                Outcome::Truncated
            };
            exchange.end(error, outcome);
            true
        });
    }
}

/// A new exchange on stream `id`.
fn exchange(id: StreamId, deadline: ResponseDeadline, length: Option<u64>, method: Method<'_>) -> Exchange {
    Exchange {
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
        listed: Listed::default(),
    }
}
