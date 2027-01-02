//! One server connection on HTTP/3: the calls of [`Http`](super::Http) on the request streams of
//! one QUIC connection.

use core::mem;
use core::time::Duration;
use std::collections::VecDeque;

use rstypes::buffer::{Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{ClockDomain, Deadline, Instant};

use super::{BodyEnd, CANCELLED, Closed, Delivery, Expect, OUTPUT_TIMEOUT, Response, STALLED};
use crate::body::{Collect, Inflow, Outcome, Part, Read};
use crate::drive::{Error, Kind, NO_PLACE, NOT_OPEN, grow, misuse, places, rest};
use crate::h1;
use crate::h2::message::{self, CHUNK_WAITS};
use crate::h3::{self, Code, Event, Step, TURNS_MAX, each_end};
use crate::hpack::FieldLine;
use crate::link::{after, earliest};
use crate::message::{RequestHead, Stream, Version};
use crate::priority::Priority;
use crate::quic::{self, StreamId};
use crate::table::{Entry, Listed, Table};
use crate::value::{Field, MethodKind, Status};
use crate::watch::{Waits, Watch};

const SHORT: Error = misuse("the body is shorter than the length of the response");
const STOPPED: Error = Error::new(Kind::Partial, "the client stopped the response");

/// Where the request of a stream is.
#[derive(Debug)]
enum Stage {
    /// It waits for [`Http3::request`].
    Fresh(RequestHead),
    /// The application has it.
    Given,
    /// It never goes up: the engine or the server refused it.
    Refused,
}

/// The response of a stream.
#[derive(Clone, Copy, Debug)]
struct Out {
    /// The length of the body: `Some(0)` for a response with no body.
    length: Option<u64>,
    /// The body bytes that the application wrote.
    written: u64,
    /// The application finished the body.
    finished: bool,
    /// The end of the stream is in the engine.
    ended: bool,
    /// The offset of the first body byte in the stream, after the heads.
    start: u64,
    /// The bytes of the headers of the DATA frames.
    framing: u64,
    error: Option<Error>,
}

/// One request stream of the connection.
#[derive(Debug)]
struct Exchange {
    id: StreamId,
    waits: Waits,
    stage: Stage,
    inflow: Inflow,
    expect: Expect,
    /// The most bytes of the request body. A protocol that replaced HTTP on the stream has no
    /// limit.
    body_bytes: u64,
    method: MethodKind,
    out: Option<Out>,
    /// The prefix of the stream that the peer acknowledged, and its end.
    acknowledged: u64,
    complete: bool,
    /// A frame of the stream waits for QUIC.
    chunk: bool,
    /// What [`h3::Connection::starved`] gave at the last look.
    starved: Option<(u64, u64)>,
    /// The server ends the stream with this code at the next drive.
    cancel: Option<Code>,
    /// The handler closed the stream.
    closed: bool,
    /// The client stopped the response before it began.
    stopped: bool,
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
    fn new(id: StreamId, stage: Stage, body_bytes: u64) -> Self {
        Self {
            id,
            waits: Waits::new(),
            stage,
            inflow: Inflow::default(),
            expect: Expect::None,
            body_bytes,
            method: MethodKind::Other,
            out: None,
            acknowledged: 0,
            complete: false,
            chunk: false,
            starved: None,
            cancel: None,
            closed: false,
            stopped: false,
            listed: Listed::default(),
        }
    }

    /// Ends the exchange with `error`. Its stream resets at the next drive.
    fn cancel(&mut self, watch: &Watch, error: Error) {
        // The reset goes before the end of the request body.
        if self.cancel.is_none() {
            watch.reset(self.stream());
        }
        self.cancel = Some(Code::RequestCancelled);
        self.end(Outcome::Cancelled, error);
    }

    /// Ends the request body with `outcome`, and the response with `error` when the peer has not
    /// acknowledged each of its bytes.
    fn end(&mut self, outcome: Outcome, error: Error) {
        self.inflow.end(outcome);
        if let Some(out) = &mut self.out
            && !(out.finished && self.complete)
        {
            out.error.get_or_insert(error);
        }
    }
}

/// One server connection on HTTP/3, on one QUIC connection, with no I/O.
///
/// It has the calls of [`Http`](super::Http), with their rules, on the request streams of one QUIC
/// connection. Each call takes that connection, because the QUIC listener of the host owns it.
/// Give the server each event of the QUIC connection with [`event`](Self::event), and drive it with
/// [`drive`](Self::drive) after each turn of QUIC and at [`deadline`](Self::deadline). The
/// differences:
///
/// - **Delivery.** [`Delivery::Complete`] means that the peer acknowledged each body byte and the
///   end of the stream. `accepted` counts the body bytes in the prefix of the stream that the peer
///   acknowledged. While frames are in flight, it can be low by their headers, at most 9 bytes
///   each.
/// - **Cancel.** [`cancel`](Self::cancel) resets the stream with `H3_REQUEST_CANCELLED`, and the
///   connection goes on.
/// - **Stop by the client.** A client can stop the response at any time. Before
///   [`request`](Self::request) gives the request, the server rejects it with
///   `H3_REQUEST_REJECTED`, and the application does not see it. After that, each call of the
///   response refuses with [`Kind::Partial`], and a `100` that the request waits for does not go
///   out.
/// - **Close.** [`shutdown`](Self::shutdown) sends GOAWAY. A request that the application did not
///   see gets `H3_REQUEST_REJECTED`, so the client can send it again. After the drain, the server
///   closes QUIC with `H3_NO_ERROR`. The QUIC connection ends after its closing period, and then
///   [`release`](Self::release) gives the end.
#[derive(Debug)]
pub struct Http3 {
    h3: h3::Connection,
    exchanges: Table<Exchange>,
    /// The streams whose request waits for [`request`](Self::request), the oldest first, and their charge.
    fresh: VecDeque<Stream>,
    _charge: Permit,
    /// The most exchanges.
    limit: usize,
    /// The QUIC event that the engine did not take yet.
    input: Option<quic::Event>,
    clock: ClockDomain,
    budget: Budget,
    body_bytes: u64,
    shutdown: Option<Deadline>,
    output_timeout: Option<Duration>,
    /// The time of the next [`look`](Self::look), while a frame waits for QUIC.
    look: Option<Deadline>,
    /// The GOAWAY of a shutdown waits for the critical streams.
    goaway: bool,
    failure: Option<Error>,
    cleanup: Option<Error>,
    /// The QUIC connection ended, the server closed it, or the engine failed.
    ended: bool,
    watch: Watch,
}

impl Http3 {
    /// Makes the server of `transport`, a QUIC server connection with the ALPN name `h3`, for a
    /// host whose clock is `clock`. A request body has at most `body_bytes`. Each part is charged
    /// to `budget`. Make it before the first datagram of the connection when the endpoint permits
    /// early data. Refuses as [`h3::Connection::new`] does.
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
            exchanges: Table::new(limits.requests, budget)?,
            fresh: VecDeque::new(),
            _charge: places::<Stream>(limits.requests, budget).ok_or(NO_PLACE)?,
            limit: limits.requests,
            input: None,
            clock,
            budget: budget.clone(),
            body_bytes,
            shutdown: None,
            output_timeout: Some(OUTPUT_TIMEOUT),
            look: None,
            goaway: false,
            failure: None,
            cleanup: None,
            ended: false,
            watch: Watch::new(),
        })
    }

    #[cfg(feature = "websocket")]
    pub(crate) const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Takes `event`, an event of the QUIC connection, and drives the streams with it at `now`. Give
    /// the events in the order of QUIC, each at once or after the other events of its datagram.
    /// Refuses with the error that ended the connection, and with [`Kind::Misuse`] when the time is
    /// not on the clock of the server.
    pub fn event(&mut self, q: &mut quic::Connection, event: quic::Event, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        if let quic::Event::Acknowledged { stream, offset, end } = event
            && let Some(index) = self.exchanges.find(Stream(stream.get()))
        {
            let exchange = &mut self.exchanges[index];
            exchange.acknowledged = offset;
            exchange.complete |= end;
            self.exchanges.touch(index);
        }
        match event {
            quic::Event::Closed(result) => self.end(result),
            event if !self.ended => {
                self.input = Some(event);
                return self.pump(q, now);
            }
            _ => {}
        }
        Ok(())
    }

    /// The time to drive the server with no event: of the shutdown, of a response that waits for the client,
    /// and of its rest.
    pub fn deadline(&self) -> Option<Deadline> {
        if self.ended {
            return None;
        }
        earliest(earliest(self.shutdown, self.look), self.h3.deadline())
    }

    /// Sets the most time in which the client gives no credit to a response that waits for it, as
    /// [`Http::output_timeout`](super::Http::output_timeout) does. The stream of the response resets with
    /// `H3_REQUEST_CANCELLED`, and the connection goes on.
    pub fn output_timeout(&mut self, timeout: Option<Duration>) {
        self.output_timeout = timeout;
    }

    /// Gives the next request head and its stream, or `None` when none arrived. Refuses as
    /// [`event`](Self::event) does.
    pub fn request(&mut self, q: &mut quic::Connection, now: Instant) -> Result<Option<(Stream, RequestHead)>, Error> {
        self.check(now)?;
        if self.fresh.is_empty() {
            self.pump(q, now)?;
        }
        Ok(self.waiting())
    }

    /// Gives the next request that a drive took before, with no drive.
    pub(crate) fn waiting(&mut self) -> Option<(Stream, RequestHead)> {
        let stream = self.fresh.pop_front()?;
        let index = self.exchanges.find(stream)?;
        let exchange = &mut self.exchanges[index];
        let Stage::Fresh(head) = mem::replace(&mut exchange.stage, Stage::Given) else {
            return None;
        };
        self.watch.opened(stream);
        self.watch.request_received(stream, &head);
        exchange.inflow.consumer().watch(self.watch.ends(stream));
        Some((stream, head))
    }

    each_end!("Refuses with [`Kind::Misuse`] when the stream is not open.");

    /// Accepts the request body of `stream`: a request that waits for `100 Continue` gets it before
    /// its final head. The first read accepts it too. Refuses with [`Kind::Misuse`] when the stream
    /// is not open.
    pub fn accept(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<(), Error> {
        self.writable(now)?;
        let index = self.given(stream)?;
        let exchange = &mut self.exchanges[index];
        if exchange.expect == Expect::Waits {
            exchange.expect = Expect::Owed;
        }
        self.exchanges.mark(index);
        self.pump(q, now)
    }

    /// Sends the head of `response` to the request of `stream`, as
    /// [`Http::respond`](super::Http::respond) does. Gives `false` while the frame before waits for
    /// QUIC, or while the budget is full and other frames use the reserve of the connection
    /// ([`h3::Limits::control_bytes`]): drive, and respond again. Refuses with [`Kind::Overload`]
    /// when the budget is full and the head is larger than the reserve.
    pub fn respond(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        response: &Response<'_>,
        now: Instant,
    ) -> Result<bool, Error> {
        self.respond_head(q, stream, response, (BodyEnd::Length, None), now)
    }

    /// Sends a whole response in one step, as [`Http::respond_with`](super::Http::respond_with) does: the
    /// head, the body, and the end go in one packet when they fit. Gives `false` and refuses as
    /// [`respond`](Self::respond) does. A body that finds no room in QUIC goes later, after its head.
    pub fn respond_with(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        status: Status,
        fields: &[Field<'_>],
        data: &Lease,
        now: Instant,
    ) -> Result<bool, Error> {
        let length = Some(data.initialized() as u64);
        let response = Response { status, fields, length };
        self.respond_head(q, stream, &response, (BodyEnd::Length, Some(data)), now)
    }

    /// Sends the head as [`respond`](Self::respond) does. A zero-length body stays open for
    /// [`finish_with_trailers`](Self::finish_with_trailers) or [`finish`](Self::finish).
    pub fn respond_streaming(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        response: &Response<'_>,
        now: Instant,
    ) -> Result<bool, Error> {
        self.respond_head(q, stream, response, (BodyEnd::Finish, None), now)
    }

    fn respond_head(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        response: &Response<'_>,
        (end, body): (BodyEnd, Option<&Lease>),
        now: Instant,
    ) -> Result<bool, Error> {
        self.writable(now)?;
        let Response { status, fields, length } = *response;
        let index = self.live(stream)?;
        let exchange = &self.exchanges[index];
        if exchange.out.is_some() {
            return Err(misuse("the request in flight has its response"));
        }
        if status.code() < 200 {
            return Err(misuse("a final response needs a status of 200 to 599"));
        }
        let switches = response.switches(exchange.method)?;
        message::sendable(fields)?;
        let Some(index) = self.room(q, stream, now)? else {
            return Ok(false);
        };
        let exchange = &mut self.exchanges[index];
        let bodiless = response.bodiless(exchange.method);
        let mut status_digits = [0; 20];
        let mut length_digits = [0; 20];
        let status_line = FieldLine::new(b":status", h1::digits(u64::from(status.code()), 10, &mut status_digits));
        let length_line = length
            .filter(|_| !matches!(status.code(), 204 | 304))
            .map(|length| FieldLine::new(b"content-length", h1::digits(length, 10, &mut length_digits)));
        let lines = || {
            core::iter::once(status_line)
                .chain(message::lines(fields))
                .chain(length_line)
        };
        let none = h3::empty();
        let ends = bodiless || (length == Some(0) && end == BodyEnd::Length);
        let rest = if ends { Some(&none) } else { body };
        if !self.h3.try_lines(exchange.id, lines, rest)? {
            return Ok(false);
        }
        let written = rest.map_or(0, |rest| rest.initialized() as u64);
        let (sent, _) = self.h3.sent(exchange.id).ok_or(NOT_OPEN)?;
        exchange.expect = Expect::None;
        if switches {
            exchange.body_bytes = u64::MAX;
        }
        exchange.chunk = true;
        exchange.out = Some(Out {
            length: if bodiless { Some(0) } else { length },
            written,
            finished: rest.is_some(),
            ended: rest.is_some(),
            start: sent - written,
            framing: 0,
            error: None,
        });
        self.watch.response_sent(stream, status, fields);
        self.pump(q, now)?;
        Ok(true)
    }

    /// Queues `data` as the next bytes of the response body of `stream`, with no copy. QUIC takes a
    /// region larger than its send limit in parts. Refuses with [`Kind::Overload`] while the frame
    /// before waits for QUIC or the budget is full, so drive first, and with [`Kind::Misuse`] when
    /// `data` passes the length of the response.
    pub fn write(&mut self, q: &mut quic::Connection, stream: Stream, data: &Lease, now: Instant) -> Result<(), Error> {
        self.writable(now)?;
        let len = data.initialized() as u64;
        let out = self.body(stream)?.1;
        if len == 0 {
            return Ok(());
        }
        if out
            .length
            .is_some_and(|length| out.written.saturating_add(len) > length)
        {
            return Err(misuse("the body passes the length of the response"));
        }
        let Some(index) = self.room(q, stream, now)? else {
            self.blocked(stream);
            return Err(CHUNK_WAITS);
        };
        let id = self.exchanges[index].id;
        let (before, _) = self.h3.sent(id).ok_or(NOT_OPEN)?;
        self.h3.data(id, data, false).inspect_err(|_| self.blocked(stream))?;
        let (after, _) = self.h3.sent(id).ok_or(NOT_OPEN)?;
        let exchange = &mut self.exchanges[index];
        exchange.waits.went(&self.watch, stream);
        exchange.chunk = true;
        if let Some(out) = &mut exchange.out {
            out.written += len;
            out.framing += after - before - len;
        }
        self.pump(q, now)
    }

    /// Ends the response body of `stream`, as [`Http::finish`](super::Http::finish) does. While
    /// the frame before waits for QUIC, the end goes after it.
    pub fn finish(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<(), Error> {
        self.writable(now)?;
        let (index, out) = self.body(stream)?;
        if out.length.is_some_and(|length| out.written < length) {
            return Err(SHORT);
        }
        if let Some(out) = &mut self.exchanges[index].out {
            out.finished = true;
        }
        self.exchanges.mark(index);
        self.pump(q, now)
    }

    /// Ends the response body of `stream` with `trailers`. Gives `false` while
    /// [`respond`](Self::respond) does: drive, and call again. Refuses as [`finish`](Self::finish)
    /// does, and with [`Kind::Misuse`] for a connection-specific field.
    pub fn finish_with_trailers(
        &mut self,
        q: &mut quic::Connection,
        stream: Stream,
        trailers: &[Field<'_>],
        now: Instant,
    ) -> Result<bool, Error> {
        self.writable(now)?;
        let out = self.body(stream)?.1;
        if out.length.is_some_and(|length| out.written < length) {
            return Err(SHORT);
        }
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
        if let Some(out) = &mut exchange.out {
            out.finished = true;
            out.ended = true;
        }
        self.pump(q, now)?;
        Ok(true)
    }

    /// Cancels the exchange of `stream` at the next drive, so the client sees an incomplete
    /// response, never a complete one. Close the stream after it.
    pub fn cancel(&mut self, stream: Stream) {
        let Some(index) = self.exchanges.find(stream) else {
            return;
        };
        let exchange = &mut self.exchanges[index];
        if matches!(exchange.stage, Stage::Given) && !exchange.complete {
            exchange.cancel(&self.watch, CANCELLED);
            self.exchanges.touch(index);
        }
    }

    /// A write of `stream` waits for the frame before.
    fn blocked(&mut self, stream: Stream) {
        if let Some(index) = self.exchanges.find(stream) {
            self.exchanges[index].waits.refused(&self.watch, stream);
        }
    }

    /// Gives the response of `stream` the priority `priority` (RFC 9218), as
    /// [`Http::prioritize`](super::Http::prioritize) does: QUIC sends its stream in the order of
    /// the priority from the next packet, and a later PRIORITY_UPDATE of the client changes it
    /// again. A stream that ended changes nothing.
    pub fn prioritize(&mut self, q: &mut quic::Connection, stream: Stream, priority: Priority) {
        if let Ok(index) = self.given(stream) {
            // A stream whose response the engine ended has nothing left to send.
            let _ended = self.h3.prioritize(q, self.exchanges[index].id, priority);
        }
    }

    /// Ends the handler of `stream`. A response that is not finished is cancelled, as
    /// [`cancel`](Self::cancel) does. The stream keeps its place until the peer acknowledged its
    /// end, and then [`delivery`](Self::delivery) gives `None`.
    pub fn close(&mut self, stream: Stream) {
        if let Some(index) = self.exchanges.find(stream)
            && matches!(self.exchanges[index].stage, Stage::Given)
        {
            let exchange = &mut self.exchanges[index];
            exchange.closed = true;
            if exchange.out.is_none_or(|out| !out.finished) {
                self.cancel(stream);
            }
            self.exchanges.mark(index);
        }
    }

    /// Takes the head of a request back, as [`Http::recycle`](super::Http::recycle) does.
    pub fn recycle(&mut self, head: RequestHead) {
        self.h3.heads.recycle(head.into_multiplexed());
    }

    /// How much of the response of `stream` the peer acknowledged, or `None` before its response,
    /// and for a stream that the server does not know.
    pub fn delivery(&self, stream: Stream) -> Option<Delivery> {
        let exchange = &self.exchanges[self.exchanges.find(stream)?];
        let out = exchange.out?;
        let acknowledged = exchange
            .acknowledged
            .saturating_sub(out.start.saturating_add(out.framing));
        let accepted = out.written.min(acknowledged);
        Some(match out.error {
            Some(error) => Delivery::Partial {
                finished: out.finished,
                accepted,
                error,
            },
            None if out.finished && exchange.complete => Delivery::Complete { accepted: out.written },
            None => Delivery::Sending {
                finished: out.finished,
                accepted,
            },
        })
    }

    /// Closes the connection at `now`: it sends GOAWAY, refuses each request that the application
    /// did not see with `H3_REQUEST_REJECTED`, and drains the streams in flight. Then it closes
    /// QUIC with `H3_NO_ERROR`. At `deadline`, the connection closes whatever remains, and
    /// [`Closed::cleanup`] reports [`Kind::Deadline`]. Refuses with [`Kind::Misuse`] when
    /// `deadline` or `now` is not on the clock of the server.
    pub fn shutdown(&mut self, q: &mut quic::Connection, deadline: Deadline, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        if deadline.instant().domain() != self.clock {
            return Err(misuse("the deadline is not on the clock of the server"));
        }
        self.shutdown = earliest(self.shutdown, Some(deadline));
        self.goaway = true;
        while let Some(stream) = self.fresh.pop_front() {
            self.reject(stream);
        }
        self.pump(q, now)
    }

    /// Gives each stream whose exchange changed since the last call: a request, a part or the end
    /// of its body, room for its next frame, an acknowledgement, or its end. The end of the
    /// connection changes each stream.
    pub fn changed(&mut self, each: impl FnMut(Stream)) {
        self.exchanges.changed(each);
    }

    /// Gives the end of the connection after the server closed QUIC, the QUIC connection ended, or
    /// the engine failed, and `None` before. Keep driving QUIC through its closing period.
    pub fn release(&self) -> Option<Closed> {
        self.ended.then(|| Closed {
            result: self.failure.map_or(Ok(()), Err),
            cleanup: self.cleanup,
        })
    }

    fn check(&self, now: Instant) -> Result<(), Error> {
        if now.domain() != self.clock {
            return Err(misuse("the time is not on the clock of the server"));
        }
        Ok(())
    }

    /// Refuses a call of a response after the end.
    fn writable(&self, now: Instant) -> Result<(), Error> {
        self.check(now)?;
        if self.ended {
            return Err(self.failure.unwrap_or(misuse("the connection ended")));
        }
        Ok(())
    }

    /// The stream that the application has.
    fn given(&self, stream: Stream) -> Result<usize, Error> {
        self.exchanges
            .find(stream)
            .filter(|&index| matches!(self.exchanges[index].stage, Stage::Given) && !self.exchanges[index].closed)
            .ok_or(NOT_OPEN)
    }

    /// The stream that the application has, whose response can go on.
    fn live(&self, stream: Stream) -> Result<usize, Error> {
        let index = self.given(stream)?;
        let exchange = &self.exchanges[index];
        match exchange.out {
            Some(Out { error: Some(error), .. }) => Err(error),
            _ if exchange.cancel.is_some() => Err(CANCELLED),
            None if exchange.stopped => Err(STOPPED),
            _ => Ok(index),
        }
    }

    /// The stream and the response of `stream`, open for its body.
    fn body(&self, stream: Stream) -> Result<(usize, Out), Error> {
        let index = self.live(stream)?;
        let out = self.exchanges[index].out.ok_or(misuse("respond first"))?;
        if out.finished {
            return Err(misuse("the response is finished"));
        }
        Ok((index, out))
    }

    /// The stream of `stream` when the engine has room for its next frame, after one drive.
    fn room(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<Option<usize>, Error> {
        if self.exchanges[self.live(stream)?].chunk {
            self.pump(q, now)?;
        }
        let index = self.live(stream)?;
        Ok((!self.exchanges[index].chunk).then_some(index))
    }

    /// The body of `stream`, for a read: it accepts the body, and gives the next part to its consumer. With `q`,
    /// it drives first.
    pub(crate) fn fill(
        &mut self,
        q: Option<&mut quic::Connection>,
        stream: Stream,
        now: Instant,
    ) -> Result<&mut Inflow, Error> {
        self.check(now)?;
        let index = self.given(stream)?;
        let exchange = &mut self.exchanges[index];
        if exchange.expect == Expect::Waits {
            exchange.expect = Expect::Owed;
        }
        exchange.inflow.feed();
        self.exchanges.mark(index);
        if let Some(q) = q {
            self.pump(q, now)?;
        }
        let index = self.given(stream)?;
        // The caller now reads a part: its credit goes back before the next drive.
        self.exchanges.mark(index);
        Ok(&mut self.exchanges[index].inflow)
    }

    /// Rejects the request of `stream`, which the application did not see.
    fn reject(&mut self, stream: Stream) {
        if let Some(index) = self.exchanges.find(stream) {
            let exchange = &mut self.exchanges[index];
            exchange.stage = Stage::Refused;
            exchange.cancel = Some(Code::RequestRejected);
            exchange.end(Outcome::Cancelled, CANCELLED);
            self.exchanges.touch(index);
        }
    }

    /// Drives the engine until it waits: the work of the streams first, then each event.
    fn pump(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
        self.tick(q, now);
        if self.ended {
            return Ok(());
        }
        let mut result = self.settle(q);
        for _ in 0..TURNS_MAX {
            let step = match result.and_then(|()| self.h3.drive(q, &mut self.input, now).map_err(Error::from)) {
                Ok(step) => step,
                Err(error) => {
                    self.end(Err(error));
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
                        rest(&mut self.fresh);
                    }
                    if self.look.is_none() && self.h3.waits() {
                        self.look = after(now, self.output_timeout);
                    }
                    if self.shutdown.is_some() && self.h3.drained() {
                        self.close_quic(q, now);
                    }
                    return Ok(());
                }
                Step::Again => {}
                Step::Event(event) => result = self.on(event),
            }
        }
        let error = Error::new(Kind::Overload, "the HTTP/3 engine did not reach a wait");
        self.end(Err(error));
        Err(error)
    }

    /// Applies the deadlines of the shutdown and of the look at `now`.
    fn tick(&mut self, q: &mut quic::Connection, now: Instant) {
        let reached = |deadline: Deadline| deadline.is_reached(now) == Ok(true);
        if self.ended {
            return;
        }
        if self.look.take_if(|look| reached(*look)).is_some() {
            self.look(q);
        }
        if !self.shutdown.is_some_and(reached) {
            return;
        }
        let error = Error::new(
            Kind::Deadline,
            "the shutdown deadline came before the connection closed",
        );
        self.cleanup = Some(error);
        self.exchanges.update(|exchange| {
            exchange.end(Outcome::Cancelled, error);
            true
        });
        self.close_quic(q, now);
    }

    /// Ends each response whose frame waited for the same credit at the look before, when no byte of it went
    /// since. While another frame waits, the next look comes after the output timeout.
    fn look(&mut self, q: &quic::Connection) {
        let Self {
            h3, exchanges, watch, ..
        } = self;
        exchanges.update(|exchange| {
            let waits = exchange.chunk && exchange.out.is_some_and(|out| out.error.is_none());
            let starved = waits.then(|| h3.starved(q, exchange.id)).flatten();
            let stalled = starved.is_some() && starved == exchange.starved;
            exchange.starved = starved;
            if stalled {
                exchange.cancel(watch, STALLED);
            }
            stalled
        });
    }

    /// Closes QUIC with `H3_NO_ERROR`. QUIC then takes no call, and gives this end no event of its
    /// close: the connection ends here.
    fn close_quic(&mut self, q: &mut quic::Connection, now: Instant) {
        let _closed = q.close(Code::NoError as u64, now);
        self.end(Ok(()));
    }

    /// The work of the streams before a drive: the credit of the bytes that the application read,
    /// a `100`, the end of a finished body, a reset, the end of the read of a closed stream, and
    /// the retire of a stream that ended.
    fn settle(&mut self, q: &mut quic::Connection) -> Result<(), Error> {
        if self.goaway && self.h3.goaway().is_ok() {
            self.goaway = false;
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
            if let Some(code) = exchange.cancel.take() {
                h3.abort(q, id, code)?;
            }
            let done = exchange.closed || matches!(exchange.stage, Stage::Refused);
            if done {
                exchange.inflow.cancel();
            }
            let credit = exchange.inflow.take_credit(u64::MAX);
            if credit > 0 {
                h3.release(q, id, credit)?;
            }
            if exchange.expect == Expect::Owed
                && !exchange.chunk
                && h3.try_lines(id, || core::iter::once(FieldLine::new(b":status", b"100")), None)?
            {
                exchange.expect = Expect::None;
                exchange.chunk = true;
            }
            if let Some(out) = &mut exchange.out
                && out.finished
                && !out.ended
                && !exchange.chunk
                && out.error.is_none()
            {
                h3.finish(id)?;
                out.ended = true;
                exchange.chunk = true;
            }
            // A closed stream whose response ended reads no more of its request (RFC 9114,
            // section 4.1.2).
            if done && exchange.out.is_some_and(|out| out.ended) {
                h3.stop_reading(q, id)?;
            }
            if done && h3::waits_for(input.as_ref(), id) {
                exchanges.mark(index);
            } else if done && h3.retire(q, id)? {
                exchanges.remove(index);
            }
        }
        Ok(())
    }

    /// Adds `exchange` in the order of the identifiers, and gives its index. Refuses when the allocator
    /// has no space for it.
    fn push(&mut self, exchange: Exchange) -> Result<usize, Error> {
        let (count, limit) = (self.exchanges.len() + 1, self.limit);
        assert!(
            count <= limit,
            "the engine carries at most as many requests as the table holds"
        );
        if !(self.exchanges.room() && grow(&mut self.fresh, count, limit)) {
            return Err(NO_PLACE);
        }
        if matches!(exchange.stage, Stage::Fresh(_)) {
            self.fresh.push_back(exchange.stream());
        }
        let index = self.exchanges.insert(exchange);
        self.exchanges.touch(index);
        Ok(index)
    }

    /// Takes one event of the engine.
    fn on(&mut self, event: Event) -> Result<(), Error> {
        let (id, part) = match event {
            Event::Request(id, head) => {
                let mut exchange = Exchange::new(id, Stage::Refused, self.body_bytes);
                if self.shutdown.is_some() {
                    exchange.cancel = Some(Code::RequestRejected);
                } else if head.length().is_some_and(|length| length > self.body_bytes) {
                    exchange.cancel = Some(Code::ExcessiveLoad);
                } else {
                    exchange.method = MethodKind::of(head.method());
                    if head.expects_continue() {
                        exchange.expect = Expect::Waits;
                    }
                    exchange.stage = Stage::Fresh(head);
                }
                return self.push(exchange).map(drop);
            }
            Event::Body(id, part) => (id, Some(part)),
            Event::Stopped(id, _) => (id, None),
            Event::Closed(result) => {
                self.end(result);
                return Ok(());
            }
            Event::Settings(_) | Event::GoAway(_) | Event::Informational(..) | Event::Response(..) => return Ok(()),
        };
        let index = match self.exchanges.find(Stream(id.get())) {
            Some(index) => index,
            // A stream that the engine refused before its head still needs its retire.
            None => self.push(Exchange::new(id, Stage::Refused, self.body_bytes))?,
        };
        self.exchanges.touch(index);
        let exchange = &mut self.exchanges[index];
        match part {
            // The application did not take the request, so the server did no work for it: the
            // request is rejected (RFC 9114, section 4.1.1).
            None if matches!(exchange.stage, Stage::Fresh(_)) => {
                let stream = Stream(id.get());
                self.fresh.retain(|&other| other != stream);
                self.reject(stream);
            }
            None => {
                // The client reads no `100`.
                exchange.expect = Expect::None;
                match &mut exchange.out {
                    Some(out) if !exchange.complete => {
                        out.error.get_or_insert(STOPPED);
                    }
                    Some(_) => {}
                    None => exchange.stopped = true,
                }
            }
            Some(Part::End(outcome)) => {
                exchange.inflow.end(outcome);
                exchange.expect = Expect::None;
            }
            Some(Part::Data(data)) => {
                let len = data.initialized() as u64;
                let keep = !exchange.inflow.ended() && !exchange.closed && exchange.cancel.is_none();
                if !keep {
                    exchange.inflow.discard(data);
                } else if exchange.inflow.received().saturating_add(len) > exchange.body_bytes {
                    exchange.inflow.discard(data);
                    exchange.cancel = Some(Code::ExcessiveLoad);
                    exchange.end(
                        Outcome::Malformed,
                        Error::new(Kind::Overload, "the request body is longer than its limit"),
                    );
                } else if exchange.inflow.data(data, &self.budget).is_err() {
                    exchange.cancel = Some(Code::ExcessiveLoad);
                    exchange.end(
                        Outcome::Reset(Some(Code::ExcessiveLoad as u64)),
                        Error::new(Kind::Overload, "the budget refused a part of the request body"),
                    );
                }
            }
        }
        Ok(())
    }

    /// The connection ended with `result`: each exchange in flight ends with it.
    fn end(&mut self, result: Result<(), Error>) {
        if mem::replace(&mut self.ended, true) {
            return;
        }
        self.watch.closed();
        if let Err(error) = result {
            self.failure.get_or_insert(error);
        }
        let error = self.failure.unwrap_or(Error::new(
            Kind::Partial,
            "the connection ended before the end of the response",
        ));
        let reset = self.failure.is_some();
        self.exchanges.update(|exchange| {
            let outcome = if reset {
                Outcome::Reset(None)
            } else {
                Outcome::Truncated
            };
            exchange.end(outcome, error);
            true
        });
    }
}
