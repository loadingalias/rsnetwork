//! The exchanges of a server connection on HTTP/2: many streams at a time.
//!
//! The engine keeps the [`Exchange`] of each stream in its own record of the stream, from the request until
//! the handler closed it. Thus the exchanges never pass `SETTINGS_MAX_CONCURRENT_STREAMS`: the engine reads
//! no new stream while each slot is in use ([`Blocked::Streams`]).
//!
//! [`Blocked::Streams`]: crate::drive::Blocked::Streams

use core::time::Duration;
use std::collections::VecDeque;

use rstypes::buffer::{Backing, Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{Deadline, Instant};

use super::{BodyEnd, Delivery, Expect, Http, Limits, Protocol, Response, STALLED};
use crate::body::{Collect, Inflow, Outcome, Part, Read};
use crate::drive::{Error, Kind, NO_PLACE, NOT_OPEN, Outbound, grow, misuse, places, queued, rest};
use crate::h2::flow::{Outflow, section};
use crate::h2::frame::ErrorCode;
use crate::h2::message::{self, CHUNK_WAITS, Refusal};
use crate::h2::stream::{self, Prefix};
use crate::h2::{Connection, Event, Message};
use crate::hpack::{self, FieldLine};
use crate::link::{Link, after};
use crate::message::{RequestHead, Stream};
use crate::priority::Priority;
use crate::value::{Field, MethodKind, Status};
use crate::watch::Waits;

type Streams = stream::Streams<Exchange>;

/// Where the request of a stream is.
#[derive(Debug, Default)]
enum Stage {
    /// It waits for [`Http::request`].
    Fresh(RequestHead),
    /// The application has it.
    #[default]
    Given,
    /// It never goes up: the client or the server resets its stream with this code.
    Refused(ErrorCode),
    /// The server answers with this status and no body before it goes up: 413 or 431.
    Answer(Status),
}

/// The response of a stream.
#[derive(Clone, Copy, Debug)]
struct Out {
    /// The body, whose length is `Some(0)` for a response with no body.
    flow: Outflow,
    /// The body bytes of the DATA frames that the transport accepted whole.
    accepted: u64,
    /// The body bytes that the transport accepted of the first DATA frame that it did not accept
    /// whole.
    partial: u64,
    /// The transport accepted the frame that ends the stream.
    complete: bool,
    end: BodyEnd,
    error: Option<Error>,
}

impl Out {
    /// Whether the transport accepted the whole response.
    const fn delivered(&self) -> bool {
        self.flow.finished && self.complete
    }
}

/// The engine, the exchanges, and the plaintext output queue of the HTTP/2 connection of `link`. It
/// borrows only the link, so a call can borrow the other fields of the server with it.
#[expect(
    clippy::unreachable,
    reason = "`Http` calls an HTTP/2 method only after it matched `Protocol::H2`"
)]
fn h2_of(link: &mut Link<Protocol>) -> (&mut Connection<Exchange>, &mut H2, &mut Outbound) {
    match link.engine() {
        (Protocol::H2(connection, h2), outbound) => (connection, h2, outbound),
        _ => unreachable!("an HTTP/2 call comes only on an HTTP/2 connection"),
    }
}

/// The place of `stream`, also when the application does not have it.
fn find(streams: &Streams, stream: Stream) -> Option<usize> {
    streams.find(u32::try_from(stream.0).ok()?)
}

/// The place of `stream`, which the application has.
fn given(streams: &Streams, stream: Stream) -> Result<usize, Error> {
    let has = |&at: &usize| matches!(streams[at].app.stage, Stage::Given) && !streams[at].app.closed;
    find(streams, stream).filter(has).ok_or(NOT_OPEN)
}

/// The response of stream `id`.
fn response(streams: &mut Streams, id: u32) -> Option<&mut Out> {
    let at = streams.find(id)?;
    streams[at].app.out.as_mut()
}

/// A finish of a body that its length does not allow.
const SHORT: Error = misuse("the body is shorter than the length of the response");

/// What the server keeps of a stream.
#[derive(Debug)]
pub(crate) struct Exchange {
    waits: Waits,
    stage: Stage,
    /// The request body. A request with none has `None`: its body is complete.
    inflow: Option<Box<Inflow>>,
    /// The `content-length` of the request.
    declared: Option<u64>,
    /// The most bytes of the request body. A protocol that replaced HTTP on the stream has no
    /// limit.
    body_bytes: u64,
    method: MethodKind,
    expect: Expect,
    out: Option<Out>,
    /// What [`Streams::starved`] gave at the last look, with the body bytes that the transport had accepted.
    starved: Option<(i64, u64)>,
    /// The code of a reset of the server, which goes when the output queue has room.
    reset: Option<ErrorCode>,
    /// The handler closed the stream.
    closed: bool,
    /// The stream changed since the last [`Http::changed`]: it is in [`H2::changes`].
    changed: bool,
    /// The stream can have work before the next drive: it is in [`H2::settle`].
    settle: bool,
}

impl Default for Exchange {
    fn default() -> Self {
        Self {
            waits: Waits::new(),
            stage: Stage::Given,
            inflow: None,
            declared: None,
            body_bytes: 0,
            method: MethodKind::Other,
            expect: Expect::None,
            out: None,
            starved: None,
            reset: None,
            closed: false,
            changed: false,
            settle: false,
        }
    }
}

impl Exchange {
    /// Ends the request body with `outcome`, and the response with `error`.
    fn end(&mut self, outcome: Outcome, error: Error) {
        if let Some(inflow) = &mut self.inflow {
            inflow.end(outcome);
        }
        self.fail(error);
    }

    /// Ends the response with `error` when the transport has not accepted each of its bytes.
    fn fail(&mut self, error: Error) {
        if let Some(out) = self.out.as_mut().filter(|out| !out.delivered()) {
            out.error.get_or_insert(error);
        }
    }
}

impl stream::Stream<Exchange> {
    /// Ends the stream with a reset of the server with `code`, and the request body with
    /// `outcome`.
    fn refuse(&mut self, code: ErrorCode, outcome: Outcome) {
        self.app.reset.get_or_insert(code);
        self.app.end(
            outcome,
            Error::new(
                Kind::Partial,
                "the server reset the stream before the end of the response",
            ),
        );
    }

    /// Ends the stream whose request body breaks a rule: its length, its trailer section, or a limit.
    fn breach(&mut self, refusal: Refusal) {
        match refusal {
            Refusal::Malformed => self.refuse(ErrorCode::PROTOCOL_ERROR, Outcome::Malformed),
            // The body is not complete.
            Refusal::TooLarge => self.refuse(ErrorCode::CANCEL, Outcome::Malformed),
            Refusal::Capacity => {
                let code = ErrorCode::INTERNAL_ERROR;
                self.refuse(code, Outcome::Reset(Some(u64::from(code.0))));
            }
        }
    }
}

/// The lists of the streams of an HTTP/2 connection, each by its place in the engine.
///
/// A drive and a call visit only the streams that changed, so their work does not grow with the
/// streams that wait.
#[derive(Debug)]
pub(crate) struct H2 {
    /// The streams whose request waits for [`Http::request`], oldest first.
    fresh: VecDeque<usize>,
    /// The streams whose work before the next drive [`Http::h2_before_drive`] does, oldest first.
    /// Each engine close of a stream comes in a call or an event of that stream, so a stream that
    /// is not in it has no such work.
    settle: VecDeque<usize>,
    /// The streams that changed since the last [`Http::changed`].
    changes: Vec<usize>,
    /// The record of a shared connection woke the call that takes the requests that wait.
    pub(super) woke: bool,
    /// The most streams. The charge pays for a place of each one in each list, and for its request body.
    limit: usize,
    _charge: Permit,
    budget: Budget,
    /// The deadline of the connection while it has no stream.
    pub(super) idle: Option<Deadline>,
    /// The time of the next [`Http::h2_look`], from the first chunk that waits.
    pub(super) look: Option<Deadline>,
    /// The time of the drive that gave the requests and their body parts.
    pub(super) now: Option<Instant>,
    timeout: Option<Duration>,
    /// The last drive ran out of output space.
    pub(super) output_full: bool,
    /// The GOAWAY of a shutdown waits for room in the output queue.
    goaway: bool,
    /// The application refuses each new stream during shutdown.
    shutdown: bool,
    body_bytes: u64,
}

impl H2 {
    /// Makes the lists for `max_concurrent_streams` streams, charged to `budget`.
    pub(super) fn new(limits: &Limits, budget: &Budget) -> Result<Self, Error> {
        let limit = usize::try_from(limits.h2.settings.max_concurrent_streams).unwrap_or(usize::MAX);
        let charge = places::<(Inflow, [usize; 3])>(limit, budget).ok_or(NO_PLACE)?;
        Ok(Self {
            fresh: VecDeque::new(),
            settle: VecDeque::new(),
            changes: Vec::new(),
            woke: false,
            limit,
            _charge: charge,
            budget: budget.clone(),
            idle: None,
            look: None,
            now: None,
            timeout: limits.head_timeout,
            output_full: false,
            goaway: false,
            shutdown: false,
            body_bytes: limits.body.body_bytes,
        })
    }

    /// Gives the space of the lists back, when no stream is left.
    pub(super) fn rest(&mut self) {
        rest(&mut self.fresh);
        rest(&mut self.settle);
        rest(&mut self.changes);
    }

    /// Gives each stream that changed since the last call, as [`Http::changed`] says.
    pub(super) fn changed(&mut self, streams: &mut Streams, mut each: impl FnMut(Stream)) {
        for at in self.changes.drain(..) {
            let stream = &mut streams[at];
            stream.app.changed = false;
            each(Stream(u64::from(stream.id)));
        }
    }

    /// Records that `exchange`, at the place `at`, changed, for [`Http::changed`].
    fn touch(&mut self, at: usize, exchange: &mut Exchange) {
        if !core::mem::replace(&mut exchange.changed, true) {
            assert!(
                self.changes.len() < self.changes.capacity(),
                "each stream is in the changes at most one time"
            );
            self.changes.push(at);
        }
    }

    /// Records that `exchange`, at the place `at`, can have work before the next drive.
    fn mark(&mut self, at: usize, exchange: &mut Exchange) {
        if !core::mem::replace(&mut exchange.settle, true) {
            assert!(
                self.settle.len() < self.settle.capacity(),
                "each stream is in the settle list at most one time"
            );
            self.settle.push_back(at);
        }
    }

    /// Frees the slot of the stream at `at`, and its place in the lists.
    fn remove(&mut self, connection: &mut Connection<Exchange>, at: usize) {
        let exchange = &connection.streams[at].app;
        if exchange.changed {
            self.changes.retain(|&other| other != at);
        }
        if exchange.settle {
            self.settle.retain(|&other| other != at);
        }
        connection.close_at(at);
    }

    /// Takes `event` of the stream at `at` into its exchange, for the handler and the next drive. A later
    /// reset keeps the parts that arrived before it. Refuses a request when the allocator has no space for it.
    pub(super) fn event(&mut self, streams: &mut Streams, at: usize, event: Event) -> Result<(), Error> {
        match event {
            Event::Headers {
                end_stream, message, ..
            } => return self.request(streams, at, end_stream, message),
            Event::Trailers { trailers, .. } => {
                let stream = &mut streams[at];
                let exchange = &mut stream.app;
                if let Some(inflow) = &mut exchange.inflow
                    && let Err(refusal) = inflow.trailers(trailers, exchange.declared)
                {
                    stream.breach(refusal);
                }
            }
            Event::Data { data, end_stream, .. } => {
                let stream = &mut streams[at];
                let exchange = &mut stream.app;
                let Some(inflow) = &mut exchange.inflow else {
                    return Ok(());
                };
                if exchange.reset.is_some()
                    || inflow.ended()
                    || !matches!(exchange.stage, Stage::Fresh(_) | Stage::Given)
                {
                    // The stream ends: its bytes only count for the credit of the peer.
                    inflow.discard(data);
                } else if let Err(refusal) =
                    inflow.receive(data, end_stream, exchange.declared, exchange.body_bytes, &self.budget)
                {
                    stream.breach(refusal);
                }
            }
            Event::Reset { code, .. } | Event::StreamError { code, .. } => {
                let exchange = &mut streams[at].app;
                // The application did not take the request, so no handler starts for it.
                if matches!(exchange.stage, Stage::Fresh(_)) {
                    exchange.stage = Stage::Refused(code);
                    self.fresh.retain(|&other| other != at);
                }
                exchange.end(
                    Outcome::Reset(Some(u64::from(code.0))),
                    Error::new(Kind::Partial, "the client reset the stream"),
                );
            }
            Event::Sent { .. } => {
                self.sent(at, &mut streams[at].app);
                return Ok(());
            }
            // The engine drains the streams up to the last one, and then ends.
            Event::GoAway { .. } | Event::Settings(_) | Event::PingAck(_) => return Ok(()),
        }
        self.change(at, &mut streams[at].app);
        Ok(())
    }

    /// Records an event of `exchange`, at the place `at`, for the handler and the next drive.
    fn change(&mut self, at: usize, exchange: &mut Exchange) {
        self.touch(at, exchange);
        self.mark(at, exchange);
    }

    /// The chunk of `exchange`, at the place `at`, is in the output queue.
    fn sent(&mut self, at: usize, exchange: &mut Exchange) {
        if let Some(out) = &mut exchange.out {
            out.flow.sent();
        }
        self.change(at, exchange);
    }

    /// Takes the request of the new stream at `at`.
    fn request(
        &mut self,
        streams: &mut Streams,
        at: usize,
        end_stream: bool,
        message: Result<Message, Refusal>,
    ) -> Result<(), Error> {
        let (count, limit) = (streams.len(), self.limit);
        // The lists grow together, and `changes` is the last one.
        if count > self.changes.capacity()
            && !(grow(&mut self.fresh, count, limit)
                && grow(&mut self.settle, count, limit)
                && grow(&mut self.changes, count, limit))
        {
            return Err(NO_PLACE);
        }
        (self.idle, self.woke) = (None, false);
        let stream = &mut streams[at];
        let exchange = &mut stream.app;
        exchange.body_bytes = self.body_bytes;
        if !end_stream {
            exchange.inflow = Some(Box::try_new(Inflow::default()).map_err(|_| NO_PLACE)?);
        }
        exchange.stage = match message {
            // A section larger than the list limit gets its status before it goes up.
            Err(Refusal::TooLarge) => Stage::Answer(Status(431)),
            _ if self.shutdown => Stage::Refused(ErrorCode::REFUSED_STREAM),
            Err(Refusal::Malformed) | Ok(Message::Response(_)) => Stage::Refused(ErrorCode::PROTOCOL_ERROR),
            Err(Refusal::Capacity) => Stage::Refused(ErrorCode::REFUSED_STREAM),
            Ok(Message::Request(head)) => match head.length() {
                Some(length) if length > self.body_bytes => Stage::Answer(Status(413)),
                Some(1..) if end_stream => Stage::Refused(ErrorCode::PROTOCOL_ERROR),
                length => {
                    exchange.declared = length;
                    exchange.method = MethodKind::of(head.method());
                    // A request with no body needs no 100.
                    if !end_stream && head.expects_continue() {
                        exchange.expect = Expect::Waits;
                    }
                    Stage::Fresh(head)
                }
            },
        };
        self.touch(at, exchange);
        if matches!(exchange.stage, Stage::Fresh(_)) {
            self.fresh.push_back(at);
            return Ok(());
        }
        self.mark(at, exchange);
        if let Stage::Refused(code) = exchange.stage {
            stream.refuse(code, Outcome::Cancelled);
        }
        Ok(())
    }

    /// The exchange of `stream` whose body the application reads: the credit of its bytes goes back before the
    /// next drive.
    fn reads<'a>(&mut self, streams: &'a mut Streams, stream: Stream) -> Result<&'a mut Exchange, Error> {
        let at = given(streams, stream)?;
        let exchange = &mut streams[at].app;
        self.mark(at, exchange);
        Ok(exchange)
    }

    pub(super) fn read_into<B: BufferMut>(
        &mut self,
        streams: &mut Streams,
        stream: Stream,
        region: &mut WriteLoan<B>,
    ) -> Result<Read, Error> {
        Ok(match &mut self.reads(streams, stream)?.inflow {
            Some(inflow) => inflow.consumer().read_into(region),
            None => Read::Done(EMPTY),
        })
    }

    pub(super) fn next(&mut self, streams: &mut Streams, stream: Stream) -> Result<Option<Part>, Error> {
        Ok(match &mut self.reads(streams, stream)?.inflow {
            Some(inflow) => inflow.consumer().next(),
            None => Some(Part::End(EMPTY)),
        })
    }

    pub(super) fn collect<B: BufferMut>(
        &mut self,
        streams: &mut Streams,
        stream: Stream,
        region: &mut WriteLoan<B>,
    ) -> Result<Collect, Error> {
        let Some(inflow) = &mut self.reads(streams, stream)?.inflow else {
            return Ok(Collect::Complete(None));
        };
        let consumer = inflow.consumer();
        if consumer.wants_data() {
            return Ok(Collect::More);
        }
        Ok(consumer.collect(region))
    }

    /// Closes a connection that had no stream for the head timeout, with GOAWAY.
    pub(super) fn idle_at(&mut self, streams: &Streams, now: Instant) {
        if streams.len() > 0 || self.goaway || self.shutdown {
            self.idle = None;
            return;
        }
        match self.idle {
            None => self.idle = after(now, self.timeout),
            Some(deadline) if deadline.is_reached(now) == Ok(true) => {
                self.idle = None;
                self.goaway = true;
            }
            Some(_) => {}
        }
    }

    /// A handler, a received frame, or a shutdown can leave output for the next drive.
    pub(super) fn has_work(&self) -> bool {
        !self.settle.is_empty() || self.goaway
    }

    /// Whether a request waits for [`Http::request`].
    pub(super) fn ready(&self) -> bool {
        !self.fresh.is_empty()
    }
}

/// Whether the body of `stream` has no part and no end for a read.
pub(super) fn body_waits(streams: &Streams, stream: Stream) -> bool {
    find(streams, stream).is_some_and(|at| streams[at].app.inflow.as_ref().is_some_and(|inflow| inflow.waits()))
}

pub(super) fn delivery(streams: &Streams, stream: Stream) -> Option<Delivery> {
    let out = streams[find(streams, stream)?].app.out?;
    let (finished, accepted) = (out.flow.finished, out.accepted + out.partial);
    Some(match out.error {
        Some(error) => Delivery::Partial {
            finished,
            accepted,
            error,
        },
        None if out.delivered() => Delivery::Complete { accepted },
        None => Delivery::Sending { finished, accepted },
    })
}

/// Whether a stream of the application has a body or a response in flight.
pub(super) fn busy(streams: &Streams) -> bool {
    (0..streams.len()).any(|index| {
        let exchange = &streams[streams.at(index)].app;
        matches!(exchange.stage, Stage::Given)
            && (exchange.inflow.as_ref().is_some_and(|inflow| !inflow.ended())
                || exchange.out.is_none_or(|out| !out.delivered()))
    })
}

/// Records `error` as the end of each response that the transport has not accepted.
pub(super) fn fail(streams: &mut Streams, error: Error) {
    for index in 0..streams.len() {
        let at = streams.at(index);
        streams[at].app.fail(error);
    }
}

/// The transport failed: each body in flight ends reset.
pub(super) fn reset_bodies(streams: &mut Streams) {
    streams.end_all();
    for index in 0..streams.len() {
        let at = streams.at(index);
        if let Some(inflow) = &mut streams[at].app.inflow {
            inflow.end(Outcome::Reset(None));
        }
    }
}

impl Http {
    /// Whether the engine ended, so it takes no more calls.
    fn h2_engine_live(&self) -> bool {
        !matches!(self.link.wait(), crate::host::Wait::Ended(_))
    }

    /// Gives the first request that waits. After a shutdown, each request that waits is refused
    /// with `REFUSED_STREAM`, so the client can send it again.
    pub(super) fn h2_next(&mut self) -> Option<(Stream, RequestHead)> {
        let (connection, h2, _) = h2_of(&mut self.link);
        while let Some(at) = h2.fresh.pop_front() {
            let stream = &mut connection.streams[at];
            if h2.shutdown {
                stream.app.stage = Stage::Refused(ErrorCode::REFUSED_STREAM);
                stream.refuse(ErrorCode::REFUSED_STREAM, Outcome::Cancelled);
                h2.mark(at, &mut stream.app);
                continue;
            }
            let id = Stream(u64::from(stream.id));
            let Stage::Fresh(head) = core::mem::take(&mut stream.app.stage) else {
                continue;
            };
            self.watch.opened(id);
            self.watch.request_received(id, &head);
            // The end of the request body goes to the hook after its head.
            let mut ends = self.watch.ends(id);
            match &mut stream.app.inflow {
                Some(inflow) => inflow.consumer().watch(ends),
                None => ends.ended(&EMPTY),
            }
            return Some((id, head));
        }
        None
    }

    /// Gives the next queued part of the body of `stream` to its consumer.
    pub(super) fn h2_feed(&mut self, stream: Stream) -> Result<(), Error> {
        let at = self.h2_accept(stream)?;
        if let Some(inflow) = &mut h2_of(&mut self.link).0.streams[at].app.inflow {
            inflow.feed();
        }
        Ok(())
    }

    /// Accepts the request body of `stream`: a request that waits for `100 Continue` gets it at
    /// the next drive with room, before its final head. Gives the place of the stream.
    pub(super) fn h2_accept(&mut self, stream: Stream) -> Result<usize, Error> {
        let (connection, h2, _) = h2_of(&mut self.link);
        let at = given(&connection.streams, stream)?;
        let exchange = &mut connection.streams[at].app;
        if exchange.expect == Expect::Waits {
            exchange.expect = Expect::Owed;
            h2.mark(at, exchange);
        }
        Ok(at)
    }

    /// Sends the `100 Continue` that the stream at `at` owes. Gives `false` when the output queue has no
    /// room.
    fn h2_continue(&mut self, at: usize) -> Result<bool, Error> {
        let (connection, _, outbound) = h2_of(&mut self.link);
        let stream = &connection.streams[at];
        if stream.app.expect == Expect::Owed {
            let line = FieldLine::new(b":status", b"100");
            if queued(connection.headers(outbound, stream.id, [line].into_iter(), false))?.is_none() {
                return Ok(false);
            }
            connection.streams[at].app.expect = Expect::None;
        }
        Ok(true)
    }

    /// The work of the streams before each drive: the credit of the bytes that the application
    /// read, the resets and answers of the server, the end of each stream that its handler closed,
    /// and the GOAWAY of a shutdown. A call that finds no room in the output queue waits for the
    /// next drive.
    pub(super) fn h2_before_drive(&mut self, now: Instant) -> Result<(), Error> {
        if !self.h2_engine_live() {
            return Ok(());
        }
        // A settle marks no stream, so the list only gets shorter here.
        while let Some(&at) = h2_of(&mut self.link).1.settle.front() {
            let settled = self.h2_settle(at)?;
            let (connection, h2, _) = h2_of(&mut self.link);
            match settled {
                Settled::Kept => {
                    h2.settle.pop_front();
                    connection.streams[at].app.settle = false;
                }
                // Start the idle timeout when the last stream leaves, even if no input follows.
                Settled::Removed => h2.idle_at(&connection.streams, now),
                // The stream stays first, for the next drive.
                Settled::Full => break,
            }
        }
        let (connection, h2, outbound) = h2_of(&mut self.link);
        if h2.goaway && h2.settle.is_empty() {
            h2.goaway = queued(connection.shutdown(outbound))?.is_none();
        }
        h2.output_full = h2.has_work();
        Ok(())
    }

    /// The work of the stream at `at` before a drive.
    fn h2_settle(&mut self, at: usize) -> Result<Settled, Error> {
        let stream = &h2_of(&mut self.link).0.streams[at];
        let (id, exchange) = (stream.id, &stream.app);
        if stream.is_open() && matches!(exchange.stage, Stage::Given) {
            // An accepted body gets its 100 before its final head. A stream that the server resets, or
            // whose handler closed it, asks for no body.
            let asks = !exchange.closed && exchange.reset.is_none();
            // The frame that ends a finished response goes after its last chunk.
            if asks && !self.h2_continue(at)? || self.h2_end(at)? {
                return Ok(Settled::Full);
            }
        }
        let (connection, h2, outbound) = h2_of(&mut self.link);
        let stream = &mut connection.streams[at];
        if stream.is_open() {
            let exchange = &mut stream.app;
            if exchange.closed {
                match exchange.out.map(|out| out.flow) {
                    // A finished response of a closed stream ends the request too (RFC 9113, section 8.1).
                    Some(flow) if flow.ended => {
                        exchange.reset.get_or_insert(ErrorCode::NO_ERROR);
                    }
                    // The end of the response waits for its last chunk.
                    Some(flow) if flow.finished || flow.last => {}
                    // A handler that closed a stream before its response ended cancels it.
                    _ => {
                        if exchange.reset.is_none() {
                            self.watch.reset(Stream(u64::from(id)));
                        }
                        stream.refuse(ErrorCode::CANCEL, Outcome::Cancelled);
                    }
                }
            } else if let Stage::Answer(status) = exchange.stage {
                let head = hpack::Response {
                    status,
                    length: None,
                    alt_svc: None,
                };
                let answer = connection.respond(outbound, at, (&head, core::iter::empty()), Some(&[]));
                if queued(answer)?.is_none() {
                    return Ok(Settled::Full);
                }
                // A client that still sends the request stops.
                let exchange = &mut connection.streams[at].app;
                exchange.stage = Stage::Refused(ErrorCode::NO_ERROR);
                exchange.reset = Some(ErrorCode::NO_ERROR);
            }
        }
        let stream = &connection.streams[at];
        if let Some(code) = stream.app.reset
            && stream.is_open()
            && queued(connection.reset_at(outbound, at, code))?.is_none()
        {
            return Ok(Settled::Full);
        }
        // A stream whose sides both ended holds its slot in the engine until the close.
        let stream = &mut connection.streams[at];
        let done = !stream.is_open()
            && match stream.app.stage {
                Stage::Refused(_) | Stage::Answer(_) => true,
                Stage::Given => stream.app.closed,
                Stage::Fresh(_) => false,
            };
        // The credit of the bytes that the application read goes back to the peer, and at the end that of each
        // byte that it did not read.
        if let Some(mut inflow) = stream.app.inflow.take() {
            let credited = inflow.credit((connection, outbound), id, done);
            connection.streams[at].app.inflow = Some(inflow);
            if !credited? {
                return Ok(Settled::Full);
            }
        }
        if !done {
            return Ok(Settled::Kept);
        }
        h2.remove(connection, at);
        Ok(Settled::Removed)
    }

    /// The engine ended: each stream ends with it. A response whose end is in the output goes on
    /// to the transport after a graceful end, so only a failure ends its delivery.
    pub(super) fn h2_engine_ended(&mut self) {
        let error = self.failure.unwrap_or(Error::new(
            Kind::Partial,
            "the connection ended before the end of the response",
        ));
        let (reset, failed) = (self.reset, self.failure.is_some());
        let (connection, h2, _) = h2_of(&mut self.link);
        connection.streams.end_all();
        // A stream that its handler closed goes, and the streams before it keep their index.
        for index in (0..connection.streams.len()).rev() {
            let at = connection.streams.at(index);
            let exchange = &mut connection.streams[at].app;
            if exchange.closed {
                h2.remove(connection, at);
                continue;
            }
            if let Some(inflow) = &mut exchange.inflow {
                inflow.end(if reset {
                    Outcome::Reset(None)
                } else {
                    Outcome::Truncated
                });
            }
            if failed || exchange.out.is_some_and(|out| !out.flow.ended) {
                exchange.fail(error);
            }
            h2.touch(at, exchange);
        }
    }

    /// Counts the bytes that the transport accepted into the delivery of each stream: each DATA
    /// frame that it accepted whole, and the accepted bytes of the payload of the next one.
    pub(super) fn h2_accepted(&mut self) {
        if !matches!(self.link.engine_ref(), Protocol::H2(..)) {
            return;
        }
        let accepted = self.link.accepted().bytes;
        let (connection, ..) = h2_of(&mut self.link);
        while let Some(mark) = connection.take_mark(accepted) {
            if let Some(out) = response(&mut connection.streams, mark.stream) {
                out.accepted = out.accepted.saturating_add(u64::from(mark.payload));
                out.partial = 0;
                out.complete |= mark.end_stream;
            }
        }
        if let Some(mark) = connection.front_mark()
            && let Some(out) = response(&mut connection.streams, mark.stream)
        {
            let start = mark.end - u64::from(mark.payload);
            out.partial = accepted.saturating_sub(start).min(u64::from(mark.payload));
        }
    }

    /// The place of `stream`. Refuses when the application does not have it, and after the client reset it.
    fn h2_live(&self, stream: Stream) -> Result<usize, Error> {
        let Protocol::H2(connection, _) = self.link.engine_ref() else {
            return Err(NOT_OPEN);
        };
        let at = given(&connection.streams, stream)?;
        let stream = &connection.streams[at];
        match stream.app.out {
            Some(Out { error: Some(error), .. }) => Err(error),
            None if !stream.is_open() => Err(Error::new(
                Kind::Partial,
                "the stream ended before the end of the response",
            )),
            _ => Ok(at),
        }
    }

    pub(super) fn h2_respond(
        &mut self,
        stream: Stream,
        response: &Response<'_>,
        end: BodyEnd,
        body: Option<&Lease>,
    ) -> Result<bool, Error> {
        let at = self.h2_live(stream)?;
        let exchange = &h2_of(&mut self.link).0.streams[at].app;
        if exchange.out.is_some() {
            return Err(misuse("the request in flight has its response"));
        }
        let method = exchange.method;
        let Response { status, fields, length } = *response;
        if status.code() < 200 {
            return Err(misuse("a final response needs a status of 200 to 599"));
        }
        let switches = response.switches(method)?;
        message::sendable(fields)?;
        let bodiless = response.bodiless(method);
        let end_stream = bodiless || (length == Some(0) && end == BodyEnd::Length);
        // An accepted body gets its 100 before this head.
        if exchange.expect == Expect::Owed && !self.h2_continue(at)? {
            return Ok(false);
        }
        let head = hpack::Response {
            status,
            length: length.filter(|_| !matches!(status.code(), 204 | 304)),
            alt_svc: self.advertised.as_mut().and_then(|advertised| advertised.value(fields)),
        };
        let (connection, _, outbound) = h2_of(&mut self.link);
        let body = body.filter(|_| !end_stream);
        let whole = body.map(Lease::bytes).or_else(|| end_stream.then_some(&[]));
        let Some(ended) = section(connection.respond(outbound, at, (&head, message::lines(fields)), whole))? else {
            return Ok(false);
        };
        // A body that did not go with the head waits as the last chunk.
        let chunk = !ended && body.is_some();
        if chunk && let Some(body) = body {
            let id = connection.streams[at].id;
            connection.prefixed(outbound, id, Prefix::default(), body.clone(), true)?;
        }
        let exchange = &mut connection.streams[at].app;
        // A body that still waits gets no 100 after the final head.
        exchange.expect = Expect::None;
        if switches {
            exchange.body_bytes = u64::MAX;
        }
        exchange.out = Some(Out {
            flow: Outflow {
                length: if bodiless { Some(0) } else { length },
                written: body.map_or(0, |body| body.initialized() as u64),
                chunk,
                last: chunk,
                finished: ended || chunk,
                ended,
            },
            accepted: 0,
            partial: 0,
            complete: false,
            end,
            error: None,
        });
        if chunk {
            self.h2_send_chunk(at);
        }
        // The head is in the output queue: the output or the next drive moves it.
        Ok(true)
    }

    /// The place and the response of `stream`, open for its body.
    fn h2_body(&mut self, stream: Stream) -> Result<(usize, Out), Error> {
        let at = self.h2_live(stream)?;
        let out = h2_of(&mut self.link).0.streams[at].app.out;
        let out = out.ok_or_else(|| misuse("respond first"))?;
        if out.flow.finished {
            return Err(misuse("the response is finished"));
        }
        Ok((at, out))
    }

    /// Waits for the `Event::Sent` of the chunk before, with one drive. `body` is what
    /// [`h2_body`](Self::h2_body) gave for `stream`. Gives it anew, or `None` while the chunk waits.
    fn h2_chunk_sent(
        &mut self,
        stream: Stream,
        body: (usize, Out),
        now: Instant,
    ) -> Result<Option<(usize, Out)>, Error> {
        let mut body = body;
        if body.1.flow.chunk {
            self.pump(now)?;
            body = self.h2_body(stream)?;
        }
        let (connection, ..) = h2_of(&mut self.link);
        let waits = &mut connection.streams[body.0].app.waits;
        if body.1.flow.chunk {
            waits.refused(&self.watch, stream);
            return Ok(None);
        }
        waits.went(&self.watch, stream);
        Ok(Some(body))
    }

    pub(super) fn h2_write(&mut self, stream: Stream, data: &Lease, now: Instant) -> Result<(), Error> {
        let len = data.initialized() as u64;
        let body = self.h2_body(stream)?;
        let (_, out) = body;
        if len == 0 {
            return Ok(());
        }
        if out.flow.passes(len) {
            return Err(misuse("the body passes the length of the response"));
        }
        // The DATA frame of the last declared byte ends the stream.
        let last = out.end == BodyEnd::Length && out.flow.length == Some(out.flow.written + len);
        let Some((at, mut out)) = self.h2_chunk_sent(stream, body, now)? else {
            return Err(CHUNK_WAITS);
        };
        let (connection, _, outbound) = h2_of(&mut self.link);
        let (id, chunk) = (connection.streams[at].id, (Prefix::default(), data));
        out.flow.write((connection, outbound), id, chunk, last)?;
        connection.streams[at].app.out = Some(out);
        self.h2_send_chunk(at);
        Ok(())
    }

    /// Flushes the scheduler with the new chunk of the stream at `at`. A chunk that waits starts the looks.
    fn h2_send_chunk(&mut self, at: usize) {
        self.h2_send_now();
        let (connection, h2, _) = h2_of(&mut self.link);
        if h2.look.is_none() && connection.streams[at].app.out.is_some_and(|out| out.flow.chunk) {
            h2.look = h2.now.and_then(|now| after(now, self.output_timeout));
        }
    }

    /// Ends each response whose chunk waited for the same credit at the look before, when the transport
    /// accepted no byte of it since. While another chunk waits, the next look comes after the output timeout.
    pub(super) fn h2_look(&mut self, now: Instant) {
        let (connection, h2, _) = h2_of(&mut self.link);
        h2.look = None;
        for index in 0..connection.streams.len() {
            let (connection, h2, _) = h2_of(&mut self.link);
            let at = connection.streams.at(index);
            let credit = connection.streams.starved(at);
            let stream = &mut connection.streams[at];
            let Some(out) = stream.app.out.filter(|out| out.flow.chunk && out.error.is_none()) else {
                continue;
            };
            let starved = credit.map(|credit| (credit, out.accepted + out.partial));
            if starved.is_some() && starved == stream.app.starved {
                let id = stream.id;
                self.h2_cancel(Stream(id.into()), STALLED);
            } else {
                stream.app.starved = starved;
                h2.look = after(now, self.output_timeout);
            }
        }
    }

    /// Whether the frame slot, or else the slot that `more` gives, has room for one more small response.
    pub(super) fn h2_room(&mut self, more: impl FnOnce() -> Option<Backing>) -> bool {
        let (connection, _, outbound) = h2_of(&mut self.link);
        connection.has_room(outbound, more)
    }

    /// Flush the scheduler and take each completed chunk before the next call.
    pub(super) fn h2_send_now(&mut self) {
        let (connection, h2, outbound) = h2_of(&mut self.link);
        connection.send_now(outbound);
        while let Some((_, at)) = connection.take_sent() {
            h2.sent(at, &mut connection.streams[at].app);
        }
    }

    /// Ends the body. While a chunk waits for the output, the frame that ends the stream goes
    /// after it, at a later drive.
    pub(super) fn h2_finish(&mut self, stream: Stream) -> Result<(), Error> {
        let (at, out) = self.h2_body(stream)?;
        if out.flow.short() {
            return Err(SHORT);
        }
        if let Some(out) = &mut h2_of(&mut self.link).0.streams[at].app.out {
            out.flow.finished = true;
        }
        if out.flow.last {
            return Ok(());
        }
        if self.h2_end(at)? {
            let (connection, h2, _) = h2_of(&mut self.link);
            h2.mark(at, &mut connection.streams[at].app);
        }
        self.h2_send_now();
        Ok(())
    }

    /// Queues the frame that ends the stream at `at`, after the application finished its body
    /// and its last chunk went. Gives whether the output queue had no room.
    fn h2_end(&mut self, at: usize) -> Result<bool, Error> {
        let (connection, _, outbound) = h2_of(&mut self.link);
        let stream = &connection.streams[at];
        let (id, Some(mut out)) = (stream.id, stream.app.out) else {
            return Ok(false);
        };
        let full = out.flow.end((connection, outbound), id)?;
        connection.streams[at].app.out = Some(out);
        Ok(full)
    }

    pub(super) fn h2_finish_with_trailers(
        &mut self,
        stream: Stream,
        trailers: &[Field<'_>],
        now: Instant,
    ) -> Result<bool, Error> {
        let body = self.h2_body(stream)?;
        let (_, out) = body;
        if out.flow.short() {
            return Err(SHORT);
        }
        if out.flow.last {
            return Err(misuse(
                "the body ended at its declared length: respond_streaming keeps a body open for trailers",
            ));
        }
        message::sendable(trailers)?;
        // The trailers go after the chunk before, which can still wait for the output.
        let Some((at, mut out)) = self.h2_chunk_sent(stream, body, now)? else {
            return Ok(false);
        };
        let (connection, _, outbound) = h2_of(&mut self.link);
        let id = connection.streams[at].id;
        if !out.flow.trailers((connection, outbound), id, trailers)? {
            return Ok(false);
        }
        connection.streams[at].app.out = Some(out);
        self.pump(now)?;
        Ok(true)
    }

    /// Resets `stream` with `CANCEL`, and ends its response with `error`.
    pub(super) fn h2_cancel(&mut self, stream: Stream, error: Error) {
        let (connection, h2, _) = h2_of(&mut self.link);
        let Some(at) = find(&connection.streams, stream) else {
            return;
        };
        let place = &mut connection.streams[at];
        if !matches!(place.app.stage, Stage::Given) || place.app.out.is_some_and(|out| out.delivered()) {
            return;
        }
        // The reset goes before the end of the request body, which the refusal gives.
        if place.app.reset.is_none() && place.is_open() {
            self.watch.reset(stream);
        }
        place.refuse(ErrorCode::CANCEL, Outcome::Cancelled);
        if let Some(out) = &mut place.app.out {
            out.error = Some(error);
        }
        h2.change(at, &mut place.app);
    }

    pub(super) fn h2_prioritize(&mut self, stream: Stream, priority: Priority) {
        let (connection, ..) = h2_of(&mut self.link);
        if let Ok(id) = u32::try_from(stream.0) {
            // A stream that the engine closed, at the end of its response or at a reset of the
            // client, has nothing left to send: the engine refuses it, and nothing changes.
            let _closed = connection.prioritize(id, priority);
        }
    }

    pub(super) fn h2_close(&mut self, stream: Stream) {
        let live = self.h2_engine_live();
        let (connection, h2, _) = h2_of(&mut self.link);
        let Ok(at) = given(&connection.streams, stream) else {
            return;
        };
        let stream = &mut connection.streams[at];
        stream.app.closed = true;
        // A stream that ended and has no body has nothing to settle.
        if !live || !stream.is_open() && stream.app.inflow.is_none() {
            h2.remove(connection, at);
        } else if !matches!(self.h2_settle(at), Ok(Settled::Removed)) {
            // The next drive goes on, and reports an error.
            let (connection, h2, _) = h2_of(&mut self.link);
            h2.mark(at, &mut connection.streams[at].app);
        }
    }

    pub(super) fn h2_shutdown(&mut self, now: Instant) -> Result<(), Error> {
        let (_, h2, _) = h2_of(&mut self.link);
        (h2.shutdown, h2.goaway) = (true, true);
        self.h2_next();
        self.tick(now);
        self.pump(now).map(drop)
    }

    /// Ends each stream at the deadline of a shutdown.
    pub(super) fn h2_expire(&mut self, error: Error) {
        let (connection, h2, _) = h2_of(&mut self.link);
        for index in 0..connection.streams.len() {
            let at = connection.streams.at(index);
            let exchange = &mut connection.streams[at].app;
            exchange.end(Outcome::Cancelled, error);
            h2.change(at, exchange);
        }
    }
}

/// The end of the body of a request with no body.
const EMPTY: Outcome = Outcome::Complete(None);

/// What the work of a stream before a drive did.
enum Settled {
    /// The stream stays.
    Kept,
    /// The stream ended, and its slot is free.
    Removed,
    /// The output queue had no room: the work goes on at the next drive.
    Full,
}
