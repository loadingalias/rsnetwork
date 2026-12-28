//! The exchanges of a server connection on HTTP/2: many streams at a time.
//!
//! Each stream that the engine carries has one entry, from its request until the handler closed
//! it and the engine freed its slot. Thus the entries never pass `SETTINGS_MAX_CONCURRENT_STREAMS`:
//! the engine reads no new stream while each slot is in use ([`Blocked::Streams`]).
//!
//! [`Blocked::Streams`]: crate::drive::Blocked::Streams

use core::time::Duration;
use std::collections::VecDeque;

use rstypes::buffer::{Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{Deadline, Instant};

use super::{BodyEnd, Delivery, Expect, Http, Limits, Protocol, Response};
use crate::body::{Collect, Inflow, Outcome, Part, Read};
use crate::drive::{Error, Kind, NOT_OPEN, Outbound, misuse, queued, storage};
use crate::h1;
use crate::h2::frame::ErrorCode;
use crate::h2::message::{self, CHUNK_WAITS, Refusal};
use crate::h2::session::{Breach, Outflow, Session, Step};
use crate::h2::stream::Prefix;
use crate::hpack::FieldLine;
use crate::link::Link;
use crate::message::{RequestHead, Stream};
use crate::priority::Priority;
use crate::value::{Field, MethodKind, Status};
use crate::watch::Waits;

/// Where the request of a stream is.
#[derive(Debug)]
enum Stage {
    /// It waits for [`Http::request`].
    Fresh(RequestHead),
    /// The application has it.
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

/// The engine, the exchanges, and the plaintext output queue of the HTTP/2 connection of `link`. It
/// borrows only the link, so a call can borrow the other fields of the server with it.
#[expect(
    clippy::unreachable,
    reason = "`Http` calls an HTTP/2 method only after it matched `Protocol::H2`"
)]
fn h2_of(link: &mut Link<Protocol>) -> (&mut Session, &mut H2, &mut Outbound) {
    match link.engine() {
        (Protocol::H2(session, h2), outbound) => (session, h2, outbound),
        _ => unreachable!("an HTTP/2 call comes only on an HTTP/2 connection"),
    }
}

/// The index of the exchange of stream `id`, from `order`.
fn find(order: &[(u32, usize)], id: u32) -> Option<usize> {
    let at = order.binary_search_by_key(&id, |&(id, _)| id).ok()?;
    Some(order[at].1)
}

/// A finish of a body that its length does not allow.
const SHORT: Error = misuse("the body is shorter than the length of the response");

/// One stream of the connection.
#[derive(Debug)]
struct Exchange {
    id: u32,
    waits: Waits,
    stage: Stage,
    inflow: Inflow,
    /// The `content-length` of the request.
    declared: Option<u64>,
    /// The most bytes of the request body. A protocol that replaced HTTP on the stream has no
    /// limit.
    body_bytes: u64,
    method: MethodKind,
    expect: Expect,
    out: Option<Out>,
    /// A reset of the server that waits for room in the output queue.
    reset: Option<ErrorCode>,
    /// The stream ended in the engine: both sides ended, or a reset.
    ended: bool,
    /// The handler closed the stream.
    closed: bool,
    /// The stream changed since the last [`Http::changed`]: it is in [`H2::changes`].
    changed: bool,
    /// The stream can have work before the next drive: it is in [`H2::settle`].
    settle: bool,
}

impl Exchange {
    fn new(id: u32, body_bytes: u64) -> Self {
        Self {
            id,
            waits: Waits::new(),
            stage: Stage::Given,
            inflow: Inflow::default(),
            declared: None,
            body_bytes,
            method: MethodKind::Other,
            expect: Expect::None,
            out: None,
            reset: None,
            ended: false,
            closed: false,
            changed: false,
            settle: false,
        }
    }

    /// Ends the request body with `outcome`, and the response with `error` when the transport
    /// has not accepted each of its bytes.
    fn end(&mut self, outcome: Outcome, error: Error) {
        self.inflow.end(outcome);
        if let Some(out) = &mut self.out
            && !(out.flow.finished && out.complete)
        {
            out.error.get_or_insert(error);
        }
    }

    /// Ends the stream with a reset of the server with `code`, and the request body with
    /// `outcome`.
    fn refuse(&mut self, code: ErrorCode, outcome: Outcome) {
        if !self.ended {
            self.reset.get_or_insert(code);
        }
        self.end(
            outcome,
            Error::new(
                Kind::Partial,
                "the server reset the stream before the end of the response",
            ),
        );
    }
}

/// The streams of an HTTP/2 connection.
///
/// A drive and a call visit only the streams that changed, so their work does not grow with the
/// streams that wait. Each event puts its stream in `changes` once. Each stream that can have
/// work before the next drive goes in `settle` once.
#[derive(Debug)]
pub(crate) struct H2 {
    /// A removal moves only the last exchange, into the place of the removed one. So a stream
    /// that ends does not move the exchanges of the streams that wait.
    exchanges: Vec<Exchange>,
    /// The identifier and the index of each exchange, in the order of their requests, which is
    /// the order of their identifiers.
    order: Vec<(u32, usize)>,
    /// The streams whose work before the next drive [`Http::h2_before_drive`] does, oldest first.
    /// Each engine close of a stream comes in a call or an event of that stream, so a stream that
    /// is not in it has no such work.
    settle: VecDeque<u32>,
    /// The streams that changed since the last [`Http::changed`].
    changes: Vec<u32>,
    /// The next entry of `order` to check for a new request.
    next: usize,
    /// The record of a shared connection woke the call that takes the requests that wait.
    pub(super) woke: bool,
    _charges: [Permit; 4],
    /// The deadline of the connection while it has no stream.
    pub(super) idle: Option<Deadline>,
    /// The time of the drive that gave the requests and their body parts.
    pub(super) now: Option<Instant>,
    timeout: Option<Duration>,
    /// The last drive ran out of output space or head slots.
    pub(super) output_full: bool,
    /// The GOAWAY of a shutdown waits for room in the output queue.
    goaway: bool,
    /// The application refuses each new stream during shutdown.
    shutdown: bool,
    body_bytes: u64,
}

impl H2 {
    /// Makes the table of the streams: one entry for each of `max_concurrent_streams`, charged to
    /// `budget`.
    pub(super) fn new(limits: &Limits, budget: &Budget) -> Result<Self, Error> {
        let count = usize::try_from(limits.h2.settings.max_concurrent_streams).unwrap_or(usize::MAX);
        let refused = Error::new(
            Kind::Overload,
            "the budget or the memory refused the table of the streams",
        );
        let (exchanges, table) = storage(count, budget).ok_or(refused)?;
        let (order, ordered) = storage(count, budget).ok_or(refused)?;
        let (settle, settled) = storage(count, budget).ok_or(refused)?;
        let (changes, changed) = storage(count, budget).ok_or(refused)?;
        Ok(Self {
            exchanges,
            order,
            // The conversion keeps the buffer of the `Vec`, with no new allocation.
            settle: VecDeque::from(settle),
            changes,
            next: 0,
            woke: false,
            _charges: [table, ordered, settled, changed],
            idle: None,
            now: None,
            timeout: limits.head_timeout,
            output_full: false,
            goaway: false,
            shutdown: false,
            body_bytes: limits.body.body_bytes,
        })
    }

    /// Gives each stream that changed since the last call, as [`Http::changed`] says.
    pub(super) fn changed(&mut self, mut each: impl FnMut(Stream)) {
        for id in self.changes.drain(..) {
            let index = find(&self.order, id).expect("a stream leaves the changes when its exchange goes");
            self.exchanges[index].changed = false;
            each(Stream(u64::from(id)));
        }
    }

    fn find(&self, stream: Stream) -> Option<usize> {
        find(&self.order, u32::try_from(stream.0).ok()?)
    }

    /// Records that the stream at `index` changed, for [`Http::changed`].
    fn touch(&mut self, index: usize) {
        let exchange = &mut self.exchanges[index];
        if !core::mem::replace(&mut exchange.changed, true) {
            assert!(
                self.changes.len() < self.changes.capacity(),
                "each stream is in the changes at most one time"
            );
            self.changes.push(exchange.id);
        }
    }

    /// Records that the stream at `index` can have work before the next drive.
    fn mark(&mut self, index: usize) {
        let exchange = &mut self.exchanges[index];
        if !core::mem::replace(&mut exchange.settle, true) {
            assert!(
                self.settle.len() < self.settle.capacity(),
                "each stream is in the settle list at most one time"
            );
            self.settle.push_back(exchange.id);
        }
    }

    /// Removes the exchange at `index`, and its stream from the lists.
    fn remove(&mut self, index: usize) {
        let exchange = &self.exchanges[index];
        let (id, changed, settle) = (exchange.id, exchange.changed, exchange.settle);
        let at = |order: &[(u32, usize)], id| {
            order
                .binary_search_by_key(&id, |&(id, _)| id)
                .expect("each exchange is in the order")
        };
        let position = at(&self.order, id);
        self.order.remove(position);
        if position < self.next {
            self.next -= 1;
        }
        if changed {
            self.changes.retain(|&other| other != id);
        }
        if settle {
            self.settle.retain(|&other| other != id);
        }
        // The last exchange, which is the only one of a client with one request at a time, drops in
        // its place.
        let last = self.exchanges.len() - 1;
        if index == last {
            self.exchanges.truncate(last);
        } else {
            self.exchanges.swap_remove(index);
            let moved = at(&self.order, self.exchanges[index].id);
            self.order[moved].1 = index;
        }
    }

    /// Removes each exchange whose handler closed it, after the end of the engine.
    fn remove_closed(&mut self) {
        let mut index = 0;
        while index < self.exchanges.len() {
            if self.exchanges[index].closed {
                self.remove(index);
            } else {
                index += 1;
            }
        }
    }

    /// The index of the stream that the application has. Each call of the application on its
    /// stream comes here, so the stream gets the work of that call before the next drive.
    fn given(&mut self, stream: Stream) -> Result<usize, Error> {
        let index = self.find(stream).ok_or(NOT_OPEN)?;
        let exchange = &self.exchanges[index];
        if !matches!(exchange.stage, Stage::Given) || exchange.closed {
            return Err(NOT_OPEN);
        }
        self.mark(index);
        Ok(index)
    }

    pub(super) fn read_into<B: BufferMut>(
        &mut self,
        stream: Stream,
        region: &mut WriteLoan<B>,
    ) -> Result<Read<'_>, Error> {
        let index = self.given(stream)?;
        Ok(self.exchanges[index].inflow.consumer().read_into(region))
    }

    pub(super) fn next(&mut self, stream: Stream) -> Result<Option<Part>, Error> {
        let index = self.given(stream)?;
        Ok(self.exchanges[index].inflow.consumer().next())
    }

    pub(super) fn collect<B: BufferMut>(
        &mut self,
        stream: Stream,
        region: &mut WriteLoan<B>,
    ) -> Result<Collect, Error> {
        let index = self.given(stream)?;
        let consumer = self.exchanges[index].inflow.consumer();
        if consumer.wants_data() {
            return Ok(Collect::More);
        }
        Ok(consumer.collect(region))
    }

    /// Whether the body of `stream` has no part and no end for a read.
    pub(super) fn body_waits(&self, stream: Stream) -> bool {
        self.find(stream)
            .is_some_and(|index| self.exchanges[index].inflow.waits())
    }

    pub(super) fn delivery(&self, stream: Stream) -> Option<Delivery> {
        let exchange = &self.exchanges[self.find(stream)?];
        let out = exchange.out?;
        let accepted = out.accepted + out.partial;
        Some(match out.error {
            Some(error) => Delivery::Partial {
                finished: out.flow.finished,
                accepted,
                error,
            },
            None if out.flow.finished && out.complete => Delivery::Complete { accepted },
            None => Delivery::Sending {
                finished: out.flow.finished,
                accepted,
            },
        })
    }

    /// Records the event of an existing stream for the handler and the next drive.
    fn changed_exchange(&mut self, stream: u32) -> Option<&mut Exchange> {
        let index = find(&self.order, stream)?;
        self.touch(index);
        self.mark(index);
        Some(&mut self.exchanges[index])
    }

    fn sent(&mut self, stream: u32) {
        if let Some(exchange) = self.changed_exchange(stream)
            && let Some(out) = &mut exchange.out
        {
            out.flow.sent();
        }
    }

    /// Queue each request and body part directly in its exchange. A later reset keeps the
    /// parts that arrived before it.
    pub(super) fn event(&mut self, step: Step, budget: &Budget) {
        let body_bytes = self.body_bytes;
        match step {
            Step::Request {
                stream,
                end_stream,
                head,
            } => {
                assert!(
                    self.exchanges.len() < self.exchanges.capacity(),
                    "the engine carries at most as many streams as the table holds"
                );
                assert!(
                    self.order.last().is_none_or(|&(last, _)| last < stream),
                    "the identifier of each new stream is larger than each before"
                );
                self.idle = None;
                self.woke = false;
                let index = self.exchanges.len();
                self.order.push((stream, index));
                // It is made in its place: a push copies its whole size.
                self.exchanges
                    .resize_with(index + 1, || Exchange::new(stream, body_bytes));
                let exchange = &mut self.exchanges[index];
                exchange.stage = match head {
                    // A section larger than the list limit gets its status before it goes up.
                    Err(Refusal::TooLarge) => Stage::Answer(Status(431)),
                    _ if self.shutdown => Stage::Refused(ErrorCode::REFUSED_STREAM),
                    Err(Refusal::Malformed) => Stage::Refused(ErrorCode::PROTOCOL_ERROR),
                    Err(Refusal::Capacity) => Stage::Refused(ErrorCode::REFUSED_STREAM),
                    Ok(head) if head.length().is_some_and(|length| length > body_bytes) => Stage::Answer(Status(413)),
                    Ok(head) if end_stream && head.length().is_some_and(|length| length != 0) => {
                        Stage::Refused(ErrorCode::PROTOCOL_ERROR)
                    }
                    Ok(head) => {
                        exchange.declared = head.length();
                        exchange.method = MethodKind::of(head.method());
                        // A request with no body needs no 100.
                        if !end_stream && head.expects_continue() {
                            exchange.expect = Expect::Waits;
                        }
                        Stage::Fresh(head)
                    }
                };
                match exchange.stage {
                    Stage::Refused(code) => exchange.refuse(code, Outcome::Cancelled),
                    Stage::Fresh(_) if end_stream => exchange.inflow.end(Outcome::Complete(None)),
                    _ => {}
                }
                let fresh = matches!(exchange.stage, Stage::Fresh(_));
                self.touch(index);
                if !fresh {
                    self.mark(index);
                }
            }
            Step::Trailers { stream, trailers } => {
                if let Some(exchange) = self.changed_exchange(stream) {
                    match exchange.inflow.trailers(trailers, exchange.declared) {
                        Ok(()) => {}
                        Err(Refusal::Malformed) => exchange.refuse(ErrorCode::PROTOCOL_ERROR, Outcome::Malformed),
                        // A trailer section larger than the list limit: the body is not complete.
                        Err(Refusal::TooLarge) => exchange.refuse(ErrorCode::CANCEL, Outcome::Malformed),
                        Err(Refusal::Capacity) => exchange.refuse(
                            ErrorCode::INTERNAL_ERROR,
                            Outcome::Reset(Some(u64::from(ErrorCode::INTERNAL_ERROR.0))),
                        ),
                    }
                }
            }
            Step::Data {
                stream,
                data,
                end_stream,
            } => {
                let Some(exchange) = self.changed_exchange(stream) else {
                    return;
                };
                if exchange.reset.is_some()
                    || exchange.inflow.ended()
                    || !matches!(exchange.stage, Stage::Fresh(_) | Stage::Given)
                {
                    // The stream ends: its bytes only count for the credit of the peer.
                    exchange.inflow.discard(data);
                    return;
                }
                match exchange
                    .inflow
                    .receive(data, end_stream, exchange.declared, exchange.body_bytes, budget)
                {
                    Ok(()) => {}
                    Err(Breach::Malformed) => exchange.refuse(ErrorCode::PROTOCOL_ERROR, Outcome::Malformed),
                    Err(Breach::TooLarge) => exchange.refuse(ErrorCode::CANCEL, Outcome::Malformed),
                    Err(Breach::Capacity) => exchange.refuse(
                        ErrorCode::INTERNAL_ERROR,
                        Outcome::Reset(Some(u64::from(ErrorCode::INTERNAL_ERROR.0))),
                    ),
                }
            }
            Step::Reset { stream, code } => {
                if let Some(exchange) = self.changed_exchange(stream) {
                    exchange.ended = true;
                    exchange.reset = None;
                    // The application did not take the request, so no handler starts for it.
                    if matches!(exchange.stage, Stage::Fresh(_)) {
                        exchange.stage = Stage::Refused(code);
                    }
                    exchange.end(
                        Outcome::Reset(Some(u64::from(code.0))),
                        Error::new(Kind::Partial, "the client reset the stream"),
                    );
                }
            }
            Step::Sent { stream } => self.sent(stream),
            // The engine drains the streams up to the last one, and then ends.
            Step::GoAway { .. } | Step::Response { .. } => {}
        }
    }

    /// Closes a connection that had no stream for the head timeout, with GOAWAY.
    pub(super) fn idle_at(&mut self, now: Instant) {
        if !self.exchanges.is_empty() || self.goaway || self.shutdown {
            self.idle = None;
            return;
        }
        let Some(timeout) = self.timeout else { return };
        match self.idle {
            None => self.idle = now.checked_add(timeout).ok().map(Deadline::at),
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
    pub(super) const fn ready(&self) -> bool {
        self.next < self.order.len()
    }

    /// Whether a stream of the application has a body or a response in flight.
    pub(super) fn busy(&self) -> bool {
        self.exchanges.iter().any(|exchange| {
            matches!(exchange.stage, Stage::Given)
                && (!exchange.inflow.ended() || exchange.out.is_none_or(|out| !(out.flow.finished && out.complete)))
        })
    }

    /// Records `error` as the end of each response that the transport has not accepted.
    pub(super) fn fail(&mut self, error: Error) {
        for exchange in &mut self.exchanges {
            if let Some(out) = &mut exchange.out
                && !(out.flow.finished && out.complete)
            {
                out.error.get_or_insert(error);
            }
        }
    }

    /// The transport failed: each body in flight ends reset.
    pub(super) fn reset_bodies(&mut self) {
        for exchange in &mut self.exchanges {
            exchange.inflow.end(Outcome::Reset(None));
            exchange.ended = true;
        }
    }
}

impl Http {
    /// The streams of the connection.
    #[expect(
        clippy::unreachable,
        reason = "`Http` calls an HTTP/2 method only after it matched `Protocol::H2`"
    )]
    fn h2(&mut self) -> &mut H2 {
        match self.link.engine().0 {
            Protocol::H2(_, h2) => h2,
            _ => unreachable!("an HTTP/2 call comes only on an HTTP/2 connection"),
        }
    }

    /// The engine, the exchanges, and the plaintext output queue.
    fn h2_parts(&mut self) -> (&mut Session, &mut H2, &mut Outbound) {
        h2_of(&mut self.link)
    }

    /// Whether the engine ended, so it takes no more calls.
    fn h2_engine_live(&self) -> bool {
        !matches!(self.link.wait(), crate::host::Wait::Ended(_))
    }

    /// Gives the first request that waits. After a shutdown, each request that waits is refused
    /// with `REFUSED_STREAM`, so the client can send it again.
    pub(super) fn h2_next(&mut self) -> Option<(Stream, RequestHead)> {
        let (_, h2, _) = h2_of(&mut self.link);
        while let Some(&(_, index)) = h2.order.get(h2.next) {
            h2.next += 1;
            let exchange = &mut h2.exchanges[index];
            if !matches!(exchange.stage, Stage::Fresh(_)) {
                continue;
            }
            if h2.shutdown {
                exchange.stage = Stage::Refused(ErrorCode::REFUSED_STREAM);
                exchange.refuse(ErrorCode::REFUSED_STREAM, Outcome::Cancelled);
                h2.mark(index);
                continue;
            }
            let Stage::Fresh(head) = core::mem::replace(&mut exchange.stage, Stage::Given) else {
                continue;
            };
            let stream = Stream(u64::from(exchange.id));
            self.watch.opened(stream);
            self.watch.request_received(stream, &head);
            // The end of the request body goes to the hook after its head.
            exchange.inflow.watch(self.watch.ends(stream));
            return Some((stream, head));
        }
        None
    }

    /// Gives the next queued part of the body of `stream` to its consumer.
    pub(super) fn h2_feed(&mut self, stream: Stream) -> Result<(), Error> {
        let index = self.h2_accept(stream)?;
        self.h2().exchanges[index].inflow.feed();
        Ok(())
    }

    /// Accepts the request body of `stream`: a request that waits for `100 Continue` gets it at
    /// the next drive with room, before its final head. Gives the index of its exchange.
    pub(super) fn h2_accept(&mut self, stream: Stream) -> Result<usize, Error> {
        let h2 = self.h2();
        let index = h2.given(stream)?;
        let exchange = &mut h2.exchanges[index];
        if exchange.expect == Expect::Waits {
            exchange.expect = Expect::Owed;
        }
        Ok(index)
    }

    /// Sends the `100 Continue` that the stream at `index` owes. Gives `false` when the head
    /// regions or the output queue have no room.
    fn h2_continue(&mut self, index: usize) -> Result<bool, Error> {
        if self.h2().exchanges[index].expect != Expect::Owed {
            return Ok(true);
        }
        let Ok(region) = self.heads.acquire() else {
            return Ok(false);
        };
        let id = self.h2().exchanges[index].id;
        let line = FieldLine::new(b":status", b"100");
        let (session, _, outbound) = self.h2_parts();
        if queued(
            session
                .connection()
                .headers(outbound, id, [line].into_iter(), false, region),
        )?
        .is_none()
        {
            return Ok(false);
        }
        self.h2().exchanges[index].expect = Expect::None;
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
        while let Some(&id) = self.h2().settle.front() {
            let index = find(&self.h2().order, id).expect("a stream leaves the settle list when its exchange goes");
            match self.h2_settle(index)? {
                Settled::Kept => {
                    let h2 = self.h2();
                    h2.settle.pop_front();
                    h2.exchanges[index].settle = false;
                }
                // Start the idle timeout when the last stream leaves, even if no input follows.
                Settled::Removed => self.h2().idle_at(now),
                // The stream stays first, for the next drive.
                Settled::Full => break,
            }
        }
        let (session, h2, outbound) = self.h2_parts();
        if h2.goaway && h2.settle.is_empty() {
            h2.goaway = queued(session.connection().shutdown(outbound))?.is_none();
        }
        h2.output_full = h2.has_work();
        Ok(())
    }

    /// The work of the stream at `index` before a drive.
    fn h2_settle(&mut self, index: usize) -> Result<Settled, Error> {
        // The credit of the bytes that the application read goes back to the peer.
        let (session, h2, outbound) = self.h2_parts();
        let exchange = &mut h2.exchanges[index];
        let id = exchange.id;
        if !exchange.inflow.credit(session.connection(), outbound, id)? {
            return Ok(Settled::Full);
        }
        // An accepted body gets its 100 before its final head.
        let exchange = &self.h2().exchanges[index];
        // A stream that the server resets, or whose handler closed it, asks for no body.
        let asks =
            matches!(exchange.stage, Stage::Given) && !exchange.ended && !exchange.closed && exchange.reset.is_none();
        if asks && !self.h2_continue(index)? {
            return Ok(Settled::Full);
        }
        // The frame that ends a finished response goes after its last chunk.
        if self.h2_end(index)? {
            return Ok(Settled::Full);
        }
        // A handler that closed a stream before its response ended cancels it.
        let (_, h2, _) = h2_of(&mut self.link);
        let exchange = &mut h2.exchanges[index];
        if exchange.closed
            && matches!(exchange.stage, Stage::Given)
            && !exchange.ended
            && exchange.out.is_none_or(|out| !(out.flow.finished || out.flow.last))
        {
            if exchange.reset.is_none() {
                self.watch.reset(Stream(u64::from(exchange.id)));
            }
            exchange.refuse(ErrorCode::CANCEL, Outcome::Cancelled);
        }
        // A finished response of a closed stream ends the request too (RFC 9113, section 8.1).
        let exchange = &mut self.h2().exchanges[index];
        if exchange.closed
            && exchange.reset.is_none()
            && !exchange.ended
            && exchange.out.is_some_and(|out| out.flow.ended)
        {
            exchange.reset = Some(ErrorCode::NO_ERROR);
        }
        if !exchange.ended
            && let Stage::Answer(status) = exchange.stage
        {
            match self.h2_answer(index, status)? {
                Settled::Kept => {}
                settled => return Ok(settled),
            }
        }
        if let Some(code) = self.h2().exchanges[index].reset {
            let (session, _, outbound) = self.h2_parts();
            let connection = session.connection();
            let result = if !connection.is_open(id) {
                Ok(())
            } else if code == ErrorCode::REFUSED_STREAM {
                connection.refuse(outbound, id)
            } else {
                connection.reset(outbound, id, code)
            };
            if queued(result)?.is_none() {
                return Ok(Settled::Full);
            }
            let exchange = &mut self.h2().exchanges[index];
            exchange.reset = None;
            exchange.ended = true;
        }
        // A stream whose sides both ended holds its slot in the engine until the close.
        let (session, ..) = self.h2_parts();
        let open = session.connection().is_open(id);
        let exchange = &mut self.h2().exchanges[index];
        exchange.ended |= !open;
        let done = match exchange.stage {
            Stage::Refused(_) | Stage::Answer(_) => exchange.ended,
            Stage::Given => exchange.closed && exchange.ended,
            Stage::Fresh(_) => false,
        };
        if !done {
            return Ok(Settled::Kept);
        }
        // The stream ends: the credit of each byte that the application did not read goes back,
        // and its slot is free.
        let (session, h2, outbound) = self.h2_parts();
        if !h2.exchanges[index].inflow.retire(session.connection(), outbound, id)? {
            return Ok(Settled::Full);
        }
        h2.remove(index);
        Ok(Settled::Removed)
    }

    /// Answers the request of the stream at `index` with `status` and no body, and then resets
    /// a request that still sends with `NO_ERROR`.
    fn h2_answer(&mut self, index: usize, status: Status) -> Result<Settled, Error> {
        let Ok(region) = self.heads.acquire() else {
            return Ok(Settled::Full);
        };
        let id = self.h2().exchanges[index].id;
        let mut digits = [0; 20];
        let code = h1::digits(u64::from(status.code()), 10, &mut digits);
        let line = FieldLine::new(b":status", code);
        let (session, _, outbound) = self.h2_parts();
        if queued(
            session
                .connection()
                .headers(outbound, id, [line].into_iter(), true, region),
        )?
        .is_none()
        {
            return Ok(Settled::Full);
        }
        let exchange = &mut self.h2().exchanges[index];
        exchange.stage = Stage::Refused(ErrorCode::NO_ERROR);
        exchange.reset = Some(ErrorCode::NO_ERROR);
        Ok(Settled::Kept)
    }

    /// The engine ended: each stream ends with it. A response whose end is in the output goes on
    /// to the transport after a graceful end, so only a failure ends its delivery.
    pub(super) fn h2_engine_ended(&mut self) {
        let error = self.failure.unwrap_or(Error::new(
            Kind::Partial,
            "the connection ended before the end of the response",
        ));
        let (reset, failed) = (self.reset, self.failure.is_some());
        for exchange in &mut self.h2().exchanges {
            let outcome = if reset {
                Outcome::Reset(None)
            } else {
                Outcome::Truncated
            };
            if !exchange.inflow.ended() {
                exchange.inflow.end(outcome);
            }
            if let Some(out) = &mut exchange.out
                && !(out.flow.finished && out.complete)
                && (failed || !out.flow.ended)
            {
                out.error.get_or_insert(error);
            }
            exchange.ended = true;
            exchange.reset = None;
        }
        let h2 = self.h2();
        for at in 0..h2.order.len() {
            h2.touch(h2.order[at].1);
        }
        h2.remove_closed();
    }

    /// Counts the bytes that the transport accepted into the delivery of each stream: each DATA
    /// frame that it accepted whole, and the accepted bytes of the payload of the next one.
    pub(super) fn h2_accepted(&mut self) {
        if !matches!(self.link.engine_ref(), Protocol::H2(..)) {
            return;
        }
        let accepted = self.link.accepted().bytes;
        loop {
            let (session, ..) = self.h2_parts();
            let Some(mark) = session.connection().take_mark(accepted) else {
                break;
            };
            let h2 = self.h2();
            if let Some(index) = h2.find(Stream(u64::from(mark.stream)))
                && let Some(out) = &mut h2.exchanges[index].out
            {
                out.accepted = out.accepted.saturating_add(u64::from(mark.payload));
                out.partial = 0;
                out.complete |= mark.end_stream;
            }
        }
        let (session, ..) = self.h2_parts();
        if let Some(mark) = session.connection().front_mark() {
            let start = mark.end - u64::from(mark.payload);
            let h2 = self.h2();
            if let Some(index) = h2.find(Stream(u64::from(mark.stream)))
                && let Some(out) = &mut h2.exchanges[index].out
            {
                out.partial = accepted.saturating_sub(start).min(u64::from(mark.payload));
            }
        }
    }

    /// Refuses a call on `stream` that the application does not have, and a call after the
    /// client reset it.
    fn h2_live(&mut self, stream: Stream) -> Result<usize, Error> {
        let h2 = self.h2();
        let index = h2.given(stream)?;
        let exchange = &h2.exchanges[index];
        if exchange.ended && exchange.out.is_none_or(|out| !(out.flow.finished || out.flow.ended)) {
            return Err(Error::new(
                Kind::Partial,
                "the stream ended before the end of the response",
            ));
        }
        Ok(index)
    }

    pub(super) fn h2_respond(&mut self, stream: Stream, response: &Response<'_>, end: BodyEnd) -> Result<bool, Error> {
        let index = self.h2_live(stream)?;
        let exchange = &self.h2().exchanges[index];
        if exchange.out.is_some() {
            return Err(misuse("the request in flight has its response"));
        }
        let (id, method) = (exchange.id, exchange.method);
        let Response { status, fields, length } = *response;
        if status.code() < 200 {
            return Err(misuse("a final response needs a status of 200 to 599"));
        }
        let switches = response.switches(method)?;
        message::sendable(fields)?;
        let bodiless = response.bodiless(method);
        let mut status_digits = [0; 20];
        let mut length_digits = [0; 20];
        let status_line = FieldLine::new(b":status", h1::digits(u64::from(status.code()), 10, &mut status_digits));
        let length_line = length
            .filter(|_| !matches!(status.code(), 204 | 304))
            .map(|length| FieldLine::new(b"content-length", h1::digits(length, 10, &mut length_digits)));
        let mut value = [0; 40];
        let alt_svc = self
            .advertised
            .as_ref()
            .and_then(|advert| advert.field(fields, &mut value));
        let lines = core::iter::once(status_line)
            .chain(alt_svc.map(|field| FieldLine::new(field.name, field.value)))
            .chain(message::lines(fields))
            .chain(length_line);
        let end_stream = bodiless || (length == Some(0) && end == BodyEnd::Length);
        let (session, ..) = self.h2_parts();
        if session.connection().block_room(lines.clone()) > self.limits.head.head_bytes {
            return Err(Error::new(
                Kind::Overload,
                "the response head is larger than the head region: give a larger head_bytes",
            ));
        }
        // An accepted body gets its 100 before this head.
        if !self.h2_continue(index)? {
            return Ok(false);
        }
        let Ok(region) = self.heads.acquire() else {
            return Ok(false);
        };
        let (session, _, outbound) = self.h2_parts();
        if queued(session.connection().headers(outbound, id, lines, end_stream, region))?.is_none() {
            return Ok(false);
        }
        let exchange = &mut self.h2().exchanges[index];
        // A body that still waits gets no 100 after the final head.
        exchange.expect = Expect::None;
        if switches {
            exchange.body_bytes = u64::MAX;
        }
        exchange.out = Some(Out {
            flow: Outflow::new(if bodiless { Some(0) } else { length }, end_stream),
            accepted: 0,
            partial: 0,
            complete: false,
            end,
            error: None,
        });
        // The head is in the output queue: the output or the next drive moves it.
        Ok(true)
    }

    /// The index and the response of `stream`, open for its body.
    fn h2_body(&mut self, stream: Stream) -> Result<(usize, Out), Error> {
        let index = self.h2_live(stream)?;
        let out = self.h2().exchanges[index].out.ok_or_else(|| misuse("respond first"))?;
        if out.flow.finished {
            return Err(misuse("the response is finished"));
        }
        Ok((index, out))
    }

    /// Waits for the `Event::Sent` of the chunk before, with one drive. `body` is what
    /// [`h2_body`](Self::h2_body) gave for `stream`. Gives the index of the exchange, or `None`
    /// while the chunk waits.
    fn h2_chunk_sent(&mut self, stream: Stream, body: (usize, Out), now: Instant) -> Result<Option<usize>, Error> {
        let (index, out) = body;
        if !out.flow.chunk {
            return Ok(Some(index));
        }
        self.pump(now)?;
        let (index, out) = self.h2_body(stream)?;
        Ok((!out.flow.chunk).then_some(index))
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
        let Some(index) = self.h2_chunk_sent(stream, body, now)? else {
            self.h2_blocked(stream);
            return Err(CHUNK_WAITS);
        };
        // No drive moves this exchange.
        let (session, h2, outbound) = h2_of(&mut self.link);
        let exchange = &mut h2.exchanges[index];
        exchange.waits.went(&self.watch, stream);
        if let Some(out) = &mut exchange.out {
            let chunk = (Prefix::default(), data);
            out.flow
                .write((session.connection(), outbound), exchange.id, chunk, last)?;
        }
        self.h2_send_now();
        Ok(())
    }

    /// Flush the scheduler and take each completed chunk before the next call.
    fn h2_send_now(&mut self) {
        let (session, h2, outbound) = self.h2_parts();
        let connection = session.connection();
        connection.send_now(outbound);
        while let Some(stream) = connection.take_sent() {
            h2.sent(stream);
        }
    }

    /// Ends the body. While a chunk waits for the output, the frame that ends the stream goes
    /// after it, at a later drive.
    pub(super) fn h2_finish(&mut self, stream: Stream) -> Result<(), Error> {
        let (index, out) = self.h2_body(stream)?;
        if out.flow.short() {
            return Err(SHORT);
        }
        if let Some(out) = &mut self.h2().exchanges[index].out {
            out.flow.finished = true;
        }
        if out.flow.last {
            return Ok(());
        }
        self.h2_end(index)?;
        self.h2_send_now();
        Ok(())
    }

    /// Queues the frame that ends the stream at `index`, after the application finished its body
    /// and its last chunk went. Gives whether the output queue had no room.
    fn h2_end(&mut self, index: usize) -> Result<bool, Error> {
        let (session, h2, outbound) = self.h2_parts();
        let exchange = &mut h2.exchanges[index];
        match &mut exchange.out {
            Some(out) if !exchange.ended => out.flow.end(session.connection(), outbound, exchange.id),
            _ => Ok(false),
        }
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
        let Some(index) = self.h2_chunk_sent(stream, body, now)? else {
            self.h2_blocked(stream);
            return Ok(false);
        };
        h2_of(&mut self.link).1.exchanges[index].waits.went(&self.watch, stream);
        let heads = (&mut self.heads, self.limits.head.head_bytes);
        let (session, h2, outbound) = h2_of(&mut self.link);
        let exchange = &mut h2.exchanges[index];
        let Some(out) = &mut exchange.out else {
            return Ok(false);
        };
        if !out
            .flow
            .trailers((session.connection(), outbound), exchange.id, trailers, heads)?
        {
            return Ok(false);
        }
        self.pump(now)?;
        Ok(true)
    }

    /// A write of `stream` waits for the chunk before.
    fn h2_blocked(&mut self, stream: Stream) {
        let (_, h2, _) = h2_of(&mut self.link);
        if let Some(index) = h2.find(stream) {
            h2.exchanges[index].waits.refused(&self.watch, stream);
        }
    }

    pub(super) fn h2_cancel(&mut self, stream: Stream) {
        let (_, h2, _) = h2_of(&mut self.link);
        let Some(index) = h2.find(stream) else { return };
        let exchange = &mut h2.exchanges[index];
        if !matches!(exchange.stage, Stage::Given) || exchange.out.is_some_and(|out| out.flow.finished && out.complete)
        {
            return;
        }
        // The reset goes before the end of the request body, which the refusal gives.
        if exchange.reset.is_none() && !exchange.ended {
            self.watch.reset(stream);
        }
        exchange.refuse(ErrorCode::CANCEL, Outcome::Cancelled);
        if let Some(out) = &mut exchange.out {
            out.error = Some(Error::new(Kind::Cancelled, "the application cancelled the response"));
        }
        h2.mark(index);
    }

    pub(super) fn h2_prioritize(&mut self, stream: Stream, priority: Priority) {
        let Some(index) = self.h2().find(stream) else { return };
        let id = self.h2().exchanges[index].id;
        let (session, ..) = self.h2_parts();
        // A stream that the engine closed, at the end of its response or at a reset of the
        // client, has nothing left to send: the engine refuses it, and nothing changes.
        let _closed = session.connection().prioritize(id, priority);
    }

    pub(super) fn h2_close(&mut self, stream: Stream) {
        let h2 = self.h2();
        if let Some(index) = h2.find(stream)
            && matches!(h2.exchanges[index].stage, Stage::Given)
        {
            h2.exchanges[index].closed = true;
            h2.mark(index);
        }
        if !self.h2_engine_live() {
            self.h2().remove_closed();
        }
    }

    pub(super) fn h2_shutdown(&mut self, now: Instant) -> Result<(), Error> {
        let h2 = self.h2();
        h2.shutdown = true;
        h2.goaway = true;
        self.h2_next();
        self.tick(now);
        self.pump(now).map(drop)
    }

    /// Ends each stream at the deadline of a shutdown.
    pub(super) fn h2_expire(&mut self, error: Error) {
        let h2 = self.h2();
        for at in 0..h2.order.len() {
            let index = h2.order[at].1;
            h2.exchanges[index].end(Outcome::Cancelled, error);
            h2.touch(index);
            h2.mark(index);
        }
    }
}

/// What the work of a stream before a drive did.
enum Settled {
    /// The stream stays.
    Kept,
    /// The stream ended, and its entry went.
    Removed,
    /// The output queue or the head regions had no room: the work goes on at the next drive.
    Full,
}
