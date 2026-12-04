//! The HTTP/2 engine of the client and server vocabulary: a [`Connection`] that the host drives,
//! whose header sections come up as checked heads, and the bounded queue of the body bytes of one
//! stream.

use rstypes::buffer::{Buffer as _, Lease, Pool};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::Instant;

use super::connection::{Connection, Event, Message};
use super::frame::ErrorCode;
use super::message::{self, Refusal};
use super::{Limits, Role};
use crate::body::{Consumer, Outcome, Trailers};
use crate::drive::{Error, Inbound, Kind, Outbound, Progress, Turn, TurnLimits, queued};
use crate::message::{RequestHead, ResponseHead};
use crate::value::Field;

/// An event of a [`Session`].
pub(crate) enum Step {
    /// A request on a new stream of a server.
    Request {
        stream: u32,
        end_stream: bool,
        head: Result<RequestHead, Refusal>,
    },
    /// A response section on a stream of a client: interim (1xx) or final.
    Response {
        stream: u32,
        end_stream: bool,
        head: Result<ResponseHead, Refusal>,
    },
    /// The trailer section of a stream.
    Trailers {
        stream: u32,
        trailers: Result<Trailers, Refusal>,
    },
    Data {
        stream: u32,
        data: Lease,
        end_stream: bool,
    },
    /// The peer reset the stream, or one of its frames was a stream error that reset it.
    Reset {
        stream: u32,
        code: ErrorCode,
    },
    /// The chunk of the stream is all in the output queue.
    Sent {
        stream: u32,
    },
    GoAway {
        last_stream: u32,
    },
}

/// One HTTP/2 connection of the vocabulary.
pub(crate) struct Session {
    connection: Connection,
    budget: Budget,
}

impl Session {
    /// Makes the connection of `role`, which keeps the slot of each stream until the vocabulary
    /// closes it. A server also tracks the delivery of each stream.
    pub(crate) fn new(
        role: Role,
        limits: Limits,
        turn: TurnLimits,
        outbound: &mut Outbound,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let mut connection = Connection::new(role, limits, turn, outbound, budget)?;
        connection.hold_streams();
        if role == Role::Server {
            connection.track(outbound, budget)?;
        }
        Ok(Self {
            connection,
            budget: budget.clone(),
        })
    }

    pub(crate) fn connection(&mut self) -> &mut Connection {
        &mut self.connection
    }

    pub(crate) fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Drives the connection one time. An event that the vocabulary does not use, such as the
    /// peer's settings, makes the turn pending, so the host drives again at once.
    pub(crate) fn drive(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<Step>, Turn) {
        let (event, mut turn) = self.connection.drive(inbound, outbound, now);
        let step = match event {
            Some(Event::Headers {
                stream,
                end_stream,
                message,
            }) => Some(match message {
                Ok(Message::Request(head)) => Step::Request {
                    stream,
                    end_stream,
                    head: Ok(head),
                },
                Ok(Message::Response(head)) => Step::Response {
                    stream,
                    end_stream,
                    head: Ok(head),
                },
                Err(refusal) if self.connection.role() == Role::Server => Step::Request {
                    stream,
                    end_stream,
                    head: Err(refusal),
                },
                Err(refusal) => Step::Response {
                    stream,
                    end_stream,
                    head: Err(refusal),
                },
            }),
            Some(Event::Trailers { stream, trailers }) => Some(Step::Trailers { stream, trailers }),
            Some(Event::Data {
                stream,
                data,
                end_stream,
            }) => Some(Step::Data {
                stream,
                data,
                end_stream,
            }),
            Some(Event::Reset { stream, code } | Event::StreamError { stream, code }) => {
                Some(Step::Reset { stream, code })
            }
            Some(Event::Sent { stream }) => Some(Step::Sent { stream }),
            Some(Event::GoAway { last_stream, .. }) => Some(Step::GoAway { last_stream }),
            Some(Event::Settings(_) | Event::PingAck(_)) => {
                turn.progress = Progress::Pending;
                None
            }
            None => None,
        };
        (step, turn)
    }
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

/// The body that one end sends on a stream: its declared length, the bytes that went, and its end.
/// The HTTP/2 client and server share it (N813).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Outflow {
    pub(crate) length: Option<u64>,
    pub(crate) written: u64,
    /// A chunk of the body waits for its `Event::Sent`.
    pub(crate) chunk: bool,
    /// The application finished the body.
    pub(crate) finished: bool,
    /// The frame that ends the stream is in the output queue. After a `finish` while a chunk
    /// waits, it goes after the `Event::Sent` of the chunk.
    pub(crate) ended: bool,
}

/// A trailer section that the head region cannot hold.
const TRAILERS_TOO_LARGE: Error = Error::new(
    Kind::Overload,
    "the trailer section is larger than the head region: give a larger head_bytes",
);

impl Outflow {
    /// The body of a message of `length` bytes, which its head ends when `end_stream`.
    pub(crate) fn new(length: Option<u64>, end_stream: bool) -> Self {
        Self {
            length,
            written: 0,
            chunk: false,
            finished: end_stream,
            ended: end_stream,
        }
    }

    /// Whether `len` more bytes pass the declared length.
    pub(crate) fn passes(&self, len: u64) -> bool {
        self.length
            .is_some_and(|length| self.written.saturating_add(len) > length)
    }

    /// Whether the body is shorter than its declared length.
    pub(crate) fn short(&self) -> bool {
        self.length.is_some_and(|length| self.written != length)
    }

    /// Queues `data` as the next chunk of stream `id`, with no copy. A chunk with bytes waits in
    /// its stream, so a full output queue cannot refuse it.
    pub(crate) fn write(
        &mut self,
        connection: &mut Connection,
        outbound: &mut Outbound,
        id: u32,
        data: &Lease,
    ) -> Result<(), Error> {
        connection.data(outbound, id, data.clone(), false)?;
        self.written += data.initialized() as u64;
        self.chunk = true;
        Ok(())
    }

    /// Queues the frame that ends stream `id`, after the application finished the body and its
    /// last chunk went. Gives whether the output queue had no room.
    pub(crate) fn end(&mut self, connection: &mut Connection, outbound: &mut Outbound, id: u32) -> Result<bool, Error> {
        if !self.finished || self.ended || self.chunk {
            return Ok(false);
        }
        let end = Lease::from(<&[u8]>::default());
        if queued(connection.data(outbound, id, end, true))?.is_none() {
            return Ok(true);
        }
        self.ended = true;
        Ok(false)
    }

    /// Ends the body of stream `id` with `trailers`, in a HEADERS frame from `heads`. Gives
    /// `false` while no head region or no place of the output queue is free. Refuses with
    /// [`Kind::Overload`] when the section is larger than a head region of `head_bytes`.
    pub(crate) fn trailers(
        &mut self,
        (connection, outbound): (&mut Connection, &mut Outbound),
        id: u32,
        trailers: &[Field<'_>],
        (heads, head_bytes): (&mut Pool, usize),
    ) -> Result<bool, Error> {
        let lines = message::lines(trailers);
        if connection.block_room(lines.clone()) > head_bytes {
            return Err(TRAILERS_TOO_LARGE);
        }
        let Ok(region) = heads.acquire() else {
            return Ok(false);
        };
        if queued(connection.headers(outbound, id, lines, true, region))?.is_none() {
            return Ok(false);
        }
        (self.finished, self.ended) = (true, true);
        Ok(true)
    }
}

/// The most received parts that one stream keeps as views of their received regions. A part
/// after them is copied into one charged buffer of the stream, so a peer that sends many small
/// DATA frames makes the stream hold no more than its receive window.
const VIEWS: usize = 4;

/// The received body of one stream: views of the received regions in their order, then the bytes
/// that the views had no place for, and the consumer that gives them to the application.
///
/// The credit of a byte goes back to the peer when the application read it, through the
/// consumer, so the peer sends at most the receive window ahead of the application.
#[derive(Debug, Default)]
pub(crate) struct Inflow {
    consumer: Consumer,
    views: [Option<Lease>; VIEWS],
    /// The first view, in the ring of `views`, and the number of views.
    first: usize,
    count: usize,
    /// The bytes after the views, and the charge of their capacity.
    spill: Option<(Vec<u8>, Permit)>,
    /// The outcome that comes after the bytes that wait.
    outcome: Option<Outcome>,
    /// The bytes that the peer sent.
    received: u64,
    /// The bytes that the stream discarded, with no read: their credit goes back at once.
    discarded: u64,
    /// The bytes whose credit went back to the peer.
    credited: u64,
}

/// Why a received part ends its stream: reset it.
pub(crate) enum Breach {
    /// The body is not of its declared length.
    Malformed,
    /// The body is longer than the body limit of this end.
    TooLarge,
    /// The budget refused the copy of a part.
    Capacity,
}

impl Inflow {
    /// Takes `data`, the next bytes of a body of `declared` bytes and at most `limit` bytes, and
    /// the end of the body when `end_stream`. Discards a part that breaks a length.
    pub(crate) fn receive(
        &mut self,
        data: Lease,
        end_stream: bool,
        declared: Option<u64>,
        limit: u64,
        budget: &Budget,
    ) -> Result<(), Breach> {
        let total = self.received.saturating_add(data.initialized() as u64);
        if declared.is_some_and(|declared| total > declared) {
            self.discard(data);
            return Err(Breach::Malformed);
        }
        if total > limit {
            self.discard(data);
            return Err(Breach::TooLarge);
        }
        self.data(data, budget).map_err(|_| Breach::Capacity)?;
        if end_stream {
            if declared.is_some_and(|declared| declared != total) {
                return Err(Breach::Malformed);
            }
            self.end(Outcome::Complete(None));
        }
        Ok(())
    }

    /// Takes the trailer section, which ends a body of `declared` bytes.
    pub(crate) fn trailers(
        &mut self,
        trailers: Result<Trailers, Refusal>,
        declared: Option<u64>,
    ) -> Result<(), Refusal> {
        let trailers = trailers?;
        if declared.is_some_and(|declared| declared != self.received) {
            return Err(Refusal::Malformed);
        }
        self.end(Outcome::Complete(Some(trailers)));
        Ok(())
    }

    /// Takes `data`, the next bytes of the body. Refuses with [`Kind::Overload`] when the budget
    /// cannot pay for the copy of a part that has no view: reset the stream.
    pub(crate) fn data(&mut self, data: Lease, budget: &Budget) -> Result<(), Error> {
        let len = data.initialized();
        if len == 0 {
            return Ok(());
        }
        if self.spill.is_none() && self.count < VIEWS {
            self.views[(self.first + self.count) % VIEWS] = Some(data);
            self.count += 1;
        } else {
            let (mut bytes, charge) = match self.spill.take() {
                Some((bytes, charge)) => (bytes, Some(charge)),
                None => (Vec::new(), None),
            };
            let need = bytes.len().saturating_add(len);
            let charge = match charge {
                Some(charge) if need <= bytes.capacity() => charge,
                _ => {
                    let capacity = need.max(bytes.capacity().saturating_mul(2));
                    let more = crate::message::lease_charge(capacity, budget).ok_or_else(overload)?;
                    bytes
                        .try_reserve_exact(capacity - bytes.len())
                        .map_err(|_| overload())?;
                    more
                }
            };
            bytes.extend_from_slice(data.bytes());
            self.spill = Some((bytes, charge));
        }
        self.received = self.received.saturating_add(len as u64);
        self.feed();
        Ok(())
    }

    /// Discards `data`, which the stream does not keep because it ends: only its credit counts.
    pub(crate) fn discard(&mut self, data: Lease) {
        let len = data.initialized() as u64;
        self.received = self.received.saturating_add(len);
        self.discarded = self.discarded.saturating_add(len);
    }

    /// Whether no part and no end wait for a read.
    pub(crate) fn waits(&self) -> bool {
        self.consumer.wants_data() && self.count == 0 && self.spill.is_none() && self.outcome.is_none()
    }

    /// Takes the end of the body. The first end stays.
    pub(crate) fn end(&mut self, outcome: Outcome) {
        self.outcome.get_or_insert(outcome);
        self.feed();
    }

    /// Whether the end of the body came, also if bytes still wait for a read.
    pub(crate) fn ended(&self) -> bool {
        self.outcome.is_some() || self.consumer.outcome().is_some()
    }

    /// The consumer, for the reads of the application. Call [`feed`](Self::feed) after each read.
    pub(crate) fn consumer(&mut self) -> &mut Consumer {
        &mut self.consumer
    }

    /// Gives the consumer the next part when it takes one, and the outcome after the last part.
    pub(crate) fn feed(&mut self) {
        if !self.consumer.wants_data() {
            return;
        }
        let part = if self.count > 0 {
            let view = self.views[self.first].take();
            self.first = (self.first + 1) % VIEWS;
            self.count -= 1;
            view
        } else {
            self.spill
                .take()
                .map(|(bytes, charge)| crate::message::charged(bytes, charge))
        };
        match part {
            Some(part) => {
                let taken = self.consumer.data(part);
                assert!(taken.is_ok(), "the consumer wants data");
            }
            None => {
                if let Some(outcome) = self.outcome.take() {
                    self.consumer.end(outcome);
                }
            }
        }
    }

    /// Gives the credit of the bytes that the application read back to the peer of stream `id`.
    /// Gives `false` when the output queue has no room: the credit waits for the next drive.
    pub(crate) fn credit(
        &mut self,
        connection: &mut Connection,
        outbound: &mut Outbound,
        id: u32,
    ) -> Result<bool, Error> {
        let credit = self.take_credit();
        self.give(connection, outbound, id, credit)
    }

    /// Ends stream `id`: the credit of each byte that the application did not read goes back, and
    /// its held slot closes. Gives `false` when the output queue has no room.
    pub(crate) fn retire(
        &mut self,
        connection: &mut Connection,
        outbound: &mut Outbound,
        id: u32,
    ) -> Result<bool, Error> {
        let rest = self.drop_rest();
        if !self.give(connection, outbound, id, rest)? {
            return Ok(false);
        }
        if connection.is_held(id) {
            connection.close(id)?;
        }
        Ok(true)
    }

    /// Gives `credit` back to the peer of stream `id`, or keeps it for the next drive when the
    /// output queue has no room.
    fn give(
        &mut self,
        connection: &mut Connection,
        outbound: &mut Outbound,
        id: u32,
        credit: u32,
    ) -> Result<bool, Error> {
        if credit > 0
            && let Err(error) = connection.release(outbound, id, credit)
        {
            self.untake_credit(credit);
            return queued::<()>(Err(error)).map(|_| false);
        }
        Ok(true)
    }

    /// The bytes that the application read since the last call, whose credit goes back to the
    /// peer.
    fn take_credit(&mut self) -> u32 {
        let consumed = self.consumer.delivered().saturating_add(self.discarded);
        let due = consumed.saturating_sub(self.credited);
        let due = u32::try_from(due).unwrap_or(u32::MAX);
        self.credited += u64::from(due);
        due
    }

    /// Gives back the credit `bytes` that the peer did not get, for the next call.
    fn untake_credit(&mut self, bytes: u32) {
        self.credited = self.credited.saturating_sub(u64::from(bytes));
    }

    /// Drops the bytes that wait, because the stream ends, and gives the credit of each byte that
    /// the peer did not get back.
    fn drop_rest(&mut self) -> u32 {
        self.views = Default::default();
        self.count = 0;
        self.spill = None;
        self.consumer = Consumer::new();
        let due = self.received.saturating_sub(self.credited);
        self.credited = self.received;
        u32::try_from(due).unwrap_or(u32::MAX)
    }
}

fn overload() -> Error {
    Error::new(Kind::Overload, "the budget refused the copy of a part of a body")
}
