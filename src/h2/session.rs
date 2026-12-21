//! The HTTP/2 engine of the client and server vocabulary: a [`Connection`] that the host drives,
//! whose header sections come up as checked heads, and the bounded queue of the body bytes of one
//! stream.

use rstypes::buffer::{Buffer as _, Lease, Pool};
use rstypes::capacity::Budget;
use rstypes::time::Instant;

use super::connection::{Connection, Event, Message};
use super::frame::ErrorCode;
use super::message::{self, Refusal};
use super::stream::Prefix;
use super::{Limits, Role};
use crate::body::{Inflow, Outcome, Trailers};
use crate::drive::{Error, Inbound, Kind, Outbound, Turn, TurnLimits, queued};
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
        let (event, turn) = self.connection.drive(inbound, outbound, now);
        (event.and_then(|event| Self::step(event, self.connection.role())), turn)
    }

    /// Places each event of the turn in its server exchange, in wire order.
    pub(crate) fn drive_server(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
        mut queue: impl FnMut(Step, &Budget),
    ) -> Turn {
        self.connection
            .drive_with(inbound, outbound, now, |event| {
                if let Some(step) = Self::step(event, Role::Server) {
                    queue(step, &self.budget);
                }
                None::<()>
            })
            .1
    }

    fn step(event: Event, role: Role) -> Option<Step> {
        match event {
            Event::Headers {
                stream,
                end_stream,
                message,
            } => Some(match message {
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
                Err(refusal) if role == Role::Server => Step::Request {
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
            Event::Trailers { stream, trailers } => Some(Step::Trailers { stream, trailers }),
            Event::Data {
                stream,
                data,
                end_stream,
            } => Some(Step::Data {
                stream,
                data,
                end_stream,
            }),
            Event::Reset { stream, code } | Event::StreamError { stream, code } => Some(Step::Reset { stream, code }),
            Event::Sent { stream } => Some(Step::Sent { stream }),
            Event::GoAway { last_stream, .. } => Some(Step::GoAway { last_stream }),
            Event::Settings(_) | Event::PingAck(_) => None,
        }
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
    /// The chunk that waits ends the stream: the body ended at its declared length.
    pub(crate) last: bool,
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
            last: false,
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

    /// Queues `prefix` and `data` as the next chunk of stream `id`, with no copy, and with the end
    /// of the stream when `last`. A chunk with bytes waits in its stream, so a full output queue
    /// cannot refuse it.
    pub(crate) fn write(
        &mut self,
        (connection, outbound): (&mut Connection, &mut Outbound),
        id: u32,
        (prefix, data): (Prefix, &Lease),
        last: bool,
    ) -> Result<(), Error> {
        connection.prefixed(outbound, id, prefix, data.clone(), last)?;
        self.written += (prefix.bytes().len() + data.initialized()) as u64;
        (self.chunk, self.last) = (true, last);
        Ok(())
    }

    /// The chunk that waited is in the output queue, with the end of the stream when it was the
    /// last.
    pub(crate) fn sent(&mut self) {
        self.chunk = false;
        self.ended |= self.last;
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
        let total = self.received().saturating_add(data.initialized() as u64);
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
        if declared.is_some_and(|declared| declared != self.received()) {
            return Err(Refusal::Malformed);
        }
        self.end(Outcome::Complete(Some(trailers)));
        Ok(())
    }

    /// Gives the credit of the bytes that the application read back to the peer of stream `id`.
    /// Gives `false` when the output queue has no room: the credit waits for the next drive.
    pub(crate) fn credit(
        &mut self,
        connection: &mut Connection,
        outbound: &mut Outbound,
        id: u32,
    ) -> Result<bool, Error> {
        // A stream window of HTTP/2 is at most 2^31 - 1 bytes.
        let credit = u32::try_from(self.take_credit(u64::from(u32::MAX))).unwrap_or(u32::MAX);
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
        let rest = u32::try_from(self.drop_rest()).unwrap_or(u32::MAX);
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
            self.untake_credit(u64::from(credit));
            return queued::<()>(Err(error)).map(|_| false);
        }
        Ok(true)
    }
}
