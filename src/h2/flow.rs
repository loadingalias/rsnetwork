//! The bodies of one stream, which the HTTP/2 client and server share: how much of the body that one end sends
//! went, and the rules and the credit of the body that it receives.

use rstypes::buffer::{Buffer as _, Lease};
use rstypes::capacity::Budget;

use super::connection::{Connection, LONG};
use super::message::{self, Refusal};
use super::stream::Prefix;
use crate::body::{Inflow, Outcome, Trailers};
use crate::drive::{Error, Outbound, queued};
use crate::value::Field;

/// The body that one end sends on a stream: its declared length, the bytes that went, and its end.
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

/// Gives `None` when the header section of `result` waits for room, as [`queued`] does. A long
/// section that the budget cannot pay for does not wait.
pub(crate) fn section<T>(result: Result<T, Error>) -> Result<Option<T>, Error> {
    match result {
        Err(LONG) => Err(LONG),
        result => queued(result),
    }
}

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
    pub(crate) fn write<X: Default>(
        &mut self,
        (connection, outbound): (&mut Connection<X>, &mut Outbound),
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
    pub(crate) fn end<X: Default>(
        &mut self,
        (connection, outbound): (&mut Connection<X>, &mut Outbound),
        id: u32,
    ) -> Result<bool, Error> {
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

    /// Ends the body of stream `id` with `trailers`, in a HEADERS frame. Gives `false` while the
    /// output queue has no room.
    pub(crate) fn trailers<X: Default>(
        &mut self,
        (connection, outbound): (&mut Connection<X>, &mut Outbound),
        id: u32,
        trailers: &[Field<'_>],
    ) -> Result<bool, Error> {
        if section(connection.headers(outbound, id, message::lines(trailers), true))?.is_none() {
            return Ok(false);
        }
        (self.finished, self.ended) = (true, true);
        Ok(true)
    }
}

impl Inflow {
    /// Takes `data`, the next bytes of a body of `declared` bytes and at most `limit` bytes, and
    /// the end of the body when `end_stream`. Discards a part that breaks a length. Refuses a body that is not of
    /// its declared length, that is longer than `limit`, or that the budget cannot pay for: reset the stream.
    pub(crate) fn receive(
        &mut self,
        data: Lease,
        end_stream: bool,
        declared: Option<u64>,
        limit: u64,
        budget: &Budget,
    ) -> Result<(), Refusal> {
        let total = self.received().saturating_add(data.initialized() as u64);
        if declared.is_some_and(|declared| total > declared) {
            self.discard(data);
            return Err(Refusal::Malformed);
        }
        if total > limit {
            self.discard(data);
            return Err(Refusal::TooLarge);
        }
        self.data(data, budget).map_err(|_| Refusal::Capacity)?;
        if end_stream {
            if declared.is_some_and(|declared| declared != total) {
                return Err(Refusal::Malformed);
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

    /// Gives the credit of the bytes that the application read back to the peer of stream `id`, and of each byte when
    /// the stream is `done`. Gives `false` when the output queue has no room: the credit waits for the next drive.
    pub(crate) fn credit<X: Default>(
        &mut self,
        (connection, outbound): (&mut Connection<X>, &mut Outbound),
        id: u32,
        done: bool,
    ) -> Result<bool, Error> {
        let credit = if done {
            self.drop_rest()
        } else {
            self.take_credit(u64::MAX)
        };
        // A stream window of HTTP/2 is at most 2^31 - 1 bytes.
        let bytes = u32::try_from(credit).unwrap_or(u32::MAX);
        if bytes > 0
            && let Err(error) = connection.release(outbound, id, bytes)
        {
            self.untake_credit(credit);
            return queued::<()>(Err(error)).map(|_| false);
        }
        Ok(true)
    }
}
