//! The TLS stream on the transport of a binding, for a protocol other than HTTP over TLS: the
//! calls of [`tls::Stream`], each of which awaits the progress that it needs.

use std::io;

use super::{Transport, release};
use crate::body::{Part, Read};
use crate::buffer::{BufferMut, Lease, WriteLoan};
use crate::drive::{Error, Kind, queued};
use crate::host::shared::BodyStep;
use crate::host::{Io as _, Pools};
use crate::tls::{self, Closure, ExportError, Negotiated};

/// The refusal of a call after the stream ended.
const ENDED: Error = Error::new(Kind::Misuse, "the stream ended");

/// The end of a close whose connection reset before the peer took each byte and `close_notify`.
const CUT: Error = Error::new(
    Kind::Partial,
    "the connection reset before the peer took each byte and `close_notify`",
);

/// One TLS stream on the transport of a binding: an encrypted, authenticated byte stream.
///
/// It has the calls of [`tls::Stream`], with its rules. Each call awaits its own progress. A
/// future that you drop changes nothing: the next call goes on from the state of the stream. A
/// stream that drops before its close resets the connection.
#[derive(Debug)]
pub struct Stream<B: Transport<Connection = tls::Stream>> {
    transport: B,
}

impl<B: Transport<Connection = tls::Stream>> Stream<B> {
    /// Binds `stream`, a TLS stream of the core on the clock of the binding, to `tcp`, a
    /// connected TCP stream. `pools` give the regions that the stream decrypts its records in, and
    /// seals its records into. Refuses with the error of the stream, as [`Transport::new`] does.
    pub fn new(stream: tls::Stream, tcp: B::Stream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            transport: B::new(stream, tcp, pools)?,
        })
    }

    /// Waits until the handshake completed, and gives what it negotiated. Refuses as
    /// [`tls::Stream::drive`] does, for example with [`Kind::Trust`] or with [`Kind::Deadline`]
    /// at the deadline of the handshake.
    pub async fn handshake(&mut self) -> Result<Negotiated<'_>, Error> {
        let completed = super::until(&mut self.transport, |stream, now| {
            stream.drive(now)?;
            Ok(stream.negotiated().map(|_| ()))
        });
        completed.await?.ok_or(ENDED)?;
        self.transport.connection().negotiated().ok_or(ENDED)
    }

    /// Copies the next received bytes into the free capacity of `region`, or gives the outcome of
    /// the stream after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read<'_>, Error> {
        let step = super::until(&mut self.transport, |stream, now| {
            Ok(BodyStep::of(&stream.read_into(now, region)?))
        });
        match step.await?.ok_or(ENDED)? {
            BodyStep::Bytes(count) => Ok(Read::Bytes(count)),
            BodyStep::Full => Ok(Read::Full),
            // The outcome stays in the stream, so the read gives it again.
            BodyStep::Done => self.transport.connection_mut().read_into(B::now(), region),
        }
    }

    /// Gives the next received bytes as a view of their received region, with no copy, or the
    /// end of the stream with its outcome.
    pub async fn next(&mut self) -> Result<Part, Error> {
        let part = super::until(&mut self.transport, tls::Stream::next);
        part.await?.ok_or(ENDED)
    }

    /// Queues `data` as the next bytes of the stream, with no copy. It waits while the queue is
    /// full.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let written = super::until(&mut self.transport, |stream, now| queued(stream.write(data, now)));
        written.await?.ok_or(ENDED)
    }

    /// Ends the bytes of this end, and keeps the reads, as [`tls::Stream::finish`] does. It sends
    /// `close_notify` after the bytes that the stream took, so the peer reads a clean end. This
    /// end still reads, for example the reply to a request. It waits until the transport took
    /// each byte before the `close_notify`. A write after it refuses with [`Kind::Misuse`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        let finished = super::until(&mut self.transport, |stream, now| {
            stream.finish(now)?;
            Ok(stream.outstanding().is_empty().then_some(()))
        });
        finished.await?.ok_or(ENDED)
    }

    /// The bytes that [`write`](Self::write) took.
    pub fn written(&self) -> u64 {
        self.transport.connection().written()
    }

    /// The bytes of the stream whose records the transport accepted, exact to whole records.
    pub fn sent(&self) -> u64 {
        self.transport.connection().sent()
    }

    /// How the input of the peer ended, or `None` before its end.
    pub fn closure(&self) -> Option<Closure> {
        self.transport.connection().closure()
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the stream, as [`tls::Stream::export`] does.
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        self.transport.connection().export(label, context, output)
    }

    /// Ends the stream: it sends `close_notify` after the bytes that it took. It waits until the
    /// transport accepted each output, `close_notify` too, and then closes the transport. Gives
    /// the end of the stream, and [`Kind::Partial`] when the connection reset before the
    /// transport took each output.
    pub async fn close(mut self) -> Result<(), Error> {
        self.transport.connection_mut().close(B::now())?;
        let end = release(&mut self.transport).await?;
        let unsent = self.transport.close().await;
        end?;
        // A reset releases the stream with the output that could not go.
        unsent.is_empty().then_some(()).ok_or(CUT)
    }
}
