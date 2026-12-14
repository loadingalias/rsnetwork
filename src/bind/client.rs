//! The clients on the transport of a binding: the calls of [`client::Http1`] and
//! [`client::Http2`], each of which awaits the progress that it needs. With the `tls` feature,
//! [`Http`] binds a `client::Http` and gives the client of the version that the server selected.

use core::fmt;
use core::future::poll_fn;
use core::mem::DropGuard;
use core::pin::pin;
use core::task::Poll;
use std::io;

use super::{Handle, Share, Transport, release};
use crate::body::{Collect, Outcome, Part, Read};
use crate::buffer::{BufferMut, Lease, WriteLoan};
use crate::client::{self, Informational, Request, ResponseDeadline};
use crate::drive::{Error, Kind, queued};
use crate::host::shared::{BodyStep, Streams, Waits};
use crate::host::{Io, Pools};
use crate::message::{ResponseHead, Stream};
use crate::priority::Priority;
#[cfg(feature = "tls")]
use crate::tls::{ExportError, Negotiated};
use crate::value::Field;

/// The refusal of a call after the connection ended.
const ENDED: Error = Error::new(Kind::Misuse, "the connection ended: make a new client");

/// A connection of the core that carries a client of one version: the client itself, or a
/// `client::Http` after the server selected that version. The calls of this module take either.
pub trait Carry<C>: Io<End = Result<(), Error>> {
    /// The client.
    fn carried(&mut self) -> &mut C;
    /// The client, for a look at its state.
    fn carried_ref(&self) -> &C;
}

impl<C: Io<End = Result<(), Error>>> Carry<C> for C {
    fn carried(&mut self) -> &mut C {
        self
    }

    fn carried_ref(&self) -> &C {
        self
    }
}

/// A [`Http`] gives an [`Http1`] or an [`Http2`] only on the connection of that version.
#[cfg(feature = "tls")]
const SELECTED: &str = "the selection gives the client of the version of the connection";

#[cfg(feature = "tls")]
impl Carry<client::Http1> for client::Http {
    fn carried(&mut self) -> &mut client::Http1 {
        self.http1_mut().expect(SELECTED)
    }

    fn carried_ref(&self) -> &client::Http1 {
        self.http1().expect(SELECTED)
    }
}

#[cfg(feature = "tls")]
impl Carry<client::Http2> for client::Http {
    fn carried(&mut self) -> &mut client::Http2 {
        self.http2_mut().expect(SELECTED)
    }

    fn carried_ref(&self) -> &client::Http2 {
        self.http2().expect(SELECTED)
    }
}

/// One client connection over TLS on the transport of a binding, before the server selected its
/// version with ALPN. [`select`](Self::select) awaits the handshake, and gives the [`Http1`] or
/// the [`Http2`] of that version, on the same transport.
#[cfg(feature = "tls")]
#[derive(Debug)]
pub struct Http<B: Share<Connection = client::Http>> {
    transport: B,
}

/// The client of the version that the server selected.
#[cfg(feature = "tls")]
#[derive(Debug)]
pub enum Selected<B: Share<Connection = client::Http>> {
    /// HTTP/1.1.
    Http1(Http1<B>),
    /// HTTP/2.
    Http2(Http2<B>),
}

#[cfg(feature = "tls")]
impl<B: Share<Connection = client::Http>> Http<B> {
    /// Binds `client`, a client of the core on the clock of the binding, to `stream`, as
    /// [`Http1::new`] does.
    pub fn new(client: client::Http, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            transport: B::new(client, stream, pools)?,
        })
    }

    /// Awaits the TLS handshake, as [`client::Http::version`] does, and gives the client of the
    /// version that the server selected. A handshake that fails sends its alert, and then closes
    /// the transport.
    pub async fn select(mut self) -> Result<Selected<B>, Error> {
        match super::until(&mut self.transport, client::Http::version).await {
            Ok(Some(crate::message::Version::Http2)) => Ok(Selected::Http2(Http2 {
                handle: Handle::from_transport(self.transport),
            })),
            Ok(Some(_)) => Ok(Selected::Http1(Http1 {
                transport: self.transport,
            })),
            Ok(None) | Err(_) => {
                let end = release(&mut self.transport).await.and_then(|end| end);
                let _unsent = self.transport.close().await;
                Err(end.err().unwrap_or(ENDED))
            }
        }
    }
}

/// One HTTP/1.1 client connection on the transport of a binding.
///
/// It has the calls of [`client::Http1`], with its rules. One deadline covers the TLS handshake,
/// the response head, and each byte of the body. An unread body drains before the next request,
/// or the connection closes. Each call awaits its own progress, so a body read moves its
/// own bytes. A future that you drop changes nothing: the next call goes on from the state of the
/// connection. A client that drops before its close resets the connection.
#[derive(Debug)]
pub struct Http1<B: Transport<Connection: Carry<client::Http1>>> {
    transport: B,
}

impl<B: Transport<Connection = client::Http1>> Http1<B> {
    /// Binds `client`, a client of the core on the clock of the binding, to `stream`, a TCP
    /// stream connected to the server. `pools` give the receive regions, and the regions that TLS
    /// seals its records into. Refuses with the error of the stream, as [`Transport::new`] does.
    pub fn new(client: client::Http1, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            transport: B::new(client, stream, pools)?,
        })
    }
}

impl<B: Transport<Connection: Carry<client::Http1>>> Http1<B> {
    /// Sends `request`, with `deadline` for the whole exchange, as [`client::Http1::send`] does.
    /// It waits while the body before drains and while the transport holds the last request
    /// head. Send a body with [`write`](Self::write), and end it with [`finish`](Self::finish).
    pub async fn send(&mut self, request: &Request<'_>, deadline: impl Into<ResponseDeadline>) -> Result<(), Error> {
        let deadline = deadline.into();
        let sent = super::until(&mut self.transport, |client, now| {
            Ok(client.carried().send(request, deadline, now)?.then_some(()))
        });
        sent.await?.ok_or(ENDED)
    }

    /// Queues `data` as the next bytes of the request body, with no copy. It waits while the
    /// output queue is full.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let written = super::until(&mut self.transport, |client, now| {
            queued(client.carried().write(data, now))
        });
        written.await?.ok_or(ENDED)
    }

    /// Ends the request body. It waits while the output queue is full.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let finished = super::until(&mut self.transport, |client, now| queued(client.carried().finish(now)));
        finished.await?.ok_or(ENDED)
    }

    /// Ends the chunked request body with `trailers`, as [`finish`](Self::finish) does. Refuses
    /// as [`client::Http1::finish_with_trailers`] does.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        let finished = super::until(&mut self.transport, |client, now| {
            Ok(client.carried().finish_with_trailers(trailers, now)?.then_some(()))
        });
        finished.await?.ok_or(ENDED)
    }

    /// Gives the next informational (1xx) head of the request in flight when it arrives, for
    /// example a `103 Early Hints`, as [`client::Http1::informational`] does. Gives `None` after
    /// the final head and each informational head before it.
    pub async fn informational(&mut self) -> Result<Option<Informational>, Error> {
        let next = super::until(&mut self.transport, |client, now| {
            let client = client.carried();
            Ok(match client.informational(now)? {
                Some(next) => Some(Some(next)),
                None => client.response(now)?.map(|_| None),
            })
        });
        next.await?.ok_or(ENDED)
    }

    /// Gives the response head of the request in flight, when it arrives. Refuses as
    /// [`client::Http1::response`] does, for example with [`Kind::Deadline`] at the deadline.
    pub async fn response(&mut self) -> Result<ResponseHead, Error> {
        let response = super::until(&mut self.transport, |client, now| client.carried().response(now));
        response.await?.ok_or(ENDED)
    }

    /// Gives the next part of the response body as a view of its received region, with no copy,
    /// or its end with its outcome. Only `Outcome::Complete` makes the body complete.
    pub async fn next(&mut self) -> Result<Part, Error> {
        let part = super::until(&mut self.transport, |client, now| client.carried().next(now));
        part.await?.ok_or(ENDED)
    }

    /// Copies the next bytes of the response body into the free capacity of `region`, or gives
    /// its outcome after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read<'_>, Error> {
        let step = super::until(&mut self.transport, |client, now| {
            Ok(BodyStep::of(&client.carried().read_into(now, region)?))
        });
        match step.await?.ok_or(ENDED)? {
            BodyStep::Bytes(count) => Ok(Read::Bytes(count)),
            BodyStep::Full => Ok(Read::Full),
            // The outcome stays in the client, so the read gives it again.
            BodyStep::Done => self.transport.connection_mut().carried().read_into(B::now(), region),
        }
    }

    /// Collects the response body into `region`, whose free capacity bounds it. It waits until
    /// the body ends or no longer fits, so it never gives [`Collect::More`]. Only
    /// [`Collect::Complete`] holds a complete body.
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        let collected = super::until(&mut self.transport, |client, now| {
            Ok(client.carried().collect(now, region)?.ended())
        });
        collected.await?.ok_or(ENDED)
    }

    /// The bytes of the response body that the client gave so far. After a deadline, this is the
    /// part that arrived.
    pub fn delivered(&self) -> u64 {
        self.transport.connection().carried_ref().delivered()
    }

    /// Leaves the rest of the response body unread, as [`client::Http1::cancel`] does: it drains
    /// before the next request, or the connection closes.
    pub fn cancel(&mut self) {
        self.transport.connection_mut().carried().cancel();
    }

    /// What the TLS handshake negotiated, or `None` before it completed and over TCP.
    #[cfg(feature = "tls")]
    pub fn negotiated(&mut self) -> Option<Negotiated<'_>> {
        self.transport.connection_mut().carried().negotiated()
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the connection, as [`client::Http1::export`] does.
    #[cfg(feature = "tls")]
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        self.transport.connection().carried_ref().export(label, context, output)
    }

    /// Ends the connection: the exchange in flight ends with it, and over TLS the client sends
    /// `close_notify`. It waits until the transport accepted each output that can go, and then
    /// closes the transport. Output that cannot go makes the close reset the connection. Gives the
    /// end of the connection, for example [`Kind::Deadline`] after an exchange that expired.
    pub async fn close(mut self) -> Result<(), Error> {
        self.transport.connection_mut().carried().close(B::now())?;
        let end = release(&mut self.transport).await?;
        // Output that did not go, for example after a deadline, makes the close reset the
        // connection, and the end of the connection says why.
        let _unsent = self.transport.close().await;
        end
    }
}

/// The checks of the automatic client (`bind::auto`) on a connection that waits in its pool.
#[cfg(all(
    feature = "tls",
    feature = "udp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
impl<B: Transport<Connection: Carry<client::Http1>>> Http1<B> {
    /// Whether the connection takes a request now: two turns with no wait read what the peer
    /// sent, so a connection that the peer closed while it waited ends.
    pub(crate) fn alive(&mut self) -> bool {
        let mut state = B::Call::default();
        let mut look = |connection: &mut B::Connection, now| connection.advance(now).map(|()| None::<()>);
        (0..2).all(|_| self.transport.turn(&mut look, &mut state, super::Hold::Never).is_ok()) && !self.ended()
    }

    /// Whether the connection ended.
    pub(crate) fn ended(&self) -> bool {
        matches!(self.transport.connection().wait(), crate::host::Wait::Ended(_))
    }
}

#[cfg(all(
    feature = "tls",
    feature = "udp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
impl<B: Share<Connection: Carry<client::Http2> + Streams>> Http2<B> {
    /// Whether the connection takes a request now: two turns with no wait read what the peer
    /// sent, for example a GOAWAY.
    pub(crate) fn alive(&self) -> bool {
        let mut look = |connection: &mut B::Connection, now| connection.advance(now).map(|()| None::<()>);
        self.handle.with_transport(|transport| {
            let mut state = B::Call::default();
            (0..2).all(|_| transport.turn(&mut look, &mut state, super::Hold::Never).is_ok())
                && transport.connection_mut().carried().takes()
        })
    }

    /// Whether the connection takes no new request.
    pub(crate) fn ended(&self) -> bool {
        self.handle.look(|client| !client.carried().takes())
    }
}

/// One HTTP/2 client connection on the transport of a binding, which many tasks share.
///
/// It has the calls of [`client::Http2`], with its rules. A clone is one more handle of the same
/// connection. [`send`](Self::send) gives an [`Exchange`], the handle of one stream, which can go
/// to a task of its own. The handle that awaits drives the connection for each stream, under a
/// short lock. It wakes only the handles whose streams changed: no task, no channel, and no copy.
/// Thus a stalled body holds back only its own stream.
///
/// Only an awaited call drives the connection. While no exchange awaits, await
/// [`drive`](Self::drive), so the client answers the control frames of the server. A connection
/// whose last handle drops before its close resets.
pub struct Http2<B: Share<Connection: Carry<client::Http2> + Streams>> {
    handle: Handle<B>,
}

impl<B: Share<Connection: Carry<client::Http2> + Streams>> Clone for Http2<B> {
    fn clone(&self) -> Self {
        Self {
            handle: self.handle.clone(),
        }
    }
}

impl<B: Share<Connection: Carry<client::Http2> + Streams>> fmt::Debug for Http2<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http2").finish_non_exhaustive()
    }
}

impl<B: Share<Connection = client::Http2>> Http2<B> {
    /// Binds `client`, a client of the core on the clock of the binding, to `stream`, a TCP
    /// stream connected to the server. `pools` give the receive regions, and the regions that TLS
    /// seals its records into. Refuses with the error of the stream, as [`Transport::new`] does.
    pub fn new(client: client::Http2, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            handle: Handle::new(client, stream, pools)?,
        })
    }
}

impl<B: Share<Connection: Carry<client::Http2> + Streams>> Http2<B> {
    /// Sends `request` on a new stream, with `deadline` for its exchange, as
    /// [`client::Http2::send`] does, and gives the handle of the stream. It waits while each
    /// stream is in use, in the order of the calls that wait, until the deadline. Send a body
    /// with [`Exchange::write`], and end it with [`Exchange::finish`].
    pub async fn send(
        &self,
        request: &Request<'_>,
        deadline: impl Into<ResponseDeadline>,
    ) -> Result<Exchange<B>, Error> {
        let deadline = deadline.into();
        let lifetime = deadline.lifetime();
        if lifetime.instant().domain() != B::now().domain() {
            return Err(Error::new(
                Kind::Misuse,
                "the deadline is not on the clock of the client",
            ));
        }
        // A call that holds the stream of its request until the transport took the head, and ends
        // before that, at the deadline or at its drop, leaves the stream.
        let mut opened = DropGuard::new(None, |opened| {
            if let Some(stream) = opened {
                self.handle.change(|client| client.carried().cancel(stream));
            }
        });
        let sent = {
            let mut sent = pin!(self.handle.until(Waits::Place(None), |client, now| {
                let stream = client.carried().send(request, deadline, now)?;
                *opened = opened.or(stream);
                Ok(stream)
            }));
            let mut timer = pin!(B::Timer::default());
            poll_fn(|cx| {
                if let Poll::Ready(sent) = sent.as_mut().poll(cx) {
                    return Poll::Ready(sent);
                }
                match B::expired(cx, lifetime, timer.as_mut()) {
                    Ok(false) => Poll::Pending,
                    Ok(true) => Poll::Ready(Err(Error::new(
                        Kind::Deadline,
                        "the deadline came before the request went out",
                    ))),
                    Err(error) => Poll::Ready(Err(error)),
                }
            })
            .await
        };
        let stream = sent?.ok_or(ENDED)?;
        *opened = None;
        Ok(Exchange {
            handle: self.handle.clone(),
            stream,
            end: None,
        })
    }

    /// Drives the connection until it ends: it answers the control frames of the server, such as
    /// SETTINGS and PING, and reads a GOAWAY. Await it while no exchange awaits, for example
    /// beside the other work of the task. Refuses with the error that ended the client.
    pub async fn drive(&self) -> Result<(), Error> {
        let driven = self.handle.until(Waits::Connection, |client, now| {
            client.carried().drive(now).map(|()| None::<()>)
        });
        driven.await.map(drop)
    }

    /// Gives `read` what the TLS handshake negotiated, or `None` before it completed and over
    /// TCP, and gives what `read` gives. `read` runs under the lock of the connection, so it must
    /// not call the connection or one of its exchanges.
    #[cfg(feature = "tls")]
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        self.handle.look(|client| read(client.carried().negotiated()))
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the connection, as [`client::Http2::export`] does.
    #[cfg(feature = "tls")]
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        self.handle
            .look(|client| client.carried_ref().export(label, context, output))
    }

    /// Ends the connection: each exchange in flight ends with it, the client sends GOAWAY, and
    /// over TLS `close_notify`. It waits until the transport accepted each output, and then closes
    /// the transport. Gives the end of the connection.
    pub async fn close(self) -> Result<(), Error> {
        self.handle.change(|client| client.carried().close(B::now()))?;
        let released = self.handle.until(Waits::Connection, |client, _| Ok(client.release()));
        let end = released.await?.ok_or(ENDED)?;
        self.handle.close().await;
        end
    }
}

/// One exchange of an [`Http2`] connection: a request and its response on one stream.
///
/// It has the calls of [`client::Http2`] for its stream. Each call awaits its own progress, and a
/// future that you drop changes nothing. An exchange that drops leaves its stream, as
/// [`client::Http2::cancel`] says. When its exchange did not end, the stream resets with
/// `CANCEL`, and the connection goes on.
pub struct Exchange<B: Share<Connection: Carry<client::Http2> + Streams>> {
    handle: Handle<B>,
    stream: Stream,
    /// The outcome of the response body, after the read that gave it.
    end: Option<Outcome>,
}

impl<B: Share<Connection: Carry<client::Http2> + Streams>> fmt::Debug for Exchange<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

impl<B: Share<Connection: Carry<client::Http2> + Streams>> Exchange<B> {
    /// Queues `data` as the next bytes of the request body, with no copy. It waits while the chunk
    /// before waits for the output.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let stream = self.stream;
        let written = self.handle.until(Waits::Stream(stream), |client, now| {
            queued(client.carried().write(stream, data, now))
        });
        written.await?.ok_or(ENDED)
    }

    /// Ends the request body.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        let finished = self.handle.until(Waits::Stream(stream), |client, now| {
            queued(client.carried().finish(stream, now))
        });
        finished.await?.ok_or(ENDED)
    }

    /// Ends the request body with `trailers`, as [`finish`](Self::finish) does. Refuses as
    /// [`client::Http2::finish_with_trailers`] does.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        let stream = self.stream;
        let finished = self.handle.until(Waits::Place(Some(stream)), |client, now| {
            Ok(client
                .carried()
                .finish_with_trailers(stream, trailers, now)?
                .then_some(()))
        });
        finished.await?.ok_or(ENDED)
    }

    /// Gives the next informational (1xx) head when it arrives, as
    /// [`client::Http2::informational`] does. Gives `None` after the final head and each
    /// informational head before it.
    pub async fn informational(&mut self) -> Result<Option<Informational>, Error> {
        let stream = self.stream;
        let next = self.handle.until(Waits::Stream(stream), |client, now| {
            let client = client.carried();
            Ok(match client.informational(stream, now)? {
                Some(next) => Some(Some(next)),
                None => client.response(stream, now)?.map(|_| None),
            })
        });
        next.await?.ok_or(ENDED)
    }

    /// Gives the response head when it arrives. Refuses as [`client::Http2::response`] does, for
    /// example with [`Kind::Deadline`] at the deadline.
    pub async fn response(&mut self) -> Result<ResponseHead, Error> {
        let stream = self.stream;
        let response = self.handle.until(Waits::Stream(stream), |client, now| {
            client.carried().response(stream, now)
        });
        response.await?.ok_or(ENDED)
    }

    /// Gives the next part of the response body as a view of its received region, with no copy,
    /// or its end with its outcome. Only `Outcome::Complete` makes the body complete.
    pub async fn next(&mut self) -> Result<Part, Error> {
        let stream = self.stream;
        let part = self
            .handle
            .until(Waits::Stream(stream), |client, now| client.carried().next(stream, now));
        part.await?.ok_or(ENDED)
    }

    /// Copies the next bytes of the response body into the free capacity of `region`, or gives
    /// its outcome after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read<'_>, Error> {
        let (stream, end) = (self.stream, &mut self.end);
        let step = self.handle.until(Waits::Stream(stream), |client, now| {
            let read = client.carried().read_into(stream, now, region)?;
            if let Read::Done(outcome) = read {
                *end = Some(outcome.clone());
            }
            Ok(BodyStep::of(&read))
        });
        Ok(match step.await?.ok_or(ENDED)? {
            BodyStep::Bytes(count) => Read::Bytes(count),
            BodyStep::Full => Read::Full,
            BodyStep::Done => Read::Done(self.end.as_ref().expect("the read that ended kept the outcome")),
        })
    }

    /// Collects the response body into `region`, whose free capacity bounds it. It waits until
    /// the body ends or no longer fits, so it never gives [`Collect::More`]. Only
    /// [`Collect::Complete`] holds a complete body.
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        let stream = self.stream;
        let collected = self.handle.until(Waits::Stream(stream), |client, now| {
            Ok(client.carried().collect(stream, now, region)?.ended())
        });
        collected.await?.ok_or(ENDED)
    }

    /// The bytes of the response body that the exchange gave so far. After a deadline, this is
    /// the part that arrived.
    pub fn delivered(&self) -> u64 {
        self.handle.look(|client| client.carried().delivered(self.stream))
    }

    /// Asks the server to send the response with `priority`, as [`client::Http2::prioritize`]
    /// does. It waits while the output has no room.
    pub async fn prioritize(&mut self, priority: Priority) -> Result<(), Error> {
        let stream = self.stream;
        let sent = self.handle.until(Waits::Place(Some(stream)), |client, now| {
            Ok(client.carried().prioritize(stream, priority, now)?.then_some(()))
        });
        sent.await?.ok_or(ENDED)
    }
}

impl<B: Share<Connection: Carry<client::Http2> + Streams>> Drop for Exchange<B> {
    fn drop(&mut self) {
        let stream = self.stream;
        self.handle.change(|client| client.carried().cancel(stream));
    }
}
