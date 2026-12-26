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
use crate::host::shared::{BodyStep, Registration, Streams, Waits};
use crate::host::{Io, Pools};
use crate::message::{ResponseHead, Stream};
use crate::priority::Priority;
use crate::time::{Deadline, Instant};
#[cfg(feature = "tls")]
use crate::tls::{ExportError, Negotiated};
use crate::value::Field;

/// The refusal of a call after the connection ended.
pub(super) const ENDED: Error = Error::new(Kind::Misuse, "the connection ended: make a new client");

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
pub struct Http<B: Spawn<Connection = client::Http>> {
    transport: Box<B>,
}

/// The client of the version that the server selected.
#[cfg(feature = "tls")]
#[derive(Debug)]
pub enum Selected<B: Spawn<Connection = client::Http>> {
    /// HTTP/1.1.
    Http1(Http1<B>),
    /// HTTP/2.
    Http2(Http2<B>),
}

#[cfg(feature = "tls")]
impl<B: Spawn<Connection = client::Http>> Http<B> {
    /// Binds `client`, a client of the core on the clock of the binding, to `stream`, as
    /// [`Http1::new`] does.
    pub fn new(client: client::Http, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            transport: Box::new(B::new(client, stream, pools)?),
        })
    }

    /// Awaits the TLS handshake, as [`client::Http::version`] does, and gives the client of the
    /// version that the server selected. A handshake that fails sends its alert, and then closes
    /// the transport. If the server selects HTTP/2, the client starts its driver on the
    /// current runtime. A failed start returns the error of [`Spawn::spawn`].
    pub async fn select(mut self) -> Result<Selected<B>, Error> {
        match super::until(&mut *self.transport, client::Http::version).await {
            Ok(Some(crate::message::Version::Http2)) => Http2::start(*self.transport).map(Selected::Http2),
            Ok(Some(_)) => Ok(Selected::Http1(Http1 {
                transport: self.transport,
            })),
            Ok(None) | Err(_) => {
                let end = release(&mut *self.transport).await.and_then(|end| end);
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
    pub(super) transport: Box<B>,
}

impl<B: Transport<Connection = client::Http1>> Http1<B> {
    /// Binds `client`, a client of the core on the clock of the binding, to `stream`, a TCP
    /// stream connected to the server. `pools` give the receive regions, and the regions that TLS
    /// seals its records into. Refuses with the error of the stream, as [`Transport::new`] does.
    pub fn new(client: client::Http1, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            transport: Box::new(B::new(client, stream, pools)?),
        })
    }
}

impl<B: Transport<Connection: Carry<client::Http1>>> Http1<B> {
    /// Sends `request`, with `deadline` for the whole exchange, as [`client::Http1::send`] does.
    /// It waits while the body before drains and while the transport holds the last request
    /// head. Send a body with [`write`](Self::write), and end it with [`finish`](Self::finish).
    pub async fn send(&mut self, request: &Request<'_>, deadline: impl Into<ResponseDeadline>) -> Result<(), Error> {
        let deadline = deadline.into();
        let sent = super::until(&mut *self.transport, |client, now| {
            Ok(client.carried().send(request, deadline, now)?.then_some(()))
        });
        sent.await?.ok_or(ENDED)
    }

    /// Queues `data` as the next bytes of the request body, with no copy. It waits while the
    /// output queue is full.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let written = super::until(&mut *self.transport, |client, now| {
            queued(client.carried().write(data, now))
        });
        written.await?.ok_or(ENDED)
    }

    /// Ends the request body. It waits while the output queue is full.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let finished = super::until(&mut *self.transport, |client, now| queued(client.carried().finish(now)));
        finished.await?.ok_or(ENDED)
    }

    /// Ends the chunked request body with `trailers`, as [`finish`](Self::finish) does. Refuses
    /// as [`client::Http1::finish_with_trailers`] does.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        let finished = super::until(&mut *self.transport, |client, now| {
            Ok(client.carried().finish_with_trailers(trailers, now)?.then_some(()))
        });
        finished.await?.ok_or(ENDED)
    }

    /// Gives the next informational (1xx) head of the request in flight when it arrives, for
    /// example a `103 Early Hints`, as [`client::Http1::informational`] does. Gives `None` after
    /// the final head and each informational head before it.
    pub async fn informational(&mut self) -> Result<Option<Informational>, Error> {
        let next = super::until(&mut *self.transport, |client, now| {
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
        let response = super::until(&mut *self.transport, |client, now| client.carried().response(now));
        response.await?.ok_or(ENDED)
    }

    /// Gives the next part of the response body as a view of its received region, with no copy,
    /// or its end with its outcome. Only `Outcome::Complete` makes the body complete.
    pub async fn next(&mut self) -> Result<Part, Error> {
        let part = super::until(&mut *self.transport, |client, now| client.carried().next(now));
        part.await?.ok_or(ENDED)
    }

    /// Copies the next bytes of the response body into the free capacity of `region`, or gives
    /// its outcome after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read<'_>, Error> {
        let step = super::until(&mut *self.transport, |client, now| {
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
        let collected = super::until(&mut *self.transport, |client, now| {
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
        let end = release(&mut *self.transport).await?;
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
    /// sent, so a connection that the peer closed while it waited ends. Between them, the
    /// transport polls its input with no waker: a transport that completes its receives keeps
    /// that receive, so call this also when the connection goes idle.
    pub(crate) fn alive(&mut self) -> bool {
        let (mut state, mut timer) = (B::Call::default(), pin!(B::Timer::default()));
        let mut look = |connection: &mut B::Connection, now| connection.advance(now).map(|()| None::<()>);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        for _ in 0..2 {
            match self.transport.turn(&mut look, &mut state, super::Hold::Never) {
                Ok(crate::host::shared::Turn::Wait(interest)) => {
                    if self
                        .transport
                        .ready(&mut cx, interest, timer.as_mut(), &mut state)
                        .is_err()
                    {
                        return false;
                    }
                }
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        crate::host::leave_order(self.transport.connection_mut());
        !self.ended()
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
impl<B: Spawn> Http2<B> {
    /// Whether the connection takes no new request.
    pub(crate) fn ended(&self) -> bool {
        self.handle.look(|client| !client.carried().takes())
    }
}

/// The task of a shared HTTP/2 connection on the runtime of the caller.
pub trait Spawn: Share<Connection: Carry<client::Http2> + Streams> {
    /// The handle that cancels the task or waits for its end.
    type Task;

    /// Starts [`Driver::run`] on the runtime of the caller. Refuses when it cannot take a task.
    fn spawn(driver: Driver<Self>) -> Result<Self::Task, Error>;

    /// Requests cancellation when the last handle drops before the close.
    fn cancel(task: &Self::Task);

    /// Waits for the task and gives its result. A cancelled wait must let another handle join.
    fn join(task: &mut Self::Task) -> impl Future<Output = Result<(), Error>>;
}

/// The last handle cancels the task unless a close took it for the join.
pub(super) struct Task<B: Spawn> {
    join: Option<B::Task>,
}

impl<B: Spawn> Drop for Task<B> {
    fn drop(&mut self) {
        if let Some(task) = &self.join {
            B::cancel(task);
        }
    }
}

/// The I/O owner of one shared HTTP/2 connection. Only application handles keep it alive.
pub struct Driver<B: Spawn> {
    state: Option<B::Weak<super::State<B, Task<B>>>>,
    owner: Registration,
}

impl<B: Spawn> fmt::Debug for Driver<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driver").finish_non_exhaustive()
    }
}

impl<B: Spawn> Drop for Driver<B> {
    fn drop(&mut self) {
        // A runtime can stop before the first poll. Start the close even then.
        drop(self.finish(Err(Error::new(Kind::Cancelled, "the HTTP/2 driver stopped"))));
    }
}

impl<B: Spawn> Driver<B> {
    fn finish(&mut self, end: Result<(), Error>) -> Option<impl Future<Output = ()> + use<B>> {
        let handle = Handle::<B, Task<B>>(B::upgrade(&self.state.take()?)?);
        if let Err(error) = end {
            handle.change(|client| client.carried().stopped(error));
        }
        let closed = handle.close();
        handle.leave(&self.owner);
        Some(closed)
    }

    /// Moves bytes until the connection ends and closes the transport before the join returns.
    pub async fn run(mut self) -> Result<(), Error> {
        let mut timer = pin!(B::Timer::default());
        let mut call = Some(B::Call::default());
        let result = poll_fn(|cx| {
            let Some(state) = self.state.as_ref().and_then(B::upgrade) else {
                return Poll::Ready(Err(ENDED));
            };
            Handle::<B, Task<B>>(state).poll(cx, &mut self.owner, &mut call, &mut super::releasing, timer.as_mut())
        })
        .await;
        let end = result.and_then(|value| value.ok_or(ENDED)?);
        if let Some(closed) = self.finish(end) {
            closed.await;
        }
        end
    }
}

/// One shared HTTP/2 client connection. A driver on the caller's runtime moves all bytes,
/// even while the application is idle. Each [`Exchange`] waits only for its stream or for room.
///
/// Clones and exchanges keep the connection alive. Call [`close`](Self::close) on one handle
/// to join the driver. If the last handle drops first, it cancels the driver and resets the socket.
pub struct Http2<B: Spawn> {
    handle: Handle<B, Task<B>>,
}

impl<B: Spawn> Clone for Http2<B> {
    fn clone(&self) -> Self {
        Self {
            handle: self.handle.clone(),
        }
    }
}

impl<B: Spawn> fmt::Debug for Http2<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http2").finish_non_exhaustive()
    }
}

impl<B: Spawn<Connection = client::Http2>> Http2<B> {
    /// Binds `client`, a client of the core on the clock of the binding, to `stream`, a TCP
    /// stream connected to the server. `pools` give the receive regions, and the regions that TLS
    /// seals its records into. Starts the driver on the current runtime. Returns the socket
    /// error or an [`io::Error`] that holds the [`Error`] from [`Spawn::spawn`].
    pub fn new(client: client::Http2, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        Self::start(B::new(client, stream, pools)?).map_err(io::Error::other)
    }
}

impl<B: Spawn> Http2<B> {
    fn start(transport: B) -> Result<Self, Error> {
        let mut state = super::State::new(super::Link {
            socket: transport,
            task: Task::<B> { join: None },
        });
        let owner = state.start();
        let handle = Handle::<B, Task<B>>(B::share(state));
        let task = B::spawn(Driver {
            state: Some(B::downgrade(&handle.0)),
            owner,
        })?;
        B::with(&handle.0, |state| state.transport_mut().task.join = Some(task));
        Ok(Self { handle })
    }

    /// Sends `request` on a new stream, with `deadline` for its exchange, as
    /// [`client::Http2::send`] does, and gives the handle of the stream. It waits while each
    /// stream is in use, in the order of the calls that wait, until the deadline. Send a body
    /// with [`Exchange::write`], and end it with [`Exchange::finish`]. The driver sends the
    /// queued head. A deadline after this call can expire during the TLS handshake.
    pub async fn send(
        &self,
        request: &Request<'_>,
        deadline: impl Into<ResponseDeadline>,
    ) -> Result<Exchange<B>, Error> {
        let deadline = deadline.into();
        let opened = self.open(deadline.lifetime(), |client, now| client.send(request, deadline, now));
        Ok(self.exchange(opened.await?))
    }

    /// Awaits `open` on the client while each stream is in use, in the order of the calls that
    /// wait, until `lifetime`, and gives what it gives.
    pub(super) async fn open<T>(
        &self,
        lifetime: Deadline,
        mut open: impl FnMut(&mut client::Http2, Instant) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        if lifetime.instant().domain() != B::now().domain() {
            return Err(Error::new(
                Kind::Misuse,
                "the deadline is not on the clock of the client",
            ));
        }
        let sent = {
            let mut sent = pin!(
                self.handle
                    .until(Waits::Place(None), |client, now| { open(client.carried(), now) })
            );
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
        sent?.ok_or(ENDED)
    }

    /// The exchange of `stream`, a stream of this connection.
    pub(super) fn exchange(&self, stream: Stream) -> Exchange<B> {
        Exchange {
            handle: self.handle.clone(),
            stream,
            end: None,
        }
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
    /// Joins the driver. If the wait drops, another handle can finish the close. A concurrent
    /// or repeated close gives [`Kind::Misuse`].
    pub async fn close(self) -> Result<(), Error> {
        let task = B::with(&self.handle.0, |state| state.transport_mut().task.join.take())
            .ok_or_else(|| Error::new(Kind::Misuse, "another handle already started the close"))?;
        // A cancelled close returns the join to the other handles. The last one cancels it.
        let mut task = DropGuard::new(task, |task| {
            B::with(&self.handle.0, |state| state.transport_mut().task.join = Some(task));
        });
        let close = self.handle.change(|client| client.carried().close(B::now()));
        if close.is_err() {
            B::cancel(&task);
        }
        let joined = B::join(&mut task).await;
        drop(DropGuard::dismiss(task));
        close.and(joined)
    }
}

/// One exchange of an [`Http2`] connection: a request and its response on one stream.
///
/// It has the calls of [`client::Http2`] for its stream. Each call awaits its own progress, and a
/// future that you drop changes nothing. An exchange that drops leaves its stream, as
/// [`client::Http2::cancel`] says. When its exchange did not end, the stream resets with
/// `CANCEL`, and the connection goes on.
pub struct Exchange<B: Spawn> {
    pub(super) handle: Handle<B, Task<B>>,
    pub(super) stream: Stream,
    /// The outcome of the response body, after the read that gave it.
    end: Option<Outcome>,
}

impl<B: Spawn> fmt::Debug for Exchange<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

impl<B: Spawn> Exchange<B> {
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

    /// Gives `read` what the TLS handshake of the connection negotiated, as
    /// [`Http2::negotiated`] does.
    #[cfg(feature = "tls")]
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        self.handle.look(|client| read(client.carried().negotiated()))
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

impl<B: Spawn> Drop for Exchange<B> {
    fn drop(&mut self) {
        let stream = self.stream;
        self.handle.change(|client| client.carried().cancel(stream));
    }
}
