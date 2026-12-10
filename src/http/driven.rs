//! The mounts of a caller-driven host: each exchange runs the response loop of
//! [`Adapter::respond`] on a server of the core that the host lends to it for each poll.

use core::fmt;
use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::{Arc, Mutex, PoisonError};

#[cfg(feature = "tower")]
use super::tower::{self, ReadBody, RequestBody, Service};
use super::{Adapter, Request, Respond, Response};
use crate::body::Part;
use crate::buffer::Lease;
use crate::drive::{Error, Kind, queued};
use crate::message::{RequestHead, Stream};
#[cfg(feature = "tls")]
use crate::quic;
use crate::server;
use crate::time::Instant;
use crate::value::Field;

const ENDED: Error = Error::new(Kind::Misuse, "the exchange ended");

/// What an exchange sends on its stream. No other crate can name it, so only the servers of this
/// crate are [`Lent`].
mod out {
    use super::{Field, Lease, server};

    #[derive(Clone, Copy, Debug)]
    pub enum Out<'a> {
        Accept,
        Head(&'a server::Response<'a>),
        Streaming(&'a server::Response<'a>),
        Data(&'a Lease),
        Finish,
        Trailers(&'a [Field<'a>]),
    }
}

use out::Out;

/// A server of the core that a host lends to its [`Driven`] exchanges.
pub trait Lent: Send + 'static {
    /// What each call takes besides the server: the QUIC connection on HTTP/3.
    type Transport: Send + 'static;

    #[doc(hidden)]
    fn next(&mut self, transport: &mut Self::Transport, stream: Stream, now: Instant) -> Result<Option<Part>, Error>;

    #[doc(hidden)]
    fn send(
        &mut self,
        transport: &mut Self::Transport,
        stream: Stream,
        out: Out<'_>,
        now: Instant,
    ) -> Result<bool, Error>;

    #[doc(hidden)]
    fn close(&mut self, stream: Stream);
}

impl Lent for server::Http {
    type Transport = ();

    fn next(&mut self, (): &mut (), stream: Stream, now: Instant) -> Result<Option<Part>, Error> {
        Self::next(self, stream, now)
    }

    fn send(&mut self, (): &mut (), stream: Stream, out: Out<'_>, now: Instant) -> Result<bool, Error> {
        match out {
            Out::Accept => self.accept(stream, now),
            Out::Head(response) => self.respond(stream, response, now),
            Out::Streaming(response) => self.respond_streaming(stream, response, now),
            Out::Data(data) => Ok(queued(self.write(stream, data, now))?.is_some()),
            Out::Finish => Ok(queued(self.finish(stream, now))?.is_some()),
            Out::Trailers(trailers) => self.finish_with_trailers(stream, trailers, now),
        }
    }

    fn close(&mut self, stream: Stream) {
        Self::close(self, stream);
    }
}

#[cfg(feature = "tls")]
impl Lent for server::Http3 {
    type Transport = quic::Connection;

    fn next(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<Option<Part>, Error> {
        Self::next(self, q, stream, now)
    }

    fn send(&mut self, q: &mut quic::Connection, stream: Stream, out: Out<'_>, now: Instant) -> Result<bool, Error> {
        match out {
            Out::Accept => self.accept(q, stream, now).map(|()| true),
            Out::Head(response) => self.respond(q, stream, response, now),
            Out::Streaming(response) => self.respond_streaming(q, stream, response, now),
            Out::Data(data) => Ok(queued(self.write(q, stream, data, now))?.is_some()),
            Out::Finish => self.finish(q, stream, now).map(|()| true),
            Out::Trailers(trailers) => self.finish_with_trailers(q, stream, trailers, now),
        }
    }

    fn close(&mut self, stream: Stream) {
        Self::close(self, stream);
    }
}

/// The server and the transport that [`Driven::drive`] lends to its exchange, for one poll.
mod lend {
    #![expect(unsafe_code, reason = "a loan of the borrows of `Driven::drive` for one poll")]

    use core::pin::Pin;
    use core::ptr::NonNull;

    use super::{Lent, Mutex, PoisonError};
    use crate::message::Stream;
    use crate::time::Instant;

    struct Loan<S: Lent> {
        server: NonNull<S>,
        transport: NonNull<S::Transport>,
        now: Instant,
    }

    // SAFETY: `Lend::lend` holds both exclusive borrows while a loan exists, and each use of them
    // is under the lock of the loan. So another thread that holds the request body uses them
    // only as the thread of the host would, one at a time.
    unsafe impl<S: Lent> Send for Loan<S> {}

    /// The loan of one exchange, and its stream.
    pub(super) struct Lend<S: Lent> {
        loan: Mutex<Option<Loan<S>>>,
        pub(super) stream: Stream,
    }

    impl<S: Lent> Lend<S> {
        pub(super) const fn new(stream: Stream) -> Self {
            Self {
                loan: Mutex::new(None),
                stream,
            }
        }

        /// Runs `poll` while `server` and `transport` are on loan, at `now`.
        pub(super) fn lend<R>(
            &self,
            server: &mut S,
            transport: &mut S::Transport,
            now: Instant,
            poll: impl FnOnce() -> R,
        ) -> R {
            let loan = Loan {
                server: NonNull::from(server),
                transport: NonNull::from(transport),
                now,
            };
            *self.loan.lock().unwrap_or_else(PoisonError::into_inner) = Some(loan);
            let _end = core::mem::DropGuard::new((), |()| {
                *self.loan.lock().unwrap_or_else(PoisonError::into_inner) = None;
            });
            poll()
        }

        /// Calls `call` with the loan, or gives `None` outside a poll of the host.
        pub(super) fn with<R>(&self, call: impl FnOnce(&mut S, &mut S::Transport, Instant) -> R) -> Option<R> {
            let loan = self.loan.lock().unwrap_or_else(PoisonError::into_inner);
            let loan = loan.as_ref()?;
            // SAFETY: the borrows of `lend` outlive the loan, and the lock gives one use at a time.
            let (server, transport) = unsafe { (&mut *loan.server.as_ptr(), &mut *loan.transport.as_ptr()) };
            Some(call(server, transport, loan.now))
        }
    }

    /// Projects the pin of a [`Driven`](super::Driven) to its loan and its future.
    pub(super) fn project<S: Lent, F>(driven: Pin<&mut super::Driven<S, F>>) -> (&Lend<S>, Pin<&mut Option<F>>) {
        // SAFETY: `Driven` pins `future` structurally: it has no `Drop`, and it moves no field.
        unsafe {
            let driven = driven.get_unchecked_mut();
            (&driven.lend, Pin::new_unchecked(&mut driven.future))
        }
    }
}

use lend::Lend;

impl<S: Lent> Lend<S> {
    /// One call on the loan: `Pending` while the server has no room or no byte, and outside a
    /// poll of the host, which drives the exchange again after its next turn.
    fn call<T>(
        &self,
        call: impl FnOnce(&mut S, &mut S::Transport, Stream, Instant) -> Result<Option<T>, Error>,
    ) -> Poll<Result<T, Error>> {
        match self.with(|server, transport, now| call(server, transport, self.stream, now)) {
            Some(Ok(Some(value))) => Poll::Ready(Ok(value)),
            Some(Ok(None)) | None => Poll::Pending,
            Some(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

/// The next exchange that a caller-driven server mounts, or `None` when no request is ready.
pub type Mounted<S, F> = Result<Option<Driven<S, F>>, Error>;

/// One exchange of a caller-driven server: its mounted handler or Tower service, and the response
/// loop of [`Adapter::respond`].
///
/// Pin it, and call `drive` in each turn of the host loop until it gives `Ready`. Each drive lends the server to the exchange for one poll: the request body
/// reads it, and the response goes into it. Then the exchange closes its stream. A response that
/// is not complete is cancelled, so the client never sees it complete. An exchange that drops
/// before `Ready` leaves its stream open: close [`stream`](Self::stream) on the server.
pub struct Driven<S: Lent, F> {
    lend: Arc<Lend<S>>,
    future: Option<F>,
}

impl<S: Lent, F> fmt::Debug for Driven<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driven")
            .field("stream", &self.lend.stream)
            .finish_non_exhaustive()
    }
}

impl<S: Lent, F: Future<Output = Result<(), Error>>> Driven<S, F> {
    /// The stream of the exchange.
    pub fn stream(&self) -> Stream {
        self.lend.stream
    }

    fn poll(
        self: Pin<&mut Self>,
        server: &mut S,
        transport: &mut S::Transport,
        now: Instant,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        let (lend, mut future) = lend::project(self);
        let Some(running) = future.as_mut().as_pin_mut() else {
            return Poll::Ready(Err(ENDED));
        };
        let poll = lend.lend(server, transport, now, || running.poll(cx));
        if poll.is_ready() {
            future.set(None);
            server.close(lend.stream);
        }
        poll
    }
}

impl<F: Future<Output = Result<(), Error>>> Driven<server::Http, F> {
    /// Drives the exchange on `server` at `now`. `cx` wakes the host when the handler waits for
    /// something other than its connection, for example a timer.
    pub fn drive(
        self: Pin<&mut Self>,
        server: &mut server::Http,
        now: Instant,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        self.poll(server, &mut (), now, cx)
    }
}

#[cfg(feature = "tls")]
impl<F: Future<Output = Result<(), Error>>> Driven<server::Http3, F> {
    /// Drives the exchange on `server` and its QUIC connection `q` at `now`, as the drive of an
    /// exchange on [`server::Http`] does.
    pub fn drive(
        self: Pin<&mut Self>,
        server: &mut server::Http3,
        q: &mut quic::Connection,
        now: Instant,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        self.poll(server, q, now, cx)
    }
}

/// The calls of a [`Driven`] exchange that the response loop makes.
struct Exchange<S: Lent> {
    lend: Arc<Lend<S>>,
    head: RequestHead,
}

impl<S: Lent> Exchange<S> {
    async fn send(&self, out: Out<'_>) -> Result<(), Error> {
        poll_fn(|_| {
            self.lend
                .call(|server, transport, stream, now| Ok(server.send(transport, stream, out, now)?.then_some(())))
        })
        .await
    }
}

impl<S: Lent> Respond for Exchange<S> {
    fn head(&self) -> &RequestHead {
        &self.head
    }

    async fn accept(&mut self) -> Result<(), Error> {
        self.send(Out::Accept).await
    }

    async fn respond(&mut self, response: &server::Response<'_>) -> Result<(), Error> {
        self.send(Out::Head(response)).await
    }

    async fn respond_streaming(&mut self, response: &server::Response<'_>) -> Result<(), Error> {
        self.send(Out::Streaming(response)).await
    }

    async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        self.send(Out::Data(data)).await
    }

    async fn finish(&mut self) -> Result<(), Error> {
        self.send(Out::Finish).await
    }

    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        self.send(Out::Trailers(trailers)).await
    }
}

/// The request body of a [`Driven`] exchange. It reads only while the host drives the exchange.
pub struct Incoming<S: Lent> {
    lend: Arc<Lend<S>>,
    /// One count of the token of its mount: the mount sees that the handler still holds the body.
    _held: Arc<()>,
}

impl<S: Lent> fmt::Debug for Incoming<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("stream", &self.lend.stream)
            .finish_non_exhaustive()
    }
}

impl<S: Lent> Incoming<S> {
    fn poll_next(&self) -> Poll<Result<Part, Error>> {
        self.lend.call(S::next)
    }
}

impl<S: Lent> super::Body for Incoming<S> {
    async fn next(&mut self) -> Result<Part, Error> {
        poll_fn(|_| self.poll_next()).await
    }
}

#[cfg(feature = "tower")]
impl<S: Lent> ReadBody for Incoming<S> {
    fn poll_part(&mut self, _: &mut Context<'_>) -> Poll<Result<Part, Error>> {
        self.poll_next()
    }
}

/// The exchange, the request body, and the token of a new exchange of `request`.
fn parts<S: Lent>((stream, head): (Stream, RequestHead)) -> (Exchange<S>, Incoming<S>, Arc<()>) {
    let lend = Arc::new(Lend::new(stream));
    let held = Arc::new(());
    let body = Incoming {
        lend: Arc::clone(&lend),
        _held: Arc::clone(&held),
    };
    (Exchange { lend, head }, body, held)
}

impl Adapter {
    /// A [`Driven`] exchange of `request` with the mounted `handler`, as a binding mounts one.
    fn driven<S, H, F, T>(
        &self,
        request: (Stream, RequestHead),
        handler: &H,
    ) -> Driven<S, impl Future<Output = Result<(), Error>> + use<S, H, F, T>>
    where
        S: Lent,
        H: Fn(Request<Incoming<S>>) -> F,
        F: Future<Output = Result<Response<T>, Error>>,
        T: super::Body,
    {
        let (exchange, body, held) = parts(request);
        let lend = Arc::clone(&exchange.lend);
        Driven {
            lend,
            future: Some(self.mount(exchange, body, held, handler)),
        }
    }

    /// A [`Driven`] exchange of `request` with a clone of the Tower `service`, as a binding mounts one.
    #[cfg(feature = "tower")]
    fn driven_tower<S, Svc, T>(
        &self,
        request: (Stream, RequestHead),
        service: &Svc,
    ) -> Driven<S, impl Future<Output = Result<(), Error>> + use<S, Svc, T>>
    where
        S: Lent,
        Svc: Service<Request<RequestBody<Incoming<S>>>, Response = Response<T>> + Clone,
        T: tower::Body,
    {
        let (exchange, body, held) = parts(request);
        let lend = Arc::clone(&exchange.lend);
        Driven {
            lend,
            future: Some(self.mount_tower(exchange, body, held, service)),
        }
    }
}

impl server::Http {
    /// Takes the next request, as [`request`](Self::request) does, and mounts the `http`-typed
    /// `handler` on it: the handler gets the request with its streaming [`Incoming`] body, and the
    /// response loop of [`Adapter::respond`] sends its response. Drive the [`Driven`] exchange in
    /// each turn of the host loop.
    pub fn mount<H, F, T>(
        &mut self,
        adapter: &Adapter,
        handler: &H,
        now: Instant,
    ) -> Mounted<Self, impl Future<Output = Result<(), Error>> + use<H, F, T>>
    where
        H: Fn(Request<Incoming<Self>>) -> F,
        F: Future<Output = Result<Response<T>, Error>>,
        T: super::Body,
    {
        Ok(self.request(now)?.map(|request| adapter.driven(request, handler)))
    }

    /// Takes the next request, as [`mount`](Self::mount) does, and serves it with a clone of the
    /// Tower `service`: the exchange polls the readiness of its clone, and calls it one time.
    #[cfg(feature = "tower")]
    pub fn mount_tower<Svc, T>(
        &mut self,
        adapter: &Adapter,
        service: &Svc,
        now: Instant,
    ) -> Mounted<Self, impl Future<Output = Result<(), Error>> + use<Svc, T>>
    where
        Svc: Service<Request<RequestBody<Incoming<Self>>>, Response = Response<T>> + Clone,
        T: tower::Body,
    {
        Ok(self.request(now)?.map(|request| adapter.driven_tower(request, service)))
    }
}

#[cfg(feature = "tls")]
impl server::Http3 {
    /// Takes the next request on `q`, and mounts `handler` on it, as
    /// [`server::Http::mount`] does.
    pub fn mount<H, F, T>(
        &mut self,
        q: &mut quic::Connection,
        adapter: &Adapter,
        handler: &H,
        now: Instant,
    ) -> Mounted<Self, impl Future<Output = Result<(), Error>> + use<H, F, T>>
    where
        H: Fn(Request<Incoming<Self>>) -> F,
        F: Future<Output = Result<Response<T>, Error>>,
        T: super::Body,
    {
        Ok(self.request(q, now)?.map(|request| adapter.driven(request, handler)))
    }

    /// Takes the next request on `q`, and serves it with a clone of the Tower `service`, as
    /// [`server::Http::mount_tower`] does.
    #[cfg(feature = "tower")]
    pub fn mount_tower<Svc, T>(
        &mut self,
        q: &mut quic::Connection,
        adapter: &Adapter,
        service: &Svc,
        now: Instant,
    ) -> Mounted<Self, impl Future<Output = Result<(), Error>> + use<Svc, T>>
    where
        Svc: Service<Request<RequestBody<Incoming<Self>>>, Response = Response<T>> + Clone,
        T: tower::Body,
    {
        Ok(self
            .request(q, now)?
            .map(|request| adapter.driven_tower(request, service)))
    }
}
