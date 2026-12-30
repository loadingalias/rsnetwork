//! The server connection on the transport of a binding: the calls of [`server::Http`], each of
//! which awaits the progress that it needs. An exchange also mounts an `http`-typed handler or a
//! Tower service.

use core::fmt;
use core::pin::Pin;
#[cfg(feature = "tower")]
use core::task::{Context, Poll, ready};
use std::io;
#[cfg(feature = "http")]
use std::sync::Arc;

use rstypes::capacity::{Budget, Permit};

#[cfg(feature = "tower")]
use super::Wait;
use super::{Handle, Share};
use crate::body::{Collect, Part, Read};
use crate::buffer::{BufferMut, Lease, WriteLoan};
use crate::drive::{Error, queued};
#[cfg(feature = "http")]
use crate::host::shared::Streams;
use crate::host::shared::{Registration, Waits};
use crate::host::{Io as _, Pools};
#[cfg(feature = "tower")]
use crate::http::tower::{self, ReadBody, RequestBody, Service};
#[cfg(feature = "http")]
use crate::http::{self, Adapter, Respond, pace, same_calls};
use crate::message::{RequestHead, Stream, Version};
use crate::priority::Priority;
use crate::server::{self, Closed, Delivery, Response};
use crate::time::{Deadline, Instant};
#[cfg(feature = "tls")]
use crate::tls::{ExportError, Negotiated};
use crate::value::{Field, Status};

/// The refusal of a read of the body after its connection ended.
#[cfg(feature = "http")]
const ENDED: Error = <server::Http as Streams>::ENDED;

mod serve;
pub use serve::{Handling, Serves, Task, serve};

/// One server connection on the transport of a binding, for HTTP/1.1 and HTTP/2.
///
/// It has the calls of [`server::Http`], with its rules. [`request`](Self::request) gives each
/// request on its own [`Exchange`], which can go to a task of its own. The handle that awaits
/// drives the connection for each exchange, under a short lock, or the loop that calls `request`
/// after [`own_io`](Self::own_io). It wakes only the handles whose
/// streams changed: no task, no channel, and no copy. On HTTP/1.1, the next request comes after
/// the exchange before it dropped and the transport accepted its response. On HTTP/2, requests
/// come while the exchanges before them go on, at most `SETTINGS_MAX_CONCURRENT_STREAMS`.
///
/// A connection needs [`close`](Self::close): when its last handle drops before its release, it
/// resets.
pub struct Http<B: Share<Connection = server::Http>> {
    handle: Handle<B>,
    pools: Pools,
    /// The registration of [`request`](Self::request) after [`own_io`](Self::own_io): the owner of
    /// the I/O of the connection.
    owner: Option<Registration>,
    /// The timer of the owner, with its charge. It lasts across the calls, so a deadline that
    /// moves later at each request costs no timer operation. With no memory for it, each call has
    /// its own timer.
    timer: Option<(Pin<Box<B::Timer>>, Permit)>,
}

/// A clone is another handle of the connection, for example to call [`shutdown`](Http::shutdown) while
/// a task waits in [`request`](Http::request). It does not own the I/O.
impl<B: Share<Connection = server::Http>> Clone for Http<B> {
    fn clone(&self) -> Self {
        Self {
            handle: self.handle.clone(),
            pools: self.pools.clone(),
            owner: None,
            timer: None,
        }
    }
}

/// A connection that drops gives up its drive, so a call that waits drives.
impl<B: Share<Connection = server::Http>> Drop for Http<B> {
    fn drop(&mut self) {
        self.yield_drive();
    }
}

impl<B: Share<Connection = server::Http>> fmt::Debug for Http<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http").finish_non_exhaustive()
    }
}

impl<B: Share<Connection = server::Http>> Http<B> {
    /// Binds `server`, a server of the core on the clock of the binding, to `stream`, an accepted
    /// TCP stream. `pools` give the receive regions, and the regions that TLS seals its records
    /// into. Refuses with the error of the stream, as [`Transport::new`](super::Transport::new) does.
    pub fn new(server: server::Http, stream: B::Stream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            handle: Handle::new(server, stream, pools.clone())?,
            pools,
            owner: None,
            timer: None,
        })
    }

    /// Makes the calls of [`request`](Self::request) the owner of the I/O of the connection, for
    /// a loop that calls `request` again soon after each request and runs each handler of HTTP/2
    /// in a task of its own, as the server of a binding does. Only the loop moves the bytes.
    /// A handler that needs room waits for the loop. Call [`yield_drive`](Self::yield_drive)
    /// before you run an HTTP/2 handler in the task of the loop.
    pub fn own_io(&mut self) {
        if self.owner.is_none() {
            self.owner = Some(self.handle.own());
            let charge = self.pools.budget().reserve(size_of::<B::Timer>() as u64).ok();
            self.timer = charge.and_then(|charge| {
                let timer = Box::try_new(B::Timer::default()).ok()?;
                Some((Box::into_pin(timer), charge))
            });
        }
    }

    /// Gives the next request on its own exchange when it arrives. Gives `None` when the
    /// connection takes no more requests: the client closed, the connection closes, or it ended.
    /// Dropping a pending request releases the drive so a waiting handler can finish.
    /// Refuses as [`server::Http::request`] does.
    pub async fn request(&mut self) -> Result<Option<Exchange<B>>, Error> {
        // The other requests of one receive come with no turn.
        if let Some(exchange) = Serves::waiting(self) {
            return Ok(Some(exchange));
        }
        let call = |server: &mut server::Http, now| {
            let request = server.request(now)?;
            Ok((request.is_some() || server.ended()).then_some(request))
        };
        let mut request = match &mut self.owner {
            Some(owner) => {
                let timer = self.timer.as_mut().map(|(timer, _)| timer.as_mut());
                self.handle.until_owned(owner, timer, call).await?.flatten()
            }
            None => self.handle.until(Waits::Connection, call).await?,
        };
        match &mut request {
            Some((_, head)) if matches!(head.version(), Version::Http2 | Version::Http3) => {}
            // A handler of HTTP/1.1 runs in this task, and the drain waits for the handlers: then
            // the calls of the other handles drive.
            request => {
                self.yield_drive();
                // The head is a view of its receive slot, and its handler can wait for long. So the
                // head that took the last slot of the thread leaves it.
                if let Some((_, head)) = request
                    && !self.pools.spare()
                {
                    head.detach(self.pools.budget());
                }
            }
        }
        Ok(request.map(|request| self.exchange(request)))
    }

    fn exchange(&self, (stream, head): (Stream, RequestHead)) -> Exchange<B> {
        Exchange {
            handle: self.handle.clone(),
            stream,
            head: Some(head),
            #[cfg(feature = "http")]
            regions: 0,
        }
    }

    /// Gives up the drive of the connection until the next [`request`](Self::request). Call it
    /// before a handler of HTTP/2 runs in the task that calls `request`: then the calls of that
    /// handler move their own bytes.
    pub fn yield_drive(&self) {
        if let Some(owner) = &self.owner {
            self.handle.leave(owner);
        }
    }

    /// Closes the connection with `deadline`, as [`server::Http::shutdown`] does: it drains the
    /// exchanges in flight, and tells the client which requests the server did not process.
    pub fn shutdown(&self, deadline: Deadline) -> Result<(), Error> {
        self.handle.change(|server| server.shutdown(deadline, B::now()))
    }

    /// Ends the connection, and drives it until its release: the delivery of each response, the
    /// close, and the linger. The client learns which later requests the server did not process,
    /// as [`shutdown`](Self::shutdown) says. The drain waits for each exchange in flight, so drop
    /// or finish them first. It also waits for the client, which can read slowly, or, on HTTP/2,
    /// never answer the PING of the close. To bound that wait, call [`shutdown`](Self::shutdown)
    /// with a deadline first. Then it closes the transport. Gives the end of the connection.
    pub async fn close(mut self) -> Result<Closed, Error> {
        Serves::close(&mut self).await
    }
}

impl<B: Share<Connection = server::Http>> Serves for Http<B> {
    type Exchange = Exchange<B>;

    fn own_io(&mut self) {
        Self::own_io(self);
    }

    fn yield_drive(&self) {
        Self::yield_drive(self);
    }

    async fn request(&mut self) -> Result<Option<Exchange<B>>, Error> {
        Self::request(self).await
    }

    fn waiting(&mut self) -> Option<Exchange<B>> {
        let owner = self.owner.as_ref()?;
        let request = B::with(&self.handle.0, |state| {
            state.owned(owner)?.socket.connection_mut().waiting(&self.pools)
        })?;
        Some(self.exchange(request))
    }

    fn concurrent(exchange: &Exchange<B>) -> bool {
        matches!(exchange.head().version(), Version::Http2 | Version::Http3)
    }

    fn budget(&self) -> Budget {
        self.pools.budget().clone()
    }

    fn shutdown(&self, deadline: Deadline) -> Result<(), Error> {
        Self::shutdown(self, deadline)
    }

    async fn close(&mut self) -> Result<Closed, Error> {
        let now = B::now();
        let never = Deadline::at(Instant::new(now.domain(), u64::MAX));
        self.yield_drive();
        self.handle.change(|server| server.shutdown(never, now))?;
        // Each call gives the time to the server, so its linger and its deadlines end.
        let released = self.handle.until(Waits::Connection, |server, now| {
            server.request(now)?;
            Ok(server.release())
        });
        let closed = released.await?;
        self.handle.close().await;
        Ok(closed)
    }
}

/// One exchange of a server connection: a request and its response, on one stream.
///
/// It has the calls of [`server::Http`] for its stream, with its rules: a delivery goes on after
/// the handler finished its response. Each call awaits its own progress, and a future that you
/// drop changes nothing. An exchange that drops ends its handler, as [`server::Http::close`]
/// says: a response that is not finished is cancelled, so the client sees it incomplete.
pub struct Exchange<B: Share<Connection = server::Http>> {
    pub(super) handle: Handle<B>,
    pub(super) stream: Stream,
    /// The head, which goes back to the connection at the drop.
    pub(super) head: Option<RequestHead>,
    /// The regions that the response loop of a mount sent, which pace its yields.
    #[cfg(feature = "http")]
    regions: u32,
}

impl<B: Share<Connection = server::Http>> fmt::Debug for Exchange<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("stream", &self.stream)
            .field("head", self.head())
            .finish_non_exhaustive()
    }
}

impl<B: Share<Connection = server::Http>> Exchange<B> {
    /// The head of the request.
    pub fn head(&self) -> &RequestHead {
        self.head.as_ref().expect("an exchange has its head until it drops")
    }

    /// What a call that sends waits for: on HTTP/1.1 also room in the output, which the
    /// connection gives in turn.
    pub(super) fn sending(&self) -> Waits {
        match self.head().version() {
            Version::Http2 | Version::Http3 => Waits::Stream(self.stream),
            Version::Http10 | Version::Http11 => Waits::Place(Some(self.stream)),
        }
    }

    /// Accepts the request body before the response head, under the rules of
    /// [`server::Http::accept`]: a request that waits for `100 Continue` gets it now. It waits
    /// while the output has no room.
    pub async fn accept(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        self.handle
            .until(self.sending(), |server, now| {
                Ok(server.accept(stream, now)?.then_some(()))
            })
            .await
    }

    /// Sends the head of `response`, as [`server::Http::respond`] does. It waits while the output
    /// has no room, in the order of the exchanges that wait.
    pub async fn respond(&mut self, response: &Response<'_>) -> Result<(), Error> {
        let stream = self.stream;
        self.handle
            .until(Waits::Head(stream), |server, now| {
                Ok(server.respond(stream, response, now)?.then_some(()))
            })
            .await
    }

    /// Sends a whole response, as [`server::Http::respond_with`] does. It waits as
    /// [`respond`](Self::respond) does.
    pub fn respond_with(
        &mut self,
        status: Status,
        fields: &[Field<'_>],
        data: &Lease,
    ) -> impl Future<Output = Result<(), Error>> {
        let stream = self.stream;
        self.handle.until(Waits::Head(stream), move |server, now| {
            Ok(server.respond_with(stream, status, fields, data, now)?.then_some(()))
        })
    }

    /// Sends a streaming head, as [`server::Http::respond_streaming`] does: on HTTP/1.1, only
    /// chunked framing carries trailers.
    pub async fn respond_streaming(&mut self, response: &Response<'_>) -> Result<(), Error> {
        let stream = self.stream;
        self.handle
            .until(Waits::Head(stream), |server, now| {
                Ok(server.respond_streaming(stream, response, now)?.then_some(()))
            })
            .await
    }

    /// Queues `data` as the next bytes of the response body, with no copy. It waits while the
    /// output has no room for it.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let stream = self.stream;
        self.handle
            .until(self.sending(), |server, now| queued(server.write(stream, data, now)))
            .await
    }

    /// Ends the response body: the handler is complete, and [`delivery`](Self::delivery) tracks
    /// the rest. It waits while the output has no room.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        self.handle
            .until(self.sending(), |server, now| queued(server.finish(stream, now)))
            .await
    }

    /// Ends the response body with `trailers`, as [`finish`](Self::finish) does. On HTTP/1.1,
    /// only a chunked body carries them.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        let stream = self.stream;
        self.handle
            .until(Waits::Place(Some(stream)), |server, now| {
                Ok(server.finish_with_trailers(stream, trailers, now)?.then_some(()))
            })
            .await
    }

    /// Gives the next part of the request body as a view of its received region, with no copy,
    /// or its end with its outcome.
    pub async fn next(&mut self) -> Result<Part, Error> {
        next_part(&self.handle, self.stream).await
    }

    /// Copies the next bytes of the request body into the free capacity of `region`, or gives
    /// its outcome after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read, Error> {
        let stream = self.stream;
        self.handle
            .until(Waits::Stream(stream), |server, now| {
                Ok(server.read_into(stream, now, region)?.ended())
            })
            .await
    }

    /// Collects the request body into `region`, whose free capacity bounds it. It waits until the
    /// body ends or no longer fits, so it never gives [`Collect::More`].
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        let stream = self.stream;
        self.handle
            .until(Waits::Stream(stream), |server, now| {
                Ok(server.collect(stream, now, region)?.ended())
            })
            .await
    }

    /// Cancels the exchange, as [`server::Http::cancel`] does: the client sees an incomplete
    /// response, never a complete one.
    pub fn cancel(&mut self) {
        let stream = self.stream;
        self.handle.change(|server| server.cancel(stream));
    }

    /// Gives the response the priority `priority`, as [`server::Http::prioritize`] does: on
    /// HTTP/2, the connection sends it in the order of its priority from the next frame.
    pub fn prioritize(&mut self, priority: Priority) {
        let stream = self.stream;
        self.handle.change(|server| server.prioritize(stream, priority));
    }

    /// How much of the response the transport accepted, or `None` before the response.
    pub fn delivery(&self) -> Option<Delivery> {
        B::with(&self.handle.0, |state| {
            // A connection that waits only for input takes no wake for the output that went.
            if state.transport_mut().socket.settle() {
                state.owe_wake();
            }
            state.transport().socket.connection().delivery(self.stream)
        })
    }

    /// Gives `read` what the TLS handshake negotiated, or `None` over TCP, and gives what `read`
    /// gives. `read` runs under the lock of the connection, so it must not call the connection or
    /// one of its exchanges.
    #[cfg(feature = "tls")]
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        self.handle.look(|server| read(server.negotiated()))
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the connection of the exchange, as [`server::Http::export`] does.
    #[cfg(feature = "tls")]
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        self.handle.look(|server| server.export(label, context, output))
    }
}

/// The next part of the request body on `stream` of `handle`. Refuses after the release.
async fn next_part<B: Share<Connection = server::Http>>(handle: &Handle<B>, stream: Stream) -> Result<Part, Error> {
    handle
        .until(Waits::Stream(stream), |server, now| server.next(stream, now))
        .await
}

impl<B: Share<Connection = server::Http>> Drop for Exchange<B> {
    fn drop(&mut self) {
        let (stream, head) = (self.stream, self.head.take());
        self.handle.change(|server| {
            if let Some(head) = head {
                server.recycle(head);
            }
            server.close(stream);
        });
    }
}

/// The streaming request body that a mounted handler reads. Its exchange owns the connection.
#[cfg(feature = "http")]
pub struct Incoming<B: Share<Connection = server::Http>> {
    handle: B::Weak<super::State<B>>,
    stream: Stream,
    /// The read of one part that a mount polls, which holds its place in the connection until it
    /// ends.
    #[cfg(feature = "tower")]
    wait: Option<Wait<B, Part>>,
    /// One count of the token of its mount: the mount sees that the handler still holds the body.
    _held: Arc<()>,
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>> fmt::Debug for Incoming<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>> Incoming<B> {
    /// The connection of the body, or `None` after it ended.
    fn handle(&self) -> Option<Handle<B>> {
        B::upgrade(&self.handle).map(Handle)
    }

    /// Polls the next part of the body, for a reader that cannot await, for example the request
    /// body of a Tower service. `timer` is the timer of the read, which the caller keeps between
    /// its polls. The read keeps its place in the connection between its polls, until it ends or
    /// the body drops.
    #[cfg(feature = "tower")]
    pub fn poll_next(&mut self, cx: &mut Context<'_>, mut timer: Pin<&mut B::Timer>) -> Poll<Result<Part, Error>> {
        let handle = self.handle().ok_or(ENDED)?;
        let stream = self.stream;
        let Wait { registration, state } = self.wait.get_or_insert_with(|| handle.wait(Waits::Stream(stream)));
        let part = ready!(handle.poll(
            cx,
            registration,
            state,
            &mut |server, now| server.next(stream, now),
            timer.as_mut()
        ));
        // The read that ended left its place.
        self.wait = None;
        timer.set(B::Timer::default());
        Poll::Ready(part?.ok_or(ENDED))
    }
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>> http::Body for Incoming<B> {
    async fn next(&mut self) -> Result<Part, Error> {
        let handle = self.handle().ok_or(ENDED)?;
        next_part(&handle, self.stream).await
    }
}

#[cfg(feature = "tower")]
impl<B: Share<Connection = server::Http>> Drop for Incoming<B> {
    fn drop(&mut self) {
        if let Some(wait) = &self.wait
            && let Some(handle) = self.handle()
        {
            handle.leave(&wait.registration);
        }
    }
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>> Exchange<B> {
    /// The request body for a mounted handler, and the token that shows whether the handler
    /// still holds it.
    pub(crate) fn body(&self) -> (Incoming<B>, Arc<()>) {
        let held = Arc::new(());
        let body = Incoming {
            handle: B::downgrade(&self.handle.0),
            stream: self.stream,
            #[cfg(feature = "tower")]
            wait: None,
            _held: Arc::clone(&held),
        };
        (body, held)
    }

    /// Serves the exchange with the mounted `handler`: the request, with its streaming
    /// [`Incoming`] body, runs `handler`, and the response loop of [`Adapter::respond`] sends its
    /// response. A handler can return its request body, an empty body, a region, or its own
    /// streaming [`Body`](http::Body). The future holds no borrow of `adapter` or `handler`.
    pub fn mount<H, F, T>(
        self,
        adapter: &Adapter,
        handler: &H,
    ) -> impl Future<Output = Result<(), Error>> + use<B, H, F, T>
    where
        H: Fn(http::Request<Incoming<B>>) -> F,
        F: Future<Output = Result<http::Response<T>, Error>>,
        T: http::Body,
    {
        let (body, held) = self.body();
        adapter.mount(self, body, held, handler)
    }

    /// Serves the exchange with a clone of the Tower `service`. The exchange polls the readiness
    /// of its clone, and calls it one time with the request. The response loop of
    /// [`Adapter::respond`] sends the response. `reader` makes the reader of the request body from
    /// its [`Incoming`] body. The future holds no borrow of `adapter` or `service`.
    #[cfg(feature = "tower")]
    pub fn mount_tower<S, M, R, T>(
        self,
        adapter: &Adapter,
        service: &S,
        reader: M,
    ) -> impl Future<Output = Result<(), Error>> + use<B, S, M, R, T>
    where
        S: Service<http::Request<RequestBody<R>>, Response = http::Response<T>> + Clone,
        M: FnOnce(Incoming<B>) -> R,
        R: ReadBody,
        T: tower::Body,
    {
        let (body, held) = self.body();
        adapter.mount_tower(self, reader(body), held, service)
    }
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>> Respond for Exchange<B> {
    same_calls!();

    async fn yield_now(&mut self) {
        pace(&mut self.regions, B::proceed).await;
    }
}
