//! HTTP/3 on the QUIC endpoint of a binding: the calls of [`server::Http3`] and
//! [`client::Http3`] on each connection, each of which awaits the progress that it needs.
//!
//! The driver of the socket gives each event of an HTTP/3 connection to the server or the client
//! of the core, in place of the raw streams, and wakes only the calls whose streams changed: no
//! task, no channel, no copy, and no second stream layer. Each handle holds its connection, as a
//! [`Connection`] does.

use core::fmt;
use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
#[cfg(feature = "http")]
use std::sync::Arc;

use rstypes::buffer::{BufferMut, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{ClockDomain, Deadline, Instant};

use super::{Connection, Driver, End, Endpoint, LAYER, Socket, Wakers, charge, locked};
use crate::bind::Share;
#[cfg(feature = "http")]
use crate::bind::server::Incoming as StreamIncoming;
use crate::bind::server::{Exchange as StreamExchange, Serves};
use crate::body::{Collect, Inflow, Part, Read};
use crate::client::{self, Informational, Request, ResponseDeadline};
use crate::drive::{Error, Kind, queued};
use crate::h3;
use crate::host::Pools;
use crate::host::shared::Wakes;
#[cfg(feature = "tower")]
use crate::http::tower::{self, ReadBody, RequestBody, Service};
#[cfg(feature = "http")]
use crate::http::{self, Adapter, Respond, pace, same_calls};
use crate::message::{RequestHead, ResponseHead, Stream};
use crate::priority::Priority;
use crate::server::{self, Closed, Delivery, Response};
use crate::tls::{ExportError, Negotiated};
use crate::value::{Field, Status};
use crate::{qpack, quic};

const NOT_HTTP: Error = Error::new(Kind::Misuse, "the QUIC connection carries no HTTP/3");
const NO_ROOM: Error = Error::new(Kind::Overload, "the budget refused the HTTP/3 state of a connection");

/// The limits of each HTTP/3 connection of an endpoint.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// The limits of the engine, as [`h3::Connection::new`] takes them.
    pub limits: h3::Limits,
    /// The most bytes of a body that the connection receives.
    pub body_bytes: u64,
}

impl Settings {
    /// The settings of a client: [`h3::Limits::DEFAULT`], with the head of 64 KiB of
    /// [`client::Limits::DEFAULT`], and no body limit. Provisional until a measurement qualifies it.
    pub const CLIENT: Self = Self {
        limits: h3::Limits::DEFAULT,
        body_bytes: u64::MAX,
    };

    /// The settings of a server: 200 requests and the head of 16 KiB of
    /// [`server::Limits::DEFAULT`], extended CONNECT, and no body limit. Provisional until a
    /// measurement qualifies it.
    pub const SERVER: Self = Self {
        limits: h3::Limits {
            requests: 200,
            field_section_bytes: 16 << 10,
            decoder: qpack::Limits {
                list_bytes: 16 << 10,
                ..h3::Limits::DEFAULT.decoder
            },
            enable_connect_protocol: true,
            ..h3::Limits::DEFAULT
        },
        body_bytes: u64::MAX,
    };
}

// A client can have as many requests open as the server takes.
const _: () = assert!(Settings::SERVER.limits.requests as u64 <= quic::Limits::DEFAULT.streams_bidi_max);

/// The server or the client of the core of one connection.
#[derive(Debug)]
pub(in crate::bind) enum Core {
    Server(server::Http3),
    Client(client::Http3),
}

impl Core {
    pub(in crate::bind) fn server(&mut self) -> Result<&mut server::Http3, Error> {
        match self {
            Self::Server(server) => Ok(server),
            Self::Client(_) => Err(NOT_HTTP),
        }
    }

    pub(in crate::bind) fn client(&mut self) -> Result<&mut client::Http3, Error> {
        match self {
            Self::Client(client) => Ok(client),
            Self::Server(_) => Err(NOT_HTTP),
        }
    }

    /// The body of `stream`, for a read of what arrived. The next drive gives its credit back.
    fn body(&mut self, stream: Stream, now: Instant) -> Result<&mut Inflow, Error> {
        match self {
            Self::Server(server) => server.fill(None, stream, now),
            Self::Client(client) => client.fill(None, stream, now),
        }
    }

    /// Refuses with the failure of a request of the client on `stream` before its response head.
    fn failed(&self, stream: Stream) -> Result<(), Error> {
        match self {
            Self::Server(_) => Ok(()),
            Self::Client(client) => client.failed(stream),
        }
    }

    fn ended(&self) -> bool {
        match self {
            Self::Server(server) => server.release().is_some(),
            Self::Client(client) => client.release().is_some(),
        }
    }
}

/// The HTTP/3 layer of one connection: the server or the client of the core, and the calls that
/// wait for it.
#[derive(Debug)]
pub(super) struct Layer {
    core: Core,
    /// The calls that wait for a change of their stream.
    streams: Vec<(Stream, Waker)>,
    /// The calls that wait for a change of the connection: a request, a place, or its end.
    connection: Wakers,
    _charge: Permit,
}

impl Layer {
    pub(super) fn server(
        transport: &mut quic::Connection,
        (settings, output_timeout): (Settings, Option<Duration>),
        clock: ClockDomain,
    ) -> Result<Box<Self>, Error> {
        let budget = transport.budget().clone();
        let mut server = server::Http3::new(transport, settings.limits, settings.body_bytes, clock, &budget)?;
        server.output_timeout(output_timeout);
        Self::boxed(Core::Server(server), &budget)
    }

    pub(super) fn client(
        transport: &mut quic::Connection,
        settings: Settings,
        clock: ClockDomain,
    ) -> Result<Box<Self>, Error> {
        let budget = transport.budget().clone();
        let client = client::Http3::new(transport, settings.limits, settings.body_bytes, clock, &budget)?;
        Self::boxed(Core::Client(client), &budget)
    }

    fn boxed(core: Core, budget: &Budget) -> Result<Box<Self>, Error> {
        let layer = Self {
            core,
            streams: Vec::new(),
            connection: Wakers::default(),
            _charge: charge::<Self>(budget)?,
        };
        Box::try_new(layer).map_err(|_| NO_ROOM)
    }

    /// Takes `event` of `transport` at `now`. A failure ends the core, and each call gets it.
    pub(super) fn event(
        &mut self,
        transport: &mut quic::Connection,
        event: quic::Event,
        now: Instant,
        wakes: &mut Wakes,
    ) {
        let _ended = match &mut self.core {
            Core::Server(server) => server.event(transport, event, now),
            Core::Client(client) => client.event(transport, event, now),
        };
        self.wake(wakes);
    }

    /// Drives the core at `now` with no event. A failure ends the core, and each call gets it.
    pub(super) fn drive(&mut self, transport: &mut quic::Connection, now: Instant, wakes: &mut Wakes) {
        let _ended = match &mut self.core {
            Core::Server(server) => server.drive(transport, now),
            Core::Client(client) => client.drive(transport, now),
        };
        self.wake(wakes);
    }

    /// The time to drive the core with no event.
    pub(super) fn deadline(&self) -> Option<Instant> {
        match &self.core {
            Core::Server(server) => server.deadline(),
            Core::Client(client) => client.deadline(),
        }
        .map(Deadline::instant)
    }

    /// Wakes each call: the connection ended.
    pub(super) fn wake_all(&mut self, wakes: &mut Wakes) {
        wakes.extend(self.streams.drain(..).map(|(_, waker)| waker));
        self.connection.wake(wakes);
    }

    /// Wakes the calls of each stream that changed. A client wakes the calls of its connection at
    /// each turn, because a place for a request can free with no change of a stream.
    fn wake(&mut self, wakes: &mut Wakes) {
        let Self { core, streams, .. } = self;
        let mut changed = false;
        let each = |stream: Stream| {
            changed = true;
            wakes.extend(
                streams
                    .extract_if(.., |(waits, _)| *waits == stream)
                    .map(|(_, waker)| waker),
            );
        };
        match core {
            Core::Server(server) => server.changed(each),
            Core::Client(client) => client.changed(each),
        }
        if changed || matches!(self.core, Core::Client(_)) || self.core.ended() {
            self.connection.wake(wakes);
        }
    }

    /// Makes `waker` wake at the next change of `stream`, or of the connection with no stream.
    fn wait(&mut self, stream: Option<Stream>, waker: &Waker) {
        match stream {
            None => self.connection.add(waker),
            Some(stream) => {
                if !self
                    .streams
                    .iter()
                    .any(|(waits, known)| *waits == stream && known.will_wake(waker))
                {
                    self.streams.push((stream, waker.clone()));
                }
            }
        }
    }
}

impl<S: Socket> Connection<S> {
    /// Polls `call` with the core of the HTTP/3 layer, its QUIC connection, and the time now. When
    /// it gives `None`, the call waits for a change of `stream`, or of the connection with no
    /// stream. Then the driver moves the output of the call.
    ///
    /// A call that would wait on a request that failed gets its failure. After the QUIC connection left, `call` gets
    /// none, and each other call that would wait gets the error of the end.
    pub(in crate::bind) fn poll_http<T>(
        &self,
        cx: &Context<'_>,
        stream: Option<Stream>,
        call: impl FnOnce(&mut Core, Option<&mut quic::Connection>, Instant) -> Result<Option<T>, Error>,
    ) -> Poll<Result<T, Error>> {
        self.locked(|state, wakes| {
            state.poll_arrived(self.key, wakes, |conn, transport, wakes| {
                let Some(layer) = conn.http.as_deref_mut() else {
                    return Poll::Ready(Err(NOT_HTTP));
                };
                conn.dirty |= transport.is_some();
                let result = call(&mut layer.core, transport, S::now());
                layer.wake(wakes);
                if let (Ok(None), Some(stream)) = (&result, stream) {
                    layer.core.failed(stream)?;
                }
                match result {
                    Ok(Some(value)) => Poll::Ready(Ok(value)),
                    Ok(None) => {
                        layer.wait(stream, cx.waker());
                        Poll::Pending
                    }
                    Err(error) => Poll::Ready(Err(error)),
                }
            })
        })
    }

    /// Calls `call` until it gives a value, as [`poll_http`](Self::poll_http) says. It needs the QUIC connection.
    pub(in crate::bind) async fn http<T>(
        &self,
        stream: Option<Stream>,
        mut call: impl FnMut(&mut Core, &mut quic::Connection, Instant) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        let mut call = |core: &mut Core, transport: Option<&mut quic::Connection>, now| {
            transport.map_or(Ok(None), |transport| call(core, transport, now))
        };
        poll_fn(|cx| self.poll_http(cx, stream, &mut call)).await
    }

    /// Calls `read` until what arrived gives a value, also after the QUIC connection left.
    async fn arrived<T>(
        &self,
        stream: Option<Stream>,
        mut read: impl FnMut(&mut Core, Instant) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        poll_fn(|cx| self.poll_http(cx, stream, |core, _, now| read(core, now))).await
    }

    /// Gives the next part of the body of `stream`, or its end.
    fn next_part(&self, stream: Stream) -> impl Future<Output = Result<Part, Error>> {
        self.arrived(Some(stream), move |core, now| {
            Ok(core.body(stream, now)?.consumer().next())
        })
    }

    /// Copies the next bytes of the body of `stream` into `region`, or gives its outcome.
    fn read_into<T: BufferMut>(
        &self,
        stream: Stream,
        region: &mut WriteLoan<T>,
    ) -> impl Future<Output = Result<Read, Error>> {
        self.arrived(Some(stream), move |core, now| {
            Ok(core.body(stream, now)?.consumer().read_into(region).ended())
        })
    }

    /// Collects the body of `stream` into `region`.
    fn collect<T: BufferMut>(
        &self,
        stream: Stream,
        region: &mut WriteLoan<T>,
    ) -> impl Future<Output = Result<Collect, Error>> {
        self.arrived(Some(stream), move |core, now| {
            loop {
                let body = core.body(stream, now)?;
                if body.waits() {
                    return Ok(None);
                }
                let collect = body.consumer().collect(region).ended();
                if collect.is_some() {
                    return Ok(collect);
                }
            }
        })
    }

    /// Runs `call`, which does not wait, with the core of the HTTP/3 layer.
    fn http_now<T>(
        &self,
        call: impl FnOnce(&mut Core, &mut quic::Connection, Instant) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.locked(|state, wakes| {
            state.call(self.key, wakes, |conn, transport, wakes| {
                let layer = conn.http.as_deref_mut().ok_or(NOT_HTTP)?;
                let result = call(&mut layer.core, transport, S::now());
                layer.wake(wakes);
                conn.dirty = true;
                result
            })
        })
    }

    /// Gives `read` what the TLS handshake negotiated, and gives what `read` gives: `None` after
    /// the end of the connection.
    fn negotiated_or_none<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        let mut read = Some(read);
        if let Ok(Some(value)) = self.negotiated(|negotiated| read.take().map(|read| read(negotiated))) {
            return value;
        }
        read.take().expect("a connection that ended did not run the read")(None)
    }

    /// Reads the core of the HTTP/3 layer, also after the end of the QUIC connection.
    fn look<T>(&self, look: impl FnOnce(&mut Core) -> T) -> Option<T> {
        self.locked(|state, _| Some(look(&mut state.conn(self.key)?.http.as_deref_mut()?.core)))
    }
}

impl<S: Socket> Endpoint<S> {
    /// A server endpoint on `socket` with `listener`, as [`server`](Self::server) gives, whose
    /// connections carry HTTP/3 with `settings`: [`accept_http3`](Self::accept_http3) gives each
    /// one. Offer the ALPN name `h3` in the TLS configuration of `listener`.
    ///
    /// Refuses as [`server`](Self::server) does, also for `settings` that no connection can use.
    pub fn http3_server(
        socket: S,
        listener: quic::Endpoint,
        settings: Settings,
        pools: Pools,
    ) -> Result<(Self, Driver<S>), Error> {
        let listener = Box::try_new(listener).map_err(|_| NO_ROOM)?;
        Self::start(socket, End::Server(listener), pools, Some(settings), None)
    }

    /// Starts an HTTP/3 endpoint in a worker group. Each connection stays on its first worker.
    /// Use the same keys for all workers, as for [`server_in`](Self::server_in).
    ///
    /// Returns the same errors as [`server_in`](Self::server_in).
    pub fn http3_server_in(
        socket: S,
        listener: quic::Endpoint,
        workers: &super::Workers,
        settings: Settings,
        pools: Pools,
    ) -> Result<(Self, Driver<S>), Error> {
        Self::grouped(socket, listener, workers, pools, Some(settings))
    }

    /// Sets the [output timeout](server::Http3::output_timeout) of each HTTP/3 connection that starts after
    /// this call. The default is [`server::OUTPUT_TIMEOUT`].
    ///
    /// Returns [`Kind::Misuse`] unless the endpoint is an HTTP/3 server.
    pub fn output_timeout(&self, timeout: Option<Duration>) -> Result<(), Error> {
        locked::<S, _>(&self.shared, |state, _| {
            state.http.as_mut().ok_or(LAYER)?.1 = timeout;
            Ok(())
        })
    }

    /// Waits for the next HTTP/3 connection, as [`accept`](Self::accept) does. A listener with
    /// [`early_bytes_max`](quic::EndpointLimits::early_bytes_max) gives a connection as soon as it
    /// accepts its early data: [`RequestHead::is_early`] marks each request that came with it.
    ///
    /// Returns [`Kind::Misuse`] unless the endpoint is an HTTP/3 server.
    /// Other errors are the same as for [`accept`](Self::accept).
    pub async fn accept_http3(&self) -> Result<Server<S>, Error> {
        Ok(Server {
            connection: self.accepted(true).await?,
        })
    }

    /// Starts `connection`, a client connection of the core with the ALPN name `h3`, with the
    /// HTTP/3 limits of `settings`, and waits until its handshake completes, as
    /// [`connect`](Self::connect) does.
    pub async fn connect_http3(&self, connection: quic::Connection, settings: Settings) -> Result<Client<S>, Error> {
        let client = self.connect_http3_early(connection, settings)?;
        client.connection.established().await?;
        Ok(client)
    }

    /// Starts `connection`, as [`connect_http3`](Self::connect_http3) does, and gives its client at
    /// once, so [`Client::send_early`] can send early data.
    pub fn connect_http3_early(&self, connection: quic::Connection, settings: Settings) -> Result<Client<S>, Error> {
        self.start_http3(connection, settings, None).map(|(client, _)| client)
    }

    /// Starts `connection`, as [`connect_http3_early`](Self::connect_http3_early) does, with the
    /// request of `early` in its first flight. Gives no request when it cannot go as early data.
    pub(crate) fn start_http3(
        &self,
        mut connection: quic::Connection,
        settings: Settings,
        early: Option<(Request<'_>, ResponseDeadline)>,
    ) -> Result<(Client<S>, Option<Sent<S>>), Error> {
        let mut layer = Layer::client(&mut connection, settings, S::now().domain())?;
        let stream = match early {
            Some((request, deadline)) => {
                let client = layer.core.client()?;
                let sent = client.send_early(&mut connection, &request, deadline, S::now());
                sent.ok().flatten()
            }
            None => None,
        };
        let client = Client {
            connection: self.open(connection, Some(layer))?,
        };
        let sent = stream.map(|stream| client.sent(stream));
        Ok((client, sent))
    }
}

/// One HTTP/3 server connection of an endpoint: the calls of [`server::Http3`], each of which
/// awaits the progress that it needs.
///
/// [`request`](Self::request) gives each request on its own [`Exchange`], which can go to a task
/// of its own. When its last handle drops before [`close`](Self::close), the connection closes.
pub struct Server<S: Socket> {
    connection: Connection<S>,
}

/// A clone is another handle of the connection, for example to call [`shutdown`](Server::shutdown)
/// while a task waits in [`request`](Server::request).
impl<S: Socket> Clone for Server<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
        }
    }
}

impl<S: Socket> fmt::Debug for Server<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

impl<S: Socket> Server<S> {
    /// Gives the next request on its own exchange when it arrives. Gives `None` when the
    /// connection takes no more requests: it ended or closed.
    pub async fn request(&mut self) -> Result<Option<Exchange<S>>, Error> {
        let request = self.connection.http(None, |core, transport, now| {
            let server = core.server()?;
            Ok(match server.request(transport, now)? {
                Some(request) => Some(Some(request)),
                None => server.release().map(|_| None),
            })
        });
        let request = match request.await {
            Ok(request) => request,
            Err(_) if self.release().is_some() => None,
            Err(error) => return Err(error),
        };
        Ok(request.map(|request| self.exchange(request)))
    }

    fn exchange(&self, (stream, head): (Stream, RequestHead)) -> Exchange<S> {
        Exchange {
            connection: self.connection.clone(),
            stream,
            head: Some(head),
            #[cfg(feature = "http")]
            regions: 0,
        }
    }

    /// Closes the connection with `deadline`, as [`server::Http3::shutdown`] does.
    pub fn shutdown(&self, deadline: Deadline) -> Result<(), Error> {
        self.connection
            .http_now(|core, transport, now| core.server()?.shutdown(transport, deadline, now))
    }

    /// Ends the connection, as [`shutdown`](Self::shutdown) does with no deadline, and waits for
    /// its end: the drain of each exchange in flight, so drop or finish them first. Gives the end
    /// of the connection.
    pub async fn close(mut self) -> Result<Closed, Error> {
        Serves::close(&mut self).await
    }

    fn release(&self) -> Option<Closed> {
        self.connection.look(|core| core.server().ok()?.release()).flatten()
    }
}

impl<S: Socket> Serves for Server<S> {
    type Exchange = Exchange<S>;

    async fn request(&mut self) -> Result<Option<Exchange<S>>, Error> {
        Self::request(self).await
    }

    fn waiting(&mut self) -> Option<Exchange<S>> {
        let request = self.connection.look(|core| core.server().ok()?.waiting())??;
        Some(self.exchange(request))
    }

    fn budget(&self) -> Budget {
        S::with(&self.connection.shared, |state| state.budget.clone())
    }

    fn shutdown(&self, deadline: Deadline) -> Result<(), Error> {
        Self::shutdown(self, deadline)
    }

    async fn close(&mut self) -> Result<Closed, Error> {
        let never = Deadline::at(Instant::new(S::now().domain(), u64::MAX));
        // A connection that ended refuses the shutdown, and gives its end.
        let _ended = self.shutdown(never);
        let released = self.connection.arrived(None, |core, _| Ok(core.server()?.release()));
        released.await
    }
}

/// One exchange of an HTTP/3 server connection: a request and its response, on one stream.
///
/// It has the calls of [`server::Http3`] for its stream, with its rules: a delivery goes on after
/// the handler finished its response. An exchange that drops ends its handler: a response that is
/// not finished is cancelled, so the client sees it incomplete.
pub struct Exchange<S: Socket> {
    pub(in crate::bind) connection: Connection<S>,
    pub(in crate::bind) stream: Stream,
    /// The head, which goes back to the connection at the drop.
    head: Option<RequestHead>,
    /// The regions that the response loop of a mount sent, which pace its yields.
    #[cfg(feature = "http")]
    regions: u32,
}

impl<S: Socket> fmt::Debug for Exchange<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("stream", &self.stream)
            .field("head", self.head())
            .finish_non_exhaustive()
    }
}

impl<S: Socket> Exchange<S> {
    /// The head of the request.
    pub fn head(&self) -> &RequestHead {
        self.head.as_ref().expect("an exchange has its head until it drops")
    }

    /// Waits until the handshake of the connection completes. Then the request is not the replay
    /// of an attacker, also when it is [early](RequestHead::is_early).
    ///
    /// Refuses with the error of a connection that ended before: the copy of an attacker ends so.
    pub async fn established(&self) -> Result<(), Error> {
        self.connection.established().await
    }

    /// Accepts the request body before the response head, as [`server::Http3::accept`] does.
    pub async fn accept(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        self.connection
            .http_now(|core, transport, now| core.server()?.accept(transport, stream, now))
    }

    /// Sends the head of `response`, as [`server::Http3::respond`] does. It waits while the frame
    /// before waits for QUIC.
    pub async fn respond(&mut self, response: &Response<'_>) -> Result<(), Error> {
        let stream = self.stream;
        let respond = |core: &mut Core, transport: &mut quic::Connection, now| {
            Ok(core.server()?.respond(transport, stream, response, now)?.then_some(()))
        };
        self.connection.http(Some(stream), respond).await
    }

    /// Sends a whole response, as [`respond_with`](StreamExchange::respond_with) of the other
    /// versions does.
    pub async fn respond_with(&mut self, status: Status, fields: &[Field<'_>], data: &Lease) -> Result<(), Error> {
        let stream = self.stream;
        let respond = |core: &mut Core, transport: &mut quic::Connection, now| {
            Ok(core
                .server()?
                .respond_with(transport, stream, status, fields, data, now)?
                .then_some(()))
        };
        self.connection.http(Some(stream), respond).await
    }

    /// Sends a streaming head, as [`server::Http3::respond_streaming`] does.
    pub async fn respond_streaming(&mut self, response: &Response<'_>) -> Result<(), Error> {
        let stream = self.stream;
        let respond = |core: &mut Core, transport: &mut quic::Connection, now| {
            Ok(core
                .server()?
                .respond_streaming(transport, stream, response, now)?
                .then_some(()))
        };
        self.connection.http(Some(stream), respond).await
    }

    /// Queues `data` as the next bytes of the response body, with no copy. It waits while the
    /// frame before waits for QUIC.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let stream = self.stream;
        let write = |core: &mut Core, transport: &mut quic::Connection, now| {
            queued(core.server()?.write(transport, stream, data, now))
        };
        self.connection.http(Some(stream), write).await
    }

    /// Ends the response body: the handler is complete, and [`delivery`](Self::delivery) tracks
    /// the rest.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        self.connection
            .http_now(|core, transport, now| core.server()?.finish(transport, stream, now))
    }

    /// Ends the response body with `trailers`, as [`finish`](Self::finish) does. It waits while the
    /// frame before waits for QUIC.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        let stream = self.stream;
        let finish = |core: &mut Core, transport: &mut quic::Connection, now| {
            Ok(core
                .server()?
                .finish_with_trailers(transport, stream, trailers, now)?
                .then_some(()))
        };
        self.connection.http(Some(stream), finish).await
    }

    /// Gives the next part of the request body as a view of its received region, or its end with
    /// its outcome.
    pub async fn next(&mut self) -> Result<Part, Error> {
        self.connection.next_part(self.stream).await
    }

    /// Copies the next bytes of the request body into the free capacity of `region`, or gives
    /// its outcome after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read, Error> {
        self.connection.read_into(self.stream, region).await
    }

    /// Collects the request body into `region`, whose free capacity bounds it. It waits until the
    /// body ends or no longer fits, so it never gives [`Collect::More`].
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        self.connection.collect(self.stream, region).await
    }

    /// Cancels the exchange, as [`server::Http3::cancel`] does: the client sees an incomplete
    /// response, never a complete one.
    pub fn cancel(&mut self) {
        let stream = self.stream;
        // A connection that ended cancels each exchange itself.
        let _ended = self.connection.http_now(|core, _, _| {
            core.server()?.cancel(stream);
            Ok(())
        });
    }

    /// Gives the response the priority `priority`, as [`server::Http3::prioritize`] does.
    pub fn prioritize(&mut self, priority: Priority) {
        let stream = self.stream;
        // A connection that ended sends nothing more.
        let _ended = self.connection.http_now(|core, transport, _| {
            core.server()?.prioritize(transport, stream, priority);
            Ok(())
        });
    }

    /// How much of the response the peer acknowledged, or `None` before the response.
    pub fn delivery(&self) -> Option<Delivery> {
        let stream = self.stream;
        self.connection
            .look(|core| core.server().ok()?.delivery(stream))
            .flatten()
    }
}

impl<S: Socket> Drop for Exchange<S> {
    fn drop(&mut self) {
        let (stream, head) = (self.stream, self.head.take());
        let _ended = self.connection.http_now(|core, _, _| {
            let server = core.server()?;
            if let Some(head) = head {
                server.recycle(head);
            }
            server.close(stream);
            Ok(())
        });
    }
}

/// The streaming request body that a mounted handler reads. It holds its connection.
#[cfg(feature = "http")]
pub struct Incoming<S: Socket> {
    connection: Connection<S>,
    stream: Stream,
    /// One count of the token of its mount: the mount sees that the handler still holds the body.
    _held: Arc<()>,
}

#[cfg(feature = "http")]
impl<S: Socket> fmt::Debug for Incoming<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "http")]
impl<S: Socket> Incoming<S> {
    /// Polls the next part of the body, for a reader that cannot await, for example the request
    /// body of a Tower service.
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Part, Error>> {
        let stream = self.stream;
        self.connection.poll_http(cx, Some(stream), |core, _, now| {
            Ok(core.body(stream, now)?.consumer().next())
        })
    }
}

#[cfg(feature = "http")]
impl<S: Socket> http::Body for Incoming<S> {
    async fn next(&mut self) -> Result<Part, Error> {
        self.connection.next_part(self.stream).await
    }
}

#[cfg(feature = "http")]
impl<S: Socket> Exchange<S> {
    /// The request body for a mounted handler, and the token that shows whether the handler
    /// still holds it.
    pub(crate) fn body(&self) -> (Incoming<S>, Arc<()>) {
        let held = Arc::new(());
        let body = Incoming {
            connection: self.connection.clone(),
            stream: self.stream,
            _held: Arc::clone(&held),
        };
        (body, held)
    }

    /// Serves the exchange with the mounted `handler`, as
    /// [`bind::server::Exchange::mount`](crate::bind::server::Exchange::mount) does.
    pub fn mount<H, F, T>(
        self,
        adapter: &Adapter,
        handler: &H,
    ) -> impl Future<Output = Result<(), Error>> + use<S, H, F, T>
    where
        H: Fn(http::Request<Incoming<S>>) -> F,
        F: Future<Output = Result<http::Response<T>, Error>>,
        T: http::Body,
    {
        let (body, held) = self.body();
        adapter.mount(self, body, held, handler)
    }

    /// Serves the exchange with a clone of the Tower `service`, as
    /// [`bind::server::Exchange::mount_tower`](crate::bind::server::Exchange::mount_tower) does.
    #[cfg(feature = "tower")]
    pub fn mount_tower<Svc, M, R, T>(
        self,
        adapter: &Adapter,
        service: &Svc,
        reader: M,
    ) -> impl Future<Output = Result<(), Error>> + use<S, Svc, M, R, T>
    where
        Svc: Service<http::Request<RequestBody<R>>, Response = http::Response<T>> + Clone,
        M: FnOnce(Incoming<S>) -> R,
        R: ReadBody,
        T: tower::Body,
    {
        let (body, held) = self.body();
        adapter.mount_tower(self, reader(body), held, service)
    }
}

#[cfg(feature = "http")]
impl<S: Socket> Respond for Exchange<S> {
    same_calls!();

    async fn yield_now(&mut self) {
        pace(&mut self.regions, S::proceed).await;
    }
}

/// One HTTP/3 client connection of an endpoint: the calls of [`client::Http3`], each of which
/// awaits the progress that it needs. Clones share the connection, and each request can go to a
/// task of its own.
pub struct Client<S: Socket> {
    pub(in crate::bind) connection: Connection<S>,
}

impl<S: Socket> Clone for Client<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
        }
    }
}

impl<S: Socket> fmt::Debug for Client<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl<S: Socket> Client<S> {
    /// The time at which the handshake completed, or `Pending` before it.
    pub(crate) fn established(&self, cx: &Context<'_>) -> Poll<Result<Instant, Error>> {
        self.connection.poll_established(cx)
    }

    /// Whether the connection takes no new request.
    pub(crate) fn ended(&self) -> bool {
        self.connection.locked(|state, _| {
            state.conn(self.connection.key).is_none_or(|conn| {
                let core = conn.http.as_deref_mut().map(|layer| layer.core.client());
                let takes = matches!(core, Some(Ok(client)) if client.takes());
                !takes || conn.end.is_some() || conn.peer_close.is_some()
            })
        })
    }

    /// Sends `request` on a new stream, with `deadline` for its exchange, as
    /// [`client::Http3::send`] does. It waits while the connection has no place for it.
    pub async fn send(&self, request: &Request<'_>, deadline: impl Into<ResponseDeadline>) -> Result<Sent<S>, Error> {
        let deadline = deadline.into();
        let send = |core: &mut Core, transport: &mut quic::Connection, now| {
            core.client()?.send(transport, request, deadline, now)
        };
        Ok(self.sent(self.connection.http(None, send).await?))
    }

    /// Sends `request` as [`send`](Self::send) does, also before the handshake completes, as
    /// [`client::Http3::send_early`] says: the request is then early data, and **an attacker can
    /// replay it**. When no early data can go, the call waits for the handshake.
    pub async fn send_early(
        &self,
        request: &Request<'_>,
        deadline: impl Into<ResponseDeadline>,
    ) -> Result<Sent<S>, Error> {
        let deadline = deadline.into();
        let send = |core: &mut Core, transport: &mut quic::Connection, now| {
            core.client()?.send_early(transport, request, deadline, now)
        };
        Ok(self.sent(self.connection.http(None, send).await?))
    }

    pub(in crate::bind) fn sent(&self, stream: Stream) -> Sent<S> {
        Sent {
            connection: self.connection.clone(),
            stream,
        }
    }

    /// Gives `read` what the TLS handshake of the connection negotiated, and gives what `read`
    /// gives. `read` runs under the lock of the endpoint, so it must not call the connection or
    /// one of its requests. After the end of the connection, it gets `None`.
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        self.connection.negotiated_or_none(read)
    }

    /// Closes the client, as [`client::Http3::close`] does, and waits for its end.
    pub async fn close(self) -> Result<(), Error> {
        self.connection
            .http_now(|core, transport, now| core.client()?.close(transport, now))?;
        let released = self.connection.arrived(None, |core, _| Ok(core.client()?.release()));
        released.await?
    }
}

/// One request of an HTTP/3 client in flight, on its own stream: the calls of
/// [`client::Http3`] for its stream. It holds its connection. A request that drops before its end
/// resets its stream, and the connection goes on.
pub struct Sent<S: Socket> {
    pub(in crate::bind) connection: Connection<S>,
    pub(in crate::bind) stream: Stream,
}

impl<S: Socket> fmt::Debug for Sent<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sent")
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

impl<S: Socket> Sent<S> {
    /// Queues `data` as the next bytes of the request body, with no copy. It waits while the
    /// frame before waits for QUIC.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        let stream = self.stream;
        let write = |core: &mut Core, transport: &mut quic::Connection, now| {
            queued(core.client()?.write(transport, stream, data, now))
        };
        self.connection.http(Some(stream), write).await
    }

    /// Ends the request body.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let stream = self.stream;
        let finish = |core: &mut Core, transport: &mut quic::Connection, now| {
            core.client()?.finish(transport, stream, now).map(Some)
        };
        self.connection.http(Some(stream), finish).await
    }

    /// Ends the request body with `trailers`. It waits while the frame before waits for QUIC.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        let stream = self.stream;
        let finish = |core: &mut Core, transport: &mut quic::Connection, now| {
            Ok(core
                .client()?
                .finish_with_trailers(transport, stream, trailers, now)?
                .then_some(()))
        };
        self.connection.http(Some(stream), finish).await
    }

    /// Gives the next informational (1xx) head when it arrives, as
    /// [`client::Http3::informational`] does. Gives `None` after the final head and each
    /// informational head before it.
    pub async fn informational(&mut self) -> Result<Option<Informational>, Error> {
        let stream = self.stream;
        let next = self.connection.arrived(Some(stream), |core, now| {
            let client = core.client()?;
            Ok(match client.hint(stream, now)? {
                Some(next) => Some(Some(next)),
                None => client.head(stream, now)?.map(|_| None),
            })
        });
        next.await
    }

    /// Asks the server to send the response with `priority`, as [`client::Http3::prioritize`]
    /// does. It waits while the control stream has no room.
    pub async fn prioritize(&mut self, priority: Priority) -> Result<(), Error> {
        let stream = self.stream;
        let prioritize = |core: &mut Core, transport: &mut quic::Connection, now| {
            Ok(core
                .client()?
                .prioritize(transport, stream, priority, now)?
                .then_some(()))
        };
        // Room on the control stream frees with no change of this stream.
        self.connection.http(None, prioritize).await
    }

    /// Waits for the response head, as [`client::Http3::response`] says.
    pub async fn response(&mut self) -> Result<ResponseHead, Error> {
        let stream = self.stream;
        let head = self
            .connection
            .arrived(Some(stream), |core, now| core.client()?.head(stream, now));
        head.await
    }

    /// Gives the next part of the response body as a view of its received region, or its end with
    /// its outcome.
    pub async fn next(&mut self) -> Result<Part, Error> {
        self.connection.next_part(self.stream).await
    }

    /// Copies the next bytes of the response body into the free capacity of `region`, or gives
    /// its outcome after its last byte. It waits until a byte arrives, so it never gives
    /// [`Read::Wait`].
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read, Error> {
        self.connection.read_into(self.stream, region).await
    }

    /// Collects the response body into `region`, whose free capacity bounds it. It waits until the
    /// body ends or no longer fits, so it never gives [`Collect::More`].
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        self.connection.collect(self.stream, region).await
    }

    /// The bytes of the response body that the client gave so far.
    pub fn delivered(&self) -> u64 {
        let stream = self.stream;
        self.connection
            .look(|core| core.client().map_or(0, |client| client.delivered(stream)))
            .unwrap_or(0)
    }

    /// Gives `read` what the TLS handshake of the connection negotiated, as
    /// [`Client::negotiated`] does.
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        self.connection.negotiated_or_none(read)
    }

    /// The smoothed round-trip time of the connection, with the datagrams that it sent and the
    /// packets that it lost, or `None` before its first round-trip sample.
    pub(crate) fn path(&self) -> Option<(core::time::Duration, (u64, u64))> {
        let (traffic, recovery) = self.connection.statistics().ok()?;
        Some((recovery.smoothed_rtt?, (traffic.sent_datagrams, recovery.packets_lost)))
    }
}

impl<S: Socket> Drop for Sent<S> {
    fn drop(&mut self) {
        let stream = self.stream;
        // A connection that ended ends each request itself.
        let _ended = self.connection.http_now(|core, _, _| {
            core.client()?.cancel(stream);
            Ok(())
        });
    }
}

impl<S: Socket> Exchange<S> {
    /// Gives `read` what the TLS handshake of the connection negotiated, and gives what `read`
    /// gives. `read` runs under the lock of the endpoint, so it must not call the connection or
    /// one of its exchanges. After the end of the connection, it gets `None`.
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        self.connection.negotiated_or_none(read)
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the
    /// exporter of the connection, as [`quic::Connection::export`] does.
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        self.connection.export(label, context, output)
    }
}

/// One exchange of a server that listens for each version: HTTP/1.1 or HTTP/2 on a stream of a
/// transport, or HTTP/3 on QUIC. One handler serves each version with it. Each call has the
/// rules of the exchange of its version.
pub enum Any<B: Share<Connection = server::Http>, S: Socket> {
    /// HTTP/1.1 or HTTP/2.
    Stream(StreamExchange<B>),
    /// HTTP/3.
    Quic(Exchange<S>),
}

impl<B: Share<Connection = server::Http>, S: Socket> fmt::Debug for Any<B, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream(exchange) => f.debug_tuple("Stream").field(exchange).finish(),
            Self::Quic(exchange) => f.debug_tuple("Quic").field(exchange).finish(),
        }
    }
}

/// The call of an exchange of one of the versions. It polls the call in its place, so the arguments of
/// the call move one time: a small response has no time for a second move.
enum Either<A, B> {
    Stream(A),
    Quic(B),
}

impl<A: Future, B: Future<Output = A::Output>> Future for Either<A, B> {
    type Output = A::Output;

    #[expect(unsafe_code, reason = "the call stays in its pinned place")]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<A::Output> {
        // SAFETY: the call is pinned with its enum: nothing moves it out, and the enum has no `Drop`.
        unsafe {
            match self.get_unchecked_mut() {
                Self::Stream(call) => Pin::new_unchecked(call).poll(cx),
                Self::Quic(call) => Pin::new_unchecked(call).poll(cx),
            }
        }
    }
}

/// Runs `$call` on the exchange of each version, as `$exchange`.
macro_rules! each {
    ($any:expr, $exchange:ident => $call:expr) => {
        match $any {
            Any::Stream($exchange) => $call,
            Any::Quic($exchange) => $call,
        }
    };
}

impl<B: Share<Connection = server::Http>, S: Socket> Any<B, S> {
    /// The head of the request.
    pub fn head(&self) -> &RequestHead {
        each!(self, exchange => exchange.head())
    }

    /// Waits until the request cannot be the replay of an attacker, as [`Exchange::established`]
    /// does on HTTP/3. HTTP/1.1 and HTTP/2 take no early data, so they do not wait.
    pub async fn established(&self) -> Result<(), Error> {
        match self {
            Self::Stream(_) => Ok(()),
            Self::Quic(exchange) => exchange.established().await,
        }
    }

    /// Accepts the request body before the response head: a request that waits for
    /// `100 Continue` gets it now.
    pub async fn accept(&mut self) -> Result<(), Error> {
        each!(self, exchange => exchange.accept().await)
    }

    /// Sends the head of `response`.
    pub async fn respond(&mut self, response: &Response<'_>) -> Result<(), Error> {
        each!(self, exchange => exchange.respond(response).await)
    }

    /// Sends a whole response: its head, with the length of `data`, and `data` as its body.
    pub fn respond_with(
        &mut self,
        status: Status,
        fields: &[Field<'_>],
        data: &Lease,
    ) -> impl Future<Output = Result<(), Error>> {
        match self {
            Self::Stream(exchange) => Either::Stream(exchange.respond_with(status, fields, data)),
            Self::Quic(exchange) => Either::Quic(exchange.respond_with(status, fields, data)),
        }
    }

    /// Sends a streaming head: on HTTP/1.1, only chunked framing carries trailers.
    pub async fn respond_streaming(&mut self, response: &Response<'_>) -> Result<(), Error> {
        each!(self, exchange => exchange.respond_streaming(response).await)
    }

    /// Queues `data` as the next bytes of the response body, with no copy.
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        each!(self, exchange => exchange.write(data).await)
    }

    /// Ends the response body.
    pub async fn finish(&mut self) -> Result<(), Error> {
        each!(self, exchange => exchange.finish().await)
    }

    /// Ends the response body with `trailers`.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        each!(self, exchange => exchange.finish_with_trailers(trailers).await)
    }

    /// Gives the next part of the request body as a view of its received region, or its end.
    pub async fn next(&mut self) -> Result<Part, Error> {
        each!(self, exchange => exchange.next().await)
    }

    /// Copies the next bytes of the request body into the free capacity of `region`, or gives its
    /// outcome after its last byte.
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read, Error> {
        each!(self, exchange => exchange.read_into(region).await)
    }

    /// Collects the request body into `region`, whose free capacity bounds it.
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        each!(self, exchange => exchange.collect(region).await)
    }

    /// Cancels the exchange: the client sees an incomplete response, never a complete one.
    pub fn cancel(&mut self) {
        each!(self, exchange => exchange.cancel());
    }

    /// Gives the response the priority `priority` (RFC 9218): on HTTP/2 and HTTP/3, the
    /// connection sends it in the order of its priority from the next frame. HTTP/1.1 carries one
    /// stream at a time, so there it changes nothing.
    pub fn prioritize(&mut self, priority: Priority) {
        each!(self, exchange => exchange.prioritize(priority));
    }

    /// How much of the response the transport accepted, or on HTTP/3 the peer acknowledged, or
    /// `None` before the response.
    pub fn delivery(&self) -> Option<Delivery> {
        each!(self, exchange => exchange.delivery())
    }

    /// Gives `read` what the TLS handshake negotiated, or `None` over TCP, and gives what `read`
    /// gives. `read` must not call the connection or one of its exchanges.
    pub fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        each!(self, exchange => exchange.negotiated(read))
    }

    /// Derives `output.len()` bytes of keying material with `label` and `context` from the regular
    /// exporter of the connection of the exchange.
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        each!(self, exchange => exchange.export(label, context, output))
    }
}

/// The streaming request body of each version that a mounted handler reads.
#[cfg(feature = "http")]
pub enum AnyIncoming<B: Share<Connection = server::Http>, S: Socket> {
    /// HTTP/1.1 or HTTP/2.
    Stream(StreamIncoming<B>),
    /// HTTP/3.
    Quic(Incoming<S>),
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>, S: Socket> fmt::Debug for AnyIncoming<B, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream(body) => f.debug_tuple("Stream").field(body).finish(),
            Self::Quic(body) => f.debug_tuple("Quic").field(body).finish(),
        }
    }
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>, S: Socket> http::Body for AnyIncoming<B, S> {
    async fn next(&mut self) -> Result<Part, Error> {
        match self {
            Self::Stream(body) => body.next().await,
            Self::Quic(body) => body.next().await,
        }
    }
}

#[cfg(feature = "tower")]
impl<B: Share<Connection = server::Http>, S: Socket> AnyIncoming<B, S> {
    /// Polls the next part of the body, for a reader that cannot await. `timer` is the timer of a
    /// read of HTTP/1.1 or HTTP/2, which the caller keeps between its polls.
    pub fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
        timer: core::pin::Pin<&mut B::Timer>,
    ) -> Poll<Result<Part, Error>> {
        match self {
            Self::Stream(body) => body.poll_next(cx, timer),
            Self::Quic(body) => body.poll_next(cx),
        }
    }
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>, S: Socket> Any<B, S> {
    fn body(&self) -> (AnyIncoming<B, S>, Arc<()>) {
        match self {
            Self::Stream(exchange) => {
                let (body, held) = exchange.body();
                (AnyIncoming::Stream(body), held)
            }
            Self::Quic(exchange) => {
                let (body, held) = exchange.body();
                (AnyIncoming::Quic(body), held)
            }
        }
    }

    /// Serves the exchange with the mounted `handler`, as
    /// [`bind::server::Exchange::mount`](crate::bind::server::Exchange::mount) does.
    pub fn mount<H, F, T>(
        self,
        adapter: &Adapter,
        handler: &H,
    ) -> impl Future<Output = Result<(), Error>> + use<B, S, H, F, T>
    where
        H: Fn(http::Request<AnyIncoming<B, S>>) -> F,
        F: Future<Output = Result<http::Response<T>, Error>>,
        T: http::Body,
    {
        let (body, held) = self.body();
        adapter.mount(self, body, held, handler)
    }

    /// Serves the exchange with a clone of the Tower `service`, as
    /// [`bind::server::Exchange::mount_tower`](crate::bind::server::Exchange::mount_tower) does.
    #[cfg(feature = "tower")]
    pub fn mount_tower<Svc, M, R, T>(
        self,
        adapter: &Adapter,
        service: &Svc,
        reader: M,
    ) -> impl Future<Output = Result<(), Error>> + use<B, S, Svc, M, R, T>
    where
        Svc: Service<http::Request<RequestBody<R>>, Response = http::Response<T>> + Clone,
        M: FnOnce(AnyIncoming<B, S>) -> R,
        R: ReadBody,
        T: tower::Body,
    {
        let (body, held) = self.body();
        adapter.mount_tower(self, reader(body), held, service)
    }
}

#[cfg(feature = "http")]
impl<B: Share<Connection = server::Http>, S: Socket> Respond for Any<B, S> {
    same_calls!();

    async fn yield_now(&mut self) {
        each!(self, exchange => Respond::yield_now(exchange).await);
    }
}
