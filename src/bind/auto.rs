//! The automatic client: one request call over HTTP/1.1, HTTP/2, and HTTP/3, on the transports of
//! a binding.
//!
//! [`Client::send`] takes a connection of its pool, or makes one: it resolves the name, plans the
//! candidates with the selection policy of the core, races QUIC and TCP with TLS, and puts the
//! winner in the pool. With a stub resolver of the dialer, the HTTPS records of the name (RFC 9460)
//! give the endpoints of the origin, so its first connection can use HTTP/3, and their Encrypted
//! Client Hello configurations, so the network does not see the name. Each step is a policy
//! of the core: the [`Pool`], the [`Selector`], and the race of [`client::establish`]. This module
//! adds the effects of the binding, through its [`Dialer`], and one [`Sent`] type for the request
//! in flight. Each pooled HTTP/2 connection owns one driver task. With the `websocket` feature,
//! [`Client::websocket`] opens a WebSocket on a connection of the pool, or on one of its own.

use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::pin::{Pin, pin};
use core::sync::SyncView;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::io;
use std::sync::Arc;

use super::client::{Http as Tls, Http1, Http2, Selected as Version};
use super::quic::http3::{self, Client as Http3, Sent as Http3Sent};
use super::quic::{Endpoint as Quic, Socket as Udp};
use super::{Share, Transport};
use crate::body::{Collect, Part, Read};
use crate::buffer::{BufferMut, Lease, WriteLoan};
use crate::capacity::{Budget, Permit};
use crate::client::establish::{Candidate, ConnectError, Dial, Operation, Step, Transport as Way};
use crate::client::follow::{Follow, Next as Follows, Replay};
use crate::client::pool::{self, Id, KeyExchange, Pool};
use crate::client::select::{self, Origin, Policy, Report, Selected, Selector, Service, Versions};
use crate::client::{self, Informational, ResponseDeadline, proxy};
#[cfg(feature = "dns")]
use crate::dns::{self, Resolution, wire::NameBuf};
use crate::drive::{Error, Kind, misuse, storage};
use crate::host::Pools;
use crate::message::{ResponseHead, Version as Protocol};
use crate::quic;
use crate::time::Instant;
use crate::tls::{self, ClientConfig};
use crate::value::{Authority, Field, Host, Scheme};
#[cfg(feature = "websocket")]
use crate::websocket::Opening;

#[cfg(feature = "websocket")]
mod websocket;
#[cfg(feature = "websocket")]
pub use websocket::Upgraded;

/// With no `websocket` feature, no request opens a socket.
#[cfg(not(feature = "websocket"))]
type Opening<'a> = &'a !;

const ENDED: Error = Error::new(Kind::Misuse, "the client is closed");
const ROOM: Error = Error::new(Kind::Overload, "the budget refused the state of the client");
const WAITERS: Error = Error::new(Kind::Overload, "too many requests wait for a connection");
const EXPIRED: Error = Error::new(Kind::Deadline, "the deadline came before a connection was ready");
const NO_ADDRESS: Error = Error::new(Kind::Unsupported, "the name has no address");
const UNANSWERED: &str = "no address of the origin answered";
const NO_QUIC: Error = Error::new(Kind::Unsupported, "the client has no QUIC endpoint");
const TRAILERS: Error = Error::new(
    Kind::Unsupported,
    "a request body that ended with trailers does not go again",
);
const RETAINED: Error = Error::new(
    Kind::Overload,
    "the retained request body has more regions than its limit",
);

/// The regions of a [`Body::Retained`](crate::client::follow::Body::Retained) request body that a
/// request keeps for its next attempt. Give larger regions for a body with more.
const RETAINED_MAX: usize = 64;

/// The most AliasMode records that one lookup follows. RFC 9460, section 10.2, recommends no zone
/// that needs more than 8 aliases.
#[cfg(feature = "dns")]
const ALIASES_MAX: usize = 8;

/// What the lookup of a name found.
#[derive(Default)]
struct Found {
    /// The addresses of the name.
    addresses: Vec<SocketAddr>,
    /// The endpoints of its HTTPS records, the most preferred first.
    endpoints: Vec<Endpoint>,
    /// Whether each endpoint has Encrypted Client Hello configurations. Then no connection goes to
    /// another address, where the network could see the name (RFC 9848, section 5.1).
    reliant: bool,
}

/// One endpoint of the HTTPS records of a name.
struct Endpoint {
    versions: Versions,
    addresses: Vec<SocketAddr>,
    /// The TLS configuration of an endpoint with Encrypted Client Hello configurations.
    tls: Option<ClientConfig>,
}

/// The effects of a binding that the automatic client needs, beside the transport of its TCP
/// connections. A binding implements it one time, and gives the client its own name.
pub trait Dialer: Clone {
    /// The UDP socket of the QUIC endpoint of the binding.
    type Udp: Udp;
    /// The transport of one TCP connection of the client.
    type Tcp: super::client::Spawn<Connection = client::Http>;

    /// Connects a TCP stream to `peer`. A future that drops closes its socket.
    fn connect(&self, peer: SocketAddr)
    -> impl Future<Output = Result<<Self::Tcp as Transport>::Stream, ConnectError>>;

    /// The addresses of `host` at `port`, from the resolver of the host, at most `dial`
    /// allows. The lookup spends one work unit of `operation`. The client ends the wait at the
    /// deadline of `operation`.
    fn lookup(
        &self,
        host: &str,
        port: u16,
        dial: &Dial,
        operation: &mut Operation,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, ConnectError>>;

    /// The local address that the host selects for `peer`, with no packet: the key of the
    /// network. A new key starts with no learned state. By default, the local address of a UDP
    /// socket of the system that connects to `peer`, which sends nothing.
    fn network(&self, peer: SocketAddr) -> io::Result<SocketAddr> {
        let any = if peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let socket = std::net::UdpSocket::bind((any, 0))?;
        socket.connect(peer)?;
        socket.local_addr()
    }

    /// The QUIC endpoint of the client, or `None` for a client with no HTTP/3.
    fn endpoint(&self) -> Option<&Quic<Self::Udp>>;

    /// The lookup of `name` for `records` on the stub resolver of the binding, which ends by
    /// `deadline`, or `None` with no stub resolver: then the client calls [`lookup`](Self::lookup).
    #[cfg(feature = "dns")]
    fn resolve(
        &self,
        name: &NameBuf,
        records: dns::Records,
        deadline: crate::time::Deadline,
    ) -> Option<impl Future<Output = Result<Resolution, Error>>> {
        let _unused = (name, records, deadline);
        None::<core::future::Pending<_>>
    }
}

/// The configuration of a [`Client`].
#[derive(Clone, Debug)]
pub struct Config {
    /// The TLS configuration sets the trust roots, client identity, key exchange and cipher suites.
    /// List only `h3` in its protocols for HTTP/3: QUIC offers them, and TCP offers `h2` and
    /// `http/1.1` as the policy allows. With a second protocol, no request goes as early data.
    pub tls: ClientConfig,
    /// The limits of each HTTP/1.1 and HTTP/2 connection.
    pub limits: client::Limits,
    /// The limits of each TLS connection over TCP.
    pub tls_limits: tls::Limits,
    /// The limits of each QUIC connection.
    pub quic_limits: quic::Limits,
    /// The HTTP/3 limits of each QUIC connection.
    pub http3: http3::Settings,
    /// The bounds of the pool. Its connections also bound the requests that wait at one time.
    pub pool: pool::Limits,
    /// The bounds of the learned state.
    pub select: select::Limits,
    /// The addresses of one lookup at most, and the delay of a candidate with no learned time.
    pub dial: Dial,
    /// The versions that a request can use, and its least key exchange.
    pub policy: Policy,
    /// The privacy partition of each request, at most 32 bytes.
    pub partition: Vec<u8>,
    /// Addresses for names, which answer the lookup of their name with no resolver: each name
    /// in lowercase, and its addresses. The port of the request replaces their port.
    pub resolve: Vec<(Vec<u8>, Vec<SocketAddr>)>,
    /// The budget of each connection, of the pool, and of the learned state.
    pub budget: Budget,
}

impl Config {
    /// A client with `tls` and `budget`, and the default of each limit: [`client::Limits`],
    /// [`tls::Limits`], [`quic::Limits`], and [`http3::Settings::CLIENT`]. Each version can
    /// serve a request, a classical key exchange is enough, and the requests have no partition.
    /// Change a field with `..Config::new(tls, budget)`.
    #[must_use]
    pub fn new(tls: ClientConfig, budget: Budget) -> Self {
        Self {
            tls,
            limits: client::Limits::DEFAULT,
            tls_limits: tls::Limits::DEFAULT,
            quic_limits: quic::Limits::DEFAULT,
            http3: http3::Settings::CLIENT,
            pool: pool::Limits::default(),
            select: select::Limits::default(),
            dial: Dial::default(),
            policy: Policy {
                versions: Versions::ALL,
                need: KeyExchange::Classical,
            },
            partition: Vec::new(),
            resolve: Vec::new(),
            budget,
        }
    }
}

/// A connection in the pool.
enum Conn<D: Dialer> {
    /// `None` while a request holds it.
    Http1(Option<Http1<D::Tcp>>),
    Http2(Http2<D::Tcp>),
    Http3(Http3<D::Udp>),
}

/// The QUIC attempt that had no result when a TCP candidate won, and the origin that it serves.
struct Late<D: Dialer> {
    client: Http3<D::Udp>,
    started: Instant,
    peer: SocketAddr,
    https: bool,
    authority: Vec<u8>,
    network: [u8; 16],
    _charge: Permit,
}

/// The state that the handles of a client share, under one lock.
struct Inner<D: Dialer> {
    config: Config,
    pool: Pool<Conn<D>>,
    selector: Selector,
    waiters: Vec<Waker>,
    /// The origin key of each race in flight.
    racing: Vec<Vec<u8>>,
    late: Vec<Late<D>>,
    /// The key of the network of the last race.
    network: [u8; 16],
    _charges: [Permit; 3],
    closed: bool,
}

/// The automatic client of a binding. Clones share its pool and its learned state. See the
/// [module](self).
pub struct Client<D: Dialer> {
    dialer: D,
    proxy: Option<Arc<proxy::Policy>>,
    pools: Pools,
    shared: <D::Tcp as Share>::Shared<Inner<D>>,
}

impl<D: Dialer> Clone for Client<D> {
    fn clone(&self) -> Self {
        Self {
            dialer: self.dialer.clone(),
            proxy: self.proxy.clone(),
            pools: self.pools.clone(),
            shared: self.shared.clone(),
        }
    }
}

impl<D: Dialer> core::fmt::Debug for Client<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// What a request does next.
enum Next<D: Dialer> {
    Take(Id, Conn<D>, Report),
    Race(Vec<u8>),
}

/// The key of a network: the local IP address, in its IPv6 form.
fn network_key(local: IpAddr) -> [u8; 16] {
    match local {
        IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
        IpAddr::V6(address) => address.octets(),
    }
}

/// The origin of a request of `authority`, in `partition` on `network`.
fn origin<'a>(
    https: bool,
    authority: Authority<'a>,
    proxy: Option<proxy::Id>,
    partition: &'a [u8],
    network: &'a [u8; 16],
) -> Origin<'a> {
    Origin {
        scheme: if https { Scheme::HTTPS } else { Scheme::HTTP },
        authority,
        partition,
        proxy,
        network,
    }
}

impl<D: Dialer> Inner<D> {
    fn wake(&mut self) {
        self.waiters.drain(..).for_each(Waker::wake);
    }

    /// Takes the end of each late QUIC attempt that has one: a connection that completed goes in
    /// the pool with no exchange.
    fn take_late(&mut self, cx: &Context<'_>, now: Instant) {
        let mut at = 0;
        while let Some(late) = self.late.get(at) {
            let Poll::Ready(end) = late.client.established(cx) else {
                at += 1;
                continue;
            };
            let late = self.late.swap_remove(at);
            let (end, completed) = match end {
                Ok(completed) => (Ok(()), completed),
                Err(error) => (Err(error), now),
            };
            let origin = origin(
                late.https,
                Authority(&late.authority),
                None,
                &self.config.partition,
                &late.network,
            );
            self.selector
                .late(&origin, late.started, end.map_err(ConnectError::Operation), completed);
            if end.is_ok() {
                let key = origin.key(Protocol::Http3);
                let exchange = late.client.negotiated(exchange);
                let capacity = capacity(&self.config, Protocol::Http3);
                if let Ok(id) = self
                    .pool
                    .insert(&key, late.peer, exchange, capacity, Conn::Http3(late.client), now)
                {
                    let _close = self.pool.release(id, now);
                }
            }
        }
    }

    /// Decides what a request of the origin does now, or makes `cx` wake when a connection or a
    /// race ends. `socket` has the versions that can carry the socket that the request opens.
    fn next(
        &mut self,
        https: bool,
        authority: Authority<'_>,
        proxy: Option<proxy::Id>,
        socket: Option<Versions>,
        cx: &Context<'_>,
        now: Instant,
    ) -> Result<Option<Next<D>>, Error> {
        if self.closed {
            return Err(ENDED);
        }
        self.take_late(cx, now);
        while self.pool.expire(now).is_some() {}
        if let Some((id, conn, report)) = self.pooled(https, authority, proxy, socket, &[], now) {
            return Ok(Some(Next::Take(id, conn, report)));
        }
        // A socket takes a whole HTTP/1.1 connection, so it shares the race of no other request.
        if socket.is_some_and(|versions| versions.has(Protocol::Http11)) {
            return Ok(Some(Next::Race(Vec::new())));
        }
        let (policy, partition) = (self.config.policy, self.config.partition.as_slice());
        let origin = origin(https, authority, proxy, partition, &self.network);
        let multiplexed = [Protocol::Http2, Protocol::Http3]
            .into_iter()
            .any(|version| self.pool.holds(&origin.key(version), policy.need, now));
        let racing = pool::origin_bytes(origin.scheme, authority, partition, origin.proxy)
            .map(|(bytes, _)| bytes.collect::<Vec<u8>>())
            .ok_or(misuse("a request needs an authority with a port or a known scheme"))?;
        if !multiplexed && !self.racing.contains(&racing) {
            if self.racing.len() == self.racing.capacity() {
                return Err(WAITERS);
            }
            self.racing.push(racing.clone());
            return Ok(Some(Next::Race(racing)));
        }
        if !self.waiters.iter().any(|waiter| waiter.will_wake(cx.waker())) {
            if self.waiters.len() == self.waiters.capacity() {
                return Err(WAITERS);
            }
            self.waiters.push(cx.waker().clone());
        }
        Ok(None)
    }

    /// A connection of the pool that takes a request of the origin now, as [`Selector::pooled`]
    /// gives it. With `addresses`, an HTTP/2 or HTTP/3 connection of another name to one of them
    /// serves the request when its certificate covers the host of the origin.
    fn pooled(
        &mut self,
        https: bool,
        authority: Authority<'_>,
        proxy: Option<proxy::Id>,
        socket: Option<Versions>,
        addresses: &[SocketAddr],
        now: Instant,
    ) -> Option<(Id, Conn<D>, Report)> {
        let name = match authority.host() {
            Host::Name(name) => core::str::from_utf8(name).ok(),
            Host::Ip(_) => None,
        };
        let covered = |negotiated: Option<tls::Negotiated<'_>>| {
            let peer = negotiated.and_then(|negotiated| negotiated.peer);
            peer.zip(name).is_some_and(|(peer, name)| peer.covers(name))
        };
        let covers = |conn: &Conn<D>| match conn {
            Conn::Http1(_) => false,
            Conn::Http2(client) => client.negotiated(covered),
            Conn::Http3(client) => client.negotiated(covered),
        };
        let mut policy = self.config.policy;
        policy.versions = socket.unwrap_or(policy.versions);
        let origin = origin(https, authority, proxy, &self.config.partition, &self.network);
        let report = (self.selector).pooled(&mut self.pool, &origin, policy, addresses, now, covers)?;
        let Selected::Pooled(id) = report.selected else {
            return None;
        };
        let conn = match self.pool.get(id).expect("the pool gave the connection") {
            Conn::Http1(held) => Conn::Http1(held.take()),
            Conn::Http2(client) => Conn::Http2(client.clone()),
            Conn::Http3(client) => Conn::Http3(client.clone()),
        };
        Some((id, conn, report))
    }

    /// Ends the exchange of `id`: `conn` goes back to its place, or leaves the pool when it ended.
    fn give_back(&mut self, id: Id, mut conn: Option<Conn<D>>, now: Instant) {
        let ended = match (&mut conn, self.pool.get(id)) {
            // The check leaves the rest of the exchange, and a receive on the idle connection, which
            // sees its end. A socket kept its connection.
            (Some(Conn::Http1(client)), _) => !client.as_mut().is_some_and(Http1::alive),
            (_, Some(Conn::Http2(client))) => client.ended(),
            (_, Some(Conn::Http3(client))) => client.ended(),
            _ => false,
        };
        if ended {
            self.pool.remove(id);
        } else {
            if let (Some(Conn::Http1(held)), Some(Conn::Http1(client))) = (self.pool.get(id), conn) {
                *held = client;
            }
            let _close = self.pool.release(id, now);
        }
        self.wake();
    }
}

/// The exchanges that a connection of `version` carries at one time: the streams that the
/// client keeps for it.
fn capacity(config: &Config, version: Protocol) -> core::num::NonZeroU32 {
    let streams = match version {
        Protocol::Http2 => config.limits.h2.settings.max_concurrent_streams,
        Protocol::Http3 => u32::try_from(config.http3.limits.requests).unwrap_or(u32::MAX),
        _ => 1,
    };
    core::num::NonZeroU32::new(streams).unwrap_or(core::num::NonZeroU32::MIN)
}

/// The error of a lookup or of a race. `failed` is its reason, unless this host had no room.
fn plain(error: ConnectError, failed: &'static str) -> Error {
    match error {
        ConnectError::Operation(error) => error,
        ConnectError::Io(io::ErrorKind::OutOfMemory | io::ErrorKind::TooManyOpenFiles) => Error::new(
            Kind::Overload,
            "the host has no memory or no free descriptor for one more connection",
        ),
        ConnectError::Io(_) => Error::new(Kind::Unsupported, failed),
    }
}

/// The key exchange of a connection from its negotiated facts. A connection with no TLS is
/// classical.
fn exchange(negotiated: Option<tls::Negotiated<'_>>) -> KeyExchange {
    negotiated.map_or(KeyExchange::Classical, |negotiated| KeyExchange::from(negotiated.group))
}

/// One attempt of a race: a TCP connect with its TLS handshake, or a QUIC handshake.
enum Attempt<T, D: Dialer> {
    Tcp { future: Pin<Box<T>>, _charge: Permit },
    Quic(Http3<D::Udp>, Early<D>),
}

/// The request of a race that went as early data on a QUIC attempt. It resets its stream when the
/// attempt does not win.
type Early<D> = Option<Http3Sent<<D as Dialer>::Udp>>;

/// Sends a request with `$send` on `$client`, the client of `$conn`. A refusal gives the connection
/// back, for its place.
macro_rules! start {
    ($conn:expr, $client:ident => $send:expr) => {
        match $conn {
            Conn::Http1(Some(mut $client)) => match $send.await {
                Ok(()) => Ok(Leg::Http1(SyncView::new(Some($client)))),
                Err(error) => Err((Some(Conn::Http1(Some($client))), error)),
            },
            Conn::Http1(None) => Err((None, misuse("a request holds the HTTP/1.1 connection"))),
            Conn::Http2($client) => match $send.await {
                Ok(exchange) => Ok(Leg::Http2(exchange)),
                Err(error) => Err((Some(Conn::Http2($client)), error)),
            },
            Conn::Http3($client) => match $send.await {
                Ok(sent) => Ok(Leg::Http3(sent)),
                Err(error) => Err((Some(Conn::Http3($client)), error)),
            },
        }
    };
}

/// The connection that won a race. A TCP connection has the time of its connect.
enum Won<D: Dialer> {
    Tcp(Version<D::Tcp>, Duration),
    Quic(Http3<D::Udp>, Early<D>),
}

impl<D: Dialer> Client<D> {
    /// Makes a client with `dialer`, the effects of its binding, and `config`. `pools` give the
    /// receive regions of its TCP connections. Refuses with [`Kind::Overload`] when the budget of
    /// `config` refuses the pool or the learned state.
    pub fn new(dialer: D, config: Config, pools: Pools) -> Result<Self, Error> {
        let budget = config.budget.clone();
        let slots = config.pool.connections_max.get();
        let (waiters, waiting) = storage(slots, &budget).ok_or(ROOM)?;
        let (racing, races) = storage(slots, &budget).ok_or(ROOM)?;
        let (late, lates) = storage(slots, &budget).ok_or(ROOM)?;
        let inner = Inner {
            pool: Pool::new(config.pool, &budget)?,
            selector: Selector::new(config.select, &budget)?,
            config,
            waiters,
            racing,
            late,
            network: [0; 16],
            _charges: [waiting, races, lates],
            closed: false,
        };
        Ok(Self {
            dialer,
            proxy: None,
            pools,
            shared: D::Tcp::share(inner),
        })
    }

    /// Ask `policy` for each request, including each new request from a redirect.
    /// The default route is direct. The client never reads environment variables.
    #[must_use]
    pub fn with_proxy_policy(mut self, policy: Arc<proxy::Policy>) -> Self {
        self.proxy = Some(policy);
        self
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner<D>) -> R) -> R {
        D::Tcp::with(&self.shared, f)
    }

    /// Sends the request of `follow` to its origin, under `operation`: its deadline covers each
    /// lookup, race, response head, and byte of the body, and each lookup, connection attempt,
    /// redirect, and new attempt spends one of its work units.
    ///
    /// A connection of the pool that takes the request comes first, with no handshake. When it ends
    /// before a byte of the request went, the request takes another one. Else the request waits for
    /// the race of another request of its origin, or for a stream of an HTTP/2 or HTTP/3 connection
    /// of its origin, or races a new connection, as the selection page says. The egress policy of
    /// `follow` sees the addresses of each new connection, and the address of a pooled one. Gives
    /// the request in flight: send its body with [`Sent::write`], and read the response with its
    /// other calls. [`Sent::report`] says which connection it took, and why.
    ///
    /// The request follows the rules of `follow`: [`Sent::response`] follows each redirect, and
    /// a failure before the response head sends the request again when
    /// [`Follow::again`] allows it.
    ///
    /// With [`Replay::Early`], a request with no body that starts a QUIC attempt goes as early data
    /// when a session of the origin permits it. When a TCP candidate wins the race, the request
    /// goes again on it. A request with a body goes after the handshake, because the caller writes
    /// its body then. A policy that needs [`KeyExchange::Hybrid`] sends no early data, because the
    /// keys of early data come from the key exchange of an earlier connection.
    ///
    /// Refuses with [`Kind::Misuse`] for a scheme other than `http` and `https` and after the
    /// close, with [`Kind::Deadline`] at the deadline of `operation`, with [`Kind::Trust`] when a
    /// trust check of a candidate fails or the egress policy refuses, with [`Kind::Unsupported`]
    /// when no address answers, with [`Kind::Overload`] when the host has no room for one more
    /// connection, and as the race and the client of the connection refuse.
    pub async fn send<'a>(&self, follow: Follow<'a>, operation: &'a mut Operation) -> Result<Sent<'a, D>, Error> {
        let (leased, report) = loop {
            match self.attempt(&follow, None, operation).await {
                Ok(attempt) => break attempt,
                Err(error) => follow.again(error, operation, D::Tcp::now())?,
            }
        };
        Ok(Sent {
            leased,
            report,
            follow,
            operation,
            body: None,
            ended: Ended::Open,
        })
    }

    /// Sends the request of `follow` now on a connection of the pool, or on a new one. With
    /// `opening`, the request opens a socket.
    async fn attempt(
        &self,
        follow: &Follow<'_>,
        opening: Option<&Opening<'_>>,
        operation: &mut Operation,
    ) -> Result<(Leased<D>, Report), Error> {
        let (scheme, request) = (follow.scheme(), follow.request());
        let https = scheme == Scheme::HTTPS;
        if !https && scheme != Scheme::HTTP {
            return Err(misuse("the client sends only http and https requests"));
        }
        operation.check(D::Tcp::now())?;
        proxy::check(request.fields)?;
        let authority = request.authority;
        let route = self
            .proxy
            .as_ref()
            .map_or(Ok(None), |policy| policy(scheme, authority))?;
        let id = route.as_ref().map(proxy::Proxy::id);
        let advertise = if https && route.is_none() {
            let budget = self.with(|inner| inner.config.budget.clone());
            let (mut owned, charge) = storage(authority.as_bytes().len(), &budget).ok_or(ROOM)?;
            owned.extend_from_slice(authority.as_bytes());
            Some((owned, charge))
        } else {
            None
        };
        let deadline = operation.deadline();
        let mut socket = opening.map(|_| self.with(|inner| inner.config.policy.versions));
        loop {
            let mut timer = pin!(<D::Tcp as Transport>::Timer::default());
            let next = poll_fn(|cx| {
                if let Some(next) = self.with(|inner| inner.next(https, authority, id, socket, cx, D::Tcp::now()))? {
                    return Poll::Ready(Ok(next));
                }
                match D::Tcp::expired(cx, deadline, timer.as_mut()) {
                    Ok(false) => Poll::Pending,
                    Ok(true) => Poll::Ready(Err(EXPIRED)),
                    Err(error) => Poll::Ready(Err(error)),
                }
            })
            .await?;
            let ((id, mut conn, report), early) = match next {
                Next::Take(id, conn, report) => ((id, conn, report), None),
                Next::Race(racing) => {
                    let done = DropGuard::new(racing, |racing| {
                        self.with(|inner| {
                            inner.racing.retain(|key| *key != racing);
                            inner.wake();
                        });
                    });
                    let raced = self
                        .race(https, authority, route.as_ref(), socket, follow, operation)
                        .await
                        .map_err(|error| {
                            if route.is_some() && error.kind() == Kind::Deadline {
                                proxy::SETUP_DEADLINE
                            } else {
                                error
                            }
                        });
                    drop(done);
                    raced?
                }
            };
            let alive = match &mut conn {
                Conn::Http1(client) => client.as_mut().is_some_and(Http1::alive),
                Conn::Http2(client) => !client.ended(),
                Conn::Http3(client) => !client.ended(),
            };
            if !alive {
                self.with(|inner| inner.pool.remove(id));
                continue;
            }
            // A request that drops before its start gives its place back.
            let placed = DropGuard::new(id, |id| self.with(|inner| inner.give_back(id, None, D::Tcp::now())));
            // Another request, with another egress policy or none, can have made a pooled connection.
            let admitted = match (report.selected, &route) {
                (Selected::New(_), _) => Ok(()),
                (_, Some(proxy)) if proxy.resolution() == proxy::Resolution::Proxy => follow.admits(&[]),
                _ => follow.admits(&[report.peer]),
            };
            let deadline = ResponseDeadline::from(&*operation);
            let leg = match (admitted, early, opening) {
                (Err(error), ..) => Err((Some(conn), error)),
                (_, Some(sent), _) => Ok(Leg::Http3(sent)),
                #[cfg(feature = "websocket")]
                (.., Some(opening)) => start!(conn, client => client.send_opening(opening, deadline)),
                _ => start!(conn, client => client.send(&request, deadline)),
            };
            let id = DropGuard::dismiss(placed);
            let leg = match leg {
                Ok(leg) => leg,
                Err((conn, error)) => {
                    let unsent = match &conn {
                        Some(Conn::Http1(client)) => client.as_ref().is_some_and(Http1::unsent),
                        Some(Conn::Http2(client)) => client.ended(),
                        Some(Conn::Http3(client)) => client.ended(),
                        None => false,
                    };
                    self.with(|inner| inner.give_back(id, conn, D::Tcp::now()));
                    // The pooled connection ended before a byte of the request went, so the request
                    // takes another one.
                    if unsent && matches!(report.selected, Selected::Pooled(_)) {
                        continue;
                    }
                    if let Some(versions) = &mut socket
                        && versions.has(Protocol::Http11)
                        && error == client::NO_PROTOCOL
                    {
                        *versions = Versions::only(Protocol::Http11);
                        continue;
                    }
                    return Err(error);
                }
            };
            let leased = Leased {
                leg,
                id,
                client: self.clone(),
                advertise,
            };
            return Ok((leased, report));
        }
    }

    /// The addresses of `host` at `port`: from the configured addresses of the name, or from the
    /// lookup of the dialer. With `https` and a stub resolver, also the endpoints of the HTTPS
    /// records of the name.
    async fn lookup(&self, host: Host<'_>, port: u16, https: bool, operation: &mut Operation) -> Result<Found, Error> {
        let found = |addresses| Found {
            addresses,
            ..Found::default()
        };
        let name = match host {
            Host::Ip(address) => return Ok(found(vec![SocketAddr::new(address, port)])),
            Host::Name(name) => name,
        };
        let (fixed, dial) = self.with(|inner| {
            let fixed = inner
                .config
                .resolve
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name));
            let fixed = fixed.map(|(_, addresses)| {
                addresses
                    .iter()
                    .map(|address| SocketAddr::new(address.ip(), port))
                    .collect()
            });
            (fixed, inner.config.dial)
        });
        if let Some(addresses) = fixed {
            return Ok(found(addresses));
        }
        #[cfg(feature = "dns")]
        if let Some(found) = self.resolve(name, port, https, &dial, operation).await? {
            return Ok(found);
        }
        #[cfg(not(feature = "dns"))]
        let _unused = https;
        let name = core::str::from_utf8(name).map_err(|_| misuse("a host name is ASCII"))?;
        let deadline = operation.deadline();
        let mut lookup = pin!(self.dialer.lookup(name, port, &dial, operation));
        let mut timer = pin!(<D::Tcp as Transport>::Timer::default());
        let looked = poll_fn(|cx| match lookup.as_mut().poll(cx) {
            Poll::Ready(looked) => Poll::Ready(Ok(looked)),
            Poll::Pending => match D::Tcp::expired(cx, deadline, timer.as_mut()) {
                Ok(false) => Poll::Pending,
                Ok(true) => Poll::Ready(Err(EXPIRED)),
                Err(error) => Poll::Ready(Err(error)),
            },
        });
        (looked.await?.map(found)).map_err(|error| plain(error, "the resolver found no address for the name"))
    }

    /// Looks up `name` on the stub resolver of the dialer, or gives `None` when it has none. With
    /// `https`, it follows the aliases of the HTTPS records of the name, and gives the endpoints of
    /// their services, then the last alias itself (RFC 9460, section 3). A record that names no
    /// service has no endpoint. After too many aliases, the name has only its addresses
    /// (section 3.1).
    #[cfg(feature = "dns")]
    async fn resolve(
        &self,
        name: &[u8],
        port: u16,
        https: bool,
        dial: &Dial,
        operation: &mut Operation,
    ) -> Result<Option<Found>, Error> {
        let at = |resolution: &Resolution, port| {
            let addresses = resolution.addresses().iter().take(dial.addresses_max.get());
            addresses
                .map(|address| SocketAddr::new(*address, port))
                .collect::<Vec<_>>()
        };
        let mut name = NameBuf::from_ascii(name).map_err(|_| misuse("a host name is a DNS name"))?;
        let mut found = Found::default();
        for aliases in 0..=ALIASES_MAX {
            let records = match (https, aliases) {
                (false, _) => dns::Records::Addresses,
                (true, 0) => dns::Records::AddressesAndHttps { port },
                (true, _) => dns::Records::AddressesAndHttps { port: 443 },
            };
            let Some(resolution) = self.query(&name, records, operation).await? else {
                return Ok(None);
            };
            if aliases == 0 {
                found.addresses = at(&resolution, port);
            }
            let endpoints = match select::records(resolution.services()) {
                select::Records::Alias(target) if target.labels().next().is_some() => {
                    name = target.to_buf();
                    continue;
                }
                select::Records::Alias(_) => [None; select::ENDPOINTS_MAX],
                select::Records::Endpoints(endpoints) => endpoints,
            };
            for endpoint in endpoints.into_iter().flatten() {
                let port = endpoint.port.unwrap_or(port);
                let addresses = match endpoint.target {
                    None => at(&resolution, port),
                    Some(target) => (self.query(&target.to_buf(), dns::Records::Addresses, operation).await?)
                        .map_or_else(Vec::new, |target| at(&target, port)),
                };
                // With no configuration that the client can use, the handshake shows the name (RFC 9849,
                // section 6.2.1).
                let tls = endpoint.ech.map(|list| {
                    let tls = self.with(|inner| inner.config.tls.clone());
                    tls.with_ech(list).unwrap_or(tls)
                });
                found.endpoints.push(Endpoint {
                    versions: endpoint.versions,
                    addresses,
                    tls,
                });
            }
            found.reliant =
                !found.endpoints.is_empty() && found.endpoints.iter().all(|endpoint| endpoint.tls.is_some());
            if aliases > 0 && !found.reliant {
                found.endpoints.push(Endpoint {
                    versions: Versions::TCP,
                    addresses: at(&resolution, port),
                    tls: None,
                });
            }
            break;
        }
        Ok(Some(found))
    }

    /// One lookup on the stub resolver of the dialer, which spends one work unit of `operation`,
    /// or `None` when the dialer has no stub resolver.
    #[cfg(feature = "dns")]
    async fn query(
        &self,
        name: &NameBuf,
        records: dns::Records,
        operation: &mut Operation,
    ) -> Result<Option<Resolution>, Error> {
        let Some(lookup) = self.dialer.resolve(name, records, operation.deadline()) else {
            return Ok(None);
        };
        let _place = operation.attempt(D::Tcp::now())?;
        lookup.await.map(Some)
    }

    /// Makes a connection to the origin, and puts it in the pool with the exchange of the request.
    /// Gives the request too when it went as early data on that connection. When HTTP/1.1 can carry
    /// the `socket`, the connection offers only that version, and serves no other request.
    async fn race(
        &self,
        https: bool,
        authority: Authority<'_>,
        route: Option<&proxy::Proxy>,
        socket: Option<Versions>,
        follow: &Follow<'_>,
        operation: &mut Operation,
    ) -> Result<((Id, Conn<D>, Report), Early<D>), Error> {
        let mut config = self.with(|inner| inner.config.clone());
        let alone = socket.is_some_and(|versions| versions.has(Protocol::Http11));
        if alone {
            config.policy.versions = Versions::only(Protocol::Http11);
        }
        let proxy_id = route.map(proxy::Proxy::id);
        let endpoint = route.map_or(authority, proxy::Proxy::endpoint);
        let port = |authority: Authority<'_>| authority.port().unwrap_or(if https { 443 } else { 80 });
        let Found {
            addresses,
            mut endpoints,
            reliant,
        } = (self.lookup(endpoint.host(), port(endpoint), route.is_none() && https, operation)).await?;
        let mut each = addresses
            .iter()
            .chain(endpoints.iter().flat_map(|endpoint| &endpoint.addresses));
        let first = *each.next().ok_or(NO_ADDRESS)?;
        // Only local resolution looks up the origin name on a proxy route. The proxy receives the
        // first address.
        let address = match (route.map(proxy::Proxy::resolution), authority.host()) {
            (Some(proxy::Resolution::Local), host @ Host::Name(_)) => {
                let origin = self.lookup(host, port(authority), false, operation).await?;
                Some(origin.addresses.first().ok_or(NO_ADDRESS)?.ip())
            }
            _ => None,
        };
        let network = self
            .dialer
            .network(first)
            .map_or([0; 16], |local| network_key(local.ip()));
        let alternative = self.with(|inner| {
            inner.network = network;
            let origin = origin(https, authority, proxy_id, &inner.config.partition, &inner.network);
            let alternative = inner.selector.alternative(&origin, D::Tcp::now())?;
            Some((
                alternative.host.map(|host| match host {
                    Host::Ip(address) => Err(address),
                    Host::Name(name) => Ok(name.to_vec()),
                }),
                alternative.port,
            ))
        });
        let alternative = match alternative.filter(|_| !reliant && config.policy.versions.has(Protocol::Http3)) {
            None => Vec::new(),
            Some((None, port)) => addresses
                .iter()
                .map(|address| SocketAddr::new(address.ip(), port))
                .collect(),
            Some((Some(Err(address)), port)) => vec![SocketAddr::new(address, port)],
            Some((Some(Ok(name)), port)) => (self.lookup(Host::Name(&name), port, false, operation).await?).addresses,
        };
        // The endpoints of the HTTPS records, then the alternative of `alt-svc`, then the origin.
        if !reliant {
            let others = [
                (Versions::only(Protocol::Http3), alternative),
                (Versions::TCP, addresses),
            ];
            endpoints.extend(others.map(|(versions, addresses)| Endpoint {
                versions,
                addresses,
                tls: None,
            }));
        }
        let (services, mut offers): (Vec<_>, Vec<_>) = (endpoints.iter_mut())
            .map(
                |Endpoint {
                     versions,
                     addresses,
                     tls,
                 }| {
                    let versions = *versions;
                    (Service { versions, addresses }, tls.take())
                },
            )
            .unzip();
        // The egress policy of the request sees each address that a connection can go to.
        let destinations: Vec<_> = match (address, route) {
            (Some(address), _) => vec![SocketAddr::new(address, port(authority))],
            (None, Some(_)) => Vec::new(),
            (None, None) => services.iter().flat_map(|service| service.addresses).copied().collect(),
        };
        follow.admits(&destinations)?;
        // An HTTP/2 or HTTP/3 connection of another name of the same server can serve the request.
        let shared =
            |inner: &mut Inner<D>| inner.pooled(https, authority, proxy_id, socket, &destinations, D::Tcp::now());
        if let Some(taken) = self.with(shared) {
            return Ok((taken, None));
        }
        let budget = config.budget.clone();
        let name = proxy::server_name(authority)?;
        let name = name.as_ref();
        let deadline = operation.deadline();
        let early =
            (follow.replay() == Replay::Early && !follow.sends_body() && config.policy.need == KeyExchange::Classical)
                .then(|| (follow.request(), ResponseDeadline::from(&*operation)));
        let (race, reason, won) = loop {
            let now = D::Tcp::now();
            let plan = self.with(|inner| {
                let origin = origin(https, authority, proxy_id, &config.partition, &inner.network);
                (inner.selector).plan(&origin, config.policy, &services, &config.dial, now, &budget)
            })?;
            let reason = plan.reason();
            let mut race = (plan.race(operation, now, &budget)).map_err(|error| plain(error, UNANSWERED))?;
            let mut timer = pin!(<D::Tcp as Transport>::Timer::default());
            let tls = |candidate: &Candidate| {
                let offer = offers.get(candidate.service).and_then(Option::as_ref);
                offer.unwrap_or(&config.tls)
            };
            let tcp = |candidate: &Candidate| {
                let (dialer, peer) = (self.dialer.clone(), candidate.address);
                let (tls, config, pools, budget) = (tls(candidate), &config, self.pools.clone(), budget.clone());
                async move {
                    let limits = (config.limits, config.tls_limits);
                    let core = if let Some(proxy) = route {
                        let scheme = if https { Scheme::HTTPS } else { Scheme::HTTP };
                        proxy.http(
                            (scheme, authority, address),
                            tls,
                            config.policy.versions,
                            limits,
                            deadline,
                            &budget,
                        )?
                    } else if https {
                        client::Http::tls(
                            tls,
                            name,
                            config.policy.versions,
                            limits,
                            deadline,
                            D::Tcp::now().domain(),
                            &budget,
                        )?
                    } else {
                        client::Http::from(client::Http1::plain(config.limits, D::Tcp::now().domain(), &budget)?)
                    };
                    let started = D::Tcp::now();
                    let stream = dialer.connect(peer).await?;
                    let connect = D::Tcp::now().duration_since(started).unwrap_or_default();
                    let pending =
                        Tls::<D::Tcp>::new(core, stream, pools).map_err(|error| ConnectError::Io(error.kind()))?;
                    Ok::<_, ConnectError>((pending.select().await?, connect))
                }
            };
            let quic = |candidate: &Candidate| {
                let endpoint = self.dialer.endpoint().ok_or(NO_QUIC)?;
                let path = endpoint
                    .path(candidate.address)
                    .map_err(|_| Error::new(Kind::Unsupported, "the host has no route to the peer"))?;
                let (limits, now) = (config.quic_limits, D::Tcp::now());
                let connection = quic::Connection::client(tls(candidate), name, path, limits, &budget, now)?;
                let (client, sent) = endpoint.start_http3(connection, config.http3, early)?;
                Ok::<_, Error>(Attempt::Quic(client, sent))
            };
            let won = poll_fn(|cx| {
                loop {
                    let step = race.advance(
                        D::Tcp::now(),
                        |candidate, place| match candidate.transport {
                            Way::Tcp => {
                                let future = tcp(candidate);
                                let charge = budget.reserve(size_of_val(&future) as u64).map_err(|_| ROOM)?;
                                let future = Box::try_new(future).map_err(|_| ROOM)?;
                                Ok((
                                    Attempt::<_, D>::Tcp {
                                        future: Box::into_pin(future),
                                        _charge: charge,
                                    },
                                    place,
                                ))
                            }
                            Way::Quic => Ok((quic(candidate)?, place)),
                        },
                        |(attempt, _)| match attempt {
                            Attempt::Tcp { future, .. } => (future.as_mut().poll(cx))
                                .map(|won| won.map(|(version, connect)| Won::<D>::Tcp(version, connect))),
                            Attempt::Quic(client, sent) => client.established(cx).map(|end| {
                                end.map(|_| Won::<D>::Quic(client.clone(), sent.take()))
                                    .map_err(ConnectError::Operation)
                            }),
                        },
                    );
                    match step {
                        Ok(Step::Connected(won)) => return Poll::Ready(Ok(won)),
                        Err(error) => return Poll::Ready(Err(error)),
                        Ok(Step::Wait(at)) => match D::Tcp::expired(cx, at, timer.as_mut()) {
                            Ok(true) => {}
                            Ok(false) => return Poll::Pending,
                            Err(error) => return Poll::Ready(Err(error.into())),
                        },
                    }
                }
            })
            .await;
            match won {
                Ok(won) => break (race, reason, won),
                Err(error) => {
                    drop(race);
                    // A server that rejected an offer gave the configuration of the next attempt, on
                    // the same addresses (RFC 9849, section 6.1.6).
                    let mut offers = offers.iter_mut().flatten().chain([&mut config.tls]);
                    let retry = offers.find_map(|tls| tls.ech_retry().map(|next| *tls = next));
                    retry.ok_or_else(|| plain(error, UNANSWERED))?;
                }
            }
        };
        let mut sent = None;
        let (conn, version, exchange, connect) = match won {
            Won::Tcp(Version::Http1(mut client), connect) => {
                let exchange = exchange(client.negotiated());
                (Conn::Http1(Some(client)), Protocol::Http11, exchange, Some(connect))
            }
            Won::Tcp(Version::Http2(client), connect) => {
                let exchange = client.negotiated(exchange);
                (Conn::Http2(client), Protocol::Http2, exchange, Some(connect))
            }
            Won::Quic(client, early) => {
                sent = early;
                let exchange = client.negotiated(exchange);
                (Conn::Http3(client), Protocol::Http3, exchange, None)
            }
        };
        let now = D::Tcp::now();
        self.with(|inner| {
            let origin = origin(https, authority, proxy_id, &inner.config.partition, &inner.network);
            let (mut report, late) = inner.selector.finish(&origin, reason, race, version, now)?;
            if let Some(address) = address {
                report.peer = SocketAddr::new(address, port(authority));
            }
            // A TCP connect takes one round trip. The host has no loss counts of TCP.
            if let Some(connect) = connect {
                inner.selector.measured(&origin, Way::Tcp, connect, (0, 0), now);
            }
            if let Some(late) = late
                && let Attempt::Quic(client, _) = late.attempt.0
                && inner.late.len() < inner.late.capacity()
            {
                let peer = report
                    .tried()
                    .find(|(candidate, _)| candidate.transport == Way::Quic)
                    .map(|(candidate, _)| candidate.address);
                let (mut authority_bytes, charge) = storage(authority.as_bytes().len(), &budget).ok_or(ROOM)?;
                authority_bytes.extend_from_slice(authority.as_bytes());
                inner.late.push(Late {
                    client,
                    started: late.started,
                    peer: peer.unwrap_or(first),
                    https,
                    authority: authority_bytes,
                    network,
                    _charge: charge,
                });
            }
            let held = match &conn {
                Conn::Http1(_) => Conn::Http1(None),
                Conn::Http2(client) => Conn::Http2(client.clone()),
                Conn::Http3(client) => Conn::Http3(client.clone()),
            };
            let capacity = capacity(&inner.config, version);
            let _evicted = inner.pool.evict();
            let id = inner
                .pool
                .insert(&origin.key(version), report.peer, exchange, capacity, held, now)
                .map_err(|(error, _)| error)?;
            if alone {
                inner.pool.set_capacity(id, 0);
            }
            inner.wake();
            Ok(((id, conn, report), sent))
        })
    }

    /// Stops new requests and closes each pooled connection after its last exchange.
    /// At `drain`, the client closes the remaining HTTP/2 and HTTP/3 connections.
    /// It then closes the QUIC endpoint of its dialer and waits for the driver to stop.
    /// An HTTP/1.1 request or WebSocket keeps its connection until it ends.
    /// Gives the first failure of a close.
    pub async fn close(&self, drain: crate::time::Deadline) -> Result<(), Error> {
        self.with(|inner| {
            inner.closed = true;
            inner.pool.retire(drain);
            inner.late.clear();
            inner.wake();
        });
        let mut result = Ok(());
        loop {
            let mut timer = pin!(<D::Tcp as Transport>::Timer::default());
            let due = poll_fn(|cx| {
                let due = self.with(|inner| {
                    let due = inner.pool.expire(D::Tcp::now());
                    if due.is_none() && !inner.pool.is_empty() && inner.waiters.len() < inner.waiters.capacity() {
                        inner.waiters.push(cx.waker().clone());
                    }
                    (due, inner.pool.is_empty())
                });
                match due {
                    (Some(conn), _) => Poll::Ready(Some(conn)),
                    (None, true) => Poll::Ready(None),
                    (None, false) => match D::Tcp::expired(cx, drain, timer.as_mut()) {
                        Ok(false) => Poll::Pending,
                        _ => Poll::Ready(self.with(|inner| inner.pool.expire(D::Tcp::now()))),
                    },
                }
            })
            .await;
            let Some(conn) = due else { break };
            let closed = match conn {
                Conn::Http1(Some(client)) => client.close().await,
                Conn::Http1(None) => Ok(()),
                Conn::Http2(client) => client.close().await,
                Conn::Http3(client) => client.close().await,
            };
            result = result.and(closed);
        }
        if let Some(endpoint) = self.dialer.endpoint() {
            result = result.and(endpoint.finish().await);
        }
        result
    }
}

/// The client of the connection of a request in flight.
enum Leg<D: Dialer> {
    /// The tasks of a socket share its [`Leased`], and a transport can have no `Sync`.
    Http1(SyncView<Option<Http1<D::Tcp>>>),
    Http2(super::client::Exchange<D::Tcp>),
    Http3(Http3Sent<D::Udp>),
}

/// One attempt of a request: its connection, which goes back to the pool when it drops.
struct Leased<D: Dialer> {
    leg: Leg<D>,
    id: Id,
    client: Client<D>,
    /// The authority of an `https` origin on a direct route: its `alt-svc` field and its HTTP/3
    /// path teach the selector.
    advertise: Option<(Vec<u8>, Permit)>,
}

/// Runs `$body` with `$client` bound to the client of each version of `$leg`.
macro_rules! each {
    ($leg:expr, $client:ident => $body:expr) => {
        match $leg {
            Leg::Http1(client) => {
                let $client = client.as_mut().as_mut().expect("the request holds its connection");
                $body
            }
            Leg::Http2($client) => $body,
            Leg::Http3($client) => $body,
        }
    };
}

impl<D: Dialer> Leased<D> {
    /// Gives the response head. Its `alt-svc` field teaches the client the HTTP/3 endpoint of the
    /// origin.
    async fn response(&mut self) -> Result<ResponseHead, Error> {
        let head = each!(&mut self.leg, client => client.response().await)?;
        self.client.with(|inner| {
            // A 421 answer ends the use of the connection for other names (RFC 9110,
            // section 15.5.20).
            if head.status().code() == 421 {
                inner.pool.alone(self.id);
            }
            if let Some((authority, _)) = &self.advertise {
                let values = head.fields().named(b"alt-svc").map(|field| field.value());
                let origin = origin(
                    true,
                    Authority(authority),
                    None,
                    &inner.config.partition,
                    &inner.network,
                );
                inner.selector.advertise(&origin, values, D::Tcp::now());
            }
        });
        Ok(head)
    }
}

impl<D: Dialer> Drop for Leased<D> {
    fn drop(&mut self) {
        let (conn, path) = match &mut self.leg {
            Leg::Http1(client) => (Some(Conn::Http1(client.as_mut().take())), None),
            Leg::Http2(_) => (None, None),
            Leg::Http3(sent) => (None, sent.path()),
        };
        let (id, now) = (self.id, D::Tcp::now());
        self.client.with(|inner| {
            // The path of an HTTP/3 connection teaches the selector at each release.
            if let (Some((round_trip, counts)), Some((authority, _))) = (path, &self.advertise) {
                let origin = origin(
                    true,
                    Authority(authority),
                    None,
                    &inner.config.partition,
                    &inner.network,
                );
                inner.selector.measured(&origin, Way::Quic, round_trip, counts, now);
            }
            inner.give_back(id, conn, now);
        });
    }
}

/// How the request body ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ended {
    Open,
    Finished,
    /// With trailers, which the request does not keep: the body does not go again.
    Trailers,
}

/// One request of a [`Client`] in flight, across its redirects and its attempts: the calls of the
/// clients of each version. When it drops, its connection goes back to the pool: an HTTP/1.1 body
/// that it left unread drains before the next request, and an HTTP/2 or HTTP/3 stream that did not
/// end resets. An HTTP/1.1 connection closes when its response has no head yet, or its upload no end.
pub struct Sent<'a, D: Dialer> {
    leased: Leased<D>,
    report: Report,
    follow: Follow<'a>,
    operation: &'a mut Operation,
    /// The regions of a retained body, for the next attempt, until the final response head.
    body: Option<(Vec<Lease>, Permit)>,
    ended: Ended,
}

impl<D: Dialer> core::fmt::Debug for Sent<'_, D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sent")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl<D: Dialer> Sent<'_, D> {
    /// The connection that the last attempt took, its version, the candidates tried, and the
    /// reason.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Queues `data` as the next bytes of the request body, with no copy. A
    /// [`Body::Retained`](crate::client::follow::Body::Retained) body keeps at most 64 regions
    /// for its next attempt, and refuses one more with [`Kind::Overload`].
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        if self.follow.retains() {
            let budget = self.leased.client.with(|inner| inner.config.budget.clone());
            let (body, _) = match &mut self.body {
                Some(body) => body,
                body => body.insert(storage(RETAINED_MAX, &budget).ok_or(ROOM)?),
            };
            if body.len() == RETAINED_MAX {
                return Err(RETAINED);
            }
            body.push(data.clone());
        }
        let written = each!(&mut self.leased.leg, client => client.write(data).await);
        self.recover(written).await
    }

    /// Ends the request body.
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.ended = Ended::Finished;
        let finished = each!(&mut self.leased.leg, client => client.finish().await);
        self.recover(finished).await
    }

    /// Ends the request body with `trailers`. Then the body does not go again.
    pub async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> Result<(), Error> {
        self.ended = Ended::Trailers;
        let finished = each!(&mut self.leased.leg, client => client.finish_with_trailers(trailers).await);
        self.recover(finished).await
    }

    /// Gives the next informational (1xx) head, and `None` after the final head.
    pub async fn informational(&mut self) -> Result<Option<Informational>, Error> {
        loop {
            let read = each!(&mut self.leased.leg, client => client.informational().await);
            if let Ok(informational) = read {
                return Ok(informational);
            }
            self.recover(read.map(drop)).await?;
        }
    }

    /// Gives the final response head, after the redirects that the rules of the request follow, and
    /// after the new attempt that follows a `425 (Too Early)`. Its `alt-svc` field teaches the
    /// client the HTTP/3 endpoint of the origin. After a 421 answer, the connection serves no other
    /// name.
    pub async fn response(&mut self) -> Result<ResponseHead, Error> {
        loop {
            let head = match self.leased.response().await {
                Ok(head) => head,
                Err(error) => {
                    self.recover(Err(error)).await?;
                    continue;
                }
            };
            match (self.follow).response(head.status(), head.fields(), self.operation, D::Tcp::now())? {
                Follows::Done => {
                    self.body = None;
                    return Ok(head);
                }
                Follows::Redirect | Follows::Again => {
                    let sent = self.resend().await;
                    self.recover(sent).await?;
                }
            }
        }
    }

    /// Gives `Ok` for a call that succeeded, or after its failure before the response head, sends
    /// the request again on another connection, as often as the rules of the request allow it.
    async fn recover(&mut self, mut result: Result<(), Error>) -> Result<(), Error> {
        while let Err(error) = result {
            if self.ended == Ended::Trailers && self.follow.sends_body() {
                return Err(error);
            }
            self.follow.again(error, self.operation, D::Tcp::now())?;
            result = self.resend().await;
        }
        Ok(())
    }

    /// Sends the request of the rules now on a connection of the pool or a new one, with the
    /// retained body when it goes. The last attempt goes back to the pool.
    async fn resend(&mut self) -> Result<(), Error> {
        if self.ended == Ended::Trailers && self.follow.sends_body() {
            return Err(TRAILERS);
        }
        let (leased, report) = self.leased.client.attempt(&self.follow, None, self.operation).await?;
        (self.leased, self.report) = (leased, report);
        if self.follow.sends_body() {
            for data in self.body.iter().flat_map(|(body, _)| body) {
                each!(&mut self.leased.leg, client => client.write(data).await)?;
            }
            if self.ended == Ended::Finished {
                each!(&mut self.leased.leg, client => client.finish().await)?;
            }
        }
        Ok(())
    }

    /// Gives the next part of the response body as a view of its received region, or its end.
    pub async fn next(&mut self) -> Result<Part, Error> {
        each!(&mut self.leased.leg, client => client.next().await)
    }

    /// Copies the next bytes of the response body into `region`, or gives its outcome.
    pub async fn read_into<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Read, Error> {
        each!(&mut self.leased.leg, client => client.read_into(region).await)
    }

    /// Collects the response body into `region`.
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Collect, Error> {
        each!(&mut self.leased.leg, client => client.collect(region).await)
    }

    /// The bytes of the response body that the request gave so far.
    pub fn delivered(&mut self) -> u64 {
        each!(&mut self.leased.leg, client => client.delivered())
    }

    /// Gives `read` what the TLS handshake of the connection of the last attempt negotiated, and
    /// gives what `read` gives. It gets `None` for an `http` origin and after the end of the
    /// connection. `read` runs under the lock of the connection, so it must not call the client.
    pub fn negotiated<T>(&mut self, read: impl FnOnce(Option<tls::Negotiated<'_>>) -> T) -> T {
        match &mut self.leased.leg {
            Leg::Http1(client) => read(client.as_mut().as_mut().and_then(Http1::negotiated)),
            Leg::Http2(exchange) => exchange.negotiated(read),
            Leg::Http3(sent) => sent.negotiated(read),
        }
    }
}
