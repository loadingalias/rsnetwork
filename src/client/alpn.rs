//! One client connection over TLS whose version the server selects with ALPN.

use core::net::IpAddr;
use core::num::NonZeroU32;
use core::task::{Context, Poll};

use rstypes::buffer::{Backing, Pool};
use rstypes::capacity::Budget;
use rstypes::time::{ClockDomain, Deadline, Instant};

use super::proxy::{self, Proxy, Route};
use super::select::Versions;
use super::{Http1, Http2, Limits};
use crate::drive::{
    AckError, ActionId, CapacityWait, Endpoint, Error, Inbound, Kind, Outbound, Output, Outstanding, Progress,
    Received, Turn, misuse,
};
use crate::h1;
use crate::h2::Role;
use crate::h2::session::Session;
use crate::host::{Connection, Engine, Io, Wait};
use crate::link::{Link, TWO, earliest, heads, queues};
use crate::message::Version;
use crate::tls::{self, ClientConfig, Tls};
use crate::value::{Authority, Scheme};

/// The handshake leaves its place only inside the selection, which puts the client there.
const HELD: &str = "the selection puts the client in the place of the handshake";

/// The engine of a connection before its handshake selected the version. It writes nothing, so
/// no byte of a version goes out before the answer of the server.
#[derive(Debug)]
pub(crate) struct Idle;

impl Engine for Idle {
    type Event = !;

    /// The selection comes between two drives, so a drive asks for the next one at once.
    fn drive(&mut self, _: &mut Inbound, _: &mut Outbound, _: Option<Instant>) -> (Option<!>, Turn) {
        let turn = Turn {
            progress: Progress::Pending,
            deadline: None,
        };
        (None, turn)
    }

    fn timed(&self) -> bool {
        true
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        None
    }
}

/// The ALPN name of each version on TCP, the most preferred first.
const NAMES: [(Version, &[u8]); 2] = [(Version::Http2, b"h2"), (Version::Http11, b"http/1.1")];

/// The TLS handshake of a connection, and what its client needs after it.
#[derive(Debug)]
struct Handshake {
    connection: Connection<Tls<Idle>>,
    versions: Versions,
    route: Route,
    limits: Limits,
    clock: ClockDomain,
    budget: Budget,
    deadline: Deadline,
    /// The failure that ended the connection before its client.
    end: Option<Error>,
}

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a connection holds its one client in place, and a box would add an allocation to each connection"
)]
enum State {
    Handshake(Option<Handshake>),
    Http1(Http1),
    Http2(Http2),
}

/// One client connection over TLS for HTTP/1.1 and HTTP/2, with no I/O. The server selects the
/// version with ALPN, and the connection then is the [`Http1`] or the [`Http2`] of that version.
///
/// 1. [`tls`](Self::tls) makes the connection. It offers `h2` and `http/1.1` as the versions
///    that it takes allow, in place of the protocols of the configuration.
/// 2. A binding, or the application in a [caller-driven host](crate::host), moves the bytes of
///    the transport, as for each client. [`version`](Self::version) drives the handshake, and
///    gives the version when the server selected it.
/// 3. [`http1_mut`](Self::http1_mut) or [`http2_mut`](Self::http2_mut) then gives the client,
///    with each of its calls and rules.
///
/// A server that selects no protocol speaks HTTP/1.1, when the versions allow it. No byte of a version goes out before the
/// answer: an HTTP/1.1 server never gets the preface of HTTP/2. The version uses the same TLS
/// connection, with no second handshake and no copy of its state. `Http::from` makes a
/// connection of an [`Http1`] or an [`Http2`] that has its version from the start, for example
/// over plain TCP.
#[derive(Debug)]
pub struct Http(State);

impl From<Http1> for Http {
    fn from(client: Http1) -> Self {
        Self(State::Http1(client))
    }
}

impl From<Http2> for Http {
    fn from(client: Http2) -> Self {
        Self(State::Http2(client))
    }
}

impl Proxy {
    /// Makes a connection to this proxy for one origin. Use the operation deadline from before
    /// the proxy lookup. Drive [`Http::version`] before sending a request.
    ///
    /// For `http`, an HTTP proxy receives the absolute request target, and a SOCKS5 proxy opens
    /// a tunnel. For `https`, the proxy opens a tunnel with CONNECT or SOCKS5, and the origin
    /// negotiates TLS under `config` inside it. A tunnel accepts only requests for its origin.
    /// Use an origin-form target or OPTIONS *. Give `address`, the first origin address of the
    /// host's lookup, only to a SOCKS5 proxy with [`Resolution::Local`](proxy::Resolution) for a
    /// name.
    pub fn http(
        &self,
        (scheme, authority, address): (Scheme<'_>, Authority<'_>, Option<IpAddr>),
        config: &ClientConfig,
        versions: Versions,
        limits: (Limits, tls::Limits),
        deadline: Deadline,
        budget: &Budget,
    ) -> Result<Http, Error> {
        let clock = deadline.instant().domain();
        let mut handshake = if scheme == Scheme::HTTP {
            if !versions.has(Version::Http11) {
                return Err(Error::new(Kind::Unsupported, "a proxy carries HTTP only with HTTP/1.1"));
            }
            let Some(tls) = self.tls() else {
                return self
                    .http1((authority, address), limits.0, deadline, budget)
                    .map(Http::from);
            };
            self.socks(address)?;
            let mut handshake = Handshake::new(
                tls,
                &proxy::server_name(self.endpoint())?,
                Versions::only(Version::Http11),
                limits,
                deadline,
                clock,
                budget,
            )?;
            handshake.route = Route::Forward(self.clone());
            handshake
        } else if scheme == Scheme::HTTPS {
            if !versions.has(Version::Http11) && !versions.has(Version::Http2) {
                return Err(Error::new(Kind::Unsupported, "a proxy cannot carry QUIC"));
            }
            Handshake::new(
                config,
                &proxy::server_name(authority)?,
                versions,
                limits,
                deadline,
                clock,
                budget,
            )?
        } else {
            return Err(misuse("a proxy needs an http or https origin"));
        };
        if scheme == Scheme::HTTPS {
            let destination = handshake
                .connection
                .tunnel(self, (authority, address), limits.0, budget)?;
            handshake.route = Route::Tunnel(destination);
        }
        Ok(Http(State::Handshake(Some(handshake))))
    }
}

impl Http {
    /// Makes a client connection over TLS to the server `name`, a DNS name or an IP address, for
    /// a host whose clock is `clock`. The ClientHello is ready at once. It offers `h2` when
    /// `versions` has HTTP/2, and `http/1.1` when it has HTTP/1.1. `deadline` ends the handshake:
    /// give the deadline of the operation.
    ///
    /// Refuses with [`Kind::Misuse`] when `versions` has neither, as [`Tls::client`] does, and
    /// with [`Kind::Overload`] when `budget` cannot pay.
    pub fn tls(
        config: &ClientConfig,
        name: &str,
        versions: Versions,
        limits: (Limits, tls::Limits),
        deadline: Deadline,
        clock: ClockDomain,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let handshake = Handshake::new(config, name, versions, limits, deadline, clock, budget)?;
        Ok(Self(State::Handshake(Some(handshake))))
    }

    /// Drives the TLS handshake, or the SOCKS5 handshake of a plaintext proxy route, one time at
    /// `now`. Gives the version when the server selected it: [`Version::Http11`] or
    /// [`Version::Http2`]. Gives `None` before that: wait as [`wait`](Io::wait) says, and call
    /// again. After the selection, it gives the version and drives nothing.
    ///
    /// Refuses with [`Kind::Deadline`] at the deadline of the handshake, with [`Kind::Trust`]
    /// and each other failure of the handshake, with [`Kind::Unsupported`] when the server
    /// selected no protocol and the versions have no HTTP/1.1, and with [`Kind::Overload`] when
    /// the budget cannot pay for the client. Each of them ends the connection. Refuses with
    /// [`Kind::Misuse`] for a time that is not on the clock of the connection.
    pub fn version(&mut self, now: Instant) -> Result<Option<Version>, Error> {
        let slot = match &mut self.0 {
            State::Handshake(slot) => slot,
            State::Http1(client) => return Ok(client.opened(now)?.then_some(Version::Http11)),
            State::Http2(_) => return Ok(Some(Version::Http2)),
        };
        let handshake = slot.as_mut().expect(HELD);
        if now.domain() != handshake.clock {
            return Err(misuse("the time is not on the clock of the connection"));
        }
        if let Some(error) = handshake.end {
            return Err(error);
        }
        let selected = handshake.selected(now).and_then(|h2| match h2 {
            Some(h2) => client(slot, h2).map(Some),
            None => Ok(None),
        });
        match selected {
            Ok(Some(state)) => self.0 = state,
            Ok(None) => return Ok(None),
            Err(error) => {
                slot.as_mut().expect(HELD).end = Some(error);
                return Err(error);
            }
        }
        self.version(now)
    }

    /// The HTTP/1.1 client, or `None` before the selection and on HTTP/2.
    pub fn http1(&self) -> Option<&Http1> {
        match &self.0 {
            State::Http1(client) => Some(client),
            _ => None,
        }
    }

    /// The HTTP/1.1 client for its calls, or `None` before the selection and on HTTP/2.
    pub fn http1_mut(&mut self) -> Option<&mut Http1> {
        match &mut self.0 {
            State::Http1(client) => Some(client),
            _ => None,
        }
    }

    /// The HTTP/2 client, or `None` before the selection and on HTTP/1.1.
    pub fn http2(&self) -> Option<&Http2> {
        match &self.0 {
            State::Http2(client) => Some(client),
            _ => None,
        }
    }

    /// The HTTP/2 client for its calls, or `None` before the selection and on HTTP/1.1.
    pub fn http2_mut(&mut self) -> Option<&mut Http2> {
        match &mut self.0 {
            State::Http2(client) => Some(client),
            _ => None,
        }
    }
}

impl Handshake {
    fn new(
        config: &ClientConfig,
        name: &str,
        versions: Versions,
        (limits, tls): (Limits, tls::Limits),
        deadline: Deadline,
        clock: ClockDomain,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let mut offer = NAMES.into_iter().filter(|(version, _)| versions.has(*version));
        let offer = [offer.next(), offer.next()].map(|name| name.map_or(&[][..], |(_, name)| name));
        let offer = &offer[..offer.iter().filter(|name| !name.is_empty()).count()];
        if offer.is_empty() {
            return Err(misuse("a connection over TCP needs HTTP/1.1 or HTTP/2 in its versions"));
        }
        let plaintext = queues(limits.queue, budget)?;
        let tls = Tls::offering(config, name, Some(offer), Idle, plaintext, tls, budget)?;
        let (inbound, outbound) = queues(limits.queue, budget)?;
        Ok(Self {
            connection: Connection::new(tls, inbound, outbound, Some(clock))?,
            versions,
            route: Route::Direct,
            limits,
            clock,
            budget: budget.clone(),
            deadline,
            end: None,
        })
    }

    /// Drives the handshake one time. Gives whether the server selected HTTP/2, after the
    /// handshake completed.
    fn selected(&mut self, now: Instant) -> Result<Option<bool>, Error> {
        if self.deadline.is_reached(now) != Ok(false) {
            if matches!(self.route, Route::Forward(_)) || self.connection.engine().opening_tunnel() {
                return Err(proxy::SETUP_DEADLINE);
            }
            return Err(Error::new(
                Kind::Deadline,
                "the deadline came before the TLS handshake completed",
            ));
        }
        self.connection.drive(Some(now))?;
        if let Wait::Ended(end) = self.connection.wait() {
            if matches!(self.route, Route::Forward(_)) && end.is_err_and(|e| e.kind() == Kind::Trust) {
                return Err(proxy::PROXY_TRUST);
            }
            return Err(end.err().unwrap_or(Error::new(
                Kind::Partial,
                "the connection ended before the TLS handshake completed",
            )));
        }
        let (tls, _) = self.connection.parts();
        // rustls refuses a protocol outside the offer (RFC 7301, section 3.2).
        let Some(protocol) = tls.negotiated().map(|negotiated| negotiated.protocol) else {
            return Ok(None);
        };
        if protocol.is_none() && !self.versions.has(Version::Http11) {
            return Err(Error::new(Kind::Unsupported, "the server did not select HTTP/2"));
        }
        Ok(Some(protocol == Some(b"h2")))
    }
}

/// Makes the client of the selected version on the TLS connection of the handshake in `slot`.
/// Each part that the budget can refuse comes before the connection moves, so a refusal leaves
/// the handshake in its place.
fn client(slot: &mut Option<Handshake>, h2: bool) -> Result<State, Error> {
    let handshake = slot.as_mut().expect(HELD);
    let (limits, clock, budget) = (handshake.limits, handshake.clock, handshake.budget.clone());
    let (_, plaintext) = handshake.connection.parts().0.parts();
    if h2 {
        let heads = heads(limits.head.head_bytes, &budget, TWO)?;
        let session = Session::new(Role::Client, limits.h2, limits.turn, plaintext, &budget)?;
        let route = core::mem::replace(&mut handshake.route, Route::Direct);
        let link = || Link::Tls(slot.take().expect(HELD).connection.map(|tls| tls.with_engine(session)));
        let mut client = Http2::new(link, heads, (clock, limits, &budget), Scheme::HTTPS)?;
        if let Route::Tunnel(destination) = route {
            client.tunnel = Some(destination);
        }
        Ok(State::Http2(client))
    } else {
        let heads = heads(limits.head.head_bytes, &budget, NonZeroU32::MIN)?;
        let engine = h1::Client::new(limits.head, limits.body, limits.turn, plaintext, &budget)?;
        let Handshake { connection, route, .. } = slot.take().expect(HELD);
        let link = Link::Tls(connection.map(|tls| tls.with_engine(engine)));
        let mut client = Http1::new(link, heads, clock, &budget);
        client.route = route;
        Ok(State::Http1(client))
    }
}

/// Runs `$body` with `$connection` bound to the connection of each state.
macro_rules! each {
    ($state:expr, $connection:ident => $body:expr) => {
        match $state {
            State::Handshake(handshake) => {
                let $connection = &mut handshake.as_mut().expect(HELD).connection;
                $body
            }
            State::Http1($connection) => $body,
            State::Http2($connection) => $body,
        }
    };
}

impl Io for Http {
    type End = Result<(), Error>;

    /// Drives the handshake, as [`version`](Http::version) does, and then the client. After a
    /// failed handshake, it drives only the connection, so its alert goes out before the release.
    fn advance(&mut self, now: Instant) -> Result<(), Error> {
        match &mut self.0 {
            State::Handshake(Some(Handshake {
                connection,
                end: Some(_),
                ..
            })) => connection.advance(now),
            State::Handshake(_) => self.version(now).map(drop),
            State::Http1(client) => client.advance(now),
            State::Http2(client) => client.advance(now),
        }
    }

    /// When to call again. Before the selection, this is also the deadline of the handshake.
    fn wait(&self) -> Wait {
        match &self.0 {
            State::Handshake(handshake) => {
                let handshake = handshake.as_ref().expect(HELD);
                match (handshake.end, handshake.connection.wait()) {
                    (Some(error), _) => Wait::Ended(Err(error)),
                    (None, Wait::Until { blocked, deadline }) => Wait::Until {
                        blocked,
                        deadline: earliest(deadline, Some(handshake.deadline)),
                    },
                    (None, wait) => wait,
                }
            }
            State::Http1(client) => client.wait(),
            State::Http2(client) => client.wait(),
        }
    }

    fn receive(&mut self, received: Received) -> Result<(), Received> {
        each!(&mut self.0, connection => connection.receive(received))
    }

    fn region(&mut self, pool: &mut Pool) -> Result<Option<Backing>, Error> {
        each!(&mut self.0, connection => connection.region(pool))
    }

    fn received(&mut self, region: Backing, endpoint: Endpoint, capacity: u64) -> Result<(), Backing> {
        each!(&mut self.0, connection => connection.received(region, endpoint, capacity))
    }

    fn end_input(&mut self) {
        each!(&mut self.0, connection => connection.end_input());
    }

    fn reset(&mut self) {
        each!(&mut self.0, connection => connection.reset());
    }

    fn output(&mut self, pool: &mut Pool) -> Option<Output> {
        each!(&mut self.0, connection => connection.output(pool))
    }

    fn ack(&mut self, id: ActionId, accepted: usize) -> Result<(), AckError> {
        each!(&mut self.0, connection => connection.ack(id, accepted))
    }

    fn admit(&mut self, id: ActionId) -> Result<u64, AckError> {
        each!(&mut self.0, connection => connection.admit(id))
    }

    fn accept_through(&mut self, end: u64) -> Result<(), AckError> {
        each!(&mut self.0, connection => connection.accept_through(end))
    }

    fn outstanding(&self) -> Outstanding {
        match &self.0 {
            State::Handshake(handshake) => handshake.as_ref().expect(HELD).connection.outstanding(),
            State::Http1(client) => client.outstanding(),
            State::Http2(client) => client.outstanding(),
        }
    }

    fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()> {
        match &self.0 {
            State::Handshake(handshake) => handshake.as_ref().expect(HELD).connection.poll_verdict(cx),
            State::Http1(client) => client.poll_verdict(cx),
            State::Http2(client) => client.poll_verdict(cx),
        }
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        each!(&mut self.0, connection => connection.capacity_wait())
    }

    /// Gives the end of the connection when it can drop. A handshake that failed releases when
    /// the transport accepted each output.
    fn release(&self) -> Option<Result<(), Error>> {
        match &self.0 {
            State::Handshake(handshake) => {
                let handshake = handshake.as_ref().expect(HELD);
                match handshake.end {
                    Some(error) if handshake.connection.outstanding().is_empty() => Some(Err(error)),
                    Some(_) => None,
                    None => handshake.connection.release(),
                }
            }
            State::Http1(client) => client.release(),
            State::Http2(client) => client.release(),
        }
    }
}
