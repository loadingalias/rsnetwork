//! The selection policy of a client: which connection carries a request, with no I/O.
//!
//! A request goes on the connection that the client expects to serve it soonest, among the
//! candidates that the policy of the caller allows. No protocol order is fixed. The [`Selector`]
//! holds what the client learned for each origin on each network, and decides with it. The host
//! owns the sockets, the lookups, and the [`Pool`]:
//!
//! 1. [`pooled`](Selector::pooled) gives a connection of the pool that takes the request. It
//!    needs no handshake, so it comes before each new connection.
//! 2. With `None`, the host resolves the name, and calls `pooled` again with the addresses. An
//!    HTTP/2 or HTTP/3 connection of another name of the same server can then take the request.
//! 3. With `None` again, [`plan`](Selector::plan) gives the candidates in the order of their
//!    starts, each with the delay before the next one. [`Plan::race`] makes their [`Race`].
//! 4. The host drives the race. Each attempt completes after its handshake and its trust checks.
//! 5. [`finish`](Selector::finish) learns from the race, and gives the [`Report`]: the selected
//!    protocol and connection, the candidates tried, and the reason.
//!
//! A new origin has no learned state. Its candidates start in the order of Happy Eyeballs version
//! 3: QUIC first when the origin offers HTTP/3, then TCP, each address 250 ms after the one
//! before. A QUIC handshake completes here, so the request uses HTTP/3:
//!
//! ```
//! use core::num::{NonZeroU64, NonZeroUsize};
//! use core::task::Poll;
//!
//! use rsnetwork::capacity::{Budget, Permit};
//! use rsnetwork::client::Operation;
//! use rsnetwork::client::establish::{Candidate, ConnectError, Dial, Step, Transport};
//! use rsnetwork::client::pool::KeyExchange;
//! use rsnetwork::client::select::{Limits, Origin, Policy, Reason, Selector, Service, Versions};
//! use rsnetwork::message::Version;
//! use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
//! use rsnetwork::value::{Authority, Scheme};
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
//! let mut selector = Selector::new(Limits::default(), &budget)?;
//! let at = |ms: u64| Instant::new(ClockDomain::new(1, Suspend::Pauses), ms * 1_000_000);
//! let origin = Origin {
//!     scheme: Scheme::HTTPS,
//!     authority: Authority::new(b"example.com")?,
//!     partition: b"user-17",
//!     proxy: None,
//!     network: b"192.0.2.7",
//! };
//! let policy = Policy { versions: Versions::ALL, need: KeyExchange::Classical };
//! // The HTTPS record of the name offers each version at its address.
//! let addresses = ["192.0.2.1:443".parse()?];
//! let services = [Service { versions: Versions::ALL, addresses: &addresses }];
//! let plan = selector.plan(&origin, policy, &services, &Dial::default(), at(0), &budget)?;
//! let reason = plan.reason();
//!
//! let work = NonZeroUsize::new(4).expect("not zero");
//! let mut operation = Operation::new(Deadline::at(at(5_000)), work);
//! let mut race = plan.race(&mut operation, at(0), &budget)?;
//! // The host starts each attempt, and gives its connection when its handshake completed.
//! let start = |candidate: &Candidate, place: Permit| Ok((*candidate, place));
//! let connected = |(candidate, _): &mut (Candidate, Permit)| Poll::Ready(Ok::<_, ConnectError>(candidate.transport));
//! let step = race.advance(at(0), start, connected)?;
//! assert!(matches!(step, Step::Connected(Transport::Quic)));
//! let (report, late) = selector.finish(&origin, reason, race, Version::Http3, at(30))?;
//! assert_eq!((report.version, report.reason), (Version::Http3, Reason::Unmeasured));
//! assert!(late.is_none());
//! # Ok(())
//! # }
//! ```

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::time::Duration;

use super::establish::{Candidate, ConnectError, Dial, MIN_DELAY, Operation, Outcome, Race, Transport, interleave};
use super::pool::{self, Key, KeyExchange, Pool, origin_bytes};
use crate::capacity::{Budget, Permit};
use crate::drive::{Error, Kind, misuse, storage};
use crate::message::Version;
use crate::time::Instant;
use crate::value::{Authority, Host, Scheme};

/// The most bytes of a network key.
pub const NETWORK_BYTES_MAX: usize = 32;

/// The most bytes of the authority of an alternative that the selector keeps: a name of 255 bytes,
/// a colon, and a port.
const ALTERNATIVE_BYTES_MAX: usize = 261;

/// The longest delay between the starts of two candidates (Happy Eyeballs version 3, section 6).
const DELAY_MAX: Duration = Duration::from_secs(2);

/// The longest handshake time that the selector learns: a longer one counts as this one.
const SAMPLE_MAX: Duration = Duration::from_secs(60);

/// How long a QUIC failure keeps QUIC out, and how long a slower QUIC handshake keeps TCP first.
/// Then a request tries QUIC first again. Each QUIC failure in a row doubles the time, at most
/// [`RETRY_DOUBLINGS_MAX`] times. Provisional: no measurement set this value yet.
const RETRY: Duration = Duration::from_secs(300);

/// The most doublings of [`RETRY`]: about 21 hours.
const RETRY_DOUBLINGS_MAX: u8 = 8;

/// The lifetime of an alternative with no `ma` parameter (RFC 7838, section 3.1).
const ALTERNATIVE_AGE: Duration = Duration::from_secs(86_400);

const ROOM: Error = Error::new(Kind::Overload, "the budget refused the state of the selection");
const NONE: Error = Error::new(
    Kind::Unsupported,
    "no address of the origin offers a version that the policy allows",
);

/// A set of HTTP versions: the versions that a policy allows, or that an endpoint offers.
/// HTTP/1.0 counts as HTTP/1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions(u8);

impl Versions {
    /// HTTP/1.1, HTTP/2, and HTTP/3.
    pub const ALL: Self = Self(0b111);
    /// HTTP/1.1 and HTTP/2: the versions on TCP.
    pub const TCP: Self = Self(0b011);

    const fn bit(version: Version) -> u8 {
        match version {
            Version::Http10 | Version::Http11 => 0b001,
            Version::Http2 => 0b010,
            Version::Http3 => 0b100,
        }
    }

    /// Only `version`: a policy with this set requires it.
    #[must_use]
    pub const fn only(version: Version) -> Self {
        Self(Self::bit(version))
    }

    /// The set with `version`.
    #[must_use]
    pub const fn with(self, version: Version) -> Self {
        Self(self.0 | Self::bit(version))
    }

    /// The set with no `version`: a policy with this set forbids it.
    #[must_use]
    pub const fn without(self, version: Version) -> Self {
        Self(self.0 & !Self::bit(version))
    }

    /// Whether the set has `version`.
    #[must_use]
    pub const fn has(self, version: Version) -> bool {
        self.0 & Self::bit(version) != 0
    }

    /// Whether the two sets have a version on TCP in common.
    const fn share_tcp(self, other: Self) -> bool {
        self.0 & other.0 & Self::TCP.0 != 0
    }
}

/// The selector keeps separate state for each origin, proxy route, privacy partition and network.
#[derive(Clone, Copy, Debug)]
pub struct Origin<'a> {
    /// The scheme of the origin. Only `https` has TLS, and thus HTTP/3.
    pub scheme: Scheme<'a>,
    /// The host and the port of the origin.
    pub authority: Authority<'a>,
    /// The privacy partition of the application, as in [`Key::partition`].
    pub partition: &'a [u8],
    /// A proxy route excludes HTTP/3. Use `None` for a direct connection.
    pub proxy: Option<super::proxy::Id>,
    /// The key of the network, at most [`NETWORK_BYTES_MAX`] bytes, which the binding gives: for
    /// example the local address and the interface. The selector compares it byte for byte. A new
    /// key starts with no learned state.
    pub network: &'a [u8],
}

impl<'a> Origin<'a> {
    /// The pool key for this route and version.
    pub fn key(&self, version: Version) -> Key<'a> {
        Key {
            scheme: self.scheme,
            authority: self.authority,
            version,
            partition: self.partition,
            proxy: self.proxy,
        }
    }

    fn versions(&self, policy: Policy) -> Versions {
        let mut versions = policy.versions;
        if self.proxy.is_some() {
            versions = versions.without(Version::Http3);
            if self.scheme == Scheme::HTTP {
                versions = versions.without(Version::Http2);
            }
        }
        versions
    }
}

/// The rules of the caller for one request.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// The versions that the request can use. One version requires it, and a version that the
    /// set does not have is forbidden.
    pub versions: Versions,
    /// The least key exchange that the request takes, for a connection of the pool.
    pub need: KeyExchange,
}

/// One endpoint that serves an origin. On a direct route, use the origin, its HTTPS record or
/// its alternative from [`Selector::alternative`]. On a proxy route, give only the proxy addresses.
#[derive(Clone, Copy, Debug)]
pub struct Service<'a> {
    /// The versions that the endpoint offers. The origin itself offers [`Versions::TCP`].
    pub versions: Versions,
    /// The addresses of the endpoint with its port, in the order of the resolver.
    pub addresses: &'a [SocketAddr],
}

/// Why a selection gave its connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The proxy carries TCP only. HTTP/3 was never a candidate, including on reuse.
    Proxy,
    /// A connection of the pool took the request, with no handshake.
    Pooled,
    /// The policy and the origin allowed one transport only.
    Only,
    /// No learned state decided, so QUIC was first, as in Happy Eyeballs version 3. It completed
    /// first.
    Unmeasured,
    /// The learned handshake times put the transport of the connection first, and it completed
    /// first.
    Measured {
        /// The learned time of a QUIC handshake.
        quic: Duration,
        /// The learned time of a TCP connect with its TLS handshake.
        tcp: Duration,
    },
    /// The transport that was first had no result in its delay, or failed. A candidate of the
    /// other transport completed first.
    Raced,
    /// QUIC failed on this network a short time before, for example because the network blocks
    /// UDP. No QUIC candidate started. A request tries QUIC again after `until`.
    Blocked {
        /// The time until which the failure keeps QUIC out.
        until: Instant,
    },
}

/// The connection that a selection gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selected {
    /// A connection of the pool.
    Pooled(pool::Id),
    /// A new connection to this address.
    New(SocketAddr),
}

/// The report of one selection: the selected protocol and connection, the candidates tried, and
/// the reason.
#[derive(Debug)]
pub struct Report {
    /// The version of the connection.
    pub version: Version,
    /// The remote address of the connection. Through a SOCKS5 proxy with
    /// [`Resolution::Local`](super::proxy::Resolution), the automatic client gives the address of
    /// the origin. Through each other proxy, it is the address of the proxy.
    pub peer: SocketAddr,
    /// The connection.
    pub selected: Selected,
    /// Why the selection gave it.
    pub reason: Reason,
    tried: Vec<(Candidate, Outcome)>,
    _charge: Option<Permit>,
}

impl Report {
    /// The candidates that started, in the order of their starts, each with its outcome. A
    /// connection of the pool has none.
    pub fn tried(&self) -> impl Iterator<Item = &(Candidate, Outcome)> {
        self.tried.iter().filter(|(_, outcome)| *outcome != Outcome::Unstarted)
    }
}

/// The QUIC attempt that had no result when a TCP candidate won. Drive it to its end, and give
/// the end to [`Selector::late`]. A connection that completes can go in the pool for a later
/// request: insert it, and release its exchange at once.
#[derive(Debug)]
pub struct Late<A> {
    /// The handle of the attempt, with its place in the work of the operation.
    pub attempt: A,
    /// The start of the attempt.
    pub started: Instant,
}

/// The alternative of an origin for HTTP/3, from its `alt-svc` field (RFC 7838).
#[derive(Clone, Copy, Debug)]
pub struct Alternative<'a> {
    /// The host of the alternative, or `None` for the host of the origin. The connection still
    /// authenticates as the origin: check its certificate against the name of the origin.
    pub host: Option<Host<'a>>,
    /// The UDP port of the alternative.
    pub port: u16,
}

/// The bounds of a [`Selector`].
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The origins with learned state at most. One more origin replaces the one that the
    /// selector used the longest time before.
    pub origins: NonZeroUsize,
    /// The time that the state of an origin stays after its last use.
    pub idle: Duration,
}

impl Default for Limits {
    /// 256 origins, and one day of idle time.
    fn default() -> Self {
        Self {
            origins: NonZeroUsize::new(256).expect("not zero"),
            idle: Duration::from_secs(86_400),
        }
    }
}

/// The candidates of one request, in the order of their starts. See the [module](self).
#[derive(Debug)]
pub struct Plan {
    candidates: Vec<(Candidate, Outcome)>,
    charge: Permit,
    reason: Reason,
}

impl Plan {
    /// Why the candidates have this order. Give it to [`Selector::finish`].
    #[must_use]
    pub const fn reason(&self) -> Reason {
        self.reason
    }

    /// The candidates, in the order of their starts.
    pub fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        self.candidates.iter().map(|(candidate, _)| candidate)
    }

    /// Makes the race of the candidates under `operation`: each attempt spends one unit of its
    /// work, and its deadline ends the race. `memory` pays for the live handle slots.
    ///
    /// Refuses as [`Dial::race`] does.
    pub fn race<'a, A>(
        self,
        operation: &'a mut Operation,
        now: Instant,
        memory: &Budget,
    ) -> Result<Race<'a, A>, ConnectError> {
        Race::new(self.candidates, self.charge, operation, now, memory)
    }
}

/// A smoothed time and its deviation (RFC 6298, section 2), in nanoseconds.
#[derive(Clone, Copy, Debug)]
struct Estimate {
    mean_ns: u64,
    deviation_ns: u64,
    /// The time of the last sample.
    at: Instant,
}

impl Estimate {
    fn sample(before: Option<Self>, sample: Duration, at: Instant) -> Self {
        let sample = nanos(sample.min(SAMPLE_MAX));
        match before {
            None => Self {
                mean_ns: sample,
                deviation_ns: sample / 2,
                at,
            },
            Some(before) => Self {
                mean_ns: (7 * before.mean_ns + sample) / 8,
                deviation_ns: (3 * before.deviation_ns + before.mean_ns.abs_diff(sample)) / 4,
                at,
            },
        }
    }

    fn mean(self) -> Duration {
        Duration::from_nanos(self.mean_ns)
    }

    /// The time after which a handshake is later than the estimate expects: then the next
    /// candidate starts.
    fn delay(self) -> Duration {
        Duration::from_nanos(self.mean_ns + 4 * self.deviation_ns).clamp(MIN_DELAY, DELAY_MAX)
    }
}

fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// What the selector learned for one transport of one origin.
#[derive(Clone, Copy, Debug, Default)]
struct Path {
    /// The time of a handshake to its end.
    handshake: Option<Estimate>,
    /// The smoothed round-trip time of its connections, in nanoseconds, and their smoothed loss,
    /// in packets for each million.
    round_trip: Option<(u64, u32)>,
    /// The failures in a row, and the time until which they keep the transport out.
    failures: u8,
    blocked: Option<Instant>,
}

impl Path {
    /// The round-trip time with the repeats that the loss causes. A lower score serves a request
    /// sooner.
    fn score(&self) -> Option<u128> {
        let (round_trip_ns, loss) = self.round_trip?;
        Some(u128::from(round_trip_ns) * 1_000_000 / u128::from(1_000_000 - loss.min(999_999)))
    }

    fn connected(&mut self, time: Duration, now: Instant) {
        self.handshake = Some(Estimate::sample(self.handshake, time, now));
        (self.failures, self.blocked) = (0, None);
    }

    fn block(&mut self, now: Instant) {
        let wait = RETRY.saturating_mul(1 << self.failures.min(RETRY_DOUBLINGS_MAX));
        self.failures = self.failures.saturating_add(1);
        self.blocked = now.checked_add(wait).ok();
    }
}

/// The alternative that the selector keeps: its authority as the field gave it, for example
/// `alt.example:8443` or `:8443`.
#[derive(Debug)]
struct Kept {
    authority: Vec<u8>,
    _charge: Permit,
    port: u16,
    expires: Instant,
}

/// The learned state of one origin on one network, for one partition.
#[derive(Debug)]
struct Learned {
    key: Vec<u8>,
    _charge: Permit,
    /// The last selection or measurement. The state ends [`Limits::idle`] after it.
    used: Instant,
    /// The state of [`Transport::Tcp`], then of [`Transport::Quic`].
    paths: [Path; 2],
    alternative: Option<Kept>,
}

/// The selection policy of one client, for one TLS configuration, as its [`Pool`]. See the
/// [module](self).
pub struct Selector {
    limits: Limits,
    budget: Budget,
    /// The learned states, in the order of their keys.
    entries: Vec<Learned>,
    _charge: Permit,
}

impl core::fmt::Debug for Selector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Selector")
            .field("origins", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// The key of the learned state of `origin`: the network, then the origin and the partition.
/// Gives `None` for a network key above [`NETWORK_BYTES_MAX`], and for an origin that a pool
/// refuses.
fn key<'a>(origin: &Origin<'a>) -> Option<impl Iterator<Item = u8> + Clone + 'a> {
    let network = origin.network;
    let len = u8::try_from(network.len())
        .ok()
        .filter(|_| network.len() <= NETWORK_BYTES_MAX)?;
    let (rest, _) = origin_bytes(origin.scheme, origin.authority, origin.partition, origin.proxy)?;
    Some([len].into_iter().chain(network.iter().copied()).chain(rest))
}

impl Selector {
    /// Makes a selector with no learned state. `budget` pays for its table now, and for the key
    /// and the alternative of each origin. Refuses with [`Kind::Overload`] when the budget
    /// refuses the table.
    pub fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        let (entries, charge) = storage(limits.origins.get(), budget).ok_or(ROOM)?;
        Ok(Self {
            limits,
            budget: budget.clone(),
            entries,
            _charge: charge,
        })
    }

    /// The origins with learned state.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no origin has learned state.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The place of the state of `origin` in the table, or the place for a new one.
    fn find(&self, origin: &Origin<'_>) -> Option<Result<usize, usize>> {
        let key = key(origin)?;
        Some(
            self.entries
                .binary_search_by(|entry| entry.key.iter().copied().cmp(key.clone())),
        )
    }

    /// The state of `origin` that its idle time did not end, which this use renews.
    fn learned(&mut self, origin: &Origin<'_>, now: Instant) -> Option<&mut Learned> {
        let at = self.find(origin)?.ok()?;
        let ends = self.entries[at].used.checked_add(self.limits.idle).ok();
        if ends.is_some_and(|ends| now.as_nanos() >= ends.as_nanos()) {
            self.entries.remove(at);
            return None;
        }
        let entry = &mut self.entries[at];
        entry.used = now;
        Some(entry)
    }

    /// The state of `origin`, new when it has none. A full table drops the state that the
    /// selector used the longest time before. Gives `None` when the budget refuses the key: then
    /// the selector learns nothing.
    fn learn(&mut self, origin: &Origin<'_>, now: Instant) -> Option<&mut Learned> {
        if self.learned(origin, now).is_none() {
            let bytes = key(origin)?;
            let (mut key, charge) = storage(bytes.clone().count(), &self.budget)?;
            key.extend(bytes);
            if self.entries.len() == self.limits.origins.get() {
                let (oldest, _) = self
                    .entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.used.as_nanos())?;
                self.entries.remove(oldest);
            }
            let at = self.find(origin)?.err()?;
            let entry = Learned {
                key,
                _charge: charge,
                used: now,
                paths: [Path::default(); 2],
                alternative: None,
            };
            self.entries.insert(at, entry);
        }
        self.learned(origin, now)
    }

    /// Gives a connection of `pool` that takes the request now, and counts the exchange of the
    /// request on it, or `None` when the host must make a connection. Call it before the lookup
    /// with no address, and after the lookup with `addresses`, the addresses of the name.
    ///
    /// It looks for a connection of the key of the request in each version that `policy` allows,
    /// with [`Pool::acquire`]. With `addresses`, it then looks for an HTTP/2 or HTTP/3 connection
    /// of another name of the same server, with [`Pool::coalesce`] and `covers`. When the pool
    /// has connections of both transports, and the learned round-trip time and loss of TCP are
    /// lower than those of QUIC, a connection on TCP comes first. Else HTTP/3 comes first, then
    /// HTTP/2, then HTTP/1.1, so a connection that carries many requests comes before one that
    /// carries one.
    pub fn pooled<C>(
        &mut self,
        pool: &mut Pool<C>,
        origin: &Origin<'_>,
        policy: Policy,
        addresses: &[SocketAddr],
        now: Instant,
        mut covers: impl FnMut(&C) -> bool,
    ) -> Option<Report> {
        let paths = self.learned(origin, now).map(|entry| entry.paths);
        let score = |transport: Transport| paths.and_then(|paths| paths[transport as usize].score());
        let tcp_first =
            matches!((score(Transport::Tcp), score(Transport::Quic)), (Some(tcp), Some(quic)) if tcp < quic);
        let order = if tcp_first {
            [Version::Http2, Version::Http11, Version::Http3]
        } else {
            [Version::Http3, Version::Http2, Version::Http11]
        };
        let versions = origin.versions(policy);
        let allowed = order.into_iter().filter(|version| versions.has(*version));
        let own = |pool: &mut Pool<C>, version| pool.acquire(&origin.key(version), policy.need, now);
        let found = allowed.clone().find_map(|version| Some((version, own(pool, version)?)));
        // Then a connection of another name of the same server.
        let shared = allowed.filter(|version| *version != Version::Http11 && !addresses.is_empty());
        let (version, id) = found.or_else(|| {
            let mut other = |version| pool.coalesce(&origin.key(version), addresses, policy.need, now, &mut covers);
            shared.into_iter().find_map(|version| Some((version, other(version)?)))
        })?;
        Some(Report {
            version,
            peer: pool.peer(id).expect("the pool gave the connection"),
            selected: Selected::Pooled(id),
            reason: if origin.proxy.is_some() {
                Reason::Proxy
            } else {
                Reason::Pooled
            },
            tried: Vec::new(),
            _charge: None,
        })
    }

    /// Plans the new connection of a request: the candidates of `services` that `policy` allows,
    /// in the order of their starts. `services` are the endpoints of the origin, the most
    /// preferred first. `dial` gives the most addresses of one transport: the addresses of the
    /// least preferred services after them have no candidate. It also gives the delay of a
    /// candidate with no learned handshake time. `memory` pays for the candidates.
    ///
    /// - A proxy route permits TCP only. An HTTP or SOCKS5 proxy carries `http` with HTTP/1.1.
    /// - A QUIC candidate needs a direct `https` route, HTTP/3 in the policy, and a service
    ///   that offers HTTP/3. An HTTP/3 requirement makes each direct `https` service a QUIC candidate.
    /// - When QUIC failed on the network of the origin a short time before, and the policy
    ///   allows TCP, no QUIC candidate starts.
    /// - When the learned handshake time of QUIC is longer than that of TCP, TCP is first. Else
    ///   QUIC is first, as in Happy Eyeballs version 3.
    /// - The addresses of one transport start in turns of their families, as in [`Dial::race`].
    ///   An address of two services has one candidate.
    /// - The delay after a candidate is the learned handshake time of its transport and four
    ///   times its deviation, from 10 ms to 2 s.
    ///
    /// Refuses with [`Kind::Unsupported`] when no address offers a version that the policy
    /// allows, with [`Kind::Overload`] when the budget refuses, and with [`Kind::Misuse`] for a
    /// delay below 10 ms.
    pub fn plan(
        &mut self,
        origin: &Origin<'_>,
        policy: Policy,
        services: &[Service<'_>],
        dial: &Dial,
        now: Instant,
        memory: &Budget,
    ) -> Result<Plan, Error> {
        dial.stagger()?;
        let versions = origin.versions(policy);
        let quic_only = versions == Versions::only(Version::Http3);
        let quic_allowed = origin.scheme == Scheme::HTTPS && versions.has(Version::Http3);
        let offers = |service: &Service<'_>, transport| match transport {
            Transport::Quic => quic_allowed && (quic_only || service.versions.has(Version::Http3)),
            Transport::Tcp => versions.share_tcp(service.versions),
        };
        let count = |transport| {
            let offering = services.iter().filter(|service| offers(service, transport));
            offering.map(|service| service.addresses.len()).sum::<usize>()
        };
        let (quic, tcp) = (count(Transport::Quic), count(Transport::Tcp));
        let paths = self.learned(origin, now).map(|entry| entry.paths).unwrap_or_default();
        let estimate = |transport: Transport| paths[transport as usize].handshake;
        let blocked = paths[Transport::Quic as usize]
            .blocked
            .filter(|until| now.as_nanos() < until.as_nanos());
        let (order, reason) = match (quic > 0, tcp > 0, blocked) {
            (false, false, _) => return Err(NONE),
            (true, false, _) => ([Some(Transport::Quic), None], Reason::Only),
            (false, true, _) if origin.proxy.is_some() => ([Some(Transport::Tcp), None], Reason::Proxy),
            (false, true, _) => ([Some(Transport::Tcp), None], Reason::Only),
            (true, true, Some(until)) => ([Some(Transport::Tcp), None], Reason::Blocked { until }),
            (true, true, None) => match (estimate(Transport::Quic), estimate(Transport::Tcp)) {
                // An old QUIC time is no evidence: QUIC gets a new measurement in first place.
                (Some(quic), Some(tcp)) if now.duration_since(quic.at).is_ok_and(|age| age < RETRY) => {
                    let reason = Reason::Measured {
                        quic: quic.mean(),
                        tcp: tcp.mean(),
                    };
                    if quic.mean_ns > tcp.mean_ns {
                        ([Some(Transport::Tcp), Some(Transport::Quic)], reason)
                    } else {
                        ([Some(Transport::Quic), Some(Transport::Tcp)], reason)
                    }
                }
                _ => ([Some(Transport::Quic), Some(Transport::Tcp)], Reason::Unmeasured),
            },
        };
        let room = order.iter().flatten().map(|transport| count(*transport)).sum();
        let (mut candidates, charge) = storage(room, memory).ok_or(ROOM)?;
        for transport in order.into_iter().flatten() {
            let (delay, start) = (
                estimate(transport).map_or(dial.delay, Estimate::delay),
                candidates.len(),
            );
            for (at, service) in services.iter().enumerate() {
                if offers(service, transport) {
                    interleave(service.addresses, (transport, at), delay, &mut candidates);
                }
            }
            candidates.truncate(start + dial.addresses_max.get());
        }
        Ok(Plan {
            candidates,
            charge,
            reason,
        })
    }

    /// Ends the selection of a request whose `race` gave a connection of `version`: learns from
    /// the race, and gives the report. `reason` is the reason of the [`Plan`] of the race.
    ///
    /// - The handshake time of the winner goes into the learned state of `origin`.
    /// - When a TCP candidate won and each QUIC attempt failed, QUIC stays out for 5 minutes, and
    ///   for twice as long after each next failure in a row.
    /// - When a TCP candidate won and a QUIC attempt has no result, the report comes with that
    ///   attempt, as [`Late`] says. Each other losing handle dropped.
    ///
    /// Refuses with [`Kind::Misuse`] when the race has no winner.
    pub fn finish<A>(
        &mut self,
        origin: &Origin<'_>,
        reason: Reason,
        race: Race<'_, A>,
        version: Version,
        now: Instant,
    ) -> Result<(Report, Option<Late<A>>), Error> {
        let (tried, charge, late) = race.into_parts();
        let transport = |wanted: Transport| move |(candidate, _): &&(Candidate, Outcome)| candidate.transport == wanted;
        let won = tried.iter().find_map(|(candidate, outcome)| match outcome {
            Outcome::Connected(time) => Some((*candidate, *time)),
            _ => None,
        });
        let Some((winner, time)) = won else {
            return Err(misuse("the race has no winner"));
        };
        let mut quic = tried.iter().filter(transport(Transport::Quic));
        let started = quic.clone().find_map(|(_, outcome)| match outcome {
            Outcome::Unanswered(started) => Some(*started),
            _ => None,
        });
        let late = late.zip(started).map(|(attempt, started)| Late { attempt, started });
        if let Some(entry) = self.learn(origin, now) {
            entry.paths[winner.transport as usize].connected(time, now);
            let failed = quic.any(|(_, outcome)| matches!(outcome, Outcome::Failed(_)));
            if winner.transport == Transport::Tcp && late.is_none() && failed {
                entry.paths[Transport::Quic as usize].block(now);
            }
        }
        let first = tried.first().map(|(candidate, _)| candidate.transport);
        let report = Report {
            version,
            peer: winner.address,
            selected: Selected::New(winner.address),
            reason: if first == Some(winner.transport) {
                reason
            } else {
                Reason::Raced
            },
            tried,
            _charge: Some(charge),
        };
        Ok((report, late))
    }

    /// Learns the end of a [`Late`] attempt that started at `started`: its connection completed
    /// at `now`, or it failed. A failure keeps QUIC out, as [`finish`](Self::finish) says. A
    /// failure of [`Kind::Trust`] changes nothing: a trust failure never makes TCP the selection.
    pub fn late(&mut self, origin: &Origin<'_>, started: Instant, end: Result<(), ConnectError>, now: Instant) {
        if end.is_err_and(|error| error.is_trust()) {
            return;
        }
        let Some(entry) = self.learn(origin, now) else {
            return;
        };
        let path = &mut entry.paths[Transport::Quic as usize];
        match end {
            Ok(()) => path.connected(now.duration_since(started).unwrap_or_default(), now),
            Err(_) => path.block(now),
        }
    }

    /// Learns the path of a connection of `origin` on `transport`, for example at its release:
    /// its round-trip time, and the packets that it sent and lost. QUIC gives them in its
    /// statistics. For TCP, give the time of the connect as the round-trip time, and the counts
    /// of the kernel where the host has them.
    pub fn measured(
        &mut self,
        origin: &Origin<'_>,
        transport: Transport,
        round_trip: Duration,
        (sent, lost): (u64, u64),
        now: Instant,
    ) {
        let Some(entry) = self.learn(origin, now) else {
            return;
        };
        let loss = u128::from(lost.min(sent)) * 1_000_000 / u128::from(sent.max(1));
        let sample = (
            nanos(round_trip.min(SAMPLE_MAX)),
            u32::try_from(loss).unwrap_or(1_000_000),
        );
        let path = &mut entry.paths[transport as usize];
        path.round_trip = Some(path.round_trip.map_or(sample, |(round_trip_ns, loss)| {
            ((7 * round_trip_ns + sample.0) / 8, (7 * loss + sample.1) / 8)
        }));
    }

    /// Learns the alternatives of an `https` origin from a response head: `values` are the values
    /// of its `alt-svc` field lines (RFC 7838). Call it only for a response with that field.
    ///
    /// The selector keeps the first alternative for `h3`, for the time of its `ma` parameter, at
    /// most [`Limits::idle`]. It replaces the alternative from before. `clear`, or a field with
    /// no `h3` alternative, removes that alternative. Another scheme or a proxy route changes nothing.
    pub fn advertise<'v>(&mut self, origin: &Origin<'_>, values: impl IntoIterator<Item = &'v [u8]>, now: Instant) {
        let mut values = values.into_iter().peekable();
        if origin.proxy.is_some() || origin.scheme != Scheme::HTTPS || values.peek().is_none() {
            return;
        }
        let Some((authority, port, age)) = values.find_map(h3) else {
            if let Some(entry) = self.learned(origin, now) {
                entry.alternative = None;
            }
            return;
        };
        let (expires, budget) = (now.checked_add(age.min(self.limits.idle)).ok(), self.budget.clone());
        let Some(((mut kept, charge), expires)) = storage(authority.len(), &budget).zip(expires) else {
            return;
        };
        if let Some(entry) = self.learn(origin, now) {
            kept.extend_from_slice(authority);
            entry.alternative = Some(Kept {
                authority: kept,
                _charge: charge,
                port,
                expires,
            });
        }
    }

    /// The alternative of `origin` for HTTP/3 that [`advertise`](Self::advertise) learned on this
    /// network, until its lifetime ends. Resolve its host, and give its addresses with its port
    /// to [`plan`](Self::plan) as a [`Service`] that offers HTTP/3.
    pub fn alternative(&mut self, origin: &Origin<'_>, now: Instant) -> Option<Alternative<'_>> {
        let kept = self.learned(origin, now)?.alternative.as_ref()?;
        if now.as_nanos() >= kept.expires.as_nanos() {
            return None;
        }
        let host = (kept.authority.first() != Some(&b':')).then(|| Authority(&kept.authority).host());
        Some(Alternative { host, port: kept.port })
    }
}

/// The first alternative for `h3` in `value`, the value of an `alt-svc` field line (RFC 7838,
/// section 3): its authority as the field gives it, its port, and its lifetime.
fn h3(value: &[u8]) -> Option<(&[u8], u16, Duration)> {
    unquoted(value, b',').find_map(|alternative| {
        let mut parts = unquoted(alternative, b';').map(<[u8]>::trim_ascii);
        let authority = parts.next()?.strip_prefix(b"h3=\"")?.strip_suffix(b"\"")?;
        let port = match authority {
            [b':', digits @ ..] if digits.iter().all(u8::is_ascii_digit) => str::from_utf8(digits).ok()?.parse().ok(),
            _ => Authority::new(authority).ok()?.port(),
        }
        .filter(|port| *port != 0 && authority.len() <= ALTERNATIVE_BYTES_MAX)?;
        let age = parts.find_map(|parameter| {
            let (name, seconds) = parameter.split_once(|byte| *byte == b'=')?;
            let seconds = seconds
                .strip_prefix(b"\"")
                .map_or(Some(seconds), |rest| rest.strip_suffix(b"\""))?;
            let digits = name.eq_ignore_ascii_case(b"ma") && seconds.iter().all(u8::is_ascii_digit);
            Some(Duration::from_secs(
                str::from_utf8(seconds).ok().filter(|_| digits)?.parse().ok()?,
            ))
        });
        Some((authority, port, age.unwrap_or(ALTERNATIVE_AGE)))
    })
}

/// The parts of `value` between each `separator` that is not in a quoted string.
fn unquoted(value: &[u8], separator: u8) -> impl Iterator<Item = &[u8]> {
    let mut quoted = false;
    value.split(move |byte| {
        quoted ^= *byte == b'"';
        *byte == separator && !quoted
    })
}

#[cfg(feature = "dns")]
pub use records::{ENDPOINTS_MAX, Endpoint, Records, records};

/// The HTTPS records of a name as the endpoints of its origin (RFC 9460).
#[cfg(feature = "dns")]
mod records {
    use super::Versions;
    use crate::dns::wire::{Key, Name, Param, Service};
    use crate::message::Version;

    /// The most endpoints that [`records`] gives.
    pub const ENDPOINTS_MAX: usize = 8;

    /// One endpoint of an origin, from an HTTPS record in ServiceMode.
    #[derive(Clone, Copy, Debug)]
    pub struct Endpoint<'a> {
        /// The name whose addresses serve the endpoint, or `None` for the name of the record.
        pub target: Option<Name<'a>>,
        /// The port of the endpoint, or `None` for the port of the origin.
        pub port: Option<u16>,
        /// The versions that the endpoint offers. A TCP protocol in the record gives
        /// [`Versions::TCP`], because TLS selects between HTTP/1.1 and HTTP/2.
        pub versions: Versions,
        /// The Encrypted Client Hello configurations of the endpoint, for `ClientConfig::with_ech` of
        /// the `tls` module, or `None`. When each endpoint of the records has some, connect only to
        /// those endpoints, and to no other address of the origin (RFC 9848, section 5.1).
        pub ech: Option<&'a [u8]>,
    }

    /// What the HTTPS records of a name say.
    #[derive(Clone, Copy, Debug)]
    #[expect(
        clippy::large_enum_variant,
        reason = "one value goes to its host for each lookup, so a box would add an allocation and save nothing"
    )]
    pub enum Records<'a> {
        /// A record in AliasMode: ask for the HTTPS records and the addresses of this name
        /// instead. Follow at most a fixed count of aliases.
        Alias(Name<'a>),
        /// The endpoints of the records in ServiceMode that the client can use, the lowest
        /// priority first: at most [`ENDPOINTS_MAX`]. When each one fails, or with none, use the
        /// addresses of the name itself, with [`Versions::TCP`], but not when each one has
        /// [`ech`](Endpoint::ech).
        Endpoints([Option<Endpoint<'a>>; ENDPOINTS_MAX]),
    }

    /// Reads `services`, the HTTPS records of one name, for example
    /// [`Resolution::services`](crate::dns::Resolution::services).
    ///
    /// A record set with a record in AliasMode gives that alias, and its other records have no
    /// effect (RFC 9460, section 2.4.2). A record with a mandatory key that this client does
    /// not know, or a mandatory `ech` with no configuration that it can use, gives no endpoint
    /// (section 8). The address hints have no effect: the addresses come from the lookup of the
    /// target.
    pub fn records<'a>(services: impl Iterator<Item = Service<'a>>) -> Records<'a> {
        let mut endpoints: [Option<(u16, Endpoint<'a>)>; ENDPOINTS_MAX] = [None; ENDPOINTS_MAX];
        for service in services {
            if service.is_alias() {
                return Records::Alias(service.target);
            }
            let Some(endpoint) = endpoint(&service) else {
                continue;
            };
            // The endpoint goes after the ones of a lower or equal priority, and each one after it
            // moves one place. The one after the last place drops.
            let (mut next, mut moving) = (Some((service.priority, endpoint)), false);
            for place in &mut endpoints {
                moving |= place.is_none_or(|(held, _)| service.priority < held);
                if moving {
                    core::mem::swap(place, &mut next);
                }
            }
        }
        Records::Endpoints(endpoints.map(|place| place.map(|(_, endpoint)| endpoint)))
    }

    /// The endpoint of a record in ServiceMode, or `None` for a record that the client cannot
    /// use.
    fn endpoint<'a>(service: &Service<'a>) -> Option<Endpoint<'a>> {
        // The default protocol of an HTTPS record is HTTP/1.1 (RFC 9460, section 9.1).
        let (mut versions, mut default, mut port) = (Versions(0), true, None);
        let (mut ech, mut encrypts) = (None, false);
        for param in service.params() {
            match param {
                Param::Mandatory(mut keys) => {
                    encrypts = keys.clone().any(|key| key == Key::ECH);
                    let known = [
                        Key::ALPN,
                        Key::NO_DEFAULT_ALPN,
                        Key::PORT,
                        Key::IPV4HINT,
                        Key::ECH,
                        Key::IPV6HINT,
                    ];
                    if !keys.all(|key| known.contains(&key)) {
                        return None;
                    }
                }
                Param::Alpn(ids) => {
                    for id in ids {
                        versions = match id {
                            b"h3" => versions.with(Version::Http3),
                            b"h2" | b"http/1.1" => Versions(versions.0 | Versions::TCP.0),
                            _ => versions,
                        };
                    }
                }
                Param::NoDefaultAlpn => default = false,
                Param::Port(number) => port = Some(number),
                Param::Ech(list) => ech = Some(list),
                _ => {}
            }
        }
        if default {
            versions = Versions(versions.0 | Versions::TCP.0);
        }
        Some(Endpoint {
            target: service.target.labels().next().map(|_| service.target),
            port,
            versions,
            ech,
        })
        .filter(|endpoint| endpoint.versions != Versions(0) && (!encrypts || ech.is_some_and(is_usable)))
    }

    /// Whether this client can use a configuration of `list`, an ECHConfigList.
    fn is_usable(list: &[u8]) -> bool {
        cfg_select! {
            feature = "tls" => crate::tls::ech::is_usable(list),
            _ => {
                let _unused = list;
                false
            }
        }
    }
}
