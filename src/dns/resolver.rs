//! The resolver engine: lookups of a name for its addresses and its HTTPS records, over UDP with a
//! fallback to TCP, with the bounded cache. It owns no socket and no clock: the host does each
//! [`Action`] of [`Resolver::poll`], and gives each datagram, each TCP answer, and the time.

use core::cmp::Ordering;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::{NonZeroU8, NonZeroUsize};
use core::time::Duration;

use rscrypto::ChaCha20Rng;

use super::cache::{Answer, Cache, Stored};
use super::wire::{self, Class, Data, Message, NameBuf, Rcode, Service, Type};
use crate::capacity::{Budget, Permit};
use crate::drive::{Error, Kind};
use crate::host::try_copy;
use crate::time::{Deadline, Instant};

/// The most servers of a resolver.
pub const SERVERS_MAX: usize = 8;

/// The most bytes of a query: a header, a name, a question, and the EDNS(0) record.
const QUERY_BYTES_MAX: usize = 12 + wire::NAME_BYTES_MAX + 4 + 11;

/// The first port of a query socket. The ports below it need privilege, and services hold them.
const PORT_FIRST: u16 = 1024;

/// The count of ports from [`PORT_FIRST`] to 65,535.
const PORTS: u64 = 65_536 - 1024;

/// The ports that a query socket tries when another socket holds the port before.
const BIND_TRIES_MAX: u8 = 4;

/// The doublings of the wait of a retransmission.
const BACKOFF_MAX: u8 = 16;

/// The longest wait for the HTTPS answer after the addresses came (Happy Eyeballs version 3,
/// section 4.2): a connection needs the addresses, and the records only improve it.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// The bounds of a resolver. Each bounds memory or work.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The lookups at once. Each holds at most one socket for each address family.
    pub lookups: NonZeroUsize,
    /// The attempts of one question, each to the next server.
    pub attempts: NonZeroU8,
    /// The wait for the answer to a first attempt. Each later attempt waits twice as long.
    pub retransmit: Duration,
    /// The aliases (CNAME records) that one question follows.
    pub chain: u8,
    /// The addresses that one resolution keeps.
    pub addresses: NonZeroUsize,
    /// The answers that the cache keeps.
    pub cache_entries: NonZeroUsize,
    /// The bytes of the messages that the cache keeps.
    pub cache_bytes: NonZeroUsize,
    /// The longest time that the cache keeps an answer, whatever its TTL.
    pub ttl_max: Duration,
    /// The longest time that the cache keeps a negative answer (RFC 2308, section 5).
    pub negative_ttl_max: Duration,
    /// The UDP payload that a query offers for its response (EDNS(0)).
    pub udp_payload: u16,
}

impl Limits {
    /// 64 lookups, 4 attempts from a wait of 1 s, 8 aliases, 16 addresses, a cache of 512 answers
    /// in 1 MiB for at most 1 day (1 hour for a negative answer), and a payload of 1,232 bytes,
    /// which no path fragments (DNS Flag Day 2020).
    pub const DEFAULT: Self = Self {
        lookups: NonZeroUsize::new(64).unwrap(),
        attempts: NonZeroU8::new(4).unwrap(),
        retransmit: Duration::from_secs(1),
        chain: 8,
        addresses: NonZeroUsize::new(16).unwrap(),
        cache_entries: NonZeroUsize::new(512).unwrap(),
        cache_bytes: NonZeroUsize::new(1 << 20).unwrap(),
        ttl_max: Duration::from_secs(86_400),
        negative_ttl_max: Duration::from_secs(3600),
        udp_payload: 1232,
    };
}

/// The records that a lookup asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Records {
    /// The IPv6 and the IPv4 addresses.
    Addresses,
    /// The addresses, and the HTTPS records of the `https` origin of the name at `port`: the records
    /// of the name itself for port 443, and of `_8443._https.<name>` for port 8443 (RFC 9460, section
    /// 9.1). After the addresses came, the HTTPS answer has at most 50 ms, as in Happy Eyeballs
    /// version 3: then the lookup ends without it.
    AddressesAndHttps {
        /// The port of the origin. For the target of an alias, give 443.
        port: u16,
    },
}

/// The configuration of a resolver.
#[derive(Debug)]
pub struct Config<'a> {
    /// The recursive servers, in order: each attempt asks the next one. One to [`SERVERS_MAX`].
    pub servers: &'a [SocketAddr],
    /// The bounds.
    pub limits: Limits,
    /// The budget that pays for the lookups, the cache, and each resolution.
    pub budget: &'a Budget,
    /// The source of the ID and the source port of each query. Seed it in this process: the
    /// resolver refuses to draw from a copy that a fork made.
    pub entropy: ChaCha20Rng,
}

/// A lookup of a resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LookupId {
    slot: u32,
    generation: u32,
}

/// An address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    fn of(address: SocketAddr) -> Self {
        if address.is_ipv4() { Self::V4 } else { Self::V6 }
    }

    const fn index(self) -> usize {
        match self {
            Self::V4 => 0,
            Self::V6 => 1,
        }
    }
}

/// The query socket of a lookup for one address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SocketId {
    /// The lookup.
    pub lookup: LookupId,
    /// The family of the socket and of its servers.
    pub family: Family,
}

/// The TCP exchange of one question of a lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StreamId {
    /// The lookup.
    pub lookup: LookupId,
    question: u8,
}

/// The result of an [`Action::Open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    /// The socket is bound to the address.
    Bound,
    /// Another socket holds the port: the resolver draws another one.
    PortInUse,
    /// The host could not open the socket.
    Failed,
}

/// The next thing for the host to do.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "each poll gives one action by value to its host, so a box would add an allocation for each lookup and save nothing"
)]
pub enum Action<'a> {
    /// Bind a UDP socket to `local`, the unspecified address of its family and a port from the
    /// entropy of the resolver. Then give the result to [`Resolver::opened`].
    Open {
        /// The socket.
        socket: SocketId,
        /// The address to bind.
        local: SocketAddr,
    },
    /// Send `bytes` as one datagram from the socket to `peer`. A send that fails is a lost
    /// datagram: the timer of the query sends again.
    Send {
        /// The socket.
        socket: SocketId,
        /// The server.
        peer: SocketAddr,
        /// The query.
        bytes: &'a [u8],
    },
    /// Close the socket.
    Close {
        /// The socket.
        socket: SocketId,
    },
    /// Open a TCP connection to `peer`, run an [`Exchange`](super::Exchange) of `query` on it,
    /// and give its answer to [`Resolver::receive_stream`], or its failure to
    /// [`Resolver::stream_failed`]. The server cut its UDP answer (RFC 7766).
    Connect {
        /// The exchange.
        stream: StreamId,
        /// The server.
        peer: SocketAddr,
        /// The query.
        query: &'a [u8],
    },
    /// The lookup ended.
    Done {
        /// The lookup.
        lookup: LookupId,
        /// Its resolution, or why it failed.
        result: Result<Resolution, Error>,
    },
    /// Nothing to do before `deadline`, the next datagram, or the next lookup.
    Wait {
        /// The next time of a timer, or `None` with no lookup.
        deadline: Option<Deadline>,
    },
}

/// The answer of a lookup: the addresses of the name, and its HTTPS records when the lookup asked
/// for them. It holds the charge of its memory until it drops.
#[derive(Debug)]
pub struct Resolution {
    exists: bool,
    addresses: Vec<IpAddr>,
    https: Option<Https>,
    expires: Instant,
    _charge: Permit,
}

/// The response that holds the HTTPS records of a name, and the name that owns them after its
/// aliases.
struct Https {
    message: Box<[u8]>,
    owner: NameBuf,
    _charge: Permit,
}

impl fmt::Debug for Https {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Https")
            .field("message_bytes", &self.message.len())
            .finish_non_exhaustive()
    }
}

impl Resolution {
    /// Whether the name exists. A name that does not exist (NXDOMAIN) has no addresses.
    #[must_use]
    pub const fn exists(&self) -> bool {
        self.exists
    }

    /// The addresses: the IPv6 addresses, then the IPv4 addresses, each in the order of the
    /// answer, at most the bound of the resolver.
    #[must_use]
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// The HTTPS records, in the order of the answer. A record set with a record that is not valid
    /// gives none (RFC 9460, section 2.2).
    pub fn services(&self) -> impl Iterator<Item = Service<'_>> {
        let message = self
            .https
            .as_ref()
            .and_then(|https| Message::parse(&https.message).ok());
        let owner = self.https.as_ref().map(|https| &https.owner);
        message.into_iter().flat_map(move |message| {
            message.answers().filter_map(move |record| match record.data {
                Data::Service(service)
                    if record.kind == Type::HTTPS && owner.is_some_and(|owner| record.name.eq_ignore_case(owner)) =>
                {
                    Some(service)
                }
                _ => None,
            })
        })
    }

    /// The time at which the first record of the resolution expires.
    #[must_use]
    pub const fn expires(&self) -> Instant {
        self.expires
    }
}

/// The resolver: its servers, its cache, and its lookups.
pub struct Resolver {
    servers: Vec<SocketAddr>,
    limits: Limits,
    entropy: ChaCha20Rng,
    cache: Cache,
    lookups: Vec<Option<Lookup>>,
    generation: u32,
    budget: Budget,
    /// The query of the last [`Action::Send`] or [`Action::Connect`].
    out: [u8; QUERY_BYTES_MAX],
    _charge: Permit,
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("servers", &self.servers.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Lookup {
    generation: u32,
    deadline: Deadline,
    sockets: [Socket; 2],
    questions: [Option<Question>; 3],
    exists: bool,
    addresses: Vec<IpAddr>,
    https: Option<Https>,
    expires: Option<Instant>,
    _charge: Permit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Socket {
    /// No question needs it yet.
    Unused,
    /// A question needs it: bind it to `port`. `tries` ports were in use before.
    Wanted {
        port: u16,
        tries: u8,
    },
    /// The host binds it.
    Opening {
        tries: u8,
    },
    Open,
    /// The host could not open it, or it closed.
    Closed,
}

#[derive(Debug)]
struct Question {
    kind: Type,
    /// The name asked now: the name of the lookup, or the target of its last alias.
    name: NameBuf,
    /// The aliases followed.
    chain: u8,
    id: u16,
    attempt: u8,
    server: usize,
    state: State,
}

#[derive(Debug)]
enum State {
    /// The next attempt waits for its socket or its send.
    Due,
    /// The query went: its answer is due before the instant.
    Waiting(Instant),
    /// The answer was cut: ask again over TCP. `connected` once the host has the action.
    Tcp {
        connected: bool,
    },
    Answered,
    Failed(Error),
}

impl Question {
    const fn finished(&self) -> bool {
        matches!(self.state, State::Answered | State::Failed(_))
    }
}

/// Draws the next 4 bytes of `entropy`, which a copy of the process that a fork made cannot do.
fn draw(entropy: &mut ChaCha20Rng) -> Result<u32, Error> {
    if !entropy.origin().is_current() {
        return Err(Error::new(
            Kind::Misuse,
            "the DNS resolver was seeded in another process",
        ));
    }
    Ok(entropy.next_u32())
}

fn draw_id(entropy: &mut ChaCha20Rng) -> Result<u16, Error> {
    let [low, high, ..] = draw(entropy)?.to_le_bytes();
    Ok(u16::from_le_bytes([low, high]))
}

fn draw_port(entropy: &mut ChaCha20Rng) -> Result<u16, Error> {
    let offset = (u64::from(draw(entropy)?) * PORTS) >> 32;
    Ok(PORT_FIRST + u16::try_from(offset).expect("the offset is below 64,512"))
}

/// Whether `deadline` is reached at `now`, or is in another clock domain.
fn reached(deadline: Instant, now: Instant) -> bool {
    now.compare(deadline) != Ok(Ordering::Less)
}

/// The earlier of two instants of one domain.
fn earlier(a: Option<Instant>, b: Instant) -> Instant {
    match a {
        Some(a) if a.compare(b) == Ok(Ordering::Less) => a,
        _ => b,
    }
}

/// The instant `seconds` after `now`, at most `max` after it.
fn after(now: Instant, seconds: u32, max: Duration) -> Instant {
    let ttl = Duration::from_secs(u64::from(seconds)).min(max);
    now.checked_add(ttl).unwrap_or(now)
}

/// What an answer holds for a question.
enum Taken {
    /// The records of the type for `owner`, the name after the aliases, with the least TTL of
    /// them.
    Records { ttl: u32, owner: NameBuf, count: usize },
    /// An alias to `target` with no record of the type after it.
    Alias { target: NameBuf, followed: u8 },
    /// No record of the type and no alias: the name has no record of the type.
    Empty,
    /// A record of the type does not have its format: reject the record set.
    Malformed,
}

/// Reads the records of `kind` for `name` in the answers of `message`, after at most `chain`
/// aliases, and gives the data of each to `keep`.
fn take<'m>(message: &Message<'m>, name: &NameBuf, kind: Type, chain: u8, mut keep: impl FnMut(Data<'m>)) -> Taken {
    let mut owner = name.clone();
    let mut ttl = u32::MAX;
    let mut followed = 0;
    loop {
        let owned = |record: &wire::Record<'_>| record.class == Class::IN && record.name.eq_ignore_case(&owner);
        let mut set = message
            .answers()
            .filter(|record| record.kind == kind && owned(record))
            .peekable();
        if set.peek().is_some() {
            let mut least = ttl;
            let mut count = 0;
            for record in set.clone() {
                if matches!(record.data, Data::Malformed(_)) {
                    return Taken::Malformed;
                }
                least = least.min(record.ttl);
                count += 1;
            }
            set.for_each(|record| keep(record.data));
            return Taken::Records {
                ttl: least,
                owner,
                count,
            };
        }
        let Some(alias) = message
            .answers()
            .find(|record| record.kind == Type::CNAME && owned(record))
        else {
            return if followed == 0 {
                Taken::Empty
            } else {
                Taken::Alias {
                    target: owner,
                    followed,
                }
            };
        };
        let Data::Cname(target) = alias.data else {
            return Taken::Malformed;
        };
        ttl = ttl.min(alias.ttl);
        owner = target.to_buf();
        followed += 1;
        if followed > chain {
            return Taken::Alias {
                target: owner,
                followed,
            };
        }
    }
}

/// The TTL of a negative answer: the least of the TTL and the minimum of the SOA record of its
/// authority section (RFC 2308, section 5). `None` with no SOA record: then no cache keeps it.
fn negative_ttl(message: &Message<'_>) -> Option<u32> {
    message.authorities().find_map(|record| match record.data {
        Data::Soa(soa) => Some(record.ttl.min(soa.minimum)),
        _ => None,
    })
}

impl Resolver {
    /// A resolver with `config`. It charges its lookups and its cache to the budget, and refuses
    /// with [`Kind::Overload`] when the budget cannot pay, and with [`Kind::Misuse`] with no
    /// server, more than [`SERVERS_MAX`] servers, or a generator seeded in another process.
    pub fn new(config: Config<'_>) -> Result<Self, Error> {
        if config.servers.is_empty() || config.servers.len() > SERVERS_MAX {
            return Err(Error::new(Kind::Misuse, "a DNS resolver needs one to eight servers"));
        }
        if !config.entropy.origin().is_current() {
            return Err(Error::new(
                Kind::Misuse,
                "the DNS resolver was seeded in another process",
            ));
        }
        let lookups = config.limits.lookups.get();
        let bytes = lookups
            .checked_mul(size_of::<Option<Lookup>>())
            .and_then(|bytes| bytes.checked_add(SERVERS_MAX * size_of::<SocketAddr>()))
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(Error::new(Kind::Overload, "the DNS resolver is too large"))?;
        let charge = config
            .budget
            .reserve(bytes)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the DNS resolver"))?;
        let unavailable = |_| Error::new(Kind::Overload, "the memory for the DNS resolver is not available");
        let servers = try_copy(config.servers).map_err(unavailable)?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(lookups).map_err(unavailable)?;
        slots.resize_with(lookups, || None);
        Ok(Self {
            servers,
            limits: config.limits,
            cache: Cache::new(
                config.limits.cache_entries,
                config.limits.cache_bytes,
                config.budget,
                &config.entropy,
            )?,
            entropy: config.entropy,
            lookups: slots,
            generation: 0,
            budget: config.budget.clone(),
            out: [0; QUERY_BYTES_MAX],
            _charge: charge,
        })
    }

    /// Starts a lookup of `name` for `records`, which ends by `deadline`. The cache answers each
    /// question that it holds, and the others go to the servers. Refuses with [`Kind::Overload`]
    /// when each lookup slot is in use or the budget cannot pay.
    pub fn lookup(
        &mut self,
        name: &NameBuf,
        records: Records,
        deadline: Deadline,
        now: Instant,
    ) -> Result<LookupId, Error> {
        let slot = self
            .lookups
            .iter()
            .position(Option::is_none)
            .ok_or(Error::new(Kind::Overload, "each DNS lookup slot is in use"))?;
        let (addresses, charge) = crate::drive::storage(self.limits.addresses.get(), &self.budget).ok_or(
            Error::new(Kind::Overload, "the budget or the memory refused the DNS lookup"),
        )?;
        let mut lookup = Lookup {
            generation: self.generation,
            deadline,
            sockets: [Socket::Unused; 2],
            questions: [None, None, None],
            exists: true,
            addresses,
            https: None,
            expires: None,
            _charge: charge,
        };
        let https_owner = match records {
            Records::Addresses => None,
            Records::AddressesAndHttps { port } => name.https_owner(port),
        };
        // AAAA goes first, so the cached addresses stay in family order.
        let asked = [
            (Type::AAAA, Some(name)),
            (Type::A, Some(name)),
            (Type::HTTPS, https_owner.as_ref()),
        ];
        for (place, (kind, name)) in lookup.questions.iter_mut().zip(asked) {
            let Some(name) = name else { continue };
            if let Some((answer, expires)) = self.cache.get(name, kind, now) {
                lookup.expires = Some(earlier(lookup.expires, expires));
                match answer {
                    Answer::Addresses(addresses) => {
                        let room = lookup.addresses.capacity() - lookup.addresses.len();
                        lookup
                            .addresses
                            .extend_from_slice(&addresses[..room.min(addresses.len())]);
                    }
                    Answer::Records(stored) => {
                        let message = Message::parse(stored)
                            .map_err(|_| Error::new(Kind::Malformed, "a cached DNS answer does not parse"))?;
                        let taken = take(&message, name, kind, self.limits.chain, |data| {
                            keep(&mut lookup.addresses, data);
                        });
                        if kind == Type::HTTPS
                            && let Taken::Records { owner, .. } = taken
                        {
                            lookup.https = https(&self.budget, stored, owner);
                        }
                    }
                    Answer::NoData => {}
                    Answer::NoName => lookup.exists &= kind == Type::HTTPS,
                }
                continue;
            }
            *place = Some(Question {
                kind,
                name: name.clone(),
                chain: 0,
                id: draw_id(&mut self.entropy)?,
                attempt: 0,
                server: 0,
                state: State::Due,
            });
        }
        let id = LookupId {
            slot: u32::try_from(slot).map_err(|_| Error::new(Kind::Overload, "too many DNS lookup slots"))?,
            generation: self.generation,
        };
        self.generation = self.generation.wrapping_add(1);
        self.lookups[slot] = Some(lookup);
        Ok(id)
    }

    /// Ends `lookup` early. After its sockets close, it gives [`Action::Done`] with what its
    /// questions found, or with [`Kind::Cancelled`] when they found nothing. A lookup that ended
    /// already changes nothing.
    pub fn cancel(&mut self, lookup: LookupId) {
        if let Some(found) = find(&mut self.lookups, lookup) {
            for question in found.questions.iter_mut().flatten() {
                if !question.finished() {
                    question.state = State::Failed(Error::new(Kind::Cancelled, "the DNS lookup was cancelled"));
                }
            }
        }
    }

    /// The next action for the host at `now`. Do it before the next call: a send or a connect
    /// borrows its query from the resolver.
    pub fn poll(&mut self, now: Instant) -> Action<'_> {
        self.poll_slots(0..self.lookups.len(), now)
    }

    /// The next action of `lookup` alone at `now`, as [`poll`](Self::poll) gives it: a host that
    /// drives each lookup in the task of its caller takes the actions of that lookup only. Gives
    /// [`Action::Wait`] with no deadline for a lookup that ended.
    pub fn poll_lookup(&mut self, lookup: LookupId, now: Instant) -> Action<'_> {
        match usize::try_from(lookup.slot) {
            Ok(slot) if find(&mut self.lookups, lookup).is_some() => self.poll_slots(slot..=slot, now),
            _ => Action::Wait { deadline: None },
        }
    }

    /// The next action of the lookups in `slots`.
    fn poll_slots(&mut self, slots: impl IntoIterator<Item = usize>, now: Instant) -> Action<'_> {
        let mut next: Option<Instant> = None;
        for slot in slots {
            let Some(lookup) = self.lookups[slot].as_mut() else {
                continue;
            };
            let lookup_id = LookupId {
                slot: u32::try_from(slot).expect("the slots fit in u32 at lookup"),
                generation: lookup.generation,
            };
            let addressed = !lookup.addresses.is_empty()
                && (lookup.questions.iter().flatten())
                    .all(|question| question.kind == Type::HTTPS || question.finished());
            if addressed && let Ok(soon) = now.checked_add(RESOLUTION_DELAY) {
                lookup.deadline = Deadline::at(earlier(Some(lookup.deadline.instant()), soon));
            }
            if reached(lookup.deadline.instant(), now) {
                for question in lookup.questions.iter_mut().flatten() {
                    if !question.finished() {
                        question.state =
                            State::Failed(Error::new(Kind::Deadline, "the DNS lookup reached its deadline"));
                    }
                }
            }
            for question in lookup.questions.iter_mut().flatten() {
                if let State::Waiting(until) = question.state
                    && reached(until, now)
                {
                    let failure = Error::new(Kind::Deadline, "no DNS server answered in time");
                    retry(
                        question,
                        &self.servers,
                        self.limits.attempts,
                        &mut self.entropy,
                        failure,
                    );
                }
            }
            if lookup.questions.iter().flatten().all(Question::finished) {
                if lookup
                    .sockets
                    .iter()
                    .any(|socket| matches!(socket, Socket::Opening { .. }))
                {
                    continue;
                }
                if let Some(family) = [Family::V4, Family::V6]
                    .into_iter()
                    .find(|family| lookup.sockets[family.index()] == Socket::Open)
                {
                    lookup.sockets[family.index()] = Socket::Closed;
                    return Action::Close {
                        socket: SocketId {
                            lookup: lookup_id,
                            family,
                        },
                    };
                }
                let lookup = self.lookups[slot].take().expect("the slot holds the lookup");
                return Action::Done {
                    lookup: lookup_id,
                    result: lookup.result(now),
                };
            }
            for (index, question) in lookup.questions.iter_mut().enumerate() {
                let Some(question) = question else {
                    continue;
                };
                match question.state {
                    State::Due => {
                        let server = self.servers[question.server];
                        let family = Family::of(server);
                        let socket = SocketId {
                            lookup: lookup_id,
                            family,
                        };
                        match lookup.sockets[family.index()] {
                            Socket::Unused => match draw_port(&mut self.entropy) {
                                Ok(port) => lookup.sockets[family.index()] = Socket::Wanted { port, tries: 0 },
                                Err(error) => question.state = State::Failed(error),
                            },
                            Socket::Wanted { .. } | Socket::Opening { .. } | Socket::Open => {}
                            Socket::Closed => {
                                let failure =
                                    Error::new(Kind::Unsupported, "the host could not open a DNS query socket");
                                retry(
                                    question,
                                    &self.servers,
                                    self.limits.attempts,
                                    &mut self.entropy,
                                    failure,
                                );
                                continue;
                            }
                        }
                        if let Socket::Wanted { port, tries } = lookup.sockets[family.index()] {
                            lookup.sockets[family.index()] = Socket::Opening { tries };
                            let local = match family {
                                Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                                Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                            };
                            return Action::Open {
                                socket,
                                local: SocketAddr::new(local, port),
                            };
                        }
                        if lookup.sockets[family.index()] != Socket::Open {
                            continue;
                        }
                        let Ok(len) = wire::write_query(
                            &mut self.out,
                            question.id,
                            &question.name,
                            question.kind,
                            self.limits.udp_payload,
                        ) else {
                            question.state = State::Failed(Error::new(Kind::Overload, "the DNS query does not fit"));
                            continue;
                        };
                        question.state = State::Waiting(
                            now.checked_add(wait(self.limits.retransmit, question.attempt))
                                .unwrap_or(now),
                        );
                        return Action::Send {
                            socket,
                            peer: server,
                            bytes: &self.out[..len],
                        };
                    }
                    State::Tcp { connected: false } => {
                        let Ok(len) =
                            wire::write_query(&mut self.out, question.id, &question.name, question.kind, u16::MAX)
                        else {
                            question.state = State::Failed(Error::new(Kind::Overload, "the DNS query does not fit"));
                            continue;
                        };
                        question.state = State::Tcp { connected: true };
                        return Action::Connect {
                            stream: StreamId {
                                lookup: lookup_id,
                                question: u8::try_from(index).expect("a lookup has three questions"),
                            },
                            peer: self.servers[question.server],
                            query: &self.out[..len],
                        };
                    }
                    State::Waiting(until) => next = Some(earlier(next, until)),
                    State::Tcp { connected: true } | State::Answered | State::Failed(_) => {}
                }
            }
            next = Some(earlier(next, lookup.deadline.instant()));
        }
        Action::Wait {
            deadline: next.map(Deadline::at),
        }
    }

    /// Takes the result of [`Action::Open`] for `socket`.
    pub fn opened(&mut self, socket: SocketId, opened: Opened) {
        let Self { lookups, entropy, .. } = self;
        let Some(lookup) = find(lookups, socket.lookup) else {
            return;
        };
        let place = &mut lookup.sockets[socket.family.index()];
        let Socket::Opening { tries } = *place else {
            return;
        };
        *place = match opened {
            Opened::Bound => Socket::Open,
            Opened::PortInUse if tries + 1 < BIND_TRIES_MAX => match draw_port(entropy) {
                Ok(port) => Socket::Wanted { port, tries: tries + 1 },
                Err(_) => Socket::Closed,
            },
            Opened::PortInUse | Opened::Failed => Socket::Closed,
        };
    }

    /// Takes `bytes`, a datagram that `socket` received from `peer` at `now`. A datagram that is
    /// not the answer to a query of the socket changes nothing: its server, its ID, and its
    /// question must be those of the query.
    pub fn receive(&mut self, socket: SocketId, peer: SocketAddr, bytes: &[u8], now: Instant) {
        let servers = &self.servers;
        let Some(lookup) = find(&mut self.lookups, socket.lookup) else {
            return;
        };
        if lookup.sockets[socket.family.index()] != Socket::Open {
            return;
        }
        let Ok(message) = Message::parse(bytes) else {
            return;
        };
        let id = message.header().id;
        let Some(index) = lookup.questions.iter().position(|question| {
            question.as_ref().is_some_and(|question| {
                matches!(question.state, State::Waiting(_))
                    && question.id == id
                    && servers[question.server] == peer
                    && Family::of(peer) == socket.family
            })
        }) else {
            return;
        };
        self.answer(socket.lookup, index, &message, bytes, Transport::Udp, now);
    }

    /// Takes the answer of the TCP exchange `stream`.
    pub fn receive_stream(&mut self, stream: StreamId, bytes: &[u8], now: Instant) {
        let Ok(message) = Message::parse(bytes) else {
            self.stream_failed(stream, now);
            return;
        };
        let index = usize::from(stream.question);
        let connected = find(&mut self.lookups, stream.lookup)
            .and_then(|lookup| lookup.questions.get(index)?.as_ref())
            .is_some_and(|question| matches!(question.state, State::Tcp { connected: true }));
        if connected {
            self.answer(stream.lookup, index, &message, bytes, Transport::Tcp, now);
        }
    }

    /// Takes the failure of the TCP exchange `stream`: the question asks the next server.
    pub fn stream_failed(&mut self, stream: StreamId, _now: Instant) {
        let Self {
            lookups,
            servers,
            limits,
            entropy,
            ..
        } = self;
        let Some(question) = find(lookups, stream.lookup)
            .and_then(|lookup| lookup.questions.get_mut(usize::from(stream.question))?.as_mut())
        else {
            return;
        };
        if matches!(question.state, State::Tcp { connected: true }) {
            let failure = Error::new(Kind::Unsupported, "the TCP exchange with the DNS server failed");
            retry(question, servers, limits.attempts, entropy, failure);
        }
    }

    /// Takes `message`, the answer to question `index` of `lookup`, with its `bytes`.
    fn answer(
        &mut self,
        lookup: LookupId,
        index: usize,
        message: &Message<'_>,
        bytes: &[u8],
        transport: Transport,
        now: Instant,
    ) {
        let Self {
            lookups,
            servers,
            limits,
            entropy,
            cache,
            budget,
            ..
        } = self;
        let Some(found) = find(lookups, lookup) else {
            return;
        };
        let Some(question) = found.questions[index].as_mut() else {
            return;
        };
        let header = message.header();
        let asked = message.questions().next();
        let matches = header.flags.response()
            && header.flags.opcode() == 0
            && header.questions == 1
            && header.id == question.id
            && asked.is_some_and(|asked| {
                asked.class == Class::IN && asked.kind == question.kind && asked.name.eq_ignore_case(&question.name)
            });
        if !matches {
            return;
        }
        if transport == Transport::Udp && header.flags.truncated() {
            question.state = State::Tcp { connected: false };
            return;
        }
        match header.flags.rcode() {
            Rcode::NO_ERROR => {
                let room = limits.chain.saturating_sub(question.chain);
                let before = found.addresses.len();
                let taken = take(message, &question.name, question.kind, room, |data| {
                    keep(&mut found.addresses, data);
                });
                match taken {
                    Taken::Records { ttl, owner, count } => {
                        let expires = after(now, ttl, limits.ttl_max);
                        // The other family can take some of the address slots. Never cache a partial set.
                        let stored =
                            if found.addresses.len() - before == count && count <= bytes.len() / size_of::<IpAddr>() {
                                let start = if question.kind == Type::A { before } else { 0 };
                                Stored::Addresses(&found.addresses[start..start + count], bytes.len())
                            } else {
                                Stored::Records(bytes)
                            };
                        cache.insert(&question.name, question.kind, stored, expires, now);
                        found.expires = Some(earlier(found.expires, expires));
                        if question.kind == Type::HTTPS {
                            found.https = https(budget, bytes, owner);
                        }
                        question.state = State::Answered;
                    }
                    Taken::Alias { target, followed } => {
                        let chain = question.chain.saturating_add(followed);
                        if chain > limits.chain {
                            question.state =
                                State::Failed(Error::new(Kind::Malformed, "the CNAME chain is longer than its bound"));
                            return;
                        }
                        question.name = target;
                        question.chain = chain;
                        match draw_id(entropy) {
                            Ok(id) => {
                                question.id = id;
                                question.state = State::Due;
                            }
                            Err(error) => question.state = State::Failed(error),
                        }
                    }
                    Taken::Empty => {
                        if let Some(ttl) = negative_ttl(message) {
                            let expires = after(now, ttl, limits.negative_ttl_max);
                            cache.insert(&question.name, question.kind, Stored::NoData, expires, now);
                            found.expires = Some(earlier(found.expires, expires));
                        }
                        question.state = State::Answered;
                    }
                    // RFC 9460, section 2.2: reject the record set, and go on with no binding.
                    Taken::Malformed if question.kind == Type::HTTPS => question.state = State::Answered,
                    Taken::Malformed => {
                        let failure = Error::new(Kind::Malformed, "the DNS answers are not valid");
                        retry(question, servers, limits.attempts, entropy, failure);
                    }
                }
            }
            Rcode::NAME_ERROR => {
                if let Some(ttl) = negative_ttl(message) {
                    let expires = after(now, ttl, limits.negative_ttl_max);
                    cache.insert(&question.name, question.kind, Stored::NoName, expires, now);
                    found.expires = Some(earlier(found.expires, expires));
                }
                // The HTTPS records can have an owner that is not the name of the lookup.
                if question.chain == 0 && question.kind != Type::HTTPS {
                    found.exists = false;
                }
                question.state = State::Answered;
            }
            _ => {
                let failure = Error::new(Kind::Unsupported, "each DNS server refused or failed the query");
                retry(question, servers, limits.attempts, entropy, failure);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
}

fn find(lookups: &mut [Option<Lookup>], id: LookupId) -> Option<&mut Lookup> {
    let lookup = lookups.get_mut(usize::try_from(id.slot).ok()?)?.as_mut()?;
    (lookup.generation == id.generation).then_some(lookup)
}

/// The wait for the answer to attempt `attempt`: `first`, doubled for each attempt before it.
fn wait(first: Duration, attempt: u8) -> Duration {
    first.saturating_mul(1 << u32::from(attempt.min(BACKOFF_MAX)))
}

/// Gives `question` its next attempt, to the next server with a new ID, or after its last attempt
/// fails it with `failure`.
fn retry(
    question: &mut Question,
    servers: &[SocketAddr],
    attempts: NonZeroU8,
    entropy: &mut ChaCha20Rng,
    failure: Error,
) {
    let attempt = question.attempt.saturating_add(1);
    if attempt >= attempts.get() {
        question.state = State::Failed(failure);
        return;
    }
    match draw_id(entropy) {
        Ok(id) => {
            question.attempt = attempt;
            question.server = (question.server + 1) % servers.len();
            question.id = id;
            question.state = State::Due;
        }
        Err(error) => question.state = State::Failed(error),
    }
}

/// Keeps the address of `data` in `addresses`, while they hold fewer than their capacity.
fn keep(addresses: &mut Vec<IpAddr>, data: Data<'_>) {
    // The IPv6 addresses come first, and each family keeps the order of its answers, whichever
    // answer arrives first.
    let (address, at) = match data {
        Data::A(address) => (IpAddr::V4(address), addresses.len()),
        Data::Aaaa(address) => (
            IpAddr::V6(address),
            addresses.iter().position(IpAddr::is_ipv4).unwrap_or(addresses.len()),
        ),
        _ => return,
    };
    if addresses.len() < addresses.capacity() {
        addresses.insert(at, address);
    }
}

/// A copy of the response `bytes` for the HTTPS records of `owner`, charged to `budget`, or
/// `None` when the budget or the memory refuse it.
fn https(budget: &Budget, bytes: &[u8], owner: NameBuf) -> Option<Https> {
    let charge = budget.reserve(u64::try_from(bytes.len()).ok()?).ok()?;
    Some(Https {
        message: try_copy(bytes).ok()?.into_boxed_slice(),
        owner,
        _charge: charge,
    })
}

impl Lookup {
    /// The resolution of the lookup: its answers if one question of the addresses has one, or the
    /// failure of its first question.
    fn result(self, now: Instant) -> Result<Resolution, Error> {
        let answered = self
            .questions
            .iter()
            .flatten()
            .any(|question| matches!(question.state, State::Answered))
            || self.questions.iter().all(Option::is_none);
        if !answered {
            let failure = self
                .questions
                .into_iter()
                .flatten()
                .find_map(|question| match question.state {
                    State::Failed(error) => Some(error),
                    _ => None,
                });
            return Err(failure.unwrap_or(Error::new(Kind::Deadline, "the DNS lookup reached its deadline")));
        }
        let (addresses, charge) = (self.addresses, self._charge);
        Ok(Resolution {
            exists: self.exists,
            addresses,
            https: self.https,
            expires: self.expires.unwrap_or(now),
            _charge: charge,
        })
    }
}
