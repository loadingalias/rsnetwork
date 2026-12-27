//! The connection pool of a client: which connection carries the next request, with no I/O.
//!
//! The host owns the sockets and makes each connection. The [`Pool`] holds the connections as
//! values of the type of the host, and decides which one a request can use:
//!
//! 1. [`acquire`](Pool::acquire) gives a connection of the [`Key`] of the request that can take one
//!    more exchange, or `None`. For HTTP/2 and HTTP/3, [`coalesce`](Pool::coalesce) then looks for
//!    a connection of another name of the same server.
//! 2. With `None`, the host makes a connection and gives it to [`insert`](Pool::insert), which
//!    counts the exchange of the request on it. Before it, [`evict`](Pool::evict) makes room in a
//!    full pool.
//! 3. At the end of the exchange, the host calls [`release`](Pool::release), or
//!    [`remove`](Pool::remove) when the connection cannot carry another one.
//! 4. The host calls [`expire`](Pool::expire) at the [`deadline`](Pool::deadline) of the pool, and
//!    closes each connection that it gives.
//!
//! One pool shares one TLS configuration with the same trust roots, client identity, key exchange
//! and cipher suites. When one of them changes, [`retire`](Pool::retire) ends the use of each
//! connection that the pool holds. The key of a request has no part for them.
//!
//! ```
//! use core::num::{NonZeroU32, NonZeroU64};
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::client::pool::{Key, KeyExchange, Limits, Pool};
//! use rsnetwork::message::Version;
//! use rsnetwork::time::{ClockDomain, Instant, Suspend};
//! use rsnetwork::value::{Authority, Scheme};
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
//! let mut pool = Pool::new(Limits::default(), &budget)?;
//! let now = Instant::new(ClockDomain::new(1, Suspend::Pauses), 0);
//! let key = Key {
//!     scheme: Scheme::HTTPS,
//!     authority: Authority::new(b"example.com")?,
//!     version: Version::Http11,
//!     proxy: None,
//!     partition: b"user-17",
//! };
//! // The pool has no connection of this key: make one, and insert it with its first exchange.
//! assert!(pool.acquire(&key, KeyExchange::Hybrid, now).is_none());
//! let one = NonZeroU32::new(1).expect("not zero");
//! let id = pool
//!     .insert(&key, "192.0.2.1:443".parse()?, KeyExchange::Hybrid, one, "the connection", now)
//!     .map_err(|(error, _connection)| error)?;
//! assert_eq!(pool.get(id), Some(&mut "the connection"));
//! // The exchange ended, and the connection stays for the next request of the same key.
//! assert!(pool.release(id, now).is_none());
//! assert_eq!(pool.acquire(&key, KeyExchange::Hybrid, now), Some(id));
//! # Ok(())
//! # }
//! ```

use core::net::{IpAddr, SocketAddr};
use core::num::{NonZeroU32, NonZeroUsize};
use core::time::Duration;

use crate::capacity::{Budget, Permit};
use crate::drive::{Error, Kind, misuse, storage};
use crate::message::Version;
use crate::time::{Deadline, Instant};
use crate::value::{Authority, Host, Scheme};

/// The most bytes of a privacy partition.
pub const PARTITION_BYTES_MAX: usize = 32;

/// The slots that one [`Pool::expire`] visits at most when it looks for the connections that
/// were busy at the drain deadline of a [`Pool::retire`].
const SWEEP_SLOTS_MAX: u32 = 64;

const NONE: u32 = u32::MAX;
const FULL: Error = Error::new(Kind::Overload, "the pool holds its most connections");
const KEY: Error = Error::new(
    Kind::Misuse,
    "a pool key needs a port, a scheme of at most 255 bytes, and a partition of at most 32 bytes",
);
const ROOM: Error = Error::new(Kind::Overload, "the budget refused a connection of the pool");

/// The bounds of a [`Pool`].
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The connections that the pool holds at most. An insert above it refuses, and
    /// [`Pool::evict`] makes room.
    pub connections_max: NonZeroUsize,
    /// The time that a connection with no exchange stays in the pool.
    pub idle: Duration,
    /// The age after which a connection takes no new exchange, or `None` for no limit. Set it
    /// when the addresses of a name change, for example behind a load balancer.
    pub lifetime: Option<Duration>,
}

impl Default for Limits {
    /// 256 connections, 90 s of idle time, and no lifetime.
    fn default() -> Self {
        Self {
            connections_max: NonZeroUsize::new(256).expect("not zero"),
            idle: Duration::from_secs(90),
            lifetime: None,
        }
    }
}

/// The identity of a connection for its reuse. A request uses a connection only when each part of
/// its key is equal: the scheme, the host, and the port of the origin, the protocol, and the
/// proxy route and privacy partition.
#[derive(Clone, Copy, Debug)]
pub struct Key<'a> {
    /// The scheme of the origin. It gives the port when the authority has none: 443 for `https`,
    /// and 80 for `http`.
    pub scheme: Scheme<'a>,
    /// The host and the port of the origin. The case of a name has no meaning.
    pub authority: Authority<'a>,
    /// The protocol of the connection.
    pub version: Version,
    /// The proxy identity, or `None` for a direct connection.
    pub proxy: Option<super::proxy::Id>,
    /// The privacy partition of the application, at most [`PARTITION_BYTES_MAX`] bytes: for
    /// example the principal or the site that the request acts for. The pool compares it byte for
    /// byte and gives it no meaning. Two requests with different partitions never share a
    /// connection.
    pub partition: &'a [u8],
}

impl Key<'_> {
    /// The key as bytes, and the count of them before the host: the protocol, then the bytes of
    /// [`origin_bytes`]. So the keys of the names of one server differ only in the host.
    fn bytes(&self) -> Option<(impl Iterator<Item = u8> + Clone + '_, usize)> {
        let (origin, host) = origin_bytes(self.scheme, self.authority, self.partition, self.proxy)?;
        Some(([self.version as u8].into_iter().chain(origin), host + 1))
    }
}

/// The bytes of an origin, partition and route, and the count before the host.
/// Gives `None` with no port, with a scheme above 255 bytes, or with a partition
/// above [`PARTITION_BYTES_MAX`].
pub(crate) fn origin_bytes<'a>(
    scheme: Scheme<'a>,
    authority: Authority<'a>,
    partition: &'a [u8],
    proxy: Option<super::proxy::Id>,
) -> Option<(impl Iterator<Item = u8> + Clone + 'a, usize)> {
    let scheme = scheme.as_bytes();
    let port = authority.port().or_else(|| {
        [(Scheme::HTTPS, 443), (Scheme::HTTP, 80)]
            .into_iter()
            .find_map(|(known, port)| scheme.eq_ignore_ascii_case(known.as_bytes()).then_some(port))
    })?;
    let lens = [u8::try_from(scheme.len()).ok()?, u8::try_from(partition.len()).ok()?];
    if partition.len() > PARTITION_BYTES_MAX {
        return None;
    }
    // An address is a zero byte and its 16 bytes. A name has no zero byte, so no name is
    // equal to an address.
    let (name, address) = match authority.host() {
        Host::Name(name) => (name, None),
        Host::Ip(IpAddr::V4(address)) => (&[][..], Some(address.to_ipv6_mapped())),
        Host::Ip(IpAddr::V6(address)) => (&[][..], Some(address)),
    };
    // The high bit of the partition length announces a proxy identity.
    const { assert!(PARTITION_BYTES_MAX < 0x80) }
    let route = proxy.map(super::proxy::Id::bytes);
    let bytes = [lens[0]]
        .into_iter()
        .chain(scheme.iter().map(u8::to_ascii_lowercase))
        .chain(port.to_be_bytes())
        .chain([lens[1] | if route.is_some() { 0x80 } else { 0 }])
        .chain(partition.iter().copied())
        .chain(route.into_iter().flatten())
        .chain(name.iter().map(u8::to_ascii_lowercase))
        .chain(
            address
                .into_iter()
                .flat_map(|address| [0].into_iter().chain(address.octets())),
        );
    Some((
        bytes,
        4 + scheme.len() + partition.len() + route.map_or(0, |id| id.len()),
    ))
}

/// The key exchange of a connection, from the group that its handshake reports, and the least
/// one that a request takes. A connection with no TLS is `Classical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyExchange {
    /// A classical group, or no TLS.
    Classical,
    /// A hybrid of a classical and a post-quantum group.
    Hybrid,
}

#[cfg(feature = "tls")]
impl From<crate::tls::Group> for KeyExchange {
    fn from(group: crate::tls::Group) -> Self {
        if group == crate::tls::Group::X25519_MLKEM768 {
            Self::Hybrid
        } else {
            Self::Classical
        }
    }
}

/// A connection in a [`Pool`]. The pool refuses the ID of a connection that left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id {
    slot: u32,
    serial: u64,
}

struct Entry<C> {
    connection: C,
    serial: u64,
    key: Vec<u8>,
    _charge: Permit,
    peer: SocketAddr,
    exchange: KeyExchange,
    /// The count of [`Pool::retire`] calls at the insert.
    epoch: u32,
    /// The exchanges that the connection carries at one time, and the ones in progress.
    capacity: u32,
    busy: u32,
    /// A 421 answer: the connection serves only its own name.
    alone: bool,
    /// When the connection takes no new exchange, from the lifetime.
    old: Option<Instant>,
    /// When the idle time ends. The idle list has the connections with no exchange, the oldest
    /// first: `before` and `after` are its links.
    until: Instant,
    before: u32,
    after: u32,
}

/// The connections of one client, for one TLS configuration. See the [module](self).
pub struct Pool<C> {
    limits: Limits,
    budget: Budget,
    slots: Vec<Option<Entry<C>>>,
    free: Vec<u32>,
    /// The slots in the order of their keys.
    order: Vec<u32>,
    _charge: [Permit; 3],
    serial: u64,
    epoch: u32,
    /// The first and the last connection of the idle list.
    idle: [u32; 2],
    /// The drain deadline of the last retire, and the next slot of its sweep.
    drain: Option<(Deadline, u32)>,
}

impl<C> core::fmt::Debug for Pool<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pool")
            .field("connections", &self.order.len())
            .finish_non_exhaustive()
    }
}

impl<C> Pool<C> {
    /// Makes an empty pool. `budget` pays for its tables now, and for the key of each connection.
    /// Refuses with [`Kind::Overload`] when the budget refuses the tables.
    pub fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        let max = limits.connections_max.get();
        let Ok(last) = u32::try_from(max) else {
            return Err(misuse("a pool holds fewer than 2^32 connections"));
        };
        let (mut slots, slots_charge) = storage(max, budget).ok_or(ROOM)?;
        let (mut free, free_charge) = storage(max, budget).ok_or(ROOM)?;
        let (order, order_charge) = storage(max, budget).ok_or(ROOM)?;
        slots.resize_with(max, || None);
        free.extend((0..last).rev());
        Ok(Self {
            limits,
            budget: budget.clone(),
            slots,
            free,
            order,
            _charge: [slots_charge, free_charge, order_charge],
            serial: 0,
            epoch: 0,
            idle: [NONE; 2],
            drain: None,
        })
    }

    /// The count of the slots, which `new` checked.
    fn slots_end(&self) -> u32 {
        u32::try_from(self.slots.len()).expect("the pool has fewer than 2^32 slots")
    }

    /// The connections in the pool.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether the pool holds no connection.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    fn entry(&mut self, id: Id) -> Option<&mut Entry<C>> {
        self.slots
            .get_mut(id.slot as usize)?
            .as_mut()
            .filter(|entry| entry.serial == id.serial)
    }

    /// The connection of `id`, or `None` after it left the pool.
    pub fn get(&mut self, id: Id) -> Option<&mut C> {
        self.entry(id).map(|entry| &mut entry.connection)
    }

    /// The remote address of the connection of `id`, from its insert, or `None` after it left the
    /// pool. An egress policy checks it before a request goes on the connection
    /// ([`Follow::admits`](super::follow::Follow::admits)).
    pub fn peer(&mut self, id: Id) -> Option<SocketAddr> {
        self.entry(id).map(|entry| entry.peer)
    }

    fn key(&self, slot: u32) -> &[u8] {
        self.slots[slot as usize].as_ref().map_or(&[], |entry| &entry.key)
    }

    /// The slots, in the order of their keys, whose key starts with `prefix`.
    fn run<'a>(&'a self, prefix: impl Iterator<Item = u8> + Clone + 'a) -> impl Iterator<Item = u32> + 'a {
        let len = prefix.clone().count();
        let prefix = move |slot: u32| self.key(slot).iter().copied().take(len).cmp(prefix.clone());
        let start = self.order.partition_point(|slot| prefix(*slot).is_lt());
        self.order[start..]
            .iter()
            .copied()
            .take_while(move |slot| prefix(*slot).is_eq())
    }

    /// Whether the connection of `slot` takes one more exchange now, for a request that needs
    /// `need`.
    fn takes(&self, slot: u32, need: KeyExchange, now: Instant) -> bool {
        self.serves(slot, need, now)
            && self.slots[slot as usize]
                .as_ref()
                .is_some_and(|entry| entry.busy < entry.capacity)
    }

    /// Whether the connection of `slot` serves a request that needs `need`, when it has a free
    /// place.
    fn serves(&self, slot: u32, need: KeyExchange, now: Instant) -> bool {
        self.slots[slot as usize].as_ref().is_some_and(|entry| {
            entry.epoch == self.epoch
                && entry.capacity > 0
                && entry.exchange >= need
                && entry.old.is_none_or(|old| now.as_nanos() < old.as_nanos())
        })
    }

    /// Whether the pool holds a connection of `key` that serves a request that needs `need`, also
    /// one with no free place now: a request can wait for its place.
    pub fn holds(&self, key: &Key<'_>, need: KeyExchange, now: Instant) -> bool {
        let Some((key, _)) = key.bytes() else {
            return false;
        };
        let len = key.clone().count();
        self.run(key)
            .any(|slot| self.key(slot).len() == len && self.serves(slot, need, now))
    }

    /// Counts one more exchange on the connection of `slot`, which leaves the idle list.
    fn lease(&mut self, slot: u32) -> Id {
        self.unlink(slot);
        let entry = self.slots[slot as usize]
            .as_mut()
            .expect("a slot of the order has its entry");
        entry.busy += 1;
        Id {
            slot,
            serial: entry.serial,
        }
    }

    /// Gives a connection of `key` that takes one more exchange, the newest first, and counts the
    /// exchange on it. A request that needs [`KeyExchange::Hybrid`] never gets a classical
    /// connection. Gives `None` when the host must make a connection, and for a key that
    /// [`insert`](Self::insert) refuses.
    pub fn acquire(&mut self, key: &Key<'_>, need: KeyExchange, now: Instant) -> Option<Id> {
        let (key, _) = key.bytes()?;
        let len = key.clone().count();
        let slot = self
            .run(key)
            .filter(|slot| self.key(*slot).len() == len && self.takes(*slot, need, now))
            .last()?;
        Some(self.lease(slot))
    }

    /// Gives a connection of another name of the server of `key`, and counts the exchange on it.
    /// The connection has each part of `key` but the host, its peer address is one of
    /// `addresses`, the addresses that the host of `key` resolves to, and `covers` gives `true`
    /// for it: check there that the certificate of the connection is valid for the name of `key`,
    /// with `Peer::covers` of the `tls` module. This is the rule of RFC 9113, section 9.1.1, so
    /// call it only for HTTP/2 and HTTP/3. It looks at 64 connections at most.
    /// A proxy address gives no evidence about the origin address. Each tunnel serves only
    /// its original authority.
    pub fn coalesce(
        &mut self,
        key: &Key<'_>,
        addresses: &[SocketAddr],
        need: KeyExchange,
        now: Instant,
        mut covers: impl FnMut(&C) -> bool,
    ) -> Option<Id> {
        if key.proxy.is_some() {
            return None;
        }
        let (key, host) = key.bytes()?;
        let slot = self.run(key.take(host)).take(SWEEP_SLOTS_MAX as usize).find(|slot| {
            self.takes(*slot, need, now)
                && self.slots[*slot as usize]
                    .as_ref()
                    .is_some_and(|entry| !entry.alone && addresses.contains(&entry.peer) && covers(&entry.connection))
        })?;
        Some(self.lease(slot))
    }

    /// Takes the connection with no exchange for the longest time out of a full pool, and gives it
    /// back for its close. Call it before each [`insert`](Self::insert), which then has a place.
    /// Gives `None` while the pool has a free place, and when each connection has an exchange.
    pub fn evict(&mut self) -> Option<C> {
        let (id, _) = self.oldest().filter(|_| self.free.is_empty())?;
        self.remove(id)
    }

    /// Puts `connection` in the pool under `key`, and counts the exchange of its first request on
    /// it. `peer` is its remote address, `exchange` the key exchange that its handshake reports,
    /// and `capacity` the exchanges that it carries at one time: 1 for HTTP/1.1, and the stream
    /// limit of the peer for HTTP/2 and HTTP/3.
    ///
    /// Refuses with [`Kind::Overload`] when the pool holds its most connections or the budget
    /// cannot pay for the key, and with [`Kind::Misuse`] for a key with no port or with a
    /// partition above [`PARTITION_BYTES_MAX`]. A refusal gives the connection back.
    pub fn insert(
        &mut self,
        key: &Key<'_>,
        peer: SocketAddr,
        exchange: KeyExchange,
        capacity: NonZeroU32,
        connection: C,
        now: Instant,
    ) -> Result<Id, (Error, C)> {
        let Some((bytes, _)) = key.bytes() else {
            return Err((KEY, connection));
        };
        let Some((mut key, charge)) = storage(bytes.clone().count(), &self.budget) else {
            return Err((ROOM, connection));
        };
        let Some(slot) = self.free.pop() else {
            return Err((FULL, connection));
        };
        key.extend(bytes);
        self.serial += 1;
        // After each connection of the same key, so the newest is the last of its run.
        let at = self.order.partition_point(|slot| self.key(*slot) <= &key[..]);
        self.order.insert(at, slot);
        self.slots[slot as usize] = Some(Entry {
            connection,
            serial: self.serial,
            key,
            _charge: charge,
            peer,
            exchange,
            epoch: self.epoch,
            capacity: capacity.get(),
            busy: 1,
            alone: false,
            old: self.limits.lifetime.and_then(|lifetime| now.checked_add(lifetime).ok()),
            until: now,
            before: NONE,
            after: NONE,
        });
        Ok(Id {
            slot,
            serial: self.serial,
        })
    }

    /// Sets the exchanges that the connection of `id` carries at one time: the new stream limit
    /// of the peer, or 0 after a GOAWAY, so that it takes no new exchange.
    pub fn set_capacity(&mut self, id: Id, capacity: u32) {
        if let Some(entry) = self.entry(id) {
            entry.capacity = capacity;
        }
    }

    /// Ends the reuse of the connection of `id` for other names: call it at a 421 answer (RFC
    /// 9110, section 15.5.20).
    pub fn alone(&mut self, id: Id) {
        if let Some(entry) = self.entry(id) {
            entry.alone = true;
        }
    }

    /// Ends one exchange on the connection of `id`. The connection stays for the next request.
    /// Gives the connection back, for its close, when it has no exchange and takes no new one:
    /// after a [`retire`](Self::retire), at its lifetime, or with no capacity. A release with no
    /// exchange does nothing.
    pub fn release(&mut self, id: Id, now: Instant) -> Option<C> {
        let (epoch, idle) = (self.epoch, self.limits.idle);
        let entry = self.entry(id)?;
        entry.busy = entry.busy.checked_sub(1)?;
        if entry.busy > 0 {
            return None;
        }
        let ended = entry.epoch != epoch
            || entry.capacity == 0
            || entry.old.is_some_and(|old| now.as_nanos() >= old.as_nanos());
        let Some(until) = now.checked_add(idle).ok().filter(|_| !ended) else {
            return self.remove(id);
        };
        entry.until = until;
        // The idle time is the same for each connection, so the newest end is the last.
        let last = core::mem::replace(&mut self.idle[1], id.slot);
        self.slots[id.slot as usize]
            .as_mut()
            .expect("the entry of the ID")
            .before = last;
        match self.slots.get_mut(last as usize).and_then(Option::as_mut) {
            Some(before) => before.after = id.slot,
            None => self.idle[0] = id.slot,
        }
        None
    }

    /// The connection with no exchange for the longest time.
    fn oldest(&self) -> Option<(Id, &Entry<C>)> {
        let slot = self.idle[0];
        let entry = self.slots.get(slot as usize)?.as_ref()?;
        let serial = entry.serial;
        Some((Id { slot, serial }, entry))
    }

    /// Takes the connection of `slot` out of the idle list, if it is there.
    fn unlink(&mut self, slot: u32) {
        let Some(entry) = self.slots[slot as usize].as_mut() else {
            return;
        };
        if entry.busy > 0 {
            return;
        }
        let (before, after) = (
            core::mem::replace(&mut entry.before, NONE),
            core::mem::replace(&mut entry.after, NONE),
        );
        match self.slots.get_mut(before as usize).and_then(Option::as_mut) {
            Some(entry) => entry.after = after,
            None => self.idle[0] = after,
        }
        match self.slots.get_mut(after as usize).and_then(Option::as_mut) {
            Some(entry) => entry.before = before,
            None => self.idle[1] = before,
        }
    }

    /// Takes the connection of `id` out of the pool: it ended, or it cannot carry another
    /// exchange. Gives it back, or `None` after it left.
    pub fn remove(&mut self, id: Id) -> Option<C> {
        self.entry(id)?;
        self.unlink(id.slot);
        let entry = self.slots[id.slot as usize].as_ref()?;
        // The connections of one key are in the order of their serials.
        let at = self.order.partition_point(|slot| {
            self.slots[*slot as usize]
                .as_ref()
                .is_some_and(|other| (&other.key, other.serial) < (&entry.key, entry.serial))
        });
        self.order.remove(at);
        self.free.push(id.slot);
        self.slots[id.slot as usize].take().map(|entry| entry.connection)
    }

    /// Call this when the trust roots, client identity, key exchange or cipher suites change.
    /// It ends the use of each connection in the pool. No connection from before
    /// takes a new exchange. Call [`expire`](Self::expire) after it: it gives each one with no
    /// exchange at once. [`release`](Self::release) gives each other one at the end of its last
    /// exchange, and `expire` gives the rest at `drain`, for a close that cuts their exchanges.
    pub fn retire(&mut self, drain: Deadline) {
        self.epoch = self.epoch.wrapping_add(1);
        self.drain = Some((drain, 0));
    }

    /// Gives the next connection to close, or `None` when no close is due at `now`: a connection
    /// whose idle time ended, a connection from before a [`retire`](Self::retire) with no
    /// exchange, and each such connection at the drain deadline. Each call does a bounded step, so
    /// call it again while it gives a connection and the turn of the host has time.
    pub fn expire(&mut self, now: Instant) -> Option<C> {
        if let Some((id, entry)) = self.oldest()
            && (entry.epoch != self.epoch || now.as_nanos() >= entry.until.as_nanos())
        {
            return self.remove(id);
        }
        let (drain, from) = self.drain.filter(|(drain, _)| drain.is_reached(now) == Ok(true))?;
        let end = self.slots_end();
        let to = end.min(from.saturating_add(SWEEP_SLOTS_MAX));
        let found = (from..to).find_map(|slot| {
            let entry = self.slots[slot as usize]
                .as_ref()
                .filter(|entry| entry.epoch != self.epoch)?;
            Some(Id {
                slot,
                serial: entry.serial,
            })
        });
        // The next call goes on after the slots of this one, and the sweep ends after the last.
        let next = found.map_or(to, |id| id.slot + 1);
        self.drain = (next < end).then_some((drain, next));
        self.remove(found?)
    }

    /// When to call [`expire`](Self::expire) next: the end of the oldest idle time, or the drain
    /// deadline of a [`retire`](Self::retire), which stays until its sweep ends.
    pub fn deadline(&self) -> Option<Deadline> {
        [
            self.oldest().map(|(_, entry)| Deadline::at(entry.until)),
            self.drain.map(|(drain, _)| drain),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|deadline| deadline.instant().as_nanos())
    }
}
