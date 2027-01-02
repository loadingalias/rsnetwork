//! The server listener. Each worker owns its routing table and shares the service keys.

mod keys;
mod table;

use core::alloc::Layout;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::num::NonZeroU64;
use std::sync::Arc;

#[cfg(feature = "udp")]
pub(crate) use keys::CID_BYTES;
use keys::Claim;
pub use keys::{ENDPOINT_WORKERS_MAX, EndpointKeys, REDEEMED_BYTES_DEFAULT};
pub(super) use keys::{Proof, Token};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{ClockDomain, Instant, Suspend};
use rustls::crypto::SecureRandom;
use table::Table;

use super::cid::{RESET_ROUTES, Resets};
use super::packet::ProtectionVersion::V1;
use super::packet::{self, Header, Kind as PacketKind};
use super::{Connection, ConnectionId, Limits, Path};
use crate::diagnostic::capture::Datagram;
use crate::drive::{Ecn, Error, Kind};
use crate::tls;

pub(super) const NO_ROOM: Error = Error::new(Kind::Overload, "the QUIC endpoint reached its capacity");
pub(super) const RANDOM: Error = Error::new(Kind::Unsupported, "the QUIC entropy source refused a draw");
pub(super) const TIME: Error = Error::new(Kind::Unsupported, "the address token needs a wall clock");

/// Limits for one worker. Each admitted connection gets its own byte budget.
#[derive(Clone, Copy, Debug)]
pub struct EndpointLimits {
    /// The largest number of live connections.
    pub connections_max: u16,
    /// The hard limit on concurrent handshakes.
    pub handshakes_max: u16,
    /// Require an address proof at this many concurrent handshakes. Zero always requires proof.
    pub retry_at: u16,
    /// Bytes that each connection may use. New handshakes cannot take these from an established connection.
    /// [`Endpoint::new`] refuses a value with which no handshake completes.
    pub connection_bytes_max: NonZeroU64,
    /// The bytes of 0-RTT packets that each connection takes. Zero, the default, refuses early
    /// data: each byte of a client then waits for the handshake.
    ///
    /// Early data saves one round trip for a client that resumes a session, but **an attacker can
    /// replay it**. A session resumes one time, so the server takes one copy. When the copy of an
    /// attacker arrives first, the client makes a full handshake and sends the same data again. A
    /// limit above zero is thus a promise of the caller: until the handshake completes, the
    /// application acts only on early data that it can take two times with no harm (RFC 9001,
    /// section 9.2). [`Event::Stream`](super::Event::Stream) marks early data, and
    /// [`RequestHead::is_early`](crate::message::RequestHead::is_early) marks an HTTP/3 request.
    ///
    /// The configuration must have [`Resumption::Process`](tls::Resumption::Process). A session
    /// whose connection had a higher limit of data, streams, connection IDs, or HTTP/3 than this
    /// endpoint gives does not resume: its client makes a full handshake.
    pub early_bytes_max: u64,
}

impl Default for EndpointLimits {
    fn default() -> Self {
        Self {
            connections_max: 1024,
            handshakes_max: 64,
            retry_at: 32,
            connection_bytes_max: NonZeroU64::new(16 << 20).expect("16 MiB is positive"),
            early_bytes_max: 0,
        }
    }
}

/// A connection in this listener. An old handle cannot refer to the next occupant of its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Handle {
    slot: u16,
    generation: u64,
}

#[cfg(feature = "udp")]
impl Handle {
    /// The slot of the connection: below the largest number of live connections of its listener.
    pub(crate) fn slot(self) -> usize {
        usize::from(self.slot)
    }
}

/// What the listener did with one UDP datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Give the datagram to this new connection through [`Endpoint::with_connection`].
    Accepted(Handle),
    /// Give the datagram to this existing connection.
    Existing(Handle),
    /// Send this many bytes of the reply buffer back to the source address.
    Reply(usize),
    /// A reset from the peer put this connection into draining.
    Reset(Handle),
    /// No connection or reply took this datagram.
    Dropped,
    /// The listener has no room for a new handshake.
    Refused,
    /// The datagram is of a connection of the endpoint of this worker number, of the same keys:
    /// give it to that endpoint. [`Endpoint::worker_of`] tells it with no change of the listener.
    Forward(u64),
}

/// What a listener gives to a connection that it admits.
pub(super) struct Admission {
    pub(super) issuer: Issuer,
    pub(super) proof: Option<Proof>,
    /// The preferred addresses: IPv4, then IPv6.
    pub(super) preferred: [Option<SocketAddr>; 2],
    pub(super) early_bytes_max: u64,
}

pub(super) struct Issuer {
    keys: Arc<EndpointKeys>,
    worker: u64,
    peer: SocketAddr,
}

impl Issuer {
    pub(super) fn issue(&self, rng: &dyn SecureRandom) -> Result<ConnectionId, Error> {
        self.keys.issue(self.worker, rng)
    }
    pub(super) fn reset(&self, cid: &ConnectionId) -> [u8; 16] {
        self.keys.reset(cid)
    }
    pub(super) fn repeat(&self, now: u64, rng: &dyn SecureRandom, budget: &Budget) -> Result<Token, Error> {
        self.keys.seal(Proof::Repeat, self.peer, now, rng, budget)
    }
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum Key {
    Local(ConnectionId),
    Initial(Path, ConnectionId),
    Reset(SocketAddr, [u8; 16]),
}

struct Registered {
    connection: Connection,
    /// The route of the first Initial and 0-RTT packets, until the handshake is confirmed.
    initial: Option<Key>,
    ids: [Option<ConnectionId>; super::CONNECTION_IDS_MAX as usize],
    /// The routes of a stateless reset that this connection has in the table. Each one is an
    /// address of the peer that the connection sent to, with the token of the connection ID that
    /// it used there.
    resets: Resets,
    _storage: Permit,
}

struct Slot {
    generation: u64,
    free: Option<u16>,
    entry: Option<Box<Registered>>,
}

/// A sans-I/O QUIC server listener for one worker.
///
/// Pass each UDP payload and its path to [`Self::route`]. A connection keeps its route when its
/// client moves to a new address: the connection validates that address.
/// On acceptance or an existing route, call [`Connection::receive`] through [`Self::with_connection`].
/// Drive the connection at its deadline and drain its transmissions through the same handle.
/// Call [`Self::remove`] when the connection reaches its terminal outcome.
pub struct Endpoint {
    config: tls::ServerConfig,
    keys: Arc<EndpointKeys>,
    worker: u64,
    limits: EndpointLimits,
    connection_limits: Limits,
    stream: Option<rscrypto_rustls::replay::Stream>,
    budget: Budget,
    routes: Table,
    slots: Vec<Slot>,
    free: Option<u16>,
    handshakes: u16,
    resets: usize,
    /// The preferred addresses that each new connection gives: IPv4, then IPv6.
    preferred: [Option<SocketAddr>; 2],
    _slots: Permit,
    /// The worker number, which no other live endpoint of `keys` has.
    _claim: Claim,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("handshakes", &self.handshakes)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Creates a listener. The endpoint budget pays for routing, connection objects, and temporary address proofs.
    /// Listener-issued connection IDs have 17 bytes. Share the keys between workers of this service.
    /// Refuses with [`Kind::Misuse`] while another live endpoint of `keys` has `worker`, as
    /// [`EndpointKeys`] says. The same error applies if `config` lacks AES-128-GCM or an ALPN name, and if
    /// [`EndpointLimits::connection_bytes_max`] cannot pay for a handshake with the certificate chain of `config`.
    pub fn new(
        config: &tls::ServerConfig,
        keys: Arc<EndpointKeys>,
        worker: u64,
        limits: EndpointLimits,
        mut connection_limits: Limits,
        budget: &Budget,
    ) -> Result<Self, Error> {
        if limits.handshakes_max == 0
            || limits.handshakes_max > limits.connections_max
            || limits.retry_at > limits.handshakes_max
        {
            return Err(Error::new(Kind::Misuse, "invalid QUIC handshake admission limits"));
        }
        connection_limits.cid_bytes = keys::CID_BYTES;
        super::connection::check(
            &connection_limits,
            &config.config.alpn_protocols,
            config.config.check_quic(),
        )?;
        let claim = keys.claim(worker)?;
        let stream = config.entropy.stream(b"quic-end");
        let rng = config.config.provider().secure_random;
        let capacity = usize::from(limits.connections_max);
        // The issued IDs, one Initial alias, and the reset routes of each connection.
        let ids = usize::from(connection_limits.connection_ids_max);
        let routes = Table::new(
            (ids + 1 + RESET_ROUTES) * capacity,
            |b| tls::scoped(stream.as_ref(), || rng.fill(b)),
            budget,
        )?;
        let (slots, storage) = table::array(capacity, budget, |i| Slot {
            generation: 0,
            free: u16::try_from(i + 1).ok().filter(|&n| n < limits.connections_max),
            entry: None,
        })?;
        let endpoint = Self {
            config: if limits.early_bytes_max == 0 {
                config.clone()
            } else {
                config.with_early_data()
            },
            keys,
            worker,
            limits,
            connection_limits,
            stream,
            budget: budget.clone(),
            slots,
            routes,
            free: Some(0),
            handshakes: 0,
            resets: 0,
            preferred: [None; 2],
            _slots: storage,
            _claim: claim,
        };
        endpoint.check_budget(|_| Ok(()))?;
        Ok(endpoint)
    }

    /// Refuses limits with which no connection completes its handshake. It makes one connection with no client, and
    /// `state` on it, and charges its budget for the calls of a handshake. So the check has each charge of a
    /// connection, and no list of them.
    pub(crate) fn check_budget<T>(&self, state: impl FnOnce(&mut Connection) -> Result<T, Error>) -> Result<(), Error> {
        const V4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        const V6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
        let id = ConnectionId::new(&[0; ConnectionId::MAX]).expect("an ID has at most 20 bytes");
        let budget = Budget::try_new(self.limits.connection_bytes_max).map_err(|_| NO_ROOM)?;
        // The transport parameters are the longest after a Retry and with two preferred addresses.
        let admission = Admission {
            issuer: Issuer {
                worker: self.worker,
                peer: V4,
                keys: Arc::clone(&self.keys),
            },
            proof: Some(Proof::Retry {
                original: id,
                retry: id,
            }),
            preferred: [Some(V4), Some(V6)],
            early_bytes_max: self.limits.early_bytes_max,
        };
        let path = Path { local: V4, peer: V4 };
        let now = Instant::new(ClockDomain::new(0, Suspend::Pauses), 0);
        Connection::server_admitted(
            &self.config,
            (id, id),
            Some(admission),
            path,
            self.connection_limits,
            &budget,
            now,
        )
        .and_then(|mut connection| {
            let _state = state(&mut connection)?;
            connection.charge_handshake()
        })
        .map_err(|error| match error.kind() {
            Kind::Overload => Error::new(
                Kind::Misuse,
                "`connection_bytes_max` cannot pay for the handshake of a connection",
            ),
            _ => error,
        })
    }

    /// Gives each later connection the preferred addresses `ipv4` and `ipv6` of this server
    /// (RFC 9000, section 9.6), or none when both are `None`. The transport parameters of the
    /// server carry them with a second connection ID, which routes to the connection like each
    /// other ID. A client validates the address of its family and moves to it. This server
    /// validates the path from that address before it sends there, and then drops newer packets
    /// that arrive at the address of the handshake. Give this endpoint each datagram that arrives
    /// at these addresses.
    ///
    /// Refuses with [`Kind::Misuse`] when an address is unspecified or has the port 0.
    pub fn prefer(&mut self, ipv4: Option<SocketAddrV4>, ipv6: Option<SocketAddrV6>) -> Result<(), Error> {
        let preferred = [ipv4.map(SocketAddr::V4), ipv6.map(SocketAddr::V6)];
        if preferred
            .iter()
            .flatten()
            .any(|address| address.ip().is_unspecified() || address.port() == 0)
        {
            return Err(Error::new(
                Kind::Misuse,
                "a preferred address of a QUIC server is unspecified or has the port 0",
            ));
        }
        self.preferred = preferred;
        Ok(())
    }

    /// The connection that has the connection ID `cid` of this end, for example the parent that the
    /// attachment of a TCP stream names ([`attached`](super::attached)).
    pub fn holder(&self, cid: ConnectionId) -> Option<Handle> {
        self.find(&Key::Local(cid))
    }

    /// The connection that has `route`.
    fn find(&self, route: &Key) -> Option<Handle> {
        let slot = self.routes.find(route, |slot| {
            let entry = self.slots[usize::from(slot)].entry.as_ref();
            entry.is_some_and(|entry| match route {
                Key::Local(id) => entry.ids.contains(&Some(*id)),
                Key::Initial(..) => entry.initial.as_ref() == Some(route),
                // Only a match of the secret hash of the table pays for a check of the token.
                Key::Reset(peer, token) => entry
                    .resets
                    .iter()
                    .flatten()
                    .any(|(at, expected)| at == peer && self.keys.matches_reset(expected, token)),
            })
        })?;
        Some(Handle {
            slot,
            generation: self.slots[usize::from(slot)].generation,
        })
    }

    /// The worker number of another endpoint of these keys whose connection `datagram` is of, as
    /// [`Route::Forward`] gives it, with no change of this listener: a datagram that is not an
    /// Initial packet, whose destination connection ID this listener does not route, and whose
    /// route names another worker. The route does not authenticate the sender: the connection of
    /// that worker checks each packet.
    pub fn worker_of(&self, datagram: &[u8]) -> Option<u64> {
        let Ok(Header::Protected { kind, dcid, .. }) = Header::parse(V1, datagram, keys::CID_BYTES) else {
            return None;
        };
        if self.holder(dcid).is_some() {
            return None;
        }
        self.elsewhere(kind, &dcid)
    }

    /// The worker number of another endpoint of these keys that issued `dcid`, for a packet of
    /// `kind` that this listener does not route. A client chooses the ID of its first Initial and
    /// 0-RTT packets, so its connection starts where they land.
    fn elsewhere(&self, kind: PacketKind, dcid: &ConnectionId) -> Option<u64> {
        if matches!(kind, PacketKind::Initial | PacketKind::ZeroRtt) {
            return None;
        }
        self.keys.worker(dcid).filter(|&worker| worker != self.worker)
    }

    /// The worker number of this listener, and its keys.
    #[cfg(feature = "udp")]
    pub(crate) const fn worker(&self) -> (u64, &Arc<EndpointKeys>) {
        (self.worker, &self.keys)
    }

    /// Routes one complete UDP payload that arrived on `path`. Pass the same datagram and path to an
    /// accepted or existing connection. The caller supplies space for the stateless reply, which
    /// goes back on `path`. A 1,200-byte buffer fits every reply.
    pub fn route(&mut self, path: Path, bytes: &[u8], reply: &mut [u8], now: Instant) -> Result<Route, Error> {
        let route = self.routed(path, bytes, reply, now)?;
        // A connection captures each datagram that it takes, the endpoint of another worker each
        // datagram that it forwards, and this endpoint each other one.
        if let Some(capture) = &self.config.diagnostics.capture
            && !matches!(route, Route::Accepted(_) | Route::Existing(_) | Route::Forward(_))
        {
            let datagram = |from, to, bytes| Datagram {
                from,
                to,
                ecn: Ecn::NotEct,
                bytes,
            };
            capture.datagram(now, &datagram(path.peer, path.local, bytes));
            if let Route::Reply(len) = route {
                capture.datagram(now, &datagram(path.local, path.peer, &reply[..len]));
            }
        }
        Ok(route)
    }

    fn routed(&mut self, path: Path, bytes: &[u8], reply: &mut [u8], now: Instant) -> Result<Route, Error> {
        let peer = path.peer;
        if self.resets != 0
            && let Some(tail) = reset_suffix(bytes)
            && let Some(h) = self.find(&Key::Reset(peer, *tail))
            && let Some(entry) = &mut self.slots[usize::from(h.slot)].entry
        {
            entry.connection.stateless_reset(now)?;
            return Ok(Route::Reset(h));
        }
        let Ok(header) = Header::parse(V1, bytes, keys::CID_BYTES) else {
            return Ok(Route::Dropped);
        };
        let rng = self.config.config.provider().secure_random;
        let Header::Protected {
            kind,
            dcid,
            scid,
            ref token,
            ..
        } = header
        else {
            if bytes.len() >= 1200 && matches!(header, Header::Unsupported { .. }) {
                let len = tls::scoped(self.stream.as_ref(), || {
                    packet::negotiation(reply, (bytes, &header), rng)
                })
                .map_err(build)?;
                return Ok(len.map_or(Route::Dropped, Route::Reply));
            }
            return Ok(Route::Dropped);
        };
        if kind == PacketKind::Initial && bytes.len() < 1200 {
            return Ok(Route::Dropped);
        }
        // The connection decides what a datagram from a new address means (RFC 9000, section 9).
        if let Some(handle) = self.holder(dcid) {
            return Ok(Route::Existing(handle));
        }
        if matches!(kind, PacketKind::Initial | PacketKind::ZeroRtt)
            && let Some(handle) = self.find(&Key::Initial(path, dcid))
        {
            return Ok(Route::Existing(handle));
        }
        if let Some(worker) = self.elsewhere(kind, &dcid) {
            return Ok(Route::Forward(worker));
        }
        if kind != PacketKind::Initial {
            if kind == PacketKind::OneRtt && bytes.len() > 21 && self.keys.worker(&dcid) == Some(self.worker) {
                let max = (bytes.len() - 1).min(43);
                let out = reply.get_mut(..max).ok_or_else(|| build(packet::BuildError::Full))?;
                tls::scoped(self.stream.as_ref(), || rng.fill(out)).map_err(|_| RANDOM)?;
                let min = (22 + keys::CID_BYTES).min(max);
                let len = min + usize::from(out[0]) % (max - min + 1);
                out[0] = (out[0] & 0x3f) | 0x40;
                out[len - 16..len].copy_from_slice(&self.keys.reset(&dcid));
                return Ok(Route::Reply(len));
            }
            return Ok(Route::Dropped);
        }
        let Some(index) = self.free.filter(|_| self.handshakes < self.limits.handshakes_max) else {
            return Ok(Route::Refused);
        };
        if dcid.as_bytes().len() < 8 {
            return Ok(Route::Dropped);
        }
        let clock = self.config.config.time_provider.current_time().ok_or(TIME)?.as_secs();
        let raw = &bytes[token.clone()];
        let proof = self.keys.open(raw, peer, clock, &self.budget)?;
        if matches!(proof, Some(Proof::Retry { retry, .. }) if retry != dcid)
            || (raw.first() == Some(&1) && proof.is_none())
        {
            return Ok(Route::Dropped);
        }
        if proof.is_none() && self.handshakes >= self.limits.retry_at {
            let len = tls::scoped(self.stream.as_ref(), || {
                let retry = self.keys.issue(self.worker, rng)?;
                let token = self
                    .keys
                    .seal(Proof::Retry { original: dcid, retry }, peer, clock, rng, &self.budget)?;
                packet::retry(V1, reply, (&scid, &retry, &dcid), token.bytes(), rng).map_err(build)
            })?;
            return Ok(Route::Reply(len));
        }
        let storage = self
            .budget
            .reserve(Layout::new::<Registered>().size() as u64 + Budget::ALLOCATION_BYTES)
            .map_err(|_| NO_ROOM)?;
        let budget = Budget::try_new(self.limits.connection_bytes_max).map_err(|_| NO_ROOM)?;
        let admission = Admission {
            issuer: Issuer {
                worker: self.worker,
                peer,
                keys: Arc::clone(&self.keys),
            },
            proof,
            preferred: self.preferred,
            early_bytes_max: self.limits.early_bytes_max,
        };
        let mut connection = Connection::server_admitted(
            &self.config,
            (scid, dcid),
            Some(admission),
            path,
            self.connection_limits,
            &budget,
            now,
        )?;
        connection.diagnose(&self.config.diagnostics, now);
        let initial = Key::Initial(path, dcid);
        let entry = Box::try_new(Registered {
            ids: connection.local_ids(),
            connection,
            initial: Some(initial),
            resets: [None; RESET_ROUTES],
            _storage: storage,
        })
        .map_err(|_| NO_ROOM)?;
        // The issuer repeats no ID, and a datagram of a known Initial route does not come here.
        for cid in entry.ids.into_iter().flatten() {
            self.routes.insert(&Key::Local(cid), index);
        }
        self.routes.insert(&initial, index);
        self.handshakes += 1;
        let slot = &mut self.slots[usize::from(index)];
        self.free = slot.free;
        slot.entry = Some(entry);
        Ok(Route::Accepted(Handle {
            slot: index,
            generation: slot.generation,
        }))
    }

    /// Operates on the connection, then updates its routes and admission slot before the next datagram.
    /// Returns `None` for a removed handle.
    pub fn with_connection<T>(&mut self, h: Handle, work: impl FnOnce(&mut Connection) -> T) -> Option<T> {
        let slot = self
            .slots
            .get_mut(usize::from(h.slot))
            .filter(|s| s.generation == h.generation)?;
        let entry = slot.entry.as_mut()?;
        let result = work(&mut entry.connection);
        if let Some(ids) = entry.connection.changed_ids() {
            for old in entry.ids.into_iter().flatten().filter(|old| !ids.contains(&Some(*old))) {
                self.routes.remove(&Key::Local(old), h.slot);
            }
            for new in ids.into_iter().flatten().filter(|new| !entry.ids.contains(&Some(*new))) {
                self.routes.insert(&Key::Local(new), h.slot);
            }
            entry.ids = ids;
        }
        if (entry.connection.is_confirmed() || entry.connection.ended())
            && let Some(initial) = entry.initial.take()
        {
            self.routes.remove(&initial, h.slot);
            self.handshakes -= 1;
        }
        if let Some(resets) = entry.connection.ids.changed_resets() {
            let held = entry.resets;
            for (peer, token) in held.into_iter().flatten().filter(|old| !resets.contains(&Some(*old))) {
                self.routes.remove(&Key::Reset(peer, token), h.slot);
                self.resets -= 1;
            }
            // The peer chose its tokens: when another connection has the same route, this one has none.
            let resets = resets.map(|route| {
                let (peer, token) = route?;
                if !held.contains(&route) {
                    let key = Key::Reset(peer, token);
                    if self.find(&key).is_some() {
                        return None;
                    }
                    self.routes.insert(&key, h.slot);
                    self.resets += 1;
                }
                route
            });
            if let Some(entry) = &mut self.slots[usize::from(h.slot)].entry {
                entry.resets = resets;
            }
        }
        Some(result)
    }

    /// The largest number of live connections, and the budget of the listener.
    #[cfg(feature = "udp")]
    pub(crate) fn capacity(&self) -> (usize, &Budget) {
        (usize::from(self.limits.connections_max), &self.budget)
    }

    /// Drops the connection, its routes, and its admission slot. A stale handle returns false.
    pub fn remove(&mut self, h: Handle) -> bool {
        let Some(slot) = self
            .slots
            .get_mut(usize::from(h.slot))
            .filter(|s| s.generation == h.generation)
        else {
            return false;
        };
        let Some(entry) = slot.entry.take() else { return false };
        for cid in entry.ids.into_iter().flatten() {
            self.routes.remove(&Key::Local(cid), h.slot);
        }
        if let Some(initial) = entry.initial {
            self.routes.remove(&initial, h.slot);
            self.handshakes -= 1;
        }
        for (peer, token) in entry.resets.into_iter().flatten() {
            self.routes.remove(&Key::Reset(peer, token), h.slot);
            self.resets -= 1;
        }
        if let Some(next) = slot.generation.checked_add(1) {
            slot.generation = next;
            slot.free = self.free;
            self.free = Some(h.slot);
        }
        true
    }
}

pub(super) fn reset_suffix(datagram: &[u8]) -> Option<&[u8; 16]> {
    datagram.last_chunk().filter(|_| datagram.len() >= 21)
}

/// Whether `tail` is the stateless reset token `expected`. The check compares their HMACs under
/// `key`, so its time tells nothing of the token.
pub(super) fn reset_matches(key: &[u8], expected: &[u8; 16], tail: &[u8; 16]) -> bool {
    rscrypto::HmacSha256::verify_tag(key, tail, &rscrypto::HmacSha256::mac(key, expected)).is_ok()
}

fn build(error: packet::BuildError) -> Error {
    match error {
        packet::BuildError::Full => Error::new(Kind::Misuse, "the buffer has no room for the QUIC reply"),
        _ => RANDOM,
    }
}
