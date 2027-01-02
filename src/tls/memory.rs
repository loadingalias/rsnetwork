//! The charge of the memory of rustls, which allocates with the global allocator and takes no
//! budget. The core charges a bound of each part before rustls can allocate it:
//!
//! - **State.** Before rustls starts, a connection charges the state that its configuration
//!   fixes: the key shares, the transcript, and the key schedule.
//! - **Calls.** Before each rustls call, it also charges the working memory of the call: a part
//!   for its own chain, and a factor times the bytes that rustls can read. A QUIC call in a state
//!   that holds a message, to choose a configuration or to check an identity, counts the bytes of
//!   that message. After the call, it keeps a bound of the chain of the peer that rustls can keep,
//!   and the transport parameters of a QUIC peer, and gives the rest back. The output has its own
//!   charge: before a call, the growth of the bytes that the call can write, and after the call,
//!   its capacity.
//! - **Kernel.** At the hand-off, the charge drops to the state of the kernel connection and its
//!   exporter, and on a client to the exact size of the chain that rustls keeps for its tickets.
//! - **Sessions.** The stores of a configuration charge each session to the budget of the
//!   configuration. When rustls takes a session, the store charge ends, and the store charges the
//!   session and its later copies to the connection, or gives no session.
//!
//! Each bound holds for the decoders of rustls 0.24.0-dev.4 with the provider of rscrypto. The test
//! `tests/tls_memory.rs` checks each one at each allocation, so a new rustls needs that test again.

#[cfg(test)]
mod tests;

use core::cell::RefCell;
use core::fmt;
use core::hash::{BuildHasher as _, Hash};
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use rscrypto::RapidSeededState;
use rstypes::capacity::{Budget, Credit, Permit};
use rustls::CommonState;
use rustls::client::{ClientSessionKey, ClientSessionStore, Tls12Session, Tls13Session};
use rustls::crypto::Identity;
use rustls::crypto::kx::NamedGroup;
use rustls::pki_types::{CertificateDer, DnsName};
use rustls::server::{ServerSessionKey, StoresServerSessions};

use crate::drive::{Blocked, CapacityWait, Error, Kind, storage};

/// The bytes that one call of a client can decode for each byte that it reads. rustls decodes the
/// ECH retry configurations of EncryptedExtensions also when the client offered no ECH: 112 bytes
/// for each entry of 4 bytes, in a list whose capacity can be twice its length.
const READ_CLIENT: u64 = 2 * 112 / 4;
/// The same for a server: the ALPN names and the PSK binders of a ClientHello, 24 bytes for each
/// entry of 2 bytes, doubled.
const READ_SERVER: u64 = 2 * 24 / 2;
/// The bytes that rustls can keep after a call for the chain of the peer, for each byte that one
/// call read: three copies of a certificate of one byte, 25 bytes each, from an entry of 6 bytes,
/// and the transcript of an end with client authentication, which keeps each message of the peer
/// in a list whose capacity can be twice its length, for at most two messages before its last call.
const KEPT: u64 = 3 * 25 / 6 + 2 * 2 + 1;
/// The working memory of a call that does not depend on its bytes: a key exchange, a signature
/// and its check, and the key schedule.
const CALL: u64 = 16 * 1024;
/// The client handshake state covers the largest key share (X25519MLKEM768), the transcript,
/// and the key schedule. A P-256 share replaces the hybrid share on HelloRetryRequest. It also
/// covers an offer of Encrypted Client Hello: the HPKE context, and the inner ClientHello with its
/// transcript.
const CLIENT_STATE: u64 = 20 * 1024;
/// The state of a client handshake for each ALPN name that it offers, and for each byte of a name,
/// in the outer and in the inner ClientHello.
const PROTOCOL: u64 = 128;
const PROTOCOL_BYTE: u64 = 5;
/// The state of a server handshake besides its record keys.
const SERVER_STATE: u64 = 4 * 1024;
/// The record keys that rustls holds between the calls of a handshake: one for each direction.
const RECORD_KEYS: u64 = 2 * RECORD_KEY;

/// The larger of two sizes, in a constant.
const fn larger(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// One key of the provider for a record or a QUIC packet, which rustls boxes: the largest cipher
/// state of rscrypto on the target of the build, with its nonce and its tag. The state differs by
/// target, so the charge is its size there: an AES-GCM key keeps 128 GHASH powers (2 KiB) on
/// x86_64 Linux and Windows, and less on aarch64.
pub(crate) const RECORD_KEY: u64 = (larger(
    larger(size_of::<rscrypto::Aes128Gcm>(), size_of::<rscrypto::Aes256Gcm>()),
    size_of::<rscrypto::ChaCha20Poly1305>(),
) + 64) as u64;

/// One QUIC header protection key of the provider, which rustls boxes: the largest header cipher
/// state of rscrypto on the target of the build, with its tag.
pub(crate) const HEADER_KEY: u64 = {
    use rscrypto::aead::expert::header_protection::{
        Aes128HeaderProtection, Aes256HeaderProtection, ChaCha20HeaderProtection,
    };
    (larger(
        larger(size_of::<Aes128HeaderProtection>(), size_of::<Aes256HeaderProtection>()),
        size_of::<ChaCha20HeaderProtection>(),
    ) + 32) as u64
};
/// The state that a server adds when it asks for a client certificate.
const SERVER_AUTH_STATE: u64 = 8 * 1024;
/// The working memory of a call that sends the own chain, for each certificate and each byte.
const OWN: u64 = 128;
const OWN_BYTE: u64 = 2;
/// The identity of a server name besides its chain and its key: its place, its name, and the parts that
/// rustls shares.
const NAME: u64 = 1024;
/// The bytes of a compact key of the provider, for each byte of its public key. RSA needs the most.
const NAME_KEY: u64 = 12;
/// The working memory of a signature with a compact RSA or ML-DSA key, which has a public key of more
/// than [`SMALL_KEY`] bytes. The provider prepares such a key for each signature.
const NAME_SIGNATURE: u64 = 96 * 1024;
const SMALL_KEY: usize = 256;
/// The bytes that one call writes besides the own chain: a ServerHello with its ML-KEM
/// ciphertext, a ClientHello, a Finished, session tickets, and alerts, with their records.
const FLIGHT: usize = 4 * 1024;
/// The state of the kernel connection of each end after the handshake, with the working memory of
/// a KeyUpdate and of a session ticket.
const KERNEL_CLIENT: u64 = 1024;
const KERNEL_SERVER: u64 = 512;
/// The regular exporter that each connection keeps after the handshake: the exporter secret of
/// at most 64 bytes, its length, and the suite, in one allocation of rustls.
const EXPORTER: u64 = 128;
/// A ticket in the client store besides its chain and its ticket: the shared parts, the secret,
/// the server name, and the ALPN name.
const TICKET: u64 = 1024;
/// The largest ticket message that a client keeps. With an offer of Encrypted Client Hello, a
/// ClientHello holds its ticket twice, in extensions of at most 2^16 - 1 bytes.
const TICKET_MESSAGE_MAX: usize = 16 * 1024;
/// The copies of a ticket in the state of a ClientHello that offers Encrypted Client Hello, and in
/// its output. The state holds the PSK identity of the inner ClientHello and its transcript, a random
/// identity of the same length and its copy for a HelloRetryRequest, the encrypted inner ClientHello
/// and its copy, and both in the encoding of the outer ClientHello and in its transcript. A list that
/// grows can have twice its length.
const TICKET_STATE: u64 = 11;
const TICKET_OUTPUT: u64 = 4;
/// A session in the server store besides its encoded value.
const SESSION: u64 = 256;

/// What the configuration of one end fixes for each of its connections.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cost {
    /// The state of a handshake.
    state: u64,
    /// The bytes that a call can decode for each byte that it reads.
    pub(crate) read: u64,
    /// The factor of the chain of the peer that rustls keeps between calls, or 0 when the peer
    /// sends no chain.
    pub(crate) kept: u64,
    /// Whether rustls keeps a copy of each handshake message for client authentication: a
    /// client with an identity, and a server that asks for one.
    transcript: bool,
    /// The state of the kernel connection.
    pub(crate) kernel: u64,
}

impl Cost {
    /// The cost of a client that offers `protocols`, and shows an identity when it has one.
    pub(crate) fn client(protocols: &[&[u8]], identity: bool) -> Self {
        let bytes: usize = protocols.iter().map(|name| name.len()).sum();
        Self {
            state: CLIENT_STATE + RECORD_KEYS + PROTOCOL * protocols.len() as u64 + PROTOCOL_BYTE * bytes as u64,
            read: READ_CLIENT,
            kept: KEPT,
            transcript: identity,
            kernel: KERNEL_CLIENT + EXPORTER,
        }
    }

    /// The cost of a server, which asks for a client chain to `client_roots` when it has some.
    pub(crate) fn server(client_roots: Option<&[CertificateDer<'_>]>) -> Self {
        let roots: usize = client_roots.unwrap_or_default().iter().map(|root| root.len()).sum();
        Self {
            state: SERVER_STATE + RECORD_KEYS + client_roots.map_or(0, |_| SERVER_AUTH_STATE + 2 * roots as u64),
            read: READ_SERVER,
            kept: client_roots.map_or(0, |_| KEPT),
            transcript: client_roots.is_some(),
            kernel: KERNEL_SERVER + EXPORTER,
        }
    }
}

/// The part of the working memory and of the output of a call for what this end sends from its
/// configuration: its own chain, and the trust roots that a server names in its
/// CertificateRequest.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Own {
    /// The working memory.
    work: u64,
    /// The bytes that a call can write besides [`FLIGHT`].
    flight: usize,
}

impl Own {
    /// The part for `ders`.
    pub(crate) fn new(ders: &[CertificateDer<'_>]) -> Self {
        let bytes: usize = ders.iter().map(|der| der.len()).sum();
        Self {
            work: OWN * ders.len() as u64 + OWN_BYTE * bytes as u64,
            // Each certificate entry has a 3-byte length and 2 bytes of extensions, and each record
            // of 2^14 bytes has 22 bytes of header, content type, and tag.
            flight: bytes + 5 * ders.len() + bytes / 512,
        }
    }

    /// The part for `bytes` more that a call writes, as the ALPN names of a ClientHello.
    pub(crate) fn plus_bytes(self, bytes: usize) -> Self {
        Self {
            flight: self.flight + bytes,
            ..self
        }
    }

    /// The sum of two parts.
    pub(crate) fn plus(self, other: Self) -> Self {
        Self {
            work: self.work + other.work,
            flight: self.flight + other.flight,
        }
    }

    /// This part with a signature of the compact key whose public key has `public` bytes.
    pub(crate) fn plus_signature(self, public: usize) -> Self {
        let signature = if public > SMALL_KEY { NAME_SIGNATURE } else { 0 };
        Self {
            work: self.work + signature,
            ..self
        }
    }

    /// The working memory of a call that reads `visible` bytes, with the factor `read`.
    pub(crate) fn work(&self, read: u64, visible: usize) -> u64 {
        (CALL + self.work).saturating_add(read.saturating_mul(visible as u64))
    }

    /// The bytes that one call can write.
    pub(crate) fn flight(&self) -> usize {
        FLIGHT + self.flight
    }

    /// The copy of what this end sends that a transcript for client authentication keeps.
    fn transcript(&self) -> u64 {
        2 * self.flight() as u64
    }
}

/// The part of the own chains of a configuration. A new identity of a server only raises it, so a
/// call charges enough also when an identity changes while it runs.
#[derive(Debug, Default)]
pub(crate) struct Owns {
    work: AtomicU64,
    flight: AtomicUsize,
}

impl Owns {
    pub(crate) fn new(own: Own) -> Self {
        Self {
            work: AtomicU64::new(own.work),
            flight: AtomicUsize::new(own.flight),
        }
    }

    /// Raises the part to cover `own` too.
    pub(crate) fn raise(&self, own: Own) {
        // Ordering: each part is a bound on its own; nothing else depends on the order.
        self.work.fetch_max(own.work, Ordering::Relaxed);
        self.flight.fetch_max(own.flight, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> Own {
        Own {
            work: self.work.load(Ordering::Relaxed),
            flight: self.flight.load(Ordering::Relaxed),
        }
    }
}

/// The charge of the identity of a server name: `chain`, and a compact key whose public key has
/// `public` bytes.
pub(crate) fn name_bytes(chain: &Identity<'_>, public: usize) -> u64 {
    NAME + chain_bytes(Some(chain)) + NAME_KEY * public as u64
}

/// The bytes that a connection keeps as the evidence of its handshake: the end-entity certificate of
/// the peer, the name of the application protocol, and on a server the name that the client asked for.
pub(crate) fn evidence_bytes(common: &CommonState, server_name: Option<&DnsName<'_>>) -> u64 {
    let certificate = match common.peer_identity().map(|peer| &peer.identity) {
        Some(Identity::X509(chain)) => chain.end_entity.len(),
        _ => 0,
    };
    let protocol = common.alpn_protocol().map_or(0, |name| name.as_ref().len());
    (certificate + protocol + server_name.map_or(0, |name| name.as_ref().len())) as u64
}

/// The bytes that one copy of the chain of `identity` holds: each certificate, and the list of
/// the intermediate certificates.
pub(crate) fn chain_bytes(identity: Option<&Identity<'_>>) -> u64 {
    let bytes = match identity {
        Some(Identity::X509(chain)) => {
            chain.end_entity.len()
                + chain.intermediates.iter().map(|der| der.len()).sum::<usize>()
                + chain.intermediates.len() * size_of::<CertificateDer<'_>>()
        }
        Some(Identity::RawPublicKey(key)) => key.len(),
        // The verifiers of a configuration give an X.509 chain or none.
        _ => 0,
    };
    bytes as u64
}

/// The limits that a QUIC server gave to its client with a session. A client that sends early data
/// uses them before it knows the new ones, so a server that accepts early data keeps each of them.
#[derive(Clone, Copy)]
pub(crate) struct Promised {
    /// The limits of the transport (RFC 9000, section 7.4.1).
    pub(crate) transport: [u64; 6],
    /// The capacity of the QPACK table, the largest field section, the blocked streams, and the
    /// extended CONNECT of the HTTP/3 SETTINGS (RFC 9114, section 7.2.4.2), or `None` for a
    /// connection with no HTTP/3.
    pub(crate) http3: Option<[u64; 4]>,
}

impl Promised {
    /// Whether a server with the limits `now` keeps this promise: no limit fell, and the capacity
    /// of a QPACK table that the client can already use is the same (RFC 9204, section 3.2.3).
    fn kept_by(&self, now: &Self) -> bool {
        self.transport.iter().zip(&now.transport).all(|(then, now)| then <= now)
            && match (&self.http3, &now.http3) {
                (None, None) => true,
                (Some(then), Some(now)) => {
                    then.iter().zip(now).all(|(then, now)| then <= now) && (then[0] == 0 || then[0] == now[0])
                }
                _ => false,
            }
    }
}

/// The charge of the rustls memory of one connection: the state of its handshake, and after the
/// hand-off the state of its kernel connection.
pub(crate) struct Held {
    budget: Budget,
    credit: Credit,
    /// The wait for the units of the next call, and after the handshake over TCP for those of the
    /// next records. It stops when the connection ends: a place that it kept would hold back each
    /// connection behind it. QUIC drops it after the handshake.
    pub(crate) wait: Option<CapacityWait>,
    /// The state that the configuration fixes, until the hand-off.
    state: u64,
    /// The factor of the chain that rustls keeps between calls.
    kept: u64,
    /// Whether rustls keeps a transcript for client authentication.
    transcript: bool,
    /// The bound of the chain of the peer that rustls keeps between calls.
    chain: u64,
    /// What the stores gave to rustls, until the hand-off.
    sessions: u64,
    /// The transport parameters of a QUIC peer, which rustls keeps until the connection ends.
    parameters: u64,
    /// The limits of a QUIC server that can accept early data. The store keeps them with each
    /// session of the connection, and gives no session whose promise they break.
    pub(crate) promised: Option<Promised>,
}

impl Held {
    /// Charges the state of a handshake of `cost` and the working memory of its first call, which
    /// sends `own`, or refuses with [`Kind::Overload`].
    pub(crate) fn new(budget: &Budget, cost: &Cost, state: u64, own: &Own) -> Result<Self, Error> {
        let mut credit = budget.credit(0);
        let state = cost.state + state;
        let transcript = if cost.transcript { own.transcript() } else { 0 };
        credit
            .charge(state + transcript + CALL)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the state of a TLS handshake"))?;
        Ok(Self {
            budget: budget.clone(),
            credit,
            wait: Some(CapacityWait::new(budget)?),
            state,
            kept: cost.kept,
            transcript: cost.transcript,
            chain: 0,
            sessions: 0,
            parameters: 0,
            promised: None,
        })
    }

    /// Charges the next call: its working memory `work`, and `room` for its output to `output`. One
    /// permit pays for both, so a connection that waits holds no part of them. Gives what the
    /// connection waits for when the budget cannot pay now, and refuses with [`Kind::Overload`]
    /// when no release can help.
    pub(crate) fn admit(&mut self, work: u64, output: &mut Credit, room: u64) -> Result<Option<Blocked>, Error> {
        const ABOVE: Error = Error::new(Kind::Overload, "the budget is smaller than one step of a TLS handshake");
        let units = work.saturating_add(room);
        let wait = self.wait.as_mut().expect("a handshake that runs has its wait");
        let Some(mut permit) = wait.permit(units, ABOVE)? else {
            return Ok(Some(Blocked::Capacity(units)));
        };
        let rest = permit.split(room).expect("the permit pays for the output too");
        for (credit, units, permit) in [(&mut self.credit, work, permit), (output, room, rest)] {
            let paid = credit.join(permit).is_ok() && credit.charge(units).is_ok();
            assert!(paid, "the units of the permit pay for the call");
        }
        Ok(None)
    }

    /// Keeps the `bytes` of the transport parameters of a QUIC peer that rustls holds, from the
    /// working memory of the last call: call it before [`after`](Self::after). The parameters
    /// come from bytes that the call read, so the charge of the call holds them.
    pub(crate) fn keep_parameters(&mut self, bytes: u64) {
        self.parameters = self.parameters.max(bytes);
    }

    /// Gives back the working memory of a call that read `visible` bytes and sent `own`, and keeps
    /// the bound of what rustls can keep.
    pub(crate) fn after(&mut self, visible: usize, own: &Own) {
        self.chain = self.chain.max(self.kept.saturating_mul(visible as u64));
        self.keep(self.state + self.transcript(own) + self.chain + self.sessions + self.parameters);
    }

    /// After the last call of the handshake that sent `own`: rustls keeps two copies of the chain
    /// of `peer`, one for each later ticket and one for the facts of the connection, until the
    /// hand-off. The hand-off copies the `evidence` bytes before it drops them.
    pub(crate) fn finished(&mut self, peer: u64, evidence: u64, own: &Own) {
        self.keep(self.state + self.transcript(own) + 2 * peer + evidence + self.sessions + self.parameters);
    }

    /// The transcript for client authentication: a copy of what this end sends.
    fn transcript(&self, own: &Own) -> u64 {
        if self.transcript { own.transcript() } else { 0 }
    }

    /// At the hand-off: the state of the kernel connection, with `peer` bytes of chain that it keeps.
    pub(crate) fn hand_off(&mut self, kernel: u64, peer: u64) {
        self.state = 0;
        self.chain = 0;
        self.sessions = 0;
        self.keep(kernel + peer);
    }

    /// Gives back each charged unit above `kept`.
    fn keep(&mut self, kept: u64) {
        let rest = self.credit.charged().saturating_sub(kept);
        let refunded = self.credit.refund(rest);
        assert!(refunded.is_ok(), "a credit refunds at most its charged units");
    }
}

/// What a session store reaches while rustls runs one call of a connection.
enum Call {
    /// A call of the handshake. A store charges a session that it gives to rustls to the credit,
    /// and the ClientHello that carries a ticket to the output.
    Handshake {
        credit: Credit,
        output: Credit,
        sessions: u64,
        promised: Option<Promised>,
    },
    /// The hand-off of a session ticket to the client store, with its charge.
    Ticket(Ticket),
}

thread_local! {
    /// The call that runs on this thread, if any.
    static RUNNING: RefCell<Option<Call>> = const { RefCell::new(None) };
}

/// Runs `f`, a call of the handshake, with the credit of `held` and the charge `output` of the
/// output in the reach of the stores. Both charges come from the budget of `held`.
pub(crate) fn handshake<R>(held: &mut Held, output: &mut Credit, f: impl FnOnce() -> R) -> R {
    let call = Call::Handshake {
        credit: core::mem::replace(&mut held.credit, held.budget.credit(0)),
        output: core::mem::replace(output, held.budget.credit(0)),
        sessions: 0,
        promised: held.promised,
    };
    let (result, call) = run(call, f);
    if let Some(Call::Handshake {
        credit,
        output: taken,
        sessions,
        ..
    }) = call
    {
        held.credit = credit;
        *output = taken;
        held.sessions += sessions;
    }
    result
}

/// Runs `f`, which gives a session ticket to rustls, with its charge `ticket` for the store.
pub(crate) fn ticket<R>(ticket: Ticket, f: impl FnOnce() -> R) -> R {
    run(Call::Ticket(ticket), f).0
}

/// Runs `f` with `call` in the reach of the stores, and gives the call back. A store borrows the
/// call and never takes it.
fn run<R>(call: Call, f: impl FnOnce() -> R) -> (R, Option<Call>) {
    let before = RUNNING.replace(Some(call));
    assert!(before.is_none(), "a rustls call runs inside no other");
    let result = f();
    let call = RUNNING.take();
    assert!(call.is_some(), "a store leaves the call in place");
    (result, call)
}

/// The charge of a session ticket that the core gives to the client store.
pub(crate) struct Ticket {
    charge: Option<Permit>,
    /// The bytes of the chain in the ticket.
    chain: u64,
    /// The bytes of the ticket message.
    message: u64,
}

impl Ticket {
    /// The charge of a ticket that a message of `message` bytes carries to a connection whose peer
    /// showed a chain of `chain` bytes, or `None` when `budget` cannot pay for it.
    pub(crate) fn new(budget: &Budget, message: usize, chain: u64) -> Option<Self> {
        let message = message as u64;
        let charge = budget.reserve(TICKET + chain + message).ok()?;
        Some(Self {
            charge: Some(charge),
            chain,
            message,
        })
    }

    fn none() -> Self {
        Self {
            charge: None,
            chain: 0,
            message: 0,
        }
    }
}

/// The places of each set of a store. A small store has one set, of fewer than two times as many.
const SET: usize = 16;

/// At most a fixed number of sessions, each with its key. A key can have several.
///
/// As in the cache of a processor, the hash of a key selects a set of places, and a new session
/// replaces the oldest one of its set. So a call costs the same in a store of any size, and the
/// tickets of one server leave those of the other sets in place.
struct Store<K, T> {
    places: Vec<Option<Entry<K, T>>>,
    /// The places of one set.
    set: usize,
    /// The number of the next session: a newer one has a higher number.
    next: u64,
    _charge: Permit,
}

struct Entry<K, T> {
    number: u64,
    key: K,
    session: T,
}

impl<K: Hash + Eq, T> Store<K, T> {
    /// A store of at most `count` sessions, whose places it charges to `budget`.
    fn new(count: usize, budget: &Budget) -> Result<Self, Error> {
        let sets = (count / SET).max(1);
        let set = count / sets;
        let (mut places, charge) = storage(sets * set, budget).ok_or(Error::new(
            Kind::Overload,
            "the budget or the memory refused the TLS session store",
        ))?;
        places.resize_with(sets * set, || None);
        Ok(Self {
            places,
            set,
            next: 0,
            _charge: charge,
        })
    }

    /// The places of the set of `key`. The hash needs no secret: each key selects one set, so keys that
    /// a peer chose cost no more than others.
    fn set(&mut self, key: &K) -> impl Iterator<Item = &mut Option<Entry<K, T>>> {
        let sets = (self.places.len() / self.set) as u64;
        let at = usize::try_from(RapidSeededState::new(0).hash_one(key) % sets).unwrap_or(usize::MAX);
        self.places.chunks_mut(self.set).nth(at).into_iter().flatten()
    }

    fn insert(&mut self, key: K, session: T) {
        let number = self.next;
        self.next += 1;
        // A free place has no number, so it comes before each session.
        let oldest = self
            .set(&key)
            .min_by_key(|place| place.as_ref().map(|entry| entry.number));
        if let Some(place) = oldest {
            *place = Some(Entry { number, key, session });
        }
    }

    /// The place of the newest session of `key`.
    fn newest(&mut self, key: &K) -> Option<&mut Option<Entry<K, T>>> {
        self.set(key)
            .filter(|place| place.as_ref().is_some_and(|entry| entry.key == *key))
            .max_by_key(|place| place.as_ref().map(|entry| entry.number))
    }
}

/// The sessions of a client configuration, each with the charge that the core computed when it gave
/// the ticket to rustls.
pub(crate) struct ClientStore {
    budget: Budget,
    tickets: Mutex<Store<ClientSessionKey<'static>, Stored>>,
}

struct Stored {
    value: Tls13Session,
    charge: Permit,
    chain: u64,
    message: u64,
}

// The stores show no session: each holds the secrets of its tickets.
impl fmt::Debug for ClientStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientStore").finish_non_exhaustive()
    }
}

impl fmt::Debug for ServerStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerStore").finish_non_exhaustive()
    }
}

impl ClientStore {
    /// A store of at most `count` tickets, which charges each ticket to `budget`.
    pub(crate) fn new(budget: &Budget, count: usize) -> Result<Self, Error> {
        Ok(Self {
            budget: budget.clone(),
            tickets: Mutex::new(Store::new(count, budget)?),
        })
    }

    /// The charge of a ticket for this store, as [`Ticket::new`] computes it, or `None` when the
    /// ticket is too large to keep.
    pub(crate) fn charge(&self, message: usize, chain: u64) -> Option<Ticket> {
        (message <= TICKET_MESSAGE_MAX).then(|| Ticket::new(&self.budget, message, chain))?
    }
}

impl ClientSessionStore for ClientStore {
    // A classical hint would suppress the initial hybrid share on later connections, even after
    // the server adds hybrid support.
    fn set_kx_hint(&self, _: ClientSessionKey<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ClientSessionKey<'_>) -> Option<NamedGroup> {
        None
    }

    // The provider has TLS 1.3 suites only.
    fn set_tls12_session(&self, _: ClientSessionKey<'static>, _: Tls12Session) {}

    fn tls12_session(&self, _: &ClientSessionKey<'_>) -> Option<Tls12Session> {
        None
    }

    fn remove_tls12_session(&self, _: &ClientSessionKey<'static>) {}

    fn insert_tls13_ticket(&self, key: ClientSessionKey<'static>, value: Tls13Session) {
        // A ticket with no charge drops here.
        let Some(Ticket {
            charge: Some(charge),
            chain,
            message,
        }) = RUNNING.with_borrow_mut(|call| match call {
            Some(Call::Ticket(ticket)) => Some(core::mem::replace(ticket, Ticket::none())),
            _ => None,
        })
        else {
            return;
        };
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        tickets.insert(
            key,
            Stored {
                value,
                charge,
                chain,
                message,
            },
        );
    }

    fn take_tls13_ticket(&self, key: &ClientSessionKey<'static>) -> Option<Tls13Session> {
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        let place = tickets.newest(key)?;
        let stored = &place.as_ref()?.session;
        // The connection keeps the ticket and two copies of its chain for the resumed handshake.
        let work = stored.charge.amount() + 2 * stored.chain + TICKET_STATE * stored.message;
        let output = TICKET_OUTPUT * stored.message;
        let paid = RUNNING.with_borrow_mut(|call| match call {
            Some(Call::Handshake {
                credit,
                output: written,
                sessions,
                ..
            }) => {
                credit.charge(work).ok()?;
                if written.charge(output).is_err() {
                    let refunded = credit.refund(work);
                    assert!(refunded.is_ok(), "a credit refunds what it charged");
                    return None;
                }
                *sessions += work;
                Some(())
            }
            _ => None,
        });
        paid?;
        Some(place.take()?.session.value)
    }
}

/// The encoded sessions of a server configuration, each charged to its budget. rustls draws each key
/// at random, so no two sessions have the same one.
pub(crate) struct ServerStore {
    budget: Budget,
    sessions: Mutex<Store<[u8; 32], Session>>,
}

struct Session {
    value: Vec<u8>,
    /// The limits of the QUIC server that made the session, when it could accept early data.
    promised: Option<Promised>,
    _charge: Permit,
}

impl ServerStore {
    /// A store of at most `count` sessions, which charges each session to `budget`.
    pub(crate) fn new(budget: &Budget, count: usize) -> Result<Self, Error> {
        Ok(Self {
            budget: budget.clone(),
            sessions: Mutex::new(Store::new(count, budget)?),
        })
    }
}

impl StoresServerSessions for ServerStore {
    fn put(&self, key: ServerSessionKey<'_>, value: Vec<u8>) -> bool {
        // A session that the budget cannot pay for drops, and rustls then sends no ticket.
        let (Ok(key), Ok(charge)) = (
            key.as_ref().try_into(),
            self.budget.reserve(SESSION + value.capacity() as u64),
        ) else {
            return false;
        };
        let promised = RUNNING.with_borrow(|call| match call {
            Some(Call::Handshake { promised, .. }) => *promised,
            _ => None,
        });
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.insert(
            key,
            Session {
                value,
                promised,
                _charge: charge,
            },
        );
        true
    }

    // The provider has TLS 1.3 suites only, which take each session one time.
    fn get(&self, _: ServerSessionKey<'_>) -> Option<Vec<u8>> {
        None
    }

    fn take(&self, key: ServerSessionKey<'_>) -> Option<Vec<u8>> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let place = sessions.newest(&key.as_ref().try_into().ok()?)?;
        let session = &place.as_ref()?.session;
        // The connection keeps the decoded session and its copies for later tickets until the
        // hand-off: the factor of the decoders bounds them.
        let work = (SESSION + session.value.capacity() as u64)
            .saturating_add(READ_SERVER.saturating_mul(session.value.len() as u64));
        let paid = RUNNING.with_borrow_mut(|call| match call {
            Some(Call::Handshake {
                credit,
                sessions,
                promised,
                ..
            }) => {
                // A full handshake follows: it refuses the early data of a client that remembers
                // limits that this server does not keep.
                if let (Some(then), Some(now)) = (&session.promised, promised)
                    && !then.kept_by(now)
                {
                    return None;
                }
                credit.charge(work).ok()?;
                *sessions += work;
                Some(())
            }
            _ => None,
        });
        paid?;
        Some(place.take()?.session.value)
    }

    fn can_cache(&self) -> bool {
        true
    }
}
