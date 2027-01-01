//! TLS 1.3 in the core: the configuration of each end, and [`Tls`], the engine that runs an inner
//! engine, for example an HTTP/1.1 server, over TLS records.
//!
//! The host gives [`Tls`] ciphertext, and sends the ciphertext that it writes. rustls runs the
//! handshake with the cryptography of rscrypto, and then gives the traffic keys to the record
//! layer of the core. The record layer opens each record with rscrypto in place, in the region
//! that its bytes arrived in, and the inner engine reads the plaintext as views of that region,
//! with no copy. It seals the plaintext of the inner engine into the ciphertext output, so a sent
//! byte costs only its encryption. [`Copies`] counts each copy by its cause, also the encryption.
//!
//! - **Configuration.** [`ClientConfig`] and [`ServerConfig`] take each choice explicitly: the
//!   trust roots, the identity of each end, ALPN, resumption, and the wall clock that checks the
//!   validity of certificates. The default client offers X25519MLKEM768, X25519, then P-256.
//!   The default server selects X25519MLKEM768 whenever the client offers it.
//!   [`KeyExchangeProfile`] also permits a strict hybrid profile or an explicit classical profile.
//!   [`Profile`] selects the key exchange and cipher suites for TLS and QUIC.
//!   Each configuration has its own rscrypto-rustls provider.
//! - **Receive.** A host receives into the region that
//!   [`host::Io::region`](crate::host::Io::region) lends: the tail of the input
//!   region, so a record that continues after a receive completes in place. A region that the host
//!   owns, for example one that the kernel selected, goes to
//!   [`host::Io::received`](crate::host::Io::received): a record that continues
//!   into it opens across both regions in place. A read-only region goes to
//!   [`host::Io::receive`](crate::host::Io::receive), and costs one copy of its
//!   bytes.
//! - **Delivery.** The plaintext of each record reaches the inner engine in the turn that opens
//!   it: the region freezes its bytes up to the end of the record, and the rest of the region
//!   stays writable for the next receive.
//! - **Keys.** rustls keeps the key schedule. This end sends a KeyUpdate before a key seals more
//!   records than the confidentiality limit of its suite or [`Limits::key_records_max`], and it
//!   takes each KeyUpdate of the peer. A client gives each session ticket to rustls.
//! - **Randomness.** Each configuration takes its randomness explicitly: the system, or a seeded
//!   generator whose child streams replay a run byte for byte ([`Entropy`]).
//! - **Resumption.** Sessions resume only in the process that made them ([`Resumption`]).
//! - **Encrypted Client Hello.** A client encrypts its ClientHello, with the name of the server, for the
//!   configurations that the server published ([`ClientConfig::with_ech`], RFC 9849).
//! - **0-RTT.** Off on TCP: neither end sends or accepts early data. On QUIC, each caller selects it:
//!   a server with [`early_bytes_max`](crate::quic::EndpointLimits::early_bytes_max), and a client with
//!   [`open_early`](crate::quic::Connection::open_early).
//! - **Exporter.** [`Tls::export`] derives keying material from the regular exporter of the
//!   established connection (RFC 8446, section 7.5), for example to bind a proof of possession to
//!   the connection. It is not authorization and not freshness: see [`ExportError`].
//! - **End.** A `close_notify` of the peer ends the input of the inner engine. When the transport
//!   ends with no `close_notify`, the inner engine sees an end with no proof
//!   ([`Inbound::truncate`]), and [`Tls::closure`] reports [`Closure::Unnotified`]. Only a protocol
//!   with its own framing can then tell that no byte is lost.

mod anchors;
pub(crate) mod ech;
pub(crate) mod export;
pub(crate) mod host_trust;
pub(crate) mod memory;
mod peer;
mod profile;
mod record;
mod sent;
pub(crate) mod stream;
mod tunnel;

use core::alloc::Layout;
use core::error::Error as _;
use core::num::{NonZeroU32, NonZeroUsize};
use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll};
use core::{fmt, iter};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use host_trust::{Pending, Signatures, Verdict, verified};
use memory::{ClientStore, Cost, Held, Own, Owns, ServerStore};
use record::{CONTENT_MAX, Content, HEADER, PROTECTED_MAX, Protection, TAG, Violation};
use rscrypto_rustls::kx_group::{P256Group, X25519Group, X25519MlKem768Group};
use rscrypto_rustls::replay::{self, ScopedRandom};
use rstypes::buffer::{Backing, Buffer as _, BufferMut as _, Lease, Pool, PoolEmpty, PoolError, WriteLoan};
use rstypes::capacity::{Budget, Credit, Permit};
use rustls::client::danger::ServerVerifier;
use rustls::client::{ClientHandshake, ClientSessionStore, EchStatus, verify_server_name};
use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{Credentials, Identity as Chain, SelectedCredential, SingleCredential};
use rustls::crypto::{CryptoProvider, KeyProvider, TicketProducer, TicketerFactory};
use rustls::enums::ApplicationProtocol;
use rustls::error::{AlertDescription, CertificateError, InvalidMessage, PeerMisbehaved};
use rustls::kernel::KernelConnection;
use rustls::pki_types::{DnsName, ServerName};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ParsedCertificate, PreferServerOrder, ServerCredentialResolver,
    StoresServerSessions, Tls13Tickets, WebPkiClientVerifier,
};
use rustls::{
    ClientSide, CommonState, ConnectionTrafficSecrets, ExtractedSecrets, HandshakeKind, KeyingMaterialExporter,
    RootCertStore, ServerSide, SideData, SupportedCipherSuite, Tcp, TlsInputBuffer, Transport, VerifyPeerIdentity,
};
use sent::Sent;

pub use anchors::{ANCHOR_BYTES_MAX, Anchors, DIRECTORY_ENTRIES_MAX, Source};
pub use export::{EXPORT_CONTEXT_MAX, EXPORT_LABEL_MAX, EXPORT_OUTPUT_MAX, ExportError, RESERVED_LABEL_PREFIX};
pub use host_trust::{Evaluation, HostService, HostTrust};
pub use profile::{CipherSuite, ClassicalSelection, KeyExchangeProfile, Profile};
pub use rscrypto::ChaCha20Rng;
pub use rustls::pki_types::pem::PemObject;
pub use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, EchConfigListBytes, PrivateKeyDer, UnixTime,
};
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
pub use rustls::time_provider::DefaultTimeProvider;
pub use rustls::time_provider::TimeProvider;
pub use stream::{Stream, StreamLimits};

use crate::diagnostic::{Keys, Side, Sinks};
use crate::drive::{
    Accepted, Blocked, CapacityWait, Endpoint, Error, Inbound, Kind, Outbound, Progress, Received, Turn, TurnLimits,
    Work,
};
use crate::host::{Engine, try_copy};
use crate::message::{self, LEASE_REFUSED, charged, lease_size};
use crate::time::Instant;

/// The largest TLS 1.3 record that a peer can send: a 5-byte header, 2^14 bytes of plaintext,
/// and 256 bytes of content type, padding, and tag (RFC 8446, section 5.2).
pub const RECORD_BYTES_MAX: usize = HEADER + PROTECTED_MAX;

/// The identity that one end shows: its certificate chain, with the end-entity certificate first,
/// and the private key of that certificate.
pub struct Identity {
    /// The certificate chain, end-entity certificate first.
    pub chain: Vec<CertificateDer<'static>>,
    /// The private key of the end-entity certificate.
    pub key: PrivateKeyDer<'static>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Where sessions can resume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resumption {
    /// Nowhere: each connection runs a full handshake.
    Off,
    /// Only in this process, which keeps at most this many sessions, each charged to the budget of
    /// the configuration. The ticket keys are local to the process, so another instance, or this
    /// one after a restart, runs a full handshake. No session outlives the certificate that
    /// authenticated its peer.
    Process(NonZeroUsize),
}

/// The trust profile of a client: what verifies the chain of a server, and to which anchors.
#[derive(Clone, Copy, Debug)]
pub enum Trust<'a> {
    /// The anchors of the operating system, which [`Anchors::system`] read: the default trust
    /// profile. rscrypto verifies each chain, with no network request.
    System(&'a Anchors),
    /// Only these roots. They replace the anchors of the operating system. rscrypto verifies each
    /// chain, with no network request.
    Roots(&'a [CertificateDer<'a>]),
    /// The trust service of the operating system verifies each chain, and rscrypto does not: the
    /// explicit host trust profile.
    Host(&'a HostTrust),
}

/// The choices of a TLS client.
#[derive(Debug)]
pub struct ClientOptions<'a> {
    /// The key exchange and cipher suites to offer.
    pub profile: Profile<'a>,
    /// What verifies the chain of the server.
    pub trust: Trust<'a>,
    /// The identity of the client, for a server that asks for one (mTLS), or `None`.
    pub identity: Option<Identity>,
    /// The application protocols to offer, the most preferred first (ALPN). Empty offers none.
    pub protocols: &'a [&'a [u8]],
    /// Where sessions can resume.
    pub resumption: Resumption,
    /// The budget that each stored session is charged to. A ticket that it cannot pay for is not
    /// kept.
    pub budget: &'a Budget,
    /// The wall clock that checks the validity of each certificate. [`DefaultTimeProvider`] reads
    /// the clock of the system.
    pub clock: Arc<dyn TimeProvider>,
    /// Where the randomness of each handshake and key comes from.
    pub entropy: Entropy,
    /// The diagnostic sinks of each connection. [`Sinks::default`] has none.
    pub diagnostics: Sinks,
}

#[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
impl<'a> ClientOptions<'a> {
    /// The choices of a client that trusts `trust` and offers `protocols`, with the default
    /// [`Profile`], no identity, no resumption, no diagnostic sink, and the clock and the generator
    /// of the system. Set another field with `ClientOptions { resumption, ..ClientOptions::new(..) }`.
    pub fn new(trust: Trust<'a>, protocols: &'a [&'a [u8]], budget: &'a Budget) -> Self {
        Self {
            profile: Profile::default(),
            trust,
            identity: None,
            protocols,
            resumption: Resumption::Off,
            budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Sinks::default(),
        }
    }
}

/// The choices of a TLS server.
#[derive(Debug)]
pub struct ServerOptions<'a> {
    /// The key exchange and cipher suites to accept.
    pub profile: Profile<'a>,
    /// The identity of the server, for each client that asks for no name with an identity of its own
    /// ([`ServerConfig::insert_name`]).
    pub identity: Identity,
    /// The roots that the chain of each client must reach, or `None` when the server asks for no
    /// client certificate. With roots, each client must show a chain to one of them (mTLS).
    pub client_roots: Option<&'a [CertificateDer<'a>]>,
    /// The application protocols that the server accepts, the most preferred first (ALPN). Empty
    /// accepts none, and a client that offers some then gets no selection.
    pub protocols: &'a [&'a [u8]],
    /// Where sessions can resume.
    pub resumption: Resumption,
    /// The budget that each stored session and the identity of each server name are charged to. A
    /// session that it cannot pay for is not kept, and the client then gets no ticket for it.
    pub budget: &'a Budget,
    /// The wall clock that checks the validity of each client certificate and session.
    pub clock: Arc<dyn TimeProvider>,
    /// Where the randomness of each handshake and key comes from.
    pub entropy: Entropy,
    /// The diagnostic sinks of each connection. [`Sinks::default`] has none.
    pub diagnostics: Sinks,
}

#[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
impl<'a> ServerOptions<'a> {
    /// The choices of a server with `identity` that accepts `protocols`, with the default
    /// [`Profile`], no client certificate, no resumption, no diagnostic sink, and the clock and the
    /// generator of the system. Set another field with
    /// `ServerOptions { resumption, ..ServerOptions::new(..) }`.
    pub fn new(identity: Identity, protocols: &'a [&'a [u8]], budget: &'a Budget) -> Self {
        Self {
            profile: Profile::default(),
            identity,
            client_roots: None,
            protocols,
            resumption: Resumption::Off,
            budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Sinks::default(),
        }
    }
}

/// Where the randomness of a configuration comes from.
#[cfg_attr(
    all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))),
    expect(
        clippy::large_enum_variant,
        reason = "a configuration takes one value by move, one time, so a box would add an allocation and save nothing"
    )
)]
pub enum Entropy {
    /// The operating system, which the provider reads at each draw. Only the `os-entropy`
    /// feature has it, and `wasm32-unknown-unknown` never does.
    #[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
    System,
    /// A seeded generator. Each connection, and each key that the configuration loads, draws from
    /// its own child of it, in the order of the calls that make them. So a run with the same seed,
    /// the same configurations, and the same calls in the same order replays byte for byte. Give
    /// each process its own seed: a draw in a copy of the process that seeded it refuses.
    Seeded(ChaCha20Rng),
}

impl fmt::Debug for Entropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            #[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
            Self::System => "System",
            Self::Seeded(_) => "Seeded",
        })
    }
}

/// The draws of a seeded configuration go through the stream of the innermost scope.
static SCOPED: ScopedRandom = ScopedRandom;
/// The keys of a seeded configuration draw from the scope that loads or uses them.
static SCOPED_KEYS: rscrypto_rustls::sign::Provider = rscrypto_rustls::sign::Provider::scoped();

/// Both entropy sources use the same preference order. Only the first two groups share key material.
type Groups = [&'static dyn SupportedKxGroup; 3];
static SCOPED_GROUPS: Groups = [
    &X25519MlKem768Group::new(&SCOPED),
    &X25519Group::new(&SCOPED),
    &P256Group::new(&SCOPED),
];

/// The ticket keys of a provider: none. A server resumes from its own session store, so rustls
/// asks for no stateless ticket.
#[derive(Debug)]
struct NoTickets;

impl TicketerFactory for NoTickets {
    fn ticketer(&self) -> Result<Arc<dyn TicketProducer>, rustls::Error> {
        Err(rustls::Error::General(
            "the configuration issues no stateless ticket".into(),
        ))
    }
}

/// The randomness of a configuration, and the index of the next stream of a seeded one.
pub(crate) struct Randomness {
    entropy: Entropy,
    next: AtomicU64,
}

impl Randomness {
    fn new(entropy: Entropy) -> Self {
        Self {
            entropy,
            next: AtomicU64::new(0),
        }
    }

    /// Both entropy sources use the same rscrypto suites. Keep the group list fixed even when
    /// another crate enables more groups on the provider.
    fn provider(&self, profile: Profile<'_>) -> Result<CryptoProvider, Error> {
        let tls13_cipher_suites = profile.suites()?;
        let select = |groups: &'static Groups| {
            Cow::Borrowed(match profile.key_exchange {
                KeyExchangeProfile::Default => groups.as_slice(),
                KeyExchangeProfile::Strict => &groups[..1],
                KeyExchangeProfile::Classical => &groups[1..2],
            })
        };
        Ok(match self.entropy {
            Entropy::Seeded(_) => CryptoProvider {
                tls12_cipher_suites: Cow::Borrowed(&[]),
                tls13_cipher_suites,
                kx_groups: select(&SCOPED_GROUPS),
                signature_verification_algorithms: rscrypto_rustls::verify::SUPPORTED_ALGORITHMS,
                secure_random: &SCOPED,
                key_provider: &SCOPED_KEYS,
                ticketer_factory: &NoTickets,
            },
            #[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
            Entropy::System => {
                use rscrypto_rustls::kx_group::{SECP256R1, X25519, X25519MLKEM768};
                static GROUPS: Groups = [X25519MLKEM768, X25519, SECP256R1];
                CryptoProvider {
                    tls13_cipher_suites,
                    kx_groups: select(&GROUPS),
                    ticketer_factory: &NoTickets,
                    ..rscrypto_rustls::DEFAULT_PROVIDER
                }
            }
        })
    }

    /// The loader of the key of a server name. The provider prepares such a key for each signature, so
    /// a server of many names keeps little memory for each one.
    fn name_keys(&self) -> &'static dyn KeyProvider {
        use rscrypto_rustls::sign::Provider;
        match &self.entropy {
            Entropy::Seeded(_) => &const { Provider::scoped().compact() },
            #[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
            Entropy::System => &const { Provider::new(rscrypto_rustls::random::SECURE_RANDOM).compact() },
        }
    }

    /// The stream of the next owner that `label` names, or `None` for the system.
    pub(crate) fn stream(&self, label: &[u8; 8]) -> Option<replay::Stream> {
        // Ordering: each call takes its own index; nothing else depends on the order.
        match &self.entropy {
            Entropy::Seeded(root) => Some(replay::Stream::new(
                root.child(label, self.next.fetch_add(1, Ordering::Relaxed)),
            )),
            #[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
            Entropy::System => None,
        }
    }
}

/// Runs `f` with the draws of rustls in `stream`, or from the system when it is `None`.
pub(crate) fn scoped<R>(stream: Option<&replay::Stream>, f: impl FnOnce() -> R) -> R {
    match stream {
        Some(stream) => replay::scope(stream, f),
        None => f(),
    }
}

/// Gives the key log of `sinks` to rustls, and the qlog sink to the connections of `side`. Keeps
/// the capture and the qlog for the QUIC connections of the configuration.
fn diagnostics(mut sinks: Sinks, side: Side, key_log: &mut Arc<dyn rustls::KeyLog>) -> Result<Sinks, Error> {
    if let Some(qlog) = &sinks.qlog {
        qlog.serve(side)?;
    }
    if let Some(keys) = sinks.key_log.take() {
        *key_log = Arc::new(Keys(keys));
    }
    Ok(sinks)
}

/// The label of the stream of each connection.
const CONNECTION: &[u8; 8] = b"tls-con\0";
/// The label of the stream that loads a key.
const KEY: &[u8; 8] = b"tls-key\0";

/// The configuration of TLS clients. Each connection that [`Tls::client`] makes shares it, and
/// its sessions for resumption.
#[derive(Clone)]
pub struct ClientConfig {
    pub(crate) config: Arc<rustls::ClientConfig>,
    /// The configuration of the QUIC connections, which can offer early data.
    pub(crate) quic: Arc<rustls::ClientConfig>,
    resumption: Resumption,
    pub(crate) entropy: Arc<Randomness>,
    pub(crate) report: Report,
    /// What each connection charges for rustls.
    pub(crate) cost: Cost,
    pub(crate) own: Arc<Owns>,
    /// The store of the sessions, or `None` when they do not resume.
    pub(crate) store: Option<Arc<ClientStore>>,
    clock: Arc<dyn TimeProvider>,
    /// The capture and the qlog of each QUIC connection. rustls holds the key log.
    pub(crate) diagnostics: Sinks,
}

impl ClientConfig {
    /// Prepares a TLS and QUIC client. Invalid roots, identity, cipher suites or protocol names give [`Kind::Misuse`].
    /// Insufficient memory or session budget gives [`Kind::Overload`].
    pub fn new(options: ClientOptions<'_>) -> Result<Self, Error> {
        Self::with_crls(options, [])
    }

    /// Prepares the trust anchors and the caller's certificate revocation lists once for TLS and QUIC.
    /// A malformed list refuses configuration. With lists present, the verifier checks each issuer in the chain.
    /// The trust service of [`Trust::Host`] takes no list, so a list then gives [`Kind::Misuse`].
    pub fn with_crls(
        options: ClientOptions<'_>,
        crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
    ) -> Result<Self, Error> {
        let entropy = Randomness::new(options.entropy);
        let provider = Arc::new(entropy.provider(options.profile)?);
        let identity = options.identity.is_some();
        // The ClientHello carries each ALPN name with its length.
        let own = options
            .identity
            .as_ref()
            .map_or_else(Own::default, |identity| Own::new(&identity.chain))
            .plus_bytes(options.protocols.iter().map(|name| 1 + name.len()).sum());
        let store = match options.resumption {
            Resumption::Off => None,
            Resumption::Process(sessions) => Some(Arc::new(ClientStore::new(options.budget, sessions.get())?)),
        };
        let (verifier, trust): (Arc<dyn ServerVerifier>, _) = match options.trust {
            Trust::System(anchors) => (
                prepared(Arc::clone(&anchors.roots), crls)?,
                Profiled::System(Arc::clone(&anchors.source)),
            ),
            Trust::Roots(list) => (prepared(roots(list)?, crls)?, Profiled::Roots),
            Trust::Host(trust) => {
                if crls.into_iter().next().is_some() {
                    return Err(Error::new(
                        Kind::Misuse,
                        "the host trust service takes no revocation list of the caller",
                    ));
                }
                (Arc::new(Signatures), Profiled::Host(trust.clone()))
            }
        };
        let builder = rustls::ClientConfig::builder_with_details(provider, Arc::clone(&options.clock))
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut config = match options.identity {
            None => builder.with_no_client_auth(),
            Some(identity) => {
                let chain = chain(identity.chain)?;
                scoped(entropy.stream(KEY).as_ref(), || {
                    builder.with_client_auth_cert(chain, identity.key)
                })
            }
        }
        .map_err(|error| configuration(&error))?;
        config.alpn_protocols = protocols(options.protocols)?;
        // rustls gives the traffic keys to the record layer of the core when the handshake completes.
        config.enable_secret_extraction = true;
        let diagnostics = diagnostics(options.diagnostics, Side::Client, &mut config.key_log)?;
        config.resumption = match &store {
            None => rustls::client::Resumption::disabled(),
            Some(store) => rustls::client::Resumption::store(Arc::clone(store) as Arc<dyn ClientSessionStore>),
        };
        // Early data has the protocol of the session that it resumes (RFC 8446, section 4.2.10).
        // With one ALPN name, the caller knows that protocol before the handshake completes.
        let mut quic = config.clone();
        quic.enable_early_data = options.protocols.len() == 1;
        Ok(Self {
            config: Arc::new(config),
            quic: Arc::new(quic),
            resumption: options.resumption,
            entropy: Arc::new(entropy),
            report: Report {
                if_classical: options
                    .profile
                    .key_exchange
                    .if_classical(ClassicalSelection::PeerSelected),
                trust,
                ech: None,
            },
            cost: Cost::client(options.protocols, identity),
            own: Arc::new(Owns::new(own)),
            store,
            clock: options.clock,
            diagnostics,
        })
    }

    /// Where the sessions of this configuration can resume.
    pub fn resumption(&self) -> Resumption {
        self.resumption
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("resumption", &self.resumption)
            .finish_non_exhaustive()
    }
}

/// The configuration of TLS servers. Each connection that [`Tls::server`] makes shares it, its
/// identities, and its sessions for resumption.
#[derive(Clone)]
pub struct ServerConfig {
    pub(crate) config: Arc<rustls::ServerConfig>,
    identities: Arc<Identities>,
    /// What pays for the identity of each server name.
    budget: Budget,
    resumption: Resumption,
    pub(crate) entropy: Arc<Randomness>,
    pub(crate) report: Report,
    /// What each connection charges for rustls.
    pub(crate) cost: Cost,
    pub(crate) own: Arc<Owns>,
    /// The part of the trust roots that the CertificateRequest names.
    hints: Own,
    /// The capture and the qlog of each QUIC connection. rustls holds the key log.
    pub(crate) diagnostics: Sinks,
}

impl ServerConfig {
    /// Prepares a TLS and QUIC server. Invalid identity, client roots, cipher suites or protocol names give [`Kind::Misuse`].
    /// Insufficient memory or session budget gives [`Kind::Overload`].
    pub fn new(options: ServerOptions<'_>) -> Result<Self, Error> {
        let (config, identity) = Self::unnamed(options)?;
        config.set_default(identity)?;
        Ok(config)
    }

    /// Prepares a server as [`new`](Self::new) does, but its identity serves only the server name
    /// `name`. So the server has no default identity: a client that asks for a name with no identity, or
    /// for none, gets the alert `unrecognized_name`.
    pub fn for_name(name: &str, options: ServerOptions<'_>) -> Result<Self, Error> {
        let (config, identity) = Self::unnamed(options)?;
        config.insert_name(name, identity)?;
        Ok(config)
    }

    /// The configuration of `options` with no identity, and the identity of `options`.
    fn unnamed(options: ServerOptions<'_>) -> Result<(Self, Identity), Error> {
        let entropy = Randomness::new(options.entropy);
        let provider = Arc::new(entropy.provider(options.profile)?);
        let hints = Own::new(options.client_roots.unwrap_or_default());
        let session_storage: Arc<dyn StoresServerSessions> = match options.resumption {
            Resumption::Off => Arc::new(NoServerSessionStorage {}),
            Resumption::Process(sessions) => Arc::new(ServerStore::new(options.budget, sessions.get())?),
        };
        let identities = Arc::new(Identities::default());
        let builder = rustls::ServerConfig::builder_with_details(Arc::clone(&provider), options.clock);
        let builder = match options.client_roots {
            None => builder.with_no_client_auth(),
            Some(client_roots) => builder.with_client_cert_verifier(Arc::new(
                WebPkiClientVerifier::builder(roots(client_roots)?, &provider)
                    .build()
                    .map_err(|_| Error::new(Kind::Misuse, "rustls refused the client roots"))?,
            )),
        };
        let mut config = builder
            .with_server_credential_resolver(Arc::clone(&identities) as Arc<dyn ServerCredentialResolver>)
            .map_err(|error| configuration(&error))?;
        // The order of the server decides: X25519MLKEM768 whenever the client offers it, with a
        // HelloRetryRequest when the client sent no key share for it.
        config.kx_selector = &PreferServerOrder;
        if options.profile.cipher_suites.is_some() {
            config.cipher_suite_selector = &PreferServerOrder;
        }
        config.alpn_protocols = protocols(options.protocols)?;
        config.enable_secret_extraction = true;
        let diagnostics = diagnostics(options.diagnostics, Side::Server, &mut config.key_log)?;
        config.session_storage = session_storage;
        if options.resumption == Resumption::Off {
            config.send_tls13_tickets = Tls13Tickets { default: 0, max: 0 };
        }
        let config = Self {
            config: Arc::new(config),
            identities,
            budget: options.budget.clone(),
            resumption: options.resumption,
            entropy: Arc::new(entropy),
            report: Report {
                if_classical: options
                    .profile
                    .key_exchange
                    .if_classical(ClassicalSelection::NoHybridOffer),
                trust: Profiled::Roots,
                ech: None,
            },
            cost: Cost::server(options.client_roots),
            own: Arc::new(Owns::new(hints)),
            hints,
            diagnostics,
        };
        Ok((config, options.identity))
    }

    /// Replaces the default identity, which each later handshake shows when the client asks for no
    /// name with an identity of its own. A connection that has started keeps the identity that it
    /// showed. Refuses with [`Kind::Misuse`], and keeps the identity, when the new one is not valid,
    /// and on a server with no default identity ([`for_name`](Self::for_name)).
    pub fn rotate(&self, identity: Identity) -> Result<(), Error> {
        if self.identities.read().default.is_none() {
            return Err(Error::new(
                Kind::Misuse,
                "the server has no default identity to replace",
            ));
        }
        self.set_default(identity)
    }

    fn set_default(&self, identity: Identity) -> Result<(), Error> {
        let own = Own::new(&identity.chain).plus(self.hints);
        let credential = credential(identity, self.config.provider().key_provider, &self.entropy)?;
        // The charge covers the new chain before a handshake can show it.
        self.own.raise(own);
        // The old identity drops after the lock.
        let _replaced = self.identities.write().default.replace(Arc::new(credential.into()));
        Ok(())
    }

    /// Adds the identity that each later handshake for the server name `name` shows, or replaces it. The
    /// other names and the open connections do not change. `name` is one DNS name: the server matches it
    /// exactly, with no regard to case, and a wildcard is not a name.
    ///
    /// The budget of the configuration pays for each identity until you replace or remove it, and so it
    /// limits their number: when it cannot pay, the call refuses with [`Kind::Overload`]. An identity or a
    /// name that is not valid refuses with [`Kind::Misuse`]. A refusal keeps the identity that the name had.
    pub fn insert_name(&self, name: &str, identity: Identity) -> Result<(), Error> {
        if DnsName::try_from(name).is_err() {
            return Err(Error::new(Kind::Misuse, "the server name is not a DNS name"));
        }
        let own = Own::new(&identity.chain).plus(self.hints);
        let credential = credential(identity, self.entropy.name_keys(), &self.entropy)?;
        let public = credential.key.public_key().map_or(0, |key| key.len());
        let charge = (self.budget)
            .reserve(memory::name_bytes(&credential.identity, public))
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the identity of a server name"))?;
        self.own.raise(own.plus_signature(public));
        let named = (Arc::new(credential.into()), charge);
        // The old identity drops after the lock.
        let _replaced = self.identities.write().names.insert(exact(name), named);
        Ok(())
    }

    /// Removes the identity of the server name `name`, and gives whether it had one. A later handshake for
    /// this name shows the default identity, or refuses when the server has none, also when it resumes a
    /// session. An open connection goes on.
    pub fn remove_name(&self, name: &str) -> bool {
        let removed = self.identities.write().names.remove(&exact(name));
        removed.is_some()
    }

    /// Where the sessions of this configuration can resume.
    pub fn resumption(&self) -> Resumption {
        self.resumption
    }

    /// This configuration for a QUIC server that accepts early data: its session tickets permit it.
    pub(crate) fn with_early_data(&self) -> Self {
        let mut config = (*self.config).clone();
        // The one size that permits early data on QUIC (RFC 9001, section 4.6.1).
        config.max_early_data_size = u32::MAX;
        Self {
            config: Arc::new(config),
            ..self.clone()
        }
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("resumption", &self.resumption)
            .finish_non_exhaustive()
    }
}

/// The identities of a server. rustls asks for one at each ClientHello, before it resumes a session.
#[derive(Default)]
struct Identities(RwLock<Shown>);

#[derive(Default)]
struct Shown {
    /// The identity of a handshake whose name has none, or `None` when that handshake refuses.
    default: Option<Arc<SingleCredential>>,
    /// The identity of each server name, with its charge. The key has the form of [`exact`].
    names: BTreeMap<String, (Arc<SingleCredential>, Permit)>,
}

impl Identities {
    fn read(&self) -> RwLockReadGuard<'_, Shown> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Shown> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ServerCredentialResolver for Identities {
    fn resolve(&self, hello: &ClientHello<'_>) -> Result<SelectedCredential, rustls::Error> {
        // rustls gives the name in lowercase.
        let name = hello.server_name().map(|name| name.as_ref().trim_suffix('.'));
        let credential = {
            let shown = self.read();
            let named = name.and_then(|name| shown.names.get(name));
            named
                .map(|(credential, _)| credential)
                .or(shown.default.as_ref())
                .cloned()
        };
        credential.ok_or(NO_IDENTITY)?.resolve(hello)
    }
}

impl fmt::Debug for Identities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identities")
    }
}

/// `name` in lowercase, with no final dot.
fn exact(name: &str) -> String {
    name.trim_suffix('.').to_ascii_lowercase()
}

/// The error of a ClientHello for which the server has no identity. rustls has none for its alert,
/// `unrecognized_name`, and gives this one nowhere else: each transport sends the alert.
const NO_IDENTITY: rustls::Error = rustls::Error::UnsupportedNameType;
/// This alert as a record. A ClientHello comes before the keys, so nothing protects it.
const UNRECOGNIZED_NAME: [u8; 7] = [21, 3, 3, 0, 2, FATAL, AlertDescription::UnrecognizedName.0];

/// The alert for `error`, if it has one.
pub(crate) fn alert(error: &rustls::Error) -> Option<AlertDescription> {
    match error {
        &NO_IDENTITY => Some(AlertDescription::UnrecognizedName),
        error => AlertDescription::try_from(error).ok(),
    }
}

/// The trust store of `roots`. Refuses an empty list and a root that is not a valid certificate.
fn roots(roots: &[CertificateDer<'_>]) -> Result<Arc<RootCertStore>, Error> {
    if roots.is_empty() {
        return Err(Error::new(Kind::Misuse, "the configuration has no trust root"));
    }
    let mut store = RootCertStore::empty();
    for root in roots {
        store
            .add(CertificateDer::from(root.as_ref()))
            .map_err(|_| Error::new(Kind::Misuse, "a trust root is not a valid certificate"))?;
    }
    Ok(Arc::new(store))
}

/// The verifier of the chains to `roots`, with the revocation lists `crls`.
fn prepared(
    roots: Arc<RootCertStore>,
    crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
) -> Result<Arc<dyn ServerVerifier>, Error> {
    let verifier = rscrypto_rustls::verify::PreparedServerVerifier::builder(roots)
        .with_crls(crls)
        .build()
        .map_err(|_| Error::new(Kind::Misuse, "the TLS verifier refused the revocation lists"))?;
    Ok(Arc::new(verifier))
}

/// The certificate chain of an identity. Refuses an empty chain.
fn chain(chain: Vec<CertificateDer<'static>>) -> Result<Arc<Chain<'static>>, Error> {
    Chain::from_cert_chain(chain)
        .map(Arc::new)
        .map_err(|_| Error::new(Kind::Misuse, "the certificate chain is empty"))
}

/// The credential of a server identity, whose key `keys` loads, after a check that the key matches the
/// certificate.
fn credential(identity: Identity, keys: &dyn KeyProvider, entropy: &Randomness) -> Result<Credentials, Error> {
    let chain = chain(identity.chain)?;
    scoped(entropy.stream(KEY).as_ref(), || {
        Credentials::new(chain, keys.load_private_key(identity.key)?)
    })
    .map_err(|error| configuration(&error))
}

/// The ALPN names of `protocols`. Refuses a name that is empty or longer than 255 bytes, which
/// the protocol cannot encode (RFC 7301, section 3.1).
fn protocols(protocols: &[&[u8]]) -> Result<Vec<ApplicationProtocol<'static>>, Error> {
    protocols
        .iter()
        .map(|name| {
            if (1..=255).contains(&name.len()) {
                Ok(ApplicationProtocol::from(name.to_vec()))
            } else {
                Err(Error::new(
                    Kind::Misuse,
                    "an ALPN name is empty or longer than 255 bytes",
                ))
            }
        })
        .collect()
}

/// The error of a configuration that rustls refused.
fn configuration(error: &rustls::Error) -> Error {
    Error::new(
        Kind::Misuse,
        match error {
            rustls::Error::InconsistentKeys(_) => "the private key does not match the certificate",
            _ => "rustls refused the identity of the configuration",
        },
    )
}

/// The limits of a TLS connection, which the caller sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The capacity of each input region that the connection allocates, at least
    /// [`RECORD_BYTES_MAX`]. It also bounds the largest handshake message, for example a
    /// certificate chain, because rustls joins a message in the input region. The connection
    /// allocates a region only when the receive pool of the host has no slot of at least
    /// [`RECORD_BYTES_MAX`], for a partial record that the pool has no free slot for, during
    /// the handshake, and for read-only received bytes.
    pub input_bytes: usize,
    /// The most records that this end seals under one key, at least 2. The last of them is a
    /// KeyUpdate, and the next records use a new key. The connection uses the smaller of this
    /// limit and the confidentiality limit of its suite (RFC 8446, section 5.5), so `u64::MAX`
    /// gives the limit of the suite.
    pub key_records_max: u64,
    /// The work of one drive: the bytes and the records that the connection opens and seals.
    pub turn: TurnLimits,
}

impl Limits {
    /// Input regions of 5 records, which hold the largest handshake message that rustls joins
    /// (4 + 0xffff bytes), for example a chain of post-quantum certificates. The key limit of the
    /// suite, and [`TurnLimits::DEFAULT`].
    pub const DEFAULT: Self = Self {
        input_bytes: 5 * RECORD_BYTES_MAX,
        key_records_max: u64::MAX,
        turn: TurnLimits::DEFAULT,
    };
}

/// The bytes that a connection copied, by cause.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copies {
    /// Received bytes from a read-only region, which an open in place needs in a writable one.
    pub received: u64,
    /// Bytes of a partial record that moved to a new input region: a record that does not fit in
    /// the rest of its region, a record of the handshake in two regions, or a record in three or
    /// more regions of the host. A record after the handshake in two regions opens in place.
    pub partial: u64,
    /// Bytes of a handshake message after the handshake, for example a session ticket, whose
    /// records or received regions hold it in two or more parts: the parts join in a buffer of
    /// their own.
    pub handshake: u64,
    /// Plaintext that encryption wrote into the ciphertext output. Each sent byte needs it.
    pub encrypted: u64,
}

/// A key-exchange group, by its IANA code point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Group(pub u16);

impl Group {
    /// The hybrid of X25519 and ML-KEM-768.
    pub const X25519_MLKEM768: Self = Self(0x11ec);
    /// X25519 alone, a classical group.
    pub const X25519: Self = Self(0x001d);
    /// NIST P-256 (secp256r1), a classical group.
    pub const SECP256R1: Self = Self(0x0017);
}

/// How the handshake of a connection ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handshake {
    /// A full handshake without a HelloRetryRequest.
    Full,
    /// A full handshake with a HelloRetryRequest.
    Retried,
    /// The connection resumed a session of this process without a HelloRetryRequest.
    Resumed,
    /// The connection resumed a session of this process with a HelloRetryRequest.
    ResumedWithRetry,
}

/// What the handshake of a connection negotiated: the security evidence of the connection.
///
/// The key exchange and the authentication are two guarantees, and each has its own field: a
/// post-quantum `group` does not make the authentication post-quantum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Negotiated<'a> {
    /// The cipher suite that both ends selected for this connection.
    pub cipher_suite: CipherSuite,
    /// The key-exchange group.
    pub group: Group,
    /// Why this connection used a classical group. A hybrid exchange gives `None`.
    pub classical_selection: Option<ClassicalSelection>,
    /// The application protocol that ALPN selected, or `None`.
    pub protocol: Option<&'a [u8]>,
    /// On a server, the name that the client asked for (SNI), in lowercase, or `None` when it asked for
    /// none. A client gives `None`. A request on this connection can name another host: answer 421
    /// (Misdirected Request) when the connection does not serve that host.
    pub server_name: Option<&'a str>,
    /// How the handshake ran.
    pub handshake: Handshake,
    /// How the peer authenticated, or `None` when it did not: a client with no certificate.
    pub peer: Option<Peer<'a>>,
    /// Whether the server accepted Encrypted Client Hello ([`ClientConfig::with_ech`]). Then the
    /// ClientHello showed the network the public name of the ECH configuration and not the name of
    /// the server. A server has no Encrypted Client Hello, so it gives `false`.
    pub ech_accepted: bool,
}

/// How the peer of a connection authenticated: the certificate that the trust profile verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer<'a> {
    /// The DER of the end-entity certificate of the peer.
    pub certificate: &'a [u8],
    /// The key algorithm of the certificate, which signed the handshake.
    pub authentication: Authentication,
    /// The trust profile that verified the chain of the certificate.
    pub trust: Verifier<'a>,
}

/// The trust profile that verified a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verifier<'a> {
    /// The roots of the configuration: [`Trust::Roots`] of a client, or the client roots of a
    /// server. rscrypto verified each signature of the chain.
    Roots,
    /// The anchors of the operating system, from this source: [`Trust::System`]. rscrypto verified
    /// each signature of the chain. The policy that a platform applies only in its own verifier
    /// does not apply, for example certificate transparency and a distrust after a date.
    System(&'a Source),
    /// This trust service of the operating system, with its own cryptography: [`Trust::Host`].
    /// rscrypto did not verify the chain, only the signature of the handshake.
    Host(HostService),
}

/// The trust profile of a configuration: the owned form of [`Verifier`].
#[derive(Clone, Debug)]
enum Profiled {
    Roots,
    System(Arc<Source>),
    Host(HostTrust),
}

/// What a configuration adds to the facts of each of its handshakes.
#[derive(Clone)]
pub(crate) struct Report {
    pub(crate) if_classical: Option<ClassicalSelection>,
    trust: Profiled,
    /// The Encrypted Client Hello offer of a client.
    ech: Option<Arc<ech::Offer>>,
}

impl Report {
    /// Whether the trust profile has a deadline, which needs the clock of the host.
    fn timed(&self) -> bool {
        matches!(&self.trust, Profiled::Host(trust) if trust.timed())
    }

    /// The error that ends a connection, from the error of rustls. When the server rejected the ECH
    /// offer, the configuration keeps the answer of the server for
    /// [`ClientConfig::ech_retry`], charged to `budget`.
    pub(crate) fn refused(&self, error: &rustls::Error, budget: &Budget) -> Error {
        if let (rustls::Error::RejectedEch(rejected), Some(offer)) = (error, &self.ech) {
            offer.rejected(rejected, budget);
        }
        refused(error)
    }

    /// The verdict of the host trust service on the chain in `state`, or `None` in a profile
    /// whose own verifier checks the chain. The first call submits the chain, and `pending` keeps
    /// the wait until the caller gave the verdict to rustls.
    pub(crate) fn verdict<T: Transport>(
        &self,
        state: &VerifyPeerIdentity<ClientSide, T>,
        pending: &mut Option<Pending>,
        budget: &Budget,
        now: Option<Instant>,
    ) -> Poll<Option<Verdict>> {
        let Profiled::Host(trust) = &self.trust else {
            return Poll::Ready(None);
        };
        let waits = match pending {
            Some(waits) => waits,
            None => match trust.ask(state, budget, now) {
                Ok(asked) => pending.insert(asked),
                Err(refusal) => return Poll::Ready(Some(Err(refusal))),
            },
        };
        waits.verdict(now).map(Some)
    }
}

impl Peer<'_> {
    /// Whether the certificate is valid for `name`, a DNS name or an IP address, by its subject
    /// alternative names. A pool asks before a connection serves another name of its server
    /// ([`Pool::coalesce`](crate::client::pool::Pool::coalesce)): the handshake checked the chain
    /// of the certificate, and this checks only the name. A chain that the host trust service
    /// verified gives `false`: the policy of the service can depend on the name that it checked.
    pub fn covers(&self, name: &str) -> bool {
        let certificate = CertificateDer::from(self.certificate);
        !matches!(self.trust, Verifier::Host(_))
            && ServerName::try_from(name).is_ok_and(|name| {
                ParsedCertificate::try_from(&certificate).is_ok_and(|parsed| verify_server_name(&parsed, &name).is_ok())
            })
    }
}

/// The key algorithm of the end-entity certificate of a peer, which signed its handshake. ECDSA,
/// Ed25519, and RSA are classical, so they give no post-quantum authentication. ML-DSA (FIPS 204,
/// with the identifiers of RFC 9881) is post-quantum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authentication {
    /// ECDSA with the P-256 curve.
    EcdsaP256,
    /// ECDSA with the P-384 curve.
    EcdsaP384,
    /// Ed25519.
    Ed25519,
    /// RSA.
    Rsa,
    /// ML-DSA-44, a post-quantum signature.
    MlDsa44,
    /// ML-DSA-65, a post-quantum signature.
    MlDsa65,
    /// ML-DSA-87, a post-quantum signature.
    MlDsa87,
}

/// How the input of a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closure {
    /// The peer sent `close_notify`: its data ended there.
    Notified,
    /// The transport ended with no `close_notify`. A protocol with its own framing can tell
    /// whether a message is incomplete. For data that ends only at the end of the connection,
    /// treat the end as partial.
    Unnotified,
    /// The transport failed, for example with a reset. The peer can have sent more data.
    Reset,
}

/// The rustls handshake of one end.
enum Session {
    Client(ClientHandshake),
    Server(rustls::Connection<ServerSide, Tcp>),
}

impl Session {
    /// The state of a client that waits for the check of the identity of its server.
    fn check(&self) -> Option<&VerifyPeerIdentity<ClientSide, Tcp>> {
        match self {
            Self::Client(ClientHandshake::VerifyServerIdentity(state)) => Some(state),
            _ => None,
        }
    }

    /// The connection, when the handshake completed.
    fn completed(&self) -> Option<&CommonState> {
        match self {
            Self::Client(ClientHandshake::Complete(connection)) => Some(connection),
            Self::Server(connection) if !connection.is_handshaking() => Some(connection),
            _ => None,
        }
    }

    /// Whether the server of a client accepted its Encrypted Client Hello, when the handshake
    /// completed.
    fn ech_accepted(&self) -> bool {
        matches!(self, Self::Client(ClientHandshake::Complete(connection)) if connection.side().ech_status() == EchStatus::Accepted)
    }

    /// The name that the client of a server asked for.
    fn server_name(&self) -> Option<&DnsName<'static>> {
        match self {
            Self::Client(_) => None,
            Self::Server(connection) => connection.side().server_name(),
        }
    }

    /// Reads the records that `input` shows, and writes the handshake output into `output`. A
    /// client that waits for the check of its server takes `verdict` first, or asks the verifier
    /// of the configuration when it is `None`.
    fn read(self, input: &mut View<'_>, output: &mut Vec<u8>, verdict: Option<Verdict>) -> Result<Self, rustls::Error> {
        match self {
            Self::Client(state) => read_client(state, input, output, verdict).map(Self::Client),
            Self::Server(mut connection) => {
                // The handshake gives no application data: 0-RTT is off, and the input ends at the
                // record that completes the handshake.
                let refused = (connection.read_tls(input, output).next_payload())
                    .map(|payload| payload.err().unwrap_or(rustls::Error::HandshakeNotComplete));
                refused.map_or(Ok(Self::Server(connection)), Err)
            }
        }
    }
}

fn read_client(
    mut state: ClientHandshake,
    input: &mut View<'_>,
    output: &mut Vec<u8>,
    verdict: Option<Verdict>,
) -> Result<ClientHandshake, rustls::Error> {
    if let ClientHandshake::VerifyServerIdentity(check) = state {
        state = match verdict {
            Some(verdict) => {
                let verified = verified(&check, verdict);
                check.continue_with(verified, output)
            }
            None => check.with_config(output),
        }?;
    }
    match state {
        ClientHandshake::NeedsInput(needs) => needs.process(input, output),
        state => Ok(state),
    }
}

/// The rustls state of one end after the handshake: the key schedule, which gives the keys of each
/// KeyUpdate, and the session store of a client.
enum Kernel {
    Client(KernelConnection<ClientSide>),
    Server(KernelConnection<ServerSide>),
}

impl Kernel {
    /// The connection after the handshake of `session`, its traffic keys, and its exporter.
    fn new(session: Session) -> Result<(Self, ExtractedSecrets, KeyingMaterialExporter), Error> {
        match session {
            Session::Client(ClientHandshake::Complete(connection)) => {
                keys(connection).map(|(secrets, kernel, exporter)| (Self::Client(kernel), secrets, exporter))
            }
            Session::Server(connection) => {
                keys(connection).map(|(secrets, kernel, exporter)| (Self::Server(kernel), secrets, exporter))
            }
            Session::Client(_) => Err(no_keys()),
        }
    }

    fn suite(&self) -> SupportedCipherSuite {
        match self {
            Self::Client(kernel) => kernel.negotiated_cipher_suite(),
            Self::Server(kernel) => kernel.negotiated_cipher_suite(),
        }
    }

    /// The keys of the next records of the peer, after its KeyUpdate.
    fn update_rx(&mut self) -> Result<Protection, Error> {
        let update = match self {
            Self::Client(kernel) => kernel.update_rx_secret(),
            Self::Server(kernel) => kernel.update_rx_secret(),
        };
        protection(update.ok().as_ref())
    }

    /// The keys of the next records of this end, after its KeyUpdate.
    fn update_tx(&mut self) -> Result<Protection, Error> {
        let update = match self {
            Self::Client(kernel) => kernel.update_tx_secret(),
            Self::Server(kernel) => kernel.update_tx_secret(),
        };
        protection(update.ok().as_ref())
    }
}

/// The traffic keys of the connection after `connection`'s handshake, its kernel state, and its
/// regular exporter. rustls gives the exporter one time, and the kernel state does not keep it, so
/// the record layer keeps it.
fn keys<S: SideData>(
    mut connection: rustls::Connection<S, Tcp>,
) -> Result<(ExtractedSecrets, KernelConnection<S>, KeyingMaterialExporter), Error> {
    let exporter = connection
        .exporter()
        .map_err(|_| Error::new(Kind::Unsupported, "rustls did not give the exporter"))?;
    let (secrets, kernel) = cfg_select! {
        // rustls has no `split` without its `std` feature. `check` refuses this target first.
        all(target_family = "wasm", target_os = "unknown") => Err(no_keys()),
        _ => connection
            .split()
            .and_then(rustls::split::SplitConnection::dangerous_into_kernel_connection)
            .map_err(|_| no_keys()),
    }?;
    Ok((secrets, kernel, exporter))
}

/// The protection of the keys of one direction and their sequence number.
fn protection(keys: Option<&(u64, ConnectionTrafficSecrets)>) -> Result<Protection, Error> {
    keys.and_then(|(seq, secrets)| Protection::new(secrets, *seq))
        .ok_or_else(no_keys)
}

fn no_keys() -> Error {
    Error::new(Kind::Unsupported, "rustls did not give the TLS traffic keys")
}

/// The handshake message types after the handshake (RFC 8446, section 4).
pub(crate) const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
/// A KeyUpdate that does not ask the peer for one (RFC 8446, section 4.6.3).
const KEY_UPDATE_NOT_REQUESTED: [u8; 5] = [KEY_UPDATE, 0, 0, 1, 0];
/// The bytes of a handshake message header: its type and its 3-byte length.
const MESSAGE_HEADER: usize = 4;
/// The alert levels (RFC 8446, section 6).
const FATAL: u8 = 2;
/// The content of the alert `close_notify`: a warning, and then its number.
const CLOSE_NOTIFY: [u8; 2] = [1, 0];
/// The bytes that a record adds to its content: its header, its content type, and its tag. The
/// record layer adds no padding.
const OVERHEAD: usize = HEADER + 1 + TAG;
/// The room of a record besides its content: a KeyUpdate can go before it.
const ROOM: usize = 2 * OVERHEAD + KEY_UPDATE_NOT_REQUESTED.len();

/// The record layer of one end after the handshake.
struct Records {
    kernel: Kernel,
    /// The regular exporter of the connection (RFC 8446, section 7.5).
    exporter: KeyingMaterialExporter,
    /// The protection of the records of the peer.
    rx: Protection,
    /// The protection of the records of this end.
    tx: Protection,
    /// The records that one key of this end seals: the last of them is a KeyUpdate.
    tx_limit: u64,
    /// The peer asked for a KeyUpdate, which this end sends before its next record.
    update: bool,
    /// A handshake message whose records have not all arrived.
    joined: Option<Bytes>,
    /// The bytes of one copy of the chain of the peer, which each session ticket copies.
    chain: u64,
    /// The store of the session tickets of a client, or `None` when they do not resume.
    tickets: Option<Arc<ClientStore>>,
}

impl Records {
    fn new(
        (kernel, exporter): (Kernel, KeyingMaterialExporter),
        secrets: &ExtractedSecrets,
        key_records_max: u64,
        (chain, tickets): (u64, Option<Arc<ClientStore>>),
    ) -> Result<Self, Error> {
        let SupportedCipherSuite::Tls13(suite) = kernel.suite() else {
            return Err(no_keys());
        };
        Ok(Self {
            rx: protection(Some(&secrets.rx))?,
            tx: protection(Some(&secrets.tx))?,
            tx_limit: key_records_max.min(suite.common.confidentiality_limit),
            update: false,
            joined: None,
            chain,
            tickets,
            kernel,
            exporter,
        })
    }

    /// Seals one record of type `content` into `out`, which has [`ROOM`] besides the content. First,
    /// it sends a KeyUpdate when the peer asked for one, or when the key reached its limit.
    fn seal<'a>(
        &mut self,
        content: Content,
        plaintext: impl Iterator<Item = &'a [u8]> + Clone,
        out: &mut WriteLoan<Backing>,
    ) -> Result<(), Error> {
        if self.update || self.tx.seq().saturating_add(1) >= self.tx_limit {
            self.update_tx(out)?;
        }
        self.tx.seal(content, plaintext, out)
    }

    /// Sends a KeyUpdate under the old key, and then seals with the new key. The KeyUpdate does
    /// not ask the peer for one: only the key of this end changes.
    fn update_tx(&mut self, out: &mut WriteLoan<Backing>) -> Result<(), Error> {
        self.tx
            .seal(Content::Handshake, iter::once(&KEY_UPDATE_NOT_REQUESTED[..]), out)?;
        self.tx = self.kernel.update_tx()?;
        self.update = false;
        Ok(())
    }

    /// Takes the handshake messages in the content of one record. A message that continues into
    /// the next record joins in a buffer of at most `limit` bytes.
    fn handshake(
        &mut self,
        mut content: &[u8],
        limit: usize,
        budget: &Budget,
        copies: &mut Copies,
    ) -> Result<(), Fault> {
        if content.is_empty() {
            return Err(Violation::new(AlertDescription::UnexpectedMessage, "a TLS handshake record is empty").into());
        }
        if let Some(mut joined) = self.joined.take() {
            let taken = join(&mut joined, content, limit)?;
            copies.handshake += taken as u64;
            content = content.get(taken..).unwrap_or_default();
            if joined.bytes.len() < message_end(&joined.bytes) {
                self.joined = Some(joined);
                return Ok(());
            }
            let (kind, body) = split_message(&joined.bytes).unwrap_or_default();
            self.message(kind, body, content.is_empty(), budget)?;
        }
        while !content.is_empty() {
            let end = message_end(content);
            let Some((whole, rest)) = content.split_at_checked(end) else {
                let mut joined = Bytes::joined(budget);
                copies.handshake += join(&mut joined, content, limit)? as u64;
                self.joined = Some(joined);
                return Ok(());
            };
            let (kind, body) = split_message(whole).unwrap_or_default();
            self.message(kind, body, rest.is_empty(), budget)?;
            content = rest;
        }
        Ok(())
    }

    /// Takes one handshake message of the peer after the handshake. `last` tells whether it ends
    /// its record, as each message before a key change must (RFC 8446, section 5.1).
    fn message(&mut self, kind: u8, body: &[u8], last: bool, budget: &Budget) -> Result<(), Fault> {
        match (kind, &mut self.kernel) {
            (NEW_SESSION_TICKET, Kernel::Client(kernel)) => {
                // rustls copies the chain into each ticket. The charge goes to the budget of the
                // store that keeps the ticket, or to the connection for this call. A ticket that
                // the budget cannot pay for does not go to rustls.
                let ticket = match &self.tickets {
                    Some(store) => store.charge(body.len(), self.chain),
                    None => memory::Ticket::new(budget, body.len(), self.chain),
                };
                if let Some(ticket) = ticket {
                    memory::ticket(ticket, || kernel.handle_new_session_ticket(body)).map_err(|_| {
                        Violation::new(
                            AlertDescription::DecodeError,
                            "rustls refused a session ticket of the server",
                        )
                    })?;
                }
            }
            (KEY_UPDATE, _) => {
                if !last {
                    return Err(Violation::new(
                        AlertDescription::UnexpectedMessage,
                        "a KeyUpdate does not end its TLS record",
                    )
                    .into());
                }
                let requested = match body {
                    [0] => false,
                    [1] => true,
                    [_] => {
                        return Err(Violation::new(
                            AlertDescription::IllegalParameter,
                            "a KeyUpdate has an unknown request",
                        )
                        .into());
                    }
                    _ => {
                        return Err(
                            Violation::new(AlertDescription::DecodeError, "a KeyUpdate has the wrong length").into(),
                        );
                    }
                };
                self.rx = self.kernel.update_rx()?;
                self.update |= requested;
            }
            _ => {
                return Err(Violation::new(
                    AlertDescription::UnexpectedMessage,
                    "the peer sent a handshake message that TLS 1.3 forbids after the handshake",
                )
                .into());
            }
        }
        Ok(())
    }
}

/// The type and the length of the next record of this end: the `plaintext` that waits, while a mark is
/// free. After all of it, the `close_notify` that the connection owes.
fn next_record(plaintext: &Outbound, sent: &mut Sent, notify: bool) -> Option<(Content, usize)> {
    match usize::try_from(plaintext.outstanding().bytes).unwrap_or(usize::MAX) {
        0 => notify.then_some((Content::Alert, CLOSE_NOTIFY.len())),
        bytes => sent.room().then_some((Content::Data, bytes.min(CONTENT_MAX))),
    }
}

/// The end of the handshake message that starts `bytes`: its header and its body. A partial
/// header needs at least its 4 bytes.
pub(crate) fn message_end(bytes: &[u8]) -> usize {
    match bytes {
        [_, high, middle, low, ..] => {
            MESSAGE_HEADER + (usize::from(*high) << 16 | usize::from(*middle) << 8 | usize::from(*low))
        }
        _ => MESSAGE_HEADER,
    }
}

/// The type and the body of one complete handshake message.
fn split_message(bytes: &[u8]) -> Option<(u8, &[u8])> {
    let (&[kind, ..], body) = bytes.split_first_chunk::<MESSAGE_HEADER>()?;
    Some((kind, body))
}

/// Adds to `joined` the first bytes of `content` that its message needs, and gives how many it
/// took. Refuses a message larger than `limit`.
fn join(joined: &mut Bytes, content: &[u8], limit: usize) -> Result<usize, Error> {
    let mut taken = 0;
    loop {
        let end = message_end(&joined.bytes);
        if end > limit {
            return Err(Error::new(
                Kind::Overload,
                "a TLS handshake message is larger than the input region",
            ));
        }
        let take = (end - joined.bytes.len()).min(content.len() - taken);
        if take == 0 {
            return Ok(taken);
        }
        joined.reserve(end - joined.bytes.len(), MESSAGE_REFUSED)?;
        joined
            .bytes
            .extend_from_slice(content.get(taken..taken + take).unwrap_or_default());
        taken += take;
    }
}

/// The phase of a connection.
#[expect(
    clippy::large_enum_variant,
    reason = "a connection holds one phase in place, and a box would add an allocation for each connection"
)]
enum Phase {
    /// rustls runs the handshake on the input region.
    Handshake(Session),
    /// The record layer of the core protects each record.
    Records(Records),
    /// rustls refused, or did not give the traffic keys, so the connection ended.
    Failed,
}

/// What the handshake negotiated. The connection keeps it after rustls gives its keys.
pub(crate) struct Facts {
    cipher_suite: CipherSuite,
    group: Group,
    classical_selection: Option<ClassicalSelection>,
    protocol: Option<ApplicationProtocol<'static>>,
    server_name: Option<DnsName<'static>>,
    handshake: Handshake,
    peer: Option<Evidence>,
    trust: Profiled,
    ech_accepted: bool,
}

/// The authentication of the peer, which the connection keeps: a copy of its end-entity
/// certificate, charged with the kernel state.
struct Evidence {
    certificate: Vec<u8>,
    authentication: Authentication,
}

impl Facts {
    /// The evidence of the facts.
    pub(crate) fn negotiated(&self) -> Negotiated<'_> {
        Negotiated {
            cipher_suite: self.cipher_suite,
            group: self.group,
            classical_selection: self.classical_selection,
            protocol: self.protocol.as_ref().map(AsRef::as_ref),
            server_name: self.server_name.as_ref().map(AsRef::as_ref),
            handshake: self.handshake,
            peer: self.peer.as_ref().map(|evidence| Peer {
                certificate: &evidence.certificate,
                authentication: evidence.authentication,
                trust: match &self.trust {
                    Profiled::Roots => Verifier::Roots,
                    Profiled::System(source) => Verifier::System(source),
                    Profiled::Host(trust) => Verifier::Host(trust.service()),
                },
            }),
            ech_accepted: self.ech_accepted,
        }
    }

    /// The facts of a completed handshake, or `None` when rustls lacks one of them. Refuses with
    /// [`Kind::Overload`] when the memory for the certificate of the peer is not available.
    pub(crate) fn of(
        common: &CommonState,
        server_name: Option<&DnsName<'static>>,
        ech_accepted: bool,
        report: &Report,
    ) -> Result<Option<Self>, Error> {
        let peer = match common.peer_identity().map(|peer| &peer.identity) {
            Some(Chain::X509(chain)) => {
                let der = chain.end_entity.as_ref();
                let authentication = peer::authentication(der).ok_or(Error::new(
                    Kind::Unsupported,
                    "the key algorithm of the peer is not one that the provider verifies",
                ))?;
                let certificate = try_copy(der).map_err(|_| {
                    Error::new(
                        Kind::Overload,
                        "the memory for the certificate of the peer is not available",
                    )
                })?;
                Some(Evidence {
                    certificate,
                    authentication,
                })
            }
            _ => None,
        };
        let (Some(suite), Some(group), Some(kind)) = (
            common.negotiated_cipher_suite(),
            common.negotiated_key_exchange_group(),
            common.handshake_kind(),
        ) else {
            return Ok(None);
        };
        let group = Group(u16::from(group.name()));
        let classical_selection = match (group, report.if_classical) {
            (Group::X25519, Some(reason)) => Some(reason),
            (Group::SECP256R1, Some(reason)) if reason != ClassicalSelection::ExplicitProfile => Some(reason),
            (Group::X25519_MLKEM768, policy) if policy != Some(ClassicalSelection::ExplicitProfile) => None,
            _ => {
                return Err(Error::new(
                    Kind::Unsupported,
                    "the negotiated group is outside the key-exchange profile",
                ));
            }
        };
        Ok(Some(Self {
            cipher_suite: CipherSuite(suite.suite()),
            group,
            classical_selection,
            protocol: common.alpn_protocol().cloned(),
            server_name: server_name.cloned(),
            handshake: match kind {
                HandshakeKind::Full => Handshake::Full,
                HandshakeKind::FullWithHelloRetryRequest => Handshake::Retried,
                HandshakeKind::Resumed => Handshake::Resumed,
                HandshakeKind::ResumedWithHelloRetryRequest => Handshake::ResumedWithRetry,
                _ => return Err(Error::new(Kind::Unsupported, "unknown TLS handshake kind")),
            },
            peer,
            trust: report.trust.clone(),
            ech_accepted,
        }))
    }
}

/// A writable input region: received ciphertext, which rustls reads during the handshake and the
/// record layer opens in place after it.
struct Region {
    backing: Backing,
    /// The bytes before `start` are done.
    start: usize,
    /// During the handshake, the end of the records that rustls can read. It reads one record at
    /// a time, so it stops at the record that completes the handshake.
    seen: usize,
}

impl Region {
    /// Allocates a region of `capacity` bytes that starts with `bytes`, charged to `budget`.
    fn new(budget: &Budget, bytes: &[u8], capacity: usize) -> Result<Self, Error> {
        // A pool of one slot charges its region before it allocates it. The parts that
        // `freeze_prefix` makes share the slot, so the charge ends after the last of them.
        let refused = |refused: PoolError| match refused {
            PoolError::Budget(_) => Error::new(Kind::Overload, "the budget refused a TLS input region"),
            PoolError::Layout => Error::new(Kind::Misuse, "the TLS input region is too large"),
            _ => Error::new(Kind::Overload, "the memory for a TLS input region is not available"),
        };
        let slot = Layout::array::<u8>(capacity).map_err(|_| refused(PoolError::Layout))?;
        let backing = Pool::new(budget, NonZeroU32::MIN, slot)
            .map_err(refused)?
            .acquire()
            .map_err(|_| refused(PoolError::Allocation))?;
        Ok(Self::filled(backing, bytes))
    }

    /// A region in `backing` that starts with `bytes`.
    fn filled(backing: Backing, bytes: &[u8]) -> Self {
        let mut region = Self {
            backing,
            start: 0,
            seen: 0,
        };
        region.append(bytes);
        region
    }

    /// The bytes after the done ones: a partial record, or records that the engine has not read.
    fn pending(&self) -> &[u8] {
        self.backing.bytes().get(self.start..).unwrap_or_default()
    }

    /// The pending bytes that no reader took. They start at a record header. During the handshake,
    /// rustls keeps the records before them until it has the rest of their message.
    fn unread(&self) -> &[u8] {
        self.backing
            .bytes()
            .get(self.start.max(self.seen)..)
            .unwrap_or_default()
    }

    /// The capacity after the received bytes.
    fn room(&self) -> usize {
        self.backing.capacity() - self.backing.initialized()
    }

    /// Adds `bytes` after the received bytes, and gives how many fit.
    fn append(&mut self, bytes: &[u8]) -> usize {
        let backing = core::mem::replace(&mut self.backing, Backing::from(Vec::new()));
        let mut loan = WriteLoan::new(backing);
        let added = loan.fill_from(bytes);
        self.backing = loan.into_inner();
        added
    }

    /// Freezes the plaintext at `range`, in the bytes before `start`, into a lease, with no copy.
    /// The region gives up the bytes before it, and the bytes after it stay writable.
    fn freeze(&mut self, range: Range<usize>) -> Lease {
        let backing = core::mem::replace(&mut self.backing, Backing::from(Vec::new()));
        let (lease, rest) = backing
            .discard_prefix(range.start)
            .and_then(|backing| backing.freeze_prefix(range.len()))
            .expect("the opened records are received bytes");
        self.backing = rest;
        self.start -= range.end;
        self.seen = self.seen.saturating_sub(range.end);
        lease
    }
}

/// The view of the input region that rustls reads: the bytes after the ones that it discarded, up
/// to the end of the records that it can see. With no region, it shows no byte.
struct View<'a> {
    region: Option<&'a mut Region>,
    notified: &'a mut bool,
    ended: bool,
}

impl TlsInputBuffer for View<'_> {
    fn slice_mut(&mut self) -> &mut [u8] {
        let Some(Region { backing, start, seen }) = self.region.as_deref_mut() else {
            return &mut [];
        };
        backing.bytes_mut().get_mut(*start..*seen).unwrap_or_default()
    }

    fn discard(&mut self, len: usize) {
        if let Some(region) = self.region.as_deref_mut() {
            region.start = region.start.saturating_add(len).min(region.seen);
        }
    }

    fn received_close_notify(&mut self) {
        *self.notified = true;
    }

    fn has_seen_eof(&self) -> bool {
        self.ended
    }
}

/// Bytes that the engine writes, its ciphertext output or a joined handshake message, with their
/// charge: their capacity, and for an output the one allocation of the lease that it becomes.
struct Bytes {
    bytes: Vec<u8>,
    charge: Credit,
    /// The allocation of the lease of the bytes, or 0 for bytes that the engine keeps.
    lease: u64,
}

/// The one allocation of the lease of each ciphertext output.
const OUTPUT_LEASE: u64 = lease_size::<Credit>(0);

/// The refusals of a charge of [`Bytes`].
const OUTPUT_REFUSED: Error = Error::new(Kind::Overload, "the budget refused the TLS output");
const MESSAGE_REFUSED: Error = Error::new(Kind::Overload, "the budget refused a TLS handshake message");

impl Bytes {
    /// A ciphertext output, which goes out as a lease.
    fn output(budget: &Budget) -> Self {
        Self {
            bytes: Vec::new(),
            charge: budget.credit(0),
            lease: OUTPUT_LEASE,
        }
    }

    /// A joined handshake message, which the engine keeps.
    fn joined(budget: &Budget) -> Self {
        Self {
            lease: 0,
            ..Self::output(budget)
        }
    }

    /// The charge of `capacity` bytes, with the allocation of their lease.
    fn target(&self, capacity: usize) -> u64 {
        if capacity == 0 { 0 } else { capacity as u64 + self.lease }
    }

    /// Makes room for `additional` bytes: it charges them, and then allocates them. Refuses with
    /// `refused`.
    fn reserve(&mut self, additional: usize, refused: Error) -> Result<(), Error> {
        let target = self.bytes.len().saturating_add(additional);
        if target > self.bytes.capacity() {
            let more = self.target(target).saturating_sub(self.charge.charged());
            self.charge.charge(more).map_err(|_| refused)?;
            if self.bytes.try_reserve_exact(additional).is_err() {
                self.charge.refund(more).map_err(|_| refused)?;
                return Err(refused);
            }
        }
        self.settle(refused)
    }

    /// The charge for a call that writes at most `flight` bytes more: a vector grows to at most twice
    /// its length. It adds to the charge of the present capacity. Bytes that go out lower it, so the
    /// units that a connection waited for still pay for its call.
    fn room(&self, flight: usize) -> u64 {
        self.target(self.bytes.len().saturating_add(flight).saturating_mul(2))
    }

    /// Makes the charge equal the charge of the capacity: it charges what the allocator or rustls
    /// added, or gives back what a growth bound did not use. Refuses with `refused`.
    fn settle(&mut self, refused: Error) -> Result<(), Error> {
        let target = self.target(self.bytes.capacity());
        let charged = self.charge.charged();
        if let Some(more) = target.checked_sub(charged).filter(|&more| more > 0) {
            self.charge.charge(more).map_err(|_| refused)?;
        } else if let Some(rest) = charged.checked_sub(target).filter(|&rest| rest > 0) {
            self.charge.refund(rest).map_err(|_| refused)?;
        }
        Ok(())
    }
}

/// A region of the host that waits until the record that continues into it is complete.
struct Next {
    backing: Backing,
    /// The bytes before `start` completed the record.
    start: usize,
}

impl Next {
    /// The bytes after the ones that completed the record.
    fn bytes(&self) -> &[u8] {
        self.backing.bytes().get(self.start..).unwrap_or_default()
    }
}

/// The place of the input region that the host holds for a receive.
struct Lent {
    address: usize,
    start: usize,
    seen: usize,
}

/// The failure of a turn, and the alert that this end sends for it, if any.
struct Fault {
    error: Error,
    alert: Option<AlertDescription>,
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self { error, alert: None }
    }
}

impl From<Violation> for Fault {
    fn from(violation: Violation) -> Self {
        Self {
            error: Error::new(Kind::Malformed, violation.reason),
            alert: Some(violation.alert),
        }
    }
}

/// An inner engine that runs over TLS records: the TLS 1.3 connection of one end.
///
/// The host gives it ciphertext and sends its ciphertext. The inner engine reads and writes
/// plaintext in its own queues, which [`parts`](Self::parts) lends to the application.
///
/// On `wasm32-unknown-unknown`, each constructor refuses with [`Kind::Unsupported`]: rustls gives
/// no traffic keys there. QUIC needs none of them.
pub struct Tls<E> {
    engine: E,
    tunnel: Option<Box<tunnel::Tunnel>>,
    /// The plaintext queues of the inner engine.
    inbound: Inbound,
    outbound: Outbound,
    phase: Phase,
    /// What the handshake negotiated, after it completed.
    facts: Option<Facts>,
    report: Report,
    /// The stream of each draw of the connection, or `None` for the system.
    stream: Option<replay::Stream>,
    /// The charge of the memory of rustls.
    held: Held,
    cost: Cost,
    own: Arc<Owns>,
    /// The store of the session tickets of a client, until the hand-off.
    tickets: Option<Arc<ClientStore>>,
    /// What the next rustls call waits for: capacity, or the verdict on the server.
    wait: Option<Blocked>,
    /// The evaluation of the host trust service, until rustls took its verdict.
    pending: Option<Pending>,
    budget: Budget,
    limits: Limits,
    /// The region that the engine reads, or `None` when no received byte is pending.
    region: Option<Region>,
    lent: Option<Lent>,
    next: Option<Next>,
    /// The plaintext of a record in the second of its two regions, which waits for a place in the
    /// inbound queue of the inner engine.
    unqueued: Option<Lease>,
    /// The facts of the last received region.
    endpoint: Option<Endpoint>,
    capacity: u64,
    /// The output of rustls, and the alert of a fault, until the output queue has a place.
    written: Bytes,
    /// The data records that the transport has not accepted.
    sent: Sent,
    copies: Copies,
    /// The peer sent `close_notify`.
    notified: bool,
    closure: Option<Closure>,
    /// The end of the connection, after this end wrote its last bytes.
    end: Option<Result<(), Error>>,
    /// This end owes a `close_notify`, which goes after the last plaintext that the inner engine
    /// queued: the inner engine ended, or this end ended its bytes.
    notify: bool,
    /// This end ended its bytes with [`finish`](Self::finish): its `close_notify` went, or goes,
    /// and the connection still reads.
    finished: bool,
}

impl<E: Engine> Tls<E> {
    /// Makes the client end of a connection to the server `name`, a DNS name or an IP address,
    /// over which `engine` runs with its plaintext queues. It writes the ClientHello at once.
    ///
    /// Refuses with [`Kind::Misuse`] when `name` is not valid or `limits` cannot work, and with
    /// [`Kind::Overload`] when `budget` cannot pay.
    pub fn client(
        config: &ClientConfig,
        name: &str,
        engine: E,
        queues: (Inbound, Outbound),
        limits: Limits,
        budget: &Budget,
    ) -> Result<Self, Error> {
        Self::offering(config, name, None, engine, queues, limits, budget)
    }

    /// Makes the client end of a connection, as [`client`](Self::client) does, that offers the
    /// ALPN names `offer` in place of those of `config`, when it is `Some`.
    pub(crate) fn offering(
        config: &ClientConfig,
        name: &str,
        offer: Option<&[&[u8]]>,
        engine: E,
        (inbound, outbound): (Inbound, Outbound),
        limits: Limits,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let name = ServerName::try_from(name)
            .map_err(|_| Error::new(Kind::Misuse, "the server name is not a DNS name or an IP address"))?;
        check(&limits)?;
        // The charges come before rustls starts, so a refusal allocates nothing. The connection
        // keeps the name, and the ClientHello carries it.
        let sent = Sent::new(NonZeroUsize::new(outbound.limit()).unwrap_or(NonZeroUsize::MIN), budget)?;
        let name_bytes = match &name {
            ServerName::DnsName(dns) => dns.as_ref().len(),
            _ => 0,
        };
        // An offer of its own adds its names, and the extension that carries them, to the
        // ClientHello and to what rustls holds.
        let offer_bytes = offer.map_or(0, |offer| {
            8 + offer.len() * size_of::<ApplicationProtocol<'_>>()
                + offer.iter().map(|name| 1 + name.len()).sum::<usize>()
        });
        let offer = offer.map(protocols).transpose()?;
        let own = config.own.get();
        let mut held = Held::new(budget, &config.cost, 2 * (name_bytes + offer_bytes) as u64, &own)?;
        let mut written = Bytes::output(budget);
        let room = written.room(own.flight() + name_bytes + offer_bytes);
        written.charge.charge(room).map_err(|_| OUTPUT_REFUSED)?;
        let name = name.to_owned();
        let stream = config.entropy.stream(CONNECTION);
        let Bytes { bytes, charge, .. } = &mut written;
        let session = memory::handshake(&mut held, charge, || {
            scoped(stream.as_ref(), || {
                let builder = config.config.connect(name);
                match offer {
                    Some(offer) => builder.with_alpn(offer),
                    None => builder,
                }
                .start_handshake(bytes)
            })
        });
        written.settle(OUTPUT_REFUSED)?;
        held.after(0, &own);
        let session = ClientHandshake::NeedsInput(session.map_err(|error| refused(&error))?);
        Ok(Self::new(
            (Session::Client(session), stream, config.report.clone()),
            (held, config.cost, Arc::clone(&config.own), config.store.clone()),
            (written, sent),
            engine,
            (inbound, outbound),
            limits,
            budget,
        ))
    }

    /// Makes the server end of a connection, over which `engine` runs with its plaintext queues.
    ///
    /// Refuses with [`Kind::Misuse`] when `limits` cannot work, and with [`Kind::Overload`] when
    /// `budget` cannot pay.
    pub fn server(
        config: &ServerConfig,
        engine: E,
        (inbound, outbound): (Inbound, Outbound),
        limits: Limits,
        budget: &Budget,
    ) -> Result<Self, Error> {
        check(&limits)?;
        let sent = Sent::new(NonZeroUsize::new(outbound.limit()).unwrap_or(NonZeroUsize::MIN), budget)?;
        let own = config.own.get();
        let mut held = Held::new(budget, &config.cost, 0, &own)?;
        let stream = config.entropy.stream(CONNECTION);
        let mut written = Bytes::output(budget);
        let session = memory::handshake(&mut held, &mut written.charge, || {
            scoped(stream.as_ref(), || {
                rustls::Connection::<ServerSide, Tcp>::new(Arc::clone(&config.config))
            })
        });
        held.after(0, &own);
        let session = session.map_err(|error| refused(&error))?;
        Ok(Self::new(
            (Session::Server(session), stream, config.report.clone()),
            (held, config.cost, Arc::clone(&config.own), None),
            (written, sent),
            engine,
            (inbound, outbound),
            limits,
            budget,
        ))
    }

    fn new(
        (session, stream, report): (Session, Option<replay::Stream>, Report),
        (held, cost, own, tickets): (Held, Cost, Arc<Owns>, Option<Arc<ClientStore>>),
        (written, sent): (Bytes, Sent),
        engine: E,
        (inbound, outbound): (Inbound, Outbound),
        limits: Limits,
        budget: &Budget,
    ) -> Self {
        Self {
            engine,
            inbound,
            outbound,
            phase: Phase::Handshake(session),
            tunnel: None,
            facts: None,
            report,
            stream,
            held,
            cost,
            own,
            tickets,
            wait: None,
            pending: None,
            budget: budget.clone(),
            limits,
            region: None,
            lent: None,
            next: None,
            unqueued: None,
            endpoint: None,
            capacity: 0,
            written,
            sent,
            copies: Copies::default(),
            notified: false,
            closure: None,
            end: None,
            notify: false,
            finished: false,
        }
    }

    /// The inner engine and its plaintext output queue, for the calls of the application, such as
    /// a response.
    pub fn parts(&mut self) -> (&mut E, &mut Outbound) {
        (&mut self.engine, &mut self.outbound)
    }

    /// The inner engine, for a look at its state.
    pub(crate) const fn engine(&self) -> &E {
        &self.engine
    }

    /// A receive can put bytes directly in the TLS region, outside the host queue.
    pub(crate) fn has_input(&self) -> bool {
        self.region.is_some() || self.next.is_some() || self.unqueued.is_some() || self.inbound.front().is_some()
    }

    /// Whether the handshake waits for the check of the server, which needs no more input.
    fn checks(&self) -> bool {
        matches!(&self.phase, Phase::Handshake(session) if session.check().is_some())
    }

    /// The connection with `engine` in place of its inner engine, with each other part.
    pub(crate) fn with_engine<F>(self, engine: F) -> Tls<F> {
        Tls { engine, ..self }
    }

    /// What the handshake negotiated, or `None` before it completed.
    pub fn negotiated(&self) -> Option<Negotiated<'_>> {
        self.facts.as_ref().map(Facts::negotiated)
    }

    /// The bytes that the connection copied, by cause.
    pub fn copies(&self) -> Copies {
        self.copies
    }

    /// How the input ended, or `None` before its end.
    pub fn closure(&self) -> Option<Closure> {
        self.closure
    }

    /// Ends the bytes of this end, and keeps its reads (RFC 8446, section 6.1): `close_notify`
    /// goes after the last plaintext that the inner engine queued, and the inner engine queues no
    /// more. The connection still opens the records of the peer, to its end.
    pub(crate) fn finish(&mut self) {
        if !self.finished && self.end.is_none() {
            (self.finished, self.notify) = (true, true);
        }
    }

    /// Whether this end ended its bytes with [`finish`](Self::finish).
    pub(crate) const fn finished(&self) -> bool {
        self.finished
    }

    /// The plaintext whose records the transport accepted, when it accepted `accepted` bytes of
    /// the ciphertext of this connection: each byte, and the body bytes of them. A record counts
    /// when each of its bytes went.
    pub(crate) fn sent(&self, accepted: u64) -> Accepted {
        let outer = self.tunnel.as_ref().and_then(|tunnel| tunnel.outer.as_ref());
        self.sent
            .sent(outer.map_or(accepted, |tls| tls.sent.sent(accepted).bytes))
    }

    /// One turn, up to the progress of the inner engine.
    fn turn<T>(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
        drive: impl FnOnce(&mut E, &mut Inbound, &mut Outbound) -> (Option<T>, Turn),
    ) -> Result<(Option<T>, Turn), Fault> {
        let mut work = Work::default();
        self.wait = None;
        self.take_queued(inbound)?;
        let stopped = loop {
            if !self.has_input() && !self.checks() {
                break false;
            }
            let limited = self.handshake(inbound.ended() && inbound.front().is_none(), &mut work, now)?;
            self.complete_from_next()?;
            let stopped = self.open(&mut work)? || limited;
            // A region with no pending byte is done: an idle connection keeps no input region.
            if self.region.as_ref().is_some_and(|region| region.pending().is_empty()) {
                self.region = None;
            }
            // A region of the host continues the input once the record before it is complete.
            if self.region.is_some() || work.reached(&self.limits.turn) {
                break stopped;
            }
            let Some(next) = self.next.take() else { break stopped };
            self.region = Some(Region {
                backing: next.backing,
                start: next.start,
                seen: next.start,
            });
        };
        let handshaking = matches!(self.phase, Phase::Handshake(_));
        if self.notified && !self.inbound.ended() {
            self.closure = Some(Closure::Notified);
            self.inbound.end();
        }
        // The input ends after the work on the bytes before its end. Plaintext that waits for a
        // place stops the open, so it is a part of that work.
        let input_ended =
            inbound.ended() && inbound.front().is_none() && self.next.is_none() && !stopped && self.wait.is_none();
        // After a reset, the rest of a record never comes, and its first bytes had no
        // authentication: the reset drops them, and ends the input as a reset.
        if input_ended && inbound.is_reset() {
            self.region = None;
        }
        let partial = self.region.is_some() || self.unqueued.is_some();
        if input_ended && partial {
            return Err(Error::new(Kind::Partial, "the transport ended inside a TLS record").into());
        }
        if input_ended && !self.inbound.ended() {
            if handshaking {
                let error = if inbound.is_reset() {
                    crate::drive::HANDSHAKE_RESET
                } else {
                    Error::new(Kind::Partial, "the transport ended before the TLS handshake completed")
                };
                return Err(error.into());
            }
            if inbound.is_reset() {
                self.closure = Some(Closure::Reset);
                self.inbound.reset();
            } else {
                self.closure = Some(Closure::Unnotified);
                self.inbound.truncate();
            }
        }
        let (event, inner) = if handshaking {
            (None, None)
        } else {
            let (event, turn) = drive(&mut self.engine, &mut self.inbound, &mut self.outbound);
            (event, Some(turn))
        };
        // The plaintext of the engine waits for the transport: `Io::output` seals it.
        if let Some(Turn {
            progress: Progress::Terminal(end),
            ..
        }) = inner
        {
            // `close_notify` goes after the last plaintext of the engine, one time: an end that
            // ended its bytes before sends no second one.
            self.notify |= !self.finished;
            self.end = Some(end);
        }
        self.flush(outbound);
        let deadline = match inner {
            Some(turn) => turn.deadline,
            None => self.pending.as_ref().and_then(|pending| pending.deadline),
        };
        // The next turn opens the records that waited for a place, or reads the queued bytes that
        // the full input region had no room for.
        let more = if stopped {
            self.inbound.room()
        } else {
            inbound.front().is_some() && self.lent.is_none()
        };
        let progress = if let Some(end) = self.end {
            self.ending(inbound, end)
        } else if let Some(blocked) = self.wait {
            Progress::Blocked(blocked)
        } else if more || work.reached(&self.limits.turn) {
            Progress::Pending
        } else if !self.written.bytes.is_empty() {
            Progress::Blocked(Blocked::Output)
        } else {
            match inner.map(|turn| turn.progress) {
                // The handshake waits for the peer.
                None => Progress::Blocked(Blocked::Input),
                Some(progress) => progress,
            }
        };
        Ok((event, Turn { progress, deadline }))
    }

    /// The progress of an engine that ended: it waits until its last bytes are in the queue. After
    /// a reset of the transport, no byte can go, so it waits for none. Only the plaintext that is
    /// left, with its `close_notify`, can still wait for capacity.
    fn ending(&mut self, inbound: &Inbound, end: Result<(), Error>) -> Progress {
        if (inbound.is_reset() || !self.notify)
            && let Some(wait) = &mut self.held.wait
        {
            wait.stop();
        }
        if inbound.is_reset() || self.queued() {
            Progress::Terminal(end)
        } else {
            Progress::Blocked(Blocked::Output)
        }
    }

    /// Whether the last bytes of an engine that ended are in the queue.
    fn queued(&self) -> bool {
        self.written.bytes.is_empty() && !self.notify
    }

    /// The error of `fault`. When the fault names an alert and the record layer has its keys,
    /// this end seals the alert first, so that it goes out before the end. During the handshake,
    /// the alert went before the refusal.
    fn fail(&mut self, fault: Fault) -> Error {
        // The connection ends with the error also when its alert cannot go.
        if let (Some(alert), Phase::Records(records)) = (fault.alert, &mut self.phase)
            && self.written.reserve(ROOM + 2, OUTPUT_REFUSED).is_ok()
        {
            let mut loan = WriteLoan::new(Backing::from(core::mem::take(&mut self.written.bytes)));
            if records
                .seal(Content::Alert, iter::once(&[FATAL, alert.0][..]), &mut loan)
                .is_ok()
            {
                self.written.bytes = Vec::try_from(loan.into_inner()).unwrap_or_default();
            }
        }
        fault.error
    }

    /// Copies the bytes of read-only received regions into the input region.
    fn take_queued(&mut self, inbound: &mut Inbound) -> Result<(), Error> {
        while let Some(front) = inbound.front() {
            if self.lent.is_some() || self.next.is_some() {
                break;
            }
            let region = match &mut self.region {
                Some(region) if region.room() > 0 => region,
                // The complete records of a full region open first, and then only the rest of a
                // partial record moves.
                Some(region) if region.unread().len() >= record_end(region.unread(), &[]) => break,
                Some(_) => {
                    self.relocate(None)?;
                    let Some(region) = &mut self.region else { break };
                    region
                }
                None => self
                    .region
                    .insert(Region::new(&self.budget, &[], self.limits.input_bytes)?),
            };
            let added = region.append(front.region.bytes());
            self.copies.received += added as u64;
            self.endpoint = Some(front.endpoint);
            self.capacity = front.capacity;
            inbound.consume(added)?;
            if added == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Moves the pending bytes of a full input region to a new one, which has room for the rest of
    /// their record: `slot`, a slot of the host that holds a record, or else a region of the
    /// connection. Refuses when no region of the limit can hold them.
    fn relocate(&mut self, slot: Option<Backing>) -> Result<(), Error> {
        // A refusal keeps the region, so no received byte is lost.
        let Some(region) = &self.region else {
            return Ok(());
        };
        let pending = region.pending();
        if pending.len() >= self.limits.input_bytes {
            return Err(Error::new(
                Kind::Overload,
                "a TLS message is larger than the input region",
            ));
        }
        let mut moved = match slot {
            Some(slot) => Region::filled(slot, pending),
            None => Region::new(&self.budget, pending, self.limits.input_bytes)?,
        };
        moved.seen = region.seen.saturating_sub(region.start);
        self.copies.partial += pending.len() as u64;
        self.region = Some(moved);
        Ok(())
    }

    /// Copies from the waiting region of the host the bytes that complete the next record. After
    /// the handshake, a record that ends in that region opens across both, with no copy.
    fn complete_from_next(&mut self) -> Result<(), Error> {
        let records = matches!(self.phase, Phase::Records(_));
        loop {
            let (Some(region), Some(next)) = (&self.region, &self.next) else {
                return Ok(());
            };
            let (unread, rest) = (region.unread(), next.bytes());
            let end = record_end(unread, rest);
            if records && unread.len() + rest.len() >= end {
                return Ok(());
            }
            let need = end.saturating_sub(unread.len());
            let take = need.min(rest.len());
            if take == 0 {
                return Ok(());
            }
            if region.room() < take {
                self.relocate(None)?;
            }
            let (Some(region), Some(next)) = (&mut self.region, &mut self.next) else {
                return Ok(());
            };
            let added = region.append(next.bytes().get(..take).unwrap_or_default());
            self.copies.partial += added as u64;
            next.start += added;
            if next.start == next.backing.initialized() {
                self.next = None;
            }
            if added < need {
                return Ok(());
            }
        }
    }

    /// Runs the handshake on the complete records of the input region, one record at a time. A
    /// client checks the identity of its server between two records. Gives whether a limit of the
    /// turn left work.
    ///
    /// When the handshake completes, it gives the traffic keys to the record layer. rustls then
    /// holds no part of a message, because the record that completes the handshake ends at a key
    /// change (RFC 8446, section 5.1).
    fn handshake(&mut self, ended: bool, work: &mut Work, now: Option<Instant>) -> Result<bool, Error> {
        loop {
            let Phase::Handshake(session) = &self.phase else {
                return Ok(false);
            };
            // The check reads no new record: the ones that rustls keeps can hold the next message.
            let (verdict, next) = if let Some(state) = session.check() {
                match self.report.verdict(state, &mut self.pending, &self.budget, now) {
                    Poll::Ready(verdict) => (verdict, 0),
                    Poll::Pending => {
                        self.wait = Some(Blocked::Verdict);
                        return Ok(false);
                    }
                }
            } else {
                self.complete_from_next()?;
                let Some(region) = &self.region else {
                    return Ok(false);
                };
                let unread = region.unread();
                let next = match unread {
                    // rustls refuses a header that is longer than a record, with its alert.
                    [_, _, _, high, low, ..] if usize::from(u16::from_be_bytes([*high, *low])) > PROTECTED_MAX => {
                        HEADER
                    }
                    _ => record_end(unread, &[]),
                };
                if next > unread.len() {
                    return Ok(false);
                }
                (None, next)
            };
            if work.reached(&self.limits.turn) {
                return Ok(true);
            }
            // rustls can read each byte that it did not discard, up to the end of this record. A
            // call that the budget cannot pay for waits.
            let visible = self.region.as_ref().map_or(0, |region| region.seen - region.start) + next;
            let own = self.own.get();
            let room = self.written.room(own.flight());
            let written = &mut self.written.charge;
            self.wait = self.held.admit(own.work(self.cost.read, visible), written, room)?;
            if self.wait.is_some() {
                return Ok(false);
            }
            if let Some(region) = &mut self.region {
                region.seen += next;
            }
            work.add(next, 1);
            let Phase::Handshake(session) = core::mem::replace(&mut self.phase, Phase::Failed) else {
                return Ok(false);
            };
            let mut view = View {
                region: self.region.as_mut(),
                notified: &mut self.notified,
                ended,
            };
            let stream = self.stream.as_ref();
            let Bytes { bytes, charge, .. } = &mut self.written;
            let read = memory::handshake(&mut self.held, charge, || {
                scoped(stream, || session.read(&mut view, bytes, verdict))
            });
            if matches!(read, Err(NO_IDENTITY)) {
                bytes.extend_from_slice(&UNRECOGNIZED_NAME);
            }
            self.pending = None;
            self.written.settle(OUTPUT_REFUSED)?;
            self.held.after(visible, &own);
            let session = read.map_err(|error| self.report.refused(&error, &self.budget))?;
            let Some(connection) = session.completed() else {
                self.phase = Phase::Handshake(session);
                continue;
            };
            let peer = memory::chain_bytes(connection.peer_identity().map(|peer| &peer.identity));
            let evidence = memory::evidence_bytes(connection, session.server_name());
            self.held.finished(peer, evidence, &own);
            let facts = Facts::of(connection, session.server_name(), session.ech_accepted(), &self.report)?;
            return self.hand_off(session, facts, (peer, evidence)).map(|()| false);
        }
    }

    /// Gives the traffic keys of the completed handshake to the record layer, at the sequence
    /// numbers of rustls. A client keeps one copy of the `peer` bytes of the chain of the server
    /// for its tickets, and each end keeps the `evidence` bytes of the handshake.
    fn hand_off(&mut self, session: Session, facts: Option<Facts>, (peer, evidence): (u64, u64)) -> Result<(), Error> {
        if self.region.as_ref().is_some_and(|region| region.start < region.seen) {
            return Err(Error::new(
                Kind::Unsupported,
                "rustls kept a part of the handshake when it completed",
            ));
        }
        self.facts = facts;
        let (kernel, secrets, exporter) = Kernel::new(session)?;
        let kept = match kernel {
            Kernel::Client(_) => peer,
            Kernel::Server(_) => 0,
        };
        self.held.hand_off(self.cost.kernel, kept + evidence);
        self.phase = Phase::Records(Records::new(
            (kernel, exporter),
            &secrets,
            self.limits.key_records_max,
            (peer, self.tickets.take()),
        )?);
        Ok(())
    }

    /// Opens the complete records of the input region in place, until a limit of the turn stops
    /// it or the inbound queue of the inner engine has no place. Gives whether such a stop left
    /// records to open. The plaintext of each record reaches the inner engine at once, as a frozen
    /// part of the region. A record that ends in the waiting region of the host opens across both
    /// regions, and the input continues in the second one.
    fn open(&mut self, work: &mut Work) -> Result<bool, Fault> {
        let (Phase::Records(records), Some(endpoint)) = (&mut self.phase, self.endpoint) else {
            return Ok(false);
        };
        loop {
            // The plaintext of a record in its second region goes before each later record.
            if let Some(plaintext) = self.unqueued.take() {
                if !self.inbound.room() {
                    self.unqueued = Some(plaintext);
                    return Ok(true);
                }
                push(&mut self.inbound, plaintext, endpoint, self.capacity);
            }
            let Some(region) = &mut self.region else {
                return Ok(false);
            };
            if self.notified {
                // The peer closed: each later byte is ignored (RFC 8446, section 6.1).
                region.start = region.backing.initialized();
                return Ok(false);
            }
            let pending = region.pending();
            let rest = self.next.as_ref().map_or(&[][..], Next::bytes);
            let Some(len) = record::length(pending, rest)? else {
                return Ok(false);
            };
            if pending.len() + rest.len() < len {
                return Ok(false);
            }
            if !self.inbound.room() || work.reached(&self.limits.turn) {
                return Ok(true);
            }
            // The first `seam` bytes of the record are in this region, and the rest in the next.
            let (start, seam) = (region.start, pending.len().min(len));
            let first = &mut region.backing.bytes_mut()[start..start + seam];
            let second = match &mut self.next {
                Some(next) if seam < len => &mut next.backing.bytes_mut()[next.start..next.start + len - seam],
                _ => &mut [],
            };
            let opened = records.rx.open(first, second)?;
            region.start = start + seam;
            work.add(len, 1);
            if opened.content != Content::Handshake && records.joined.is_some() {
                return Err(Violation::new(
                    AlertDescription::UnexpectedMessage,
                    "a TLS record came between the parts of a handshake message",
                )
                .into());
            }
            let [content_first, content_second] = record::split(opened.range, seam);
            let in_first = start + content_first.start..start + content_first.end;
            let mut in_second = 0..0;
            // A record that ends in the next region moves the input there. The region before it
            // is done.
            let mut done = self.next.take_if(|_| seam < len).map(|next| {
                let end = next.start + len - seam;
                in_second = next.start + content_second.start..next.start + content_second.end;
                core::mem::replace(
                    region,
                    Region {
                        backing: next.backing,
                        start: end,
                        seen: end,
                    },
                )
            });
            match opened.content {
                Content::Data => {
                    let before = done.as_mut().unwrap_or(&mut *region);
                    if !in_first.is_empty() {
                        push(&mut self.inbound, before.freeze(in_first), endpoint, self.capacity);
                    }
                    if !in_second.is_empty() {
                        let plaintext = region.freeze(in_second);
                        if self.inbound.room() {
                            push(&mut self.inbound, plaintext, endpoint, self.capacity);
                        } else {
                            self.unqueued = Some(plaintext);
                        }
                    }
                }
                Content::Handshake => {
                    let limit = self.limits.input_bytes;
                    match parts(done.as_ref(), region, [in_first, in_second]) {
                        [content, []] | [[], content] => {
                            records.handshake(content, limit, &self.budget, &mut self.copies)?;
                        }
                        // The two parts join in a buffer of their own, as a message in two records
                        // does.
                        [head, tail] => {
                            let mut joined = Bytes::joined(&self.budget);
                            joined.reserve(head.len() + tail.len(), MESSAGE_REFUSED)?;
                            joined.bytes.extend_from_slice(head);
                            joined.bytes.extend_from_slice(tail);
                            self.copies.handshake += joined.bytes.len() as u64;
                            records.handshake(&joined.bytes, limit, &self.budget, &mut self.copies)?;
                        }
                    }
                }
                Content::Alert => {
                    let [head, tail] = parts(done.as_ref(), region, [in_first, in_second]);
                    let mut content = head.iter().chain(tail);
                    match (content.next(), content.next(), content.next()) {
                        (Some(_), Some(&description), None) => match AlertDescription(description) {
                            AlertDescription::CloseNotify => self.notified = true,
                            // A close_notify follows (RFC 8446, section 6.1).
                            AlertDescription::UserCanceled => {}
                            alert => return Err(refused(&rustls::Error::AlertReceived(alert)).into()),
                        },
                        (None, ..) => {
                            return Err(Violation::new(
                                AlertDescription::UnexpectedMessage,
                                "a TLS alert record is empty",
                            )
                            .into());
                        }
                        _ => {
                            return Err(Violation::new(
                                AlertDescription::DecodeError,
                                "a TLS alert record does not hold exactly one alert",
                            )
                            .into());
                        }
                    }
                }
            }
        }
    }

    /// Seals the next records of this end into one region, and queues it: the plaintext that waits,
    /// while a mark is free, and then the `close_notify` that the connection owes. The queue has a
    /// place.
    ///
    /// The region is a free slot of `pool` that holds the next record. With no such slot, it is a
    /// region of the connection for all that waits, or on a short budget for one record. When the
    /// budget cannot pay for that one, the connection waits for it.
    fn seal_region(&mut self, outbound: &mut Outbound, pool: &mut Pool) -> Result<(), Error> {
        let (Phase::Records(records), Some(wait)) = (&mut self.phase, &mut self.held.wait) else {
            return Ok(());
        };
        let next = next_record(&self.outbound, &mut self.sent, self.notify).map(|(_, len)| len);
        // A KeyUpdate that the peer asked for goes out also when no record waits.
        let Some(content) = next.or_else(|| records.update.then_some(0)) else {
            return Ok(());
        };
        let one = ROOM + content;
        let bytes = usize::try_from(self.outbound.outstanding().bytes)
            .unwrap_or(usize::MAX)
            .min(self.sent.free().saturating_mul(CONTENT_MAX));
        let headers = bytes.div_ceil(CONTENT_MAX) * OVERHEAD;
        let all = bytes.saturating_add(ROOM + CLOSE_NOTIFY.len() + headers);
        let own = |(bytes, charge)| (Backing::from(bytes), Some(charge));
        let (region, charge) = if let Some(slot) = pool.acquire().ok().filter(|slot| slot.capacity() >= one) {
            (slot, None)
        } else if let Some(all) = message::region(all, &self.budget) {
            own(all)
        } else if let Some(one) = wait.buffer(one, lease_size::<Permit>(one))? {
            own(one)
        } else {
            return Ok(());
        };
        wait.stop();
        let mut loan = WriteLoan::new(region);
        while let Some((content, len)) = next_record(&self.outbound, &mut self.sent, self.notify)
            && loan.capacity() - loan.filled().len() >= ROOM + len
        {
            if content == Content::Alert {
                records.seal(content, iter::once(&CLOSE_NOTIFY[..]), &mut loan)?;
                self.notify = false;
                break;
            }
            records.seal(content, self.outbound.first(len), &mut loan)?;
            self.outbound.consume(len as u64);
            let end = outbound.pushed().strict_add(loan.filled().len() as u64);
            self.sent.push(end, self.outbound.accepted());
            self.copies.encrypted += len as u64;
        }
        if records.update {
            records.update_tx(&mut loan)?;
        }
        let region = loan.into_inner();
        let sealed = match charge {
            None => Some(Lease::from(region)),
            Some(charge) => Vec::try_from(region).ok().and_then(|bytes| charged(bytes, charge)),
        };
        let pushed = outbound.push(sealed.ok_or(LEASE_REFUSED)?);
        assert!(pushed.is_ok(), "a queue with a free place takes each region");
        Ok(())
    }

    /// Gives the output of rustls, or the alert of a fault, to the output queue, when it has a
    /// place. When the allocator refuses the lease of the bytes, they are gone, so the connection
    /// ends, with no `close_notify` after them.
    fn flush(&mut self, outbound: &mut Outbound) {
        if self.written.bytes.is_empty() || !outbound.room(1) {
            return;
        }
        let written = core::mem::replace(&mut self.written, Bytes::output(&self.budget));
        let Some(lease) = charged(written.bytes, written.charge) else {
            self.notify = false;
            self.end = Some(Err(LEASE_REFUSED));
            return;
        };
        let pushed = outbound.push(lease);
        assert!(pushed.is_ok(), "a queue with a free place takes each region");
    }
}

/// A free slot of the receive pool of the host that holds a whole record, or `None` when its slots
/// are smaller: such a slot goes back at once.
fn record_slot(pool: &mut Pool) -> Result<Option<Backing>, PoolEmpty> {
    pool.acquire()
        .map(|slot| (slot.capacity() >= RECORD_BYTES_MAX).then_some(slot))
}

/// Refuses a target whose rustls gives no traffic keys, and `limits` that cannot work.
fn check(limits: &Limits) -> Result<(), Error> {
    if cfg!(all(target_family = "wasm", target_os = "unknown")) {
        return Err(Error::new(
            Kind::Unsupported,
            "wasm32-unknown-unknown has no TLS over TCP: use QUIC",
        ));
    }
    if limits.input_bytes < RECORD_BYTES_MAX {
        return Err(Error::new(
            Kind::Misuse,
            "the TLS input region is smaller than a record",
        ));
    }
    if limits.key_records_max < 2 {
        return Err(Error::new(
            Kind::Misuse,
            "a TLS key seals fewer than 2 records, and its KeyUpdate is one of them",
        ));
    }
    Ok(())
}

/// Queues plaintext for the inner engine. The caller checked that the queue has a place.
fn push(inbound: &mut Inbound, region: Lease, endpoint: Endpoint, capacity: u64) {
    let pushed = inbound.push(Received {
        region,
        endpoint,
        capacity,
    });
    assert!(
        pushed.is_ok(),
        "the record layer opens a record only when the queue has a place"
    );
}

/// The bytes `in_first` of the region where a record starts, which is `done` when the record ends
/// in `region`, and the bytes `in_second` of `region`.
fn parts<'a>(done: Option<&'a Region>, region: &'a Region, [in_first, in_second]: [Range<usize>; 2]) -> [&'a [u8]; 2] {
    [
        done.unwrap_or(region).backing.bytes().get(in_first).unwrap_or_default(),
        region.backing.bytes().get(in_second).unwrap_or_default(),
    ]
}

/// The end of the record that starts at `first` and continues in `second`: its header and its
/// payload. A partial header needs at least its 5 bytes.
fn record_end(first: &[u8], second: &[u8]) -> usize {
    let mut length = first.iter().chain(second).skip(3);
    match (length.next(), length.next()) {
        (Some(&high), Some(&low)) => HEADER + usize::from(u16::from_be_bytes([high, low])),
        _ => HEADER,
    }
}

impl<E: Engine> Tls<E> {
    fn run_engine(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<E::Event>, Turn) {
        self.run(inbound, outbound, now, |engine, input, output| {
            let (event, mut turn) = engine.drive(input, output, now);
            // Sealing can acknowledge the application's last output. An inner TLS layer can
            // still need Io::output for close_notify even when its output queue is empty.
            if turn.progress == Progress::Blocked(Blocked::Output) && output.outstanding().is_empty() {
                turn.progress = Progress::Pending;
            }
            (event, turn)
        })
    }

    /// Run the protocol inside one TLS layer. A TLS proxy runs CONNECT and then origin TLS here.
    fn run<T>(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
        drive: impl FnOnce(&mut E, &mut Inbound, &mut Outbound) -> (Option<T>, Turn),
    ) -> (Option<T>, Turn) {
        let end = match self.end {
            Some(end) => end,
            None => match self.turn(inbound, outbound, now, drive) {
                Ok(result) => return result,
                Err(fault) => {
                    let error = self.fail(fault);
                    // The alert goes out before the end, and no `close_notify` follows it.
                    self.notify = false;
                    self.end = Some(Err(error));
                    Err(error)
                }
            },
        };
        self.flush(outbound);
        let end = self.end.unwrap_or(end);
        (
            None,
            Turn {
                progress: self.ending(inbound, end),
                deadline: None,
            },
        )
    }

    /// Seals at most one region, when the queue has a place. The transport accepted `accepted`
    /// bytes: for nested TLS, only bytes in complete outer records count.
    fn seal_records(&mut self, outbound: &mut Outbound, pool: &mut Pool, accepted: u64) -> Option<Progress> {
        self.sent.settle(accepted);
        self.flush(outbound);
        let encrypted = self.copies.encrypted;
        // After a fault, only its alert goes.
        if (self.end.is_none() || self.notify)
            && outbound.room(1)
            && let Err(error) = self.seal_region(outbound, pool)
        {
            self.notify = false;
            self.end = Some(Err(error));
        }
        match self.end {
            Some(end) => self.queued().then_some(Progress::Terminal(end)),
            None => (self.copies.encrypted > encrypted).then_some(Progress::Pending),
        }
    }
}

impl<E: Engine> Engine for Tls<E> {
    type Event = E::Event;

    fn drive(
        &mut self,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<E::Event>, Turn) {
        let Some(mut tunnel) = self.tunnel.take() else {
            return self.run_engine(inbound, outbound, now);
        };
        let result = tunnel.drive(self, inbound, outbound, now);
        if tunnel.outer.is_some() || tunnel.connect.is_some() {
            self.tunnel = Some(tunnel);
        }
        result
    }

    fn timed(&self) -> bool {
        self.engine.timed() || self.report.timed()
    }

    /// The outer TLS of a tunnel waits first, because the handshake with the origin runs in it.
    fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()> {
        let outer = self.tunnel.as_ref().and_then(|tunnel| tunnel.outer.as_ref());
        match (&self.pending, outer) {
            (Some(pending), _) => pending.poll(cx),
            (None, Some(outer)) => outer.poll_verdict(cx),
            (None, None) => Poll::Ready(()),
        }
    }

    /// The proxy goes first, and then the TLS of this end, and then the engine: output that goes
    /// gives units back.
    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        CapacityWait::first([
            self.tunnel.as_deref_mut().and_then(tunnel::Tunnel::capacity_wait),
            self.held.wait.as_mut().and_then(CapacityWait::waiting),
            self.engine.capacity_wait(),
        ])
    }

    fn region(&mut self, pool: &mut Pool) -> Result<Option<Backing>, Error> {
        if let Some(tunnel) = &mut self.tunnel {
            return match &mut tunnel.outer {
                Some(outer) => outer.region(pool),
                None => Ok(None),
            };
        }
        if self.lent.is_some() {
            return Err(Error::new(Kind::Misuse, "the lent TLS input region has not come back"));
        }
        // The input continues after the waiting region of the host, not in the tail of the
        // region before it: the next bytes go into a region of the host.
        if self.next.is_some() {
            return Ok(None);
        }
        if let Some(region) = &self.region {
            let unread = region.unread();
            let end = record_end(unread, &[]);
            if region.room() < end.saturating_sub(unread.len()).max(1) {
                // A complete record that waits for a place in the inbound queue opens first, as
                // in `take_queued`: the bytes after it go into a region of the host. Only the rest
                // of a partial record moves. After the handshake, a record that its header bounds
                // to a slot moves into a free slot. A connection that holds a slot never waits for
                // another one: with no free slot, the rest moves into a region of its own.
                if unread.len() >= end {
                    return Ok(None);
                }
                let slot = matches!(self.phase, Phase::Records(_)) && end <= RECORD_BYTES_MAX;
                self.relocate(slot.then(|| record_slot(pool).ok().flatten()).flatten())?;
            }
        }
        let region = match self.region.take() {
            Some(region) => region,
            None => match record_slot(pool) {
                Ok(Some(slot)) => Region::filled(slot, &[]),
                Ok(None) => Region::new(&self.budget, &[], self.limits.input_bytes)?,
                // The connection holds no received byte, so it waits for a slot to return.
                Err(PoolEmpty) => return Ok(None),
            },
        };
        self.lent = Some(Lent {
            address: region.backing.as_ptr().addr(),
            start: region.start,
            seen: region.seen,
        });
        Ok(Some(region.backing))
    }

    /// The plaintext that waits for its seal, while it can still go, and the output of rustls that
    /// waits for a place in the queue.
    fn unqueued_bytes(&self) -> u64 {
        let outer = self
            .tunnel
            .as_ref()
            .and_then(|t| t.outer.as_ref())
            .map_or(0, |tls| tls.unqueued_bytes());
        if self.tunnel.as_ref().is_some_and(|t| t.connect.is_some()) {
            return outer;
        }
        let plaintext = if self.end.is_none() || self.notify {
            self.outbound.outstanding().bytes
        } else {
            0
        };
        outer.strict_add(plaintext).strict_add(self.written.bytes.len() as u64)
    }

    fn seal(&mut self, outbound: &mut Outbound, pool: &mut Pool) -> Option<Progress> {
        let accepted = outbound.accepted().bytes;
        let Some(mut tunnel) = self.tunnel.take() else {
            return self.seal_records(outbound, pool, accepted);
        };
        let progress = tunnel.seal(self, outbound, pool, accepted);
        self.tunnel = Some(tunnel);
        progress
    }

    fn received(
        &mut self,
        inbound: &mut Inbound,
        region: Backing,
        endpoint: Endpoint,
        capacity: u64,
    ) -> Result<(), Backing> {
        if let Some(tunnel) = &mut self.tunnel {
            if let Some(outer) = &mut tunnel.outer {
                return outer.received(inbound, region, endpoint, capacity);
            }
            if tunnel.connect.is_some() {
                return crate::host::queue(inbound, region, endpoint, capacity);
            }
        }
        match self.lent.take() {
            Some(lent) if lent.address == region.as_ptr().addr() => {
                let region = Region {
                    backing: region,
                    start: lent.start,
                    seen: lent.seen,
                };
                // A region with no pending byte goes back to its pool at once: a receive that gave
                // no byte leaves no region with an idle connection.
                self.region = (!region.pending().is_empty()).then_some(region);
            }
            Some(lent) => {
                self.lent = Some(lent);
                return Err(region);
            }
            None if self.next.is_some() => return Err(region),
            None if self.region.as_ref().is_some_and(|region| !region.pending().is_empty()) => {
                self.next = Some(Next {
                    backing: region,
                    start: 0,
                });
            }
            None => {
                self.region = Some(Region {
                    backing: region,
                    start: 0,
                    seen: 0,
                });
            }
        }
        self.endpoint = Some(endpoint);
        self.capacity = capacity;
        Ok(())
    }
}

impl<E: fmt::Debug> fmt::Debug for Tls<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls")
            .field("engine", &self.engine)
            .field("handshaking", &matches!(self.phase, Phase::Handshake(_)))
            .field("copies", &self.copies)
            .field("closure", &self.closure)
            .finish_non_exhaustive()
    }
}

/// The error that ends a connection, from the error of rustls. It keeps no text of the peer.
pub(crate) fn refused(error: &rustls::Error) -> Error {
    match error {
        // An evaluation of the host trust service that gave no decision on the chain.
        rustls::Error::InvalidCertificate(CertificateError::Other(other))
            if let Some(error) = other.source().and_then(<dyn core::error::Error>::downcast_ref::<Error>) =>
        {
            *error
        }
        rustls::Error::InvalidCertificate(certificate) => Error::new(
            Kind::Trust,
            match certificate {
                CertificateError::Expired | CertificateError::ExpiredContext { .. } => "the peer certificate expired",
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                    "the peer certificate is not valid yet"
                }
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                    "the peer certificate is not valid for its name"
                }
                CertificateError::Revoked => "the peer certificate was revoked",
                CertificateError::UnknownIssuer => "the peer certificate chain reaches no trusted root",
                _ => "the peer certificate failed verification",
            },
        ),
        rustls::Error::PeerMisbehaved(PeerMisbehaved::NoCertificatesPresented) => {
            Error::new(Kind::Trust, "the peer showed no certificate")
        }
        // The certificate of the server is valid only for the public name of the ECH configuration.
        rustls::Error::RejectedEch(_) => Error::new(Kind::Trust, "the server rejected Encrypted Client Hello"),
        rustls::Error::AlertReceived(alert) => match *alert {
            AlertDescription::BadCertificate
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateRevoked
            | AlertDescription::CertificateExpired
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnknownCa
            | AlertDescription::AccessDenied
            | AlertDescription::CertificateRequired => {
                Error::new(Kind::Trust, "the peer refused the certificate of this end")
            }
            AlertDescription::UnrecognizedName => {
                Error::new(Kind::Unsupported, "the peer has no identity for the server name")
            }
            AlertDescription::HandshakeFailure
            | AlertDescription::ProtocolVersion
            | AlertDescription::InsufficientSecurity
            | AlertDescription::NoApplicationProtocol => {
                Error::new(Kind::Unsupported, "the peer found no TLS parameters in common")
            }
            _ => Error::new(Kind::Malformed, "the peer ended the TLS connection with an alert"),
        },
        &NO_IDENTITY => Error::new(
            Kind::Unsupported,
            "the server has no identity for the name that the client asked for",
        ),
        rustls::Error::PeerIncompatible(_) | rustls::Error::NoApplicationProtocol => Error::new(
            Kind::Unsupported,
            "the peer has no TLS parameters in common with this end",
        ),
        rustls::Error::FailedToGetCurrentTime | rustls::Error::FailedToGetRandomBytes => {
            Error::new(Kind::Unsupported, "the wall clock or the entropy source failed")
        }
        // TLS permits a longer message: the limit is the one of rustls, so of this end.
        rustls::Error::InvalidMessage(InvalidMessage::HandshakePayloadTooLarge) => Error::new(
            Kind::Overload,
            "a TLS handshake message of the peer passed the limit of 65,535 bytes",
        ),
        _ => Error::new(Kind::Malformed, "the peer sent TLS bytes that the protocol forbids"),
    }
}
