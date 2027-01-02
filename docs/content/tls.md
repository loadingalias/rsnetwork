# Run a connection over TLS 1.3

`rsnetwork::tls` runs a protocol engine, for example the HTTP/1.1 server, over TLS 1.3. The host
moves only ciphertext. rustls runs the handshake. When the handshake completes, rustls gives the
traffic keys to the record layer of `rsnetwork`. The record layer decrypts each record in place, in
the region that its bytes arrived in, and the engine reads its plaintext as views of that region.
It encrypts the output of the engine straight into the ciphertext output. All cryptography comes
from rscrypto: the handshake through the `rscrypto-rustls` provider, and each record directly. Only
[host trust](host-trust.md) verifies a certificate chain outside rscrypto. On an Arm64 processor with
data-independent timing (DIT), each record and each QUIC packet seals and opens with DIT on.

TLS uses `rscrypto-rustls 0.5.0` with `rustls 0.24.0-dev.4`. Use the same rustls version if you depend on it directly.

## Prerequisites

- The `tls` feature. It is on by default. A [protocol-only build](adapters.md#packages) omits TLS.
- For a server: its certificate chain, end-entity certificate first, and the private key of that
  certificate.
- For a client: the anchors that it trusts. Read the anchors of the operating system with
  `Anchors::system()` (see [Trust the anchors of the system](#trust-the-anchors-of-the-system)), or
  give your own root certificates.
- A wall clock for the validity of certificates. `DefaultTimeProvider` reads the clock of the
  system. A test can give its own `TimeProvider`.

`CertificateDer` and `PrivateKeyDer` hold DER. To read PEM, use the `PemObject` trait that
`rsnetwork::tls` exports:

```rust
use rsnetwork::tls::{CertificateDer, PemObject, PrivateKeyDer};

fn identity(chain_pem: &[u8], key_pem: &[u8]) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Box<dyn std::error::Error>> {
    let chain = CertificateDer::pem_slice_iter(chain_pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)?;
    Ok((chain, key))
}
```

`CertificateDer::pem_file_iter` and `PrivateKeyDer::from_pem_file` read a file.

To hide the name of the server from the network, use [Encrypted Client Hello](ech.md).

To check certificate revocation, use `ClientConfig::with_crls(options, crls)`.
Supply the trust anchors in `options` and the signed DER lists from their issuers in `crls`.
The client prepares the lists once. TLS and QUIC connections that share the configuration use the same verifier.
A malformed list refuses configuration. A revoked certificate stops the handshake with a trust error.
Use `ClientConfig::new` when the application supplies no lists.

## Trust the anchors of the system

`Anchors::system()` reads the trust anchors of the operating system as data. Give them to the
client with `Trust::System`. rscrypto then verifies each chain to one of them, for TLS and QUIC.
Verification makes no network request.

```rust
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::tls::{Anchors, ClientConfig, ClientOptions, Trust};

fn client_config(budget: &Budget) -> Result<ClientConfig, Error> {
    let anchors = Anchors::system()?;
    ClientConfig::new(ClientOptions::new(Trust::System(&anchors), &[b"h2", b"http/1.1"], budget))
}
```

`Anchors::system()` reads these sources:

1. With `SSL_CERT_FILE` or `SSL_CERT_DIR` set, it reads only what they name, on each target, as
   OpenSSL does. A directory of `SSL_CERT_DIR` gives only its files with hashed names, for example
   `062cdee6.0`.
2. On Linux, it reads the first bundle file of the distribution that exists:
   `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu, Gentoo, Arch),
   `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL 6), `/etc/ssl/ca-bundle.pem` (openSUSE),
   `/etc/pki/tls/cacert.pem` (OpenELEC), `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`
   (CentOS, RHEL 7), or `/etc/ssl/cert.pem` (Alpine).
3. On macOS, it reads the user, admin and system trust settings in that order. The first domain
   with a decision for the certificate takes precedence. Within a domain, a denial takes precedence
   over a grant. The reader excludes a denied certificate even when the denial has restrictions.
   It accepts grants for all uses or TLS servers. A grant restricted to a name, application or key
   use adds no anchor. These rules have run evidence on Apple silicon.
4. On Windows, it reads the current user's `Disallowed` and `ROOT` stores, including machine
   certificates. It excludes denied certificates and roots whose key uses exclude TLS server
   authentication. Windows can download roots on demand. The reader uses only local certificates,
   so a root may be missing. The supported targets are Windows Server 2025 on x86_64 and
   Windows 11 on aarch64.
5. On another target, it returns `Kind::Unsupported`. Supply `Trust::Roots` or set `SSL_CERT_FILE`.

`Trust::Roots(&roots)` trusts only `roots`. They replace the anchors of the system: a chain to a
system root then refuses.

Know these limits of the anchors of the system:

- A root that the administrator distrusts is not in the bundle: the tools of the distribution,
  `update-ca-certificates` on Debian and `update-ca-trust` on Fedora, remove it.
- The policy that a platform applies only in its own verifier does not apply. Examples are
  certificate transparency and a distrust after a date. [Host trust](host-trust.md) applies it.
- Revocation uses only the lists that you give `ClientConfig::with_crls`.
- A read takes at most `ANCHOR_BYTES_MAX` (4 MiB) of files or certificate data.
  It checks at most `DIRECTORY_ENTRIES_MAX` (4,096) entries per directory.
  Native stores have a limit of 4,096 certificates per read. The macOS reader checks at most
  4,096 trust rules. On Windows the key uses of one certificate must fit in 4 KiB.

`Anchors::source()` gives `Source::Bundle(path)`, `Source::MacOS`, `Source::Windows` or
`Source::Environment { file, directories }`.
`Anchors::count()` gives the number of anchors, and `Anchors::ignored()` the number of
certificates of the source that cannot be an anchor. Each connection also reports the source in
[`Peer::trust`](#negotiated-facts).

The anchors do not change after the read. To take a change of the system, call `Anchors::system()`
again, make a new `ClientConfig`, and [retire the connections of the old
one](pool.md#change-the-trust-roots-the-client-identity-or-the-profile).

| Cause | `Kind` | Reason |
| --- | --- | --- |
| The target has no reader of its anchors, and no variable is set | `Unsupported` | `` this target has no reader of its trust anchors: give the roots to trust, or set `SSL_CERT_FILE` `` |
| No bundle file of the list exists | `Unsupported` | `` the system has no trust bundle: give the roots to trust, or set `SSL_CERT_FILE` `` |
| A file or a directory that a variable names cannot be read | `Misuse` | `` a trust file or directory of `SSL_CERT_FILE` or `SSL_CERT_DIR` cannot be read `` |
| A bundle is not valid PEM | `Misuse` | `a trust bundle of the system is not valid PEM` |
| The sources hold no anchor | `Misuse` | `the trust bundles of the system hold no anchor` |
| A native trust store cannot be read | `Misuse` | `a system trust store cannot be read` |
| The native stores exceed the certificate or rule limit | `Overload` | `the system trust stores hold too many certificates or rules` |
| The sources hold more than `ANCHOR_BYTES_MAX` bytes | `Overload` | `` the trust bundles of the system hold more than `ANCHOR_BYTES_MAX` bytes `` |
| A directory holds more than `DIRECTORY_ENTRIES_MAX` entries | `Overload` | `` a directory of `SSL_CERT_DIR` holds more than `DIRECTORY_ENTRIES_MAX` entries `` |
| The memory for the files is not available | `Overload` | `the memory for the trust bundles is not available` |

## Configure each end

Make one configuration for each end, and share it with each connection. Each configuration has its
own provider. Nothing installs a provider for the process, and rustls 0.24 has no default provider of
the process.

`ClientOptions::new` and `ServerOptions::new` take the fields with no default. They need the
`os-entropy` feature, which is on by default. To set another field, write
`ClientOptions { resumption, ..ClientOptions::new(trust, protocols, &budget) }`.

| `ClientOptions` field | Meaning |
| --- | --- |
| `profile` | The [key exchange](pq-profiles.md) and [cipher suites](#choose-cipher-suites) to offer. Default: `Profile::default()` |
| `trust` | `Trust::System(&anchors)`: the anchors of the system. `Trust::Roots(&roots)`: only these roots, at least one. `Trust::Host(&host)`: the [trust service of the operating system](host-trust.md) |
| `identity` | The certificate chain and key of the client, for a server that asks for one (mTLS). Default: `None` |
| `protocols` | The ALPN names to offer, the most preferred first. Empty offers none |
| `resumption` | `Resumption::Off`, the default, or `Resumption::Process(n)` (see [Resumption](#resumption)) |
| `budget` | The budget that the stored sessions are charged to |
| `clock` | The wall clock that checks the validity of each certificate. Default: `DefaultTimeProvider`, the clock of the system |
| `entropy` | `Entropy::System`, the default (the `os-entropy` feature), or `Entropy::Seeded(generator)` (see [Replay a run](#replay-a-run)) |
| `diagnostics` | The key log, the capture, and the qlog of each connection. Default: none (see [record the key log, a capture, and a qlog](diagnostics.md)) |

| `ServerOptions` field | Meaning |
| --- | --- |
| `profile` | The [key exchange](pq-profiles.md) and [cipher suites](#choose-cipher-suites) to accept. Default: `Profile::default()` |
| `identity` | The certificate chain and key of the server, for each client that asks for no [server name with its own identity](#serve-many-server-names) |
| `client_roots` | `None`, the default: the server asks for no client certificate. `Some(roots)`: each client must show a chain to one of these roots (mTLS) |
| `protocols` | The ALPN names that the server accepts, the most preferred first |
| `resumption` | `Resumption::Off`, the default, or `Resumption::Process(n)` |
| `budget` | The budget that the stored sessions and the identities of the server names are charged to |
| `clock` | The wall clock that checks each client certificate and session. Default: `DefaultTimeProvider` |
| `entropy` | `Entropy::System`, the default (the `os-entropy` feature), or `Entropy::Seeded(generator)` |
| `diagnostics` | The key log, the capture, and the qlog of each connection. Default: none |

`ClientConfig::new` and `ServerConfig::new` refuse with `Kind::Misuse` when a configuration
cannot work: `Trust::Roots` with no root, a certificate that does not parse, a key that does not match its
certificate, or an ALPN name that is empty or longer than 255 bytes. With
`Resumption::Process(n)`, they charge the `n` places of the session store to `budget` first, and
refuse with `Kind::Overload` when it cannot pay.

`Profile::default()` prefers X25519MLKEM768, then X25519, then P-256.
The client sends a P-256 share only on request. Set `profile.key_exchange` to [require hybrid or X25519 alone](pq-profiles.md).
TLS 1.2 is off. 0-RTT is off on TCP, and on QUIC [both ends select it](quic.md#send-early-data).

## Choose cipher suites

TLS over TCP and QUIC use the same `Profile`. With `cipher_suites: None`, the client offers all three
suites in the order of the `rscrypto-rustls` provider. The default server selects the first shared suite in client order.

| Default order | `CipherSuite` constant | Negotiated name |
| --- | --- | --- |
| 1 | `AES_256_GCM_SHA384` | `TLS_AES_256_GCM_SHA384` |
| 2 | `AES_128_GCM_SHA256` | `TLS_AES_128_GCM_SHA256` |
| 3 | `CHACHA20_POLY1305_SHA256` | `TLS_CHACHA20_POLY1305_SHA256` |

Supply a list to allow only those suites. Put the preferred suite first.
For QUIC, include `AES_128_GCM_SHA256` on both ends. Rustls requires it for Initial packets.
Without it, the QUIC connection or listener returns `Kind::Misuse` at setup.
TLS over TCP can use any nonempty subset.
An explicit server list takes priority over client order, even if the list contains all three suites.
This client requires AES-128-GCM and keeps the caller's key exchange.

```rust
use rsnetwork::drive::Error;
use rsnetwork::tls::{CipherSuite, ClientConfig, ClientOptions};

fn aes128_client(mut options: ClientOptions<'_>) -> Result<ClientConfig, Error> {
    options.profile.cipher_suites = Some(&[CipherSuite::AES_128_GCM_SHA256]);
    ClientConfig::new(options)
}
```

An empty list or a repeated suite gives `Kind::Misuse` when you create the configuration.
If the two lists have no common suite, the handshake fails with `Kind::Unsupported`.
Configure a common suite on the peers. Check [`Negotiated::cipher_suite`](#negotiated-facts) after the handshake.
When you change the list, [retire connections that use the old configuration](pool.md#change-the-trust-roots-the-client-identity-or-the-profile).

## Run an engine over TLS

A TLS connection has three layers:

1. The engine, with its plaintext `Inbound` and `Outbound` queues.
2. `Tls`, which owns the engine and its queues. `Tls::server` makes the server end.
   `Tls::client` makes the client end for a server name, and it writes the ClientHello at once.
3. The host `Connection`, with the ciphertext queues. The host drives it as in
   [drive a connection from your own event loop](caller-driven.md).

```rust
use core::alloc::Layout;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use rsnetwork::buffer::{Backing, Lease, Pool, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Ecn, Endpoint, Inbound, Outbound};
use rsnetwork::h1::{Framing, Server, ServerEvent};
use rsnetwork::host::{Connection, Io as _};
use rsnetwork::server;
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, Identity, Limits, PrivateKeyDer, RECORD_BYTES_MAX, Resumption, ServerConfig, ServerOptions, Tls,
};
use rsnetwork::value::Status;

fn serve(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    peer: SocketAddr,
    local: SocketAddr,
    received: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    // One budget pays for the stored sessions and for each part of each connection.
    let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));

    // One configuration for each connection of the server.
    let config = ServerConfig::new(ServerOptions {
        resumption: Resumption::Process(NonZeroUsize::new(1024).expect("not zero")),
        ..ServerOptions::new(Identity { chain, key }, &[b"http/1.1"], &budget)
    })?;

    // One connection: the HTTP/1.1 engine with its plaintext queues, inside `Tls`, inside the
    // host connection with its ciphertext queues.
    let queue = NonZeroUsize::new(16).expect("not zero");
    let server::Limits { head, body, turn, .. } = server::Limits::DEFAULT;
    let (inbound, outbound) = (Inbound::new(queue, &budget)?, Outbound::new(queue, &budget)?);
    let server = Server::new(head, body, turn, &outbound, &budget)?;
    let tls = Tls::server(&config, server, (inbound, outbound), Limits::DEFAULT, &budget)?;
    let (inbound, outbound) = (Inbound::new(queue, &budget)?, Outbound::new(queue, &budget)?);
    let clock = ClockDomain::new(1, Suspend::Pauses);
    let mut connection = Connection::new(tls, inbound, outbound, Some(clock))?;

    // The receive pool of the host, which all its connections share. Each slot holds a record.
    let slot = Layout::array::<u8>(RECORD_BYTES_MAX)?;
    let mut pool = Pool::new(&budget, NonZeroU32::new(4).expect("not zero"), slot)?;

    // Receive into the slot that the connection lends. A real host reads its socket into the
    // loan.
    if let Some(region) = connection.region(&mut pool)? {
        let mut loan = WriteLoan::new(region);
        loan.fill_from(received);
        let endpoint = Endpoint { peer, local, ecn: Ecn::NotEct, segment: None };
        connection
            .received(loan.into_inner(), endpoint, 64 * 1024)
            .map_err(|_| "the connection cannot take the region now: drive first")?;
    }

    // Drive, and answer each request through the engine inside `Tls`.
    while let Some(event) = connection.drive(Some(Instant::new(clock, 0)))? {
        if let ServerEvent::Request(_) = event {
            let (tls, _) = connection.parts();
            let (server, outbound) = tls.parts();
            let head = Backing::from(Vec::with_capacity(256));
            server.respond(outbound, Status::OK, &[], Framing::Length(5), head)?;
            server.send(outbound, &Lease::from(b"hello".to_vec()))?;
            server.finish(outbound)?;
        }
    }
    Ok(())
}
```

Send each output of the connection, and acknowledge it, as without TLS. `output(&mut pool)` seals
the plaintext of the engine into records when you take the output: see
[output into slots of the pool of the host](#output-into-slots-of-the-pool-of-the-host).

For requests over TLS, `client::Http1::tls` and `client::Http2::tls` make these layers for you:
see [send HTTP/1.1 and HTTP/2 requests with a deadline](client.md). For a server, `server::Http::tls`
does, and ALPN selects HTTP/1.1 or HTTP/2: see [serve HTTP/1.1 and HTTP/2 requests](server.md). For a protocol other than HTTP, `tls::Stream` gives
a byte stream over TLS: see [send a byte stream over TLS](tls-stream.md).

The record layer seals at most one record of data, of at most 16 KiB, for each entry of the plaintext
output queue before the transport accepts them. The plaintext after them waits as views of your
regions, with no copy. So with the default queue of 16 entries, a body part of any size costs a
connection at most about 256 KiB of ciphertext. The server can also tell which body bytes the
transport accepted.

## Receive forms and their copies

`Tls::copies()` reports each byte that the connection copied, by cause. The receive form that the
host uses decides the copies of received bytes:

| Receive form | Calls | Copies |
| --- | --- | --- |
| The tail of the input region | `Connection::region(&mut pool)`, then `Connection::received(region, ..)` with the same region | None. A record that continues after a receive joins its first bytes in place |
| A region of the host, for example one that the kernel selected | `Connection::received(region, ..)` with that region | None after the handshake when a record that continues into it ends in it: the record opens across both regions in place. A record in three or more regions, or a record of the handshake in two, copies its bytes before its last region (`partial`) |
| A read-only region | `Connection::receive(Received)` | Each byte, into a writable region (`received`). A region larger than `input_bytes` copies in parts: the records of each part open before the next part |

The plaintext of each record reaches the engine in the drive that decrypts it, with no copy. The
connection freezes the plaintext in its region, and the bytes after it stay writable for the next
receive. A record that does not fit in the rest of its region moves to a new region (`partial`).

### Input regions from the pool of the host

`Connection::region(&mut pool)` takes the input region from `pool`, the receive pool of the host:

- A connection that holds no region lends a free slot of the pool. It keeps the slot only while
  received bytes wait in it, so a receive that gives no byte, and an idle connection, hold no slot.
- After the handshake, the partial record at the end of a full slot moves into a free slot of the
  pool (`partial`). With no free slot, it moves into a region of `input_bytes` that the connection
  allocates, so a connection that holds a slot never waits for another one.
- A connection that holds no received byte and finds no free slot gives `None`: wait until a slot
  of the pool returns, and call again.
- A slot smaller than `RECORD_BYTES_MAX` (16 645 bytes) cannot hold a record, so the connection
  does not use it. It allocates a region of `input_bytes` for each receive, and it drops the region
  when no received byte waits in it.

The pool charges its slots to the budget that you give `Pool::new`. During the handshake, a
message larger than the rest of a slot moves into a region of `input_bytes`.

A record in two regions of the host reaches the engine as two plaintext regions, one in each
received region. The record opens only after its tag passes, so no byte of a refused record
reaches the engine. While a region of the host waits after a partial record,
`Connection::region(&mut pool)` gives `None`, and `Connection::received` gives the next region back. Drive
the connection, and then give that region again.

`Connection::region(&mut pool)` also gives `None` while its full input region holds a complete record that
waits for a place in the inbound queue of the engine, for example while the application reads
nothing. Receive into a region of the host: its bytes follow that record, and no record moves.

## Output into slots of the pool of the host

A drive queues the plaintext of the engine. The connection seals it into records when the
transport asks for output, with `Connection::output(&mut pool)`. `pool` is the pool of the host,
for example the receive pool of the loop, or a pool of registered buffers of io_uring. Each call
gives one region:

1. `output(&mut pool)` takes a free slot of the pool, and seals the waiting plaintext into it. Each
   record takes the next bytes of the plaintext, at most 16 KiB, also over several writes. So the head
   and the body of a small response share one record. Several records share one slot. A sent byte
   costs only its encryption.
2. The slot comes back as an `Output`, at its address. It returns to the pool when the transport
   releases its last view.
3. The next call seals the records after them into the next region. Take several outputs, and send
   them with one gather write.

With no free slot, or with slots that cannot hold the next record, the connection seals into a region
of its own, which its budget charges:

- The region holds all the records that wait, or one record when the budget cannot pay for more.
- When the budget cannot pay for one record, the output
  [waits for capacity](limits.md#wait-for-capacity), and the connection does not end. A slot that
  returns to the pool also ends this wait.

The handshake flights go into regions of the connection too. `close_notify` goes after the last
plaintext that the engine queued. `client::Http1`, `client::Http2`, `server::Http`, and
`tls::Stream` take the pool in the same call.

`handshake` counts the bytes of a handshake message after the handshake, for example a session
ticket, that arrives in two or more records or received regions. These parts join in a buffer of
their own. `encrypted`
counts the plaintext that encryption wrote into ciphertext, which each sent byte needs. One request
and its response, received into the lent tail of the input region, copy no received byte.

An idle connection keeps no input region and no ciphertext output: after its last view drops, the
pool has each slot back, and the budget has each other byte back.

## Negotiated facts

`Tls::negotiated()` gives `None` until the handshake completes. Then it gives `Some(Negotiated)`.

| Field | Value |
| --- | --- |
| `cipher_suite` | The [selected suite](#choose-cipher-suites). Its `Display` implementation gives the negotiated name. |
| `group` | `Group::X25519_MLKEM768`, `Group::X25519`, or `Group::SECP256R1` (P-256) |
| `classical_selection` | [Why this end negotiated a classical group](pq-profiles.md#read-the-result), or `None` for hybrid key exchange |
| `protocol` | The ALPN name that the server selected, or `None` |
| `server_name` | On a server, the name that the client asked for, in lowercase, or `None` when it asked for none. A client gives `None` |
| `handshake` | Without a HelloRetryRequest, `Handshake::Full` or `Handshake::Resumed`. With one, `Handshake::Retried` or `Handshake::ResumedWithRetry`. |
| `peer` | `Some(Peer { certificate, authentication, trust })`: the DER of the end-entity certificate of the peer that your trust profile verified, and its key algorithm, `Authentication::EcdsaP256`, `EcdsaP384`, `Ed25519`, `Rsa`, `MlDsa44`, `MlDsa65`, or `MlDsa87`. `trust` is `Verifier::System(source)` for the anchors of the system, `Verifier::Roots` for the roots of the configuration, and `Verifier::Host(service)` for [host trust](host-trust.md). `None` for a client with no certificate |
| `ech_accepted` | `true` when the server accepted the [Encrypted Client Hello](ech.md) of the client |

ECDSA, Ed25519, and RSA are classical signatures. ML-DSA (FIPS 204, with the identifiers of RFC
9881) is a post-quantum signature. Post-quantum key exchange and post-quantum authentication are
two guarantees, so a hybrid `group` does not make the authentication post-quantum: read
`authentication` for that. The connection keeps its copy of the certificate, charged to its budget, until it
drops.

`Tls::export(label, context, &mut output)` derives keying material from the regular exporter of
the connection, for example to bind a proof of possession to it: see [bind a proof to a TLS
connection](exporter.md).

## Keys after the handshake

rustls keeps the key schedule after the handshake. The record layer uses it for these messages:

- **KeyUpdate of this end.** A key encrypts at most `key_records_max` records, and never more than
  the confidentiality limit of its suite (RFC 8446, section 5.5). The last of these records is a
  KeyUpdate, and the next records use a new key. The default limit of AES-GCM is 2^24 records.
- **KeyUpdate of the peer.** The connection decrypts the next records of the peer with its new key.
  When the peer asks for a KeyUpdate, this end sends one before its next record, also when it has
  no data to send.
- **Session ticket.** A client gives each session ticket of the server to rustls, for
  [resumption](#resumption). A server refuses a session ticket.

## Resumption

`Resumption::Process(n)` resumes sessions only in the process that made them. The process keeps at
most `n` sessions. The ticket keys are local to the process, so another instance of a server, or
the same server after a restart, runs a full handshake. `ClientConfig::resumption()` and
`ServerConfig::resumption()` report the scope. `Resumption::Off` runs a full handshake for each
connection, and the server then sends no session ticket.

Use rsnetwork 0.1.1 or later for resumption. In 0.1.0, a session can outlive the certificate of
the peer. From 0.1.1, the next connection after expiry runs a full handshake and checks the
current certificate. With [host trust](host-trust.md#know-the-limits), only the server certificate
sets this limit.

Each stored session is charged to the `budget` of its configuration. The store has sets of about 16
sessions. In a full set, a new session replaces the oldest one, so a store of any size takes the same
time. The tickets of one server share one set of a client. A session that the budget cannot pay for is
not kept: a server then sends no ticket for it, and a client drops the ticket. Each connection works as
before, and the next one runs a full handshake. When a handshake takes a session, its charge moves to
the budget of the connection. When that budget cannot pay for it, the handshake is full. A client also
drops a ticket above 16 KiB.

## Replay a run

`Entropy::System` reads the randomness of each handshake from the operating system. It needs the
`os-entropy` feature, which is on by default, and does not exist on `wasm32-unknown-unknown`, which
has no operating system. `Entropy::Seeded(generator)` takes the randomness from a seeded
`ChaCha20Rng` instead. A build with `default-features = false` and the `tls` feature
alone has no generator of the operating system in its dependencies, and each configuration takes
`Entropy::Seeded`. Use it when your process owns its entropy, for example through its own seam. Each connection, and each
key that the configuration loads, draws from its own child of the generator, in the order of the
calls that make them. A run with the same seed, the same configurations, and the same calls in
the same order sends the same bytes, so a recorded run replays byte for byte.

```rust
use rsnetwork::tls::{ChaCha20Rng, Entropy};

// One root seed for the run. Record it with the run, and give each process its own seed.
let root = ChaCha20Rng::from_seed([0x5a; ChaCha20Rng::SEED_SIZE]);
let client = Entropy::Seeded(root.child(b"client\0\0", 0));
let server = Entropy::Seeded(root.child(b"server\0\0", 0));
# let _ = (client, server);
```

A seed gives secret randomness only when it is secret. A draw in a copy of the process that
seeded the generator refuses, and the handshake then fails with `Kind::Unsupported`.

## Rotate the server identity

`ServerConfig::rotate(identity)` replaces the identity that each later handshake shows. A
connection that has started keeps its identity. When the new identity is not valid, for example
when its key does not match its certificate, `rotate` refuses with `Kind::Misuse` and keeps the old
identity.

## Serve many server names

One configuration can have an identity for each server name. Each TCP listener and QUIC endpoint of
the configuration shows them. Change them while the server runs: a change of one name does not change
another name or an open connection.

```rust
use rsnetwork::drive::Error;
use rsnetwork::tls::{Identity, ServerConfig, ServerOptions};

fn two_names(options: ServerOptions<'_>, second: Identity) -> Result<ServerConfig, Error> {
    // The identity of `options` serves only this name.
    let config = ServerConfig::for_name("a.example.com", options)?;
    config.insert_name("b.example.com", second)?;
    Ok(config)
}
```

| Call | Result for each later handshake |
| --- | --- |
| `ServerConfig::new(options)` | The identity of `options` is the default. A client gets it when it asks for a name with no identity of its own, or for no name |
| `ServerConfig::for_name(name, options)` | The identity of `options` serves only `name`, and the server has no default. A client that asks for another name, or for none, gets the alert `unrecognized_name` |
| `insert_name(name, identity)` | Adds the identity of `name`, or replaces it |
| `remove_name(name)` | Removes the identity of `name`. The sessions of this name do not resume without it |
| `rotate(identity)` | Replaces the default. On a server with no default, it refuses with `Kind::Misuse` |

- **Exact names.** A name is one DNS name, and the case of its letters has no effect. A wildcard is not
  a name: insert a wildcard certificate one time for each name that it serves. A client that connects
  to an IP address asks for no name.
- **Limit.** The `budget` of the configuration pays for [each identity](limits.md#admission), and so it
  limits their number. When it cannot pay, `insert_name` refuses with `Kind::Overload` and keeps the
  identity that the name had. A replacement needs room for both identities until it completes.
- **Speed.** A server name keeps a small form of its key. So a signature with an ML-DSA key takes
  longer than with the default identity.
- **Requests for another host.** An HTTP/2 or HTTP/3 client can send requests for each host of the
  certificate on one connection. Compare the authority of a request with
  [`server_name`](#negotiated-facts). Answer 421 (Misdirected Request) when the connection does not
  serve that host.

## Errors

A failed handshake or record ends the connection with an [error](errors.md). The connection first
writes an alert: during the handshake the alert of rustls, and after it the alert of the record
layer. Send the rest of the output before the release.

| Cause | `Kind` | Reason |
| --- | --- | --- |
| The certificate of the peer expired | `Trust` | `the peer certificate expired` |
| The certificate is not valid for the name of the server | `Trust` | `the peer certificate is not valid for its name` |
| The chain reaches no anchor of the configuration | `Trust` | `the peer certificate chain reaches no trusted root` |
| A server that asks for a client certificate got none | `Trust` | `the peer showed no certificate` |
| The peer refused the certificate of this end | `Trust` | `the peer refused the certificate of this end` |
| The server has no [identity](#serve-many-server-names) for the name that the client asked for. The client gets the alert `unrecognized_name` | `Unsupported` | On the server, `the server has no identity for the name that the client asked for`. On the client, `the peer has no identity for the server name` |
| The peer and this end have no group, suite, or ALPN name in common | `Unsupported` | `the peer has no TLS parameters in common with this end`, or `the peer found no TLS parameters in common` |
| The transport ended before the handshake completed | `Partial` | `the transport ended before the TLS handshake completed` |
| The transport reset before the handshake completed | `Partial` | `the transport reset before the TLS handshake completed` |
| The transport ended inside a record, with no reset | `Partial` | `the transport ended inside a TLS record` |
| A handshake message, for example a certificate chain, is larger than `input_bytes` | `Overload` | `a TLS message is larger than the input region` |
| A handshake message is larger than 65,535 bytes, the limit of rustls. The peer gets the alert `decode_error` | `Overload` | `a TLS handshake message of the peer passed the limit of 65,535 bytes` |
| The peer sent bytes that TLS forbids during the handshake | `Malformed` | `the peer sent TLS bytes that the protocol forbids` |
| A handshake message after the handshake is larger than `input_bytes` | `Overload` | `a TLS handshake message is larger than the input region` |
| The peer ended the connection with another error alert | `Malformed` | `the peer ended the TLS connection with an alert` |

After the handshake, each record that RFC 8446 forbids ends the connection with `Kind::Malformed`
and the alert of its rule:

| Record | Alert | Reason |
| --- | --- | --- |
| The record is longer than 2^14 + 256 bytes after its header | `record_overflow` | `a TLS record is longer than the protocol allows` |
| The record holds more than 2^14 bytes of content | `record_overflow` | `a TLS record has more content than the protocol allows` |
| The tag of the record fails | `bad_record_mac` | `a TLS record failed its authentication` |
| The record is not protected | `unexpected_message` | `a TLS record after the handshake is not protected` |
| The record has no content type, or an unknown one | `unexpected_message` | `a TLS record has no content type`, or `a TLS record has an unknown content type` |
| A handshake or alert record is empty | `unexpected_message` | `a TLS handshake record is empty`, or `a TLS alert record is empty` |
| A record comes between the parts of a handshake message | `unexpected_message` | `a TLS record came between the parts of a handshake message` |
| A handshake message that TLS 1.3 forbids after the handshake, for example a session ticket to a server | `unexpected_message` | `the peer sent a handshake message that TLS 1.3 forbids after the handshake` |
| A KeyUpdate does not end its record | `unexpected_message` | `a KeyUpdate does not end its TLS record` |
| A KeyUpdate has an unknown request | `illegal_parameter` | `a KeyUpdate has an unknown request` |
| A KeyUpdate or an alert record has the wrong length | `decode_error` | `a KeyUpdate has the wrong length`, or `a TLS alert record does not hold exactly one alert` |
| rustls refused a session ticket | `decode_error` | `rustls refused a session ticket of the server` |

A trust failure never authorizes a weaker check. Do not retry it with another configuration.

## End of input

`Tls::closure()` reports how the input of the peer ended:

- `Closure::Notified`: the peer sent `close_notify`. Its data ended there.
- `Closure::Unnotified`: the transport ended with no `close_notify`. The engine also sees the end.
  A protocol with its own framing, for example a body with a length, can tell that a message is
  incomplete. A body that ends only at the end of the connection is `Outcome::Truncated`.
- `Closure::Reset`: the transport failed, after `Connection::reset`. The peer can have sent more.
  The engine sees an end with no proof, so a body that did not end is `Outcome::Reset(None)`. A
  reset inside a record ends the same way: the first bytes of that record had no authentication,
  so none of them count.

When the engine ends, the connection sends `close_notify` before its terminal turn.

## Limits

| `tls::Limits` field | Bounds |
| --- | --- |
| `input_bytes` | The capacity of each input region that the connection allocates, at least `RECORD_BYTES_MAX` (16 645 bytes). A connection allocates one only when the receive pool of the host cannot give a slot: see [input regions from the pool of the host](#input-regions-from-the-pool-of-the-host). It also bounds the largest handshake message: rustls joins a message of the handshake in the input region, and the record layer joins a message after the handshake in a buffer of at most this size |
| `key_records_max` | The most records that one key of this end encrypts, at least 2: the last of them is a KeyUpdate. `u64::MAX` gives the confidentiality limit of the suite. A smaller value changes the key more often |
| `turn` | The bytes and records that one drive decrypts |

`Tls::client` and `Tls::server` refuse with `Kind::Misuse` when `input_bytes` is smaller than
`RECORD_BYTES_MAX`, or `key_records_max` is smaller than 2.

## Memory

Each input region, each ciphertext output, and each joined handshake message is charged to the
budget of the connection. The memory of rustls is charged too, before rustls can allocate it:

- `Tls::client` and `Tls::server` charge the state of the handshake before rustls starts. When the
  budget cannot pay, they refuse with `Kind::Overload` (`the budget refused the state of a TLS
  handshake`, `the budget refused the wait for capacity`, or `the budget refused the TLS output`),
  and they allocate nothing.
- Each rustls call of the handshake charges its working memory while it runs. When the budget
  cannot pay, the handshake [waits for capacity](limits.md#wait-for-capacity). The working memory
  of a call is large for its input, so size the budget for it: see
  [limits](limits.md#tls-handshakes).
- After the handshake, the connection keeps the charge of the key schedule of rustls and of its
  exporter, and on a client one copy of the chain of the server.
