//! The raw QUIC example (N316): a request protocol that is not HTTP, with streams and datagrams
//! under the ALPN name `requests/1`. Each request is one bidirectional stream: its first byte
//! names the request, and the reply comes on the other direction of the same stream. The end of a
//! stream ends its message, so the protocol has no length prefix. The server sends notes on
//! unidirectional streams, and numbers in datagrams.
//!
//! The example `quic_protocol` of each binding implements [`Binding`] and runs [`main`]. Both ends
//! of the connection run in one task, with `join!`, so each binding runs the same cases and
//! prints the same lines. The page `docs/content/quic-protocol-example.md` tells what each case
//! shows.

use core::alloc::Layout;
use core::cell::Cell;
use core::error::Error as StdError;
use core::future::{join, pending};
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64};
use core::ops::Deref;
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::bind::quic::{Connection, Endpoint, RecvStream, SendStream, Socket};
use rsnetwork::body::{Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, PeerClose, REDEEMED_BYTES_DEFAULT};
use rsnetwork::time::Instant;
use rsnetwork::tls::{
    CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer, Resumption,
    ServerConfig, ServerOptions, Trust,
};

pub(crate) type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

/// What the example needs of a binding: its endpoints on UDP sockets of loopback, their close, a
/// timeout, and its clock.
pub(crate) trait Binding {
    type Socket: Socket;
    /// An endpoint of the binding, with the calls of `bind::quic::Endpoint`.
    type Endpoint: Deref<Target = Endpoint<Self::Socket>>;

    /// A server endpoint with `listener` on a UDP socket of `127.0.0.1`.
    async fn server(listener: quic::Endpoint, pools: Pools) -> Result<Self::Endpoint>;
    /// A client endpoint on a UDP socket of `127.0.0.1`.
    async fn client(pools: Pools) -> Result<Self::Endpoint>;
    /// Closes `endpoint` with the code 0, and joins its driver task.
    async fn close(endpoint: &Self::Endpoint) -> core::result::Result<(), Error>;
    /// The output of `future`, or `None` when `duration` passes first. Then `future` drops.
    async fn timeout<F: Future>(duration: Duration, future: F) -> Result<Option<F::Output>>;
    /// The time now, on the clock of the binding.
    fn now() -> Instant;
}

/// The certificates of the tests of the repository: the root `ca`, the certificate of
/// `server.test` that `ca` signs, and its key. `other-ca` is a root that signs neither.
const CA: &[u8] = include_bytes!("../tls/ca.der");
const OTHER_CA: &[u8] = include_bytes!("../tls/other-ca.der");
const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../tls/server.der"),
    include_bytes!("../tls/server.key.der"),
);
const NAME: &str = "server.test";

/// The ALPN name of the protocol.
const ALPN: &[u8] = b"requests/1";

/// The first byte of each request.
const ECHO: u8 = b'e';
const LARGE: u8 = b'l';
const DATAGRAMS: u8 = b'd';
const BYE: u8 = b'b';

/// The codes of the protocol: the stop of a reply, the close of the server after `bye`, and the
/// close of an end that failed.
const STOPPED: u64 = 10;
const GOODBYE: u64 = 20;
const FAILED: u64 = 30;

/// The limits of each connection: the defaults, with unreliable datagrams on. The window of each
/// stream is 1 MiB.
const LIMITS: Limits = Limits {
    unreliable_bytes_max: Some(64 * 1024),
    ..Limits::DEFAULT
};

/// The receive regions of each endpoint. A slot of 64 KiB holds the largest coalesced receive.
const SLOTS: NonZeroU32 = NonZeroU32::new(16).expect("not zero");
const SLOT: Layout = Layout::new::<[u8; 64 * 1024]>();

/// The most time that the example runs before it fails.
const GUARD: Duration = Duration::from_secs(60);

/// The payload of the `echo` request, and the size of the region that the client reads its echo
/// into.
const PAYLOAD: &[u8] = b"one request on its own stream";
const READ: usize = 7;

/// The reply to `large`: views of one 16 KiB region. 2 MiB is more than the window of the stream
/// and the 4 regions that the stream keeps before a write waits.
const CHUNK: usize = 16 * 1024;
const CHUNKS: usize = 128;
const LARGE_BYTES: usize = CHUNK * CHUNKS;

/// The time that the client reads nothing of the reply to `large`.
const PAUSE: Duration = Duration::from_millis(300);

/// The timeout of the read of the echo, and the two halves of the request.
const LATE: Duration = Duration::from_millis(200);
const FIRST: &[u8] = b"0123456789";
const REST: &[u8] = b"abcdefghij";

/// The datagrams that the server sends for `datagrams`, and the datagrams that a connection keeps
/// for its reads (`docs/content/quic.md`).
const BURST: u32 = 100;
const KEPT: u32 = 64;

/// The time with no datagram after which the client reads no more.
const QUIET: Duration = Duration::from_millis(100);

/// Runs each case, and fails when the cases take more than [`GUARD`].
pub(crate) async fn main<B: Binding>() -> Result<()> {
    B::timeout(GUARD, run::<B>())
        .await?
        .ok_or("the example ran past its guard")?
}

#[expect(clippy::print_stdout, reason = "an example prints the outcome of each case")]
fn report(line: &str) {
    println!("{line}");
}

/// Makes the endpoints and the connection, runs each case, and closes each endpoint.
async fn run<B: Binding>() -> Result<()> {
    let server = B::server(listener()?, pools()?).await?;
    let client = B::client(pools()?).await?;
    let address = server.local_addr();
    report(&trust_failure::<B>(&client, address).await?);

    let path = client.path(address)?;
    let core = quic::Connection::client(&client_config(CA)?, NAME, path, LIMITS, &budget()?, B::now())?;
    let (at_client, at_server) = join!(client.connect(core), server.accept()).await;
    let (at_client, at_server) = (at_client?, at_server?);
    let queued = Cell::new(0);
    let (served, ran) = join!(
        or_close(&at_server, serve(&at_server, &queued)),
        or_close(&at_client, cases::<B>(&at_client, &queued)),
    )
    .await;
    served?;
    ran?;

    B::close(&client).await?;
    B::close(&server).await?;
    report("shutdown: each endpoint closed and joined its driver task");
    Ok(())
}

/// Runs `side`, and closes `connection` when it fails, so the other end stops too.
async fn or_close<S: Socket>(connection: &Connection<S>, side: impl Future<Output = Result<()>>) -> Result<()> {
    let outcome = side.await;
    if outcome.is_err() {
        // A connection that ended already needs no close.
        let _closed = connection.close(FAILED);
    }
    outcome
}

/// The cases of the client, in order, on one connection.
async fn cases<B: Binding>(connection: &Connection<B::Socket>, queued: &Cell<usize>) -> Result<()> {
    report(&partial_io(connection).await?);
    report(&backpressure::<B>(connection, queued).await?);
    report(&timeout::<B>(connection).await?);
    report(&cancellation(connection).await?);
    report(&datagrams::<B>(connection).await?);
    report(&close(connection).await?);
    Ok(())
}

/// A client that trusts only another root refuses the certificate of the server at its
/// handshake.
async fn trust_failure<B: Binding>(client: &Endpoint<B::Socket>, server: SocketAddr) -> Result<String> {
    let path = client.path(server)?;
    let core = quic::Connection::client(&client_config(OTHER_CA)?, NAME, path, LIMITS, &budget()?, B::now())?;
    let refused = client.connect(core).await.err().ok_or("the handshake completed")?;
    check(refused.kind() == Kind::Trust, "a trust failure")?;
    Ok(format!(
        "trust failure: a client that trusts another root refused the server at its handshake: {}",
        refused.reason()
    ))
}

/// The client reads the echo into a region of 7 bytes, so the echo comes in parts, and the client
/// joins them. The end of the stream ends the echo.
async fn partial_io<S: Socket>(connection: &Connection<S>) -> Result<String> {
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write(&request(ECHO, PAYLOAD)).await?;
    send.finish().await?;
    let (mut received, mut reads) = (Vec::new(), 0_usize);
    let mut region = WriteLoan::new(Vec::with_capacity(READ));
    loop {
        match recv.read_into(&mut region).await? {
            Read::Bytes(count) => {
                check(count <= READ, "a read fits its region")?;
                received.extend_from_slice(region.filled());
                reads = reads.saturating_add(1);
                let mut bytes = region.into_inner();
                bytes.clear();
                region = WriteLoan::new(bytes);
            }
            Read::Done(Outcome::Complete(_)) => break,
            read => return Err(format!("the echo did not complete: {read:?}").into()),
        }
    }
    check(received == PAYLOAD, "the echo holds the payload")?;
    Ok(format!(
        "partial I/O: the client read the {}-byte echo in {reads} reads of at most {READ} bytes, until the end of \
         the stream",
        received.len()
    ))
}

/// The client reads nothing of the reply to `large` at first, so the writes of the server wait for
/// the window of the stream. Then the client counts each byte of the reply as it comes, and keeps
/// none of them.
async fn backpressure<B: Binding>(connection: &Connection<B::Socket>, queued: &Cell<usize>) -> Result<String> {
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write(&request(LARGE, b"")).await?;
    send.finish().await?;
    B::timeout(PAUSE, pending::<()>()).await?;
    check(queued.get() < CHUNKS, "the writes of the reply wait for the client")?;
    let mut bytes = 0_usize;
    loop {
        match recv.next().await? {
            // The view drops here, and its received region goes back to the pools.
            Part::Data(view) => bytes = bytes.saturating_add(view.bytes().len()),
            Part::End(Outcome::Complete(_)) => break,
            Part::End(outcome) => return Err(format!("the reply did not complete: {outcome:?}").into()),
        }
    }
    check(bytes == LARGE_BYTES, "the client counted each byte of the reply")?;
    Ok(format!(
        "backpressure: the writes of the reply to large waited while the client read nothing, and then the client \
         counted its {LARGE_BYTES} bytes with no collection"
    ))
}

/// The server echoes the first half of the request, and then waits for the rest. The read of the
/// client times out, and the bytes that came stay with the client. After the client sends the
/// rest, the next read goes on from them.
async fn timeout<B: Binding>(connection: &Connection<B::Socket>) -> Result<String> {
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write(&request(ECHO, FIRST)).await?;
    let mut received = Vec::new();
    let expired = B::timeout(LATE, read_to_end(&mut recv, &mut received)).await?;
    check(expired.is_none(), "the read of the echo timed out")?;
    check(received == FIRST, "the first half stays with the client")?;
    let before = received.len();
    send.write(&Lease::from(REST)).await?;
    send.finish().await?;
    read_to_end(&mut recv, &mut received).await?;
    check(received == [FIRST, REST].concat(), "the whole echo")?;
    Ok(format!(
        "timeout: the read of the echo timed out after {before} bytes, and the next read went on from them to the \
         whole {}-byte echo",
        received.len()
    ))
}

/// The client reads the first part of the reply to `large`, and stops the stream. The next write
/// of the server refuses, and the server sends the code of the stop in a note.
async fn cancellation<S: Socket>(connection: &Connection<S>) -> Result<String> {
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write(&request(LARGE, b"")).await?;
    send.finish().await?;
    check(
        matches!(recv.next().await?, Part::Data(_)),
        "the first part of the reply to large",
    )?;
    recv.stop(STOPPED)?;
    let mut note = connection.accept_uni().await?;
    let mut region = WriteLoan::new(Vec::with_capacity(size_of::<u64>()));
    check(
        matches!(note.collect(&mut region).await?, Collect::Complete(_)),
        "a whole note",
    )?;
    let code = u64::from_be_bytes(region.filled().try_into()?);
    check(code == STOPPED, "the note gives the code of the stop")?;
    Ok(format!(
        "early cancellation: the client stopped the reply to large with the code {STOPPED}, the next write of the \
         server refused, and the note of the server gave the code {code}"
    ))
}

/// A datagram larger than the room refuses. The server sends numbered datagrams while the client
/// reads none, and the connection keeps only the newest of them.
async fn datagrams<B: Binding>(connection: &Connection<B::Socket>) -> Result<String> {
    let room = connection.datagram_room()?.ok_or("the server takes no datagram")?;
    let refused = connection
        .send_datagram(&Lease::from(vec![0; room.saturating_add(1)]))
        .err()
        .ok_or("a datagram larger than the room went out")?;
    check(refused.kind() == Kind::Overload, "the refusal of a large datagram")?;

    let (mut send, mut recv) = connection.open_bi().await?;
    send.write(&request(DATAGRAMS, b"")).await?;
    send.finish().await?;
    // The server sends each datagram before the end of its reply.
    read_to_end(&mut recv, &mut Vec::new()).await?;
    let mut numbers = Vec::new();
    while let Some(datagram) = B::timeout(QUIET, connection.read_datagram()).await? {
        numbers.push(u32::from_be_bytes(datagram?.bytes().try_into()?));
    }
    check(
        numbers.iter().copied().eq(BURST - KEPT..BURST),
        "the newest datagrams in their order",
    )?;
    Ok(format!(
        "datagrams: a datagram 1 byte larger than datagram_room() refused with Kind::Overload, and of the {BURST} \
         datagrams that the server sent while the client read none, the client read the newest {}: {} to {}",
        numbers.len(),
        BURST - KEPT,
        BURST - 1
    ))
}

/// The client sends `bye`, and the server closes the connection with a code of the protocol.
async fn close<S: Socket>(connection: &Connection<S>) -> Result<String> {
    let (mut send, _recv) = connection.open_bi().await?;
    send.write(&request(BYE, b"")).await?;
    send.finish().await?;
    connection.closed().await?;
    let peer = connection.peer_close();
    check(peer == Some(PeerClose::Application(GOODBYE)), "the close of the server")?;
    Ok(format!(
        "close: the server closed the connection with the code {GOODBYE}, closed() gave Ok, and peer_close() \
         gave {peer:?}"
    ))
}

/// Answers each request of `connection`, one at a time, until the request `bye`.
async fn serve<S: Socket>(connection: &Connection<S>, queued: &Cell<usize>) -> Result<()> {
    loop {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let Part::Data(first) = recv.next().await? else {
            return Err("a request with no byte".into());
        };
        let kind = *first.bytes().first().ok_or("a request with no byte")?;
        if kind == ECHO {
            // The rest of the first part is a view of the same received region, with no copy.
            let rest = first.view(1..).ok_or("a part with no byte")?;
            echo(rest, &mut send, &mut recv).await?;
            continue;
        }
        // Each other request is its first byte, so the server reads the end of the request first.
        read_to_end(&mut recv, &mut Vec::new()).await?;
        match kind {
            LARGE => large(connection, &mut send, queued).await?,
            DATAGRAMS => {
                for number in 0..BURST {
                    connection.send_datagram(&Lease::from(number.to_be_bytes().to_vec()))?;
                }
                send.finish().await?;
            }
            BYE => {
                connection.close(GOODBYE)?;
                return Ok(());
            }
            _ => return Err("an unknown request".into()),
        }
    }
}

/// Writes back each part of the request as it comes, with no copy, and finishes after the end of
/// the request.
async fn echo<S: Socket>(first: Lease, send: &mut SendStream<S>, recv: &mut RecvStream<S>) -> Result<()> {
    send.write(&first).await?;
    loop {
        match recv.next().await? {
            Part::Data(part) => send.write(&part).await?,
            Part::End(Outcome::Complete(_)) => return Ok(send.finish().await?),
            Part::End(outcome) => return Err(format!("the request did not complete: {outcome:?}").into()),
        }
    }
}

/// Writes the reply to `large`, and counts in `queued` the chunks that the stream took. When the
/// client stops the reply, the server sends the code of the stop in a note on a stream of its own.
async fn large<S: Socket>(connection: &Connection<S>, send: &mut SendStream<S>, queued: &Cell<usize>) -> Result<()> {
    // Each write queues a view of the chunk, with no copy.
    let chunk = Lease::from(vec![b'x'; CHUNK]);
    for count in 1..=CHUNKS {
        if let Err(refused) = send.write(&chunk).await {
            let code = send.stopped().ok_or(refused)?;
            let mut note = connection.open_uni().await?;
            note.write(&Lease::from(code.to_be_bytes().to_vec())).await?;
            note.finish().await?;
            return Ok(());
        }
        queued.set(count);
    }
    Ok(send.finish().await?)
}

/// Reads `recv` to its end into `received`, which keeps the bytes that came, also when the future
/// drops.
async fn read_to_end<S: Socket>(recv: &mut RecvStream<S>, received: &mut Vec<u8>) -> Result<()> {
    loop {
        match recv.next().await? {
            Part::Data(view) => received.extend_from_slice(view.bytes()),
            Part::End(Outcome::Complete(_)) => return Ok(()),
            Part::End(outcome) => return Err(format!("the stream did not complete: {outcome:?}").into()),
        }
    }
}

/// A request: its first byte, and then `payload`.
fn request(kind: u8, payload: &[u8]) -> Lease {
    Lease::from([&[kind], payload].concat())
}

fn listener() -> Result<quic::Endpoint> {
    let config = server_config()?;
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT)?);
    Ok(quic::Endpoint::new(
        &config,
        keys,
        0,
        EndpointLimits::default(),
        LIMITS,
        &budget()?,
    )?)
}

/// A client configuration that trusts only `root`.
fn client_config(root: &[u8]) -> Result<ClientConfig> {
    Ok(ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[CertificateDer::from(root.to_vec())]),
        identity: None,
        protocols: &[ALPN],
        resumption: Resumption::Off,
        budget: &budget()?,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?)
}

fn server_config() -> Result<ServerConfig> {
    let (chain, key) = SERVER;
    Ok(ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec())?,
        },
        client_roots: None,
        protocols: &[ALPN],
        resumption: Resumption::Off,
        budget: &budget()?,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?)
}

/// The receive regions of one endpoint, and its budget, which also pays for its output region.
fn pools() -> Result<Pools> {
    Ok(Pools::new(&budget()?, SLOTS, SLOT))
}

/// The budget of one end, which pays for its connections and its TLS configuration.
fn budget() -> Result<Budget> {
    Ok(Budget::new(NonZeroU64::new(1 << 26).ok_or("zero budget")?))
}

fn check(holds: bool, what: &str) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(format!("expected: {what}").into())
    }
}
