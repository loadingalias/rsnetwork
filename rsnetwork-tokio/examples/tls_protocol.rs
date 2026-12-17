//! A byte protocol over the TLS stream of the Tokio binding: a request-reply protocol whose frames
//! are a 4-byte big-endian length and its payload. It is not HTTP. The server answers each request
//! frame with one reply frame, in a task for each connection. Each case shows one rule of a stream:
//! a trust failure, partial I/O, backpressure, a timeout that loses no byte, an early cancellation,
//! and a clean close.
//!
//! Run it with `cargo run -p rsnetwork-tokio --example tls_protocol`. Each case checks its outcome
//! and prints one line. The page `docs/content/tls-protocol-example.md` tells what each case shows.

use core::alloc::Layout;
use core::error::Error as StdError;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::body::{Outcome, Part, Read};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Error, Kind, TurnLimits};
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, Closure, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer,
    Resumption, ServerConfig, ServerOptions, StreamLimits, Trust,
};
use rsnetwork_tokio::tls::Stream;
use rsnetwork_tokio::{Clock, Pools};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

/// The certificates of the tests of the repository: the root `ca`, the certificate of
/// `server.test` that `ca` signs, and its key. `other-ca` is a root that signs neither.
const CA: &[u8] = include_bytes!("../../tests/tls/ca.der");
const OTHER_CA: &[u8] = include_bytes!("../../tests/tls/other-ca.der");
const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../../tests/tls/server.der"),
    include_bytes!("../../tests/tls/server.key.der"),
);
const NAME: &str = "server.test";

/// The ALPN name of the protocol.
const PROTOCOL: &[u8] = b"frames/1";

const TURN: TurnLimits = TurnLimits {
    bytes: 256 * 1024,
    frames: 1024,
    visits: 4096,
};

/// The limits of each end of a stream.
const LIMITS: StreamLimits = StreamLimits {
    tls: tls::Limits {
        input_bytes: 32 * 1024,
        key_records_max: u64::MAX,
        turn: TURN,
    },
    queue: NonZeroUsize::new(16).expect("not zero"),
    handshake_timeout: Some(PATIENCE),
};

/// The slots of each thread: a TLS stream decrypts each record in place in a slot, and seals its
/// records into slots.
const SLOTS: NonZeroU32 = NonZeroU32::new(16).expect("not zero");
const SLOT: Layout = Layout::new::<[u8; tls::RECORD_BYTES_MAX]>();

/// The receive buffer of each client socket. It keeps the window of the connection small, so the
/// kernel holds few bytes of a reply that the client does not read.
const CLIENT_RECEIVE_BUFFER: u32 = 64 * 1024;

/// The longest wait for each step, and the handshake timeout of each end.
const PATIENCE: Duration = Duration::from_secs(10);

/// The most time that the example runs before it fails.
const GUARD: Duration = Duration::from_secs(60);

/// The time that the client reads nothing of the reply to `large`.
const PAUSE: Duration = Duration::from_millis(300);

/// The timeout of the read of the reply to `slow`, and the two halves of that reply.
const LATE: Duration = Duration::from_millis(200);
const SLOW_FIRST: &[u8] = b"0123456789";
const SLOW_REST: &[u8] = b"abcdefghij";

/// The replies to `large` and `cancel`: views of one 16 KiB region. 8 MiB is more than the output
/// queue, the kernel buffers, and the window of a client can hold together.
const CHUNK: usize = 16 * 1024;
const CHUNKS: usize = 512;
const LARGE: usize = CHUNK * CHUNKS;

/// The payload of the `echo` request, and the size of the region that the client reads its reply
/// into.
const ECHO: &[u8] = b"one framed request";
const READ: usize = 7;

/// The length prefix of each frame.
const PREFIX: usize = 4;

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async { tokio::time::timeout(GUARD, run()).await? })
}

#[expect(clippy::print_stdout, reason = "an example prints the outcome of each case")]
fn report(line: &str) {
    println!("{line}");
}

/// Runs each case against one server.
async fn run() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (saw, mut seen) = mpsc::unbounded_channel();
    let signals = Arc::new(Signals {
        slow: Notify::new(),
        queued: AtomicUsize::new(0),
        saw,
    });
    let server = serve(listener, &signals)?;
    report(&trust_failure(address).await?);
    let mut client = connect(address, CA).await?;
    report(&partial_io(&mut client).await?);
    report(&backpressure(&mut client, &signals).await?);
    report(&timeout(&mut client, &signals).await?);
    report(&cancellation(client, &mut seen).await?);
    report(&close(address, &mut seen).await?);
    server.abort();
    Ok(())
}

/// A client that trusts only another root refuses the certificate of the server at its
/// handshake.
async fn trust_failure(address: SocketAddr) -> Result<String> {
    let mut client = connect(address, OTHER_CA).await?;
    let refused = client.handshake().await.err().ok_or("the handshake completed")?;
    check(refused.kind() == Kind::Trust, "a trust failure")?;
    Ok(format!(
        "trust failure: a client that trusts another root refused the server at its handshake: {}",
        refused.reason()
    ))
}

/// The client reads the reply to `echo` into a region of 7 bytes, so its length prefix and its
/// payload each come in parts, and the client joins them.
async fn partial_io(client: &mut Stream) -> Result<String> {
    let mut command = b"echo ".to_vec();
    command.extend_from_slice(ECHO);
    client.write(&frame(&command)?).await?;
    let (mut received, mut reads) = (Vec::new(), 0_usize);
    let mut region = WriteLoan::new(Vec::with_capacity(READ));
    while payload(&received).is_none() {
        match client.read_into(&mut region).await? {
            Read::Bytes(count) => {
                check(count <= READ, "a read fits its region")?;
                received.extend_from_slice(region.filled());
                reads = reads.saturating_add(1);
                let mut bytes = region.into_inner();
                bytes.clear();
                region = WriteLoan::new(bytes);
            }
            read => return Err(format!("the stream ended before the reply: {read:?}").into()),
        }
    }
    check(payload(&received) == Some(ECHO), "the reply holds the payload")?;
    Ok(format!(
        "partial I/O: the client read the {PREFIX}-byte length and the {}-byte payload of the echo in {reads} reads \
         of at most {READ} bytes",
        ECHO.len()
    ))
}

/// The client reads nothing of the reply to `large` at first, so the writes of the server wait
/// before its last chunk. Then the client counts each byte of the reply as it comes, and keeps
/// none of them.
async fn backpressure(client: &mut Stream, signals: &Signals) -> Result<String> {
    client.write(&frame(b"large")?).await?;
    tokio::time::sleep(PAUSE).await;
    let queued = signals.queued.load(Ordering::Relaxed);
    check(queued < CHUNKS, "the writes of the reply wait for the client")?;
    let mut bytes = 0_usize;
    while bytes < PREFIX + LARGE {
        match client.next().await? {
            // The view drops here, and its received region goes back to the pool of its thread.
            Part::Data(view) => bytes = bytes.saturating_add(view.bytes().len()),
            Part::End(outcome) => return Err(format!("the stream ended inside the reply: {outcome:?}").into()),
        }
    }
    check(bytes == PREFIX + LARGE, "the client counted each byte of the reply")?;
    Ok(format!(
        "backpressure: the writes of the reply to large waited while the client read nothing, and then the client \
         counted its {LARGE} bytes with no collection"
    ))
}

/// The server sends the first half of the reply to `slow`, and then waits. The read of the
/// client times out, and the bytes that came stay with the client. The next read goes on from
/// them.
async fn timeout(client: &mut Stream, signals: &Signals) -> Result<String> {
    client.write(&frame(b"slow")?).await?;
    let mut received = Vec::new();
    let expired = tokio::time::timeout(LATE, read_frame(client, &mut received)).await;
    check(expired.is_err(), "the read of the reply to slow timed out")?;
    let before = received.len();
    check(
        before == PREFIX + SLOW_FIRST.len(),
        "the first half stays with the client",
    )?;
    signals.slow.notify_one();
    let reply = read_frame(client, &mut received).await?;
    check(
        reply.as_slice() == [SLOW_FIRST, SLOW_REST].concat(),
        "the whole reply to slow",
    )?;
    Ok(format!(
        "timeout: the read of the reply to slow timed out after {before} bytes, and the next read went on from them \
         to the whole {}-byte reply",
        reply.len()
    ))
}

/// The client reads the first part of the reply to `cancel`, and closes its stream. The server
/// sees the reset at its next write.
async fn cancellation(mut client: Stream, seen: &mut mpsc::UnboundedReceiver<Seen>) -> Result<String> {
    client.write(&frame(b"cancel")?).await?;
    check(
        matches!(client.next().await?, Part::Data(_)),
        "the first part of the reply to cancel",
    )?;
    // The close sends `close_notify`, reads no more, and closes the socket, whose unread bytes
    // reset the connection.
    client.close().await?;
    let saw = seen.recv().await.ok_or("the server ended")?;
    check(saw == Seen::Write(Kind::Partial), "the server saw the reset")?;
    Ok(
        "early cancellation: the client closed its stream inside the reply to cancel, and the next write of the \
        server refused with Kind::Partial"
            .into(),
    )
}

/// A new client sends one request and then closes. The server reads `close_notify`: a clean end,
/// which no cut connection gives.
async fn close(address: SocketAddr, seen: &mut mpsc::UnboundedReceiver<Seen>) -> Result<String> {
    let mut client = connect(address, CA).await?;
    let mut command = b"echo ".to_vec();
    command.extend_from_slice(b"bye");
    client.write(&frame(&command)?).await?;
    let reply = read_frame(&mut client, &mut Vec::new()).await?;
    check(reply == b"bye", "the reply to the last request")?;
    let sent = client.sent();
    client.close().await?;
    let saw = seen.recv().await.ok_or("the server ended")?;
    check(
        saw == Seen::End {
            complete: true,
            closure: Some(Closure::Notified),
        },
        "the server read close_notify",
    )?;
    Ok(format!(
        "close: the client sent {sent} bytes and close_notify, and the server read a clean end: \
         Outcome::Complete with Closure::Notified"
    ))
}

/// Reads one frame into `received`, which keeps the bytes that came, also when the future drops.
/// Gives its payload, and leaves no byte of it in `received`.
async fn read_frame(stream: &mut Stream, received: &mut Vec<u8>) -> Result<Vec<u8>> {
    while payload(received).is_none() {
        match stream.next().await? {
            Part::Data(view) => received.extend_from_slice(view.bytes()),
            Part::End(outcome) => return Err(format!("the stream ended before a whole frame: {outcome:?}").into()),
        }
    }
    let length = payload(received).map_or(0, <[u8]>::len);
    let reply = received[PREFIX..PREFIX + length].to_vec();
    received.drain(..PREFIX + length);
    Ok(reply)
}

/// The payload of the frame at the start of `bytes`, when each of its bytes came.
fn payload(bytes: &[u8]) -> Option<&[u8]> {
    let (prefix, rest) = bytes.split_first_chunk::<PREFIX>()?;
    let length = usize::try_from(u32::from_be_bytes(*prefix)).ok()?;
    rest.get(..length)
}

/// A frame of `payload`: its length, and then its bytes.
fn frame(payload: &[u8]) -> Result<Lease> {
    let mut bytes = Vec::with_capacity(PREFIX + payload.len());
    bytes.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(Lease::from(bytes))
}

/// The length prefix of a reply of `length` bytes.
fn prefix(length: usize) -> core::result::Result<Lease, Error> {
    let length = u32::try_from(length).map_err(|_| Error::new(Kind::Misuse, "a reply longer than a frame"))?;
    Ok(Lease::from(length.to_be_bytes().to_vec()))
}

/// What the cases and the tasks of the server share.
#[derive(Debug)]
struct Signals {
    /// Releases the rest of the reply to `slow`.
    slow: Notify,
    /// The chunks of the reply to `large` that the output queue took.
    queued: AtomicUsize,
    /// What the server saw of a stream that the client ended.
    saw: mpsc::UnboundedSender<Seen>,
}

/// What the server saw of a stream that the client ended.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    /// A write refused with this kind.
    Write(Kind),
    /// The input ended: complete or not, and how the input of the client ended.
    End { complete: bool, closure: Option<Closure> },
}

/// The error of a step whose receiver ended.
const ENDED: Error = Error::new(Kind::Cancelled, "the example ended");

/// Accepts the connections of `listener`, each in a task of its own.
fn serve(listener: TcpListener, signals: &Arc<Signals>) -> Result<JoinHandle<()>> {
    let config = server_config()?;
    let signals = Arc::clone(signals);
    Ok(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            // A connection that ends with an error, as the trust failure does, ends only itself.
            tokio::spawn(connection(tcp, config.clone(), Arc::clone(&signals)));
        }
    }))
}

/// Answers each request frame of one connection with one reply frame, until the client closes.
async fn connection(tcp: TcpStream, config: ServerConfig, signals: Arc<Signals>) -> core::result::Result<(), Error> {
    let budget = budget().map_err(|_| Error::new(Kind::Overload, "no budget"))?;
    let core = tls::Stream::accept(&config, LIMITS, Clock.domain(), &budget)?;
    let mut stream = Stream::new(core, tcp, pools(&budget))
        .map_err(|_| Error::new(Kind::Partial, "the socket of the connection failed"))?;
    stream.handshake().await?;
    let mut received = Vec::new();
    loop {
        // The next request, or the end of the input.
        while payload(&received).is_none() {
            match stream.next().await? {
                Part::Data(view) => received.extend_from_slice(view.bytes()),
                Part::End(outcome) => {
                    let end = Seen::End {
                        complete: matches!(outcome, Outcome::Complete(None)),
                        closure: stream.closure(),
                    };
                    signals.saw.send(end).map_err(|_| ENDED)?;
                    // The client read no more, so the close of this end need not reach it.
                    let _closed = stream.close().await;
                    return Ok(());
                }
            }
        }
        let length = payload(&received).map_or(0, <[u8]>::len);
        let request: Vec<u8> = received.drain(..PREFIX + length).skip(PREFIX).collect();
        match request.as_slice() {
            [b'e', b'c', b'h', b'o', b' ', echo @ ..] => {
                stream.write(&prefix(echo.len())?).await?;
                stream.write(&Lease::from(echo.to_vec())).await?;
            }
            b"large" => {
                stream.write(&prefix(LARGE)?).await?;
                let chunk = chunk();
                for queued in 1..=CHUNKS {
                    stream.write(&chunk).await?;
                    signals.queued.store(queued, Ordering::Relaxed);
                }
            }
            b"slow" => {
                stream.write(&prefix(SLOW_FIRST.len() + SLOW_REST.len())?).await?;
                stream.write(&Lease::from(SLOW_FIRST)).await?;
                signals.slow.notified().await;
                stream.write(&Lease::from(SLOW_REST)).await?;
            }
            b"cancel" => {
                stream.write(&prefix(LARGE)?).await?;
                let chunk = chunk();
                for _ in 0..CHUNKS {
                    if let Err(error) = stream.write(&chunk).await {
                        signals.saw.send(Seen::Write(error.kind())).map_err(|_| ENDED)?;
                        return Err(error);
                    }
                }
            }
            _ => return Err(Error::new(Kind::Malformed, "an unknown request")),
        }
    }
}

/// A stream to `server.test` at `address` that trusts only `root`, on a socket with the small
/// receive buffer of a client.
async fn connect(address: SocketAddr, root: &[u8]) -> Result<Stream> {
    let budget = budget()?;
    let config = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[CertificateDer::from(root.to_vec())]),
        identity: None,
        protocols: &[PROTOCOL],
        resumption: Resumption::Off,
        budget: &budget,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?;
    let core = tls::Stream::connect(&config, NAME, LIMITS, Clock.domain(), &budget)?;
    let socket = TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(CLIENT_RECEIVE_BUFFER)?;
    let tcp = socket.connect(address).await?;
    Ok(Stream::new(core, tcp, pools(&budget))?)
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
        protocols: &[PROTOCOL],
        resumption: Resumption::Off,
        budget: &budget()?,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?)
}

/// One chunk of a long reply. Each write queues a view of it, with no copy.
fn chunk() -> Lease {
    Lease::from(vec![b'x'; CHUNK])
}

/// The budget of one end, which pays for its stream and its TLS configuration.
fn budget() -> Result<Budget> {
    Ok(Budget::new(NonZeroU64::new(1 << 26).ok_or("zero budget")?))
}

fn pools(budget: &Budget) -> Pools {
    Pools::new(budget, SLOTS, SLOT)
}

fn check(holds: bool, what: &str) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(format!("expected: {what}").into())
    }
}

#[cfg(test)]
mod tests {
    /// Each case of the example gives its expected outcome.
    #[test]
    fn each_case_gives_its_outcome() {
        super::main().unwrap();
    }
}
