//! Streaming over HTTP/1.1 and TLS 1.3 on the Tokio binding, on a runtime of two threads. The
//! server runs the handler of each request in a task of its own, and a client sends one request at
//! a time on its connection. Each case shows one rule of a streaming body: a trust failure, partial
//! I/O, backpressure, an early cancellation, a deadline, and the close of the server.
//!
//! Run it with `cargo run -p rsnetwork-tokio --example streaming`. Each case checks its outcome and
//! prints one line. The page `docs/content/tokio-example.md` tells what each case shows.

use core::alloc::Layout;
use core::error::Error as StdError;
use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Poll;
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::body::{Body, Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Error, Kind, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::server::{self, Cleartext, Linger, Response};
use rsnetwork::time::Deadline;
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer,
    Resumption, ServerConfig, ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Method, Status, Target};
use rsnetwork_tokio::client::Http1;
use rsnetwork_tokio::server::{Exchange, Report, Server};
use rsnetwork_tokio::{Clock, Pools};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{Notify, mpsc};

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

/// The threads of the runtime.
const THREADS: usize = 2;

const HEAD: h1::Limits = h1::Limits {
    head_bytes: 8 * 1024,
    fields: 64,
    name_bytes: 64,
    value_bytes: 4 * 1024,
};

/// The rest of a body that a client leaves unread drains up to 64 KiB. A longer rest closes the
/// connection.
const BODY: BodyLimits = BodyLimits {
    body_bytes: 64 << 20,
    drain_bytes: 64 * 1024,
    extension_bytes: 256,
    trailer_bytes: 4 * 1024,
    trailer_fields: 16,
};

/// The HTTP/2 limits, which an HTTP/1.1 connection does not use.
const H2: h2::Limits = h2::Limits {
    settings: h2::Settings::INITIAL,
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 1 << 20,
};

const TURN: TurnLimits = TurnLimits {
    bytes: 256 * 1024,
    frames: 1024,
    visits: 4096,
};

const QUEUE: NonZeroUsize = NonZeroUsize::new(16).expect("not zero");

/// The connections that the server serves at a time.
const CONNECTIONS: NonZeroUsize = NonZeroUsize::new(16).expect("not zero");

const TLS: tls::Limits = tls::Limits {
    input_bytes: 32 * 1024,
    key_records_max: u64::MAX,
    turn: TURN,
};

/// The slots of each thread: a TLS connection decrypts each record in place in a slot, and seals
/// its records into slots.
const SLOTS: NonZeroU32 = NonZeroU32::new(16).expect("not zero");
const SLOT: Layout = Layout::new::<[u8; tls::RECORD_BYTES_MAX]>();

/// The receive buffer of each client socket. It keeps the window of the connection small, so the
/// kernel holds few bytes of a body that the client does not read.
const CLIENT_RECEIVE_BUFFER: u32 = 64 * 1024;

/// The deadline of each exchange but `/late`, and of the close of the server.
const PATIENCE: Duration = Duration::from_secs(10);

/// The most time that the example runs before it fails.
const GUARD: Duration = Duration::from_secs(60);

/// The time that the client reads nothing of `/large`.
const PAUSE: Duration = Duration::from_millis(300);

/// The deadline of `/late`, and the part of its body that the server sends before it waits.
const LATE: Duration = Duration::from_millis(200);
const LATE_PART: &[u8] = b"0123456789";

/// The bodies of `/large`, `/cancel`, and `/late`: views of one 16 KiB region. 8 MiB is more than
/// the output queue, the kernel buffers, and the window of a client can hold together.
const CHUNK: usize = 16 * 1024;
const CHUNKS: usize = 512;
const LARGE: usize = CHUNK * CHUNKS;

/// The buffered request body of `/echo`, and the size of the region that the client reads its
/// echo into.
const ECHO: &[u8] = b"one buffered request body";
const READ: usize = 7;

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(THREADS)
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
        late: Notify::new(),
        drain: Notify::new(),
        queued: AtomicUsize::new(0),
        saw,
    });
    let server = serve(listener, &signals)?;
    report(&trust_failure(address).await?);
    let mut client = connect(address, CA).await?;
    report(&partial_io(&mut client).await?);
    report(&backpressure(&mut client, &signals).await?);
    report(&cancellation(client, &mut seen).await?);
    report(&timeout(address, &signals, &mut seen).await?);
    report(&shutdown(address, server, &signals).await?);
    Ok(())
}

/// A client that trusts only another root refuses the certificate of the server, and sends no
/// request.
async fn trust_failure(address: SocketAddr) -> Result<String> {
    let mut client = connect(address, OTHER_CA).await?;
    let refused = match client.send(&get(b"/quick")?, deadline()).await {
        Err(error) => error,
        Ok(()) => client.response().await.err().ok_or("the request has a response")?,
    };
    check(refused.kind() == Kind::Trust, "a trust failure")?;
    Ok(format!(
        "trust failure: a client that trusts another root refused the server: {}",
        refused.reason()
    ))
}

/// The server sends each part of the buffered request body of `/echo` back as a view of its
/// received region, with no copy. The client reads the echo into a region of 7 bytes, so each read
/// gives a part of it.
async fn partial_io(client: &mut Http1) -> Result<String> {
    let sent = Lease::from(ECHO);
    // A buffered body is in one region now, so a client can send it again.
    let body = Body::Buffered(sent.clone());
    let request = Request {
        method: Method::POST,
        length: body.length(),
        ..get(b"/echo")?
    };
    client.send(&request, deadline()).await?;
    client.write(&sent).await?;
    client.finish().await?;
    client.response().await?;
    let (mut echoed, mut reads) = (Vec::new(), 0_usize);
    let mut region = WriteLoan::new(Vec::with_capacity(READ));
    loop {
        match client.read_into(&mut region).await? {
            Read::Bytes(count) => {
                check(count <= READ, "a read fits its region")?;
                echoed.extend_from_slice(region.filled());
                reads = reads.saturating_add(1);
                let mut bytes = region.into_inner();
                bytes.clear();
                region = WriteLoan::new(bytes);
            }
            Read::Done(Outcome::Complete(None)) => break,
            read => return Err(format!("the echo did not complete: {read:?}").into()),
        }
    }
    check(echoed == ECHO, "the echo holds each byte of the request body")?;
    Ok(format!(
        "partial I/O: the server echoed the buffered body of /echo as views, and the client read its {} bytes \
         in {reads} reads of at most {READ} bytes",
        echoed.len()
    ))
}

/// The client reads nothing of `/large` at first, so the writes of the server wait before its last
/// chunk. Then the client counts each byte of the one-shot body as it comes, and keeps none of
/// them.
async fn backpressure(client: &mut Http1, signals: &Signals) -> Result<String> {
    client.send(&get(b"/large")?, deadline()).await?;
    client.response().await?;
    tokio::time::sleep(PAUSE).await;
    let queued = signals.queued.load(Ordering::Relaxed);
    check(queued < CHUNKS, "the writes of /large wait for the client")?;
    let mut bytes = 0_usize;
    loop {
        match client.next().await? {
            // The view drops here, and its received region goes back to the pool of its thread.
            Part::Data(view) => bytes = bytes.saturating_add(view.bytes().len()),
            Part::End(Outcome::Complete(None)) => break,
            Part::End(outcome) => return Err(format!("/large did not complete: {outcome:?}").into()),
        }
    }
    check(bytes == LARGE, "the client counted each byte of /large")?;
    Ok(format!(
        "backpressure: the writes of /large waited while the client read nothing, and then the client counted its \
         {bytes} bytes with no collection"
    ))
}

/// The client leaves the body of `/cancel` unread after its first part. The rest is longer than
/// the drain, so the connection carries no other request, and the next write of the server
/// refuses.
async fn cancellation(mut client: Http1, seen: &mut mpsc::UnboundedReceiver<Seen>) -> Result<String> {
    client.send(&get(b"/cancel")?, deadline()).await?;
    client.response().await?;
    check(
        matches!(client.next().await?, Part::Data(_)),
        "the first part of /cancel",
    )?;
    client.cancel();
    let refused = client
        .send(&get(b"/quick")?, deadline())
        .await
        .err()
        .ok_or("the connection carried another request")?;
    check(refused.kind() == Kind::Misuse, "the connection ended")?;
    // The connection ended, so the drop resets it.
    drop(client);
    let saw = seen.recv().await.ok_or("the server ended")?;
    check(
        saw == Seen::Cancel(Kind::Partial),
        "the server saw the reset of /cancel",
    )?;
    Ok(format!(
        "early cancellation: the client left /cancel after its first part, its next request refused: {}; and the \
         next write of the server refused with Kind::Partial",
        refused.reason()
    ))
}

/// The server sends 10 bytes of `/late` and then waits. The deadline of the exchange comes while
/// the client reads, and the client keeps the 10 bytes that came.
async fn timeout(address: SocketAddr, signals: &Signals, seen: &mut mpsc::UnboundedReceiver<Seen>) -> Result<String> {
    let mut client = connect(address, CA).await?;
    client.send(&get(b"/late")?, Clock.deadline(LATE)).await?;
    client.response().await?;
    let mut region = WriteLoan::new(Vec::with_capacity(64));
    while region.filled().len() < LATE_PART.len() {
        check(
            matches!(client.read_into(&mut region).await?, Read::Bytes(_)),
            "a part of /late",
        )?;
    }
    let expired = client
        .read_into(&mut region)
        .await
        .err()
        .ok_or("/late has more bytes")?;
    check(expired.kind() == Kind::Deadline, "/late met its deadline")?;
    let delivered = client.delivered();
    check(
        usize::try_from(delivered).ok() == Some(LATE_PART.len()) && region.filled() == LATE_PART,
        "the client kept the part that came",
    )?;
    let closed = client.close().await.err().ok_or("the close forgot the deadline")?;
    check(closed.kind() == Kind::Deadline, "the close gives the deadline")?;
    signals.late.notify_one();
    let saw = seen.recv().await.ok_or("the server ended")?;
    check(saw == Seen::Late(Kind::Partial), "the server saw the end of /late")?;
    Ok(format!(
        "timeout: the deadline of /late came during a read after {delivered} bytes, the client kept them, and its \
         close gave Kind::Deadline"
    ))
}

/// The close of the server waits for `/drain`, which is in flight. Then the client reads its body
/// and ends its connection, and the close joins each task of the server.
async fn shutdown(address: SocketAddr, server: Server, signals: &Signals) -> Result<String> {
    let mut client = connect(address, CA).await?;
    client.send(&get(b"/drain")?, deadline()).await?;
    client.response().await?;
    let mut closing = pin!(server.close(Clock.deadline(PATIENCE)));
    // The first poll of the close stops the accepts, and the connection starts to drain.
    let waiting = poll_fn(|cx| Poll::Ready(closing.as_mut().poll(cx).is_pending())).await;
    check(waiting, "the close waits for /drain")?;
    signals.drain.notify_one();
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    let collected = client.collect(&mut region).await?;
    check(
        matches!(collected, Collect::Complete(None)) && region.filled() == b"drained",
        "/drain completed",
    )?;
    client.close().await?;
    let closed = closing.await;
    // The connections of the trust failure, of `/cancel`, and of `/late` ended with errors.
    let expected = Report {
        accepted: 4,
        refused: 0,
        failed: 3,
        aborted: 0,
    };
    check(closed == expected, &format!("the report of the server, not {closed:?}"))?;
    Ok(format!(
        "shutdown: the close waited for /drain, the client released, and the report counts {} accepted, {} \
         failed, {} aborted",
        closed.accepted, closed.failed, closed.aborted
    ))
}

/// What the cases and the handlers of the server share.
#[derive(Debug)]
struct Signals {
    /// Releases the rest of `/late`.
    late: Notify,
    /// Releases the body of `/drain`.
    drain: Notify,
    /// The chunks of `/large` that the output queue took.
    queued: AtomicUsize,
    /// What the server saw of each exchange that the client ended.
    saw: mpsc::UnboundedSender<Seen>,
}

/// What the server saw of an exchange that the client ended: the refusal of its next write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Cancel(Kind),
    Late(Kind),
}

/// The error of a step whose receiver ended.
const ENDED: Error = Error::new(Kind::Cancelled, "the example ended");

/// Serves HTTP/1.1 over TLS on `listener`: each request runs [`handle`] in a task of its own.
fn serve(listener: TcpListener, signals: &Arc<Signals>) -> Result<Server> {
    let (chain, key) = SERVER;
    let budget = budget()?;
    let config = ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec())?,
        },
        client_roots: None,
        protocols: &[b"http/1.1"],
        resumption: Resumption::Off,
        budget: &budget,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?;
    let limits = server::Limits {
        head: HEAD,
        h2: H2,
        body: BODY,
        turn: TURN,
        queue: QUEUE,
        head_timeout: Some(PATIENCE),
        linger: Linger {
            time: Duration::from_secs(1),
            bytes: 64 * 1024,
        },
        cleartext: Cleartext::Http1,
    };
    let pools = pools(&budget);
    let make = move || server::Http::tls(&config, (limits, TLS), Clock.domain(), &budget);
    let signals = Arc::clone(signals);
    let handler = move |exchange| handle(exchange, Arc::clone(&signals));
    Ok(Server::serve(listener, CONNECTIONS, pools, make, handler))
}

/// Serves one request on its route.
async fn handle(mut exchange: Exchange, signals: Arc<Signals>) -> core::result::Result<(), Error> {
    let target = exchange.head().target().as_bytes().to_vec();
    match target.as_slice() {
        b"/quick" => {
            exchange.respond(&ok(Some(5))).await?;
            exchange.write(&Lease::from(&b"quick"[..])).await?;
            exchange.finish().await
        }
        b"/echo" => {
            exchange.respond(&ok(exchange.head().length())).await?;
            loop {
                match exchange.next().await? {
                    Part::Data(view) => exchange.write(&view).await?,
                    Part::End(Outcome::Complete(_)) => return exchange.finish().await,
                    Part::End(_) => return Err(Error::new(Kind::Partial, "the body of /echo did not complete")),
                }
            }
        }
        b"/large" => {
            // A one-shot body: the server makes its bytes once, in their order.
            let body = Body::OneShot {
                length: u64::try_from(LARGE).ok(),
            };
            exchange.respond(&ok(body.length())).await?;
            let chunk = chunk();
            for queued in 1..=CHUNKS {
                exchange.write(&chunk).await?;
                signals.queued.store(queued, Ordering::Relaxed);
            }
            exchange.finish().await
        }
        b"/cancel" => {
            exchange.respond(&ok(u64::try_from(LARGE).ok())).await?;
            write_until_refused(&mut exchange, &signals, Seen::Cancel).await
        }
        b"/late" => {
            exchange.respond(&ok(u64::try_from(LARGE).ok())).await?;
            exchange.write(&Lease::from(LATE_PART)).await?;
            signals.late.notified().await;
            write_until_refused(&mut exchange, &signals, Seen::Late).await
        }
        b"/drain" => {
            exchange.respond(&ok(Some(7))).await?;
            signals.drain.notified().await;
            exchange.write(&Lease::from(&b"drained"[..])).await?;
            exchange.finish().await
        }
        _ => {
            let missing = Response {
                status: Status::new(404).expect("404 is a status code"),
                fields: &[],
                length: Some(0),
            };
            exchange.respond(&missing).await?;
            exchange.finish().await
        }
    }
}

/// Writes chunks until a write refuses, after the client ended the exchange, and tells the client
/// what the server saw. Gives the refusal.
async fn write_until_refused(
    exchange: &mut Exchange,
    signals: &Signals,
    seen: fn(Kind) -> Seen,
) -> core::result::Result<(), Error> {
    let chunk = chunk();
    for _ in 0..CHUNKS {
        if let Err(error) = exchange.write(&chunk).await {
            signals.saw.send(seen(error.kind())).map_err(|_| ENDED)?;
            return Err(error);
        }
    }
    Err(Error::new(Kind::Misuse, "the client read each chunk"))
}

/// A client for `server.test` at `address` that trusts only `root`, on a socket with the small
/// receive buffer of a client.
async fn connect(address: SocketAddr, root: &[u8]) -> Result<Http1> {
    let budget = budget()?;
    let config = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[CertificateDer::from(root.to_vec())]),
        identity: None,
        protocols: &[b"http/1.1"],
        resumption: Resumption::Off,
        budget: &budget,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?;
    let limits = client::Limits {
        head: HEAD,
        h2: H2,
        body: BODY,
        turn: TURN,
        queue: QUEUE,
    };
    let core = client::Http1::tls(&config, NAME, (limits, TLS), Clock.domain(), &budget)?;
    let socket = TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(CLIENT_RECEIVE_BUFFER)?;
    let stream = socket.connect(address).await?;
    Ok(Http1::new(core, stream, pools(&budget))?)
}

/// A GET request for `target` on `server.test`.
fn get(target: &'static [u8]) -> Result<Request<'static>> {
    Ok(Request {
        method: Method::GET,
        target: Target::new(target)?,
        authority: Authority::new(NAME.as_bytes())?,
        fields: &[],
        length: Some(0),
    })
}

fn ok(length: Option<u64>) -> Response<'static> {
    Response {
        status: Status::new(200).expect("200 is a status code"),
        fields: &[],
        length,
    }
}

/// One chunk of a long body. Each write queues a view of it, with no copy.
fn chunk() -> Lease {
    Lease::from(vec![b'x'; CHUNK])
}

fn deadline() -> Deadline {
    Clock.deadline(PATIENCE)
}

/// The budget of one side, which pays for its connections and its TLS configuration.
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
