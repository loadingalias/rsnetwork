//! The multiplexed connection: one HTTP/2 connection over TLS 1.3, and then one HTTP/3 connection
//! over QUIC, on the Tokio binding. The body of `/idle` waits, and meanwhile the other streams of
//! the connection go on, also when one of them is cancelled or meets its deadline. One server and
//! one handler serve both versions. One thread runs the server, the clients, each stream, and
//! each deadline.
//!
//! Run it with `cargo run -p rsnetwork-tokio --example multiplexed`. Each case checks its outcome
//! and prints one line. The page `docs/content/multiplexed-example.md` tells what each case shows.

use core::alloc::Layout;
use core::error::Error as StdError;
use core::future::poll_fn;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::body::{Body, Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Error, Kind, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2::{self, frame::ErrorCode};
use rsnetwork::message::ResponseHead;
use rsnetwork::server::{self, Cleartext, Linger, Response};
use rsnetwork::time::Deadline;
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, Negotiated,
    PrivateKeyDer, Resumption, ServerConfig, ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Method, Status, Target};
use rsnetwork_tokio::client::Http2;
use rsnetwork_tokio::server::{Exchange, Report, Server};
use rsnetwork_tokio::{Clock, Pools};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, watch};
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

const HEAD: h1::Limits = h1::Limits {
    head_bytes: 8 * 1024,
    fields: 64,
    name_bytes: 64,
    value_bytes: 4 * 1024,
};

const BODY: BodyLimits = BodyLimits {
    body_bytes: 2 << 20,
    drain_bytes: 64 * 1024,
    extension_bytes: 256,
    trailer_bytes: 4 * 1024,
    trailer_fields: 16,
};

/// At most 100 streams at a time. Each stream starts with the initial window of RFC 9113.
const H2: h2::Limits = h2::Limits {
    settings: h2::Settings {
        max_concurrent_streams: 100,
        max_header_list_size: 16 * 1024,
        ..h2::Settings::INITIAL
    },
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

/// The deadline of each exchange but `/late`, and of the close of the server.
const PATIENCE: Duration = Duration::from_secs(10);

/// The most time that the example runs before it fails.
const GUARD: Duration = Duration::from_secs(30);

/// The deadline of `/late`.
const LATE: Duration = Duration::from_millis(200);

/// The body of `/large` and `/cancel`: chunks that are each a view of one 16 KiB region.
const CHUNK: usize = 16 * 1024;
const CHUNKS: usize = 64;
const LARGE: usize = CHUNK * CHUNKS;

/// The chunks that the server can queue before the window of the stream stops it: the chunks
/// that the window holds, and the chunk that waits for the rest of the window. Over HTTP/3, the
/// window of 64 KiB also holds the headers of the frames, so the fourth chunk waits there too.
const WINDOW_CHUNKS: usize = (h2::Settings::INITIAL.initial_window_size as usize).div_ceil(CHUNK);

/// The buffered request body of `/echo`, and the size of the region that the client reads its
/// echo into.
const ECHO: &[u8] = b"one buffered request body";
const READ: usize = 7;

fn main() -> Result<()> {
    // One thread runs the server, the client, each stream, and each deadline.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async { tokio::time::timeout(GUARD, run()).await? })
}

#[expect(clippy::print_stdout, reason = "an example prints the outcome of each case")]
fn report(line: &str) {
    println!("{line}");
}

/// Runs each case: first on one HTTP/2 connection, and then, where QUIC has a binding, on one
/// HTTP/3 connection. The body of `/idle` of each connection waits until the last case of that
/// connection.
async fn run() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (saw, mut seen) = mpsc::unbounded_channel();
    let signals = Arc::new(Signals {
        idle: Notify::new(),
        drain: watch::Sender::new(false),
        large: watch::Sender::new(0),
        saw,
    });
    let (server, config, budget) = serve(listener, &signals)?;
    report(&trust_failure(address).await?);
    let h2 = connect(address, CA).await?;
    cases(&h2, "h2", &signals, &mut seen).await?;
    cfg_select! {
        any(
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
            all(target_os = "macos", target_arch = "aarch64")
        ) => {
            let mut server = server;
            let quic = http3::serve(&mut server, &config, &budget, &signals)?;
            let (endpoint, h3) = http3::run(quic, &signals, &mut seen).await?;
            report(&shutdown(server, h2, Some(h3), &signals).await?);
            endpoint.close(0).await?;
        }
        _ => {
            drop((config, budget));
            report(&shutdown(server, h2, None::<Http2>, &signals).await?);
        }
    }
    Ok(())
}

/// Runs the cases on the connection of `client`, whose protocol is `version`, while the body of
/// its `/idle` waits.
async fn cases<C: Client>(
    client: &C,
    version: &str,
    signals: &Signals,
    seen: &mut mpsc::UnboundedReceiver<Seen>,
) -> Result<()> {
    let (idle, first) = idle(client).await?;
    // The borrow of the negotiated protocol is valid only during the call.
    let selected = client
        .negotiated(|negotiated| negotiated.and_then(|negotiated| negotiated.protocol) == Some(version.as_bytes()));
    check(selected, "TLS selected the version")?;
    report(&format!(
        "{version} idle: TLS selected {version}, /idle got its head and {first} bytes, and then its body waits"
    ));
    report(&partial_io(client, version).await?);
    waits(&idle)?;
    report(&backpressure(client, version, signals).await?);
    waits(&idle)?;
    report(&cancellation(client, version, seen).await?);
    waits(&idle)?;
    report(&timeout(client, version, seen).await?);
    waits(&idle)?;
    signals.idle.notify_one();
    let views = idle.await??;
    let bytes: usize = views.iter().map(|view| view.bytes().len()).sum();
    report(&format!(
        "{version} idle: the rest of /idle came after its release, and the client kept its {bytes} bytes as {} views",
        views.len()
    ));
    Ok(())
}

/// The calls of a client and of its requests that the cases use: the same calls on HTTP/2 and on
/// HTTP/3.
trait Client {
    type Sent: Sent;

    /// Sends `request` with `deadline` for its exchange.
    fn send(
        &self,
        request: &Request<'_>,
        deadline: Deadline,
    ) -> impl Future<Output = core::result::Result<Self::Sent, Error>>;

    /// Gives `read` what the TLS handshake negotiated.
    fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T;

    /// Closes the connection, and waits for its end.
    fn close(self) -> impl Future<Output = core::result::Result<(), Error>>;
}

/// The calls of one request in flight.
trait Sent: Send + 'static {
    fn response(&mut self) -> impl Future<Output = core::result::Result<ResponseHead, Error>>;
    fn next(&mut self) -> impl Future<Output = core::result::Result<Part, Error>> + Send;
    fn read_into<'a>(
        &'a mut self,
        region: &'a mut WriteLoan<Vec<u8>>,
    ) -> impl Future<Output = core::result::Result<Read<'a>, Error>>;
    fn write(&mut self, data: &Lease) -> impl Future<Output = core::result::Result<(), Error>>;
    fn finish(&mut self) -> impl Future<Output = core::result::Result<(), Error>>;
    fn collect(
        &mut self,
        region: &mut WriteLoan<Vec<u8>>,
    ) -> impl Future<Output = core::result::Result<Collect, Error>>;
}

impl Client for Http2 {
    type Sent = rsnetwork_tokio::client::Exchange;

    async fn send(&self, request: &Request<'_>, deadline: Deadline) -> core::result::Result<Self::Sent, Error> {
        Self::send(self, request, deadline).await
    }

    fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
        Self::negotiated(self, read)
    }

    async fn close(self) -> core::result::Result<(), Error> {
        Self::close(self).await
    }
}

/// Gives the calls of `Sent` to the inherent calls of each request type.
macro_rules! sent {
    ($request:ty) => {
        impl Sent for $request {
            async fn response(&mut self) -> core::result::Result<ResponseHead, Error> {
                Self::response(self).await
            }

            async fn next(&mut self) -> core::result::Result<Part, Error> {
                Self::next(self).await
            }

            async fn read_into<'a>(
                &'a mut self,
                region: &'a mut WriteLoan<Vec<u8>>,
            ) -> core::result::Result<Read<'a>, Error> {
                Self::read_into(self, region).await
            }

            async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error> {
                Self::write(self, data).await
            }

            async fn finish(&mut self) -> core::result::Result<(), Error> {
                Self::finish(self).await
            }

            async fn collect(&mut self, region: &mut WriteLoan<Vec<u8>>) -> core::result::Result<Collect, Error> {
                Self::collect(self, region).await
            }
        }
    };
}

sent!(rsnetwork_tokio::client::Exchange);

/// A client that trusts only another root refuses the certificate of the server, and sends no
/// request.
async fn trust_failure(address: SocketAddr) -> Result<String> {
    let client = connect(address, OTHER_CA).await?;
    let refused = refusal(&client).await?;
    check(refused.kind() == Kind::Trust, "a trust failure")?;
    Ok(format!(
        "h2 trust failure: a client that trusts another root refused the server: {}",
        refused.reason()
    ))
}

/// The server sends each part of the buffered request body of `/echo` back as a view of its
/// received region, with no copy. The client reads the echo into a region of 7 bytes, so each
/// read gives a part of it.
async fn partial_io(client: &impl Client, version: &str) -> Result<String> {
    let sent = Lease::from(ECHO);
    // A buffered body is in one region now, so a client can send it again.
    let body = Body::Buffered(sent.clone());
    let request = Request {
        method: Method::POST,
        length: body.length(),
        ..get(b"/echo")?
    };
    let mut echo = client.send(&request, deadline()).await?;
    echo.write(&sent).await?;
    echo.finish().await?;
    echo.response().await?;
    let (mut echoed, mut reads) = (Vec::new(), 0_usize);
    let mut region = WriteLoan::new(Vec::with_capacity(READ));
    loop {
        match echo.read_into(&mut region).await? {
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
        "{version} partial I/O: the server echoed the buffered body of /echo as views, and the client read its {} \
         bytes in {reads} reads of at most {READ} bytes",
        echoed.len()
    ))
}

/// The client does not read `/large` at first. The server queues chunks until the window of the
/// stream is full, and its next write waits, while `/quick` completes on the same connection.
/// Then the client counts each byte of the one-shot body as it comes, and keeps none of them.
async fn backpressure(client: &impl Client, version: &str, signals: &Signals) -> Result<String> {
    signals.large.send_replace(0);
    let mut queued = signals.large.subscribe();
    let mut large = client.send(&get(b"/large")?, deadline()).await?;
    large.response().await?;
    queued.wait_for(|&queued| queued >= WINDOW_CHUNKS).await?;
    quick(client).await?;
    check(
        *queued.borrow() == WINDOW_CHUNKS,
        "the server waits for the window of /large",
    )?;
    let mut bytes = 0_usize;
    loop {
        match large.next().await? {
            // The read gives the credit of the bytes back to the server, and the view drops here.
            Part::Data(view) => bytes = bytes.saturating_add(view.bytes().len()),
            Part::End(Outcome::Complete(None)) => break,
            Part::End(outcome) => return Err(format!("/large did not complete: {outcome:?}").into()),
        }
    }
    check(bytes == LARGE, "the client counted each byte of /large")?;
    Ok(format!(
        "{version} backpressure: /large waited for its window after {WINDOW_CHUNKS} of {CHUNKS} chunks, /quick \
         completed meanwhile, and the client counted its {bytes} bytes with no collection"
    ))
}

/// The client drops the exchange of `/cancel` after its first part. The stream resets, the
/// server sees it, and the connection goes on.
async fn cancellation(client: &impl Client, version: &str, seen: &mut mpsc::UnboundedReceiver<Seen>) -> Result<String> {
    let mut cancel = client.send(&get(b"/cancel")?, deadline()).await?;
    cancel.response().await?;
    check(
        matches!(cancel.next().await?, Part::Data(_)),
        "the first part of /cancel",
    )?;
    drop(cancel);
    quick(client).await?;
    let saw = seen.recv().await.ok_or("the server ended")?;
    check(
        matches!(saw, Seen::Cancel(Kind::Partial)),
        "the server saw the reset of /cancel",
    )?;
    Ok(format!(
        "{version} early cancellation: the client dropped /cancel after its first part, the server saw the reset, \
         and /quick completed after it"
    ))
}

/// The client sends part of the request body of `/late`, and then calls nothing on its stream.
/// At its deadline, the connection resets the stream, while only `/idle` awaits a call.
async fn timeout(client: &impl Client, version: &str, seen: &mut mpsc::UnboundedReceiver<Seen>) -> Result<String> {
    // A request body of no known length, which the client never ends.
    let request = Request {
        method: Method::POST,
        length: None,
        ..get(b"/late")?
    };
    let mut late = client.send(&request, Clock.deadline(LATE)).await?;
    late.write(&Lease::from(&b"late"[..])).await?;
    let saw = seen.recv().await.ok_or("the server ended")?;
    // The code of a cancelled stream: `CANCEL` on HTTP/2, and `H3_REQUEST_CANCELLED` on HTTP/3.
    let cancel = match version {
        "h2" => u64::from(ErrorCode::CANCEL.0),
        _ => rsnetwork::h3::Code::RequestCancelled as u64,
    };
    check(
        matches!(saw, Seen::Late(Outcome::Reset(Some(code))) if code == cancel),
        "the server saw the reset of /late",
    )?;
    let error = late.response().await.err().ok_or("/late has a response")?;
    check(error.kind() == Kind::Deadline, "/late met its deadline")?;
    Ok(format!(
        "{version} timeout: the deadline reset /late while no call of /late ran, the server saw the reset, and the \
         next call of /late gave Kind::Deadline"
    ))
}

/// The close of the server waits for `/drain` of each connection, which is in flight, and each
/// connection refuses a new request. Then the clients end their connections, and the close joins
/// each task of the server.
async fn shutdown<C: Client>(server: Server, h2: Http2, h3: Option<C>, signals: &Signals) -> Result<String> {
    let mut drains = (h2.send(&get(b"/drain")?, deadline()).await?, None);
    drains.0.response().await?;
    if let Some(h3) = &h3 {
        let mut drain = h3.send(&get(b"/drain")?, deadline()).await?;
        drain.response().await?;
        drains.1 = Some(drain);
    }
    let mut closing = pin!(server.close(Clock.deadline(PATIENCE)));
    // The first poll of the close stops the accepts, and each connection starts to drain.
    let waiting = poll_fn(|cx| Poll::Ready(closing.as_mut().poll(cx).is_pending())).await;
    check(waiting, "the close waits for /drain")?;
    // The server did not process the request, so the client can send it on a new connection.
    let mut refused = vec![refusal(&h2).await?];
    if let Some(h3) = &h3 {
        refused.push(refusal(h3).await?);
    }
    for refused in refused {
        check(
            matches!(refused.kind(), Kind::Misuse | Kind::Overload),
            "a new request after the close is not processed",
        )?;
    }
    signals.drain.send_replace(true);
    drained(&mut drains.0).await?;
    if let Some(drain) = &mut drains.1 {
        drained(drain).await?;
    }
    drop(drains);
    // The HTTP/2 connection of the trust failure ended with its error. The HTTP/3 one ended in
    // its handshake, before the server accepted it.
    let expected = Report {
        accepted: 2 + u64::from(h3.is_some()),
        refused: 0,
        failed: 1,
        aborted: 0,
    };
    h2.close().await?;
    if let Some(h3) = h3 {
        h3.close().await?;
    }
    let closed = closing.await;
    check(closed == expected, "the report of the server")?;
    Ok(format!(
        "shutdown: the close waited for /drain of each connection and refused a new request, the clients released, \
         and the report counts {} accepted, {} failed, {} aborted",
        closed.accepted, closed.failed, closed.aborted
    ))
}

/// Collects the body of `/drain`.
async fn drained(drain: &mut impl Sent) -> Result<()> {
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    let collected = drain.collect(&mut region).await?;
    check(
        matches!(collected, Collect::Complete(None)) && region.filled() == b"drained",
        "/drain completed",
    )
}

/// Sends `/quick` and collects its small body.
async fn quick(client: &impl Client) -> Result<()> {
    let mut quick = client.send(&get(b"/quick")?, deadline()).await?;
    quick.response().await?;
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    let collected = quick.collect(&mut region).await?;
    check(
        matches!(collected, Collect::Complete(None)) && region.filled() == b"quick",
        "/quick completed",
    )
}

/// Sends `/quick`, and gives the error of a request that the client or the server refused.
async fn refusal(client: &impl Client) -> Result<Error> {
    match client.send(&get(b"/quick")?, deadline()).await {
        Err(error) => Ok(error),
        Ok(mut exchange) => Ok(exchange.response().await.err().ok_or("the request has a response")?),
    }
}

/// The task that reads the rest of the body of `/idle`. It gives each part of the body as a view.
type Idle = JoinHandle<Result<Vec<Lease>>>;

/// Sends `/idle`, and reads its head and the first part of its body. Then a task of its own reads
/// the rest, and keeps each part as a view. Gives the task and the bytes of the first part.
async fn idle(client: &impl Client) -> Result<(Idle, usize)> {
    let mut idle = client.send(&get(b"/idle")?, deadline()).await?;
    idle.response().await?;
    let Part::Data(first) = idle.next().await? else {
        return Err("/idle has no first part".into());
    };
    let bytes = first.bytes().len();
    let task = tokio::spawn(async move {
        let mut views = vec![first];
        loop {
            match idle.next().await? {
                // An owned view keeps its received region after the call, with no copy.
                Part::Data(view) => views.push(view),
                Part::End(Outcome::Complete(None)) => return Ok(views),
                Part::End(outcome) => return Err(format!("/idle did not complete: {outcome:?}").into()),
            }
        }
    });
    Ok((task, bytes))
}

/// The body of `/idle` still waits for its release.
fn waits(idle: &Idle) -> Result<()> {
    check(!idle.is_finished(), "the body of /idle waits")
}

/// The error of a step whose receiver ended.
const ENDED: Error = Error::new(Kind::Cancelled, "the example ended");

/// What the cases and the handlers of the server share.
#[derive(Debug)]
struct Signals {
    /// Releases the rest of the body of `/idle`.
    idle: Notify,
    /// Releases the body of `/drain` of each connection.
    drain: watch::Sender<bool>,
    /// The chunks of `/large` that the server queued.
    large: watch::Sender<usize>,
    /// What the server saw of each stream that the client ended.
    saw: mpsc::UnboundedSender<Seen>,
}

/// What the server saw of a stream that the client ended.
#[derive(Debug)]
enum Seen {
    /// A write of `/cancel` refused with this kind.
    Cancel(Kind),
    /// The request body of `/late` ended with this outcome.
    Late(Outcome),
}

/// Serves HTTP/2 over TLS on `listener`: each request runs [`handle`] in a task of its own. Gives
/// the server, its TLS configuration, which also offers `h3`, and its budget.
fn serve(listener: TcpListener, signals: &Arc<Signals>) -> Result<(Server, ServerConfig, Budget)> {
    let (chain, key) = SERVER;
    let budget = budget()?;
    let config = ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec())?,
        },
        client_roots: None,
        protocols: &[b"h2", b"h3"],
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
            time: Duration::from_secs(5),
            bytes: 64 * 1024,
        },
        cleartext: Cleartext::Http2,
    };
    let pools = pools(&budget);
    let make = {
        let (config, budget) = (config.clone(), budget.clone());
        move || server::Http::tls(&config, (limits, TLS), Clock.domain(), &budget)
    };
    let signals = Arc::clone(signals);
    let handler = move |exchange| handle(exchange, Arc::clone(&signals));
    Ok((
        Server::serve(listener, CONNECTIONS, pools, make, handler),
        config,
        budget,
    ))
}

/// Serves one request on its route.
async fn handle(mut exchange: Exchange, signals: Arc<Signals>) -> core::result::Result<(), Error> {
    let target = exchange.head().target().as_bytes().to_vec();
    match target.as_slice() {
        b"/idle" => {
            exchange.respond(&ok(Some(8))).await?;
            exchange.write(&Lease::from(&b"idle"[..])).await?;
            signals.idle.notified().await;
            exchange.write(&Lease::from(&b"done"[..])).await?;
            exchange.finish().await
        }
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
                signals.large.send_replace(queued);
            }
            exchange.finish().await
        }
        b"/cancel" => {
            exchange.respond(&ok(None)).await?;
            let chunk = chunk();
            for _ in 0..CHUNKS {
                if let Err(error) = exchange.write(&chunk).await {
                    return signals.saw.send(Seen::Cancel(error.kind())).map_err(|_| ENDED);
                }
            }
            exchange.finish().await
        }
        b"/late" => loop {
            if let Part::End(outcome) = exchange.next().await? {
                return signals.saw.send(Seen::Late(outcome)).map_err(|_| ENDED);
            }
        },
        b"/drain" => {
            exchange.respond(&ok(Some(7))).await?;
            signals
                .drain
                .subscribe()
                .wait_for(|&drain| drain)
                .await
                .map_err(|_| ENDED)?;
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

/// A client for `server.test` at `address` that trusts only `root`.
async fn connect(address: SocketAddr, root: &[u8]) -> Result<Http2> {
    let budget = budget()?;
    let config = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[CertificateDer::from(root.to_vec())]),
        identity: None,
        protocols: &[b"h2"],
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
    let core = client::Http2::tls(&config, NAME, (limits, TLS), Clock.domain(), &budget)?;
    let stream = TcpStream::connect(address).await?;
    Ok(Http2::new(core, stream, pools(&budget))?)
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

/// One chunk of `/large` and `/cancel`. Each write queues a view of it, with no copy.
fn chunk() -> Lease {
    Lease::from(vec![b'x'; CHUNK])
}

fn deadline() -> Deadline {
    Clock.deadline(PATIENCE)
}

/// The budget of one side, which pays for its connections and its TLS configuration.
fn budget() -> Result<Budget> {
    Ok(Budget::new(NonZeroU64::new(1 << 24).ok_or("zero budget")?))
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

/// HTTP/3 on a QUIC endpoint of loopback, on the targets where QUIC has a binding.
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod http3 {
    use std::net::UdpSocket;

    use rsnetwork::h3;
    use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
    use rsnetwork_tokio::quic::{Endpoint, Http3Client, Http3Request, Settings};

    use super::*;

    /// Each HTTP/3 connection: at most 100 requests, and request and response bodies of `BODY`.
    pub(super) const H3: Settings = Settings {
        limits: h3::Limits {
            requests: 100,
            field_section_bytes: 16 * 1024,
            blocked_bytes: 256 * 1024,
            control_bytes: 4096,
            decoder: rsnetwork::qpack::Limits {
                table_bytes: 4096,
                blocked_streams: 16,
                list_bytes: 16 * 1024,
                work: 64 * 1024,
            },
            encoder: rsnetwork::qpack::EncoderLimits {
                table_bytes: 4096,
                sections: 100,
            },
        },
        body_bytes: BODY.body_bytes,
    };

    /// Each QUIC connection. The client gives each stream the window of the initial window of HTTP/2,
    /// so `/large` waits for it after as many chunks on both versions.
    pub(super) const QUIC: quic::Limits = quic::Limits {
        stream_bytes_max: 64 * 1024,
        ..quic::Limits::DEFAULT
    };

    /// The receive slots of a QUIC endpoint: on Linux, one coalesced receive fills up to 64 KiB.
    const DATAGRAM_SLOT: Layout = Layout::new::<[u8; 64 * 1024]>();

    impl Client for Http3Client {
        type Sent = Http3Request;

        async fn send(&self, request: &Request<'_>, deadline: Deadline) -> core::result::Result<Self::Sent, Error> {
            Self::send(self, request, deadline).await
        }

        fn negotiated<T>(&self, read: impl FnOnce(Option<Negotiated<'_>>) -> T) -> T {
            Self::negotiated(self, read)
        }

        async fn close(self) -> core::result::Result<(), Error> {
            Self::close(self).await
        }
    }

    sent!(Http3Request);

    /// Serves HTTP/3 on a QUIC endpoint of loopback with the handler of `server`, which `config`
    /// offers with ALPN `h3`. Gives the address of the endpoint.
    pub(super) fn serve(
        server: &mut Server,
        config: &ServerConfig,
        budget: &Budget,
        signals: &Arc<Signals>,
    ) -> Result<SocketAddr> {
        let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT)?);
        let listener = quic::Endpoint::new(config, keys, 0, EndpointLimits::default(), QUIC, budget)?;
        let endpoint = Endpoint::http3_server(UdpSocket::bind("127.0.0.1:0")?, listener, H3, quic_pools(budget))?;
        let address = endpoint.local_addr();
        let signals = Arc::clone(signals);
        server.serve_http3(endpoint, Duration::from_secs(60), move |exchange| {
            handle(exchange, Arc::clone(&signals))
        });
        Ok(address)
    }

    /// The trust failure and each case over HTTP/3, on the endpoint at `address`. Gives the
    /// client endpoint and the connection of the cases.
    pub(super) async fn run(
        address: SocketAddr,
        signals: &Signals,
        seen: &mut mpsc::UnboundedReceiver<Seen>,
    ) -> Result<(Endpoint, Http3Client)> {
        let endpoint = Endpoint::client(UdpSocket::bind("127.0.0.1:0")?, quic_pools(&budget()?))?;
        let refused = connect(&endpoint, address, OTHER_CA)
            .await?
            .err()
            .ok_or("a client that trusts another root connected")?;
        check(refused.kind() == Kind::Trust, "a trust failure")?;
        report(&format!(
            "h3 trust failure: a client that trusts another root refused the server: {}",
            refused.reason()
        ));
        let h3 = connect(&endpoint, address, CA).await??;
        cases(&h3, "h3", signals, seen).await?;
        Ok((endpoint, h3))
    }

    /// A client of HTTP/3 on `endpoint` for `server.test` at `address` that trusts only `root`. Gives
    /// the error of the connection in the inner result.
    async fn connect(
        endpoint: &Endpoint,
        address: SocketAddr,
        root: &[u8],
    ) -> Result<core::result::Result<Http3Client, Error>> {
        let budget = budget()?;
        let config = ClientConfig::new(ClientOptions {
            profile: Default::default(),
            trust: Trust::Roots(&[CertificateDer::from(root.to_vec())]),
            identity: None,
            protocols: &[b"h3"],
            resumption: Resumption::Off,
            budget: &budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Default::default(),
        })?;
        let path = endpoint.path(address)?;
        let core = quic::Connection::client(&config, NAME, path, QUIC, &budget, Clock.now())?;
        Ok(endpoint.connect_http3(core, H3).await)
    }

    fn quic_pools(budget: &Budget) -> Pools {
        Pools::new(budget, SLOTS, DATAGRAM_SLOT)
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
