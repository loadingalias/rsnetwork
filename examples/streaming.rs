//! Streaming over HTTP/1.1 and TLS 1.3 on the caller-driven host. This program drives a client and
//! a server from its own loop. Each one is a connection of the core on a nonblocking
//! `std::net::TcpStream`, through `rsnetwork::host::Tcp`. In each turn, the loop accepts, calls
//! each connection, runs the handler of each request one step, pumps each socket, and waits. Each
//! case shows one rule of a streaming body: a trust failure, partial I/O, backpressure, an early
//! cancellation, a deadline, and the close of the server.
//!
//! Run it with `cargo run --example streaming --features tcp`. Each case checks its outcome and
//! prints one line. The page `docs/content/caller-driven-streaming-example.md` tells what each case
//! shows.

use core::alloc::Layout;
use core::error::Error as StdError;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rsnetwork::body::{Body, Collect, Outcome, Part, Read};
use rsnetwork::buffer::{Buffer as _, Lease, Pool, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Error, Kind, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::host::{Io as _, Next, Tcp};
use rsnetwork::message::{RequestHead, Stream};
use rsnetwork::server::{self, Cleartext, Linger, Response};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer,
    Resumption, ServerConfig, ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Method, Status, Target};

type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

/// The certificates of the tests of the repository: the root `ca`, the certificate of
/// `server.test` that `ca` signs, and its key. `other-ca` is a root that signs neither.
const CA: &[u8] = include_bytes!("../tests/tls/ca.der");
const OTHER_CA: &[u8] = include_bytes!("../tests/tls/other-ca.der");
const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../tests/tls/server.der"),
    include_bytes!("../tests/tls/server.key.der"),
);
const NAME: &str = "server.test";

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

const TLS: tls::Limits = tls::Limits {
    input_bytes: 32 * 1024,
    key_records_max: u64::MAX,
    turn: TURN,
};

/// The receive regions of the loop, which each of its sockets uses: each one holds a whole TLS
/// record.
const SLOTS: NonZeroU32 = NonZeroU32::new(64).expect("not zero");
const SLOT: Layout = Layout::new::<[u8; tls::RECORD_BYTES_MAX]>();

/// The deadline of each exchange but `/late`, and of the close of the server.
const PATIENCE: Duration = Duration::from_secs(10);

/// The most time that the example runs before it fails.
const GUARD: Duration = Duration::from_secs(60);

/// The longest wait between two turns. The standard library has no readiness poller: a real loop
/// waits in epoll or kqueue for the sockets, as each `Next::Wait` says, or for its deadline.
const POLL: Duration = Duration::from_millis(1);

/// The time that the client reads nothing of `/large`.
const PAUSE: Duration = Duration::from_millis(300);

/// The deadline of `/late`, and the part of its body that the server sends before it waits.
const LATE: Duration = Duration::from_millis(200);
const LATE_PART: &[u8] = b"0123456789";

/// The bodies of `/large`, `/cancel`, and `/late`: views of one 16 KiB region. 16 MiB is more
/// than the output queue, the kernel buffers, and the regions of the client can hold together.
const CHUNK: usize = 16 * 1024;
const CHUNKS: usize = 1024;
const LARGE: usize = CHUNK * CHUNKS;

/// The buffered request body of `/echo`, and the size of the region that the client reads its
/// echo into.
const ECHO: &[u8] = b"one buffered request body";
const READ: usize = 7;

fn main() -> Result<()> {
    let mut host = Host::new()?;
    report(&host.trust_failure()?);
    let mut client = host.connect(CA)?;
    report(&host.partial_io(&mut client)?);
    report(&host.backpressure(&mut client)?);
    report(&host.cancellation(client)?);
    report(&host.timeout()?);
    report(&host.shutdown()?);
    Ok(())
}

#[expect(clippy::print_stdout, reason = "an example prints the outcome of each case")]
fn report(line: &str) {
    println!("{line}");
}

/// The loop: the clock, the receive regions, the server, and what its handlers share with the
/// cases.
struct Host {
    clock: ClockDomain,
    start: std::time::Instant,
    pool: Pool,
    config: ServerConfig,
    /// The listener of the server, until its close.
    listener: Option<TcpListener>,
    address: SocketAddr,
    /// The connections of the server.
    peers: Vec<Peer>,
    /// The connections that the server accepted, and those of them that ended with an error.
    accepted: u64,
    failed: u64,
    signals: Signals,
}

/// One connection of the server, and the handler of each of its requests.
struct Peer {
    tcp: Tcp,
    http: server::Http,
    routes: Vec<Route>,
    /// The connection or one of its handlers ended with an error.
    failed: bool,
}

/// One connection of a client.
struct Client {
    tcp: Tcp,
    http: client::Http1,
}

/// What the cases and the handlers share.
#[derive(Default)]
struct Signals {
    /// The chunks of `/large` that the output queue took.
    queued: usize,
    /// Releases the rest of `/late`.
    late: bool,
    /// Releases the body of `/drain`.
    drain: bool,
    /// What the server saw of the last exchange that the client ended.
    seen: Option<Seen>,
}

/// What the server saw of an exchange that the client ended: the refusal of its next write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Cancel(Kind),
    Late(Kind),
}

/// What a body read gave, with no borrow of the client.
enum Step {
    Bytes(usize),
    Complete,
    Other(String),
}

impl Host {
    fn new() -> Result<Self> {
        let budget = budget()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            clock: ClockDomain::new(1, Suspend::Pauses),
            start: std::time::Instant::now(),
            pool: Pool::new(&budget, SLOTS, SLOT).map_err(|_| "the budget refused the receive regions")?,
            config: server_config()?,
            address: listener.local_addr()?,
            listener: Some(listener),
            peers: Vec::new(),
            accepted: 0,
            failed: 0,
            signals: Signals::default(),
        })
    }

    /// The time of the monotonic clock of the loop.
    fn now(&self) -> Instant {
        let nanos = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Instant::new(self.clock, nanos)
    }

    fn deadline(&self, after: Duration) -> Deadline {
        let nanos = u64::try_from(after.as_nanos()).unwrap_or(u64::MAX);
        Deadline::at(Instant::new(self.clock, self.now().as_nanos().saturating_add(nanos)))
    }

    /// A client for `server.test` that trusts only `root`.
    fn connect(&self, root: &[u8]) -> Result<Client> {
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
        Ok(Client {
            tcp: Tcp::new(TcpStream::connect(self.address)?)?,
            http: client::Http1::tls(&config, NAME, (limits, TLS), self.clock, &budget)?,
        })
    }

    /// A client that trusts only another root refuses the certificate of the server, and sends no
    /// request.
    fn trust_failure(&mut self) -> Result<String> {
        let mut client = self.connect(OTHER_CA)?;
        let request = get(b"/quick")?;
        let deadline = self.deadline(PATIENCE);
        let refused = match self.until(&mut client, |http, now| {
            Ok(http.send(&request, deadline, now)?.then_some(()))
        })? {
            Err(error) => error,
            Ok(()) => self
                .until(&mut client, client::Http1::response)?
                .err()
                .ok_or("the request has a response")?,
        };
        check(refused.kind() == Kind::Trust, "a trust failure")?;
        // A close before the release resets the connection.
        let _unsent = client.tcp.close(&client.http);
        Ok(format!(
            "trust failure: a client that trusts another root refused the server: {}",
            refused.reason()
        ))
    }

    /// The server sends each part of the buffered request body of `/echo` back as a view of its
    /// received region, with no copy. The client reads the echo into a region of 7 bytes, so each
    /// read gives a part of it.
    fn partial_io(&mut self, client: &mut Client) -> Result<String> {
        let sent = Lease::from(ECHO);
        // A buffered body is in one region now, so a client can send it again.
        let body = Body::Buffered(sent.clone());
        let request = Request {
            method: Method::POST,
            length: body.length(),
            ..get(b"/echo")?
        };
        let deadline = self.deadline(PATIENCE);
        self.until(client, |http, now| {
            Ok(http.send(&request, deadline, now)?.then_some(()))
        })??;
        self.until(client, |http, now| queued(http.write(&sent, now)))??;
        self.until(client, |http, now| queued(http.finish(now)))??;
        self.until(client, client::Http1::response)??;
        let (mut echoed, mut reads) = (Vec::new(), 0_usize);
        let mut region = WriteLoan::new(Vec::with_capacity(READ));
        loop {
            match self.read(client, &mut region)? {
                Step::Bytes(count) => {
                    check(count <= READ, "a read fits its region")?;
                    echoed.extend_from_slice(region.filled());
                    reads = reads.saturating_add(1);
                    let mut bytes = region.into_inner();
                    bytes.clear();
                    region = WriteLoan::new(bytes);
                }
                Step::Complete => break,
                Step::Other(read) => return Err(format!("the echo did not complete: {read}").into()),
            }
        }
        check(echoed == ECHO, "the echo holds each byte of the request body")?;
        Ok(format!(
            "partial I/O: the server echoed the buffered body of /echo as views, and the client read its {} bytes \
             in {reads} reads of at most {READ} bytes",
            echoed.len()
        ))
    }

    /// The client reads nothing of `/large` at first, so the writes of the server refuse with
    /// `Kind::Overload` before its last chunk. Then the client counts each byte of the one-shot
    /// body as it comes, and keeps none of them.
    fn backpressure(&mut self, client: &mut Client) -> Result<String> {
        let request = get(b"/large")?;
        let deadline = self.deadline(PATIENCE);
        self.until(client, |http, now| {
            Ok(http.send(&request, deadline, now)?.then_some(()))
        })??;
        self.until(client, client::Http1::response)??;
        let paused = std::time::Instant::now();
        while paused.elapsed() < PAUSE {
            self.turn(client)?;
        }
        check(self.signals.queued < CHUNKS, "the writes of /large wait for the client")?;
        let mut bytes = 0_usize;
        loop {
            match self.until(client, client::Http1::next)?? {
                // The view drops here, and its received region goes back to the pool.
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
    fn cancellation(&mut self, mut client: Client) -> Result<String> {
        let deadline = self.deadline(PATIENCE);
        let cancel = get(b"/cancel")?;
        self.until(&mut client, |http, now| {
            Ok(http.send(&cancel, deadline, now)?.then_some(()))
        })??;
        self.until(&mut client, client::Http1::response)??;
        check(
            matches!(self.until(&mut client, client::Http1::next)??, Part::Data(_)),
            "the first part of /cancel",
        )?;
        client.http.cancel();
        let quick = get(b"/quick")?;
        let refused = self
            .until(&mut client, |http, now| {
                Ok(http.send(&quick, deadline, now)?.then_some(()))
            })?
            .err()
            .ok_or("the connection carried another request")?;
        check(refused.kind() == Kind::Misuse, "the connection ended")?;
        // The connection ended, so the close resets it.
        let _unsent = client.tcp.close(&client.http);
        let seen = self.seen()?;
        check(
            seen == Seen::Cancel(Kind::Partial),
            "the server saw the reset of /cancel",
        )?;
        Ok(format!(
            "early cancellation: the client left /cancel after its first part, its next request refused: {}; and the \
             next write of the server refused with Kind::Partial",
            refused.reason()
        ))
    }

    /// The server sends 10 bytes of `/late` and then waits. The deadline of the exchange comes
    /// while the client reads, and the client keeps the 10 bytes that came.
    fn timeout(&mut self) -> Result<String> {
        let mut client = self.connect(CA)?;
        let request = get(b"/late")?;
        // Drive this client's clock explicitly. A scheduling delay during TLS must not
        // move the deadline from the body read to the handshake.
        let now = self.now();
        let deadline = Deadline::at(now.checked_add(LATE)?);
        self.until(&mut client, |http, _| {
            Ok(http.send(&request, deadline, now)?.then_some(()))
        })??;
        self.until(&mut client, |http, _| http.response(now))??;
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        let waiting = self.until(&mut client, |http, _| {
            Ok(match http.read_into(now, &mut region)? {
                Read::Bytes(_) => None,
                Read::Wait if region.filled().len() < LATE_PART.len() => None,
                step => Some(matches!(step, Read::Wait)),
            })
        })??;
        check(waiting, "/late waits for the rest of the body")?;
        let expired = client
            .http
            .read_into(deadline.instant(), &mut region)
            .err()
            .ok_or("/late has more bytes")?;
        check(expired.kind() == Kind::Deadline, "/late met its deadline")?;
        let delivered = client.http.delivered();
        check(
            usize::try_from(delivered).ok() == Some(LATE_PART.len()) && region.filled() == LATE_PART,
            "the client kept the part that came",
        )?;
        let closed = self
            .close(client, deadline.instant())?
            .err()
            .ok_or("the close forgot the deadline")?;
        check(closed.kind() == Kind::Deadline, "the close gives the deadline")?;
        self.signals.late = true;
        let seen = self.seen()?;
        check(seen == Seen::Late(Kind::Partial), "the server saw the end of /late")?;
        Ok(format!(
            "timeout: the deadline of /late came during a read after {delivered} bytes, the client kept them, and its \
             close gave Kind::Deadline"
        ))
    }

    /// The close of the server waits for `/drain`, which is in flight. Then the client reads its body
    /// and ends its connection, and the server releases each connection.
    fn shutdown(&mut self) -> Result<String> {
        let mut client = self.connect(CA)?;
        let request = get(b"/drain")?;
        let deadline = self.deadline(PATIENCE);
        self.until(&mut client, |http, now| {
            Ok(http.send(&request, deadline, now)?.then_some(()))
        })??;
        self.until(&mut client, client::Http1::response)??;
        // The close stops the accepts, and each connection starts to drain.
        self.listener = None;
        let (deadline, now) = (self.deadline(PATIENCE), self.now());
        for peer in &mut self.peers {
            // A connection that ended refuses the shutdown.
            let _refused = peer.http.shutdown(deadline, now);
        }
        self.turn(&mut client)?;
        check(!self.peers.is_empty(), "the close waits for /drain")?;
        self.signals.drain = true;
        let mut region = WriteLoan::new(Vec::with_capacity(16));
        let collected = self.until(&mut client, |http, now| match http.collect(now, &mut region)? {
            Collect::More => Ok(None),
            collected => Ok(Some(collected)),
        })??;
        check(
            matches!(collected, Collect::Complete(None)) && region.filled() == b"drained",
            "/drain completed",
        )?;
        self.close(client, self.now())??;
        while !self.peers.is_empty() {
            self.serve()?;
            std::thread::sleep(POLL);
        }
        // The connections of the trust failure, of `/cancel`, and of `/late` ended with errors.
        check(
            (self.accepted, self.failed) == (4, 3),
            "the server counts each connection",
        )?;
        Ok(format!(
            "shutdown: the close waited for /drain, the client released, and the server counts {} accepted and {} \
             failed",
            self.accepted, self.failed
        ))
    }

    /// Calls `call` on the client in each turn until it gives a value or refuses. Gives the
    /// refusal of the call apart from an error of the loop.
    fn until<T>(
        &mut self,
        client: &mut Client,
        mut call: impl FnMut(&mut client::Http1, Instant) -> core::result::Result<Option<T>, Error>,
    ) -> Result<core::result::Result<T, Error>> {
        loop {
            let now = self.now();
            match call(&mut client.http, now) {
                Ok(Some(value)) => return Ok(Ok(value)),
                Ok(None) => self.turn(client)?,
                Err(error) => return Ok(Err(error)),
            }
        }
    }

    /// Reads the next bytes of the response body into `region`, or its end.
    fn read(&mut self, client: &mut Client, region: &mut WriteLoan<Vec<u8>>) -> Result<Step> {
        Ok(self.until(client, |http, now| {
            Ok(match http.read_into(now, region)? {
                Read::Wait => None,
                Read::Bytes(count) => Some(Step::Bytes(count)),
                Read::Done(Outcome::Complete(None)) => Some(Step::Complete),
                read => Some(Step::Other(format!("{read:?}"))),
            })
        })??)
    }

    /// Closes `client`, and drives it until its release. Gives its end.
    fn close(&mut self, mut client: Client, now: Instant) -> Result<core::result::Result<(), Error>> {
        let closed = client.http.close(now);
        let end = loop {
            if let Some(end) = client.http.release() {
                break end;
            }
            self.turn(&mut client)?;
        };
        check(client.tcp.close(&client.http).is_empty(), "each output went")?;
        Ok(closed.and(end))
    }

    /// Runs the server until it saw the end of the exchange that the client ended.
    fn seen(&mut self) -> Result<Seen> {
        loop {
            if let Some(seen) = self.signals.seen.take() {
                return Ok(seen);
            }
            check(self.start.elapsed() < GUARD, "the example ended before its guard")?;
            if !self.serve()? {
                std::thread::sleep(POLL);
            }
        }
    }

    /// One turn of the loop: the server, and then the socket of `client`. It waits when no
    /// connection has more work now.
    fn turn(&mut self, client: &mut Client) -> Result<()> {
        check(self.start.elapsed() < GUARD, "the example ended before its guard")?;
        let mut now = self.serve()?;
        now |= client.tcp.pump(&mut client.http, &mut self.pool)? == Next::Now;
        if !now {
            std::thread::sleep(POLL);
        }
        Ok(())
    }

    /// One turn of the server: it accepts, calls each connection, runs each handler one step, and
    /// pumps each socket. It releases each connection that ended. Gives whether a connection has
    /// more work now.
    fn serve(&mut self) -> Result<bool> {
        while let Some(listener) = &self.listener {
            match listener.accept() {
                Ok((stream, _)) => {
                    let http = server::Http::tls(&self.config, (server_limits(), TLS), self.clock, &budget()?)?;
                    self.peers.push(Peer {
                        tcp: Tcp::new(stream)?,
                        http,
                        routes: Vec::new(),
                        failed: false,
                    });
                    self.accepted = self.accepted.saturating_add(1);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        let now = self.now();
        let mut again = false;
        let Self {
            peers, pool, signals, ..
        } = self;
        for peer in peers.iter_mut() {
            loop {
                match peer.http.request(now) {
                    Ok(Some((stream, head))) => peer.routes.push(Route::new(stream, &head)),
                    Ok(None) => break,
                    Err(_) => {
                        peer.failed = true;
                        break;
                    }
                }
            }
            let Peer {
                tcp,
                http,
                routes,
                failed,
            } = peer;
            routes.retain_mut(|route| match route.step(http, signals, now) {
                Ok(done) => !done,
                Err(_) => {
                    *failed = true;
                    false
                }
            });
            match tcp.pump(http, pool) {
                Ok(Next::Now) => again = true,
                Ok(_) => {}
                Err(_) => *failed = true,
            }
        }
        // Each connection that ended goes, with its end, after each of its handlers ended: a write
        // after the end refuses, so a handler that waits sees the end in its next step.
        let mut index = 0;
        while index < self.peers.len() {
            let peer = &self.peers[index];
            let Some(closed) = peer.http.release().filter(|_| peer.routes.is_empty()) else {
                index += 1;
                continue;
            };
            let peer = self.peers.swap_remove(index);
            if peer.failed || closed.result.is_err() {
                self.failed = self.failed.saturating_add(1);
            }
            let _unsent = peer.tcp.close(&peer.http);
        }
        Ok(again)
    }
}

/// The handler of one request: its route, and how far its response went.
struct Route {
    stream: Stream,
    path: Path,
    /// The response head went.
    responded: bool,
    /// The chunks of the body that the output queue took.
    written: usize,
    /// A view of the request body of `/echo` that waits for room in the output queue.
    pending: Option<Lease>,
    /// The length of the request body, which `/echo` gives its response.
    length: Option<u64>,
}

/// The routes of the server.
#[derive(Clone, Copy)]
enum Path {
    Quick,
    Echo,
    Large,
    Cancel,
    Late,
    Drain,
    Missing,
}

impl Route {
    fn new(stream: Stream, head: &RequestHead) -> Self {
        let path = match head.target().as_bytes() {
            b"/quick" => Path::Quick,
            b"/echo" => Path::Echo,
            b"/large" => Path::Large,
            b"/cancel" => Path::Cancel,
            b"/late" => Path::Late,
            b"/drain" => Path::Drain,
            _ => Path::Missing,
        };
        Self {
            stream,
            path,
            responded: false,
            written: 0,
            pending: None,
            length: head.length(),
        }
    }

    /// Runs the handler as far as the connection takes it now. Gives whether it is done.
    fn step(
        &mut self,
        http: &mut server::Http,
        signals: &mut Signals,
        now: Instant,
    ) -> core::result::Result<bool, Error> {
        let stream = self.stream;
        let (response, length) = match self.path {
            Path::Quick => (ok(Some(5)), 1),
            Path::Echo => (ok(self.length), 0),
            Path::Large | Path::Cancel | Path::Late => (ok(u64::try_from(LARGE).ok()), CHUNKS),
            Path::Drain => (ok(Some(7)), 1),
            Path::Missing => (
                Response {
                    status: Status::new(404).expect("404 is a status code"),
                    fields: &[],
                    length: Some(0),
                },
                0,
            ),
        };
        if !self.responded {
            self.responded = http.respond(stream, &response, now)?;
            if !self.responded {
                return Ok(false);
            }
        }
        match self.path {
            Path::Missing => {}
            Path::Echo => loop {
                if let Some(view) = self.pending.take()
                    && !written(http.write(stream, &view, now))?
                {
                    self.pending = Some(view);
                    return Ok(false);
                }
                match http.next(stream, now)? {
                    Some(Part::Data(view)) => self.pending = Some(view),
                    Some(Part::End(Outcome::Complete(_))) => break,
                    Some(Part::End(_)) => return Err(Error::new(Kind::Partial, "the body of /echo did not complete")),
                    None => return Ok(false),
                }
            },
            Path::Quick | Path::Drain => {
                if matches!(self.path, Path::Drain) && !signals.drain {
                    return Ok(false);
                }
                let body: &'static [u8] = if matches!(self.path, Path::Drain) {
                    b"drained"
                } else {
                    b"quick"
                };
                while self.written < length {
                    if !written(http.write(stream, &Lease::from(body), now))? {
                        return Ok(false);
                    }
                    self.written += 1;
                }
            }
            Path::Large => {
                // A one-shot body: the server makes its bytes once, in their order.
                let chunk = chunk();
                while self.written < length {
                    if !written(http.write(stream, &chunk, now))? {
                        return Ok(false);
                    }
                    self.written += 1;
                    signals.queued = self.written;
                }
            }
            Path::Cancel | Path::Late => {
                if matches!(self.path, Path::Late) && self.written == 0 {
                    if !written(http.write(stream, &Lease::from(LATE_PART), now))? {
                        return Ok(false);
                    }
                    self.written = 1;
                }
                if matches!(self.path, Path::Late) && !signals.late {
                    return Ok(false);
                }
                let chunk = chunk();
                loop {
                    match http.write(stream, &chunk, now) {
                        Ok(()) => {}
                        Err(error) if error.kind() == Kind::Overload => return Ok(false),
                        Err(error) => {
                            signals.seen = Some(match self.path {
                                Path::Cancel => Seen::Cancel(error.kind()),
                                _ => Seen::Late(error.kind()),
                            });
                            return Err(error);
                        }
                    }
                }
            }
        }
        http.finish(stream, now)?;
        http.close(stream);
        Ok(true)
    }
}

/// Whether the output queue took a write: `false` when it is full, and the handler waits for the
/// transport.
fn written(write: core::result::Result<(), Error>) -> core::result::Result<bool, Error> {
    match write {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == Kind::Overload => Ok(false),
        Err(error) => Err(error),
    }
}

/// A call of the client that queues output, as a value for [`Host::until`]: `None` when the output
/// queue is full.
fn queued(call: core::result::Result<(), Error>) -> core::result::Result<Option<()>, Error> {
    written(call).map(|written| written.then_some(()))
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
        protocols: &[b"http/1.1"],
        resumption: Resumption::Off,
        budget: &budget()?,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?)
}

fn server_limits() -> server::Limits {
    server::Limits {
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
    }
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

/// The budget of one connection or of the loop.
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

#[cfg(test)]
mod tests {
    /// Each case of the example gives its expected outcome.
    #[test]
    fn each_case_gives_its_outcome() {
        super::main().unwrap();
    }
}
