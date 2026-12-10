//! Streaming over HTTP/1.1 and TLS 1.3 on both modes of rsasync, with one handler. One runtime has
//! local workers and movable workers. A local server keeps each connection on one local worker,
//! and a movable server serves each connection in a task that can move between the movable
//! workers. The same handler, written one time, serves each request of both servers. Each case
//! runs one time on each server, with a client of the same mode: in the root of the runtime for
//! the local server, and in a movable task for the movable server.
//!
//! Run it with `cargo run -p rsnetwork-rsasync --example streaming`. Each case checks its outcome
//! and prints one line. The page `docs/content/rsasync-example.md` tells what each case shows.

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn main() -> example::Result<()> {
    example::main()
}

/// The binding runs only where the workers of rsasync run.
#[cfg(not(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn main() -> Result<(), &'static str> {
    Err("the rsasync binding runs only on Linux and macOS, on x86_64 and aarch64")
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod example {
    use core::alloc::Layout;
    use core::error::Error as StdError;
    use core::future::poll_fn;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
    use core::pin::{Pin, pin};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::Poll;
    use core::time::Duration;
    use std::sync::{Arc, Mutex, PoisonError};

    use rsasync::driver::TcpOptions;
    use rsasync::event::Event;
    use rsasync::runtime::{Handle, ReceiveBuffers, Runtime};
    use rsasync::task::{Outcome as TaskOutcome, spawn_movable};
    use rsnetwork::body::{Body, Collect, Outcome, Part, Read};
    use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
    use rsnetwork::capacity::Budget;
    use rsnetwork::client::{self, Request};
    use rsnetwork::drive::{Error, Kind, TurnLimits};
    use rsnetwork::h1::{self, BodyLimits};
    use rsnetwork::h2;
    use rsnetwork::host::Pools;
    use rsnetwork::server::{self, Cleartext, Linger, Response};
    use rsnetwork::time::Deadline;
    use rsnetwork::tls::{
        self, CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer,
        Resumption, ServerConfig, ServerOptions,
    };
    use rsnetwork::value::{Authority, Method, Status, Target};
    use rsnetwork_rsasync::client::Http1 as Client;
    use rsnetwork_rsasync::local::{Accept, Server as LocalServer};
    use rsnetwork_rsasync::movable::Server as MovableServer;
    use rsnetwork_rsasync::server::{Exchange, Report};
    use rsnetwork_rsasync::{Clock, Tcp};

    pub(super) type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

    /// The certificates of the tests of the repository: the root `ca`, the certificate of
    /// `server.test` that `ca` signs, and its key. `other-ca` is a root that signs neither.
    const CA: &[u8] = include_bytes!("../../tests/tls/ca.der");
    const OTHER_CA: &[u8] = include_bytes!("../../tests/tls/other-ca.der");
    const SERVER: (&[u8], &[u8]) = (
        include_bytes!("../../tests/tls/server.der"),
        include_bytes!("../../tests/tls/server.key.der"),
    );
    const NAME: &str = "server.test";

    /// The local workers and the movable workers of the runtime.
    const WORKERS: u32 = 2;

    /// The receive buffers of each worker: each one holds a whole TLS record.
    const RECEIVE_SLOTS: NonZeroU32 = NonZeroU32::new(64).expect("not zero");
    const RECEIVE_SLOT: Layout = Layout::new::<[u8; 17 * 1024]>();

    /// The regions that TLS seals its records into, on each worker.
    const SLOTS: NonZeroU32 = NonZeroU32::new(16).expect("not zero");
    const SLOT: Layout = Layout::new::<[u8; tls::RECORD_BYTES_MAX]>();

    /// The connections of each server: on each local worker, and on the movable pool.
    const CONNECTIONS: NonZeroUsize = NonZeroUsize::new(16).expect("not zero");

    const HEAD: h1::Limits = h1::Limits {
        head_bytes: 8 * 1024,
        fields: 64,
        name_bytes: 64,
        value_bytes: 4 * 1024,
    };

    /// The rest of a body that a client leaves unread drains up to 64 KiB. A longer rest closes
    /// the connection.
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

    /// The receive buffer of each client socket. It keeps the window of the connection small, so
    /// the kernel holds few bytes of a body that the client does not read.
    const CLIENT_RECEIVE_BUFFER: u32 = 64 * 1024;

    /// The deadline of each exchange but `/late`, and of the close of each server.
    const PATIENCE: Duration = Duration::from_secs(10);

    /// The most time that the example runs before it fails.
    const GUARD: Duration = Duration::from_secs(60);

    /// The time that the client reads nothing of `/large`.
    const PAUSE: Duration = Duration::from_millis(300);

    /// The deadline of `/late`, and the part of its body that the server sends before it waits.
    const LATE: Duration = Duration::from_millis(200);
    const LATE_PART: &[u8] = b"0123456789";

    /// The bodies of `/large`, `/cancel`, and `/late`: views of one 16 KiB region. 8 MiB is more
    /// than the send queue, the kernel buffers, and the window of a client can hold together.
    const CHUNK: usize = 16 * 1024;
    const CHUNKS: usize = 512;
    const LARGE: usize = CHUNK * CHUNKS;

    /// The buffered request body of `/echo`, and the size of the region that the client reads its
    /// echo into.
    const ECHO: &[u8] = b"one buffered request body";
    const READ: usize = 7;

    const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    pub(super) fn main() -> Result<()> {
        let runtime = Runtime::builder()
            .local_workers(WORKERS)
            .movable_workers(WORKERS)
            .receive_buffers(Some(ReceiveBuffers::new(RECEIVE_SLOTS, RECEIVE_SLOT)))
            .build()
            .map_err(|error| format!("the runtime did not build: {error:?}"))?;
        let mut handle = runtime.handle().map_err(|_| "the runtime gave no handle")?;
        runtime
            .block_on(guard(run(&mut handle)))
            .map_err(|_| "the root of the runtime ended")??;
        // Each task of the example ended, so the shutdown finds no operation that still runs.
        check(
            !runtime.shutdown().expired(),
            "each operation ended before the shutdown",
        )
    }

    #[expect(clippy::print_stdout, reason = "an example prints the outcome of each case")]
    fn report(mode: &str, line: &str) {
        println!("{mode}: {line}");
    }

    /// Starts both servers, with the same handler, and then runs each case on each of them.
    async fn run(handle: &mut Handle) -> Result<()> {
        let budget = budget()?;
        let config = server_config(&budget)?;
        let make = move || server::Http::tls(&config, (server_limits(), TLS), Clock.domain(), &budget);

        let local_signals = Arc::new(Signals::new());
        let local = {
            let signals = Arc::clone(&local_signals);
            let handler = move |exchange| handle_request(exchange, Arc::clone(&signals));
            let accept = Accept::new(CONNECTIONS);
            LocalServer::serve(handle, LOOPBACK, accept, pools()?, make.clone(), handler)
                .await
                .map_err(|error| format!("the local server did not start: {error}"))?
        };

        let movable_signals = Arc::new(Signals::new());
        let movable = {
            let signals = Arc::clone(&movable_signals);
            let handler = move |exchange| handle_request(exchange, Arc::clone(&signals));
            let binding = rsasync::movable::TcpListener::bind(LOOPBACK, TcpOptions::default())
                .map_err(|_| "the driver refused the bind")?;
            let listener = binding.await.map_err(|_| "the driver ended")??;
            MovableServer::serve(listener, CONNECTIONS, pools()?, make, handler)?
        };

        // The client of the local server runs in the root, on local streams.
        let address = local.local_addr();
        cases::<rsasync::local::TcpStream, _, _>("local", address, local_signals, |deadline| local.close(deadline))
            .await?;

        // The client of the movable server runs in a movable task, on movable streams.
        let address = movable.local_addr();
        let task = spawn_movable(cases::<rsasync::movable::TcpStream, _, _>(
            "movable",
            address,
            movable_signals,
            |deadline| movable.close(deadline),
        ))
        .map_err(|_| "the movable pool took no task")?;
        match task.join().await {
            TaskOutcome::Completed(result) => result,
            _ => Err("the movable task did not complete".into()),
        }
    }

    /// Runs each case against the server at `address` with clients of the mode of `S`, and then
    /// closes the server with `close`.
    async fn cases<S, C, F>(mode: &'static str, address: SocketAddr, signals: Arc<Signals>, close: C) -> Result<()>
    where
        S: Stream,
        C: FnOnce(Deadline) -> F,
        F: Future<Output = Report>,
    {
        report(mode, &trust_failure::<S>(address).await?);
        let mut client = connect::<S>(address, CA).await?;
        report(mode, &partial_io(&mut client).await?);
        report(mode, &backpressure(&mut client, &signals).await?);
        report(mode, &cancellation(client, &signals).await?);
        report(mode, &timeout::<S>(address, &signals).await?);
        report(mode, &shutdown::<S, C, F>(address, &signals, close).await?);
        Ok(())
    }

    /// A client that trusts only another root refuses the certificate of the server, and sends no
    /// request.
    async fn trust_failure<S: Stream>(address: SocketAddr) -> Result<String> {
        let mut client = connect::<S>(address, OTHER_CA).await?;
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
    /// received region, with no copy. The client reads the echo into a region of 7 bytes, so each
    /// read gives a part of it.
    async fn partial_io<S: Tcp>(client: &mut Client<S>) -> Result<String> {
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
            "partial I/O: the server echoed the buffered body of /echo as views, and the client read its {} \
             bytes in {reads} reads of at most {READ} bytes",
            echoed.len()
        ))
    }

    /// The client reads nothing of `/large` at first, so the writes of the server wait before its
    /// last chunk. Then the client counts each byte of the one-shot body as it comes, and keeps
    /// none of them.
    async fn backpressure<S: Tcp>(client: &mut Client<S>, signals: &Signals) -> Result<String> {
        client.send(&get(b"/large")?, deadline()).await?;
        client.response().await?;
        pause(PAUSE).await?;
        let queued = signals.queued.load(Ordering::Relaxed);
        check(queued < CHUNKS, "the writes of /large wait for the client")?;
        let mut bytes = 0_usize;
        loop {
            match client.next().await? {
                // The view drops here, and its received region goes back to the worker.
                Part::Data(view) => bytes = bytes.saturating_add(view.bytes().len()),
                Part::End(Outcome::Complete(None)) => break,
                Part::End(outcome) => return Err(format!("/large did not complete: {outcome:?}").into()),
            }
        }
        check(bytes == LARGE, "the client counted each byte of /large")?;
        check(
            signals.queued.load(Ordering::Relaxed) == CHUNKS,
            "the server wrote each chunk",
        )?;
        Ok(format!(
            "backpressure: the writes of /large waited while the client read nothing, and then the client counted \
             its {bytes} bytes with no collection"
        ))
    }

    /// The client leaves the body of `/cancel` unread after its first part. The rest is longer
    /// than the drain, so the connection carries no other request, and the next write of the
    /// server refuses.
    async fn cancellation<S: Tcp>(mut client: Client<S>, signals: &Signals) -> Result<String> {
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
        let seen = signals.seen().await;
        check(
            seen == Seen::Cancel(Kind::Partial),
            "the server saw the reset of /cancel",
        )?;
        Ok(format!(
            "early cancellation: the client left /cancel after its first part, its next request refused: {}; and \
             the next write of the server refused with Kind::Partial",
            refused.reason()
        ))
    }

    /// The server sends 10 bytes of `/late` and then waits. The deadline of the exchange comes
    /// while the client reads, and the client keeps the 10 bytes that came.
    async fn timeout<S: Stream>(address: SocketAddr, signals: &Signals) -> Result<String> {
        let mut client = connect::<S>(address, CA).await?;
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
        let seen = signals.seen().await;
        check(seen == Seen::Late(Kind::Partial), "the server saw the end of /late")?;
        Ok(format!(
            "timeout: the deadline of /late came during a read after {delivered} bytes, the client kept them, and \
             its close gave Kind::Deadline"
        ))
    }

    /// The close of the server waits for `/drain`, which is in flight. Then the client reads its
    /// body and ends its connection, and the close joins each task of the server.
    async fn shutdown<S, C, F>(address: SocketAddr, signals: &Signals, close: C) -> Result<String>
    where
        S: Stream,
        C: FnOnce(Deadline) -> F,
        F: Future<Output = Report>,
    {
        let mut client = connect::<S>(address, CA).await?;
        client.send(&get(b"/drain")?, deadline()).await?;
        client.response().await?;
        let mut closing = pin!(close(Clock.deadline(PATIENCE)));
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
        check(
            (closed.accepted, closed.refused, closed.failed, closed.aborted) == (4, 0, 3, 0),
            "the report of the server",
        )?;
        Ok(format!(
            "shutdown: the close waited for /drain, the client released, and the report counts {} accepted, {} \
             failed, {} aborted",
            closed.accepted, closed.failed, closed.aborted
        ))
    }

    /// Serves one request on its route. Both servers run this handler: `S` is the stream of the
    /// mode of the server.
    async fn handle_request<S: Tcp>(
        mut exchange: Exchange<S>,
        signals: Arc<Signals>,
    ) -> core::result::Result<(), Error> {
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
                signals.late.wait().await;
                write_until_refused(&mut exchange, &signals, Seen::Late).await
            }
            b"/drain" => {
                exchange.respond(&ok(Some(7))).await?;
                signals.drain.wait().await;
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

    /// Writes chunks until a write refuses, after the client ended the exchange, and tells the
    /// client what the server saw. Gives the refusal.
    async fn write_until_refused<S: Tcp>(
        exchange: &mut Exchange<S>,
        signals: &Signals,
        seen: fn(Kind) -> Seen,
    ) -> core::result::Result<(), Error> {
        let chunk = chunk();
        for _ in 0..CHUNKS {
            if let Err(error) = exchange.write(&chunk).await {
                signals.saw(seen(error.kind()));
                return Err(error);
            }
        }
        Err(Error::new(Kind::Misuse, "the client read each chunk"))
    }

    /// What the cases and the handler of one server share.
    struct Signals {
        /// Releases the rest of `/late`.
        late: Event,
        /// Releases the body of `/drain`.
        drain: Event,
        /// The chunks of `/large` that the send queue took.
        queued: AtomicUsize,
        /// What the server saw of the last exchange that the client ended.
        seen: Mutex<Option<Seen>>,
        /// Wakes the client when the server saw it.
        saw: Event,
    }

    impl Signals {
        fn new() -> Self {
            Self {
                late: Event::new(),
                drain: Event::new(),
                queued: AtomicUsize::new(0),
                seen: Mutex::new(None),
                saw: Event::new(),
            }
        }

        fn saw(&self, seen: Seen) {
            *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(seen);
            self.saw.notify_one();
        }

        /// What the server saw, when it saw it.
        async fn seen(&self) -> Seen {
            loop {
                let saw = self.saw.wait();
                let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(seen) = seen {
                    return seen;
                }
                saw.await;
            }
        }
    }

    /// What the server saw of an exchange that the client ended: the refusal of its next write.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Seen {
        Cancel(Kind),
        Late(Kind),
    }

    /// The TCP stream of a mode, which a client of the example connects.
    trait Stream: Tcp + Sized {
        /// A stream connected to `address`, with the small receive buffer of a client.
        fn dial(address: SocketAddr) -> impl Future<Output = Result<Self>>;
    }

    impl Stream for rsasync::local::TcpStream {
        async fn dial(address: SocketAddr) -> Result<Self> {
            let connecting = Self::connect(address, client_options()).map_err(|_| "the driver refused the connect")?;
            Ok(connecting.await.map_err(|_| "the driver ended")??)
        }
    }

    impl Stream for rsasync::movable::TcpStream {
        async fn dial(address: SocketAddr) -> Result<Self> {
            let connecting = Self::connect(address, client_options()).map_err(|_| "the driver refused the connect")?;
            Ok(connecting.await.map_err(|_| "the driver ended")??)
        }
    }

    fn client_options() -> TcpOptions {
        TcpOptions {
            receive_buffer: Some(CLIENT_RECEIVE_BUFFER),
            ..TcpOptions::default()
        }
    }

    /// A client for `server.test` at `address` that trusts only `root`.
    async fn connect<S: Stream>(address: SocketAddr, root: &[u8]) -> Result<Client<S>> {
        let budget = budget()?;
        let config = ClientConfig::new(ClientOptions {
            roots: &[CertificateDer::from(root.to_vec())],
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
        Ok(Client::new(core, S::dial(address).await?, pools()?)?)
    }

    fn server_config(budget: &Budget) -> Result<ServerConfig> {
        let (chain, key) = SERVER;
        Ok(ServerConfig::new(ServerOptions {
            identity: Identity {
                chain: vec![CertificateDer::from(chain.to_vec())],
                key: PrivateKeyDer::try_from(key.to_vec())?,
            },
            client_roots: None,
            protocols: &[b"http/1.1"],
            resumption: Resumption::Off,
            budget,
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

    fn deadline() -> Deadline {
        Clock.deadline(PATIENCE)
    }

    /// The budget of one side, which pays for its connections and its TLS configuration.
    fn budget() -> Result<Budget> {
        Ok(Budget::new(NonZeroU64::new(1 << 26).ok_or("zero budget")?))
    }

    fn pools() -> Result<Pools> {
        Ok(Pools::new(&budget()?, SLOTS, SLOT))
    }

    /// Waits for `time` on the timers of the worker of this task.
    async fn pause(time: Duration) -> Result<()> {
        let timer = rsasync::task::timer(Clock.deadline(time)).map_err(|_| "the worker has no free timer")?;
        let _fired = timer.await;
        Ok(())
    }

    /// The output of `run`, or an error when it does not end before [`GUARD`].
    async fn guard(run: impl Future<Output = Result<()>>) -> Result<()> {
        let mut run = pin!(run);
        let mut timer = rsasync::task::timer(Clock.deadline(GUARD)).map_err(|_| "the root has no free timer")?;
        poll_fn(|cx| {
            if let Poll::Ready(output) = run.as_mut().poll(cx) {
                return Poll::Ready(output);
            }
            if Pin::new(&mut timer).poll(cx).is_ready() {
                return Poll::Ready(Err("the example ran past its guard".into()));
            }
            Poll::Pending
        })
        .await
    }

    fn check(holds: bool, what: &str) -> Result<()> {
        if holds {
            Ok(())
        } else {
            Err(format!("expected: {what}").into())
        }
    }
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    /// Each case of the example gives its expected outcome on each mode. The example is a program,
    /// so its `main` runs here on a thread with the stack of a main thread, 8 MiB on Linux and
    /// macOS. A test thread has 2 MiB: the movable cases of a debug build passed that on Linux.
    #[test]
    fn each_case_gives_its_outcome() {
        let program = std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(super::main)
            .unwrap();
        program.join().unwrap().unwrap();
    }
}
