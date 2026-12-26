//! The cases of the HTTP/1.1 interop runs with independent peers (N110), which the endpoint of each
//! binding runs: the routes of the rsnetwork server and the cases of the rsnetwork client. Each
//! endpoint implements [`Client`] and [`Exchange`] with the calls of its binding, and includes
//! this file. `run.sh`, next to this file, runs each peer against each endpoint.
//!
//! `server <address> <tls-dir>` serves HTTP/1.1 over TLS 1.3, ALPN `http/1.1`, with the
//! certificate of `server.test` in `<tls-dir>` (`server.der` and `server.key.der`). It prints
//! `LISTEN <address>`, and one line for some exchanges:
//!
//! - `/`: 16 bytes. It discards a request body.
//! - `/echo`: sends each part of the request body back as it arrives, in chunks, after the first
//!   part, and then the trailers `x-echo-bytes` and `x-echo-trailers`, the names of the request
//!   trailers. It prints `TLS group=<group> alpn=<protocol>` and `ECHO <bytes> <names>`.
//! - `/trailers`: 64 KiB in chunks, and then the trailer `x-trailer: done`.
//!
//! `client <address> <ca.der> <case>...` connects to an independent server for `server.test` at
//! `<address>`, verifies it with the root `<ca.der>`, and runs each case on a new connection. It
//! prints `CASE <case> PASS <detail>` or `CASE <case> FAIL <detail>`, and exits with 1 after a
//! failure. When a response has the field `x-connection`, the serial number of the connection at
//! the server, a case that needs it checks it.
//!
//! - `get=<path>`: a GET, with the negotiated group in the detail.
//! - `upload=<path>`: a PUT of 1 MiB in 16 chunks with the trailer `x-trailer: done`; a 2xx status.
//! - `stream=<path>`: the same PUT with its length and no trailers.
//! - `trailers=<path>`: a GET with `te: trailers`, whose body ends with trailers.
//! - `keepalive=<path>:<n>`: `n` GET requests on one connection, each complete.
//! - `deadline=<path>:<ms>`: a GET of a slow body with a deadline of `ms` milliseconds. The head
//!   comes first, and the deadline ends the body after about `ms` milliseconds.
//! - `drain=<path>`: a GET of a body shorter than the drain limit that the client leaves unread,
//!   and then a GET of `/` on the same connection.
//! - `close=<path>`: a GET of a body longer than the drain limit that the client leaves unread. The
//!   connection closes, so the next request refuses, and a GET of `/` goes on a new connection.
//! - `refuse=<reason>`: a GET that the trust check refuses with [`Kind::Trust`] and `<reason>` in
//!   its message, before any request byte goes.

use core::error::Error as StdError;
use core::net::SocketAddr;
use core::num::{NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::Arc;

use rsnetwork::body::{Collect, Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Error, Kind, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::message::{RequestHead, ResponseHead};
use rsnetwork::server::{self, Cleartext, Linger, Response};
use rsnetwork::time::{ClockDomain, Deadline};
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, Negotiated,
    PrivateKeyDer, Resumption, ServerConfig, ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Field, Method, Status, Target};

pub(crate) type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

pub(crate) const HEAD: h1::Limits = h1::Limits {
    head_bytes: 16 * 1024,
    fields: 128,
    name_bytes: 256,
    value_bytes: 8 * 1024,
};
/// A drain of 64 KiB: the rest of a body within it drains, and a longer rest closes.
pub(crate) const BODY: BodyLimits = BodyLimits {
    body_bytes: 64 << 20,
    drain_bytes: 64 * 1024,
    extension_bytes: 256,
    trailer_bytes: 4 * 1024,
    trailer_fields: 16,
};
const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};
const QUEUE: NonZeroUsize = NonZeroUsize::new(64).expect("not zero");
pub(crate) const TLS: tls::Limits = tls::Limits {
    input_bytes: 32 * 1024,
    key_records_max: u64::MAX,
    turn: TURN,
};
/// The HTTP/2 limits of each connection. The rsasync probe also uses them to size its task table.
const H2: h2::Limits = h2::Limits {
    // The budget pays for the stream table and each header list, so both are finite.
    settings: h2::Settings {
        max_concurrent_streams: 128,
        max_header_list_size: 16 * 1024,
        enable_connect_protocol: false,
        ..h2::Settings::INITIAL
    },
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 1 << 20,
};
pub(crate) const CLIENT: client::Limits = client::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
};
/// The connections that a server serves at a time.
pub(crate) const CONNECTIONS: NonZeroUsize = NonZeroUsize::new(256).expect("not zero");
/// The time of each exchange of the client cases, other than `deadline`.
const PATIENCE: Duration = Duration::from_secs(20);
/// The bytes of each part of an upload, and the parts.
const PART: usize = 64 * 1024;
const PARTS: usize = 16;
/// How much later than its deadline a body can end in the `deadline` case: the time of one turn
/// of a loaded host.
const DEADLINE_SLACK: Duration = Duration::from_millis(500);

/// The server limits.
pub(crate) const fn server_limits() -> server::Limits {
    server::Limits {
        head: HEAD,
        h2: H2,
        body: BODY,
        turn: TURN,
        queue: QUEUE,
        head_timeout: Some(Duration::from_secs(30)),
        linger: Linger {
            time: Duration::from_secs(5),
            bytes: 64 * 1024,
        },
        cleartext: Cleartext::Http1,
    }
}

/// Writes one line of the record to standard output.
pub(crate) fn line(text: &str) {
    let mut out = io::stdout().lock();
    // A run that cannot write its record fails at its checks, which read the record.
    drop(writeln!(out, "{text}").and_then(|()| out.flush()));
}

pub(crate) fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 30).expect("not zero"))
}

pub(crate) fn server_config(directory: &Path, protocols: &[&[u8]]) -> Result<ServerConfig> {
    Ok(ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(std::fs::read(directory.join("server.der"))?)],
            key: PrivateKeyDer::try_from(std::fs::read(directory.join("server.key.der"))?)?,
        },
        client_roots: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?)
}

fn client_config(root: &Path) -> Result<ClientConfig> {
    Ok(ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[CertificateDer::from(std::fs::read(root)?)]),
        identity: None,
        protocols: &[b"http/1.1"],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?)
}

/// The group and the protocol that a TLS handshake negotiated.
pub(crate) fn tls_line(negotiated: Option<Negotiated<'_>>) -> String {
    negotiated.map_or_else(
        || "none".to_owned(),
        |negotiated| {
            let protocol = negotiated.protocol.map(String::from_utf8_lossy);
            format!("group={:?} alpn={protocol:?}", negotiated.group)
        },
    )
}

/// The calls of an HTTP/1.1 client connection of a binding.
pub(crate) trait Client: Sized {
    /// The clock of the connections of the binding.
    fn domain() -> ClockDomain;
    /// The deadline `after` the time now, on the clock of the binding.
    fn deadline(after: Duration) -> Deadline;
    /// Binds `client` to a new TCP connection to `address`.
    async fn connect(client: client::Http1, address: SocketAddr) -> Result<Self>;
    async fn send(&mut self, request: &Request<'_>, deadline: Deadline) -> core::result::Result<(), Error>;
    async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error>;
    async fn finish(&mut self) -> core::result::Result<(), Error>;
    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error>;
    async fn response(&mut self) -> core::result::Result<ResponseHead, Error>;
    async fn collect(&mut self, region: &mut WriteLoan<Vec<u8>>) -> core::result::Result<Collect, Error>;
    fn cancel(&mut self);
    fn delivered(&self) -> u64;
    fn negotiated(&mut self) -> String;
    async fn close(self) -> core::result::Result<(), Error>;
}

/// The calls of one exchange of an HTTP/1.1 server connection of a binding.
pub(crate) trait Exchange {
    fn head(&self) -> &RequestHead;
    async fn respond(&mut self, response: &Response<'_>) -> core::result::Result<(), Error>;
    async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error>;
    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error>;
    async fn finish(&mut self) -> core::result::Result<(), Error>;
    async fn next(&mut self) -> core::result::Result<Part, Error>;
    fn negotiated(&mut self) -> String;
}

/// The pattern of the bodies: a byte out of its place shows.
fn pattern(bytes: usize) -> Vec<u8> {
    (0..=250_u8).cycle().take(bytes).collect()
}

fn field(name: &'static [u8], value: &'static [u8]) -> Field<'static> {
    Field::new(name, value).expect("a valid field line")
}

fn ok(length: Option<u64>) -> Response<'static> {
    Response {
        status: Status::new(200).expect("a valid status"),
        fields: &[],
        length,
    }
}

/// Serves one exchange on its route, and prints the error of a route that failed.
pub(crate) async fn route<E: Exchange>(mut exchange: E) -> core::result::Result<(), Error> {
    let path = exchange.head().target().as_bytes().to_vec();
    let result = match path.as_slice() {
        b"/echo" => echo(&mut exchange).await,
        b"/trailers" => {
            exchange.respond(&ok(None)).await?;
            exchange.write(&Lease::from(pattern(64 * 1024))).await?;
            exchange.finish_with_trailers(&[field(b"x-trailer", b"done")]).await
        }
        b"/" => {
            discard(&mut exchange).await?;
            exchange.respond(&ok(Some(16))).await?;
            exchange.write(&Lease::from(&b"rsnetwork http/1"[..])).await?;
            exchange.finish().await
        }
        // The small response of the probes (N211, N234): 1024 bytes of one static region.
        b"/1k" => {
            static KIB: [u8; 1024] = [b'k'; 1024];
            discard(&mut exchange).await?;
            exchange.respond(&ok(Some(1024))).await?;
            exchange.write(&Lease::from(&KIB[..])).await?;
            exchange.finish().await
        }
        _ => {
            discard(&mut exchange).await?;
            let missing = Response {
                status: Status::new(404).expect("a valid status"),
                fields: &[],
                length: Some(0),
            };
            exchange.respond(&missing).await
        }
    };
    if let Err(error) = &result {
        line(&format!(
            "ERROR {} {:?} {error}",
            String::from_utf8_lossy(&path),
            error.kind()
        ));
    }
    result
}

/// Reads the request body to its end, and keeps no byte.
async fn discard<E: Exchange>(exchange: &mut E) -> core::result::Result<(), Error> {
    while let Part::Data(_) = exchange.next().await? {}
    Ok(())
}

/// Sends each part of the request body back as it arrives, and then the trailers. The first read
/// comes before the response: it accepts the body, so a client that waits for `100 Continue`, as
/// curl does for an upload, gets it. A response first would refuse the body.
async fn echo<E: Exchange>(exchange: &mut E) -> core::result::Result<(), Error> {
    line(&format!("TLS {}", exchange.negotiated()));
    let mut part = exchange.next().await?;
    exchange.respond(&ok(None)).await?;
    let mut bytes = 0_usize;
    let outcome = loop {
        match part {
            Part::Data(data) => {
                bytes += data.initialized();
                exchange.write(&data).await?;
            }
            Part::End(outcome) => break outcome,
        }
        part = exchange.next().await?;
    };
    let Outcome::Complete(trailers) = outcome else {
        line(&format!("ECHO-INCOMPLETE {bytes} {outcome:?}"));
        return Err(Error::new(Kind::Partial, "the request body did not complete"));
    };
    let names: Vec<String> = trailers
        .iter()
        .flat_map(|trailers| trailers.fields())
        .map(|field| String::from_utf8_lossy(field.name()).into_owned())
        .collect();
    let names = names.join(",");
    line(&format!("ECHO {bytes} {names}"));
    let count = bytes.to_string();
    let echoed = [
        Field::new(b"x-echo-bytes", count.as_bytes()).map_err(|_| Error::new(Kind::Misuse, "a count"))?,
        Field::new(b"x-echo-trailers", names.as_bytes()).map_err(|_| Error::new(Kind::Misuse, "the trailer names"))?,
    ];
    exchange.finish_with_trailers(&echoed).await
}

/// Runs the client cases of `args`: `<address> <ca.der> <case>...`. Fails after a failed case.
pub(crate) async fn client<C: Client>(args: &[String]) -> Result<()> {
    let [address, root, cases @ ..] = args else {
        return Err("expected an address, the root certificate, and the cases".into());
    };
    let address: SocketAddr = address.parse()?;
    let config = client_config(Path::new(root))?;
    let mut failed = false;
    for case in cases {
        let (name, argument) = case.split_once('=').ok_or("a case is <name>=<argument>")?;
        let outcome = run::<C>(&config, address, name, argument).await;
        failed |= outcome.is_err();
        match outcome {
            Ok(detail) => line(&format!("CASE {case} PASS {detail}")),
            Err(error) => line(&format!("CASE {case} FAIL {error}")),
        }
    }
    if failed {
        return Err("a case failed".into());
    }
    Ok(())
}

/// A new client of `server.test` at `address`.
async fn connect<C: Client>(config: &ClientConfig, address: SocketAddr) -> Result<C> {
    let core = client::Http1::tls(config, "server.test", (CLIENT, TLS), C::domain(), &budget())?;
    C::connect(core, address).await
}

fn request<'a>(method: Method<'a>, path: &'a [u8], length: Option<u64>) -> Result<Request<'a>> {
    Ok(Request {
        method,
        target: Target::new(path)?,
        authority: Authority::new(b"server.test")?,
        fields: &[],
        length,
    })
}

/// The fields of a request that accepts trailers (RFC 9110, section 10.1.4): `TE` is hop-by-hop,
/// so the `connection` field names it.
fn accepts_trailers() -> [Field<'static>; 2] {
    [field(b"te", b"trailers"), field(b"connection", b"te")]
}

/// The value of the field `x-connection` of `head`, or `-` when it has none.
fn connection(head: &ResponseHead) -> String {
    head.fields()
        .find(|field| field.name().eq_ignore_ascii_case(b"x-connection"))
        .map_or_else(
            || "-".to_owned(),
            |field| String::from_utf8_lossy(field.value()).into_owned(),
        )
}

/// A GET of `path` on `client` with `fields`: its head and its body.
async fn get_with<C: Client>(
    client: &mut C,
    path: &[u8],
    fields: &[Field<'_>],
) -> Result<(ResponseHead, Collect, usize)> {
    let request = Request {
        fields,
        ..request(Method::GET, path, Some(0))?
    };
    client.send(&request, C::deadline(PATIENCE)).await?;
    let head = client.response().await?;
    let mut region = WriteLoan::new(Vec::with_capacity(32 << 20));
    let collected = client.collect(&mut region).await?;
    Ok((head, collected, region.filled().len()))
}

/// A GET of `path` on `client`: its head and its body.
async fn get<C: Client>(client: &mut C, path: &[u8]) -> Result<(ResponseHead, Collect, usize)> {
    get_with(client, path, &[]).await
}

/// A GET of `path` that must complete with a 2xx status.
async fn complete<C: Client>(client: &mut C, path: &[u8]) -> Result<(ResponseHead, usize)> {
    let (head, collected, bytes) = get(client, path).await?;
    let status = head.status().code();
    if !(200..300).contains(&status) || !matches!(collected, Collect::Complete(_)) {
        return Err(format!("status {status}, body {collected:?}").into());
    }
    Ok((head, bytes))
}

/// Runs one client case, and gives its detail.
async fn run<C: Client>(config: &ClientConfig, address: SocketAddr, name: &str, argument: &str) -> Result<String> {
    let (path, count) = argument.split_once(':').unwrap_or((argument, ""));
    let path = path.as_bytes();
    let mut client = connect::<C>(config, address).await?;
    let detail = match name {
        "get" => {
            let (head, bytes) = complete(&mut client, path).await?;
            format!("status={} bytes={bytes} {}", head.status().code(), client.negotiated())
        }
        "upload" | "stream" => {
            let length = (name == "stream").then(|| u64::try_from(PART * PARTS)).transpose()?;
            client
                .send(&request(Method::PUT, path, length)?, C::deadline(PATIENCE))
                .await?;
            let part = Lease::from(pattern(PART));
            for _ in 0..PARTS {
                client.write(&part).await?;
            }
            if name == "upload" {
                client.finish_with_trailers(&[field(b"x-trailer", b"done")]).await?;
            } else {
                client.finish().await?;
            }
            let status = client.response().await?.status().code();
            let mut region = WriteLoan::new(Vec::with_capacity(1 << 20));
            let collected = client.collect(&mut region).await?;
            if !(200..300).contains(&status) || !matches!(collected, Collect::Complete(_)) {
                return Err(format!("status {status}, body {collected:?}").into());
            }
            format!("status={status}")
        }
        "trailers" => match get_with(&mut client, path, &accepts_trailers()).await? {
            (_, Collect::Complete(Some(trailers)), bytes) => {
                let names: Vec<String> = trailers
                    .fields()
                    .map(|field| String::from_utf8_lossy(field.name()).into_owned())
                    .collect();
                format!("bytes={bytes} trailers={}", names.join(","))
            }
            (_, collected, _) => return Err(format!("the body ended {collected:?} with no trailers").into()),
        },
        "keepalive" => {
            let count: usize = count.parse()?;
            let mut connections = Vec::with_capacity(count);
            for _ in 0..count {
                let (head, _) = complete(&mut client, path).await?;
                connections.push(connection(&head));
            }
            if connections.iter().any(|serial| *serial != connections[0]) {
                return Err(format!("the server saw more than one connection: {connections:?}").into());
            }
            format!("requests={count} connection={}", connections[0])
        }
        "deadline" => {
            let after = Duration::from_millis(count.parse()?);
            let start = std::time::Instant::now();
            client
                .send(&request(Method::GET, path, Some(0))?, C::deadline(after))
                .await?;
            let head = client.response().await?;
            let length = head.length().ok_or("the slow body has no length")?;
            let mut region = WriteLoan::new(Vec::with_capacity(32 << 20));
            let collected = client.collect(&mut region).await;
            let elapsed = start.elapsed();
            let delivered = client.delivered();
            match collected {
                Err(error) if error.kind() == Kind::Deadline && delivered < length => {
                    if elapsed < after || elapsed > after + DEADLINE_SLACK {
                        return Err(format!("the body ended at {elapsed:?}, not at {after:?}").into());
                    }
                    // An expired exchange ends its connection: the deadline is its end.
                    return match client.close().await {
                        Err(end) if end.kind() == Kind::Deadline => Ok(format!(
                            "delivered={delivered} of {length} ended={}ms",
                            elapsed.as_millis()
                        )),
                        end => Err(format!("the connection ended {end:?}, not at its deadline").into()),
                    };
                }
                collected => return Err(format!("the body ended {collected:?} at {delivered} of {length}").into()),
            }
        }
        "drain" | "close" => {
            client
                .send(&request(Method::GET, path, Some(0))?, C::deadline(PATIENCE))
                .await?;
            let first = connection(&client.response().await?);
            // The body stays unread.
            client.cancel();
            let next = complete(&mut client, b"/").await;
            if name == "drain" {
                let (head, _) = next?;
                let second = connection(&head);
                if first != second {
                    return Err(
                        format!("the request after the drain went on another connection: {first} {second}").into(),
                    );
                }
                format!("reused connection={first}")
            } else {
                let refused = match next {
                    Err(error) => error.to_string(),
                    Ok(_) => return Err("the connection took a request after a body longer than the drain".into()),
                };
                drop(client);
                client = connect::<C>(config, address).await?;
                let (head, _) = complete(&mut client, b"/").await?;
                let second = connection(&head);
                if first != "-" && first == second {
                    return Err(format!("the new request went on the closed connection {first}").into());
                }
                format!("closed connection={first},{second} refused=\"{refused}\"")
            }
        }
        "refuse" => {
            return match get(&mut client, b"/").await {
                Err(error) => match error.downcast::<Error>() {
                    Ok(error) if error.kind() == Kind::Trust && error.to_string().contains(argument) => {
                        Ok(format!("{:?} \"{error}\"", error.kind()))
                    }
                    Ok(error) => Err(format!("refused {:?} \"{error}\"", error.kind()).into()),
                    Err(error) => Err(format!("refused \"{error}\"").into()),
                },
                Ok((head, ..)) => Err(format!("the server answered {}", head.status().code()).into()),
            };
        }
        _ => return Err(format!("no case {name}").into()),
    };
    client.close().await?;
    Ok(detail)
}
