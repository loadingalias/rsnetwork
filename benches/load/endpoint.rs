//! The rsnetwork endpoint of the load suite: `run.py`, next to this file, runs it (N801). It uses the
//! local workers of the rsasync binding, with one worker for each CPU that the process can use, and
//! the default limits.
//!
//! `server <address> <tls-dir> [<sessions>]` serves HTTP/1.1, HTTP/2, and HTTP/3 over TLS 1.3 on one port,
//! with the certificate of `server.test` in `<tls-dir>`, and cleartext HTTP/1.1 on the port that is 100
//! higher. It keeps `<sessions>` TLS sessions for resumption, or none. It prints `LISTEN <address>`. Its
//! routes:
//!
//! - `GET /<n>`: n bytes, as views of one static region.
//! - `GET /charged`: the bytes that the server and its connections hold of their budget.
//! - `GET /alt-svc`: an empty response, which names the port in its field `alt-svc`.
//! - `POST`: the request body, of at most 16 KiB, after its last byte.
//! - `PUT`: an empty response, after the last byte of the request body.
//!
//! With the feature `xdp` on Linux, the server takes the datagrams of the interface that `XDP_INTERFACE`
//! names past the network stack. Then `<address>` is an address of that interface.
//!
//! `client <address> <tls-dir> <path> [<name>=<value>]...` is the client of the suite: see `client.rs`.

mod client;

use core::alloc::Layout;
use core::error::Error as StdError;
use core::net::SocketAddr;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::Path;
use std::sync::Arc;
use std::thread::available_parallelism;

use rsasync::driver::UdpOptions;
use rsasync::local::TcpStream;
use rsasync::runtime::{ReceiveBuffers, Runtime};
use rsnetwork::body::{Collect, Part};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::{self, Response};
use rsnetwork::tls::{
    self, CertificateDer, CipherSuite, Identity, PrivateKeyDer, Profile, Resumption, ServerConfig, ServerOptions,
};
use rsnetwork::value::{Field, Method, Status};
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::local::{Accept, Placement, Server};
use rsnetwork_rsasync::quic::Settings;
use rsnetwork_rsasync::server::{AnyExchange, Http3Listener};

type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

/// The connections of each transport on each worker, all of which can start at the same time.
const CONNECTIONS: u16 = 10_240;
/// The port for cleartext is this much higher.
const CLEARTEXT: u16 = 100;
/// The bytes of each body come from this region.
static BLOCK: [u8; 1 << 20] = [b'k'; 1 << 20];
/// The datagrams of a path MTU of 1,500 bytes over IPv4, as in each record of the baseline.
const QUIC: quic::Limits = quic::Limits {
    datagram_bytes_max: 1472,
    ..quic::Limits::DEFAULT
};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [role, address, directory, sessions @ ..] if role == "server" => {
            let sessions = sessions.first().map_or(Ok(0), |sessions| sessions.parse())?;
            serve(address.parse()?, Path::new(directory), sessions)
        }
        [role, address, directory, path, options @ ..] if role == "client" => {
            client::run(address.parse()?, Path::new(directory), path, options)
        }
        _ => Err("expected `server <address> <tls-dir>` or `client <address> <tls-dir> <path>`".into()),
    }
}

#[expect(clippy::print_stdout, reason = "the suite reads the lines of the endpoint")]
fn line(text: &str) {
    println!("{text}");
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::MAX)
}

/// Regions of `bytes` bytes for each worker.
fn pools(budget: &Budget, bytes: usize) -> Result<Pools> {
    let slots = NonZeroU32::new(64).ok_or("no slots")?;
    Ok(Pools::new(budget, slots, Layout::array::<u8>(bytes)?))
}

/// Receive buffers of the runtime that hold a whole TLS record, which then opens in place.
fn receive_buffers() -> Result<ReceiveBuffers> {
    let slots = NonZeroU32::new(64).ok_or("no slots")?;
    Ok(ReceiveBuffers::new(slots, Layout::array::<u8>(tls::RECORD_BYTES_MAX)?))
}

/// Socket buffers of 8 MiB, which the kernel caps at `rmem_max` and `wmem_max`.
fn udp_options() -> UdpOptions {
    UdpOptions {
        send_buffer: Some(8 << 20),
        receive_buffer: Some(8 << 20),
        ..UdpOptions::default()
    }
}

fn serve(address: SocketAddr, directory: &Path, sessions: usize) -> Result<()> {
    // The accept of a listener that waits for a client counts as a connection.
    let connections = NonZeroU32::from(core::num::NonZeroU16::new(CONNECTIONS).ok_or("no connections")?);
    let runtime = Runtime::builder()
        .local_workers(u32::try_from(available_parallelism()?.get())?)
        .connections(connections.saturating_add(1))
        .receive_buffers(receive_buffers()?)
        .build()?;
    let budget = budget();
    let identity = Identity {
        chain: vec![CertificateDer::from(std::fs::read(directory.join("server.der"))?)],
        key: PrivateKeyDer::try_from(std::fs::read(directory.join("server.key.der"))?)?,
    };
    let config = ServerConfig::new(ServerOptions {
        // The suite of each rival. Our client prefers AES-256-GCM.
        profile: Profile {
            cipher_suites: Some(&[CipherSuite::AES_128_GCM_SHA256]),
            ..Profile::default()
        },
        resumption: NonZeroUsize::new(sessions).map_or(Resumption::Off, Resumption::Process),
        ..ServerOptions::new(identity, &[b"h2", b"http/1.1", b"h3"], &budget)
    })?;
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT)?);
    let limits = EndpointLimits {
        connections_max: CONNECTIONS,
        handshakes_max: CONNECTIONS,
        retry_at: CONNECTIONS,
        ..EndpointLimits::default()
    };
    let (quic, shared) = (config.clone(), budget.clone());
    let mut http3 = Http3Listener::new(Settings::SERVER, pools(&budget, 64 * 1024)?, move |worker| {
        quic::Endpoint::new(&quic, Arc::clone(&keys), worker, limits, QUIC, &shared)
    });
    http3.options = udp_options();
    #[cfg(all(feature = "xdp", target_os = "linux"))]
    if let Ok(name) = std::env::var("XDP_INTERFACE") {
        http3.xdp = Some(rsnetwork::host::udp::xdp::Interface::attach(&name, address)?);
    }
    let accept = Accept {
        placement: Placement::Acceptor,
        connections_max: usize::from(CONNECTIONS).try_into()?,
    };
    let tcp = pools(&budget, tls::RECORD_BYTES_MAX)?;
    // Only the handlers read them: a clone of the budget for each request costs two locked operations.
    let own: &'static Own = Box::leak(Box::new(Own {
        charges: budget.clone(),
        alt_svc: format!("h3=\":{}\"", address.port()),
    }));
    let shared = budget.clone();
    let encrypted = move || {
        let limits = (server::Limits::DEFAULT, tls::Limits::DEFAULT);
        server::Http::tls(&config, limits, Clock.domain(), &budget)
    };
    let cleartext = move || server::Http::plain(server::Limits::DEFAULT, Clock.domain(), &shared);
    let mut handle = runtime.handle()?;
    runtime.block_on(async move {
        let handler = move |exchange| answer(AnyExchange::Stream(exchange), own);
        let plain = SocketAddr::new(address.ip(), address.port() + CLEARTEXT);
        let _plain = Server::serve(&mut handle, plain, accept, tcp.clone(), cleartext, handler).await?;
        let handler = move |exchange| answer(exchange, own);
        let _server = Server::serve_all(&mut handle, address, accept, tcp, encrypted, http3, handler).await?;
        line(&format!("LISTEN {address}"));
        // The suite stops the server with a signal.
        core::future::pending::<Result<()>>().await
    })?
}

/// What the server tells of itself.
struct Own {
    charges: Budget,
    alt_svc: String,
}

async fn answer(mut exchange: AnyExchange<TcpStream>, own: &Own) -> core::result::Result<(), Error> {
    let (head, empty) = (exchange.head(), Lease::from(&b""[..]));
    match head.method() {
        Method::POST => {
            let mut body = WriteLoan::new(Vec::with_capacity(16 * 1024));
            let Collect::Complete(_) = exchange.collect(&mut body).await? else {
                return Err(Error::new(Kind::Overload, "the request body has more than 16 KiB"));
            };
            let body = Lease::from(body.into_inner());
            return exchange.respond_with(Status::OK, &[], &body).await;
        }
        Method::PUT => {
            while let Part::Data(_) = exchange.next().await? {}
            return exchange.respond_with(Status::OK, &[], &empty).await;
        }
        _ => {}
    }
    let path = head.target().as_bytes();
    let length = core::str::from_utf8(path)
        .ok()
        .and_then(|path| path.strip_prefix('/')?.parse::<usize>().ok());
    let Some(length) = length else {
        let (body, field) = match path {
            b"/charged" => ((own.charges.bound() - own.charges.available()).to_string(), None),
            b"/alt-svc" => (String::new(), Field::new(b"alt-svc", own.alt_svc.as_bytes()).ok()),
            _ => return exchange.respond_with(Status::NOT_FOUND, &[], &empty).await,
        };
        let body = Lease::from(body.into_bytes());
        return exchange.respond_with(Status::OK, field.as_slice(), &body).await;
    };
    if let Some(body) = BLOCK.get(..length) {
        return exchange.respond_with(Status::OK, &[], &Lease::from(body)).await;
    }
    let head = Response {
        status: Status::OK,
        fields: &[],
        length: Some(length as u64),
    };
    exchange.respond(&head).await?;
    let mut left = length;
    while left > 0 {
        let part = BLOCK.get(..left).unwrap_or(&BLOCK);
        exchange.write(&Lease::from(part)).await?;
        left -= part.len();
    }
    exchange.finish().await
}
