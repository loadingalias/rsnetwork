//! The rsnetwork endpoint of the load suite: `run.py`, next to this file, runs it (N801). It uses the
//! local workers of the rsasync binding, with one worker for each CPU that the process can use, and
//! the default limits.
//!
//! `server <address> <tls-dir>` serves HTTP/1.1, HTTP/2, and HTTP/3 over TLS 1.3 on one port, with the
//! certificate of `server.test` in `<tls-dir>`. It prints `LISTEN <address>`. Its routes:
//!
//! - `/<n>k`: n KiB, as views of one static region. It does not read the request body.
//! - `/charged`: the bytes that the server and its connections hold of their budget.
//!
//! With the feature `xdp` on Linux, the server takes the datagrams of the interface that `XDP_INTERFACE`
//! names past the network stack. Then `<address>` is an address of that interface.
//!
//! `client <address> <tls-dir> <path>` sends one GET over HTTP/3. It counts the bytes of the body and
//! keeps none, and prints `RECEIVED <bytes>`.

use core::alloc::Layout;
use core::error::Error as StdError;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64};
use core::time::Duration;
use std::path::Path;
use std::sync::Arc;
use std::thread::available_parallelism;

use rsasync::driver::UdpOptions;
use rsasync::local::{TcpStream, UdpSocket};
use rsasync::runtime::{ReceiveBuffers, Runtime};
use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::client::Request;
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::{self, Response};
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, Identity, PrivateKeyDer, ServerConfig, ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Method, Status, Target};
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::local::{Accept, Placement, Server};
use rsnetwork_rsasync::quic::{Endpoint, Settings, Socket};
use rsnetwork_rsasync::server::{AnyExchange, Http3Listener};

type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

/// The connections of each transport on each worker, all of which can start at the same time.
const CONNECTIONS: u16 = 10_240;
/// The bytes of each large body come from this region.
static BLOCK: [u8; 1 << 20] = [b'k'; 1 << 20];
/// The datagrams of a path MTU of 1,500 bytes over IPv4, as in each record of the baseline.
const QUIC: quic::Limits = quic::Limits {
    datagram_bytes_max: 1472,
    ..quic::Limits::DEFAULT
};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [role, address, directory] if role == "server" => serve(address.parse()?, Path::new(directory)),
        [role, address, directory, path] if role == "client" => fetch(address.parse()?, Path::new(directory), path),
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

/// Socket buffers of 8 MiB, which the kernel caps at `rmem_max` and `wmem_max`.
fn udp_options() -> UdpOptions {
    UdpOptions {
        send_buffer: Some(8 << 20),
        receive_buffer: Some(8 << 20),
        ..UdpOptions::default()
    }
}

fn serve(address: SocketAddr, directory: &Path) -> Result<()> {
    // The accept of a listener that waits for a client counts as a connection.
    let connections = NonZeroU32::from(core::num::NonZeroU16::new(CONNECTIONS).ok_or("no connections")?);
    let records = ReceiveBuffers::new(
        NonZeroU32::new(64).ok_or("no buffers")?,
        Layout::array::<u8>(tls::RECORD_BYTES_MAX)?,
    );
    let runtime = Runtime::builder()
        .local_workers(u32::try_from(available_parallelism()?.get())?)
        .connections(connections.saturating_add(1))
        .receive_buffers(Some(records))
        .build()?;
    let budget = budget();
    let config = ServerConfig::new(ServerOptions::new(
        Identity {
            chain: vec![CertificateDer::from(std::fs::read(directory.join("server.der"))?)],
            key: PrivateKeyDer::try_from(std::fs::read(directory.join("server.key.der"))?)?,
        },
        &[b"h2", b"http/1.1", b"h3"],
        &budget,
    ))?;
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
    // Only `/charged` reads it: a clone for each request costs two locked operations.
    let charges: &'static Budget = Box::leak(Box::new(budget.clone()));
    let make = move || {
        let limits = (server::Limits::DEFAULT, tls::Limits::DEFAULT);
        server::Http::tls(&config, limits, Clock.domain(), &budget)
    };
    let handler = move |exchange| answer(exchange, charges);
    let mut handle = runtime.handle()?;
    runtime.block_on(async move {
        let server = Server::serve_all(&mut handle, address, accept, tcp, make, http3, handler).await?;
        line(&format!("LISTEN {}", server.local_addr()));
        // The suite stops the server with a signal.
        core::future::pending::<Result<()>>().await
    })?
}

async fn answer(mut exchange: AnyExchange<TcpStream>, budget: &Budget) -> core::result::Result<(), Error> {
    let path = exchange.head().target().as_bytes();
    if path == b"/charged" {
        let charged = (budget.bound() - budget.available()).to_string();
        let body = Lease::from(charged.into_bytes());
        return exchange.respond_with(Status::OK, &[], &body).await;
    }
    let kib = core::str::from_utf8(path)
        .ok()
        .and_then(|path| path.strip_prefix('/')?.strip_suffix('k')?.parse::<usize>().ok());
    let Some(length) = kib.and_then(|kib| kib.checked_mul(1024)) else {
        return exchange
            .respond_with(Status::NOT_FOUND, &[], &Lease::from(&b""[..]))
            .await;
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

fn fetch(address: SocketAddr, directory: &Path, path: &str) -> Result<()> {
    Runtime::builder().build()?.block_on(async {
        let budget = budget();
        let root = CertificateDer::from(std::fs::read(directory.join("ca.der"))?);
        let config = ClientConfig::new(ClientOptions::new(Trust::Roots(&[root]), &[b"h3"], &budget))?;
        let socket = Socket::<UdpSocket>::bind((Ipv4Addr::UNSPECIFIED, 0).into(), udp_options()).await?;
        let endpoint = Endpoint::client(socket, pools(&budget, 64 * 1024)?)?;
        let core = quic::Connection::client(
            &config,
            "server.test",
            endpoint.path(address)?,
            QUIC,
            &budget,
            Clock.now(),
        )?;
        let client = endpoint.connect_http3(core, Settings::CLIENT).await?;
        let request = Request {
            method: Method::GET,
            target: Target::new(path.as_bytes())?,
            authority: Authority::new(b"server.test")?,
            fields: &[],
            length: Some(0),
        };
        let mut response = client.send(&request, Clock.deadline(Duration::from_mins(2))).await?;
        if response.response().await?.status() != Status::OK {
            return Err("the status is not 200".into());
        }
        let mut received = 0;
        loop {
            match response.next().await? {
                Part::Data(view) => received += view.bytes().len(),
                Part::End(Outcome::Complete(_)) => break,
                Part::End(outcome) => return Err(format!("the body did not complete: {outcome:?}").into()),
            }
        }
        line(&format!("RECEIVED {received}"));
        drop(response);
        client.close().await?;
        Ok(())
    })?
}
