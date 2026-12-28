//! The rsnetwork endpoint of the HTTP/1.1 interop runs with independent peers (N110) on the Tokio
//! binding. `tests/h1/cases.rs` of the repository holds its routes and its cases, and
//! `tests/h1/run.sh` runs the peers.

use core::net::SocketAddr;
use core::time::Duration;
use std::path::Path;

use rsnetwork::body::{Collect, Part};
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::client::{self, Request};
use rsnetwork::drive::Error;
use rsnetwork::message::{RequestHead, ResponseHead};
use rsnetwork::server::{self, Response};
use rsnetwork::time::{ClockDomain, Deadline};
use rsnetwork::value::{Field, Status};
use rsnetwork_tokio::server::Server;
use rsnetwork_tokio::{Clock, Pools};

#[path = "../../../tests/h1/cases.rs"]
mod cases;

use cases::Result;

fn main() -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(start())
}

/// The receive regions: 16 slots of one TLS record for each thread.
fn pools() -> Pools {
    Pools::new(
        &cases::budget(),
        core::num::NonZeroU32::new(16).expect("not zero"),
        core::alloc::Layout::array::<u8>(rsnetwork::tls::RECORD_BYTES_MAX).expect("a valid layout"),
    )
}

async fn start() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((role, rest)) if role == "client" => cases::client::<Http1>(rest).await,
        Some((role, [address, directory])) if role == "server" => serve(address.parse()?, Path::new(directory)).await,
        _ => Err("expected `server <address> <tls-dir>` or `client <address> <ca.der> <case>...`".into()),
    }
}

async fn serve(address: SocketAddr, directory: &Path) -> Result<()> {
    let config = cases::server_config(directory, &[b"http/1.1"])?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    cases::line(&format!("LISTEN {}", listener.local_addr()?));
    let make = move || {
        server::Http::tls(
            &config,
            (cases::server_limits(), cases::TLS),
            Clock.domain(),
            &cases::budget(),
        )
    };
    let handler = |exchange| cases::route(Exchange(exchange));
    let _server = Server::serve(listener, cases::CONNECTIONS, pools(), make, handler);
    // The run stops the server with a signal.
    core::future::pending().await
}

struct Exchange(rsnetwork_tokio::server::Exchange);

impl cases::Exchange for Exchange {
    fn head(&self) -> &RequestHead {
        self.0.head()
    }

    async fn respond(&mut self, response: &Response<'_>) -> core::result::Result<(), Error> {
        self.0.respond(response).await
    }

    async fn respond_with(&mut self, status: Status, data: &Lease) -> core::result::Result<(), Error> {
        self.0.respond_with(status, &[], data).await
    }

    async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error> {
        self.0.write(data).await
    }

    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error> {
        self.0.finish_with_trailers(trailers).await
    }

    async fn next(&mut self) -> core::result::Result<Part, Error> {
        self.0.next().await
    }

    fn negotiated(&mut self) -> String {
        self.0.negotiated(cases::tls_line)
    }
}

struct Http1(rsnetwork_tokio::client::Http1);

impl cases::Client for Http1 {
    fn domain() -> ClockDomain {
        Clock.domain()
    }

    fn deadline(after: Duration) -> Deadline {
        Clock.deadline(after)
    }

    async fn connect(client: client::Http1, address: SocketAddr) -> Result<Self> {
        let stream = tokio::net::TcpStream::connect(address).await?;
        Ok(Self(rsnetwork_tokio::client::Http1::new(client, stream, pools())?))
    }

    async fn send(&mut self, request: &Request<'_>, deadline: Deadline) -> core::result::Result<(), Error> {
        self.0.send(request, deadline).await
    }

    async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error> {
        self.0.write(data).await
    }

    async fn finish(&mut self) -> core::result::Result<(), Error> {
        self.0.finish().await
    }

    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error> {
        self.0.finish_with_trailers(trailers).await
    }

    async fn response(&mut self) -> core::result::Result<ResponseHead, Error> {
        self.0.response().await
    }

    async fn collect(&mut self, region: &mut WriteLoan<Vec<u8>>) -> core::result::Result<Collect, Error> {
        self.0.collect(region).await
    }

    fn cancel(&mut self) {
        self.0.cancel();
    }

    fn delivered(&self) -> u64 {
        self.0.delivered()
    }

    fn negotiated(&mut self) -> String {
        cases::tls_line(self.0.negotiated())
    }

    async fn close(self) -> core::result::Result<(), Error> {
        self.0.close().await
    }
}
