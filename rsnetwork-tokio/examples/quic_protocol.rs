//! A request protocol that is not HTTP over raw QUIC on the Tokio binding: the cases of
//! `tests/quic_protocol`, with streams and datagrams under a custom ALPN name. This file gives the
//! binding: the runtime, the endpoints on UDP sockets of loopback, their close, and a timeout.
//!
//! Run it with `cargo run -p rsnetwork-tokio --example quic_protocol`. Each case checks its
//! outcome and prints one line. The page `docs/content/quic-protocol-example.md` tells what each
//! case shows.

// `join!` runs both ends of a connection.
#![feature(future_join)]

#[path = "../../tests/quic_protocol/mod.rs"]
mod protocol;

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::net::UdpSocket;

use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::quic;
use rsnetwork::time::Instant;
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::quic::Endpoint;
use rsnetwork_tokio::udp::Udp;

use protocol::{Binding, Result};

const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(protocol::main::<Tokio>())
}

/// The Tokio binding. Each endpoint runs its driver in a task of the runtime of the caller.
struct Tokio;

impl Binding for Tokio {
    type Socket = Udp;
    type Endpoint = Endpoint;

    async fn server(listener: quic::Endpoint, pools: Pools) -> Result<Endpoint> {
        Ok(Endpoint::server(UdpSocket::bind(LOOPBACK)?, listener, pools)?)
    }

    async fn client(pools: Pools) -> Result<Endpoint> {
        Ok(Endpoint::client(UdpSocket::bind(LOOPBACK)?, pools)?)
    }

    async fn close(endpoint: &Endpoint) -> core::result::Result<(), Error> {
        endpoint.close(0).await
    }

    async fn timeout<F: Future>(duration: Duration, future: F) -> Result<Option<F::Output>> {
        Ok(tokio::time::timeout(duration, future).await.ok())
    }

    fn now() -> Instant {
        Clock.now()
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
