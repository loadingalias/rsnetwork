//! The server of the rsasync thread-per-core binding on a group of local workers (N108): each
//! connection stays on the worker that accepted it, and the server names its listener topology.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    unused_macros,
    reason = "the placement case needs only the limits and the server of the support"
)]
mod support;

use core::num::NonZeroUsize;
use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::mpsc;
use std::thread::{self, ThreadId};

use rsasync::runtime::Runtime;
use rsnetwork::buffer::Lease;
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::local::Server;
use rsnetwork_rsasync::server::Topology;
use support::{PATIENCE, Transport, ok};

/// The local workers of the runtime, each with its own listener.
const WORKERS: u32 = 2;

/// The connections of the case, and the requests on each one.
const CONNECTIONS: usize = 8;
const REQUESTS: usize = 3;

/// The response to each request.
const RESPONSE: &[u8] = b"HTTP/1.1 200 \r\ncontent-length: 2\r\n\r\nok";

#[test]
fn each_connection_stays_on_the_worker_that_accepted_it_and_the_report_names_the_listener_group() {
    let runtime = Runtime::builder()
        .local_workers(WORKERS)
        .receive_buffers(Some(support::receive_buffers()))
        .build()
        .unwrap();
    let mut handle = runtime.handle().unwrap();
    // The handler tells the thread that runs each request, by the target of the request.
    let (seen, sightings) = mpsc::channel::<(Vec<u8>, ThreadId)>();
    let serve = async move {
        let address = "127.0.0.1:0".parse().unwrap();
        let connections_max = NonZeroUsize::new(CONNECTIONS).unwrap();
        let make = || Ok(support::core_server(Transport::Plain));
        let handler = move |mut exchange: rsnetwork_rsasync::server::Exchange<rsasync::local::TcpStream>| {
            let seen = seen.clone();
            async move {
                let target = exchange.head().target().as_bytes().to_vec();
                seen.send((target, thread::current().id())).unwrap();
                exchange.respond(&ok(Some(2))).await?;
                exchange.write(&Lease::from(&b"ok"[..])).await?;
                exchange.finish().await
            }
        };
        Server::serve(&mut handle, address, connections_max, support::pools(), make, handler).await
    };
    let server = runtime.block_on(serve).unwrap().unwrap();
    assert_eq!(server.topology(), Topology::ListenerGroup { workers: WORKERS });
    let mut clients: Vec<TcpStream> = (0..CONNECTIONS)
        .map(|_| TcpStream::connect(server.local_addr()).unwrap())
        .collect();
    for _ in 0..REQUESTS {
        for (index, client) in clients.iter_mut().enumerate() {
            client.set_read_timeout(Some(PATIENCE)).unwrap();
            // Each request is one small write after a response of two segments: with Nagle, the
            // write waits for a delayed ACK, about 40 ms, and the later requests meet the head
            // timeout of the server. A client of HTTP sends with no delay, as curl does.
            client.set_nodelay(true).unwrap();
            write!(client, "GET /{index} HTTP/1.1\r\nhost: server.test\r\n\r\n").unwrap();
            let mut response = [0; RESPONSE.len()];
            client.read_exact(&mut response).unwrap();
            assert_eq!(&response[..], RESPONSE);
        }
    }
    drop(clients);
    let report = runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
    assert_eq!(report.topology, Topology::ListenerGroup { workers: WORKERS });
    assert_eq!(
        (report.accepted, report.refused, report.failed, report.aborted),
        (CONNECTIONS as u64, 0, 0, 0)
    );
    let mut threads: BTreeMap<Vec<u8>, Vec<ThreadId>> = BTreeMap::new();
    for (target, thread) in sightings.try_iter() {
        threads.entry(target).or_default().push(thread);
    }
    assert_eq!(threads.len(), CONNECTIONS);
    for (target, threads) in &threads {
        assert_eq!(threads.len(), REQUESTS);
        assert!(
            threads.iter().all(|thread| *thread == threads[0]),
            "the requests of {} ran on {threads:?}",
            target.escape_ascii()
        );
    }
    assert!(
        !runtime.shutdown().expired(),
        "each operation ended in the grace period"
    );
}
