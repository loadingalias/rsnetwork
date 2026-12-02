//! The server of the rsasync thread-per-core binding on its local workers: each connection stays on
//! one worker, with a listener on each worker (N108) or one acceptor (N117), and the server names
//! its topology.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    unused_macros,
    reason = "the placement case needs only the limits and the server of the support"
)]
mod support;

use core::num::NonZeroUsize;
use std::assert_matches;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::mpsc;
use std::thread::{self, ThreadId};

use rsasync::runtime::{GroupError, Runtime};
use rsnetwork::buffer::Lease;
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::local::{Accept, Placement, Server};
use rsnetwork_rsasync::server::{Report, Topology};
use support::{PATIENCE, Transport, ok};

/// The local workers of the runtime, each with its own listener.
const WORKERS: u32 = 2;

/// The connections of the case, and the requests on each one.
const CONNECTIONS: usize = 8;
const REQUESTS: usize = 3;

/// The response to each request.
const RESPONSE: &[u8] = b"HTTP/1.1 200 \r\ncontent-length: 2\r\n\r\nok";

/// Serves `CONNECTIONS` connections of `REQUESTS` requests each through a server of `placement` on
/// `WORKERS` local workers, with each connection open until the last request of each. Gives the
/// report of the close, and the threads that ran the requests of each connection.
fn serve(placement: Placement) -> (Report, BTreeMap<Vec<u8>, Vec<ThreadId>>) {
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
        Server::serve(
            &mut handle,
            address,
            Accept {
                placement,
                connections_max,
            },
            support::pools(),
            make,
            handler,
        )
        .await
    };
    let server = runtime.block_on(serve).unwrap().unwrap();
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
    (report, threads)
}

#[cfg(target_os = "linux")]
#[test]
fn each_connection_stays_on_the_worker_that_accepted_it_and_the_report_names_the_listener_group() {
    let (report, _) = serve(Placement::ListenerGroup);
    assert_eq!(report.topology, Topology::ListenerGroup { workers: WORKERS });
}

#[test]
fn the_acceptor_gives_each_connection_to_the_worker_with_the_fewest_and_it_stays_there() {
    let (report, threads) = serve(Placement::Acceptor);
    assert_eq!(report.topology, Topology::Acceptor { workers: WORKERS });
    // The connections stay open together, so the fewest live connections share them evenly.
    let mut per_worker: HashMap<ThreadId, usize> = HashMap::new();
    for threads in threads.values() {
        *per_worker.entry(threads[0]).or_default() += 1;
    }
    let even = CONNECTIONS / WORKERS as usize;
    assert_eq!(per_worker.len(), WORKERS as usize, "{per_worker:?}");
    assert!(per_worker.values().all(|&count| count == even), "{per_worker:?}");
}

#[test]
fn serve_refuses_a_connection_limit_whose_places_the_workers_cannot_allocate() {
    // The places of `usize::MAX` connections overflow the address space on each worker. A server
    // whose workers hold no places serves nothing, so `serve` must refuse it, with the default
    // placement of each platform.
    let runtime = Runtime::builder()
        .local_workers(WORKERS)
        .receive_buffers(Some(support::receive_buffers()))
        .build()
        .unwrap();
    let mut handle = runtime.handle().unwrap();
    let accept = Accept::new(NonZeroUsize::MAX);
    let make = || Ok(support::core_server(Transport::Plain));
    let handler = |_: rsnetwork_rsasync::server::Exchange<rsasync::local::TcpStream>| async { Ok(()) };
    let address = "127.0.0.1:0".parse().unwrap();
    let serve = Server::serve(&mut handle, address, accept, support::pools(), make, handler);
    assert_matches!(runtime.block_on(serve).unwrap(), Err(GroupError::Allocation));
    assert!(
        !runtime.shutdown().expired(),
        "each operation ended in the grace period"
    );
}
