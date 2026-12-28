//! The server of the rsasync thread-per-core binding on its local workers: each connection stays on
//! one worker, with a listener on each worker (N108) or one acceptor (N117), and the server names
//! its topology.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
// The proxy of the support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(
    dead_code,
    unused_macros,
    reason = "the placement case needs only the limits and the server of the support"
)]
mod support;

use core::num::{NonZeroU32, NonZeroUsize};
use std::collections::{BTreeMap, HashMap};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::TcpStream;
use std::sync::mpsc;
use std::thread::{self, ThreadId};

use rsasync::runtime::{Builder, Runtime};
use rsnetwork::buffer::Lease;
use rsnetwork::value::Status;
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::local::{Accept, Placement, Server};
use rsnetwork_rsasync::server::{Report, Topology};
use support::{PATIENCE, Transport};

/// The local workers of the runtime, each with its own listener.
const WORKERS: u32 = 2;

/// The connections of the case, and the requests on each one.
const CONNECTIONS: usize = 8;
const REQUESTS: usize = 3;

/// The response to each request.
const RESPONSE: &[u8] = b"HTTP/1.1 200 \r\ncontent-length: 2\r\n\r\nok";

/// The builder of a runtime with `WORKERS` local workers.
fn builder() -> Builder {
    Runtime::builder()
        .local_workers(WORKERS)
        .receive_buffers(Some(support::receive_buffers()))
}

/// A server of `placement` on the workers of `runtime`, with places for `connections_max` connections
/// on each one. Its handler gives `seen` the target of each request and the thread that runs it.
fn start(
    runtime: &Runtime,
    placement: Placement,
    connections_max: usize,
    seen: mpsc::Sender<(Vec<u8>, ThreadId)>,
) -> Server {
    let mut handle = runtime.handle().unwrap();
    let accept = Accept {
        placement,
        connections_max: NonZeroUsize::new(connections_max).unwrap(),
    };
    let make = || Ok(support::core_server(Transport::Plain));
    let handler = move |mut exchange: rsnetwork_rsasync::server::Exchange<rsasync::local::TcpStream>| {
        let seen = seen.clone();
        async move {
            let target = exchange.head().target().as_bytes().to_vec();
            seen.send((target, thread::current().id())).unwrap();
            exchange.respond_with(Status::OK, &[], &Lease::from(&b"ok"[..])).await
        }
    };
    let address = "127.0.0.1:0".parse().unwrap();
    let serve = async move { Server::serve(&mut handle, address, accept, support::pools(), make, handler).await };
    runtime.block_on(serve).unwrap().unwrap()
}

/// `count` clients of `server`, connected at the same time.
fn connect(server: &Server, count: usize) -> Vec<TcpStream> {
    let connect = |_| {
        let client = TcpStream::connect(server.local_addr()).unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        // Each request is one small write after a response of two segments: with Nagle, the
        // write waits for a delayed ACK, about 40 ms, and the later requests meet the head
        // timeout of the server. A client of HTTP sends with no delay, as curl does.
        client.set_nodelay(true).unwrap();
        client
    };
    (0..count).map(connect).collect()
}

fn request(client: &mut TcpStream, index: usize) {
    write!(client, "GET /{index} HTTP/1.1\r\nhost: server.test\r\n\r\n").unwrap();
}

fn response(client: &mut TcpStream) {
    let mut response = [0; RESPONSE.len()];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response[..], RESPONSE);
}

/// Serves `CONNECTIONS` connections of `REQUESTS` requests each through a server of `placement` on
/// `WORKERS` local workers, with each connection open until the last request of each. Gives the
/// report of the close, and the threads that ran the requests of each connection.
fn serve(placement: Placement) -> (Report, BTreeMap<Vec<u8>, Vec<ThreadId>>) {
    let runtime = builder().build().unwrap();
    let (seen, sightings) = mpsc::channel();
    let server = start(&runtime, placement, CONNECTIONS, seen);
    let mut clients = connect(&server, CONNECTIONS);
    for _ in 0..REQUESTS {
        for (index, client) in clients.iter_mut().enumerate() {
            request(client, index);
            response(client);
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

/// The acceptor gives each connection to another worker, and the connection keeps its place in the
/// limit of the runtime. So a client above that limit waits in the backlog until another one leaves.
#[test]
fn the_acceptor_serves_no_more_connections_at_a_time_than_the_limit_of_the_runtime() {
    const PLACES: u32 = 4;
    const CLIENTS: usize = 32;
    let runtime = builder().connections(NonZeroU32::new(PLACES).unwrap()).build().unwrap();
    let (seen, sightings) = mpsc::channel();
    let server = start(&runtime, Placement::Acceptor, CLIENTS, seen);
    let mut clients = connect(&server, CLIENTS);
    for (index, client) in clients.iter_mut().enumerate() {
        request(client, index);
    }
    let mut served = 0;
    for (left, mut client) in clients.into_iter().enumerate() {
        response(&mut client);
        served += sightings.try_iter().count();
        assert!(
            served <= left + PLACES as usize,
            "{served} clients had a place after {left} left"
        );
    }
    let report = runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
    assert_eq!((report.accepted, report.refused), (CLIENTS as u64, 0));
}

#[test]
fn serve_refuses_a_connection_limit_whose_places_the_workers_cannot_allocate() {
    // The places of `usize::MAX` connections overflow the address space on each worker. A server
    // whose workers hold no places serves nothing, so `serve` must refuse it, with the default
    // placement of each platform.
    let runtime = builder().build().unwrap();
    let mut handle = runtime.handle().unwrap();
    let accept = Accept::new(NonZeroUsize::MAX);
    let make = || Ok(support::core_server(Transport::Plain));
    let handler = |_: rsnetwork_rsasync::server::Exchange<rsasync::local::TcpStream>| async { Ok(()) };
    let address = "127.0.0.1:0".parse().unwrap();
    let serve = Server::serve(&mut handle, address, accept, support::pools(), make, handler);
    let refused = runtime.block_on(serve).unwrap().unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::OutOfMemory);
    assert!(
        !runtime.shutdown().expired(),
        "each operation ended in the grace period"
    );
}
