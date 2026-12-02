//! The memory of the server of the rsasync thread-per-core binding (N108): the server keeps no
//! state of a connection after the connection ends, so its memory stays the same however many
//! connections it served.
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
    reason = "the memory case needs only the limits and the server of the support"
)]
mod support;

use core::alloc::{GlobalAlloc, Layout};
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::alloc::System;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::thread;
use std::time::Instant;

use rsasync::runtime::Runtime;
use rsnetwork::buffer::Lease;
use rsnetwork_rsasync::Clock;
use rsnetwork_rsasync::local::{Accept, Server};
use rsnetwork_rsasync::server::Exchange;
use support::{PATIENCE, Transport, ok};

/// The bytes that the process allocated, and the bytes that it freed.
static ALLOCATED: AtomicU64 = AtomicU64::new(0);
static FREED: AtomicU64 = AtomicU64::new(0);

/// Counts the bytes of each allocation of the process, and forwards it to the system allocator.
struct Counting;

#[expect(
    unsafe_code,
    reason = "the test allocator counts each allocation and forwards it unchanged"
)]
// SAFETY: each method gives the system allocator the arguments of the caller unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        FREED.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.fetch_add(new_size as u64, Ordering::Relaxed);
        FREED.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The local workers of the runtime, each with its own listener.
const WORKERS: u32 = 2;

/// The connections that pay for the state that the server makes once, and then the connections
/// whose state must not stay.
const WARM: usize = 64;
const MORE: usize = 512;

/// The samples of the live bytes, 20 ms apart, that must agree before the count.
const STILL: usize = 5;

/// The live bytes of the process once they stop changing: the tasks of the connections ended.
fn settled() -> u64 {
    let live = || {
        ALLOCATED
            .load(Ordering::Relaxed)
            .wrapping_sub(FREED.load(Ordering::Relaxed))
    };
    let started = Instant::now();
    let (mut last, mut same) = (live(), 0);
    while same < STILL {
        assert!(started.elapsed() < PATIENCE, "the live bytes did not settle");
        thread::sleep(Duration::from_millis(20));
        let now = live();
        (last, same) = if now == last { (last, same + 1) } else { (now, 0) };
    }
    last
}

/// Sends `count` requests to `address`, each on a connection of its own that the server closes.
fn serve(address: SocketAddr, count: usize) {
    let mut response = Vec::with_capacity(256);
    for _ in 0..count {
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client.set_nodelay(true).unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: server.test\r\nconnection: close\r\n\r\n")
            .unwrap();
        response.clear();
        client.read_to_end(&mut response).unwrap();
        assert!(response.ends_with(b"\r\n\r\nok"), "the server gave {response:?}");
    }
}

#[test]
fn a_server_keeps_no_memory_of_the_connections_that_ended() {
    let runtime = Runtime::builder()
        .local_workers(WORKERS)
        .receive_buffers(Some(support::receive_buffers()))
        .build()
        .unwrap();
    let mut handle = runtime.handle().unwrap();
    let serve_ok = async move {
        let address = "127.0.0.1:0".parse().unwrap();
        let make = || Ok(support::core_server(Transport::Plain));
        let handler = |mut exchange: Exchange<rsasync::local::TcpStream>| async move {
            exchange.respond(&ok(Some(2))).await?;
            exchange.write(&Lease::from(&b"ok"[..])).await?;
            exchange.finish().await
        };
        let connections_max = NonZeroUsize::new(4).unwrap();
        Server::serve(
            &mut handle,
            address,
            Accept::new(connections_max),
            support::pools(),
            make,
            handler,
        )
        .await
    };
    let server = runtime.block_on(serve_ok).unwrap().unwrap();
    serve(server.local_addr(), WARM);
    let warm = settled();
    serve(server.local_addr(), MORE);
    let more = settled();
    assert_eq!(more, warm, "the server kept memory of {MORE} connections that ended");
    let report = runtime.block_on(server.close(Clock.deadline(PATIENCE))).unwrap();
    assert_eq!(report.accepted, (WARM + MORE) as u64);
}
