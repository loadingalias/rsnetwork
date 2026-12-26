//! The pools of the Tokio binding (N123, N139): the connections that a thread drives take their
//! receive regions and their TLS output regions from one pool of that thread. The rules: a steady TLS
//! exchange allocates nothing; a connection that waits for bytes holds no slot; a connection that
//! finds each slot in use goes on while the budget has room, and a head that waits keeps no last
//! slot; and with no room, a connection waits, loses no byte, and wakes at the return of a slot on
//! another thread.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
// The two ends of a handshake wait for each other in one task.
#![feature(future_join)]

#[expect(
    dead_code,
    reason = "these cases need only the runtimes and the configurations of the support"
)]
mod support;

use core::alloc::{GlobalAlloc, Layout};
use core::future::join;
use core::num::{NonZeroU32, NonZeroUsize};
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Waker};
use core::time::Duration;
use std::alloc::System;
use std::sync::Arc;
use std::task::Wake;

use rsnetwork::body::{Part, Read};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::tls::{self, RECORD_BYTES_MAX, StreamLimits};
use rsnetwork_tokio::server::Http;
use rsnetwork_tokio::tls::Stream;
use rsnetwork_tokio::{Clock, Pools};
use support::{PATIENCE, TLS, Transport, on_each_runtime, once};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

const LIMITS: StreamLimits = StreamLimits {
    tls: TLS,
    queue: NonZeroUsize::new(16).unwrap(),
    handshake_timeout: Some(PATIENCE),
};

/// The sleeps before the count of a steady exchange, each one a wait of the thread that runs it.
const WARM_SLEEPS: u32 = 3;
const WARM_SLEEP: Duration = Duration::from_millis(10);

/// The query and the answer of one exchange, as in a database protocol.
static QUERY: [u8; 64] = [b'q'; 64];
static ANSWER: [u8; 160] = [b'a'; 160];

/// The allocations of the process, on each thread. Nextest runs each test in a process of its
/// own, so only the test counts.
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

/// Counts each allocation of the process, and forwards it to the system allocator.
struct Counting;

#[expect(
    unsafe_code,
    reason = "the test allocator counts each allocation and forwards it unchanged"
)]
// SAFETY: each method gives the system allocator the arguments of the caller unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller keeps the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The allocations of the process so far. It first counts one known allocation, so a count of
/// zero cannot come from a counter that does not count.
fn allocations() -> u64 {
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    drop(core::hint::black_box(Vec::<u8>::with_capacity(1)));
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    assert!(after > before, "the counter sees no allocation");
    after
}

/// Pools of `slots` slots that each hold a whole TLS record, on `budget`.
fn pools(budget: &Budget, slots: u32) -> Pools {
    Pools::new(
        budget,
        NonZeroU32::new(slots).unwrap(),
        Layout::array::<u8>(RECORD_BYTES_MAX).unwrap(),
    )
}

/// The two ends of a TCP connection over loopback: that of the client, and that of the server.
async fn pair() -> (TcpStream, TcpStream) {
    let (listener, address) = support::listener().await;
    let client = TcpStream::connect(address).await.unwrap();
    (client, listener.accept().await.unwrap().0)
}

/// A server TLS stream on `tcp` and `pools`.
fn accepted(tcp: TcpStream, pools: &Pools) -> Stream {
    let core = tls::Stream::accept(&support::server_config(), LIMITS, Clock.domain(), &support::budget()).unwrap();
    Stream::new(core, tcp, pools.clone()).unwrap()
}

/// A client and a server TLS stream over loopback, after their handshake, each on `pools`.
async fn connected(pools: &Pools) -> (Stream, Stream) {
    let (near, far) = pair().await;
    let config = support::client_config();
    let core = tls::Stream::connect(&config, "server.test", LIMITS, Clock.domain(), &support::budget()).unwrap();
    let mut client = Stream::new(core, near, pools.clone()).unwrap();
    let mut server = accepted(far, pools);
    let (near, far) = join!(client.handshake(), server.handshake()).await;
    near.unwrap();
    far.unwrap();
    (client, server)
}

/// Reads `length` bytes from `stream` into `buffer`, which keeps its capacity.
async fn receive(stream: &mut Stream, buffer: &mut Vec<u8>, length: usize) {
    buffer.clear();
    let mut loan = WriteLoan::new(core::mem::take(buffer));
    while loan.filled().len() < length {
        let read = stream.read_into(&mut loan).await.unwrap();
        assert!(matches!(read, Read::Bytes(_)), "the stream gave {read:?}");
    }
    *buffer = loan.into_inner();
}

/// The bytes of the next part of `stream`, as a view that keeps its slot.
async fn view(stream: &mut Stream) -> Lease {
    match stream.next().await.unwrap() {
        Part::Data(data) => data,
        Part::End(outcome) => panic!("the stream ended with {outcome:?}"),
    }
}

#[test]
fn a_steady_tls_exchange_allocates_nothing_on_either_runtime() {
    on_each_runtime(|| async {
        let pools = pools(&support::budget(), 4);
        let (mut client, mut server) = connected(&pools).await;
        let (query, answer) = (Lease::from(&QUERY[..]), Lease::from(&ANSWER[..]));
        let mut buffer = Vec::with_capacity(4096);
        // Tokio makes its list of deferred wakes at the first one, for example when the binding
        // spends the cooperative budget of the task. A yield pays for it before the count.
        tokio::task::yield_now().await;
        // On the multi-thread runtime, this future runs on the thread of `block_on`, whose park
        // waits on a condition variable. On macOS, std allocates that variable at the first wait,
        // which only a loaded host reaches in the exchanges. Sleeps make that first wait come
        // before the count.
        for _ in 0..WARM_SLEEPS {
            tokio::time::sleep(WARM_SLEEP).await;
        }
        let before = allocations();
        for _ in 0..200 {
            client.write(&query).await.unwrap();
            receive(&mut server, &mut buffer, QUERY.len()).await;
            assert_eq!(buffer, QUERY);
            server.write(&answer).await.unwrap();
            receive(&mut client, &mut buffer, ANSWER.len()).await;
            assert_eq!(buffer, ANSWER);
        }
        // The counter counts one allocation of its own.
        assert_eq!(allocations() - before, 1, "a steady exchange allocated");
    });
}

#[test]
fn a_connection_that_waits_for_bytes_holds_no_slot() {
    on_each_runtime(|| async {
        let pools = pools(&support::budget(), 1);
        let (mut idle_client, mut idle) = connected(&pools).await;
        let mut buffer = Vec::with_capacity(4096);
        idle_client.write(&Lease::from(&QUERY[..])).await.unwrap();
        receive(&mut idle, &mut buffer, QUERY.len()).await;
        // The idle server reads, finds no byte, and waits.
        let mut waits = pin!(view(&mut idle));
        assert!(once(waits.as_mut()).await.is_none(), "the idle server got bytes");
        let free = pools.with(|pool| pool.acquire().is_ok()).unwrap();
        assert!(free, "a waiting read holds the one slot");
    });
}

#[test]
fn slow_peers_that_hold_each_slot_stop_no_connection() {
    on_each_runtime(|| async {
        let pools = pools(&support::budget(), 2);
        let mut slow = Vec::new();
        for _ in 0..2 {
            let (mut peer, tcp) = pair().await;
            // The start of the header of a TLS record.
            peer.write_all(&[22, 3, 1]).await.unwrap();
            tcp.readable().await.unwrap();
            let mut server = accepted(tcp, &pools);
            assert!(once(pin!(server.handshake())).await.is_none());
            slow.push((peer, server));
        }
        let free = pools.with(|pool| pool.acquire().is_ok()).unwrap();
        assert!(!free, "the slow peers hold no slot, so the case checks nothing");
        let (mut client, mut server) = connected(&pools).await;
        let mut buffer = Vec::with_capacity(4096);
        client.write(&Lease::from(&QUERY[..])).await.unwrap();
        receive(&mut server, &mut buffer, QUERY.len()).await;
        assert_eq!(buffer, QUERY);
        // They hold their slots until here.
        drop(slow);
    });
}

#[test]
fn a_request_that_waits_for_its_response_keeps_no_last_slot() {
    on_each_runtime(|| async {
        let budget = support::budget();
        let pools = pools(&budget, 1);
        let (mut waiting, mut rest) = (Vec::new(), None);
        for target in ["/first", "/second", "/third"] {
            let (mut peer, tcp) = pair().await;
            let request = format!("GET {target} HTTP/1.1\r\nhost: server.test\r\n\r\n");
            peer.write_all(request.as_bytes()).await.unwrap();
            let mut server = Http::new(support::core_server(Transport::Plain), tcp, pools.clone()).unwrap();
            let exchange = server.request().await.expect("a request that waits holds the one slot");
            waiting.push((peer, server, exchange.unwrap(), target));
            // The budget has room for the heads, and not for a region.
            rest.get_or_insert_with(|| budget.reserve(budget.available() - 4096).unwrap());
        }
        for (_, _, exchange, target) in &waiting {
            assert_eq!(exchange.head().target().as_bytes(), target.as_bytes());
        }
    });
}

#[test]
fn a_full_pool_holds_back_the_read_and_a_slot_that_returns_on_another_thread_wakes_it() {
    on_each_runtime(|| async {
        let budget = support::budget();
        let pools = pools(&budget, 2);
        let (mut client, mut server) = connected(&pools).await;
        // The server keeps a view of each of two records, so each slot of the thread is in use.
        client.write(&Lease::from(&b"first"[..])).await.unwrap();
        let first = view(&mut server).await;
        client.write(&Lease::from(&b"second"[..])).await.unwrap();
        let second = view(&mut server).await;
        // The budget has no room, so the read cannot take a region of its own.
        let _rest = budget.reserve(budget.available()).unwrap();
        client.write(&Lease::from(&b"third"[..])).await.unwrap();
        // The read waits with a waker of the test, so only a wake of the read tells that it can go
        // on.
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut third = pin!(view(&mut server));
        let waits = third.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(waits.is_pending(), "a read took a slot that is in use");
        // The view drops on another thread, and its slot returns to the pool of this thread.
        std::thread::spawn(move || assert_eq!(first.bytes(), b"first"))
            .join()
            .unwrap();
        assert!(woken.0.load(Ordering::Relaxed), "the returned slot woke no read");
        let third = tokio::time::timeout(PATIENCE, third).await.unwrap();
        assert_eq!((third.bytes(), second.bytes()), (&b"third"[..], &b"second"[..]));
    });
}

/// A waker that records its wake.
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}
