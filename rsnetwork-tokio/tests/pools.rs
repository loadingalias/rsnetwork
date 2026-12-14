//! The pools of the Tokio binding (N123): the connections that a thread drives take their receive
//! regions and their TLS output regions from one pool of that thread. The rules: a steady TLS
//! exchange allocates nothing; a connection that waits for bytes holds no slot; and a connection
//! that finds each slot in use waits, loses no byte, and wakes at the return of a slot on another
//! thread.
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
use rsnetwork::tls::{self, RECORD_BYTES_MAX, StreamLimits};
use rsnetwork_tokio::tls::Stream;
use rsnetwork_tokio::{Clock, Pools};
use support::{PATIENCE, TLS, on_each_runtime, once};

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

/// Pools of `slots` slots that each hold a whole TLS record, on a budget of their own.
fn pools(slots: u32) -> Pools {
    Pools::new(
        &support::budget(),
        NonZeroU32::new(slots).unwrap(),
        Layout::array::<u8>(RECORD_BYTES_MAX).unwrap(),
    )
}

/// A client and a server TLS stream over loopback, after their handshake, each on `pools`.
async fn connected(pools: &Pools) -> (Stream, Stream) {
    let (listener, address) = support::listener().await;
    let budget = support::budget();
    let config = support::client_config();
    let core = tls::Stream::connect(&config, "server.test", LIMITS, Clock.domain(), &budget).unwrap();
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut client = Stream::new(core, tcp, pools.clone()).unwrap();
    let (tcp, _) = listener.accept().await.unwrap();
    let core = tls::Stream::accept(&support::server_config(), LIMITS, Clock.domain(), &budget).unwrap();
    let mut server = Stream::new(core, tcp, pools.clone()).unwrap();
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
        let pools = pools(4);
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
        // One slot for the four streams of the thread.
        let pools = pools(1);
        let (mut idle_client, mut idle) = connected(&pools).await;
        let (mut client, mut server) = connected(&pools).await;
        let mut buffer = Vec::with_capacity(4096);
        idle_client.write(&Lease::from(&QUERY[..])).await.unwrap();
        receive(&mut idle, &mut buffer, QUERY.len()).await;
        // The idle server reads, finds no byte, and waits.
        let mut waits = pin!(view(&mut idle));
        assert!(once(waits.as_mut()).await.is_none(), "the idle server got bytes");
        // The other pair needs the one slot: the waiting read holds none.
        client.write(&Lease::from(&QUERY[..])).await.unwrap();
        let received = tokio::time::timeout(PATIENCE, receive(&mut server, &mut buffer, QUERY.len()));
        received.await.expect("a waiting read holds the one slot");
        assert_eq!(buffer, QUERY);
    });
}

#[test]
fn a_full_pool_holds_back_the_read_and_a_slot_that_returns_on_another_thread_wakes_it() {
    on_each_runtime(|| async {
        let pools = pools(2);
        let (mut client, mut server) = connected(&pools).await;
        // The server keeps a view of each of two records, so each slot of the thread is in use.
        client.write(&Lease::from(&b"first"[..])).await.unwrap();
        let first = view(&mut server).await;
        client.write(&Lease::from(&b"second"[..])).await.unwrap();
        let second = view(&mut server).await;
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
