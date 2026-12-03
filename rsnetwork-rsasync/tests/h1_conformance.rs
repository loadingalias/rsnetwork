//! The H1 conformance suite on the rsasync bindings (N010 through N108, N117, and N127). Each
//! vector of `conformance` runs over a loopback TCP stream through `rsnetwork_rsasync::Socket`,
//! with receive buffers of 64 KiB and of one byte: on a local stream in `Runtime::block_on`, also
//! on one that came as the acceptor of a local server gives it, and on a movable stream in a
//! movable task. Each outcome must be one that its RFC permits, and the outcome and the bytes of
//! the whole input in memory.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

#[path = "../../tests/conformance/mod.rs"]
#[expect(
    dead_code,
    reason = "a stream runs the whole input and regions of one byte, not the cut and the seeded schedules"
)]
mod conformance;

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64};
use core::time::Duration;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use conformance::{Carry, Input, Memory, Progress, ROUNDS, Schedule, Sizes, Step, check_each, same, turns};
use rsasync::driver::TcpOptions;
use rsasync::runtime::{ReceiveBuffers, Runtime};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Kind;
use rsnetwork::host::{Connection, Engine, Io as _, Pools};
use rsnetwork::time::ClockDomain;
use rsnetwork_rsasync::{Clock, Socket, Tcp};

/// The longest wait for bytes of the peer to arrive. A run that needs more makes no progress.
const ARRIVAL: Duration = Duration::from_secs(10);

/// The transport of a run.
#[derive(Clone, Copy, Debug)]
enum Transport {
    /// Regions and writes in memory: the result of the whole input.
    Memory,
    /// A loopback TCP stream through the binding, with receive buffers of this size.
    Rsasync(usize),
    /// The same, on a stream that came as the acceptor of a local server gives it (N117): an
    /// rsasync listener accepted it, and it gave its descriptor before any operation.
    Handed(usize),
    /// A loopback TCP stream through the binding on a movable stream, in a movable task of a pool
    /// of two workers (N127), with receive buffers of this size.
    Movable(usize),
}

impl Carry for Transport {
    fn clock(self) -> ClockDomain {
        match self {
            Self::Memory => conformance::CLOCK,
            Self::Rsasync(_) | Self::Handed(_) | Self::Movable(_) => Clock.domain(),
        }
    }

    fn carry<E: Engine<Event: Send> + Send + 'static>(
        self,
        input: Input<'_, E>,
        answer: impl FnMut(&mut Connection<E>, Option<E::Event>) -> bool + Send + 'static,
    ) -> (Vec<u8>, Vec<Step>, Result<(), Kind>) {
        let (connection, input, progress, _schedule) = input;
        let run = (connection, input.to_vec(), progress, answer);
        let (runtime, ran) = match self {
            Self::Memory => return Memory.carry((run.0, input, run.2, _schedule), run.3),
            Self::Rsasync(size) | Self::Handed(size) => {
                let runtime = runtime(size, 0);
                let handed = matches!(self, Self::Handed(_));
                let ran = runtime.block_on(async move {
                    let (near, far) = if handed { handed_pair().await } else { pair() };
                    let probe = near.try_clone().unwrap();
                    let stream = rsasync::local::TcpStream::adopt(OwnedFd::from(near)).unwrap();
                    carried(stream, probe, far, run).await
                });
                (runtime, ran.unwrap_or_else(|_| panic!("the root of the run ended")))
            }
            Self::Movable(size) => {
                let runtime = runtime(size, 2);
                let ran = runtime.block_on(async move {
                    let task = rsasync::task::spawn_movable(async move {
                        let (near, far) = pair();
                        let probe = near.try_clone().unwrap();
                        let stream = rsasync::movable::TcpStream::adopt(OwnedFd::from(near)).unwrap();
                        carried(stream, probe, far, run).await
                    });
                    let task = task.unwrap_or_else(|_| panic!("the pool has a free task slot"));
                    match task.join().await {
                        rsasync::task::Outcome::Completed(ran) => ran,
                        _ => panic!("the movable task did not complete"),
                    }
                });
                (runtime, ran.unwrap_or_else(|_| panic!("the root of the run ended")))
            }
        };
        let report = runtime.shutdown();
        assert!(!report.expired(), "each operation ended before the grace period");
        ran
    }
}

/// A runtime with receive buffers of `size` bytes, and `movable` movable workers.
fn runtime(size: usize, movable: u32) -> Runtime {
    let buffers = ReceiveBuffers::new(NonZeroU32::new(64).unwrap(), Layout::array::<u8>(size).unwrap());
    Runtime::builder()
        .movable_workers(movable)
        .receive_buffers(Some(buffers))
        .build()
        .unwrap()
}

/// A connected loopback pair of std sockets: the socket of the connection, and the socket of the
/// peer.
fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    (near, listener.accept().unwrap().0)
}

/// A pair as the acceptor gives a connection: an rsasync listener accepts it, and the stream gives
/// its descriptor before any operation.
async fn handed_pair() -> (TcpStream, TcpStream) {
    let address = "127.0.0.1:0".parse().unwrap();
    let mut listener = rsasync::local::TcpListener::bind(address, TcpOptions::default())
        .unwrap()
        .await
        .unwrap()
        .unwrap();
    let far = TcpStream::connect(listener.local_addr()).unwrap();
    let (accepted, _) = listener.accept().unwrap().await.unwrap().unwrap();
    let fd = accepted
        .into_fd()
        .unwrap_or_else(|_| panic!("an accepted stream has no state"));
    (TcpStream::from(fd), far)
}

/// The connection, the input, the shared progress, and the application of a run.
type Run<E, A> = (Connection<E>, Vec<u8>, Arc<Progress>, A);

/// Runs a connection over `stream` through the binding, as the runner in memory does. `probe` is
/// a second handle of the socket of `stream`, which only peeks. The peer, on `far`, is a std
/// socket in a thread of its own. It writes each part of the input that becomes available, and
/// reads each byte that the connection sends, until the end of the stream.
///
/// The connection asks the peer for each part in a call, and the call waits until the part
/// arrived: no receive of the stream runs in that time. A later call counts those bytes as
/// received when the socket holds no byte, so the binding moved each of them to the connection.
/// Between the calls, the binding moves the bytes and waits as it does for each application.
async fn carried<S: Tcp, E: Engine>(
    stream: S,
    probe: TcpStream,
    far: TcpStream,
    (connection, input, progress, mut answer): Run<E, impl FnMut(&mut Connection<E>, Option<E::Event>) -> bool>,
) -> (Vec<u8>, Vec<Step>, Result<(), Kind>) {
    // A plain connection seals no record: one small slot.
    let pools = Pools::new(
        &Budget::new(NonZeroU64::new(1 << 20).unwrap()),
        NonZeroU32::MIN,
        Layout::new::<u8>(),
    );
    let mut socket = Socket::new(connection, stream, pools).unwrap();
    let (asks, asked) = mpsc::channel();
    let (arrivals, arrived) = mpsc::channel();
    // A movable task holds the borrow of the call across its polls, so the receiver must be `Sync`.
    let arrived = Mutex::new(arrived);
    let peer = {
        let probe = probe.try_clone().unwrap();
        thread::spawn(move || peer(far, &input, &asked, &arrivals, &probe))
    };
    let (mut written, mut steps) = (0, Vec::new());
    let released = socket.until(|connection, now| {
        if written > progress.read() && drained(&probe) {
            progress.set_read(written);
        }
        turns(connection, now, &mut answer, &mut steps);
        if written < progress.available() {
            written = progress.available();
            asks.send(written).unwrap();
            let arrived = arrived.lock().unwrap();
            arrived.recv_timeout(ARRIVAL).expect("the part of the peer arrives");
        }
        Ok(connection.release())
    });
    let end = released.await.unwrap().expect("the connection released");
    let outstanding = socket.close().await;
    assert!(outstanding.is_empty(), "{outstanding:?} did not go");
    let sent = peer.join().unwrap();
    (sent, steps, end.map_err(|error| error.kind()))
}

/// The peer of a run. It writes the input up to each end that `asked` gives, each part in one
/// write, and tells `arrivals` when the part is in the socket of the connection. After the last
/// byte, it shuts down its write side. It reads each byte of the output until the end of the
/// stream, and gives them.
fn peer(
    mut far: TcpStream,
    input: &[u8],
    asked: &Receiver<usize>,
    arrivals: &Sender<()>,
    probe: &TcpStream,
) -> Vec<u8> {
    far.set_nonblocking(true).unwrap();
    far.set_nodelay(true).unwrap();
    let (mut written, mut shut, mut sent) = (0, false, Vec::new());
    for _ in 0..ROUNDS * 100 {
        if let Ok(end) = asked.try_recv() {
            let part = &input[written..end];
            if !part.is_empty() {
                assert_eq!(far.write(part).unwrap(), part.len(), "one write carries each part");
                arrive(probe);
            }
            written = end;
            arrivals.send(()).unwrap();
        }
        if written == input.len() && !shut {
            far.shutdown(Shutdown::Write).unwrap();
            shut = true;
        }
        let mut bytes = [0; 4096];
        match far.read(&mut bytes) {
            Ok(0) => return sent,
            Ok(count) => sent.extend_from_slice(&bytes[..count]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::yield_now(),
            Err(error) => panic!("the peer cannot read: {error}"),
        }
    }
    panic!("the peer saw no end of the stream in {} rounds", ROUNDS * 100);
}

/// Waits until a byte that the peer wrote is in the socket of the connection. A loopback socket
/// can deliver a segment after the write that sent it.
fn arrive(probe: &TcpStream) {
    for _ in 0..ROUNDS * 100 {
        match probe.peek(&mut [0]) {
            Ok(count) if count > 0 => return,
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::yield_now(),
            other => panic!("the socket gave {other:?} before the bytes of the peer"),
        }
    }
    panic!("the bytes of the peer did not arrive");
}

/// Whether the socket of the connection holds no byte: the binding moved each byte that arrived.
fn drained(probe: &TcpStream) -> bool {
    match probe.peek(&mut [0]) {
        Ok(count) => count == 0,
        Err(error) => error.kind() == ErrorKind::WouldBlock,
    }
}

/// Over a loopback stream through the rsasync binding, each vector gives an outcome that its RFC
/// permits, and the outcome and the bytes of the whole input in memory: with receive buffers of
/// 64 KiB, and of one byte, on a local stream of the binding, on one that came as the acceptor
/// gives it, and on a movable stream in a movable task.
#[test]
fn over_rsasync_each_vector_gives_the_result_of_the_whole_input() {
    check_each(|vector, run| {
        let whole = run(Transport::Memory, Schedule::WHOLE);
        for (size, regions, schedule) in [
            (Transport::Rsasync(1 << 16), Sizes::Whole, "buffers of 64 KiB"),
            (Transport::Rsasync(1), Sizes::Each(1), "buffers of one byte"),
            (
                Transport::Handed(1 << 16),
                Sizes::Whole,
                "a handed stream and buffers of 64 KiB",
            ),
            (
                Transport::Handed(1),
                Sizes::Each(1),
                "a handed stream and buffers of one byte",
            ),
            (
                Transport::Movable(1 << 16),
                Sizes::Whole,
                "a movable stream and buffers of 64 KiB",
            ),
            (
                Transport::Movable(1),
                Sizes::Each(1),
                "a movable stream and buffers of one byte",
            ),
        ] {
            let stream = run(size, Schedule::new(regions, Sizes::Whole));
            if !vector
                .permitted
                .iter()
                .any(|permitted| permitted.admits(&stream.outcome))
            {
                return Err(format!("with {schedule}: {:?}", stream.outcome));
            }
            same(&whole, &stream, schedule)?;
        }
        Ok(())
    });
}
