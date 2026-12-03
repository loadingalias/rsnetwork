//! The rsasync binding of rsnetwork: the protocol engines of the core on the workers of an
//! rsasync runtime, in its two modes.
//!
//! - `client::Http1`, `client::Http2`, `server::Http`, and `tls::Stream` are the connections of
//!   the core on a TCP stream of rsasync. Each call awaits the progress that it needs, so a body
//!   read moves its own bytes: no task and no second object to poll. `Socket` is the step of each
//!   call, and it drives each vocabulary of the core.
//! - The streams of an HTTP/2 connection run in tasks of their own. The handles of the connection
//!   share it: the handle that awaits drives it, and each handle puts its own output into the send
//!   queue of the stream.
//! - The stream sets the mode of its connection (`Tcp`). On an `rsasync::local::TcpStream`, the
//!   connection stays on its worker for its life, and its handlers can be `!Send`. On an
//!   `rsasync::movable::TcpStream`, the connection is `Send` and moves with its task.
//! - `local::Server` serves each connection on one local worker for its life. It takes them from
//!   one listener on each worker, in one reuse-port group, or from one acceptor that gives each
//!   connection to the worker with the fewest live connections (`local::Placement`).
//!   `movable::Server` serves each connection of one listener in a movable task. The close of each one stops the accepts, drains each connection, and joins
//!   each task.
//! - `Clock` is the clock of each connection: the native clock of the timers of each worker.
//! - `Blocking` runs blocking jobs, for example host lookups, on the blocking service of the
//!   runtime.
//!
//! The binding serves where the workers of rsasync run: on Linux and macOS, on x86_64 and aarch64.
//! It has its items only on these targets. The binding starts no runtime and no thread: call it in
//! a task of a worker, or in the root of `Runtime::block_on`.

// The crate has its items only where the workers of rsasync run.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
// A mount on the movable pool states that the response body of a handler reads in a `Send`
// future: `Body<next(..): Send>`. The parser checks this syntax before `cfg` removes the mounts of
// a build with no `http` feature, so the gate is on in each build that has the items.
#![feature(return_type_notation)]

mod blocking;
pub mod client;
mod hand;
pub mod local;
pub mod movable;
pub mod server;
mod shared;
mod socket;
mod tcp;
pub mod tls;

pub use blocking::Blocking;
pub use clock::Clock;
pub use socket::Socket;
pub use tcp::Tcp;

mod clock {
    use core::time::Duration;
    use std::sync::OnceLock;

    use rsasync::clock::{NATIVE, NativeClock};
    use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};

    /// The clock of the binding: the native monotonic clock of rsasync, which pauses while the
    /// system is suspended. The timers of each worker run on it.
    ///
    /// Make each connection of the core with [`domain`](Self::domain), and each deadline with
    /// [`deadline`](Self::deadline). Each clock of a process reads the same clock of the system,
    /// so their times compare.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Clock;

    impl Clock {
        /// The domain of the times of this clock.
        pub const fn domain(self) -> ClockDomain {
            ClockDomain::new(NATIVE, Suspend::Pauses)
        }

        /// The time now.
        pub fn now(self) -> Instant {
            native().now()
        }

        /// The deadline `after` the time now. It saturates at the end of the clock.
        pub fn deadline(self, after: Duration) -> Deadline {
            let nanos = u64::try_from(after.as_nanos()).unwrap_or(u64::MAX);
            Deadline::at(Instant::new(self.domain(), self.now().as_nanos().saturating_add(nanos)))
        }
    }

    /// The native clock that pauses while the system is suspended, which each worker uses.
    fn native() -> NativeClock {
        static NATIVE_CLOCK: OnceLock<NativeClock> = OnceLock::new();
        *NATIVE_CLOCK.get_or_init(|| {
            NativeClock::new(Suspend::Pauses).expect("each target of the binding has a monotonic clock that pauses")
        })
    }
}

/// What a body read gave, with no borrow: the outcome stays in the connection, which gives it
/// again.
enum Step {
    Bytes(usize),
    Full,
    Done,
}

impl Step {
    /// The step of `read`, or `None` when no byte waits.
    fn of(read: &rsnetwork::body::Read<'_>) -> Option<Self> {
        use rsnetwork::body::Read;
        match read {
            Read::Bytes(count) => Some(Self::Bytes(*count)),
            Read::Full => Some(Self::Full),
            Read::Done(_) => Some(Self::Done),
            Read::Wait => None,
        }
    }
}

/// The result of a call that queues output: `None` while the output queue is full, so the
/// binding sends the output and calls again.
fn queued(result: Result<(), rsnetwork::drive::Error>) -> Result<Option<()>, rsnetwork::drive::Error> {
    match result {
        Ok(()) => Ok(Some(())),
        Err(error) if error.kind() == rsnetwork::drive::Kind::Overload => Ok(None),
        Err(error) => Err(error),
    }
}
