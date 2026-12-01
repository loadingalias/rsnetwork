//! The rsasync binding of rsnetwork: the protocol engines of the core on the workers of an
//! rsasync runtime.
//!
//! - `local` binds the connections of the core to the thread-per-core workers of rsasync. Each
//!   connection lives on one worker for its life, and its handlers can be `!Send`.
//! - `Clock` is the clock of each connection: the native clock of the timers of each worker.
//! - `Blocking` runs blocking jobs, for example host lookups, on the blocking service of the
//!   runtime.
//!
//! The binding serves on Linux, on x86_64 and aarch64, where a reuse-port group spreads the
//! connections over the workers, so it has its items only on these targets. The binding starts no
//! runtime and no thread: call it in a task of a worker, or in the root of `Runtime::block_on`.

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod blocking;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub mod local;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub use blocking::Blocking;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub use clock::Clock;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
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
            NativeClock::new(Suspend::Pauses).expect("Linux has a monotonic clock on each target of rsasync")
        })
    }
}

/// What a body read gave, with no borrow: the outcome stays in the connection, which gives it
/// again.
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
enum Step {
    Bytes(usize),
    Full,
    Done,
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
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
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn queued(result: Result<(), rsnetwork::drive::Error>) -> Result<Option<()>, rsnetwork::drive::Error> {
    match result {
        Ok(()) => Ok(Some(())),
        Err(error) if error.kind() == rsnetwork::drive::Kind::Overload => Ok(None),
        Err(error) => Err(error),
    }
}
