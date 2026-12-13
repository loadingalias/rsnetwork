//! The Tokio binding of rsnetwork: the protocol engines of the core on the Tokio runtime of the
//! application.
//!
//! - [`client::Http1`], [`client::Http2`], [`server::Http`], and [`tls::Stream`] are the
//!   connections of the core on a Tokio TCP socket. Each call awaits the progress that it needs,
//!   so a body read moves its own bytes: no task and no second object to poll.
//! - On HTTP/2, each stream has its own handle, a [`client::Exchange`] or a [`server::Exchange`],
//!   which can go to a task of its own. The handle that awaits drives the shared connection, and
//!   wakes only the handles whose streams changed.
//! - [`server::Server`] accepts connections, drives each one in a task of its own, and runs the
//!   handler once for each request: on HTTP/2 in a task for each stream. Its close stops the
//!   accepts, drains each connection, and joins each task.
//! - `quic::Endpoint` owns one UDP socket and one task, which drives each QUIC connection of the
//!   socket and joins at its close. Its connections and streams are handles that tasks share, and
//!   the streams implement the read and write traits of Tokio, also of `futures-io` with that
//!   feature. An endpoint that `quic::Endpoint::http3_server` makes carries HTTP/3, and
//!   [`server::Server`] serves it with the handler of its TCP connections. The module is on Linux
//!   (x86_64 and aarch64) and macOS (aarch64).
//! - [`Pools`] give the receive regions of each connection, and the regions that TLS seals its
//!   records into: one pool for each thread, which the connections that the thread drives share.
//! - [`Blocking`] admits blocking jobs, for example host lookups, under a bound, before they go to
//!   the blocking pool of Tokio, which has no bound of its own.
//! - [`Socket`] is the step of each call: a connection of the core, its socket, and the [`Clock`].
//!   It drives each vocabulary of the core, also a [`Connection`](rsnetwork::host::Connection).
//!   It gives the effects of Tokio to [`rsnetwork::bind`], so each type above is an alias of a
//!   type of that module on it, which has the reference of each call.
//!
//! The binding starts no runtime and no thread. Call it in a task of a Tokio runtime whose I/O
//! driver and timer are on, for example a runtime that `Builder::enable_all` made. The socket
//! rules are those of [`host::Tcp`](rsnetwork::host::Tcp).
//!
//! A server answers each request with `hello`, and a client sends one request over loopback:
//!
//! ```
//! use core::alloc::Layout;
//! use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
//! use core::time::Duration;
//!
//! use rsnetwork::body::Collect;
//! use rsnetwork::buffer::{Lease, WriteLoan};
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::client::{self, Request};
//! use rsnetwork::drive::TurnLimits;
//! use rsnetwork::h1::{self, BodyLimits};
//! use rsnetwork::h2;
//! use rsnetwork::server::{self, Cleartext, Linger, Response};
//! use rsnetwork::value::{Authority, Method, Status, Target};
//! use rsnetwork_tokio::server::Server;
//! use rsnetwork_tokio::{Clock, Pools};
//!
//! let head = h1::Limits { head_bytes: 8 * 1024, fields: 64, name_bytes: 64, value_bytes: 4 * 1024 };
//! let body = BodyLimits {
//!     body_bytes: 1 << 20,
//!     drain_bytes: 64 * 1024,
//!     extension_bytes: 256,
//!     trailer_bytes: 4 * 1024,
//!     trailer_fields: 16,
//! };
//! let turn = TurnLimits { bytes: 256 * 1024, frames: 1024, visits: 4096 };
//! let queue = NonZeroUsize::new(16).expect("not zero");
//! let linger = Linger { time: Duration::from_secs(5), bytes: 64 * 1024 };
//! let head_timeout = Some(Duration::from_secs(30));
//! // The HTTP/2 connection, which a server over TLS can select with ALPN `h2`.
//! let h2_settings = h2::Settings { max_concurrent_streams: 100, max_header_list_size: 16 * 1024, ..h2::Settings::INITIAL };
//! let h2 = h2::Limits { settings: h2_settings, work: 64 * 1024, encoder_table_bytes: 4096, connection_window: 1 << 20 };
//! let cleartext = Cleartext::Http1;
//! let server_limits = server::Limits { head, h2, body, turn, queue, head_timeout, linger, cleartext };
//! let budget = Budget::new(NonZeroU64::new(1 << 24).expect("not zero"));
//! // Each thread has 16 receive regions of 16 KiB, charged to the budget at its first use.
//! let slot = Layout::array::<u8>(16 * 1024)?;
//! let pools = Pools::new(&budget, NonZeroU32::new(16).expect("not zero"), slot);
//! let ok = Status::new(200)?;
//!
//! let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
//! runtime.block_on(async {
//!     let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
//!     let address = listener.local_addr()?;
//!     // Each accepted connection gets a server of the core.
//!     let make = {
//!         let budget = budget.clone();
//!         move || server::Http::plain(server_limits, Clock.domain(), &budget)
//!     };
//!     let connections = NonZeroUsize::new(1024).expect("not zero");
//!     let server = Server::serve(listener, connections, pools.clone(), make, move |mut exchange| async move {
//!         let hello = Response { status: ok, fields: &[], length: Some(5) };
//!         exchange.respond(&hello).await?;
//!         exchange.write(&Lease::from(&b"hello"[..])).await?;
//!         exchange.finish().await
//!     });
//!
//!     let core = client::Http1::plain(client::Limits { head, h2, body, turn, queue }, Clock.domain(), &budget)?;
//!     let stream = tokio::net::TcpStream::connect(address).await?;
//!     let mut client = rsnetwork_tokio::client::Http1::new(core, stream, pools)?;
//!     let request = Request {
//!         method: Method::GET,
//!         target: Target::new(b"/hello")?,
//!         authority: Authority::new(b"127.0.0.1")?,
//!         fields: &[],
//!         length: Some(0),
//!     };
//!     // One deadline covers the response head and each byte of the body.
//!     client.send(&request, Clock.deadline(Duration::from_secs(5))).await?;
//!     assert_eq!(client.response().await?.status(), ok);
//!     let mut region = WriteLoan::new(Vec::with_capacity(64));
//!     assert!(matches!(client.collect(&mut region).await?, Collect::Complete(None)));
//!     assert_eq!(region.filled(), b"hello");
//!     client.close().await?;
//!
//!     // The close drains each connection, and joins each task of the server.
//!     let report = server.close(Clock.deadline(Duration::from_secs(5))).await;
//!     assert_eq!((report.accepted, report.failed, report.aborted), (1, 0, 0));
//!     Ok::<(), Box<dyn std::error::Error>>(())
//! })?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![feature(allocator_ext)]
// A Tokio task can move its body's read future between worker threads.
#![cfg_attr(feature = "http", feature(return_type_notation))]

mod blocking;
pub mod client;
#[cfg(all(
    feature = "dns",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
pub mod dns;
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub mod quic;
pub mod server;
mod socket;
mod stream;
pub mod tls;
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub mod udp;

use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::{Mutex, OnceLock, PoisonError};

use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use tokio::time::Sleep;

pub use blocking::Blocking;
pub use rsnetwork::host::Pools;
pub use socket::Socket;

/// The identifier of the domain of [`Clock`].
const DOMAIN: u32 = u32::from_be_bytes(*b"TOKI");

/// The clock of the binding: the monotonic clock of Tokio, as the time of the core.
///
/// Make each connection of the core with [`domain`](Self::domain), and each deadline with
/// [`deadline`](Self::deadline). Each clock of a process has the same start, so their times
/// compare. The clock stops while the system is suspended, as the monotonic clock of the target
/// does: on Windows it goes on.
#[derive(Clone, Copy, Debug, Default)]
pub struct Clock;

impl Clock {
    /// The domain of the times of this clock.
    pub const fn domain(self) -> ClockDomain {
        let suspend = cfg_select! {
            windows => Suspend::Advances,
            _ => Suspend::Pauses,
        };
        ClockDomain::new(DOMAIN, suspend)
    }

    /// The time now.
    pub fn now(self) -> Instant {
        let nanos = start().elapsed().as_nanos();
        Instant::new(self.domain(), u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    /// The deadline `after` the time now. It saturates at the end of the clock.
    pub fn deadline(self, after: Duration) -> Deadline {
        let now = self.now();
        let nanos = u64::try_from(after.as_nanos()).unwrap_or(u64::MAX);
        Deadline::at(Instant::new(self.domain(), now.as_nanos().saturating_add(nanos)))
    }

    /// Whether `deadline` came: else `cx` wakes at it, through `timer`, which keeps its sleep
    /// while the deadline stays.
    fn expired(self, cx: &mut Context<'_>, deadline: Deadline, mut timer: Pin<&mut Option<Sleep>>) -> bool {
        let at = self.tokio(deadline);
        match timer.as_mut().as_pin_mut() {
            Some(sleep) if sleep.deadline() == at => {}
            Some(sleep) => sleep.reset(at),
            None => timer.set(Some(tokio::time::sleep_until(at))),
        }
        timer.as_pin_mut().is_some_and(|sleep| sleep.poll(cx).is_ready())
    }

    /// The Tokio time of `deadline`. A deadline after the end of the Tokio time gives a time that
    /// no deadline of the process reaches: about thirty years after the start, as Tokio itself
    /// uses for a timer with no end.
    fn tokio(self, deadline: Deadline) -> tokio::time::Instant {
        const THIRTY_YEARS: Duration = Duration::from_secs(30 * 365 * 24 * 60 * 60);
        let after = Duration::from_nanos(deadline.instant().as_nanos());
        let start = start();
        start
            .checked_add(after)
            .or_else(|| start.checked_add(THIRTY_YEARS))
            .unwrap_or(start)
    }
}

/// Takes one unit of the cooperative budget of the task of `cx`, for a turn that does not wait.
fn proceed(cx: &mut Context<'_>) -> Poll<()> {
    tokio::task::coop::poll_proceed(cx).map(|progress| progress.made_progress())
}

/// Calls `f` with the value of `shared` under its lock.
fn with<X, R>(shared: &Mutex<X>, f: impl FnOnce(&mut X) -> R) -> R {
    // A panic is a defect. The other handles go on from the state that it left, as the next call
    // of one handle would.
    f(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The start of each [`Clock`] of the process.
fn start() -> tokio::time::Instant {
    static START: OnceLock<tokio::time::Instant> = OnceLock::new();
    *START.get_or_init(tokio::time::Instant::now)
}
