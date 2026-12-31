//! The instrumentation hook: a consumer, such as a tracing or a telemetry library, takes the events
//! of the clients and the servers at their protocol boundaries, and makes its own spans and metrics
//! from them.
//!
//! The feature `hook` selects it. Without the feature, the crate has no hook code and no field for
//! it. With it, an event costs one load of the installed hook, and with a hook one call of
//! [`Hook::event`] on the thread of the call that gives the event. The crate does not allocate,
//! lock, or wait for an event. No event carries a field value, a target, or a byte of a body.
//!
//! [`install`] gives the process its one hook, as `log::set_logger` and the hook of rsasync do:
//! each client and server of the process then reports to it. An event carries no time: the hook
//! runs at the point of the event, so the consumer reads its own clock.
//!
//! ```
//! // The same text as `docs/content/hook.md`, Install a consumer. Edit both.
//! use std::sync::atomic::{AtomicU64, Ordering};
//!
//! use rsnetwork::hook::{self, Event, Hook};
//!
//! /// Counts the exchanges of the process, with no allocation and no lock.
//! struct Exchanges(AtomicU64);
//!
//! impl Hook for Exchanges {
//!     fn event(&self, event: Event) {
//!         if let Event::Opened { .. } = event {
//!             self.0.fetch_add(1, Ordering::Relaxed);
//!         }
//!     }
//! }
//!
//! static EXCHANGES: Exchanges = Exchanges(AtomicU64::new(0));
//! hook::install(&EXCHANGES)?;
//! # Ok::<(), hook::Installed>(())
//! ```

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::message::{Stream, Version};
use crate::value::{Method, Status};

/// The consumer of the events of the clients and the servers.
pub trait Hook: Sync {
    /// Takes `event` on the thread of the call that gives it, on the path that it observes. So it
    /// must not block, and it should not allocate.
    fn event(&self, event: Event);
}

/// An event of a connection or of one of its exchanges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The connection can carry exchanges: its TLS or QUIC handshake completed, or it has no TLS.
    /// An exchange in QUIC early data starts before this event.
    Established {
        /// The connection.
        connection: ConnectionId,
    },
    /// The protocol of the exchanges of the connection: by ALPN, by the preface of HTTP/2, or by
    /// the client that the application made.
    Selected {
        /// The connection.
        connection: ConnectionId,
        /// The version of its exchanges.
        version: Version,
    },
    /// The connection ended: the application closed it, or its transport ended.
    Closed {
        /// The connection.
        connection: ConnectionId,
    },
    /// An exchange started: the client sent its request head, or the server received it.
    Opened {
        /// The connection.
        connection: ConnectionId,
        /// The stream of the exchange.
        stream: Stream,
    },
    /// A final head went or came. An informational (1xx) head gives no event.
    Head {
        /// The connection.
        connection: ConnectionId,
        /// The stream of the exchange.
        stream: Stream,
        /// The facts of the head.
        head: Head,
    },
    /// The application reset the exchange before its end.
    Reset {
        /// The connection.
        connection: ConnectionId,
        /// The stream of the exchange.
        stream: Stream,
    },
    /// The body that this end received ended, with its outcome: the response body at a client,
    /// and the request body at a server. It comes once for each exchange: after the last byte that
    /// the application reads, or when the application leaves the exchange.
    Ended {
        /// The connection.
        connection: ConnectionId,
        /// The stream of the exchange.
        stream: Stream,
        /// The outcome of the body.
        end: End,
    },
    /// A write of the body waits: the chunk before still waits for flow control or the output.
    Blocked {
        /// The connection.
        connection: ConnectionId,
        /// The stream of the exchange.
        stream: Stream,
    },
    /// The first write that went after [`Blocked`](Self::Blocked).
    Unblocked {
        /// The connection.
        connection: ConnectionId,
        /// The stream of the exchange.
        stream: Stream,
    },
}

/// The facts of a final head: never a field value or a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head {
    /// A request head.
    Request {
        /// Whether this end sent or received it.
        direction: Direction,
        /// The method when RFC 9110 defines it, or `None` for an extension method, which is text
        /// of the peer.
        method: Option<Method<'static>>,
        /// The count of its fields.
        fields: usize,
    },
    /// A response head.
    Response {
        /// Whether this end sent or received it.
        direction: Direction,
        /// The status.
        status: Status,
        /// The count of its fields.
        fields: usize,
    },
}

/// Whether this end sent or received a head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// This end sent it.
    Sent,
    /// This end received it.
    Received,
}

/// The outcome of a received body, as [`Outcome`](crate::body::Outcome) gives it, with no
/// trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The body ended as its framing says.
    Complete,
    /// The input ended inside the body.
    Truncated,
    /// The peer reset the stream or the connection, with the code of a protocol that has one.
    Reset(Option<u64>),
    /// The application cancelled the body, or this end could not keep it.
    Cancelled,
    /// The framing of the body broke the rules of its protocol.
    Malformed,
}

/// The identity of a connection in the process: a count from 0, in the order of their start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(u64);

impl ConnectionId {
    /// The count.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next identity.
    pub(crate) fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // Ordering: `Relaxed`: only the count matters. At one connection each nanosecond, the
        // count needs 584 years to wrap.
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// The refusal of a second hook: the process has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed;

impl fmt::Display for Installed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the process has a hook")
    }
}

impl core::error::Error for Installed {}

static HOOK: OnceLock<&'static dyn Hook> = OnceLock::new();

/// Gives the process its one hook. Each event after the call goes to it.
///
/// Refuses with [`Installed`] when the process has a hook.
pub fn install(hook: &'static dyn Hook) -> Result<(), Installed> {
    HOOK.set(hook).map_err(|_| Installed)
}

/// Gives `event` to the hook of the process, if it has one.
#[inline]
pub(crate) fn emit(event: Event) {
    if let Some(hook) = HOOK.get() {
        hook.event(event);
    }
}
