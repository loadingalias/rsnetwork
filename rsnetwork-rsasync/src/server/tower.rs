//! The request reader of a Tower service that a server mounts.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};

use rsnetwork::body::Part;
use rsnetwork::drive::Error;
use rsnetwork::tower::ReadBody;

use super::Incoming;
use crate::socket::Armed;
use crate::tcp::Tcp;

/// The request reader of a mounted Tower service. Its exchange owns the connection.
pub struct TowerReader<S: Tcp> {
    #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
    body: super::AnyIncoming<S>,
    #[cfg(not(any(target_os = "linux", target_arch = "aarch64")))]
    body: Incoming<S>,
    /// The timer of the read that waits.
    timer: Armed,
}

impl<S: Tcp> TowerReader<S> {
    /// The reader of `body`.
    pub(crate) const fn new(body: Incoming<S>) -> Self {
        #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
        let body = super::AnyIncoming::Stream(body);
        Self { body, timer: None }
    }

    /// Use this reader with `exchange.mount_tower` in a `serve_all` handler.
    #[cfg(any(target_os = "linux", target_arch = "aarch64"))]
    pub const fn from_body(body: super::AnyIncoming<S>) -> Self {
        Self { body, timer: None }
    }
}

impl<S: Tcp> fmt::Debug for TowerReader<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TowerReader")
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

impl<S: Tcp> ReadBody for TowerReader<S> {
    fn poll_part(&mut self, cx: &mut Context<'_>) -> Poll<Result<Part, Error>> {
        self.body.poll_next(cx, Pin::new(&mut self.timer))
    }
}
