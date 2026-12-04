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
    body: Incoming<S>,
    /// The timer of the read that waits.
    timer: Armed,
}

impl<S: Tcp> TowerReader<S> {
    /// The reader of `body`.
    pub(crate) const fn new(body: Incoming<S>) -> Self {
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
