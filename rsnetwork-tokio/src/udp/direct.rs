//! The way of a socket past the network stack of Linux, with the wait of Tokio.

use core::task::{Context, Poll, ready};
use std::io;

use rsnetwork::buffer::{BufferMut, WriteLoan};
use rsnetwork::host::udp::xdp::Xdp;
use rsnetwork::host::udp::{Arrival, Batch};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

#[derive(Debug)]
pub(super) struct Direct(AsyncFd<Xdp>);

impl Direct {
    pub(super) fn new(xdp: Xdp) -> io::Result<Self> {
        #[expect(unsafe_code, reason = "the caller of Tokio keeps the descriptor open")]
        // SAFETY: an `Xdp` owns its descriptor until its drop, and never changes it.
        let xdp = unsafe { AsyncFd::register_with_interest(xdp, Interest::READABLE) }?;
        Ok(Self(xdp))
    }

    pub(super) fn xdp(&self) -> &Xdp {
        self.0.get_ref()
    }

    pub(super) fn poll_recv<B: BufferMut>(
        &mut self,
        cx: &mut Context<'_>,
        region: &mut WriteLoan<B>,
    ) -> Poll<io::Result<Arrival>> {
        loop {
            let mut ready = ready!(self.0.poll_read_ready_mut(cx))?;
            if let Ok(received) = ready.try_io(|xdp| xdp.get_mut().recv(region)) {
                return Poll::Ready(received);
            }
        }
    }

    pub(super) fn send(&mut self, batch: &mut Batch<'_>) -> usize {
        self.0.get_mut().send(batch)
    }

    pub(super) fn flush(&mut self) {
        self.0.get_mut().flush();
    }
}
