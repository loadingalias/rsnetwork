//! The way of a socket past the network stack of Linux, with the waits of rsasync.

use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::io;

use rsasync::buffer::{Backing, WriteLoan};
use rsasync::driver::Readiness;
use rsasync::task::yield_now;
use rsnetwork::capacity::Budget;
pub(crate) use rsnetwork::host::udp::xdp::Interface;
use rsnetwork::host::udp::xdp::{Options, Xdp};
use rsnetwork::host::udp::{Arrival, Batch};

use super::no_room;

/// The wait for a descriptor, which gives its `Readiness` back: an operation of rsasync borrows it.
type Wait = Pin<Box<dyn Future<Output = (Readiness, io::Result<()>)> + Send>>;

pub(super) struct Direct {
    pub(super) xdp: Xdp,
    /// `None` while `wait` has it.
    readiness: Option<Readiness>,
    wait: Option<Wait>,
}

impl core::fmt::Debug for Direct {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.xdp.fmt(f)
    }
}

impl Direct {
    /// The way beside a UDP socket that is bound to `socket`.
    pub(super) fn new(xdp: Xdp, socket: SocketAddr) -> io::Result<Self> {
        if !xdp.fits(socket) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            readiness: Some(Readiness::new(&xdp)?),
            xdp,
            wait: None,
        })
    }

    pub(super) fn bind(interface: &Interface, queue: u32, budget: &Budget, socket: SocketAddr) -> io::Result<Self> {
        Self::new(interface.bind(queue, budget, Options::default())?, socket)
    }

    pub(super) fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        region: &mut Option<Backing>,
    ) -> Poll<io::Result<Arrival>> {
        let Some(buffer) = region.take() else {
            // The socket took the region for its receive. The driver gives the next one to this call.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        };
        let mut loan = WriteLoan::new(buffer);
        let polled = self.poll_arrival(cx, &mut loan);
        *region = Some(loan.into_inner());
        polled
    }

    fn poll_arrival(&mut self, cx: &mut Context<'_>, region: &mut WriteLoan<Backing>) -> Poll<io::Result<Arrival>> {
        loop {
            if let Some(wait) = &mut self.wait {
                let (readiness, waited) = ready!(wait.as_mut().poll(cx));
                (self.readiness, self.wait) = (Some(readiness), None);
                waited?;
            }
            match self.xdp.recv(region) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.wait = self
                        .readiness
                        .take()
                        .map(|readiness| Box::pin(readable(readiness)) as Wait);
                }
                received => return Poll::Ready(received),
            }
        }
    }

    pub(super) fn send(&mut self, batch: &mut Batch<'_>) -> usize {
        self.xdp.send(batch)
    }

    pub(super) fn flush(&mut self) {
        self.xdp.flush();
    }
}

/// Waits until the descriptor of `readiness` is readable.
async fn readable(mut readiness: Readiness) -> (Readiness, io::Result<()>) {
    let waited = loop {
        match readiness.readable() {
            Ok(wait) => break wait.await.map_err(io::Error::other).flatten(),
            Err(refused) => match no_room(&refused) {
                Ok(()) => yield_now().await,
                Err(error) => break Err(error),
            },
        }
    };
    (readiness, waited)
}
