//! A build with no way past the network stack: its [`Direct`] has no value.

use core::net::SocketAddr;
use core::task::{Context, Poll};
use std::io;

use rsasync::buffer::Backing;
use rsnetwork::capacity::Budget;
use rsnetwork::host::udp::{Arrival, Batch};

pub(crate) type Interface = !;

#[derive(Debug)]
pub(super) struct Direct(!);

impl Direct {
    pub(super) const fn bind(interface: &Interface, _: u32, _: &Budget, _: SocketAddr) -> io::Result<Self> {
        *interface
    }

    pub(super) const fn poll_recv(
        &mut self,
        _: &mut Context<'_>,
        _: &mut Option<Backing>,
    ) -> Poll<io::Result<Arrival>> {
        self.0
    }

    pub(super) const fn send(&mut self, _: &mut Batch<'_>) -> usize {
        self.0
    }

    pub(super) const fn flush(&mut self) {
        self.0
    }
}
