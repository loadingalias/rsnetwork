//! A build with no way past the network stack: its [`Direct`] has no value.

use core::task::{Context, Poll};
use std::io;

use rsnetwork::buffer::{BufferMut, WriteLoan};
use rsnetwork::host::udp::{Arrival, Batch};

#[derive(Debug)]
pub(super) struct Direct(!);

impl Direct {
    pub(super) const fn poll_recv<B: BufferMut>(
        &mut self,
        _: &mut Context<'_>,
        _: &mut WriteLoan<B>,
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
