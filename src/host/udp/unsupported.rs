//! The datagram state on a target whose datagram calls `rssocket` does not have.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::io;
use std::net::UdpSocket;

use super::{Arrival, Batch, Report};
use crate::buffer::{BufferMut, WriteLoan};

/// The state of one UDP socket of the caller. No value exists on this target.
#[derive(Debug)]
pub struct Udp(!);

impl Udp {
    /// Refuses each socket with [`io::ErrorKind::Unsupported`]: the library has no datagram calls
    /// for this target.
    pub fn new(_: &UdpSocket) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// The address of the socket.
    pub const fn local_addr(&self) -> SocketAddr {
        self.0
    }

    /// The counts of the socket.
    pub const fn report(&self) -> Report {
        self.0
    }

    /// The segment limit of the socket.
    pub const fn segments(&self) -> NonZeroUsize {
        self.0
    }

    /// Sends a batch.
    pub fn send<S>(&mut self, _: &S, _: &mut Batch<'_>) -> io::Result<usize> {
        self.0
    }

    /// Receives into a region.
    pub fn recv<S, B: BufferMut>(&mut self, _: &S, _: &mut WriteLoan<B>) -> io::Result<Arrival> {
        self.0
    }
}
