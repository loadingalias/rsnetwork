//! QUIC datagrams on the application's Tokio runtime.

use std::{io, net::UdpSocket};

use rsnetwork::host::udp;
pub use rsnetwork::host::udp::{Arrival, BATCH_BYTES_MAX, Batch, Received, Report};
use tokio::io::{Interest, unix::AsyncFd};

/// A UDP socket registered with Tokio. Each operation uses the caller-driven datagram path.
#[derive(Debug)]
pub struct Udp {
    socket: AsyncFd<udp::Udp>,
}

impl Udp {
    /// Configures a bound UDP socket and registers it with the current runtime.
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        let socket = udp::Udp::new(socket)?;
        // SAFETY: Udp owns its socket until drop. Its methods never replace or close that descriptor.
        #[expect(unsafe_code, reason = "the registration owns the same socket until deregistration")]
        let socket = unsafe { AsyncFd::register(socket) }?;
        Ok(Self { socket })
    }

    /// The socket's local address, segment limit, transmission builder, and observed counts.
    pub fn path(&self) -> &udp::Udp {
        self.socket.get_ref()
    }

    /// Waits for room, then sends whole datagrams. The batch keeps each remaining datagram.
    /// Dropping the wait preserves the batch.
    pub async fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize> {
        if batch.remaining().is_empty() {
            return Ok(0);
        }
        self.socket
            .async_io_mut(Interest::WRITABLE, |socket| socket.send(batch))
            .await
    }

    /// Waits for one receive and reports its datagram boundaries, addresses, ECN, or truncation.
    pub async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<Arrival> {
        self.socket
            .async_io_mut(Interest::READABLE, |socket| socket.recv(buffer))
            .await
    }
}
