//! Datagrams on a nonblocking UDP socket of the caller: each batch to send and each receive carries
//! its [`Endpoint`], the addresses, ECN mark, and segment size of its datagrams. [`Udp`] keeps the
//! state of one socket, and each call takes the socket, so an event loop or a runtime keeps the
//! type of its own. With the `tls` feature, QUIC takes its batches from [`Udp::transmit`] and
//! opens each receive with [`Received::packets`].

use core::num::NonZeroUsize;
use std::io;

use crate::drive::Endpoint;
#[cfg(feature = "tls")]
use crate::{
    buffer::{Backing, Buffer as _, BufferMut as _},
    quic::packet::Datagrams,
    quic::{Connection, Path},
    time::Instant,
};

// `rssocket` has the datagram calls of these targets: `Cargo.toml` has the same list.
#[cfg_attr(
    not(all(
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "windows"
        ),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    path = "udp/unsupported.rs"
)]
mod system;
#[cfg(all(
    feature = "xdp",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod xdp;

pub use system::Udp;

/// The largest payload of one UDP send, and of one [`Batch`]: an IPv4 packet of 65,535 bytes less
/// its 20-byte header and the 8-byte UDP header. A segmented send of more fails.
pub const BATCH_BYTES_MAX: usize = 65_507;

/// The most segments of one segmented send: Linux accepts at most 64 in one `UDP_SEGMENT`
/// operation.
pub const SEGMENTS_MAX: NonZeroUsize = NonZeroUsize::new(64).expect("64 is positive");

/// The counts of successful socket operations. Each segment is one UDP datagram on the wire. Each
/// count comes from the result of the host, so a segmented send and a coalesced receive in it
/// show that the offload ran.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Datagrams sent in a segmented send of the host (GSO on Linux, USO on Windows).
    pub offloaded_datagrams: u64,
    /// Datagrams of a larger batch sent individually: the host has no segmented send, or refused
    /// one.
    pub emulated_datagrams: u64,
    /// Datagrams sent individually on the plain path.
    pub plain_datagrams: u64,
    /// Receives that delivered more than one datagram with a segment size (GRO on Linux, URO on
    /// Windows).
    pub coalesced_receives: u64,
    /// Datagrams delivered in those coalesced receives.
    pub coalesced_datagrams: u64,
    /// Receives that delivered one complete datagram.
    pub plain_receives: u64,
    /// The plain receives on Windows of more than 1,472 bytes, the most that a packet of 1,500 bytes
    /// holds. Some network drivers merge datagrams and do not tell their size, so [`Udp::recv`]
    /// turns the coalesced receive of the socket off at the first one.
    pub unsized_receives: u64,
    /// Receives whose payload did not fit.
    pub truncated_receives: u64,
    /// Datagrams that the host refused as larger than the path MTU, or on macOS than the send
    /// buffer of the socket. They did not go, and QUIC counts them as lost (RFC 8899).
    pub oversized_datagrams: u64,
}

/// The unsent part of the datagrams of one send. It borrows the bytes through the last send.
#[derive(Debug)]
pub struct Batch<'a> {
    bytes: &'a [u8],
    endpoint: Endpoint,
}

impl<'a> Batch<'a> {
    /// The datagrams of `bytes` from `endpoint.local` to `endpoint.peer`, each with the mark
    /// `endpoint.ecn`: one datagram, or with `endpoint.segment` datagrams of that size, of which the
    /// last can be shorter. It refuses with `InvalidInput` empty bytes, more than
    /// [`BATCH_BYTES_MAX`], or a segment above the bytes.
    pub fn new(bytes: &'a [u8], endpoint: Endpoint) -> io::Result<Self> {
        let segment = endpoint.segment.map_or(bytes.len(), NonZeroUsize::get);
        if bytes.is_empty() || bytes.len() > BATCH_BYTES_MAX || segment > bytes.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self { bytes, endpoint })
    }

    /// The bytes still waiting for the socket, starting at a datagram boundary.
    pub const fn remaining(&self) -> &[u8] {
        self.bytes
    }

    /// The addresses, the mark, and the segment size of the datagrams.
    pub const fn endpoint(&self) -> Endpoint {
        self.endpoint
    }
}

/// One send of the first datagrams of a batch, for a socket whose send ends in a later call:
/// [`Udp::plan`] makes it, and [`Udp::sent`] takes its result.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    /// The bytes of the send, from the start of the batch.
    pub bytes: usize,
    /// The size of each datagram but the last one.
    pub segment: usize,
    /// The segment size of one segmented send of all the bytes. `None`: each datagram is a send of
    /// its own, at most 32 of them.
    pub size: Option<u16>,
}

/// The metadata and byte count of one complete receive.
#[derive(Clone, Copy, Debug)]
pub struct Received {
    /// The peer, local destination, ECN codepoint, and segment size from the kernel.
    pub endpoint: Endpoint,
    /// The number of initialized bytes the kernel wrote.
    pub len: usize,
}

#[cfg(feature = "tls")]
impl Received {
    /// Opens the received prefix of its backing in place, with its path and packet metadata.
    pub fn packets(self, mut buffer: Backing, short_dcid_len: usize) -> io::Result<(Path, Datagrams)> {
        if self.len > buffer.initialized() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        buffer.truncate(self.len);
        let Endpoint {
            local,
            peer,
            segment,
            ecn,
        } = self.endpoint;
        Ok((
            Path { local, peer },
            Datagrams::new(buffer, segment, short_dcid_len).with_ecn(ecn),
        ))
    }
}

/// The outcome of one UDP receive.
#[derive(Clone, Copy, Debug)]
pub enum Arrival {
    /// One complete datagram or several complete segments.
    Received(Received),
    /// The kernel discarded part of the receive. Discard the bytes in the buffer.
    Truncated,
}

#[cfg(feature = "tls")]
impl Udp {
    /// Builds the next bounded transmission. Keep the returned batch until its remaining slice is empty.
    pub fn transmit<'a>(
        &self,
        connection: &mut Connection,
        buffer: &'a mut [u8],
        now: Instant,
    ) -> io::Result<Option<Batch<'a>>> {
        let len = buffer.len().min(BATCH_BYTES_MAX);
        let buffer = &mut buffer[..len];
        connection
            .transmit_ecn(buffer, self.segments(), now)
            .map_err(io::Error::other)?
            .map(|transmission| {
                let endpoint = Endpoint {
                    local: transmission.path.local,
                    peer: transmission.path.peer,
                    ecn: transmission.ecn,
                    segment: NonZeroUsize::new(transmission.segment_bytes),
                };
                Batch::new(&buffer[..transmission.len], endpoint)
            })
            .transpose()
    }
}
