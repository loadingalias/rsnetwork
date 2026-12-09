//! Datagrams on a nonblocking UDP socket: each batch to send and each receive carries its
//! [`Endpoint`], the addresses, ECN mark, and segment size of its datagrams. With the `tls`
//! feature, QUIC takes its batches from [`Udp::transmit`] and opens each receive with
//! [`Received::packets`]. The caller supplies the buffers and the event loop.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};

use rssocket::udp::{BATCH, Refused, ScopedIp, Transmit};

use crate::buffer::{BufferMut, WriteLoan};
use crate::drive::{Ecn, Endpoint};
#[cfg(feature = "tls")]
use crate::{
    buffer::{Backing, Buffer as _},
    quic::packet::Datagrams,
    quic::{Connection, Path},
    time::Instant,
};

/// The largest payload of one UDP send, and of one [`Batch`]: an IPv4 packet of 65,535 bytes less
/// its 20-byte header and the 8-byte UDP header. A segmented send of more fails.
pub const BATCH_BYTES_MAX: usize = 65_507;

/// The counts of successful socket operations. Each segment is one UDP datagram on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Datagrams sent in a kernel segmentation operation.
    pub offloaded_datagrams: u64,
    /// Datagrams sent individually after the kernel refused segmentation.
    pub emulated_datagrams: u64,
    /// Datagrams sent individually on the plain path.
    pub plain_datagrams: u64,
    /// Receives that delivered more than one datagram with a segment size.
    pub coalesced_receives: u64,
    /// Datagrams delivered in those coalesced receives.
    pub coalesced_datagrams: u64,
    /// Receives that delivered one complete datagram.
    pub plain_receives: u64,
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
    segment: NonZeroUsize,
    local: SocketAddr,
    peer: SocketAddr,
    ecn: Ecn,
}

impl<'a> Batch<'a> {
    /// The datagrams of `bytes` from `endpoint.local` to `endpoint.peer`, each with the mark
    /// `endpoint.ecn`: one datagram, or with `endpoint.segment` datagrams of that size, of which the
    /// last can be shorter. It refuses with `InvalidInput` empty bytes, more than
    /// [`BATCH_BYTES_MAX`], or a segment above the bytes or above 65,535.
    pub fn new(bytes: &'a [u8], endpoint: Endpoint) -> io::Result<Self> {
        let segment = endpoint
            .segment
            .or_else(|| NonZeroUsize::new(bytes.len()))
            .filter(|n| n.get() <= bytes.len() && u16::try_from(n.get()).is_ok() && bytes.len() <= BATCH_BYTES_MAX)
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self {
            bytes,
            segment,
            local: endpoint.local,
            peer: endpoint.peer,
            ecn: endpoint.ecn,
        })
    }

    /// The bytes still waiting for the socket, starting at a datagram boundary.
    pub fn remaining(&self) -> &[u8] {
        self.bytes
    }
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

/// A caller-owned socket with packet metadata, path MTU discovery, and bounded batch sends.
#[derive(Debug)]
pub struct Udp {
    socket: UdpSocket,
    local: SocketAddr,
    peer: Option<SocketAddr>,
    emulated: bool,
    report: Report,
}

impl Udp {
    /// Configures a bound socket for nonblocking QUIC I/O.
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let local = socket.local_addr()?;
        let peer = match socket.peer_addr() {
            Ok(address) => Some(address),
            Err(error) if error.kind() == io::ErrorKind::NotConnected => None,
            Err(error) => return Err(error),
        };
        rssocket::udp::configure(socket.as_fd())?;
        rssocket::udp::set_dont_fragment(socket.as_fd())?;
        #[cfg(target_os = "linux")]
        rssocket::udp::set_gro(socket.as_fd(), true)?;
        Ok(Self {
            socket,
            local,
            peer,
            emulated: false,
            report: Report::default(),
        })
    }

    /// The address and port of the bound socket. A wildcard socket keeps its wildcard address here.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The observed datagram counts of this socket.
    pub const fn report(&self) -> Report {
        self.report
    }

    /// The segment limit for the next call to the engine.
    pub const fn segments(&self) -> NonZeroUsize {
        if cfg!(target_os = "linux") && !self.emulated {
            NonZeroUsize::new(64).expect("64 is positive")
        } else {
            NonZeroUsize::MIN
        }
    }

    /// Builds the next bounded transmission. Keep the returned batch until its remaining slice is empty.
    #[cfg(feature = "tls")]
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

    /// Sends whole datagrams and advances the batch by the accepted prefix.
    /// On `WouldBlock`, wait for write readiness and submit the same batch again.
    /// A datagram that the host refuses as too large does not go: the batch passes it, the report
    /// counts it as oversized, and the call gives 0.
    pub fn send(&mut self, batch: &mut Batch<'_>) -> io::Result<usize> {
        if batch.bytes.is_empty() {
            return Ok(0);
        }
        if batch.local.port() != self.local.port() || self.peer.is_some_and(|peer| peer != batch.peer) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let segment = batch.segment.get();
        let segmented = batch.bytes.len() > segment;
        let mut message = Transmit {
            destination: self.peer.is_none().then_some(batch.peer),
            // The zone of a link-local source selects the interface.
            source: (!batch.local.ip().is_unspecified()).then(|| ScopedIp::from(batch.local)),
            contents: batch.bytes,
            segment_size: None,
            ecn: match batch.ecn {
                Ecn::NotEct => None,
                Ecn::Ect0 => Some(rssocket::udp::Ecn::Ect0),
                Ecn::Ect1 => Some(rssocket::udp::Ecn::Ect1),
                Ecn::Ce => Some(rssocket::udp::Ecn::Ce),
            },
        };
        if segmented && self.segments().get() > 1 {
            let size = u16::try_from(segment).map_err(|_| io::ErrorKind::InvalidInput)?;
            // Linux accepts at most 64 segments in one UDP_SEGMENT operation.
            message.contents = &batch.bytes[..batch.bytes.len().min(segment * self.segments().get())];
            message.segment_size = Some(size);
            match rssocket::udp::send(self.socket.as_fd(), &message) {
                Ok(sent) => {
                    self.report.offloaded_datagrams = self.report.offloaded_datagrams.saturating_add(sent as u64);
                    batch.bytes = &batch.bytes[message.contents.len()..];
                    return Ok(sent);
                }
                Err(error) if Refused::of(&error) == Some(Refused::NoSegmentation) => self.emulated = true,
                Err(error) if Refused::of(&error) == Some(Refused::TooLarge) => return Ok(self.oversized(batch)),
                Err(error) => return Err(error),
            }
        }
        message.segment_size = None;
        let sent = if segmented {
            let mut messages = [message; BATCH];
            let count = messages
                .iter_mut()
                .zip(batch.bytes.chunks(segment))
                .map(|(place, bytes)| place.contents = bytes)
                .count();
            rssocket::udp::send_batch(self.socket.as_fd(), &messages[..count])
        } else {
            rssocket::udp::send(self.socket.as_fd(), &message)
        };
        let sent = match sent {
            Ok(sent) => sent,
            Err(error) if Refused::of(&error) == Some(Refused::TooLarge) => return Ok(self.oversized(batch)),
            Err(error) => return Err(error),
        };
        let count = if self.emulated || segmented {
            &mut self.report.emulated_datagrams
        } else {
            &mut self.report.plain_datagrams
        };
        *count = count.saturating_add(sent as u64);
        batch.bytes = &batch.bytes[batch.bytes.len().min(sent * segment)..];
        Ok(sent)
    }

    /// Passes the first datagram of `batch`, which the host refused as too large, and counts it.
    /// A send refuses only its first datagram: each datagram of a segmented batch has at most the
    /// size of the first, and the batch holds at most [`BATCH_BYTES_MAX`].
    fn oversized(&mut self, batch: &mut Batch<'_>) -> usize {
        self.report.oversized_datagrams = self.report.oversized_datagrams.saturating_add(1);
        batch.bytes = &batch.bytes[batch.bytes.len().min(batch.segment.get())..];
        0
    }

    /// Receives once into the capacity of `region`, which needs no initialized byte. The loan
    /// records the bytes of a complete receive only. On `WouldBlock`, wait for read readiness.
    pub fn recv<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> io::Result<Arrival> {
        let mut complete = Ok(None);
        let _filled = region.fill_with(|spare| match rssocket::udp::recv(self.socket.as_fd(), spare) {
            Ok((bytes, received)) if !received.truncated => {
                complete = Ok(Some(received));
                bytes
            }
            other => {
                complete = other.map(|_| None);
                &mut []
            }
        });
        let Some(received) = complete? else {
            self.report.truncated_receives = self.report.truncated_receives.saturating_add(1);
            return Ok(Arrival::Truncated);
        };
        // The zone of a link-local destination is the interface that took the datagram.
        let local = match received.metadata.destination {
            Some(destination) => destination.with_port(self.local.port()),
            None if self.local.ip().is_unspecified() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the wildcard socket gave no local destination",
                ));
            }
            None => self.local,
        };
        let segment = received.metadata.segment_size.and_then(NonZeroUsize::new);
        let count = segment.map_or(1, |n| received.len.div_ceil(n.get()));
        if count > 1 {
            self.report.coalesced_receives = self.report.coalesced_receives.saturating_add(1);
            self.report.coalesced_datagrams = self.report.coalesced_datagrams.saturating_add(count as u64);
        } else {
            self.report.plain_receives = self.report.plain_receives.saturating_add(1);
        }
        let ecn = match received.metadata.ecn {
            None => Ecn::NotEct,
            Some(rssocket::udp::Ecn::Ect0) => Ecn::Ect0,
            Some(rssocket::udp::Ecn::Ect1) => Ecn::Ect1,
            Some(rssocket::udp::Ecn::Ce) => Ecn::Ce,
        };
        Ok(Arrival::Received(Received {
            endpoint: Endpoint {
                local,
                peer: received.source,
                ecn,
                segment,
            },
            len: received.len,
        }))
    }
}

impl AsFd for Udp {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl AsRawFd for Udp {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}
