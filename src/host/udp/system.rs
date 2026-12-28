//! The datagram calls of `rssocket` on the socket of the caller.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::io;
use std::net::UdpSocket;
#[cfg(not(windows))]
use std::os::fd::{AsFd as AsSocket, BorrowedFd as BorrowedSocket};
#[cfg(windows)]
use std::os::windows::io::{AsSocket, BorrowedSocket};

use rssocket::udp::{BATCH, ScopedIp, SendError, Transmit};

use super::{Arrival, Batch, Plan, Received, Report, SEGMENTS_MAX};
use crate::buffer::{BufferMut, WriteLoan};
use crate::drive::{Ecn, Endpoint};

/// The largest payload of an IPv4 packet of 1,500 bytes.
const PACKET_BYTES_MAX: usize = 1_472;

/// The state of one UDP socket of the caller: its addresses, what the host refused, and the counts.
/// Give each call the socket of the state.
///
/// ```
/// use std::net::UdpSocket;
///
/// use rsnetwork::buffer::{Backing, WriteLoan};
/// use rsnetwork::drive::{Ecn, Endpoint};
/// use rsnetwork::host::udp::{Arrival, Batch, Udp};
///
/// let socket = UdpSocket::bind("127.0.0.1:0")?;
/// let mut udp = Udp::new(&socket)?;
/// let endpoint = Endpoint {
///     local: udp.local_addr(),
///     peer: udp.local_addr(),
///     ecn: Ecn::Ect0,
///     segment: None,
/// };
/// let mut batch = Batch::new(b"to itself", endpoint)?;
/// while !batch.remaining().is_empty() {
///     udp.send(&socket, &mut batch)?;
/// }
///
/// let mut region = WriteLoan::new(Backing::from(Vec::with_capacity(64)));
/// let arrival = loop {
///     match udp.recv(&socket, &mut region) {
///         // A real host waits for its event loop here.
///         Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
///         arrival => break arrival?,
///     }
/// };
/// let Arrival::Received(received) = arrival else { panic!("the region holds the datagram") };
/// assert_eq!((region.filled(), received.endpoint.ecn), (&b"to itself"[..], Ecn::Ect0));
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Udp {
    local: SocketAddr,
    peer: Option<SocketAddr>,
    /// The host refused a segmented send: each datagram goes alone.
    emulated: bool,
    report: Report,
}

fn borrowed(socket: &impl AsSocket) -> BorrowedSocket<'_> {
    cfg_select! {
        windows => socket.as_socket(),
        _ => socket.as_fd(),
    }
}

impl Endpoint {
    /// The send of `contents` on this endpoint, in the form of the calls of `rssocket`: to the
    /// peer, from the local address when it is not a wildcard address, with the mark, and with no
    /// segment size.
    pub fn transmit<'a>(&self, contents: &'a [u8]) -> Transmit<'a> {
        Transmit {
            destination: Some(self.peer),
            // The zone of a link-local source selects the interface.
            source: (!self.local.ip().is_unspecified()).then(|| ScopedIp::from(self.local)),
            contents,
            segment_size: None,
            ecn: match self.ecn {
                Ecn::NotEct => None,
                Ecn::Ect0 => Some(rssocket::udp::Ecn::Ect0),
                Ecn::Ect1 => Some(rssocket::udp::Ecn::Ect1),
                Ecn::Ce => Some(rssocket::udp::Ecn::Ce),
            },
        }
    }
}

impl Udp {
    /// Configures `socket`, a bound socket, for nonblocking QUIC I/O: the packet metadata, the
    /// don't-fragment option of path MTU discovery, and the coalesced receive of Linux and Windows.
    /// Gives its state.
    pub fn new(socket: &UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let peer = match socket.peer_addr() {
            Ok(address) => Some(address),
            Err(error) if error.kind() == io::ErrorKind::NotConnected => None,
            Err(error) => return Err(error),
        };
        let handle = borrowed(socket);
        rssocket::udp::configure(handle)?;
        rssocket::udp::set_dont_fragment(handle)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        rssocket::udp::set_gro(handle, true)?;
        // A release of Windows with no URO refuses the option, and each datagram arrives alone.
        #[cfg(windows)]
        let _plain = rssocket::udp::set_uro(handle, true);
        Ok(Self {
            peer,
            ..Self::configured(socket.local_addr()?)
        })
    }

    /// The state of a socket bound to `local` that its runtime configured, and that has no
    /// connected peer.
    pub fn configured(local: SocketAddr) -> Self {
        Self {
            local,
            peer: None,
            emulated: false,
            report: Report::default(),
        }
    }

    /// The address and port of the bound socket. A wildcard socket keeps its wildcard address here.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The observed datagram counts of this socket.
    pub const fn report(&self) -> Report {
        self.report
    }

    /// The segment limit for the next call to the engine: 1 on macOS, which has no segmented send,
    /// and after a refused one.
    pub const fn segments(&self) -> NonZeroUsize {
        if cfg!(target_vendor = "apple") || self.emulated {
            NonZeroUsize::MIN
        } else {
            SEGMENTS_MAX
        }
    }

    /// Sends the first datagrams of `batch` on `socket`, passes them in the batch, and gives their
    /// number. Submit the batch again until [`Batch::remaining`] is empty.
    ///
    /// On `WouldBlock`, wait for write readiness first. A datagram that the host refuses as too
    /// large does not go: the batch passes it, the report counts it as oversized, and the call
    /// gives 0. A refused segmented send also gives 0, and each later datagram goes alone.
    pub fn send(&mut self, socket: &impl AsSocket, batch: &mut Batch<'_>) -> io::Result<usize> {
        let endpoint = batch.endpoint;
        if batch.bytes.is_empty() {
            return Ok(0);
        }
        if endpoint.local.port() != self.local.port() || self.peer.is_some_and(|peer| peer != endpoint.peer) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let plan = self.plan(batch.bytes.len(), endpoint.segment);
        let message = Transmit {
            destination: self.peer.is_none().then_some(endpoint.peer),
            segment_size: plan.size,
            ..endpoint.transmit(&batch.bytes[..plan.bytes])
        };
        let sent = if plan.size.is_some() || plan.bytes <= plan.segment {
            rssocket::udp::send(borrowed(socket), &message)
        } else {
            let mut messages = [message; BATCH];
            let count = messages
                .iter_mut()
                .zip(message.contents.chunks(plan.segment))
                .map(|(place, bytes)| place.contents = bytes)
                .count();
            rssocket::udp::send_batch(borrowed(socket), &messages[..count])
        };
        let (passed, datagrams) = self.sent(plan, sent)?;
        batch.bytes = &batch.bytes[passed..];
        Ok(datagrams)
    }

    /// The next send of a batch with `len` bytes and the segment size `segment`: one segmented
    /// send, or one datagram for each of the first [`BATCH`] segments.
    pub fn plan(&self, len: usize, segment: Option<NonZeroUsize>) -> Plan {
        let segment = segment.map_or(len, NonZeroUsize::get);
        let segmented = len > segment && self.segments() > NonZeroUsize::MIN;
        let size = u16::try_from(segment).ok().filter(|_| segmented);
        let datagrams = if size.is_some() { SEGMENTS_MAX.get() } else { BATCH };
        Plan {
            bytes: len.min(segment * datagrams),
            segment,
            size,
        }
    }

    /// Counts `sent`, the result of the send of `plan`: the number of its sends that went, or the
    /// error of the host. Gives the bytes that the batch passes, and the number of datagrams that
    /// went, with the refusals of [`send`](Self::send).
    pub fn sent(&mut self, plan: Plan, sent: io::Result<usize>) -> io::Result<(usize, usize)> {
        let error = match sent {
            Ok(sent) => {
                let report = &mut self.report;
                let (count, datagrams) = if plan.size.is_some() {
                    (&mut report.offloaded_datagrams, plan.bytes.div_ceil(plan.segment))
                } else if self.emulated || plan.bytes > plan.segment {
                    (&mut report.emulated_datagrams, sent)
                } else {
                    (&mut report.plain_datagrams, sent)
                };
                *count = count.saturating_add(datagrams as u64);
                return Ok((plan.bytes.min(datagrams * plan.segment), datagrams));
            }
            Err(error) => error,
        };
        match SendError::of(&error) {
            Some(SendError::NoSegmentation) => {
                self.emulated = true;
                Ok((0, 0))
            }
            // The host refuses only the first datagram, which has the largest size of the batch.
            Some(SendError::TooLarge) => {
                self.report.oversized_datagrams = self.report.oversized_datagrams.saturating_add(1);
                Ok((plan.bytes.min(plan.segment), 0))
            }
            _ => Err(error),
        }
    }

    /// Receives once on `socket` into the capacity of `region`, which needs no initialized byte.
    /// The loan records the bytes of a complete receive only. On `WouldBlock`, wait for read
    /// readiness.
    pub fn recv<B: BufferMut>(&mut self, socket: &impl AsSocket, region: &mut WriteLoan<B>) -> io::Result<Arrival> {
        // `fill_with` calls its closure one time, which sets the outcome.
        let mut outcome = Err(io::ErrorKind::WouldBlock.into());
        let _filled = region.fill_with(|spare| match rssocket::udp::recv(borrowed(socket), spare) {
            Ok((bytes, received)) => {
                outcome = Ok(received);
                if received.truncated { &mut [] } else { bytes }
            }
            Err(error) => {
                outcome = Err(error);
                &mut []
            }
        });
        let received = outcome?;
        if self.merged(&received) {
            #[cfg(windows)]
            let _plain = rssocket::udp::set_uro(borrowed(socket), false);
        }
        self.arrival(&received)
    }

    /// Counts `received` when it is an [unsized receive](Report::unsized_receives) of Windows. Gives
    /// whether it is the first one: then turn the coalesced receive of the socket off, so that the
    /// later datagrams arrive alone. QUIC drops the merged ones and sends their data again.
    pub fn merged(&mut self, received: &rssocket::udp::Received) -> bool {
        let merged = cfg!(windows) && received.metadata.segment_size.is_none() && received.len > PACKET_BYTES_MAX;
        let count = &mut self.report.unsized_receives;
        *count = count.saturating_add(u64::from(merged));
        merged && *count == 1
    }

    /// Counts `received`, one receive of the socket, and gives its arrival: the local address that
    /// the datagrams came to, the peer, the mark, and the segment size.
    ///
    /// Refuses with `InvalidData` a receive of a wildcard socket with no local destination: a
    /// reply would leave from an address that the host selects.
    pub fn arrival(&mut self, received: &rssocket::udp::Received) -> io::Result<Arrival> {
        let report = &mut self.report;
        if received.truncated {
            report.truncated_receives = report.truncated_receives.saturating_add(1);
            return Ok(Arrival::Truncated);
        }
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
            report.coalesced_receives = report.coalesced_receives.saturating_add(1);
            report.coalesced_datagrams = report.coalesced_datagrams.saturating_add(count as u64);
        } else {
            report.plain_receives = report.plain_receives.saturating_add(1);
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
