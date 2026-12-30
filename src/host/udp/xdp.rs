//! The datagrams of a UDP socket with no network stack between the network card and the process
//! (`AF_XDP` on Linux), for a server of small requests and answers.
//!
//! An [`Interface`] attaches a program to a network interface. The program gives each whole datagram
//! for one local address to the [`Xdp`] of its receive queue. Each other packet goes to the network
//! stack, as before. The UDP socket of the address stays the general path: it keeps the port,
//! receives what the program passes, and sends each batch that [`Xdp::send`] leaves.
//!
//! 1. Bind the UDP socket, and attach the interface with [`Interface::attach`].
//! 2. Bind an [`Xdp`] to each receive queue that this process reads ([`Interface::bind`]).
//! 3. Receive from the `Xdp` and from the UDP socket. Give each batch to [`Xdp::send`] first.
//! 4. Before each wait, call [`Xdp::flush`]. Then wait until the descriptor of one of them is readable.
//!
//! The firewall, the traffic control, and the packet captures of the host do not see these datagrams.

use core::hash::BuildHasher as _;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use core::num::{NonZeroU32, NonZeroUsize};
use core::ops::Range;
use core::time::Duration;
use std::hash::RandomState;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Instant;

use rscrypto::InternetChecksum;
use rssocket::bpf::{self, Instruction, Program, SocketMap, Sockets};
use rssocket::xdp::Socket;
pub use rssocket::xdp::{Mode, Options};

use self::netlink::Netlink;
use super::{Arrival, Batch, Received, SEGMENTS_MAX};
use crate::buffer::{Backing, Buffer as _, BufferMut, Lease, WriteLoan};
use crate::capacity::{Budget, Permit};
use crate::drive::{Ecn, Endpoint};

mod netlink;

/// The most datagrams of a batch that [`Xdp::send`] takes. A larger batch costs less as one segmented
/// send of the UDP socket.
const DATAGRAMS_MAX: usize = 4;

/// The receive queues that the program can serve.
const QUEUES_MAX: NonZeroU32 = NonZeroU32::new(1024).expect("not 0");

/// The peers whose next hop an [`Xdp`] keeps.
const HOPS: usize = 4096;

/// The time for which a next hop is good. The first batch of each life goes through the UDP socket, so
/// the kernel finds the next hop, and finds out when it is gone.
const HOP_LIFE: Duration = Duration::from_secs(1);

/// An address of an Ethernet interface.
type Mac = [u8; 6];

// The bytes of the headers of a packet, with no option.
const ETHERNET: usize = 14;
const IPV4: usize = 20;
const IPV6: usize = 40;
const UDP: usize = 8;

/// The bytes before the UDP header of a packet for `local`.
const fn before_udp(local: SocketAddr) -> usize {
    ETHERNET + if local.is_ipv4() { IPV4 } else { IPV6 }
}

/// The program of one network interface, which gives the datagrams for one local address to the
/// [`Xdp`] of each queue. The program leaves the interface after the drop of the last clone and of the
/// last `Xdp`. Then each datagram goes to the network stack again.
#[derive(Clone, Debug)]
pub struct Interface(Arc<Attached>);

#[derive(Debug)]
struct Attached {
    index: NonZeroU32,
    mac: Mac,
    mtu: usize,
    local: SocketAddr,
    table: SocketMap,
    _link: OwnedFd,
}

impl Interface {
    /// Attaches the program for the datagrams that come to `local` on the interface `name`, for
    /// example `eth0`. A queue with no [`Xdp`] gives its datagrams to the network stack.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `local` has no port or a wildcard address. `PermissionDenied` with no
    /// `CAP_BPF` and `CAP_NET_ADMIN`. `ResourceBusy` when the interface has another program.
    /// `Unsupported` when its driver runs no program, or none at its MTU or number of queues.
    pub fn attach(name: &str, local: SocketAddr) -> io::Result<Self> {
        if local.ip().is_unspecified() || local.port() == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (index, mac, mtu) = Netlink::new()?.interface(name)?.ok_or(io::ErrorKind::Unsupported)?;
        let table = SocketMap::new(Sockets::Xsk, QUEUES_MAX).map_err(refused)?;
        let program = Program {
            instructions: &program(&table, mac, local),
            license: c"",
        };
        let link = program.xdp(index, bpf::Xdp::Driver, &mut vec![0; 1 << 14]);
        let link = link.map_err(|error| match refused(error) {
            error if error.kind() == io::ErrorKind::InvalidInput => io::Error::new(
                io::ErrorKind::Unsupported,
                "the driver takes no program at this MTU or number of queues: the kernel log gives its limit",
            ),
            error => error,
        })?;
        Ok(Self(Arc::new(Attached {
            index,
            mac,
            mtu,
            local,
            table,
            _link: link,
        })))
    }

    /// The local address whose datagrams the program takes.
    pub fn local_addr(&self) -> SocketAddr {
        self.0.local
    }

    /// Takes the datagrams of the receive queue `queue`. Its frames and its table of next hops are
    /// charged to `budget`. Each frame holds a packet of the interface, also when
    /// [`Options::frame_bytes`] is smaller.
    ///
    /// # Errors
    ///
    /// The errors of [`rssocket::xdp::Socket::bind`], for example `ResourceBusy` when the queue has a
    /// socket. The kernel frees a queue some milliseconds after the end of its last socket.
    pub fn bind(&self, queue: u32, budget: &Budget, options: Options) -> io::Result<Xdp> {
        let charge = budget
            .reserve((HOPS * size_of::<Hop>()) as u64 + Budget::ALLOCATION_BYTES)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let mut hops = Vec::new();
        hops.try_reserve_exact(HOPS)?;
        let none = Hop {
            peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            mac: None,
            until: Instant::now(),
        };
        hops.resize(HOPS, none);
        // The kernel drops a packet that finds no room in a frame after its first 256 bytes.
        let frame = (256 + ETHERNET + self.0.mtu).next_power_of_two();
        let frame = u32::try_from(frame).ok().and_then(NonZeroU32::new);
        let options = Options {
            frame_bytes: options.frame_bytes.max(frame.ok_or(io::ErrorKind::InvalidInput)?),
            ..options
        };
        let socket = Socket::bind(budget, self.0.index, queue, options)?;
        // Room for each send, so only a full device leaves a packet in the socket.
        let room = options.sends.get().saturating_mul(options.frame_bytes.get());
        rssocket::option::set(
            socket.as_fd(),
            rssocket::sys::SOL_SOCKET,
            SO_SNDBUFFORCE,
            &i32::try_from(room).unwrap_or(i32::MAX),
        )?;
        let xdp = Xdp {
            interface: self.clone(),
            queue,
            socket,
            netlink: Netlink::new()?,
            hops,
            _hops: charge,
            hasher: RandomState::new(),
            payload_bytes_max: (ETHERNET + self.0.mtu).saturating_sub(before_udp(self.0.local) + UDP),
            next: None,
            report: Report::default(),
        };
        self.0.table.set(queue, xdp.as_fd()).map_err(refused)?;
        Ok(xdp)
    }
}

/// `include/uapi/asm-generic/socket.h` of Linux 6.1: `SO_SNDBUF` with no limit of the system.
const SO_SNDBUFFORCE: i32 = 32;

/// The refusal of a program or of its table as an error of the system.
fn refused(error: bpf::Error) -> io::Error {
    match error {
        bpf::Error::System(error) => error,
        bpf::Error::Privilege => io::Error::new(io::ErrorKind::PermissionDenied, error),
        error => io::Error::other(error),
    }
}

/// The program that gives `table` each whole UDP datagram for `mac` and `local`, in an IPv4 packet with
/// no option or in an IPv6 packet with no extension. Each other packet goes to the network stack.
fn program(table: &SocketMap, mac: Mac, local: SocketAddr) -> Vec<Instruction> {
    const BYTE: u8 = 0x71;
    const HALF: u8 = 0x69;
    const WORD: u8 = 0x61;
    // Each field that decides: the size of its load, its place, its bits, and its value. The packet has
    // its numbers in network order.
    let half = |number: u16| i32::from(number.to_be());
    let word = |bytes: &[u8; 4]| (WORD, i32::from_ne_bytes(*bytes));
    let [m0, m1, m2, m3, m4, m5] = mac;
    let (size, value) = word(&[m0, m1, m2, m3]);
    let mut fields = vec![(size, 0, -1, value), (HALF, 4, -1, half(u16::from_be_bytes([m4, m5])))];
    let udp = match local.ip() {
        IpAddr::V4(address) => {
            fields.extend([
                (HALF, 12, -1, half(0x0800)),
                (BYTE, 14, -1, 0x45),
                (HALF, 20, half(0x3fff), 0), // the offset of a fragment, and whether more follow
                (BYTE, 23, -1, 17),
            ]);
            let (size, value) = word(&address.octets());
            fields.push((size, 30, -1, value));
            34
        }
        IpAddr::V6(address) => {
            fields.extend([(HALF, 12, -1, half(0x86dd)), (BYTE, 14, 0xf0, 0x60), (BYTE, 20, -1, 17)]);
            for (bytes, place) in address.octets().as_chunks().0.iter().zip([38, 42, 46, 50]) {
                let (size, value) = word(bytes);
                fields.push((size, place, -1, value));
            }
            54
        }
    };
    fields.push((HALF, udp + 2, -1, half(local.port())));
    let insn = Instruction::new;
    let mut program = vec![
        insn(0xbf, 0x16, 0, 0), // r6 = the context
        insn(0x61, 0x12, 0, 0), // r2 = the start of the packet
        insn(0x61, 0x13, 4, 0), // r3 = its end
        insn(0xbf, 0x24, 0, 0),
        insn(0x07, 0x04, 0, i32::from(udp) + 8),
    ];
    // The instructions from the first jump to the action XDP_PASS.
    let mut pass = i16::try_from(3 * fields.len()).expect("the program has few fields") + 6;
    program.push(insn(0x2d, 0x34, pass, 0)); // too short: pass
    for (size, place, bits, value) in fields {
        pass -= 3;
        program.extend([
            insn(size, 0x25, place, 0),
            insn(0x54, 0x05, 0, bits),
            insn(0x56, 0x05, pass, value), // another value: pass
        ]);
    }
    let [low, high] = table.load(1);
    program.extend([
        insn(0x61, 0x62, 16, 0), // r2 = the receive queue
        low,
        high,
        insn(0xb7, 0x03, 0, 2),  // XDP_PASS for a queue with no socket
        insn(0x85, 0x00, 0, 51), // bpf_redirect_map
        insn(0x95, 0x00, 0, 0),
        insn(0xb7, 0x00, 0, 2), // XDP_PASS
        insn(0x95, 0x00, 0, 0),
    ]);
    program
}

/// The way of the datagrams to one peer.
#[derive(Clone, Copy, Debug)]
struct Hop {
    peer: IpAddr,
    /// `None` before the question to the kernel, and `Some(None)` for a peer that only the UDP socket
    /// reaches.
    mac: Option<Option<Mac>>,
    until: Instant,
}

/// A received datagram: its addresses, its mark, and the place of its payload in the packet.
#[derive(Debug)]
struct Datagram {
    endpoint: Endpoint,
    payload: Range<usize>,
}

impl Datagram {
    /// Reads `packet`, which the program of `interface` took. `None` for a packet that the network stack
    /// discards too: one with a wrong length or checksum, or with a source that no peer has.
    fn read(packet: &[u8], interface: &Attached) -> Option<Self> {
        let (local, udp) = (interface.local, before_udp(interface.local));
        let header = packet.get(..udp)?;
        let (source, mark, end) = if local.is_ipv4() {
            let header = &header[ETHERNET..];
            if !InternetChecksum::verify_ipv4_header(header) {
                return None;
            }
            let source = Ipv4Addr::from(*header[12..].first_chunk()?);
            (IpAddr::V4(source), header[1], ETHERNET + number(header, 2)?)
        } else {
            let header = &header[ETHERNET..];
            let source = Ipv6Addr::from(*header[8..].first_chunk()?);
            (IpAddr::V6(source), header[1] >> 4, udp + number(header, 4)?)
        };
        // The packet can end after its datagram.
        let len = number(packet, udp + 4)?;
        let datagram = packet.get(udp..end)?.get(..len)?;
        let (port, field) = (number(datagram, 0)?, number(datagram, 6)?);
        let checksum = |datagram| usize::from(InternetChecksum::udp(source, local.ip(), datagram));
        // A peer on this host, for example in a container, leaves the checksum to the network card: the
        // field has only the sum of the addresses and the length.
        let partial = || {
            let sum = ZEROS.get(..len).map(checksum);
            sum.is_some_and(|sum| matches!(sum ^ field, 0 | 0xffff))
        };
        let valid = field == checksum(datagram) || (field == 0 && local.is_ipv4()) || partial();
        let odd = source.is_multicast() || source.is_unspecified() || source.is_loopback() || source == local.ip();
        if !valid || odd || source == IpAddr::V4(Ipv4Addr::BROADCAST) {
            return None;
        }
        let port = u16::try_from(port).ok()?;
        let peer = match source {
            IpAddr::V6(source) if source.is_unicast_link_local() => {
                SocketAddr::V6(SocketAddrV6::new(source, port, 0, interface.index.get()))
            }
            source => SocketAddr::new(source, port),
        };
        let ecn = match mark & 3 {
            0 => Ecn::NotEct,
            1 => Ecn::Ect1,
            2 => Ecn::Ect0,
            _ => Ecn::Ce,
        };
        Some(Self {
            endpoint: Endpoint {
                peer,
                local,
                ecn,
                segment: None,
            },
            payload: udp + UDP..udp + len,
        })
    }
}

/// A datagram with no byte that adds to a checksum.
static ZEROS: [u8; 4096] = [0; 4096];

/// The number of 16 bits at `at`.
fn number(bytes: &[u8], at: usize) -> Option<usize> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(usize::from(u16::from_be_bytes(*bytes)))
}

/// The counts of an [`Xdp`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Datagrams sent.
    pub sent_datagrams: u64,
    /// Datagrams received.
    pub received_datagrams: u64,
    /// Receives whose payload did not fit.
    pub truncated_receives: u64,
}

/// The datagrams of one receive queue of an [`Interface`], with the calls of a UDP socket.
///
/// Its descriptor is readable when it has a datagram. Drop it to give the queue back to the network
/// stack.
#[derive(Debug)]
pub struct Xdp {
    interface: Interface,
    queue: u32,
    socket: Socket,
    netlink: Netlink,
    /// The place of a peer is its hash. Another peer in its place uses the UDP socket.
    hops: Vec<Hop>,
    _hops: Permit,
    hasher: RandomState,
    payload_bytes_max: usize,
    /// The datagram that ended the last receive: it has another peer, mark, or size.
    next: Option<(Backing, Datagram)>,
    report: Report,
}

/// A duplicate of the descriptor, for example in a wait, keeps the socket open. The queue does not wait
/// for its end.
impl Drop for Xdp {
    fn drop(&mut self) {
        let _absent = self.interface.0.table.delete(self.queue);
    }
}

impl AsFd for Xdp {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl AsRawFd for Xdp {
    fn as_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
}

impl Xdp {
    /// The local address of the datagrams.
    pub fn local_addr(&self) -> SocketAddr {
        self.interface.local_addr()
    }

    /// Whether a UDP socket bound to `socket` is the general path of this address: it has the port, and
    /// the address or the wildcard address of its family.
    pub fn fits(&self, socket: SocketAddr) -> bool {
        let local = self.local_addr();
        let wildcard = socket.ip().is_unspecified() && socket.is_ipv4() == local.is_ipv4();
        socket.port() == local.port() && (wildcard || socket.ip() == local.ip())
    }

    /// The counts of this queue.
    pub const fn report(&self) -> Report {
        self.report
    }

    /// Receives into the capacity of `region`, as [`Udp::recv`](super::Udp::recv) does: one datagram,
    /// or the next datagrams of one peer with one size and one mark. Each frame goes back to the kernel
    /// before the return, so a slow consumer holds no frame.
    ///
    /// Gives [`Arrival::Truncated`] also after 64 packets that the network stack discards too, for
    /// example for a wrong checksum. On `WouldBlock`, wait until the descriptor is readable.
    pub fn recv<B: BufferMut>(&mut self, region: &mut WriteLoan<B>) -> io::Result<Arrival> {
        let room = region.capacity();
        let (mut run, mut len) = (None, 0);
        for _ in 0..SEGMENTS_MAX.get() {
            let (packet, datagram) = match self.next.take() {
                Some(next) => next,
                None => match self.socket.recv() {
                    Some(packet) => match Datagram::read(packet.bytes(), &self.interface.0) {
                        Some(datagram) => (packet, datagram),
                        None => continue,
                    },
                    None if run.is_none() => return Err(io::ErrorKind::WouldBlock.into()),
                    None => break,
                },
            };
            let payload = &packet.bytes()[datagram.payload.clone()];
            if run.is_none() && payload.len() > room {
                self.report.truncated_receives += 1;
                return Ok(Arrival::Truncated);
            }
            let (endpoint, segment) = *run.get_or_insert((datagram.endpoint, payload.len()));
            if endpoint != datagram.endpoint || payload.len() > segment || len + payload.len() > room {
                self.next = Some((packet, datagram));
                break;
            }
            region.fill_from(payload);
            len += payload.len();
            self.report.received_datagrams += 1;
            // Only the last datagram can be shorter.
            if payload.len() < segment.max(1) {
                break;
            }
        }
        let Some((endpoint, segment)) = run else {
            return Ok(Arrival::Truncated);
        };
        Ok(Arrival::Received(Received {
            endpoint: Endpoint {
                segment: NonZeroUsize::new(segment).filter(|segment| segment.get() < len),
                ..endpoint
            },
            len,
        }))
    }

    /// Takes the first datagrams of `batch`, passes them in the batch, and gives their number. The
    /// kernel gets them at the next [`flush`](Self::flush).
    ///
    /// Gives 0 for a batch that the UDP socket must send: one of more than 4 datagrams, which costs less
    /// as one segmented send, one from another address, the first one to a peer in each second, one to a
    /// peer that another interface reaches, or one that finds no free frame. It then flushes, so the
    /// datagrams leave in the order of the calls.
    pub fn send(&mut self, batch: &mut Batch<'_>) -> usize {
        let sent = self.add(batch);
        if sent == 0 {
            self.flush();
        }
        self.report.sent_datagrams += sent as u64;
        sent
    }

    fn add(&mut self, batch: &mut Batch<'_>) -> usize {
        let Endpoint {
            peer,
            local,
            ecn,
            segment,
        } = batch.endpoint;
        let segment = segment.map_or(batch.bytes.len(), NonZeroUsize::get);
        if local != self.local_addr() || segment > self.payload_bytes_max || batch.bytes.len() > DATAGRAMS_MAX * segment
        {
            return 0;
        }
        let Some(to) = self.next_hop(peer.ip()) else {
            return 0;
        };
        let mut sent = 0;
        while !batch.bytes.is_empty()
            && let Some(frame) = self.socket.frame()
        {
            let (payload, rest) = batch.bytes.split_at(segment.min(batch.bytes.len()));
            let packet = packet(frame, to, &self.interface.0, peer, ecn, payload);
            if packet.is_none_or(|packet| self.socket.send(packet).is_err()) {
                break;
            }
            batch.bytes = rest;
            sent += 1;
        }
        sent
    }

    /// Gives the kernel the datagrams of [`send`](Self::send). Call it before each wait. A full device
    /// leaves datagrams for the next call, and QUIC counts a lost one.
    pub fn flush(&mut self) {
        let _later = self.socket.flush();
    }

    /// The Ethernet address for the packets to `peer`. `None`: this batch goes through the UDP socket.
    fn next_hop(&mut self, peer: IpAddr) -> Option<Mac> {
        let now = Instant::now();
        #[expect(clippy::cast_possible_truncation, reason = "each bit of the hash is as good")]
        let place = self.hasher.hash_one(peer) as usize % HOPS;
        let hop = &mut self.hops[place];
        if now >= hop.until {
            let until = now + HOP_LIFE;
            *hop = Hop { peer, mac: None, until };
            return None;
        }
        if hop.peer != peer {
            return None;
        }
        let Attached { index, local, .. } = &*self.interface.0;
        let ask = || self.netlink.next_hop(*index, local.ip(), peer).ok().flatten();
        *hop.mac.get_or_insert_with(ask)
    }
}

/// The packet of one datagram with `payload` to `peer`, in `frame`, with the mark `ecn` and with no
/// fragment. The caller checked that it fits.
fn packet(frame: Backing, to: Mac, from: &Attached, peer: SocketAddr, ecn: Ecn, payload: &[u8]) -> Option<Lease> {
    /// The routers that a packet can pass, as the network stack sets it.
    const HOP_LIMIT: u8 = 64;
    let mark = match ecn {
        Ecn::NotEct => 0,
        Ecn::Ect1 => 1,
        Ecn::Ect0 => 2,
        Ecn::Ce => 3,
    };
    let len = u16::try_from(UDP + payload.len()).ok()?;
    let [high, low] = len.to_be_bytes();
    let mut packet = WriteLoan::new(frame);
    packet.fill_from(&to);
    packet.fill_from(&from.mac);
    match (from.local.ip(), peer.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let [high, low] = len.checked_add(20)?.to_be_bytes();
            let mut header = [
                0x45, mark, high, low, 0, 0, 0x40, 0, HOP_LIMIT, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ];
            header[12..16].copy_from_slice(&source.octets());
            header[16..].copy_from_slice(&destination.octets());
            let checksum = InternetChecksum::ipv4_header(&header);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            packet.fill_from(&[0x08, 0]);
            packet.fill_from(&header);
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            packet.fill_from(&[0x86, 0xdd, 0x60, mark << 4, 0, 0, high, low, 17, HOP_LIMIT]);
            packet.fill_from(&source.octets());
            packet.fill_from(&destination.octets());
        }
        _ => return None,
    }
    let udp = packet.filled().len();
    packet.fill_from(&from.local.port().to_be_bytes());
    packet.fill_from(&peer.port().to_be_bytes());
    packet.fill_from(&[high, low, 0, 0]);
    packet.fill_from(payload);
    let mut packet = packet.into_inner();
    let checksum = InternetChecksum::udp(from.local.ip(), peer.ip(), &packet.bytes()[udp..]);
    packet.bytes_mut()[udp + 6..udp + 8].copy_from_slice(&checksum.to_be_bytes());
    Some(Lease::from(packet))
}
