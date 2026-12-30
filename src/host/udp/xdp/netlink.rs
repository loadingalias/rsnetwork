//! Questions to the kernel about an interface, a route, and a neighbor (`rtnetlink`). The numbers and
//! the structures are those of `include/uapi/linux/{netlink,rtnetlink,if_link,neighbour}.h` of Linux
//! 6.1 and 7.0.

use core::net::IpAddr;
use core::num::NonZeroU32;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{FromRawFd as _, OwnedFd};

use rssocket::sys;

use super::Mac;

const AF_NETLINK: i32 = 16;
const NETLINK_ROUTE: i32 = 0;
const NLM_F_REQUEST: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const RTM_GETLINK: u16 = 18;
const RTM_GETROUTE: u16 = 26;
const RTM_GETNEIGH: u16 = 30;
const RTN_UNICAST: u8 = 1;

/// The bytes of `struct nlmsghdr`.
const HEADER: usize = 16;

/// A socket to the routing tables of its network namespace. The kernel answers each question in the
/// call that asks it.
#[derive(Debug)]
pub(super) struct Netlink {
    socket: File,
    message: Vec<u8>,
}

impl Netlink {
    pub(super) fn new() -> io::Result<Self> {
        let kind = sys::SOCK_DGRAM | sys::SOCK_CLOEXEC | sys::SOCK_NONBLOCK;
        #[expect(unsafe_code, reason = "std gives no netlink socket")]
        // SAFETY: the call takes only integers.
        let raw = unsafe { sys::socket(AF_NETLINK, kind, NETLINK_ROUTE) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        #[expect(unsafe_code, reason = "the descriptor of the new socket gets its owner")]
        // SAFETY: the call gave a new descriptor, which nothing else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            socket: File::from(socket),
            message: Vec::new(),
        })
    }

    /// The index, the MAC address, and the MTU of the interface `name`. `None` for an interface with
    /// no MAC address.
    pub(super) fn interface(&mut self, name: &str) -> io::Result<Option<(NonZeroU32, Mac, usize)>> {
        const IFLA_ADDRESS: u16 = 1;
        const IFLA_IFNAME: u16 = 3;
        const IFLA_MTU: u16 = 4;
        // `struct ifinfomsg`, which has the index in its second word.
        let (link, attributes) = self.ask(RTM_GETLINK, [0; 16], &[(IFLA_IFNAME, name.as_bytes())])?;
        let index = u32::from_ne_bytes([link[4], link[5], link[6], link[7]]);
        let mac = find(attributes, IFLA_ADDRESS).and_then(|mac| mac.try_into().ok());
        let mtu = find(attributes, IFLA_MTU).and_then(|mtu| mtu.try_into().ok());
        Ok(NonZeroU32::new(index)
            .zip(mac.zip(mtu))
            .map(|(index, (mac, mtu))| (index, mac, u32::from_ne_bytes(mtu) as usize)))
    }

    /// The MAC address that takes a packet from `local` to `peer` on `interface`: of the peer, or of
    /// the gateway. `None` when the route has another interface, or when the kernel does not know
    /// the address yet.
    pub(super) fn next_hop(&mut self, interface: NonZeroU32, local: IpAddr, peer: IpAddr) -> io::Result<Option<Mac>> {
        const RTA_DST: u16 = 1;
        const RTA_SRC: u16 = 2;
        const RTA_OIF: u16 = 4;
        const RTA_GATEWAY: u16 = 5;
        const NDA_DST: u16 = 1;
        const NDA_LLADDR: u16 = 2;
        let interface = interface.get().to_ne_bytes();
        let (family, bits) = match peer {
            IpAddr::V4(_) => (rssocket::AF_INET, 32),
            IpAddr::V6(_) => (rssocket::AF_INET6, 128),
        };
        #[expect(clippy::cast_possible_truncation, reason = "both families are below 256")]
        let family = family as u8;
        // `struct rtmsg`: the family, and the bits of the destination and of the source.
        let question = [family, bits, bits, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let (peer, local) = (octets(peer), octets(local));
        let (route, attributes) = self.ask(RTM_GETROUTE, question, &[(RTA_DST, &peer), (RTA_SRC, &local)])?;
        if route[7] != RTN_UNICAST || find(attributes, RTA_OIF) != Some(&interface) {
            return Ok(None);
        }
        let hop = find(attributes, RTA_GATEWAY).map_or(peer, <[u8]>::to_vec);
        // `struct ndmsg`: the family, and the index of the interface in the second word.
        let [i0, i1, i2, i3] = interface;
        let question = [family, 0, 0, 0, i0, i1, i2, i3, 0, 0, 0, 0];
        let (_, attributes) = self.ask(RTM_GETNEIGH, question, &[(NDA_DST, &hop)])?;
        Ok(find(attributes, NDA_LLADDR).and_then(|mac| mac.try_into().ok()))
    }

    /// Asks for one object with the structure `question` and `attributes`. Gives the structure and
    /// the attributes of the answer.
    fn ask<const N: usize>(
        &mut self,
        kind: u16,
        question: [u8; N],
        attributes: &[(u16, &[u8])],
    ) -> io::Result<([u8; N], &[u8])> {
        let message = &mut self.message;
        message.clear();
        message.resize(HEADER, 0);
        message.extend(question);
        for &(kind, data) in attributes {
            let len = u16::try_from(4 + data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
            message.extend(len.to_ne_bytes());
            message.extend(kind.to_ne_bytes());
            message.extend(data);
            message.resize(message.len().next_multiple_of(4), 0);
        }
        let len = u32::try_from(message.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        message[..4].copy_from_slice(&len.to_ne_bytes());
        message[4..6].copy_from_slice(&kind.to_ne_bytes());
        message[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        self.socket.write_all(message)?;
        // The kernel cuts a longer answer. The attributes of an interface that the caller reads come
        // before its counters.
        message.resize(4096, 0);
        let len = self.socket.read(message)?;
        let (header, answer) = message[..len]
            .split_first_chunk::<HEADER>()
            .ok_or(io::ErrorKind::InvalidData)?;
        if u16::from_ne_bytes([header[4], header[5]]) == NLMSG_ERROR {
            let code = answer.first_chunk().map_or(0, |code| i32::from_ne_bytes(*code));
            return Err(io::Error::from_raw_os_error(-code));
        }
        let (object, attributes) = answer.split_first_chunk().ok_or(io::ErrorKind::InvalidData)?;
        Ok((*object, attributes))
    }
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// The data of the attribute `kind` in `attributes`.
fn find(mut attributes: &[u8], kind: u16) -> Option<&[u8]> {
    /// The bits of the kind of an attribute that are not flags.
    const KIND: u16 = 0x3fff;
    loop {
        let &[l0, l1, k0, k1] = attributes.first_chunk()?;
        let len = usize::from(u16::from_ne_bytes([l0, l1]));
        let data = attributes.get(4..len)?;
        if u16::from_ne_bytes([k0, k1]) & KIND == kind {
            return Some(data);
        }
        attributes = attributes.get(len.next_multiple_of(4)..)?;
    }
}
