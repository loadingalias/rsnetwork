//! The pcap records of the capture: each UDP datagram in a raw IPv4 or IPv6 packet.

use core::net::{IpAddr, SocketAddr};

use super::{Capture, Sink};
use crate::drive::Ecn;
use crate::time::Instant;

/// The pcap file header: nanosecond times, version 2.4, a snapshot length of 65,535 bytes, and
/// raw IP packets (`LINKTYPE_RAW`, 101). Each field is little-endian.
pub(crate) const FILE_HEADER: [u8; 24] = {
    let mut header = [0; 24];
    let magic = 0xa1b2_3c4d_u32.to_le_bytes();
    let snapshot = 65_535_u32.to_le_bytes();
    let link = 101_u32.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        header[i] = magic[i];
        header[16 + i] = snapshot[i];
        header[20 + i] = link[i];
        i += 1;
    }
    header[4] = 2;
    header[6] = 4;
    header
};

const UDP: u8 = 17;
const TTL: u8 = 64;

/// One datagram of a connection, and the time it was received or sent.
pub(crate) struct Datagram<'a> {
    pub(crate) from: SocketAddr,
    pub(crate) to: SocketAddr,
    pub(crate) ecn: Ecn,
    pub(crate) bytes: &'a [u8],
}

impl Sink<Capture> {
    /// Adds a record of `datagram` at `now`. A datagram that no IP packet can carry drops.
    pub(crate) fn datagram(&self, now: Instant, datagram: &Datagram<'_>) {
        let Datagram { from, to, ecn, bytes } = *datagram;
        let ecn = match ecn {
            Ecn::NotEct => 0,
            Ecn::Ect1 => 1,
            Ecn::Ect0 => 2,
            Ecn::Ce => 3,
        };
        let (from_ip, to_ip) = (from.ip().to_canonical(), to.ip().to_canonical());
        let Ok(udp_len) = u16::try_from(bytes.len() + 8) else {
            return self.skip();
        };
        let mut ip = [0; 40];
        let ip_len: u32 = match (from_ip, to_ip) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                // The length field of IPv4 counts its own header, and the one of IPv6 does not.
                let Some(ip_total) = udp_len.checked_add(20) else {
                    return self.skip();
                };
                ip[0] = 0x45;
                ip[1] = ecn;
                ip[2..4].copy_from_slice(&ip_total.to_be_bytes());
                // Don't fragment.
                ip[6] = 0x40;
                ip[8] = TTL;
                ip[9] = UDP;
                ip[12..16].copy_from_slice(&source.octets());
                ip[16..20].copy_from_slice(&destination.octets());
                let checksum = !fold(sum(0, &ip[..20]));
                ip[10..12].copy_from_slice(&checksum.to_be_bytes());
                20
            }
            (source, destination) => {
                let six = |ip: IpAddr| match ip {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                    IpAddr::V6(ip) => ip,
                };
                // The traffic class starts in the low half of the first byte. ECN is its low 2 bits.
                ip[0] = 0x60;
                ip[1] = ecn << 4;
                ip[4..6].copy_from_slice(&udp_len.to_be_bytes());
                ip[6] = UDP;
                ip[7] = TTL;
                ip[8..24].copy_from_slice(&six(source).octets());
                ip[24..40].copy_from_slice(&six(destination).octets());
                40
            }
        };
        let ip = &ip[..ip_len as usize];
        let mut udp = [0; 8];
        udp[0..2].copy_from_slice(&from.port().to_be_bytes());
        udp[2..4].copy_from_slice(&to.port().to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        // The pseudo-header: both addresses, the protocol, and the UDP length (RFC 768, RFC 8200).
        let addresses = if ip_len == 20 { &ip[12..20] } else { &ip[8..40] };
        let pseudo = sum(sum(0, addresses), &[0, UDP]) + u64::from(udp_len);
        let checksum = match !fold(sum(sum(pseudo, &udp), bytes)) {
            0 => 0xffff,
            checksum => checksum,
        };
        udp[6..8].copy_from_slice(&checksum.to_be_bytes());
        let captured = ip_len + u32::from(udp_len);
        let nanos = now.as_nanos();
        let mut head = [0; 16];
        // The seconds field holds 136 years of the clock domain.
        let seconds = u32::try_from(nanos / 1_000_000_000).unwrap_or(u32::MAX);
        let fraction = u32::try_from(nanos % 1_000_000_000).expect("a remainder of 10^9 fits 32 bits");
        head[0..4].copy_from_slice(&seconds.to_le_bytes());
        head[4..8].copy_from_slice(&fraction.to_le_bytes());
        head[8..12].copy_from_slice(&captured.to_le_bytes());
        head[12..16].copy_from_slice(&captured.to_le_bytes());
        self.record(|record| {
            record.put(&head);
            record.put(ip);
            record.put(&udp);
            record.put(bytes);
        });
    }
}

/// Adds the 16-bit big-endian words of `bytes` to `sum`. An odd last byte is the high byte of a
/// word (RFC 1071).
fn sum(sum: u64, bytes: &[u8]) -> u64 {
    let (words, last) = bytes.as_chunks::<2>();
    let words = words
        .iter()
        .map(|&word| u64::from(u16::from_be_bytes(word)))
        .sum::<u64>();
    sum + words + last.first().map_or(0, |&byte| u64::from(byte) << 8)
}

/// Folds a sum into 16 bits with the end-around carry.
fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from(sum).expect("the fold leaves 16 bits")
}
