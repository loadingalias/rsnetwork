//! QUIC version 1 in the core (RFC 9000 and RFC 9001): the connection engine, the packet layer,
//! the frame codec, and the transport parameters, with no I/O.
//!
//! - **Listeners.** [`Endpoint`] routes server datagrams and bounds new handshakes. It follows a
//!   connection whose client moves to a new address.
//!   A client can take a NEW_TOKEN with [`Connection::take_address_token`] and use it when it reconnects.
//!   The client endpoint of [`bind::quic`](crate::bind::quic) does this for each server name.
//! - **Connections.** [`Connection`] runs the TLS 1.3 handshake on rustls's QUIC API, with the
//!   configurations of [`tls`](crate::tls): the packet number spaces and their keys, the CRYPTO
//!   streams under [`CRYPTO_BUFFER_BYTES_MAX`], key updates, and the idle and handshake timeouts
//!   of [`Limits`]. Each byte that the engine and rustls keep is charged to the
//!   budget of the connection. After a peer closes the connection, [`Connection::peer_close`]
//!   gives its application code or its transport code and frame type.
//! - **Early data.** 0-RTT is off until both ends select it: a server with
//!   [`EndpointLimits::early_bytes_max`], and a client with [`Connection::open_early`]. An attacker
//!   can replay early data, so [`Event::Stream`] marks it.
//! - **Paths.** The host gives the [`Path`] of each received region, and sends each datagram on
//!   the path of its [`Transmission`]. A server follows a peer that moves, and validates the new
//!   address before it sends more than three times the bytes that came from it. A validation with
//!   no answer ends after three probe timeouts, and the connection returns to its last validated
//!   path. A client moves with [`Connection::migrate`]. Above 1,200 bytes,
//!   [`Limits::datagram_bytes_max`] starts a search for the datagram size of each path.
//! - **Close.** [`Connection::close`] ends the connection with a code of the application. Each end
//!   gives [`Event::Closed`] when the connection ends, and its terminal outcome after the closing
//!   or draining period of three probe timeouts.
//! - **Streams.** After the handshake, each end opens streams, gives them regions to send, and
//!   takes an [`Event`] for each call of [`Connection::receive`] and [`Connection::drive`]. Stream
//!   data in order goes up as views of the received regions, with no copy. The flow control of
//!   QUIC is the only credit layer: the peer gets more credit only for the bytes that the consumer
//!   releases. Data out of order waits in pages under [`Limits::reassembly_bytes_max`]. The send
//!   scheduler orders the streams by their [`Priority`]. Unreliable datagrams (RFC 9221) go when
//!   both ends take them.
//! - **Recovery.** Each packet number space acknowledges accepted packets and discards duplicates.
//!   Lost stream and handshake bytes go into new packets. Each path uses paced CUBIC by default.
//!   Select NewReno with [`Limits::congestion_control`]. Parent and side datagrams share the window and the pacer.
//!   [`Connection::recovery`] reports the window, bytes in flight, round-trip time, and ECN feedback.
//!   Drive the connection at its deadline to send paced packets and loss probes.
//! - **Batches.** [`Connection::transmit`] builds a batch of datagrams of one size for one path,
//!   up to the segment limit of the host, for one send with segmentation offload (GSO, USO). The
//!   pacer lets about 1 ms of the rate of the path leave in one batch, and the initial window
//!   after a silence.
//!   A host with ECN metadata uses [`Connection::transmit_ecn`] and [`packet::Datagrams::with_ecn`].
//! - **Parameters.** [`params::Parameters`] writes and checks the transport parameters of each end
//!   (RFC 9000, section 18).
//! - **Packets.** [`packet::Datagrams`] walks the packets of a received region in place: the
//!   coalesced packets of each datagram, and each datagram of a region that segmentation offload
//!   filled. A packet opens in the region that it arrived in, and then freezes as a
//!   [`Lease`](crate::buffer::Lease), while the rest of the region stays writable for the next
//!   packet, which can need keys that the packet before it gave. No byte is copied before
//!   decryption. [`packet::Builder`] builds and seals a packet in an output region.
//! - **Protection.** rustls's QUIC interface gives the packet and header protection keys, which
//!   `rscrypto-rustls` implements with rscrypto: [`packet::initial_keys`] gives the keys of the
//!   Initial packets. The Retry integrity tag comes from the same provider. The core adds no
//!   cryptography.
//! - **Frames.** [`frame::Frame`] parses and writes each frame of RFC 9000, section 19, and the
//!   DATAGRAM frame of RFC 9221, as views of the payload of its packet.
//! - **Versions.** Version 1 only. [`packet::negotiation`] builds a Version Negotiation packet,
//!   and [`packet::Negotiation`] tells a client what one means (RFC 9000, section 6).
//! - **Randomness.** Each random value comes from the source that the caller gives, a
//!   [`SecureRandom`](rustls::crypto::SecureRandom), so a seeded source replays each packet byte
//!   for byte.

pub mod attached;
mod cid;
mod congestion;
mod connection;
mod crypto;
mod endpoint;
pub mod frame;
pub mod packet;
pub mod params;
mod path;
mod reassembly;
mod recovery;
mod side;
mod stream;

pub use cid::CONNECTION_IDS_MAX;
pub use congestion::CongestionControl;
pub use connection::{AddressToken, Connection, Limits, PeerClose, ServerAddress, Traffic, Transmission};
pub use crypto::CRYPTO_BUFFER_BYTES_MAX;
#[cfg(all(
    feature = "udp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
pub(crate) use endpoint::CID_BYTES as LISTENER_CID_BYTES;
pub use endpoint::{
    ENDPOINT_WORKERS_MAX, Endpoint, EndpointKeys, EndpointLimits, Handle, REDEEMED_BYTES_DEFAULT, Route,
};
pub use path::Path;
pub use recovery::{EcnState, RecoveryStats};
pub use side::{SideDatagram, SideFlow};
pub use stream::{Event, Priority, STREAM_REGIONS_MAX, StreamId};

use core::fmt;

/// A QUIC version (RFC 9000, section 15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Version(pub u32);

impl Version {
    /// The version of a Version Negotiation packet.
    pub const NEGOTIATION: Self = Self(0);
    /// QUIC version 1 (RFC 9000).
    pub const V1: Self = Self(1);
    /// The QUIC version 2 wire number (RFC 9369).
    pub const V2: Self = Self(0x6b33_43cf);

    /// Whether the version is one that RFC 9000, section 15, reserves to exercise version
    /// negotiation: `0x?a?a?a?a`.
    pub const fn is_reserved(self) -> bool {
        self.0 & 0x0f0f_0f0f == 0x0a0a_0a0a
    }
}

/// A connection ID of version 1: at most 20 bytes (RFC 9000, section 17.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    len: u8,
    bytes: [u8; ConnectionId::MAX],
}

impl ConnectionId {
    /// The longest connection ID of version 1.
    pub const MAX: usize = 20;
    /// The connection ID with no byte.
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; Self::MAX],
    };

    /// The connection ID of `bytes`, or `None` when it is longer than [`MAX`](Self::MAX).
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut id = Self::EMPTY;
        id.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        id.len = u8::try_from(bytes.len()).ok()?;
        Some(id)
    }

    /// The bytes of the connection ID.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConnectionId(")?;
        self.as_bytes().iter().try_for_each(|byte| write!(f, "{byte:02x}"))?;
        write!(f, ")")
    }
}

/// A transport error code (RFC 9000, section 20.1). A code that this crate does not know keeps its
/// value, and it has no special meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u64);

impl ErrorCode {
    /// The connection closes with no error.
    pub const NO_ERROR: Self = Self(0x0);
    /// The endpoint met an internal error.
    pub const INTERNAL_ERROR: Self = Self(0x1);
    /// The server refuses the connection.
    pub const CONNECTION_REFUSED: Self = Self(0x2);
    /// The peer sent more data than its flow-control limits allow.
    pub const FLOW_CONTROL_ERROR: Self = Self(0x3);
    /// The peer opened more streams than its limit allows.
    pub const STREAM_LIMIT_ERROR: Self = Self(0x4);
    /// A frame arrived on a stream in a state that does not permit it.
    pub const STREAM_STATE_ERROR: Self = Self(0x5);
    /// The final size of a stream changed, or data passed it.
    pub const FINAL_SIZE_ERROR: Self = Self(0x6);
    /// A frame is badly formatted.
    pub const FRAME_ENCODING_ERROR: Self = Self(0x7);
    /// A transport parameter is not valid.
    pub const TRANSPORT_PARAMETER_ERROR: Self = Self(0x8);
    /// The peer gave more connection IDs than the limit allows.
    pub const CONNECTION_ID_LIMIT_ERROR: Self = Self(0x9);
    /// The peer broke a rule of the protocol that has no more specific code.
    pub const PROTOCOL_VIOLATION: Self = Self(0xa);
    /// A token of a Retry or NEW_TOKEN frame is not valid.
    pub const INVALID_TOKEN: Self = Self(0xb);
    /// The application or the application protocol caused the close.
    pub const APPLICATION_ERROR: Self = Self(0xc);
    /// The peer sent more CRYPTO data than the endpoint can buffer.
    pub const CRYPTO_BUFFER_EXCEEDED: Self = Self(0xd);
    /// A key update is not valid.
    pub const KEY_UPDATE_ERROR: Self = Self(0xe);
    /// A key reached its limit of packets that fail to open.
    pub const AEAD_LIMIT_REACHED: Self = Self(0xf);
    /// No path can carry the connection.
    pub const NO_VIABLE_PATH: Self = Self(0x10);
}

/// The largest value of a variable-length integer: 2^62 - 1 (RFC 9000, section 16).
pub const VARINT_MAX: u64 = crate::varint::MAX;

/// The length of the shortest encoding of `value` as a variable-length integer, or `None` above
/// [`VARINT_MAX`].
pub(crate) use crate::varint::len as varint_len;

/// A reader of the fields of a header or a frame.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// The offset of the next field.
    pub(crate) const fn at(&self) -> usize {
        self.at
    }

    /// The bytes after the last field.
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.bytes[self.at..]
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let taken = self.bytes.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(taken)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// The bytes after a one-byte length, as of a connection ID.
    pub(crate) fn prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    /// A variable-length integer (RFC 9000, section 16), and the length of its encoding.
    pub(crate) fn varint_with_len(&mut self) -> Option<(u64, usize)> {
        let field = crate::varint::read(self.rest())?;
        self.at += field.1;
        Some(field)
    }

    pub(crate) fn varint(&mut self) -> Option<u64> {
        self.varint_with_len().map(|(value, _)| value)
    }
}

/// A writer of the fields of a header or a frame into a slice.
pub(crate) struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl<'a> Writer<'a> {
    pub(crate) const fn new(out: &'a mut [u8]) -> Self {
        Self { out, at: 0 }
    }

    /// The bytes written.
    pub(crate) const fn len(&self) -> usize {
        self.at
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.at.checked_add(bytes.len())?;
        self.out.get_mut(self.at..end)?.copy_from_slice(bytes);
        self.at = end;
        Some(())
    }

    pub(crate) fn u8(&mut self, byte: u8) -> Option<()> {
        self.bytes(&[byte])
    }

    pub(crate) fn u32(&mut self, value: u32) -> Option<()> {
        self.bytes(&value.to_be_bytes())
    }

    /// `bytes` after a one-byte length, as of a connection ID. `None` past 255 bytes or with no
    /// room.
    pub(crate) fn prefixed(&mut self, bytes: &[u8]) -> Option<()> {
        self.u8(u8::try_from(bytes.len()).ok()?)?;
        self.bytes(bytes)
    }

    /// `value` in its shortest encoding. `None` above [`VARINT_MAX`] or with no room.
    pub(crate) fn varint(&mut self, value: u64) -> Option<()> {
        self.varint_in(value, varint_len(value)?)
    }

    /// `value` in an encoding of `len` bytes: 1, 2, 4, or 8, and long enough for it.
    pub(crate) fn varint_in(&mut self, value: u64, len: usize) -> Option<()> {
        crate::varint::write(&mut self.out[self.at..], value, len)?;
        self.at += len;
        Some(())
    }
}
