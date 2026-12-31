//! HPACK (RFC 7541): the header compression of HTTP/2.
//!
//! An HTTP/2 connection has one [`Encoder`] for the blocks that it sends and one [`Decoder`] for
//! the blocks that it receives. Each is the one owner of its dynamic table, and no other
//! connection shares it. Thus a compression context never crosses a connection, and a pool that
//! keys connections by principal and privacy partition keeps contexts in their partitions.
//!
//! Each charges the memory of its largest dynamic table to the caller's budget when it is made,
//! and the table allocates only as it fills, from that charge: it grows in quarter steps, at most
//! to its maximum size. So no charge can fail after the bytes of a peer changed a table, and an
//! idle connection holds only the entries that it uses. The decoder gives each line of a block to
//! the [`Sink`] of its caller, and keeps no decoded line: a name or a value is a view of a table or
//! of the block, or a Huffman string that decodes into the room of the sink. So the sink writes
//! each byte one time, into its own place. Only a valid insertion grows a table, so the line that
//! breaks a block allocates nothing. The decoder checks the work of each block before each write.
//!
//! A field line that is sensitive goes as a literal that is never indexed (RFC 7541, section
//! 6.2.3): it never goes into a dynamic table, so a peer on the same connection cannot find it by
//! the size of a block. The caller marks a line with [`FieldLine::never_indexed`], and the
//! encoder also selects each line that the sensitive-field rule names: `authorization`,
//! `proxy-authorization`, and a `cookie` or `set-cookie` value of fewer than 20 bytes. The
//! decoder keeps the mark of each line that it receives, so a forwarder sends the line in the
//! same form.
//!
//! ```
//! use core::num::NonZeroU64;
//!
//! use rsnetwork::buffer::{Backing, Buffer as _, WriteLoan};
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::hpack::{Class, Decoder, Encoder, FieldLine, Flow, Limits, Sink, Text};
//!
//! /// The lines of a block, each name and value copied into one `Vec`.
//! #[derive(Default)]
//! struct Collect {
//!     bytes: Vec<u8>,
//!     room: Vec<u8>,
//!     name: Vec<u8>,
//!     lines: Vec<(Vec<u8>, Vec<u8>, bool)>,
//! }
//!
//! impl Collect {
//!     fn take(&mut self, text: Text<'_>) -> Vec<u8> {
//!         match text {
//!             Text::Bytes(bytes) => bytes.to_vec(),
//!             Text::Room(len) => self.room[..len].to_vec(),
//!         }
//!     }
//! }
//!
//! impl Sink for Collect {
//!     fn room(&mut self, len: usize) -> Option<&mut [u8]> {
//!         self.room.resize(len, 0);
//!         Some(&mut self.room)
//!     }
//!
//!     fn name(&mut self, _class: Class, name: Text<'_>) -> Flow {
//!         self.name = self.take(name);
//!         Flow::Next
//!     }
//!
//!     fn value(&mut self, _class: Class, value: Text<'_>, never_indexed: bool) -> Flow {
//!         let value = self.take(value);
//!         self.lines.push((core::mem::take(&mut self.name), value, never_indexed));
//!         Flow::Next
//!     }
//! }
//!
//! let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
//! let mut encoder = Encoder::new(4096, &budget)?;
//! let limits = Limits { table_bytes: 4096, list_bytes: 16 * 1024, work: 64 * 1024 };
//! let mut decoder = Decoder::new(limits, &budget)?;
//!
//! let request = [
//!     FieldLine::new(b":method", b"GET"),
//!     FieldLine::new(b":path", b"/notes"),
//!     FieldLine::new(b"authorization", b"Bearer mF_9.B5f-4.1JqM"),
//! ];
//! let mut out = WriteLoan::new(Backing::from(Vec::with_capacity(256)));
//! encoder.encode(request.iter().copied(), &mut out)?;
//!
//! let mut lines = Collect::default();
//! decoder.decode(out.filled(), &mut lines)?;
//! assert_eq!(lines.lines[1], (b":path".to_vec(), b"/notes".to_vec(), false));
//! // The rule sent the credential as never indexed, and the decoder keeps the mark.
//! assert_eq!(lines.lines[2], (b"authorization".to_vec(), b"Bearer mF_9.B5f-4.1JqM".to_vec(), true));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod class;
pub(crate) mod decoder;
mod encoder;
pub(crate) mod huffman;
pub(crate) mod index;
pub(crate) mod integer;
pub(crate) mod kept;
pub(crate) mod table;

use core::fmt;
use core::time::Duration;
pub(crate) use huffman::Case;

use crate::time::{Deadline, Instant};

pub use class::Class;
pub use decoder::{Decoder, Flow, Sink, Text};
pub use encoder::Encoder;
pub(crate) use encoder::Response;

/// The time with no open exchange after which a server connection and the HTTP/2 and HTTP/3 engines
/// rest: they free their tables and output regions, and the lines that [`Encoder::rest`] and
/// [`qpack::Encoder::rest`](crate::qpack::Encoder::rest) free. A connection that takes requests more
/// often keeps this memory, and an idle connection holds none of it.
pub const REST_DELAY: Duration = Duration::from_secs(1);

/// Whether the delay of `rest` passed at `now`: then the encoder rests, and the delay ends. The
/// first call starts the delay.
pub(crate) fn rest_due(rest: &mut Option<Deadline>, now: Instant) -> bool {
    waited(rest, REST_DELAY, now)
}

/// Whether `delay` passed at `now` since the first call with this `end`. Then the delay ends, and the next
/// call starts it again.
pub(crate) fn waited(end: &mut Option<Deadline>, delay: Duration, now: Instant) -> bool {
    match end.map(|end| end.is_reached(now)) {
        None => {
            *end = now.checked_add(delay).ok().map(Deadline::at);
            false
        }
        Some(Ok(false)) => false,
        Some(_) => {
            *end = None;
            true
        }
    }
}

/// One field line of a header block: a name and a value, as bytes, and its mark.
///
/// HPACK carries any bytes. The head of an HTTP/2 message checks the names and the values of a
/// block as it takes them (RFC 9113, section 8.2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FieldLine<'a> {
    /// The name.
    pub name: &'a [u8],
    /// The value.
    pub value: &'a [u8],
    /// The line is sent as a literal that is never indexed (RFC 7541, section 6.2.3). The
    /// decoder sets it for each line that the peer sent so. The encoder sends each line with
    /// the mark so, and also each line that the sensitive-field rule selects.
    pub never_indexed: bool,
}

impl<'a> FieldLine<'a> {
    /// The field line `name: value` with no mark.
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            never_indexed: false,
        }
    }
}

impl fmt::Debug for FieldLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldLine")
            .field("name", &self.name.len())
            .field("value", &self.value.len())
            .field("never_indexed", &self.never_indexed)
            .finish()
    }
}

/// Whether the encoder sends a line as never indexed when the caller did not mark it.
///
/// A credential is always sensitive. A short cookie has little entropy, so a peer that can add
/// lines to the same connection can find it by the size of a block (RFC 7541, section 7.1.3).
/// A long cookie is indexed. An HTTP/2 sender splits a `cookie` into its crumbs (RFC 9113,
/// section 8.2.3), and the rule applies to each crumb. The QPACK encoder uses the same rule.
///
/// `name` is in lowercase.
pub(crate) fn sensitive(name: &[u8], value: &[u8]) -> bool {
    match name {
        b"authorization" | b"proxy-authorization" => true,
        b"cookie" | b"set-cookie" => value.len() < 20,
        _ => false,
    }
}

/// Writes `bytes` as a string literal (RFC 7541, section 5.2, and RFC 9204, section 4.1.2) at the
/// start of `out`: its length with a prefix of `prefix` bits after the `flags` bits, and its
/// bytes, as a Huffman string with the H bit `1 << prefix` when that is shorter. Gives the number
/// of its bytes, or `None` when it does not fit in `out`. The bytes of `out` after the literal can
/// change.
pub(crate) fn string(bytes: &[u8], case: Case, prefix: u32, flags: u8, out: &mut [u8]) -> Option<usize> {
    let huffman = |out: &mut [u8], limit| huffman::encode(bytes, case, out, limit);
    let encoded_len = || match case {
        Case::Same => huffman::encoded_len(bytes.iter().copied()),
        Case::Lower => huffman::encoded_len(bytes.iter().map(u8::to_ascii_lowercase)),
    };
    let head = integer::len(bytes.len() as u64, prefix);
    let raw = head + bytes.len();
    if raw > out.len() {
        // Only a shorter Huffman string can fit.
        let len = encoded_len();
        let short = integer::len(len as u64, prefix);
        if len >= bytes.len() || short + len > out.len() {
            return None;
        }
        huffman(&mut out[short..], len)?;
        integer::write(len as u64, prefix, flags | 1 << prefix, out);
        return Some(short + len);
    }
    // The Huffman string goes after the head of the raw literal, and moves when its own head is
    // shorter.
    if let Some(len) = bytes
        .len()
        .checked_sub(1)
        .and_then(|limit| huffman(&mut out[head..], limit))
    {
        let short = integer::len(len as u64, prefix);
        if short < head {
            out.copy_within(head..head + len, short);
        }
        integer::write(len as u64, prefix, flags | 1 << prefix, out);
        return Some(short + len);
    }
    integer::write(bytes.len() as u64, prefix, flags, out);
    out[head..raw].copy_from_slice(bytes);
    if let Case::Lower = case {
        out[head..raw].make_ascii_lowercase();
    }
    Some(raw)
}

/// The limits of a [`Decoder`], which the caller sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The largest dynamic table: the `SETTINGS_HEADER_TABLE_SIZE` that the endpoint sends. A
    /// size update above it is malformed.
    pub table_bytes: usize,
    /// The largest decoded list of one block, in the size of RFC 7541, section 4.1: the bytes of
    /// each name and value, and 32 for each line. It is the `SETTINGS_MAX_HEADER_LIST_SIZE` that
    /// the endpoint sends.
    pub list_bytes: usize,
    /// The most work of one block: its bytes, and each byte that the decoder gives to its sink
    /// and writes into the dynamic table.
    pub work: usize,
}

/// A refused header block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The decoded lines are larger than `list_bytes`. The block changed the dynamic table as the
    /// encoder expects, so the connection can continue: refuse the stream.
    TooLarge,
    /// The block breaks RFC 7541. End the connection with `COMPRESSION_ERROR`.
    Malformed,
    /// The block needs more work than `work`. The dynamic table cannot stay in step with the
    /// encoder, so end the connection.
    Overload,
    /// The allocator did not give the memory that the charge of the decoder reserved for its
    /// table. The dynamic table cannot stay in step with the encoder, so end the connection.
    Memory,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the decoded field lines are larger than the list limit",
            Self::Malformed => "the header block breaks RFC 7541",
            Self::Overload => "the header block needs more work than the work limit",
            Self::Memory => "the memory of the dynamic table is not available",
        })
    }
}

impl core::error::Error for DecodeError {}

/// A refused encode. It wrote and changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// The output region has fewer free bytes than the longest block of the lines. Encode into
    /// a region with at least `needed` free bytes.
    Full {
        /// The bytes of the longest block.
        needed: usize,
        /// The free bytes of the output region.
        available: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Full { needed, available } = self;
        write!(
            f,
            "the block can need {needed} bytes, but the output region has only {available} free bytes"
        )
    }
}

impl core::error::Error for EncodeError {}
