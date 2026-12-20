//! HTTP content coding (RFC 9110, section 8.4.1): the decode and the encode of gzip and `deflate`
//! bodies, from rscodec, under the bounds of the caller.
//!
//! The caller selects the coding and drives each call: no body decodes or encodes by itself. [`Coding::of`]
//! reads the coding of a message, and [`Coding::select`] the coding of a response from the
//! `Accept-Encoding` of its request. A [`Decoder`] writes at most [`Limits::decoded_bytes_max`]
//! bytes, and at most [`Limits::ratio_max`] times the coded bytes, so a decompression bomb stops at
//! its bound, with no uncharged work. Decoded bytes are provisional: the body is complete only after
//! [`Decoder::finish`] passes, at the complete end of the body.
//!
//! HTTP `deflate` is the zlib format (RFC 1950), never raw DEFLATE. A zlib header with a preset
//! dictionary refuses, and so does each byte after the last gzip member or the zlib trailer, also a
//! zero byte. A gzip body can hold several members, up to [`Limits::members_max`].
//!
//! An [`Encoder`] writes one gzip member with a 10-byte header, one zlib stream with no preset
//! dictionary, or, with the `brotli` feature, one Brotli stream. Equal input, [`Profile`], and
//! flush points give equal bytes.

use core::fmt;
use core::num::NonZeroU32;

#[cfg(feature = "brotli")]
use rscodec::brotli;
#[cfg(feature = "brotli")]
pub use rscodec::brotli::Quality;
pub use rscodec::deflate::{Flush, Level};
pub use rscodec::stream::{Progress, Status};
use rscodec::{gzip, zlib};
use rstypes::capacity::{Budget, Permit};

use crate::message::ResponseHead;
use crate::value::Field;

/// A content coding that this crate knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    /// gzip (RFC 1952), also named `x-gzip`.
    Gzip,
    /// HTTP `deflate`: the zlib format (RFC 1950).
    Deflate,
    /// Brotli (RFC 7932), named `br`. With the `brotli` feature, an [`Encoder`] writes it. No
    /// [`Decoder`] reads it.
    Brotli,
}

/// Why a coded body refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The decoded bytes would pass [`Limits::decoded_bytes_max`], or [`Limits::ratio_max`] times
    /// the coded bytes: a decompression bomb.
    Expansion,
    /// A CRC-32, an Adler-32, or a length in a trailer does not match the decoded bytes.
    Integrity,
    /// The coded bytes break their format: a header, the DEFLATE stream, a preset dictionary, or
    /// bytes after the end of the stream.
    Malformed,
    /// A gzip member starts after [`Limits::members_max`].
    Members,
    /// The window of a Brotli encoder is outside 10 to 24 bits.
    Window,
    /// The body ended before the end of its coded stream.
    Truncated,
    /// The message has a coding that this crate does not decode, or more than one coding.
    Unsupported,
    /// The response is a range (206): its bytes are a part of the coded stream, which no decoder
    /// reads.
    Range,
    /// The budget refused the state of the codec.
    Budget,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Expansion => "the decoded body passed its bound",
            Self::Integrity => "a checksum or a length of the coded body does not match",
            Self::Malformed => "the coded body breaks its format",
            Self::Members => "the gzip body has more members than its limit",
            Self::Window => "the Brotli window is outside 10 to 24 bits",
            Self::Truncated => "the body ended before the end of its coded stream",
            Self::Unsupported => "the body has a content coding that this crate does not decode",
            Self::Range => "a range response does not decode",
            Self::Budget => "the budget refused the state of the codec",
        })
    }
}

impl core::error::Error for Error {}

impl Coding {
    /// The token of the coding, for a `Content-Encoding` field.
    pub const fn token(self) -> &'static [u8] {
        match self {
            Self::Gzip => b"gzip",
            Self::Deflate => b"deflate",
            Self::Brotli => b"br",
        }
    }

    /// The coding of a token, in any case.
    fn named(token: &[u8]) -> Option<Self> {
        [
            (b"gzip".as_slice(), Self::Gzip),
            (b"x-gzip", Self::Gzip),
            (b"deflate", Self::Deflate),
            (b"br", Self::Brotli),
        ]
        .into_iter()
        .find_map(|(name, coding)| token.eq_ignore_ascii_case(name).then_some(coding))
    }

    /// The coding of a message from its `Content-Encoding` fields: `None` with no coding, or with
    /// only `identity`.
    ///
    /// Refuses with [`Error::Unsupported`] for another coding and for more than one coding: then
    /// keep the bytes as they are.
    pub fn of<'a>(fields: impl IntoIterator<Item = Field<'a>>) -> Result<Option<Self>, Error> {
        let mut found = None;
        for token in tokens(fields, b"content-encoding") {
            if token.eq_ignore_ascii_case(b"identity") {
                continue;
            }
            let coding = Self::named(token).ok_or(Error::Unsupported)?;
            if found.replace(coding).is_some() {
                return Err(Error::Unsupported);
            }
        }
        Ok(found)
    }

    /// The coding of the body of a response, as [`of`](Self::of) gives it. Refuses with
    /// [`Error::Range`] for a coded range (206), which is never decoded.
    pub fn of_response(head: &ResponseHead) -> Result<Option<Self>, Error> {
        let coding = Self::of(head.fields())?;
        if coding.is_some() && head.status().code() == 206 {
            return Err(Error::Range);
        }
        Ok(coding)
    }

    /// The coding of `offered` that the `Accept-Encoding` fields of a request allow with the
    /// highest weight, the first one of `offered` on a tie (RFC 9110, section 12.5.3). Gives
    /// `None` when the request has no such field, or allows none of them: then send no coding.
    pub fn select<'a>(fields: impl IntoIterator<Item = Field<'a>>, offered: &[Self]) -> Option<Self> {
        let mut weights = [None; 3];
        let mut any = None;
        for item in tokens(fields, b"accept-encoding") {
            let mut parts = item.split(|&byte| byte == b';');
            let name = parts.next().unwrap_or_default().trim_ascii();
            let weight = parts.find_map(qvalue).unwrap_or(1000);
            match Self::named(name) {
                Some(coding) => weights[coding as usize] = Some(weight),
                None if name == b"*" => any = Some(weight),
                None => {}
            }
        }
        offered
            .iter()
            .filter_map(|&coding| Some((coding, weights[coding as usize].or(any)?)))
            .filter(|&(_, weight)| weight > 0)
            .fold(None, |best: Option<(Self, u16)>, (coding, weight)| {
                Some(best.filter(|&(_, top)| top >= weight).unwrap_or((coding, weight)))
            })
            .map(|(coding, _)| coding)
    }
}

/// The items of the fields `name` of `fields`, split at commas, trimmed, with no empty one.
fn tokens<'a>(fields: impl IntoIterator<Item = Field<'a>>, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    fields
        .into_iter()
        .filter(move |field| field.name().eq_ignore_ascii_case(name))
        .flat_map(|field| field.value().split(|&byte| byte == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|item| !item.is_empty())
}

/// The weight of a parameter `q=` in thousandths (RFC 9110, section 12.4.2), or `None` for
/// another parameter. A weight that breaks its syntax is 0.
fn qvalue(parameter: &[u8]) -> Option<u16> {
    let (name, value) = parameter.trim_ascii().split_once(|&byte| byte == b'=')?;
    if !name.eq_ignore_ascii_case(b"q") {
        return None;
    }
    let (whole, fraction) = value.split_once(|&byte| byte == b'.').unwrap_or((value, b""));
    if !(matches!(whole, b"0" | b"1") && fraction.len() <= 3 && fraction.iter().all(u8::is_ascii_digit)) {
        return Some(0);
    }
    let thousandths = fraction
        .iter()
        .chain(b"000")
        .take(3)
        .fold(0, |n, digit| n * 10 + u16::from(digit - b'0'));
    let weight = u16::from(whole == b"1") * 1000 + thousandths;
    Some(if weight <= 1000 { weight } else { 0 })
}

/// The bounds of one decoded body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most decoded bytes of the body.
    pub decoded_bytes_max: u64,
    /// The most decoded bytes for each coded byte. A body above it refuses as a bomb before it
    /// reaches `decoded_bytes_max`. DEFLATE expands one byte to at most 1,032 bytes.
    pub ratio_max: u32,
    /// The most members of a gzip body.
    pub members_max: NonZeroU32,
}

impl Limits {
    /// 64 MiB of decoded bytes, at most 100 for each coded byte, and 16 gzip members.
    pub const DEFAULT: Self = Self {
        decoded_bytes_max: 64 << 20,
        ratio_max: 100,
        members_max: NonZeroU32::new(16).expect("16 is not zero"),
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The decoder state of a coding.
enum Decode {
    Gzip(gzip::Decoder),
    Deflate(zlib::Decoder),
}

/// The decoder of one coded body, about 44 KiB, which the budget of the caller pays for.
pub struct Decoder {
    codec: Box<Decode>,
    limits: Limits,
    coded: u64,
    decoded: u64,
    /// The status of the last call, and its refusal, which each later call gives again.
    status: Status,
    failed: Option<Error>,
    _charge: Permit,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("coded", &self.coded)
            .field("decoded", &self.decoded)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// A decoder of a body of `coding`, under `limits`, charged to `budget`.
    ///
    /// Refuses with [`Error::Budget`] when the budget or the allocator refuses its state, and with
    /// [`Error::Unsupported`] for [`Coding::Brotli`]: keep such a body as it is.
    pub fn new(coding: Coding, limits: Limits, budget: &Budget) -> Result<Self, Error> {
        let charge = charge::<Decode>(budget)?;
        let codec = match coding {
            Coding::Gzip => Decode::Gzip(gzip::Decoder::new(limits.members_max)),
            Coding::Deflate => Decode::Deflate(zlib::Decoder::new()),
            Coding::Brotli => return Err(Error::Unsupported),
        };
        Ok(Self {
            codec: Box::try_new(codec).map_err(|_| Error::Budget)?,
            limits,
            coded: 0,
            decoded: 0,
            status: Status::Input,
            failed: None,
            _charge: charge,
        })
    }

    /// Decodes the coded bytes `input` into `output`, as many as the bounds allow, and gives what
    /// the call read and wrote. [`Status::Output`] asks for more output, [`Status::Input`] for the
    /// next coded bytes, and [`Status::Done`] tells that the bytes so far end a checked stream. A
    /// gzip body can go on with another member.
    ///
    /// Refuses with [`Error::Expansion`] when the stream needs to write past a bound of
    /// [`Limits`]: its bytes past the bound are never written. Refuses with
    /// [`Error::Integrity`], [`Error::Malformed`], and [`Error::Members`] for a stream that breaks
    /// its format. Each call after a refusal gives it again.
    pub fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<Progress, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let coded = self.coded.saturating_add(input.len() as u64);
        let bound = coded
            .saturating_mul(u64::from(self.limits.ratio_max))
            .min(self.limits.decoded_bytes_max);
        let room = output
            .len()
            .min(usize::try_from(bound.saturating_sub(self.decoded)).unwrap_or(usize::MAX));
        let decoded = match &mut *self.codec {
            Decode::Gzip(codec) => codec
                .decode(input, &mut output[..room])
                .map_err(|error| match error.kind() {
                    gzip::ErrorKind::Checksum | gzip::ErrorKind::Length => Error::Integrity,
                    gzip::ErrorKind::Members => Error::Members,
                    _ => Error::Malformed,
                }),
            Decode::Deflate(codec) => codec
                .decode(input, &mut output[..room])
                .map_err(|error| match error.kind() {
                    zlib::ErrorKind::Checksum => Error::Integrity,
                    _ => Error::Malformed,
                }),
        };
        let progress = decoded.and_then(|progress| {
            // The stream needs more room than the bounds leave.
            (progress.status != Status::Output || room == output.len())
                .then_some(progress)
                .ok_or(Error::Expansion)
        });
        let progress = progress.inspect_err(|&error| self.failed = Some(error))?;
        self.coded += progress.read as u64;
        self.decoded += progress.written as u64;
        self.status = progress.status;
        Ok(progress)
    }

    /// Checks the end of the stream at the complete end of its body: only then are the decoded
    /// bytes a complete value.
    ///
    /// Refuses with [`Error::Truncated`] when the coded bytes so far do not end a checked stream,
    /// and with the refusal of a call before.
    pub fn finish(&self) -> Result<(), Error> {
        match self.failed {
            Some(error) => Err(error),
            None if self.status == Status::Done => Ok(()),
            None => Err(Error::Truncated),
        }
    }
}

/// The coding and the effort of an [`Encoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Profile {
    /// gzip at a level of DEFLATE.
    Gzip(Level),
    /// HTTP `deflate`, the zlib format, at a level of DEFLATE.
    Deflate(Level),
    /// Brotli (RFC 7932) at `quality`, with a window of `1 << window_bits` bytes, from 10 to 24
    /// bits. A larger window holds more memory and finds matches farther back.
    #[cfg(feature = "brotli")]
    Brotli {
        /// The quality: [`Quality::Q4`] writes the stream of [`Quality::Q5`].
        quality: Quality,
        /// The window bits of the stream.
        window_bits: u32,
    },
}

/// A Brotli encoder with the two buffers that rscodec takes from its caller.
#[cfg(feature = "brotli")]
type BrotliEncoder = brotli::Encoder<Box<[u32]>, Box<[u8]>>;

/// The encoder state of a coding, and its level. Each encoder has its own box, so it never moves
/// through the stack of a thread.
enum Encode {
    Gzip(Box<gzip::Encoder>, Level),
    Deflate(Box<zlib::Encoder>, Level),
    #[cfg(feature = "brotli")]
    Brotli(Box<BrotliEncoder>),
}

/// The encoder of one coded body at a time, which the budget of the caller pays for. Keep one
/// encoder for each worker, and [`reset`](Self::reset) it for each body.
///
/// A gzip or `deflate` encoder holds about 650 KiB. A gzip body is one member with a 10-byte
/// header: no optional field, a time of 0, and the system 255 (RFC 1952). A `deflate` body is one
/// zlib stream (RFC 1950) with no preset dictionary. A Brotli encoder holds about 10.6 MiB at
/// quality 5 with a window of 20 bits or less, and 13.6 MiB with 22 bits. The system maps a page of
/// it only at its first write.
///
/// ```
/// use core::num::NonZeroU64;
///
/// use rsnetwork::capacity::Budget;
/// use rsnetwork::coding::{Coding, Encoder, Flush, Level, Profile, Status};
/// use rsnetwork::value::Field;
///
/// /// Encodes the whole `body` with `encoder`, and gives the coded bytes.
/// fn encoded(encoder: &mut Encoder, mut body: &[u8]) -> Vec<u8> {
///     let (mut coded, mut output) = (Vec::new(), vec![0; 16 * 1024]);
///     loop {
///         let progress = encoder.encode(body, &mut output, Flush::Finish);
///         coded.extend_from_slice(&output[..progress.written]);
///         body = &body[progress.read..];
///         if progress.status == Status::Done {
///             return coded;
///         }
///     }
/// }
///
/// # fn main() -> Result<(), Box<dyn core::error::Error>> {
/// let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
/// // One encoder for each worker: a reset starts it again for each body.
/// let mut encoder = Encoder::new(Profile::Gzip(Level::L1), &budget)?;
/// let coded = encoded(&mut encoder, b"hello, hello, hello");
/// encoder.reset();
/// // The response names its coding, and tells caches that the coding follows `Accept-Encoding`.
/// let fields = [
///     Field::new(b"content-encoding", Coding::Gzip.token())?,
///     Field::new(b"vary", b"accept-encoding")?,
/// ];
/// # assert_eq!(coded[..2], [0x1f, 0x8b]);
/// # assert_eq!(fields.len(), 2);
/// # Ok(())
/// # }
/// ```
pub struct Encoder {
    codec: Encode,
    _charge: Permit,
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder").finish_non_exhaustive()
    }
}

impl Encoder {
    /// An encoder of `profile`, charged to `budget`. It makes its state in its box, so a thread of
    /// 2 MiB can make it, also in a debug build.
    ///
    /// Refuses with [`Error::Budget`] when the budget or the allocator refuses its state, and with
    /// [`Error::Window`] for a Brotli window outside 10 to 24 bits.
    pub fn new(profile: Profile, budget: &Budget) -> Result<Self, Error> {
        let (codec, charge) = match profile {
            Profile::Gzip(level) => {
                let charge = charge::<gzip::Encoder>(budget)?;
                let storage = Box::try_new_uninit().map_err(|_| Error::Budget)?;
                (Encode::Gzip(gzip::Encoder::in_box(storage, level), level), charge)
            }
            Profile::Deflate(level) => {
                let charge = charge::<zlib::Encoder>(budget)?;
                let storage = Box::try_new_uninit().map_err(|_| Error::Budget)?;
                (Encode::Deflate(zlib::Encoder::in_box(storage, level), level), charge)
            }
            #[cfg(feature = "brotli")]
            Profile::Brotli { quality, window_bits } => {
                // RFC 7932, section 9.1: the window bits of a stream are 10 to 24.
                if !(10..=24).contains(&window_bits) {
                    return Err(Error::Window);
                }
                let (words, bytes) = (
                    BrotliEncoder::words(quality),
                    BrotliEncoder::bytes(quality, window_bits),
                );
                // The two buffers and the box of the encoder: three allocations.
                let size = words
                    .saturating_mul(4)
                    .saturating_add(bytes)
                    .saturating_add(size_of::<BrotliEncoder>()) as u64;
                let charge = budget
                    .reserve(size.saturating_add(3 * Budget::ALLOCATION_BYTES))
                    .map_err(|_| Error::Budget)?;
                let (words, bytes) = (zeroed::slice(words), zeroed::slice(bytes));
                let codec = BrotliEncoder::new(
                    quality,
                    window_bits,
                    words.ok_or(Error::Budget)?,
                    bytes.ok_or(Error::Budget)?,
                )
                .map_err(|_| Error::Window)?;
                (Encode::Brotli(Box::try_new(codec).map_err(|_| Error::Budget)?), charge)
            }
        };
        Ok(Self { codec, _charge: charge })
    }

    /// Encodes `input` into `output`, and gives what the call read and wrote. `flush` tells what
    /// the input ends with: [`Flush::None`] when more input follows, [`Flush::Sync`] when the peer
    /// must decode each byte so far, as in a stream of events, and [`Flush::Finish`] at the end of
    /// the body.
    ///
    /// [`Status::Output`] asks for more output: call again with the unread input and the same
    /// flush. [`Status::Done`] tells that the output so far holds the whole coded body.
    pub fn encode(&mut self, input: &[u8], output: &mut [u8], flush: Flush) -> Progress {
        match &mut self.codec {
            Encode::Gzip(codec, _) => codec.encode(input, output, flush),
            Encode::Deflate(codec, _) => codec.encode(input, output, flush),
            #[cfg(feature = "brotli")]
            Encode::Brotli(codec) => {
                let flush = match flush {
                    Flush::None => brotli::Flush::None,
                    Flush::Sync => brotli::Flush::Sync,
                    Flush::Finish => brotli::Flush::Finish,
                };
                codec.encode(input, output, flush)
            }
        }
    }

    /// Goes to the start of a new body with the same profile. A body in progress is lost.
    pub fn reset(&mut self) {
        match &mut self.codec {
            Encode::Gzip(codec, level) => codec.reset(*level),
            Encode::Deflate(codec, level) => codec.reset(*level),
            #[cfg(feature = "brotli")]
            Encode::Brotli(codec) => codec.reset(),
        }
    }
}

/// The zeroed buffers of a Brotli encoder, which the system maps a page at a time, at its first
/// write, as rscodec asks. A buffer of zeros that Rust writes would map each page at once.
#[cfg(feature = "brotli")]
#[expect(
    unsafe_code,
    reason = "zero bytes are a value of u8 and of u32, so a zeroed slice of them is initialized"
)]
mod zeroed {
    /// An integer whose zero bytes are a value.
    pub(super) trait Integer: Copy {}
    impl Integer for u8 {}
    impl Integer for u32 {}

    /// A zeroed slice of `len` integers, or `None` when the allocator refuses it.
    pub(super) fn slice<T: Integer>(len: usize) -> Option<Box<[T]>> {
        let slice = Box::<[T]>::try_new_zeroed_slice(len).ok()?;
        // SAFETY: each byte of the slice is zero, and zero bytes are a value of each `Integer`.
        Some(unsafe { slice.assume_init() })
    }
}

/// The charge of a box of `T`.
fn charge<T>(budget: &Budget) -> Result<Permit, Error> {
    budget
        .reserve(size_of::<T>() as u64 + Budget::ALLOCATION_BYTES)
        .map_err(|_| Error::Budget)
}
