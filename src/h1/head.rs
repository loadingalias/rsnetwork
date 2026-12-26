//! The parts that request and response heads share: the limits, the version, the end of a head,
//! the field lines and their facts, and the refusals.

use core::fmt;

use rstypes::buffer::{Buffer as _, Lease};

use crate::drive::{Error, Kind};
use crate::message::Version;
use crate::value::{Field, Status, byte_position, decimal, equal_lengths, field_control, field_text_len, is_tchar};

/// The limits of one head, which the caller sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The largest head, in bytes, from the first byte of the start line to the end of the empty
    /// line that ends the head. For the server, the empty lines before a request line count too.
    pub head_bytes: usize,
    /// The largest number of field lines in the head.
    pub fields: usize,
    /// The longest field name, in bytes.
    pub name_bytes: usize,
    /// The longest field value, in bytes, with no whitespace at its start or end.
    pub value_bytes: usize,
}

/// The limits of the body of one message and of a connection's drain, which the caller sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyLimits {
    /// The largest body, in bytes: its Content-Length, or the sum of its chunk sizes.
    pub body_bytes: u64,
    /// The most unread body bytes that an engine reads and discards to reuse the connection.
    /// Above it, the engine closes the connection.
    pub drain_bytes: u64,
    /// The longest chunk extensions of one chunk line, in bytes.
    pub extension_bytes: usize,
    /// The largest trailer section, in bytes, from its first field line to the end of its empty
    /// line.
    pub trailer_bytes: usize,
    /// The largest number of trailer field lines.
    pub trailer_fields: usize,
}

impl BodyLimits {
    /// No size limit, because a body streams and its consumer bounds the bytes that wait. A drain
    /// of 256 KiB, as the server of Go `net/http` reads. Chunk extensions and trailer sections of
    /// 16 KiB, as hyper 1.13 bounds them, and 100 trailer fields. Provisional until a measurement qualifies it.
    pub const DEFAULT: Self = Self {
        body_bytes: u64::MAX,
        drain_bytes: 256 * 1024,
        extension_bytes: 16 * 1024,
        trailer_bytes: 16 * 1024,
        trailer_fields: 100,
    };
}

/// Reads `HTTP/1.0` or `HTTP/1.1`. Another version in the same syntax refuses as
/// [`ParseError::Version`], and other bytes as [`ParseError::Malformed`].
pub(super) fn parse_version(bytes: &[u8]) -> Result<Version, ParseError> {
    match bytes {
        b"HTTP/1.1" => Ok(Version::Http11),
        b"HTTP/1.0" => Ok(Version::Http10),
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor] if major.is_ascii_digit() && minor.is_ascii_digit() => {
            Err(ParseError::Version)
        }
        _ => Err(ParseError::Malformed),
    }
}

/// Finds the end of a head in the bytes that arrive. It records how far it searched, so it
/// searches each byte one time, also when the bytes arrive one at a time.
#[derive(Clone, Debug)]
pub(super) struct Search {
    /// The number of bytes that earlier calls searched with no end of the head in them.
    searched: usize,
}

impl Search {
    pub(super) const fn new() -> Self {
        Self { searched: 0 }
    }

    /// Parses a complete head directly. On a partial head, resume the line-end search on each arrival.
    pub(super) fn parse<'a, T>(
        &mut self,
        input: &'a [u8],
        limit: usize,
        check: impl FnOnce(&'a [u8]) -> Result<T, ParseError>,
    ) -> Result<Option<T>, ParseError> {
        let first = self.searched == 0;
        let window = if first {
            input.get(..limit).unwrap_or(input)
        } else {
            let Some(head) = self.head(input, limit)? else {
                return Ok(None);
            };
            head
        };
        match check(window) {
            // Report grammar errors only after a full head. Line-end and size errors take precedence.
            Err(error) if first => self.head(input, limit)?.map(|_| Err(error)).transpose(),
            result => result.map(Some),
        }
    }

    /// Gives the complete head at the start of `input`, or `None` while it is not complete.
    ///
    /// Refuses a head that is longer than `limit` as soon as that many bytes have no end of the
    /// head in them. A line end that is not CR LF refuses as soon as it arrives. A complete head
    /// resets the search for the next head.
    pub(super) fn head<'a>(&mut self, input: &'a [u8], limit: usize) -> Result<Option<&'a [u8]>, ParseError> {
        let window = input.get(..limit).unwrap_or(input);
        let (prefix, next) = window.split_at(self.searched.min(window.len()));
        let Some(used) = find_end(prefix, next)? else {
            if input.len() >= limit {
                return Err(ParseError::HeadTooLarge);
            }
            self.searched = window.len();
            return Ok(None);
        };
        self.searched = 0;
        Ok(Some(&window[..prefix.len() + used]))
    }
}

/// Finds the first empty line after the start line. Returns the bytes used from `next`.
/// Only the last three bytes of the checked prefix can affect a split CR LF CR LF.
pub(super) fn find_end(prefix: &[u8], next: &[u8]) -> Result<Option<usize>, ParseError> {
    let mut cr = prefix.ends_with(b"\r");
    let mut after_line = prefix.trim_suffix(b"\r").ends_with(b"\r\n");
    let mut rest = next;
    while !rest.is_empty() {
        if !cr {
            let at = byte_position(rest, |b| (b == b'\r') | (b == b'\n'));
            let Some((&byte, tail)) = rest[at..].split_first() else {
                break;
            };
            if byte != b'\r' {
                return Err(ParseError::Malformed);
            }
            after_line &= at == 0;
            rest = tail;
        }
        let Some((&byte, tail)) = rest.split_first() else { break };
        if byte != b'\n' {
            return Err(ParseError::Malformed);
        }
        if after_line {
            return Ok(Some(next.len() - tail.len()));
        }
        rest = tail;
        cr = false;
        after_line = true;
    }
    Ok(None)
}

/// Splits off a line at CR LF. Its caller checks the grammar of the line.
pub(super) fn raw_line(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (line, rest) = bytes.split_once(|&byte| byte == b'\n')?;
    Some((line.strip_suffix(b"\r")?, rest))
}

/// The transfer codings of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Coding {
    /// Exactly one coding, `chunked`.
    Chunked,
    /// Codings that end with `chunked`, with more codings before it.
    ChunkedLast,
    /// Codings that do not end with `chunked`.
    Other,
}

/// The facts that the field lines of a head give.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Facts<'a> {
    /// The number of field lines, including repeated names.
    pub(super) field_count: usize,
    /// The value of Content-Length.
    pub(super) length: Option<u64>,
    /// The head has this value more than one time, in a list or in more field lines.
    pub(super) length_repeats: bool,
    pub(super) coding: Option<Coding>,
    /// The value of the one Host field.
    pub(super) host: Option<&'a [u8]>,
    /// The Connection field has the `close` option.
    pub(super) close: bool,
    /// The Connection field has the `keep-alive` option.
    pub(super) keep_alive: bool,
    /// The Connection field has the `upgrade` option, and the head has an Upgrade field.
    pub(super) upgrade: bool,
    /// The Expect field is `100-continue`.
    pub(super) expect_continue: bool,
}

/// Checks the fields through the empty line. Gives their facts and the number of bytes after the head.
///
/// Refuses Content-Length values that differ, a length that is not a `u64`, and a second Host field.
pub(super) fn scan<'a>(
    mut rest: &'a [u8],
    limits: &Limits,
    mut facts: Facts<'a>,
    mut keep: impl FnMut(Field<'a>),
) -> Result<(Facts<'a>, usize), ParseError> {
    // The codings of each Transfer-Encoding field line, as one list (RFC 9110, section 5.3).
    let (mut coded, mut codings, mut last) = (false, 0_usize, None);
    let (mut upgrade_option, mut upgrade_field) = (false, false);
    while !rest.starts_with(b"\r\n") {
        facts.field_count += 1;
        if facts.field_count > limits.fields {
            return Err(ParseError::TooManyFields);
        }
        let field @ Field { name, value, .. } = field_line(&mut rest, limits)?;
        keep(field);
        if keyword(name, b"host") {
            if facts.host.replace(value).is_some() {
                return Err(ParseError::Malformed);
            }
        } else if keyword(name, b"content-length") {
            match decimal(value) {
                // Most heads have one number. The pass over a list costs up to 7% of a small head.
                length @ Some(_) if facts.length.is_none() => facts.length = length,
                _ if equal_lengths(&mut facts.length, value) => facts.length_repeats = true,
                _ => return Err(ParseError::Framing),
            }
        } else if keyword(name, b"transfer-encoding") {
            coded = true;
            for coding in list(value) {
                codings += 1;
                last = Some(coding);
            }
        } else if keyword(name, b"connection") {
            if keyword(value, b"keep-alive") {
                facts.keep_alive = true;
                continue;
            }
            for option in list(value) {
                facts.close |= keyword(option, b"close");
                facts.keep_alive |= keyword(option, b"keep-alive");
                upgrade_option |= keyword(option, b"upgrade");
            }
        } else if keyword(name, b"upgrade") {
            upgrade_field = true;
        } else if keyword(name, b"expect") {
            facts.expect_continue |= keyword(value, b"100-continue");
        }
    }
    facts.upgrade = upgrade_option && upgrade_field;
    facts.coding = coded.then(|| match last {
        Some(last) if keyword(last, b"chunked") && codings == 1 => Coding::Chunked,
        Some(last) if keyword(last, b"chunked") => Coding::ChunkedLast,
        _ => Coding::Other,
    });
    Ok((facts, rest.len() - 2))
}

/// Check a lowercase keyword a word at a time. Only letters can ignore the case bit.
#[inline(always)]
fn keyword<const N: usize>(text: &[u8], lower: &[u8; N]) -> bool {
    let Ok(bytes) = <&[u8; N]>::try_from(text) else {
        return false;
    };
    bytes.iter().zip(lower).fold(true, |matched, (&byte, &expected)| {
        let case = if expected.is_ascii_lowercase() { 0x20 } else { 0 };
        matched & (byte | case == expected)
    })
}

/// The elements of a comma-separated list, with no whitespace around them and no empty element
/// (RFC 9110, section 5.6.1).
pub(crate) fn list(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&byte| byte == b',')
        .map(trim_whitespace)
        .filter(|element| !element.is_empty())
}

/// Whether a `Connection` field of `fields` has `option`.
pub(super) fn has_option(fields: &[Field<'_>], option: &[u8]) -> bool {
    fields.iter().any(|field| {
        keyword(field.name, b"connection") && list(field.value).any(|each| each.eq_ignore_ascii_case(option))
    })
}

/// Takes one field from a block that the protocol has already checked.
#[inline(always)]
pub(crate) fn next_field<'a>(block: &mut &'a [u8]) -> Option<Field<'a>> {
    let (name, rest) = block.split_once(|&byte| byte == b':')?;
    let (value, end) = rest.split_at(byte_position(rest, |b| b == b'\r'));
    *block = end.strip_prefix(b"\r\n")?;
    Some(Field {
        name,
        value: trim_whitespace(value),
        never_indexed: false,
    })
}

/// Find the colon and the end of a common field in parallel. Both searches start
/// at the name because a token contains no field-value control byte.
#[inline(always)]
fn field_bounds(input: &[u8]) -> Option<(usize, usize)> {
    #[inline(always)]
    fn common<const N: usize>(input: &[u8]) -> Option<(usize, usize)> {
        use core::simd::{
            Simd,
            cmp::{SimdPartialEq, SimdPartialOrd},
        };
        let (prefix, tail) = input.split_first_chunk::<N>()?;
        let bytes = Simd::from_array(*prefix);
        let letters = ((bytes | Simd::splat(32)) - Simd::splat(b'a')).simd_lt(Simd::splat(26));
        let colon = (!letters & bytes.simd_ne(Simd::splat(b'-'))).first_set()?;
        if prefix[colon] != b':' {
            return None;
        }
        let end = if N == 32 {
            // A tab or high byte can precede the line end. Recheck this block with the full field grammar.
            let stop = (bytes - Simd::splat(32)).simd_ge(Simd::splat(95)).first_set();
            let control = match stop {
                Some(i) if prefix[i] != b'\r' => field_control(prefix),
                other => other,
            };
            control.unwrap_or_else(|| N + field_text_len(tail))
        } else {
            // Fewer than two blocks remain. Check both ends and keep the first control in wire order.
            let (before, last) = input.split_last_chunk::<N>()?;
            let end = before.len() + field_control(last).unwrap_or(N);
            field_control(prefix).unwrap_or(end)
        };
        Some((colon, end))
    }
    let bounds = if input.len() >= 32 {
        common::<32>(input)
    } else if input.len() >= 16 {
        common::<16>(input)
    } else {
        common::<8>(input)
    };
    if bounds.is_some() {
        return bounds;
    }
    // Short input, long names, digits and the remaining token punctuation.
    let colon = input.iter().position(|&byte| !is_tchar(byte))?;
    let value = input[colon..].strip_prefix(b":")?;
    Some((colon, colon + 1 + field_text_len(value)))
}

/// Checks and consumes one field line.
#[inline(always)]
fn field_line<'a>(rest: &mut &'a [u8], limits: &Limits) -> Result<Field<'a>, ParseError> {
    let input = *rest;
    let (colon, cr) = field_bounds(input).ok_or_else(|| malformed_field(input, limits))?;
    let next = input[cr..]
        .strip_prefix(b"\r\n")
        .ok_or_else(|| malformed_field(input, limits))?;
    let name = &input[..colon];
    let value = trim_whitespace(&input[colon + 1..cr]);
    if name.len() > limits.name_bytes || value.len() > limits.value_bytes {
        return Err(ParseError::FieldTooLarge);
    }
    if name.is_empty() {
        return Err(ParseError::Malformed);
    }
    *rest = next;
    Ok(Field {
        name,
        value,
        never_indexed: false,
    })
}

/// A complete oversized line takes precedence over a syntax error.
#[cold]
fn malformed_field(input: &[u8], limits: &Limits) -> ParseError {
    if let Some((line, _)) = raw_line(input)
        && let Some((name, value)) = line.split_once(|&byte| byte == b':')
        && (name.len() > limits.name_bytes || trim_whitespace(value).len() > limits.value_bytes)
    {
        return ParseError::FieldTooLarge;
    }
    ParseError::Malformed
}

/// Removes the spaces and HTABs at the start and at the end of `bytes`.
fn trim_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// The position of `part` in `head`, of which it is a part.
pub(super) fn offset(head: &[u8], part: &[u8]) -> usize {
    part.as_ptr().addr() - head.as_ptr().addr()
}

/// A view of exactly the bytes of `head` in `region`, or `None` if they are not in its bytes.
pub(super) fn view_of(region: &Lease, head: &[u8]) -> Option<Lease> {
    let start = head.as_ptr().addr().checked_sub(region.as_ptr().addr())?;
    region.view(start..start.checked_add(head.len())?)
}

/// A refusal of a head.
///
/// The connection cannot continue after a refusal, because the end of the message is not known.
/// A server sends the response that the variant names, and then closes the connection. A client
/// closes the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The head is longer than [`Limits::head_bytes`], or the trailer section is longer than
    /// [`BodyLimits::trailer_bytes`]. Respond with 431.
    HeadTooLarge,
    /// The field count exceeds [`Limits::fields`], the supplied field capacity, or
    /// [`BodyLimits::trailer_fields`] for trailers. Respond with 431.
    TooManyFields,
    /// A field name is longer than [`Limits::name_bytes`], or a field value is longer than
    /// [`Limits::value_bytes`]. Respond with 431.
    FieldTooLarge,
    /// The start line, a field line, or a line end does not obey RFC 9112. Or the method does not
    /// permit the form of the target, or the Host fields of the request are not valid for its
    /// version. Respond with 400.
    Malformed,
    /// The version is not HTTP/1.0 or HTTP/1.1. Respond with 505.
    Version,
    /// The body framing is not clear: `Content-Length` values that differ, a length that is not a
    /// `u64`, a `Transfer-Encoding` in an HTTP/1.0 message, or a framing field in a trailer section.
    /// In a request, also both `Content-Length` and `Transfer-Encoding`, more than one
    /// `Content-Length`, and codings that do not end with `chunked`. Respond with 400.
    Framing,
    /// The message has a transfer coding other than `chunked`, which this parser does not decode.
    /// Respond with 501.
    TransferCoding,
    /// The body is longer than [`BodyLimits::body_bytes`]. Respond with 413.
    BodyTooLarge,
    /// The chunk extensions of a chunk line are longer than [`BodyLimits::extension_bytes`].
    /// Respond with 400.
    ExtensionTooLarge,
}

impl ParseError {
    /// The status of the response that a server sends for the refusal, before it closes the
    /// connection.
    pub const fn status(self) -> Status {
        Status(match self {
            Self::HeadTooLarge | Self::TooManyFields | Self::FieldTooLarge => 431,
            Self::Malformed | Self::Framing | Self::ExtensionTooLarge => 400,
            Self::Version => 505,
            Self::TransferCoding => 501,
            Self::BodyTooLarge => 413,
        })
    }

    /// The fixed text of the refusal.
    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::HeadTooLarge => "the head is longer than its limit",
            Self::TooManyFields => "the head has more field lines than its limit",
            Self::FieldTooLarge => "a field name or a field value is longer than its limit",
            Self::Malformed => "the head does not obey the HTTP/1.1 syntax",
            Self::Version => "the version is not HTTP/1.0 or HTTP/1.1",
            Self::Framing => "the body framing is not clear",
            Self::TransferCoding => "the message uses a transfer coding other than chunked",
            Self::BodyTooLarge => "the body is longer than its limit",
            Self::ExtensionTooLarge => "the chunk extensions are longer than their limit",
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

/// A head over a limit is an overload, a version or a coding that the parser does not have is
/// unsupported, and each other refusal is malformed peer input.
impl From<ParseError> for Error {
    fn from(error: ParseError) -> Self {
        let kind = match error {
            ParseError::HeadTooLarge
            | ParseError::TooManyFields
            | ParseError::FieldTooLarge
            | ParseError::BodyTooLarge
            | ParseError::ExtensionTooLarge => Kind::Overload,
            ParseError::Version | ParseError::TransferCoding => Kind::Unsupported,
            ParseError::Malformed | ParseError::Framing => Kind::Malformed,
        };
        Self::new(kind, error.reason())
    }
}

impl core::error::Error for ParseError {}
