//! The request head parser.

use core::fmt;
use core::num::NonZeroUsize;

use rstypes::buffer::{Buffer as _, Lease};

use super::Framing;
use super::head::{Coding, Facts, Limits, ParseError, Search, offset, parse_version, scan, view_of};
use crate::message::{Fields, Marks, Version};
use crate::value::{Authority, Field, Method, Target, TargetParts, path_query_tail};

/// Parses HTTP/1.1 and HTTP/1.0 request heads in place without allocation.
///
/// Use one parser per connection. It can copy up to 256 bytes of selected fields from the
/// second accepted head for exact comparison. Each result borrows only the current input.
///
/// Give [`parse`](Self::parse) all of the received bytes of a head each time that more arrive.
/// The parser records how far it searched for the end of the head. Thus each byte is searched one
/// time, also when the bytes arrive one at a time.
#[derive(Clone, Debug)]
pub struct RequestParser {
    pub(super) limits: Limits,
    search: Search,
    prefix: Reuse,
}

impl RequestParser {
    /// Makes a parser for heads within `limits`.
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            search: Search::new(),
            prefix: Reuse::First,
        }
    }

    /// Parses the request head at the start of `input`.
    ///
    /// Gives `Ok(None)` while the head is not complete. Then receive more bytes after `input` and
    /// call again with all of them: the same bytes as before, with the new bytes after them. A
    /// complete head resets the parser for the next head, which starts at the first byte of the
    /// next input.
    ///
    /// Refuses a head that is longer than [`Limits::head_bytes`] as soon as that many bytes have
    /// no end of the head in them. A line end that is not CR LF refuses as soon as it arrives.
    pub fn parse<'a>(&mut self, input: &'a [u8]) -> Result<Option<RequestHead<'a>>, ParseError> {
        self.search.parse(input, self.limits.head_bytes, |window| {
            check(window, &self.limits, &mut self.prefix, None)
        })
    }

    /// Parses as [`parse`](Self::parse) does and records the fields in the same pass.
    ///
    /// Each call clears `fields`. Only a complete, accepted head leaves fields in it.
    /// The fields borrow `input` and keep wire order, including repeated names.
    /// The parser never grows the vector. If the head exceeds its capacity or [`Limits::fields`],
    /// the call returns [`ParseError::TooManyFields`].
    pub fn parse_with_fields<'a>(
        &mut self,
        input: &'a [u8],
        fields: &mut Vec<Field<'a>>,
    ) -> Result<Option<RequestHead<'a>>, ParseError> {
        fields.clear();
        let mut limits = self.limits;
        limits.fields = limits.fields.min(fields.capacity());
        let result = self.search.parse(input, limits.head_bytes, |window| {
            check(window, &limits, &mut self.prefix, Some(fields))
        });
        if !matches!(result, Ok(Some(_))) {
            fields.clear();
        }
        result
    }

    /// The join found the empty line. The next call starts another head.
    pub(super) fn joined(&mut self, bytes: &[u8]) -> Result<Layout, ParseError> {
        self.search = Search::new();
        check(bytes, &self.limits, &mut self.prefix, None).map(|head| head.layout)
    }
}

/// Learn once. A single request pays no cost to record fields.
#[derive(Clone, Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "the prefix stays inline so learning never allocates"
)]
enum Reuse {
    First,
    Learn,
    Skip,
    Ready(Prefix),
}

impl Reuse {
    #[inline(never)]
    fn remember(&mut self, block: &[u8], lines: &[Option<Field<'_>>; PREFIX_FIELDS]) {
        *self = Prefix::learn(block, lines).map_or(Self::Skip, Self::Ready);
    }
}

/// Complete, checked lines starting with Host. None can change framing.
#[derive(Clone)]
struct Prefix {
    len: u16,
    count: u8,
    keep_alive: bool,
    lines: [Span; PREFIX_FIELDS],
    bytes: [u8; PREFIX_BYTES],
}

const PREFIX_BYTES: usize = 256;
const PREFIX_FIELDS: usize = 6;

#[derive(Clone, Copy, Default)]
struct Span {
    start: u8,
    name_len: u8,
    value: u8,
    value_len: u8,
}

impl Prefix {
    fn learn(block: &[u8], fields: &[Option<Field<'_>>; PREFIX_FIELDS]) -> Option<Self> {
        let mut prefix = Self {
            bytes: [0; PREFIX_BYTES],
            len: 0,
            lines: [Span::default(); PREFIX_FIELDS],
            count: 0,
            keep_alive: false,
        };
        for (slot, Field { name, value, .. }) in prefix.lines.iter_mut().zip(fields.iter().flatten().copied()) {
            let end = offset(block, value) + value.len();
            if end > PREFIX_BYTES - 2 || !block[end..].starts_with(b"\r\n") {
                break;
            }
            if prefix.count == 0 {
                if !name.eq_ignore_ascii_case(b"host") {
                    return None;
                }
            } else if name.eq_ignore_ascii_case(b"connection") && value.eq_ignore_ascii_case(b"keep-alive") {
                prefix.keep_alive = true;
            } else if ![
                b"user-agent".as_slice(),
                b"accept",
                b"accept-encoding",
                b"accept-language",
                b"accept-charset",
                b"sec-ch-ua",
                b"sec-ch-ua-mobile",
                b"sec-ch-ua-platform",
                b"upgrade-insecure-requests",
            ]
            .iter()
            .any(|allowed| name.eq_ignore_ascii_case(allowed))
            {
                break;
            }
            // Every offset is within the checked line, including an empty value.
            let start = u8::try_from(prefix.len).ok()?;
            *slot = Span {
                start,
                name_len: u8::try_from(name.len()).ok()?,
                value: u8::try_from(offset(block, value)).ok()?,
                value_len: u8::try_from(value.len()).ok()?,
            };
            prefix.len = u16::try_from(end + 2).ok()?;
            prefix.count += 1;
        }
        if prefix.count == 0 {
            return None;
        }
        let len = usize::from(prefix.len);
        prefix.bytes[..len].copy_from_slice(&block[..len]);
        Some(prefix)
    }

    // Compare both ends of short prefixes without a variable-length memory call.
    #[inline(always)]
    fn matched<'a>(&self, block: &'a [u8]) -> Option<&'a [u8]> {
        let len = usize::from(self.len);
        let (current, rest) = block.split_at_checked(len)?;
        let saved = &self.bytes[..len];
        let equal = if (32..=64).contains(&len) {
            use core::simd::{num::SimdUint, u8x32};
            let diff = |at| u8x32::from_slice(&current[at..]) ^ u8x32::from_slice(&saved[at..]);
            let different = diff(0) | diff(len - 32);
            if cfg!(target_arch = "aarch64") {
                different.reduce_max() == 0
            } else {
                different == u8x32::splat(0)
            }
        } else {
            current == saved
        };
        equal.then_some(rest)
    }

    #[inline(always)]
    fn read<'a>(
        &mut self,
        block: &'a [u8],
        limit: usize,
        fields: Option<&mut Vec<Field<'a>>>,
    ) -> Option<(&'a [u8], Facts<'a>)> {
        let (rest, field_count, keep_alive) = if let Some(rest) = self.matched(block) {
            (rest, usize::from(self.count), self.keep_alive)
        } else {
            // A change after Host need not invalidate the authority. Recheck all later fields.
            let host = u16::from(self.lines[0].value) + u16::from(self.lines[0].value_len) + 2;
            let rest = block.strip_prefix(&self.bytes[..usize::from(host)])?;
            if block.len() >= usize::from(self.len) {
                self.bytes[usize::from(host)..usize::from(self.len)].fill(0);
                self.len = host;
                self.count = 1;
                self.keep_alive = false;
            }
            (rest, 1, false)
        };
        if field_count > limit {
            return None;
        }
        let part = |start: u8, len: u8| {
            let start = usize::from(start);
            &block[start..start + usize::from(len)]
        };
        let value = |line: Span| part(line.value, line.value_len);
        if let Some(fields) = fields {
            fields.extend(self.lines[..field_count].iter().map(|&line| Field {
                name: part(line.start, line.name_len),
                value: value(line),
                never_indexed: false,
            }));
        }
        Some((
            rest,
            Facts {
                field_count,
                host: Some(value(self.lines[0])),
                keep_alive,
                ..Facts::default()
            },
        ))
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prefix")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

/// Check through the empty line. The body can follow it in the input.
#[inline(always)]
fn check<'a>(
    input: &'a [u8],
    limits: &Limits,
    reuse: &mut Reuse,
    mut fields: Option<&mut Vec<Field<'a>>>,
) -> Result<RequestHead<'a>, ParseError> {
    let (method, rest) = if let Some(rest) = input.strip_prefix(b"GET ") {
        (Method::GET, rest)
    } else if let Some(rest) = input.strip_prefix(b"POST ") {
        (Method::POST, rest)
    } else {
        let (method, rest) = input.split_once(|&byte| byte == b' ').ok_or(ParseError::Malformed)?;
        (Method::new(method).map_err(|_| ParseError::Malformed)?, rest)
    };
    // In origin form, the path check also finds the space before the version.
    let (form, rest) = if let Some(path) = rest.strip_prefix(b"/") {
        (TargetParts::Origin, path_query_tail(path))
    } else {
        let end = rest
            .iter()
            .position(|&byte| byte == b' ')
            .ok_or(ParseError::Malformed)?;
        let (target, rest) = rest.split_at(end);
        (Target::checked_form(target).map_err(|_| ParseError::Malformed)?, rest)
    };
    let (version, block) = if let Some(block) = rest.strip_prefix(b" HTTP/1.1\r\n") {
        (Version::Http11, block)
    } else if let Some(([b' ', version @ .., b'\r', b'\n'], block)) = rest.split_first_chunk::<11>() {
        (parse_version(version)?, block)
    } else {
        return Err(ParseError::Malformed);
    };
    // Only CONNECT has the authority form, and only OPTIONS has the asterisk form (RFC 9112,
    // section 3.2). A CONNECT request has the authority form (RFC 9110, section 9.3.6).
    let form_ok = match form {
        TargetParts::Authority(_) => method == Method::CONNECT,
        TargetParts::Asterisk => method == Method::OPTIONS,
        TargetParts::Origin | TargetParts::Absolute { .. } => method != Method::CONNECT,
    };
    if !form_ok {
        return Err(ParseError::Malformed);
    }

    let matched = match reuse {
        Reuse::Ready(prefix) => prefix.read(block, limits.fields, fields.as_deref_mut()),
        _ => None,
    };
    let mut keep = move |field| {
        if let Some(fields) = &mut fields {
            fields.push(field);
        }
    };
    let mut learned = None;
    let (facts, remaining) = match matched {
        // A complete match needs no field scan. The next bytes can start another request.
        Some((rest, facts)) if let Some(after) = rest.strip_prefix(b"\r\n") => (facts, after.len()),
        Some((rest, facts)) => scan(rest, limits, facts, keep)?,
        None if matches!(reuse, Reuse::Learn) => {
            let mut slots = learned.insert([None; PREFIX_FIELDS]).iter_mut();
            scan(block, limits, Facts::default(), |field| {
                if let Some(slot) = slots.next() {
                    *slot = Some(field);
                }
                keep(field);
            })?
        }
        None => scan(block, limits, Facts::default(), keep)?,
    };
    let head = &input[..input.len() - remaining];
    let framing = framing(version, &facts)?;
    // The Host point. An HTTP/1.1 request has one Host field, and an HTTP/1.0 request has one or
    // none (RFC 9112, section 3.2, and appendix C.2). Its value is an authority. A target with an
    // authority gives the authority of the request, and the Host value then has no effect (RFC
    // 9112, sections 3.2.2 and 3.3).
    let host = match (facts.host, version) {
        (Some(value), _) if matched.is_some() => Some(Authority(value)),
        (Some(value), _) => Some(Authority::new(value).map_err(|_| ParseError::Malformed)?),
        (None, Version::Http10) => None,
        (None, _) => return Err(ParseError::Malformed),
    };
    let authority = match form {
        TargetParts::Absolute { authority, .. } | TargetParts::Authority(authority) => Some(authority),
        TargetParts::Origin | TargetParts::Asterisk => host,
    };
    let authority = authority.and_then(|authority| {
        let part = authority.as_bytes();
        let start = offset(head, part);
        Some((start, NonZeroUsize::new(start + part.len())?))
    });
    if let Some(lines) = &learned {
        reuse.remember(block, lines);
    } else if matches!(reuse, Reuse::First) {
        *reuse = Reuse::Learn;
    }
    Ok(RequestHead {
        bytes: head,
        layout: Layout {
            method: method.as_bytes().len(),
            field_count: facts.field_count,
            fields: input.len() - block.len(),
            authority,
            framing,
            version,
            persistent: !facts.close && (version == Version::Http11 || facts.keep_alive),
            // A server ignores Expect: 100-continue and Upgrade in an HTTP/1.0 request (RFC 9110,
            // sections 10.1.1 and 7.8).
            expect_continue: facts.expect_continue && version == Version::Http11,
            upgrade: facts.upgrade && version == Version::Http11,
        },
    })
}

/// The framing of a request body (RFC 9112, section 6.3).
///
/// A Transfer-Encoding field in an HTTP/1.0 message makes its framing faulty (RFC 9112, section
/// 6.1). Content-Length and Transfer-Encoding together refuse, and so does a repeated
/// Content-Length, because two readers can read two different bodies. Codings that do not end with
/// `chunked` refuse, and other codings before `chunked` are not decoded.
fn framing(version: Version, facts: &Facts<'_>) -> Result<Framing, ParseError> {
    match (facts.coding, facts.length) {
        _ if facts.length_repeats => Err(ParseError::Framing),
        (None, length) => Ok(Framing::Length(length.unwrap_or(0))),
        (Some(_), _) if version == Version::Http10 => Err(ParseError::Framing),
        (Some(_), Some(_)) | (Some(Coding::Other), None) => Err(ParseError::Framing),
        (Some(Coding::Chunked), None) => Ok(Framing::Chunked),
        (Some(Coding::ChunkedLast), None) => Err(ParseError::TransferCoding),
    }
}

/// A checked request head: views of the received bytes.
///
/// Its `Debug` output shows only the version, the consumed length, and the framing, because the
/// method, the target, and the fields are peer text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestHead<'a> {
    /// The head, from the first byte of the request line to the end of the empty line.
    bytes: &'a [u8],
    pub(super) layout: Layout,
}

/// The positions of the checked parts of a head, from its first byte, and its facts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Layout {
    /// The end of the method, which starts at the first byte.
    method: usize,
    /// The number of checked field lines.
    field_count: usize,
    /// The start of the field lines.
    fields: usize,
    /// The start and the end of the authority: in the target, or in the Host field.
    authority: Option<(usize, NonZeroUsize)>,
    framing: Framing,
    version: Version,
    persistent: bool,
    expect_continue: bool,
    upgrade: bool,
}

impl<'a> RequestHead<'a> {
    /// The method. An unknown method stays as it is.
    pub fn method(&self) -> Method<'a> {
        Method(&self.bytes[..self.layout.method])
    }

    /// The request target, in its exact bytes.
    pub fn target(&self) -> Target<'a> {
        // One space follows the method. A space, the eight-byte version, and CR LF follow the target.
        Target(&self.bytes[self.layout.method + 1..self.layout.fields - 11])
    }

    /// The version of the request.
    pub fn version(&self) -> Version {
        self.layout.version
    }

    /// The authority of the request: that of an absolute-form or authority-form target, or else
    /// the value of the Host field (RFC 9112, section 3.3).
    ///
    /// The parser refuses an HTTP/1.1 request that does not have exactly one Host field with a
    /// valid authority (RFC 9112, section 3.2), also when the target gives the authority. An
    /// HTTP/1.0 request can have no Host field, and then an origin-form or asterisk-form target
    /// gives `None`.
    pub fn authority(&self) -> Option<Authority<'a>> {
        let (start, end) = self.layout.authority?;
        Some(Authority(&self.bytes[start..end.get()]))
    }

    /// The field lines, in their received order. Repeated names stay as separate fields.
    ///
    /// Iteration borrows the field bytes. Counting the remaining fields takes constant time.
    pub fn fields(&self) -> Fields<'a> {
        Fields {
            block: &self.bytes[self.layout.fields..self.bytes.len() - 2],
            known_remaining: self.layout.field_count,
            marks: Marks::Absent,
        }
    }

    /// The number of bytes of the head, from the first byte of the input. The body starts there.
    pub fn consumed(&self) -> usize {
        self.bytes.len()
    }

    /// The framing of the body after the head.
    pub fn framing(&self) -> Framing {
        self.layout.framing
    }

    /// Whether the connection can carry another request after this one (RFC 9112, section 9.3):
    /// an HTTP/1.1 request with no `close` connection option, or an HTTP/1.0 request with the
    /// `keep-alive` option.
    pub fn persistent(&self) -> bool {
        self.layout.persistent
    }

    /// Whether the request waits for `100 Continue`: an HTTP/1.1 request with
    /// `Expect: 100-continue` (RFC 9110, section 10.1.1). An HTTP/1.0 request never waits, because
    /// a server ignores its expectation.
    pub fn expects_continue(&self) -> bool {
        self.layout.expect_continue
    }

    /// Whether the request asks to change the protocol: an HTTP/1.1 request with an Upgrade field
    /// and the `upgrade` connection option (RFC 9110, section 7.8). An HTTP/1.0 request never asks,
    /// because a server ignores its Upgrade field.
    pub fn upgrade(&self) -> bool {
        self.layout.upgrade
    }

    /// Keeps this head after the call, as a view of the backing of `region`, with no copy.
    ///
    /// Give the frozen region whose bytes the parser read. The retained head keeps the backing
    /// alive, and it shares the one charge of the backing with each other view of it. A pool slot
    /// needs no allocation for it. Gives `None` if this head is not in the bytes of `region`.
    pub fn retain(&self, region: &Lease) -> Option<RetainedRequest> {
        Some(RetainedRequest {
            region: view_of(region, self.bytes)?,
            layout: self.layout,
        })
    }
}

impl fmt::Debug for RequestHead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestHead")
            .field("version", &self.layout.version)
            .field("consumed", &self.consumed())
            .field("framing", &self.layout.framing)
            .finish_non_exhaustive()
    }
}

/// A request head that keeps the backing of its received region alive, from
/// [`RequestHead::retain`].
///
/// It holds one view of the backing. Thus it keeps no copy, and its values count the backing one
/// time. The backing returns or frees its region when its last view drops.
#[derive(Clone)]
pub struct RetainedRequest {
    /// A view of exactly the bytes of the head.
    pub(crate) region: Lease,
    pub(super) layout: Layout,
}

impl RetainedRequest {
    /// The head, with its values as views of the retained bytes.
    pub fn head(&self) -> RequestHead<'_> {
        RequestHead {
            bytes: self.region.bytes(),
            layout: self.layout,
        }
    }
}

impl fmt::Debug for RetainedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RetainedRequest").field(&self.head()).finish()
    }
}
