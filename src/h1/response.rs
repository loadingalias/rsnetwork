//! The response head parser.

use core::fmt;

use rstypes::buffer::{Buffer as _, Lease};

use super::Framing;
use super::head::{Coding, Facts, Limits, ParseError, Search, offset, parse_version, raw_line, scan, view_of};
use crate::message::{Fields, Marks, Version};
use crate::value::{Method, MethodKind, Status, field_text_len};

/// Parses HTTP/1.1 and HTTP/1.0 response heads in received bytes, with no copy and no
/// allocation.
///
/// Give [`parse`](Self::parse) all of the received bytes of a head each time that more arrive, as
/// for a [`RequestParser`](super::RequestParser).
#[derive(Clone, Debug)]
pub struct ResponseParser {
    limits: Limits,
    search: Search,
}

impl ResponseParser {
    /// Makes a parser for heads within `limits`.
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            search: Search::new(),
        }
    }

    /// Parses the response head at the start of `input`, for a request with `method`.
    ///
    /// The method decides the framing of some responses: a response to HEAD has no body, and a
    /// 2xx response to CONNECT starts a tunnel. Gives `Ok(None)` while the head is not complete,
    /// with the same rules as [`RequestParser::parse`](super::RequestParser::parse).
    pub fn parse<'a>(&mut self, input: &'a [u8], method: Method<'_>) -> Result<Option<ResponseHead<'a>>, ParseError> {
        self.search.parse(input, self.limits.head_bytes, |window| {
            check(window, &self.limits, method)
        })
    }
}

/// Checks the response through its empty line. The body can follow it in `input`.
pub(super) fn check<'a>(input: &'a [u8], limits: &Limits, method: Method<'_>) -> Result<ResponseHead<'a>, ParseError> {
    let (status_line, block) = raw_line(input).ok_or(ParseError::Malformed)?;
    // status-line = HTTP-version SP status-code SP [ reason-phrase ] (RFC 9112, section 4). The
    // parser also accepts no space after the status code, as sent by some servers.
    let (version, rest) = status_line.split_at_checked(8).ok_or(ParseError::Malformed)?;
    let version = parse_version(version)?;
    let [b' ', hundreds, tens, ones, rest @ ..] = rest else {
        return Err(ParseError::Malformed);
    };
    let status = Status::parse(&[*hundreds, *tens, *ones]).ok_or(ParseError::Malformed)?;
    let reason = match rest {
        [] => rest,
        [b' ', reason @ ..] => reason,
        _ => return Err(ParseError::Malformed),
    };
    // reason-phrase = 1*( HTAB / SP / VCHAR / obs-text )
    if field_text_len(reason) != reason.len() {
        return Err(ParseError::Malformed);
    }

    let (facts, remaining) = scan(block, limits, Facts::default(), |_| {})?;
    let head = &input[..input.len() - remaining];
    let framing = framing(version, status, method, &facts)?;
    Ok(ResponseHead {
        bytes: head,
        layout: Layout {
            status,
            reason_start: offset(head, reason),
            field_count: facts.field_count,
            fields: input.len() - block.len(),
            framing,
            version,
            persistent: !facts.close
                && (version == Version::Http11 || facts.keep_alive)
                && match framing {
                    Framing::Length(_) => true,
                    // Another reader can take the Content-Length, and see another end of the body.
                    Framing::Chunked => facts.length.is_none(),
                    Framing::Close => false,
                },
        },
    })
}

/// The framing of a response body (RFC 9112, section 6.3).
///
/// After a 101 response and a 2xx response to CONNECT, the bytes of the new protocol go on to the
/// close of the connection. A response to HEAD, and each other 1xx, 204, or 304 response, has no
/// body. The framing fields of these responses change nothing. Transfer-Encoding overrides a
/// Content-Length. A Transfer-Encoding field in an HTTP/1.0 message makes its framing faulty
/// (section 6.1). A coding other than one `chunked` refuses, because the parser does not decode it.
/// With no framing field, the close of the connection ends the body.
fn framing(version: Version, status: Status, method: Method<'_>, facts: &Facts<'_>) -> Result<Framing, ParseError> {
    if MethodKind::of(method).switches(status) {
        return Ok(Framing::Close);
    }
    let code = status.code();
    if method == Method::HEAD || code < 200 || code == 204 || code == 304 {
        return Ok(Framing::Length(0));
    }
    match (facts.coding, facts.length) {
        (None, Some(length)) => Ok(Framing::Length(length)),
        (None, None) => Ok(Framing::Close),
        (Some(_), _) if version == Version::Http10 => Err(ParseError::Framing),
        (Some(Coding::Chunked), _) => Ok(Framing::Chunked),
        (Some(Coding::ChunkedLast | Coding::Other), _) => Err(ParseError::TransferCoding),
    }
}

/// A checked response head: views of the received bytes.
///
/// Its `Debug` output shows only the version, the status, the consumed length, and the framing,
/// because the reason and the fields are peer text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ResponseHead<'a> {
    /// The head, from the first byte of the status line to the end of the empty line.
    bytes: &'a [u8],
    pub(super) layout: Layout,
}

/// The positions of the checked parts of a head, from its first byte, and its facts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Layout {
    status: Status,
    /// The reason ends at the CR LF before the field block.
    reason_start: usize,
    field_count: usize,
    /// The start of the field lines.
    fields: usize,
    framing: Framing,
    version: Version,
    persistent: bool,
}

impl<'a> ResponseHead<'a> {
    /// The status.
    pub fn status(&self) -> Status {
        self.layout.status
    }

    /// The reason phrase, as bytes. It can be empty. A client ignores it (RFC 9112, section 4).
    pub fn reason(&self) -> &'a [u8] {
        &self.bytes[self.layout.reason_start..self.layout.fields - 2]
    }

    /// The version of the response.
    pub fn version(&self) -> Version {
        self.layout.version
    }

    /// The field lines, in their received order. Repeated names stay as separate fields.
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

    /// Whether the connection can carry another request after this response (RFC 9112, section
    /// 9.3): an HTTP/1.1 response with no `close` connection option, or an HTTP/1.0 response with
    /// the `keep-alive` option, and a body that the close of the connection does not end. A response
    /// with both `Content-Length` and `Transfer-Encoding` does not persist.
    pub fn persistent(&self) -> bool {
        self.layout.persistent
    }

    /// Keeps this head after the call, as a view of the backing of `region`, with no copy, as
    /// [`RequestHead::retain`](super::RequestHead::retain) does.
    pub fn retain(&self, region: &Lease) -> Option<RetainedResponse> {
        Some(RetainedResponse {
            region: view_of(region, self.bytes)?,
            layout: self.layout,
        })
    }
}

impl fmt::Debug for ResponseHead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseHead")
            .field("version", &self.layout.version)
            .field("status", &self.layout.status)
            .field("consumed", &self.consumed())
            .field("framing", &self.layout.framing)
            .finish_non_exhaustive()
    }
}

/// A response head that keeps the backing of its received region alive, from
/// [`ResponseHead::retain`]. It holds one view of the backing, with no copy.
#[derive(Clone)]
pub struct RetainedResponse {
    /// A view of exactly the bytes of the head.
    pub(crate) region: Lease,
    pub(super) layout: Layout,
}

impl RetainedResponse {
    /// The head, with its values as views of the retained bytes.
    pub fn head(&self) -> ResponseHead<'_> {
        ResponseHead {
            bytes: self.region.bytes(),
            layout: self.layout,
        }
    }
}

impl fmt::Debug for RetainedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RetainedResponse").field(&self.head()).finish()
    }
}
