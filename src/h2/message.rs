//! The messages of HTTP/2 (RFC 9113, section 8): the checks of a received header section, the
//! heads that keep their decoded lines, and the lines of a message to send.
//!
//! A received header section is malformed (section 8.1.1) when a field name has an uppercase
//! letter or is not a token, a value is not a field value, a pseudo-header field comes after a
//! field or is unknown, repeated, or of the wrong message, a required pseudo-header field is
//! missing, a field is connection-specific (section 8.2.2), or `content-length` is not one
//! decimal number. Its stream ends with a stream error `PROTOCOL_ERROR`.
//!
//! A received head is the [`Sink`] of its decode: it checks each line one time and writes
//! it one time into one charged region, the values of its pseudo-header fields and then each field
//! as `name: value` and CR LF, which [`Fields`] reads. A field that came never indexed has an HTAB
//! in place of the space. The region starts at the size of the last
//! section of its connection, grows in quarter steps, and keeps the size of its bytes at the end.

use core::ops::Range;

use rstypes::buffer::{Buffer as _, Lease};
use rstypes::capacity::{Budget, Permit};

use crate::drive::{Error, Kind};
use crate::hpack::huffman::put;
use crate::hpack::table::quarter;
use crate::hpack::{FieldLine, Flow, Sink, Text};
use crate::message::{Fields, Marks, charged, lease_charge, lease_size};
use crate::priority::Priority;
use crate::value::{Authority, Field, Method, MethodKind, Scheme, Status, Target, TargetForm, decimal, is_token};

/// Why a received header section has no head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The section breaks RFC 9113, section 8, or RFC 9114, section 4.2. Reset the stream with
    /// `PROTOCOL_ERROR`, or `H3_MESSAGE_ERROR`.
    Malformed,
    /// The decoded lines are larger than the header list limit. The decode kept the compression
    /// state in step, so the connection continues: refuse the stream.
    TooLarge,
    /// The budget or the allocator cannot pay for the head. The stream did not go up: reset it
    /// with `REFUSED_STREAM`, so the peer can send it again.
    Capacity,
}

/// The refusal of a write while the chunk before waits for the output, which the vocabularies of
/// both roles give.
pub(crate) const CHUNK_WAITS: Error = Error::new(
    Kind::Overload,
    "the chunk before waits for the output: send the output, and write again",
);

/// The fields that RFC 9113, section 8.2.2, forbids, because they are specific to a connection.
/// `te` is allowed only with the value `trailers`.
const CONNECTION_FIELDS: [&[u8]; 5] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// A place in the bytes of a head. Its offsets are `u32`, because a request moves from its decode
/// to its handler, and each move copies its places.
#[derive(Clone, Copy, Debug)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    const EMPTY: Self = Self { start: 0, end: 0 };

    fn new(start: usize, end: usize) -> Self {
        let offset = |at: usize| u32::try_from(at).expect("a head is at most u32::MAX bytes");
        Self {
            start: offset(start),
            end: offset(end),
        }
    }

    const fn range(self) -> Range<usize> {
        self.start as usize..self.end as usize
    }
}

/// A received request head: its pseudo-header values and fields, in one charged region.
#[derive(Clone)]
pub(crate) struct Request {
    pub(crate) bytes: Lease,
    method: Span,
    /// The `:path`, or the `:authority` of a CONNECT request.
    target: Span,
    authority: Option<Span>,
    scheme: Option<Span>,
    /// The `:protocol` of an extended CONNECT request (RFC 8441, section 4). It has no byte for
    /// each other request.
    protocol: Span,
    fields: Span,
    length: Option<u64>,
    /// A part of the head came as QUIC early data.
    pub(crate) early: bool,
}

impl Request {
    fn part(&self, span: Span) -> &[u8] {
        &self.bytes.bytes()[span.range()]
    }

    pub(crate) fn method(&self) -> Method<'_> {
        Method(self.part(self.method))
    }

    pub(crate) fn target(&self) -> Target<'_> {
        Target(self.part(self.target))
    }

    pub(crate) fn authority(&self) -> Option<Authority<'_>> {
        self.authority.map(|span| Authority(self.part(span)))
    }

    pub(crate) fn scheme(&self) -> Option<Scheme<'_>> {
        self.scheme.map(|span| Scheme(self.part(span)))
    }

    pub(crate) fn protocol(&self) -> Option<&[u8]> {
        Some(self.part(self.protocol)).filter(|protocol| !protocol.is_empty())
    }

    pub(crate) fn fields(&self) -> Fields<'_> {
        Fields {
            block: self.part(self.fields),
            known_remaining: 0,
            marks: Marks::Tab,
        }
    }

    pub(crate) fn length(&self) -> Option<u64> {
        self.length
    }
}

/// A received response head: an interim (1xx) or a final response.
#[derive(Clone)]
pub(crate) struct Response {
    pub(crate) bytes: Lease,
    status: Status,
    length: Option<u64>,
}

impl Response {
    pub(crate) fn status(&self) -> Status {
        self.status
    }

    pub(crate) fn fields(&self) -> Fields<'_> {
        Fields {
            block: self.bytes.bytes(),
            known_remaining: 0,
            marks: Marks::Tab,
        }
    }

    pub(crate) fn length(&self) -> Option<u64> {
        self.length
    }

    /// The response to a request with `method`, which can change the length of the body.
    pub(crate) fn answering(mut self, method: MethodKind) -> Self {
        self.length = method.length(self.status, self.length);
        self
    }
}

/// The facts of the fields of a section, after the checks of each field.
#[cfg(feature = "tls")]
#[derive(Default)]
struct Facts<'a> {
    length: Option<u64>,
    host: Option<&'a [u8]>,
}

/// Checks the field (not pseudo-header) `name: value` of a received section: the RFC 9110 syntax,
/// a lowercase name, and no connection-specific field.
fn checked(name: &[u8], value: &[u8]) -> Result<(), Refusal> {
    if Field::new(name, value).is_err() || name.iter().any(u8::is_ascii_uppercase) {
        return Err(Refusal::Malformed);
    }
    if CONNECTION_FIELDS.contains(&name) || (name == b"te" && value != b"trailers") {
        return Err(Refusal::Malformed);
    }
    Ok(())
}

/// Takes `value`, a `content-length` value, into `length`: one decimal number, the same in each
/// line.
fn length(length: &mut Option<u64>, value: &[u8]) -> Result<(), Refusal> {
    let value = decimal(value).ok_or(Refusal::Malformed)?;
    if length.replace(value).is_some_and(|earlier| earlier != value) {
        return Err(Refusal::Malformed);
    }
    Ok(())
}

/// Checks the field (not pseudo-header) `line`, and adds its facts.
#[cfg(feature = "tls")]
fn field<'a>(line: FieldLine<'a>, facts: &mut Facts<'a>) -> Result<(), Refusal> {
    let (name, value) = (line.name, line.value);
    checked(name, value)?;
    if name == b"content-length" {
        length(&mut facts.length, value)?;
    }
    if name == b"host" && facts.host.replace(value).is_some() {
        return Err(Refusal::Malformed);
    }
    Ok(())
}

/// The pseudo-header fields of `block`, which come first, and the facts of its other fields.
/// `pseudo` takes each pseudo-header field, and refuses one that the message does not have.
#[cfg(feature = "tls")]
fn section<'a>(
    lines: impl Iterator<Item = FieldLine<'a>>,
    mut pseudo: impl FnMut(&'a [u8], &'a [u8]) -> Result<(), Refusal>,
) -> Result<Facts<'a>, Refusal> {
    let mut facts = Facts::default();
    let mut fields = false;
    for line in lines {
        if let Some(name) = line.name.strip_prefix(b":") {
            if fields {
                return Err(Refusal::Malformed);
            }
            pseudo(name, line.value)?;
        } else {
            fields = true;
            field(line, &mut facts)?;
        }
    }
    Ok(facts)
}

/// Sets `slot` to `value`, and refuses a pseudo-header field that came before.
#[cfg(feature = "tls")]
fn once<'a>(slot: &mut Option<&'a [u8]>, value: &'a [u8]) -> Result<(), Refusal> {
    if slot.replace(value).is_some() {
        return Err(Refusal::Malformed);
    }
    Ok(())
}

/// The checked method and length of an HTTP/2 or HTTP/3 request that the application sends.
#[cfg(feature = "tls")]
pub(crate) struct RequestFields<'a> {
    pub(crate) method: &'a [u8],
    facts: Facts<'a>,
}

#[cfg(feature = "tls")]
impl RequestFields<'_> {
    pub(crate) fn length(&self) -> Option<u64> {
        self.facts.length
    }
}

#[cfg(feature = "tls")]
pub(crate) fn request_fields<'a>(lines: impl Iterator<Item = FieldLine<'a>>) -> Result<RequestFields<'a>, Refusal> {
    let mut pseudos = [None; 5];
    let facts = section(lines, |name, value| {
        let pseudo = Pseudo::of_request(name).ok_or(Refusal::Malformed)?;
        once(&mut pseudos[pseudo as usize], value)
    })?;
    let method = request(pseudos, facts.host)?;
    Ok(RequestFields { method, facts })
}

/// Checks the pseudo-header fields of a request (RFC 9113, section 8.3.1), in the order of
/// [`Pseudo`], with its `host`, and gives its method.
fn request<'a>(
    [method, scheme, authority, path, protocol]: [Option<&'a [u8]>; 5],
    host: Option<&[u8]>,
) -> Result<&'a [u8], Refusal> {
    let method = method.ok_or(Refusal::Malformed)?;
    Method::new(method).map_err(|_| Refusal::Malformed)?;
    let mut connect = method == Method::CONNECT.as_bytes();
    if let Some(protocol) = protocol {
        // With `:protocol`, a CONNECT request has the pseudo-header fields of the other methods
        // (RFC 8441, section 4). The name of a protocol is a token.
        if !connect || !is_token(protocol) {
            return Err(Refusal::Malformed);
        }
        connect = false;
    }
    // A CONNECT request has only the method and the authority (section 8.5).
    if connect && (scheme.is_some() || path.is_some() || authority.is_none()) {
        return Err(Refusal::Malformed);
    }
    if let Some(scheme) = scheme {
        Scheme::new(scheme).map_err(|_| Refusal::Malformed)?;
    }
    if !connect {
        let (Some(scheme), Some(path)) = (scheme, path) else {
            return Err(Refusal::Malformed);
        };
        let target = Target::new(path).map_err(|_| Refusal::Malformed)?;
        match target.form() {
            TargetForm::Origin { .. } => {}
            TargetForm::Asterisk if method == Method::OPTIONS.as_bytes() => {}
            _ => return Err(Refusal::Malformed),
        }
        // A scheme with an authority component needs an authority (RFC 9110, section 7.2).
        let web = Scheme(scheme) == Scheme::HTTP || Scheme(scheme) == Scheme::HTTPS;
        if web && authority.is_none() && host.is_none() {
            return Err(Refusal::Malformed);
        }
    }
    // The Host field gives the authority when the request has no `:authority`, and it must not
    // name another one.
    match (authority, host) {
        (Some(authority), Some(host)) if !authority.eq_ignore_ascii_case(host) => return Err(Refusal::Malformed),
        _ => {}
    }
    if let Some(authority) = authority.or(host) {
        let valid = Authority::new(authority).map_err(|_| Refusal::Malformed)?;
        if connect && valid.port().is_none() {
            return Err(Refusal::Malformed);
        }
    }
    Ok(method)
}

/// Checked response semantics shared by the two multiplexed protocols.
#[cfg(feature = "tls")]
pub(crate) struct ResponseFields {
    pub(crate) status: Status,
    pub(crate) length: Option<u64>,
}

#[cfg(feature = "tls")]
impl ResponseFields {
    pub(crate) fn check<'a>(lines: impl Iterator<Item = FieldLine<'a>>) -> Result<Self, Refusal> {
        let mut status = None;
        let facts = section(lines, |name, value| match name {
            b"status" => once(&mut status, value),
            _ => Err(Refusal::Malformed),
        })?;
        let (status, length) = response(status.and_then(Status::parse), facts.length)?;
        Ok(Self { status, length })
    }
}

/// The status and the length of a response (RFC 9113, section 8.3.2): `:status`, which is not
/// 101, and the `content-length`. A 1xx, 204, or 304 response has the length 0.
fn response(status: Option<Status>, length: Option<u64>) -> Result<(Status, Option<u64>), Refusal> {
    let status = status.ok_or(Refusal::Malformed)?;
    if status.code() == 101 {
        return Err(Refusal::Malformed);
    }
    let length = if status.code() < 200 || matches!(status.code(), 204 | 304) {
        Some(0)
    } else {
        length
    };
    Ok((status, length))
}

#[cfg(feature = "tls")]
pub(crate) fn check_trailers<'a>(lines: impl Iterator<Item = FieldLine<'a>>) -> Result<(), Refusal> {
    section(lines, |_, _| Err(Refusal::Malformed)).map(drop)
}

/// The kind of a received header section, which its head checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Request,
    Response,
    Trailers,
}

/// A pseudo-header field of a request, in the order of [`Head::pseudos`], or `:status`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pseudo {
    Method,
    Scheme,
    Authority,
    Path,
    Protocol,
    Status,
}

impl Pseudo {
    /// The pseudo-header field `name` of a request, with no colon.
    fn of_request(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"method" => Self::Method,
            b"scheme" => Self::Scheme,
            b"authority" => Self::Authority,
            b"path" => Self::Path,
            b"protocol" => Self::Protocol,
            _ => return None,
        })
    }
}

/// The room of a head before the first section of its connection.
const FIRST: usize = 256;

/// A received header section, which its decode writes one line at a time. It checks each
/// line one time and writes it one time into one charged region: the values of the pseudo-header
/// fields of a request, and then each field as `name: value` and CR LF.
///
/// It charges the largest head, `list_bytes`, before the decode, so no growth needs a charge,
/// and the end of the section gives back the charge of the room that it does not use.
pub(crate) struct Head {
    section: Section,
    /// The region: its first `len` bytes hold the head, and the zero bytes after them are its room.
    bytes: Vec<u8>,
    len: usize,
    /// The largest region, which `charge` pays for.
    max: usize,
    charge: Permit,
    /// The pseudo-header field of the line in progress, or `None` for a field with the name
    /// `name`.
    pseudo: Option<Pseudo>,
    name: Span,
    /// The values of `:method`, `:scheme`, `:authority`, `:path`, and `:protocol`.
    pseudos: [Option<Span>; 5],
    status: Option<Status>,
    /// Where the fields start, after the pseudo-header fields.
    fields: Option<usize>,
    length: Option<u64>,
    host: Option<Span>,
    /// The value of the first `priority` field, and whether another one came.
    priority: Option<Span>,
    priorities: bool,
    /// The first line is a status of 1xx: an interim response (RFC 9110, section 15.2).
    interim: bool,
    lines: usize,
    refusal: Option<Refusal>,
}

impl Head {
    /// A head of `section` whose decoded list is at most `max` bytes, with room for `predicted`
    /// bytes, the size of the last head of its connection. Refuses with [`Refusal::Capacity`]
    /// when the budget cannot pay for `max` bytes, or the memory for the room is not available.
    pub(crate) fn new(section: Section, predicted: usize, max: usize, budget: &Budget) -> Result<Self, Refusal> {
        let max = max.min(u32::MAX as usize);
        let charge = lease_charge(max, budget).ok_or(Refusal::Capacity)?;
        let room = quarter(predicted.max(FIRST)).min(max);
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(room).map_err(|_| Refusal::Capacity)?;
        bytes.resize(room, 0);
        Ok(Self {
            section,
            bytes,
            len: 0,
            max,
            charge,
            pseudo: None,
            name: Span::EMPTY,
            pseudos: [None; 5],
            status: None,
            fields: None,
            length: None,
            host: None,
            priority: None,
            priorities: false,
            interim: false,
            lines: 0,
            refusal: None,
        })
    }

    /// The bytes of the head so far: the size that the next head of the connection starts with.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Whether the section is an interim response: its first line is a `:status` of 1xx.
    pub(crate) fn interim(&self) -> bool {
        self.interim
    }

    /// The priority that the `priority` fields of a request give (RFC 9218, section 5).
    pub(crate) fn priority(&self) -> Priority {
        let part = |span: Span| &self.bytes[span.range()];
        match (self.priority, self.priorities) {
            (None, _) => Priority::DEFAULT,
            (Some(span), false) => Priority::of_lines([part(span)]),
            (Some(_), true) => {
                let fields = Fields {
                    block: &self.bytes[self.fields.unwrap_or(self.len)..self.len],
                    known_remaining: 0,
                    marks: Marks::Tab,
                };
                Priority::of_lines(fields.named(b"priority").map(|field| field.value()))
            }
        }
    }

    /// Takes the checked request (RFC 9113, section 8.3.1). Only a server that enabled extended
    /// CONNECT, as `extended` says, has the pseudo-header field `:protocol` (RFC 8441, section 4).
    pub(crate) fn request(&mut self, extended: bool) -> Result<Request, Refusal> {
        let part = |span: Option<Span>| span.map(|span| &self.bytes[span.range()]);
        let [method, scheme, authority, path, protocol] = self.pseudos;
        if self.refusal.is_none() {
            if protocol.is_some() && !extended {
                return Err(Refusal::Malformed);
            }
            request(self.pseudos.map(part), part(self.host))?;
        }
        let method = method.unwrap_or(Span::EMPTY);
        let authority = authority.or(self.host);
        Ok(Request {
            method,
            target: path.or(authority).unwrap_or(method),
            authority,
            scheme,
            protocol: protocol.unwrap_or(Span::EMPTY),
            fields: Span::new(self.fields.unwrap_or(self.len), self.len),
            length: self.length,
            early: false,
            bytes: self.lease()?,
        })
    }

    /// Takes the checked response, interim or final (RFC 9113, section 8.3.2).
    pub(crate) fn response(&mut self) -> Result<Response, Refusal> {
        let (status, length) = match self.refusal {
            Some(refusal) => return Err(refusal),
            None => response(self.status, self.length)?,
        };
        Ok(Response {
            bytes: self.lease()?,
            status,
            length,
        })
    }

    /// Takes the checked trailer section, as `name: value` and CR LF (RFC 9113, section 8.1).
    pub(crate) fn trailers(&mut self) -> Result<Lease, Refusal> {
        self.lease()
    }

    /// Takes the bytes of the head as one lease, which keeps the charge of its capacity. The rest
    /// of the charge goes with the head.
    fn lease(&mut self) -> Result<Lease, Refusal> {
        if let Some(refusal) = self.refusal {
            return Err(refusal);
        }
        let mut bytes = core::mem::take(&mut self.bytes);
        bytes.truncate(self.len);
        let room = quarter(self.len.max(FIRST));
        if bytes.capacity() > room {
            bytes.shrink_to(room);
        }
        let kept = lease_size::<Permit>(bytes.capacity()).min(self.charge.amount());
        let charge = self.charge.split(kept).map_err(|_| Refusal::Capacity)?;
        charged(bytes, charge).ok_or(Refusal::Capacity)
    }

    fn refuse(&mut self, refusal: Refusal) -> Flow {
        self.refusal.get_or_insert(refusal);
        Flow::Stop
    }

    /// Whether the region has `more` bytes of room after the head, after a growth when it needs
    /// one.
    #[inline(always)]
    fn reserve(&mut self, more: usize) -> bool {
        self.len + more <= self.bytes.len() || self.grow(self.len + more)
    }

    /// The growth of [`reserve`](Self::reserve), in quarter steps, at most to `max`, out of line:
    /// a head that its prediction holds needs none.
    #[cold]
    #[inline(never)]
    fn grow(&mut self, need: usize) -> bool {
        if need > self.max {
            return false;
        }
        let len = quarter(need).clamp(need, self.max);
        if self.bytes.try_reserve_exact(len - self.bytes.len()).is_err() {
            return false;
        }
        self.bytes.resize(len, 0);
        true
    }

    /// Writes `text` after the head, and gives its place, or `None` when the memory for it is not
    /// available. The bytes of a room are already there.
    #[inline(always)]
    fn put(&mut self, text: Text<'_>) -> Option<Span> {
        let start = self.len;
        match text {
            Text::Bytes(first, second) => {
                if !self.reserve(first.len() + second.len()) {
                    return None;
                }
                let middle = start + first.len();
                put(&mut self.bytes[start..middle], first);
                put(&mut self.bytes[middle..middle + second.len()], second);
                self.len = middle + second.len();
            }
            Text::Room(len) => self.len += len,
        }
        Some(Span::new(start, self.len))
    }

    /// Checks the field whose value is at `value`, after its name, and ends its line.
    fn field(&mut self, value: Span) -> Result<(), Refusal> {
        let name = &self.bytes[self.name.range()];
        let bytes = &self.bytes[value.range()];
        checked(name, bytes)?;
        match name {
            b"content-length" => length(&mut self.length, bytes)?,
            b"host" if self.host.replace(value).is_some() => return Err(Refusal::Malformed),
            b"priority" => self.priorities |= self.priority.replace(value).is_some(),
            _ => {}
        }
        if !self.reserve(2) {
            return Err(Refusal::Capacity);
        }
        self.bytes[self.len..self.len + 2].copy_from_slice(b"\r\n");
        self.len += 2;
        Ok(())
    }
}

impl Sink for Head {
    #[inline(always)]
    fn room(&mut self, len: usize) -> Option<&mut [u8]> {
        if !self.reserve(len) {
            return None;
        }
        Some(&mut self.bytes[self.len..])
    }

    fn name(&mut self, name: Text<'_>) -> Flow {
        if self.refusal.is_some() {
            return Flow::Stop;
        }
        let Some(span) = self.put(name) else {
            return self.refuse(Refusal::Capacity);
        };
        if let Some(pseudo) = self.bytes[span.range()].strip_prefix(b":") {
            // Each pseudo-header field comes before the fields, and only its message has it.
            let pseudo = match self.section {
                _ if self.fields.is_some() => None,
                Section::Request => Pseudo::of_request(pseudo),
                Section::Response if pseudo == b"status" => Some(Pseudo::Status),
                Section::Response | Section::Trailers => None,
            };
            let Some(pseudo) = pseudo else {
                return self.refuse(Refusal::Malformed);
            };
            // The name of a pseudo-header field stays out of the head.
            self.len = span.start as usize;
            self.pseudo = Some(pseudo);
            return Flow::Next;
        }
        self.fields.get_or_insert(span.start as usize);
        (self.pseudo, self.name) = (None, span);
        if !self.reserve(2) {
            return self.refuse(Refusal::Capacity);
        }
        self.bytes[self.len..self.len + 2].copy_from_slice(b": ");
        self.len += 2;
        Flow::Next
    }

    fn value(&mut self, value: Text<'_>, never_indexed: bool) -> Flow {
        if self.refusal.is_some() {
            return Flow::Stop;
        }
        let Some(span) = self.put(value) else {
            return self.refuse(Refusal::Capacity);
        };
        let first = self.lines == 0;
        self.lines += 1;
        let checked = match self.pseudo.take() {
            Some(Pseudo::Status) => {
                // A response keeps only its fields: its status goes into its head as a number.
                let value = &self.bytes[span.range()];
                self.interim = first && value.len() == 3 && value[0] == b'1';
                let status = Status::parse(value);
                self.len = span.start as usize;
                match status {
                    Some(status) if self.status.replace(status).is_none() => Ok(()),
                    _ => Err(Refusal::Malformed),
                }
            }
            Some(pseudo) => match self.pseudos[pseudo as usize].replace(span) {
                None => Ok(()),
                Some(_) => Err(Refusal::Malformed),
            },
            None => {
                // The byte after the colon of a field with the mark is an HTAB, which `Fields` reads.
                if never_indexed {
                    self.bytes[self.name.end as usize + 1] = b'\t';
                }
                self.field(span)
            }
        };
        match checked {
            Ok(()) => Flow::Next,
            Err(refusal) => self.refuse(refusal),
        }
    }
}

/// The sink of a section that has no head: it takes no line, and its decode still keeps the
/// compression state in step.
pub(crate) struct Discard;

impl Sink for Discard {
    fn room(&mut self, _len: usize) -> Option<&mut [u8]> {
        None
    }

    fn name(&mut self, _name: Text<'_>) -> Flow {
        Flow::Stop
    }

    fn value(&mut self, _value: Text<'_>, _never_indexed: bool) -> Flow {
        Flow::Stop
    }
}

/// Refuses each field of `fields` that a sender of HTTP/2 must not send (RFC 9113, section
/// 8.2.2), and each field that the connection writes itself: `host`, which the authority gives,
/// and `content-length`, which the length gives.
pub(crate) fn sendable(fields: &[Field<'_>]) -> Result<(), Error> {
    for field in fields {
        let is = |name: &[u8]| field.name.eq_ignore_ascii_case(name);
        if CONNECTION_FIELDS.iter().any(|name| is(name))
            || (is(b"te") && !field.value.eq_ignore_ascii_case(b"trailers"))
        {
            return Err(Error::new(
                Kind::Misuse,
                "HTTP/2 has no connection-specific fields, and `te` can only be `trailers`",
            ));
        }
        if is(b"host") || is(b"content-length") {
            return Err(Error::new(
                Kind::Misuse,
                "the connection writes `host` and `content-length` from the authority and the length",
            ));
        }
    }
    Ok(())
}

/// The field line `name: value`, which the encoder can index.
pub(crate) const fn line<'a>(name: &'a [u8], value: &'a [u8]) -> FieldLine<'a> {
    FieldLine {
        name,
        value,
        never_indexed: false,
    }
}

/// The lines of `fields`, which [`sendable`] passed, each with its mark.
pub(crate) fn lines<'a>(fields: &'a [Field<'a>]) -> impl Iterator<Item = FieldLine<'a>> + Clone {
    fields.iter().map(|field| FieldLine {
        name: field.name,
        value: field.value,
        never_indexed: field.never_indexed,
    })
}

#[cfg(test)]
mod tests;
