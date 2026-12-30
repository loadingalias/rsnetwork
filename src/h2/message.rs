//! The messages of HTTP/2 (RFC 9113, section 8): the checks of a received header section, the
//! heads that keep their decoded lines, and the lines of a message to send.
//!
//! A received header section is malformed (section 8.1.1) when a field name has an uppercase
//! letter or is not a token, a value is not a field value, a pseudo-header field comes after a
//! field or is unknown, repeated, or of the wrong message, a required pseudo-header field is
//! missing, a field is connection-specific (section 8.2.2), or `content-length` is not one
//! decimal number. Its stream ends with a stream error `PROTOCOL_ERROR`.
//!
//! A received head is the [`Sink`] of its decode: it checks each line one time and writes it one
//! time, the values of its pseudo-header fields and then each field as `name: value` and CR LF, which
//! [`Fields`] reads. A field that came never indexed has an HTAB in place of the space. A head stays in one
//! place from its first line to its last reader, so a move of it moves a pointer. The connection writes the
//! next head over one that came back.

use core::num::NonZeroU64;
use core::ops::Range;

use rstypes::buffer::Lease;
use rstypes::capacity::{Budget, Credit, Permit};

use crate::drive::{Error, Kind};
use crate::hpack::huffman::put;
use crate::hpack::table::quarter;
use crate::hpack::{Class, FieldLine, Flow, Sink, Text};
use crate::message::{Fields, Marks, Shared, Version, charged, lease_size};
use crate::priority::Priority;
use crate::value::{Authority, Field, Method, Scheme, Status, Target, decimal};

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

/// A place in the bytes of a head: its end in the high half and its start in the low half, and then one more, so
/// that no place is zero. One store writes it and one load reads it, also as an `Option`.
#[derive(Clone, Copy, Debug)]
struct Span(NonZeroU64);

impl Span {
    fn new(start: usize, end: usize) -> Self {
        let offset = |at: usize| u64::from(u32::try_from(at).expect("a head is less than u32::MAX bytes"));
        Self(NonZeroU64::MIN.saturating_add(offset(end) << 32 | offset(start)))
    }

    const fn range(self) -> Range<usize> {
        let place = self.0.get() - 1;
        (place & 0xffff_ffff) as usize..(place >> 32) as usize
    }
}

/// The facts of the lines of a section (RFC 9113, section 8): each line comes one time to
/// [`take`](Self::take), and then the whole section is checked. `V` is a value: its place in a received head, or
/// the bytes of a line to send.
pub(crate) struct Facts<V> {
    section: Section,
    /// The values of `:method`, `:scheme`, `:authority`, `:path`, and `:protocol`.
    pseudos: [Option<V>; 5],
    status: Option<Status>,
    host: Option<V>,
    pub(crate) length: Option<u64>,
    /// A field came: no pseudo-header field comes after it.
    fields: bool,
}

impl<V: Copy> Facts<V> {
    const fn new(section: Section) -> Self {
        Self {
            section,
            pseudos: [None; 5],
            status: None,
            host: None,
            length: None,
            fields: false,
        }
    }

    /// Takes the line of `class`, whose value is `value`, with the bytes `bytes`.
    #[inline(always)]
    fn take(&mut self, class: Class, value: V, bytes: &[u8]) -> Result<(), Refusal> {
        let repeated = match (class, self.section) {
            (Class::Field | Class::Te | Class::Priority, _) => false,
            (Class::Host, _) => self.host.replace(value).is_some(),
            // Each line has the same length.
            (Class::Length, _) => {
                let length = decimal(bytes);
                self.length
                    .replace(length.ok_or(Refusal::Malformed)?)
                    .is_some_and(|earlier| Some(earlier) != length)
            }
            (Class::Status, Section::Response) if !self.fields => self
                .status
                .replace(Status::parse(bytes).ok_or(Refusal::Malformed)?)
                .is_some(),
            (Class::Method | Class::Scheme | Class::Authority | Class::Path | Class::Protocol, Section::Request)
                if !self.fields =>
            {
                self.pseudos[class as usize - Class::Method as usize]
                    .replace(value)
                    .is_some()
            }
            _ => true,
        };
        self.fields |= !class.is_pseudo();
        if repeated { Err(Refusal::Malformed) } else { Ok(()) }
    }

    /// Checks the lines of a request together (RFC 9113, section 8.3.1), and gives its method. `part` gives the
    /// bytes of a value. Only a request with `extended` can have the pseudo-header field `:protocol` (RFC 8441,
    /// section 4).
    fn request<'a>(&self, extended: bool, part: impl Fn(V) -> &'a [u8]) -> Result<V, Refusal> {
        let [method, scheme, authority, path, protocol] = self.pseudos;
        let method = method.ok_or(Refusal::Malformed)?;
        // With `:protocol`, a CONNECT request has the pseudo-header fields of the other methods.
        let connect = part(method) == Method::CONNECT.as_bytes();
        if protocol.is_some() && !(connect && extended) {
            return Err(Refusal::Malformed);
        }
        let connect = connect && protocol.is_none();
        let valid = match (scheme, path) {
            // A CONNECT request has only the method and the authority (section 8.5), with a port.
            (None, None) => connect && authority.is_some_and(|value| Authority(part(value)).port().is_some()),
            (Some(scheme), Some(path)) => {
                // A scheme with an authority component needs an authority (RFC 9110, section 7.2).
                let web = || Scheme(part(scheme)) == Scheme::HTTP || Scheme(part(scheme)) == Scheme::HTTPS;
                !connect
                    && (part(path) != b"*" || part(method) == Method::OPTIONS.as_bytes())
                    && (authority.is_some() || self.host.is_some() || !web())
            }
            _ => false,
        };
        // The Host field gives the authority when the request has no `:authority`, and it must not name another one.
        let agrees = self.host.is_none_or(|host| match authority {
            Some(authority) => part(authority).eq_ignore_ascii_case(part(host)),
            None => Authority::new(part(host)).is_ok(),
        });
        if valid && agrees {
            Ok(method)
        } else {
            Err(Refusal::Malformed)
        }
    }

    /// The status and the length of a response (RFC 9113, section 8.3.2): `:status`, which is not 101, and the
    /// `content-length`. A 1xx, 204, or 304 response has the length 0.
    pub(crate) fn response(&self) -> Result<(Status, Option<u64>), Refusal> {
        match self.status {
            None | Some(Status(101)) => Err(Refusal::Malformed),
            Some(status @ Status(..200 | 204 | 304)) => Ok((status, Some(0))),
            Some(status) => Ok((status, self.length)),
        }
    }
}

#[cfg(feature = "tls")]
impl<'a> Facts<&'a [u8]> {
    /// The facts of `lines`, a section to send.
    pub(crate) fn of(section: Section, lines: impl Iterator<Item = FieldLine<'a>>) -> Result<Self, Refusal> {
        let mut facts = Self::new(section);
        for line in lines {
            facts.take(Class::of_name(line.name).with(line.value), line.value, line.value)?;
        }
        Ok(facts)
    }

    /// The method of a request to send, after the check of its lines together.
    pub(crate) fn method(&self) -> Result<Method<'a>, Refusal> {
        self.request(true, |value| value).map(Method)
    }
}

/// The kind of a received header section, which its head checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Request,
    Response,
    Trailers,
}

/// The bytes that a connection charges for its heads from the start, so no shortage of the budget refuses its
/// first small heads.
const CHARGED: u64 = 16 * 1024;
/// The room of a head before the first section of its connection.
const FIRST: usize = 256;
/// The most room of a head that stays for the next section.
const KEPT: usize = 4096;

/// The heads that a connection receives. A head that came back takes the next section, so a connection whose
/// handlers give each head back makes only as many as it has requests at a time.
pub(crate) struct Heads {
    /// The last head that came back, which links to the one before it.
    free: Option<Shared<Head>>,
    credit: Credit,
    /// The largest head.
    max: usize,
    /// The size of the last head.
    predicted: usize,
}

impl Heads {
    /// The heads of at most `max` bytes, which `budget` pays for.
    pub(crate) fn new(max: usize, budget: &Budget) -> Result<Self, Error> {
        let mut credit = budget.credit(CHARGED);
        let charge = budget
            .reserve(CHARGED)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the heads of a connection"))?;
        credit.join(charge).expect("the charge is of the budget of the credit");
        Ok(Self {
            free: None,
            credit,
            max: max.min(i32::MAX as usize),
            predicted: 0,
        })
    }

    /// Frees the heads that came back. Their charge stays, up to [`CHARGED`].
    pub(crate) fn rest(&mut self) {
        while let Some(mut shared) = self.free.take()
            && let Some(head) = shared.alone()
        {
            self.free = head.next.take();
            let charge = head.charge.split(head.charge.amount());
            // The charge of a head from another budget goes back there.
            let _joined = charge.map(|charge| self.credit.join(charge));
        }
        // The refund of no unit gives the idle units above the bound back.
        let _bounded = self.credit.refund(0);
    }

    /// Whether a head that came back has memory.
    pub(crate) fn holds(&self) -> bool {
        self.free.is_some()
    }

    /// Takes `head` back for the next section. One that has another reader, or that is large, goes away.
    pub(crate) fn recycle(&mut self, head: Option<Shared<Head>>) {
        if let Some(mut shared) = head
            && let Some(head) = shared.alone()
            && head.bytes.len() <= KEPT
        {
            head.next = self.free.take();
            self.free = Some(shared);
        }
    }

    /// An empty head for `section`. Refuses with [`Refusal::Capacity`] when the budget or the allocator does.
    pub(crate) fn head(&mut self, section: Section) -> Result<Shared<Head>, Refusal> {
        if let Some(mut shared) = self.free.take()
            && let Some(head) = shared.alone()
        {
            self.free = head.next.take();
            head.clear(section);
            return Ok(shared);
        }
        self.make(section).ok_or(Refusal::Capacity)
    }

    #[cold]
    fn make(&mut self, section: Section) -> Option<Shared<Head>> {
        let (bytes, charge) = self.room(quarter(self.predicted.max(FIRST)).min(self.max))?;
        let head = Head {
            next: None,
            bytes,
            charge,
            len: 0,
            start: 0,
            facts: Facts::new(section),
            priority: None,
            priorities: false,
            refusal: None,
            version: Version::Http2,
            early: false,
        };
        Shared::try_new(head).ok()
    }

    /// The room of a head for `len` bytes, and the charge of that room and of the one allocation of the head.
    fn room(&mut self, len: usize) -> Option<(Vec<u8>, Permit)> {
        let charge = self.credit.split((Shared::<Head>::BYTES + len) as u64).ok()?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        bytes.resize(len, 0);
        Some((bytes, charge))
    }

    /// The sink of the decode of a section into `head`.
    pub(crate) fn sink<'a>(&'a mut self, head: &'a mut Head) -> Lines<'a> {
        Lines {
            head,
            heads: self,
            class: Class::Unknown,
            name: Span::new(0, 0),
        }
    }

    /// Checks the request in `head` (RFC 9113, section 8.3.1). Only a server that enabled extended CONNECT, as
    /// `extended` says, has the pseudo-header field `:protocol`.
    pub(crate) fn request(&mut self, head: &Head, extended: bool) -> Result<(), Refusal> {
        self.ended(head)?;
        head.facts.request(extended, |span| head.part(span)).map(drop)
    }

    /// Checks the response in `head`, interim or final (RFC 9113, section 8.3.2).
    pub(crate) fn response(&mut self, head: &Head) -> Result<(), Refusal> {
        self.ended(head)?;
        head.facts.response().map(drop)
    }

    fn ended(&mut self, head: &Head) -> Result<(), Refusal> {
        self.predicted = head.len;
        head.refusal.map_or(Ok(()), Err)
    }

    /// The trailer section in `head` as a lease of its exact size (RFC 9113, section 8.1).
    pub(crate) fn trailers(&mut self, head: Shared<Head>) -> Result<Lease, Refusal> {
        head.refusal.map_or(Ok(()), Err)?;
        let charge = self.credit.split(lease_size::<Permit>(head.len));
        let mut lines = Vec::new();
        lines.try_reserve_exact(head.len).map_err(|_| Refusal::Capacity)?;
        lines.extend_from_slice(head.bytes());
        self.recycle(Some(head));
        let lease = charge.map(|charge| charged(lines, charge));
        lease.ok().flatten().ok_or(Refusal::Capacity)
    }
}

impl Drop for Heads {
    /// Frees one head after the other: the drop of a head would drop the heads that it links to inside it.
    fn drop(&mut self) {
        self.rest();
    }
}

/// A received header section, which its decode writes one line at a time: the values of the pseudo-header fields of
/// a request, and then each field as `name: value` and CR LF. A line that a table kept needs no check.
pub(crate) struct Head {
    /// The head that came back before this one.
    next: Option<Shared<Self>>,
    /// The lines in the first `len` bytes, and then their room.
    bytes: Vec<u8>,
    len: usize,
    charge: Permit,
    /// Where the fields start, after the pseudo-header fields.
    start: usize,
    facts: Facts<Span>,
    /// The value of the first `priority` field, and whether another one came.
    priority: Option<Span>,
    priorities: bool,
    refusal: Option<Refusal>,
    /// The version of a request, and whether a part of it came as QUIC early data.
    pub(crate) version: Version,
    pub(crate) early: bool,
}

impl Head {
    fn clear(&mut self, section: Section) {
        (self.len, self.start, self.facts) = (0, 0, Facts::new(section));
        (self.priority, self.priorities, self.refusal) = (None, false, None);
    }

    fn part(&self, span: Span) -> &[u8] {
        &self.bytes[span.range()]
    }

    /// The value of the pseudo-header field `class`.
    fn pseudo(&self, class: Class) -> Option<&[u8]> {
        self.facts.pseudos[class as usize - Class::Method as usize].map(|span| self.part(span))
    }

    /// The decoded lines.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The method of a checked request.
    pub(crate) fn method(&self) -> Method<'_> {
        Method(self.pseudo(Class::Method).unwrap_or_default())
    }

    /// The `:path`, or the `:authority` of a CONNECT request that has no `:path`.
    pub(crate) fn target(&self) -> Target<'_> {
        let path = self.pseudo(Class::Path);
        Target(path.or_else(|| self.pseudo(Class::Authority)).unwrap_or_default())
    }

    pub(crate) fn authority(&self) -> Option<Authority<'_>> {
        let host = || self.facts.host.map(|span| self.part(span));
        self.pseudo(Class::Authority).or_else(host).map(Authority)
    }

    pub(crate) fn scheme(&self) -> Option<Scheme<'_>> {
        self.pseudo(Class::Scheme).map(Scheme)
    }

    /// The `:protocol` of an extended CONNECT request (RFC 8441, section 4).
    pub(crate) fn protocol(&self) -> Option<&[u8]> {
        self.pseudo(Class::Protocol)
    }

    pub(crate) fn fields(&self) -> Fields<'_> {
        Fields {
            block: &self.bytes[self.start..self.len],
            known_remaining: 0,
            marks: Marks::Tab,
        }
    }

    /// The status of a checked response.
    pub(crate) fn status(&self) -> Status {
        self.facts.status.expect("a checked response has its status")
    }

    /// The `content-length`. A 1xx, 204, or 304 response has the length 0.
    pub(crate) fn length(&self) -> Option<u64> {
        self.facts.response().map_or(self.facts.length, |(_, length)| length)
    }

    /// Whether the section is an interim response (RFC 9110, section 15.2).
    pub(crate) fn interim(&self) -> bool {
        self.facts.status.is_some_and(|status| status.code() < 200)
    }

    /// The priority that the `priority` fields of a request give (RFC 9218, section 5).
    pub(crate) fn priority(&self) -> Priority {
        match (self.priority, self.priorities) {
            (None, _) => Priority::DEFAULT,
            (Some(span), false) => Priority::of_lines([self.part(span)]),
            (Some(_), true) => Priority::of_lines(self.fields().named(b"priority").map(|field| field.value())),
        }
    }

    fn refuse(&mut self, refusal: Refusal) -> Flow {
        self.refusal.get_or_insert(refusal);
        Flow::Stop
    }
}

/// The lines of a section, which its decode writes into `head`.
pub(crate) struct Lines<'a> {
    head: &'a mut Head,
    heads: &'a mut Heads,
    /// The class of the name of the line in progress, and the place of that name.
    class: Class,
    name: Span,
}

impl Lines<'_> {
    /// Whether the head has room for `more` bytes, after a growth when it needs one.
    #[inline(always)]
    fn reserve(&mut self, more: usize) -> bool {
        let need = self.head.len + more;
        need <= self.head.bytes.len() || self.grow(need)
    }

    /// Moves the lines to a larger room, in quarter steps, at most to the largest head. Out of line: a head that
    /// came back or that its prediction holds needs none.
    #[cold]
    #[inline(never)]
    fn grow(&mut self, need: usize) -> bool {
        let max = self.heads.max;
        if need > max {
            return false;
        }
        let Some((mut bytes, charge)) = self.heads.room(quarter(need).min(max)) else {
            return false;
        };
        let head = &mut *self.head;
        bytes[..head.len].copy_from_slice(head.bytes());
        (head.bytes, head.charge) = (bytes, charge);
        true
    }

    /// Writes `text` after the head, and gives its place, or `None` when the memory for it is not
    /// available. The bytes of a room are already there.
    #[inline(always)]
    fn put(&mut self, text: Text<'_>) -> Option<Span> {
        let start = self.head.len;
        let end = match text {
            Text::Bytes(first, second) => {
                if !self.reserve(first.len() + second.len()) {
                    return None;
                }
                let (middle, end) = (start + first.len(), start + first.len() + second.len());
                put(&mut self.head.bytes[start..middle], first);
                put(&mut self.head.bytes[middle..end], second);
                end
            }
            Text::Room(len) => start + len,
        };
        self.head.len = end;
        Some(Span::new(start, end))
    }

    /// Writes the two bytes `pair` after the head.
    #[inline(always)]
    fn pair(&mut self, pair: [u8; 2]) -> bool {
        if !self.reserve(2) {
            return false;
        }
        let head = &mut *self.head;
        head.bytes[head.len..head.len + 2].copy_from_slice(&pair);
        head.len += 2;
        true
    }

    /// Takes the line of `class`, whose value is at `value`, after its name when it is a field.
    #[inline(always)]
    fn take(&mut self, class: Class, value: Span, never_indexed: bool) -> Flow {
        let head = &mut *self.head;
        if let Err(refusal) = head.facts.take(class, value, &head.bytes[value.range()]) {
            return head.refuse(refusal);
        }
        if class.is_pseudo() {
            if class == Class::Status {
                // A response keeps only its fields: its status goes into its head as a number.
                head.len = value.range().start;
            }
            head.start = head.len;
            return Flow::Next;
        }
        if class == Class::Priority {
            head.priorities |= head.priority.replace(value).is_some();
        }
        if never_indexed {
            // The byte after the colon of a field with the mark is an HTAB, which `Fields` reads.
            head.bytes[self.name.range().end + 1] = b'\t';
        }
        if self.pair(*b"\r\n") {
            Flow::Next
        } else {
            self.head.refuse(Refusal::Capacity)
        }
    }

    /// Keeps the name at `name`, of the class `class`. The name of a pseudo-header field stays out of the head.
    #[inline(always)]
    fn named(&mut self, class: Class, name: Span) -> Flow {
        (self.class, self.name) = (class, name);
        if class.is_pseudo() {
            self.head.len = name.range().start;
            return Flow::Next;
        }
        if self.pair(*b": ") {
            Flow::Next
        } else {
            self.head.refuse(Refusal::Capacity)
        }
    }
}

impl Sink for Lines<'_> {
    const CLASSES: bool = true;

    #[inline(always)]
    fn room(&mut self, len: usize) -> Option<&mut [u8]> {
        if !self.reserve(len) {
            self.head.refuse(Refusal::Capacity);
            return None;
        }
        Some(&mut self.head.bytes[self.head.len..])
    }

    fn name(&mut self, name: Text<'_>) -> Flow {
        if self.head.refusal.is_some() {
            return Flow::Stop;
        }
        let Some(span) = self.put(name) else {
            return self.head.refuse(Refusal::Capacity);
        };
        match Class::of_name(self.head.part(span)) {
            Class::Malformed => self.head.refuse(Refusal::Malformed),
            class => self.named(class, span),
        }
    }

    fn value(&mut self, value: Text<'_>, never_indexed: bool) -> Flow {
        if self.head.refusal.is_some() {
            return Flow::Stop;
        }
        let Some(span) = self.put(value) else {
            return self.head.refuse(Refusal::Capacity);
        };
        self.take(self.class.with(self.head.part(span)), span, never_indexed)
    }

    #[inline(always)]
    fn line(&mut self, class: Class, name: Text<'_>, value: Text<'_>) -> Flow {
        if class == Class::Unknown {
            return match self.name(name) {
                Flow::Next => self.value(value, false),
                Flow::Stop => Flow::Stop,
            };
        }
        if self.head.refusal.is_some() {
            return Flow::Stop;
        }
        if !class.is_pseudo() {
            let Some(span) = self.put(name) else {
                return self.head.refuse(Refusal::Capacity);
            };
            if self.named(class, span) == Flow::Stop {
                return Flow::Stop;
            }
        }
        match self.put(value) {
            Some(span) => self.take(class, span, false),
            None => self.head.refuse(Refusal::Capacity),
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

/// The fields that RFC 9113, section 8.2.2, forbids, because they are specific to a connection.
/// `te` is allowed only with the value `trailers`.
const CONNECTION_FIELDS: [&[u8]; 5] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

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
