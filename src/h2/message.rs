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

use core::mem;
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

/// The place of a value in the bytes of a head: its end in the high half and its start in the low half. One store
/// writes it and one load reads it, also as an `Option`.
#[derive(Clone, Copy, Debug)]
struct Span(NonZeroU64);

impl Span {
    /// The place from `start` to `end` in a head, which has at most [`MAX`] bytes. An empty place at the start of the
    /// head is no place: a pseudo-header field has a value, and a field has its name before the value.
    #[inline(always)]
    fn new(start: usize, end: usize) -> Option<Self> {
        NonZeroU64::new((end as u64) << 32 | start as u64).map(Self)
    }

    #[inline(always)]
    const fn range(self) -> Range<usize> {
        let place = self.0.get();
        (place & 0xffff_ffff) as usize..(place >> 32) as usize
    }
}

/// The bit of `class` in a set of classes.
const fn bit(class: Class) -> u16 {
    1 << class as u16
}

/// The fields, which each section can have.
const FIELDS: u16 = bit(Class::Field) | bit(Class::Te) | bit(Class::Priority) | bit(Class::Length) | bit(Class::Host);

/// The classes that a line can still have after a line of each class. A pseudo-header field and `host` come one time,
/// and no pseudo-header field comes after a field.
static AFTER: [u16; Class::ALL.len()] = {
    let mut after = [0; Class::ALL.len()];
    let mut at = 0;
    while at < after.len() {
        let class = Class::ALL[at];
        after[at] = match class {
            Class::Host => FIELDS & !bit(class),
            _ if class.is_pseudo() => !bit(class),
            _ => FIELDS,
        };
        at += 1;
    }
    after
};

/// The facts of the lines of a section (RFC 9113, section 8): each line comes one time to
/// [`take`](Self::take), and then the whole section is checked. `V` is a value: its place in a received head, or
/// the bytes of a line to send.
pub(crate) struct Facts<V> {
    /// The classes that the next line can have, one bit for each.
    next: u16,
    status: Option<Status>,
    /// The values of `host`, `:method`, `:scheme`, `:authority`, `:path`, and `:protocol`.
    values: [Option<V>; 6],
    pub(crate) length: Option<u64>,
}

impl<V: Copy> Facts<V> {
    const fn new(section: Section) -> Self {
        let pseudos = match section {
            Section::Request => {
                bit(Class::Method)
                    | bit(Class::Scheme)
                    | bit(Class::Authority)
                    | bit(Class::Path)
                    | bit(Class::Protocol)
            }
            Section::Response => bit(Class::Status),
            Section::Trailers => 0,
        };
        Self {
            next: pseudos | FIELDS,
            status: None,
            values: [None; 6],
            length: None,
        }
    }

    /// Takes the line of `class`, whose value is `value`. `part` gives the bytes of a value. A class that the next line
    /// cannot have is malformed: one of another section, one that came before, or a pseudo-header field after a field.
    #[inline(always)]
    fn take<'a>(&mut self, class: Class, value: Option<V>, part: impl FnOnce(V) -> &'a [u8]) -> Result<(), Refusal> {
        if self.next & bit(class) == 0 {
            return Err(Refusal::Malformed);
        }
        self.next &= AFTER[class as usize];
        if let Some(place) = self.values.get_mut((class as usize).wrapping_sub(Class::Host as usize)) {
            *place = value;
        } else if class == Class::Length {
            // A `content-length` can come again with the same length.
            let length = value.and_then(|value| decimal(part(value))).ok_or(Refusal::Malformed)?;
            if *self.length.get_or_insert(length) != length {
                return Err(Refusal::Malformed);
            }
        } else if class == Class::Status {
            let status = value.and_then(|value| Status::parse(part(value)));
            self.status = Some(status.ok_or(Refusal::Malformed)?);
        }
        Ok(())
    }

    /// Checks the lines of a request together (RFC 9113, section 8.3.1), and gives its method. `part` gives the
    /// bytes of a value. Only a request with `extended` can have the pseudo-header field `:protocol` (RFC 8441,
    /// section 4).
    fn request<'a>(&self, extended: bool, part: impl Fn(V) -> &'a [u8]) -> Result<V, Refusal> {
        let [host, method, scheme, authority, path, protocol] = self.values;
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
                    && (authority.is_some() || host.is_some() || !web())
            }
            _ => false,
        };
        // The Host field gives the authority when the request has no `:authority`, and it must not name another one.
        let agrees = host.is_none_or(|host| match authority {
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
            facts.take(Class::of_name(line.name).with(line.value), Some(line.value), |value| {
                value
            })?;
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
/// The largest head.
const MAX: usize = i32::MAX as usize;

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
            max: max.min(MAX),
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

    /// Makes room in `head` for `more` bytes, or refuses the head when the memory for them is not available. It moves
    /// the lines to a larger room, in quarter steps, at most to the largest head. Out of line: a head that came back
    /// or that its prediction holds needs no growth.
    #[cold]
    #[inline(never)]
    fn grow(&mut self, head: &mut Head, more: usize) -> Flow {
        let need = head.len.saturating_add(more);
        let room = (need <= self.max).then(|| self.room(quarter(need).min(self.max)));
        let Some((mut bytes, charge)) = room.flatten() else {
            return head.refuse(Refusal::Capacity);
        };
        bytes[..head.len].copy_from_slice(head.bytes());
        (head.bytes, head.charge) = (bytes, charge);
        Flow::Next
    }

    /// The sink of the decode of a section into `head`.
    pub(crate) fn sink<'a>(&'a mut self, head: &'a mut Head) -> Lines<'a> {
        Lines { head, heads: self }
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

    /// The value of the pseudo-header field `class` of a request, or of `host`.
    fn value(&self, class: Class) -> Option<&[u8]> {
        self.facts.values[class as usize - Class::Host as usize].map(|span| self.part(span))
    }

    /// The decoded lines.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The method of a checked request.
    pub(crate) fn method(&self) -> Method<'_> {
        Method(self.value(Class::Method).unwrap_or_default())
    }

    /// The `:path`, or the `:authority` of a CONNECT request that has no `:path`.
    pub(crate) fn target(&self) -> Target<'_> {
        let path = self.value(Class::Path);
        Target(path.or_else(|| self.value(Class::Authority)).unwrap_or_default())
    }

    pub(crate) fn authority(&self) -> Option<Authority<'_>> {
        let host = || self.value(Class::Host);
        self.value(Class::Authority).or_else(host).map(Authority)
    }

    pub(crate) fn scheme(&self) -> Option<Scheme<'_>> {
        self.value(Class::Scheme).map(Scheme)
    }

    /// The `:protocol` of an extended CONNECT request (RFC 8441, section 4).
    pub(crate) fn protocol(&self) -> Option<&[u8]> {
        self.value(Class::Protocol)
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
}

impl Lines<'_> {
    /// Writes `parts` after the head, and gives their place, or `None` when it refuses the head.
    #[inline(always)]
    fn write<const N: usize>(&mut self, parts: [&[u8]; N]) -> Option<usize> {
        let len = parts.iter().map(|part| part.len()).sum();
        loop {
            let start = self.head.len;
            if let Some(mut room) = self.head.bytes.get_mut(start..).and_then(|room| room.get_mut(..len)) {
                for part in parts {
                    let (to, after) = room.split_at_mut(part.len());
                    put(to, part);
                    room = after;
                }
                self.head.len = start + len;
                return Some(start);
            }
            if self.heads.grow(self.head, len) == Flow::Stop {
                return None;
            }
        }
    }

    /// The bytes of `text` that the head does not hold yet: the bytes of a room are already in their place.
    #[inline(always)]
    fn text<'t>(&mut self, text: Text<'t>) -> &'t [u8] {
        match text {
            Text::Bytes(bytes) => bytes,
            Text::Room(len) => {
                self.head.len += len;
                &[]
            }
        }
    }

    /// Takes the line of `class`, whose value is the `len` bytes at `start`.
    #[inline(always)]
    fn take(&mut self, class: Class, start: usize, len: usize) -> Flow {
        let head = &mut *self.head;
        let (bytes, value) = (&head.bytes[..], Span::new(start, start + len));
        if let Err(refusal) = head.facts.take(class, value, move |value| &bytes[value.range()]) {
            return head.refuse(refusal);
        }
        if class.is_pseudo() {
            if class == Class::Status {
                // A response keeps only its fields: its status goes into its head as a number.
                head.len = start;
            }
            head.start = head.len;
        } else if class == Class::Priority {
            head.priorities |= mem::replace(&mut head.priority, value).is_some();
        }
        Flow::Next
    }
}

/// The bytes between the name and the value of a field. The byte after the colon of a field with the mark is an
/// HTAB, which [`Fields`] reads.
const fn colon(never_indexed: bool) -> &'static [u8] {
    if never_indexed { b":\t" } else { b": " }
}

impl Sink for Lines<'_> {
    const CLASSES: bool = true;

    #[inline(always)]
    fn room(&mut self, len: usize) -> Option<&mut [u8]> {
        if self.head.bytes.len() - self.head.len < len && self.heads.grow(self.head, len) == Flow::Stop {
            return None;
        }
        Some(&mut self.head.bytes[self.head.len..])
    }

    #[inline(always)]
    fn name(&mut self, class: Class, name: Text<'_>) -> Flow {
        if class.is_pseudo() {
            // The name of a pseudo-header field stays out of the head.
            return Flow::Next;
        }
        let name = self.text(name);
        self.write([name, b": "]).map_or(Flow::Stop, |_| Flow::Next)
    }

    #[inline(always)]
    fn value(&mut self, class: Class, value: Text<'_>, never_indexed: bool) -> Flow {
        if class == Class::Malformed {
            // A pseudo-header field, whose name stays out of the head, can have a malformed value.
            return self.head.refuse(Refusal::Malformed);
        }
        let (start, len) = (self.head.len, value.len());
        let value = self.text(value);
        let written = if class.is_pseudo() {
            self.write([value])
        } else {
            self.head.bytes[start - 2..start].copy_from_slice(colon(never_indexed));
            self.write([value, b"\r\n"])
        };
        match written {
            Some(_) => self.take(class, start, len),
            None => Flow::Stop,
        }
    }

    #[inline(always)]
    fn line(&mut self, class: Class, line: FieldLine<'_>) -> Flow {
        let start = if class.is_pseudo() {
            self.write([line.value])
        } else {
            self.write([line.name, colon(line.never_indexed), line.value, b"\r\n"])
                .map(|start| start + line.name.len() + 2)
        };
        match start {
            Some(start) => self.take(class, start, line.value.len()),
            None => Flow::Stop,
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

    fn name(&mut self, _class: Class, _name: Text<'_>) -> Flow {
        Flow::Stop
    }

    fn value(&mut self, _class: Class, _value: Text<'_>, _never_indexed: bool) -> Flow {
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
