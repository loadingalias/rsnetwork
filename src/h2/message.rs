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
//! [`Fields`] reads. A field that came never indexed has an HTAB in place of the space. The heads of a
//! connection share two regions, which the connection charged. A head that finds no room there has a
//! region of its own, which grows in quarter steps, and keeps the size and the charge of its bytes at
//! the end.

use core::ops::Range;

use rstypes::buffer::{Backing, Buffer as _, BufferMut as _, Lease, WriteLoan};
use rstypes::capacity::{Budget, Permit};

use crate::drive::{Error, Kind};
use crate::hpack::huffman::put;
use crate::hpack::table::quarter;
use crate::hpack::{Class, FieldLine, Flow, Sink, Text};
use crate::link::{Slots, TWO};
use crate::message::{Fields, Marks, charged, lease_charge, lease_size};
use crate::priority::Priority;
use crate::value::{Authority, Field, Method, MethodKind, Scheme, Status, Target, decimal};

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

/// The room of a head before the first section of its connection.
const FIRST: usize = 256;

/// The bytes of one region of [`Heads`], and the bytes that one step makes ready.
const REGION: usize = 8192;
const STEP: usize = 1024;

/// The regions that the received heads of one connection share. A head is a view of the bytes that its decode
/// wrote, so it costs no allocation and no charge of its own. A head that finds no room takes a region of its
/// own: the handlers that wait for long keep at most the regions of the connection, and their own heads.
pub(crate) struct Heads {
    slots: Slots,
    /// The free end of the region in use.
    rest: Option<Backing>,
    /// The largest head.
    max: usize,
    /// The size of the last head, and of the last trailer section.
    predicted: [usize; 2],
}

impl Heads {
    /// The regions of the heads of at most `max` bytes, which `budget` pays for.
    pub(crate) fn new(max: usize, budget: &Budget) -> Result<Self, Error> {
        Ok(Self {
            slots: Slots::new(TWO, REGION, budget)?,
            rest: None,
            max: max.min(u32::MAX as usize),
            predicted: [0; 2],
        })
    }

    /// Gives the memory of the regions back when the last head in them drops.
    pub(crate) fn rest(&mut self) {
        self.rest = None;
        self.slots.rest();
    }

    /// Whether the regions have their memory.
    pub(crate) fn holds(&self) -> bool {
        self.slots.holds()
    }

    /// A head of `section`, with room for the size of the last one. Refuses with [`Refusal::Capacity`] when
    /// `budget` or the allocator cannot pay for a region of its own.
    pub(crate) fn head(&mut self, section: Section, budget: &Budget) -> Result<Head, Refusal> {
        let predicted = self.predicted[usize::from(section == Section::Trailers)];
        let room = quarter(predicted.max(FIRST)).min(self.max);
        let (region, own) = match self.shared(room) {
            Some(region) => (region, None),
            None => own(room, self.max, budget).ok_or(Refusal::Capacity)?,
        };
        Ok(Head {
            region,
            own,
            len: 0,
            max: self.max,
            class: Class::Unknown,
            name: Span::EMPTY,
            start: 0,
            facts: Facts::new(section),
            priority: None,
            priorities: false,
            refusal: None,
        })
    }

    /// The free end of the region in use, or the next region, when it has `room` bytes.
    fn shared(&mut self, room: usize) -> Option<Backing> {
        let region = match self.rest.take_if(|rest| rest.capacity() >= room) {
            Some(rest) => rest,
            None => self.slots.acquire().ok()??,
        };
        ready(region, room)
    }

    /// Takes the bytes of `head` as one lease, and keeps the free end of its region. A region of one head keeps the
    /// charge of its capacity.
    fn lease(&mut self, head: &mut Head) -> Result<Lease, Refusal> {
        let region = core::mem::replace(&mut head.region, Backing::from(Vec::new()));
        self.predicted[usize::from(head.facts.section == Section::Trailers)] = head.len;
        let Some(mut charge) = head.own.take() else {
            let (lease, rest) = region.freeze_prefix(head.len).map_err(|_| Refusal::Capacity)?;
            self.rest = Some(rest);
            return Ok(lease);
        };
        let mut bytes = Vec::try_from(region).map_err(|_| Refusal::Capacity)?;
        bytes.truncate(head.len);
        let room = quarter(head.len.max(FIRST));
        if bytes.capacity() > room {
            bytes.shrink_to(room);
        }
        let kept = lease_size::<Permit>(bytes.capacity()).min(charge.amount());
        let charge = charge.split(kept).map_err(|_| Refusal::Capacity)?;
        charged(bytes, charge).ok_or(Refusal::Capacity)
    }
}

/// A region of `room` bytes for one head, with the charge of a head of `max` bytes, so a later growth needs no
/// charge.
fn own(room: usize, max: usize, budget: &Budget) -> Option<(Backing, Option<Permit>)> {
    let charge = lease_charge(max, budget)?;
    Some((Backing::from(zeros(room)?), Some(charge)))
}

/// `region` with its first `need` bytes ready, or `None` when it is smaller. A fill takes a step of [`STEP`], so a
/// connection with one small head writes to one page.
#[inline]
fn ready(region: Backing, need: usize) -> Option<Backing> {
    let ready = region.initialized();
    if ready >= need {
        return Some(region);
    }
    let mut region = WriteLoan::new(region);
    let more = (need.next_multiple_of(STEP) - ready).min(region.capacity());
    let filled = region.fill_with(|free| free[..more].write_filled(0));
    (ready + filled >= need).then(|| region.into_inner())
}

/// `len` zero bytes, or `None` with no memory for them.
fn zeros(len: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    bytes.resize(len, 0);
    Some(bytes)
}

/// A received header section, which its decode writes one line at a time into one region: the values of the
/// pseudo-header fields of a request, and then each field as `name: value` and CR LF. A line that a table kept
/// needs no check.
pub(crate) struct Head {
    /// The region: its first `len` bytes hold the head, and the bytes after them are its room.
    region: Backing,
    /// The charge of a region that only this head has.
    own: Option<Permit>,
    len: usize,
    /// The largest region.
    max: usize,
    /// The class of the name of the line in progress, and the place of that name.
    class: Class,
    name: Span,
    /// Where the fields start, after the pseudo-header fields.
    start: usize,
    facts: Facts<Span>,
    /// The value of the first `priority` field, and whether another one came.
    priority: Option<Span>,
    priorities: bool,
    refusal: Option<Refusal>,
}

impl Head {
    /// Whether the section is an interim response (RFC 9110, section 15.2).
    pub(crate) fn interim(&self) -> bool {
        self.facts.status.is_some_and(|status| status.code() < 200)
    }

    fn part(&self, span: Span) -> &[u8] {
        &self.region.bytes()[span.range()]
    }

    /// The sink of the decode of the section. `budget` pays for a head that outgrows its shared region.
    pub(crate) fn sink<'a>(&'a mut self, budget: &'a Budget) -> Lines<'a> {
        Lines { head: self, budget }
    }

    /// The priority that the `priority` fields of a request give (RFC 9218, section 5).
    pub(crate) fn priority(&self) -> Priority {
        match (self.priority, self.priorities) {
            (None, _) => Priority::DEFAULT,
            (Some(span), false) => Priority::of_lines([self.part(span)]),
            (Some(_), true) => {
                let fields = Fields {
                    block: &self.region.bytes()[self.start..self.len],
                    known_remaining: 0,
                    marks: Marks::Tab,
                };
                Priority::of_lines(fields.named(b"priority").map(|field| field.value()))
            }
        }
    }

    /// Takes the checked request (RFC 9113, section 8.3.1) from a region of `heads`. Only a server that enabled
    /// extended CONNECT, as `extended` says, has the pseudo-header field `:protocol`.
    pub(crate) fn request(&mut self, extended: bool, heads: &mut Heads) -> Result<Request, Refusal> {
        self.refusal.map_or(Ok(()), Err)?;
        let method = self.facts.request(extended, |span| self.part(span))?;
        let [_, scheme, authority, path, protocol] = self.facts.pseudos;
        let authority = authority.or(self.facts.host);
        let start = if self.facts.fields { self.start } else { self.len };
        Ok(Request {
            method,
            target: path.or(authority).unwrap_or(method),
            authority,
            scheme,
            protocol: protocol.unwrap_or(Span::EMPTY),
            fields: Span::new(start, self.len),
            length: self.facts.length,
            early: false,
            bytes: heads.lease(self)?,
        })
    }

    /// Takes the checked response, interim or final (RFC 9113, section 8.3.2).
    pub(crate) fn response(&mut self, heads: &mut Heads) -> Result<Response, Refusal> {
        self.refusal.map_or(Ok(()), Err)?;
        let (status, length) = self.facts.response()?;
        Ok(Response {
            bytes: heads.lease(self)?,
            status,
            length,
        })
    }

    /// Takes the checked trailer section, as `name: value` and CR LF (RFC 9113, section 8.1).
    pub(crate) fn trailers(&mut self, heads: &mut Heads) -> Result<Lease, Refusal> {
        self.refusal.map_or(Ok(()), Err)?;
        heads.lease(self)
    }

    fn refuse(&mut self, refusal: Refusal) -> Flow {
        self.refusal.get_or_insert(refusal);
        Flow::Stop
    }
}

/// The lines of a section, which its decode writes into `head`.
pub(crate) struct Lines<'a> {
    head: &'a mut Head,
    budget: &'a Budget,
}

impl Lines<'_> {
    /// Whether the region has `more` bytes of room after the head, after a growth when it needs
    /// one.
    #[inline(always)]
    fn reserve(&mut self, more: usize) -> bool {
        let need = self.head.len + more;
        need <= self.head.region.initialized() || self.grow(need)
    }

    /// Makes more of the region ready, or moves the head to a larger region of its own, in quarter steps, at most to
    /// `max`. Out of line: a head that its prediction holds needs none.
    #[cold]
    #[inline(never)]
    fn grow(&mut self, need: usize) -> bool {
        let head = &mut *self.head;
        if need > head.max {
            return false;
        }
        if need <= head.region.capacity() {
            let region = core::mem::replace(&mut head.region, Backing::from(Vec::new()));
            return ready(region, need).map(|region| head.region = region).is_some();
        }
        let room = quarter(need).clamp(need, head.max);
        let region = match head.own.take() {
            Some(charge) => zeros(room).map(|bytes| (Backing::from(bytes), Some(charge))),
            None => own(room, head.max, self.budget),
        };
        let Some((mut region, charge)) = region else {
            return false;
        };
        region.bytes_mut()[..head.len].copy_from_slice(&head.region.bytes()[..head.len]);
        (head.region, head.own) = (region, charge);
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
                let bytes = self.head.region.bytes_mut();
                put(&mut bytes[start..middle], first);
                put(&mut bytes[middle..end], second);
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
        head.region.bytes_mut()[head.len..head.len + 2].copy_from_slice(&pair);
        head.len += 2;
        true
    }

    /// Takes the line of `class`, whose value is at `value`, after its name when it is a field.
    #[inline(always)]
    fn take(&mut self, class: Class, value: Span, never_indexed: bool) -> Flow {
        let head = &mut *self.head;
        if let Err(refusal) = head.facts.take(class, value, &head.region.bytes()[value.range()]) {
            return head.refuse(refusal);
        }
        if class.is_pseudo() {
            if class == Class::Status {
                // A response keeps only its fields: its status goes into its head as a number.
                head.len = value.start as usize;
            }
            return Flow::Next;
        }
        if class == Class::Priority {
            head.priorities |= head.priority.replace(value).is_some();
        }
        if never_indexed {
            // The byte after the colon of a field with the mark is an HTAB, which `Fields` reads.
            head.region.bytes_mut()[head.name.end as usize + 1] = b'\t';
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
        let head = &mut *self.head;
        (head.class, head.name) = (class, name);
        if class.is_pseudo() {
            head.len = name.start as usize;
            return Flow::Next;
        }
        if !head.facts.fields {
            head.start = name.start as usize;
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
            return None;
        }
        Some(&mut self.head.region.bytes_mut()[self.head.len..])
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
        self.take(self.head.class.with(self.head.part(span)), span, never_indexed)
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
