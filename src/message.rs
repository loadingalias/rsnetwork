//! The message model that each protocol shares: the head of a received request and of a received
//! response, their fields, their version, and the stream of each exchange.
//!
//! A [`RequestHead`] and a [`ResponseHead`] have one meaning in each version. Their values are
//! the checked values of [`value`](crate::value), and their fields keep their order, also when a
//! name repeats. The version shows where the protocols differ:
//!
//! - **HTTP/1.1.** The head is a view of the received bytes, with no copy. The field names keep
//!   their case. [`RequestHead::h1`] and [`ResponseHead::h1`] give the facts that only HTTP/1.1
//!   has, such as persistence and `100 Continue`.
//! - **HTTP/2 and HTTP/3.** The connection decodes field sections with HPACK or QPACK into the head,
//!   which has its own charge. The field names are lowercase. Each field keeps the never-indexed mark
//!   of its line.
//!
//! A move of a head moves a pointer, and a clone shares it.
//!
//! [`length`](RequestHead::length) is the length of the body when the sender declared it, and
//! `None` when the body ends with its stream or with its last chunk.

use core::alloc::AllocError;
use core::fmt;
use core::ops::Deref;
use core::sync::atomic::{AtomicUsize, Ordering, fence};
use std::sync::Arc;

use rstypes::buffer::{Backing, Buffer as _, BufferMut as _, Lease};
use rstypes::capacity::{Budget, Permit};

use crate::drive::{Error, Kind};
use crate::h1::{self, RetainedRequest, RetainedResponse};
use crate::h2::message::Head;
use crate::value::{Authority, Field, Method, MethodKind, Scheme, Status, Target, TargetForm};

/// The version of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// HTTP/1.0 (RFC 9112, appendix C.2).
    Http10,
    /// HTTP/1.1 (RFC 9112).
    Http11,
    /// HTTP/2 (RFC 9113).
    Http2,
    /// HTTP/3 (RFC 9114).
    Http3,
}

/// The stream of one exchange on a connection: one request and its response.
///
/// On HTTP/2, it is the stream identifier of RFC 9113. On HTTP/1.1, the exchanges of a connection
/// count from 1, and one is open at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Stream(pub(crate) u64);

impl Stream {
    /// The number of the stream: the HTTP/2 stream identifier, or the count of the HTTP/1.1
    /// exchange.
    pub const fn id(self) -> u64 {
        self.0
    }
}

/// How the lines of a block of fields show the never-indexed mark.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Marks {
    /// HTTP/1.1 bytes as they came: no line has a mark, and the whitespace after a colon has no
    /// meaning.
    Absent,
    /// Lines that a decoder or an adapter wrote with one byte after each colon: a space, or an
    /// HTAB for a field with the mark.
    Tab,
}

/// An iterator over the field lines of a head or a trailer section, in their received order.
/// Repeated names stay as separate fields.
#[derive(Clone)]
pub struct Fields<'a> {
    /// The field lines that remain, each as `name: value` and CR LF. The parser or the decoder
    /// checked each of them.
    pub(crate) block: &'a [u8],
    /// The checked count. Zero with a nonempty block means the decoder did not supply a count.
    pub(crate) known_remaining: usize,
    pub(crate) marks: Marks,
}

/// Takes the first field of `block`, with its mark.
fn take<'a>(block: &mut &'a [u8], marks: Marks) -> Option<Field<'a>> {
    let line = *block;
    let field = h1::next_field(block)?;
    let marked = marks == Marks::Tab && line.get(field.name.len() + 1) == Some(&b'\t');
    Some(Field {
        never_indexed: marked,
        ..field
    })
}

impl<'a> Fields<'a> {
    /// The first remaining field with this name, ignoring ASCII case. Leaves the iterator in place.
    pub fn get(&self, name: &[u8]) -> Option<Field<'a>> {
        self.named(name).next()
    }

    /// All remaining fields with this name in wire order, ignoring ASCII case.
    pub fn named<'n>(&self, name: &'n [u8]) -> impl Iterator<Item = Field<'a>> + use<'a, 'n> {
        let (mut block, marks) = (self.block, self.marks);
        core::iter::from_fn(move || {
            while let Some(&byte) = block.get(name.len()) {
                // A match needs a colon at this offset. Only the first colon ends the name.
                if byte == b':' {
                    let field = take(&mut block, marks)?;
                    if field.name().eq_ignore_ascii_case(name) {
                        return Some(field);
                    }
                } else {
                    // A checked line ends at the first CR LF.
                    block = block.get(crate::value::field_text_len(block) + 2..)?;
                }
            }
            None
        })
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Field<'a>;

    fn next(&mut self) -> Option<Field<'a>> {
        let field = take(&mut self.block, self.marks)?;
        self.known_remaining = self.known_remaining.saturating_sub(1);
        Some(field)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let count = self.known_remaining;
        (count, (count != 0 || self.block.is_empty()).then_some(count))
    }

    fn count(self) -> usize {
        if self.known_remaining != 0 {
            return self.known_remaining;
        }
        // Each checked line has one LF.
        self.block.iter().filter(|&&byte| byte == b'\n').count()
    }
}

impl fmt::Debug for Fields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fields").finish_non_exhaustive()
    }
}

/// The head of a received request.
///
/// Its `Debug` output shows only the version and the length, because the method, the target,
/// and the fields are peer text.
#[derive(Clone)]
pub struct RequestHead(RequestForm);

#[derive(Clone)]
enum RequestForm {
    H1(Shared<RetainedRequest>),
    Multiplexed {
        head: Shared<Head>,
        version: Version,
        early: bool,
    },
}

#[cfg(feature = "http")]
impl AsRef<[u8]> for RequestForm {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::H1(head) => head.region.bytes(),
            Self::Multiplexed { head, .. } => head.bytes(),
        }
    }
}

impl RequestHead {
    /// The bytes of the head, which keep it alive.
    #[cfg(feature = "http")]
    pub(crate) fn backing(&self) -> bytes::Bytes {
        bytes::Bytes::from_owner(self.0.clone())
    }

    /// The head of an HTTP/1.1 request, in the place of `spare` when no other owner has it. Gives `None` when the
    /// allocator refuses its place.
    pub(crate) fn h1_form(head: RetainedRequest, spare: Option<Shared<RetainedRequest>>) -> Option<Self> {
        if let Some(mut spare) = spare
            && let Some(place) = spare.alone()
        {
            *place = head;
            return Some(Self(RequestForm::H1(spare)));
        }
        Some(Self(RequestForm::H1(Shared::try_new(head).ok()?)))
    }

    /// The memory of an HTTP/1.1 head, for the next one. It no longer views the received region.
    pub(crate) fn into_h1(self) -> Option<Shared<RetainedRequest>> {
        let RequestForm::H1(mut head) = self.0 else { return None };
        head.alone()?.region = Lease::from(&[][..]);
        Some(head)
    }

    /// The memory of an HTTP/2 or HTTP/3 head, for the next one.
    pub(crate) fn into_multiplexed(self) -> Option<Shared<Head>> {
        match self.0 {
            RequestForm::Multiplexed { head, .. } => Some(head),
            RequestForm::H1(_) => None,
        }
    }

    /// Moves an HTTP/1.1 head out of the received region that it views, when `budget` pays for its
    /// copy: a head that stays for long, as the one of a WebSocket, must not keep that region.
    pub(crate) fn detach(&mut self, budget: &Budget) {
        if let RequestForm::H1(head) = &mut self.0
            && let Some(head) = head.alone()
            && let Some(copy) = copied(head.region.bytes(), budget)
        {
            head.region = copy;
        }
    }

    /// The head of an HTTP/2 or HTTP/3 request. A part of it came as QUIC early data when `early` says so.
    pub(crate) fn multiplexed(head: Shared<Head>, version: Version, early: bool) -> Self {
        Self(RequestForm::Multiplexed { head, version, early })
    }

    /// The method. An unknown method stays as it is.
    pub fn method(&self) -> Method<'_> {
        match &self.0 {
            RequestForm::H1(head) => head.head().method(),
            RequestForm::Multiplexed { head, .. } => head.method(),
        }
    }

    /// The request target, in its exact bytes: on HTTP/2 and HTTP/3, the `:path`, and the authority of a
    /// CONNECT request that has no `:path`.
    pub fn target(&self) -> Target<'_> {
        match &self.0 {
            RequestForm::H1(head) => head.head().target(),
            RequestForm::Multiplexed { head, .. } => head.target(),
        }
    }

    /// The authority of the request: on HTTP/1.1, that of the target or of the Host field
    /// (RFC 9112, section 3.3), and on HTTP/2 and HTTP/3, the `:authority`, or else the Host field (RFC 9113,
    /// section 8.3.1). `None` when the request has none.
    pub fn authority(&self) -> Option<Authority<'_>> {
        match &self.0 {
            RequestForm::H1(head) => head.head().authority(),
            RequestForm::Multiplexed { head, .. } => head.authority(),
        }
    }

    /// The scheme of the target URI: on HTTP/2 and HTTP/3, the `:scheme`, and on HTTP/1.1, the scheme of an
    /// absolute-form target. `None` when the request does not give it.
    pub fn scheme(&self) -> Option<Scheme<'_>> {
        match &self.0 {
            RequestForm::H1(head) => match head.head().target().form() {
                TargetForm::Absolute { scheme, .. } => Some(scheme),
                _ => None,
            },
            RequestForm::Multiplexed { head, .. } => head.scheme(),
        }
    }

    /// The protocol that an extended CONNECT request of HTTP/2 or HTTP/3 asks for on its stream
    /// (RFC 8441, section 4), for example `websocket`, and `None` for each other request. An
    /// HTTP/1.1 request asks for a protocol with its `upgrade` field.
    pub fn protocol(&self) -> Option<&[u8]> {
        match &self.0 {
            RequestForm::H1(_) => None,
            RequestForm::Multiplexed { head, .. } => head.protocol(),
        }
    }

    /// The fields, in their received order. On HTTP/2 and HTTP/3, the pseudo-header fields are not fields:
    /// the other calls give their values.
    pub fn fields(&self) -> Fields<'_> {
        match &self.0 {
            RequestForm::H1(head) => head.head().fields(),
            RequestForm::Multiplexed { head, .. } => head.fields(),
        }
    }

    pub(crate) fn expects_continue(&self) -> bool {
        match &self.0 {
            RequestForm::H1(head) => head.head().expects_continue(),
            RequestForm::Multiplexed { head, .. } => head
                .fields()
                .named(b"expect")
                .any(|field| field.value().eq_ignore_ascii_case(b"100-continue")),
        }
    }

    /// The length of the body that the sender declared, or `None` when the body ends with its
    /// last chunk or with its stream.
    pub fn length(&self) -> Option<u64> {
        match &self.0 {
            RequestForm::H1(head) => head.head().framing().length(),
            RequestForm::Multiplexed { head, .. } => head.length(),
        }
    }

    /// The version of the request.
    pub fn version(&self) -> Version {
        match &self.0 {
            RequestForm::H1(head) => head.head().version(),
            RequestForm::Multiplexed { version, .. } => *version,
        }
    }

    /// Whether a part of the head came as QUIC early data, so **the request can be a replay** by an
    /// attacker (RFC 8470). Only an HTTP/3 server whose endpoint permits early data gives such a
    /// request, and the mark stays after the handshake.
    ///
    /// Act at once on a request that is safe to process more than one time, for example a read.
    /// For each other one, wait for the end of the handshake, or answer `425 (Too Early)`: the
    /// client then sends the request again after its handshake.
    pub fn is_early(&self) -> bool {
        match &self.0 {
            RequestForm::H1(_) => false,
            RequestForm::Multiplexed { early, .. } => *early,
        }
    }

    /// The HTTP/1.1 head, with the facts that only HTTP/1.1 has, or `None` on HTTP/2 and HTTP/3.
    pub fn h1(&self) -> Option<h1::RequestHead<'_>> {
        match &self.0 {
            RequestForm::H1(head) => Some(head.head()),
            RequestForm::Multiplexed { .. } => None,
        }
    }
}

impl fmt::Debug for RequestHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestHead")
            .field("version", &self.version())
            .field("length", &self.length())
            .finish_non_exhaustive()
    }
}

/// The head of a received final response.
///
/// Its `Debug` output shows only the version, the status, and the length, because the fields
/// are peer text.
#[derive(Clone)]
pub struct ResponseHead(ResponseForm);

#[derive(Clone)]
enum ResponseForm {
    H1(Shared<RetainedResponse>),
    /// The response to a request with this method.
    Multiplexed(Shared<Head>, Version, MethodKind),
}

#[cfg(feature = "http")]
impl AsRef<[u8]> for ResponseForm {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::H1(head) => head.region.bytes(),
            Self::Multiplexed(head, ..) => head.bytes(),
        }
    }
}

impl ResponseHead {
    /// The bytes of the head, which keep it alive.
    #[cfg(feature = "http")]
    pub(crate) fn backing(&self) -> bytes::Bytes {
        bytes::Bytes::from_owner(self.0.clone())
    }

    /// The head of an HTTP/1.1 response. Gives `None` when the allocator refuses its place.
    pub(crate) fn h1_form(head: RetainedResponse) -> Option<Self> {
        Some(Self(ResponseForm::H1(Shared::try_new(head).ok()?)))
    }

    /// The head of an HTTP/2 or HTTP/3 response.
    pub(crate) fn multiplexed(head: Shared<Head>, version: Version) -> Self {
        Self(ResponseForm::Multiplexed(head, version, MethodKind::Other))
    }

    /// The response to a request with `method`, which can change the length of the body.
    pub(crate) fn answering(mut self, answered: MethodKind) -> Self {
        if let ResponseForm::Multiplexed(_, _, method) = &mut self.0 {
            *method = answered;
        }
        self
    }

    /// The memory of an HTTP/2 or HTTP/3 head, for the next one.
    pub(crate) fn into_multiplexed(self) -> Option<Shared<Head>> {
        match self.0 {
            ResponseForm::Multiplexed(head, ..) => Some(head),
            ResponseForm::H1(_) => None,
        }
    }

    /// The status.
    pub fn status(&self) -> Status {
        match &self.0 {
            ResponseForm::H1(head) => head.head().status(),
            ResponseForm::Multiplexed(head, ..) => head.status(),
        }
    }

    /// The fields, in their received order. On HTTP/2 and HTTP/3, use `status` for the `:status` pseudo-header.
    pub fn fields(&self) -> Fields<'_> {
        match &self.0 {
            ResponseForm::H1(head) => head.head().fields(),
            ResponseForm::Multiplexed(head, ..) => head.fields(),
        }
    }

    /// The length of the body that the server declared, or `None` when the body ends with its
    /// last chunk, with its stream, or with the close of the connection. A response to HEAD, and
    /// a 204 or 304 response, has `Some(0)`.
    pub fn length(&self) -> Option<u64> {
        match &self.0 {
            ResponseForm::H1(head) => head.head().framing().length(),
            ResponseForm::Multiplexed(head, _, method) => method.length(head.status(), head.length()),
        }
    }

    /// The version of the response.
    pub fn version(&self) -> Version {
        match &self.0 {
            ResponseForm::H1(head) => head.head().version(),
            ResponseForm::Multiplexed(_, version, _) => *version,
        }
    }

    /// The HTTP/1.1 head, with the facts that only HTTP/1.1 has, or `None` on HTTP/2 and HTTP/3.
    pub fn h1(&self) -> Option<h1::ResponseHead<'_>> {
        match &self.0 {
            ResponseForm::H1(head) => Some(head.head()),
            ResponseForm::Multiplexed(..) => None,
        }
    }
}

impl fmt::Debug for ResponseHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseHead")
            .field("version", &self.version())
            .field("status", &self.status())
            .field("length", &self.length())
            .finish_non_exhaustive()
    }
}

/// A value in one allocation that its owners read, and that the last of them can write again.
#[derive(Debug)]
pub(crate) struct Shared<T>(Arc<T>);

impl<T> Shared<T> {
    /// The bytes of the allocation: the value and its two counts.
    pub(crate) const BYTES: usize = size_of::<([AtomicUsize; 2], T)>();

    pub(crate) fn try_new(value: T) -> Result<Self, AllocError> {
        Arc::try_new(value).map(Self)
    }

    /// The value for a write, when no other owner has it.
    #[expect(
        unsafe_code,
        reason = "`Arc::get_mut` locks the count of the weak owners, and here none can exist"
    )]
    pub(crate) fn alone(&mut self) -> Option<&mut T> {
        if Arc::strong_count(&self.0) != 1 {
            return None;
        }
        // Ordering: `Acquire` reads the drop of each earlier owner, so its reads come before the write.
        fence(Ordering::Acquire);
        // SAFETY: this is the only owner. The `Arc` never leaves this type, so it has no weak owner that makes
        // another one.
        Some(unsafe { Arc::get_mut_unchecked(&mut self.0) })
    }
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// The owner of the bytes of a lease: one region with its charge, a permit or a credit. The last
/// view of the lease drops it, which frees the bytes and releases their charge.
struct Charged<C> {
    bytes: Vec<u8>,
    _charge: C,
}

impl<C> AsRef<[u8]> for Charged<C> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// The charge of a lease of `len` bytes: the bytes, and the one allocation of its owner.
pub(crate) const fn lease_size<C>(len: usize) -> u64 {
    (len as u64).saturating_add(Lease::owner_layout::<Charged<C>>().size() as u64)
}

/// Charges `budget` for `len` bytes and the one allocation of the lease that they become.
pub(crate) fn lease_charge(len: usize, budget: &Budget) -> Option<Permit> {
    budget.reserve(lease_size::<Permit>(len)).ok()
}

/// An empty buffer with space for `len` bytes, and the charge of its lease.
pub(crate) fn region(len: usize, budget: &Budget) -> Option<(Vec<u8>, Permit)> {
    let charge = lease_charge(len, budget)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    Some((bytes, charge))
}

/// A copy of `data` in a region of its exact size, with its charge.
pub(crate) fn copied(data: &[u8], budget: &Budget) -> Option<Lease> {
    let (mut bytes, charge) = region(data.len(), budget)?;
    bytes.extend_from_slice(data);
    charged(bytes, charge)
}

/// A lease of `bytes`, which keeps `charge` until its last view drops. Gives `None` when the
/// allocator refuses the one allocation of the lease, which `charge` pays for: the bytes and the
/// charge then go.
pub(crate) fn charged<C: Send + Sync + 'static>(bytes: Vec<u8>, charge: C) -> Option<Lease> {
    let capacity = bytes.capacity();
    Lease::from_owner(Charged { bytes, _charge: charge }, capacity).ok()
}

/// Clear a head that contains credentials before its slot returns to the pool.
pub(crate) fn sensitive(mut head: Backing, budget: &Budget) -> Result<Lease, Error> {
    struct Sensitive {
        head: Backing,
        _charge: Permit,
    }

    impl AsRef<[u8]> for Sensitive {
        fn as_ref(&self) -> &[u8] {
            self.head.as_ref()
        }
    }

    impl Drop for Sensitive {
        fn drop(&mut self) {
            rscrypto::ct::zeroize(self.head.bytes_mut());
        }
    }

    let Ok(charge) = budget.reserve(Lease::owner_layout::<Sensitive>().size() as u64) else {
        rscrypto::ct::zeroize(head.bytes_mut());
        return Err(LEASE_REFUSED);
    };
    let size = head.allocation_size();
    Lease::from_owner(Sensitive { head, _charge: charge }, size).map_err(|_| LEASE_REFUSED)
}

/// The end of a connection whose allocator refused the lease of bytes that it had taken or sealed.
pub(crate) const LEASE_REFUSED: Error =
    Error::new(Kind::Overload, "the allocator refused the lease of a charged region");
