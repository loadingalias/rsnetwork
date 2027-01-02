//! Admission and ordered output for the three critical streams and each request.

use core::mem;
use core::num::{NonZeroU32, NonZeroU64};
use std::collections::VecDeque;

use super::connection::{Code, Connection, Error, Limits, Phase, ROOM, copy, empty, misuse, send_priority};
use super::frame::{Header, Kind};
use crate::buffer::{Buffer as _, Lease, WriteLoan};
use crate::capacity::{Budget, Permit};
use crate::diagnostic::qlog::{H3Fields, H3Frame, Initiator};
use crate::drive::{grow, places};
use crate::h2::message::{Facts, Section};
use crate::hpack::waited;
use crate::link::Slots;
use crate::message::{LEASE_REFUSED, charged, lease_charge, lease_size, region};
use crate::priority::Priority;
use crate::qpack::FieldLine;
use crate::quic::{self, ACK_WAIT, StreamId, frame::Direction, packet::Side};
use crate::time::{Deadline, Instant};
use crate::value::MethodKind;
use crate::varint;

pub(super) const CONTROL: usize = 0;
pub(super) const ENCODER: usize = 1;
pub(super) const DECODER: usize = 2;
/// The unidirectional streams that each end opens first (RFC 9114, section 6.2).
pub(super) const CRITICAL_STREAMS: usize = 3;
/// The QUIC urgencies in use: 0 for the critical streams, and those of [`send_priority`].
pub(super) const URGENCIES: usize = 9;
const PREFIX_ROOM: usize = HEADER + 22;
/// The room of the header of a frame: its type and its length, two variable-length integers.
pub(super) const HEADER: usize = 16;
/// A body of at most this many bytes goes as a copy after its field section, in one region and one STREAM frame.
const COPIED: usize = 1024;
pub(super) const REQUEST_PRIORITY: quic::Priority = send_priority(Priority::DEFAULT);

struct Critical {
    id: Option<StreamId>,
    /// The bytes that wait for [`Connection::flush`].
    bytes: WriteLoan<Vec<u8>>,
    /// The bytes wait for room, or for [`Output::feedback`].
    waiting: bool,
    /// The bytes before are not in a packet yet: the next ones wait, and go in one region. The bytes of
    /// the encoder wait only until QUIC has those before, because the field sections need them.
    busy: bool,
    staged: u64,
    acknowledged: u64,
    _charge: Permit,
}
impl Critical {
    fn new(cap: usize, budget: &Budget) -> Result<Self, Error> {
        Ok(Self {
            id: None,
            bytes: WriteLoan::new(Vec::new()),
            waiting: false,
            busy: false,
            staged: 0,
            acknowledged: 0,
            _charge: lease_charge(cap, budget).ok_or(ROOM)?,
        })
    }
}
struct Write {
    id: StreamId,
    first: Lease,
    second: Option<Lease>,
    fin: bool,
}

pub(super) struct Output {
    critical: [Critical; CRITICAL_STREAMS],
    /// The room of the bytes that wait for each critical stream: [`Limits::control_bytes`].
    room: usize,
    writes: VecDeque<Write>,
    _places: Permit,
    attempts: usize,
    storage_reserve: usize,
    flow_reserve: u64,
    /// Encoder-stream bytes promised to field sections and not yet admitted to QUIC.
    encoder_pending: u64,
    encoder_room: usize,
    /// A slot of [`HEADER`] bytes for each place of `writes`: for the header of a DATA frame, and
    /// for a few bytes of a critical stream. Other bytes copy into a region of their own.
    headers: Slots,
    /// The part of the budget that only the frames of this connection use, while the budget is
    /// full: it has room for one frame of [`Limits::control_bytes`]. The units of a frame come
    /// back when the peer acknowledged it.
    reserve: Budget,
    _reserve: Permit,
    /// The units of a frame that found no room, until the reserve has them.
    starved: Option<u64>,
    /// The request whose frame left the queue in the last turn, for [`Connection::went`].
    went: Option<StreamId>,
    /// The time at which the bytes of the decoder stream go alone. A packet of these bytes makes the peer
    /// send an ACK, so they go with the next frame of a request, or with the ACK that waited as long.
    pub(super) feedback: Option<Deadline>,
}
impl Output {
    pub(super) fn new(limits: Limits, budget: &Budget) -> Result<Self, Error> {
        let count = limits.requests.checked_add(CRITICAL_STREAMS).ok_or(ROOM)?;
        let slots = u32::try_from(count).ok().and_then(NonZeroU32::new).ok_or(ROOM)?;
        let units = NonZeroU64::new(lease_size::<Permit>(limits.control_bytes)).ok_or(ROOM)?;
        let charge = budget.reserve(units.get().saturating_add(Budget::ALLOCATION_BYTES));
        Ok(Self {
            critical: [
                Critical::new(limits.control_bytes, budget)?,
                Critical::new(limits.control_bytes, budget)?,
                Critical::new(limits.control_bytes, budget)?,
            ],
            room: limits.control_bytes,
            writes: VecDeque::new(),
            _places: places::<Write>(count, budget).ok_or(ROOM)?,
            attempts: 0,
            storage_reserve: 0,
            flow_reserve: 0,
            encoder_pending: 0,
            encoder_room: 0,
            headers: Slots::new(slots, HEADER, budget)?,
            _reserve: charge.map_err(|_| ROOM)?,
            reserve: Budget::try_new(units).map_err(|_| ROOM)?,
            starved: None,
            went: None,
            feedback: None,
        })
    }
    /// A frame of `bytes` bytes found no room. Gives `false` when the reserve can hold it: then
    /// [`Connection::regained`] tells when. Refuses a larger frame.
    fn starve(&mut self, bytes: usize) -> Result<bool, Error> {
        let units = lease_size::<Permit>(bytes);
        if units > self.reserve.bound() {
            return Err(ROOM.into());
        }
        self.starved = Some(units);
        Ok(false)
    }
    /// The credit of the connection that no request uses.
    fn request_reserve(&self) -> u64 {
        self.flow_reserve.saturating_add(self.encoder_pending)
    }
    pub(super) fn started(&self) -> bool {
        self.critical[DECODER].id.is_some()
    }
    pub(super) fn critical(&self, id: StreamId) -> Option<usize> {
        self.critical.iter().position(|c| c.id == Some(id))
    }
    /// The bytes that wait for critical stream `k`. The first call takes their memory, and they have no
    /// room when the allocator refuses it.
    pub(super) fn loan(&mut self, k: usize) -> &mut WriteLoan<Vec<u8>> {
        let loan = &mut self.critical[k].bytes;
        let mut bytes = Vec::new();
        if loan.capacity() == 0 && bytes.try_reserve_exact(self.room).is_ok() {
            *loan = WriteLoan::new(bytes);
        }
        loan
    }
    /// Whether the output can hold a write of each critical stream and of `requests` requests.
    pub(super) fn grow(&mut self, requests: usize, limit: usize) -> bool {
        grow(&mut self.writes, CRITICAL_STREAMS + requests, CRITICAL_STREAMS + limit)
    }
    /// Whether the output has memory that a rest gives back.
    pub(super) fn holds(&self) -> bool {
        self.headers.holds() || self.critical.iter().any(|c| c.bytes.capacity() > 0)
    }
    /// Gives back the memory that no write uses. The writes of the critical streams keep their places.
    pub(super) fn rest(&mut self) {
        self.headers.rest();
        for c in &mut self.critical {
            if c.bytes.filled().is_empty() {
                c.bytes = WriteLoan::new(Vec::new());
            }
        }
        let mut writes = VecDeque::new();
        if self.writes.is_empty() && grow(&mut writes, CRITICAL_STREAMS, CRITICAL_STREAMS) {
            self.writes = writes;
        }
    }
    pub(super) fn ack(&mut self, id: StreamId, offset: u64) {
        if let Some(k) = self.critical(id) {
            self.critical[k].acknowledged = offset;
        }
    }
    /// The bytes of stream `id` are in a packet: the next ones of a critical stream can go.
    pub(super) fn sent(&mut self, id: StreamId) {
        if let Some(k) = self.critical(id) {
            self.critical[k].busy = false;
        }
    }
    pub(super) fn wake(&mut self) {
        self.attempts = self.writes.len();
    }
    pub(super) fn more(&self) -> bool {
        self.attempts > 0
            || self
                .critical
                .iter()
                .any(|c| !c.busy && !c.waiting && !c.bytes.filled().is_empty())
    }
    fn push(&mut self, w: Write) {
        assert!(self.writes.len() < self.writes.capacity());
        self.writes.push_back(w);
        self.wake();
    }
}

impl Connection {
    pub(super) fn start(&mut self, q: &mut quic::Connection) -> Result<(), Error> {
        if q.protocol() != Some(b"h3") {
            return Err(misuse("HTTP/3 requires the negotiated ALPN name h3"));
        }
        if q.streams_left(Direction::Unidirectional) < CRITICAL_STREAMS as u64 {
            return Err(Code::StreamCreation.into());
        }
        if !self.out.grow(0, self.limits.requests) {
            return Err(ROOM.into());
        }
        let limit = usize::try_from(q.local_limits().send_bytes_max).unwrap_or(usize::MAX);
        self.out.storage_reserve = (limit / 4).max(usize::from(limit >= 2)).min(self.limits.control_bytes);
        for (k, prefix) in [(CONTROL, 0), (ENCODER, 2), (DECODER, 3)] {
            let stream = q.open_early(Direction::Unidirectional)?.ok_or(Code::StreamCreation)?;
            q.set_priority(
                stream,
                quic::Priority {
                    urgency: 0,
                    incremental: true,
                },
            )?;
            self.out.critical[k].id = Some(stream);
            if self.out.loan(k).fill_from(&[prefix]) == 0 {
                return Err(ROOM.into());
            }
            self.log(|trace, now| trace.h3_stream(now, Initiator::Local, stream.get(), u64::from(prefix)));
        }
        self.out.encoder_pending = 1; // The encoder stream starts with its type.
        let mut payload = [0; 48];
        let mut len = 0;
        for (id, value) in self.limits.settings() {
            len += integer(&mut payload[len..], id);
            len += integer(&mut payload[len..], value);
        }
        let settings = &payload[..len];
        self.log(|trace, now| trace.h3_parameters(now, Initiator::Local, settings));
        self.control_frame(Kind::SETTINGS, settings, H3Fields::Settings(settings))?;
        self.refresh_credit(q)
    }
    /// Queues a frame of `kind` with `payload` on the control stream. The qlog shows `fields`.
    fn control_frame(&mut self, kind: Kind, payload: &[u8], fields: H3Fields<'_>) -> Result<(), Error> {
        let out = self.out.loan(CONTROL);
        let mut header = [0; HEADER];
        let n = Header {
            kind,
            len: payload.len() as u64,
        }
        .write(&mut header)
        .expect("a control header fits");
        if out.capacity() - out.filled().len() < n + payload.len() {
            return Err(ROOM.into());
        }
        out.fill_from(&header[..n]);
        out.fill_from(payload);
        if let Some(stream) = self.out.critical[CONTROL].id {
            self.log_frame(
                true,
                stream,
                &H3Frame {
                    type_id: kind.id(),
                    len: Some(payload.len() as u64),
                    fields,
                },
            );
        }
        Ok(())
    }

    /// Sends the response of request `id` with `priority` (RFC 9218): QUIC orders its stream by it
    /// from the next packet. A later PRIORITY_UPDATE of the client changes it again: the latest
    /// signal wins. Only a server sets it.
    pub fn prioritize(&mut self, q: &mut quic::Connection, id: StreamId, priority: Priority) -> Result<(), Error> {
        self.live()?;
        if self.side != Side::Server {
            return Err(misuse("a client asks for a priority with priority_update"));
        }
        let i = self.index(id)?;
        self.requests[i].prioritized = true;
        q.set_priority(id, send_priority(priority))?;
        Ok(())
    }

    /// Queues a PRIORITY_UPDATE on the control stream that asks the server to send the response
    /// of request `id` with `priority` (RFC 9218, section 7.2). Refuses with
    /// [`Kind::Overload`](crate::drive::Kind::Overload) before the critical streams start and while the
    /// control stream has no room: drive, and call again.
    pub fn priority_update(&mut self, id: StreamId, priority: Priority) -> Result<(), Error> {
        self.live()?;
        if self.side != Side::Client {
            return Err(misuse("a server sends no PRIORITY_UPDATE"));
        }
        self.index(id)?;
        if !self.out.started() {
            return Err(ROOM.into());
        }
        let field = priority.field();
        let value = field.value();
        let mut payload = [0; 8 + 8];
        let n = integer(&mut payload, id.get());
        let end = n + value.len();
        payload.get_mut(n..end).ok_or(ROOM)?.copy_from_slice(value);
        self.control_frame(
            Kind::PRIORITY_UPDATE,
            &payload[..end],
            H3Fields::Priority(id.get(), value),
        )
    }

    /// Opens a client request after the handshake and the start of the critical streams. A limit
    /// or GOAWAY gives `None`. No byte of the request is early data.
    pub fn open(&mut self, q: &mut quic::Connection) -> Result<Option<StreamId>, Error> {
        if self.side == Side::Client && q.peer_parameters().is_none() {
            return self.live().map(|()| None);
        }
        self.open_request(q)
    }

    /// Opens a client request as [`open`](Self::open) does, also before the handshake completes.
    /// The frames that go before then are early data (RFC 8470). They save one round trip, and
    /// **an attacker can replay them**: the server can then process the request more than one
    /// time, at any later time. Send only a request that the server can take again with no harm.
    ///
    /// The rules of [`quic::Connection::open_early`] say which connection can send early data. The
    /// next drive after this call starts its critical streams, so the first call gives `None`:
    /// drive, and call again. With no early data, the call gives `None` until the handshake
    /// completes.
    ///
    /// The request uses no setting of an earlier connection, so it is valid also when the server
    /// refuses the early data. QUIC then sends it again after the handshake.
    pub fn open_early(&mut self, q: &mut quic::Connection) -> Result<Option<StreamId>, Error> {
        self.start_early();
        self.open_request(q)
    }

    /// Lets the next drive start the critical streams with the early data of a client.
    pub(crate) fn start_early(&mut self) {
        self.early = true;
    }

    fn open_request(&mut self, q: &mut quic::Connection) -> Result<Option<StreamId>, Error> {
        self.live()?;
        if self.side != Side::Client {
            return Err(misuse("only an HTTP/3 client opens requests"));
        }
        if !self.out.started()
            || self.peer_goaway.is_some()
            || self.local_goaway.is_some()
            || self.requests.len() == self.limits.requests
        {
            return Ok(None);
        }
        self.grow()?;
        let id = q.open_early(Direction::Bidirectional)?;
        if let Some(id) = id {
            q.set_priority(id, REQUEST_PRIORITY)?;
            self.insert(id, self.requests.len());
        }
        Ok(id)
    }

    /// Queues request or response fields, an informational response, or trailers in message order.
    /// A refusal leaves the message and QPACK encoder unchanged. A queued frame must advance before the next write.
    pub fn headers(&mut self, id: StreamId, fields: &[FieldLine<'_>], end: bool) -> Result<(), Error> {
        self.lines(id, || fields.iter().copied(), end)
    }

    /// Queues a mounted handler's response head. Field bytes and sensitivity reach QPACK directly.
    #[cfg(feature = "http")]
    pub fn respond_http<B>(
        &mut self,
        id: StreamId,
        response: &crate::http::Response<B>,
        end: bool,
    ) -> Result<(), Error> {
        let code = response.status();
        crate::value::Status::try_from(code)?;
        let status = FieldLine::new(b":status", code.as_str().as_bytes());
        let fields = || {
            response.headers().iter().map(|(name, value)| FieldLine {
                name: name.as_str().as_bytes(),
                value: value.as_bytes(),
                never_indexed: value.is_sensitive(),
            })
        };
        self.lines(id, || core::iter::once(status).chain(fields()), end)
    }

    /// Queues the field section of `lines` on request `id`, as [`headers`](Self::headers) does.
    pub(crate) fn lines<'a, I: Iterator<Item = FieldLine<'a>>>(
        &mut self,
        id: StreamId,
        lines: impl Fn() -> I,
        end: bool,
    ) -> Result<(), Error> {
        Ok(self.try_lines(id, lines, end.then_some(&empty()))?.ok_or(ROOM)?)
    }

    /// Queues the field section of `lines` on request `id`, or gives `false` while the budget is
    /// full and the frames before it use the reserve: [`regained`](Self::regained) tells when to
    /// call again. `rest` ends the message: it is the whole body after the section, or empty.
    pub(crate) fn try_lines<'a, I: Iterator<Item = FieldLine<'a>>>(
        &mut self,
        id: StreamId,
        lines: impl Fn() -> I,
        rest: Option<&Lease>,
    ) -> Result<bool, Error> {
        self.live()?;
        let i = self.index(id)?;
        let r = &self.requests[i];
        if r.queued {
            return Err(ROOM.into());
        }
        let peer = self.peer.and_then(|s| s.field_section_bytes).unwrap_or(u64::MAX);
        let max = peer.min(self.limits.decoder.list_bytes as u64);
        let mut size = 0;
        for line in lines() {
            size = u64::saturating_add(size, 32)
                .saturating_add(line.name.len() as u64)
                .saturating_add(line.value.len() as u64);
            if size > max {
                return Err(ROOM.into());
            }
        }
        let bad = || misuse("invalid HTTP/3 fields or message sequence");
        let mut method = r.method;
        let next = match r.send {
            Phase::Head if self.side == Side::Client => {
                let facts = Facts::of(Section::Request, lines()).map_err(|_| bad())?;
                method = MethodKind::of(facts.method().map_err(|_| bad())?);
                Phase::Body(facts.length)
            }
            Phase::Head => {
                if r.recv == Phase::Head {
                    return Err(bad());
                }
                let facts = Facts::of(Section::Response, lines()).map_err(|_| bad())?;
                let (status, length) = facts.response().map_err(|_| bad())?;
                if (status.code() < 200 || status.code() == 204 || method.switches(status)) && facts.length.is_some() {
                    return Err(bad());
                }
                if status.code() < 200 {
                    Phase::Head
                } else {
                    Phase::Body(method.length(status, length))
                }
            }
            Phase::Body(None | Some(0)) => {
                Facts::of(Section::Trailers, lines()).map_err(|_| bad())?;
                Phase::Trailers
            }
            _ => return Err(bad()),
        };
        let body = rest.map_or(&[][..], Lease::bytes);
        if rest.is_some() {
            let last = if body.is_empty() {
                Ok(next)
            } else {
                next.data(body.len() as u64)
            };
            last.and_then(Phase::finish).map_err(|_| bad())?;
        }
        let needed = self.encoder.needed(lines());
        let cap = needed.checked_add(PREFIX_ROOM + HEADER).ok_or(ROOM)?;
        let mut copied = if body.len() <= COPIED { body } else { &[] };
        let found = region(cap.saturating_add(copied.len()), &self.budget).or_else(|| {
            // The reserve pays for the section only, so the body goes from its own region.
            copied = &[];
            region(cap, &self.out.reserve)
        });
        let Some((mut bytes, charge)) = found else {
            return self.out.starve(cap);
        };
        bytes.resize(PREFIX_ROOM, 0);
        let mut section = WriteLoan::new(bytes);
        let credit = self.out.encoder_room;
        let instructions = self.out.loan(ENCODER);
        let before = instructions.filled().len();
        let prefix = self
            .encoder
            .encode_with_credit(id.get(), lines(), &mut section, instructions, credit, needed)
            .expect("the field section has the encoder's required capacity");
        let added = instructions.filled().len() - before;
        self.out.encoder_room -= added;
        self.out.encoder_pending += added as u64;
        let mut bytes = section.into_inner();
        let field_bytes = bytes.len() - PREFIX_ROOM + prefix.bytes().len();
        self.log_queued(id, Kind::HEADERS, field_bytes);
        let mut header = [0; HEADER];
        let n = Header {
            kind: Kind::HEADERS,
            len: field_bytes as u64,
        }
        .write(&mut header)
        .expect("a bounded field section fits");
        let prefix_at = PREFIX_ROOM - prefix.bytes().len();
        let start = prefix_at - n;
        bytes[start..prefix_at].copy_from_slice(&header[..n]);
        bytes[prefix_at..PREFIX_ROOM].copy_from_slice(prefix.bytes());
        if !body.is_empty() {
            let n = Header {
                kind: Kind::DATA,
                len: body.len() as u64,
            }
            .write(&mut header)
            .expect("the length of a region fits");
            bytes.extend_from_slice(&header[..n]);
            bytes.extend_from_slice(copied);
            self.log_queued(id, Kind::DATA, body.len());
        }
        let Some(lease) = charged(bytes, charge) else {
            // The encoder already wrote its instructions for this section, which now never comes.
            self.closing = Some(Code::Internal);
            return Err(LEASE_REFUSED.into());
        };
        let first = lease
            .view(start..)
            .expect("the encoded header and fields share a region");
        let len = first.initialized() + body.len() - copied.len();
        self.out.push(Write {
            id,
            first,
            second: rest.filter(|_| copied.len() < body.len()).cloned(),
            fin: rest.is_some(),
        });
        let r = &mut self.requests[i];
        r.written += len as u64;
        r.queued = true;
        r.method = method;
        r.send = if rest.is_some() { Phase::End } else { next };
        Ok(true)
    }

    /// Logs a frame of `kind` with `len` bytes that this end queued on request `id`.
    fn log_queued(&self, id: StreamId, kind: Kind, len: usize) {
        let frame = H3Frame {
            type_id: kind.id(),
            len: Some(len as u64),
            fields: H3Fields::None,
        };
        self.log_frame(true, id, &frame);
    }

    /// Whether a frame found no room before and there is room for it now, so each request can send
    /// again.
    pub(crate) fn regained(&mut self) -> bool {
        let Output { starved, reserve, .. } = &mut self.out;
        starved.take_if(|units| reserve.available() >= *units).is_some()
    }

    /// The request whose frame QUIC took in the last turn, or dropped with its stream: its next frame
    /// has room.
    pub(crate) fn went(&mut self) -> Option<StreamId> {
        self.out.went.take()
    }

    /// Whether a frame waits for QUIC.
    pub(crate) fn waits(&self) -> bool {
        !self.out.writes.is_empty()
    }

    /// The bytes of request `id` in packets, and the limit of the peer that its next byte waits for, or `None`
    /// when it waits for no credit.
    pub(crate) fn starved(&self, q: &quic::Connection, id: StreamId) -> Option<(u64, u64)> {
        q.starved(id, self.out.request_reserve())
    }

    /// Queues one DATA frame of any length. Its payload keeps its original backing until QUIC
    /// releases it. QUIC takes the frame in parts as its send limit has room.
    pub fn data(&mut self, id: StreamId, data: &Lease, end: bool) -> Result<(), Error> {
        self.live()?;
        let i = self.index(id)?;
        let r = &self.requests[i];
        if r.queued {
            return Err(ROOM.into());
        }
        let len = data.initialized();
        let next = r
            .send
            .data(len as u64)
            .map_err(|_| misuse("DATA exceeds the declared length or is out of sequence"))?;
        if end {
            next.finish()
                .map_err(|_| misuse("the body does not match its content-length"))?;
        }
        let mut header = [0; HEADER];
        let n = Header {
            kind: Kind::DATA,
            len: len as u64,
        }
        .write(&mut header)
        .map_err(|_| ROOM)?;
        let budgets = [&self.budget, &self.out.reserve];
        let Some(first) = copy(&header[..n], &mut self.out.headers, budgets) else {
            self.out.starve(n)?;
            return Err(ROOM.into());
        };
        self.log_queued(id, Kind::DATA, len);
        self.out.push(Write {
            id,
            first,
            second: (len != 0).then(|| data.clone()),
            fin: end,
        });
        self.requests[i].written += (len + n) as u64;
        self.requests[i].queued = true;
        self.requests[i].send = if end { Phase::End } else { next };
        Ok(())
    }

    /// Sends a FIN after the last complete frame.
    pub fn finish(&mut self, id: StreamId) -> Result<(), Error> {
        self.live()?;
        let i = self.index(id)?;
        let r = &self.requests[i];
        if r.queued {
            return Err(ROOM.into());
        }
        r.send
            .finish()
            .map_err(|_| misuse("the HTTP/3 message is incomplete or already ended"))?;
        self.out.push(Write {
            id,
            first: empty(),
            second: None,
            fin: true,
        });
        self.requests[i].queued = true;
        self.requests[i].send = Phase::End;
        Ok(())
    }
    /// Starts graceful shutdown. Admitted requests can finish. The return value is the first excluded identifier.
    pub fn goaway(&mut self) -> Result<u64, Error> {
        self.live()?;
        if let Some(id) = self.local_goaway {
            return Ok(id);
        }
        if !self.out.started() {
            return Err(misuse("start the critical streams before GOAWAY"));
        }
        let id = if self.side == Side::Server {
            match self.highest {
                None => 0,
                Some(s) => s
                    .get()
                    .checked_add(4)
                    .filter(|id| *id <= varint::MAX)
                    .ok_or_else(|| misuse("the last request identifier has no GOAWAY successor"))?,
            }
        } else {
            0
        };
        let mut bytes = [0; 8];
        let n = integer(&mut bytes, id);
        self.control_frame(Kind::GOAWAY, &bytes[..n], H3Fields::Id(id))?;
        self.local_goaway = Some(id);
        Ok(id)
    }
    /// Whether all requests retired and the peer acknowledged the last critical-stream bytes, including GOAWAY.
    pub fn drained(&self) -> bool {
        self.local_goaway.is_some()
            && self.requests.is_empty()
            && self
                .out
                .critical
                .iter()
                .all(|c| c.bytes.filled().is_empty() && !c.busy && c.acknowledged >= c.staged)
    }

    /// Leaves connection credit for a GOAWAY and a decoder instruction, including their largest identifiers.
    pub(super) fn refresh_credit(&mut self, q: &quic::Connection) -> Result<(), Error> {
        const FEEDBACK_BYTES: u64 = 20;
        let available = q.connection_credit();
        // Learn a usable window even when the peer initially offers zero bytes.
        let quarter = if available >= 2 { (available / 4).max(1) } else { 0 };
        self.out.flow_reserve = self.out.flow_reserve.max(quarter.min(self.limits.control_bytes as u64));
        let id = self.out.critical[ENCODER].id.expect("the encoder stream is open");
        let available = available.saturating_sub(self.out.flow_reserve.min(FEEDBACK_BYTES));
        let room = q
            .stream_credit(id)?
            .min(available)
            .saturating_sub(self.out.encoder_pending);
        self.out.encoder_room = usize::try_from(room).unwrap_or(usize::MAX);
        Ok(())
    }

    pub(super) fn flush(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
        for k in [CONTROL, DECODER, ENCODER] {
            let Output {
                critical,
                writes,
                headers,
                reserve,
                feedback,
                ..
            } = &mut self.out;
            let c = &mut critical[k];
            if c.busy || c.bytes.filled().is_empty() {
                continue;
            }
            if k == DECODER {
                c.waiting = writes.is_empty() && !waited(feedback, ACK_WAIT, now);
                if c.waiting {
                    continue;
                }
                *feedback = None;
            }
            let id = c.id.expect("the critical streams started");
            let Some(first) = copy(c.bytes.filled(), headers, [&self.budget, reserve]) else {
                c.waiting = true;
                continue;
            };
            let mut bytes = mem::replace(&mut c.bytes, WriteLoan::new(Vec::new())).into_inner();
            bytes.clear();
            c.bytes = WriteLoan::new(bytes);
            c.waiting = false;
            c.staged = c
                .staged
                .checked_add(first.initialized() as u64)
                .ok_or(Code::ExcessiveLoad)?;
            c.busy = true;
            self.out.push(Write {
                id,
                first,
                second: None,
                fin: false,
            });
        }
        if self.out.attempts == 0 {
            return Ok(());
        }
        let Some(mut w) = self.out.writes.pop_front() else {
            return Ok(());
        };
        self.out.attempts -= 1;
        let critical = self.out.critical(w.id);
        let request = if critical.is_none() {
            Some(self.index(w.id)?)
        } else {
            None
        };
        // Cancellation leaves each queued write in place until its next turn.
        if let Some(i) = request
            && self.requests[i].settled
        {
            self.requests[i].queued = false;
            self.out.went = Some(w.id);
            return Ok(());
        }
        let (storage, flow) = match critical {
            Some(ENCODER) => (0, 0),
            Some(_) => (0, self.out.encoder_pending),
            None => (self.out.storage_reserve, self.out.request_reserve()),
        };
        let Some(room) = q.send_room(w.id, storage, flow)? else {
            // QUIC has stopped this direction. Its STOP_SENDING event discards this write.
            self.out.writes.push_back(w);
            return Ok(());
        };
        let len = w.first.initialized();
        let n = len.min(room);
        if n == 0 && len != 0 {
            self.out.writes.push_back(w);
            return Ok(());
        }
        let all = n == len && w.second.is_none();
        let data = w.first.view(..n).expect("a send prefix lies within its region");
        q.send(w.id, data, all && w.fin)?;
        if critical == Some(ENCODER) {
            self.out.encoder_pending -= n as u64;
            self.out.critical[ENCODER].busy = !all;
        }
        if all {
            if let Some(i) = request {
                self.requests[i].queued = false;
                self.out.went = Some(w.id);
            }
        } else {
            if n == len {
                w.first = w.second.take().expect("the frame has another region");
            } else {
                w.first.narrow(n..).expect("the unsent suffix lies in its region");
            }
            self.out.writes.push_back(w);
        }
        self.out.wake();
        Ok(())
    }
}
pub(super) fn integer(out: &mut [u8], value: u64) -> usize {
    let n = varint::len(value).expect("a checked HTTP/3 setting or stream ID fits");
    varint::write(out, value, n).expect("the integer has room");
    n
}
