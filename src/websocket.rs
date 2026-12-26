//! WebSocket (RFC 6455) for clients and servers, with no I/O, on one stream of each version: an
//! HTTP/1.1 connection after its upgrade, and an extended CONNECT stream of HTTP/2 (RFC 8441) or of
//! HTTP/3 (RFC 9220).
//!
//! A server answers the request that opens a socket with [`Accept`], and a client sends it with
//! [`Opening`]. Then a [`Socket`] has the frames, the limits, and the closing handshake, on the body
//! calls of its [`Carrier`].
//!
//! - A [`Message`] is one region in the form in which a server sends it. So a server sends a
//!   received message back, or one message to each of its sockets, with no copy. A client copies the
//!   bytes that it sends one time, because it masks them.
//! - [`Limits::message_bytes`] bounds each received message, also in fragments. The memory of a
//!   message grows with the bytes that arrive, never with the length that the peer declares. A
//!   socket that waits for a message holds no region.
//! - A socket ends one time: after the closing handshake, with the [`Close`] of the peer, or with an
//!   error. An end of the stream with no Close frame is [`Kind::Partial`], and a breach of the
//!   protocol is [`Kind::Malformed`]. A peer that is silent for [`Limits::idle`] is
//!   [`Kind::Deadline`].
//!
//! The socket offers and takes no extension, and it sends each message in one frame.

mod opening;

use core::cmp::min;
use core::fmt;
use core::time::Duration;

use rstypes::buffer::{Buffer as _, Lease};
use rstypes::capacity::{Budget, Credit};
use rstypes::time::{Deadline, Instant};

use crate::body::Part;
use crate::drive::{Error, Kind, misuse, queued, seeded_here};
use crate::message::{LEASE_REFUSED, Stream, charged, lease_size, region};
#[cfg(feature = "tls")]
use crate::quic;
use crate::{client, server};

pub use opening::{Accept, Answer, Opening, Request};
pub use rscrypto::ChaCha20Rng;

/// The longest header of a frame: 2 bytes, a length of 8 bytes, and a key of 4 bytes.
const HEADER_MAX: usize = 14;
/// The longest header of a frame with no key, which a server sends.
const SERVER_HEADER_MAX: usize = 10;
/// The longest payload of a control frame (RFC 6455, section 5.5).
const CONTROL_MAX: usize = 125;
/// The longest time that a client waits for the end of the server after both Close frames. Chrome
/// waits as long.
const END_WAIT: Duration = Duration::from_secs(2);

/// The bit of the last frame of a message in the first byte, and of a key in the second byte.
const FLAG: u8 = 0x80;
const RESERVED: u8 = 0x70;

const CONTINUATION: u8 = 0;
pub(crate) const TEXT: u8 = 1;
pub(crate) const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

const NOTHING: &[u8] = b"";

/// The code of a Close frame (RFC 6455, section 7.4). The constants are the registered codes that a
/// socket sends or receives most. An application can send 3000 to 4999: 4000 to 4999 are private.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Code(pub u16);

impl Code {
    /// The purpose of the socket is complete.
    pub const NORMAL: Self = Self(1000);
    /// The server stops, or the user leaves the page.
    pub const GOING_AWAY: Self = Self(1001);
    /// The peer broke the protocol.
    pub const PROTOCOL_ERROR: Self = Self(1002);
    /// The endpoint cannot use the type of the data, for example a binary message.
    pub const UNSUPPORTED_DATA: Self = Self(1003);
    /// The Close frame of the peer had no code. No frame carries this code.
    pub const NO_STATUS: Self = Self(1005);
    /// The bytes of a message do not agree with its type, for example a text that is not UTF-8.
    pub const INVALID_DATA: Self = Self(1007);
    /// The message breaks the policy of the endpoint.
    pub const POLICY_VIOLATION: Self = Self(1008);
    /// The message is too long.
    pub const TOO_LARGE: Self = Self(1009);
    /// The endpoint has an error that stops the socket.
    pub const INTERNAL_ERROR: Self = Self(1011);

    /// Whether a frame can carry the code.
    const fn is_sent(self) -> bool {
        matches!(self.0, 1000..=1003 | 1007..=1014 | 3000..=4999)
    }
}

/// The Close frame of the peer. `Debug` shows only the code.
#[derive(Clone)]
pub struct Close {
    /// The code, or [`Code::NO_STATUS`].
    pub code: Code,
    /// The reason, of at most 123 bytes. It can be empty.
    pub reason: Box<str>,
}

impl fmt::Debug for Close {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Close")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

/// The limits of one socket.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest message that the socket takes, in bytes, also in fragments. A longer one closes
    /// the socket with [`Code::TOO_LARGE`] before its payload arrives.
    pub message_bytes: usize,
    /// The longest silence of the peer while a call waits for a message. After half of it, the
    /// socket sends a ping, which a peer that lives answers. After the other half with no byte, the
    /// socket ends with [`Kind::Deadline`]. The pings also keep a proxy between the peers from its
    /// idle timeout. `Duration::MAX` waits with no end and sends no ping.
    pub idle: Duration,
}

impl Limits {
    /// Messages of 1 MiB, and an idle time of 60 seconds.
    pub const DEFAULT: Self = Self {
        message_bytes: 1 << 20,
        idle: Duration::from_secs(60),
    };
}

/// One message: a text or bytes. A clone is one more view of the same region.
///
/// Its region also has the header of the frame that a server sends, so a server sends one message to
/// many sockets with no copy.
#[derive(Clone)]
pub struct Message {
    frame: Lease,
    /// The length of the header at the start of `frame`.
    header: usize,
}

impl Message {
    /// Copies `text` into a text message.
    pub fn text(text: impl AsRef<str>) -> Self {
        Self::new(TEXT, text.as_ref().as_bytes())
    }

    /// Copies `bytes` into a binary message.
    pub fn binary(bytes: impl AsRef<[u8]>) -> Self {
        Self::new(BINARY, bytes.as_ref())
    }

    fn new(opcode: u8, payload: &[u8]) -> Self {
        let mut frame = Vec::with_capacity(SERVER_HEADER_MAX + payload.len());
        let header = fill(&mut frame, opcode, payload, None);
        Self {
            frame: Lease::from(frame),
            header,
        }
    }

    /// The text of a text message, or `None` for a binary message.
    #[expect(unsafe_code, reason = "each text message was made from a text or checked as UTF-8")]
    pub fn as_text(&self) -> Option<&str> {
        // SAFETY: `text` copies a `str`, and `Incoming::complete` checked each byte of a received
        // text. Nothing changes the bytes of a lease.
        (self.opcode() == TEXT).then(|| unsafe { core::str::from_utf8_unchecked(self.bytes()) })
    }

    /// The bytes of the message: of its text, or of a binary message.
    pub fn bytes(&self) -> &[u8] {
        &self.frame.bytes()[self.header..]
    }

    /// The bytes of the message as a view of its region, with no copy.
    pub fn payload(&self) -> Lease {
        self.frame.view(self.header..).expect("the header is in the frame")
    }

    fn opcode(&self) -> u8 {
        self.frame.bytes()[0] & !FLAG
    }

    /// The frame of the message: as it is for a server, or a copy that the `key` of a client masks.
    pub(crate) fn encode(&self, key: Option<[u8; 4]>, budget: &Budget) -> Result<Lease, Error> {
        match key {
            None => Ok(self.frame.clone()),
            key => encode(self.opcode(), self.bytes(), key, budget),
        }
    }
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("text", &(self.opcode() == TEXT))
            .field("len", &self.bytes().len())
            .finish()
    }
}

/// Appends one whole frame to `frame`, which a client masks with `key`. Gives the length of the
/// header.
fn fill(frame: &mut Vec<u8>, opcode: u8, payload: &[u8], key: Option<[u8; 4]>) -> usize {
    let (header, len) = header(opcode, payload.len(), key);
    frame.extend_from_slice(&header[..len]);
    let start = frame.len();
    frame.extend_from_slice(payload);
    if let Some(key) = key {
        mask(&mut frame[start..], key);
    }
    len
}

/// The header of one whole frame, and its length.
fn header(opcode: u8, payload: usize, key: Option<[u8; 4]>) -> ([u8; HEADER_MAX], usize) {
    let mut header = [0; HEADER_MAX];
    header[0] = FLAG | opcode;
    let mut len = 2;
    match (u8::try_from(payload), u16::try_from(payload)) {
        (Ok(short), _) if payload <= CONTROL_MAX => header[1] = short,
        (_, Ok(short)) => {
            header[1] = 126;
            header[2..4].copy_from_slice(&short.to_be_bytes());
            len = 4;
        }
        _ => {
            header[1] = 127;
            header[2..10].copy_from_slice(&(payload as u64).to_be_bytes());
            len = 10;
        }
    }
    if let Some(key) = key {
        header[1] |= FLAG;
        header[len..len + 4].copy_from_slice(&key);
        len += 4;
    }
    (header, len)
}

/// Applies `key` to `bytes`: it masks them, or takes their mask off (RFC 6455, section 5.3). A key
/// of zeros, which each frame of a server has here, changes nothing.
fn mask(bytes: &mut [u8], key: [u8; 4]) {
    if key == [0; 4] {
        return;
    }
    let wide = u128::from(u32::from_ne_bytes(key)) * 0x0000_0001_0000_0001_0000_0001_0000_0001;
    let (blocks, rest) = bytes.as_chunks_mut::<16>();
    for block in blocks {
        *block = (u128::from_ne_bytes(*block) ^ wide).to_ne_bytes();
    }
    for (byte, key) in rest.iter_mut().zip(key.into_iter().cycle()) {
        *byte ^= key;
    }
}

/// The failure of a socket whose peer broke a rule: the code of the Close frame, and the error.
type Breach = (Code, Error);

const PROTOCOL: Breach = (
    Code::PROTOCOL_ERROR,
    Error::new(Kind::Malformed, "the peer broke the WebSocket protocol"),
);
const NOT_UTF8: Breach = (
    Code::INVALID_DATA,
    Error::new(Kind::Malformed, "the peer sent a text that is not UTF-8"),
);
const TOO_LARGE: Breach = (
    Code::TOO_LARGE,
    Error::new(Kind::Overload, "a message is longer than the limit of the socket"),
);
const REFUSED: Error = Error::new(Kind::Overload, "the budget refused a WebSocket frame");
const NO_ROOM: Breach = (Code::INTERNAL_ERROR, REFUSED);

const ENDED: Error = Error::new(Kind::Partial, "the stream ended with no Close frame");
const SILENT: Error = Error::new(Kind::Deadline, "the peer of the socket is silent");
const CLOSED: Error = Error::new(Kind::Cancelled, "the socket is closed");
const FULL: Error = Error::new(Kind::Overload, "the output has no room for a frame");

/// A received message that is not complete.
struct Incoming {
    opcode: u8,
    /// Room for the header of a server, and then the payload.
    bytes: Vec<u8>,
    charge: Credit,
    /// The length of the first bytes that are UTF-8.
    checked: usize,
}

impl Incoming {
    fn new(opcode: u8, budget: &Budget) -> Result<Self, Breach> {
        let mut charge = budget.credit(0);
        charge.charge(lease_size::<Credit>(0)).map_err(|_| NO_ROOM)?;
        Ok(Self {
            opcode,
            bytes: Vec::new(),
            charge,
            checked: SERVER_HEADER_MAX,
        })
    }

    /// The length of the payload.
    fn len(&self) -> usize {
        self.bytes.len().saturating_sub(SERVER_HEADER_MAX)
    }

    /// Takes `part` of a frame, whose key is `key`. At most `most` bytes of the message arrive from
    /// now on. The region doubles for each part that does not fit, so fragments cost less than two
    /// copies of each byte, and it never passes what the message needs.
    fn push(&mut self, part: &[u8], most: usize, key: [u8; 4]) -> Result<(), Breach> {
        let header = SERVER_HEADER_MAX.saturating_sub(self.bytes.len());
        let need = self.bytes.len() + header + part.len();
        if need > self.bytes.capacity() {
            let most = (self.bytes.len() + header).saturating_add(most);
            let capacity = need.max(2 * self.bytes.len()).min(most);
            let more = capacity - self.bytes.capacity();
            self.charge.charge(more as u64).map_err(|_| NO_ROOM)?;
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| NO_ROOM)?;
        }
        self.bytes.resize(self.bytes.len() + header, 0);
        let start = self.bytes.len();
        self.bytes.extend_from_slice(part);
        mask(&mut self.bytes[start..], key);
        if self.opcode == TEXT {
            match core::str::from_utf8(&self.bytes[self.checked..]) {
                Ok(_) => self.checked = self.bytes.len(),
                // The next part can complete the last character.
                Err(error) if error.error_len().is_none() => self.checked += error.valid_up_to(),
                Err(_) => return Err(NOT_UTF8),
            }
        }
        Ok(())
    }

    fn complete(mut self) -> Result<Message, Breach> {
        if self.opcode == TEXT && self.checked < self.bytes.len() {
            return Err(NOT_UTF8);
        }
        let (header, len) = header(self.opcode, self.len(), None);
        let start = SERVER_HEADER_MAX - len;
        self.bytes[start..SERVER_HEADER_MAX].copy_from_slice(&header[..len]);
        let region = charged(self.bytes, self.charge).ok_or(NO_ROOM)?;
        Ok(Message {
            frame: region.view(start..).expect("the region has room for the header"),
            header: len,
        })
    }
}

/// The received frame whose payload arrives.
struct Frame {
    opcode: u8,
    /// The frame is the last one of its message.
    last: bool,
    /// The bytes of the payload that did not arrive.
    left: usize,
    /// The key of the next byte, or zeros for a frame of a server.
    key: [u8; 4],
}

/// The place of a socket between its opening and its end.
#[derive(Clone, Copy)]
enum Phase {
    Open,
    /// This end sent its Close frame, and waits for the one of the peer.
    Closing,
    /// The socket has its end. The output that waits, and the end of this direction, are left.
    Ending(Result<(), Error>),
    /// This direction ended. A client waits [`END_WAIT`] for the end of the server, so its close
    /// cannot cut the last bytes of its own Close frame.
    Finished(Result<(), Error>),
    Over(Result<(), Error>),
}

/// What [`Socket::next`] gives.
#[derive(Clone, Debug)]
pub enum Received {
    /// A whole message.
    Message(Message),
    /// The closing handshake is complete, and the socket ended.
    Closed,
}

/// One WebSocket of a client or a server, with no I/O.
///
/// Call [`next`](Self::next) until the socket ends, also when the application only sends: it
/// answers each ping, and completes the closing handshake. The budget of the connection pays for
/// each frame and each message.
pub struct Socket {
    limits: Limits,
    /// The keys of the frames of a client. A server has none.
    keys: Option<Box<ChaCha20Rng>>,
    phase: Phase,
    /// The received bytes that wait.
    input: Lease,
    /// The header of the next frame, while it arrives.
    header: [u8; HEADER_MAX],
    header_len: usize,
    frame: Option<Frame>,
    /// The payload of the control frame that arrives.
    control: Vec<u8>,
    message: Option<Incoming>,
    /// The opcode and the payload of the control frame that waits for room in the output. A later
    /// one takes its place: only the last ping needs a pong (RFC 6455, section 5.5.3), and nothing
    /// goes after a Close.
    waiting: Option<(u8, Vec<u8>)>,
    close: Option<Close>,
    /// The time of the last byte of the peer, or of the ping after it.
    heard: Instant,
    pinged: bool,
    pub(crate) protocol: Option<Box<str>>,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socket")
            .field("client", &self.keys.is_some())
            .field("close", &self.close)
            .finish_non_exhaustive()
    }
}

impl Socket {
    /// The socket that opened at `now` with the subprotocol `protocol`. A client has `keys`.
    fn new(keys: Option<Box<ChaCha20Rng>>, limits: Limits, protocol: Option<&str>, now: Instant) -> Self {
        Self {
            limits,
            keys,
            phase: Phase::Open,
            input: NOTHING.into(),
            header: [0; HEADER_MAX],
            header_len: 0,
            frame: None,
            control: Vec::new(),
            message: None,
            waiting: None,
            close: None,
            heard: now,
            pinged: false,
            protocol: protocol.map(Box::from),
        }
    }

    /// The subprotocol that the server selected.
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Gives the next message, or the end of the socket, or `None` when it must wait for the peer or
    /// for the output. It also answers the pings and the Close frame of the peer.
    ///
    /// Refuses with [`Kind::Malformed`] after a breach of the protocol, with [`Kind::Overload`] after
    /// a message above the limit or the budget, and with [`Kind::Partial`] when the stream ended with
    /// no Close frame. The peer gets the code of the first two. A later call gives the same error.
    pub fn next(&mut self, carrier: &mut dyn Carrier, now: Instant) -> Result<Option<Received>, Error> {
        loop {
            match self.phase {
                Phase::Open | Phase::Closing => {
                    let message = self.receive(carrier.budget()).unwrap_or_else(|(code, error)| {
                        self.end(code, Err(error));
                        None
                    });
                    let sent = self.flush(carrier, now);
                    if let Some(message) = message {
                        return Ok(Some(Received::Message(message)));
                    }
                    if matches!(self.phase, Phase::Ending(_)) {
                        continue;
                    }
                    sent?;
                    if self.input.initialized() > 0 {
                        continue;
                    }
                    match carrier.next(now)? {
                        None => return Ok(None),
                        Some(Part::Data(data)) => {
                            self.input = data;
                            self.heard = now;
                            self.pinged = false;
                        }
                        Some(Part::End(_)) => self.phase = Phase::Over(Err(ENDED)),
                    }
                }
                Phase::Ending(end) => {
                    let finished = self
                        .flush(carrier, now)
                        .and_then(|sent| if sent { queued(carrier.finish(now)) } else { Ok(None) });
                    self.phase = match finished {
                        Ok(None) => return Ok(None),
                        Ok(Some(())) if self.keys.is_some() => {
                            self.heard = now;
                            Phase::Finished(end)
                        }
                        // The peer has the end, or takes no more bytes.
                        Ok(Some(())) | Err(_) => Phase::Over(end),
                    };
                }
                Phase::Finished(end) => match carrier.next(now) {
                    Ok(None) => return Ok(None),
                    Ok(Some(Part::Data(_))) => {}
                    Ok(Some(Part::End(_))) | Err(_) => self.phase = Phase::Over(end),
                },
                Phase::Over(end) => return end.map(|()| Some(Received::Closed)),
            }
        }
    }

    /// Queues `message` in one frame. Refuses with [`Kind::Overload`] while the output or the budget
    /// has no room: send again later. Refuses with [`Kind::Cancelled`] after a Close frame of either
    /// end.
    pub fn send(&mut self, carrier: &mut dyn Carrier, message: &Message, now: Instant) -> Result<(), Error> {
        let key = self.key()?;
        let frame = message.encode(key, carrier.budget())?;
        self.write(carrier, &frame, now)
    }

    /// Starts the closing handshake with `code` and `reason`: [`next`](Self::next) sends the Close
    /// frame, and gives [`Received::Closed`] after the one of the peer. It changes nothing after a
    /// Close frame of either end. Refuses with [`Kind::Misuse`] for a code that no frame can carry,
    /// and for a reason above 123 bytes.
    pub fn close(&mut self, code: Code, reason: &str) -> Result<(), Error> {
        if !code.is_sent() || reason.len() > CONTROL_MAX - 2 {
            return Err(misuse(
                "a Close frame carries a registered code or 3000 to 4999, and a reason of at most 123 bytes",
            ));
        }
        if matches!(self.phase, Phase::Open) {
            let payload = [&code.0.to_be_bytes()[..], reason.as_bytes()].concat();
            self.waiting = Some((CLOSE, payload));
            self.phase = Phase::Closing;
        }
        Ok(())
    }

    /// The Close frame of the peer, after it came.
    pub fn closed(&self) -> Option<&Close> {
        self.close.as_ref()
    }

    /// The time to call [`expire`](Self::expire), when no byte of the peer comes before it. `None`
    /// is never.
    pub fn deadline(&self) -> Option<Deadline> {
        let mut silence = self.limits.idle / 2;
        if matches!(self.phase, Phase::Finished(_)) {
            silence = min(silence, END_WAIT);
        }
        Some(Deadline::at(self.heard.checked_add(silence).ok()?))
    }

    /// Acts on the silence of the peer at `now`, after the [`deadline`](Self::deadline): sends a
    /// ping, or ends the socket and cancels its stream when the last ping has no answer. Then call
    /// [`next`](Self::next). Call it only after the connection took the bytes that arrived.
    pub fn expire(&mut self, carrier: &mut dyn Carrier, now: Instant) {
        if !self.is_silent(now) {
            return;
        }
        let end = match self.phase {
            Phase::Open if !self.pinged => {
                self.heard = now;
                self.pinged = true;
                self.waiting.get_or_insert((PING, Vec::new()));
                return;
            }
            Phase::Open | Phase::Closing => Err(SILENT),
            // The socket has its end, and only the peer did not end the stream.
            Phase::Ending(end) | Phase::Finished(end) | Phase::Over(end) => end,
        };
        self.phase = Phase::Over(end);
        carrier.cancel();
    }

    /// Starts the time of the peer again at `now`, when a call starts to wait after the
    /// [`deadline`](Self::deadline): bytes of the peer can wait in the transport since then.
    pub(crate) fn resume(&mut self, now: Instant) {
        if self.is_silent(now) {
            self.heard = now;
        }
    }

    fn is_silent(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|at| at.is_reached(now) == Ok(true))
    }

    /// The key of the next frame of a client, or `None` for a server.
    pub(crate) fn key(&mut self) -> Result<Option<[u8; 4]>, Error> {
        let Some(keys) = &mut self.keys else {
            return Ok(None);
        };
        seeded_here(keys)?;
        Ok(Some(keys.next_u32().to_ne_bytes()))
    }

    /// Queues `frame`, a whole frame of this end, as [`send`](Self::send) does.
    pub(crate) fn write(&mut self, carrier: &mut dyn Carrier, frame: &Lease, now: Instant) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Open) {
            return Err(CLOSED);
        }
        if !self.flush(carrier, now)? {
            return Err(FULL);
        }
        carrier.write(frame, now)
    }

    /// Writes the control frame that waits. Gives `false` while the output has no room for it.
    fn flush(&mut self, carrier: &mut dyn Carrier, now: Instant) -> Result<bool, Error> {
        let Some((opcode, payload)) = self.waiting.take() else {
            return Ok(true);
        };
        let key = self.key()?;
        let frame = encode(opcode, &payload, key, carrier.budget());
        let sent = queued(frame.and_then(|frame| carrier.write(&frame, now)))?.is_some();
        if !sent {
            self.waiting = Some((opcode, payload));
        }
        Ok(sent)
    }

    /// The socket has its `end`. When this end sent no Close frame, one with `code` goes out.
    fn end(&mut self, code: Code, end: Result<(), Error>) {
        if matches!(self.phase, Phase::Open) {
            let code = (code != Code::NO_STATUS).then_some(code.0.to_be_bytes());
            self.waiting = Some((CLOSE, code.into_iter().flatten().collect()));
        }
        self.phase = Phase::Ending(end);
        self.input = NOTHING.into();
        self.message = None;
    }

    /// Takes the frames of the input until a message is complete, a control frame waits, or the input
    /// or the socket ends.
    fn receive(&mut self, budget: &Budget) -> Result<Option<Message>, Breach> {
        loop {
            let input = self.input.bytes();
            let Some(current) = &mut self.frame else {
                let need = header_len(&self.header[..self.header_len]);
                if self.header_len == need {
                    self.frame = Some(self.open(budget)?);
                    self.header_len = 0;
                    continue;
                }
                let taken = min(need - self.header_len, input.len());
                if taken == 0 {
                    return Ok(None);
                }
                self.header[self.header_len..][..taken].copy_from_slice(&input[..taken]);
                self.header_len += taken;
                advance(&mut self.input, taken);
                continue;
            };
            let taken = min(current.left, input.len());
            if taken == 0 && current.left > 0 {
                return Ok(None);
            }
            let part = &input[..taken];
            if current.opcode >= CLOSE {
                let start = self.control.len();
                self.control.extend_from_slice(part);
                mask(&mut self.control[start..], current.key);
            } else {
                let message = self.message.as_mut().expect("a data frame has its message");
                let most = if current.last {
                    current.left
                } else {
                    self.limits.message_bytes - message.len()
                };
                message.push(part, most, current.key)?;
            }
            current.key.rotate_left(taken % 4);
            current.left -= taken;
            advance(&mut self.input, taken);
            if current.left > 0 {
                return Ok(None);
            }
            let (opcode, last) = (current.opcode, current.last);
            self.frame = None;
            if opcode >= CLOSE {
                let payload = core::mem::take(&mut self.control);
                self.answer(opcode, payload)?;
                if self.waiting.is_some() || matches!(self.phase, Phase::Ending(_)) {
                    return Ok(None);
                }
            } else if last && let Some(message) = self.message.take() {
                return message.complete().map(Some);
            }
        }
    }

    /// Checks the whole header of a frame (RFC 6455, section 5.2).
    fn open(&mut self, budget: &Budget) -> Result<Frame, Breach> {
        let [first, second, extended @ ..] = self.header;
        let (length, minimum, key) = match second & !FLAG {
            126 => (u64::from(u16::from_be_bytes(*prefix(&extended))), 126, 2),
            127 => (u64::from_be_bytes(*prefix(&extended)), 1 << 16, 8),
            short => (u64::from(short), 0, 0),
        };
        let (opcode, last) = (first & !FLAG & !RESERVED, first & FLAG != 0);
        let masked = second & FLAG != 0;
        let follows = match opcode {
            CONTINUATION => self.message.is_some(),
            TEXT | BINARY => self.message.is_none(),
            CLOSE | PING | PONG => last && length <= CONTROL_MAX as u64,
            _ => false,
        };
        // A client masks each frame, and a server none.
        if !follows || length < minimum || first & RESERVED != 0 || masked == self.keys.is_some() {
            return Err(PROTOCOL);
        }
        let left = usize::try_from(length).map_err(|_| TOO_LARGE)?;
        if opcode < CLOSE {
            let before = self.message.as_ref().map_or(0, Incoming::len);
            if left > self.limits.message_bytes.saturating_sub(before) {
                return Err(TOO_LARGE);
            }
            if self.message.is_none() {
                self.message = Some(Incoming::new(opcode, budget)?);
            }
        }
        Ok(Frame {
            opcode,
            last,
            left,
            key: if masked { *prefix(&extended[key..]) } else { [0; 4] },
        })
    }

    /// Acts on a whole control frame with `payload`.
    fn answer(&mut self, opcode: u8, payload: Vec<u8>) -> Result<(), Breach> {
        match opcode {
            PING if matches!(self.phase, Phase::Open) => self.waiting = Some((PONG, payload)),
            CLOSE => {
                let (code, reason) = match &payload[..] {
                    [] => (Code::NO_STATUS, &[][..]),
                    [high, low, reason @ ..] => (Code(u16::from_be_bytes([*high, *low])), reason),
                    [_] => return Err(PROTOCOL),
                };
                if !payload.is_empty() && !code.is_sent() {
                    return Err(PROTOCOL);
                }
                let reason = core::str::from_utf8(reason).map_err(|_| NOT_UTF8)?.into();
                self.close = Some(Close { code, reason });
                self.end(code, Ok(()));
            }
            _ => {}
        }
        Ok(())
    }
}

/// The length of the header that starts with `bytes`, or of its first part while they do not tell it.
fn header_len(bytes: &[u8]) -> usize {
    let &[_, second, ..] = bytes else {
        return 2;
    };
    let extended = match second & !FLAG {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + extended + usize::from(second >> 7) * 4
}

/// Takes `taken` bytes off the front of `input`. An empty view gives its region back.
fn advance(input: &mut Lease, taken: usize) {
    input.narrow(taken..).expect("the bytes are in the input");
    if input.initialized() == 0 {
        *input = NOTHING.into();
    }
}

/// The first `N` bytes of a part of a header, which has them.
fn prefix<const N: usize>(bytes: &[u8]) -> &[u8; N] {
    bytes.first_chunk().expect("a header has room for each of its parts")
}

/// One whole frame of `payload` in a region that `budget` pays for, which a client masks with `key`.
pub(crate) fn encode(opcode: u8, payload: &[u8], key: Option<[u8; 4]>, budget: &Budget) -> Result<Lease, Error> {
    let (mut frame, charge) = region(HEADER_MAX + payload.len(), budget).ok_or(REFUSED)?;
    fill(&mut frame, opcode, payload, key);
    charged(frame, charge).ok_or(LEASE_REFUSED)
}

mod sealed {
    pub trait Sealed {}
}
use sealed::Sealed;

/// The stream that carries a [`Socket`]: the body calls of one exchange, whose response changed its
/// protocol. An HTTP/1.1 client implements it, and so does each tuple of a connection, its QUIC
/// transport on HTTP/3, and a stream, for example `(&mut server, stream)`.
pub trait Carrier: Sealed {
    /// The budget of the connection.
    fn budget(&self) -> &Budget;
    /// The next received bytes, or the end of the stream.
    fn next(&mut self, now: Instant) -> Result<Option<Part>, Error>;
    /// Queues `data` with no copy, or refuses with [`Kind::Overload`] while the output has no room.
    fn write(&mut self, data: &Lease, now: Instant) -> Result<(), Error>;
    /// Ends the direction of this end, or refuses as [`write`](Self::write) does.
    fn finish(&mut self, now: Instant) -> Result<(), Error>;
    /// Ends the stream at once, in both directions.
    fn cancel(&mut self);
}

impl Sealed for client::Http1 {}
impl Carrier for client::Http1 {
    fn budget(&self) -> &Budget {
        Self::budget(self)
    }

    fn next(&mut self, now: Instant) -> Result<Option<Part>, Error> {
        Self::next(self, now)
    }

    fn write(&mut self, data: &Lease, now: Instant) -> Result<(), Error> {
        Self::write(self, data, now)
    }

    fn finish(&mut self, now: Instant) -> Result<(), Error> {
        Self::finish(self, now)
    }

    fn cancel(&mut self) {
        Self::cancel(self);
    }
}

/// Implements [`Carrier`] for a stream of `$core`, with its QUIC transport on HTTP/3. `$owner` is
/// the place in the tuple of the one that has the budget, and `$finish` the call that ends a stream.
macro_rules! carrier {
    ($owner:tt, $core:ty, $finish:ident $(, $quic:ident: $transport:ty)?) => {
        impl Sealed for (&mut $core, $(&mut $transport,)? Stream) {}
        impl Carrier for (&mut $core, $(&mut $transport,)? Stream) {
            fn budget(&self) -> &Budget {
                self.$owner.budget()
            }

            fn next(&mut self, now: Instant) -> Result<Option<Part>, Error> {
                let (core, $($quic,)? stream) = self;
                core.next($($quic,)? *stream, now)
            }

            fn write(&mut self, data: &Lease, now: Instant) -> Result<(), Error> {
                let (core, $($quic,)? stream) = self;
                core.write($($quic,)? *stream, data, now)
            }

            fn finish(&mut self, now: Instant) -> Result<(), Error> {
                let (core, $($quic,)? stream) = self;
                core.$finish($($quic,)? *stream, now)
            }

            fn cancel(&mut self) {
                let (core, .., stream) = self;
                core.cancel(*stream);
            }
        }
    };
}
carrier!(0, server::Http, finish_socket);
carrier!(0, client::Http2, finish);
#[cfg(feature = "tls")]
carrier!(1, server::Http3, finish, quic: quic::Connection);
#[cfg(feature = "tls")]
carrier!(1, client::Http3, finish, quic: quic::Connection);
