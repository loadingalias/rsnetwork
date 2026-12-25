//! gRPC calls on the HTTP/2 client, with no I/O: the
//! [gRPC protocol over HTTP/2](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md).
//!
//! A [`Call`] is one stream of a [`client::Http2`](crate::client::Http2). It writes the request
//! head of gRPC, puts the 5-byte prefix before each message, and reads the messages and the final
//! [`Status`] of the response. A message is bytes: the codec, for example Protocol Buffers, is the
//! choice of the caller. The call takes only the `identity` encoding.
//!
//! A call ends one time: with the [`Status`] of the server, also [`Code::OK`], or with an
//! [`Error`]. Each of these errors is a different outcome: [`NO_STATUS`], [`TRUNCATED`],
//! [`RESET`], [`COMPRESSED`], [`NOT_GRPC`], [`TOO_LARGE`], an error of [`Kind::Deadline`] at the
//! deadline, and the errors of the HTTP/2 client. No error and no `Debug` output shows the status
//! message or a byte of a message.
//!
//! The bytes of a message arrive in parts, as views of the received regions. The client gives the
//! credit of a byte back to the server only when the call gives the byte to the caller. Thus the
//! stream window bounds the bytes that wait for the caller, for a message of each length.

use core::fmt;

use rstypes::buffer::{Buffer as _, BufferMut, Lease, WriteLoan};
use rstypes::time::{Deadline, Instant};

use crate::body::{Outcome, Part, Trailers};
use crate::client::{Http2, Request as HttpRequest};
use crate::drive::{Error, Kind, misuse};
use crate::h1;
use crate::h2::stream::{PREFIX, Prefix};
use crate::message::{Fields, ResponseHead, Stream};
use crate::value::{Authority, Field, Method, Target};

/// The response ended with no `grpc-status`. The HTTP status of its head tells the cause, as
/// the gRPC mapping of HTTP statuses says.
pub const NO_STATUS: Error = Error::new(
    Kind::Malformed,
    "the response ended with no grpc-status: read the HTTP status of its head",
);

/// The response ended inside a message.
pub const TRUNCATED: Error = Error::new(Kind::Partial, "the response ended inside a message");

/// The server or the transport reset the stream of the call.
pub const RESET: Error = Error::new(Kind::Uncertain, "the stream of the call was reset");

/// The server compressed a message, or named a `grpc-encoding` other than `identity`.
pub const COMPRESSED: Error = Error::new(
    Kind::Unsupported,
    "the server compressed a message, and the call takes only identity",
);

/// The `content-type` of the response is not `application/grpc`.
pub const NOT_GRPC: Error = Error::new(Kind::Unsupported, "the response is not application/grpc");

/// A message is longer than the limit of the call, or than the region of a collect. The stream
/// reset with `CANCEL`.
pub const TOO_LARGE: Error = Error::new(Kind::Overload, "a message is longer than its limit");

const MALFORMED: Error = Error::new(Kind::Malformed, "the server sent a malformed gRPC response");

/// The connection ended before the end of the call.
const ENDED: Error = Error::new(Kind::Partial, "the connection ended before the status of the call");

/// The budget or the allocator of the client refused a part of the response.
const REFUSED: Error = Error::new(Kind::Overload, "the budget refused a part of the response");

/// The largest `grpc-timeout` value: eight digits.
const TIMEOUT_MAX: u64 = 99_999_999;

/// The units of `grpc-timeout`, from the finest: nanoseconds to hours.
const UNITS: [(u64, u8); 6] = [
    (1, b'n'),
    (1_000, b'u'),
    (1_000_000, b'm'),
    (1_000_000_000, b'S'),
    (60_000_000_000, b'M'),
    (3_600_000_000_000, b'H'),
];

/// A gRPC call to start: its method, the authority of the service, the metadata of the caller,
/// and the longest message that it takes.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The authority of the service, as the `:authority` of HTTP/2.
    pub authority: Authority<'a>,
    /// The path of the method: `/`, the full name of the service, `/`, and the name of the
    /// method, for example `/google.bytestream.ByteStream/Read`.
    pub method: Target<'a>,
    /// The custom metadata of the call, in its order. The value of a binary field, whose name
    /// ends in `-bin`, is the base64 that the caller encoded. `content-type`, `te`, and each name
    /// that starts with `grpc-` refuse: the call writes them.
    pub metadata: &'a [Field<'a>],
    /// The longest message that the call takes from the server, in bytes. A longer message ends
    /// the call with [`TOO_LARGE`].
    pub message_bytes: u32,
}

/// The status code of a call. Each constant is a code of gRPC. A server can send another number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Code(pub u32);

impl Code {
    /// The call succeeded.
    pub const OK: Self = Self(0);
    /// The caller cancelled the call.
    pub const CANCELLED: Self = Self(1);
    /// An error with no other code.
    pub const UNKNOWN: Self = Self(2);
    /// The caller gave an argument that is not valid.
    pub const INVALID_ARGUMENT: Self = Self(3);
    /// The deadline came before the call completed.
    pub const DEADLINE_EXCEEDED: Self = Self(4);
    /// The server did not find an entity of the call.
    pub const NOT_FOUND: Self = Self(5);
    /// The entity that the call makes exists already.
    pub const ALREADY_EXISTS: Self = Self(6);
    /// The caller has no permission for the call.
    pub const PERMISSION_DENIED: Self = Self(7);
    /// A resource, for example a quota, is exhausted.
    pub const RESOURCE_EXHAUSTED: Self = Self(8);
    /// The system is not in the state that the call needs.
    pub const FAILED_PRECONDITION: Self = Self(9);
    /// The call stopped, for example because of a conflict with another call.
    pub const ABORTED: Self = Self(10);
    /// The call went past a valid range.
    pub const OUT_OF_RANGE: Self = Self(11);
    /// The server does not have the method.
    pub const UNIMPLEMENTED: Self = Self(12);
    /// The server broke one of its invariants.
    pub const INTERNAL: Self = Self(13);
    /// The service is not available now. A retry can succeed.
    pub const UNAVAILABLE: Self = Self(14);
    /// Data was lost or damaged, with no recovery.
    pub const DATA_LOSS: Self = Self(15);
    /// The call has no valid credentials.
    pub const UNAUTHENTICATED: Self = Self(16);
}

/// The final status of a call: the `grpc-status` and `grpc-message` of the server, and its
/// trailing metadata. `Debug` shows only the code.
#[derive(Clone)]
pub struct Status {
    code: Code,
    fields: Source,
}

/// Where the status came from: the trailers, or the head of a response with only trailers.
#[derive(Clone)]
enum Source {
    Trailers(Trailers),
    Head(ResponseHead),
}

impl Source {
    fn fields(&self) -> Fields<'_> {
        match self {
            Self::Trailers(trailers) => trailers.fields(),
            Self::Head(head) => head.fields(),
        }
    }
}

impl Status {
    /// The status in `fields`.
    fn of(fields: Source) -> Result<Self, Error> {
        let code = fields.fields().get(b"grpc-status").ok_or(NO_STATUS)?.value();
        let code = crate::value::decimal(code)
            .and_then(|code| u32::try_from(code).ok())
            .ok_or(MALFORMED)?;
        Ok(Self {
            code: Code(code),
            fields,
        })
    }

    /// The code of the status.
    pub fn code(&self) -> Code {
        self.code
    }

    /// The bytes of `grpc-message` after percent-decoding, or no byte when the server sent none.
    pub fn message(&self) -> Message<'_> {
        let field = self.fields.fields().get(b"grpc-message");
        Message(field.map_or(&[][..], |field| field.value()))
    }

    /// The trailing metadata in its received order, with `grpc-status` and `grpc-message`. In a
    /// response with only trailers, they are the fields of its head.
    pub fn fields(&self) -> Fields<'_> {
        self.fields.fields()
    }
}

impl fmt::Debug for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Status")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

/// The bytes of a status message after percent-decoding. A `%` that two hexadecimal digits do not
/// follow stays as it is. `Debug` shows no byte.
#[derive(Clone)]
pub struct Message<'a>(&'a [u8]);

impl Iterator for Message<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (&byte, rest) = self.0.split_first()?;
        self.0 = rest;
        let hex = |digit: u8| char::from(digit).to_digit(16);
        if byte == b'%'
            && let [high, low, tail @ ..] = rest
            && let (Some(high), Some(low)) = (hex(*high), hex(*low))
            && let Ok(decoded) = u8::try_from((high << 4) | low)
        {
            self.0 = tail;
            return Some(decoded);
        }
        Some(byte)
    }
}

impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message").finish_non_exhaustive()
    }
}

/// What [`Call::next`] gives: bytes of a message, or the end of the call.
#[derive(Clone, Debug)]
pub enum Piece {
    /// The next bytes of a message: a view of a received region, with no copy. A piece with
    /// `rest` 0 ends its message. An empty message is one piece with no byte.
    Message {
        /// The bytes.
        bytes: Lease,
        /// The bytes of the same message that follow.
        rest: u32,
    },
    /// The call ended with the status of the server.
    End(Status),
}

/// What [`Call::collect`] gives.
#[derive(Clone, Debug)]
pub enum Reply {
    /// The region holds the rest of the message after the bytes that it held before.
    Message,
    /// The call ended with the status of the server, after its last message.
    End(Status),
}

/// One gRPC call on a stream of an HTTP/2 client, with no I/O.
///
/// Each call of it takes the [`Http2`] client of the stream, with the rules of that client. For
/// example, [`send`](Self::send) refuses with [`Kind::Overload`] while the message before waits
/// for the output, and a call that gives `None` waits as [`Http2::wait`](crate::host::Io::wait)
/// says.
///
/// The deadline of the call goes to the server in `grpc-timeout`, and the client ends the call at
/// the deadline with [`Kind::Deadline`], and resets its stream with `CANCEL`. At its end, the call
/// leaves its stream: a stream that did not end resets with `CANCEL`.
#[derive(Debug)]
pub struct Call {
    stream: Stream,
    message_bytes: u32,
    head: Option<ResponseHead>,
    /// The bytes of the prefix of the next message that arrived, and their count.
    prefix: ([u8; PREFIX], usize),
    /// The bytes of the current message that did not arrive yet, or `None` between messages.
    rest: Option<u32>,
    /// The end of the call, which each later read gives again.
    end: Option<Result<Status, Error>>,
}

impl Call {
    /// Starts `request` on a new stream of `client`, with `deadline` for the whole call, at `now`,
    /// and gives the call. Gives `None`, as [`Http2::send`] does, when the client cannot take a
    /// stream yet: wait, and start again.
    ///
    /// Refuses as [`Http2::send`] does, and with [`Kind::Misuse`] for a field of the metadata that
    /// the call writes.
    pub fn start(
        client: &mut Http2,
        request: &Request<'_>,
        deadline: Deadline,
        now: Instant,
    ) -> Result<Option<Self>, Error> {
        if request.metadata.iter().any(|field| reserved(field.name())) {
            return Err(misuse("the call writes content-type, te, and each grpc- field"));
        }
        let mut digits = [0; 20];
        let mut timeout = [0; 9];
        let left = deadline.instant().as_nanos().saturating_sub(now.as_nanos());
        let (scale, unit) = UNITS
            .into_iter()
            .find(|&(scale, _)| left.div_ceil(scale) <= TIMEOUT_MAX)
            .unwrap_or(UNITS[UNITS.len() - 1]);
        let value = h1::digits(left.div_ceil(scale), 10, &mut digits);
        timeout[..value.len()].copy_from_slice(value);
        timeout[value.len()] = unit;
        let field = |name, value| Field {
            name,
            value,
            never_indexed: false,
        };
        let front = [
            field(&b"te"[..], &b"trailers"[..]),
            field(b"grpc-timeout", &timeout[..=value.len()]),
            field(b"content-type", b"application/grpc"),
        ];
        let http = HttpRequest {
            method: Method::POST,
            target: request.method,
            authority: request.authority,
            fields: request.metadata,
            length: None,
        };
        let opened = client.open(&http, &front, deadline.into(), now)?;
        Ok(opened.map(|stream| Self {
            stream,
            message_bytes: request.message_bytes,
            head: None,
            prefix: ([0; PREFIX], 0),
            rest: None,
            end: None,
        }))
    }

    /// The stream of the call.
    pub fn stream(&self) -> Stream {
        self.stream
    }

    /// The head of the response, with the initial metadata, after the first [`next`](Self::next)
    /// that read it.
    pub fn head(&self) -> Option<&ResponseHead> {
        self.head.as_ref()
    }

    /// Queues `message` as the next message, with its prefix, in one chunk and with no copy.
    /// Refuses as [`Http2::write`] does, and with [`Kind::Misuse`] for a message longer than
    /// `u32::MAX` bytes. A server can answer before the last message: then it refuses with
    /// [`Kind::Partial`], and [`next`](Self::next) still gives the replies and the status.
    pub fn send(&mut self, client: &mut Http2, message: &Lease, now: Instant) -> Result<(), Error> {
        self.write(client, message, false, now)
    }

    /// Queues `message` as [`send`](Self::send) does, as the last message: the request ends with
    /// it, in the same DATA frame.
    pub fn send_last(&mut self, client: &mut Http2, message: &Lease, now: Instant) -> Result<(), Error> {
        self.write(client, message, true, now)
    }

    fn write(&mut self, client: &mut Http2, message: &Lease, last: bool, now: Instant) -> Result<(), Error> {
        let length = u32::try_from(message.initialized())
            .map_err(|_| misuse("a gRPC message has at most 4,294,967,295 bytes"))?;
        let [a, b, c, d] = length.to_be_bytes();
        client.write_after(self.stream, Prefix::new(&[0, a, b, c, d]), message, last, now)
    }

    /// Ends the request with no more messages, as [`Http2::finish`] does.
    pub fn finish(&mut self, client: &mut Http2, now: Instant) -> Result<(), Error> {
        client.finish(self.stream, now)
    }

    /// Gives the next piece of the response: bytes of a message, or the end of the call. Gives
    /// `None` when nothing arrived: wait, and call again. After the end, each call gives the same
    /// end again.
    pub fn next(&mut self, client: &mut Http2, now: Instant) -> Result<Option<Piece>, Error> {
        if let Some(end) = &self.end {
            return end.clone().map(|status| Some(Piece::End(status)));
        }
        let piece = self.step(client, now);
        match &piece {
            Ok(Some(Piece::End(status))) => self.close(client, Ok(status.clone())),
            Err(error) => self.close(client, Err(*error)),
            Ok(_) => {}
        }
        piece
    }

    /// Collects the rest of the current message, or the next message, into `region`, or gives the
    /// end of the call. Gives `None` while bytes of the message are still to come: wait, and
    /// collect again. A message longer than the free capacity of `region` ends the call with
    /// [`TOO_LARGE`].
    pub fn collect<B: BufferMut>(
        &mut self,
        client: &mut Http2,
        now: Instant,
        region: &mut WriteLoan<B>,
    ) -> Result<Option<Reply>, Error> {
        loop {
            match self.next(client, now)? {
                None => return Ok(None),
                Some(Piece::End(status)) => return Ok(Some(Reply::End(status))),
                Some(Piece::Message { bytes, rest }) => {
                    let free = region.capacity().saturating_sub(region.filled().len());
                    if bytes.initialized() as u64 + u64::from(rest) > free as u64 {
                        self.close(client, Err(TOO_LARGE));
                        return Err(TOO_LARGE);
                    }
                    region.fill_from(bytes.bytes());
                    if rest == 0 {
                        return Ok(Some(Reply::Message));
                    }
                }
            }
        }
    }

    /// Leaves the call: when its stream did not end, it resets with `CANCEL`.
    pub fn cancel(self, client: &mut Http2) {
        client.cancel(self.stream);
    }

    /// Ends the call with `end`, which each later read gives again, and leaves its stream.
    fn close(&mut self, client: &mut Http2, end: Result<Status, Error>) {
        self.end = Some(end);
        client.cancel(self.stream);
    }

    fn step(&mut self, client: &mut Http2, now: Instant) -> Result<Option<Piece>, Error> {
        if self.head.is_none() {
            let Some(head) = client.response(self.stream, now)? else {
                return Ok(None);
            };
            check(&head)?;
            self.head = Some(head);
        }
        loop {
            // The call takes only the bytes that it needs: the rest of the prefix, or the rest of
            // the message. The credit of the bytes that wait stays with the client.
            let need = self.rest.map_or(PREFIX - self.prefix.1, |rest| rest as usize);
            match client.next_at_most(self.stream, now, need)? {
                None => return Ok(None),
                Some(Part::Data(data)) => {
                    if let Some(piece) = self.cut(data)? {
                        return Ok(Some(piece));
                    }
                }
                Some(Part::End(outcome)) => {
                    let bodiless = client.delivered(self.stream) == 0;
                    return self.ended(outcome, bodiless).map(|status| Some(Piece::End(status)));
                }
            }
        }
    }

    /// Takes `data`, at most the bytes that the call needs, and gives the piece that it makes,
    /// or `None` when the call needs more bytes.
    fn cut(&mut self, data: Lease) -> Result<Option<Piece>, Error> {
        if let Some(rest) = self.rest {
            let rest = rest - u32::try_from(data.initialized()).map_err(|_| MALFORMED)?;
            self.rest = (rest > 0).then_some(rest);
            return Ok(Some(Piece::Message { bytes: data, rest }));
        }
        let (prefix, have) = &mut self.prefix;
        prefix[*have..*have + data.initialized()].copy_from_slice(data.bytes());
        *have += data.initialized();
        if *have < PREFIX {
            return Ok(None);
        }
        *have = 0;
        let [flag, length @ ..] = *prefix;
        let length = u32::from_be_bytes(length);
        match flag {
            0 if length > self.message_bytes => Err(TOO_LARGE),
            0 if length == 0 => Ok(Some(Piece::Message {
                bytes: Lease::from(<&[u8]>::default()),
                rest: 0,
            })),
            0 => {
                self.rest = Some(length);
                Ok(None)
            }
            1 => Err(COMPRESSED),
            _ => Err(MALFORMED),
        }
    }

    /// The end of the call when the body ended with `outcome`, and with no byte when `bodiless`.
    fn ended(&mut self, outcome: Outcome, bodiless: bool) -> Result<Status, Error> {
        let inside = self.rest.is_some() || self.prefix.1 > 0;
        match outcome {
            Outcome::Complete(_) if inside => Err(TRUNCATED),
            Outcome::Complete(Some(trailers)) => Status::of(Source::Trailers(trailers)),
            // A response with only trailers has its status in its head.
            Outcome::Complete(None) => match &self.head {
                Some(head) if bodiless => Status::of(Source::Head(head.clone())),
                _ => Err(NO_STATUS),
            },
            Outcome::Truncated => Err(ENDED),
            Outcome::Reset(_) => Err(RESET),
            Outcome::Cancelled => Err(REFUSED),
            Outcome::Malformed => Err(MALFORMED),
        }
    }
}

/// Whether the call writes the field `name`, so the metadata cannot hold it.
fn reserved(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"content-type")
        || name.eq_ignore_ascii_case(b"te")
        || name.get(..5).is_some_and(|start| start.eq_ignore_ascii_case(b"grpc-"))
}

/// Checks the head of a response. A head with `grpc-status` is the head of a response with only
/// trailers: the end of the call reads its status.
fn check(head: &ResponseHead) -> Result<(), Error> {
    let fields = head.fields();
    if fields.get(b"grpc-status").is_some() {
        return Ok(());
    }
    if head.status().code() != 200 {
        return Err(NO_STATUS);
    }
    // `application/grpc`, alone or with a `+` suffix or parameters.
    let grpc = fields.get(b"content-type").is_some_and(|field| {
        field.value().split_at_checked(16).is_some_and(|(kind, rest)| {
            kind.eq_ignore_ascii_case(b"application/grpc") && matches!(rest.first(), None | Some(b'+' | b';'))
        })
    });
    if !grpc {
        return Err(NOT_GRPC);
    }
    let encoding = fields.get(b"grpc-encoding");
    if encoding.is_some_and(|field| !field.value().eq_ignore_ascii_case(b"identity")) {
        return Err(COMPRESSED);
    }
    Ok(())
}
