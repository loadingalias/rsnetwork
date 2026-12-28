//! The opening handshake: the upgrade of an HTTP/1.1 connection (RFC 6455, section 4), and extended
//! CONNECT on a stream of HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220).

use core::fmt;

use rscodec::base64::Profile;
use rscrypto::ChaCha20Rng;
use rscrypto::hashes::legacy::WebSocketAcceptDigest;
use rstypes::time::Instant;

use super::{Limits, Socket};
use crate::client::{self, ResponseDeadline};
use crate::drive::{Error, Kind, misuse, seeded_here};
use crate::h1::list;
use crate::message::{Fields, RequestHead, ResponseHead, Stream};
#[cfg(feature = "tls")]
use crate::quic;
use crate::server::Response;
use crate::value::{Authority, Field, Method, Status, Target, is_token};

const WEBSOCKET: &[u8] = b"websocket";
const VERSION: Field<'static> = Field::trusted(b"sec-websocket-version", b"13");
/// The fields that ask for the protocol, or name it, on HTTP/1.1.
const UPGRADE: [Field<'static>; 2] = [
    Field::trusted(b"upgrade", WEBSOCKET),
    Field::trusted(b"connection", b"upgrade"),
];
const PROTOCOL: &[u8] = b"sec-websocket-protocol";

const HANDSHAKE: Error = Error::new(
    Kind::Malformed,
    "the answer of the server is not a valid WebSocket handshake",
);

/// Whether a list field `name` has `element`, ignoring ASCII case.
fn lists(fields: &Fields<'_>, name: &[u8], element: &[u8]) -> bool {
    fields
        .named(name)
        .any(|field| list(field.value()).any(|each| each.eq_ignore_ascii_case(element)))
}

/// The one value of the field `name`, or `None` with no such field or more than one.
fn only<'a>(fields: &Fields<'a>, name: &[u8]) -> Option<&'a [u8]> {
    let mut values = fields.named(name).map(|field| field.value());
    values.next().filter(|_| values.next().is_none())
}

/// The `sec-websocket-accept` of the key `key`.
fn accept(key: &[u8]) -> [u8; 28] {
    let mut text = [0; 28];
    let digest = WebSocketAcceptDigest::compute(key);
    let encoded = Profile::Standard.encode(digest.as_ref(), &mut text);
    assert!(encoded.is_ok(), "the text of 20 bytes has 28 characters");
    text
}

/// How a server answers the requests that open a socket.
#[derive(Clone, Copy, Debug)]
pub struct Accept<'a> {
    /// The limits of each socket.
    pub limits: Limits,
    /// The subprotocols of the server, the most preferred first. The answer selects the first one
    /// that the client offers too. With none in common, it selects none, and the client decides.
    pub protocols: &'a [&'a str],
    /// The origins whose pages can open a socket, for example `https://app.example`, beside the
    /// authority of the request itself. A browser tells the origin of each page, and sends the
    /// cookies of the user from each page. So the answer refuses each other origin with 403. A
    /// request with no origin, for example of a service, passes.
    pub origins: &'a [&'a str],
}

impl<'a> Accept<'a> {
    /// The default limits, no subprotocol, and only the pages of the same authority.
    pub const DEFAULT: Self = Self {
        limits: Limits::DEFAULT,
        protocols: &[],
        origins: &[],
    };

    /// Checks the request of `head`, and gives its answer: the one that opens the socket, or a
    /// refusal. The statuses of a refusal are 426 for an HTTP/1.1 request that asks for no socket, 501
    /// for another protocol of extended CONNECT, 403 for an origin, and 400 for each other request.
    pub fn answer(&self, head: &RequestHead) -> Answer<'a> {
        let fields = head.fields();
        let http1 = head.h1();
        let refusal = |status| Answer {
            status: Status(status),
            accept: None,
            protocol: None,
            limits: self.limits,
        };
        let asks = match (&http1, head.protocol()) {
            (Some(http1), _) => {
                head.method() == Method::GET && http1.upgrade() && lists(&fields, UPGRADE[0].name, WEBSOCKET)
            }
            (None, protocol) => protocol == Some(WEBSOCKET),
        };
        if !asks {
            return refusal(match (http1, head.protocol()) {
                (Some(_), _) => 426,
                (None, Some(_)) => 501,
                (None, None) => 400,
            });
        }
        // The body of an upgrade request would come before the first frame.
        let body = http1.is_some() && head.length() != Some(0);
        if body || only(&fields, VERSION.name) != Some(VERSION.value) {
            return refusal(400);
        }
        let allows = |origin: &[u8]| {
            let known = |known: &&str| known.as_bytes().eq_ignore_ascii_case(origin);
            let host = origin.split_once(|&byte| byte == b'/').zip(head.authority());
            self.origins.iter().any(known)
                || host.is_some_and(|((_, host), own)| own.as_bytes().eq_ignore_ascii_case(host.trim_prefix(b"/")))
        };
        if !fields.named(b"origin").all(|field| allows(field.value())) {
            return refusal(403);
        }
        let mut digest = None;
        if http1.is_some() {
            let key = only(&fields, b"sec-websocket-key").unwrap_or_default();
            if !matches!(Profile::Standard.decode(key, &mut [0; 18]), Ok(nonce) if nonce.len() == 16) {
                return refusal(400);
            }
            digest = Some(accept(key));
        }
        let offered = |own: &&&str| {
            let mut offers = fields.named(PROTOCOL).flat_map(|field| list(field.value()));
            offers.any(|offer| offer == own.as_bytes())
        };
        Answer {
            status: Status(if http1.is_some() { 101 } else { 200 }),
            accept: digest,
            protocol: self.protocols.iter().find(offered).copied(),
            limits: self.limits,
        }
    }
}

/// The answer of a server to a request that opens a socket.
#[derive(Clone, Copy, Debug)]
pub struct Answer<'a> {
    status: Status,
    accept: Option<[u8; 28]>,
    protocol: Option<&'a str>,
    limits: Limits,
}

impl Answer<'_> {
    fn opens(&self) -> bool {
        matches!(self.status.0, 101 | 200)
    }

    /// The fields of the [`response`](Self::response).
    pub fn fields(&self) -> Vec<Field<'_>> {
        let mut fields = Vec::new();
        if matches!(self.status.0, 101 | 426) {
            fields.extend(UPGRADE);
        }
        if !self.opens() {
            fields.push(VERSION);
        }
        fields.extend(
            self.accept
                .as_ref()
                .map(|digest| Field::trusted(b"sec-websocket-accept", digest)),
        );
        fields.extend(self.protocol.map(|name| Field::trusted(PROTOCOL, name.as_bytes())));
        fields
    }

    /// The response to send, with the [`fields`](Self::fields) of the answer.
    pub fn response<'b>(&self, fields: &'b [Field<'b>]) -> Response<'b> {
        Response {
            status: self.status,
            fields,
            length: (!self.opens()).then_some(0),
        }
    }

    /// The socket, after the response went at `now`, or `None` when the answer refuses it: then the
    /// response is complete.
    pub fn socket(&self, now: Instant) -> Option<Socket> {
        self.opens().then(|| Socket::new(None, self.limits, self.protocol, now))
    }
}

/// A request that opens a socket.
pub struct Request<'a> {
    /// The authority of the server.
    pub authority: Authority<'a>,
    /// The path and the query.
    pub target: Target<'a>,
    /// More fields, for example `authorization`, `cookie`, or `origin`. `upgrade`, `connection`, and
    /// each name that starts with `sec-websocket-` refuse: the opening writes them.
    pub fields: &'a [Field<'a>],
    /// The subprotocols that the client offers, the most preferred first.
    pub protocols: &'a [&'a str],
    /// The limits of the socket.
    pub limits: Limits,
    /// The generator of the key of the handshake, and of the key of each frame. Seed it in this
    /// process, from the operating system: a proxy between the peers must not be able to predict a
    /// key (RFC 6455, section 10.3).
    pub entropy: ChaCha20Rng,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("authority", &self.authority)
            .field("protocols", &self.protocols)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// The opening handshake of a client: it sends the request, and checks the answer of the server.
#[derive(Debug)]
pub struct Opening<'a> {
    request: Request<'a>,
    /// The base64 of 16 random bytes.
    key: [u8; 24],
    /// The offered subprotocols, as one list.
    offer: String,
}

impl<'a> Opening<'a> {
    /// Makes the opening of `request`. Refuses with [`Kind::Misuse`] a field that the opening
    /// writes, a subprotocol that is not a token, and entropy of another process.
    pub fn new(mut request: Request<'a>) -> Result<Self, Error> {
        let own = |field: &Field<'_>| {
            let name = field.name().to_ascii_lowercase();
            matches!(&name[..], b"upgrade" | b"connection") || name.starts_with(b"sec-websocket-")
        };
        if request.fields.iter().any(own) {
            return Err(misuse("the opening of a WebSocket writes its own handshake fields"));
        }
        if !request.protocols.iter().all(|name| is_token(name.as_bytes())) {
            return Err(misuse("a WebSocket subprotocol is a token"));
        }
        seeded_here(&request.entropy)?;
        let (mut nonce, mut key) = ([0; 16], [0; 24]);
        request.entropy.fill_bytes(&mut nonce);
        let encoded = Profile::Standard.encode(&nonce, &mut key);
        assert!(encoded.is_ok(), "the text of 16 bytes has 24 characters");
        Ok(Self {
            offer: request.protocols.join(", "),
            request,
            key,
        })
    }

    /// Calls `send` with the request of `method`, whose handshake fields start with `first`.
    fn request<T>(&self, method: Method<'_>, first: &[Field<'_>], send: impl FnOnce(&client::Request<'_>) -> T) -> T {
        let mut fields = [first, &[VERSION], self.request.fields].concat();
        if !self.offer.is_empty() {
            fields.push(Field::trusted(PROTOCOL, self.offer.as_bytes()));
        }
        send(&client::Request {
            method,
            target: self.request.target,
            authority: self.request.authority,
            fields: &fields,
            length: if first.is_empty() { None } else { Some(0) },
        })
    }

    /// Sends the request on an HTTP/1.1 connection, as [`client::Http1::send`] does.
    pub fn send_http1(
        &self,
        client: &mut client::Http1,
        deadline: impl Into<ResponseDeadline>,
        now: Instant,
    ) -> Result<bool, Error> {
        let [upgrade, connection] = UPGRADE;
        let first = [upgrade, connection, Field::trusted(b"sec-websocket-key", &self.key)];
        self.request(Method::GET, &first, |request| client.send(request, deadline, now))
    }

    /// Sends the request on a new stream of an HTTP/2 connection, as [`client::Http2::send`] does.
    /// Gives `None` also before the SETTINGS of the server. Refuses with [`Kind::Unsupported`] when
    /// they do not enable extended CONNECT: then open the socket on an HTTP/1.1 connection.
    pub fn send_http2(
        &self,
        client: &mut client::Http2,
        deadline: impl Into<ResponseDeadline>,
        now: Instant,
    ) -> Result<Option<Stream>, Error> {
        self.request(Method::CONNECT, &[], |request| {
            client.open(
                request,
                &[Field::trusted(b":protocol", WEBSOCKET)],
                deadline.into(),
                now,
            )
        })
    }

    /// Sends the request on a new stream of an HTTP/3 connection, as
    /// [`send_http2`](Self::send_http2) does.
    #[cfg(feature = "tls")]
    pub fn send_http3(
        &self,
        client: &mut client::Http3,
        transport: &mut quic::Connection,
        deadline: impl Into<ResponseDeadline>,
        now: Instant,
    ) -> Result<Option<Stream>, Error> {
        self.request(Method::CONNECT, &[], |request| {
            client.open(
                transport,
                request,
                &[Field::trusted(b":protocol", WEBSOCKET)],
                deadline.into(),
                now,
            )
        })
    }

    /// The socket, when the response `head` opened it at `now`. Gives `None` for an ordinary
    /// response that refuses the socket, for example 401. Refuses with [`Kind::Malformed`] a
    /// response that opens a socket and breaks the handshake: a wrong `sec-websocket-accept`, an
    /// extension, or a subprotocol that the client did not offer.
    pub fn socket(self, head: &ResponseHead, now: Instant) -> Result<Option<Socket>, Error> {
        let (fields, status) = (head.fields(), head.status().code());
        let http1 = head.h1().is_some();
        if (http1 && status != 101) || (!http1 && status / 100 != 2) {
            return Ok(None);
        }
        let agreed = !http1
            || (lists(&fields, UPGRADE[0].name, WEBSOCKET)
                && lists(&fields, UPGRADE[1].name, UPGRADE[1].value)
                && only(&fields, b"sec-websocket-accept") == Some(&accept(&self.key)[..]));
        let Request { protocols, limits, .. } = self.request;
        let mut offers = protocols.iter().copied();
        let protocol = only(&fields, PROTOCOL).and_then(|name| offers.find(|offer| offer.as_bytes() == name));
        if !agreed
            || protocol.is_none() && fields.get(PROTOCOL).is_some()
            || fields.get(b"sec-websocket-extensions").is_some()
        {
            return Err(HANDSHAKE);
        }
        let keys = Box::new(self.request.entropy);
        Ok(Some(Socket::new(Some(keys), limits, protocol, now)))
    }
}
