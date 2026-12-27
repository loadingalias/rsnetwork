//! The redirect and replay rules of one request, with no I/O.
//!
//! A [`Follow`] holds one request across its redirects and its attempts, under the [`Operation`]
//! of the request. The host sends [`request`](Follow::request) on a connection to
//! [`scheme`](Follow::scheme) and its authority, with each of its HTTP/1.1, HTTP/2, and HTTP/3
//! clients:
//!
//! 1. At the response head, [`response`](Follow::response) gives [`Next::Redirect`] for a redirect
//!    that the rules follow, and [`Next::Again`] when the server refused early data. Leave the
//!    body of the response unread, and send the request. Else the response is the result.
//! 2. When an attempt fails before its response head, [`again`](Follow::again) gives `Ok` when
//!    the request can go again on another connection, or the error to give the caller.
//!
//! The request can go as early data only while [`replay`](Follow::replay) gives
//! [`Replay::Early`].
//!
//! ```
//! use core::num::{NonZeroU64, NonZeroUsize};
//!
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::client::follow::{Body, Follow, Next, Replay, Rules};
//! use rsnetwork::client::{Operation, Request};
//! use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
//! use rsnetwork::value::{Authority, Field, Method, Scheme, Status, Target};
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
//! let at = |ms: u64| Instant::new(ClockDomain::new(1, Suspend::Pauses), ms * 1_000_000);
//! let mut operation = Operation::new(Deadline::at(at(5_000)), NonZeroUsize::new(4).expect("not zero"));
//! let fields = [Field::new(b"authorization", b"Bearer abc")?];
//! let request = Request {
//!     method: Method::GET,
//!     target: Target::new(b"/a/b")?,
//!     authority: Authority::new(b"example.com")?,
//!     fields: &fields,
//!     length: Some(0),
//! };
//! let mut follow = Follow::new(Rules::default(), Scheme::HTTPS, &request, (Body::Retained, Replay::Never), &budget)?;
//! // The server moves the resource to another origin: give the status and the fields of the head.
//! let location = Field::new(b"location", b"https://cdn.example/c")?;
//! assert_eq!(follow.response(Status::new(301)?, [location], &mut operation, at(10))?, Next::Redirect);
//! let next = follow.request();
//! assert_eq!((next.authority.as_bytes(), next.target.as_bytes()), (&b"cdn.example"[..], &b"/c"[..]));
//! // The credentials of the first origin stay there.
//! assert!(next.fields.is_empty());
//! # Ok(())
//! # }
//! ```

use core::net::SocketAddr;

use super::{Operation, Request, UNPROCESSED, UNPROCESSED_AFTER_GOAWAY};
use crate::capacity::{Budget, Permit};
use crate::drive::{Error, Kind, misuse, storage};
use crate::time::Instant;
use crate::value::{Authority, Field, Method, Scheme, Status, Target, TargetForm};

/// The fields that a redirect to another origin drops: they carry credentials (the Fetch
/// standard, and curl after CVE-2022-27774 and CVE-2022-27776).
const CREDENTIALS: [&[u8]; 3] = [b"authorization", b"cookie", b"proxy-authorization"];

/// The fields that describe a request body: a redirect that drops the body drops them.
const BODY_FIELDS: [&[u8]; 4] = [
    b"content-encoding",
    b"content-language",
    b"content-location",
    b"content-type",
];

const ROOM: Error = Error::new(Kind::Overload, "the budget refused the URI of the request");
const LOCATION: Error = Error::new(Kind::Malformed, "the location of the redirect is not a URI");
const TOO_MANY: Error = Error::new(Kind::Overload, "the request reached its most redirects");
const EGRESS: Error = Error::new(
    Kind::Trust,
    "the egress policy of the application refused the destination",
);

/// The application policy for each destination of a request: whether it can go to the
/// authority of the scheme, at the addresses of the authority. A redirect asks with no address,
/// before the lookup. The host asks again with the addresses before each new connection, and with
/// the address of a pooled one.
pub type Egress<'a> = &'a (dyn Fn(Scheme<'_>, Authority<'_>, &[SocketAddr]) -> bool + Sync);

/// Whether a redirect from `https` to `http` is followed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Downgrade {
    /// It refuses with [`Kind::Trust`]: a request over TLS never goes on without it.
    #[default]
    Refuse,
    /// It is followed. The credentials drop, as for each change of the origin.
    Allow,
}

/// The rules of a client for its redirects.
#[derive(Clone, Copy)]
pub struct Rules<'a> {
    /// The redirects of one request at most. Each one also spends a work unit of the operation.
    /// With 0, a redirect response is the result.
    pub redirects_max: u8,
    /// Whether a redirect from `https` to `http` is followed.
    pub downgrade: Downgrade,
    /// The names of more fields that a redirect to another origin drops.
    /// Names match without regard to ASCII case.
    pub sensitive: &'a [&'a [u8]],
    /// The egress policy of the application, or `None` for no policy.
    pub egress: Option<Egress<'a>>,
}

impl Default for Rules<'_> {
    /// 10 redirects, as Go and reqwest; no downgrade; no more sensitive field; and no egress
    /// policy.
    fn default() -> Self {
        Self {
            redirects_max: 10,
            downgrade: Downgrade::Refuse,
            sensitive: &[],
            egress: None,
        }
    }
}

impl core::fmt::Debug for Rules<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rules")
            .field("redirects_max", &self.redirects_max)
            .field("downgrade", &self.downgrade)
            .finish_non_exhaustive()
    }
}

/// Whether the body of a request can go again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// The caller keeps its bytes, and sends them again: a request with no body is one too.
    Retained,
    /// The bytes go one time, for example from a stream. A request with such a body never goes
    /// again, and a redirect that keeps the body is not followed.
    OneShot,
}

/// Whether the server can process the request two times with no harm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Replay {
    /// A request whose processing is not known goes back to the caller as [`Kind::Uncertain`].
    #[default]
    Never,
    /// The caller marks the request safe to process two times: it goes again after a failure
    /// that leaves its processing unknown.
    Safe,
    /// As `Safe`, and the caller lets the request go as early data (RFC 8470), which **an attacker
    /// can replay** at any later time. Mark so only a request whose late copy does no harm, for
    /// example a read. A PUT of the same value is `Safe`, but its late copy overwrites a newer
    /// value.
    Early,
}

/// What the host does after a response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// The response is the result of the request.
    Done,
    /// Leave the body of the response unread, and send [`Follow::request`] on a connection to
    /// its origin. Send the body again when [`Follow::sends_body`] says so.
    Redirect,
    /// The server refused to process early data: leave the body of the response unread, and send
    /// the same request again after the handshake, also on the same connection. Send the body
    /// again when [`Follow::sends_body`] says so.
    Again,
}

/// One request across its redirects and its attempts. See the [module](self).
#[derive(Debug)]
pub struct Follow<'a> {
    rules: Rules<'a>,
    method: Method<'a>,
    /// The fields that still go: a redirect drops some of them.
    fields: Vec<Field<'a>>,
    length: Option<u64>,
    body: Body,
    replay: Replay,
    /// The URI of the request now, `scheme://authority/path?query`, and the starts of the
    /// authority and the path.
    uri: Vec<u8>,
    parts: [usize; 2],
    _uri: Permit,
    _fields: Permit,
    budget: Budget,
    redirects: u8,
}

/// The URI `scheme://authority` and `path_query`, with no dot segment (RFC 3986, section 5.2.4),
/// and the starts of its authority and its path.
fn absolute(
    scheme: Scheme<'_>,
    authority: Authority<'_>,
    path_query: &[u8],
    budget: &Budget,
) -> Result<(Vec<u8>, [usize; 2], Permit), Error> {
    let (path, query) = path_query
        .split_once(|byte| *byte == b'?')
        .map_or((path_query, None), |(path, query)| (path, Some(query)));
    let len = scheme.as_bytes().len() + 3 + authority.as_bytes().len() + path_query.len() + 2;
    let (mut uri, charge) = storage(len, budget).ok_or(ROOM)?;
    uri.extend_from_slice(scheme.as_bytes());
    uri.make_ascii_lowercase();
    uri.extend_from_slice(b"://");
    let host = uri.len();
    uri.extend_from_slice(authority.as_bytes());
    let root = uri.len();
    let mut segments = path
        .strip_prefix(b"/")
        .unwrap_or(path)
        .split(|byte| *byte == b'/')
        .peekable();
    while let Some(segment) = segments.next() {
        match segment {
            b"." | b".." => {
                if segment == b".." {
                    let end = uri[root..]
                        .iter()
                        .rposition(|byte| *byte == b'/')
                        .map_or(root, |at| root + at);
                    uri.truncate(end);
                }
                if segments.peek().is_none() {
                    uri.push(b'/');
                }
            }
            _ => {
                uri.push(b'/');
                uri.extend_from_slice(segment);
            }
        }
    }
    if uri.len() == root {
        uri.push(b'/');
    }
    if let Some(query) = query {
        uri.push(b'?');
        uri.extend_from_slice(query);
    }
    Target::new(&uri).map_err(|_| LOCATION)?;
    Ok((uri, [host, root], charge))
}

impl<'a> Follow<'a> {
    /// Takes `request` to the origin of `scheme` and its authority, under `rules`, with its body
    /// and its replay mark. `budget` pays for the URI of the request and for its fields.
    ///
    /// Refuses with [`Kind::Misuse`] for a target that is not in the origin form, and with
    /// [`Kind::Overload`] when `budget` cannot pay.
    pub fn new(
        rules: Rules<'a>,
        scheme: Scheme<'_>,
        request: &Request<'a>,
        (body, replay): (Body, Replay),
        budget: &Budget,
    ) -> Result<Self, Error> {
        if !matches!(request.target.form(), TargetForm::Origin { .. }) {
            return Err(misuse(
                "a request that follows redirects has a target in the origin form",
            ));
        }
        let (uri, parts, uri_charge) = absolute(scheme, request.authority, request.target.as_bytes(), budget)?;
        let (mut fields, fields_charge) = storage(request.fields.len(), budget).ok_or(ROOM)?;
        fields.extend_from_slice(request.fields);
        Ok(Self {
            rules,
            method: request.method,
            fields,
            length: request.length,
            body,
            replay,
            uri,
            parts,
            _uri: uri_charge,
            _fields: fields_charge,
            budget: budget.clone(),
            redirects: 0,
        })
    }

    /// The scheme of the request now.
    pub fn scheme(&self) -> Scheme<'_> {
        Scheme(&self.uri[..self.parts[0] - 3])
    }

    /// The request to send now: the method, the target, the authority, the fields, and the length
    /// of the body.
    pub fn request(&self) -> Request<'_> {
        Request {
            method: self.method,
            target: Target(&self.uri[self.parts[1]..]),
            authority: Authority(&self.uri[self.parts[0]..self.parts[1]]),
            fields: &self.fields,
            length: self.length,
        }
    }

    /// Whether the caller keeps the body for another attempt: [`Body::Retained`].
    pub fn retains(&self) -> bool {
        self.body == Body::Retained
    }

    /// Whether the request now has the body of the first request.
    pub fn sends_body(&self) -> bool {
        self.length != Some(0)
    }

    /// Whether the request can go again: it has no body, or the caller keeps the body.
    fn resends(&self) -> bool {
        self.retains() || !self.sends_body()
    }

    /// The replay mark of the request now. Send the request as early data only with
    /// [`Replay::Early`]. After [`Next::Again`], the mark is [`Replay::Safe`].
    pub fn replay(&self) -> Replay {
        self.replay
    }

    /// Checks the destination of the request now against the egress policy, with `addresses`, the
    /// addresses of its authority. Call it before each new connection. Call it for each connection
    /// of a pool too, with [`Pool::peer`](super::pool::Pool::peer): a request with another policy,
    /// or with none, can have made it. Refuses with [`Kind::Trust`].
    pub fn admits(&self, addresses: &[SocketAddr]) -> Result<(), Error> {
        match self.rules.egress {
            Some(egress) if !egress(self.scheme(), self.request().authority, addresses) => Err(EGRESS),
            _ => Ok(()),
        }
    }

    /// Reads the response head of the request now, its `status` and its `fields`, and gives
    /// [`Next::Redirect`] for a redirect that the rules follow. Then [`request`](Self::request)
    /// is the new request. Give `head.status()` and `head.fields()` of a client.
    ///
    /// Gives [`Next::Again`] for a `425 (Too Early)` response to a request with
    /// [`Replay::Early`] whose body can go again. It spends a work unit of `operation`, and the
    /// request never goes as early data again (RFC 8470, section 5.2). So a second `425`, or one
    /// with no work left, is the result.
    ///
    /// A 301, 302, 303, 307, or 308 response with a `location` field is a redirect, as the Fetch
    /// standard says. 301 and 302 change POST to GET, 303 changes each method but GET and HEAD to
    /// GET, and 307 and 308 keep the method and the body. A change to GET drops the body and the
    /// fields that describe it. A redirect to another origin (scheme, host, or port) drops
    /// `authorization`, `cookie`, `proxy-authorization`, and the fields of
    /// [`Rules::sensitive`], for each later request too. Each redirect spends a work unit of
    /// `operation`.
    ///
    /// Gives [`Next::Done`] for each other response, for a redirect that keeps a
    /// [`Body::OneShot`] body, which cannot go again, and with [`Rules::redirects_max`] 0. Refuses with [`Kind::Overload`] after
    /// [`Rules::redirects_max`] redirects or when the budget refuses the URI, with
    /// [`Kind::Malformed`] for a location that is not a URI, with [`Kind::Unsupported`] for a
    /// scheme other than `http` and `https`, with [`Kind::Trust`] for a downgrade that the rules
    /// refuse or a destination that the egress policy refuses, and as [`Operation::attempt`]
    /// refuses.
    pub fn response<'f>(
        &mut self,
        status: Status,
        fields: impl IntoIterator<Item = Field<'f>>,
        operation: &mut Operation,
        now: Instant,
    ) -> Result<Next, Error> {
        let get = match status.code() {
            301 | 302 => self.method == Method::POST,
            303 => self.method != Method::GET && self.method != Method::HEAD,
            307 | 308 => false,
            425 if self.replay == Replay::Early && self.resends() && operation.attempt(now).is_ok() => {
                self.replay = Replay::Safe;
                return Ok(Next::Again);
            }
            _ => return Ok(Next::Done),
        };
        let location = fields
            .into_iter()
            .find(|field| field.name().eq_ignore_ascii_case(b"location"));
        let resends = get || self.resends();
        let Some(location) = location.filter(|_| resends && self.rules.redirects_max > 0) else {
            return Ok(Next::Done);
        };
        if self.redirects >= self.rules.redirects_max {
            return Err(TOO_MANY);
        }
        let (uri, parts, charge) = self.resolve(location.value())?;
        let (scheme, authority) = (Scheme(&uri[..parts[0] - 3]), Authority(&uri[parts[0]..parts[1]]));
        if scheme != Scheme::HTTPS && scheme != Scheme::HTTP {
            return Err(Error::new(
                Kind::Unsupported,
                "a redirect to a scheme other than http and https",
            ));
        }
        if self.scheme() == Scheme::HTTPS && scheme == Scheme::HTTP && self.rules.downgrade == Downgrade::Refuse {
            return Err(Error::new(
                Kind::Trust,
                "a redirect from https to http needs the permission of the caller",
            ));
        }
        if self.rules.egress.is_some_and(|egress| !egress(scheme, authority, &[])) {
            return Err(EGRESS);
        }
        drop(operation.attempt(now)?);
        let origin =
            |scheme, authority| super::pool::origin_bytes(scheme, authority, b"", None).map(|(bytes, _)| bytes);
        let same = origin(scheme, authority)
            .zip(origin(self.scheme(), self.request().authority))
            .is_some_and(|(new, old)| new.eq(old));
        let sensitive = self.rules.sensitive;
        self.fields.retain(|field| {
            let named = |name: &&[u8]| field.name().eq_ignore_ascii_case(name);
            (same || !CREDENTIALS.iter().chain(sensitive).any(named)) && !(get && BODY_FIELDS.iter().any(named))
        });
        if get {
            self.method = Method::GET;
            self.length = Some(0);
        }
        self.redirects += 1;
        (self.uri, self.parts, self._uri) = (uri, parts, charge);
        Ok(Next::Redirect)
    }

    /// The URI of `location`, a URI reference (RFC 3986, section 5.2), against the URI now. A
    /// fragment has no effect on a request, so it drops.
    fn resolve(&self, location: &[u8]) -> Result<(Vec<u8>, [usize; 2], Permit), Error> {
        let location = location.split(|byte| *byte == b'#').next().unwrap_or(location);
        let (base, [host, root]) = (self.uri.as_slice(), self.parts);
        let absolute_uri = |bytes: &[u8]| match Target::new(bytes).map(|target| target.form()) {
            Ok(TargetForm::Absolute { scheme, authority, .. }) => {
                let path_query = &bytes[scheme.as_bytes().len() + 3 + authority.as_bytes().len()..];
                absolute(scheme, authority, path_query, &self.budget)
            }
            _ => Err(LOCATION),
        };
        // A scheme: a letter, then letters, digits, `+`, `-`, and `.`, before `:`.
        let scheme = location
            .iter()
            .position(|byte| !(byte.is_ascii_alphanumeric() || b"+-.".contains(byte)));
        if scheme.is_some_and(|at| at > 0 && location[at] == b':' && location[0].is_ascii_alphabetic()) {
            return absolute_uri(location);
        }
        let path_query = &base[root..];
        let path = path_query.split(|byte| *byte == b'?').next().unwrap_or(path_query);
        let (mut joined, _charge) = storage(base.len() + location.len(), &self.budget).ok_or(ROOM)?;
        if let [b'/', b'/', rest @ ..] = location {
            joined.extend_from_slice(&base[..host]);
            joined.extend_from_slice(rest);
        } else {
            let directory = path
                .iter()
                .rposition(|byte| *byte == b'/')
                .map_or(&b"/"[..], |at| &path[..=at]);
            let parts: [&[u8]; 2] = match location {
                [b'/', ..] => [&[], location],
                [b'?', ..] => [path, location],
                [] => [path_query, &[]],
                _ => [directory, location],
            };
            joined.extend_from_slice(&base[..root]);
            parts.iter().for_each(|part| joined.extend_from_slice(part));
        }
        absolute_uri(&joined)
    }

    /// Whether the request goes again after `error`, the failure of an attempt before its
    /// response head. Call it after the call of the attempt gave the error, so no two attempts of
    /// the request run at one time. Gives `Ok` when the request can go again on another
    /// connection: it spends a work unit of `operation`. Else gives the error for the caller.
    ///
    /// - A request that the server did not process ([`UNPROCESSED`] and
    ///   [`UNPROCESSED_AFTER_GOAWAY`]) goes again with no mark (RFC 9113, section 8.7, and RFC
    ///   9114, section 4.1.1).
    /// - A request whose processing is not known ([`Kind::Uncertain`]) goes again only with
    ///   [`Replay::Safe`] or [`Replay::Early`].
    /// - A request with a [`Body::OneShot`] body never goes again, and each other failure goes to
    ///   the caller.
    pub fn again(&self, error: Error, operation: &mut Operation, now: Instant) -> Result<(), Error> {
        let unprocessed = error == UNPROCESSED || error == UNPROCESSED_AFTER_GOAWAY;
        let replay = error.kind() == Kind::Uncertain && self.replay != Replay::Never;
        if (unprocessed || replay) && self.resends() && operation.attempt(now).is_ok() {
            return Ok(());
        }
        Err(error)
    }
}
