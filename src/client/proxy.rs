//! Proxy routes for HTTP and TLS clients. A direct route has no proxy identity.

mod environment;
pub mod socks;

use core::mem::DropGuard;
use core::net::IpAddr;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rscodec::base64::Profile;
use rscrypto::ct::zeroize;
use rstypes::buffer::{Backing, BufferMut as _};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{Deadline, Instant};

use super::{Http1, Limits, Request};
use crate::drive::{Error, Kind, Outbound, misuse, storage};
use crate::h1::{self, Framing};
use crate::link::Link;
use crate::value::{Authority, Field, Method, Scheme, Target};

pub use environment::{Plaintext, from_env};

/// The proxy needs different credentials (HTTP 407). Do not retry with the same credentials.
pub const AUTHENTICATION_REQUIRED: Error = Error::new(Kind::Trust, "the HTTP proxy requires authentication (407)");

/// The proxy certificate failed its trust check. Do not downgrade to plaintext.
pub const PROXY_TRUST: Error = Error::new(Kind::Trust, "the TLS certificate of the proxy failed verification");

/// The connection through the proxy did not complete before the operation deadline.
pub const SETUP_DEADLINE: Error = Error::new(Kind::Deadline, "the operation deadline expired during proxy setup");

#[cfg(feature = "tls")]
pub(crate) fn server_name(authority: Authority<'_>) -> Result<std::borrow::Cow<'_, str>, Error> {
    match authority.host() {
        crate::value::Host::Name(name) => core::str::from_utf8(name)
            .map(std::borrow::Cow::Borrowed)
            .map_err(|_| misuse("a host name is ASCII")),
        crate::value::Host::Ip(address) => Ok(std::borrow::Cow::Owned(address.to_string())),
    }
}

const ROOM: Error = Error::new(Kind::Overload, "the proxy configuration or request exceeds its budget");
const AUTHORIZATION: &[u8] = b"proxy-authorization";

/// Only the proxy writer can supply this field.
pub(crate) fn check(fields: &[Field<'_>]) -> Result<(), Error> {
    if fields
        .iter()
        .any(|field| field.name().eq_ignore_ascii_case(AUTHORIZATION))
    {
        return Err(misuse("give proxy credentials to the proxy configuration"));
    }
    Ok(())
}

/// The target is already valid. Only OPTIONS * uses an empty path in absolute form.
fn origin_path<'a>(method: Method<'_>, target: Target<'a>) -> Result<&'a [u8], Error> {
    match target.as_bytes() {
        [b'/', ..] if method != Method::CONNECT => Ok(target.as_bytes()),
        b"*" if method == Method::OPTIONS => Ok(b""),
        _ => Err(misuse("give the client an origin-form request target or OPTIONS *")),
    }
}

/// A caller can use the selected HTTP client without a pool. Bind it to the tunnel destination.
#[derive(Debug)]
pub(super) enum Route {
    Direct,
    Forward(Proxy),
    Tunnel(Destination),
    /// The SOCKS5 handshake of a plaintext connection, before its tunnel opens.
    Socks(Box<Opening>),
}

#[derive(Debug)]
pub(super) struct Opening {
    handshake: socks::Handshake,
    destination: Destination,
    deadline: Deadline,
    _charge: Permit,
}

impl Route {
    pub(super) fn destination(&self) -> Option<&Destination> {
        match self {
            Self::Tunnel(destination) => Some(destination),
            Self::Socks(opening) => Some(&opening.destination),
            Self::Direct | Self::Forward(_) => None,
        }
    }

    /// The operation deadline, while the SOCKS5 handshake runs.
    pub(super) fn setup(&self) -> Option<Deadline> {
        match self {
            Self::Socks(opening) => Some(opening.deadline),
            _ => None,
        }
    }

    /// Runs the SOCKS5 handshake of a plaintext route. Gives whether requests can go.
    pub(super) fn open(&mut self, link: &mut Link<h1::Client>, now: Instant) -> Result<bool, Error> {
        let Self::Socks(opening) = self else {
            return Ok(true);
        };
        if opening.deadline.is_reached(now) != Ok(false) {
            return Err(SETUP_DEADLINE);
        }
        if !link.open(|inbound, outbound| opening.handshake.drive(inbound, outbound))? {
            return Ok(false);
        }
        if let Self::Socks(opening) = core::mem::replace(self, Self::Direct) {
            *self = Self::Tunnel(opening.destination);
        }
        Ok(true)
    }
}

pub(crate) struct Destination {
    bytes: Vec<u8>,
    scheme: Scheme<'static>,
    _charge: Permit,
}

impl core::fmt::Debug for Destination {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.authority().fmt(f)
    }
}

impl Destination {
    /// The authority with an explicit port: the default port of `scheme` if it has none.
    pub(crate) fn new(
        scheme: Scheme<'static>,
        authority: Authority<'_>,
        limit: usize,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let default: &[u8] = if scheme == Scheme::HTTP { b":80" } else { b":443" };
        let (host, port) = match authority.port() {
            Some(0) => return Err(misuse("a tunnel needs a nonzero port")),
            Some(_) => (authority.as_bytes(), &[][..]),
            None => (authority.as_bytes().trim_suffix(b":"), default),
        };
        let len = host.len().checked_add(port.len()).filter(|n| *n <= limit).ok_or(ROOM)?;
        let (mut bytes, charge) = storage(len, budget).ok_or(ROOM)?;
        bytes.extend_from_slice(host);
        bytes.extend_from_slice(port);
        Ok(Self {
            bytes,
            scheme,
            _charge: charge,
        })
    }

    pub(crate) fn authority(&self) -> Authority<'_> {
        Authority(&self.bytes)
    }

    pub(super) fn check(&self, request: &Request<'_>) -> Result<(), Error> {
        let key = |authority| super::pool::origin_bytes(self.scheme, authority, b"", None).map(|(bytes, _)| bytes);
        origin_path(request.method, request.target)?;
        if !key(request.authority)
            .zip(key(self.authority()))
            .is_some_and(|(a, b)| a.eq(b))
        {
            return Err(misuse("a tunnel serves only its original authority"));
        }
        Ok(())
    }
}

/// The transport to the HTTP proxy. The origin has its own trust configuration.
#[derive(Clone)]
pub enum Transport {
    /// A TCP connection without TLS.
    Plain,
    /// TLS with the proxy's trust roots and client identity.
    #[cfg(feature = "tls")]
    Tls(crate::tls::ClientConfig),
}

impl core::fmt::Debug for Transport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Plain => "Plain",
            #[cfg(feature = "tls")]
            Self::Tls(_) => "Tls(..)",
        })
    }
}

/// The credentials for Basic proxy authentication.
#[derive(Clone, Copy)]
pub struct Basic<'a> {
    user: &'a [u8],
    password: &'a [u8],
    plaintext: bool,
}

impl core::fmt::Debug for Basic<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Basic").finish_non_exhaustive()
    }
}

impl<'a> Basic<'a> {
    /// Requires TLS to the proxy. The user name cannot contain a colon.
    pub const fn new(user: &'a [u8], password: &'a [u8]) -> Self {
        Self {
            user,
            password,
            plaintext: false,
        }
    }

    /// Permits Basic over plaintext TCP. Anyone on that link can read the credentials.
    #[must_use]
    pub const fn allow_plaintext(mut self) -> Self {
        self.plaintext = true;
        self
    }
}

/// Where the origin name is resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The host resolves the origin name, and the proxy receives an address.
    Local,
    /// The proxy resolves the origin name. The host resolves only the proxy name.
    Proxy,
}

/// The route for an origin. A policy returns `None` for a direct connection.
/// Keep a proxy and return its clone for each request that can share its connections.
pub type Policy = dyn Fn(Scheme<'_>, Authority<'_>) -> Result<Option<Proxy>, Error> + Send + Sync;

/// One HTTP or SOCKS5 proxy configuration. Clones share the identity and the credentials.
#[derive(Clone)]
pub struct Proxy(Arc<Config>);

struct Config {
    id: Id,
    endpoint: Vec<u8>,
    protocol: Protocol,
    credentials: Option<Credentials>,
    _charge: Permit,
}

enum Protocol {
    Http {
        #[cfg(feature = "tls")]
        tls: Option<crate::tls::ClientConfig>,
    },
    Socks5(Resolution),
}

struct Credentials {
    bytes: Vec<u8>,
    user_len: usize,
    _charge: Permit,
}

impl Drop for Credentials {
    fn drop(&mut self) {
        zeroize(&mut self.bytes);
    }
}

impl core::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Proxy").field("id", &self.id()).finish_non_exhaustive()
    }
}

impl Proxy {
    /// Makes an HTTP proxy route to `endpoint`, including its port. Refuses invalid credentials
    /// and plaintext Basic without explicit permission. A refusal contains no credential.
    pub fn new(
        endpoint: Authority<'_>,
        transport: Transport,
        basic: Option<Basic<'_>>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let credentials = match basic {
            Some(Basic {
                user,
                password,
                plaintext,
            }) => {
                if !plaintext && matches!(transport, Transport::Plain) {
                    return Err(misuse("Basic authentication requires TLS to the proxy"));
                }
                if user.contains(&b':') || user.iter().chain(password).any(u8::is_ascii_control) {
                    return Err(misuse("the Basic proxy credentials contain a forbidden byte"));
                }
                Some((user, password))
            }
            None => None,
        };
        let protocol = Protocol::Http {
            #[cfg(feature = "tls")]
            tls: match transport {
                Transport::Plain => None,
                Transport::Tls(config) => Some(config),
            },
        };
        Self::make(endpoint, protocol, credentials, budget)
    }

    /// Makes a SOCKS5 route to `endpoint`, including its port. `resolution` selects where the
    /// origin name is resolved. Refuses a login part that is empty or longer than 255 bytes.
    pub fn socks5(
        endpoint: Authority<'_>,
        resolution: Resolution,
        login: Option<socks::Login<'_>>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        if let Some(login) = &login {
            login.check()?;
        }
        let credentials = login.map(|login| (login.user, login.password));
        Self::make(endpoint, Protocol::Socks5(resolution), credentials, budget)
    }

    fn make(
        endpoint: Authority<'_>,
        protocol: Protocol,
        credentials: Option<(&[u8], &[u8])>,
        budget: &Budget,
    ) -> Result<Self, Error> {
        if endpoint.port().is_none_or(|port| port == 0) {
            return Err(misuse("a proxy needs an explicit nonzero port"));
        }
        let credentials = match credentials {
            Some((user, password)) => {
                let (mut bytes, charge) =
                    storage(user.len().checked_add(password.len()).ok_or(ROOM)?, budget).ok_or(ROOM)?;
                bytes.extend_from_slice(user);
                bytes.extend_from_slice(password);
                Some(Credentials {
                    bytes,
                    user_len: user.len(),
                    _charge: charge,
                })
            }
            None => None,
        };
        let bytes = endpoint.as_bytes();
        let size = core::alloc::Layout::new::<Config>()
            .size()
            .checked_add(2 * size_of::<usize>())
            .and_then(|n| n.checked_add(bytes.len()))
            .ok_or(ROOM)?;
        let charge = budget.reserve(size as u64).map_err(|_| ROOM)?;
        let mut endpoint = Vec::new();
        endpoint.try_reserve_exact(bytes.len()).map_err(|_| ROOM)?;
        endpoint.extend_from_slice(bytes);
        Arc::try_new(Config {
            id: Id::new()?,
            endpoint,
            protocol,
            credentials,
            _charge: charge,
        })
        .map(Self)
        .map_err(|_| ROOM)
    }

    /// The endpoint to resolve and connect to.
    pub fn endpoint(&self) -> Authority<'_> {
        Authority(&self.0.endpoint)
    }

    /// The identity to put in the pool and selector keys.
    pub fn id(&self) -> Id {
        self.0.id
    }

    /// Where the origin name is resolved. An HTTP proxy always resolves it.
    pub fn resolution(&self) -> Resolution {
        match self.0.protocol {
            Protocol::Http { .. } => Resolution::Proxy,
            Protocol::Socks5(resolution) => resolution,
        }
    }

    #[cfg(feature = "tls")]
    pub(crate) fn tls(&self) -> Option<&crate::tls::ClientConfig> {
        match &self.0.protocol {
            Protocol::Http { tls } => tls.as_ref(),
            Protocol::Socks5(_) => None,
        }
    }

    /// The resolution of a SOCKS5 proxy, or `None` for an HTTP proxy, which takes no address.
    pub(crate) fn socks(&self, address: Option<IpAddr>) -> Result<Option<Resolution>, Error> {
        match self.0.protocol {
            Protocol::Socks5(resolution) => Ok(Some(resolution)),
            Protocol::Http { .. } if address.is_some() => {
                Err(misuse("an HTTP proxy resolves the origin: give no origin address"))
            }
            Protocol::Http { .. } => Ok(None),
        }
    }

    fn credentials(&self) -> Option<(&[u8], &[u8])> {
        let credentials = self.0.credentials.as_ref()?;
        Some(credentials.bytes.split_at(credentials.user_len))
    }

    /// Makes an HTTP/1.1 client for the `http` origin `authority` over a plaintext connection to
    /// this proxy. An HTTP proxy receives each request with its absolute target. A SOCKS5 proxy
    /// opens a tunnel that serves only `authority`. Give `address`, the first origin address of
    /// the host's lookup, only to a SOCKS5 proxy with [`Resolution::Local`] for a name.
    ///
    /// Use the operation deadline from before the proxy lookup: it bounds the SOCKS5 handshake.
    /// Send with origin-form targets.
    pub fn http1(
        &self,
        (authority, address): (Authority<'_>, Option<IpAddr>),
        limits: Limits,
        deadline: Deadline,
        budget: &Budget,
    ) -> Result<Http1, Error> {
        #[cfg(feature = "tls")]
        if self.tls().is_some() {
            return Err(misuse("use Proxy::http for a TLS proxy"));
        }
        let mut client = Http1::plain(limits, deadline.instant().domain(), budget)?;
        client.route = match self.socks(address)? {
            None => Route::Forward(self.clone()),
            Some(resolution) => {
                let destination = Destination::new(Scheme::HTTP, authority, limits.head.head_bytes, budget)?;
                let (_, outbound) = client.link.engine();
                let handshake = socks::Handshake::new(self, resolution, &destination, address, outbound, budget)?;
                let charge = budget.reserve(size_of::<Opening>() as u64).map_err(|_| ROOM)?;
                let opening = Opening {
                    handshake,
                    destination,
                    deadline,
                    _charge: charge,
                };
                Route::Socks(Box::try_new(opening).map_err(|_| ROOM)?)
            }
        };
        Ok(client)
    }

    pub(crate) fn request(
        &self,
        engine: &mut h1::Client,
        outbound: &mut Outbound,
        request: &Request<'_>,
        head: Backing,
        budget: &Budget,
    ) -> Result<(), Error> {
        let Request {
            method,
            authority,
            target,
            fields,
            length,
        } = *request;
        let target: [&[u8]; 3] = if method == Method::CONNECT {
            [b"", b"", target.as_bytes()]
        } else {
            [b"http://", authority.as_bytes(), origin_path(method, target)?]
        };
        let framing = length.map_or(Framing::Chunked, Framing::Length);
        let capacity = head.capacity();
        let write = |authorization| {
            engine.request_on(
                outbound,
                (method, authority),
                target,
                fields,
                framing,
                (head, authorization),
            )
        };
        let Some(credentials) = &self.0.credentials else {
            return write(None);
        };
        let len = credentials.bytes.len().checked_add(1).ok_or(ROOM)?;
        let encoded = Profile::Standard
            .encoded_len(len)
            .and_then(|n| n.checked_add(6))
            .filter(|n| *n <= capacity)
            .ok_or(ROOM)?;
        // One allocation holds the joined credentials and the field. Clear both on every exit.
        let size = len.checked_add(encoded).ok_or(ROOM)?;
        let (scratch, _charge) = storage(size, budget).ok_or(ROOM)?;
        let mut scratch = DropGuard::new(scratch, |mut bytes: Vec<u8>| zeroize(&mut bytes));
        let (user, password) = credentials.bytes.split_at(credentials.user_len);
        scratch.extend_from_slice(user);
        scratch.push(b':');
        scratch.extend_from_slice(password);
        scratch.extend_from_slice(b"Basic ");
        scratch.resize(size, 0);
        let (joined, value) = scratch.split_at_mut(len);
        rscodec::with_dit(|dit| {
            Profile::Standard
                .encode_secret(dit, joined, &mut value[6..])
                .map(|_| ())
        })
        .map_err(|_| Error::new(Kind::Unsupported, "the host cannot determine DIT support"))?
        .map_err(|_| ROOM)?;
        write(Some(Field {
            name: AUTHORIZATION,
            value,
            never_indexed: false,
        }))
    }
}

/// The identity of one immutable proxy configuration in this process.
/// The pool and the selector use it without storing credentials or comparing them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id(NonZeroU64);

impl Id {
    /// Makes a distinct identity. Reuse it only for the same proxy, trust and credentials.
    /// Returns [`Kind::Overload`] if the process used all identities.
    pub fn new() -> Result<Self, Error> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::new(Kind::Overload, "the proxy identities ran out"))?;
        Ok(Self(
            NonZeroU64::new(id).expect("proxy identities start at one and never wrap"),
        ))
    }

    pub(super) fn bytes(self) -> [u8; 8] {
        self.0.get().to_be_bytes()
    }
}
