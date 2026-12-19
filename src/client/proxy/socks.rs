//! The SOCKS5 route: the client handshake of [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928),
//! with no authentication or with a user name and password
//! ([RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)), and the TCP `CONNECT` command only.
//!
//! Compare a refusal with the constants of this module. Each reply code of RFC 1928 has its own
//! constant. A refusal never selects a direct route.

use core::net::IpAddr;
use core::num::NonZeroU32;

use rstypes::buffer::{Buffer as _, Lease, WriteLoan};
use rstypes::capacity::Budget;

use super::{Destination, Proxy, Resolution};
use crate::drive::{Blocked, Error, Inbound, Kind, Outbound, misuse};
use crate::link::heads;
use crate::value::Host;

/// The proxy accepted none of the offered methods (X'FF'). Supply a [`Login`] if the proxy
/// requires one.
pub const NO_METHOD: Error = Error::new(
    Kind::Trust,
    "the SOCKS5 proxy accepted no offered authentication method",
);
/// The proxy refused the user name and password. Check them before a new attempt.
pub const LOGIN_REFUSED: Error = Error::new(Kind::Trust, "the SOCKS5 proxy refused the user name and password");
/// Reply X'01': general SOCKS server failure.
pub const SERVER_FAILURE: Error = Error::new(Kind::Unsupported, "the SOCKS5 proxy reported a general failure");
/// Reply X'02': the rules of the proxy do not allow the connection.
pub const NOT_ALLOWED: Error = Error::new(Kind::Trust, "the SOCKS5 proxy rules do not allow the connection");
/// Reply X'03': the proxy cannot reach the network of the origin.
pub const NETWORK_UNREACHABLE: Error = Error::new(Kind::Unsupported, "the SOCKS5 proxy cannot reach the network");
/// Reply X'04': the proxy cannot reach the origin host.
pub const HOST_UNREACHABLE: Error = Error::new(Kind::Unsupported, "the SOCKS5 proxy cannot reach the host");
/// Reply X'05': the origin refused the connection from the proxy.
pub const CONNECTION_REFUSED: Error = Error::new(Kind::Unsupported, "the origin refused the SOCKS5 proxy connection");
/// Reply X'06': the TTL expired on the path from the proxy.
pub const TTL_EXPIRED: Error = Error::new(Kind::Unsupported, "the TTL expired on the path from the SOCKS5 proxy");
/// Reply X'07': the proxy does not support `CONNECT`.
pub const COMMAND_NOT_SUPPORTED: Error = Error::new(Kind::Unsupported, "the SOCKS5 proxy does not support CONNECT");
/// Reply X'08': the proxy does not support the address type. With proxy resolution, try local
/// resolution.
pub const ADDRESS_NOT_SUPPORTED: Error =
    Error::new(Kind::Unsupported, "the SOCKS5 proxy does not support the address type");
/// A reply code from X'09' to X'FF', which RFC 1928 does not assign.
pub const UNASSIGNED_REPLY: Error = Error::new(Kind::Malformed, "the SOCKS5 proxy sent an unassigned reply code");

const CLOSED: Error = Error::new(Kind::Partial, "the proxy closed during the SOCKS5 handshake");
const VERSION: Error = Error::new(Kind::Malformed, "the SOCKS5 proxy replied with another version");
const METHOD: Error = Error::new(
    Kind::Malformed,
    "the SOCKS5 proxy selected a method that the client did not offer",
);
const EARLY: Error = Error::new(Kind::Malformed, "the SOCKS5 proxy sent bytes before the next request");
const ADDRESS: Error = Error::new(Kind::Malformed, "the SOCKS5 proxy replied with an unknown address type");
const ROOM: Error = Error::new(Kind::Overload, "the budget refused a SOCKS5 message");

/// The longest reply: four bytes, a domain name with its length byte, and the port.
const REPLY_MAX: usize = 4 + 1 + 255 + 2;
const VER: u8 = 5;
const NO_AUTHENTICATION: u8 = 0;
const USER_PASSWORD: u8 = 2;
const NO_ACCEPTABLE: u8 = 0xFF;

/// The user name and password of a SOCKS5 proxy. They cross the network in plaintext, because
/// SOCKS5 has no TLS.
#[derive(Clone, Copy)]
pub struct Login<'a> {
    pub(super) user: &'a [u8],
    pub(super) password: &'a [u8],
}

impl core::fmt::Debug for Login<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Login").finish_non_exhaustive()
    }
}

impl<'a> Login<'a> {
    /// Each part has 1 to 255 bytes. Anyone who can read the link to the proxy can read them.
    pub const fn plaintext(user: &'a [u8], password: &'a [u8]) -> Self {
        Self { user, password }
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        if [self.user, self.password]
            .iter()
            .any(|part| !(1..=255).contains(&part.len()))
        {
            return Err(misuse("each part of a SOCKS5 login has 1 to 255 bytes"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum Stage {
    Method,
    Login,
    Reply,
}

/// The client side of one handshake. Each message exists before the first drive, so a drive
/// allocates nothing and reads each reply into a fixed buffer.
pub(crate) struct Handshake {
    stage: Stage,
    /// Present only when the greeting offered the user name and password.
    login: Option<Lease>,
    request: Option<Lease>,
    /// The next message, until the output queue has room.
    waiting: Option<Lease>,
    have: usize,
    reply: [u8; REPLY_MAX],
}

impl core::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handshake")
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl Handshake {
    /// Queues the greeting and prepares the other messages. `address` is the origin address
    /// that the host resolved, which only local resolution of a name needs.
    pub(crate) fn new(
        proxy: &Proxy,
        resolution: Resolution,
        destination: &Destination,
        address: Option<IpAddr>,
        outbound: &mut Outbound,
        budget: &Budget,
    ) -> Result<Self, Error> {
        let authority = destination.authority();
        let port = authority
            .port()
            .ok_or(misuse("a SOCKS5 destination needs a port"))?
            .to_be_bytes();
        let host = match (authority.host(), resolution, address) {
            (Host::Name(_), Resolution::Local, None) => {
                return Err(misuse(
                    "resolve the origin name for a SOCKS5 proxy with local resolution",
                ));
            }
            (host, _, None) => host,
            (Host::Name(_), Resolution::Local, Some(address)) => Host::Ip(address),
            (Host::Ip(literal), Resolution::Local, Some(address)) if address == literal => Host::Ip(literal),
            _ => return Err(misuse("give an origin address only for local resolution of a name")),
        };
        let request = match host {
            Host::Name(name) => {
                let len = byte_len(name, "a SOCKS5 destination name has at most 255 bytes")?;
                message(&[&[VER, 1, 0, 3, len], name, &port], budget)?
            }
            Host::Ip(IpAddr::V4(ip)) => message(&[&[VER, 1, 0, 1], &ip.octets(), &port], budget)?,
            Host::Ip(IpAddr::V6(ip)) => message(&[&[VER, 1, 0, 4], &ip.octets(), &port], budget)?,
        };
        let login = match proxy.credentials() {
            Some((user, password)) => {
                let lens =
                    [user, password].map(|part| byte_len(part, "each part of a SOCKS5 login has 1 to 255 bytes"));
                Some(message(&[&[1, lens[0]?], user, &[lens[1]?], password], budget)?)
            }
            None => None,
        };
        let greeting: &[u8] = if login.is_some() {
            &[VER, 2, NO_AUTHENTICATION, USER_PASSWORD]
        } else {
            &[VER, 1, NO_AUTHENTICATION]
        };
        outbound
            .push(message(&[greeting], budget)?)
            .map_err(|_| Error::new(Kind::Overload, "the output queue has no room for the SOCKS5 greeting"))?;
        Ok(Self {
            stage: Stage::Method,
            login,
            request: Some(request),
            waiting: None,
            have: 0,
            reply: [0; REPLY_MAX],
        })
    }

    /// Reads the replies and queues the next message. Gives `None` when the tunnel is open. The
    /// bytes after the last reply stay in `inbound` for the protocol inside the tunnel.
    pub(crate) fn drive(&mut self, inbound: &mut Inbound, outbound: &mut Outbound) -> Result<Option<Blocked>, Error> {
        loop {
            if let Some(waiting) = self.waiting.take()
                && let Err(waiting) = outbound.push(waiting)
            {
                self.waiting = Some(waiting);
                return Ok(Some(Blocked::Output));
            }
            let need = match self.stage {
                Stage::Method | Stage::Login => 2,
                // The fourth byte is the address type. A name starts with its length byte.
                Stage::Reply => match (self.have, self.reply[3]) {
                    (0..2, _) => 2,
                    (2..4, _) => 4,
                    (_, 1) => 4 + 4 + 2,
                    (_, 4) => 4 + 16 + 2,
                    (4, 3) => 5,
                    (_, 3) => 4 + 1 + usize::from(self.reply[4]) + 2,
                    _ => return Err(ADDRESS),
                },
            };
            if !self.fill(inbound, need)? {
                return Ok(Some(Blocked::Input));
            }
            let [version, code] = [self.reply[0], self.reply[1]];
            let (next, request) = match self.stage {
                Stage::Method | Stage::Reply if version != VER => return Err(VERSION),
                Stage::Method => match code {
                    NO_AUTHENTICATION => (Stage::Reply, true),
                    USER_PASSWORD if self.login.is_some() => (Stage::Login, false),
                    NO_ACCEPTABLE => return Err(NO_METHOD),
                    _ => return Err(METHOD),
                },
                Stage::Login if version != 1 => return Err(VERSION),
                Stage::Login if code != 0 => return Err(LOGIN_REFUSED),
                Stage::Login => (Stage::Reply, true),
                Stage::Reply if code != 0 => return Err(refusal(code)),
                Stage::Reply if need > 5 => return Ok(None),
                Stage::Reply => continue,
            };
            // The proxy answers only a request that it received, so nothing follows this reply.
            if inbound.front().is_some() {
                return Err(EARLY);
            }
            // A login that the proxy did not select is never sent, and its bytes are cleared.
            let login = self.login.take();
            self.waiting = if request { self.request.take() } else { login };
            (self.stage, self.have) = (next, 0);
        }
    }

    /// Copies bytes of `inbound` until the reply has `need` bytes. Gives whether it has them.
    fn fill(&mut self, inbound: &mut Inbound, need: usize) -> Result<bool, Error> {
        while self.have < need {
            let Some(front) = inbound.front() else {
                return if inbound.ended() { Err(CLOSED) } else { Ok(false) };
            };
            let bytes = front.region.bytes();
            let n = bytes.len().min(need - self.have);
            self.reply[self.have..self.have + n].copy_from_slice(&bytes[..n]);
            self.have += n;
            inbound.consume(n).expect("the front region holds these bytes");
        }
        Ok(true)
    }
}

/// The length byte of a part that the configuration or the authority already bounds.
fn byte_len(part: &[u8], refusal: &'static str) -> Result<u8, Error> {
    u8::try_from(part.len()).map_err(|_| misuse(refusal))
}

fn refusal(code: u8) -> Error {
    match code {
        1 => SERVER_FAILURE,
        2 => NOT_ALLOWED,
        3 => NETWORK_UNREACHABLE,
        4 => HOST_UNREACHABLE,
        5 => CONNECTION_REFUSED,
        6 => TTL_EXPIRED,
        7 => COMMAND_NOT_SUPPORTED,
        8 => ADDRESS_NOT_SUPPORTED,
        _ => UNASSIGNED_REPLY,
    }
}

/// One charged message whose bytes are cleared when the transport releases it.
fn message(parts: &[&[u8]], budget: &Budget) -> Result<Lease, Error> {
    let len = parts.iter().map(|part| part.len()).sum();
    let head = heads(len, budget, NonZeroU32::MIN)?.acquire().map_err(|_| ROOM)?;
    let mut out = WriteLoan::new(head);
    for part in parts {
        out.fill_from(part);
    }
    crate::message::sensitive(out.into_inner(), budget)
}
