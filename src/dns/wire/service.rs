//! The data of SVCB and HTTPS records (RFC 9460, section 2.2), with the initial keys of section 7.

use core::net::{Ipv4Addr, Ipv6Addr};

use super::{Compression, Name, skip_name, u16_at};

/// A service binding: the data of an SVCB or HTTPS record.
#[derive(Clone, Copy, Debug)]
pub struct Service<'a> {
    /// The priority: 0 for AliasMode, the order of the binding for ServiceMode.
    pub priority: u16,
    /// The name of the alternative endpoint, or in AliasMode the name to ask for instead. The root
    /// name means the owner of the record.
    pub target: Name<'a>,
    params: &'a [u8],
}

impl<'a> Service<'a> {
    /// The service binding at `start..end` of `message`. In ServiceMode, it checks the keys of its
    /// parameters, their order, the format of each initial key, and the self-consistency of the
    /// record (RFC 9460, sections 2.2, 2.4.3, 7, and 8).
    pub(super) fn read(message: &'a [u8], start: usize, end: usize) -> Option<Self> {
        let priority = u16_at(message.get(..end)?, start)?;
        let target_at = start.checked_add(2)?;
        let params_at = skip_name(message.get(..end)?, target_at, Compression::Forbidden)?;
        let params = message.get(params_at..end)?;
        if priority != 0 {
            check(params)?;
        }
        Some(Self {
            priority,
            target: Name { message, at: target_at },
            params,
        })
    }

    /// Whether the record is in AliasMode: its target is the name to ask for instead.
    #[must_use]
    pub const fn is_alias(&self) -> bool {
        self.priority == 0
    }

    /// The parameters, in the order of their keys. A record in AliasMode has none: a client
    /// ignores the parameters there (RFC 9460, section 2.4.2).
    #[must_use]
    pub const fn params(&self) -> Params<'a> {
        Params {
            rest: if self.priority == 0 { &[] } else { self.params },
        }
    }
}

/// The key of a parameter of a service binding (RFC 9460, section 14.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub u16);

impl Key {
    /// The keys that a client must know to use the binding.
    pub const MANDATORY: Self = Self(0);
    /// The application protocols (ALPN IDs) of the binding.
    pub const ALPN: Self = Self(1);
    /// The default protocol of the scheme is not one of the protocols of the binding.
    pub const NO_DEFAULT_ALPN: Self = Self(2);
    /// The port of the binding.
    pub const PORT: Self = Self(3);
    /// IPv4 addresses of the target.
    pub const IPV4HINT: Self = Self(4);
    /// The ECH configuration list of the binding (RFC 9848).
    pub const ECH: Self = Self(5);
    /// IPv6 addresses of the target.
    pub const IPV6HINT: Self = Self(6);
}

/// A parameter of a service binding in ServiceMode.
#[derive(Clone, Debug)]
pub enum Param<'a> {
    /// The keys that a client must know to use the binding, in increasing order.
    Mandatory(Keys<'a>),
    /// The application protocols, as ALPN IDs.
    Alpn(Alpn<'a>),
    /// The default protocol of the scheme is not one of the protocols.
    NoDefaultAlpn,
    /// The port.
    Port(u16),
    /// IPv4 addresses of the target.
    Ipv4Hint(Ipv4Hints<'a>),
    /// The ECH configuration list, for the TLS layer.
    Ech(&'a [u8]),
    /// IPv6 addresses of the target.
    Ipv6Hint(Ipv6Hints<'a>),
    /// A parameter of another key.
    Other(Key, &'a [u8]),
}

/// The parameters of a service binding, in increasing order of their keys.
#[derive(Clone, Debug)]
pub struct Params<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Params<'a> {
    type Item = Param<'a>;

    fn next(&mut self) -> Option<Param<'a>> {
        let (key, value, rest) = split(self.rest)?;
        self.rest = rest;
        Some(match key {
            Key::MANDATORY => Param::Mandatory(Keys { rest: value }),
            Key::ALPN => Param::Alpn(Alpn { rest: value }),
            Key::NO_DEFAULT_ALPN => Param::NoDefaultAlpn,
            Key::PORT => Param::Port(u16_at(value, 0)?),
            Key::IPV4HINT => Param::Ipv4Hint(Ipv4Hints { rest: value }),
            Key::ECH => Param::Ech(value),
            Key::IPV6HINT => Param::Ipv6Hint(Ipv6Hints { rest: value }),
            other => Param::Other(other, value),
        })
    }
}

/// The keys of a mandatory parameter.
#[derive(Clone, Debug)]
pub struct Keys<'a> {
    rest: &'a [u8],
}

impl Iterator for Keys<'_> {
    type Item = Key;

    fn next(&mut self) -> Option<Key> {
        let (key, rest) = self.rest.split_first_chunk()?;
        self.rest = rest;
        Some(Key(u16::from_be_bytes(*key)))
    }
}

/// The ALPN IDs of a parameter.
#[derive(Clone, Debug)]
pub struct Alpn<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Alpn<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (len, rest) = self.rest.split_first()?;
        let (id, rest) = rest.split_at_checked(usize::from(*len))?;
        self.rest = rest;
        Some(id)
    }
}

/// The IPv4 addresses of a hint.
#[derive(Clone, Debug)]
pub struct Ipv4Hints<'a> {
    rest: &'a [u8],
}

impl Iterator for Ipv4Hints<'_> {
    type Item = Ipv4Addr;

    fn next(&mut self) -> Option<Ipv4Addr> {
        let (octets, rest) = self.rest.split_first_chunk::<4>()?;
        self.rest = rest;
        Some((*octets).into())
    }
}

/// The IPv6 addresses of a hint.
#[derive(Clone, Debug)]
pub struct Ipv6Hints<'a> {
    rest: &'a [u8],
}

impl Iterator for Ipv6Hints<'_> {
    type Item = Ipv6Addr;

    fn next(&mut self) -> Option<Ipv6Addr> {
        let (octets, rest) = self.rest.split_first_chunk::<16>()?;
        self.rest = rest;
        Some((*octets).into())
    }
}

/// The key, the value, and the rest after the parameter at the start of `params`.
fn split(params: &[u8]) -> Option<(Key, &[u8], &[u8])> {
    let key = Key(u16_at(params, 0)?);
    let len = usize::from(u16_at(params, 2)?);
    let (value, rest) = params.get(4..)?.split_at_checked(len)?;
    Some((key, value, rest))
}

/// Checks the parameters of a binding in ServiceMode (RFC 9460, sections 2.2, 2.4.3, 7, and 8).
fn check(params: &[u8]) -> Option<()> {
    let mut rest = params;
    let mut previous = None;
    let mut mandatory: &[u8] = &[];
    let (mut alpn, mut no_default_alpn) = (false, false);
    while !rest.is_empty() {
        let (key, value, next) = split(rest)?;
        rest = next;
        // The keys rise strictly, so no key appears twice.
        if previous.is_some_and(|previous| key <= previous) {
            return None;
        }
        previous = Some(key);
        let valid = match key {
            Key::MANDATORY => {
                mandatory = value;
                rises(value) && Keys { rest: value }.all(|listed| listed != Key::MANDATORY)
            }
            Key::ALPN => {
                alpn = true;
                ids(value)
            }
            Key::NO_DEFAULT_ALPN => {
                no_default_alpn = true;
                value.is_empty()
            }
            Key::PORT => value.len() == 2,
            Key::IPV4HINT => !value.is_empty() && value.len() % 4 == 0,
            Key::ECH => !value.is_empty(),
            Key::IPV6HINT => !value.is_empty() && value.len() % 16 == 0,
            _ => true,
        };
        if !valid {
            return None;
        }
    }
    // A binding with no default protocol names its protocols (section 7.1.1).
    if no_default_alpn && !alpn {
        return None;
    }
    // Each mandatory key appears among the parameters. Both lists rise, so one walk of each
    // checks it.
    let mut present = Params { rest: params }.map(|param| match param {
        Param::Mandatory(_) => Key::MANDATORY,
        Param::Alpn(_) => Key::ALPN,
        Param::NoDefaultAlpn => Key::NO_DEFAULT_ALPN,
        Param::Port(_) => Key::PORT,
        Param::Ipv4Hint(_) => Key::IPV4HINT,
        Param::Ech(_) => Key::ECH,
        Param::Ipv6Hint(_) => Key::IPV6HINT,
        Param::Other(key, _) => key,
    });
    for listed in (Keys { rest: mandatory }) {
        present.find(|key| *key >= listed).filter(|key| *key == listed)?;
    }
    Some(())
}

/// Whether `value` is a non-empty list of 2-byte keys in strictly increasing order.
fn rises(value: &[u8]) -> bool {
    let (keys, rest) = value.as_chunks::<2>();
    !keys.is_empty() && rest.is_empty() && keys.array_windows().all(|[low, high]| low < high)
}

/// Whether `value` is a non-empty list of ALPN IDs, each of 1 to 255 bytes after its length octet.
fn ids(mut value: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    while let Some((len, rest)) = value.split_first() {
        let Some((_, next)) = rest.split_at_checked(usize::from(*len)).filter(|_| *len > 0) else {
            return false;
        };
        value = next;
    }
    true
}
