//! The proxy policy of the conventional environment variables, under curl's rules.

use core::mem::DropGuard;
use core::net::IpAddr;
use std::ffi::OsString;
use std::sync::Arc;

use rscrypto::ct::zeroize;
use rstypes::capacity::{Budget, Permit};

use super::socks::Login;
use super::{Basic, Policy, Proxy, ROOM, Resolution, Transport};
use crate::drive::{Error, Kind, storage};
use crate::value::{Authority, Host, Scheme};

/// Whether a plaintext proxy URL of the environment can carry a user name and password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plaintext {
    /// An `http://`, `socks5://` or `socks5h://` URL with credentials fails.
    Refuse,
    /// Send them. Anyone who can read the link to the proxy can read them.
    Allow,
}

/// The variables in curl's order: a lowercase name comes before its uppercase form. curl reads
/// `http_proxy` in lowercase only, because a CGI server sets `HTTP_PROXY` from a request field.
#[derive(Clone, Copy)]
enum Var {
    Http,
    Https,
    HttpsUpper,
    All,
    AllUpper,
    No,
    NoUpper,
}

const NAMES: [&str; 7] = [
    "http_proxy",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

/// An error that names the variable, never its value.
macro_rules! refusal {
    ($kind:expr, $var:expr, $what:literal) => {
        Error::new(
            $kind,
            match $var {
                Var::Http => concat!("http_proxy ", $what),
                Var::Https => concat!("https_proxy ", $what),
                Var::HttpsUpper => concat!("HTTPS_PROXY ", $what),
                Var::All => concat!("all_proxy ", $what),
                Var::AllUpper => concat!("ALL_PROXY ", $what),
                Var::No => concat!("no_proxy ", $what),
                Var::NoUpper => concat!("NO_PROXY ", $what),
            },
        )
    };
}

/// Builds the proxy policy of `vars` under curl's rules. Pass `std::env::vars_os()`: no client
/// reads the environment by itself.
///
/// An `http` origin uses `http_proxy`, and an `https` origin `https_proxy`, then `HTTPS_PROXY`.
/// Each origin then falls back to `all_proxy`, then `ALL_PROXY`. `no_proxy`, then `NO_PROXY`,
/// lists the hosts that connect directly. An empty variable counts as unset. A proxy URL is
/// `[scheme://][user[:password]@]host[:port]`: `http` (the default), `https`, `socks5` (local
/// resolution), or `socks5h` (proxy resolution). The default port is 443 for `https` and 1080
/// for the others. `tls` checks each `https` proxy, apart from the origin trust.
///
/// Refuses each proxy URL that the client cannot use, a plaintext URL with credentials under
/// [`Plaintext::Refuse`], and an `https` proxy with no `tls`. The error names the variable.
pub fn from_env(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    plaintext: Plaintext,
    #[cfg(feature = "tls")] tls: Option<&crate::tls::ClientConfig>,
    budget: &Budget,
) -> Result<Arc<Policy>, Error> {
    let mut values: [Option<OsString>; 7] = Default::default();
    for (name, value) in vars {
        if let Some(at) = NAMES.iter().position(|known| name == **known)
            && !value.is_empty()
        {
            values[at] = Some(value);
        }
    }
    let mut take = |vars: &[Var]| vars.iter().find_map(|var| Some((*var, values[*var as usize].take()?)));
    let [http, https, all, no] = [
        &[Var::Http][..],
        &[Var::Https, Var::HttpsUpper],
        &[Var::All, Var::AllUpper],
        &[Var::No, Var::NoUpper],
    ]
    .map(&mut take);
    let source = Source {
        plaintext,
        #[cfg(feature = "tls")]
        tls,
        budget,
    };
    let [http, https, all] = [http, https, all].map(|value| value.map(|(var, value)| source.proxy(var, &value)));
    let exclude = match no {
        Some((var, value)) => Exclude::new(
            value
                .to_str()
                .ok_or_else(|| refusal!(Kind::Misuse, var, "is not UTF-8"))?,
            budget,
        )?,
        None => Exclude::default(),
    };
    let environment = Environment {
        http: http.transpose()?,
        https: https.transpose()?,
        all: all.transpose()?,
        exclude,
        // The policy and the two counts of its `Arc`.
        _charge: budget
            .reserve((size_of::<Environment>() + 2 * size_of::<usize>()) as u64)
            .map_err(|_| ROOM)?,
    };
    let policy =
        Arc::try_new(move |scheme: Scheme<'_>, authority: Authority<'_>| Ok(environment.route(scheme, authority)))
            .map_err(|_| ROOM)?;
    Ok(policy)
}

struct Source<'a> {
    plaintext: Plaintext,
    #[cfg(feature = "tls")]
    tls: Option<&'a crate::tls::ClientConfig>,
    budget: &'a Budget,
}

impl Source<'_> {
    fn proxy(&self, var: Var, value: &OsString) -> Result<Proxy, Error> {
        let syntax = refusal!(Kind::Misuse, var, "is not a proxy URL that the client reads");
        let value = value.to_str().ok_or(syntax)?;
        let (scheme, rest) = value.split_once("://").unwrap_or(("http", value));
        // curl ignores a path of an HTTP proxy. A SOCKS path names a Unix socket.
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        let (userinfo, host) = match authority.rsplit_once('@') {
            Some((userinfo, host)) => (Some(userinfo).filter(|userinfo| !userinfo.is_empty()), host),
            None => (None, authority),
        };
        let socks = |resolution| {
            if path.is_empty() || path == "/" {
                Ok(Some(resolution))
            } else {
                Err(refusal!(
                    Kind::Unsupported,
                    var,
                    "names a Unix socket, which the client cannot use"
                ))
            }
        };
        let is = |name: &str| scheme.eq_ignore_ascii_case(name);
        let https = is("https");
        let socks = if is("http") || https {
            None
        } else if is("socks5") {
            socks(Resolution::Local)?
        } else if is("socks5h") {
            socks(Resolution::Proxy)?
        } else if is("socks4") || is("socks4a") {
            return Err(refusal!(
                Kind::Unsupported,
                var,
                "names SOCKS4, which the client cannot use"
            ));
        } else {
            return Err(syntax);
        };
        if userinfo.is_some() && !https && self.plaintext == Plaintext::Refuse {
            return Err(refusal!(
                Kind::Misuse,
                var,
                "carries credentials over plaintext: give Plaintext::Allow, or remove them"
            ));
        }
        let default: &[u8] = if https { b":443" } else { b":1080" };
        let host = host.as_bytes();
        let len = host.len().checked_add(default.len()).ok_or(ROOM)?;
        let (mut endpoint, _charge) = storage(len, self.budget).ok_or(ROOM)?;
        endpoint.extend_from_slice(host);
        if Authority::new(host).map_err(|_| syntax)?.port().is_none() {
            endpoint.truncate(host.trim_suffix(b":").len());
            endpoint.extend_from_slice(default);
        }
        let endpoint = Authority::new(&endpoint).map_err(|_| syntax)?;
        // The decoded credentials, which are never longer than their encoding. Clear them on
        // every exit.
        let userinfo = userinfo.unwrap_or_default().as_bytes();
        let (scratch, _scratch_charge) = storage(userinfo.len(), self.budget).ok_or(ROOM)?;
        let mut scratch = DropGuard::new(scratch, |mut bytes: Vec<u8>| zeroize(&mut bytes));
        let (user, password) = userinfo.split_once(|byte| *byte == b':').unwrap_or((userinfo, b""));
        decode(user, &mut scratch).ok_or(syntax)?;
        let user_len = scratch.len();
        decode(password, &mut scratch).ok_or(syntax)?;
        let credentials = (!userinfo.is_empty()).then(|| scratch.split_at(user_len));
        let budget = self.budget;
        match socks {
            Some(resolution) => Proxy::socks5(
                endpoint,
                resolution,
                credentials.map(|(u, p)| Login::plaintext(u, p)),
                budget,
            ),
            None if https => {
                #[cfg(feature = "tls")]
                if let Some(config) = self.tls {
                    let basic = credentials.map(|(u, p)| Basic::new(u, p));
                    return Proxy::new(endpoint, Transport::Tls(config.clone()), basic, budget);
                }
                Err(if cfg!(feature = "tls") {
                    refusal!(
                        Kind::Misuse,
                        var,
                        "names an https proxy, which needs a TLS configuration for the proxy"
                    )
                } else {
                    refusal!(
                        Kind::Unsupported,
                        var,
                        "names an https proxy, which needs the tls feature"
                    )
                })
            }
            None => {
                let basic = credentials.map(|(u, p)| Basic::new(u, p).allow_plaintext());
                Proxy::new(endpoint, Transport::Plain, basic, budget)
            }
        }
    }
}

/// Appends the percent-decoding of `part` to `out`. Gives `None` for an invalid escape.
fn decode(part: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut rest = part;
    while let [byte, after @ ..] = rest {
        rest = after;
        if *byte != b'%' {
            out.push(*byte);
            continue;
        }
        let [high, low, after @ ..] = rest else {
            return None;
        };
        let hex = |digit: u8| char::from(digit).to_digit(16);
        let value = hex(*high)? * 16 + hex(*low)?;
        out.push(u8::try_from(value).ok()?);
        rest = after;
    }
    Some(())
}

struct Environment {
    http: Option<Proxy>,
    https: Option<Proxy>,
    all: Option<Proxy>,
    exclude: Exclude,
    _charge: Permit,
}

impl Environment {
    fn route(&self, scheme: Scheme<'_>, authority: Authority<'_>) -> Option<Proxy> {
        let specific = if scheme == Scheme::HTTP {
            self.http.as_ref()
        } else if scheme == Scheme::HTTPS {
            self.https.as_ref()
        } else {
            None
        };
        let proxy = specific.or(self.all.as_ref())?;
        (!self.exclude.matches(authority.host())).then(|| proxy.clone())
    }
}

/// The hosts of `no_proxy`. A name matches itself and each name below it.
#[derive(Default)]
struct Exclude {
    all: bool,
    /// Each name without its trailing dot and its leading dot, after a comma.
    names: Vec<u8>,
    /// Each address with its prefix length in bits.
    networks: Vec<(IpAddr, u8)>,
    _charge: Option<Permit>,
}

impl Exclude {
    fn new(list: &str, budget: &Budget) -> Result<Self, Error> {
        if list == "*" {
            return Ok(Self {
                all: true,
                ..Self::default()
            });
        }
        // Each name takes its comma, and only the first entry has none in the list.
        let names_len = list.len().checked_add(1).ok_or(ROOM)?;
        let networks_len = entries(list).filter(|entry| network(entry).is_some()).count();
        let size = networks_len
            .checked_mul(size_of::<(IpAddr, u8)>())
            .and_then(|n| n.checked_add(names_len))
            .ok_or(ROOM)?;
        let charge = budget.reserve(size as u64).map_err(|_| ROOM)?;
        let (mut names, mut networks) = (Vec::new(), Vec::new());
        names.try_reserve_exact(names_len).map_err(|_| ROOM)?;
        networks.try_reserve_exact(networks_len).map_err(|_| ROOM)?;
        for entry in entries(list) {
            match network(entry) {
                Some(network) => networks.push(network),
                None => {
                    let entry = entry.trim_suffix('.');
                    let entry = entry.trim_prefix('.');
                    if !entry.is_empty() {
                        names.push(b',');
                        names.extend_from_slice(entry.as_bytes());
                    }
                }
            }
        }
        Ok(Self {
            all: false,
            names,
            networks,
            _charge: Some(charge),
        })
    }

    fn matches(&self, host: Host<'_>) -> bool {
        if self.all {
            return true;
        }
        match host {
            Host::Name(name) => {
                let name = name.trim_suffix(b".");
                self.names.split(|byte| *byte == b',').skip(1).any(|entry| {
                    name.len()
                        .checked_sub(entry.len())
                        .is_some_and(|at| name[at..].eq_ignore_ascii_case(entry) && (at == 0 || name[at - 1] == b'.'))
                })
            }
            Host::Ip(address) => self.networks.iter().any(|(network, bits)| match (address, network) {
                (IpAddr::V4(address), IpAddr::V4(network)) => {
                    let mask = u32::MAX.checked_shl(32 - u32::from(*bits)).unwrap_or(0);
                    (address.to_bits() ^ network.to_bits()) & mask == 0
                }
                (IpAddr::V6(address), IpAddr::V6(network)) => {
                    let mask = u128::MAX.checked_shl(128 - u32::from(*bits)).unwrap_or(0);
                    (address.to_bits() ^ network.to_bits()) & mask == 0
                }
                _ => false,
            }),
        }
    }
}

/// The entries of a list, as curl reads them: blanks around a comma do not count, and the list
/// ends at a blank that no comma follows.
fn entries(list: &str) -> impl Iterator<Item = &str> {
    let blank = |c: char| c == ' ' || c == '\t';
    let mut rest = Some(list.trim_start_matches(blank));
    core::iter::from_fn(move || {
        loop {
            let list = rest?;
            let end = list.find(|c| blank(c) || c == ',').unwrap_or(list.len());
            let (entry, after) = list.split_at(end);
            let after = after.trim_start_matches(blank);
            rest = after
                .strip_prefix(',')
                .map(|after| after.trim_start_matches([',', ' ', '\t']));
            if !entry.is_empty() {
                return Some(entry);
            }
        }
    })
}

/// An IP address entry, with a prefix length that does not exceed the address. curl matches an
/// address with no prefix exactly. A prefix of zero matches each address of its family.
fn network(entry: &str) -> Option<(IpAddr, u8)> {
    let (address, bits) = match entry.split_once('/') {
        Some((address, bits)) if bits.bytes().all(|byte| byte.is_ascii_digit()) => {
            (address, Some(bits.parse::<u8>().ok()?))
        }
        Some(_) => return None,
        None => (entry, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(max);
    (bits <= max).then_some((address, bits))
}
