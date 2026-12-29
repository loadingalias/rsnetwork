//! The checked values of the core: methods, request targets, statuses, field lines, authorities,
//! and schemes.
//!
//! Each constructor checks its bytes against the grammar of RFC 9110, RFC 9112, and RFC 3986. It
//! refuses them, or it gives a view of the same bytes. A constructor allocates nothing, so a
//! refusal comes before any allocation. The parsers of the core make their values with these
//! rules, so a value that the core gives needs no second check.
//!
//! The `Debug` output of a value shows none of its bytes, because they can be credentials or other
//! peer text. Only a [`Status`] shows its number.
//!
//! ```
//! use core::net::Ipv4Addr;
//!
//! use rsnetwork::value::{Authority, Host, Method, Scheme, Status, Target, TargetForm};
//!
//! // An extension method stays as it is. The case of a method has a meaning.
//! let method = Method::new(b"PURGE")?;
//! assert_eq!(method.as_bytes(), b"PURGE");
//! assert_ne!(Method::new(b"get")?, Method::GET);
//!
//! // A target keeps its exact bytes. Its form gives its parts as views of these bytes.
//! let target = Target::new(b"/where?q=now")?;
//! assert_eq!(target.as_bytes(), b"/where?q=now");
//! assert!(matches!(target.form(), TargetForm::Origin { path: b"/where", query: Some(b"q=now") }));
//!
//! // An authority: the value of a Host field, or the authority of a target.
//! let authority = Authority::new(b"192.0.2.16:8080")?;
//! assert_eq!(authority.host(), Host::Ip(Ipv4Addr::new(192, 0, 2, 16).into()));
//! assert_eq!(authority.port(), Some(8080));
//!
//! // The case of a scheme has no meaning. A status is in 100 to 599.
//! assert_eq!(Scheme::new(b"HTTPS")?, Scheme::HTTPS);
//! assert_eq!(Status::NOT_FOUND.code(), 404);
//! assert!(Status::new(600).is_err());
//! # Ok::<(), rsnetwork::value::InvalidValue>(())
//! ```

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A request method: a token (RFC 9110, section 9.1).
///
/// The case of a method has a meaning, and an extension method stays as it is. Two methods are
/// equal only when their bytes are equal. Thus `get`, or a method that the core does not know, is
/// never equal to [`Method::GET`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Method<'a>(pub(crate) &'a [u8]);

impl<'a> Method<'a> {
    /// `GET` (RFC 9110, section 9.3.1).
    pub const GET: Method<'static> = Method(b"GET");
    /// `HEAD` (RFC 9110, section 9.3.2).
    pub const HEAD: Method<'static> = Method(b"HEAD");
    /// `POST` (RFC 9110, section 9.3.3).
    pub const POST: Method<'static> = Method(b"POST");
    /// `PUT` (RFC 9110, section 9.3.4).
    pub const PUT: Method<'static> = Method(b"PUT");
    /// `DELETE` (RFC 9110, section 9.3.5).
    pub const DELETE: Method<'static> = Method(b"DELETE");
    /// `CONNECT` (RFC 9110, section 9.3.6).
    pub const CONNECT: Method<'static> = Method(b"CONNECT");
    /// `OPTIONS` (RFC 9110, section 9.3.7).
    pub const OPTIONS: Method<'static> = Method(b"OPTIONS");
    /// `TRACE` (RFC 9110, section 9.3.8).
    pub const TRACE: Method<'static> = Method(b"TRACE");

    /// Checks a method, or refuses it.
    pub fn new(bytes: &'a [u8]) -> Result<Self, InvalidValue> {
        if is_token(bytes) {
            Ok(Self(bytes))
        } else {
            Err(InvalidValue::Method)
        }
    }

    /// The method, as bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Debug for Method<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Method").finish_non_exhaustive()
    }
}

/// A request target in one of the four forms of RFC 9112, section 3.2.
///
/// The target keeps its exact bytes. [`form`](Self::form) gives its form and its parts as views
/// of these bytes. The constructor accepts only visible ASCII, a `%` only before two hexadecimal
/// digits, and no fragment.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target<'a>(pub(crate) &'a [u8]);

/// The form of a [`Target`], with its parts.
#[derive(Clone, Copy)]
pub enum TargetForm<'a> {
    /// The origin form, `/path?query`, of a request to an origin server.
    Origin {
        /// The path. It starts with `/`.
        path: &'a [u8],
        /// The query after `?`, if the target has a `?`. It can be empty.
        query: Option<&'a [u8]>,
    },
    /// The absolute form, `scheme://authority/path?query`, of a request to a proxy.
    Absolute {
        /// The scheme.
        scheme: Scheme<'a>,
        /// The authority. It has a host, and it has no user information.
        authority: Authority<'a>,
        /// The path. It is empty or it starts with `/`. RFC 9110, section 4.2.3, makes an empty
        /// path equivalent to `/`.
        path: &'a [u8],
        /// The query after `?`, if the target has a `?`. It can be empty.
        query: Option<&'a [u8]>,
    },
    /// The authority form, `host:port`, of a CONNECT request. It always has a port.
    Authority(Authority<'a>),
    /// The asterisk form, `*`, of an OPTIONS request for the server as a whole.
    Asterisk,
}

/// The parts needed to check and route a target. The path and query still share one slice.
pub(crate) enum TargetParts<'a> {
    Origin,
    Absolute {
        scheme: Scheme<'a>,
        authority: Authority<'a>,
        path_query: &'a [u8],
    },
    Authority(Authority<'a>),
    Asterisk,
}

impl<'a> Target<'a> {
    /// Checks a request target, or refuses it.
    pub fn new(bytes: &'a [u8]) -> Result<Self, InvalidValue> {
        Self::checked_form(bytes).map(|_| Self(bytes))
    }

    pub(crate) fn checked_form(bytes: &'a [u8]) -> Result<TargetParts<'a>, InvalidValue> {
        let form = Self(bytes).parts();
        let valid = match form {
            TargetParts::Origin => path_query_tail(bytes).is_empty(),
            TargetParts::Absolute {
                scheme,
                authority,
                path_query,
            } => is_scheme(scheme.0) && check_authority(authority.0).is_ok() && path_query_tail(path_query).is_empty(),
            TargetParts::Authority(authority) => matches!(check_authority(authority.0), Ok(Some(_))),
            TargetParts::Asterisk => true,
        };
        if valid { Ok(form) } else { Err(InvalidValue::Target) }
    }

    /// The target, as bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The form of the target, with its parts.
    pub fn form(&self) -> TargetForm<'a> {
        match self.parts() {
            TargetParts::Origin => {
                let (path, query) = split_query(self.0);
                TargetForm::Origin { path, query }
            }
            TargetParts::Absolute {
                scheme,
                authority,
                path_query,
            } => {
                let (path, query) = split_query(path_query);
                TargetForm::Absolute {
                    scheme,
                    authority,
                    path,
                    query,
                }
            }
            TargetParts::Authority(authority) => TargetForm::Authority(authority),
            TargetParts::Asterisk => TargetForm::Asterisk,
        }
    }

    fn parts(&self) -> TargetParts<'a> {
        let bytes = self.0;
        if bytes.first() == Some(&b'/') {
            return TargetParts::Origin;
        }
        if bytes == b"*" {
            return TargetParts::Asterisk;
        }
        if let Some((scheme, rest)) = bytes.split_once(|&byte| byte == b':')
            && let Some(rest) = rest.strip_prefix(b"//")
        {
            let end = rest
                .iter()
                .position(|&byte| byte == b'/' || byte == b'?')
                .unwrap_or(rest.len());
            return TargetParts::Absolute {
                scheme: Scheme(scheme),
                authority: Authority(&rest[..end]),
                path_query: &rest[end..],
            };
        }
        TargetParts::Authority(Authority(bytes))
    }
}

impl fmt::Debug for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target").finish_non_exhaustive()
    }
}

impl fmt::Debug for TargetForm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let form = match self {
            Self::Origin { .. } => "Origin",
            Self::Absolute { .. } => "Absolute",
            Self::Authority(_) => "Authority",
            Self::Asterisk => "Asterisk",
        };
        f.debug_struct(form).finish_non_exhaustive()
    }
}

/// Splits `bytes` at its first `?` into the path and the query.
fn split_query(bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    bytes
        .split_once(|&byte| byte == b'?')
        .map_or((bytes, None), |(path, query)| (path, Some(query)))
}

/// Returns the bytes after a path and query.
/// The first `?` starts the query. Later `?` bytes are query data (RFC 3986, sections 3.3 and 3.4).
pub(crate) fn path_query_tail(bytes: &[u8]) -> &[u8] {
    static LITERAL: [bool; 256] = {
        let mut allowed = [false; 256];
        let mut byte = 0_u8;
        while byte < 128 {
            allowed[byte as usize] = byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'$' | b'&'..=b'/' | b':' | b';' | b'=' | b'?' | b'@' | b'_' | b'~'
                );
            byte += 1;
        }
        allowed
    };
    let mut rest = bytes;
    while let Some((&byte, tail)) = rest.split_first() {
        if LITERAL[usize::from(byte)] {
            rest = tail;
        } else if let (b'%', [high, low, next @ ..]) = (byte, tail)
            && high.is_ascii_hexdigit()
            && low.is_ascii_hexdigit()
        {
            rest = next;
        } else {
            break;
        }
    }
    rest
}

/// What the method of a request says about its response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum MethodKind {
    #[default]
    Other,
    Head,
    Connect,
}

impl MethodKind {
    pub(crate) fn of(method: Method<'_>) -> Self {
        if method == Method::HEAD {
            Self::Head
        } else if method == Method::CONNECT {
            Self::Connect
        } else {
            Self::Other
        }
    }

    /// Whether a response with `status` changes the protocol of its connection or stream: a 101,
    /// or a 2xx response to CONNECT (RFC 9110, sections 7.8 and 9.3.6).
    pub(crate) fn switches(self, status: Status) -> bool {
        status.0 == 101 || (self == Self::Connect && status.0 / 100 == 2)
    }

    /// The length of the body of a response with `status` that declares `length`: no byte after
    /// HEAD, and no length for the bytes of a new protocol.
    pub(crate) fn length(self, status: Status, length: Option<u64>) -> Option<u64> {
        match self {
            Self::Head => Some(0),
            _ if self.switches(status) => None,
            _ => length,
        }
    }
}

/// A status code: a number from 100 to 599 (RFC 9110, section 15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub(crate) u16);

impl Status {
    /// 200 OK.
    pub const OK: Self = Self(200);
    /// 404 Not Found.
    pub const NOT_FOUND: Self = Self(404);

    /// Checks a status code, or refuses it.
    pub const fn new(code: u16) -> Result<Self, InvalidValue> {
        if matches!(code, 100..=599) {
            Ok(Self(code))
        } else {
            Err(InvalidValue::Status)
        }
    }

    /// The status code.
    pub const fn code(self) -> u16 {
        self.0
    }

    /// Checks a status code of exactly three decimal digits, or gives `None`.
    pub(crate) fn parse(digits: &[u8]) -> Option<Self> {
        let code = decimal(digits).filter(|_| digits.len() == 3)?;
        Self::new(u16::try_from(code).ok()?).ok()
    }
}

/// One checked field line: a name and a value, as bytes, and the never-indexed mark.
///
/// The name is a token (RFC 9110, section 5.1), in the case that it was given or received. The
/// value has no CR, LF, NUL, or other control byte except HTAB, and no whitespace at its start or
/// end (RFC 9110, section 5.5). Bytes above 0x7F stay as they are.
///
/// HPACK and QPACK send a field with the [mark](Self::never_indexed) as a literal that no table
/// keeps, also after each intermediary (RFC 7541, section 6.2.3, and RFC 9204, section 4.5.4).
/// Mark each field that holds a secret, such as an API key or a long session cookie.
/// `authorization`, `proxy-authorization`, and a `cookie` or `set-cookie` value of fewer than 20
/// bytes go this way with no mark. A field of a received HTTP/2 or HTTP/3 head has the mark of
/// its representation on the wire, so a proxy that sends the field on keeps the mark. HTTP/1.1 has
/// no mark.
///
/// Two fields are equal when their names and values are equal. The mark has no effect on
/// equality.
#[derive(Clone, Copy)]
pub struct Field<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) value: &'a [u8],
    pub(crate) never_indexed: bool,
}

impl PartialEq for Field<'_> {
    fn eq(&self, other: &Self) -> bool {
        (self.name, self.value) == (other.name, other.value)
    }
}

impl Eq for Field<'_> {}

impl<'a> Field<'a> {
    /// Checks a field line, or refuses it. The field has no mark.
    pub fn new(name: &'a [u8], value: &'a [u8]) -> Result<Self, InvalidValue> {
        if is_token(name) && is_field_value(value) {
            Ok(Self::trusted(name, value))
        } else {
            Err(InvalidValue::Field)
        }
    }

    /// The field `name: value` with no mark. The caller checked both parts.
    pub(crate) const fn trusted(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            never_indexed: false,
        }
    }

    /// The same field with the never-indexed mark: HPACK and QPACK send it as a literal that no
    /// table keeps.
    ///
    /// ```
    /// use rsnetwork::value::Field;
    ///
    /// # fn main() -> Result<(), rsnetwork::value::InvalidValue> {
    /// let key = Field::new(b"x-api-key", b"k-7f3a")?.never_indexed();
    /// assert!(key.is_never_indexed());
    /// // The mark has no effect on equality.
    /// assert_eq!(key, Field::new(b"x-api-key", b"k-7f3a")?);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn never_indexed(self) -> Self {
        Self {
            never_indexed: true,
            ..self
        }
    }

    /// Whether the field has the never-indexed mark.
    pub const fn is_never_indexed(&self) -> bool {
        self.never_indexed
    }

    /// The name, in the case that it was given or received. Compare names with
    /// [`eq_ignore_ascii_case`](slice::eq_ignore_ascii_case), because the case has no meaning.
    pub fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The value, as bytes.
    pub fn value(&self) -> &'a [u8] {
        self.value
    }
}

impl fmt::Debug for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field").finish_non_exhaustive()
    }
}

/// An authority: a host and an optional port (RFC 3986, section 3.2), as in a Host field value
/// (RFC 9110, section 7.2).
///
/// The constructor refuses user information, which RFC 9110, section 4.2.4, forbids, and an
/// empty host, which section 4.2.1 forbids. It also refuses a port above 65535.
///
/// A registered name accepts only ASCII letters, digits, `-`, `.` and `_`. Use the `xn--` ASCII
/// form for internationalized names. Percent escapes can hide the host from a name check.
/// For example, another parser can decode `ex%61mple.com` to `example.com`. A numeric final label
/// requires four decimal IPv4 octets without leading zeros. This excludes `127.1` and `0x7f.1`.
#[derive(Clone, Copy)]
pub struct Authority<'a>(pub(crate) &'a [u8]);

/// The host of an [`Authority`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Host<'a> {
    /// An IP address. An IPv4-mapped IPv6 address such as `[::ffff:127.0.0.1]` gives `127.0.0.1`.
    /// Other IPv6 addresses stay IPv6, even with a dotted suffix.
    Ip(IpAddr),
    /// A registered name, such as a DNS name, as bytes. Compare names with
    /// [`eq_ignore_ascii_case`](slice::eq_ignore_ascii_case), because the case has no meaning.
    Name(&'a [u8]),
}

impl<'a> Authority<'a> {
    /// Checks an authority, or refuses it.
    pub fn new(bytes: &'a [u8]) -> Result<Self, InvalidValue> {
        check_authority(bytes).map(|_| Self(bytes))
    }

    /// The authority, as bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The host.
    pub fn host(&self) -> Host<'a> {
        parse_host(self.0).expect("a checked authority has a host").0
    }

    /// The port, if the authority has one. An empty port, as in `example.com:`, gives `None`,
    /// because RFC 9110, section 4.2.3, makes it equivalent to no port.
    pub fn port(&self) -> Option<u16> {
        let (_, digits) = self.0.rsplit_once(|&byte| byte == b':')?;
        port(digits)
    }
}

impl fmt::Debug for Authority<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority").finish_non_exhaustive()
    }
}

impl fmt::Debug for Host<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host").finish_non_exhaustive()
    }
}

/// Check the host and return its port. CONNECT needs a nonempty port.
fn check_authority(bytes: &[u8]) -> Result<Option<u16>, InvalidValue> {
    match parse_host(bytes) {
        Some((_, [] | [b':'])) => Ok(None),
        Some((_, [b':', digits @ ..])) => port(digits).map(Some).ok_or(InvalidValue::Authority),
        _ => Err(InvalidValue::Authority),
    }
}

fn port(digits: &[u8]) -> Option<u16> {
    decimal(digits)?.try_into().ok()
}

/// Parse four strict decimal octets. The caller checks the suffix.
#[inline]
fn ipv4(mut input: &[u8]) -> Option<(Ipv4Addr, &[u8])> {
    let mut octets = [0_u8; 4];
    for (index, octet) in octets.iter_mut().enumerate() {
        if index != 0 {
            input = input.strip_prefix(b".")?;
        }
        let [first @ b'0'..=b'9', tail @ ..] = input else {
            return None;
        };
        input = tail;
        *octet = first - b'0';
        // A zero octet ends at its first digit. The next byte must be a separator or the end.
        if *octet != 0 {
            for _ in 0..2 {
                let [digit @ b'0'..=b'9', rest @ ..] = input else { break };
                *octet = octet.checked_mul(10)?.checked_add(digit - b'0')?;
                input = rest;
            }
        }
    }
    Some((Ipv4Addr::from(octets), input))
}

/// Reads an IPv6 literal through its closing bracket. A dotted suffix takes two groups.
fn ipv6(mut input: &[u8]) -> Option<(Ipv6Addr, &[u8])> {
    let mut groups = [0_u16; 8];
    let mut used = 0;
    let mut gap = None;
    while used < groups.len() {
        if let Some(rest) = input.strip_prefix(b"::") {
            if gap.replace(used).is_some() {
                return None;
            }
            input = rest;
            if input.starts_with(b"]") {
                break;
            }
        } else if used != 0 {
            input = input.strip_prefix(b":")?;
        }

        let start = input;
        for _ in 0..4 {
            let (&byte, rest) = input.split_first()?;
            let Some(digit) = char::from(byte).to_digit(16) else {
                break;
            };
            groups[used] = groups[used] << 4 | u16::try_from(digit).ok()?;
            input = rest;
        }
        if start.len() == input.len() {
            return None;
        }
        if input.starts_with(b".") {
            // The address needs two groups for IPv4 and at least one for a double colon.
            if used + usize::from(gap.is_some()) > 6 {
                return None;
            }
            let (ip, rest) = ipv4(start)?;
            let [a, b, c, d] = ip.octets();
            groups[used] = u16::from_be_bytes([a, b]);
            groups[used + 1] = u16::from_be_bytes([c, d]);
            used += 2;
            input = rest;
            break;
        }
        used += 1;
        if input.starts_with(b"]") {
            break;
        }
    }
    let tail = input.strip_prefix(b"]")?;
    match gap {
        Some(at) if used < 8 => groups[at..].rotate_right(8 - used),
        None if used == 8 => {}
        _ => return None,
    }
    Some((Ipv6Addr::from(groups), tail))
}

/// A host and the unparsed suffix, which must be empty or start with a colon.
#[inline(always)]
fn parse_host(bytes: &[u8]) -> Option<(Host<'_>, &[u8])> {
    if let [b'[', literal @ ..] = bytes {
        let (ip, tail) = ipv6(literal)?;
        return Some((Host::Ip(IpAddr::V6(ip).to_canonical()), tail));
    }
    if matches!(bytes, [b'0'..=b'9', ..])
        && let Some((ip, tail @ ([] | [b':', ..]))) = ipv4(bytes)
    {
        return Some((Host::Ip(IpAddr::V4(ip)), tail));
    }
    // An invalid name byte stays in the suffix. Only a colon can start a port.
    static NAME: [bool; 256] = {
        let mut allowed = [false; 256];
        let mut byte = 0_u8;
        while byte < 128 {
            allowed[byte as usize] = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
            byte += 1;
        }
        allowed
    };
    // Check a group without a branch per byte. Locate the first exception in the remaining input.
    let mut rest = bytes;
    while let Some((group, tail)) = rest.split_first_chunk::<8>()
        && group.iter().fold(true, |ok, &byte| ok & NAME[usize::from(byte)])
    {
        rest = tail;
    }
    let end = bytes.len() - rest.len() + rest.iter().take_while(|&&byte| NAME[usize::from(byte)]).count();
    let (name, tail) = bytes.split_at(end);
    (!name.is_empty() && !ends_in_number(name)).then_some((Host::Name(name), tail))
}

/// Whether the last label of `name` is a number: decimal digits, or `0x` and hexadecimal digits.
/// A WHATWG URL parser and `inet_aton` read such a name as an IPv4 address.
fn ends_in_number(name: &[u8]) -> bool {
    let name = name.trim_suffix(b".");
    if !matches!(name.last(), Some(b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'x' | b'X')) {
        return false;
    }
    let last = name.rsplit(|&byte| byte == b'.').next().unwrap_or(name);
    match last {
        [b'0', b'x' | b'X', hex @ ..] => hex.iter().all(u8::is_ascii_hexdigit),
        _ => !last.is_empty() && last.iter().all(u8::is_ascii_digit),
    }
}

/// A URI scheme (RFC 3986, section 3.1).
///
/// Two schemes are equal when their bytes are equal with no regard to case, because the case of a
/// scheme has no meaning.
#[derive(Clone, Copy)]
pub struct Scheme<'a>(pub(crate) &'a [u8]);

impl<'a> Scheme<'a> {
    /// `http` (RFC 9110, section 4.2.1).
    pub const HTTP: Scheme<'static> = Scheme(b"http");
    /// `https` (RFC 9110, section 4.2.2).
    pub const HTTPS: Scheme<'static> = Scheme(b"https");

    /// Checks a scheme, or refuses it.
    pub fn new(bytes: &'a [u8]) -> Result<Self, InvalidValue> {
        if is_scheme(bytes) {
            Ok(Self(bytes))
        } else {
            Err(InvalidValue::Scheme)
        }
    }

    /// The scheme, as bytes, in the case that it was given or received.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl PartialEq for Scheme<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for Scheme<'_> {}

impl fmt::Debug for Scheme<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scheme").finish_non_exhaustive()
    }
}

/// Whether `bytes` is a letter and then letters, digits, `+`, `-`, and `.`.
fn is_scheme(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
}

/// First forbidden byte in a field value. Tabs and bytes above DEL are valid.
#[inline]
pub(crate) fn field_control<const N: usize>(block: &[u8; N]) -> Option<usize> {
    use core::simd::{
        Simd,
        cmp::{SimdPartialEq, SimdPartialOrd},
    };

    let bytes = Simd::from_array(*block);
    let low = bytes.simd_lt(Simd::splat(32)) & bytes.simd_ne(Simd::splat(b'\t'));
    (low | bytes.simd_eq(Simd::splat(127))).first_set()
}

/// Whether `value` is a field value (RFC 9110, section 5.5): field text with no whitespace at its start or end.
pub(crate) fn is_field_value(value: &[u8]) -> bool {
    let edge = |byte: Option<&u8>| matches!(byte, Some(b' ' | b'\t'));
    !edge(value.first()) && !edge(value.last()) && field_text_len(value) == value.len()
}

/// The leading field text, including spaces, tabs, and bytes above DEL (RFC 9110, section 5.5).
pub(crate) fn field_text_len(bytes: &[u8]) -> usize {
    let mut rest = bytes;
    if rest.len() >= READ_AHEAD {
        rest = skip_printable(rest);
    }
    // Skip complete runs before finding the exact control in the last block.
    while let Some((block, tail)) = rest.split_first_chunk::<64>() {
        if !printable(core::simd::u8x64::from_array(*block) - core::simd::u8x64::splat(32)) {
            break;
        }
        rest = tail;
    }
    while let Some((block, tail)) = rest.split_first_chunk::<32>() {
        if let Some(end) = field_control(block) {
            return bytes.len() - rest.len() + end;
        }
        rest = tail;
    }
    if let Some((block, tail)) = rest.split_first_chunk::<16>() {
        if let Some(end) = field_control(block) {
            return bytes.len() - rest.len() + end;
        }
        rest = tail;
    }
    bytes.len() - rest.len() + byte_position(rest, |byte| ((byte < b' ') & (byte != b'\t')) | (byte == 0x7f))
}

// Keep eight blocks between the prefetch and the scan.
const READ_AHEAD: usize = 8 * 256;

#[inline(never)]
fn skip_printable(rest: &[u8]) -> &[u8] {
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx512bw")))]
    if std::is_x86_feature_detected!("avx512bw") {
        /// # Safety
        /// The CPU must support AVX-512BW.
        #[target_feature(enable = "avx512bw")]
        fn wide(rest: &[u8]) -> &[u8] {
            printable_blocks(rest)
        }
        // SAFETY: The current CPU supports byte comparisons in 512-bit registers.
        #[expect(unsafe_code, reason = "the host passed the AVX-512BW feature check")]
        return unsafe { wide(rest) };
    }
    printable_blocks(rest)
}

#[inline(always)]
fn printable_blocks(mut rest: &[u8]) -> &[u8] {
    // A whole run of printable ASCII needs no further checks. Subtraction maps 0x20..=0x7e
    // to 0..=94. A tab or a high byte returns this block to the exact scan.
    use core::hint::{Locality, prefetch_read};
    use core::simd::{cmp::SimdOrd, u8x64};
    // Overlap the first block by at most 63 bytes. Each later block starts on a 64-byte boundary.
    let mut overlap = rest.as_ptr().addr() & 63;
    while let Some(block) = rest.first_chunk::<256>() {
        let parts = block.as_chunks::<64>().0;
        let shifted = |index: usize| u8x64::from_array(parts[index]) - u8x64::splat(32);
        let left = shifted(0).simd_max(shifted(1));
        let right = shifted(2).simd_max(shifted(3));
        if !printable(left.simd_max(right)) {
            break;
        }
        if let Some(next) = rest.get(READ_AHEAD) {
            prefetch_read(next, Locality::L1);
        }
        rest = &rest[256 - overlap..];
        overlap = 0;
    }
    rest
}

#[inline(always)]
fn printable(shifted: core::simd::u8x64) -> bool {
    use core::simd::{cmp::SimdPartialOrd, num::SimdUint, u8x64};
    if cfg!(target_arch = "aarch64") {
        shifted.reduce_max() < 95
    } else {
        shifted.simd_lt(u8x64::splat(95)).all()
    }
}

/// The position of the first matching byte, or the length if no byte matches.
pub(crate) fn byte_position(bytes: &[u8], matches: impl Fn(u8) -> bool) -> usize {
    let mut rest = bytes;
    // Skip whole blocks before locating the first match. Keep one bit per byte in the last block.
    while let Some((block, tail)) = rest.split_first_chunk::<64>() {
        if block.iter().fold(false, |found, &byte| found | matches(byte)) {
            break;
        }
        rest = tail;
    }
    while let Some((block, tail)) = rest.split_first_chunk::<16>() {
        let mask = block
            .iter()
            .enumerate()
            .fold(0_u16, |mask, (lane, &byte)| mask | (u16::from(matches(byte)) << lane));
        if mask != 0 {
            return bytes.len() - rest.len() + mask.trailing_zeros() as usize;
        }
        rest = tail;
    }
    let prefix = rest.iter().position(|&byte| matches(byte)).unwrap_or(rest.len());
    bytes.len() - rest.len() + prefix
}

/// Whether `bytes` is a token: one or more of the characters of RFC 9110, section 5.6.2.
pub(crate) fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&byte| is_tchar(byte))
}

/// Whether `byte` is a character of a token (RFC 9110, section 5.6.2).
pub(crate) fn is_tchar(byte: u8) -> bool {
    static TOKEN: [bool; 256] = {
        let mut allowed = [false; 256];
        let mut ascii = 0_u8;
        while ascii < 128 {
            allowed[ascii as usize] = ascii.is_ascii_alphanumeric()
                || matches!(ascii, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'..=b'`' | b'|' | b'~');
            ascii += 1;
        }
        allowed
    };
    TOKEN[usize::from(byte)]
}

/// The value of one or more decimal digits, if it fits in a `u64`.
pub(crate) fn decimal(digits: &[u8]) -> Option<u64> {
    // Rust accepts a leading plus sign. HTTP permits digits only.
    if digits.starts_with(b"+") {
        return None;
    }
    u64::from_ascii_bytes(digits).ok()
}

/// Whether each value of a Content-Length field is a `u64` and equal to `length`, which the first
/// value sets. A list or more field lines can repeat one value (RFC 9110, section 8.6).
pub(crate) fn equal_lengths(length: &mut Option<u64>, list: &[u8]) -> bool {
    list.split(|&byte| byte == b',')
        .all(|value| decimal(value.trim_ascii()).is_some_and(|value| *length.get_or_insert(value) == value))
}

/// A refusal of a constructor: the bytes are not a value of the kind that the variant names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidValue {
    /// The method is not a token.
    Method,
    /// The request target is not in one of the four forms of RFC 9112.
    Target,
    /// The status is not in 100 to 599.
    Status,
    /// The field name is not a token, or the field value has a forbidden byte.
    Field,
    /// The authority is not a host and an optional port, or it has a refused host or port.
    Authority,
    /// The scheme is not a letter and then letters, digits, `+`, `-`, and `.`.
    Scheme,
    /// The urgency of a priority is not in 0 to 7.
    Urgency,
}

impl fmt::Display for InvalidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Method => "the method is not a token",
            Self::Target => "the request target is not in one of the four forms",
            Self::Status => "the status is not in 100 to 599",
            Self::Field => "the field name is not a token, or the field value has a forbidden byte",
            Self::Authority => "the authority is not a host and an optional port",
            Self::Scheme => "the scheme has a forbidden character",
            Self::Urgency => "the urgency is not in 0 to 7",
        })
    }
}

impl core::error::Error for InvalidValue {}
