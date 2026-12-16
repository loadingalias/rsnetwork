//! The HTTP/1.1 request-head cases (N816): rsnetwork's `RequestParser` against picohttpparser,
//! lightning, and cursed-http `fbparse.h` in each of its forms on this CPU.
//!
//! The corpora are the NET-K-1 sets of the kernel benches, and the browser request is the N005
//! input. A `raw` case times the parser alone. A `logic` case adds the NET-K-1 consumer: the route,
//! the Bearer token, and the end of the body. The browser case gives the answers of the N005
//! framing summary. rsnetwork decides the framing of the body, the persistence, and the Host in
//! its parse. A rival stops at syntax, so its consumer reads these from its headers.
//!
//! Before the times, each rival gives the method, the target, the field lines, the head length,
//! and the consumer answers that rsnetwork gives for each request. Each parser reads the same
//! bytes at the same addresses.

use core::hint::black_box;

use criterion::Criterion;
use rsnetwork::h1::{Framing, Limits, RequestHead, RequestParser};
use rsnetwork::value::Field;

use self::c::{Fbparse, Head, Headers, Lightning, Padded, Parser, Pico};
use super::{Measured, Routine, Timed, checked, group, records};

/// The field lines of a corpus head, for each parser.
const FIELDS: usize = 64;
const LIMITS: Limits = Limits {
    head_bytes: 32 << 10,
    fields: FIELDS,
    name_bytes: 256,
    value_bytes: 24 << 10,
};
/// The field lines and the body budget of the browser case, as in N005.
const BROWSER_FIELDS: usize = 16;
const BROWSER_BODY_BYTES_MAX: u64 = 2 << 20;

// BROWSER_GET from http-net-bench, revision 7415649ac6c8, src/inputs.rs.
const BROWSER: &[u8] = b"GET /assets/app.3f9a1c.js?v=2 HTTP/1.1\r\n\
Host: 127.0.0.1:53817\r\n\
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36\r\n\
Accept: */*\r\n\
Accept-Encoding: gzip, deflate, br, zstd\r\n\
Accept-Language: en-US,en;q=0.9\r\n\
Cache-Control: no-cache\r\n\
Connection: keep-alive\r\n\
Pragma: no-cache\r\n\
Referer: http://127.0.0.1:53817/\r\n\
Sec-Fetch-Dest: script\r\n\
Sec-Fetch-Mode: no-cors\r\n\
Sec-Fetch-Site: same-origin\r\n\r\n";
const BROWSER_TARGET: &[u8] = b"/assets/app.3f9a1c.js?v=2";

/// The C parsers, each behind one safe call.
#[expect(
    unsafe_code,
    reason = "each call gives C the bytes of a `Padded` and headers that live for the call, and a parser that accepts a head gives only slices of those bytes"
)]
mod c {
    use core::ffi::{c_char, c_int};
    use core::{ptr, slice};

    /// The readable bytes that `fbparse.h` needs after its input.
    const SLACK: usize = 64;

    /// A request, with `SLACK` readable bytes after it.
    pub struct Padded {
        bytes: Vec<u8>,
        len: usize,
    }

    impl Padded {
        pub fn new(request: &[u8]) -> Self {
            let mut bytes = request.to_vec();
            bytes.resize(request.len() + SLACK, 0);
            Self {
                bytes,
                len: request.len(),
            }
        }

        pub fn request(&self) -> &[u8] {
            &self.bytes[..self.len]
        }
    }

    /// One field line in the input: `struct phr_header`, `lht_header_t`, and `struct fb_header`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Header {
        name: *const c_char,
        name_len: usize,
        value: *const c_char,
        value_len: usize,
    }

    impl Header {
        /// The name. A continuation line of picohttpparser has no name.
        #[inline(always)]
        pub fn name(&self) -> &[u8] {
            if self.name.is_null() {
                return &[];
            }
            // SAFETY: only `Head::fields` gives a `Header`, and its parser pointed it into the input.
            unsafe { slice::from_raw_parts(self.name.cast(), self.name_len) }
        }

        #[inline(always)]
        pub fn value(&self) -> &[u8] {
            // SAFETY: as in `name`. Each parser gives each header a value.
            unsafe { slice::from_raw_parts(self.value.cast(), self.value_len) }
        }
    }

    /// The header places of one parser, which each of its calls uses again. Only a `Head` reads
    /// them, so no header is read after the input of its call.
    pub struct Headers(Vec<Header>);

    impl Headers {
        pub fn new(count: usize) -> Self {
            let empty = Header {
                name: ptr::null(),
                name_len: 0,
                value: ptr::null(),
                value_len: 0,
            };
            Self(vec![empty; count])
        }
    }

    /// A head that a parser accepted.
    pub struct Head<'a> {
        pub method: &'a [u8],
        pub target: &'a [u8],
        /// The digit of `HTTP/1.x`.
        pub minor: c_int,
        pub fields: &'a [Header],
        /// The bytes of the head.
        pub consumed: usize,
    }

    /// A rival parser.
    pub trait Parser {
        const NAME: &'static str;

        /// The head at the start of `input`, or `None` if the parser refuses it or finds no end.
        fn parse<'a>(input: &'a Padded, headers: &'a mut Headers) -> Option<Head<'a>>;
    }

    unsafe extern "C" {
        /// It gives the offset of the body, which is the head length, or a negative error.
        fn lht_parse_request(
            buf: *const c_char,
            len: usize,
            method: *mut *const c_char,
            method_len: *mut usize,
            path: *mut *const c_char,
            path_len: *mut usize,
            minor: *mut c_int,
            headers: *mut Header,
            count: *mut usize,
        ) -> c_int;
    }

    /// One call of a parser. `call` gives the head length above zero, as each rival does for a
    /// head that it accepts.
    #[inline(always)]
    fn head<'a>(
        input: &'a Padded,
        headers: &'a mut Headers,
        call: impl FnOnce(
            *const c_char,
            usize,
            [&mut *const c_char; 2],
            [&mut usize; 2],
            &mut c_int,
            *mut Header,
            &mut usize,
        ) -> c_int,
    ) -> Option<Head<'a>> {
        let (mut method, mut method_len, mut target, mut target_len) = (ptr::null(), 0, ptr::null(), 0);
        let (mut minor, mut count) = (0, headers.0.len());
        let consumed = call(
            input.bytes.as_ptr().cast(),
            input.len,
            [&mut method, &mut target],
            [&mut method_len, &mut target_len],
            &mut minor,
            headers.0.as_mut_ptr(),
            &mut count,
        );
        if consumed <= 0 {
            return None;
        }
        // SAFETY: the parser accepted the head, so the method, the target, and the first `count`
        // headers are slices of `input`, which lives for `'a`.
        Some(Head {
            method: unsafe { slice::from_raw_parts(method.cast(), method_len) },
            target: unsafe { slice::from_raw_parts(target.cast(), target_len) },
            minor,
            fields: &headers.0[..count],
            consumed: consumed as usize,
        })
    }

    /// A parser with the call of picohttpparser. With no last length, it looks for the end of the
    /// head in its one pass.
    macro_rules! parser {
        ($(#[$attribute:meta])* $type:ident, $name:literal, $call:ident) => {
            $(#[$attribute])*
            unsafe extern "C" {
                fn $call(
                    buf: *const c_char,
                    len: usize,
                    method: *mut *const c_char,
                    method_len: *mut usize,
                    path: *mut *const c_char,
                    path_len: *mut usize,
                    minor: *mut c_int,
                    headers: *mut Header,
                    count: *mut usize,
                    last_len: usize,
                ) -> c_int;
            }

            $(#[$attribute])*
            pub struct $type;

            $(#[$attribute])*
            impl Parser for $type {
                const NAME: &'static str = $name;

                #[inline(always)]
                fn parse<'a>(input: &'a Padded, headers: &'a mut Headers) -> Option<Head<'a>> {
                    head(input, headers, |buf, len, [method, target], [method_len, target_len], minor, headers, count| {
                        // SAFETY: `buf` has `len` bytes and the slack of `Padded` after them, the
                        // headers have `*count` places, and each other pointer is a live place.
                        unsafe { $call(buf, len, method, method_len, target, target_len, minor, headers, count, 0) }
                    })
                }
            }
        };
    }

    parser!(Pico, "pico", phr_parse_request);
    parser!(Fbparse, "fbparse", rv_fbparse);
    parser!(
        #[cfg(all(target_feature = "avx512bw", target_feature = "avx512vl"))]
        FbparseYmm,
        "fbparse-ymm",
        rv_fbparse_ymm
    );
    parser!(
        #[cfg(all(target_feature = "avx512bw", target_feature = "avx512vl"))]
        FbparseZmm,
        "fbparse-zmm",
        rv_fbparse_zmm
    );

    pub struct Lightning;

    impl Parser for Lightning {
        const NAME: &'static str = "lightning";

        #[inline(always)]
        fn parse<'a>(input: &'a Padded, headers: &'a mut Headers) -> Option<Head<'a>> {
            head(
                input,
                headers,
                |buf, len, [method, target], [method_len, target_len], minor, headers, count| {
                    // SAFETY: as for the call of picohttpparser.
                    unsafe {
                        lht_parse_request(buf, len, method, method_len, target, target_len, minor, headers, count)
                    }
                },
            )
        }
    }
}

/// The framing pass of a rival in the browser case: the request side of `src/framing.rs` of
/// http-net-bench at `7415649ac6c8` (Apache-2.0), which ran after httparse in N005. It keeps each
/// check of its source, in the same order.
mod framing {
    use super::c::Header;
    use super::decimal;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Framing {
        None,
        Length(u64),
        Chunked,
    }

    /// The rule that a head breaks.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Refusal {
        Version,
        Target,
        DuplicateLength,
        Length,
        Coding,
        UnsupportedCoding,
        LengthWithCoding,
        CodingBeforeHttp11,
        Body,
        Host,
        NoHost,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Method {
        Get,
        Head,
        Post,
        Put,
        Delete,
        Connect,
        Options,
        Trace,
        Patch,
        Other,
    }

    impl Method {
        #[inline]
        fn of(token: &[u8]) -> Self {
            match token {
                b"GET" => Self::Get,
                b"HEAD" => Self::Head,
                b"POST" => Self::Post,
                b"PUT" => Self::Put,
                b"DELETE" => Self::Delete,
                b"CONNECT" => Self::Connect,
                b"OPTIONS" => Self::Options,
                b"TRACE" => Self::Trace,
                b"PATCH" => Self::Patch,
                _ => Self::Other,
            }
        }
    }

    /// What the pass learns from a request head.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Facts {
        pub framing: Framing,
        pub keep_alive: bool,
        pub host_present: bool,
        pub upgrade: bool,
        pub expect_continue: bool,
        pub unknown_expectation: bool,
    }

    #[derive(Default)]
    struct Seen {
        length: Option<u64>,
        coding: bool,
        codings: usize,
        chunked: usize,
        last_chunked: bool,
        other_coding: bool,
        close: bool,
        keep_alive: bool,
        upgrade_token: bool,
        upgrade_offer: bool,
        expect_continue: bool,
        expect_other: bool,
        hosts: usize,
        host: Option<usize>,
    }

    #[inline]
    pub fn request(
        method: &[u8],
        target: &[u8],
        minor: i32,
        fields: &[Header],
        body_bytes_max: u64,
    ) -> Result<Facts, Refusal> {
        let http11 = match minor {
            1 => true,
            0 => false,
            _ => return Err(Refusal::Version),
        };
        if !target_valid(Method::of(method), target) {
            return Err(Refusal::Target);
        }
        let seen = scan(fields)?;
        let framing = match transfer(&seen, http11)? {
            Some(framing) => framing,
            None => match seen.length {
                Some(length) if length > body_bytes_max => return Err(Refusal::Body),
                Some(0) | None => Framing::None,
                Some(length) => Framing::Length(length),
            },
        };
        if seen.hosts > 1 {
            return Err(Refusal::Host);
        }
        match seen.host {
            Some(at) if !host_valid(fields[at].value()) => return Err(Refusal::Host),
            None if http11 => return Err(Refusal::NoHost),
            _ => {}
        }
        Ok(Facts {
            framing,
            keep_alive: if http11 {
                !seen.close
            } else {
                seen.keep_alive && !seen.close
            },
            host_present: seen.host.is_some(),
            upgrade: http11 && seen.upgrade_token && seen.upgrade_offer,
            expect_continue: http11 && seen.expect_continue && framing != Framing::None,
            unknown_expectation: seen.expect_other,
        })
    }

    #[inline]
    fn scan(fields: &[Header]) -> Result<Seen, Refusal> {
        let mut seen = Seen::default();
        for (at, field) in fields.iter().enumerate() {
            let (name, value) = (field.name(), field.value());
            if name.eq_ignore_ascii_case(b"content-length") {
                if seen.length.is_some() {
                    return Err(Refusal::DuplicateLength);
                }
                seen.length = Some(decimal(value).ok_or(Refusal::Length)?);
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                seen.coding = true;
                for element in elements(value) {
                    let (coding, parameters) = match element.iter().position(|&byte| byte == b';') {
                        Some(at) => (trim(&element[..at]), true),
                        None => (element, false),
                    };
                    if !is_token(coding) {
                        return Err(Refusal::Coding);
                    }
                    seen.codings += 1;
                    if coding.eq_ignore_ascii_case(b"chunked") {
                        if parameters {
                            return Err(Refusal::Coding);
                        }
                        seen.chunked += 1;
                        seen.last_chunked = true;
                    } else {
                        seen.other_coding = true;
                        seen.last_chunked = false;
                    }
                }
            } else if name.eq_ignore_ascii_case(b"connection") {
                for token in elements(value) {
                    if token.eq_ignore_ascii_case(b"close") {
                        seen.close = true;
                    } else if token.eq_ignore_ascii_case(b"keep-alive") {
                        seen.keep_alive = true;
                    } else if token.eq_ignore_ascii_case(b"upgrade") {
                        seen.upgrade_token = true;
                    }
                }
            } else if name.eq_ignore_ascii_case(b"upgrade") {
                seen.upgrade_offer |= elements(value).any(|protocol| !is_h2c(protocol));
            } else if name.eq_ignore_ascii_case(b"host") {
                seen.hosts += 1;
                seen.host = Some(at);
            } else if name.eq_ignore_ascii_case(b"expect") {
                for expectation in elements(value) {
                    if expectation.eq_ignore_ascii_case(b"100-continue") {
                        seen.expect_continue = true;
                    } else {
                        seen.expect_other = true;
                    }
                }
            }
        }
        Ok(seen)
    }

    #[inline]
    fn transfer(seen: &Seen, http11: bool) -> Result<Option<Framing>, Refusal> {
        if !seen.coding {
            return Ok(None);
        }
        if !http11 {
            return Err(Refusal::CodingBeforeHttp11);
        }
        if seen.length.is_some() {
            return Err(Refusal::LengthWithCoding);
        }
        if seen.codings == 0 || seen.chunked > 1 || !seen.last_chunked {
            return Err(Refusal::Coding);
        }
        if seen.other_coding {
            return Err(Refusal::UnsupportedCoding);
        }
        Ok(Some(Framing::Chunked))
    }

    /// An origin-form target has only the bytes of RFC 3986, and two hexadecimal digits after
    /// each `%`. The source reads only the first byte of an authority-form or absolute-form target.
    #[inline]
    fn target_valid(method: Method, target: &[u8]) -> bool {
        match target.first() {
            None => false,
            Some(b'/') => method != Method::Connect && is_target(target),
            Some(b'*') if target.len() == 1 => method == Method::Options,
            Some(_) => true,
        }
    }

    #[inline]
    fn is_tchar(byte: u8) -> bool {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
    }

    #[inline]
    fn is_token(bytes: &[u8]) -> bool {
        !bytes.is_empty() && bytes.iter().all(|&byte| is_tchar(byte))
    }

    #[inline]
    fn is_target_byte(byte: u8) -> bool {
        is_host_byte(byte) || matches!(byte, b':' | b'@' | b'/' | b'?')
    }

    /// An unreserved byte, a sub-delimiter, or `%`.
    #[inline]
    #[rustfmt::skip]
    fn is_host_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'%')
    }

    #[inline]
    fn is_target(bytes: &[u8]) -> bool {
        let mut at = 0;
        while at < bytes.len() {
            let byte = bytes[at];
            if !is_target_byte(byte) {
                return false;
            }
            if byte == b'%' {
                match (bytes.get(at + 1), bytes.get(at + 2)) {
                    (Some(high), Some(low)) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => at += 3,
                    _ => return false,
                }
            } else {
                at += 1;
            }
        }
        true
    }

    #[inline]
    fn trim(mut bytes: &[u8]) -> &[u8] {
        while let [b' ' | b'\t', rest @ ..] = bytes {
            bytes = rest;
        }
        while let [rest @ .., b' ' | b'\t'] = bytes {
            bytes = rest;
        }
        bytes
    }

    fn is_h2c(protocol: &[u8]) -> bool {
        let name = protocol.split(|&byte| byte == b'/').next().unwrap_or(protocol);
        name.eq_ignore_ascii_case(b"h2c")
    }

    /// `uri-host [":" port]`, or an empty value.
    fn host_valid(value: &[u8]) -> bool {
        if value.is_empty() {
            return true;
        }
        let (host, port) = if value[0] == b'[' {
            let Some(close) = value.iter().position(|&byte| byte == b']') else {
                return false;
            };
            let literal = &value[1..close];
            if literal.is_empty()
                || !literal
                    .iter()
                    .all(|&byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.' | b'v' | b'V'))
            {
                return false;
            }
            match &value[close + 1..] {
                [] => (&value[..0], None),
                [b':', port @ ..] => (&value[..0], Some(port)),
                _ => return false,
            }
        } else {
            match value.iter().rposition(|&byte| byte == b':') {
                Some(0) => return false,
                Some(colon) => (&value[..colon], Some(&value[colon + 1..])),
                None => (value, None),
            }
        };
        let mut at = 0;
        while let Some(offset) = host[at..].iter().position(|&byte| byte == b'%') {
            let percent = at + offset;
            match (host.get(percent + 1), host.get(percent + 2)) {
                (Some(high), Some(low)) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => at = percent + 3,
                _ => return false,
            }
        }
        host.iter().all(|&byte| is_host_byte(byte)) && port.is_none_or(|port| port.iter().all(u8::is_ascii_digit))
    }

    /// The elements of a comma-separated list, with no whitespace around each and no empty
    /// element. A comma in a quoted string separates nothing.
    #[inline]
    fn elements(value: &[u8]) -> Elements<'_> {
        Elements {
            rest: value,
            quoted: value.contains(&b'"'),
        }
    }

    struct Elements<'a> {
        rest: &'a [u8],
        quoted: bool,
    }

    impl<'a> Iterator for Elements<'a> {
        type Item = &'a [u8];

        #[inline]
        fn next(&mut self) -> Option<&'a [u8]> {
            while !self.rest.is_empty() {
                let end = if self.quoted {
                    element_end(self.rest)
                } else {
                    self.rest
                        .iter()
                        .position(|&byte| byte == b',')
                        .unwrap_or(self.rest.len())
                };
                let element = trim(&self.rest[..end]);
                self.rest = self.rest.get(end + 1..).unwrap_or(&[]);
                if !element.is_empty() {
                    return Some(element);
                }
            }
            None
        }
    }

    fn element_end(bytes: &[u8]) -> usize {
        let (mut at, mut quoted) = (0, false);
        while at < bytes.len() {
            match bytes[at] {
                b'"' => quoted = !quoted,
                b'\\' if quoted => at += 1,
                b',' if !quoted => return at,
                _ => {}
            }
            at += 1;
        }
        bytes.len()
    }
}

/// The value of one or more decimal digits, if it fits in a `u64`.
#[inline]
fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |value, &digit| {
        let digit = digit.is_ascii_digit().then(|| u64::from(digit - b'0'))?;
        value.checked_mul(10)?.checked_add(digit)
    })
}

/// The answers of the NET-K-1 consumer: the route, the ID in the path, the Bearer token of a
/// route that needs one, and the end of the body in the input.
type Answer<'a> = (u8, Option<u64>, Option<&'a [u8]>, Option<u64>);

#[inline(always)]
fn route(method: &[u8], path: &[u8]) -> (u8, Option<u64>) {
    let (route, digits) = match (method, path) {
        (b"GET", b"/feed") => return (1, None),
        (b"GET", b"/health") => return (2, None),
        (b"POST", b"/posts") => return (3, None),
        (b"GET", rest) => (4, rest.strip_prefix(b"/posts/")),
        (b"POST", rest) => (
            5,
            rest.strip_prefix(b"/posts/")
                .and_then(|rest| rest.strip_suffix(b"/like")),
        ),
        _ => return (0, None),
    };
    let Some(digits) = digits.filter(|digits| !digits.contains(&b'/')) else {
        return (0, None);
    };
    (route, decimal(digits).filter(|&id| digits.len() <= 16 && id != 0))
}

/// The consumer on rsnetwork, as the kernel bench has it: the parse gave the framing.
#[inline(always)]
fn answer<'a>(head: &RequestHead<'a>, fields: &[Field<'a>], input_bytes: usize) -> Answer<'a> {
    let (route, id) = route(head.method().as_bytes(), head.target().as_bytes());
    let token = fields
        .iter()
        .find(|field| field.name().eq_ignore_ascii_case(b"authorization"))
        .and_then(|field| field.value().strip_prefix(b"Bearer "));
    let end = match head.framing() {
        Framing::Length(length) => (head.consumed() as u64)
            .checked_add(length)
            .filter(|&end| end <= input_bytes as u64),
        _ => None,
    };
    (route, id, token.filter(|_| matches!(route, 3 | 5)), end)
}

/// The consumer on a rival, as `ref_parse_with` of cursed-http `tests/testlib.h` has it: one walk
/// of the headers for the first Authorization and the one Content-Length, of 1 to 9 digits with no
/// leading zero. It gives `None` where its source leaves the request to a slower path.
#[inline(always)]
fn rival_answer<'a>(head: &Head<'a>, input_bytes: usize) -> Option<Answer<'a>> {
    if head.minor != 1 {
        return None;
    }
    let (route, id) = route(head.method, head.target);
    let (mut token, mut authorization, mut length) = (None, false, None);
    for field in head.fields {
        let name = field.name();
        if name.eq_ignore_ascii_case(b"authorization") && !authorization {
            authorization = true;
            token = field.value().strip_prefix(b"Bearer ");
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let digits = field.value();
            if length.is_some() || digits.len() > 9 || (digits.len() > 1 && digits[0] == b'0') {
                return None;
            }
            length = Some(decimal(digits)?);
        } else if name
            .get(..16)
            .is_some_and(|start| start.eq_ignore_ascii_case(b"transfer-encodin"))
        {
            return None;
        }
    }
    let end = (head.consumed as u64)
        .checked_add(length.unwrap_or(0))
        .filter(|&end| end <= input_bytes as u64);
    Some((route, id, token.filter(|_| matches!(route, 3 | 5)), end))
}

#[inline(never)]
fn ours_raw(parser: &mut RequestParser, request: &[u8]) {
    black_box(parser.parse(request).unwrap().unwrap());
}

#[inline(never)]
fn ours_logic<'a>(parser: &mut RequestParser, request: &'a [u8], fields: &mut Vec<Field<'a>>) {
    let head = parser.parse_with_fields(request, fields).unwrap().unwrap();
    black_box(answer(&head, fields, request.len()));
}

/// `Ok` if `P` reads each request as rsnetwork does: the method, the target, each field line, the
/// head length, and the answers of the consumer.
fn agrees<P: Parser>(heads: &[Padded], headers: &mut Headers) -> Result<(), String> {
    let mut parser = RequestParser::new(LIMITS);
    let mut fields = Vec::with_capacity(FIELDS);
    for (at, input) in heads.iter().enumerate() {
        let request = input.request();
        let ours = parser.parse_with_fields(request, &mut fields).unwrap().unwrap();
        let Some(theirs) = P::parse(input, headers) else {
            return Err(format!("it refuses request {at}"));
        };
        let lines = theirs.fields.iter().map(|field| (field.name(), field.value()));
        if theirs.method != ours.method().as_bytes()
            || theirs.target != ours.target().as_bytes()
            || theirs.consumed != ours.consumed()
            || !lines.eq(fields.iter().map(|field| (field.name(), field.value())))
            || rival_answer(&theirs, request.len()) != Some(answer(&ours, &fields, request.len()))
        {
            return Err(format!("it reads request {at} in another way than rsnetwork"));
        }
    }
    Ok(())
}

/// The `raw` and the `logic` routine of `P` on a corpus.
fn corpus<'a, P: Parser>(heads: &'a [Padded]) -> [(&'static str, Routine<'a>); 2] {
    let (mut raw, mut logic) = (Headers::new(FIELDS), Headers::new(FIELDS));
    let check = agrees::<P>(heads, &mut raw);
    [
        (
            P::NAME,
            checked(check.clone(), move |b| {
                b.iter(|| {
                    for input in black_box(heads) {
                        black_box(P::parse(input, &mut raw).unwrap());
                    }
                });
            }),
        ),
        (
            P::NAME,
            checked(check, move |b| {
                b.iter(|| {
                    for input in black_box(heads) {
                        let head = P::parse(input, &mut logic).unwrap();
                        black_box(rival_answer(&head, input.request().len()));
                    }
                });
            }),
        ),
    ]
}

/// The N005 framing summary of a rival: its parse, and then the framing pass.
type Summary<'a> = (&'a [u8], &'a [u8], usize, usize, framing::Framing, bool, bool);

#[inline(always)]
fn summary<'a>(head: &Head<'a>) -> Result<(Summary<'a>, framing::Facts), framing::Refusal> {
    let facts = framing::request(
        head.method,
        head.target,
        head.minor,
        head.fields,
        BROWSER_BODY_BYTES_MAX,
    )?;
    let summary = (
        head.method,
        head.target,
        head.fields.len(),
        head.consumed,
        facts.framing,
        facts.keep_alive,
        facts.host_present,
    );
    Ok((summary, facts))
}

/// The browser routine of `P`. Its check has the answers of the published benchmark.
fn browser<'a, P: Parser>(input: &'a Padded) -> (&'static str, Routine<'a>) {
    let mut headers = Headers::new(BROWSER_FIELDS);
    let expected: Summary<'_> = (
        b"GET",
        BROWSER_TARGET,
        12,
        BROWSER.len(),
        framing::Framing::None,
        true,
        true,
    );
    let facts = framing::Facts {
        framing: framing::Framing::None,
        keep_alive: true,
        host_present: true,
        upgrade: false,
        expect_continue: false,
        unknown_expectation: false,
    };
    let check = match P::parse(input, &mut headers).as_ref().map(summary) {
        Some(Ok(found)) if found == (expected, facts) => Ok(()),
        Some(Ok(_)) => Err(String::from("its framing summary differs from the published one")),
        Some(Err(refusal)) => Err(format!("the framing pass refuses its head: {refusal:?}")),
        None => Err(String::from("it refuses the request")),
    };
    (
        P::NAME,
        checked(check, move |b| {
            b.iter(|| {
                let head = P::parse(black_box(input), &mut headers).unwrap();
                black_box(&summary(&head).map(|(summary, _)| summary));
            });
        }),
    )
}

/// The routines of each rival on this CPU, from a function that is generic over the parser.
macro_rules! rivals {
    ($routine:ident($input:expr)) => {
        [
            $routine::<Pico>($input),
            $routine::<Lightning>($input),
            $routine::<Fbparse>($input),
            #[cfg(all(target_feature = "avx512bw", target_feature = "avx512vl"))]
            $routine::<c::FbparseYmm>($input),
            #[cfg(all(target_feature = "avx512bw", target_feature = "avx512vl"))]
            $routine::<c::FbparseZmm>($input),
        ]
    };
}

pub fn cases(c: &mut Criterion<Measured>, ours_first: bool) {
    for (name, count) in [
        ("api", 4096),
        ("curl", 512),
        ("chrome", 512),
        ("firefox", 512),
        ("long", 512),
    ] {
        let heads: Vec<Padded> = records(&format!("h1_{name}"))
            .iter()
            .map(|request| Padded::new(request))
            .collect();
        assert_eq!(heads.len(), count);
        let heads = heads.as_slice();
        // Each record is one request: a head, and the body that its framing gives.
        let (mut raw, mut logic) = (RequestParser::new(LIMITS), RequestParser::new(LIMITS));
        let mut fields = Vec::with_capacity(FIELDS);
        for input in heads {
            let request = input.request();
            let end = request.windows(4).position(|window| window == b"\r\n\r\n").unwrap() + 4;
            let head = raw.parse(request).unwrap().unwrap();
            assert_eq!(head.consumed(), end);
            assert_eq!(head.framing(), Framing::Length((request.len() - end) as u64));
            assert_eq!(logic.parse_with_fields(request, &mut fields).unwrap(), Some(head));
            assert!(head.fields().eq(fields.iter().copied()));
            assert_eq!(answer(&head, &fields, request.len()).3, Some(request.len() as u64));
        }
        let ours: [Timed<'_>; 2] = [
            Box::new(move |b| {
                b.iter(|| {
                    for input in black_box(heads) {
                        ours_raw(&mut raw, input.request());
                    }
                });
            }),
            Box::new(move |b| {
                b.iter(|| {
                    for input in black_box(heads) {
                        ours_logic(&mut logic, input.request(), &mut fields);
                    }
                });
            }),
        ];
        let mut theirs = rivals!(corpus(heads)).map(IntoIterator::into_iter);
        for (mode, ours) in ["raw", "logic"].into_iter().zip(ours) {
            let theirs = theirs.iter_mut().filter_map(Iterator::next).collect();
            group(
                c,
                &format!("http1/{name}_{mode}"),
                count as u64,
                ours_first,
                ours,
                theirs,
            );
        }
    }

    let input = &Padded::new(BROWSER);
    let mut parser = RequestParser::new(Limits {
        fields: BROWSER_FIELDS,
        ..LIMITS
    });
    let head = parser.parse(input.request()).unwrap().unwrap();
    assert_eq!(
        (
            head.method().as_bytes(),
            head.target().as_bytes(),
            head.fields().count(),
            head.consumed(),
            head.framing(),
            head.persistent(),
            head.authority().is_some(),
        ),
        (
            &b"GET"[..],
            BROWSER_TARGET,
            12,
            BROWSER.len(),
            Framing::Length(0),
            true,
            true
        )
    );
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            let head = parser.parse(black_box(input.request())).unwrap().unwrap();
            black_box((
                head.method(),
                head.target(),
                head.fields().count(),
                head.consumed(),
                head.framing(),
                head.persistent(),
                head.authority().is_some(),
            ));
        });
    });
    let theirs = rivals!(browser(input)).into();
    group(c, "http1/browser_16", 1, ours_first, ours, theirs);
}
