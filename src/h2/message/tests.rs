//! The checks of RFC 9113, section 8, on decoded header sections. The test writes the blocks, so a
//! field name keeps its case.

use core::num::NonZeroU64;

use rstypes::buffer::Buffer as _;
use rstypes::capacity::Budget;

use super::{Head, Heads, Refusal, Section};
use crate::hpack::huffman::{self, Case};
use crate::hpack::table::STATIC;
use crate::hpack::{Decoder, Limits};
use crate::message::{ResponseHead, Shared, Version};
use crate::priority::Priority;
use crate::value::MethodKind;

const LIMITS: Limits = Limits {
    table_bytes: 4096,
    list_bytes: 4096,
    work: 64 * 1024,
};

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 20).unwrap())
}

/// The field lines of a section, each a name and a value.
type Lines = Vec<(&'static [u8], &'static [u8])>;

/// A header block of `lines`, each a literal whose first byte starts with the bits `kind` (RFC 7541, section 6.2).
/// With `coded`, a name of the static table comes as its index, and each other string in the Huffman code.
fn block(kind: u8, coded: bool, lines: &[(&[u8], &[u8])]) -> Vec<u8> {
    // The largest index that fits in the prefix of an insertion, or of another literal.
    let most = if kind == INSERTION { 62 } else { 14 };
    let mut block = Vec::new();
    for &(name, value) in lines {
        let index = (1..=most).find(|&index| coded && STATIC.get(index - 1).is_some_and(|entry| entry.0 == name));
        block.push(kind | u8::try_from(index.unwrap_or(0)).unwrap());
        for string in index.is_none().then_some(name).into_iter().chain([value]) {
            let mut code = [0; 64];
            let len = huffman::encode(string, Case::Same, &mut code, 64).unwrap();
            let (mark, string) = if coded { (0x80, &code[..len]) } else { (0, string) };
            block.push(mark | u8::try_from(string.len()).unwrap());
            block.extend_from_slice(string);
        }
    }
    block
}

/// The first bits of a literal with no indexing, and of one with incremental indexing.
const LITERAL: u8 = 0;
const INSERTION: u8 = 0x40;

/// The request that a connection received before, which has each part that a head keeps.
const BEFORE: [(&[u8], &[u8]); 9] = [
    (b":method", b"CONNECT"),
    (b":scheme", b"http"),
    (b":authority", b"before.test"),
    (b":path", b"/before"),
    (b":protocol", b"before"),
    (b"host", b"before.test"),
    (b"content-length", b"9"),
    (b"priority", b"u=1"),
    (b"priority", b"i"),
];

/// Decodes `block` into a head for `section`.
fn decoded(heads: &mut Heads, decoder: &mut Decoder, section: Section, block: &[u8]) -> Result<Shared<Head>, Refusal> {
    let mut head = heads.head(section)?;
    decoder.decode(block, &mut heads.sink(head.alone().unwrap())).unwrap();
    Ok(head)
}

/// Decodes `lines` into the head of a `section`, and ends the head with `end`. The lines come as literals, as
/// insertions, and as entries of the dynamic table, many times. The table holds them one time, so its ring wraps in
/// another line each time. Each form gives the same lines, or the same refusal. Each head takes the memory of
/// [`BEFORE`].
fn checked<T>(
    lines: &[(&[u8], &[u8])],
    section: Section,
    end: impl Fn(&mut Heads, Shared<Head>) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    let budget = budget();
    let table_bytes = lines.iter().map(|(name, value)| name.len() + value.len() + 32).sum();
    let mut decoder = Decoder::new(Limits { table_bytes, ..LIMITS }, &budget).unwrap();
    let mut heads = Heads::new(LIMITS.list_bytes, &budget).unwrap();
    let mut decode = |lines: &[u8]| {
        let before = decoded(
            &mut heads,
            &mut decoder,
            Section::Request,
            &block(LITERAL, false, &BEFORE),
        )?;
        heads.recycle(Some(before));
        let head = decoded(&mut heads, &mut decoder, section, lines)?;
        Ok((head.bytes().to_vec(), end(&mut heads, head)?))
    };
    // The index of the newest entry is 62 (RFC 7541, section 2.3.3).
    let entries: Vec<_> = (0..lines.len())
        .rev()
        .map(|age| 0x80 | u8::try_from(62 + age).unwrap())
        .collect();
    let mut kept = decode(&block(LITERAL, false, lines));
    for coded in [false, true].repeat(16) {
        for form in [
            block(LITERAL, coded, lines),
            block(INSERTION, coded, lines),
            entries.clone(),
        ] {
            let next = decode(&form);
            let bytes = |head: &Result<(Vec<u8>, T), Refusal>| {
                head.as_ref().map(|head| head.0.clone()).map_err(|&refusal| refusal)
            };
            assert_eq!(bytes(&next), bytes(&kept));
            kept = next;
        }
    }
    kept.map(|(_, head)| head)
}

/// Ends the head of a request to a server with no extended CONNECT.
fn plain(heads: &mut Heads, head: Shared<Head>) -> Result<Shared<Head>, Refusal> {
    heads.request(&head, false).map(|()| head)
}

/// Ends the head of a request to a server with extended CONNECT.
fn extended(heads: &mut Heads, head: Shared<Head>) -> Result<Shared<Head>, Refusal> {
    heads.request(&head, true).map(|()| head)
}

fn response(heads: &mut Heads, head: Shared<Head>) -> Result<ResponseHead, Refusal> {
    heads.response(&head)?;
    Ok(ResponseHead::multiplexed(head, Version::Http2))
}

/// The pseudo-header fields of an extended CONNECT request (RFC 8441, section 4).
const EXTENDED: [(&[u8], &[u8]); 5] = [
    (b":method", b"CONNECT"),
    (b":scheme", b"https"),
    (b":authority", b"server.test"),
    (b":path", b"/chat"),
    (b":protocol", b"websocket"),
];

/// The request pseudo-header fields of RFC 9113, section 8.3.1, and then `fields`.
fn get(fields: &[(&'static [u8], &'static [u8])]) -> Vec<(&'static [u8], &'static [u8])> {
    let mut lines: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"server.test"),
        (b":path", b"/a?b"),
    ];
    lines.extend_from_slice(fields);
    lines
}

#[test]
fn a_request_section_is_malformed_exactly_when_rfc_9113_section_8_says() {
    let malformed: [(&str, Lines); 27] = [
        ("an uppercase name", get(&[(b"Accept", b"x")])),
        ("a name that is not a token", get(&[(b"a b", b"x")])),
        ("a value with whitespace at its start", get(&[(b"accept", b" x")])),
        ("a value with a CR", get(&[(b"accept", b"x\ry")])),
        ("a value with a NUL", get(&[(b"accept", b"x\0y")])),
        ("connection", get(&[(b"connection", b"close")])),
        ("keep-alive", get(&[(b"keep-alive", b"5")])),
        ("proxy-connection", get(&[(b"proxy-connection", b"close")])),
        ("transfer-encoding", get(&[(b"transfer-encoding", b"chunked")])),
        ("upgrade", get(&[(b"upgrade", b"h2c")])),
        ("te other than trailers", get(&[(b"te", b"gzip")])),
        (
            "a pseudo-header after a field",
            vec![
                (b":method", b"GET"),
                (b"accept", b"x"),
                (b":scheme", b"https"),
                (b":path", b"/"),
                (b":authority", b"a"),
            ],
        ),
        ("an unknown pseudo-header", get(&[(b":other", b"x")])),
        ("a :protocol of GET", get(&[(b":protocol", b"websocket")])),
        ("a :protocol with no :path", [&EXTENDED[..3], &EXTENDED[4..]].concat()),
        (
            "a :protocol that is not a token",
            [&EXTENDED[..4], &[(b":protocol", b"web socket")]].concat(),
        ),
        ("a :status", get(&[(b":status", b"200")])),
        ("two :path", get(&[(b":path", b"/")])),
        (
            "no :method",
            vec![(b":scheme", b"https"), (b":authority", b"a"), (b":path", b"/")],
        ),
        (
            "no :path",
            vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a")],
        ),
        (
            "an absolute :path",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"a"),
                (b":path", b"https://a/"),
            ],
        ),
        (
            "a * :path of GET",
            vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"a"),
                (b":path", b"*"),
            ],
        ),
        (
            "no authority for https",
            vec![(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")],
        ),
        ("a host that names another authority", get(&[(b"host", b"other.test")])),
        (
            "CONNECT with a :path",
            vec![(b":method", b"CONNECT"), (b":authority", b"a:443"), (b":path", b"/")],
        ),
        (
            "CONNECT with no port",
            vec![(b":method", b"CONNECT"), (b":authority", b"a")],
        ),
        (
            "two content-length values",
            get(&[(b"content-length", b"1"), (b"content-length", b"2")]),
        ),
    ];
    for (case, lines) in malformed {
        let checked = checked(&lines, Section::Request, extended);
        assert!(matches!(checked, Err(Refusal::Malformed)), "{case}");
    }

    let head = checked(
        &get(&[
            (b"accept", b"text/plain"),
            (b"te", b"trailers"),
            (b"content-length", b"5"),
        ]),
        Section::Request,
        plain,
    )
    .unwrap();
    assert_eq!(head.method().as_bytes(), b"GET");
    assert_eq!(head.target().as_bytes(), b"/a?b");
    assert_eq!(head.authority().unwrap().as_bytes(), b"server.test");
    assert_eq!(head.scheme().unwrap().as_bytes(), b"https");
    assert_eq!(head.length(), Some(5));
    assert_eq!(head.priority(), Priority::DEFAULT);
    let fields: Vec<_> = head.fields().map(|field| (field.name(), field.value())).collect();
    assert_eq!(
        fields,
        [
            (&b"accept"[..], &b"text/plain"[..]),
            (b"te", b"trailers"),
            (b"content-length", b"5")
        ]
    );
    // The Host field gives the authority of a request with no `:authority`.
    let lines: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b"host", b"h.test"),
    ];
    assert_eq!(
        checked(&lines, Section::Request, plain)
            .unwrap()
            .authority()
            .unwrap()
            .as_bytes(),
        b"h.test"
    );
    // A CONNECT request has only its method and its authority, which is its target.
    let lines: Vec<(&[u8], &[u8])> = vec![(b":method", b"CONNECT"), (b":authority", b"a.test:443")];
    let connect = checked(&lines, Section::Request, plain).unwrap();
    assert_eq!(connect.target().as_bytes(), b"a.test:443");
    assert!(connect.scheme().is_none());
    assert!(connect.protocol().is_none());
    // An extended CONNECT request has each of them, and only a server that enabled it takes one.
    let chat = checked(&EXTENDED, Section::Request, extended).unwrap();
    assert_eq!(chat.protocol(), Some(&b"websocket"[..]));
    assert_eq!(chat.target().as_bytes(), b"/chat");
    let refused = checked(&EXTENDED, Section::Request, plain);
    assert!(matches!(refused, Err(Refusal::Malformed)));
    // An asterisk is the target of OPTIONS for the server as a whole.
    let lines: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"OPTIONS"),
        (b":scheme", b"https"),
        (b":authority", b"a"),
        (b":path", b"*"),
    ];
    checked(&lines, Section::Request, plain).unwrap();
}

#[test]
fn a_response_section_has_one_three_digit_status_and_http2_has_no_101() {
    let malformed: [(&str, Lines); 6] = [
        ("no :status", vec![(b"server", b"x")]),
        ("a status of two digits", vec![(b":status", b"20")]),
        ("a status that is not a number", vec![(b":status", b"2x0")]),
        ("101", vec![(b":status", b"101")]),
        ("a request pseudo-header", vec![(b":status", b"200"), (b":path", b"/")]),
        ("an uppercase name", vec![(b":status", b"200"), (b"Server", b"x")]),
    ];
    for (case, lines) in malformed {
        let checked = checked(&lines, Section::Response, response);
        assert!(matches!(checked, Err(Refusal::Malformed)), "{case}");
    }
    let lines: Vec<(&[u8], &[u8])> = vec![(b":status", b"103"), (b"link", b"</a>")];
    assert!(checked(&lines, Section::Response, response).is_ok_and(|head| head.status().code() == 103));
    let lines: Vec<(&[u8], &[u8])> = vec![(b":status", b"200"), (b"content-length", b"7")];
    let Ok(head) = checked(&lines, Section::Response, response) else {
        panic!("a final response")
    };
    assert_eq!((head.status().code(), head.length()), (200, Some(7)));
    // The method of the request can change the length (RFC 9110, sections 9.3.2 and 9.3.6).
    for (method, length) in [
        (MethodKind::Other, Some(7)),
        (MethodKind::Head, Some(0)),
        (MethodKind::Connect, None),
    ] {
        assert_eq!(head.clone().answering(method).length(), length, "{method:?}");
    }
    // A 204 response has no body, whatever its fields say.
    let lines: Vec<(&[u8], &[u8])> = vec![(b":status", b"204")];
    let Ok(head) = checked(&lines, Section::Response, response) else {
        panic!("a final response")
    };
    assert_eq!(head.length(), Some(0));
}

#[test]
fn a_trailer_section_has_no_pseudo_header_and_keeps_its_fields_in_order() {
    let lines: Vec<(&[u8], &[u8])> = vec![(b":status", b"200")];
    assert!(matches!(
        checked(&lines, Section::Trailers, Heads::trailers),
        Err(Refusal::Malformed)
    ));
    let lines: Vec<(&[u8], &[u8])> = vec![(b"grpc-status", b"0"), (b"grpc-message", b"ok")];
    let lease = checked(&lines, Section::Trailers, Heads::trailers).unwrap();
    assert_eq!(lease.bytes(), b"grpc-status: 0\r\ngrpc-message: ok\r\n");
}
