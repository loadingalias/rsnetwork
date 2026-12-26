//! The contracts of the head parsers and writers. Each expected result comes from the grammar and
//! the rules of RFC 9112 and RFC 9110, not from the code under test.

use core::num::NonZeroUsize;

use rstypes::buffer::WriteLoan;

use super::{
    Framing, Limits, ParseError, RequestHead, RequestParser, ResponseParser, WriteError, begin_chunk, end_chunk,
    last_chunk, write_head, write_request,
};
use crate::message::Version;
use crate::value::{Field, Method, Status, Target};

/// The method, target, fields, consumed count, and framing of a head.
type Summary<'a> = (&'a [u8], &'a [u8], Vec<(&'a [u8], &'a [u8])>, usize, Framing);

fn summary(head: RequestHead<'_>) -> Summary<'_> {
    (
        head.method().as_bytes(),
        head.target().as_bytes(),
        head.fields().map(|field| (field.name(), field.value())).collect(),
        head.consumed(),
        head.framing(),
    )
}

const LIMITS: Limits = Limits {
    head_bytes: 1024,
    fields: 16,
    name_bytes: 64,
    value_bytes: 256,
};

fn parser() -> RequestParser {
    RequestParser::new(LIMITS)
}

fn parse<'a>(parser: &mut RequestParser, input: &'a [u8]) -> Option<Summary<'a>> {
    parser.parse(input).unwrap().map(summary)
}

/// A head with an extension method, a repeated field, edge whitespace, and bytes above 0x7F,
/// then its body of 5 bytes.
const LENGTH_HEAD: &[u8] =
    b"PURGE /cache/item?x=1 HTTP/1.1\r\nHost:\t example.com \t\r\nX-Tag: \t \r\nx-tag:\t b\t c \r\nX-Name: caf\xc3\xa9\r\nContent-Length:\t5 \t\r\n\r\n";

/// A head with a chunked body, then its body and the start of the next request.
const CHUNKED_HEAD: &[u8] = b"POST /upload HTTP/1.1\r\nhost: example.com\r\nTransfer-Encoding:\t chunked \t\r\n\r\n";

/// The bytes of a head can arrive in any pieces: whole, in two parts that split at each position,
/// or one byte at a time. Each way gives the same head and consumed count, and none gives a head
/// before its last byte arrives. The bytes after the head stay unread.
#[test]
fn split_and_byte_at_a_time_input_give_the_same_head() {
    let cases: [(&[u8], &[u8], Summary<'_>); 2] = [
        (
            LENGTH_HEAD,
            b"hello",
            (
                b"PURGE",
                b"/cache/item?x=1",
                vec![
                    (b"Host", b"example.com"),
                    (b"X-Tag", b""),
                    (b"x-tag", b"b\t c"),
                    (b"X-Name", b"caf\xc3\xa9"),
                    (b"Content-Length", b"5"),
                ],
                LENGTH_HEAD.len(),
                Framing::Length(5),
            ),
        ),
        (
            CHUNKED_HEAD,
            b"5\r\nhello\r\n0\r\n\r\nGET / HTTP/1.1\r\n",
            (
                b"POST",
                b"/upload",
                vec![(b"host", b"example.com"), (b"Transfer-Encoding", b"chunked")],
                CHUNKED_HEAD.len(),
                Framing::Chunked,
            ),
        ),
    ];
    for (head, after, expected) in cases {
        let input = [head, after].concat();
        assert_eq!(parse(&mut parser(), &input), Some(expected.clone()));
        let mut fields = Vec::with_capacity(expected.2.len());
        for split in 1..input.len() {
            let mut collecting = parser();
            let first = collecting.parse_with_fields(&input[..split], &mut fields).unwrap();
            if split < head.len() {
                assert!(first.is_none() && fields.is_empty());
                assert!(collecting.parse_with_fields(&input, &mut fields).unwrap().is_some());
            } else {
                assert!(first.is_some());
            }
            assert!(
                fields
                    .iter()
                    .map(|f| (f.name(), f.value()))
                    .eq(expected.2.iter().copied())
            );

            let mut parser = parser();
            let first = parse(&mut parser, &input[..split]);
            assert_eq!(
                first,
                (split >= head.len()).then(|| expected.clone()),
                "split at {split}"
            );
            if first.is_none() {
                assert_eq!(parse(&mut parser, &input), Some(expected.clone()), "split at {split}");
            }
        }
        let mut parser = parser();
        let first = (1..=input.len()).find_map(|len| parse(&mut parser, &input[..len]).map(|head| (len, head)));
        assert_eq!(first, Some((head.len(), expected)));
    }
}

/// A head refuses as soon as its limit is reached with no end of the head, also when its bytes
/// arrive one at a time. A head of exactly the limit passes. The field limit works the same way.
#[test]
fn a_head_over_its_limit_refuses_before_it_ends() {
    let limits = |head_bytes, fields| {
        RequestParser::new(Limits {
            head_bytes,
            fields,
            ..LIMITS
        })
    };
    let len = LENGTH_HEAD.len();
    assert!(limits(len, 5).parse(LENGTH_HEAD).unwrap().is_some());

    let mut parser = limits(len - 1, 5);
    for end in 0..len - 1 {
        assert_eq!(parser.parse(&LENGTH_HEAD[..end]), Ok(None), "{end} bytes");
    }
    assert_eq!(parser.parse(&LENGTH_HEAD[..len - 1]), Err(ParseError::HeadTooLarge));
    assert_eq!(limits(len - 1, 5).parse(LENGTH_HEAD), Err(ParseError::HeadTooLarge));

    assert_eq!(limits(len, 4).parse(LENGTH_HEAD), Err(ParseError::TooManyFields));
}

/// A binary body starts at the empty line. A CR at the end of a receive waits for exactly one LF.
#[test]
fn a_line_end_at_any_offset_leaves_the_binary_body_intact() {
    for value_len in 0..=129 {
        let mut wire = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nX: ".to_vec();
        wire.extend(core::iter::repeat_n(0xff, value_len));
        let field_end = wire.len();
        wire.extend_from_slice(b"\r\n\r\n");
        let body = b"\n\r\0\x7f";
        wire.extend_from_slice(body);
        for split in [0, field_end, field_end + 1, field_end + 3] {
            let mut parser = parser();
            assert_eq!(parser.parse(&wire[..split]), Ok(None));
            let head = parser.parse(&wire).unwrap().unwrap();
            assert_eq!(&wire[head.consumed()..], body);
            assert_eq!(
                head.fields().last().unwrap().value(),
                &wire[field_end - value_len..field_end]
            );
        }
        if value_len != 0 {
            wire[field_end - 1] = 0x7f;
            assert_eq!(parser().parse(&wire[..field_end + 4]), Err(ParseError::Malformed));
            wire[field_end - 1] = 0xff;
        }
        let mut parser = parser();
        assert_eq!(parser.parse(&wire[..=field_end]), Ok(None));
        wire[field_end + 1] = b'X';
        assert_eq!(parser.parse(&wire[..field_end + 2]), Err(ParseError::Malformed));
    }
}

/// A size refusal has the same status with a complete or partial receive. A bad line end refuses immediately.
#[test]
fn field_limits_keep_their_error_when_a_name_or_value_is_malformed() {
    let limits = Limits {
        name_bytes: 4,
        value_bytes: 3,
        ..LIMITS
    };
    for (input, error) in [
        (
            &b"GET / HTTP/1.1\r\nHost: a\r\nX: ab\0c\r\n\r\n"[..],
            ParseError::FieldTooLarge,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX Bad: v\r\n\r\n",
            ParseError::FieldTooLarge,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX Y: long\r\n\r\n",
            ParseError::FieldTooLarge,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX:\t a\0b \t\r\n\r\n",
            ParseError::Malformed,
        ),
        (b"GET / HTTP/1.1\r\nHost: a\r\nX:\0\r\n\r\n", ParseError::Malformed),
    ] {
        for split in 0..input.len() {
            let mut parser = RequestParser::new(limits);
            assert_eq!(parser.parse(&input[..split]), Ok(None));
            assert_eq!(parser.parse(input), Err(error));
        }
    }
    let malformed = b"GET / HTTP/1.1\r\nHost: a\r\nX: ab\0c\r\nY\n";
    assert_eq!(RequestParser::new(limits).parse(malformed), Err(ParseError::Malformed));
}

/// RFC 9110 section 5.6.2 gives the token alphabet. Only the first colon ends a field name.
#[test]
fn a_field_name_ends_at_the_first_colon_and_accepts_each_token_octet() {
    let token = b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\nX?Y: v\r\n\r\n";
    let at = wire.iter().position(|&byte| byte == b'?').unwrap();
    for padding in [0, 8, 32] {
        let mut wire = wire.to_vec();
        wire.resize(wire.len() + padding, 0);
        for byte in u8::MIN..=u8::MAX {
            wire[at] = byte;
            let parsed = parser().parse(&wire);
            if byte == b':' || token.contains(&byte) {
                let field = parsed.unwrap().unwrap().fields().nth(1).unwrap();
                let expected = if byte == b':' {
                    (&b"X"[..], &b"Y: v"[..])
                } else {
                    (&wire[at - 1..=at + 1], &b"v"[..])
                };
                assert_eq!((field.name(), field.value()), expected, "octet {byte}");
            } else {
                assert_eq!(parsed, Err(ParseError::Malformed), "octet {byte}");
            }
        }
    }
}

#[test]
fn an_ignored_field_checks_controls_at_block_boundaries() {
    // Include the field name, colon, space and both line ends in the 8 to 32 bytes left.
    for len in (1..=25).chain([4096]) {
        let mut wire = b"GET / HTTP/1.1\r\nHost: a\r\nX: ".to_vec();
        let start = wire.len();
        let end = start + len;
        wire.resize(end, b'a');
        wire.extend_from_slice(b"\r\n\r\n");
        let mut parser = RequestParser::new(Limits {
            head_bytes: wire.len(),
            value_bytes: len,
            ..LIMITS
        });
        for at in (start..end).filter(|&at| at - start < 320 || end - at <= 320) {
            for byte in [0, 8, 11, 31, 127] {
                wire[at] = byte;
                assert_eq!(
                    parser.parse(&wire),
                    Err(ParseError::Malformed),
                    "length {len}, offset {at}"
                );
            }
            for byte in [b'\t', 0x80, 0xff] {
                wire[at] = byte;
                assert!(parser.parse(&wire).unwrap().is_some());
            }
            wire[at] = b'a';
        }
    }
}

#[test]
fn only_a_complete_unambiguous_request_exposes_its_fields() {
    let mut parser = parser();
    let mut fields = Vec::with_capacity(5);
    parser.parse_with_fields(LENGTH_HEAD, &mut fields).unwrap().unwrap();
    let next = b"GET / HTTP/1.1\r\nHost: next.example\r\n\r\n";
    parser.parse_with_fields(next, &mut fields).unwrap().unwrap();
    assert_eq!(fields, [Field::new(b"Host", b"next.example").unwrap()]);
    let ambiguous = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        parser.parse_with_fields(ambiguous, &mut fields),
        Err(ParseError::Framing)
    );
    assert!(fields.is_empty());
    let mut short = Vec::with_capacity(1);
    assert_eq!(
        parser.parse_with_fields(LENGTH_HEAD, &mut short),
        Err(ParseError::TooManyFields)
    );
    assert!(short.is_empty());
    assert_eq!(short.capacity(), 1);
}

fn after_two_heads(head: &[u8]) -> RequestParser {
    let mut parser = parser();
    for _ in 0..2 {
        parser.parse(head).unwrap().unwrap();
    }
    parser
}

/// A changed Connection field must not keep an HTTP/1.0 connection open.
#[test]
fn keep_alive_applies_only_to_matching_fields_at_the_prefix_limit() {
    let start = b"GET / HTTP/1.0\r\n";
    let lines = b"Host: a.test\r\nConnection: Keep-Alive\r\nUser-Agent: ";
    for bytes in 255..=257 {
        let agent = vec![b'x'; bytes - lines.len() - 2];
        let first = [start.as_slice(), lines, &agent, b"\r\n\r\n"].concat();
        let mut parser = after_two_heads(&first);
        let mut fields = Vec::with_capacity(3);
        let head = parser.parse_with_fields(&first, &mut fields).unwrap().unwrap();
        assert!(head.persistent());
        assert_eq!(fields[2].value(), agent);

        let changed = [
            start.as_slice(),
            b"Host: a.test\r\nConnection: close\r\nUser-Agent: ",
            &agent,
            b"\r\n\r\n",
        ]
        .concat();
        let head = parser.parse_with_fields(&changed, &mut fields).unwrap().unwrap();
        assert!(!head.persistent());
        assert_eq!(fields[1].value(), b"close");
        assert!(
            !parser
                .parse(b"GET / HTTP/1.0\r\nHost: a.test\r\n\r\n")
                .unwrap()
                .unwrap()
                .persistent()
        );
    }
}

/// A repeated field section still needs the full empty line and leaves the next request unread.
#[test]
fn repeated_fields_end_at_the_first_complete_empty_line() {
    let first = b"POST / HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
    let mut parser = after_two_heads(first);
    let second = b"GET /next HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n";
    let pipeline = [second.as_slice(), first].concat();
    let head = parser.parse(&pipeline).unwrap().unwrap();
    assert_eq!(head.consumed(), second.len());
    assert_eq!(head.framing(), Framing::Length(0));
    assert!(head.persistent());

    let mut fields = Vec::with_capacity(2);
    let partial = &pipeline[..second.len() - 1];
    assert_eq!(parser.parse_with_fields(partial, &mut fields), Ok(None));
    assert!(fields.is_empty());
    let complete = parser.parse_with_fields(&pipeline, &mut fields).unwrap().unwrap();
    assert_eq!(complete, head);
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[1].value(), b"*/*");
}

/// A repeated field prefix does not fix the request target, framing or connection options.
#[test]
fn repeated_fields_borrow_the_current_input_and_check_the_suffix() {
    let prefix = b"Host: peer.test\r\nAccept:\ttext/plain\r\nUser-Agent: x\r\n";
    let first = [b"GET / HTTP/1.1\r\n".as_slice(), prefix, b"\r\n"].concat();
    let mut parser = after_two_heads(&first);
    assert!(!format!("{parser:?}").contains("peer.test"));

    let start = b"POST /upload HTTP/1.1\r\n";
    let next = [
        start.as_slice(),
        prefix,
        b"Content-Length: 3\r\nConnection: close\r\n\r\nabc",
    ]
    .concat();
    let mut fields = Vec::with_capacity(5);
    let split = start.len() + prefix.len();
    assert!(parser.parse_with_fields(&next[..split], &mut fields).unwrap().is_none());
    assert!(fields.is_empty());
    let head = parser.parse_with_fields(&next, &mut fields).unwrap().unwrap();
    assert_eq!(head.consumed(), next.len() - 3);
    assert_eq!(head.framing(), Framing::Length(3));
    assert_eq!(head.target().as_bytes(), b"/upload");
    assert!(!head.persistent());
    assert_eq!(head.authority().unwrap().as_bytes(), b"peer.test");
    assert_eq!(fields.len(), 5);
    assert_eq!(fields[1].value(), b"text/plain");
    assert!(fields.iter().all(|f| next.as_ptr_range().contains(&f.value().as_ptr())));
    assert!(head.fields().eq(fields.iter().copied()));

    let duplicate = [start.as_slice(), prefix, b"Host: other.test\r\n\r\n"].concat();
    assert_eq!(
        parser.parse_with_fields(&duplicate, &mut fields),
        Err(ParseError::Malformed)
    );
    assert!(fields.is_empty());
    let mut short = Vec::with_capacity(2);
    assert_eq!(
        parser.parse_with_fields(&first, &mut short),
        Err(ParseError::TooManyFields)
    );
    assert!(short.is_empty());
    assert_eq!(short.capacity(), 2);
}

/// A change to any part of a field invalidates its earlier checks, even at the same length.
#[test]
fn a_changed_host_or_field_control_cannot_reuse_validation() {
    let valid = b"GET / HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n";
    let mut parser = after_two_heads(valid);
    for invalid in [
        b"GET / HTTP/1.1\r\nHost: a:bad!\r\nAccept: */*\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nAccept: */\x7f\r\n\r\n",
    ] {
        assert_eq!(parser.parse(invalid), Err(ParseError::Malformed));
    }
    let changed = b"GET / HTTP/1.1\r\nHost: b.test\r\nAccept: */*\r\n\r\n";
    assert_eq!(
        parser.parse(changed).unwrap().unwrap().authority().unwrap().as_bytes(),
        b"b.test"
    );
}

/// Framing that two parsers could read in two ways refuses. A request with such framing can
/// smuggle a second request past a proxy (RFC 9112, section 11.2).
#[test]
fn unclear_framing_refuses() {
    for (fields, expected) in [
        ("", Ok(Framing::Length(0))),
        ("Content-Length: 0042\r\n", Ok(Framing::Length(42))),
        (
            "Content-Length: 18446744073709551615\r\n",
            Ok(Framing::Length(u64::MAX)),
        ),
        ("transfer-encoding: Chunked\r\n", Ok(Framing::Chunked)),
        // A recipient ignores empty list elements (RFC 9110, section 5.6.1), also across lines.
        ("Transfer-Encoding: chunked, ,\r\n", Ok(Framing::Chunked)),
        (
            "Transfer-Encoding: ,\r\nTransfer-Encoding: chunked\r\n",
            Ok(Framing::Chunked),
        ),
        ("Transfer-Encoding: ,\r\n", Err(ParseError::Framing)),
        ("Content-Length: 18446744073709551616\r\n", Err(ParseError::Framing)),
        ("Content-Length: 5\r\nContent-Length: 5\r\n", Err(ParseError::Framing)),
        ("Content-Length: 5, 5\r\n", Err(ParseError::Framing)),
        ("Content-Length: +5\r\n", Err(ParseError::Framing)),
        ("Content-Length: 0x5\r\n", Err(ParseError::Framing)),
        ("Content-Length:\r\n", Err(ParseError::Framing)),
        (
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            Err(ParseError::Framing),
        ),
        (
            "Transfer-Encoding: chunked\r\ncontent-length: 5\r\n",
            Err(ParseError::Framing),
        ),
        ("Transfer-Encoding: chunked, gzip\r\n", Err(ParseError::Framing)),
        ("Transfer-Encoding: gzip\r\n", Err(ParseError::Framing)),
        ("Transfer-Encoding: gzip, chunked\r\n", Err(ParseError::TransferCoding)),
        (
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
            Err(ParseError::TransferCoding),
        ),
    ] {
        let input = format!("POST / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
        let framing = parser()
            .parse(input.as_bytes())
            .map(|head| head.map(|head| head.framing()));
        assert_eq!(framing, expected.map(Some), "{fields:?}");
    }
}

/// Each input differs from a valid head by one defect, and each refuses. A parser that accepts
/// one of them reads a different request than a strict peer does. A defect in a line end refuses
/// before the head ends.
#[test]
fn each_syntax_defect_refuses() {
    assert!(parser().parse(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n").unwrap().is_some());
    for (input, expected) in [
        (&b"GET /a HTTP/1.1\n"[..], ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\nHost: a\rb", ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\nHost: a\r\n b\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\n Host: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\nHost : a\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\nHost a\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\n: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\nHost: a\0b\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.1\r\nHost: a\x7fb\r\n\r\n", ParseError::Malformed),
        (b"GET  /a HTTP/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a  HTTP/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.1 \r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"G(T /a HTTP/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /\x01a HTTP/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a%2 HTTP/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a%20?x=%zz HTTP/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a http/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /aHTTP/1.1\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.0 HTTP/2.0\r\nHost: a\r\n\r\n", ParseError::Malformed),
        (b"GET /a HTTP/1.2\r\nHost: a\r\n\r\n", ParseError::Version),
        (b"GET /a HTTP/2.0\r\nHost: a\r\n\r\n", ParseError::Version),
    ] {
        assert_eq!(
            parser().parse(input),
            Err(expected),
            "{:?}",
            input.escape_ascii().to_string()
        );
    }
}

/// The `Debug` output of a head, its fields, and its values shows no peer text, so a log line of a
/// request does not show a credential.
#[test]
fn debug_output_shows_no_peer_text() {
    let input = b"SECRET /?token=secret HTTP/1.1\r\nAuthorization: Bearer secret\r\nHost: secret.example\r\n\r\n";
    let head = parser().parse(input).unwrap().unwrap();
    let field = head.fields().next().unwrap();
    for text in [
        format!("{head:?}"),
        format!("{:?}", head.fields()),
        format!("{field:?}"),
        format!("{:?}", head.method()),
        format!("{:?}", head.target()),
        format!("{:?}", head.target().form()),
        format!("{:?}", head.authority()),
        format!("{:?}", head.authority().map(|authority| authority.host())),
    ] {
        assert!(
            !text.to_ascii_lowercase().contains("secret") && !text.contains("Authorization"),
            "{text}"
        );
    }
}

/// An HTTP/1.1 request has exactly one Host field with a valid authority, or it refuses (RFC 9112,
/// section 3.2). A target in the absolute or the authority form gives the authority, and the Host
/// value then has no effect (RFC 9112, sections 3.2.2 and 3.3). With two Host values, two readers
/// can send the request to two different virtual hosts.
#[test]
fn the_authority_comes_from_the_target_or_from_one_valid_host_field() {
    for (input, expected) in [
        (
            &b"GET /where?q=now HTTP/1.1\r\nHost: www.example.org\r\n\r\n"[..],
            Ok(&b"www.example.org"[..]),
        ),
        (
            b"GET http://www.example.org/pub/WWW/TheProject.html HTTP/1.1\r\nHost: other.example\r\n\r\n",
            Ok(b"www.example.org"),
        ),
        (
            b"CONNECT server.example.com:80 HTTP/1.1\r\nHost: server.example.com\r\n\r\n",
            Ok(b"server.example.com:80"),
        ),
        (
            b"OPTIONS * HTTP/1.1\r\nHost: www.example.org:8001\r\n\r\n",
            Ok(b"www.example.org:8001"),
        ),
        (b"GET /a HTTP/1.1\r\nX-Host: a\r\n\r\n", Err(ParseError::Malformed)),
        (
            b"GET /a HTTP/1.1\r\nHost: a\r\nhost: a\r\n\r\n",
            Err(ParseError::Malformed),
        ),
        (b"GET /a HTTP/1.1\r\nHost:\r\n\r\n", Err(ParseError::Malformed)),
        (b"GET /a HTTP/1.1\r\nHost: user@a\r\n\r\n", Err(ParseError::Malformed)),
        (b"GET /a HTTP/1.1\r\nHost: a, b\r\n\r\n", Err(ParseError::Malformed)),
        (b"GET http://a.example/ HTTP/1.1\r\n\r\n", Err(ParseError::Malformed)),
        (
            b"GET http://a.example/ HTTP/1.1\r\nHost: a.example:99999\r\n\r\n",
            Err(ParseError::Malformed),
        ),
    ] {
        let authority = parser()
            .parse(input)
            .map(|head| head.unwrap().authority().unwrap().as_bytes());
        assert_eq!(authority, expected, "{:?}", input.escape_ascii().to_string());
    }
}

/// Only CONNECT has the authority form, and a CONNECT has no other form. Only OPTIONS has the
/// asterisk form (RFC 9112, section 3.2, and RFC 9110, section 9.3.6). Each other pair refuses.
/// The case of a method has a meaning, so `connect` is an extension method.
#[test]
fn a_method_refuses_a_target_form_that_it_does_not_permit() {
    for (request_line, permitted) in [
        ("CONNECT a.example:443", true),
        ("OPTIONS *", true),
        ("OPTIONS /a", true),
        ("GET a.example:443", false),
        ("connect a.example:443", false),
        ("CONNECT /a", false),
        ("CONNECT http://a.example/", false),
        ("GET *", false),
    ] {
        let input = format!("{request_line} HTTP/1.1\r\nHost: a.example\r\n\r\n");
        let result = parser().parse(input.as_bytes()).map(|head| head.is_some());
        let expected = if permitted {
            Ok(true)
        } else {
            Err(ParseError::Malformed)
        };
        assert_eq!(result, expected, "{request_line}");
    }
}

/// A field name or value longer than its limit refuses, and one of exactly its limit passes. The
/// length of a value does not include the whitespace at its start and end.
#[test]
fn a_field_over_its_name_or_value_limit_refuses() {
    let name = "N".repeat(LIMITS.name_bytes);
    let value = "v".repeat(LIMITS.value_bytes);
    let parse = |name: &str, value: &str| {
        let input = format!("GET / HTTP/1.1\r\nHost: a\r\n{name}: {value}\r\n\r\n");
        parser().parse(input.as_bytes()).map(|head| head.is_some())
    };
    assert_eq!(parse(&name, &format!(" \t{value}\t ")), Ok(true));
    assert_eq!(parse(&format!("{name}N"), "v"), Err(ParseError::FieldTooLarge));
    assert_eq!(parse("N", &format!("{value}v")), Err(ParseError::FieldTooLarge));
}

/// The fields of a request keep their order and the case of their names when a server writes them
/// again, also for a repeated name. A map of fields would merge them, change their order, or change
/// their case.
#[test]
fn fields_keep_their_order_and_name_case_from_parse_to_write() {
    let input = b"GET / HTTP/1.1\r\nHost: a\r\nX-Tag: a\r\nx-tag: b\r\nX-TAG: c\r\n\r\n";
    let head = parser().parse(input).unwrap().unwrap();
    let mut remaining = head.fields();
    assert_eq!(remaining.get(b"x-TAG").unwrap().value(), b"a");
    assert_eq!(remaining.size_hint(), (4, Some(4)));
    assert_eq!(remaining.nth(1).unwrap().value(), b"a");
    assert!(remaining.get(b"host").is_none());
    assert_eq!(remaining.get(b"X-Tag").unwrap().value(), b"b");
    assert!(remaining.named(b"X-Tag").map(|f| f.value()).eq([b"b", b"c"]));
    assert_eq!(remaining.size_hint(), (2, Some(2)));
    assert_eq!(remaining.count(), 2);
    let fields: Vec<Field<'_>> = head.fields().collect();
    let mut out = WriteLoan::new(Vec::with_capacity(256));
    write_head(&mut out, Status::new(200).unwrap(), &fields, Framing::Length(0)).unwrap();
    assert_eq!(
        out.into_inner(),
        b"HTTP/1.1 200 \r\nHost: a\r\nX-Tag: a\r\nx-tag: b\r\nX-TAG: c\r\ncontent-length: 0\r\n\r\n"
    );
}

/// A region with exactly `capacity` free bytes.
fn region(capacity: usize) -> Vec<u8> {
    let mut region = vec![0; capacity].into_boxed_slice().into_vec();
    region.clear();
    region
}

/// Each head has the exact bytes that RFC 9112 gives: the status line, the fields in their order,
/// one framing field, and the empty line. A 204 or a 304 has no framing field. The chunk framing
/// gives the size in hexadecimal.
#[test]
fn heads_and_chunks_have_the_exact_framing() {
    let fields = [
        Field::new(b"Server", b"rsnetwork").unwrap(),
        Field::new(b"X-Tag", b"a b").unwrap(),
    ];
    let head = |status, fields: &[Field<'_>], framing| {
        let mut out = WriteLoan::new(Vec::with_capacity(256));
        write_head(&mut out, Status::new(status).unwrap(), fields, framing).unwrap();
        out.into_inner()
    };
    assert_eq!(
        head(200, &fields, Framing::Length(u64::MAX)),
        b"HTTP/1.1 200 \r\nServer: rsnetwork\r\nX-Tag: a b\r\ncontent-length: 18446744073709551615\r\n\r\n"
    );
    assert_eq!(
        head(599, &[], Framing::Length(0)),
        b"HTTP/1.1 599 \r\ncontent-length: 0\r\n\r\n"
    );
    assert_eq!(
        head(204, &fields[..1], Framing::Length(0)),
        b"HTTP/1.1 204 \r\nServer: rsnetwork\r\n\r\n"
    );
    assert_eq!(head(304, &[], Framing::Length(0)), b"HTTP/1.1 304 \r\n\r\n");
    assert_eq!(
        head(103, &fields[1..], Framing::Length(0)),
        b"HTTP/1.1 103 \r\nX-Tag: a b\r\n\r\n"
    );

    let mut out = WriteLoan::new(Vec::with_capacity(256));
    write_head(&mut out, Status::new(200).unwrap(), &[], Framing::Chunked).unwrap();
    begin_chunk(&mut out, NonZeroUsize::new(26).unwrap()).unwrap();
    assert_eq!(out.fill_from(b"abcdefghijklmnopqrstuvwxyz"), 26);
    end_chunk(&mut out).unwrap();
    last_chunk(&mut out, &[]).unwrap();
    assert_eq!(
        out.into_inner(),
        b"HTTP/1.1 200 \r\ntransfer-encoding: chunked\r\n\r\n1a\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\n\r\n"
    );

    // The trailer section follows the last chunk, and a framing field cannot be a trailer.
    let mut out = WriteLoan::new(Vec::with_capacity(256));
    last_chunk(&mut out, &[Field::new(b"X-Sum", b"31").unwrap()]).unwrap();
    assert_eq!(out.into_inner(), b"0\r\nX-Sum: 31\r\n\r\n");
    let mut out = WriteLoan::new(Vec::with_capacity(256));
    let length = [Field::new(b"Content-Length", b"5").unwrap()];
    assert_eq!(last_chunk(&mut out, &length), Err(WriteError::FramingField));
    assert!(out.filled().is_empty());
}

/// A refused write writes nothing. The caller can then write into a larger region, or write an
/// error response, with no partial head before it.
#[test]
fn a_refused_write_writes_nothing() {
    let expected = b"HTTP/1.1 200 \r\ncontent-length: 0\r\n\r\n";
    let mut out = WriteLoan::new(region(expected.len()));
    write_head(&mut out, Status::new(200).unwrap(), &[], Framing::Length(0)).unwrap();
    assert_eq!(out.filled(), expected);
    let mut out = WriteLoan::new(region(expected.len() - 1));
    assert_eq!(
        write_head(&mut out, Status::new(200).unwrap(), &[], Framing::Length(0)),
        Err(WriteError::Full {
            needed: expected.len(),
            available: expected.len() - 1
        })
    );
    assert!(out.filled().is_empty());

    let length = [Field::new(b"Content-Length", b"5").unwrap()];
    let coding = [Field::new(b"TRANSFER-ENCODING", b"chunked").unwrap()];
    for (status, fields, framing, expected) in [
        (100, &[][..], Framing::Length(1), WriteError::Status),
        (103, &[], Framing::Chunked, WriteError::Status),
        (204, &[], Framing::Length(1), WriteError::Status),
        (304, &[], Framing::Chunked, WriteError::Status),
        (200, &length, Framing::Length(5), WriteError::FramingField),
        (200, &coding, Framing::Chunked, WriteError::FramingField),
    ] {
        let mut out = WriteLoan::new(Vec::with_capacity(256));
        assert_eq!(
            write_head(&mut out, Status::new(status).unwrap(), fields, framing),
            Err(expected),
            "{status}"
        );
        assert!(out.filled().is_empty());
    }
}

/// An HTTP/1.0 request can have no Host field, and then it has no authority. A Host field that it
/// has must be valid, and a second one refuses (RFC 9112, section 3.2, and appendix C.2). A
/// Transfer-Encoding field in an HTTP/1.0 request makes its framing faulty, also with a
/// Content-Length (RFC 9112, section 6.1). An HTTP/1.1 connection persists unless the request has
/// the `close` option, and an HTTP/1.0 connection persists only with the `keep-alive` option
/// (RFC 9112, section 9.3). The facts of `Expect` and `Upgrade` come from their fields.
#[test]
fn each_version_has_its_host_framing_and_persistence_rules() {
    /// The version, authority, persistence, `100-continue`, upgrade, and framing of a head.
    type Facts<'a> = (Version, Option<&'a [u8]>, bool, bool, bool, Framing);
    fn facts(head: RequestHead<'_>) -> Facts<'_> {
        (
            head.version(),
            head.authority().map(|authority| authority.as_bytes()),
            head.persistent(),
            head.expects_continue(),
            head.upgrade(),
            head.framing(),
        )
    }
    let none = Framing::Length(0);
    let cases: [(&[u8], Result<Facts<'_>, ParseError>); 14] = [
        (
            b"GET / HTTP/1.0\r\n\r\n",
            Ok((Version::Http10, None, false, false, false, none)),
        ),
        (
            b"GET / HTTP/1.0\r\nHost: a.example\r\nConnection: keep-alive\r\n\r\n",
            Ok((Version::Http10, Some(b"a.example"), true, false, false, none)),
        ),
        (
            b"GET / HTTP/1.0\r\nConnection: Keep-Alive\r\nConnection: close\r\n\r\n",
            Ok((Version::Http10, None, false, false, false, none)),
        ),
        (b"GET / HTTP/1.0\r\nHost: a b\r\n\r\n", Err(ParseError::Malformed)),
        (
            b"GET / HTTP/1.0\r\nHost: a\r\nHost: a\r\n\r\n",
            Err(ParseError::Malformed),
        ),
        (
            b"POST / HTTP/1.0\r\nContent-Length: 5\r\n\r\n",
            Ok((Version::Http10, None, false, false, false, Framing::Length(5))),
        ),
        (
            b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            Err(ParseError::Framing),
        ),
        (
            b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            Err(ParseError::Framing),
        ),
        (b"GET / HTTP/1.1\r\n\r\n", Err(ParseError::Malformed)),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            Ok((Version::Http11, Some(b"a"), true, false, false, none)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection:\t keep-alive ,\tClose \t\r\n\r\n",
            Ok((Version::Http11, Some(b"a"), false, false, false, none)),
        ),
        (
            b"PUT / HTTP/1.1\r\nHost:\t a \t\r\nExpect:\t100-Continue \t\r\nContent-Length:\t1 \t\r\n\r\n",
            Ok((Version::Http11, Some(b"a"), true, true, false, Framing::Length(1))),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            Ok((Version::Http11, Some(b"a"), true, false, true, none)),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n",
            Ok((Version::Http11, Some(b"a"), true, false, false, none)),
        ),
    ];
    for (input, expected) in cases {
        let result = parser().parse(input).map(|head| facts(head.unwrap()));
        assert_eq!(result, expected, "{}", input.escape_ascii());
    }
}

/// The length of a response body follows RFC 9112, section 6.3. A response to HEAD, a 1xx, 204,
/// or 304 response, and a 2xx response to CONNECT have no body, whatever their framing fields
/// say. Chunks override a Content-Length, and the connection then does not persist. A repeated
/// Content-Length is one length, and values that differ refuse. A coding other than one `chunked`
/// refuses, as does a Transfer-Encoding in HTTP/1.0. With no framing field, the close ends the
/// body, and the connection then does not persist.
#[test]
fn a_response_body_has_the_length_of_rfc_9112_section_6_3() {
    /// The method of the request, the response head, and its framing and persistence.
    type Case<'a> = (Method<'a>, &'a [u8], Result<(Framing, bool), ParseError>);
    let cases: [Case<'_>; 20] = [
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            Ok((Framing::Length(5), true)),
        ),
        (
            Method::HEAD,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            Ok((Framing::Length(0), true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
            Ok((Framing::Length(0), true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
            Ok((Framing::Length(0), true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 100 Continue\r\n\r\n",
            Ok((Framing::Length(0), true)),
        ),
        (
            Method::CONNECT,
            b"HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: chunked\r\n\r\n",
            Ok((Framing::Close, false)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
            Ok((Framing::Close, false)),
        ),
        (
            Method::CONNECT,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 3\r\n\r\n",
            Ok((Framing::Length(3), true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Ok((Framing::Chunked, true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            Ok((Framing::Chunked, false)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            Err(ParseError::TransferCoding),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            Err(ParseError::TransferCoding),
        ),
        (
            Method::GET,
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Err(ParseError::Framing),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            Ok((Framing::Length(5), true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n",
            Ok((Framing::Length(5), true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\n",
            Err(ParseError::Framing),
        ),
        (Method::GET, b"HTTP/1.1 200 OK\r\n\r\n", Ok((Framing::Close, false))),
        (
            Method::GET,
            b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n",
            Ok((Framing::Length(2), false)),
        ),
        (
            Method::GET,
            b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\n",
            Ok((Framing::Length(2), true)),
        ),
        (
            Method::GET,
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n",
            Ok((Framing::Length(2), false)),
        ),
    ];
    for (method, input, expected) in cases {
        let result = ResponseParser::new(LIMITS)
            .parse(input, method)
            .map(|head| head.map(|head| (head.framing(), head.persistent())));
        assert_eq!(result, expected.map(Some), "{}", input.escape_ascii());
    }
}

/// A status line is the version, a space, three digits of a status from 100 to 599, and a
/// reason phrase after a space (RFC 9112, section 4). The reason can be empty, and its space can
/// be absent. It has visible bytes, spaces, HTABs, and bytes above 0x7F, and no other control
/// byte. Each other status line refuses.
#[test]
fn a_status_line_gives_its_status_and_reason_or_refuses() {
    let parse = |line: &[u8]| {
        let input = [line, b"\r\nContent-Length: 0\r\n\r\n"].concat();
        ResponseParser::new(LIMITS)
            .parse(&input, Method::GET)
            .map(|head| head.map(|head| (head.version(), head.status().code(), head.reason().to_vec())))
    };
    for (line, expected) in [
        (
            &b"HTTP/1.1 200 OK"[..],
            Ok(Some((Version::Http11, 200, b"OK".to_vec()))),
        ),
        (b"HTTP/1.0 404 ", Ok(Some((Version::Http10, 404, Vec::new())))),
        (b"HTTP/1.1 599", Ok(Some((Version::Http11, 599, Vec::new())))),
        (
            b"HTTP/1.1 404 Not\tFound caf\xc3\xa9",
            Ok(Some((Version::Http11, 404, b"Not\tFound caf\xc3\xa9".to_vec()))),
        ),
        (b"HTTP/1.1 20 OK", Err(ParseError::Malformed)),
        (b"HTTP/1.1 2000 OK", Err(ParseError::Malformed)),
        (b"HTTP/1.1 2O0 OK", Err(ParseError::Malformed)),
        (b"HTTP/1.1 099 Low", Err(ParseError::Malformed)),
        (b"HTTP/1.1 600 High", Err(ParseError::Malformed)),
        (b"HTTP/1.1  200 OK", Err(ParseError::Malformed)),
        (b"HTTP/1.1 200 O\x01K", Err(ParseError::Malformed)),
        (b"http/1.1 200 OK", Err(ParseError::Malformed)),
        (b"HTTP/2.0 200 OK", Err(ParseError::Version)),
    ] {
        assert_eq!(parse(line), expected, "{}", line.escape_ascii());
    }
}

/// Each request head has the exact bytes of RFC 9112: the request line, the fields in their
/// order, the framing field, and the empty line. A request with no content has no
/// Content-Length when its method gives content no meaning, and `content-length: 0` when it
/// does (RFC 9110, section 8.6). A request cannot have close framing. A response with close
/// framing has no framing field.
#[test]
fn request_heads_and_close_framed_responses_have_the_exact_bytes() {
    let host = [Field::new(b"Host", b"a.example").unwrap()];
    let request = |method, framing| {
        let mut out = WriteLoan::new(Vec::with_capacity(256));
        write_request(&mut out, method, Target::new(b"/a?b").unwrap(), &host, framing).map(|()| out.into_inner())
    };
    assert_eq!(
        request(Method::GET, Framing::Length(0)),
        Ok(b"GET /a?b HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec())
    );
    assert_eq!(
        request(Method::DELETE, Framing::Length(0)),
        Ok(b"DELETE /a?b HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec())
    );
    assert_eq!(
        request(Method::POST, Framing::Length(0)),
        Ok(b"POST /a?b HTTP/1.1\r\nHost: a.example\r\ncontent-length: 0\r\n\r\n".to_vec())
    );
    assert_eq!(
        request(Method::new(b"PURGE").unwrap(), Framing::Chunked),
        Ok(b"PURGE /a?b HTTP/1.1\r\nHost: a.example\r\ntransfer-encoding: chunked\r\n\r\n".to_vec())
    );
    assert_eq!(request(Method::POST, Framing::Close), Err(WriteError::Framing));

    let close = [Field::new(b"connection", b"close").unwrap()];
    let mut out = WriteLoan::new(Vec::with_capacity(256));
    write_head(&mut out, Status::new(200).unwrap(), &close, Framing::Close).unwrap();
    assert_eq!(out.into_inner(), b"HTTP/1.1 200 \r\nconnection: close\r\n\r\n");
}
