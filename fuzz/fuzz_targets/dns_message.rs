//! The DNS message codec reads a fuzzed message. The input is the message, with no control bytes.
//!
//! For a message that parses, the parse and a walk of it allocate nothing: each question, each
//! record of each section, the data of each record, the labels of each name, and the parameters of
//! each service binding with their values. The walk gives as many questions and records as the
//! header counts. Each name has at most 255 bytes on the wire. The keys of the parameters of a
//! binding in ServiceMode rise strictly. The name of each question writes in a query, which parses
//! back to a question for the same name and type.

#![no_main]

use rsnetwork::dns::wire::{Data, Key, Message, NAME_BYTES_MAX, NameBuf, Param, write_query};
use rsnetwork_fuzz::allocated;

/// A query of one name fits in 512 bytes: a 12-byte header, at most 255 bytes of name, 4 bytes of
/// question, and the 11-byte EDNS(0) record.
const QUERY_BYTES_MAX: usize = 512;

/// The key of `param`, with each value read to its end.
fn key(param: Param<'_>) -> Key {
    match param {
        Param::Mandatory(keys) => {
            keys.for_each(drop);
            Key::MANDATORY
        }
        Param::Alpn(ids) => {
            assert!(ids.into_iter().all(|id| !id.is_empty()), "an ALPN ID is empty");
            Key::ALPN
        }
        Param::NoDefaultAlpn => Key::NO_DEFAULT_ALPN,
        Param::Port(_) => Key::PORT,
        Param::Ipv4Hint(hints) => {
            hints.for_each(drop);
            Key::IPV4HINT
        }
        Param::Ech(_) => Key::ECH,
        Param::Ipv6Hint(hints) => {
            hints.for_each(drop);
            Key::IPV6HINT
        }
        Param::Other(key, _) => key,
    }
}

fn name(name: rsnetwork::dns::wire::Name<'_>) -> NameBuf {
    let buf = name.to_buf();
    assert!(buf.as_wire().len() <= NAME_BYTES_MAX, "a name is longer than 255 bytes");
    assert!(name.eq_ignore_case(&buf), "a name differs from its canonical form");
    buf
}

fn walk(input: &[u8]) {
    let Ok(message) = Message::parse(input) else {
        return;
    };
    let header = message.header();
    let mut questions = 0_u16;
    for question in message.questions() {
        questions += 1;
        let owner = name(question.name);
        let mut out = [0; QUERY_BYTES_MAX];
        let len = write_query(&mut out, header.id, &owner, question.kind, 1232).expect("a query of one name fits");
        let query = Message::parse(&out[..len]).expect("a written query parses");
        let back = query.questions().next().expect("a written query has its question");
        assert!(back.name.eq_ignore_case(&owner) && back.kind == question.kind);
    }
    assert_eq!(questions, header.questions);
    for (records, count) in [
        (message.answers(), header.answers),
        (message.authorities(), header.authorities),
        (message.additionals(), header.additionals),
    ] {
        let mut seen = 0_u16;
        for record in records {
            seen += 1;
            name(record.name);
            match record.data {
                Data::Cname(target) => {
                    name(target);
                }
                Data::Soa(soa) => {
                    name(soa.primary);
                    name(soa.mailbox);
                }
                Data::Service(service) => {
                    name(service.target);
                    let mut previous = None;
                    for param in service.params() {
                        let key = key(param);
                        assert!(previous < Some(key), "the keys of a binding do not rise");
                        previous = Some(key);
                    }
                }
                Data::A(_) | Data::Aaaa(_) | Data::Other(_) | Data::Malformed(_) => {}
            }
        }
        assert_eq!(seen, count);
    }
}

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let ((), allocations) = allocated(|| walk(input));
    assert_eq!(allocations, 0, "a parse or a walk allocated");
});
