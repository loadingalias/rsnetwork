//! The DNS wire codec (N503): messages of RFC 1035 with compressed names, and the SVCB and HTTPS
//! records of RFC 9460. The expected values come from the RFCs: the test vectors of RFC 9460,
//! appendix D, and its rules for each failure case, written here in wire form.
#![cfg(feature = "dns")]

use core::net::{Ipv4Addr, Ipv6Addr};
use std::assert_matches;

use rsnetwork::dns::wire::{
    Data, Full, Key, Malformed, Message, NameBuf, NameError, Param, Rcode, Service, Type, write_query,
};

/// The wire form of `example.com`.
const EXAMPLE: &[u8] = b"\x07example\x03com\x00";

/// A response to one question for `example.com` and `kind`, with one answer of `kind` and
/// `rdata`. The owner of the answer points to the name of the question (offset 12).
fn response(kind: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut message = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    message.extend_from_slice(EXAMPLE);
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&1_u16.to_be_bytes());
    message.extend_from_slice(&[0xc0, 0x0c]);
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&1_u16.to_be_bytes());
    message.extend_from_slice(&ttl.to_be_bytes());
    message.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    message.extend_from_slice(rdata);
    message
}

/// The service binding of the one answer of `message`, which must be well formed.
fn service<'a>(message: &Message<'a>) -> Service<'a> {
    let record = message.answers().next().expect("one answer");
    match record.data {
        Data::Service(service) => service,
        other => panic!("not a service binding: {other:?}"),
    }
}

fn labels(service: &Service<'_>) -> Vec<Vec<u8>> {
    service.target.labels().map(<[u8]>::to_vec).collect()
}

fn foo_example(tld: &str) -> Vec<Vec<u8>> {
    vec![b"foo".to_vec(), b"example".to_vec(), tld.as_bytes().to_vec()]
}

#[test]
fn the_alias_mode_vector_names_its_target() {
    // Figure 2.
    let bytes = response(65, 300, b"\x00\x00\x03foo\x07example\x03com\x00");
    let message = Message::parse(&bytes).unwrap();
    let binding = service(&message);
    assert!(binding.is_alias());
    assert_eq!(labels(&binding), foo_example("com"));
    assert_eq!(binding.params().count(), 0);
}

#[test]
fn the_service_mode_vectors_give_each_parameter_of_the_rfc() {
    // Figure 3: target ".".
    let bytes = response(64, 300, b"\x00\x01\x00");
    let message = Message::parse(&bytes).unwrap();
    let binding = service(&message);
    assert_eq!(
        (
            binding.priority,
            binding.target.labels().count(),
            binding.params().count()
        ),
        (1, 0, 0)
    );

    // Figure 4: port=53.
    let bytes = response(
        64,
        300,
        b"\x00\x10\x03foo\x07example\x03com\x00\x00\x03\x00\x02\x00\x35",
    );
    let message = Message::parse(&bytes).unwrap();
    let binding = service(&message);
    assert_eq!((binding.priority, labels(&binding)), (16, foo_example("com")));
    assert_matches!(binding.params().collect::<Vec<_>>()[..], [Param::Port(53)]);

    // Figures 5 and 6: key667 with the values "hello" and "hello\210qoo".
    for value in [b"hello".as_slice(), b"hello\xd2qoo"] {
        let mut rdata = b"\x00\x01\x03foo\x07example\x03com\x00\x02\x9b".to_vec();
        rdata.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        rdata.extend_from_slice(value);
        let bytes = response(64, 300, &rdata);
        let message = Message::parse(&bytes).unwrap();
        let params: Vec<_> = service(&message).params().collect();
        assert_matches!(params[..], [Param::Other(Key(667), got)] if got == value);
    }

    // Figure 7: ipv6hint="2001:db8::1,2001:db8::53:1".
    let mut rdata = b"\x00\x01\x03foo\x07example\x03com\x00\x00\x06\x00\x20".to_vec();
    rdata.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    rdata.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0x53, 1).octets());
    let bytes = response(64, 300, &rdata);
    let message = Message::parse(&bytes).unwrap();
    let Some(Param::Ipv6Hint(hints)) = service(&message).params().next() else {
        panic!("an ipv6hint");
    };
    assert_eq!(
        hints.collect::<Vec<_>>(),
        [
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0x53, 1)
        ]
    );

    // Figure 8: ipv6hint="2001:db8:122:344::192.0.2.33", target example.com.
    let mut rdata = b"\x00\x01\x07example\x03com\x00\x00\x06\x00\x10".to_vec();
    rdata.extend_from_slice(&[
        0x20, 0x01, 0x0d, 0xb8, 0x01, 0x22, 0x03, 0x44, 0, 0, 0, 0, 0xc0, 0, 2, 0x21,
    ]);
    let bytes = response(64, 300, &rdata);
    let message = Message::parse(&bytes).unwrap();
    let Some(Param::Ipv6Hint(mut hints)) = service(&message).params().next() else {
        panic!("an ipv6hint");
    };
    assert_eq!(
        hints.next(),
        Some(Ipv6Addr::new(0x2001, 0xdb8, 0x122, 0x344, 0, 0, 0xc000, 0x0221))
    );

    // Figure 9: mandatory=alpn,ipv4hint alpn=h2,h3-19 ipv4hint=192.0.2.1, in key order on the wire.
    let rdata = b"\x00\x10\x03foo\x07example\x03org\x00\
        \x00\x00\x00\x04\x00\x01\x00\x04\
        \x00\x01\x00\x09\x02h2\x05h3-19\
        \x00\x04\x00\x04\xc0\x00\x02\x01";
    let bytes = response(64, 300, rdata);
    let message = Message::parse(&bytes).unwrap();
    let binding = service(&message);
    assert_eq!(labels(&binding), foo_example("org"));
    let params: Vec<_> = binding.params().collect();
    let [Param::Mandatory(keys), Param::Alpn(alpn), Param::Ipv4Hint(v4)] = &params[..] else {
        panic!("three parameters: {params:?}");
    };
    assert_eq!(keys.clone().collect::<Vec<_>>(), [Key::ALPN, Key::IPV4HINT]);
    assert_eq!(alpn.clone().collect::<Vec<_>>(), [b"h2".as_slice(), b"h3-19"]);
    assert_eq!(v4.clone().collect::<Vec<_>>(), [Ipv4Addr::new(192, 0, 2, 1)]);

    // Figure 10: alpn="f\\oo\,bar,h2": two IDs, the first with a backslash and a comma.
    let bytes = response(
        64,
        300,
        b"\x00\x10\x03foo\x07example\x03org\x00\x00\x01\x00\x0c\x08f\\oo,bar\x02h2",
    );
    let message = Message::parse(&bytes).unwrap();
    let Some(Param::Alpn(alpn)) = service(&message).params().next() else {
        panic!("an alpn");
    };
    assert_eq!(alpn.collect::<Vec<_>>(), [b"f\\oo,bar".as_slice(), b"h2"]);
}

#[test]
fn each_failure_case_of_the_rfc_rejects_only_its_record() {
    let target = b"\x00\x01\x03foo\x07example\x03com\x00".as_slice();
    let cases: [(&str, &[u8]); 12] = [
        // Figure 11: key123 twice. Keys must rise strictly.
        ("a repeated key", b"\x00\x7b\x00\x03abc\x00\x7b\x00\x03def"),
        (
            "keys out of order",
            b"\x00\x04\x00\x04\xc0\x00\x02\x01\x00\x03\x00\x02\x00\x35",
        ),
        // Figure 12: values that must not be empty.
        ("an empty mandatory", b"\x00\x00\x00\x00"),
        ("an empty alpn", b"\x00\x01\x00\x00"),
        ("an empty port", b"\x00\x03\x00\x00"),
        ("an empty ipv4hint", b"\x00\x04\x00\x00"),
        ("an empty ipv6hint", b"\x00\x06\x00\x00"),
        // Figure 13: no-default-alpn must be empty.
        ("a no-default-alpn value", b"\x00\x01\x00\x03\x02h2\x00\x02\x00\x03abc"),
        // Figure 14: mandatory=key123 with no key123.
        ("a missing mandatory key", b"\x00\x00\x00\x02\x00\x7b"),
        // Figure 15: mandatory=mandatory.
        ("mandatory in its own list", b"\x00\x00\x00\x02\x00\x00"),
        // Figure 16: mandatory=key123,key123 key123=abc.
        (
            "a repeated mandatory key",
            b"\x00\x00\x00\x04\x00\x7b\x00\x7b\x00\x7b\x00\x03abc",
        ),
        // An alpn ID of 0 bytes.
        ("an empty ALPN ID", b"\x00\x01\x00\x03\x02h2\x00"),
    ];
    for (case, params) in cases {
        let bytes = response(65, 300, &[target, params].concat());
        let message = Message::parse(&bytes).expect("the message itself is valid");
        let record = message.answers().next().unwrap();
        assert_matches!(record.data, Data::Malformed(_), "{case}");
    }
    // A binding with no default protocol names its protocols (RFC 9460, section 7.1.1).
    let bytes = response(65, 300, &[target, b"\x00\x02\x00\x00"].concat());
    let message = Message::parse(&bytes).unwrap();
    assert_matches!(message.answers().next().unwrap().data, Data::Malformed(_));
}

#[test]
fn an_alias_mode_record_ignores_its_parameters() {
    // RFC 9460, section 2.4.2: a client ignores the parameters of an AliasMode record, also when
    // they would not be valid in ServiceMode.
    let bytes = response(65, 300, b"\x00\x00\x03foo\x07example\x03com\x00\x00\x03\x00\x00");
    let message = Message::parse(&bytes).unwrap();
    let binding = service(&message);
    assert!(binding.is_alias());
    assert_eq!(binding.params().count(), 0);
}

#[test]
fn a_compressed_target_of_a_service_binding_rejects_its_record() {
    // RFC 9460, section 2.2: the target name is not compressed. Point it to the question.
    let bytes = response(65, 300, b"\x00\x01\xc0\x0c");
    let message = Message::parse(&bytes).unwrap();
    assert_matches!(message.answers().next().unwrap().data, Data::Malformed(_));
}

#[test]
fn addresses_aliases_and_the_negative_ttl_read_from_their_records() {
    let bytes = response(1, 60, &[192, 0, 2, 7]);
    let message = Message::parse(&bytes).unwrap();
    let record = message.answers().next().unwrap();
    assert_eq!((record.kind, record.ttl), (Type::A, 60));
    assert_matches!(record.data, Data::A(address) if address == Ipv4Addr::new(192, 0, 2, 7));
    assert!(
        record
            .name
            .eq_ignore_case(&NameBuf::from_ascii(b"EXAMPLE.com").unwrap())
    );

    let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
    let bytes = response(28, 60, &address.octets());
    let message = Message::parse(&bytes).unwrap();
    assert_matches!(message.answers().next().unwrap().data, Data::Aaaa(got) if got == address);

    // A CNAME to www.example.com, compressed after "www" to the question.
    let bytes = response(5, 60, b"\x03www\xc0\x0c");
    let message = Message::parse(&bytes).unwrap();
    let Data::Cname(target) = message.answers().next().unwrap().data else {
        panic!("a CNAME");
    };
    assert_eq!(target.to_buf(), NameBuf::from_ascii(b"www.example.com").unwrap());

    // An SOA whose minimum, 900, bounds the TTL of a negative answer (RFC 2308, section 5).
    let mut rdata = b"\x02ns\xc0\x0c\x04host\xc0\x0c".to_vec();
    for field in [2_026_120_301_u32, 7200, 3600, 1_209_600, 900] {
        rdata.extend_from_slice(&field.to_be_bytes());
    }
    let bytes = response(6, 3600, &rdata);
    let message = Message::parse(&bytes).unwrap();
    let Data::Soa(soa) = message.answers().next().unwrap().data else {
        panic!("an SOA");
    };
    assert_eq!((soa.serial, soa.minimum), (2_026_120_301, 900));

    // An address of the wrong length rejects only its record.
    let bytes = response(1, 60, &[192, 0, 2]);
    let message = Message::parse(&bytes).unwrap();
    assert_matches!(message.answers().next().unwrap().data, Data::Malformed(_));
}

#[test]
fn a_ttl_with_its_top_bit_set_reads_as_zero() {
    // RFC 2181, section 8.
    let bytes = response(1, 0x8000_0000, &[192, 0, 2, 7]);
    let message = Message::parse(&bytes).unwrap();
    assert_eq!(message.answers().next().unwrap().ttl, 0);
    let bytes = response(1, 0x7fff_ffff, &[192, 0, 2, 7]);
    let message = Message::parse(&bytes).unwrap();
    assert_eq!(message.answers().next().unwrap().ttl, 0x7fff_ffff);
}

#[test]
fn a_message_whose_structure_is_not_valid_refuses() {
    let valid = response(1, 60, &[192, 0, 2, 7]);
    Message::parse(&valid).unwrap();
    let header = |counts: [u16; 4]| {
        let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
        for count in counts {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        bytes
    };
    let cases: [(&str, Vec<u8>); 9] = [
        ("a short header", valid[..11].to_vec()),
        ("a record cut short", valid[..valid.len() - 1].to_vec()),
        ("a byte after the last record", [valid.as_slice(), &[0]].concat()),
        ("more answers than the bytes hold", {
            let mut bytes = valid.clone();
            bytes[7] = 2;
            bytes
        }),
        // The question name points to itself.
        (
            "a pointer loop",
            [header([1, 0, 0, 0]).as_slice(), b"\xc0\x0c\x00\x01\x00\x01"].concat(),
        ),
        // The question name points after its own start.
        (
            "a forward pointer",
            [header([1, 0, 0, 0]).as_slice(), b"\xc0\x10\x00\x01\x00\x01\x00"].concat(),
        ),
        // A label of the reserved kinds 0b01 and 0b10.
        (
            "a reserved label kind",
            [header([1, 0, 0, 0]).as_slice(), b"\x41a\x00\x00\x01\x00\x01"].concat(),
        ),
        ("a name of 256 bytes", {
            let mut bytes = header([1, 0, 0, 0]);
            for _ in 0..4 {
                bytes.push(63);
                bytes.extend_from_slice(&[b'a'; 63]);
            }
            bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
            bytes
        }),
        ("33 compression pointers", {
            // Names at offsets 12 (the root), then 33 pointers, each to the one before it.
            let mut bytes = header([34, 0, 0, 0]);
            bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
            let mut previous = 12_u16;
            for _ in 0..33 {
                let at = u16::try_from(bytes.len()).unwrap();
                bytes.extend_from_slice(&(0xc000 | previous).to_be_bytes());
                bytes.extend_from_slice(&[0, 1, 0, 1]);
                previous = at;
            }
            bytes
        }),
    ];
    for (case, bytes) in cases {
        assert_eq!(Message::parse(&bytes).err(), Some(Malformed), "{case}");
    }
    // 32 pointers, the bound, still parse.
    let mut bytes = header([33, 0, 0, 0]);
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut previous = 12_u16;
    for _ in 0..32 {
        let at = u16::try_from(bytes.len()).unwrap();
        bytes.extend_from_slice(&(0xc000 | previous).to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 1]);
        previous = at;
    }
    Message::parse(&bytes).unwrap();
}

#[test]
fn a_query_holds_one_question_and_an_edns_record() {
    // RFC 1035, section 4.1, and RFC 6891, section 6.1.2.
    let name = NameBuf::from_ascii(b"Example.COM.").unwrap();
    let mut out = [0; 64];
    let len = write_query(&mut out, 0x1234, &name, Type::HTTPS, 1232).unwrap();
    let expected = [
        &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1][..],
        EXAMPLE,
        &[0, 65, 0, 1],
        &[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    assert_eq!(&out[..len], expected);
    let message = Message::parse(&out[..len]).unwrap();
    assert_eq!(message.header().flags.rcode(), Rcode::NO_ERROR);
    assert!(!message.header().flags.response());
    assert_eq!(
        write_query(&mut out[..len - 1], 0x1234, &name, Type::HTTPS, 1232),
        Err(Full)
    );
}

#[test]
fn a_name_from_text_checks_its_labels_and_its_length() {
    assert_eq!(NameBuf::from_ascii(b"").unwrap().as_wire(), [0]);
    assert_eq!(NameBuf::from_ascii(b".").unwrap().as_wire(), [0]);
    assert_eq!(NameBuf::from_ascii(b"Example.Com").unwrap().as_wire(), EXAMPLE);
    assert_eq!(NameBuf::from_ascii(b"a..b").err(), Some(NameError::EmptyLabel));
    assert_eq!(NameBuf::from_ascii(&[b'a'; 64]).err(), Some(NameError::LongLabel));
    // Four labels of 63 bytes take 256 bytes with the root label; 3 and a label of 61 take 255.
    let label = [b'a'; 63];
    let long = [&label[..], b".", &label, b".", &label, b".", &label].concat();
    assert_eq!(NameBuf::from_ascii(&long).err(), Some(NameError::LongName));
    let fits = [&label[..], b".", &label, b".", &label, b".", &label[..61]].concat();
    assert_eq!(NameBuf::from_ascii(&fits).unwrap().as_wire().len(), 255);
}
