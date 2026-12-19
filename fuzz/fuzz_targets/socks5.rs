//! The SOCKS5 client handshake reads the replies of a proxy on a plaintext route. Bit 0 of the
//! first byte of the input adds a login, and bit 1 selects local resolution, so the request
//! carries an address. The second byte sets the size of each received region, with zero for
//! whole. The rest is up to three replies: one byte of length, and then that many bytes. The
//! proxy sends each reply only after the next message of the client.
//!
//! No drive allocates. A client that opened its tunnel sent the messages of RFC 1928 and
//! RFC 1929 in order: the login only after the proxy selected it. A cut input gives the run of
//! the whole input when no method or login reply has bytes after it. Such bytes arrive before the
//! next message of the client only in the whole input, so the cut can change that order.

#![no_main]

use core::alloc::Layout;
use core::net::{IpAddr, Ipv4Addr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::client::proxy::socks::Login;
use rsnetwork::client::proxy::{Proxy, Resolution};
use rsnetwork::client::{self, Http1, Request};
use rsnetwork::drive::{Error, Received};
use rsnetwork::h2;
use rsnetwork::host::Io;
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Authority, Method, Target};
use rsnetwork_fuzz::{BODY, Cut, ENDPOINT, LIMITS, NOW, TURN, allocated};

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let [config, cut, rest @ ..] = input else {
        return;
    };
    let mut rest = rest;
    let mut replies = Vec::new();
    while let [len, after @ ..] = rest
        && replies.len() < 3
    {
        let len = usize::from(*len).min(after.len());
        replies.push(&after[..len]);
        rest = &after[len..];
    }
    let whole = run(*config, &replies, Cut::Whole);
    let cut = Cut::from_byte(*cut);
    let login = *config & 1 != 0;
    let exact = replies.first().is_none_or(|method| method.len() <= 2)
        && (!login || replies.first() != Some(&&[5, 2][..]) || replies.get(1).is_none_or(|reply| reply.len() <= 2));
    if cut != Cut::Whole && exact {
        assert_eq!(run(*config, &replies, cut), whole, "a cut input changed the run");
    }
});

const LIMITS_CLIENT: client::Limits = client::Limits {
    head: LIMITS,
    h2: h2::Limits {
        settings: h2::Settings::INITIAL,
        work: 4096,
        encoder_table_bytes: 4096,
        connection_window: 65_535,
    },
    body: BODY,
    turn: TURN,
    queue: NonZeroUsize::new(16).expect("not zero"),
};

const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

/// The bytes that the client sent, and whether a request could go after the replies.
type Run = (Vec<u8>, Result<bool, Error>);

fn run(config: u8, replies: &[&[u8]], cut: Cut) -> Run {
    let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
    let login = (config & 1 != 0).then(|| Login::plaintext(b"user", b"password"));
    let (resolution, address) = if config & 2 != 0 {
        (Resolution::Local, Some(ADDRESS))
    } else {
        (Resolution::Proxy, None)
    };
    let endpoint = Authority::new(b"proxy.test:1080").expect("a valid authority");
    let proxy = Proxy::socks5(endpoint, resolution, login, &budget).expect("a valid login");
    let origin = Authority::new(b"origin.test").expect("a valid authority");
    let later = Deadline::at(Instant::new(NOW.expect("a time").domain(), 1 << 40));
    let mut client = proxy
        .http1((origin, address), LIMITS_CLIENT, later, &budget)
        .expect("the budget admits the client");
    let mut regions = Pool::new(&budget, NonZeroU32::MIN, Layout::new::<u8>()).expect("the budget admits the pool");
    let (mut sent, mut end) = (Vec::new(), Ok(()));
    for reply in replies {
        let before = sent.len();
        take(&mut client, &mut regions, &mut sent);
        if sent.len() == before || end.is_err() {
            break;
        }
        let mut left = *reply;
        while !left.is_empty() && end.is_ok() {
            let (region, after) = left.split_at(cut.take(left.len()));
            left = after;
            let received = Received {
                region: Lease::from(region.to_vec()),
                endpoint: ENDPOINT,
                capacity: 1 << 20,
            };
            // An HTTP/1.1 engine that ended reads no more bytes after the tunnel.
            if client.receive(received).is_err() {
                break;
            }
            let (result, bytes) = allocated(|| client.advance(NOW.expect("a time")));
            assert_eq!(bytes, 0, "a drive allocated");
            end = result;
        }
    }
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/").expect("a valid target"),
        authority: origin,
        fields: &[],
        length: Some(0),
    };
    let open = client.send(&request, later, NOW.expect("a time"));
    take(&mut client, &mut regions, &mut sent);
    if open == Ok(true) {
        check_order(config, replies, &sent);
    }
    (sent, open)
}

fn take(client: &mut Http1, regions: &mut Pool, sent: &mut Vec<u8>) {
    while let Some(output) = client.output(regions) {
        sent.extend_from_slice(output.region.bytes());
        let len = output.region.initialized();
        client.ack(output.id, len).expect("the output is outstanding");
    }
}

/// The messages of a tunnel that opened, from the two RFCs.
fn check_order(config: u8, replies: &[&[u8]], sent: &[u8]) {
    let login = config & 1 != 0;
    let mut expected: Vec<u8> = if login { vec![5, 2, 0, 2] } else { vec![5, 1, 0] };
    if login && replies[0][1] == 2 {
        expected.extend_from_slice(&[1, 4]);
        expected.extend_from_slice(b"user");
        expected.push(8);
        expected.extend_from_slice(b"password");
    }
    if config & 2 != 0 {
        expected.extend_from_slice(&[5, 1, 0, 1, 192, 0, 2, 9, 0, 80]);
    } else {
        expected.extend_from_slice(&[5, 1, 0, 3, 11]);
        expected.extend_from_slice(b"origin.test");
        expected.extend_from_slice(&[0, 80]);
    }
    expected.extend_from_slice(b"GET / HTTP/1.1\r\nhost: origin.test\r\n\r\n");
    assert_eq!(sent, expected, "the client sent other messages");
}
