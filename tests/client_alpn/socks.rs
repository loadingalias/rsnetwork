//! The caller plays the SOCKS5 proxy. The expected bytes come from RFC 1928 and RFC 1929.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::client::proxy::socks::{self, Login};
use rsnetwork::client::proxy::{Basic, Proxy, Resolution, SETUP_DEADLINE, Transport};
use rsnetwork::client::select::Versions;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Blocked, Error, Kind, Received};
use rsnetwork::host::{Io, Wait};
use rsnetwork::message::Version;
use rsnetwork::time::Deadline;
use rsnetwork::value::{Authority, Method, Scheme, Target};

use super::{CLIENT, ENDPOINT, TLS, at, budget, client_config, exchange, own_regions, select, server};

const LOGIN: Login<'_> = Login::plaintext(b"u", b"pq");
/// The success reply with the bound address 10.0.0.1:8080.
const BOUND: &[u8] = &[5, 0, 0, 1, 10, 0, 0, 1, 0x1F, 0x90];

fn socks5(resolution: Resolution, login: Option<Login<'_>>) -> Proxy {
    Proxy::socks5(
        Authority::new(b"proxy.test:1080").unwrap(),
        resolution,
        login,
        &budget(),
    )
    .unwrap()
}

fn https(proxy: &Proxy, authority: &[u8], address: Option<IpAddr>) -> Result<client::Http, Error> {
    proxy.http(
        (Scheme::HTTPS, Authority::new(authority).unwrap(), address),
        &client_config(&budget()),
        Versions::ALL,
        (CLIENT, TLS),
        Deadline::at(at(500)),
        &budget(),
    )
}

/// The bytes that `client` sent since the last call.
fn sent(client: &mut impl Io) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(output) = client.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        client.ack(output.id, output.region.initialized()).unwrap();
    }
    bytes
}

fn give(client: &mut impl Io, bytes: &[u8]) {
    let region = Lease::from(bytes.to_vec());
    let received = Received {
        region,
        endpoint: ENDPOINT,
        capacity: 1 << 20,
    };
    assert!(client.receive(received).is_ok(), "the client takes the bytes");
}

/// The proxy sends `reply`. Gives the outcome of one drive and the next bytes of the client.
fn answer(client: &mut client::Http, reply: &[u8]) -> (Result<Option<Version>, Error>, Vec<u8>) {
    give(client, reply);
    let version = client.version(at(0));
    (version, sent(client))
}

#[test]
fn each_handshake_form_sends_the_rfc_bytes_and_then_tls_to_the_origin() {
    let name = b"server.test";
    let by_name = [&[5, 1, 0, 3, 11][..], name, &[1, 187]].concat();
    let by_address = [5, 1, 0, 1, 192, 0, 2, 7, 1, 187];
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    // The domain form of the bound address, with a name of the longest length, comes one byte
    // at a time.
    let long = [&[5, 0, 0, 3, 255][..], &[b'a'; 255], &[0, 80]].concat();
    for (resolution, login, address, method, request, reply) in [
        (Resolution::Proxy, None, None, 0, by_name.as_slice(), BOUND),
        (
            Resolution::Local,
            Some(LOGIN),
            Some(ip),
            2,
            &by_address,
            long.as_slice(),
        ),
        // A proxy that selects no authentication never receives the login.
        (Resolution::Proxy, Some(LOGIN), None, 0, &by_name, BOUND),
    ] {
        let mut client = https(&socks5(resolution, login), name, address).unwrap();
        assert_eq!(client.version(at(0)), Ok(None));
        let greeting: &[u8] = if login.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] };
        assert_eq!(sent(&mut client), greeting);
        if method == 2 {
            assert_eq!(
                answer(&mut client, &[5, 2]),
                (Ok(None), vec![1, 1, b'u', 2, b'p', b'q'])
            );
            assert_eq!(answer(&mut client, &[1, 0]), (Ok(None), request.to_vec()));
        } else {
            assert_eq!(answer(&mut client, &[5, 0]), (Ok(None), request.to_vec()));
        }
        for byte in reply {
            give(&mut client, &[*byte]);
            assert_eq!(client.version(at(0)), Ok(None));
        }
        let mut origin = server(&[b"h2"]);
        assert_eq!(select(&mut client, &mut origin), Ok(Version::Http2));
        assert_eq!(exchange(&mut client, &mut origin), b"ok");
    }
    // An IPv6 literal needs no lookup in either mode. After the reply, TLS starts.
    let v6 = Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1).octets();
    let by_v6 = [&[5, 1, 0, 4][..], &v6, &[0x20, 0xFB]].concat();
    for resolution in [Resolution::Proxy, Resolution::Local] {
        let mut client = https(&socks5(resolution, None), b"[2001:db8::1]:8443", None).unwrap();
        assert_eq!(client.version(at(0)), Ok(None));
        assert_eq!(sent(&mut client), [5, 1, 0]);
        assert_eq!(answer(&mut client, &[5, 0]), (Ok(None), by_v6.clone()));
        let bound = [&[5, 0, 0, 4][..], &[0; 16], &[0, 80]].concat();
        let (version, hello) = answer(&mut client, &bound);
        assert_eq!((version, hello.first()), (Ok(None), Some(&0x16)));
    }
}

#[test]
fn a_plain_http_tunnel_holds_the_request_until_the_reply_and_serves_only_its_origin() {
    let proxy = socks5(Resolution::Proxy, None);
    let authority = Authority::new(b"example.test").unwrap();
    let mut client = proxy
        .http1((authority, None), CLIENT, Deadline::at(at(500)), &budget())
        .unwrap();
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/a").unwrap(),
        authority,
        fields: &[],
        length: Some(0),
    };
    let deadline = Deadline::at(at(10_000));
    assert_eq!(client.send(&request, deadline, at(0)), Ok(false));
    assert_eq!(sent(&mut client), [5, 1, 0]);
    assert_eq!(
        client.wait(),
        Wait::Until {
            blocked: Blocked::Input,
            deadline: Some(Deadline::at(at(500)))
        }
    );
    give(&mut client, &[5, 0]);
    assert_eq!(client.send(&request, deadline, at(0)), Ok(false));
    // The origin has no port, so the request names port 80.
    assert_eq!(
        sent(&mut client),
        [&[5, 1, 0, 3, 12][..], b"example.test", &[0, 80]].concat()
    );
    give(&mut client, BOUND);
    let other = Request {
        authority: Authority::new(b"example.test:81").unwrap(),
        ..request
    };
    assert_eq!(client.send(&other, deadline, at(0)).unwrap_err().kind(), Kind::Misuse);
    assert_eq!(client.send(&request, deadline, at(0)), Ok(true));
    assert_eq!(sent(&mut client), b"GET /a HTTP/1.1\r\nhost: example.test\r\n\r\n");
    give(&mut client, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
    assert_eq!(client.response(at(1)).unwrap().unwrap().status().code(), 200);
}

#[test]
fn each_refusal_of_the_proxy_gives_its_typed_outcome() {
    for (code, outcome) in [
        (1, socks::SERVER_FAILURE),
        (2, socks::NOT_ALLOWED),
        (3, socks::NETWORK_UNREACHABLE),
        (4, socks::HOST_UNREACHABLE),
        (5, socks::CONNECTION_REFUSED),
        (6, socks::TTL_EXPIRED),
        (7, socks::COMMAND_NOT_SUPPORTED),
        (8, socks::ADDRESS_NOT_SUPPORTED),
        (9, socks::UNASSIGNED_REPLY),
        (0xFF, socks::UNASSIGNED_REPLY),
    ] {
        let mut client = https(&socks5(Resolution::Proxy, None), b"server.test", None).unwrap();
        drop(answer(&mut client, &[5, 0]));
        // A refusal needs only its first two bytes.
        let (version, bytes) = answer(&mut client, &[5, code]);
        assert_eq!((version, bytes.len()), (Err(outcome), 0), "reply code {code}");
    }
    let mut client = https(&socks5(Resolution::Proxy, None), b"server.test", None).unwrap();
    assert_eq!(answer(&mut client, &[5, 0xFF]).0, Err(socks::NO_METHOD));
    // The client offered no login, so the proxy cannot select one.
    let mut client = https(&socks5(Resolution::Proxy, None), b"server.test", None).unwrap();
    assert_eq!(answer(&mut client, &[5, 2]).0.unwrap_err().kind(), Kind::Malformed);
}

#[test]
fn a_wrong_password_gives_the_login_outcome_and_no_text_shows_the_password() {
    let password = b"correct-horse";
    let login = Login::plaintext(b"user", password);
    let proxy = socks5(Resolution::Proxy, Some(login));
    let mut client = https(&proxy, b"server.test", None).unwrap();
    drop(answer(&mut client, &[5, 2]));
    let (refused, after) = answer(&mut client, &[1, 1]);
    assert_eq!((refused, after.len()), (Err(socks::LOGIN_REFUSED), 0));
    let empty = Proxy::socks5(
        Authority::new(b"proxy.test:1080").unwrap(),
        Resolution::Proxy,
        Some(Login::plaintext(password, b"")),
        &budget(),
    )
    .unwrap_err();
    assert_eq!(empty.kind(), Kind::Misuse);
    let shown = format!(
        "{proxy:?} {login:?} {client:?} {} {empty} {empty:?}",
        socks::LOGIN_REFUSED
    );
    assert!(!shown.contains("correct-horse"), "{shown}");
}

#[test]
fn a_reply_that_breaks_its_bounds_or_ends_early_refuses_at_once() {
    // Bytes after the method reply arrive before the client sent its next message.
    let mut client = https(&socks5(Resolution::Proxy, None), b"server.test", None).unwrap();
    assert_eq!(sent(&mut client), [5, 1, 0]);
    let (early, request) = answer(&mut client, &[5, 0, 0]);
    assert_eq!((early.unwrap_err().kind(), request.len()), (Kind::Malformed, 0));
    // An unknown address type refuses at its own byte, before any address byte.
    let mut client = https(&socks5(Resolution::Proxy, None), b"server.test", None).unwrap();
    drop(answer(&mut client, &[5, 0]));
    assert_eq!(
        answer(&mut client, &[5, 0, 0, 9]).0.unwrap_err().kind(),
        Kind::Malformed
    );
    // A close inside a reply is a partial handshake, not a refusal.
    let mut client = https(&socks5(Resolution::Proxy, None), b"server.test", None).unwrap();
    drop(answer(&mut client, &[5, 0]));
    give(&mut client, &BOUND[..6]);
    client.end_input();
    assert_eq!(client.version(at(0)).unwrap_err().kind(), Kind::Partial);
}

#[test]
fn the_operation_deadline_covers_the_handshake_on_both_paths() {
    let proxy = socks5(Resolution::Proxy, None);
    let mut tunnel = https(&proxy, b"server.test", None).unwrap();
    assert_eq!(tunnel.version(at(499)), Ok(None));
    drop(answer(&mut tunnel, &[5, 0]));
    assert_eq!(tunnel.version(at(500)), Err(SETUP_DEADLINE));
    let authority = Authority::new(b"example.test").unwrap();
    let mut plain = proxy
        .http1((authority, None), CLIENT, Deadline::at(at(500)), &budget())
        .unwrap();
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/").unwrap(),
        authority,
        fields: &[],
        length: Some(0),
    };
    assert_eq!(plain.send(&request, Deadline::at(at(10_000)), at(499)), Ok(false));
    assert_eq!(
        plain.send(&request, Deadline::at(at(10_000)), at(500)),
        Err(SETUP_DEADLINE)
    );
}

#[test]
fn an_origin_address_goes_only_to_local_resolution_of_a_name() {
    let address = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let http = Proxy::new(
        Authority::new(b"proxy.test:8080").unwrap(),
        Transport::Plain,
        Some(Basic::new(b"u", b"pq").allow_plaintext()),
        &budget(),
    )
    .unwrap();
    for (proxy, authority, address) in [
        (socks5(Resolution::Local, None), &b"server.test"[..], None),
        (socks5(Resolution::Proxy, None), b"server.test", address),
        (socks5(Resolution::Local, None), b"192.0.2.7", address),
        (http, b"server.test", address),
    ] {
        let error = https(&proxy, authority, address).unwrap_err();
        assert_eq!(error.kind(), Kind::Misuse);
    }
}
