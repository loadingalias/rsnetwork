//! The caller drives both peers. The proxy observes only the bytes of its own hop.

use rsnetwork::body::Part;
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::client::proxy::{AUTHENTICATION_REQUIRED, Basic, PROXY_TRUST, Proxy, SETUP_DEADLINE, Transport};
use rsnetwork::client::select::Versions;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Kind, Received};
use rsnetwork::host::Io;
use rsnetwork::message::Version;
use rsnetwork::time::Deadline;
use rsnetwork::tls::{Stream, StreamLimits};
use rsnetwork::value::{Authority, Field, Method, Scheme, Target};

use super::{
    CLIENT, ENDPOINT, QUEUE, TLS, at, budget, carry, client_config, clock, exchange, own_regions, select, server,
    server_config,
};

const BASIC: Basic<'_> = Basic::new(b"u", b"pq");
const CONNECT: &[u8] =
    b"CONNECT server.test:443 HTTP/1.1\r\nhost: server.test:443\r\nproxy-authorization: Basic dTpwcQ==\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n";

fn plain() -> Proxy {
    Proxy::new(
        Authority::new(b"proxy.test:8080").unwrap(),
        Transport::Plain,
        Some(BASIC.allow_plaintext()),
        &budget(),
    )
    .unwrap()
}

fn tunnel(proxy: &Proxy, name: &[u8]) -> client::Http {
    proxy
        .http(
            (Scheme::HTTPS, Authority::new(name).unwrap(), None),
            &client_config(&budget()),
            Versions::ALL,
            (CLIENT, TLS),
            Deadline::at(at(500)),
            &budget(),
        )
        .unwrap()
}

fn receive(to: &mut impl Io, region: Lease) {
    to.receive(Received {
        region,
        endpoint: ENDPOINT,
        capacity: 1 << 20,
    })
    .unwrap();
}

fn take(from: &mut impl Io) -> Lease {
    let output = from.output(&mut own_regions()).unwrap();
    from.ack(output.id, output.region.initialized()).unwrap();
    output.region
}

#[test]
fn forwarding_requires_explicit_plaintext_basic_and_keeps_the_origin_and_query() {
    let endpoint = Authority::new(b"proxy.test:8080").unwrap();
    assert_eq!(
        Proxy::new(endpoint, Transport::Plain, Some(BASIC), &budget())
            .unwrap_err()
            .kind(),
        Kind::Misuse
    );
    let proxy = plain();
    let authority = Authority::new(b"example.test:81").unwrap();
    let deadline = Deadline::at(at(100));
    let mut client = proxy.http1((authority, None), CLIENT, deadline, &budget()).unwrap();
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/a%20b?x=1").unwrap(),
        authority,
        fields: &[],
        length: Some(0),
    };
    let fields = [Field::new(b"Proxy-Authorization", b"Basic forbidden").unwrap()];
    let bad = Request {
        fields: &fields,
        ..request
    };
    assert_eq!(client.send(&bad, deadline, at(0)).unwrap_err().kind(), Kind::Misuse);
    assert!(client.output(&mut own_regions()).is_none());
    assert!(client.send(&request, deadline, at(0)).unwrap());
    let sent = take(&mut client);
    assert_eq!(sent.bytes(), b"GET http://example.test:81/a%20b?x=1 HTTP/1.1\r\nhost: example.test:81\r\nproxy-authorization: Basic dTpwcQ==\r\n\r\n");
    receive(&mut client, Lease::from(REQUIRED));
    let error = client.response(at(1)).unwrap_err();
    assert_eq!(error, AUTHENTICATION_REQUIRED);
    let shown = format!("{proxy:?} {BASIC:?} {client:?} {error}");
    assert!(!shown.contains("pq") && !shown.contains("dTpwcQ=="));
}

#[test]
fn a_forward_proxy_gets_an_empty_path_only_for_server_wide_options() {
    let proxy = Proxy::new(
        Authority::new(b"proxy.test:8080").unwrap(),
        Transport::Plain,
        None,
        &budget(),
    )
    .unwrap();
    let authority = Authority::new(b"example.test").unwrap();
    let deadline = Deadline::at(at(100));
    let mut client = proxy.http1((authority, None), CLIENT, deadline, &budget()).unwrap();
    let request = Request {
        method: Method::OPTIONS,
        target: Target::new(b"*").unwrap(),
        authority,
        fields: &[],
        length: Some(0),
    };
    let bad = Request {
        method: Method::GET,
        ..request
    };
    assert_eq!(client.send(&bad, deadline, at(0)).unwrap_err().kind(), Kind::Misuse);
    assert!(client.send(&request, deadline, at(0)).unwrap());
    assert_eq!(
        take(&mut client).bytes(),
        b"OPTIONS http://example.test HTTP/1.1\r\nhost: example.test\r\n\r\n"
    );
}

#[test]
fn connect_credentials_stop_at_the_proxy_for_both_origin_protocols() {
    for (protocol, version) in [(&b"http/1.1"[..], Version::Http11), (b"h2", Version::Http2)] {
        let mut client = tunnel(&plain(), b"server.test");
        assert_eq!(client.version(at(0)), Ok(None));
        assert_eq!(take(&mut client).bytes(), CONNECT);
        assert!(client.output(&mut own_regions()).is_none());
        receive(
            &mut client,
            Lease::from(&b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"[..]),
        );
        assert_eq!(client.version(at(0)), Ok(None));
        assert!(client.output(&mut own_regions()).is_none());
        receive(&mut client, Lease::from(&b"\r\n"[..]));
        let mut origin = server(&[protocol]);
        assert_eq!(select(&mut client, &mut origin), Ok(version));
        assert_eq!(exchange(&mut client, &mut origin), b"ok");
    }
}

#[test]
fn a_tunnel_refuses_another_authority_and_still_serves_the_original_one() {
    for protocol in [&b"http/1.1"[..], b"h2"] {
        let mut client = tunnel(&plain(), b"server.test:443");
        assert_eq!(take(&mut client).bytes(), CONNECT);
        receive(&mut client, Lease::from(OK));
        let mut origin = server(&[protocol]);
        select(&mut client, &mut origin).unwrap();
        for (host, target) in [
            ("other.test", "/"),
            ("server.test:444", "/"),
            ("server.test", "https://other.test/"),
        ] {
            let request = Request {
                method: Method::GET,
                target: Target::new(target.as_bytes()).unwrap(),
                authority: Authority::new(host.as_bytes()).unwrap(),
                fields: &[],
                length: Some(0),
            };
            let deadline = Deadline::at(at(500));
            let error = match client.http2_mut() {
                Some(h2) => h2.send(&request, deadline, at(0)).unwrap_err(),
                None => client.http1_mut().unwrap().send(&request, deadline, at(0)).unwrap_err(),
            };
            assert_eq!(error.kind(), Kind::Misuse);
        }
        assert_eq!(exchange(&mut client, &mut origin), b"ok");
    }
}

#[test]
fn connect_refusal_deadline_and_origin_trust_have_distinct_outcomes() {
    let mut refused = tunnel(&plain(), b"server.test");
    assert_eq!(take(&mut refused).bytes(), CONNECT);
    receive(&mut refused, Lease::from(REQUIRED));
    assert_eq!(refused.version(at(1)), Err(AUTHENTICATION_REQUIRED));
    assert!(refused.output(&mut own_regions()).is_none());
    let mut stalled = tunnel(&plain(), b"server.test");
    assert_eq!(take(&mut stalled).bytes(), CONNECT);
    assert_eq!(stalled.version(at(499)), Ok(None));
    assert_eq!(stalled.version(at(500)), Err(SETUP_DEADLINE));
    let mut wrong = tunnel(&plain(), b"wrong.test");
    drop(take(&mut wrong));
    receive(&mut wrong, Lease::from(OK));
    let error = select(&mut wrong, &mut server(&[b"h2"])).unwrap_err();
    assert_eq!(error.kind(), Kind::Trust);
    assert_ne!(error, PROXY_TRUST);
}

const STREAM: StreamLimits = StreamLimits {
    tls: TLS,
    queue: QUEUE,
    handshake_timeout: None,
};

#[test]
fn a_tls_proxy_cannot_use_an_origin_certificate_for_its_own_name() {
    let proxy = Proxy::new(
        Authority::new(b"wrong.test:443").unwrap(),
        Transport::Tls(client_config(&budget())),
        Some(BASIC),
        &budget(),
    )
    .unwrap();
    let mut client = tunnel(&proxy, b"server.test");
    assert_eq!(select(&mut client, &mut server(&[b"http/1.1"])), Err(PROXY_TRUST));
}

#[test]
fn a_tls_stream_counts_only_complete_records_that_cross_both_tls_layers() {
    let config = client_config(&budget());
    let proxy = Proxy::new(
        Authority::new(b"server.test:443").unwrap(),
        Transport::Tls(config.clone()),
        Some(BASIC),
        &budget(),
    )
    .unwrap();
    let mut client = proxy
        .stream(
            (Authority::new(b"server.test").unwrap(), None),
            &config,
            (CLIENT, STREAM),
            Deadline::at(at(500)),
            &budget(),
        )
        .unwrap();
    let mut proxy = Stream::accept(&server_config(&[b"http/1.1"]), STREAM, clock(), &budget()).unwrap();
    let mut origin = Stream::accept(&server_config(&[]), STREAM, clock(), &budget()).unwrap();
    let mut connected = false;
    client.write(&Lease::from(&b"hello"[..]), at(0)).unwrap();
    for _ in 0..64 {
        client.drive(at(0)).unwrap();
        while let Some(out) = client.output(&mut own_regions()) {
            assert_eq!(client.sent(), 0);
            let n = out.region.initialized();
            receive(&mut proxy, out.region);
            client.ack(out.id, n - 1).unwrap();
            assert_eq!(client.sent(), 0);
            drop(take(&mut client));
        }
        while let Some(part) = proxy.next(at(0)).unwrap() {
            let Part::Data(bytes) = part else {
                panic!("early proxy close")
            };
            if connected {
                receive(&mut origin, bytes);
            } else {
                assert_eq!(bytes.bytes(), CONNECT);
                proxy.write(&Lease::from(OK), at(0)).unwrap();
                connected = true;
            }
        }
        if let Some(Part::Data(bytes)) = origin.next(at(0)).unwrap() {
            assert_eq!(bytes.bytes(), b"hello");
            assert_eq!(client.sent(), 5);
            return;
        }
        while let Some(output) = origin.output(&mut own_regions()) {
            proxy.write(&output.region, at(0)).unwrap();
            origin.ack(output.id, output.region.initialized()).unwrap();
        }
        carry(&mut proxy, &mut client);
    }
    panic!("the origin did not receive the stream bytes");
}
