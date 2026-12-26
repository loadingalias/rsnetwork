//! The client connection over TLS whose version the server selects with ALPN (N523). The test is
//! the binding: it moves the bytes between the client and a server of the core.
#![cfg(feature = "os-entropy")]

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::assert_matches;
use std::sync::Arc;

use rsnetwork::body::Collect;
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::select::Versions;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Ecn, Endpoint, Error, Kind, Received, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::host::Io;
use rsnetwork::message::Version;
use rsnetwork::server::{Cleartext, Http, Limits, Linger, Response};
use rsnetwork::time::Deadline;
use rsnetwork::tls::{
    ClientConfig, ClientOptions, Entropy, Identity, Limits as TlsLimits, PrivateKeyDer, Resumption, ServerConfig,
    ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Method, Status, Target};

#[path = "client_alpn/environment.rs"]
mod environment;
mod fixtures;
#[path = "client_alpn/proxy.rs"]
mod proxy;
#[path = "client_alpn/socks.rs"]
mod socks;
use fixtures::{At, at, budget, certificate, clock, own_regions};

const CA: &[u8] = include_bytes!("tls/ca.der");
const SERVER: (&[u8], &[u8]) = (include_bytes!("tls/server.der"), include_bytes!("tls/server.key.der"));
/// 2027-01-01, inside the validity of each test certificate.
const VALID: u64 = 1_798_761_600;
const HEAD: h1::Limits = h1::Limits {
    head_bytes: 1024,
    fields: 16,
    name_bytes: 64,
    value_bytes: 256,
};
const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 20,
    drain_bytes: 64,
    extension_bytes: 64,
    trailer_bytes: 256,
    trailer_fields: 4,
};
const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};
const H2: h2::Limits = h2::Limits {
    settings: h2::Settings {
        max_concurrent_streams: 8,
        max_header_list_size: 4096,
        enable_connect_protocol: false,
        ..h2::Settings::INITIAL
    },
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 1 << 20,
};
const QUEUE: NonZeroUsize = NonZeroUsize::new(16).unwrap();
const TLS: TlsLimits = TlsLimits {
    input_bytes: 32 * 1024,
    key_records_max: u64::MAX,
    turn: TURN,
};
const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 50_000),
    ecn: Ecn::NotEct,
    segment: None,
};
const CLIENT: client::Limits = client::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
};

fn server_config(protocols: &[&[u8]]) -> ServerConfig {
    ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![certificate(SERVER.0)],
            key: PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap()
}

fn server(protocols: &[&[u8]]) -> Http {
    let config = server_config(protocols);
    let limits = Limits {
        head: HEAD,
        h2: H2,
        body: BODY,
        turn: TURN,
        queue: QUEUE,
        head_timeout: Some(Duration::from_secs(5)),
        linger: Linger {
            time: Duration::from_secs(1),
            bytes: 1000,
        },
        cleartext: Cleartext::Http1,
    };
    Http::tls(&config, (limits, TLS), clock(), &budget()).unwrap()
}

/// A client connection to `name` that takes `versions`, charged to `budget`. Its configuration
/// lists no protocol: the connection offers its own.
fn client(name: &str, versions: Versions, budget: &Budget) -> Result<client::Http, Error> {
    let config = client_config(budget);
    let deadline = Deadline::at(at(60_000));
    client::Http::tls(&config, name, versions, (CLIENT, TLS), deadline, clock(), budget)
}

fn client_config(budget: &Budget) -> ClientConfig {
    ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[certificate(CA)]),
        identity: None,
        protocols: &[],
        resumption: Resumption::Off,
        budget,
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap()
}

/// Moves each output of `from` to `to`, and gives the count of its bytes.
fn carry(from: &mut impl Io, to: &mut impl Io) -> usize {
    let mut moved = 0;
    while let Some(output) = from.output(&mut own_regions()) {
        moved += output.region.initialized();
        let received = Received {
            region: Lease::from(output.region.bytes().to_vec()),
            endpoint: ENDPOINT,
            capacity: 1 << 20,
        };
        from.ack(output.id, output.region.initialized()).unwrap();
        assert!(to.receive(received).is_ok(), "the end takes the bytes");
    }
    moved
}

/// Drives the handshake of `client` with `server` until the client selects its version.
fn select(client: &mut client::Http, server: &mut Http) -> Result<Version, Error> {
    for _ in 0..16 {
        if let Some(version) = client.version(at(0))? {
            return Ok(version);
        }
        carry(client, server);
        server.advance(at(0)).unwrap();
        carry(server, client);
    }
    panic!("the handshake did not end");
}

/// One GET on the selected client, which the server answers with `ok`: the body that the client
/// collected.
fn exchange(client: &mut client::Http, server: &mut Http) -> Vec<u8> {
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/").unwrap(),
        authority: Authority::new(b"server.test").unwrap(),
        fields: &[],
        length: Some(0),
    };
    let ok = Response {
        status: Status::new(200).unwrap(),
        fields: &[],
        length: Some(2),
    };
    let deadline = Deadline::at(at(60_000));
    let stream = match client.http2_mut() {
        Some(h2) => Some(h2.send(&request, deadline, at(0)).unwrap().unwrap()),
        None => {
            assert!(client.http1_mut().unwrap().send(&request, deadline, at(0)).unwrap());
            None
        }
    };
    let mut region = WriteLoan::new(Vec::with_capacity(16));
    for _ in 0..32 {
        carry(client, server);
        if let Some((at_server, head)) = server.request(at(0)).unwrap() {
            assert!(
                head.fields().get(b"proxy-authorization").is_none(),
                "the origin received proxy credentials"
            );
            assert!(server.respond_streaming(at_server, &ok, at(0)).unwrap());
            server.write(at_server, &Lease::from(&b"ok"[..]), at(0)).unwrap();
            server.finish(at_server, at(0)).unwrap();
        }
        carry(server, client);
        let collected = match (client.http2_mut(), stream) {
            (Some(h2), Some(stream)) => h2
                .response(stream, at(0))
                .unwrap()
                .map(|_| h2.collect(stream, at(0), &mut region).unwrap()),
            _ => {
                let h1 = client.http1_mut().unwrap();
                h1.response(at(0))
                    .unwrap()
                    .map(|_| h1.collect(at(0), &mut region).unwrap())
            }
        };
        if let Some(Collect::Complete(_)) = collected {
            return region.filled().to_vec();
        }
    }
    panic!("the response did not arrive");
}

#[test]
fn the_server_selects_the_version_and_the_request_completes_on_it() {
    let both: &[&[u8]] = &[b"h2", b"http/1.1"];
    let cases: [(&[&[u8]], Versions, Version); 4] = [
        (both, Versions::ALL, Version::Http2),
        // An HTTP/1.1 server gets no byte of HTTP/2 before the answer, so its request completes.
        (&[b"http/1.1"], Versions::ALL, Version::Http11),
        // A server that selects no protocol speaks HTTP/1.1.
        (&[], Versions::ALL, Version::Http11),
        // Versions with no HTTP/2 offer `http/1.1` only.
        (both, Versions::TCP.without(Version::Http2), Version::Http11),
    ];
    for (protocols, versions, expected) in cases {
        let budget = Budget::new(NonZeroU64::new(1 << 24).unwrap());
        let (mut client, mut server) = (client("server.test", versions, &budget).unwrap(), server(protocols));
        assert_eq!(select(&mut client, &mut server), Ok(expected), "{protocols:?}");
        assert_eq!(exchange(&mut client, &mut server), b"ok", "{protocols:?}");
        let negotiated = match expected {
            Version::Http2 => client
                .http2_mut()
                .unwrap()
                .negotiated()
                .unwrap()
                .protocol
                .map(<[u8]>::to_vec),
            _ => client
                .http1_mut()
                .unwrap()
                .negotiated()
                .unwrap()
                .protocol
                .map(<[u8]>::to_vec),
        };
        let selected = protocols
            .iter()
            .find(|name| *name != b"h2" || expected == Version::Http2);
        assert_eq!(negotiated.as_deref(), selected.copied());
        // The charges of the handshake moved to the client of the version, and each one ends
        // with it.
        drop(client);
        assert_eq!(budget.available(), budget.bound(), "{protocols:?}");
    }
}

#[test]
fn a_connection_that_cannot_get_a_version_that_it_takes_refuses_with_a_typed_error() {
    let only_h2 = Versions::only(Version::Http2);
    // A server with no protocol in common refuses the handshake.
    let mut refused = client("server.test", only_h2, &budget()).unwrap();
    let error = select(&mut refused, &mut server(&[b"http/1.1"])).unwrap_err();
    assert_ne!(error.kind(), Kind::Misuse, "{error:?}");
    // A server that selects no protocol speaks HTTP/1.1, which these versions refuse.
    let mut none = client("server.test", only_h2, &budget()).unwrap();
    assert_eq!(
        select(&mut none, &mut server(&[])).map_err(|error| error.kind()),
        Err(Kind::Unsupported)
    );
    // A certificate for another name fails the trust check. The alert goes out, and then the
    // connection releases with the failure.
    let mut untrusted = client("other.test", Versions::ALL, &budget()).unwrap();
    let mut peer = server(&[b"h2"]);
    let error = select(&mut untrusted, &mut peer).unwrap_err();
    assert_eq!(error.kind(), Kind::Trust);
    assert_eq!(untrusted.version(at(0)), Err(error));
    untrusted.advance(at(0)).unwrap();
    assert!(carry(&mut untrusted, &mut peer) > 0, "the alert goes out");
    assert_eq!(untrusted.release(), Some(Err(error)));
    // Versions with no version on TCP make no connection.
    assert_matches!(client("server.test", Versions::only(Version::Http3), &budget()), Err(error) if error.kind() == Kind::Misuse);
}
