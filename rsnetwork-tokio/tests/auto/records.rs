//! Discovery from HTTPS records (N525): the client looks up each name on a stub resolver against a
//! DNS server on loopback, and a dialer with a network key that a case can change.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::io;
use std::sync::{Arc, Mutex};

use rsnetwork::bind::auto;
use rsnetwork::bind::quic::Endpoint as Raw;
use rsnetwork::client::establish::{ConnectError, Dial, Operation};
use rsnetwork::client::select::{Reason, Versions};
use rsnetwork::dns::wire::{Message, NameBuf, Type};
use rsnetwork::dns::{ChaCha20Rng, Config, Limits, Records, Resolution};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::message::Version;
use rsnetwork::time::Deadline;
use rsnetwork_tokio::client::Dialer;
use rsnetwork_tokio::dns::Resolver;
use rsnetwork_tokio::udp::Udp;
use rsnetwork_tokio::{Blocking, Clock, Socket};
use tokio::net::TcpStream;

use super::ech::ech_list;
use super::{IDLE, PATIENCE, accepted, budget, config, endpoint, get, on_each_runtime, pools, relay, serve};

/// A DNS server over UDP on loopback that answers each question with the records of `zone` of its
/// name and type, each with a TTL of 60 s.
async fn dns(zone: Vec<(String, Type, Vec<u8>)>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut query = [0; 512];
        while let Ok((len, from)) = socket.recv_from(&mut query).await {
            let message = Message::parse(&query[..len]).unwrap();
            let question = message.questions().next().unwrap();
            let name = question.name.to_buf();
            let records = zone.iter().filter(|(owner, kind, _)| {
                *kind == question.kind && NameBuf::from_ascii(owner.as_bytes()).unwrap().as_wire() == name.as_wire()
            });
            let count = u8::try_from(records.clone().count()).unwrap();
            let mut answer = [&query[..2], &[0x81, 0x80, 0, 1, 0, count, 0, 0, 0, 0], name.as_wire()].concat();
            answer.extend_from_slice(&question.kind.0.to_be_bytes());
            answer.extend_from_slice(&[0, 1]);
            for (_, kind, data) in records {
                // A pointer to the name of the question, a class of IN, and a TTL of 60 seconds.
                answer.extend_from_slice(&[0xc0, 0x0c]);
                answer.extend_from_slice(&kind.0.to_be_bytes());
                answer.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                answer.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
                answer.extend_from_slice(data);
            }
            socket.send_to(&answer, from).await.unwrap();
        }
    });
    address
}

/// The A record of `name`: loopback.
fn loopback(name: &str) -> (String, Type, Vec<u8>) {
    (name.to_owned(), Type::A, Ipv4Addr::LOCALHOST.octets().to_vec())
}

/// A port of loopback with no listener.
const CLOSED: u16 = 1;

/// The name that has the HTTPS records of `server.test` at `port` (RFC 9460, section 9.1).
fn owner(port: u16) -> String {
    format!("_{port}._https.server.test")
}

/// An HTTPS record of `name` in ServiceMode (RFC 9460): `priority`, the name itself as the target,
/// the protocols `alpn` with no default protocol, `port`, and the ECH configurations `ech`, if any.
fn service(name: &str, priority: u16, alpn: &[u8], port: u16, ech: &[u8]) -> (String, Type, Vec<u8>) {
    let mut data = [&priority.to_be_bytes()[..], &[0]].concat();
    let port = port.to_be_bytes();
    let params = [(1_u16, alpn), (2, &[]), (3, &port), (5, ech)];
    for (key, value) in &params[..if ech.is_empty() { 3 } else { 4 }] {
        data.extend_from_slice(&key.to_be_bytes());
        data.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        data.extend_from_slice(value);
    }
    (name.to_owned(), Type::HTTPS, data)
}

/// An HTTPS record of `name` in AliasMode to `target`.
fn alias(name: &str, target: &str) -> (String, Type, Vec<u8>) {
    let target = NameBuf::from_ascii(target.as_bytes()).unwrap();
    (name.to_owned(), Type::HTTPS, [&[0, 0], target.as_wire()].concat())
}

/// The records of `server.test` at the port `tcp`: HTTP/3 at `udp`, then HTTP/2 at `tcp`.
fn offers(udp: u16, tcp: u16) -> Vec<(String, Type, Vec<u8>)> {
    vec![
        loopback("server.test"),
        service(&owner(tcp), 1, b"\x02h3", udp, &[]),
        service(&owner(tcp), 2, b"\x02h2", tcp, &[]),
    ]
}

/// The Tokio dialer with a resolver of `server` whose generator the system seeds.
fn resolving(server: SocketAddr) -> Dialer {
    let budget = budget();
    let config = Config {
        servers: &[server],
        limits: Limits::DEFAULT,
        budget: &budget,
        entropy: ChaCha20Rng::try_generate().unwrap(),
    };
    let endpoint = Some(
        rsnetwork_tokio::quic::Endpoint::client(std::net::UdpSocket::bind("127.0.0.1:0").unwrap(), pools()).unwrap(),
    );
    Dialer::new(Blocking::new(core::num::NonZeroUsize::new(4).unwrap()), endpoint)
        .with_resolver(Resolver::new(config, pools()).unwrap())
}

/// The Tokio dialer, with a network key that the case sets.
#[derive(Clone)]
struct Moving {
    tokio: Dialer,
    network: Arc<Mutex<IpAddr>>,
}

impl auto::Dialer for Moving {
    type Udp = Udp;
    type Tcp = Socket<rsnetwork::client::Http>;

    async fn connect(&self, peer: SocketAddr) -> Result<TcpStream, ConnectError> {
        self.tokio.connect(peer).await
    }

    async fn lookup(
        &self,
        host: &str,
        port: u16,
        dial: &Dial,
        operation: &mut Operation,
    ) -> Result<Vec<SocketAddr>, ConnectError> {
        self.tokio.lookup(host, port, dial, operation).await
    }

    fn network(&self, _: SocketAddr) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(*self.network.lock().unwrap(), 0))
    }

    fn endpoint(&self) -> Option<&Raw<Udp>> {
        self.tokio.endpoint()
    }

    fn resolve(
        &self,
        name: &NameBuf,
        records: Records,
        deadline: Deadline,
    ) -> Option<impl Future<Output = Result<Resolution, Error>>> {
        self.tokio.resolve(name, records, deadline)
    }
}

/// A client of `server` whose QUIC handshakes give up after `patience`, on the network `network`.
fn client(server: SocketAddr, patience: Duration, network: &Arc<Mutex<IpAddr>>) -> auto::Client<Moving> {
    let mut config = config(Versions::ALL, IDLE, patience);
    config.resolve.clear();
    let dialer = Moving {
        tokio: resolving(server),
        network: Arc::clone(network),
    };
    auto::Client::new(dialer, config, pools()).unwrap()
}

fn network(last: u8) -> Arc<Mutex<IpAddr>> {
    Arc::new(Mutex::new(IpAddr::from([192, 0, 2, last])))
}

#[test]
fn an_origin_whose_https_record_offers_h3_gets_http3_on_its_first_connection() {
    on_each_runtime(|| async {
        let h3 = endpoint(super::SERVER);
        let udp = h3.local_addr().port();
        let origin = serve(Some(h3), None).await;
        let server = dns(offers(udp, origin.port)).await;
        let client = client(server, PATIENCE, &network(1));
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http3, Reason::Unmeasured, false))
        );
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        accepted(origin).await;
    });
}

#[test]
fn an_alias_gives_the_endpoints_of_its_last_name_and_a_chain_above_8_aliases_the_origin() {
    on_each_runtime(|| async {
        let h3 = endpoint(super::SERVER);
        let udp = h3.local_addr().port();
        let origin = serve(Some(h3), None).await;
        // `count` aliases from the origin to the last name, which has an address.
        let chain = |count: usize| {
            let mut zone = vec![alias(&owner(origin.port), "alias1.test")];
            zone.extend((1..count).map(|at| alias(&format!("alias{at}.test"), &format!("alias{}.test", at + 1))));
            zone.push(loopback(&format!("alias{count}.test")));
            zone
        };
        let [mut longest, mut beyond, bare] = [8, 9, 1].map(chain);
        longest.push(service("alias8.test", 1, b"\x02h3", udp, &[]));
        // The client reads no record after 8 aliases (RFC 9460, section 3.1).
        beyond.push(service("alias9.test", 1, b"\x02h3", udp, &[]));
        beyond.push(loopback("server.test"));
        for (zone, expected) in [
            (longest, (Version::Http3, Reason::Unmeasured, false)),
            (beyond, (Version::Http2, Reason::Only, false)),
            // The last name has no HTTPS record, and the origin has no address (section 3).
            (bare, (Version::Http2, Reason::Only, false)),
        ] {
            let client = client(dns(zone).await, PATIENCE, &network(1));
            assert_eq!(get(&client, origin.port, b"/").await, Ok(expected));
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
        }
        accepted(origin).await;
    });
}

#[test]
fn a_server_that_rejects_an_ech_offer_gets_a_connection_with_no_offer_when_it_proves_the_public_name() {
    on_each_runtime(|| async {
        let h3 = endpoint(super::SERVER);
        let udp = h3.local_addr().port();
        let origin = serve(Some(h3), None).await;
        for (alpn, port, version) in [
            (b"\x02h3", udp, Version::Http3),
            (b"\x02h2", origin.port, Version::Http2),
        ] {
            let ok = Ok((version, Reason::Only, false));
            for (list, expected) in [
                (ech_list([9; 32], "server.test", 0), ok),
                // The certificate is not valid for this public name, so the rejection proves nothing.
                (ech_list([9; 32], "other.test", 0), Err(Kind::Trust)),
                // A list with no version that the client knows gives no offer.
                (vec![0, 4, 0xfe, 0x0e, 0, 0], ok),
            ] {
                let zone = vec![loopback("server.test"), service(&owner(CLOSED), 1, alpn, port, &list)];
                let client = client(dns(zone).await, PATIENCE, &network(1));
                let result = get(&client, CLOSED, b"/").await;
                assert_eq!(result.map_err(|error| error.kind()), expected);
                client.close(Clock.deadline(PATIENCE)).await.unwrap();
            }
        }
        // Over TCP, two connections for the first list and one for each other list. Over QUIC, one for
        // each response: a rejected handshake gives the server no connection.
        assert_eq!(accepted(origin).await.accepted, 4 + 2);
    });
}

#[test]
fn an_origin_whose_records_all_have_ech_gets_no_connection_that_they_do_not_name() {
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        let list = ech_list([9; 32], "server.test", 0);
        for (ech, connects) in [(&list[..], false), (&[], true)] {
            let zone = vec![
                loopback("server.test"),
                service(&owner(origin.port), 1, b"\x02h2", CLOSED, ech),
            ];
            let client = client(dns(zone).await, PATIENCE, &network(1));
            assert_eq!(get(&client, origin.port, b"/").await.is_ok(), connects);
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
        }
        assert_eq!(accepted(origin).await.accepted, 1);
    });
}

#[test]
fn quic_on_a_new_network_key_races_again_after_it_failed_on_the_last_one() {
    on_each_runtime(|| async {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let origin = serve(None, None).await;
        let server = dns(offers(silent.local_addr().unwrap().port(), origin.port)).await;
        let (patience, network) = (Duration::from_millis(600), network(1));
        let client = client(server, patience, &network);
        // QUIC has no answer in its delay, and TCP wins. Then the QUIC attempt gives up.
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Raced, false))
        );
        tokio::time::sleep(patience + 2 * IDLE).await;
        let (_, reason, _) = get(&client, origin.port, b"/").await.unwrap();
        assert!(matches!(reason, Reason::Blocked { .. }), "{reason:?}");
        *network.lock().unwrap() = IpAddr::from([192, 0, 2, 2]);
        tokio::time::sleep(2 * IDLE).await;
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Raced, false))
        );
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        accepted(origin).await;
    });
}

#[test]
fn a_path_where_quic_is_slower_starts_tcp_first_and_learns_the_handshake_time_not_the_wait() {
    on_each_runtime(|| async {
        let h3 = endpoint(super::SERVER);
        let slow = relay(h3.local_addr(), Duration::from_millis(300)).await;
        let origin = serve(Some(h3), None).await;
        let server = dns(offers(slow, origin.port)).await;
        let client = client(server, Duration::from_secs(8), &network(1));
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Raced, false))
        );
        // The late QUIC connection completes after about 600 ms, and serves the next request
        // 3 s later.
        let wait = Duration::from_secs(3);
        tokio::time::sleep(wait).await;
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http3, Reason::Pooled, true))
        );
        tokio::time::sleep(2 * IDLE).await;
        let (version, reason, _) = get(&client, origin.port, b"/").await.unwrap();
        assert_eq!(version, Version::Http2);
        let Reason::Measured { quic, tcp } = reason else {
            panic!("the measured handshake times put TCP first: {reason:?}");
        };
        assert!(tcp < quic && quic < wait, "{quic:?} {tcp:?}");
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        accepted(origin).await;
    });
}

#[test]
#[ignore = "run ech.sh, which starts h2o"]
fn h2o_accepts_an_ech_offer_and_the_retry_of_a_stale_one_over_http3_and_http2() {
    on_each_runtime(|| async {
        let directory = std::path::PathBuf::from(std::env::var("ECH").unwrap());
        // h2o has the first key only. It rejects an offer to the second one, and gives the first.
        for key in ["present", "stale"] {
            let key = std::fs::read(directory.join(key)).unwrap().try_into().unwrap();
            let list = ech_list(key, "server.test", 64);
            for (alpn, version) in [(b"\x02h3", Version::Http3), (b"\x02h2", Version::Http2)] {
                let zone = vec![loopback("server.test"), service(&owner(CLOSED), 1, alpn, 8443, &list)];
                let client = client(dns(zone).await, PATIENCE, &network(1));
                let accepted = super::ask(&client, "server.test:1", b"/ok", |sent| {
                    let accepted = sent.negotiated(|facts| facts.unwrap().ech_accepted);
                    (sent.report().version, accepted)
                });
                assert_eq!(accepted.await, Ok((version, true)));
                client.close(Clock.deadline(PATIENCE)).await.unwrap();
            }
        }
    });
}
