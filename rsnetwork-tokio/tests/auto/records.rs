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

/// An HTTPS record of `name` in ServiceMode (RFC 9460): `priority`, the name itself as the target,
/// the protocols `alpn` with no default protocol, and `port`.
fn service(name: &str, priority: u16, alpn: &[u8], port: u16) -> (String, Type, Vec<u8>) {
    let mut data = [&priority.to_be_bytes()[..], &[0]].concat();
    for (key, value) in [(1_u16, alpn), (2, &[]), (3, &port.to_be_bytes())] {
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

/// The records of `server.test`: HTTP/3 at `udp`, then HTTP/2 at `tcp`.
fn offers(udp: u16, tcp: u16) -> Vec<(String, Type, Vec<u8>)> {
    vec![
        loopback("server.test"),
        service("server.test", 1, b"\x02h3", udp),
        service("server.test", 2, b"\x02h2", tcp),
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

    async fn connect(&self, peer: SocketAddr) -> io::Result<TcpStream> {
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
fn an_alias_chain_resolves_up_to_8_aliases_and_refuses_beyond_them() {
    on_each_runtime(|| async {
        let h3 = endpoint(super::SERVER);
        let udp = h3.local_addr().port();
        let origin = serve(Some(h3), None).await;
        // `server.test` has 8 aliases to `alias8.test`, which offers HTTP/3, and `long.test` has 9.
        let mut zone = vec![loopback("server.test"), loopback("long.test"), loopback("alias8.test")];
        zone.extend((0..8).map(|at| alias(&format!("alias{at}.test"), &format!("alias{}.test", at + 1))));
        zone.push(alias("server.test", "alias1.test"));
        zone.push(alias("long.test", "alias0.test"));
        zone.push(service("alias8.test", 1, b"\x02h3", udp));
        let client = client(dns(zone).await, PATIENCE, &network(1));
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http3, Reason::Unmeasured, false))
        );
        let refused = super::fetch(&client, &format!("long.test:{}", origin.port), b"/").await;
        assert_eq!(refused.map_err(|error| error.kind()), Err(Kind::Malformed));
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        accepted(origin).await;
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
