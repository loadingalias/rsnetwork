//! The stub resolver of N503 over the sockets of the caller-driven host: each query through a UDP
//! socket of `host::udp`, bound to the port that the resolver draws, to a server on loopback, and
//! a cut answer again over TCP with `dns::Exchange` on `host::Tcp`. The test is the host and the
//! server, in one thread: each call of the host is nonblocking.
#![cfg(all(
    feature = "dns",
    feature = "udp",
    feature = "tcp",
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]

use core::alloc::Layout;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::collections::HashMap;
use std::io::{self, Read as _, Write as _};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::Instant as Wall;

use rsnetwork::buffer::{Pool, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::dns::wire::{Message, Type};
use rsnetwork::dns::{Action, ChaCha20Rng, Config, Event, Exchange, Limits, Opened, Records, Resolver};
use rsnetwork::drive::{Ecn, Endpoint, Inbound, Outbound};
use rsnetwork::host::udp::{Arrival, Batch, Udp};
use rsnetwork::host::{Connection, Tcp};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};

const PATIENCE: Duration = Duration::from_secs(5);

/// The answer of the server to `query`: for A, one address. For AAAA, a cut answer over UDP, and
/// over TCP one address.
fn answer(query: &[u8], over_tcp: bool) -> Vec<u8> {
    let message = Message::parse(query).unwrap();
    let question = message.questions().next().unwrap();
    let qname = question.name.to_buf();
    let record = match question.kind {
        Type::A => Some((1_u16, Ipv4Addr::new(192, 0, 2, 7).octets().to_vec())),
        Type::AAAA if over_tcp => Some((28, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7).octets().to_vec())),
        _ => None,
    };
    let cut = question.kind == Type::AAAA && !over_tcp;
    let flags = 0x8180_u16 | if cut { 0x0200 } else { 0 };
    let mut bytes = query[..2].to_vec();
    bytes.extend_from_slice(&flags.to_be_bytes());
    for count in [1, u16::from(record.is_some()), 0, 0] {
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    bytes.extend_from_slice(qname.as_wire());
    bytes.extend_from_slice(&question.kind.0.to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    if let Some((kind, data)) = record {
        bytes.extend_from_slice(&[0xc0, 0x0c]);
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&60_u32.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&data);
    }
    bytes
}

/// Runs `exchange` over a TCP connection to `listener`, which answers its query, and gives the
/// answer that the exchange read.
fn over_tcp(listener: &TcpListener, peer: SocketAddr, exchange: Exchange, budget: &Budget) -> Vec<u8> {
    let started = Wall::now();
    let limit = NonZeroUsize::new(8).unwrap();
    let mut connection = Connection::new(
        exchange,
        Inbound::new(limit, budget).unwrap(),
        Outbound::new(limit, budget).unwrap(),
        None,
    )
    .unwrap();
    let mut tcp = Tcp::new(TcpStream::connect(peer).unwrap()).unwrap();
    let mut pool = Pool::new(budget, NonZeroU32::new(4).unwrap(), Layout::array::<u8>(2048).unwrap()).unwrap();
    // The host writes the query, and the server reads it and answers.
    assert_eq!(connection.drive(None).unwrap(), None);
    tcp.pump(&mut connection, &mut pool).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    server.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut length = [0; 2];
    server.read_exact(&mut length).unwrap();
    let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
    server.read_exact(&mut query).unwrap();
    let response = answer(&query, true);
    server
        .write_all(&u16::try_from(response.len()).unwrap().to_be_bytes())
        .unwrap();
    server.write_all(&response).unwrap();
    loop {
        assert!(started.elapsed() < PATIENCE, "the exchange made no progress");
        tcp.pump(&mut connection, &mut pool).unwrap();
        if connection.drive(None).unwrap() == Some(Event::Answer) {
            let (exchange, _) = connection.parts();
            return exchange.answer().unwrap().to_vec();
        }
        std::thread::yield_now();
    }
}

#[test]
fn a_lookup_runs_over_the_udp_sockets_of_the_host_and_a_cut_answer_completes_over_tcp() {
    let budget = Budget::new(NonZeroU64::new(1 << 26).unwrap());
    // The kernel gives a port that is free for TCP only: another test can hold the UDP port.
    let (listener, server) = (0..16)
        .find_map(|_| {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let server = UdpSocket::bind(listener.local_addr().unwrap()).ok()?;
            Some((listener, server))
        })
        .expect("a port that is free for TCP and UDP");
    let server_address = server.local_addr().unwrap();
    server.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut resolver = Resolver::new(Config {
        servers: &[server_address],
        limits: Limits::DEFAULT,
        budget: &budget,
        entropy: ChaCha20Rng::from_seed([9; 32]),
    })
    .unwrap();
    let now = Instant::new(ClockDomain::new(1, Suspend::Pauses), 0);
    let name = rsnetwork::dns::wire::NameBuf::from_ascii(b"example.com").unwrap();
    resolver
        .lookup(
            &name,
            Records::Addresses,
            Deadline::at(Instant::new(now.domain(), 10_000_000_000)),
            now,
        )
        .unwrap();

    let started = Wall::now();
    let mut sockets = HashMap::new();
    let mut ports = Vec::new();
    let result = loop {
        assert!(started.elapsed() < PATIENCE, "the lookup made no progress");
        match resolver.poll(now) {
            Action::Open { socket, local } => {
                ports.push(local.port());
                let opened = match UdpSocket::bind(local) {
                    Ok(bound) => {
                        sockets.insert(socket, Udp::new(bound).unwrap());
                        Opened::Bound
                    }
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => Opened::PortInUse,
                    Err(error) => panic!("{error}"),
                };
                resolver.opened(socket, opened);
            }
            Action::Send { socket, peer, bytes } => {
                let udp = sockets.get_mut(&socket).unwrap();
                let endpoint = Endpoint {
                    local: udp.local_addr(),
                    peer,
                    ecn: Ecn::NotEct,
                    segment: None,
                };
                assert_eq!(udp.send(&mut Batch::new(bytes, endpoint).unwrap()).unwrap(), 1);
                // The server answers each query from the port that sent it.
                let mut query = [0; 512];
                let (len, from) = server.recv_from(&mut query).unwrap();
                assert_eq!(from.port(), udp.local_addr().port());
                server.send_to(&answer(&query[..len], false), from).unwrap();
            }
            Action::Connect { stream, peer, query } => {
                assert_eq!(peer, server_address);
                let exchange = Exchange::new(query, &budget).unwrap();
                let response = over_tcp(&listener, peer, exchange, &budget);
                resolver.receive_stream(stream, &response, now);
            }
            Action::Close { socket } => {
                sockets.remove(&socket);
            }
            Action::Done { result, .. } => break result,
            Action::Wait { .. } => {
                for (socket, udp) in &mut sockets {
                    let mut region = WriteLoan::new(Vec::with_capacity(2048));
                    match udp.recv(&mut region) {
                        Ok(Arrival::Received(received)) => {
                            resolver.receive(*socket, received.endpoint.peer, region.filled(), now);
                        }
                        Ok(Arrival::Truncated) => panic!("an answer fits in 2,048 bytes"),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                        Err(error) => panic!("{error}"),
                    }
                }
            }
        }
    };
    let resolution = result.unwrap();
    assert_eq!(
        resolution.addresses(),
        [
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))
        ]
    );
    assert!(ports.iter().all(|port| *port >= 1024));
    assert!(sockets.is_empty(), "the lookup closed its socket");
}
