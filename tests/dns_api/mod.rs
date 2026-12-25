//! The cases of the stub resolver on a binding (N521), through the public calls of the binding
//! only: lookups against a DNS server on loopback, which std threads run. The root of a test binary
//! implements [`Binding`] for its binding, and runs each case on each runtime of the binding.

use core::alloc::Layout;
use core::future::{join, poll_fn};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use rsnetwork::bind::dns::{Resolver, Socket};
use rsnetwork::bind::quic::Socket as _;
use rsnetwork::capacity::Budget;
use rsnetwork::dns::wire::{Message, NameBuf, Param, Type};
use rsnetwork::dns::{ChaCha20Rng, Config, Limits, Records, Resolution};
use rsnetwork::host::Pools;
use rsnetwork::time::Deadline;

/// What a case needs of a binding: its UDP socket, its pools, its time, and a wait.
pub(crate) trait Binding {
    type Socket: Socket;

    async fn sleep(duration: Duration);
    /// The output of `future`, which must come before the patience of the support.
    async fn within<F: Future>(future: F) -> F::Output;
}

/// The wait of the server for a datagram or a connection before it looks at its stop.
const TICK: Duration = Duration::from_millis(20);

/// The longest wait of a case for the server, or for the close of a socket.
const PATIENCE: Duration = Duration::from_secs(5);

/// The addresses and the HTTPS record of the server.
const EXAMPLE_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const EXAMPLE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
const PLAIN_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);
const CUT_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 8);
const CUT_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 8);
/// The data of the HTTPS record of `example.test`: priority 1, the owner as its target, and the
/// ALPN names `h3` and `h2` (RFC 9460, section 7.1).
const BINDING: &[u8] = &[0, 1, 0, 0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2'];

/// The free TCP ports that [`sockets`] tries for its UDP socket.
const PORT_TRIES: usize = 16;

/// A TCP listener and a UDP socket at one port of `127.0.0.1`. The kernel gives a TCP port that
/// is free for TCP only: another process can hold the UDP port of the same number, so another
/// TCP port comes after `AddrInUse`.
fn sockets() -> (TcpListener, UdpSocket) {
    for _ in 0..PORT_TRIES {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        match UdpSocket::bind(listener.local_addr().unwrap()) {
            Ok(udp) => return (listener, udp),
            Err(error) if error.kind() == ErrorKind::AddrInUse => {}
            Err(error) => panic!("{error}"),
        }
    }
    panic!("no TCP port of {PORT_TRIES} had a free UDP port of the same number");
}

/// A DNS server on `127.0.0.1`, over UDP and TCP at one port:
///
/// - `example.test`: an A, an AAAA, and an HTTPS record.
/// - `plain.test`: an A record, and no other record.
/// - `cut.test`: an A record, and an AAAA record that only TCP carries: over UDP its answer is cut.
/// - `silent.test`: no answer.
pub(crate) struct Server {
    pub(crate) address: SocketAddr,
    seen: Arc<Mutex<Seen>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

/// What the server saw: the source port of each query over UDP, and the TCP exchanges.
#[derive(Clone, Debug, Default)]
pub(crate) struct Seen {
    pub(crate) ports: Vec<u16>,
    pub(crate) exchanges: usize,
}

impl Server {
    pub(crate) fn start() -> Self {
        let (listener, udp) = sockets();
        let address = listener.local_addr().unwrap();
        udp.set_read_timeout(Some(TICK)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (seen, stop) = (Arc::new(Mutex::new(Seen::default())), Arc::new(AtomicBool::new(false)));
        let datagrams = {
            let (seen, stop) = (Arc::clone(&seen), Arc::clone(&stop));
            thread::spawn(move || {
                let mut query = [0; 512];
                while !stop.load(Ordering::Relaxed) {
                    let Ok((len, from)) = udp.recv_from(&mut query) else {
                        continue;
                    };
                    lock(&seen).ports.push(from.port());
                    if let Some(answer) = answer(&query[..len], false) {
                        udp.send_to(&answer, from).unwrap();
                    }
                }
            })
        };
        let streams = {
            let (seen, stop) = (Arc::clone(&seen), Arc::clone(&stop));
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(TICK);
                            continue;
                        }
                        Err(error) => panic!("{error}"),
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(PATIENCE)).unwrap();
                    let mut length = [0; 2];
                    stream.read_exact(&mut length).unwrap();
                    let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                    stream.read_exact(&mut query).unwrap();
                    let answer = answer(&query, true).unwrap();
                    stream
                        .write_all(&u16::try_from(answer.len()).unwrap().to_be_bytes())
                        .unwrap();
                    stream.write_all(&answer).unwrap();
                    lock(&seen).exchanges += 1;
                }
            })
        };
        Self {
            address,
            seen,
            stop,
            threads: vec![datagrams, streams],
        }
    }

    pub(crate) fn seen(&self) -> Seen {
        lock(&self.seen).clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
    }
}

fn lock<X>(mutex: &Mutex<X>) -> std::sync::MutexGuard<'_, X> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The answer of the server to `query`, or `None` for a name that it does not answer.
fn answer(query: &[u8], over_tcp: bool) -> Option<Vec<u8>> {
    let message = Message::parse(query).unwrap();
    let question = message.questions().next().unwrap();
    let name = question.name.to_buf();
    let records: &[(u16, &[u8])] = match (name.as_wire(), question.kind) {
        (b"\x07example\x04test\0", Type::A) => &[(1, &EXAMPLE_V4.octets())],
        (b"\x07example\x04test\0", Type::AAAA) => &[(28, &EXAMPLE_V6.octets())],
        (b"\x07example\x04test\0", Type::HTTPS) => &[(65, BINDING)],
        (b"\x05plain\x04test\0", Type::A) => &[(1, &PLAIN_V4.octets())],
        (b"\x03cut\x04test\0", Type::A) => &[(1, &CUT_V4.octets())],
        (b"\x03cut\x04test\0", Type::AAAA) if over_tcp => &[(28, &CUT_V6.octets())],
        (b"\x06silent\x04test\0", _) => return None,
        _ => &[],
    };
    let cut = name.as_wire() == b"\x03cut\x04test\0" && question.kind == Type::AAAA && !over_tcp;
    let flags = 0x8180_u16 | if cut { 0x0200 } else { 0 };
    let mut bytes = query[..2].to_vec();
    bytes.extend_from_slice(&flags.to_be_bytes());
    for count in [1, u16::try_from(records.len()).unwrap(), 0, 0] {
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    bytes.extend_from_slice(name.as_wire());
    bytes.extend_from_slice(&question.kind.0.to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    for (kind, data) in records {
        // A pointer to the name of the question, a class of IN, and a TTL of 60 seconds.
        bytes.extend_from_slice(&[0xc0, 0x0c]);
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&60_u32.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(data);
    }
    Some(bytes)
}

/// A resolver of `B` with the server and `limits`, whose generator the system seeds, so the query
/// ports of two tests differ. Loopback loses no datagram, so no lookup needs a second attempt: its
/// wait is longer than the deadline of each lookup, so a query that the binding loses fails its
/// lookup.
pub(crate) fn resolver<B: Binding>(server: &Server, limits: Limits) -> Resolver<B::Socket> {
    let budget = Budget::new(NonZeroU64::new(1 << 26).unwrap());
    let pools = Pools::new(
        &budget,
        NonZeroU32::new(8).unwrap(),
        Layout::array::<u8>(64 * 1024).unwrap(),
    );
    let config = Config {
        servers: &[server.address],
        limits: Limits {
            retransmit: Duration::from_secs(60),
            ..limits
        },
        budget: &budget,
        entropy: ChaCha20Rng::try_generate().unwrap(),
    };
    Resolver::new(config, pools).unwrap()
}

/// A lookup of `name` for `records`, which ends in 5 seconds.
pub(crate) async fn lookup<B: Binding>(resolver: &Resolver<B::Socket>, name: &str, records: Records) -> Resolution {
    let deadline = Deadline::at(B::Socket::now().checked_add(Duration::from_secs(5)).unwrap());
    let name = NameBuf::from_ascii(name.as_bytes()).unwrap();
    resolver.lookup(&name, records, deadline).await.unwrap()
}

/// The ALPN names of each HTTPS record of `resolution`.
fn protocols(resolution: &Resolution) -> Vec<(u16, Vec<Vec<u8>>)> {
    resolution
        .services()
        .map(|service| {
            let alpn = service.params().find_map(|param| match param {
                Param::Alpn(alpn) => Some(alpn.map(<[u8]>::to_vec).collect()),
                _ => None,
            });
            (service.priority, alpn.unwrap_or_default())
        })
        .collect()
}

/// Two lookups at once share one resolver: each gives the addresses of its name, and the first
/// its HTTPS record. A second lookup of a name comes from the cache, with no query.
pub(crate) async fn lookups_at_once_give_their_records_and_a_second_lookup_comes_from_the_cache<B: Binding>() {
    let server = Server::start();
    let resolver = resolver::<B>(&server, Limits::DEFAULT);
    let (example, plain) = B::within(async {
        join!(
            lookup::<B>(&resolver, "example.test", Records::AddressesAndHttps { port: 443 }),
            lookup::<B>(&resolver, "plain.test", Records::Addresses),
        )
        .await
    })
    .await;
    assert_eq!(example.addresses(), [IpAddr::V6(EXAMPLE_V6), IpAddr::V4(EXAMPLE_V4)]);
    assert_eq!(protocols(&example), [(1, vec![b"h3".to_vec(), b"h2".to_vec()])]);
    assert_eq!(plain.addresses(), [IpAddr::V4(PLAIN_V4)]);
    assert_eq!(server.seen().ports.len(), 5, "three questions and two questions");

    let again = B::within(lookup::<B>(
        &resolver,
        "example.test",
        Records::AddressesAndHttps { port: 443 },
    ))
    .await;
    assert_eq!(again.addresses(), example.addresses());
    assert_eq!(protocols(&again), protocols(&example));
    assert_eq!(server.seen().ports.len(), 5, "the cache answered each question");
}

/// A cut answer over UDP asks again over TCP, and the lookup gives the address that only TCP
/// carries.
pub(crate) async fn a_cut_answer_completes_over_tcp<B: Binding>() {
    let server = Server::start();
    let resolver = resolver::<B>(&server, Limits::DEFAULT);
    let cut = B::within(lookup::<B>(&resolver, "cut.test", Records::Addresses)).await;
    assert_eq!(cut.addresses(), [IpAddr::V6(CUT_V6), IpAddr::V4(CUT_V4)]);
    assert_eq!(server.seen().exchanges, 1);
}

/// A lookup that drops before its answer closes its query socket, so its port is free, and frees
/// its slot, so the next lookup of a resolver with one slot starts.
pub(crate) async fn a_dropped_lookup_closes_its_socket_and_frees_its_slot<B: Binding>() {
    let server = Server::start();
    let one = Limits {
        lookups: NonZeroUsize::MIN,
        ..Limits::DEFAULT
    };
    let resolver = resolver::<B>(&server, one);
    let mut silent = Box::pin(lookup::<B>(&resolver, "silent.test", Records::Addresses));
    let asked = async {
        while server.seen().ports.is_empty() {
            B::sleep(TICK).await;
        }
    };
    let mut asked = core::pin::pin!(asked);
    B::within(poll_fn(|cx| {
        assert!(silent.as_mut().poll(cx).is_pending(), "the silent lookup ended");
        asked.as_mut().poll(cx)
    }))
    .await;
    drop(silent);

    let port = server.seen().ports[0];
    let free = async {
        while let Err(error) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
            assert_eq!(error.kind(), ErrorKind::AddrInUse);
            B::sleep(TICK).await;
        }
    };
    B::within(free).await;
    let example = B::within(lookup::<B>(&resolver, "example.test", Records::Addresses)).await;
    assert_eq!(example.addresses(), [IpAddr::V6(EXAMPLE_V6), IpAddr::V4(EXAMPLE_V4)]);
}

/// The tests of the cases, each with `$run`, which runs a case on each runtime of the binding.
macro_rules! cases {
    ($binding:ty, $run:path) => {
        #[test]
        fn lookups_at_once_give_their_records_and_a_second_lookup_comes_from_the_cache() {
            $run(dns_api::lookups_at_once_give_their_records_and_a_second_lookup_comes_from_the_cache::<$binding>);
        }
        #[test]
        fn a_cut_answer_completes_over_tcp() {
            $run(dns_api::a_cut_answer_completes_over_tcp::<$binding>);
        }
        #[test]
        fn a_dropped_lookup_closes_its_socket_and_frees_its_slot() {
            $run(dns_api::a_dropped_lookup_closes_its_socket_and_frees_its_slot::<$binding>);
        }
    };
}
pub(crate) use cases;
