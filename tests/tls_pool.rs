//! A TLS connection over `host::Tcp` takes its input regions from the receive pool of the loop.
//! The test is a loop with two TLS streams on one in-memory socket pair and one pool. The rules: a
//! steady exchange allocates no input region; a connection keeps a slot only while received bytes
//! wait in it, so an idle connection holds none; a pool with no free slot holds back the read and
//! loses no byte; and a connection that holds a slot never waits for a second one.

#![cfg(feature = "tcp")]

use core::alloc::Layout;
use core::cell::RefCell;
use core::mem::MaybeUninit;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use rsnetwork::body::{Part, Read};
use rsnetwork::buffer::{Backing, Buffer as _, Lease, Pool, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::TurnLimits;
use rsnetwork::host::{Next, Socket, Tcp};
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, ClientConfig, ClientOptions, Entropy, Identity, Limits, PrivateKeyDer, RECORD_BYTES_MAX,
    Resumption, ServerConfig, ServerOptions, Stream, StreamLimits, TimeProvider, UnixTime,
};

mod counting;

use counting::allocations;

const CA: &[u8] = include_bytes!("tls/ca.der");
const SERVER: (&[u8], &[u8]) = (include_bytes!("tls/server.der"), include_bytes!("tls/server.key.der"));

/// 2027-01-01, inside the validity of each test certificate.
const VALID: u64 = 1_798_761_600;

const LIMITS: StreamLimits = StreamLimits {
    tls: Limits {
        input_bytes: 32 * 1024,
        key_records_max: u64::MAX,
        turn: TurnLimits {
            bytes: 1 << 20,
            frames: 1 << 10,
            visits: 1 << 12,
        },
    },
    queue: NonZeroUsize::new(16).unwrap(),
    handshake_timeout: None,
};

/// The query and the answer of one exchange, as in a database protocol.
static QUERY: [u8; 64] = [b'q'; 64];
static ANSWER: [u8; 160] = [b'a'; 160];

/// The bytes that each direction of the in-memory transport holds at most.
const WIRE: usize = 1 << 20;

/// A wall clock that stays at one time.
#[derive(Debug)]
struct At(u64);

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

fn now() -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), 0)
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 24).unwrap())
}

/// One end of an in-memory stream transport, as a nonblocking socket. Each direction has its
/// capacity before the test starts, so a write allocates nothing.
#[derive(Debug)]
struct Pipe {
    inbox: Rc<RefCell<VecDeque<u8>>>,
    outbox: Rc<RefCell<VecDeque<u8>>>,
}

impl Pipe {
    fn pair() -> (Self, Self) {
        let (a, b) = (
            Rc::new(RefCell::new(VecDeque::with_capacity(WIRE))),
            Rc::new(RefCell::new(VecDeque::with_capacity(WIRE))),
        );
        (
            Self {
                inbox: Rc::clone(&a),
                outbox: Rc::clone(&b),
            },
            Self { inbox: b, outbox: a },
        )
    }
}

impl Socket for Pipe {
    fn open(&mut self) -> io::Result<(SocketAddr, SocketAddr)> {
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5432);
        Ok((address, address))
    }

    fn read<'a>(&mut self, spare: &'a mut [MaybeUninit<u8>]) -> io::Result<&'a mut [u8]> {
        let mut inbox = self.inbox.borrow_mut();
        let front = inbox.as_slices().0;
        if front.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let count = front.len().min(spare.len());
        let read = spare[..count].write_copy_of_slice(&front[..count]);
        inbox.drain(..count);
        Ok(read)
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut outbox = self.outbox.borrow_mut();
        assert!(outbox.len() + bytes.len() <= WIRE, "the transport has its capacity");
        outbox.extend(bytes);
        Ok(bytes.len())
    }

    fn shutdown_write(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn reset_at_close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A TLS stream and its socket.
struct End {
    stream: Stream,
    tcp: Tcp<Pipe>,
}

impl End {
    fn pump(&mut self, pool: &mut Pool) -> Next {
        self.stream.drive(now()).unwrap();
        self.tcp.pump(&mut self.stream, pool).unwrap()
    }

    /// Reads the received bytes into `buffer`, which keeps its capacity, and gives how many came.
    fn receive(&mut self, buffer: &mut Vec<u8>) -> usize {
        buffer.clear();
        let mut loan = WriteLoan::new(core::mem::take(buffer));
        let read = match self.stream.read_into(now(), &mut loan).unwrap() {
            Read::Bytes(count) => count,
            Read::Wait => 0,
            read => panic!("the stream gave {read:?}"),
        };
        *buffer = loan.into_inner();
        read
    }
}

/// A receive pool of `slots` regions that each hold a whole TLS record.
fn pool(slots: u32) -> Pool {
    Pool::new(
        &budget(),
        NonZeroU32::new(slots).unwrap(),
        Layout::array::<u8>(RECORD_BYTES_MAX).unwrap(),
    )
    .unwrap()
}

/// A client and a server stream after their handshake, on one loop with `pool`.
fn connected(pool: &mut Pool) -> (End, End) {
    let roots = [CertificateDer::from(CA.to_vec())];
    let server = ServerConfig::new(ServerOptions {
        identity: Identity {
            chain: vec![CertificateDer::from(SERVER.0.to_vec())],
            key: PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"postgresql"],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
    })
    .unwrap();
    let client = ClientConfig::new(ClientOptions {
        roots: &roots,
        identity: None,
        protocols: &[b"postgresql"],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::System,
    })
    .unwrap();
    let clock = now().domain();
    let (near, far) = Pipe::pair();
    let mut client = End {
        stream: Stream::connect(&client, "server.test", LIMITS, clock, &budget()).unwrap(),
        tcp: Tcp::new(near).unwrap(),
    };
    let mut server = End {
        stream: Stream::accept(&server, LIMITS, clock, &budget()).unwrap(),
        tcp: Tcp::new(far).unwrap(),
    };
    for _ in 0..64 {
        client.pump(pool);
        server.pump(pool);
        if client.stream.negotiated().is_some() && server.stream.negotiated().is_some() {
            return (client, server);
        }
    }
    panic!("the handshake did not complete in 64 turns");
}

/// Each slot of `pool` is free: the pool gives `slots` slots.
fn each_slot_free(pool: &mut Pool, slots: usize) -> bool {
    let free: Vec<Backing> = core::iter::from_fn(|| pool.acquire().ok()).take(slots + 1).collect();
    free.len() == slots
}

#[test]
fn a_steady_exchange_receives_into_slots_of_the_pool_with_no_allocation() {
    let mut pool = pool(4);
    let (mut client, mut server) = connected(&mut pool);
    let (query, answer) = (Lease::from(&QUERY[..]), Lease::from(&ANSWER[..]));
    let mut buffer = Vec::with_capacity(4096);
    let mut received = 0;
    for _ in 0..200 {
        client.stream.write(&query, now()).unwrap();
        client.pump(&mut pool);
        let (read, count) = allocations(|| {
            server.pump(&mut pool);
            server.receive(&mut buffer)
        });
        assert_eq!((read, &buffer[..]), (QUERY.len(), &QUERY[..]));
        received += count;
        server.stream.write(&answer, now()).unwrap();
        server.pump(&mut pool);
        let (read, count) = allocations(|| {
            client.pump(&mut pool);
            client.receive(&mut buffer)
        });
        assert_eq!((read, &buffer[..]), (ANSWER.len(), &ANSWER[..]));
        received += count;
    }
    assert_eq!(received, 0, "the receive of a steady exchange allocated");
}

#[test]
fn an_idle_connection_holds_no_slot_of_the_pool() {
    let mut pool = pool(4);
    let (mut client, mut server) = connected(&mut pool);
    let mut buffer = Vec::with_capacity(4096);
    client.stream.write(&Lease::from(&QUERY[..]), now()).unwrap();
    client.pump(&mut pool);
    server.pump(&mut pool);
    assert_eq!(server.receive(&mut buffer), QUERY.len());
    // Each end reads again and finds no byte: the slot that it lent comes back empty.
    assert!(matches!(server.pump(&mut pool), Next::Wait { read: true, .. }));
    assert!(matches!(client.pump(&mut pool), Next::Wait { read: true, .. }));
    assert!(each_slot_free(&mut pool, 4), "an idle connection holds a slot");
}

#[test]
fn a_full_pool_holds_back_the_read_and_loses_no_byte() {
    let mut pool = pool(2);
    let (mut client, mut server) = connected(&mut pool);
    let mut buffer = Vec::with_capacity(4096);
    let held: Vec<Backing> = core::iter::from_fn(|| pool.acquire().ok()).collect();
    assert_eq!(held.len(), 2);
    client.stream.write(&Lease::from(&QUERY[..]), now()).unwrap();
    client.pump(&mut pool);
    // No event of the socket can help: the server waits for a slot.
    assert!(matches!(
        server.pump(&mut pool),
        Next::Wait {
            read: false,
            write: false,
            ..
        }
    ));
    assert_eq!(server.receive(&mut buffer), 0);
    drop(held);
    server.pump(&mut pool);
    assert_eq!((server.receive(&mut buffer), &buffer[..]), (QUERY.len(), &QUERY[..]));
}

/// Two records of 10,000 bytes, where the first read ends inside the second: the slot of the first
/// read holds the view of the first record, which the reader keeps.
fn a_partial_record_completes_while_the_reader_keeps_the_first(slots: u32) -> u64 {
    let mut pool = pool(slots);
    let (mut client, mut server) = connected(&mut pool);
    let record = Lease::from(vec![b'r'; 10_000]);
    client.stream.write(&record, now()).unwrap();
    client.stream.write(&record, now()).unwrap();
    client.pump(&mut pool);
    server.pump(&mut pool);
    let Some(Part::Data(first)) = server.stream.next(now()).unwrap() else {
        panic!("the first record did not open");
    };
    assert_eq!(first.initialized(), 10_000);
    let mut buffer = Vec::with_capacity(16 * 1024);
    let (read, count) = allocations(|| {
        server.pump(&mut pool);
        server.receive(&mut buffer)
    });
    assert_eq!(read, 10_000, "the second record did not complete");
    drop(first);
    count
}

#[test]
fn a_connection_that_holds_its_only_slot_still_completes_a_partial_record() {
    // With no second slot, the rest of the record moves into a region of the connection.
    a_partial_record_completes_while_the_reader_keeps_the_first(1);
}

#[test]
fn a_partial_record_moves_into_a_free_slot_with_no_allocation() {
    assert_eq!(a_partial_record_completes_while_the_reader_keeps_the_first(2), 0);
}
