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
use core::num::{NonZeroU32, NonZeroUsize};
use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::rc::Rc;
use std::sync::Arc;

use rsnetwork::body::{Part, Read};
use rsnetwork::buffer::{Backing, Buffer as _, Lease, Pool, WriteLoan};
use rsnetwork::capacity::Credit;
use rsnetwork::drive::{Inbound, Kind, Outbound, TurnLimits};
use rsnetwork::h1::{BodyLimits, Client, Limits as HeadLimits};
use rsnetwork::host::{Connection, Io as _, Next, Socket, Tcp};
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, ChaCha20Rng, ClientConfig, ClientOptions, Entropy, Identity, Limits, PrivateKeyDer,
    RECORD_BYTES_MAX, Resumption, ServerConfig, ServerOptions, Stream, StreamLimits, Tls, Trust,
};

mod counting;

use counting::allocations;

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::At;
use fixtures::budget;

const CA: &[u8] = include_bytes!("tls/ca.der");
const SERVER: (&[u8], &[u8]) = (include_bytes!("tls/server.der"), include_bytes!("tls/server.key.der"));

/// The label of the child stream of each configuration.
const LABEL: &[u8; 8] = b"tlspool\0";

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

const HEAD: HeadLimits = HeadLimits {
    head_bytes: 1024,
    fields: 16,
    name_bytes: 64,
    value_bytes: 256,
};

const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 20,
    drain_bytes: 1024,
    extension_bytes: 64,
    trailer_bytes: 256,
    trailer_fields: 4,
};

/// The query and the answer of one exchange, as in a database protocol.
static QUERY: [u8; 64] = [b'q'; 64];
static ANSWER: [u8; 160] = [b'a'; 160];

/// The bytes that each direction of the in-memory transport holds at most.
const WIRE: usize = 1 << 20;

fn now() -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), 0)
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

    fn write(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let mut outbox = self.outbox.borrow_mut();
        let len = parts.iter().map(|part| part.len()).sum();
        assert!(outbox.len() + len <= WIRE, "the transport has its capacity");
        parts.iter().for_each(|part| outbox.extend(&part[..]));
        Ok(len)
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

/// A pool whose one slot holds no TLS record, so a TLS connection uses input regions and output
/// of its own.
fn small_slots() -> Pool {
    Pool::new(&budget(), NonZeroU32::MIN, Layout::new::<u8>()).unwrap()
}

/// The configuration of each end.
fn configs() -> (ClientConfig, ServerConfig) {
    // A seeded generator, so each run replays, and the test needs no generator of the operating
    // system: it runs also in a build with `tls` and no `os-entropy`.
    let root = ChaCha20Rng::from_seed([7; ChaCha20Rng::SEED_SIZE]);
    let roots = [CertificateDer::from(CA.to_vec())];
    let server = ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(SERVER.0.to_vec())],
            key: PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"postgresql"],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::Seeded(root.child(LABEL, 0)),
        diagnostics: Default::default(),
    })
    .unwrap();
    let client = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&roots),
        identity: None,
        protocols: &[b"postgresql"],
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At(VALID)),
        entropy: Entropy::Seeded(root.child(LABEL, 1)),
        diagnostics: Default::default(),
    })
    .unwrap();
    (client, server)
}

/// A client and a server stream after their handshake, on one loop with `pool`.
fn connected(pool: &mut Pool) -> (End, End) {
    let (client, server) = configs();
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
fn a_steady_exchange_sends_and_receives_in_slots_of_the_pool_with_no_allocation() {
    let mut pool = pool(4);
    let (mut client, mut server) = connected(&mut pool);
    let (query, answer) = (Lease::from(&QUERY[..]), Lease::from(&ANSWER[..]));
    let mut buffer = Vec::with_capacity(4096);
    let ((), count) = allocations(|| {
        for _ in 0..200 {
            client.stream.write(&query, now()).unwrap();
            client.pump(&mut pool);
            server.pump(&mut pool);
            assert_eq!(server.receive(&mut buffer), QUERY.len());
            assert_eq!(buffer, QUERY);
            server.stream.write(&answer, now()).unwrap();
            server.pump(&mut pool);
            client.pump(&mut pool);
            assert_eq!(client.receive(&mut buffer), ANSWER.len());
            assert_eq!(buffer, ANSWER);
        }
    });
    assert_eq!(count, 0, "a steady exchange allocated");
}

#[test]
fn writes_before_one_output_seal_into_one_slot_as_one_output() {
    let mut pool = pool(4);
    let (mut client, _server) = connected(&mut pool);
    for _ in 0..3 {
        client.stream.write(&Lease::from(&QUERY[..]), now()).unwrap();
    }
    // A TLS 1.3 record adds a 5-byte header, its content type, and a 16-byte tag.
    let output = client.stream.output(&mut pool).unwrap();
    assert_eq!(output.region.initialized(), 3 * (5 + QUERY.len() + 1 + 16));
    assert!(
        client.stream.output(&mut pool).is_none(),
        "one output holds the three records"
    );
}

/// A write that seals into the own output, whose lease the allocator refuses, ends the connection
/// with `Kind::Overload`. Its records are gone, so no output follows them.
#[test]
fn an_own_output_whose_lease_the_allocator_refuses_ends_the_connection_with_overload() {
    let mut pool = pool(4);
    let (mut client, _server) = connected(&mut pool);
    // With no free slot, the write seals into the own output.
    let held: Vec<Backing> = core::iter::from_fn(|| pool.acquire().ok()).collect();
    client.stream.write(&Lease::from(&QUERY[..]), now()).unwrap();
    // The one allocation of the lease of the own output: its bytes and its credit.
    let lease = Lease::owner_layout::<(Vec<u8>, Credit)>();
    counting::REFUSE.set(Some(lease));
    let output = client.stream.output(&mut pool);
    counting::REFUSE.set(None);
    assert!(output.is_none());
    assert!(client.stream.output(&mut pool).is_none());
    let error = client.stream.drive(now()).unwrap_err();
    assert_eq!(error.kind(), Kind::Overload);
    drop(held);
}

#[test]
fn a_record_after_own_output_that_waits_goes_after_it() {
    let mut pool = pool(2);
    let (client_config, server_config) = configs();
    let (budget, clock, queue) = (budget(), now().domain(), LIMITS.queue);
    // A client of the low-level calls: a plaintext queue of 16 regions, and a ciphertext queue of
    // 2, so its own output can wait behind a full queue while the record layer still seals.
    let plaintext = (
        Inbound::new(queue, &budget).unwrap(),
        Outbound::new(queue, &budget).unwrap(),
    );
    let engine = Client::new(HEAD, BODY, LIMITS.tls.turn, &plaintext.1, &budget).unwrap();
    let tls = Tls::client(&client_config, "server.test", engine, plaintext, LIMITS.tls, &budget).unwrap();
    let two = NonZeroUsize::new(2).unwrap();
    let ciphertext = (
        Inbound::new(two, &budget).unwrap(),
        Outbound::new(two, &budget).unwrap(),
    );
    let mut client = Connection::new(tls, ciphertext.0, ciphertext.1, Some(clock)).unwrap();
    let (near, far) = Pipe::pair();
    let wire = Rc::clone(&near.outbox);
    let mut near = Tcp::new(near).unwrap();
    let mut server = End {
        stream: Stream::accept(&server_config, LIMITS, clock, &budget).unwrap(),
        tcp: Tcp::new(far).unwrap(),
    };
    let mut turn = |client: &mut Connection<Tls<Client>>, server: &mut End, pool: &mut Pool| {
        client.drive(Some(now())).unwrap();
        near.pump(client, pool).unwrap();
        server.pump(pool);
    };
    for _ in 0..64 {
        turn(&mut client, &mut server, &mut pool);
    }
    assert!(server.stream.negotiated().is_some(), "the handshake did not complete");
    let write = |client: &mut Connection<Tls<Client>>, bytes: &'static [u8]| {
        let pushed = client.parts().0.parts().1.push(Lease::from(bytes));
        assert!(pushed.is_ok(), "the plaintext queue has a place");
    };
    // With no free slot, each write seals into the own output. An ordered driver admits each
    // output, and the kernel accepts none of them yet, so the ciphertext queue fills.
    let held: Vec<Backing> = core::iter::from_fn(|| pool.acquire().ok()).collect();
    let (mut queries, mut admitted) = (0, 0);
    loop {
        write(&mut client, &QUERY);
        queries += 1;
        let Some(output) = client.output(&mut pool) else { break };
        wire.borrow_mut().extend(output.region.bytes());
        admitted = client.admit(output.id).unwrap();
    }
    // The last query waits in the own output, behind the full queue. A free slot is there for the
    // answer, which must go after the query.
    drop(held);
    write(&mut client, &ANSWER);
    assert!(client.output(&mut pool).is_none(), "the queue is full");
    // The kernel accepts each admitted byte, and the driver takes the next outputs at once, with
    // no drive between, as a write loop does.
    client.accept_through(admitted).unwrap();
    while let Some(output) = client.output(&mut pool) {
        wire.borrow_mut().extend(output.region.bytes());
        client.ack(output.id, output.region.initialized()).unwrap();
    }
    let (mut received, mut buffer) = (Vec::new(), Vec::with_capacity(4096));
    for _ in 0..64 {
        turn(&mut client, &mut server, &mut pool);
        while server.receive(&mut buffer) > 0 {
            received.extend_from_slice(&buffer);
        }
    }
    let mut expected = QUERY.repeat(queries);
    expected.extend_from_slice(&ANSWER);
    assert_eq!(queries, 3, "the queue took two queries, and the third waits");
    assert_eq!(received, expected, "the records came out of their order");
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
            slot: true,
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
    // The client seals into its own output, as a peer with no pool does, so each record stays
    // whole: a slot of the pool would end the second record at its own end.
    client.pump(&mut small_slots());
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
