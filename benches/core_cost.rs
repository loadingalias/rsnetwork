//! The cost of the core HTTP/2 server for each response, with no runtime and no socket (N235).
//!
//! A client and a server of the core exchange `GET /1k` over TLS or cleartext in memory, with the
//! limits of the probe endpoint (`rsnetwork-tokio/tests/h2/interop.rs`) and pools of
//! `RECORD_BYTES_MAX` slots. The program counts only the calls of the server: the receive, each
//! handler call, and the send. It gives the instructions and the cycles of the process for each
//! response, less the cost of the counter reads. The load of other processes does not change the
//! instruction count. Run `cargo bench --locked --bench core_cost` on macOS.
//!
//! With the feature `hook`, a consumer of the instrumentation hook counts each event of both
//! ends (N703), so the cells give the cost of a selected hook.

use core::alloc::Layout;
use core::error::Error;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::io::{self, Write as _};
use std::sync::Arc;

use rsnetwork::body::{Collect, Part};
use rsnetwork::buffer::{Buffer as _, Lease, Pool, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Blocked, Ecn, Endpoint, Received, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::host::{Io, Wait};
use rsnetwork::server::{Cleartext, Http, Limits, Linger, Response};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::tls::{
    CertificateDer, ChaCha20Rng, ClientConfig, ClientOptions, Entropy, Identity, Limits as TlsLimits, PrivateKeyDer,
    RECORD_BYTES_MAX, ServerConfig, ServerOptions, TimeProvider, Trust, UnixTime,
};
use rsnetwork::value::{Authority, Method, Status, Target};

type Result<T> = core::result::Result<T, Box<dyn Error>>;

#[expect(dead_code, reason = "the bench uses only the allocation count")]
#[path = "../tests/counting/mod.rs"]
mod counting;

const CA: &[u8] = include_bytes!("../tests/tls/ca.der");
const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../tests/tls/server.der"),
    include_bytes!("../tests/tls/server.key.der"),
);
/// 2027-01-01, inside the validity of each test certificate.
const VALID: u64 = 1_798_761_600;
/// The body of each response.
static KIB: [u8; 1024] = [b'k'; 1024];

/// The exchanges before the count starts, at least.
const WARMUP: u64 = 2_000;
/// The cells: the transport, the requests at a time, and the responses that the program counts.
const CELLS: [(Transport, usize, u64); 4] = [
    (Transport::Tls, 1, 20_000),
    (Transport::Cleartext, 1, 20_000),
    (Transport::Tls, 100, 50_000),
    (Transport::Cleartext, 100, 50_000),
];

const HEAD: h1::Limits = h1::Limits {
    head_bytes: 16 * 1024,
    fields: 128,
    name_bytes: 256,
    value_bytes: 8 * 1024,
};
const BODY: BodyLimits = BodyLimits {
    body_bytes: 64 << 20,
    drain_bytes: 64 * 1024,
    extension_bytes: 256,
    trailer_bytes: 4 * 1024,
    trailer_fields: 16,
};
const H2: h2::Limits = h2::Limits {
    settings: h2::Settings {
        max_concurrent_streams: 128,
        max_header_list_size: 16 * 1024,
        enable_connect_protocol: false,
        ..h2::Settings::INITIAL
    },
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 1 << 20,
};
const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};
const QUEUE: NonZeroUsize = NonZeroUsize::new(64).unwrap();
const TLS: TlsLimits = TlsLimits {
    input_bytes: 32 * 1024,
    key_records_max: u64::MAX,
    turn: TURN,
};
const SERVER_LIMITS: Limits = Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
    head_timeout: Some(Duration::from_secs(30)),
    linger: Linger {
        time: Duration::from_secs(5),
        bytes: 64 * 1024,
    },
    cleartext: Cleartext::Http2,
};
const CLIENT_LIMITS: client::Limits = client::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
};
const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 50_000),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 443),
    ecn: Ecn::NotEct,
    segment: None,
};

#[derive(Clone, Copy, Debug)]
enum Transport {
    Tls,
    Cleartext,
}

/// Instructions and cycles of this process so far.
#[derive(Clone, Copy, Default)]
struct Counters {
    instructions: u64,
    cycles: u64,
}

cfg_select! {
    target_os = "macos" => {
        #[expect(unsafe_code, reason = "the usage counters of the process come only from libproc")]
        mod usage {
            use super::Counters;

            /// `struct rusage_info_v4` of `<sys/resource.h>`.
            #[repr(C)]
            #[derive(Default)]
            struct Info {
                uuid: [u8; 16],
                /// `ri_user_time` to `ri_lifetime_max_phys_footprint`.
                before: [u64; 29],
                instructions: u64,
                cycles: u64,
                /// `ri_billed_energy` to `ri_runnable_time`.
                after: [u64; 4],
            }

            const RUSAGE_INFO_V4: i32 = 4;

            unsafe extern "C" {
                fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut Info) -> i32;
            }

            pub(crate) fn counters() -> Option<Counters> {
                let pid = i32::try_from(std::process::id()).ok()?;
                let mut info = Info::default();
                // SAFETY: `info` has the layout of the V4 record, which the call fills.
                let status = unsafe { proc_pid_rusage(pid, RUSAGE_INFO_V4, &raw mut info) };
                (status == 0).then_some(Counters {
                    instructions: info.instructions,
                    cycles: info.cycles,
                })
            }
        }
    }
    _ => {
        mod usage {
            /// This target gives no instruction count to the process.
            pub(crate) fn counters() -> Option<super::Counters> {
                None
            }
        }
    }
}

#[derive(Debug)]
struct At;

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(VALID)))
    }
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 30).expect("not zero"))
}

fn clock() -> ClockDomain {
    ClockDomain::new(1, Suspend::Pauses)
}

/// Slots that each hold a whole TLS record, as the rsasync endpoint has.
fn pool() -> Result<Pool> {
    let slot = Layout::array::<u8>(RECORD_BYTES_MAX)?;
    Ok(Pool::new(&budget(), NonZeroU32::new(16).expect("not zero"), slot)?)
}

/// Receives `bytes` as `host::tcp` reads: into the region that the connection lends, or into a
/// slot of `pool`.
fn receive(connection: &mut impl Io, pool: &mut Pool, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let (region, lent) = match connection.region(pool)? {
            Some(region) => (region, true),
            None => (pool.acquire()?, false),
        };
        let mut loan = WriteLoan::new(region);
        let room = loan.capacity();
        let count = loan.fill_with(|spare| {
            let (now, _) = spare.split_at_mut(bytes.len().min(spare.len()));
            now.write_copy_of_slice(&bytes[..now.len()])
        });
        if count == 0 {
            return Err("the connection has no room for input".into());
        }
        bytes = &bytes[count..];
        let region = loan.into_inner();
        let capacity = u64::try_from(room - count)?;
        if lent {
            connection
                .received(region, ENDPOINT, capacity)
                .map_err(|_| "the connection refused its region")?;
        } else {
            let (lease, _) = region.freeze_prefix(count).map_err(|_| "the received bytes")?;
            let received = Received {
                region: lease,
                endpoint: ENDPOINT,
                capacity,
            };
            connection
                .receive(received)
                .map_err(|_| "the connection refused the input")?;
        }
    }
    Ok(())
}

/// Moves each output of `connection` to `wire`, as a socket that takes each byte. Gives the
/// number of outputs.
fn send(connection: &mut impl Io, pool: &mut Pool, wire: &mut Vec<u8>) -> Result<u64> {
    let mut outputs = 0;
    while let Some(output) = connection.output(pool) {
        wire.extend_from_slice(output.region.bytes());
        connection.ack(output.id, output.region.initialized())?;
        outputs += 1;
    }
    Ok(outputs)
}

fn ends(transport: Transport) -> Result<(client::Http2, Http)> {
    Ok(match transport {
        Transport::Tls => {
            let root = ChaCha20Rng::from_seed([7; ChaCha20Rng::SEED_SIZE]);
            let client = ClientConfig::new(ClientOptions {
                clock: Arc::new(At),
                entropy: Entropy::Seeded(root.child(b"corecost", 0)),
                ..ClientOptions::new(Trust::Roots(&[CertificateDer::from(CA.to_vec())]), &[b"h2"], &budget())
            })?;
            let server = ServerConfig::new(ServerOptions {
                clock: Arc::new(At),
                entropy: Entropy::Seeded(root.child(b"corecost", 1)),
                ..ServerOptions::new(
                    Identity {
                        chain: vec![CertificateDer::from(SERVER.0.to_vec())],
                        key: PrivateKeyDer::try_from(SERVER.1.to_vec())?,
                    },
                    &[b"h2", b"http/1.1"],
                    &budget(),
                )
            })?;
            (
                client::Http2::tls(&client, "server.test", (CLIENT_LIMITS, TLS), clock(), &budget())?,
                Http::tls(&server, (SERVER_LIMITS, TLS), clock(), &budget())?,
            )
        }
        Transport::Cleartext => (
            client::Http2::plain(CLIENT_LIMITS, clock(), &budget())?,
            Http::plain(SERVER_LIMITS, clock(), &budget())?,
        ),
    })
}

/// The instructions and the cycles of this process so far.
fn counters() -> Result<Counters> {
    Ok(usage::counters().ok_or("this target gives no instruction count to the process: run the bench on macOS")?)
}

/// What the server calls of the counted exchanges cost.
#[derive(Default)]
struct Cost {
    counters: Counters,
    allocations: u64,
    outputs: u64,
    wire_bytes: u64,
}

/// Counts the server calls of `responses` exchanges, `batch` requests at a time.
fn cell(transport: Transport, batch: usize, responses: u64) -> Result<Cost> {
    let (mut client, mut server) = ends(transport)?;
    let (mut client_pool, mut server_pool) = (pool()?, pool()?);
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/1k")?,
        authority: Authority::new(b"server.test:8443")?,
        fields: &[],
        length: Some(0),
    };
    let ok = Response {
        status: Status::OK,
        fields: &[],
        length: Some(1024),
    };
    let body = Lease::from(&KIB[..]);
    let deadline = Deadline::at(Instant::new(clock(), 1 << 62));
    let mut wire = Vec::with_capacity(1 << 20);
    let (mut streams, mut served) = (Vec::with_capacity(batch), Vec::with_capacity(batch));
    let mut region = WriteLoan::new(Vec::with_capacity(4096));
    let mut nanos = 1_000_000_u64;

    // The handshake and the SETTINGS of each end.
    for _ in 0..8 {
        let now = Instant::new(clock(), nanos);
        client.drive(now)?;
        wire.clear();
        send(&mut client, &mut client_pool, &mut wire)?;
        receive(&mut server, &mut server_pool, &wire)?;
        assert!(server.request(now)?.is_none(), "no request before the first batch");
        wire.clear();
        send(&mut server, &mut server_pool, &mut wire)?;
        receive(&mut client, &mut client_pool, &wire)?;
    }

    // The cost of the two counter reads of one count, which each round takes away.
    let mut reads = Counters::default();
    for _ in 0..1000 {
        let (start, end) = (counters()?, counters()?);
        reads.instructions += end.instructions - start.instructions;
        reads.cycles += end.cycles - start.cycles;
    }
    reads.instructions /= 1000;
    reads.cycles /= 1000;

    let batch_u64 = u64::try_from(batch)?;
    let warmup_rounds = WARMUP.max(batch_u64 * 20).div_ceil(batch_u64);
    let mut cost = Cost::default();
    for round in 0..warmup_rounds + responses.div_ceil(batch_u64) {
        nanos += 10_000;
        let now = Instant::new(clock(), nanos);

        // The client sends `batch` requests, and the server reads them in one receive.
        streams.clear();
        wire.clear();
        let mut tries = 0;
        while streams.len() < batch {
            if let Some(stream) = client.send(&request, deadline, now)? {
                streams.push(stream);
                continue;
            }
            tries += 1;
            assert!(tries <= batch, "the client takes no request");
            client.drive(now)?;
            send(&mut client, &mut client_pool, &mut wire)?;
        }
        client.drive(now)?;
        send(&mut client, &mut client_pool, &mut wire)?;

        // The server: one receive, each handler, and the send.
        let start = counters()?;
        let (outputs, allocations) = counting::allocations(|| -> Result<u64> {
            receive(&mut server, &mut server_pool, &wire)?;
            wire.clear();
            served.clear();
            while let Some((stream, _)) = server.request(now)? {
                served.push(stream);
            }
            let mut outputs = 0;
            for &stream in &served {
                while let Some(Part::Data(_)) = server.next(stream, now)? {}
                if !server.respond(stream, &ok, now)? {
                    // The transport holds the heads before: send, as a binding does, and again.
                    outputs += send(&mut server, &mut server_pool, &mut wire)?;
                    assert!(server.respond(stream, &ok, now)?, "the head goes after the send");
                }
                server.write(stream, &body, now)?;
                server.finish(stream, now)?;
                server.close(stream);
            }
            // The turns of a binding: a body that waits for room goes in the next one.
            loop {
                assert!(server.request(now)?.is_none(), "the batch has no more request");
                outputs += send(&mut server, &mut server_pool, &mut wire)?;
                if matches!(
                    server.wait(),
                    Wait::Until {
                        blocked: Blocked::Input,
                        ..
                    }
                ) {
                    return Ok(outputs);
                }
            }
        });
        let (outputs, end) = (outputs?, counters()?);
        assert_eq!(served.len(), batch, "the server got each request of the batch");
        if round >= warmup_rounds {
            cost.counters.instructions += end.instructions - start.instructions - reads.instructions;
            cost.counters.cycles += end.cycles - start.cycles - reads.cycles;
            cost.allocations += allocations;
            cost.outputs += outputs;
            cost.wire_bytes += u64::try_from(wire.len())?;
        }

        // The client reads each response.
        receive(&mut client, &mut client_pool, &wire)?;
        for &stream in &streams {
            let head = client.response(stream, now)?.ok_or("no response head")?;
            assert_eq!(head.status(), ok.status, "the status of the response");
            let mut kept = region.into_inner();
            kept.clear();
            region = WriteLoan::new(kept);
            let collect = client.collect(stream, now, &mut region)?;
            assert!(matches!(collect, Collect::Complete(_)), "the body is complete");
            assert_eq!(region.filled(), &KIB[..], "the body of the response");
            client.cancel(stream);
        }
    }
    Ok(cost)
}

/// The consumer of the hook: it counts the events, with no allocation and no lock.
#[cfg(feature = "hook")]
struct Events(core::sync::atomic::AtomicU64);

#[cfg(feature = "hook")]
impl rsnetwork::hook::Hook for Events {
    fn event(&self, _event: rsnetwork::hook::Event) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(feature = "hook")]
static EVENTS: Events = Events(core::sync::atomic::AtomicU64::new(0));

fn main() -> Result<()> {
    counters()?;
    #[cfg(feature = "hook")]
    rsnetwork::hook::install(&EVENTS)?;
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "cell | instructions | cycles | allocations | outputs | wire bytes (each for one response)"
    )?;
    for (transport, batch, responses) in CELLS {
        let cost = cell(transport, batch, responses)?;
        let each = |total: u64| total as f64 / responses as f64;
        writeln!(
            out,
            "{transport:?}, {batch} at a time | {:.0} | {:.0} | {:.2} | {:.2} | {:.0}",
            each(cost.counters.instructions),
            each(cost.counters.cycles),
            each(cost.allocations),
            each(cost.outputs),
            each(cost.wire_bytes),
        )?;
    }
    #[cfg(feature = "hook")]
    {
        let responses: u64 = CELLS.iter().map(|&(_, _, responses)| responses).sum();
        let events = EVENTS.0.load(core::sync::atomic::Ordering::Relaxed);
        writeln!(
            out,
            "hook events of both ends | {:.2} for each response",
            events as f64 / responses as f64
        )?;
    }
    Ok(())
}
