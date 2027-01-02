//! The clock and the time of a test, its budget and its limits, its messages, and the transport
//! between two ends in memory.

use core::alloc::Layout;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;

use rsnetwork::body::Trailers;
use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Ecn, Endpoint, Inbound, Outbound, Received, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::host::{Io, Wait};
use rsnetwork::server::{self, Cleartext, Linger, Response};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::value::{Authority, Method, Status, Target};

pub(crate) const HEAD: h1::Limits = h1::Limits {
    head_bytes: 1024,
    fields: 16,
    name_bytes: 64,
    value_bytes: 256,
};

/// A body of at most 1 MiB. A connection drains at most 64 bytes of a body that nobody reads.
pub(crate) const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 20,
    drain_bytes: 64,
    extension_bytes: 64,
    trailer_bytes: 256,
    trailer_fields: 4,
};

pub(crate) const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};

/// Eight streams at a time, and a header list of at most 4 KiB.
pub(crate) const H2: h2::Limits = h2::Limits {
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

pub(crate) const QUEUE: NonZeroUsize = NonZeroUsize::new(16).unwrap();

pub(crate) const CLIENT_LIMITS: client::Limits = client::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
};

/// A server of HTTP/1.1 over cleartext. Its linger takes at most 1 second and 1000 bytes.
pub(crate) const SERVER_LIMITS: server::Limits = server::Limits {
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

pub(crate) const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 50_000),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 443),
    ecn: Ecn::NotEct,
    segment: None,
};

pub(crate) const fn clock() -> ClockDomain {
    ClockDomain::new(1, Suspend::Pauses)
}

/// The time `ms` milliseconds after the start of a test.
pub(crate) const fn at(ms: u64) -> Instant {
    Instant::new(clock(), ms * 1_000_000)
}

/// A deadline that no test reaches.
pub(crate) fn later() -> Deadline {
    Deadline::at(at(60_000))
}

pub(crate) fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 24).unwrap())
}

/// A pool whose one slot holds no TLS record, so a TLS connection uses input regions and output
/// of its own.
pub(crate) fn own_regions() -> Pool {
    Pool::new(
        &Budget::new(NonZeroU64::new(1 << 10).unwrap()),
        NonZeroU32::MIN,
        Layout::new::<u8>(),
    )
    .unwrap()
}

pub(crate) fn queues(budget: &Budget) -> (Inbound, Outbound) {
    (
        Inbound::new(QUEUE, budget).unwrap(),
        Outbound::new(QUEUE, budget).unwrap(),
    )
}

pub(crate) fn get(target: &'static [u8]) -> Request<'static> {
    Request {
        method: Method::GET,
        target: Target::new(target).unwrap(),
        authority: Authority::new(b"server.test").unwrap(),
        fields: &[],
        length: Some(0),
    }
}

pub(crate) fn ok(length: Option<u64>) -> Response<'static> {
    Response {
        status: Status::OK,
        fields: &[],
        length,
    }
}

/// A received region that holds a copy of `bytes`.
pub(crate) fn received(bytes: &[u8]) -> Received {
    Received {
        region: Lease::from(bytes.to_vec()),
        endpoint: ENDPOINT,
        capacity: 1 << 20,
    }
}

/// Gives `bytes` to `connection` as one read-only received region.
pub(crate) fn give(connection: &mut impl Io, bytes: impl AsRef<[u8]>) {
    let bytes = bytes.as_ref();
    if !bytes.is_empty() {
        let taken = connection.receive(received(bytes));
        assert!(taken.is_ok(), "the connection takes the bytes");
    }
}

/// The transport accepts each output of `connection`: gives its bytes.
pub(crate) fn take(connection: &mut impl Io) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(output) = connection.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        connection.ack(output.id, output.region.initialized()).unwrap();
    }
    bytes
}

/// From `now`, the transport of `server` takes no byte and gives none. The host submits each output, and calls the
/// server when it says. Gives the time at which the connection ended.
pub(crate) fn end_of(server: &mut server::Http, mut now: Instant) -> Instant {
    for _ in 0..16 {
        while server.output(&mut own_regions()).is_some() {}
        match server.wait() {
            Wait::Now => {}
            Wait::Until {
                deadline: Some(deadline),
                ..
            }
            | Wait::Linger { deadline } => now = deadline.instant(),
            wait => panic!("the host waits with no deadline: {wait:?}"),
        }
        assert!(server.request(now).unwrap().is_none());
        if server.release().is_some() {
            return now;
        }
    }
    panic!("the connection goes on: {:?}", server.wait());
}

/// Gives each output of `from` to `to` as one received region, and gives the count of the bytes.
pub(crate) fn carry(from: &mut impl Io, to: &mut impl Io) -> usize {
    let mut moved = 0;
    while let Some(output) = from.output(&mut own_regions()) {
        give(to, output.region.bytes());
        moved += output.region.initialized();
        from.ack(output.id, output.region.initialized()).unwrap();
    }
    moved
}

/// The lines of `trailers`, or no byte for a body with no trailers.
pub(crate) fn trailer_lines(trailers: Option<Trailers>) -> Vec<u8> {
    trailers.map_or_default(|trailers| {
        trailers
            .fields()
            .flat_map(|field| [field.name(), b": ", field.value(), b"\r\n"].concat())
            .collect()
    })
}
