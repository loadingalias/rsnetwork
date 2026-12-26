//! The shared connection of `host::shared` (N225): its wake rules, with counting wakers and no
//! runtime. The connection is an HTTP/2 client of the core, and its transport moves its bytes in
//! memory to an HTTP/2 server of the core. The test plays the binding: it turns each call of a
//! handle as a binding does, and counts the wakes of each handle.

use core::alloc::Layout;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Waker;
use core::time::Duration;
use std::assert_matches;
use std::sync::Arc;
use std::task::Wake;

use rsnetwork::body::Part;
use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Ecn, Endpoint, Error, Kind, Received, TurnLimits};
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::host::shared::{Interest, Registration, Shared, Step, Transport, Turn, Waits, waking};
use rsnetwork::host::{Io, Wait};
use rsnetwork::message::Stream;
use rsnetwork::server::{Cleartext, Http, Limits, Linger, Response};
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Authority, Method, Status, Target};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::{at, budget, clock};

const TURN: TurnLimits = TurnLimits {
    bytes: 1 << 20,
    frames: 1 << 10,
    visits: 1 << 12,
};

const QUEUE: NonZeroUsize = NonZeroUsize::new(16).unwrap();

const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 50_000),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 443),
    ecn: Ecn::NotEct,
    segment: None,
};

/// The most turns of one call in the test. A call that needs more makes no progress.
const TURNS: usize = 64;

/// The limits of both ends, with `streams` streams at a time.
fn h2(streams: u32) -> h2::Limits {
    h2::Limits {
        settings: h2::Settings {
            max_concurrent_streams: streams,
            max_header_list_size: 4096,
            enable_connect_protocol: false,
            ..h2::Settings::INITIAL
        },
        work: 64 * 1024,
        encoder_table_bytes: 4096,
        connection_window: 1 << 20,
    }
}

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

/// A pool whose one slot holds no TLS record.
fn own_regions() -> Pool {
    Pool::new(
        &Budget::new(NonZeroU64::new(1 << 10).unwrap()),
        NonZeroU32::MIN,
        Layout::new::<u8>(),
    )
    .unwrap()
}

/// The deadline that the driver waits for, in nanoseconds, or none.
#[derive(Clone, Copy, Debug, Default)]
struct Until(Option<u64>);

impl Interest for Until {
    fn covers(self, other: Self) -> bool {
        other.0.is_none_or(|at| self.0.is_some_and(|armed| armed <= at))
    }
}

/// The transport of the test: the bytes of the client go to a server in memory, and back, at one
/// time.
struct Memory {
    client: client::Http2,
    server: Http,
    now: Instant,
    /// The streams of the requests at the server, in their order.
    requests: Vec<Stream>,
    /// The transport fails at its next turn.
    fails: bool,
}

impl Transport for Memory {
    type Connection = client::Http2;
    type Interest = Until;

    fn connection_mut(&mut self) -> &mut client::Http2 {
        &mut self.client
    }
}

impl Memory {
    /// A client and a server that take `streams` streams at a time.
    fn new(streams: u32) -> Self {
        let client = client::Limits {
            head: HEAD,
            h2: h2(streams),
            body: BODY,
            turn: TURN,
            queue: QUEUE,
        };
        let server = Limits {
            head: HEAD,
            h2: h2(streams),
            body: BODY,
            turn: TURN,
            queue: QUEUE,
            head_timeout: None,
            linger: Linger {
                time: Duration::from_secs(1),
                bytes: 1000,
            },
            cleartext: Cleartext::Http2,
        };
        Self {
            client: client::Http2::plain(client, clock(), &budget()).unwrap(),
            server: Http::plain(server, clock(), &budget()).unwrap(),
            now: at(0),
            requests: Vec::new(),
            fails: false,
        }
    }

    /// One turn of a call, as a binding makes it: the call, and then the bytes of each end go to
    /// the other one.
    fn turn<V>(
        &mut self,
        call: &mut impl FnMut(&mut client::Http2, Instant) -> Result<Option<V>, Error>,
    ) -> Result<Turn<V, Until>, Error> {
        let value = call(&mut self.client, self.now)?;
        let moved = self.carry();
        // The connection has more work now (`None`), or waits until its deadline.
        let until = match self.client.wait() {
            Wait::Now => None,
            Wait::Until { deadline, .. } => Some(Until(deadline.map(|deadline| deadline.instant().as_nanos()))),
            Wait::Linger { deadline } => Some(Until(Some(deadline.instant().as_nanos()))),
            Wait::Ended(_) => Some(Until(None)),
        };
        Ok(match (value, until) {
            (Some(value), until) => Turn::Done(Some(value), until),
            (None, Some(until)) if !moved => Turn::Wait(until),
            (None, _) => Turn::Now,
        })
    }

    /// Moves the output of each end to the other one, and gives whether a byte moved.
    fn carry(&mut self) -> bool {
        if self.fails {
            self.fails = false;
            self.client.reset();
            return true;
        }
        let sent = take(&mut self.client);
        let mut moved = !sent.is_empty();
        give(&mut self.server, sent);
        while let Some((stream, _)) = self.server.request(self.now).unwrap() {
            self.requests.push(stream);
        }
        let back = take(&mut self.server);
        moved |= !back.is_empty();
        give(&mut self.client, back);
        moved
    }

    /// The server sends a response with no body to the request at `index` of its order.
    fn answer(&mut self, index: usize) {
        let response = Response {
            status: Status::new(200).unwrap(),
            fields: &[],
            length: Some(0),
        };
        let stream = self.requests[index];
        assert!(self.server.respond(stream, &response, self.now).unwrap());
    }
}

/// Gives `bytes` to `connection` as one received region.
fn give(connection: &mut impl Io, bytes: Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let received = Received {
        region: Lease::from(bytes),
        endpoint: ENDPOINT,
        capacity: 1 << 20,
    };
    assert!(connection.receive(received).is_ok(), "the connection takes the bytes");
}

/// The transport accepts each output of `connection`: gives its bytes.
fn take(connection: &mut impl Io) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(output) = connection.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        connection.ack(output.id, output.region.initialized()).unwrap();
    }
    bytes
}

/// A waker that counts its wakes.
#[derive(Debug, Default)]
struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// One handle of the shared connection: the registration of its call, and its waker.
struct Handle {
    registration: Registration,
    count: Arc<Count>,
    waker: Waker,
}

impl Handle {
    fn new(shared: &mut Shared<Memory>, waits: Waits) -> Self {
        Self::of(shared.register(waits))
    }

    /// The handle of the owner of the I/O.
    fn owner(shared: &mut Shared<Memory>) -> Self {
        Self::of(shared.own())
    }

    fn of(registration: Registration) -> Self {
        let count = Arc::new(Count::default());
        Self {
            registration,
            waker: Waker::from(Arc::clone(&count)),
            count,
        }
    }

    /// The wakes of this handle so far.
    fn wakes(&self) -> usize {
        self.count.0.load(Ordering::Relaxed)
    }
}

/// What the turns of one call gave.
#[derive(Debug, PartialEq, Eq)]
enum Polled<V> {
    Ready(Option<V>),
    /// The call drives: it waits for its transport.
    Drives,
    /// The call waits for a wake.
    Waits,
}

/// One turn of the call of `handle`, as a binding makes it.
fn once<V>(
    shared: &mut Shared<Memory>,
    handle: &mut Handle,
    call: &mut impl FnMut(&mut client::Http2, Instant) -> Result<Option<V>, Error>,
) -> Step<V, Until> {
    waking(|wakes| {
        shared.turn(
            &mut handle.registration,
            &handle.waker,
            |memory| memory.turn(call),
            wakes,
        )
    })
}

/// Turns the call of `handle` as a binding does, until it ends, drives, or waits. The transport
/// in memory has no event of its own, so a call that drives stops there.
fn poll<V>(
    shared: &mut Shared<Memory>,
    handle: &mut Handle,
    mut call: impl FnMut(&mut client::Http2, Instant) -> Result<Option<V>, Error>,
) -> Polled<V> {
    for _ in 0..TURNS {
        match once(shared, handle, &mut call) {
            Step::Ready(value) => return Polled::Ready(value.unwrap()),
            Step::Now => {}
            Step::Drive(_) => return Polled::Drives,
            Step::Pending => return Polled::Waits,
        }
    }
    panic!("the call made no progress in {TURNS} turns");
}

/// The response head of `stream`, as a call.
fn response(stream: Stream) -> impl FnMut(&mut client::Http2, Instant) -> Result<Option<Status>, Error> {
    move |client, now| Ok(client.response(stream, now)?.map(|head| head.status()))
}

/// Sends a GET request with `deadline` from a handle of its own that waits for a place, and gives
/// its stream.
fn send(shared: &mut Shared<Memory>, deadline: Deadline) -> Stream {
    let mut handle = Handle::new(shared, Waits::Place(None));
    let sent = poll(shared, &mut handle, |client, now| client.send(&get(), deadline, now));
    let Polled::Ready(Some(stream)) = sent else {
        panic!("the client took no request: {sent:?}");
    };
    stream
}

fn get() -> Request<'static> {
    Request {
        method: Method::GET,
        target: Target::new(b"/").unwrap(),
        authority: Authority::new(b"server.test").unwrap(),
        fields: &[],
        length: Some(0),
    }
}

fn later() -> Deadline {
    Deadline::at(at(60_000))
}

/// A call that drives the connection and gives a value at once, as a request loop does.
fn drive(client: &mut client::Http2, now: Instant) -> Result<Option<()>, Error> {
    client.drive(now).map(Some)
}

/// The owner of the I/O gives a value and runs on: it keeps the drive, so another call is not
/// alone, and its value wakes nobody. Then the owner waits, and drives.
#[test]
fn an_owner_keeps_the_drive_while_it_runs() {
    let mut shared = Shared::new(Memory::new(8));
    let mut owner = Handle::owner(&mut shared);
    let mut other = Handle::new(&mut shared, Waits::Connection);
    assert_eq!(poll(&mut shared, &mut owner, drive), Polled::Ready(Some(())));
    assert!(!shared.alone(&other.registration), "the owner keeps the drive");
    assert_eq!(poll(&mut shared, &mut other, drive), Polled::Ready(Some(())));
    assert_eq!(owner.wakes(), 0, "a running owner needs no wake");
    assert_eq!(poll(&mut shared, &mut owner, |_, _| Ok(None::<()>)), Polled::Drives);
}

/// The owner runs, for example a handler in its task: a call that must wait takes the drive, so
/// no call waits for an owner that does other work. The owner then waits for a wake.
#[test]
fn a_call_that_waits_while_the_owner_runs_takes_the_drive() {
    let mut shared = Shared::new(Memory::new(8));
    let stream = send(&mut shared, later());
    let mut owner = Handle::owner(&mut shared);
    let mut handle = Handle::new(&mut shared, Waits::Stream(stream));
    assert_eq!(poll(&mut shared, &mut owner, drive), Polled::Ready(Some(())));
    assert_eq!(poll(&mut shared, &mut handle, response(stream)), Polled::Drives);
    assert_eq!(poll(&mut shared, &mut owner, |_, _| Ok(None::<()>)), Polled::Waits);
}

/// Two calls of the second stream wait, for example a read and a send in two tasks, and its response
/// arrives in a turn of the driver: both calls wake, and no call of another stream.
///
/// The wrong implementation that this test catches: a record that keeps one wait for each stream.
#[test]
fn a_turn_wakes_each_call_of_a_stream_that_changed_and_no_other() {
    let mut shared = Shared::new(Memory::new(8));
    let (first, second) = (send(&mut shared, later()), send(&mut shared, later()));
    let mut a = Handle::new(&mut shared, Waits::Stream(first));
    let [mut b, mut c] = [(); 2].map(|()| Handle::new(&mut shared, Waits::Stream(second)));
    assert_eq!(poll(&mut shared, &mut a, response(first)), Polled::Drives);
    assert_eq!(poll(&mut shared, &mut b, response(second)), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut c, stalled), Polled::Waits);
    shared.transport_mut().answer(1);
    // The transport of the driver has an event: the response.
    assert_eq!(poll(&mut shared, &mut a, response(first)), Polled::Drives);
    assert_eq!((a.wakes(), b.wakes(), c.wakes()), (0, 1, 1));
    assert_matches!(poll(&mut shared, &mut b, response(second)), Polled::Ready(Some(status)) if status.code() == 200);
}

/// The call of the driver gets its response and ends. One of the two handles that wait wakes to
/// drive, and no more.
#[test]
fn when_the_call_of_the_driver_ends_one_handle_that_waits_wakes_to_drive() {
    let mut shared = Shared::new(Memory::new(8));
    let streams = [later(); 3].map(|deadline| send(&mut shared, deadline));
    let mut handles = streams.map(|stream| Handle::new(&mut shared, Waits::Stream(stream)));
    let [a, b, c] = &mut handles;
    assert_eq!(poll(&mut shared, a, response(streams[0])), Polled::Drives);
    assert_eq!(poll(&mut shared, b, response(streams[1])), Polled::Waits);
    assert_eq!(poll(&mut shared, c, response(streams[2])), Polled::Waits);
    shared.transport_mut().answer(0);
    assert_matches!(poll(&mut shared, a, response(streams[0])), Polled::Ready(Some(_)));
    assert_eq!(b.wakes() + c.wakes(), 1, "one handle wakes to drive");
    let next = if b.wakes() == 1 {
        (b, streams[1])
    } else {
        (c, streams[2])
    };
    assert_eq!(poll(&mut shared, next.0, response(next.1)), Polled::Drives);
}

/// The future of the driver drops while it waits: the handle that waits wakes, and drives.
#[test]
fn a_handle_that_drops_while_it_drives_gives_the_drive_on() {
    let mut shared = Shared::new(Memory::new(8));
    let (first, second) = (send(&mut shared, later()), send(&mut shared, later()));
    let mut a = Handle::new(&mut shared, Waits::Stream(first));
    let mut b = Handle::new(&mut shared, Waits::Stream(second));
    assert_eq!(poll(&mut shared, &mut a, response(first)), Polled::Drives);
    assert_eq!(poll(&mut shared, &mut b, response(second)), Polled::Waits);
    waking(|wakes| shared.leave(&a.registration, wakes));
    assert_eq!(b.wakes(), 1);
    assert_eq!(poll(&mut shared, &mut b, response(second)), Polled::Drives);
}

/// The driver waits until the deadline of its request. A request with a later deadline does not
/// wake it, and a request with an earlier deadline does: the driver must wait for that one too.
#[test]
fn a_call_that_needs_an_earlier_deadline_wakes_the_driver_and_a_later_one_does_not() {
    let mut shared = Shared::new(Memory::new(8));
    let first = send(&mut shared, Deadline::at(at(10_000)));
    let mut a = Handle::new(&mut shared, Waits::Stream(first));
    assert_eq!(poll(&mut shared, &mut a, response(first)), Polled::Drives);
    send(&mut shared, Deadline::at(at(20_000)));
    assert_eq!(a.wakes(), 0, "the wait of the driver covers the later deadline");
    send(&mut shared, Deadline::at(at(1_000)));
    assert_eq!(a.wakes(), 1, "the driver wakes to wait for the earlier deadline");
}

/// With one stream at a time, two handles wait for a place in their order. The stream ends in two
/// turns of the driver: one moves the bytes of the response, and one changes the stream. Each move
/// wakes the first handle that still waits, and no other. The caller of the stream reads its end.
/// The first handle then takes the place, and the second one waits again, first in the order.
#[test]
fn handles_that_wait_for_a_place_wake_in_their_order_one_for_each_move() {
    let mut shared = Shared::new(Memory::new(1));
    let open = send(&mut shared, later());
    let mut driver = Handle::new(&mut shared, Waits::Connection);
    let mut drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut driver, drive), Polled::Drives);
    let request = |client: &mut client::Http2, now| client.send(&get(), later(), now);
    let mut places = [(); 2].map(|()| Handle::new(&mut shared, Waits::Place(None)));
    let [p, q] = &mut places;
    assert_eq!(poll(&mut shared, p, request), Polled::Waits);
    assert_eq!(poll(&mut shared, q, request), Polled::Waits);
    assert_eq!((p.wakes(), q.wakes()), (0, 0));
    shared.transport_mut().answer(0);
    assert_matches!(once(&mut shared, &mut driver, &mut drive), Step::Now);
    assert_eq!(
        (p.wakes(), q.wakes()),
        (1, 0),
        "the bytes of the response wake the first handle"
    );
    assert_matches!(once(&mut shared, &mut driver, &mut drive), Step::Drive(_));
    assert_eq!(
        (p.wakes(), q.wakes()),
        (1, 1),
        "the end of the stream wakes the next handle"
    );
    let Memory { client, now, .. } = shared.transport_mut();
    assert_matches!(client.response(open, *now), Ok(Some(_)));
    assert_matches!(client.next(open, *now), Ok(Some(Part::End(_))));
    assert_matches!(poll(&mut shared, p, request), Polled::Ready(Some(_)));
    assert_eq!(poll(&mut shared, q, request), Polled::Waits);
    assert_eq!(
        q.wakes(),
        1,
        "the place that the first handle took wakes no other handle"
    );
}

/// The transport fails while three handles wait: one for each of two streams, and one for the
/// connection. Each one wakes.
#[test]
fn the_end_of_the_connection_wakes_each_handle() {
    let mut shared = Shared::new(Memory::new(8));
    let (first, second) = (send(&mut shared, later()), send(&mut shared, later()));
    let mut a = Handle::new(&mut shared, Waits::Stream(first));
    let mut b = Handle::new(&mut shared, Waits::Stream(second));
    let mut watch = Handle::new(&mut shared, Waits::Connection);
    let drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut a, response(first)), Polled::Drives);
    assert_eq!(poll(&mut shared, &mut b, response(second)), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut watch, drive), Polled::Waits);
    shared.transport_mut().fails = true;
    let _failed = poll(&mut shared, &mut a, response(first));
    assert_eq!((b.wakes(), watch.wakes()), (1, 1));
}

/// A call that gives no value: its place does not come.
fn stalled(_: &mut client::Http2, _: Instant) -> Result<Option<()>, Error> {
    Ok(None)
}

/// A call that takes its place at once.
fn placed(_: &mut client::Http2, _: Instant) -> Result<Option<()>, Error> {
    Ok(Some(()))
}

/// Two calls of two streams wait for a place, and the first one cannot take it: its stream holds
/// it back, as a chunk does that waits for the window of the peer. One move of the connection
/// wakes the first call. It waits again, and the wake goes to the second call. When that one
/// waits again too, no call wakes: two calls that wait do not wake each other in turn.
#[test]
fn a_call_of_a_stream_that_cannot_take_its_place_wakes_the_next_one() {
    let mut shared = Shared::new(Memory::new(8));
    let (first, second) = (send(&mut shared, later()), send(&mut shared, later()));
    let mut driver = Handle::new(&mut shared, Waits::Connection);
    let drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut driver, drive), Polled::Drives);
    let mut held = Handle::new(&mut shared, Waits::Place(Some(first)));
    let mut next = Handle::new(&mut shared, Waits::Place(Some(second)));
    assert_eq!(poll(&mut shared, &mut held, stalled), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut next, stalled), Polled::Waits);
    waking(|wakes| shared.change(|_| (), wakes));
    assert_eq!((held.wakes(), next.wakes()), (1, 0), "one move wakes the first call");
    assert_eq!(poll(&mut shared, &mut held, stalled), Polled::Waits);
    assert_eq!(next.wakes(), 1, "the call that waits again gives the wake on");
    assert_eq!(poll(&mut shared, &mut next, stalled), Polled::Waits);
    assert_eq!(held.wakes(), 1, "the wake goes on in the order, never back");
}

/// Two streams end before the owner of the I/O runs. Each end can free a place, so each one wakes
/// one call that waits, and the next turn of the owner can move the bytes of both calls.
#[test]
fn each_change_before_the_owner_runs_wakes_one_call_that_waits_for_a_place() {
    let mut shared = Shared::new(Memory::new(8));
    let (first, second) = (send(&mut shared, later()), send(&mut shared, later()));
    let mut owner = Handle::owner(&mut shared);
    let drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut owner, drive), Polled::Drives);
    let mut held = Handle::new(&mut shared, Waits::Place(Some(first)));
    let mut next = Handle::new(&mut shared, Waits::Place(Some(second)));
    assert_eq!(poll(&mut shared, &mut held, stalled), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut next, stalled), Polled::Waits);
    for _ in 0..2 {
        waking(|wakes| shared.change(|_| (), wakes));
    }
    assert_eq!((held.wakes(), next.wakes()), (1, 1));
}

/// The deadline of a new request wakes the owner of the I/O, and a change comes before the owner
/// runs. The next wait of the owner wakes the handle that waits for the connection.
#[test]
fn a_change_before_the_owner_runs_reaches_the_handle_that_waits_for_the_connection() {
    let mut shared = Shared::new(Memory::new(8));
    let mut owner = Handle::owner(&mut shared);
    let mut watch = Handle::new(&mut shared, Waits::Connection);
    let drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut owner, drive), Polled::Drives);
    assert_eq!(poll(&mut shared, &mut watch, drive), Polled::Waits);
    send(&mut shared, later());
    assert_eq!((owner.wakes(), watch.wakes()), (1, 0));
    waking(|wakes| shared.change(|_| (), wakes));
    assert_eq!(poll(&mut shared, &mut owner, drive), Polled::Drives);
    assert_eq!(watch.wakes(), 1);
}

/// A cancel frees the only stream, and the first of two requests that wait wakes for it. Its future
/// drops before it runs, for example because its task ends. The place goes to the next request.
#[test]
fn a_call_that_drops_after_its_wake_gives_the_place_to_the_next_one() {
    let mut shared = Shared::new(Memory::new(1));
    let open = send(&mut shared, later());
    let mut driver = Handle::new(&mut shared, Waits::Connection);
    let drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut driver, drive), Polled::Drives);
    let request = |client: &mut client::Http2, now| client.send(&get(), later(), now);
    let [mut dropped, mut next] = [(); 2].map(|()| Handle::new(&mut shared, Waits::Place(None)));
    assert_eq!(poll(&mut shared, &mut dropped, request), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut next, request), Polled::Waits);
    waking(|wakes| shared.change(|client| client.cancel(open), wakes));
    assert_eq!((dropped.wakes(), next.wakes()), (1, 0));
    waking(|wakes| shared.leave(&dropped.registration, wakes));
    assert_eq!(next.wakes(), 1);
    assert_matches!(poll(&mut shared, &mut next, request), Polled::Ready(Some(_)));
}

/// The server resets the only stream while its caller and a new request wait. The place is free
/// when the caller learned the error, and then the new request goes out.
#[test]
fn a_call_that_learns_the_error_of_its_stream_gives_its_place_to_a_new_request() {
    let mut shared = Shared::new(Memory::new(1));
    let failed = send(&mut shared, later());
    let mut driver = Handle::new(&mut shared, Waits::Connection);
    let drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut driver, drive), Polled::Drives);
    let request = |client: &mut client::Http2, now| client.send(&get(), later(), now);
    let mut reader = Handle::new(&mut shared, Waits::Stream(failed));
    let mut next = Handle::new(&mut shared, Waits::Place(None));
    assert_eq!(poll(&mut shared, &mut reader, response(failed)), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut next, request), Polled::Waits);
    let memory = shared.transport_mut();
    memory.server.close(memory.requests[0]);
    assert_eq!(poll(&mut shared, &mut driver, drive), Polled::Drives);
    assert_eq!(poll(&mut shared, &mut next, request), Polled::Waits);
    let before = next.wakes();
    assert_matches!(once(&mut shared, &mut reader, &mut response(failed)), Step::Ready(Err(error)) if error.kind() == Kind::Uncertain);
    assert_eq!(next.wakes(), before + 1);
    assert_matches!(poll(&mut shared, &mut next, request), Polled::Ready(Some(_)));
}

#[test]
fn a_full_response_head_pool_does_not_wake_the_whole_queue() {
    let mut shared = Shared::new(Memory::new(8));
    let (first, second) = (send(&mut shared, later()), send(&mut shared, later()));
    let mut driver = Handle::new(&mut shared, Waits::Connection);
    assert_eq!(poll(&mut shared, &mut driver, stalled), Polled::Drives);
    let mut head = Handle::new(&mut shared, Waits::Head(first));
    let mut next = Handle::new(&mut shared, Waits::Head(second));
    assert_eq!(poll(&mut shared, &mut head, stalled), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut next, stalled), Polled::Waits);
    waking(|wakes| shared.change(|_| (), wakes));
    assert_eq!(poll(&mut shared, &mut head, stalled), Polled::Waits);
    assert_eq!((head.wakes(), next.wakes()), (1, 0), "no region returned");
    waking(|wakes| shared.change(|_| (), wakes));
    assert_eq!((head.wakes(), next.wakes()), (2, 0), "the first head keeps its place");
    assert_eq!(poll(&mut shared, &mut head, placed), Polled::Ready(Some(())));
    assert_eq!(next.wakes(), 1, "the next head can now make progress");
}

/// The turn that gives a request can also bring room, for example because the transport took the
/// heads before it. The first call that waits for room wakes at the next wait of the owner, so it
/// does not wait for the handler of that request. With no new room, it wakes no more.
#[test]
fn a_request_that_comes_with_room_does_not_hold_back_the_call_that_waits_for_room() {
    let mut shared = Shared::new(Memory::new(8));
    let stream = send(&mut shared, later());
    let mut owner = Handle::owner(&mut shared);
    assert_eq!(poll(&mut shared, &mut owner, stalled), Polled::Drives);
    let mut head = Handle::new(&mut shared, Waits::Head(stream));
    assert_eq!(poll(&mut shared, &mut head, stalled), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut owner, drive), Polled::Ready(Some(())));
    assert_eq!(poll(&mut shared, &mut owner, stalled), Polled::Drives);
    assert_eq!(head.wakes(), 1, "the turn of the request can bring room");
    assert_eq!(poll(&mut shared, &mut head, stalled), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut owner, stalled), Polled::Drives);
    assert_eq!(head.wakes(), 1, "no room came");
}

/// At the stream limit, a call for a new stream waits first. A call of an open stream waits for a
/// place behind it, such as a head region. One move of the connection wakes both: the stream
/// limit does not hold back a call of an open stream.
#[test]
fn a_call_for_a_new_stream_does_not_hold_back_a_call_of_an_open_stream() {
    let mut shared = Shared::new(Memory::new(1));
    let open = send(&mut shared, later());
    let mut driver = Handle::new(&mut shared, Waits::Connection);
    let drive = |client: &mut client::Http2, now| client.drive(now).map(|()| None::<()>);
    assert_eq!(poll(&mut shared, &mut driver, drive), Polled::Drives);
    let mut new = Handle::new(&mut shared, Waits::Place(None));
    let mut of_open = Handle::new(&mut shared, Waits::Place(Some(open)));
    let request = |client: &mut client::Http2, now| client.send(&get(), later(), now);
    assert_eq!(poll(&mut shared, &mut new, request), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut of_open, stalled), Polled::Waits);
    waking(|wakes| shared.change(|_| (), wakes));
    assert_eq!((new.wakes(), of_open.wakes()), (1, 1));
    assert_eq!(poll(&mut shared, &mut new, request), Polled::Waits);
    assert_eq!(poll(&mut shared, &mut of_open, placed), Polled::Ready(Some(())));
}

/// A server as the shared connection: the test gives it the bytes of its client.
struct Served(Http);

impl Transport for Served {
    type Connection = Http;
    type Interest = Until;

    fn connection_mut(&mut self) -> &mut Http {
        &mut self.0
    }
}

/// Turns the call of `handle` on a shared server as a binding does, until it gives its value
/// (`true`) or waits.
fn serve(shared: &mut Shared<Served>, handle: &mut Handle, mut call: impl FnMut(&mut Http) -> bool) -> bool {
    for _ in 0..TURNS {
        let turn = |served: &mut Served| {
            Ok(match (call(&mut served.0), served.0.wait()) {
                (true, _) => Turn::Done(Some(()), None),
                (false, Wait::Now) => Turn::Now,
                (false, _) => Turn::Wait(Until(None)),
            })
        };
        let step = waking(|wakes| shared.turn(&mut handle.registration, &handle.waker, turn, wakes));
        if !matches!(step, Step::Now) {
            return matches!(step, Step::Ready(_));
        }
    }
    panic!("the call made no progress in {TURNS} turns");
}

/// One turn brings a part of a body and a new request, and the handler of the body takes its part.
/// The next handler that drives wakes the loop of the server. Then it waits: the request that the
/// loop did not take yet costs it no turn.
#[test]
fn a_request_wakes_the_loop_of_the_server_and_keeps_no_handler_awake() {
    let Memory {
        mut client,
        server,
        now,
        ..
    } = Memory::new(8);
    let mut shared = Shared::new(Served(server));
    let request = |server: &mut Http| server.request(now).unwrap().is_some();
    let post = Request {
        method: Method::POST,
        length: None,
        ..get()
    };
    let bodies = [(); 2].map(|()| client.send(&post, later(), now).unwrap().unwrap());
    give(&mut shared.transport_mut().0, take(&mut client));
    for _ in bodies {
        let mut taker = Handle::of(shared.register(Waits::Connection));
        assert!(serve(&mut shared, &mut taker, request));
    }
    let [first, second] = bodies.map(|stream| move |server: &mut Http| server.next(stream, now).unwrap().is_some());
    let [mut reader, mut other] = bodies.map(|stream| Handle::of(shared.register(Waits::Stream(stream))));
    assert!(!serve(&mut shared, &mut reader, first));
    assert!(!serve(&mut shared, &mut other, second));
    let mut requests = Handle::of(shared.register(Waits::Connection));
    assert!(!serve(&mut shared, &mut requests, request));

    client.write(bodies[0], &Lease::from(&b"part"[..]), now).unwrap();
    client.send(&get(), later(), now).unwrap().unwrap();
    give(&mut shared.transport_mut().0, take(&mut client));
    assert!(serve(&mut shared, &mut reader, first), "the part of the first body");
    assert!(!serve(&mut shared, &mut other, second), "no part of the second body");
    assert_eq!(requests.wakes(), 1, "the loop of the server waits for the request");
    assert!(serve(&mut shared, &mut requests, request));
}
