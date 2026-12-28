//! The lookups of the stub resolver on a runtime binding: one implementation for each runtime.
//!
//! A binding implements [`Socket`] for its UDP socket, which also implements [`quic::Socket`]: the
//! bind of a query socket, the TCP connect, and the TCP connection of the binding. Then
//! [`Resolver::lookup`] does each action of one lookup of [`dns::Resolver`] in the task of its
//! caller: it binds and closes the query sockets of the lookup, sends each query, receives each
//! answer, runs each TCP exchange of a cut answer, and waits for the timers of the lookup. No task
//! runs between the lookups. The resolver and its cache are shared under the lock of the binding.
//!
//! A lookup that drops before its end cancels it: its query sockets and its TCP connections close
//! in the drop.

use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, ready};
use std::io;

use rstypes::buffer::{Backing, Buffer as _, BufferMut as _};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::Deadline;

use super::quic::{self, Outgoing};
use super::{TURNS_PER_POLL, Transport, release, until};
use crate::dns::wire::NameBuf;
use crate::dns::{
    self, Action, Config, Event, Exchange, Family, LookupId, Opened, Records, Resolution, SocketId, StreamId,
};
use crate::drive::{Ecn, Endpoint as Addresses, Error, Inbound, Kind, Outbound};
use crate::host::udp::Arrival;
use crate::host::{self, Pools, SlotWait};

/// The receives of one query socket in one turn of a lookup.
const RECEIVES_PER_TURN: usize = 8;

/// The questions of a lookup: A, AAAA, and HTTPS. Each has at most one query that waits to go,
/// and one TCP exchange.
const QUESTIONS: usize = 3;

/// The received regions and the output that the TCP connection of a cut answer queues.
const QUEUE: NonZeroUsize = NonZeroUsize::new(8).expect("not zero");

const NO_ROOM: Error = Error::new(Kind::Overload, "the budget refused the TCP exchange of a DNS lookup");
const CONNECT: Error = Error::new(Kind::Unsupported, "the TCP connection to the DNS server failed");

/// The TCP connection of a binding that carries the exchange of a cut answer.
type Tcp<S> = <S as quic::Socket>::Tcp<host::Connection<Exchange>>;

/// The UDP socket of a binding for the queries of a resolver, with the TCP connect of the binding
/// for a cut answer.
pub trait Socket: quic::Socket {
    /// A UDP socket of the binding bound to `local`. Refuses with the error of the system:
    /// [`io::ErrorKind::AddrInUse`] when another socket holds the port, or
    /// [`io::ErrorKind::PermissionDenied`] when the system reserves it, as Windows does for some.
    fn bind(local: SocketAddr) -> impl Future<Output = io::Result<Self>>;

    /// A TCP stream of the binding connected to `peer`.
    fn connect(peer: SocketAddr) -> impl Future<Output = io::Result<<Tcp<Self> as Transport>::Stream>>;
}

/// The stub resolver on a binding: [`dns::Resolver`] with its cache, which the tasks of the
/// binding share. Clones share it.
pub struct Resolver<S: Socket> {
    shared: S::Shared<dns::Resolver>,
    pools: Pools,
    budget: Budget,
}

impl<S: Socket> Clone for Resolver<S> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            pools: self.pools.clone(),
            budget: self.budget.clone(),
        }
    }
}

impl<S: Socket> core::fmt::Debug for Resolver<S> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("Resolver").finish_non_exhaustive()
    }
}

/// What a lookup waits for outside of its turns.
#[expect(
    clippy::large_enum_variant,
    reason = "a turn gives one need by value, before a bind or at the end of its lookup, so a box would add an allocation for each lookup and save nothing"
)]
enum Need {
    /// The bind of a query socket.
    Open(SocketId, SocketAddr),
    /// Nothing: the lookup ended.
    Done(Result<Resolution, Error>),
}

/// What the next action of a lookup asks of its turn.
#[cfg_attr(
    target_pointer_width = "32",
    expect(
        clippy::large_enum_variant,
        reason = "as for `Need`: the turn takes the value at once"
    )
)]
enum Next {
    Open(SocketId, SocketAddr),
    Connect(StreamId, SocketAddr, Result<Exchange, Error>),
    Done(Result<Resolution, Error>),
    Wait(Option<Deadline>),
    /// The action is done: take the next one.
    Again,
}

/// The query socket of one address family of a lookup.
struct Query<S> {
    id: SocketId,
    socket: S,
    /// The region of the next receive, from the pools of the resolver.
    region: Option<Backing>,
    /// Whether the socket holds the region for a receive that waits.
    receiving: bool,
    slot: SlotWait,
    /// The queries that wait to go, for example while a new socket waits for its first readiness.
    out: [Option<Outgoing>; QUESTIONS],
}

/// The sockets and the TCP exchanges of one lookup, which close when it drops.
struct Work<S, F> {
    id: LookupId,
    /// The query socket of each family: IPv4, then IPv6.
    udp: [Option<Query<S>>; 2],
    /// The TCP exchanges of the cut answers.
    tcp: [Option<(Pin<Box<F>>, Permit)>; QUESTIONS],
    /// The socket of a bind that did not end.
    opening: Option<SocketId>,
}

impl<S: Socket> Resolver<S> {
    /// A resolver with `config`, as [`dns::Resolver::new`] makes it. Its query sockets receive
    /// into the regions of `pools`, and its TCP connections take their regions there too.
    ///
    /// Refuses as `dns::Resolver::new` does.
    pub fn new(config: Config<'_>, pools: Pools) -> Result<Self, Error> {
        let budget = config.budget.clone();
        Ok(Self {
            shared: S::share(dns::Resolver::new(config)?),
            pools,
            budget,
        })
    }

    /// Looks up `name` for `records`, and ends by `deadline`, as [`dns::Resolver::lookup`] says.
    /// The cache answers each question that it holds, and the others go to the servers.
    ///
    /// Gives the resolution, or the error of the lookup, as [`Action::Done`] gives it. Refuses with
    /// [`Kind::Overload`] when each lookup slot is in use. A lookup that drops before its end
    /// cancels: its query sockets and its TCP connections close.
    pub async fn lookup(&self, name: &NameBuf, records: Records, deadline: Deadline) -> Result<Resolution, Error> {
        let id = S::with(&self.shared, |resolver| {
            resolver.lookup(name, records, deadline, S::now())
        })?;
        let work = Work {
            id,
            udp: [None, None],
            tcp: [None, None, None],
            opening: None,
        };
        let mut work = DropGuard::new(work, |work| self.cancel(&work));
        let mut timer = pin!(S::Timer::default());
        loop {
            match poll_fn(|cx| self.turn(cx, &mut work, timer.as_mut(), exchange::<S>)).await {
                Need::Open(socket, local) => {
                    work.opening = Some(socket);
                    let opened = match S::bind(local).await {
                        Ok(bound) => {
                            work.udp[index(socket.family)] = Some(Query {
                                id: socket,
                                socket: bound,
                                region: None,
                                receiving: false,
                                slot: SlotWait::default(),
                                out: [None, None, None],
                            });
                            Opened::Bound
                        }
                        Err(error) => match error.kind() {
                            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied => Opened::PortInUse,
                            _ => Opened::Failed,
                        },
                    };
                    work.opening = None;
                    S::with(&self.shared, |resolver| resolver.opened(socket, opened));
                }
                Need::Done(result) => return result,
            }
        }
    }

    /// Moves the lookup of `work` until it needs a bind, ends, or waits. `start` makes the future
    /// of each TCP exchange.
    fn turn<F: Future<Output = ()>>(
        &self,
        cx: &mut Context<'_>,
        work: &mut Work<S, F>,
        mut timer: Pin<&mut S::Timer>,
        start: impl Fn(Self, StreamId, SocketAddr, Exchange) -> F,
    ) -> Poll<Need> {
        for _ in 0..TURNS_PER_POLL {
            let now = S::now();
            for query in work.udp.iter_mut().flatten() {
                if let Err(error) = self.receive(cx, query) {
                    return Poll::Ready(Need::Done(Err(error)));
                }
                for place in &mut query.out {
                    if let Some(out) = place
                        && query.socket.poll_send(cx, out).is_ready()
                    {
                        // A send that failed is a lost datagram: the timer of its query sends again.
                        *place = None;
                    }
                }
            }
            for place in &mut work.tcp {
                if let Some((exchange, _)) = place
                    && exchange.as_mut().poll(cx).is_ready()
                {
                    *place = None;
                }
            }
            let next = S::with(&self.shared, |resolver| match resolver.poll_lookup(work.id, now) {
                Action::Open { socket, local } => Next::Open(socket, local),
                Action::Send { socket, peer, bytes } => {
                    if let Some(query) = &mut work.udp[index(socket.family)] {
                        let addresses = Addresses {
                            local: query.socket.local_addr(),
                            peer,
                            ecn: Ecn::NotEct,
                            segment: None,
                        };
                        // With three queries that wait already, this one is lost, and its timer
                        // sends it again.
                        let place = query.out.iter_mut().find(|place| place.is_none());
                        if let Some(place) = place {
                            *place = Outgoing::new(bytes.to_vec(), addresses).ok();
                        }
                    }
                    Next::Again
                }
                Action::Close { socket } => {
                    work.udp[index(socket.family)] = None;
                    Next::Again
                }
                Action::Connect { stream, peer, query } => {
                    Next::Connect(stream, peer, Exchange::new(query, &self.budget))
                }
                Action::Done { result, .. } => Next::Done(result),
                Action::Wait { deadline } => Next::Wait(deadline),
            });
            match next {
                Next::Open(socket, local) => return Poll::Ready(Need::Open(socket, local)),
                Next::Done(result) => return Poll::Ready(Need::Done(result)),
                Next::Connect(stream, peer, exchange) => {
                    let started = exchange.and_then(|exchange| {
                        let place = work.tcp.iter_mut().find(|place| place.is_none()).ok_or(NO_ROOM)?;
                        let future = start(self.clone(), stream, peer, exchange);
                        let bytes = u64::try_from(size_of_val(&future)).map_err(|_| NO_ROOM)?;
                        let charge = self.budget.reserve(bytes).map_err(|_| NO_ROOM)?;
                        *place = Some((Box::into_pin(Box::try_new(future).map_err(|_| NO_ROOM)?), charge));
                        Ok(())
                    });
                    if started.is_err() {
                        S::with(&self.shared, |resolver| resolver.stream_failed(stream, now));
                    }
                }
                Next::Wait(deadline) => {
                    let came = match deadline {
                        Some(deadline) => S::expired(cx, deadline, timer.as_mut()),
                        None => Ok(false),
                    };
                    match came {
                        Ok(true) => {}
                        Ok(false) => return Poll::Pending,
                        Err(error) => return Poll::Ready(Need::Done(Err(error))),
                    }
                }
                Next::Again => {}
            }
            ready!(S::proceed(cx));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Gives the resolver the datagrams that `query` received, until its socket waits. Refuses
    /// when the pools cannot give a region.
    fn receive(&self, cx: &mut Context<'_>, query: &mut Query<S>) -> Result<(), Error> {
        for _ in 0..RECEIVES_PER_TURN {
            if query.region.is_none() && !query.receiving {
                match self.pools.pump(&mut query.slot, |pool| pool.acquire())? {
                    Ok(region) => query.region = Some(region),
                    Err(_) => {
                        if !self.pools.poll_slot(cx, &mut query.slot)? {
                            return Ok(());
                        }
                        continue;
                    }
                }
            }
            let Poll::Ready(received) = query.socket.poll_recv(cx, &mut query.region) else {
                // A socket that took the region holds it until its receive ends.
                query.receiving = query.region.is_none();
                return Ok(());
            };
            query.receiving = false;
            let Some(region) = &mut query.region else {
                continue;
            };
            match received {
                Ok(Arrival::Received(received)) => {
                    let bytes = region.bytes().get(..received.len).unwrap_or_default();
                    let size = received.endpoint.segment.map_or(bytes.len(), NonZeroUsize::get).max(1);
                    let now = S::now();
                    S::with(&self.shared, |resolver| {
                        // A coalesced receive holds several datagrams of one size.
                        for datagram in bytes.chunks(size) {
                            resolver.receive(query.id, received.endpoint.peer, datagram, now);
                        }
                    });
                }
                // A truncated datagram is not an answer, and an ICMP message of a server refuses
                // one receive on some systems: the timer of the query sends again.
                Ok(Arrival::Truncated) | Err(_) => {}
            }
            region.truncate(0);
        }
        cx.waker().wake_by_ref();
        Ok(())
    }

    /// Ends the lookup of `work` that dropped before its end: the resolver closes its sockets and
    /// frees its slot. The sockets and the TCP connections close when `work` drops.
    fn cancel<F>(&self, work: &Work<S, F>) {
        S::with(&self.shared, |resolver| {
            if let Some(socket) = work.opening {
                resolver.opened(socket, Opened::Failed);
            }
            resolver.cancel(work.id);
            // A cancelled lookup closes each of its sockets, and then ends.
            for _ in 0..=work.udp.len() {
                if !matches!(resolver.poll_lookup(work.id, S::now()), Action::Close { .. }) {
                    break;
                }
            }
        });
    }
}

/// Runs the TCP exchange `stream` of a cut answer with `peer`, and gives its answer, or its
/// failure, to the resolver. Then the connection releases and closes, so the server reads its end.
async fn exchange<S: Socket>(resolver: Resolver<S>, stream: StreamId, peer: SocketAddr, exchange: Exchange) {
    let answered = async {
        let tcp = S::connect(peer).await.map_err(|_| CONNECT)?;
        let inbound = Inbound::new(QUEUE, &resolver.budget)?;
        let outbound = Outbound::new(QUEUE, &resolver.budget)?;
        let connection = host::Connection::new(exchange, inbound, outbound, None)?;
        let mut transport = Tcp::<S>::new(connection, tcp, resolver.pools.clone()).map_err(|_| CONNECT)?;
        until(&mut transport, |connection, _| {
            Ok(connection.drive(None)?.map(|Event::Answer| ()))
        })
        .await?
        .ok_or(CONNECT)?;
        Ok::<_, Error>(transport)
    }
    .await;
    let Ok(mut transport) = answered else {
        S::with(&resolver.shared, |dns| dns.stream_failed(stream, S::now()));
        return;
    };
    S::with(&resolver.shared, |dns| {
        match transport.connection_mut().parts().0.answer() {
            Some(answer) => dns.receive_stream(stream, answer, S::now()),
            None => dns.stream_failed(stream, S::now()),
        }
    });
    // The lookup has its answer: the end of this connection changes nothing for it.
    if release(&mut transport).await.is_ok() {
        let _unsent = transport.close().await;
    }
}

const fn index(family: Family) -> usize {
    match family {
        Family::V4 => 0,
        Family::V6 => 1,
    }
}
