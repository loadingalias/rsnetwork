//! One connection of the core on one Tokio TCP socket.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::sync::{self, Arc, Mutex};

use rsnetwork::bind::{self, Hold, Share, Transport};
use rsnetwork::drive::{Error, Kind, Outstanding};
use rsnetwork::host::shared::{self, Turn};
use rsnetwork::host::{Io, Next, Pools, SlotWait, Tcp};
use rsnetwork::time::{Deadline, Instant};
use tokio::net::TcpStream;
use tokio::task::coop;
use tokio::time::Sleep;

use crate::Clock;
use crate::stream::Stream;

/// The refusal of a wait that no event can end.
const CAPACITY: Error = Error::new(
    Kind::Overload,
    "the connection waits for capacity: drop the views of its received bytes, and call again",
);

/// One connection of the core on one Tokio TCP socket, with the [`Clock`]: the step of each call
/// of the binding.
///
/// [`until`](Self::until) calls the connection, moves its bytes with the rules of
/// [`host::Tcp`](rsnetwork::host::Tcp), and waits until the socket or a deadline can help. Thus
/// it drives each vocabulary of the core, also a [`Connection`](rsnetwork::host::Connection) of
/// your own engine. [`client::Http1`](crate::client::Http1),
/// [`client::Http2`](crate::client::Http2), [`server::Http`](crate::server::Http), and
/// [`tls::Stream`](crate::tls::Stream) are calls over it.
///
/// A socket that drops before the release of its connection, or with output that did not go,
/// resets the connection, as [`close`](Self::close) does.
#[derive(Debug)]
pub struct Socket<C: Io> {
    connection: C,
    /// The socket, until the close.
    tcp: Option<Tcp<Stream>>,
    /// The receive regions of the connection, and the regions that TLS seals its records into.
    pools: Pools,
}

/// What a connection waits for: the socket can read (`read`) or write (`write`), a slot returns
/// to the pool of the thread (`slot`), the host trust service decides (`verdict`), the budget gives
/// capacity (`capacity`), or `deadline`.
#[derive(Clone, Copy, Debug)]
pub struct Interest {
    read: bool,
    write: bool,
    slot: bool,
    verdict: bool,
    capacity: bool,
    deadline: Option<Deadline>,
}

impl shared::Interest for Interest {
    fn covers(self, other: Self) -> bool {
        let at = |deadline: Deadline| deadline.instant().as_nanos();
        (self.read || !other.read)
            && (self.write || !other.write)
            && (self.slot || !other.slot)
            && (self.verdict || !other.verdict)
            && (self.capacity || !other.capacity)
            && other
                .deadline
                .is_none_or(|other| self.deadline.is_some_and(|deadline| at(deadline) <= at(other)))
    }
}

/// What `next` waits for, or `None` when it does not wait.
fn interest(next: Next) -> Option<Interest> {
    match next {
        Next::Wait {
            read,
            write,
            slot,
            verdict,
            capacity,
            deadline,
        } => Some(Interest {
            read,
            write,
            slot,
            verdict,
            capacity,
            deadline,
        }),
        Next::Now | Next::Released => None,
    }
}

impl<C: Io> Socket<C> {
    /// Binds `connection`, a connection of the core on the domain of the [`Clock`], to `stream`, a
    /// connected Tokio TCP socket, with `TCP_NODELAY`.
    ///
    /// `pools` give the receive regions of the connection, and the regions that TLS seals its
    /// records into, from the pool of the thread of each call. Refuses with the error of the socket
    /// when it cannot set the option or read the two addresses.
    pub fn new(connection: C, stream: TcpStream, pools: Pools) -> io::Result<Self> {
        Ok(Self {
            connection,
            tcp: Some(Tcp::new(Stream(stream))?),
            pools,
        })
    }

    /// The connection, for its calls that do not wait, for example its state.
    pub fn connection(&self) -> &C {
        &self.connection
    }

    /// The connection, for its calls that do not wait, for example a cancel.
    pub fn connection_mut(&mut self) -> &mut C {
        &mut self.connection
    }

    /// Calls `call` with the time now until it gives a value, and gives that value. After each
    /// call that gives `None`, it moves the bytes of the connection and waits as they say: until
    /// the socket can read or write what the connection waits for, until a slot returns to the
    /// pool of the thread, until the budget gives the capacity of a join, or until its next
    /// deadline.
    /// Gives `None` when the connection released, and a call after the release gave `None` too.
    ///
    /// After the call that gives the value, it writes the output of that call, with no wait.
    /// Each turn that does not wait takes from the cooperative budget of the task. After 32 turns
    /// in one poll, the call lets the other tasks of its thread run. Refuses with the error of
    /// `call` or of the socket, and with [`Kind::Overload`] when the connection waits only for
    /// capacity, which no event of the socket gives back: drop the views of its received bytes,
    /// and call again.
    ///
    /// Drop the future to stop waiting: the connection keeps its state, and the next call goes
    /// on from it.
    pub async fn until<T>(
        &mut self,
        call: impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        bind::until(self, call).await
    }

    /// Closes the socket, and gives the output of the connection that the socket did not accept.
    /// After the release of a connection with no such output, the peer reads the end of the
    /// stream. Else the close resets the socket, so the peer cannot read the cut as an end.
    pub fn close(mut self) -> Outstanding {
        self.shut()
    }

    /// Closes the socket one time, as [`close`](Self::close) says.
    fn shut(&mut self) -> Outstanding {
        match self.tcp.take() {
            Some(tcp) => tcp.close(&self.connection),
            None => self.connection.outstanding(),
        }
    }
}

impl<C: Io> Drop for Socket<C> {
    fn drop(&mut self) {
        // The output that did not go is lost with the connection: the reset tells the peer.
        let _lost = self.shut();
    }
}

impl<C: Io> Transport for Socket<C> {
    type Connection = C;
    type Stream = TcpStream;
    type Interest = Interest;
    /// The wait of the call for a slot of the pool of its thread.
    type Call<T> = SlotWait;
    type Timer = Option<Sleep>;

    fn new(connection: C, stream: TcpStream, pools: Pools) -> io::Result<Self> {
        Self::new(connection, stream, pools)
    }

    fn connection(&self) -> &C {
        &self.connection
    }

    fn connection_mut(&mut self) -> &mut C {
        &mut self.connection
    }

    /// After the call that gives a value, it writes the output of that call, with no wait, so it
    /// holds no value. With another call that waits, it leaves that output to the call that
    /// waits: one write then takes the output of each call before it.
    fn turn<T>(
        &mut self,
        call: &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
        slot: &mut SlotWait,
        hold: Hold,
    ) -> Result<Turn<T, Interest>, Error> {
        self.turn_at(call, slot, hold, Clock.now())
    }

    fn turn_at<T>(
        &mut self,
        call: &mut impl FnMut(&mut C, Instant) -> Result<Option<T>, Error>,
        slot: &mut SlotWait,
        hold: Hold,
        now: Instant,
    ) -> Result<Turn<T, Interest>, Error> {
        let Some(tcp) = self.tcp.as_mut() else {
            // A shared connection closes its socket after its release, while other handles can
            // still call: such a call gives what a call after the release gives.
            return Ok(Turn::Done(call(&mut self.connection, now)?, None));
        };
        if let Some(value) = call(&mut self.connection, now)? {
            // With no interest, the shared record wakes the call that drives.
            if hold != Hold::Output {
                return Ok(Turn::Done(Some(value), None));
            }
            // The output of the call goes now, also when the next call comes late. A pump
            // refuses only an input region, after its writes, and the next call meets that.
            let pumped = self.pools.pump(slot, |pool| tcp.pump(&mut self.connection, pool));
            return Ok(Turn::Done(
                Some(value),
                pumped.and_then(|next| next).ok().and_then(interest),
            ));
        }
        let next = self.pools.pump(slot, |pool| tcp.pump(&mut self.connection, pool))??;
        Ok(match interest(next) {
            Some(Interest {
                read: false,
                write: false,
                slot: false,
                verdict: false,
                capacity: false,
                deadline: None,
            }) => return Err(CAPACITY),
            Some(interest) => Turn::Wait(interest),
            None if next == Next::Now => Turn::Now,
            None => Turn::Done(call(&mut self.connection, now)?, None),
        })
    }

    /// A socket that is ready moves its bytes at once. Refuses when the thread has no pool, and as
    /// [`turn`](Self::turn) does for the bytes that it moves.
    fn ready<T>(
        &mut self,
        cx: &mut Context<'_>,
        Interest {
            read,
            write,
            slot: pool,
            verdict,
            capacity,
            deadline,
        }: Interest,
        timer: Pin<&mut Option<Sleep>>,
        slot: &mut SlotWait,
    ) -> Result<bool, Error> {
        let Some(tcp) = self.tcp.as_mut() else {
            // The socket closed after the turn: the next turn gives the end of the call.
            return Ok(true);
        };
        let stream = &tcp.socket().0;
        if (read && stream.poll_read_ready(cx).is_ready()) || (write && stream.poll_write_ready(cx).is_ready()) {
            self.pools.pump(slot, |pool| tcp.pump(&mut self.connection, pool))??;
            return Ok(true);
        }
        if verdict && self.connection.poll_verdict(cx).is_ready() {
            return Ok(true);
        }
        if capacity
            && self
                .connection
                .capacity_wait()
                .is_none_or(|wait| wait.poll(cx).is_ready())
        {
            return Ok(true);
        }
        if !pool {
            // A call that waits for no slot takes no turn from a call that waits.
            slot.end();
        } else if self.pools.poll_slot(cx, slot)? {
            // A return under way can give no slot at the next pump: the pump takes from the
            // cooperative budget of the task, so a spin lets the other tasks of the thread run.
            if coop::poll_proceed(cx)
                .map(|progress| progress.made_progress())
                .is_ready()
            {
                return Ok(true);
            }
        }
        deadline.map_or(Ok(false), |deadline| Self::expired(cx, deadline, timer))
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Option<Sleep>>) -> Result<bool, Error> {
        Ok(Clock.expired(cx, deadline, timer))
    }

    fn proceed(cx: &mut Context<'_>) -> Poll<()> {
        crate::proceed(cx)
    }

    fn now() -> Instant {
        Clock.now()
    }

    fn close(&mut self) -> impl Future<Output = Outstanding> + use<C> {
        core::future::ready(self.shut())
    }
}

impl<C: Io> Share for Socket<C> {
    type Shared<X> = Arc<Mutex<X>>;
    type Weak<X> = sync::Weak<Mutex<X>>;

    fn share<X>(value: X) -> Arc<Mutex<X>> {
        Arc::new(Mutex::new(value))
    }

    fn with<X, R>(shared: &Arc<Mutex<X>>, f: impl FnOnce(&mut X) -> R) -> R {
        crate::with(shared, f)
    }

    fn downgrade<X>(shared: &Arc<Mutex<X>>) -> sync::Weak<Mutex<X>> {
        Arc::downgrade(shared)
    }

    fn upgrade<X>(weak: &sync::Weak<Mutex<X>>) -> Option<Arc<Mutex<X>>> {
        weak.upgrade()
    }
}
