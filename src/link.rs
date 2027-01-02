//! The transport of one connection of the application API: TCP, or TLS over TCP. Each client and
//! the server drive their engine through it, and the host moves its bytes with the same
//! calls as a [`Connection`].

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::task::{Context, Poll};
use core::time::Duration;

use rstypes::buffer::{Backing, Pool, PoolError};
use rstypes::capacity::{Budget, Permit};
use rstypes::time::{Deadline, Instant};

use crate::drive::{
    Accepted, AckError, ActionId, Blocked, CapacityWait, Endpoint, Error, Inbound, Kind, Outbound, Output, Outstanding,
    Received, misuse,
};
use crate::host::{Connection, Engine, Io, Wait};
#[cfg(feature = "tls")]
use crate::tls::{ExportError, Negotiated, Tls};

/// The transport of a connection.
#[derive(Debug)]
#[cfg_attr(
    feature = "tls",
    expect(
        clippy::large_enum_variant,
        reason = "a connection holds its one transport in place, and a box would add an allocation to each TLS connection"
    )
)]
pub(crate) enum Link<E: Engine> {
    Plain(Connection<E>),
    #[cfg(feature = "tls")]
    Tls(Connection<Tls<E>>),
}

/// Runs `$body` with `$connection` bound to the connection of each transport.
macro_rules! each {
    ($link:expr, $connection:ident => $body:expr) => {
        match $link {
            Link::Plain($connection) => $body,
            #[cfg(feature = "tls")]
            Link::Tls($connection) => $body,
        }
    };
}

impl<E: Engine> Link<E> {
    /// The engine and its plaintext output queue.
    pub(crate) fn engine(&mut self) -> (&mut E, &mut Outbound) {
        match self {
            Self::Plain(connection) => connection.parts(),
            #[cfg(feature = "tls")]
            Self::Tls(connection) => connection.parts().0.parts(),
        }
    }

    /// The engine, for a look at its state.
    pub(crate) fn engine_ref(&self) -> &E {
        match self {
            Self::Plain(connection) => connection.engine(),
            #[cfg(feature = "tls")]
            Self::Tls(connection) => connection.engine().engine(),
        }
    }

    /// A server with no work from its handlers can keep the wait of the last drive.
    pub(crate) fn waits_for_input(&self, now: Instant) -> bool {
        match self {
            Self::Plain(connection) => connection.waits_for_input(now),
            #[cfg(feature = "tls")]
            Self::Tls(connection) => connection.waits_for_input(now) && !connection.engine().has_input(),
        }
    }

    /// Drives the connection one time at `now`.
    pub(crate) fn drive(&mut self, now: Instant) -> Result<Option<E::Event>, Error> {
        each!(self, connection => connection.drive(Some(now)))
    }

    /// The refusal of a TLS connection on which ALPN selected a protocol other than HTTP/1.1.
    pub(crate) fn refused(&mut self) -> Option<Error> {
        #[cfg(feature = "tls")]
        if let Some(Negotiated {
            protocol: Some(protocol),
            ..
        }) = self.negotiated()
            && protocol != b"http/1.1"
        {
            return Some(Error::new(
                Kind::Unsupported,
                "the server selected a protocol other than HTTP/1.1",
            ));
        }
        None
    }

    pub(crate) fn wait(&self) -> Wait {
        each!(self, connection => connection.wait())
    }

    /// Runs an exchange before the engine on the queues of the transport, as
    /// [`Connection::open`] does.
    pub(crate) fn open(
        &mut self,
        exchange: impl FnOnce(&mut Inbound, &mut Outbound) -> Result<Option<Blocked>, Error>,
    ) -> Result<bool, Error> {
        each!(self, connection => connection.open(exchange))
    }

    // `Received` holds pointers, so it is above the threshold of the lint only on 64-bit targets.
    #[cfg_attr(
        target_pointer_width = "64",
        expect(
            clippy::result_large_err,
            reason = "a refusal gives the caller back its region and facts, and a box would make each refusal allocate"
        )
    )]
    pub(crate) fn receive(&mut self, received: Received) -> Result<(), Received> {
        each!(self, connection => connection.receive(received))
    }

    pub(crate) fn region(&mut self, pool: &mut Pool) -> Result<Option<Backing>, Error> {
        each!(self, connection => connection.region(pool))
    }

    pub(crate) fn received(&mut self, region: Backing, endpoint: Endpoint, capacity: u64) -> Result<(), Backing> {
        each!(self, connection => connection.received(region, endpoint, capacity))
    }

    pub(crate) fn end_input(&mut self) {
        each!(self, connection => connection.end_input());
    }

    pub(crate) fn reset(&mut self) {
        each!(self, connection => connection.reset());
    }

    /// Whether the transport failed.
    pub(crate) fn is_reset(&self) -> bool {
        each!(self, connection => connection.is_reset())
    }

    pub(crate) fn seal(&mut self, pool: &mut Pool) {
        each!(self, connection => connection.seal(pool));
    }

    pub(crate) fn output(&mut self, pool: &mut Pool) -> Option<Output> {
        each!(self, connection => connection.output(pool))
    }

    pub(crate) fn ack(&mut self, id: ActionId, accepted: usize) -> Result<(), AckError> {
        each!(self, connection => connection.ack(id, accepted))
    }

    pub(crate) fn admit(&mut self, id: ActionId) -> Result<u64, AckError> {
        each!(self, connection => connection.admit(id))
    }

    pub(crate) fn accept_through(&mut self, end: u64) -> Result<(), AckError> {
        each!(self, connection => connection.accept_through(end))
    }

    pub(crate) fn outstanding(&self) -> Outstanding {
        each!(self, connection => connection.outstanding())
    }

    pub(crate) fn poll_verdict(&self, cx: &mut Context<'_>) -> Poll<()> {
        each!(self, connection => connection.poll_verdict(cx))
    }

    pub(crate) fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        each!(self, connection => connection.capacity_wait())
    }

    /// The end of a client when it can drop: its own end `end`, or else that of the connection. It waits for the
    /// output, but not after a reset.
    pub(crate) fn release(&self, end: Option<Error>) -> Option<Result<(), Error>> {
        match end {
            Some(error) => (self.is_reset() || self.outstanding().is_empty()).then_some(Err(error)),
            None => each!(self, connection => connection.release()),
        }
    }

    /// The bytes that the transport took until now, the records over TLS, or `None` when it has no more to take.
    pub(crate) fn taken(&self) -> Option<u64> {
        each!(self, connection => {
            let queue = connection.queue();
            (!queue.outstanding().is_empty()).then(|| queue.accepted().bytes)
        })
    }

    /// The bytes of the plaintext output that the transport accepted: exact over TCP, and in
    /// whole records over TLS.
    pub(crate) fn accepted(&self) -> Accepted {
        match self {
            Self::Plain(connection) => connection.queue().accepted(),
            #[cfg(feature = "tls")]
            Self::Tls(connection) => connection.engine().sent(connection.queue().accepted().bytes),
        }
    }

    /// What the TLS handshake negotiated, or `None` before it completed and over TCP.
    #[cfg(feature = "tls")]
    pub(crate) fn negotiated(&mut self) -> Option<Negotiated<'_>> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(connection) => connection.parts().0.negotiated(),
        }
    }

    /// Derives exporter material of a TLS connection, as [`Tls::export`] does. Over TCP, refuses
    /// with [`ExportError::Unavailable`].
    #[cfg(feature = "tls")]
    pub(crate) fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        match self {
            Self::Plain(_) => {
                output.fill(0);
                Err(ExportError::Unavailable)
            }
            Self::Tls(connection) => connection.export(label, context, output),
        }
    }
}

/// Two slots, for a pool of heads.
pub(crate) const TWO: NonZeroU32 = NonZeroU32::new(2).expect("two is not zero");

/// A pool of one region of `head_bytes` for the heads of a connection, charged to `budget`.
pub(crate) fn heads(head_bytes: usize, budget: &Budget) -> Result<Pool, Error> {
    let too_large = || misuse("the head region is too large");
    let slot = Layout::array::<u8>(head_bytes).map_err(|_| too_large())?;
    Pool::new(budget, NonZeroU32::MIN, slot).map_err(|refused| match refused {
        PoolError::Budget(_) => Error::new(Kind::Overload, "the budget refused the regions of the heads"),
        PoolError::Layout => too_large(),
        _ => Error::new(
            Kind::Overload,
            "the memory for the regions of the heads is not available",
        ),
    })
}

/// The regions that a connection writes its heads, chunk-size lines, and frames into. The budget pays for all of
/// them until the drop. The first use takes the memory of one half of them, and a use that finds no free slot there
/// takes that of the other half. [`rest`](Self::rest) gives the memory back, so a connection with no work holds
/// none.
#[derive(Debug)]
pub(crate) struct Slots {
    halves: [Option<Pool>; 2],
    /// The slots of each half. One slot has no second half.
    counts: [u32; 2],
    slot: Layout,
    /// The part of the charge that pays for the halves. The slots in the output keep the memory of a half
    /// that rests, and the next one comes after the last of them drops.
    own: Budget,
    _charge: Permit,
}

impl Slots {
    /// Charges `budget` for `count` slots of `bytes` bytes each.
    pub(crate) fn new(count: NonZeroU32, bytes: usize, budget: &Budget) -> Result<Self, Error> {
        let slot = Layout::array::<u8>(bytes).map_err(|_| misuse("the output region is too large"))?;
        // A pool takes 16 bytes for each slot, and less than 256 for its state.
        let own = (bytes as u64)
            .saturating_add(16)
            .saturating_mul(count.get().into())
            .saturating_add(2 * 256);
        let refused = Error::new(Kind::Overload, "the budget or the memory refused the output regions");
        let charge = budget
            .reserve(own.saturating_add(Budget::ALLOCATION_BYTES))
            .map_err(|_| refused)?;
        let own = NonZeroU64::new(own).and_then(|own| Budget::try_new(own).ok());
        Ok(Self {
            halves: [None, None],
            counts: [count.get().div_ceil(2), count.get() / 2],
            slot,
            own: own.ok_or(refused)?,
            _charge: charge,
        })
    }

    /// A free slot, or `None` until one comes back. Refuses when the allocator does: then no slot can come
    /// back, so a wait has no end.
    pub(crate) fn acquire(&mut self) -> Result<Option<Backing>, Error> {
        for (half, count) in self.halves.iter_mut().zip(self.counts) {
            let Some(count) = NonZeroU32::new(count) else { break };
            if half.is_none() {
                *half = match Pool::new(&self.own, count, self.slot) {
                    Err(PoolError::Budget(_)) => return Ok(None),
                    made => Some(made?),
                };
            }
            if let Some(slot) = half.as_mut().and_then(|pool| pool.acquire().ok()) {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// Finds `room` free bytes in `outbound`, which takes a slot when it needs one.
    pub(crate) fn fits(&mut self, outbound: &mut Outbound, room: usize) -> Result<bool, Error> {
        outbound.fits(room, || self.acquire())
    }

    /// Whether the slots have memory.
    pub(crate) fn holds(&self) -> bool {
        self.halves[0].is_some()
    }

    /// Gives the memory back when the last slot in use drops.
    pub(crate) fn rest(&mut self) {
        self.halves = [None, None];
    }
}

/// The two queues of one connection, each for at most `limit` regions.
pub(crate) fn queues(limit: NonZeroUsize, budget: &Budget) -> Result<(Inbound, Outbound), Error> {
    Ok((Inbound::new(limit, budget)?, Outbound::new(limit, budget)?))
}

/// The deadline that comes `time` after `now`. `None` has no time, or is past the last instant of the clock.
pub(crate) fn after(now: Instant, time: Option<Duration>) -> Option<Deadline> {
    now.checked_add(time?).ok().map(Deadline::at)
}

/// The earlier of two deadlines.
pub(crate) fn earliest(a: Option<Deadline>, b: Option<Deadline>) -> Option<Deadline> {
    match (a, b) {
        (Some(a), Some(b)) => Some(match a.instant().compare(b.instant()) {
            Ok(core::cmp::Ordering::Greater) => b,
            _ => a,
        }),
        (a, b) => a.or(b),
    }
}
