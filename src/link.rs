//! The transport of one connection of the application API: TCP, or TLS over TCP. Each client and
//! the server drive their engine through it, and the host moves its bytes with the same
//! calls as a [`Connection`].

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroUsize};
use core::task::{Context, Poll};

use rstypes::buffer::{Backing, Pool, PoolRefused};
use rstypes::capacity::Budget;
use rstypes::time::{Deadline, Instant};

use crate::drive::{
    Accepted, AckError, ActionId, Blocked, CapacityWait, Endpoint, Error, Inbound, Kind, Outbound, Output, Outstanding,
    Received, misuse,
};
use crate::host::{Connection, Engine, Io, Wait};
#[cfg(feature = "tls")]
use crate::tls::{Closure, ExportError, Negotiated, Tls};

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

    pub(crate) fn release(&self) -> Option<Result<(), Error>> {
        each!(self, connection => connection.release())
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

    /// How the input of a TLS connection ended, or `None` before its end and over TCP.
    #[cfg(feature = "tls")]
    pub(crate) fn closure(&mut self) -> Option<Closure> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(connection) => connection.parts().0.closure(),
        }
    }
}

/// Two slots, for a pool of heads.
pub(crate) const TWO: NonZeroU32 = NonZeroU32::new(2).expect("two is not zero");

/// The pool of the regions of heads: `slots` slots of `head_bytes`, charged to `budget`.
pub(crate) fn heads(head_bytes: usize, budget: &Budget, slots: NonZeroU32) -> Result<Pool, Error> {
    let too_large = || misuse("the head region is too large");
    let slot = Layout::array::<u8>(head_bytes).map_err(|_| too_large())?;
    Pool::new(budget, slots, slot).map_err(|refused| match refused {
        PoolRefused::Budget(_) => Error::new(Kind::Overload, "the budget refused the regions of the heads"),
        PoolRefused::Layout => too_large(),
        PoolRefused::Allocation => Error::new(
            Kind::Overload,
            "the memory for the regions of the heads is not available",
        ),
    })
}

/// The two queues of one connection, each for at most `limit` regions.
pub(crate) fn queues(limit: NonZeroUsize, budget: &Budget) -> Result<(Inbound, Outbound), Error> {
    Ok((Inbound::new(limit, budget)?, Outbound::new(limit, budget)?))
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
