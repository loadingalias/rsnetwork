//! Address establishment under one operation deadline and attempt budget.

use core::fmt;
use core::net::SocketAddr;
use core::num::{NonZeroU64, NonZeroUsize};
use core::task::Poll;
use core::time::Duration;
use std::io;

use crate::capacity::{Budget, Permit};
use crate::drive::{Error, Kind, misuse, storage};
use crate::time::{Deadline, Instant};

const EXPIRED: Error = Error::new(Kind::Deadline, "the operation reached its deadline");
const SPENT: Error = Error::new(Kind::Overload, "the operation spent its attempt budget");
const ROOM: Error = Error::new(Kind::Overload, "the budget refused the address race");
const LIST: Error = Error::new(Kind::Overload, "the address list exceeds its limit");
const DELAY: Error = misuse("address attempts need at least ten milliseconds between starts");
/// The least time between the starts of two attempts (RFC 8305, section 5).
pub(super) const MIN_DELAY: Duration = Duration::from_millis(10);

/// The absolute lifetime of an exchange and its optional response-body idle limit.
/// Pass an absolute [`Deadline`] or a reference to an [`Operation`] to the client's `send`.
#[derive(Clone, Copy, Debug)]
pub struct ResponseDeadline {
    lifetime: Deadline,
    idle_ns: Option<NonZeroU64>,
    next_ns: u64,
}

impl From<Deadline> for ResponseDeadline {
    fn from(lifetime: Deadline) -> Self {
        Self {
            lifetime,
            idle_ns: None,
            next_ns: lifetime.instant().as_nanos(),
        }
    }
}

impl From<&Operation> for ResponseDeadline {
    fn from(operation: &Operation) -> Self {
        operation.time
    }
}

impl ResponseDeadline {
    /// The absolute end, including time spent before the request went out.
    pub fn lifetime(self) -> Deadline {
        self.lifetime
    }

    pub(super) fn next(self) -> Deadline {
        Deadline::at(Instant::new(self.lifetime.instant().domain(), self.next_ns))
    }

    pub(super) fn body_expiry(self) -> &'static str {
        if self.next_ns == self.lifetime.instant().as_nanos() {
            "the deadline came before the end of the response"
        } else {
            "the response body reached its idle limit"
        }
    }

    /// The error of an exchange whose deadline `timer` came at `now`, from whether the response
    /// head came and whether the response ended.
    pub(super) fn lapsed(
        self,
        timer: Option<Deadline>,
        now: Instant,
        (head, ended): (bool, bool),
    ) -> Result<Option<Error>, Error> {
        let reached = timer.map_or(Ok(false), |deadline| deadline.is_reached(now));
        if !reached.map_err(|_| misuse("the time is not on the clock of the client"))? {
            return Ok(None);
        }
        let reason = if !head {
            "the deadline came before the response head"
        } else if ended {
            "the deadline came before the end of the request"
        } else {
            self.body_expiry()
        };
        Ok(Some(Error::new(Kind::Deadline, reason)))
    }

    pub(super) fn progress(&mut self, now: Instant) {
        if let Some(idle) = self.idle_ns {
            self.next_ns = now
                .as_nanos()
                .saturating_add(idle.get())
                .min(self.lifetime.instant().as_nanos());
        }
    }
}

fn after(now: Instant, delay: Duration, lifetime: Deadline) -> Deadline {
    now.checked_add(delay)
        .ok()
        .filter(|end| end.as_nanos() < lifetime.instant().as_nanos())
        .map_or(lifetime, Deadline::at)
}

/// One request's time and work across DNS, address attempts, fallback, retries, redirects, and its response.
/// Keep this value across attempts. The count of remaining attempts never increases.
#[derive(Debug)]
pub struct Operation {
    time: ResponseDeadline,
    remaining: usize,
    occupied: Option<Budget>,
}

impl Operation {
    /// Sets the lifetime before lookup. Each new lookup or connection attempt spends one work unit.
    pub fn new(lifetime: Deadline, work: NonZeroUsize) -> Self {
        Self {
            time: lifetime.into(),
            remaining: work.get(),
            occupied: None,
        }
    }

    /// Starts an idle timer at the final response head. Only nonempty response body data renews it.
    /// The absolute lifetime still applies. A zero idle duration gives [`Kind::Misuse`].
    pub fn with_body_idle(mut self, idle: Duration) -> Result<Self, Error> {
        let nanos = u64::try_from(idle.as_nanos()).unwrap_or(u64::MAX);
        self.time.idle_ns =
            Some(NonZeroU64::new(nanos).ok_or_else(|| misuse("a response body idle limit must be positive"))?);
        Ok(self)
    }

    /// The original absolute deadline, on the caller's clock.
    pub fn deadline(&self) -> Deadline {
        self.time.lifetime
    }

    /// Work units available for further lookups, connections, or application retries.
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    /// Attempts whose host still owns their place, including work that outlives cancellation.
    pub fn occupied(&self) -> u64 {
        self.occupied
            .as_ref()
            .map_or(0, |places| places.bound() - places.available())
    }

    /// Checks the operation's clock and lifetime before work starts or a result is accepted.
    pub fn check(&self, now: Instant) -> Result<(), Error> {
        if self
            .deadline()
            .is_reached(now)
            .map_err(|_| misuse("the time is not on the operation clock"))?
        {
            return Err(EXPIRED);
        }
        Ok(())
    }

    /// Spends one unit. Move the returned place to the owner of the attempt until it finishes or cancels.
    /// Dropping the place releases occupancy. A future retry still needs a fresh unit.
    pub fn attempt(&mut self, now: Instant) -> Result<Permit, Error> {
        self.check(now)?;
        let left = NonZeroUsize::new(self.remaining).ok_or(SPENT)?;
        let places = self
            .occupied
            .get_or_insert_with(|| Budget::new(NonZeroU64::try_from(left).expect("a work count fits in 64 bits")));
        self.remaining -= 1;
        Ok(places.reserve(1).expect("each issued place spends a different unit"))
    }
}

/// Limits for one address race. The first address family comes from the resolver.
#[derive(Clone, Copy, Debug)]
pub struct Dial {
    /// Maximum size of the resolver result before deduplication.
    pub addresses_max: NonZeroUsize,
    /// Delay between pending attempts. Supply a measured delay when available.
    pub delay: Duration,
}

impl Default for Dial {
    fn default() -> Self {
        Self {
            addresses_max: NonZeroUsize::new(16).expect("sixteen is positive"),
            delay: Duration::from_millis(250),
        }
    }
}

/// A local admission or time error, the failure of a handshake, or the last address or resolver
/// error category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// The operation, host, or capacity refused the work, or a handshake failed. A failure of
    /// [`Kind::Trust`] ends its race at once: no other candidate starts.
    Operation(Error),
    /// The operating system could not resolve or connect to an address.
    Io(io::ErrorKind),
}
impl From<Error> for ConnectError {
    fn from(error: Error) -> Self {
        Self::Operation(error)
    }
}
impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(e) => e.fmt(f),
            Self::Io(kind) => kind.fmt(f),
        }
    }
}
impl core::error::Error for ConnectError {}

impl ConnectError {
    /// Whether a trust check failed. No other candidate can correct it.
    pub(super) fn is_trust(&self) -> bool {
        matches!(self, Self::Operation(error) if error.kind() == Kind::Trust)
    }
}

/// The transport of a candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// TCP, with TLS for an `https` origin. It carries HTTP/1.1 or HTTP/2.
    Tcp,
    /// QUIC. It carries HTTP/3.
    Quic,
}

/// One address to try with one transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// The transport of the attempt.
    pub transport: Transport,
    /// The address of the peer.
    pub address: SocketAddr,
    /// The time from the start of this candidate to the start of the next one, while this one
    /// has no result.
    pub delay: Duration,
    /// The index of its service in the services of `Selector::plan`, for example to take the TLS
    /// configuration of that service. A race of one address list gives 0.
    pub service: usize,
}

/// What became of a candidate in its race.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The race ended before the candidate started.
    Unstarted,
    /// The attempt started at this time, and had no result when the race ended.
    Unanswered(Instant),
    /// The attempt completed this long after its start.
    Connected(Duration),
    /// The attempt failed.
    Failed(ConnectError),
}

/// The result of driving a race.
#[derive(Debug)]
pub enum Step<S> {
    /// The winning connection. The race has dropped each losing handle. One QUIC attempt can
    /// stay after a TCP candidate won: `Selector::finish` of the selection gives it.
    Connected(S),
    /// Drive on attempt readiness or at this absolute time, whichever comes first.
    Wait(Deadline),
}

/// The caller-driven race. The host owns how an attempt starts, becomes ready, and cancels on drop.
pub struct Race<'a, A> {
    operation: &'a mut Operation,
    candidates: Vec<(Candidate, Outcome)>,
    /// The index of the next candidate to start.
    next: usize,
    /// Each attempt with no result, in the order of the starts: the index of its candidate, its
    /// start, and its handle.
    active: Vec<(usize, Instant, A)>,
    late: Option<A>,
    _memory: [Permit; 2],
    last_start: Option<Instant>,
    next_start: Deadline,
    last_error: ConnectError,
    ended: bool,
}

impl<A> fmt::Debug for Race<'_, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Race")
            .field("active", &self.active.len())
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl Dial {
    /// Checks the clock, lifetime, work, and stagger before starting a lookup or a race.
    pub fn check(&self, operation: &Operation, now: Instant) -> Result<(), Error> {
        operation.check(now)?;
        self.stagger()?;
        if operation.remaining() == 0 {
            return Err(SPENT);
        }
        Ok(())
    }

    /// Refuses a delay below ten milliseconds.
    pub(super) fn stagger(&self) -> Result<(), Error> {
        if self.delay < MIN_DELAY { Err(DELAY) } else { Ok(()) }
    }

    /// Makes a TCP race for a bounded resolver result. The first occurrence of each socket address keeps its place.
    /// `memory` pays for the candidates and the live handle slots. The host pays for each handle's external state.
    pub fn race<'a, A>(
        &self,
        addresses: &[SocketAddr],
        operation: &'a mut Operation,
        now: Instant,
        memory: &Budget,
    ) -> Result<Race<'a, A>, ConnectError> {
        self.check(operation, now)?;
        if addresses.len() > self.addresses_max.get() {
            return Err(LIST.into());
        }
        let (mut candidates, charge) = storage(addresses.len(), memory).ok_or(ROOM)?;
        interleave(addresses, (Transport::Tcp, 0), self.delay, &mut candidates);
        Race::new(candidates, charge, operation, now, memory)
    }
}

/// Adds each address of `addresses`, the addresses of `service`, that `candidates` does not hold for
/// `transport`, with `delay`: one of the family of the first address, then one of the other family,
/// in turns, each family in its order (RFC 8305, section 4). The caller gives room for each address.
pub(super) fn interleave(
    addresses: &[SocketAddr],
    (transport, service): (Transport, usize),
    delay: Duration,
    candidates: &mut Vec<(Candidate, Outcome)>,
) {
    let Some(first) = addresses.first() else {
        return;
    };
    // The next address to look at, for the family of the first address and for the other one.
    let mut cursors = [0; 2];
    while cursors.iter().any(|cursor| *cursor < addresses.len()) {
        for (cursor, same) in cursors.iter_mut().zip([true, false]) {
            while let Some(address) = addresses.get(*cursor) {
                *cursor += 1;
                let held = candidates
                    .iter()
                    .any(|(held, _)| held.transport == transport && held.address == *address);
                if (address.is_ipv4() == first.is_ipv4()) == same && !held {
                    let candidate = Candidate {
                        transport,
                        address: *address,
                        delay,
                        service,
                    };
                    candidates.push((candidate, Outcome::Unstarted));
                    break;
                }
            }
        }
    }
}

impl<'a, A> Race<'a, A> {
    /// Makes the race of `candidates`, in their order. `charge` pays for them, and `memory` for
    /// the live handle slots.
    pub(super) fn new(
        candidates: Vec<(Candidate, Outcome)>,
        charge: Permit,
        operation: &'a mut Operation,
        now: Instant,
        memory: &Budget,
    ) -> Result<Self, ConnectError> {
        operation.check(now)?;
        if operation.remaining() == 0 {
            return Err(SPENT.into());
        }
        if candidates.is_empty() {
            return Err(ConnectError::Io(io::ErrorKind::AddrNotAvailable));
        }
        let slots = operation.remaining().min(candidates.len());
        let (active, handles) = storage(slots, memory).ok_or(ROOM)?;
        Ok(Self {
            operation,
            candidates,
            next: 0,
            active,
            late: None,
            _memory: [charge, handles],
            last_start: None,
            next_start: Deadline::at(now),
            last_error: ConnectError::Io(io::ErrorKind::AddrNotAvailable),
            ended: false,
        })
    }

    /// Checks pending attempts and starts at most one candidate. `start` must return without waiting for a connection.
    /// `poll` returns the connection after its handshake and its trust checks, its failure, or `Pending`.
    /// Move the place into any host job that cannot cancel on drop. Keep it until that job ends.
    ///
    /// A failure of [`Kind::Trust`] ends the race with that failure: no other candidate starts,
    /// and each pending handle drops.
    pub fn advance<S>(
        &mut self,
        now: Instant,
        start: impl FnOnce(&Candidate, Permit) -> Result<A, Error>,
        poll: impl FnMut(&mut A) -> Poll<Result<S, ConnectError>>,
    ) -> Result<Step<S>, ConnectError> {
        if self.ended {
            return Err(misuse("the race has ended").into());
        }
        let step = self.turn(now, start, poll);
        if !matches!(step, Ok(Step::Wait(_))) {
            self.ended = true;
            self.active.clear();
        }
        step
    }

    fn turn<S>(
        &mut self,
        now: Instant,
        start: impl FnOnce(&Candidate, Permit) -> Result<A, Error>,
        mut poll: impl FnMut(&mut A) -> Poll<Result<S, ConnectError>>,
    ) -> Result<Step<S>, ConnectError> {
        self.operation.check(now)?;
        let lifetime = self.operation.deadline();
        let (mut winner, mut failure) = (None, None);
        let candidates = &mut self.candidates;
        self.active.retain_mut(|(at, started, attempt)| {
            // After a winner or a trust failure, the turn asks no other attempt.
            if winner.is_some() || failure.is_some_and(|failure: ConnectError| failure.is_trust()) {
                return true;
            }
            match poll(attempt) {
                Poll::Pending => return true,
                Poll::Ready(Ok(connection)) => winner = Some((*at, *started, connection)),
                Poll::Ready(Err(error)) => {
                    candidates[*at].1 = Outcome::Failed(error);
                    failure = Some(error);
                }
            }
            false
        });
        if let Some(error) = failure {
            if error.is_trust() {
                return Err(error);
            }
            self.last_error = error;
            self.next_start = after(
                self.last_start.expect("a pending attempt has a start time"),
                MIN_DELAY,
                lifetime,
            );
        }
        if let Some((at, started, connection)) = winner {
            return Ok(self.win(at, started, connection, now));
        }
        if self.operation.remaining() > 0
            && self.next_start.is_reached(now) == Ok(true)
            && let Some((candidate, _)) = self.candidates.get(self.next).copied()
        {
            let at = self.next;
            self.next += 1;
            let mut attempt = start(&candidate, self.operation.attempt(now)?)?;
            self.candidates[at].1 = Outcome::Unanswered(now);
            self.last_start = Some(now);
            self.next_start = after(now, candidate.delay, lifetime);
            match poll(&mut attempt) {
                Poll::Pending => self.active.push((at, now, attempt)),
                Poll::Ready(Ok(connection)) => return Ok(self.win(at, now, connection, now)),
                Poll::Ready(Err(error)) => {
                    self.candidates[at].1 = Outcome::Failed(error);
                    if error.is_trust() {
                        return Err(error);
                    }
                    self.last_error = error;
                    self.next_start = after(now, MIN_DELAY, lifetime);
                }
            }
        }
        let candidates_left = self.next < self.candidates.len();
        if candidates_left && self.operation.remaining() > 0 {
            return Ok(Step::Wait(self.next_start));
        }
        if !self.active.is_empty() {
            return Ok(Step::Wait(lifetime));
        }
        if candidates_left {
            return Err(SPENT.into());
        }
        Err(self.last_error)
    }

    /// Records the winner. When it is a TCP candidate, the QUIC attempt that started first and
    /// has no result stays: its candidate is the first one with [`Outcome::Unanswered`].
    fn win<S>(&mut self, at: usize, started: Instant, connection: S, now: Instant) -> Step<S> {
        self.candidates[at].1 = Outcome::Connected(now.duration_since(started).unwrap_or_default());
        let quic = |(other, ..): &(usize, Instant, A)| self.candidates[*other].0.transport == Transport::Quic;
        if self.candidates[at].0.transport == Transport::Tcp
            && let Some(late) = self.active.iter().position(quic)
        {
            self.late = Some(self.active.remove(late).2);
        }
        Step::Connected(connection)
    }

    /// The candidates in their order, each with its outcome.
    pub fn candidates(&self) -> &[(Candidate, Outcome)] {
        &self.candidates
    }

    /// The candidates with their outcomes, their charge, and the QUIC attempt that stayed.
    pub(super) fn into_parts(self) -> (Vec<(Candidate, Outcome)>, Permit, Option<A>) {
        let [charge, _] = self._memory;
        (self.candidates, charge, self.late)
    }
}
