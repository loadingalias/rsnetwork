//! The TCP exchange of one DNS query (RFC 1035, section 4.2.2, and RFC 7766): the query after its
//! 2-byte length, then the answer after its own. A host runs it on a [`host::Connection`] over a TCP
//! connection to the server, and gives the answer to
//! [`Resolver::receive_stream`](super::Resolver::receive_stream).
//!
//! [`host::Connection`]: crate::host::Connection

use crate::buffer::{Buffer as _, Lease};
use crate::capacity::{Budget, Permit};
use crate::drive::{Blocked, CapacityWait, Error, Inbound, Kind, Outbound, Progress, Turn};
use crate::host::Engine;
use crate::time::Instant;

/// The exchange of one query over TCP. It has no timer: the deadline of the lookup bounds it, so
/// drop the connection when the resolver gives [`Action::Done`](super::Action::Done) for it.
#[derive(Debug)]
pub struct Exchange {
    /// The query after its length, until the first drive queues it.
    query: Option<Lease>,
    /// The length of the answer, as it arrives.
    length: [u8; 2],
    length_read: u8,
    /// The answer, with room for its whole length once the length arrived.
    answer: Vec<u8>,
    complete: bool,
    reported: bool,
    budget: Budget,
    /// The charge of the query, which the outbound queue can hold until the transport takes it.
    _query: Permit,
    /// The charge of the answer, once its length arrived.
    _answer: Option<Permit>,
}

/// The event of an exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The whole answer arrived: read it with [`Exchange::answer`].
    Answer,
}

impl Exchange {
    /// An exchange of `query`, a message of [`Action::Connect`](super::Action::Connect). It charges
    /// the copy of the query, and later the answer, to `budget`, and refuses with
    /// [`Kind::Overload`] when the budget cannot pay, and with [`Kind::Misuse`] for a query of more
    /// than 65,535 bytes.
    pub fn new(query: &[u8], budget: &Budget) -> Result<Self, Error> {
        let length = u16::try_from(query.len()).map_err(|_| Error::new(Kind::Misuse, "the DNS query is too long"))?;
        let charge = budget
            .reserve(u64::from(length) + 2)
            .map_err(|_| Error::new(Kind::Overload, "the budget refused the DNS query"))?;
        let mut framed = Vec::new();
        framed
            .try_reserve_exact(query.len() + 2)
            .map_err(|_| Error::new(Kind::Overload, "the memory for the DNS query is not available"))?;
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(query);
        Ok(Self {
            query: Some(Lease::from(framed)),
            length: [0; 2],
            length_read: 0,
            answer: Vec::new(),
            complete: false,
            reported: false,
            budget: budget.clone(),
            _query: charge,
            _answer: None,
        })
    }

    /// The whole answer, after [`Event::Answer`].
    #[must_use]
    pub fn answer(&self) -> Option<&[u8]> {
        self.complete.then_some(self.answer.as_slice())
    }

    /// Reads `bytes`, and gives the bytes that it took.
    fn read(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let mut taken = 0;
        if self.length_read < 2 {
            let need = usize::from(2 - self.length_read);
            let part = &bytes[..need.min(bytes.len())];
            self.length[usize::from(self.length_read)..][..part.len()].copy_from_slice(part);
            self.length_read += u8::try_from(part.len()).expect("a length has two bytes");
            taken += part.len();
            if self.length_read < 2 {
                return Ok(taken);
            }
            let length = u16::from_be_bytes(self.length);
            let charge = self
                .budget
                .reserve(u64::from(length))
                .map_err(|_| Error::new(Kind::Overload, "the budget refused the DNS answer"))?;
            self.answer
                .try_reserve_exact(usize::from(length))
                .map_err(|_| Error::new(Kind::Overload, "the memory for the DNS answer is not available"))?;
            self._answer = Some(charge);
        }
        let want = usize::from(u16::from_be_bytes(self.length)) - self.answer.len();
        let part = &bytes[taken..][..want.min(bytes.len() - taken)];
        self.answer.extend_from_slice(part);
        taken += part.len();
        self.complete = self.answer.len() == usize::from(u16::from_be_bytes(self.length));
        Ok(taken)
    }
}

impl Engine for Exchange {
    type Event = Event;

    fn drive(&mut self, inbound: &mut Inbound, outbound: &mut Outbound, _: Option<Instant>) -> (Option<Event>, Turn) {
        let turn = |progress| Turn {
            progress,
            deadline: None,
        };
        if let Some(query) = self.query.take()
            && let Err(query) = outbound.push(query)
        {
            self.query = Some(query);
            return (None, turn(Progress::Blocked(Blocked::Output)));
        }
        if self.reported {
            return (None, turn(Progress::Terminal(Ok(()))));
        }
        while !self.complete {
            let Some(front) = inbound.front() else {
                break;
            };
            let taken = match self.read(front.region.bytes()) {
                Ok(taken) => taken,
                Err(error) => return (None, turn(Progress::Terminal(Err(error)))),
            };
            if inbound.consume(taken).is_err() {
                return (
                    None,
                    turn(Progress::Terminal(Err(Error::new(
                        Kind::Misuse,
                        "the input changed during a drive",
                    )))),
                );
            }
        }
        if self.complete {
            self.reported = true;
            return (Some(Event::Answer), turn(Progress::Pending));
        }
        if inbound.ended() {
            let error = Error::new(
                Kind::Partial,
                "the DNS server closed the connection before its whole answer",
            );
            return (None, turn(Progress::Terminal(Err(error))));
        }
        (None, turn(Progress::Blocked(Blocked::Input)))
    }

    fn timed(&self) -> bool {
        false
    }

    fn capacity_wait(&mut self) -> Option<&mut CapacityWait> {
        None
    }
}
