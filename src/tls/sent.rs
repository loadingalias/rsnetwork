//! The plaintext that the transport accepted: the record layer marks each data record that it seals,
//! and maps the ciphertext that the transport accepts back to the plaintext of whole records.

use std::collections::VecDeque;

use core::num::NonZeroUsize;

use rstypes::capacity::{Budget, Permit};

use crate::drive::{Accepted, Error, grow, reserve};

/// A sealed data record.
#[derive(Clone, Copy, Debug)]
struct Mark {
    /// The offset of the ciphertext after the record.
    end: u64,
    /// The plaintext since the start, through the record.
    plaintext: Accepted,
}

/// The data records that the transport has not accepted, and the plaintext of the ones that it
/// accepted.
#[derive(Debug)]
pub(super) struct Sent {
    marks: VecDeque<Mark>,
    /// The most marks: the limit of the plaintext queue. When each mark is in use, the record
    /// layer seals no more data until the transport accepts a record. The rest waits as plaintext,
    /// which costs no copy.
    max: usize,
    _charge: Permit,
    /// The plaintext of the records that the transport accepted.
    done: Accepted,
}

impl Sent {
    /// Makes room for `max` marks, charged to `budget`.
    pub(super) fn new(max: NonZeroUsize, budget: &Budget) -> Result<Self, Error> {
        let (marks, charge) = reserve(max, budget)?;
        Ok(Self {
            marks,
            max: max.get(),
            _charge: charge,
            done: Accepted::default(),
        })
    }

    /// The marks that are free.
    pub(super) fn free(&self) -> usize {
        self.max - self.marks.len()
    }

    /// Whether a mark is free now. It has its space then, for the next push.
    pub(super) fn room(&mut self) -> bool {
        let count = self.marks.len() + 1;
        grow(&mut self.marks, count, self.max)
    }

    /// Marks a record whose ciphertext ends at `end`, and whose last byte ends `plaintext`.
    pub(super) fn push(&mut self, end: u64, plaintext: Accepted) {
        assert!(self.room(), "the record layer seals data only when a mark is free");
        self.marks.push_back(Mark { end, plaintext });
    }

    /// Drops the marks of the records that the transport accepted, when it accepted `accepted`
    /// bytes of the ciphertext.
    pub(super) fn settle(&mut self, accepted: u64) {
        while let Some(mark) = self.marks.pop_front_if(|mark| mark.end <= accepted) {
            self.done = mark.plaintext;
        }
    }

    /// The plaintext whose records the transport accepted, when it accepted `accepted` bytes of
    /// the ciphertext. A record counts when each of its bytes went.
    pub(super) fn sent(&self, accepted: u64) -> Accepted {
        let marks = self.marks.iter().take_while(|mark| mark.end <= accepted);
        marks.last().map_or(self.done, |mark| mark.plaintext)
    }
}
