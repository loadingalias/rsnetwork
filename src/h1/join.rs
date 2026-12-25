//! The join of a head or a trailer section that continues across received regions.

use rstypes::buffer::{Buffer as _, Lease};
use rstypes::capacity::Permit;

use super::head::{ParseError, find_end};
use crate::drive::{CapacityWait, Error, Inbound};
use crate::message::{LEASE_REFUSED, Owned, charged};

/// The joined bytes of one head or trailer section, and the charge that pays for them.
///
/// A received region is frozen, so the bytes of a head that continue in the next region cannot
/// grow in place. The join copies them into one buffer of at most the limit of the section. Each
/// region adds only its new bytes, so the copy is linear in the section, also when the bytes
/// arrive one at a time.
pub(super) struct Join {
    bytes: Vec<u8>,
    permit: Permit,
}

/// The parser has checked the first region for an end, except for a folded response.
pub(super) enum Section {
    Partial(usize),
    Folded(usize),
}

/// What a step of a join found.
pub(super) enum Step<T> {
    /// The section is complete: the joined region, which holds exactly the section.
    Complete(Lease, T),
    /// The section continues after the queued regions.
    Wait,
    /// The budget cannot pay for a join of this many bytes now.
    Capacity(u64),
    /// No wait can give the join, or the allocator refused the lease of the section, so its bytes
    /// are gone: the connection ends.
    Refused(Error),
}

/// Copy only through the empty line. Validate the complete section before consuming the last
/// input bytes. Keep the checked positions with the lease so the engine need not parse it again.
pub(super) fn join<T>(
    slot: &mut Option<Join>,
    capacity: &mut CapacityWait,
    section: Section,
    inbound: &mut Inbound,
    check: impl FnOnce(&mut [u8]) -> Result<T, ParseError>,
) -> Result<Step<T>, ParseError> {
    let (Section::Partial(limit) | Section::Folded(limit)) = section;
    loop {
        let Some(front) = inbound.front() else {
            return Ok(Step::Wait);
        };
        let join = match slot {
            Some(join) => join,
            None => {
                // The section, and the one allocation of the lease that it becomes.
                let units = limit as u64 + Lease::owner_layout::<Owned>().size() as u64;
                match capacity.buffer(limit, units) {
                    Ok(Some((bytes, permit))) => slot.insert(Join { bytes, permit }),
                    Ok(None) => return Ok(Step::Capacity(units)),
                    Err(refused) => return Ok(Step::Refused(refused)),
                }
            }
        };
        let take = front.region.initialized().min(limit - join.bytes.len());
        let next = &front.region.bytes()[..take];
        let end = if join.bytes.is_empty() && matches!(section, Section::Partial(_)) {
            None
        } else {
            find_end(&join.bytes, next)?
        };
        join.bytes.extend_from_slice(&next[..end.unwrap_or(take)]);
        if let Some(used) = end {
            let checked = check(&mut join.bytes)?;
            inbound.consume(used).map_err(|_| ParseError::Malformed)?;
            let Join { bytes, permit } = slot.take().ok_or(ParseError::Malformed)?;
            return Ok(match charged(bytes, permit) {
                Some(region) => Step::Complete(region, checked),
                None => Step::Refused(LEASE_REFUSED),
            });
        }
        if join.bytes.len() >= limit {
            return Err(ParseError::HeadTooLarge);
        }
        inbound.consume(take).map_err(|_| ParseError::Malformed)?;
    }
}
