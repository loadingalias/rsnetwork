//! What the root tests share: the clock and the time of a test, its budget, a pool that holds no
//! TLS record, and the wall clock and the certificates of its TLS.

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64};
#[cfg(feature = "os-entropy")]
use core::time::Duration;

use rsnetwork::buffer::Pool;
use rsnetwork::capacity::Budget;
use rsnetwork::time::{ClockDomain, Instant, Suspend};
#[cfg(feature = "os-entropy")]
use rsnetwork::tls::{CertificateDer, TimeProvider, UnixTime};

pub(crate) fn clock() -> ClockDomain {
    ClockDomain::new(1, Suspend::Pauses)
}

/// The time `ms` milliseconds after the start of a test.
pub(crate) fn at(ms: u64) -> Instant {
    Instant::new(clock(), ms * 1_000_000)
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

/// A wall clock that stays at one time.
#[cfg(feature = "os-entropy")]
#[derive(Debug)]
pub(crate) struct At(pub(crate) u64);

#[cfg(feature = "os-entropy")]
impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

#[cfg(feature = "os-entropy")]
pub(crate) fn certificate(der: &[u8]) -> CertificateDer<'static> {
    CertificateDer::from(der.to_vec())
}
