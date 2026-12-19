//! Proxy routes for HTTP and TLS clients. A direct route has no proxy identity.

use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::drive::{Error, Kind};

/// The identity of one immutable proxy configuration in this process.
/// The pool and the selector use it without storing credentials or comparing them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id(NonZeroU64);

impl Id {
    /// Makes a distinct identity. Reuse it only for the same proxy, trust and credentials.
    /// Returns [`Kind::Overload`] if the process used all identities.
    pub fn new() -> Result<Self, Error> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::new(Kind::Overload, "the proxy identities ran out"))?;
        Ok(Self(
            NonZeroU64::new(id).expect("proxy identities start at one and never wrap"),
        ))
    }

    pub(super) fn bytes(self) -> [u8; 8] {
        self.0.get().to_be_bytes()
    }
}
