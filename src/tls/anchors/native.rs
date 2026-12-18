//! Read the highest-priority source first. A decision about one certificate applies to its
//! exact DER, even when a lower-priority store has another copy of it.

use std::collections::BTreeMap;

use super::{ANCHOR_BYTES_MAX, Anchors, CertificateDer, Error, Kind, LARGE, Source};

pub(super) const UNREADABLE: Error = Error::new(Kind::Misuse, "a system trust store cannot be read");
pub(super) const MANY: Error = Error::new(
    Kind::Overload,
    "the system trust stores hold too many certificates or rules",
);
pub(super) const ENTRIES_MAX: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Decision {
    Trust,
    Deny,
}

#[derive(Default)]
pub(super) struct Stores {
    certificates: BTreeMap<Vec<u8>, Decision>,
    bytes: u64,
    entries: usize,
}

impl Stores {
    pub(super) fn add(&mut self, der: &[u8], decision: Decision) -> Result<(), Error> {
        if self.entries == ENTRIES_MAX {
            return Err(MANY);
        }
        self.entries += 1;
        self.bytes = self.bytes.checked_add(der.len() as u64).ok_or(LARGE)?;
        if self.bytes > ANCHOR_BYTES_MAX {
            return Err(LARGE);
        }
        self.certificates.entry(der.to_vec()).or_insert(decision);
        Ok(())
    }

    pub(super) fn finish(self, source: Source) -> Result<Anchors, Error> {
        let roots = self
            .certificates
            .into_iter()
            .filter_map(|(der, decision)| (decision == Decision::Trust).then(|| CertificateDer::from(der)));
        Anchors::from_der(roots, source)
    }
}
