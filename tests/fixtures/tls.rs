//! The TLS of the root tests: the certificates of `tests/tls`, the wall clock, the limits, and the
//! configurations.

use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;

use rsnetwork::tls::{
    CertificateDer, ClientConfig, ClientOptions, Identity, Limits, PrivateKeyDer, ServerConfig, ServerOptions,
    StreamLimits, TimeProvider, Trust, UnixTime,
};

use super::{QUEUE, TURN, budget};

pub(crate) const CA: &[u8] = include_bytes!("../tls/ca.der");
pub(crate) const OTHER_CA: &[u8] = include_bytes!("../tls/other-ca.der");
// Each leaf with its key.
pub(crate) const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../tls/server.der"),
    include_bytes!("../tls/server.key.der"),
);
pub(crate) const CLIENT: (&[u8], &[u8]) = (
    include_bytes!("../tls/client.der"),
    include_bytes!("../tls/client.key.der"),
);
pub(crate) const ROTATED: (&[u8], &[u8]) = (
    include_bytes!("../tls/rotated.der"),
    include_bytes!("../tls/rotated.key.der"),
);
/// A leaf for `server.test` with an RSA-4096 key, which is its own root.
pub(crate) const RSA: (&[u8], &[u8]) = (include_bytes!("../tls/rsa.der"), include_bytes!("../tls/rsa.key.der"));
// An ML-DSA-65 root and intermediate, and a leaf for `server.test` with each parameter set.
pub(crate) const MLDSA_CA: &[u8] = include_bytes!("../tls/mldsa-ca.der");
pub(crate) const MLDSA_INTERMEDIATE: &[u8] = include_bytes!("../tls/mldsa-intermediate.der");
pub(crate) const MLDSA44: (&[u8], &[u8]) = (
    include_bytes!("../tls/mldsa44.der"),
    include_bytes!("../tls/mldsa44.key.der"),
);
pub(crate) const MLDSA65: (&[u8], &[u8]) = (
    include_bytes!("../tls/mldsa65.der"),
    include_bytes!("../tls/mldsa65.key.der"),
);
pub(crate) const MLDSA87: (&[u8], &[u8]) = (
    include_bytes!("../tls/mldsa87.der"),
    include_bytes!("../tls/mldsa87.key.der"),
);

/// 2027-01-01, inside the validity of each test certificate.
pub(crate) const VALID: u64 = 1_798_761_600;

/// 2036-01-01, the last second of each test certificate, except those for the trust service of the host.
pub(crate) const END: u64 = 2_082_758_400;

pub(crate) const TLS: Limits = Limits {
    input_bytes: 32 * 1024,
    key_records_max: u64::MAX,
    turn: TURN,
};

pub(crate) const STREAM: StreamLimits = StreamLimits {
    tls: TLS,
    queue: QUEUE,
    handshake_timeout: Some(Duration::from_secs(5)),
};

/// A wall clock that stays at one time.
#[derive(Debug)]
pub(crate) struct At(pub(crate) u64);

impl TimeProvider for At {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

/// A wall clock that a test moves.
#[derive(Debug)]
pub(crate) struct Moving(AtomicU64);

impl Moving {
    pub(crate) fn new(time: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(time)))
    }

    pub(crate) fn set(&self, time: u64) {
        self.0.store(time, Ordering::Relaxed);
    }
}

impl TimeProvider for Moving {
    fn current_time(&self) -> Option<UnixTime> {
        At(self.0.load(Ordering::Relaxed)).current_time()
    }
}

pub(crate) fn certificate(der: &[u8]) -> CertificateDer<'static> {
    CertificateDer::from(der.to_vec())
}

pub(crate) fn identity(leaf: (&[u8], &[u8])) -> Identity {
    issued(leaf, &[])
}

/// The identity of a leaf and its key, with the certificates `issuers` after the leaf.
pub(crate) fn issued((leaf, key): (&[u8], &[u8]), issuers: &[&[u8]]) -> Identity {
    Identity {
        chain: [&[leaf], issuers].concat().into_iter().map(certificate).collect(),
        key: PrivateKeyDer::try_from(key.to_vec()).unwrap(),
    }
}

/// A server with the leaf [`SERVER`], which accepts `protocols`.
pub(crate) fn server_config(protocols: &[&[u8]]) -> ServerConfig {
    ServerConfig::new(ServerOptions {
        clock: Arc::new(At(VALID)),
        ..ServerOptions::new(identity(SERVER), protocols, &budget())
    })
    .unwrap()
}

/// A client that trusts [`CA`] and offers `protocols`.
pub(crate) fn client_config(protocols: &[&[u8]]) -> ClientConfig {
    ClientConfig::new(ClientOptions {
        clock: Arc::new(At(VALID)),
        ..ClientOptions::new(Trust::Roots(&[certificate(CA)]), protocols, &budget())
    })
    .unwrap()
}
