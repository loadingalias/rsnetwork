//! TLS 1.3 policy and evidence for TLS and QUIC.

use core::fmt;
use std::borrow::Cow;

use rscrypto_rustls::cipher_suite::ALL_CIPHER_SUITES;
use rustls::Tls13CipherSuite;
use rustls::crypto::CipherSuite as Id;

use super::Group;
use crate::drive::{Error, Kind};

/// The algorithms one end permits for TLS over TCP and QUIC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Profile<'a> {
    /// Which key exchanges to offer or accept.
    pub key_exchange: KeyExchangeProfile,
    /// The permitted suites, most preferred first. An explicit server list takes priority over client order.
    /// With `None`, a client offers the provider list in order and a server accepts it in client order.
    /// QUIC requires [`CipherSuite::AES_128_GCM_SHA256`] for Initial packets. TCP permits any subset.
    /// An empty list or a repeated suite gives [`Kind::Misuse`] at configuration time.
    pub cipher_suites: Option<&'a [CipherSuite]>,
}

/// A TLS 1.3 cipher suite from the rscrypto provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CipherSuite(pub(super) Id);

impl CipherSuite {
    /// AES-256-GCM with SHA-384.
    pub const AES_256_GCM_SHA384: Self = Self(Id::TLS13_AES_256_GCM_SHA384);
    /// AES-128-GCM with SHA-256.
    pub const AES_128_GCM_SHA256: Self = Self(Id::TLS13_AES_128_GCM_SHA256);
    /// ChaCha20-Poly1305 with SHA-256.
    pub const CHACHA20_POLY1305_SHA256: Self = Self(Id::TLS13_CHACHA20_POLY1305_SHA256);
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::AES_256_GCM_SHA384 => f.write_str("TLS_AES_256_GCM_SHA384"),
            Self::AES_128_GCM_SHA256 => f.write_str("TLS_AES_128_GCM_SHA256"),
            Self::CHACHA20_POLY1305_SHA256 => f.write_str("TLS_CHACHA20_POLY1305_SHA256"),
            Self(id) => write!(f, "0x{:04x}", u16::from(id)),
        }
    }
}

impl Profile<'_> {
    /// Resolve the list once per configuration. Borrow any contiguous part of the provider list.
    pub(super) fn suites(self) -> Result<Cow<'static, [&'static Tls13CipherSuite]>, Error> {
        let Some(order) = self.cipher_suites else {
            return Ok(Cow::Borrowed(ALL_CIPHER_SUITES));
        };
        if order.is_empty() {
            return Err(Error::new(Kind::Misuse, "the configuration has no TLS cipher suite"));
        }
        if order.len() > ALL_CIPHER_SUITES.len()
            || order.iter().enumerate().any(|(i, suite)| order[..i].contains(suite))
        {
            return Err(Error::new(Kind::Misuse, "the configuration repeats a TLS cipher suite"));
        }
        if let Some(list) = ALL_CIPHER_SUITES.windows(order.len()).find(|list| {
            list.iter()
                .map(|suite| CipherSuite(suite.common.suite))
                .eq(order.iter().copied())
        }) {
            return Ok(Cow::Borrowed(list));
        }
        let mut list = Vec::new();
        list.try_reserve_exact(order.len())
            .map_err(|_| Error::new(Kind::Overload, "cannot allocate the TLS cipher suite list"))?;
        for suite in order {
            let selected = ALL_CIPHER_SUITES
                .iter()
                .find(|entry| entry.common.suite == suite.0)
                .ok_or(Error::new(
                    Kind::Unsupported,
                    "the provider lacks a requested TLS cipher suite",
                ))?;
            list.push(*selected);
        }
        Ok(Cow::Owned(list))
    }
}

/// The key exchanges this end permits. Certificate authentication has its own policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyExchangeProfile {
    /// Prefer X25519MLKEM768, then X25519, then P-256. The client sends a P-256 share only on request.
    /// The server requests the hybrid share if the client lists the hybrid group without its share.
    #[default]
    Default,
    /// Require X25519MLKEM768. A classical-only peer cannot complete the handshake.
    Strict,
    /// Use only X25519 for this configuration.
    Classical,
}

impl KeyExchangeProfile {
    /// The reason to report if the handshake selects a classical group.
    pub(super) fn if_classical(self, default: ClassicalSelection) -> Option<ClassicalSelection> {
        match self {
            Self::Default => Some(default),
            Self::Strict => None,
            Self::Classical => Some(ClassicalSelection::ExplicitProfile),
        }
    }
}

/// Why the authenticated handshake selected a classical key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassicalSelection {
    /// The server selected a classical group from this client's offer of hybrid and classical groups.
    PeerSelected,
    /// This default server received a client offer without X25519MLKEM768.
    NoHybridOffer,
    /// The caller explicitly configured this end to use only X25519.
    ExplicitProfile,
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::X25519_MLKEM768 => f.write_str("X25519MLKEM768"),
            Self::X25519 => f.write_str("X25519"),
            Self::SECP256R1 => f.write_str("P-256"),
            Self(code) => write!(f, "0x{code:04x}"),
        }
    }
}
