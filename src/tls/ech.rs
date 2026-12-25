//! Encrypted Client Hello of a client (RFC 9849): the offer of a configuration, and the next attempt
//! after a server rejected the offer.

use std::sync::{Arc, OnceLock};

use rscrypto_rustls::hpke::X25519HkdfSha256Aes128Gcm;
use rstypes::capacity::{Budget, Permit};
use rustls::client::EchConfig;
use rustls::crypto::hpke::Hpke;
use rustls::error::RejectedEch;
use rustls::pki_types::EchConfigListBytes;

use super::{ClientConfig, Entropy, Report, SCOPED, configuration};
use crate::drive::{Error, Kind};

/// The one HPKE suite of a client, which RFC 9849, section 9, requires: DHKEM(X25519, HKDF-SHA256),
/// HKDF-SHA256, and AES-128-GCM.
static SCOPED_SUITE: X25519HkdfSha256Aes128Gcm = X25519HkdfSha256Aes128Gcm::new(&SCOPED);

/// The offer of a configuration, which each of its connections shares.
pub(super) struct Offer {
    /// The configuration with no offer.
    base: ClientConfig,
    /// Whether a server gave the offer when it rejected another one.
    retry: bool,
    /// The answer of the first server that rejected the offer: its configurations with their
    /// charge, or `None` when it turned Encrypted Client Hello off.
    answer: OnceLock<Option<(EchConfigListBytes<'static>, Permit)>>,
}

impl Offer {
    /// Keeps the answer of a server that rejected the offer. A budget that cannot pay for it keeps
    /// none, so there is no retry.
    pub(super) fn rejected(&self, rejected: &RejectedEch, budget: &Budget) {
        let answer = (rejected.retry_configs())
            .filter(|list| is_known(list))
            .map(|list| budget.reserve(list.len() as u64).map(|charge| (list, charge)))
            .transpose();
        if let Ok(answer) = answer {
            let _first = self.answer.set(answer);
        }
    }
}

/// Whether `list` has a configuration of the version of RFC 9849.
fn is_known(list: &[u8]) -> bool {
    let mut rest = list.get(2..).unwrap_or_default();
    while let Some(([version @ .., high, low], next)) = rest.split_first_chunk::<4>() {
        if *version == [0xfe, 0x0d] {
            return true;
        }
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        rest = next.get(len..).unwrap_or_default();
    }
    false
}

/// The first configuration of `list` that a client can use with `suite`.
fn usable(list: EchConfigListBytes<'_>, suite: &'static dyn Hpke) -> Result<EchConfig, Error> {
    EchConfig::new(list, &[suite]).map_err(|_| {
        Error::new(
            Kind::Unsupported,
            "the list has no ECH configuration that this client can use",
        )
    })
}

/// Whether a client can use a configuration of `list`.
#[cfg(feature = "dns")]
pub(crate) fn is_usable(list: &[u8]) -> bool {
    usable(list.into(), &SCOPED_SUITE).is_ok()
}

impl ClientConfig {
    /// This configuration for the servers that published `list`, an ECHConfigList: the
    /// [`ech`](crate::client::select::Endpoint::ech) parameter of an HTTPS record, or a PEM file. Each
    /// connection encrypts its ClientHello, so the network sees the public name of the ECH
    /// configuration and not the name of the server (RFC 9849).
    /// [`Negotiated::ech_accepted`](super::Negotiated::ech_accepted) says that the server accepted it.
    ///
    /// The new configuration shares the sessions of this one. The encryption uses X25519, which is
    /// classical, also with a hybrid key exchange.
    ///
    /// Refuses with [`Kind::Unsupported`] a list with no configuration that a client can use: use
    /// this configuration then, and the network sees the name of the server.
    pub fn with_ech<'a>(&self, list: impl Into<EchConfigListBytes<'a>>) -> Result<Self, Error> {
        self.offering(list.into(), false)
    }

    /// The configuration of the next attempt, after a server rejected the Encrypted Client Hello of a
    /// connection of this one: the connection failed with [`Kind::Trust`]. The server proved its
    /// public name, and answered with its present ECH configurations, or turned Encrypted Client
    /// Hello off. In the second case the next attempt shows the network the name of the server.
    ///
    /// Gives `None` when no server rejected it, and when there is no next attempt: a server also
    /// rejected the configurations of the last answer, or this client can use none of the new ones.
    /// Report the error then, and connect with no other configuration (RFC 9849, section 6.1.6).
    #[must_use]
    pub fn ech_retry(&self) -> Option<Self> {
        let offer = self.report.ech.as_ref()?;
        match offer.answer.get()? {
            None => Some(offer.base.clone()),
            Some(_) if offer.retry => None,
            Some((list, _)) => self.offering(list.as_ref().into(), true).ok(),
        }
    }

    fn offering(&self, list: EchConfigListBytes<'_>, retry: bool) -> Result<Self, Error> {
        let base = self.report.ech.as_ref().map_or(self, |offer| &offer.base);
        let suite: &'static dyn Hpke = match base.entropy.entropy {
            Entropy::Seeded(_) => &SCOPED_SUITE,
            #[cfg(all(feature = "os-entropy", not(all(target_family = "wasm", target_os = "unknown"))))]
            Entropy::System => rscrypto_rustls::hpke::X25519_HKDF_SHA256_AES_128_GCM,
        };
        let from = &base.config;
        let mut config =
            rustls::ClientConfig::builder_with_details(Arc::clone(from.provider()), Arc::clone(&base.clock))
                .with_ech(usable(list, suite)?.into())
                .dangerous()
                .with_custom_certificate_verifier(Arc::clone(from.verifier()))
                .with_client_credential_resolver(Arc::clone(from.resolver()))
                .map_err(|error| configuration(&error))?;
        config.alpn_protocols.clone_from(&from.alpn_protocols);
        config.enable_secret_extraction = from.enable_secret_extraction;
        config.key_log = Arc::clone(&from.key_log);
        config.resumption = from.resumption.clone();
        let mut quic = config.clone();
        quic.enable_early_data = base.quic.enable_early_data;
        Ok(Self {
            config: Arc::new(config),
            quic: Arc::new(quic),
            report: Report {
                ech: Some(Arc::new(Offer {
                    base: base.clone(),
                    retry,
                    answer: OnceLock::new(),
                })),
                ..base.report.clone()
            },
            ..base.clone()
        })
    }
}
