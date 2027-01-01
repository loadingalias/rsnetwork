//! The explicit host trust profile: the trust service of the operating system verifies the chain
//! of a server with its own cryptography, and rscrypto verifies the signature of the handshake.
//!
//! The handshake stops at the chain. It gives an [`Evaluation`] to the blocking service of the
//! host, and goes on with the verdict.

use core::fmt;
use core::hash::Hasher;
use core::iter;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rstypes::capacity::{Budget, Permit};
use rustls::client::danger::{HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput};
use rustls::client::verify_server_name;
use rustls::crypto::{Identity, SignatureScheme, VerifiedIdentity, verify_tls13_signature};
use rustls::error::{CertificateError, OtherError, PeerMisbehaved};
use rustls::pki_types::UnixTime;
use rustls::server::ParsedCertificate;
use rustls::{ClientSide, Transport, VerifyPeerIdentity};

use super::peer;
use crate::drive::{Error, Kind};
use crate::host::try_copy;
use crate::time::{Deadline, Instant};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "macos")]
use macos::evaluate;
#[cfg(target_os = "windows")]
use windows::evaluate;

/// The trust service of this target, or `None`.
const SERVICE: Option<HostService> = cfg_select! {
    target_os = "macos" => Some(HostService::SecurityFramework),
    target_os = "windows" => Some(HostService::CryptoApi),
    _ => None,
};

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn evaluate(_: &Check) -> Verdict {
    Err(refusal(NO_SERVICE))
}

const NO_SERVICE: Error = Error::new(
    Kind::Unsupported,
    "this target has no host trust service: use the anchors of the system or your roots",
);
const NO_ROOM: Error = Error::new(
    Kind::Overload,
    "the budget or the memory refused an evaluation of the host trust service",
);
const ABANDONED: Error = Error::new(
    Kind::Cancelled,
    "the host dropped an evaluation of its trust service before it ran",
);
const LATE: Error = Error::new(
    Kind::Deadline,
    "the host trust service gave no verdict before the deadline of its retrieval",
);
const NO_CLOCK: Error = Error::new(
    Kind::Unsupported,
    "the retrieval of host trust has a deadline, and the host has no clock",
);

/// A trust service of an operating system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostService {
    /// `SecTrust` of Security.framework, on macOS.
    SecurityFramework,
    /// The certificate chain engine of CryptoAPI, on Windows.
    CryptoApi,
}

/// The explicit host trust profile of a client, for [`Trust::Host`](super::Trust::Host): the trust
/// service of the operating system verifies each chain, with its own cryptography and with the
/// policy of the platform. rscrypto verifies only the signature of the handshake.
///
/// Nothing selects this profile but the caller: it is no default, and no fallback after a failure.
/// It gives classical authentication only, because the services verify no ML-DSA chain. The
/// certificate must name the server in its subject alternative names, on each target.
///
/// The service can block, for example on a call to the trust daemon of the system. So each
/// evaluation runs on the blocking service of the host. The bindings make the profile from theirs,
/// for example with `Blocking::host_trust` of `rsnetwork-tokio`.
#[derive(Clone)]
pub struct HostTrust {
    service: HostService,
    submit: Arc<Submit>,
    retrieval: Option<Duration>,
}

type Submit = dyn Fn(Evaluation) -> Result<(), Error> + Send + Sync;

impl HostTrust {
    /// The profile whose evaluations go to `submit`, with no retrieval. Refuses with
    /// [`Kind::Unsupported`] on a target with no [`HostService`].
    ///
    /// `submit` gives the [`Evaluation`] to a thread that can block, and returns at once. It
    /// bounds the evaluations that wait and run together. An error of `submit` ends the handshake
    /// with that error, so a full service gives [`Kind::Overload`].
    pub fn new(submit: impl Fn(Evaluation) -> Result<(), Error> + Send + Sync + 'static) -> Result<Self, Error> {
        Ok(Self {
            service: SERVICE.ok_or(NO_SERVICE)?,
            submit: Arc::new(submit),
            retrieval: None,
        })
    }

    /// Permits the network requests of the service: intermediate certificates that the server did
    /// not send, revocation status, and new roots. Without this call, the service uses only what
    /// the server sent and what the host has.
    ///
    /// Each evaluation then has `timeout`. After it, the handshake ends with [`Kind::Deadline`],
    /// and the evaluation keeps its place on the blocking service until the operating system
    /// returns.
    #[must_use]
    pub fn with_retrieval(self, timeout: Duration) -> Self {
        Self {
            retrieval: Some(timeout),
            ..self
        }
    }

    pub(super) const fn service(&self) -> HostService {
        self.service
    }

    /// Whether an evaluation has a deadline.
    pub(super) const fn timed(&self) -> bool {
        self.retrieval.is_some()
    }

    /// Submits the chain that the server presented in `state`.
    pub(super) fn ask<T: Transport>(
        &self,
        state: &VerifyPeerIdentity<ClientSide, T>,
        budget: &Budget,
        now: Option<Instant>,
    ) -> Result<Pending, rustls::Error> {
        let deadline = match (self.retrieval, now) {
            (None, _) => None,
            (Some(_), None) => return Err(refusal(NO_CLOCK)),
            (Some(timeout), Some(now)) => {
                let never = Instant::new(now.domain(), u64::MAX);
                Some(Deadline::at(now.checked_add(timeout).unwrap_or(never)))
            }
        };
        let presented = state.presented_identity()?;
        let name = presented.server_name.to_str();
        let check = Check::new(
            presented.identity,
            name.trim_end_matches('.'),
            (presented.now, self.retrieval),
            budget,
        )?;
        (self.submit)(Evaluation(Arc::clone(&check))).map_err(refusal)?;
        Ok(Pending { check, deadline })
    }
}

impl fmt::Debug for HostTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostTrust")
            .field("service", &self.service)
            .field("retrieval", &self.retrieval)
            .finish_non_exhaustive()
    }
}

/// The decision of the trust service on a chain, or the reason that there is none.
pub(crate) type Verdict = Result<(), rustls::Error>;

/// A refusal that ends the handshake with `error`, after the alert of a certificate that this end
/// could not process. [`super::refused`] gives `error` back.
fn refusal(error: Error) -> rustls::Error {
    CertificateError::Other(OtherError::new(error)).into()
}

/// A chain that waits for the trust service of the host. [`HostTrust::new`] gives it to the
/// blocking service.
///
/// An evaluation that drops before it ran ends its handshake with [`Kind::Cancelled`].
#[must_use]
pub struct Evaluation(Arc<Check>);

impl Evaluation {
    /// Asks the trust service on this thread, which can block, and wakes the connection. When the
    /// connection is gone, it asks nothing.
    pub fn run(self) {
        if Arc::strong_count(&self.0) > 1 {
            self.0.settle(evaluate(&self.0));
        }
    }
}

impl Drop for Evaluation {
    fn drop(&mut self) {
        self.0.settle(Err(refusal(ABANDONED)));
    }
}

impl fmt::Debug for Evaluation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Evaluation").finish_non_exhaustive()
    }
}

/// One evaluation, which the connection and the blocking job share.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows")),
    expect(dead_code, reason = "only a trust service reads the chain")
)]
struct Check {
    /// The DER of each certificate, the end-entity certificate first.
    chain: Vec<Vec<u8>>,
    /// The DNS name or the IP address of the server.
    name: String,
    now: UnixTime,
    /// The time for network requests, or `None` when there are none.
    retrieval: Option<Duration>,
    answer: Mutex<Answer>,
    _charge: Permit,
}

#[derive(Default)]
struct Answer {
    verdict: Option<Verdict>,
    waker: Option<Waker>,
}

impl Check {
    fn new(
        identity: &Identity<'_>,
        name: &str,
        (now, retrieval): (UnixTime, Option<Duration>),
        budget: &Budget,
    ) -> Result<Arc<Self>, rustls::Error> {
        let Identity::X509(presented) = identity else {
            return Err(CertificateError::BadEncoding.into());
        };
        let refused = || refusal(NO_ROOM);
        let certificates = || iter::once(&presented.end_entity).chain(&presented.intermediates);
        let size = size_of::<Self>()
            + 2 * size_of::<usize>()
            + name.len()
            + certificates()
                .map(|der| size_of::<Vec<u8>>() + der.len())
                .sum::<usize>();
        let charge = budget.reserve(size as u64).map_err(|_| refused())?;
        let mut chain = Vec::new();
        chain.try_reserve_exact(certificates().count()).map_err(|_| refused())?;
        for der in certificates() {
            chain.push(try_copy(der).map_err(|_| refused())?);
        }
        Arc::try_new(Self {
            chain,
            name: name.to_owned(),
            now,
            retrieval,
            answer: Mutex::default(),
            _charge: charge,
        })
        .map_err(|_| refused())
    }

    fn answer(&self) -> MutexGuard<'_, Answer> {
        self.answer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps the first verdict, and wakes the connection.
    fn settle(&self, verdict: Verdict) {
        let mut answer = self.answer();
        answer.verdict.get_or_insert(verdict);
        let waker = answer.waker.take();
        drop(answer);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The wait of a handshake for its verdict.
pub(crate) struct Pending {
    check: Arc<Check>,
    /// The end of the wait for an evaluation with retrieval.
    pub(crate) deadline: Option<Deadline>,
}

impl Pending {
    /// The verdict, when it came or the deadline passed.
    pub(super) fn verdict(&self, now: Option<Instant>) -> Poll<Verdict> {
        if let Some(verdict) = &self.check.answer().verdict {
            return Poll::Ready(verdict.clone());
        }
        match (self.deadline, now) {
            (Some(deadline), Some(now)) if deadline.is_reached(now) != Ok(false) => Poll::Ready(Err(refusal(LATE))),
            _ => Poll::Pending,
        }
    }

    /// Ready when the verdict came. Else the task of `cx` wakes when it comes.
    pub(crate) fn poll(&self, cx: &Context<'_>) -> Poll<()> {
        let mut answer = self.check.answer();
        if answer.verdict.is_some() {
            return Poll::Ready(());
        }
        match &mut answer.waker {
            Some(waker) => waker.clone_from(cx.waker()),
            None => answer.waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}

/// The identity that rustls goes on with after `verdict` on the chain of `state`.
///
/// The service checked the name too, but the SSL policy of Windows takes it from the subject of a
/// certificate with no alternative name, which a client must not do (RFC 9110, section 4.3.4).
pub(crate) fn verified<T: Transport>(
    state: &VerifyPeerIdentity<ClientSide, T>,
    verdict: Verdict,
) -> Result<VerifiedIdentity<'static>, rustls::Error> {
    verdict?;
    let presented = state.presented_identity()?;
    let Identity::X509(chain) = presented.identity else {
        return Err(CertificateError::BadEncoding.into());
    };
    verify_server_name(&ParsedCertificate::try_from(&chain.end_entity)?, presented.server_name)?;
    // The service gives no end of its verdict. So a session of this connection ends with the
    // certificate of the server, and at once when this end cannot read its date.
    let end = peer::not_after(&chain.end_entity).unwrap_or(presented.now);
    Ok(VerifiedIdentity::assertion(presented.identity.clone(), Some(end)))
}

/// The signatures that a client with host trust offers to verify: the classical ones that each
/// service verifies in a chain.
const SCHEMES: [SignatureScheme; 8] = [
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// What a configuration with host trust gives to rustls: rscrypto verifies the signature of the
/// handshake. The verdict on a chain never comes from here, so a chain refuses.
#[derive(Debug)]
pub(super) struct Signatures;

const UNOFFERED: PeerMisbehaved = PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme;

impl ServerVerifier for Signatures {
    fn verify_identity<'a>(&self, _: &ServerIdentity<'a, '_>) -> Result<VerifiedIdentity<'a>, rustls::Error> {
        Err(CertificateError::ApplicationVerificationFailure.into())
    }

    /// The provider has no TLS 1.2 suite.
    fn verify_tls12_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(UNOFFERED.into())
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if !SCHEMES.contains(&input.signature.scheme) {
            return Err(UNOFFERED.into());
        }
        verify_tls13_signature(input, &rscrypto_rustls::verify::SUPPORTED_ALGORITHMS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SCHEMES.to_vec()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    /// Each configuration has its own session store, so its sessions need no hash.
    fn hash_config(&self, _: &mut dyn Hasher) {}
}
