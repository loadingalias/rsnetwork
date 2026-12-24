//! The certificate chain engine of CryptoAPI evaluates the chain of a server, with the flags that
//! Microsoft advises for a TLS client.
#![expect(
    unsafe_code,
    reason = "an evaluation owns each object that it creates, and frees it before it returns"
)]

use core::ffi::{c_char, c_void};
use core::mem::DropGuard;
use core::ptr;

use rustls::error::CertificateError;

use super::{Check, NO_ROOM, Verdict, refusal};
use crate::tls::anchors::windows::{CertCloseStore, CertFreeCertificateContext, CertOpenStore, Context, Store};

type Object = *const c_void;

/// The seconds from the epoch of a `FILETIME`, 1601-01-01, to the Unix epoch.
const EPOCH: u64 = 11_644_473_600;

// wincrypt.h.
const STORE_MEMORY: *const c_char = ptr::without_provenance(2);
const POLICY_SSL: *const c_char = ptr::without_provenance(4);
const X509_ASN: u32 = 1;
const ADD_ALWAYS: u32 = 4;
const SERVER: u32 = 2;
/// The chain engine caches the end certificate, and checks its revocation in one time limit.
const CHECKS: u32 = CACHE_END_CERT | REVOCATION_CHECK_END_CERT | REVOCATION_ACCUMULATIVE_TIMEOUT;
const CACHE_END_CERT: u32 = 0x1;
const REVOCATION_CHECK_END_CERT: u32 = 0x1000_0000;
const REVOCATION_ACCUMULATIVE_TIMEOUT: u32 = 0x0800_0000;
/// No network request for an issuer, a root, or the revocation status.
const OFFLINE: u32 =
    CACHE_ONLY_URL_RETRIEVAL | DISABLE_AUTH_ROOT_AUTO_UPDATE | DISABLE_AIA | REVOCATION_CHECK_CACHE_ONLY;
const CACHE_ONLY_URL_RETRIEVAL: u32 = 0x4;
const DISABLE_AUTH_ROOT_AUTO_UPDATE: u32 = 0x100;
const DISABLE_AIA: u32 = 0x2000;
const REVOCATION_CHECK_CACHE_ONLY: u32 = 0x8000_0000;
/// A revocation status that the service cannot get refuses no chain.
const IGNORE_ALL_REV_UNKNOWN: u32 = 0xf00;

// winerror.h.
const EXPIRED: u32 = 0x800b_0101;
const UNTRUSTED_ROOT: u32 = 0x800b_0109;
const CHAINING: u32 = 0x800b_010a;
const REVOKED: u32 = 0x8009_2010;
const NAME_MISMATCH: u32 = 0x800b_010f;

/// `CTL_USAGE`.
#[repr(C)]
struct Usage {
    count: u32,
    oids: *const *const c_char,
}

/// `CERT_USAGE_MATCH`, where the kind 0 requires each usage.
#[repr(C)]
struct Match {
    kind: u32,
    usage: Usage,
}

/// `CERT_CHAIN_PARA`.
#[repr(C)]
struct ChainPara {
    size: u32,
    usage: Match,
    issuance: Match,
    retrieval_ms: u32,
    fresh: i32,
    freshness: u32,
    resync: Object,
    strong: Object,
    strong_flags: u32,
}

/// `SSL_EXTRA_CERT_CHAIN_POLICY_PARA`.
#[repr(C)]
struct SslPara {
    size: u32,
    kind: u32,
    ignored: u32,
    name: *const u16,
}

/// `CERT_CHAIN_POLICY_PARA`.
#[repr(C)]
struct PolicyPara {
    size: u32,
    flags: u32,
    extra: *const SslPara,
}

/// `CERT_CHAIN_POLICY_STATUS`.
#[repr(C)]
struct PolicyStatus {
    size: u32,
    error: u32,
    chain: i32,
    element: i32,
    extra: Object,
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertAddEncodedCertificateToStore(
        store: Store,
        encoding: u32,
        encoded: *const u8,
        len: u32,
        disposition: u32,
        cert: *mut *const Context,
    ) -> i32;
    fn CertGetCertificateChain(
        engine: Object,
        cert: *const Context,
        time: *const u64,
        store: Store,
        para: *const ChainPara,
        flags: u32,
        reserved: Object,
        chain: *mut Object,
    ) -> i32;
    fn CertFreeCertificateChain(chain: Object);
    fn CertVerifyCertificateChainPolicy(
        policy: *const c_char,
        chain: Object,
        para: *const PolicyPara,
        status: *mut PolicyStatus,
    ) -> i32;
}

/// The size that a structure starts with.
#[expect(
    clippy::cast_possible_truncation,
    reason = "each structure here has less than 100 bytes"
)]
const fn size<T>() -> u32 {
    size_of::<T>() as u32
}

pub(super) fn evaluate(check: &Check) -> Verdict {
    let none = || Match {
        kind: 0,
        usage: Usage {
            count: 0,
            oids: ptr::null(),
        },
    };
    let server_auth = c"1.3.6.1.5.5.7.3.1".as_ptr();
    let para = ChainPara {
        size: size::<ChainPara>(),
        usage: Match {
            kind: 0,
            usage: Usage {
                count: 1,
                oids: &raw const server_auth,
            },
        },
        issuance: none(),
        // This limits only the requests for the revocation status.
        retrieval_ms: check
            .retrieval
            .map_or(0, |limit| limit.as_millis().try_into().unwrap_or(u32::MAX)),
        fresh: 0,
        freshness: 0,
        resync: ptr::null(),
        strong: ptr::null(),
        strong_flags: 0,
    };
    let flags = CHECKS | if check.retrieval.is_none() { OFFLINE } else { 0 };
    // Windows is little-endian, so a `FILETIME` is one count of 100 ns.
    let time = check.now.as_secs().saturating_add(EPOCH).saturating_mul(10_000_000);
    let name: Vec<u16> = check.name.encode_utf16().chain([0]).collect();
    let ssl = SslPara {
        size: size::<SslPara>(),
        kind: SERVER,
        ignored: 0,
        name: name.as_ptr(),
    };
    let policy = PolicyPara {
        size: size::<PolicyPara>(),
        flags: IGNORE_ALL_REV_UNKNOWN,
        extra: &raw const ssl,
    };
    let mut status = PolicyStatus {
        size: size::<PolicyStatus>(),
        error: 0,
        chain: 0,
        element: 0,
        extra: ptr::null(),
    };
    // SAFETY: each pointer and length comes from a live value, and each structure has the layout
    // and the size of its header. Each object comes from the call that creates it, and lives until
    // its guard drops, after the last call that takes it. The null engine is the one of the user.
    unsafe {
        let store = CertOpenStore(STORE_MEMORY, 0, 0, 0, ptr::null());
        if store.is_null() {
            return Err(refusal(NO_ROOM));
        }
        let store = DropGuard::new(store, |store| {
            CertCloseStore(store, 0);
        });
        let mut server = None;
        for der in &check.chain {
            let length = u32::try_from(der.len()).map_err(|_| CertificateError::BadEncoding)?;
            let mut cert = ptr::null();
            if CertAddEncodedCertificateToStore(*store, X509_ASN, der.as_ptr(), length, ADD_ALWAYS, &raw mut cert) == 0
            {
                return Err(CertificateError::BadEncoding.into());
            }
            let cert = DropGuard::new(cert, |cert| {
                CertFreeCertificateContext(cert);
            });
            // The store keeps each certificate, so only the first one needs its context.
            server = server.or(Some(cert));
        }
        let Some(server) = server else {
            return Err(CertificateError::BadEncoding.into());
        };
        let mut chain = ptr::null();
        if CertGetCertificateChain(
            ptr::null(),
            *server,
            &raw const time,
            *store,
            &raw const para,
            flags,
            ptr::null(),
            &raw mut chain,
        ) == 0
        {
            return Err(refusal(NO_ROOM));
        }
        let chain = DropGuard::new(chain, |chain| CertFreeCertificateChain(chain));
        if CertVerifyCertificateChainPolicy(POLICY_SSL, *chain, &raw const policy, &raw mut status) == 0 {
            return Err(refusal(NO_ROOM));
        }
    }
    Err(match status.error {
        0 => return Ok(()),
        // Windows gives this code also for a certificate that is not valid yet.
        EXPIRED => CertificateError::Expired,
        NAME_MISMATCH => CertificateError::NotValidForName,
        REVOKED => CertificateError::Revoked,
        UNTRUSTED_ROOT | CHAINING => CertificateError::UnknownIssuer,
        _ => CertificateError::ApplicationVerificationFailure,
    }
    .into())
}
