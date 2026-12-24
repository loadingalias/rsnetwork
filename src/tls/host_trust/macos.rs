//! `SecTrust` of Security.framework evaluates the chain of a server.
#![expect(
    unsafe_code,
    reason = "an evaluation owns each object that it creates, and frees it before it returns"
)]

use core::ffi::c_void;
use core::mem::DropGuard;
use core::ptr;

use rustls::error::CertificateError;

use super::{Check, NO_ROOM, Verdict, refusal};
use crate::tls::anchors::macos::{Object, Owned};

/// `kCFStringEncodingUTF8`.
const UTF8: u32 = 0x0800_0100;
/// The seconds from the Unix epoch to the epoch of Core Foundation, 2001-01-01.
const EPOCH: f64 = 978_307_200.0;

// SecBase.h.
const HOST_NAME_MISMATCH: isize = -67602;
const EXPIRED: isize = -67818;
const REVOKED: isize = -67820;
const NOT_TRUSTED: isize = -67843;
const CREATE_CHAIN_FAILED: isize = -25318;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecCertificateCreateWithData(allocator: Object, data: Object) -> Object;
    fn SecPolicyCreateSSL(server: u8, hostname: Object) -> Object;
    fn SecTrustCreateWithCertificates(certificates: Object, policies: Object, trust: *mut Object) -> i32;
    fn SecTrustSetNetworkFetchAllowed(trust: Object, allow: u8) -> i32;
    fn SecTrustSetVerifyDate(trust: Object, date: Object) -> i32;
    fn SecTrustEvaluateWithError(trust: Object, error: *mut Object) -> bool;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDataCreate(allocator: Object, bytes: *const u8, length: isize) -> Object;
    fn CFStringCreateWithBytes(allocator: Object, bytes: *const u8, length: isize, encoding: u32, mark: u8) -> Object;
    fn CFDateCreate(allocator: Object, at: f64) -> Object;
    fn CFArrayCreateMutable(allocator: Object, capacity: isize, callbacks: Object) -> Object;
    fn CFArrayAppendValue(array: Object, value: Object);
    fn CFErrorGetCode(error: Object) -> isize;
    static kCFTypeArrayCallBacks: c_void;
}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

/// Owns `object`, the result of a Create call, or refuses when the system gave none.
fn owned(object: Object) -> Result<Owned, rustls::Error> {
    Owned::new(object).map_err(|_| refusal(NO_ROOM))
}

pub(super) fn evaluate(check: &Check) -> Verdict {
    // SAFETY: each pointer and length comes from a live slice, a null allocator is the default one,
    // and each object lives until its guard drops, after the last call that takes it. The array
    // and the trust object retain what they take. The pool pops last, on the thread that pushed it.
    unsafe {
        // The framework leaves temporary objects for the pool of the thread, which has none.
        let _pool = DropGuard::new(objc_autoreleasePoolPush(), |pool| objc_autoreleasePoolPop(pool));
        let chain = owned(CFArrayCreateMutable(ptr::null(), 0, &raw const kCFTypeArrayCallBacks))?;
        for der in &check.chain {
            let data = owned(CFDataCreate(ptr::null(), der.as_ptr(), der.len().cast_signed()))?;
            let certificate = SecCertificateCreateWithData(ptr::null(), data.0);
            if certificate.is_null() {
                return Err(CertificateError::BadEncoding.into());
            }
            CFArrayAppendValue(chain.0, owned(certificate)?.0);
        }
        let name = owned(CFStringCreateWithBytes(
            ptr::null(),
            check.name.as_ptr(),
            check.name.len().cast_signed(),
            UTF8,
            0,
        ))?;
        let policy = owned(SecPolicyCreateSSL(1, name.0))?;
        let mut trust = ptr::null();
        let created = SecTrustCreateWithCertificates(chain.0, policy.0, &raw mut trust);
        let trust = owned(trust)?;
        #[expect(
            clippy::cast_precision_loss,
            reason = "the date of a certificate is far below 2^53 seconds"
        )]
        let date = owned(CFDateCreate(ptr::null(), check.now.as_secs() as f64 - EPOCH))?;
        // The SSL policy permits network requests by default, so this call always runs.
        if created != 0
            || SecTrustSetNetworkFetchAllowed(trust.0, check.retrieval.is_some().into()) != 0
            || SecTrustSetVerifyDate(trust.0, date.0) != 0
        {
            return Err(refusal(NO_ROOM));
        }
        let mut error = ptr::null();
        if SecTrustEvaluateWithError(trust.0, &raw mut error) {
            return Ok(());
        }
        Err(match CFErrorGetCode(owned(error)?.0) {
            // macOS gives this code also for a certificate that is not valid yet.
            EXPIRED => CertificateError::Expired,
            HOST_NAME_MISMATCH => CertificateError::NotValidForName,
            REVOKED => CertificateError::Revoked,
            NOT_TRUSTED | CREATE_CHAIN_FAILED => CertificateError::UnknownIssuer,
            _ => CertificateError::ApplicationVerificationFailure,
        }
        .into())
    }
}
