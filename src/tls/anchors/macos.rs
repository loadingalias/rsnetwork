//! Security.framework gives certificate data and trust settings. It never evaluates a chain.
#![expect(
    unsafe_code,
    reason = "the private reader owns each Copy result and borrows its members only during the read"
)]

use core::ffi::{CStr, c_char, c_void};
use core::{ptr, slice};

use super::native::{Decision, ENTRIES_MAX, MANY, Stores, UNREADABLE};
use super::{Anchors, Error, Source};

// SecTrustSettings.h lists the domains in order of precedence.
const USER: u32 = 0;
const ADMIN: u32 = 1;
const SYSTEM: u32 = 2;
const NO_TRUST_SETTINGS: i32 = -25263;
pub(in crate::tls) type Object = *const c_void;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecTrustSettingsCopyCertificates(domain: u32, out: *mut Object) -> i32;
    fn SecTrustSettingsCopyTrustSettings(cert: Object, domain: u32, out: *mut Object) -> i32;
    fn SecCertificateCopyData(cert: Object) -> Object;
    fn SecPolicyCopyProperties(policy: Object) -> Object;
    static kSecPolicyOid: Object;
    static kSecPolicyAppleSSL: Object;
    static kSecPolicyClient: Object;
    static kSecPolicyName: Object;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: Object);
    fn CFEqual(a: Object, b: Object) -> u8;
    fn CFArrayGetCount(array: Object) -> isize;
    fn CFArrayGetValueAtIndex(array: Object, index: isize) -> Object;
    fn CFDataGetLength(data: Object) -> isize;
    fn CFDataGetBytePtr(data: Object) -> *const u8;
    fn CFDictionaryGetValue(dict: Object, key: Object) -> Object;
    fn CFDictionaryGetCount(dict: Object) -> isize;
    fn CFNumberGetValue(number: Object, kind: isize, value: *mut i32) -> u8;
    fn CFStringCreateWithCString(allocator: Object, string: *const c_char, encoding: u32) -> Object;
    static kCFBooleanFalse: Object;
}

pub(in crate::tls) struct Owned(pub(in crate::tls) Object);

impl Owned {
    pub(in crate::tls) fn new(object: Object) -> Result<Self, Error> {
        (!object.is_null()).then_some(object).map(Self).ok_or(UNREADABLE)
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: only a non-null Create or Copy result enters Owned, once.
        unsafe { CFRelease(self.0) }
    }
}

pub(super) fn system() -> Result<Anchors, Error> {
    let mut stores = Stores::default();
    let mut certificates = ENTRIES_MAX;
    let mut rules = ENTRIES_MAX;
    for domain in [USER, ADMIN, SYSTEM] {
        let mut array = ptr::null();
        // SAFETY: both Copy calls take a domain and a writable output. The outer array
        // owns each certificate until the inner array and the DER copy have been read.
        unsafe {
            match SecTrustSettingsCopyCertificates(domain, &raw mut array) {
                NO_TRUST_SETTINGS => continue,
                0 => {}
                _ => return Err(UNREADABLE),
            }
            let array = Owned::new(array)?;
            for index in indices(&array, &mut certificates)? {
                let cert = CFArrayGetValueAtIndex(array.0, index);
                let mut settings = ptr::null();
                if SecTrustSettingsCopyTrustSettings(cert, domain, &raw mut settings) != 0 {
                    return Err(UNREADABLE);
                }
                let settings = Owned::new(settings)?;
                if let Some(decision) = decision(&settings, &mut rules)? {
                    let data = Owned::new(SecCertificateCopyData(cert))?;
                    let len = usize::try_from(CFDataGetLength(data.0)).map_err(|_| UNREADABLE)?;
                    if len == 0 {
                        return Err(UNREADABLE);
                    }
                    stores.add(slice::from_raw_parts(CFDataGetBytePtr(data.0), len), decision)?;
                }
            }
        }
    }
    stores.finish(Source::MacOS)
}

fn indices(array: &Owned, remaining: &mut usize) -> Result<core::ops::Range<isize>, Error> {
    // SAFETY: each caller passes a live array from SecTrustSettings.
    let count = unsafe { CFArrayGetCount(array.0) };
    *remaining = remaining
        .checked_sub(usize::try_from(count).map_err(|_| UNREADABLE)?)
        .ok_or(MANY)?;
    Ok(0..count)
}

/// The result and policy keys are CFSTR macros in SecTrustSettings.h.
fn key(name: &CStr) -> Result<Owned, Error> {
    // SAFETY: the C string is ASCII. A null allocator selects the default.
    unsafe { Owned::new(CFStringCreateWithCString(ptr::null(), name.as_ptr(), 0x0600)) }
}

fn decision(settings: &Owned, remaining: &mut usize) -> Result<Option<Decision>, Error> {
    let indices = indices(settings, remaining)?;
    // An empty array grants unconditional root trust. An absent result also means TrustRoot.
    if indices.is_empty() {
        return Ok(Some(Decision::Trust));
    }
    let result_key = key(c"kSecTrustSettingsResult")?;
    let policy_key = key(c"kSecTrustSettingsPolicy")?;
    let mut grant = None;
    for index in indices {
        // SAFETY: the settings array owns the dictionaries, their CFNumber results and
        // SecPolicy values. The copied policy properties own the values compared below.
        unsafe {
            let rule = CFArrayGetValueAtIndex(settings.0, index);
            let result = CFDictionaryGetValue(rule, result_key.0);
            let mut value = 1;
            if !result.is_null() && CFNumberGetValue(result, 3, &raw mut value) == 0 {
                return Err(UNREADABLE);
            }
            match value {
                3 => return Ok(Some(Decision::Deny)),
                4 => continue, // Unspecified.
                1 | 2 => {}    // TrustRoot or TrustAsRoot.
                _ => return Err(UNREADABLE),
            }
            // Never widen a grant restricted to an application, name or key use.
            let policy = CFDictionaryGetValue(rule, policy_key.0);
            if CFDictionaryGetCount(rule) != isize::from(!result.is_null()) + isize::from(!policy.is_null()) {
                continue;
            }
            if !policy.is_null() {
                let properties = Owned::new(SecPolicyCopyProperties(policy))?;
                let oid = CFDictionaryGetValue(properties.0, kSecPolicyOid);
                let client = CFDictionaryGetValue(properties.0, kSecPolicyClient);
                if oid.is_null()
                    || CFEqual(oid, kSecPolicyAppleSSL) == 0
                    || !CFDictionaryGetValue(properties.0, kSecPolicyName).is_null()
                    || (!client.is_null() && CFEqual(client, kCFBooleanFalse) == 0)
                {
                    continue;
                }
            }
            grant = Some(Decision::Trust);
        }
    }
    Ok(grant)
}
