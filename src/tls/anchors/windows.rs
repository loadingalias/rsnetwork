//! Read both logical stores without invoking the Windows chain engine or its root updates.
#![expect(
    unsafe_code,
    reason = "the reader owns each store and its enumeration cursor until the DER has been copied"
)]

use core::ffi::{CStr, c_char, c_void};
use core::mem::DropGuard;
use core::{ptr, slice};

use super::native::{Decision, MANY, Stores, UNREADABLE};
use super::{Anchors, Error, Source};

// wincrypt.h. Only the first three fields of CERT_CONTEXT are read.
#[repr(C)]
pub(in crate::tls) struct Context {
    encoding: u32,
    encoded: *const u8,
    len: u32,
}

pub(in crate::tls) type Store = *mut c_void;
const SYSTEM_W: *const c_char = ptr::without_provenance(10);
const CURRENT_USER: u32 = 0x10000;
const READ_ONLY: u32 = 0x8000;
const OPEN_EXISTING: u32 = 0x4000;
const NOT_FOUND: i32 = 0x8009_2004_u32.cast_signed();
const NO_MORE_FILES: i32 = 18;

#[link(name = "crypt32")]
unsafe extern "system" {
    pub(in crate::tls) fn CertOpenStore(
        provider: *const c_char,
        encoding: u32,
        crypt: usize,
        flags: u32,
        name: *const u16,
    ) -> Store;
    pub(in crate::tls) fn CertCloseStore(store: Store, flags: u32) -> i32;
    fn CertEnumCertificatesInStore(store: Store, previous: *const Context) -> *const Context;
    pub(in crate::tls) fn CertFreeCertificateContext(cert: *const Context) -> i32;
    fn CertGetValidUsages(
        count: u32,
        certs: *const *const Context,
        uses: *mut i32,
        oids: *mut *mut c_char,
        size: *mut u32,
    ) -> i32;
}

pub(super) fn system() -> Result<Anchors, Error> {
    // Current-user stores include the machine stores. A denial must precede every grant.
    let mut stores = Stores::default();
    for name in ["Disallowed", "ROOT"] {
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        // SAFETY: SYSTEM_W takes a terminated UTF-16 name. The store outlives the cursor.
        // Enumeration frees the previous cursor, even on failure. The guard frees it on
        // any earlier return. The encoded bytes belong to this cursor.
        unsafe {
            let store = CertOpenStore(SYSTEM_W, 0, 0, CURRENT_USER | READ_ONLY | OPEN_EXISTING, wide.as_ptr());
            if store.is_null() {
                return Err(UNREADABLE);
            }
            let store = DropGuard::new(store, |store| {
                CertCloseStore(store, 0);
            });
            let mut previous = ptr::null();
            loop {
                let current = CertEnumCertificatesInStore(*store, previous);
                if current.is_null() {
                    match std::io::Error::last_os_error().raw_os_error() {
                        Some(NOT_FOUND | NO_MORE_FILES) => break,
                        _ => return Err(UNREADABLE),
                    }
                }
                let cursor = DropGuard::new(current, |cert| {
                    CertFreeCertificateContext(cert);
                });
                let cert = &*current;
                if cert.encoded.is_null() || cert.len == 0 {
                    return Err(UNREADABLE);
                }
                let decision = if name == "ROOT" {
                    usage(current)?
                } else {
                    Decision::Deny
                };
                stores.add(slice::from_raw_parts(cert.encoded, cert.len as usize), decision)?;
                previous = DropGuard::dismiss(cursor);
            }
        }
    }
    stores.finish(Source::Windows)
}

/// Windows intersects the enhanced key uses in the certificate and the store property.
/// A count of -1 permits every use. Zero permits none.
fn usage(cert: *const Context) -> Result<Decision, Error> {
    // The array of pointers and its strings share this buffer.
    const WORDS: usize = 512;
    let mut oids = [ptr::null_mut(); WORDS];
    let mut size = u32::try_from(size_of_val(&oids)).map_err(|_| MANY)?;
    let mut count = 0;
    // SAFETY: the caller holds the live cursor. On success each of the first count pointers
    // addresses a terminated OID in the buffer. We read them before the buffer moves.
    unsafe {
        if CertGetValidUsages(1, &raw const cert, &raw mut count, oids.as_mut_ptr(), &raw mut size) == 0 {
            return Err(if size as usize > size_of_val(&oids) {
                MANY
            } else {
                UNREADABLE
            });
        }
        if count == -1 {
            return Ok(Decision::Trust);
        }
        for &oid in oids
            .get(..usize::try_from(count).map_err(|_| UNREADABLE)?)
            .ok_or(MANY)?
        {
            let oid = CStr::from_ptr(oid);
            if oid == c"1.3.6.1.5.5.7.3.1" || oid == c"2.5.29.37.0" {
                return Ok(Decision::Trust);
            }
        }
    }
    Ok(Decision::Deny)
}
