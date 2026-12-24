//! The host trust profile for the tests of the core. Its service must trust `tls/host-ca.der`. On
//! macOS, two calls of Security.framework pass through this test binary, which adds that root to
//! each evaluation and keeps the permission for network requests. No trust setting of the user
//! changes. On Windows, `trust/run.ps1` adds the root to the `ROOT` store of an ephemeral host.

use std::sync::mpsc::{self, Receiver};

use rsnetwork::tls::{Evaluation, HostService, HostTrust};

pub(crate) const INTERMEDIATE: &[u8] = include_bytes!("../tls/host-intermediate.der");
/// A leaf for `server.test`.
pub(crate) const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../tls/host-server.der"),
    include_bytes!("../tls/host-server.key.der"),
);

pub(crate) const SERVICE: HostService = cfg_select! {
    target_os = "macos" => HostService::SecurityFramework,
    target_os = "windows" => HostService::CryptoApi,
};

/// The profile, and its evaluations, which run when the test calls them.
pub(crate) fn held() -> (HostTrust, Receiver<Evaluation>) {
    let (submit, evaluations) = mpsc::channel();
    let trust = HostTrust::new(move |evaluation| {
        submit.send(evaluation).unwrap();
        Ok(())
    });
    (trust.unwrap(), evaluations)
}

/// The profile whose evaluations run in the turn that asks for them.
pub(crate) fn immediate() -> HostTrust {
    HostTrust::new(|evaluation| {
        evaluation.run();
        Ok(())
    })
    .unwrap()
}

#[cfg(target_os = "macos")]
pub(crate) mod service {
    #![expect(
        unsafe_code,
        reason = "the linker resolves the calls of the product to these functions, which call the framework"
    )]

    use core::ffi::{CStr, c_char, c_void};
    use core::sync::atomic::{AtomicU8, Ordering};
    use core::{mem, ptr};

    type Object = *const c_void;

    /// Whether the last evaluation of this process permitted network requests: 0 or 1.
    pub(crate) static FETCH: AtomicU8 = AtomicU8::new(u8::MAX);

    const ROOT: &[u8] = include_bytes!("../tls/host-ca.der");

    unsafe extern "C" {
        fn dlsym(handle: *const c_void, name: *const c_char) -> *const c_void;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCertificateCreateWithData(allocator: Object, data: Object) -> Object;
        fn SecTrustSetAnchorCertificates(trust: Object, anchors: Object) -> i32;
        fn SecTrustSetAnchorCertificatesOnly(trust: Object, only: u8) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDataCreate(allocator: Object, bytes: *const u8, length: isize) -> Object;
        fn CFArrayCreate(allocator: Object, values: *const Object, count: isize, callbacks: Object) -> Object;
        static kCFTypeArrayCallBacks: c_void;
    }

    /// The function `name` of the framework.
    ///
    /// # Safety
    ///
    /// `F` is the type of that function.
    unsafe fn framework<F>(name: &CStr) -> F {
        // `RTLD_NEXT`: the first definition after this binary.
        const NEXT: Object = ptr::without_provenance(usize::MAX);
        // SAFETY: the caller gives the type, and the assertion refuses a missing function.
        unsafe {
            let function = dlsym(NEXT, name.as_ptr());
            assert!(!function.is_null(), "{name:?}");
            mem::transmute_copy(&function)
        }
    }

    /// Adds the test root to the anchors of the new trust object.
    ///
    /// # Safety
    ///
    /// The contract is the one of the framework.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn SecTrustCreateWithCertificates(chain: Object, policy: Object, trust: *mut Object) -> i32 {
        // SAFETY: the product gives live objects and a writable output. The root and its array
        // stay for the life of the process.
        unsafe {
            let create = framework::<unsafe extern "C" fn(Object, Object, *mut Object) -> i32>(
                c"SecTrustCreateWithCertificates",
            );
            let created = create(chain, policy, trust);
            let data = CFDataCreate(ptr::null(), ROOT.as_ptr(), ROOT.len().cast_signed());
            let root = SecCertificateCreateWithData(ptr::null(), data);
            let roots = CFArrayCreate(ptr::null(), &raw const root, 1, &raw const kCFTypeArrayCallBacks);
            assert_eq!(SecTrustSetAnchorCertificates(*trust, roots), 0);
            assert_eq!(SecTrustSetAnchorCertificatesOnly(*trust, 0), 0);
            created
        }
    }

    /// Keeps the permission in [`FETCH`].
    ///
    /// # Safety
    ///
    /// The contract is the one of the framework.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn SecTrustSetNetworkFetchAllowed(trust: Object, allow: u8) -> i32 {
        FETCH.store(allow, Ordering::Relaxed);
        // SAFETY: the product gives a live trust object.
        unsafe { framework::<unsafe extern "C" fn(Object, u8) -> i32>(c"SecTrustSetNetworkFetchAllowed")(trust, allow) }
    }
}
