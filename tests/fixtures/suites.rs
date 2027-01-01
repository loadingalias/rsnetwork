//! The client offer, server policy and required result on both TLS transports.

use rsnetwork::tls::{CipherSuite, Profile};

pub(super) fn cases() -> [(Profile<'static>, Profile<'static>, Option<CipherSuite>); 7] {
    const AES128: CipherSuite = CipherSuite::AES_128_GCM_SHA256;
    const AES256: CipherSuite = CipherSuite::AES_256_GCM_SHA384;
    const CHACHA: CipherSuite = CipherSuite::CHACHA20_POLY1305_SHA256;
    let default = Profile::default();
    let ordered = |suites| Profile {
        cipher_suites: Some(suites),
        ..default
    };
    [
        (ordered(&[AES128]), default, Some(AES128)),
        (default, default, Some(AES256)),
        (ordered(&[CHACHA, AES128]), default, Some(CHACHA)),
        (default, ordered(&[CHACHA, AES256]), Some(CHACHA)),
        (default, ordered(&[CHACHA, AES256, AES128]), Some(CHACHA)),
        (
            ordered(&[CHACHA, AES128]),
            ordered(&[AES256, AES128, CHACHA]),
            Some(AES128),
        ),
        (ordered(&[AES128]), ordered(&[AES256]), None),
    ]
}
