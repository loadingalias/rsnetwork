//! The ECHConfigList of a test, which each package can include.

/// A list of one ECH configuration with the X25519 public key `key` and the HPKE suite that RFC 9849
/// requires. A client pads the name of the server to `name_max` bytes, and shows `public_name`.
pub(crate) fn ech_list(key: [u8; 32], public_name: &str, name_max: u8) -> Vec<u8> {
    let name = u8::try_from(public_name.len()).unwrap();
    let contents = [
        // The identifier of the configuration, DHKEM(X25519, HKDF-SHA256), and the key.
        &[7, 0, 0x20, 0, 32][..],
        &key,
        // One suite: HKDF-SHA256 and AES-128-GCM.
        &[0, 4, 0, 1, 0, 1, name_max, name],
        public_name.as_bytes(),
        // No extension.
        &[0, 0],
    ]
    .concat();
    let len = u16::try_from(contents.len()).unwrap();
    [
        &(len + 4).to_be_bytes()[..],
        &[0xfe, 0x0d],
        &len.to_be_bytes(),
        &contents,
    ]
    .concat()
}
