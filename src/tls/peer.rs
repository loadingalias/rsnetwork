//! What the end-entity certificate of a peer says: the key algorithm that signed its handshake, and
//! the end of its validity. The trust roots or the host verified the certificate, so its DER is well
//! formed.

use core::time::Duration;

use rustls::pki_types::{UnixTime, alg_id};

use super::Authentication;

/// The key algorithm of the certificate `der`: the AlgorithmIdentifier of its
/// subjectPublicKeyInfo (RFC 5280, section 4.1), or `None` for another algorithm.
pub(super) fn authentication(der: &[u8]) -> Option<Authentication> {
    let (_, subject) = element(validity(der)?, SEQUENCE)?;
    let (_, key) = element(subject, SEQUENCE)?;
    let (key, _) = element(key, SEQUENCE)?;
    let (algorithm, _) = element(key, SEQUENCE)?;
    [
        (alg_id::ECDSA_P256, Authentication::EcdsaP256),
        (alg_id::ECDSA_P384, Authentication::EcdsaP384),
        (alg_id::ED25519, Authentication::Ed25519),
        (alg_id::RSA_ENCRYPTION, Authentication::Rsa),
        (alg_id::ML_DSA_44, Authentication::MlDsa44),
        (alg_id::ML_DSA_65, Authentication::MlDsa65),
        (alg_id::ML_DSA_87, Authentication::MlDsa87),
    ]
    .into_iter()
    .find_map(|(id, authentication)| (id.as_ref() == algorithm).then_some(authentication))
}

/// The last second in which the certificate `der` is valid, or `None` for a time in another form
/// than the one of RFC 5280, section 4.1.2.5.
pub(super) fn not_after(der: &[u8]) -> Option<UnixTime> {
    let (validity, _) = element(validity(der)?, SEQUENCE)?;
    let (_, end) = element(validity, *validity.first()?)?;
    let (end, _) = element(end, *end.first()?)?;
    time(end)
}

/// The certificate `der` from its validity on.
fn validity(der: &[u8]) -> Option<&[u8]> {
    let (certificate, _) = element(der, SEQUENCE)?;
    let (mut tbs, _) = element(certificate, SEQUENCE)?;
    // The version is explicit and optional.
    if tbs.first() == Some(&VERSION) {
        tbs = element(tbs, VERSION)?.1;
    }
    // The serial number, the signature algorithm, and the issuer.
    for tag in [INTEGER, SEQUENCE, SEQUENCE] {
        tbs = element(tbs, tag)?.1;
    }
    Some(tbs)
}

/// The time of `text`: `YYMMDDHHMMSSZ` for the years 1950 to 2049, or `YYYYMMDDHHMMSSZ`.
fn time(text: &[u8]) -> Option<UnixTime> {
    let digits = text.strip_suffix(b"Z")?;
    let century = match digits.len() {
        12 if digits < b"50".as_slice() => 2000,
        12 => 1900,
        14 => 0,
        _ => return None,
    };
    let number = digits.iter().try_fold(0, |number, digit| {
        digit.is_ascii_digit().then(|| 10 * number + i64::from(digit - b'0'))
    })?;
    let part = |unit: i64| number / unit % 100;
    // The year starts in March, so the leap day is its last day.
    let (year, month) = match (century + number / 10_000_000_000, part(100_000_000)) {
        (year, month @ 3..) => (year, month - 3),
        (year, month) => (year - 1, month + 9),
    };
    // Day 1 is 0000-03-01, and day 719,469 is 1970-01-01.
    let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + part(1_000_000) - 719_469;
    let seconds = ((days * 24 + part(10_000)) * 60 + part(100)) * 60 + part(1);
    Some(UnixTime::since_unix_epoch(Duration::from_secs(
        seconds.try_into().ok()?,
    )))
}

const INTEGER: u8 = 0x02;
const SEQUENCE: u8 = 0x30;
/// The explicit tag 0 of the version of a certificate.
const VERSION: u8 = 0xa0;

/// Splits the DER element with `tag` at the start of `bytes`: its content, and the bytes after
/// it. A length takes at most 4 bytes.
fn element(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    if first != tag {
        return None;
    }
    let (&len, rest) = rest.split_first()?;
    let (len, rest) = match len {
        0..=0x7f => (usize::from(len), rest),
        0x81..=0x84 => {
            let (digits, rest) = rest.split_at_checked(usize::from(len & 0x7f))?;
            let len = digits.iter().fold(0_u32, |len, &digit| (len << 8) | u32::from(digit));
            (usize::try_from(len).ok()?, rest)
        }
        _ => return None,
    };
    rest.split_at_checked(len)
}

#[cfg(test)]
mod tests {
    use super::time;

    /// The expected values come from `date -u`.
    #[test]
    fn a_time_of_a_certificate_is_its_second_since_1970() {
        for (text, seconds) in [
            ("991231235959Z", Some(946_684_799)),
            ("270301000000Z", Some(1_803_859_200)),
            ("280101000000Z", Some(1_830_297_600)),
            ("280229235959Z", Some(1_835_481_599)),
            ("20500101000000Z", Some(2_524_608_000)),
            ("00000101000000Z", None),
            ("2801010000Z", None),
            ("28010100000+Z", None),
        ] {
            assert_eq!(time(text.as_bytes()).map(|time| time.as_secs()), seconds, "{text}");
        }
    }
}
