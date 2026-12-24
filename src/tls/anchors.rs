//! The trust anchors of the operating system, read as data for the default trust profile.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;

use crate::drive::{Error, Kind};

#[cfg(target_os = "macos")]
pub(super) mod macos;
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod native;
#[cfg(target_os = "windows")]
pub(super) mod windows;
#[cfg(target_os = "macos")]
use macos::system;
#[cfg(target_os = "windows")]
use windows::system;

/// The most bytes that one read takes from the files or native stores: about twenty times the
/// bundle of a Linux distribution.
pub const ANCHOR_BYTES_MAX: u64 = 4 << 20;

/// The most entries of one `SSL_CERT_DIR` directory that a read looks at.
pub const DIRECTORY_ENTRIES_MAX: usize = 4096;

/// The bundle files of the Linux distributions, in the order of Go's `crypto/x509`. The read
/// takes the first one that exists.
#[cfg(target_os = "linux")]
const BUNDLES: [&str; 6] = [
    // Debian, Ubuntu, Gentoo, and Arch.
    "/etc/ssl/certs/ca-certificates.crt",
    // Fedora and RHEL 6.
    "/etc/pki/tls/certs/ca-bundle.crt",
    // openSUSE.
    "/etc/ssl/ca-bundle.pem",
    // OpenELEC.
    "/etc/pki/tls/cacert.pem",
    // CentOS and RHEL 7.
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    // Alpine.
    "/etc/ssl/cert.pem",
];

/// The trust anchors of the operating system, which [`Anchors::system`] reads as data. A client
/// configuration takes them with [`Trust::System`](super::Trust::System), and rscrypto verifies
/// each chain to one of them. Verification makes no network request.
///
/// Read them again to take a change of the system: build a new configuration from the new
/// anchors, and retire the connections of the old one
/// ([`Pool::retire`](crate::client::pool::Pool::retire)).
#[derive(Clone)]
pub struct Anchors {
    pub(super) roots: Arc<RootCertStore>,
    pub(super) source: Arc<Source>,
    ignored: usize,
}

/// Where the anchors of the system came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The macOS user, admin and system trust settings. A grant limited to one application,
    /// name or key use cannot supply a general TLS server anchor.
    MacOS,
    /// The Windows `ROOT` and `Disallowed` stores. Windows can download roots on demand.
    /// This reader uses only the certificates that are already present.
    Windows,
    /// The bundle file of the Linux distribution at this path. The tools of the distribution
    /// remove each distrusted root from it, for example `update-ca-certificates` on Debian and
    /// `update-ca-trust` on Fedora.
    Bundle(PathBuf),
    /// The file that `SSL_CERT_FILE` names, and the directories that `SSL_CERT_DIR` names. Either
    /// variable replaces the anchors of the system, as in OpenSSL. A directory gives only its
    /// files with hashed names, for example `5ad8a5d6.0`.
    Environment {
        /// The file of `SSL_CERT_FILE`.
        file: Option<PathBuf>,
        /// The directories of `SSL_CERT_DIR`.
        directories: Vec<PathBuf>,
    },
}

impl Anchors {
    /// Reads the trust anchors of the operating system. With `SSL_CERT_FILE` or `SSL_CERT_DIR`
    /// set, it reads only what they name. On Linux, it reads the first bundle file of the
    /// distribution that exists. On macOS, it reads the user, admin and system trust settings.
    /// On Windows, it reads the local contents of `ROOT` and `Disallowed`.
    ///
    /// It refuses with [`Kind::Unsupported`] when the target has no reader of its own anchors,
    /// or the system has no bundle, with [`Kind::Misuse`] when a file or a directory cannot be
    /// read, the native store is unreadable, a bundle is invalid, or no anchor remains.
    /// [`Kind::Overload`] means the source exceeds [`ANCHOR_BYTES_MAX`], a directory exceeds
    /// [`DIRECTORY_ENTRIES_MAX`], or the native stores exceed 4,096 certificates or rules.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    ///
    /// use rsnetwork::capacity::Budget;
    /// use rsnetwork::drive::Error;
    /// use rsnetwork::tls::{Anchors, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Resumption, Trust};
    ///
    /// fn client_config(budget: &Budget) -> Result<ClientConfig, Error> {
    ///     let anchors = Anchors::system()?;
    ///     ClientConfig::new(ClientOptions {
    ///         profile: Default::default(),
    ///         trust: Trust::System(&anchors),
    ///         identity: None,
    ///         protocols: &[b"h2", b"http/1.1"],
    ///         resumption: Resumption::Off,
    ///         budget,
    ///         clock: Arc::new(DefaultTimeProvider),
    ///         entropy: Entropy::System,
    ///         diagnostics: Default::default(),
    ///     })
    /// }
    /// ```
    pub fn system() -> Result<Self, Error> {
        let file = std::env::var_os("SSL_CERT_FILE").filter(|value| !value.is_empty());
        let directories: Vec<PathBuf> = std::env::var_os("SSL_CERT_DIR")
            .map(|value| {
                std::env::split_paths(&value)
                    .filter(|path| !path.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if file.is_none() && directories.is_empty() {
            return system();
        }
        let mut pem = Vec::new();
        let file = file.map(PathBuf::from);
        if let Some(file) = &file {
            append(file, &mut pem)?.ok_or(UNREADABLE)?;
        }
        for directory in &directories {
            append_hashed(directory, &mut pem)?;
        }
        Self::parse(&pem, Source::Environment { file, directories })
    }

    /// Where the anchors came from.
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The number of anchors.
    pub fn count(&self) -> usize {
        self.roots.len()
    }

    /// The number of certificates that the source holds but that cannot be an anchor, for
    /// example an old certificate with a syntax that WebPKI does not accept.
    pub fn ignored(&self) -> usize {
        self.ignored
    }

    fn parse(pem: &[u8], source: Source) -> Result<Self, Error> {
        let certificates = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::new(Kind::Misuse, "a trust bundle of the system is not valid PEM"))?;
        Self::from_der(certificates, source)
    }

    fn from_der(
        certificates: impl IntoIterator<Item = CertificateDer<'static>>,
        source: Source,
    ) -> Result<Self, Error> {
        let mut roots = RootCertStore::empty();
        let (_, ignored) = roots.add_parsable_certificates(certificates);
        if roots.is_empty() {
            return Err(Error::new(
                Kind::Misuse,
                "the trust bundles of the system hold no anchor",
            ));
        }
        Ok(Self {
            roots: Arc::new(roots),
            source: Arc::new(source),
            ignored,
        })
    }
}

impl core::fmt::Debug for Anchors {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Anchors")
            .field("source", &self.source)
            .field("count", &self.count())
            .field("ignored", &self.ignored)
            .finish()
    }
}

const UNREADABLE: Error = Error::new(
    Kind::Misuse,
    "a trust file or directory of `SSL_CERT_FILE` or `SSL_CERT_DIR` cannot be read",
);
const LARGE: Error = Error::new(
    Kind::Overload,
    "the trust bundles of the system hold more than `ANCHOR_BYTES_MAX` bytes",
);

#[cfg(target_os = "linux")]
fn system() -> Result<Anchors, Error> {
    let mut pem = Vec::new();
    for bundle in BUNDLES {
        if append(Path::new(bundle), &mut pem)?.is_some() {
            return Anchors::parse(&pem, Source::Bundle(PathBuf::from(bundle)));
        }
    }
    Err(Error::new(
        Kind::Unsupported,
        "the system has no trust bundle: give the roots to trust, or set `SSL_CERT_FILE`",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn system() -> Result<Anchors, Error> {
    Err(Error::new(
        Kind::Unsupported,
        "this target has no reader of its trust anchors: give the roots to trust, or set `SSL_CERT_FILE`",
    ))
}

/// Appends the bytes of the file at `path` and a line end to `pem`. Gives `None` when no file is
/// there.
fn append(path: &Path, pem: &mut Vec<u8>) -> Result<Option<()>, Error> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(UNREADABLE),
    };
    let held = u64::try_from(pem.len()).map_err(|_| LARGE)?;
    let room = ANCHOR_BYTES_MAX.saturating_sub(held);
    let length = file.metadata().map_err(|_| UNREADABLE)?.len();
    if length > room {
        return Err(LARGE);
    }
    // The length fits in `room`, so in `usize`. One more byte for the line end.
    pem.try_reserve_exact(usize::try_from(length).map_err(|_| LARGE)? + 1)
        .map_err(|_| Error::new(Kind::Overload, "the memory for the trust bundles is not available"))?;
    // A file that grows after its length was read stops one byte past the room.
    file.take(room + 1).read_to_end(pem).map_err(|_| UNREADABLE)?;
    if u64::try_from(pem.len()).map_err(|_| LARGE)? > ANCHOR_BYTES_MAX {
        return Err(LARGE);
    }
    pem.push(b'\n');
    Ok(Some(()))
}

/// Appends each file of `directory` with a hashed name, as OpenSSL looks them up.
fn append_hashed(directory: &Path, pem: &mut Vec<u8>) -> Result<(), Error> {
    let entries = fs::read_dir(directory).map_err(|_| UNREADABLE)?;
    for (index, entry) in entries.enumerate() {
        if index == DIRECTORY_ENTRIES_MAX {
            return Err(Error::new(
                Kind::Overload,
                "a directory of `SSL_CERT_DIR` holds more than `DIRECTORY_ENTRIES_MAX` entries",
            ));
        }
        let entry = entry.map_err(|_| UNREADABLE)?;
        if hashed(&entry.file_name()) {
            append(&entry.path(), pem)?.ok_or(UNREADABLE)?;
        }
    }
    Ok(())
}

/// Whether `name` is a hashed name of a certificate: eight lowercase hexadecimal digits, a dot,
/// and a decimal number.
fn hashed(name: &OsStr) -> bool {
    let name = name.as_encoded_bytes();
    name.split_at_checked(8).is_some_and(|(hash, rest)| {
        hash.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            && rest.split_first().is_some_and(|(dot, number)| {
                *dot == b'.' && !number.is_empty() && number.iter().all(u8::is_ascii_digit)
            })
    })
}
