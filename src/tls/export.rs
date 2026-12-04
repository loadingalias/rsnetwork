//! The exporter of an established connection (RFC 8446, section 7.5).

use core::fmt;

use rustls::KeyingMaterialExporter;

use super::{Closure, Phase, Tls};
use crate::host::{Connection, Engine};

/// The prefix of the exporter labels that the family reserves for its own channels, for example
/// the proofs and the keys of attached channels. Labels that start with `EXPERIMENTAL` are for
/// private use with no registration (RFC 5705, section 4). [`Tls::export`] refuses a label with
/// this prefix.
pub const RESERVED_LABEL_PREFIX: &[u8] = b"EXPERIMENTAL-rsnetwork-";

/// The longest label: the label of `HkdfLabel` holds at most 255 bytes with its prefix `tls13 `
/// (RFC 8446, section 7.1).
pub const EXPORT_LABEL_MAX: usize = 249;

/// The longest context. The exporter hashes the context, so this bounds its work.
pub const EXPORT_CONTEXT_MAX: usize = 1024;

/// The longest output: 255 blocks of SHA-256 (RFC 5869, section 2.3), the limit of the suite with
/// the shortest hash.
pub const EXPORT_OUTPUT_MAX: usize = 255 * 32;

/// Why a connection derives no exporter material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportError {
    /// The handshake did not complete. Derive after it.
    Handshake,
    /// The connection has no TLS, so it has no exporter.
    Unavailable,
    /// The connection ended: this end closed, ended its bytes, or failed, or the input of the
    /// peer ended with no `close_notify`. Only a new connection gives new material.
    Closed,
    /// The label is empty, longer than [`EXPORT_LABEL_MAX`], or starts with
    /// [`RESERVED_LABEL_PREFIX`].
    Label,
    /// The context is longer than [`EXPORT_CONTEXT_MAX`].
    Context,
    /// The output has 0 bytes or more than [`EXPORT_OUTPUT_MAX`].
    Length,
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Handshake => "the TLS handshake did not complete",
            Self::Unavailable => "the connection has no TLS exporter",
            Self::Closed => "the connection ended",
            Self::Label => "the exporter label is empty, too long, or under the reserved prefix",
            Self::Context => "the exporter context is too long",
            Self::Length => "the exporter output length is 0 or too long",
        })
    }
}

impl core::error::Error for ExportError {}

impl<E> Tls<E> {
    /// Derives `output.len()` bytes of keying material with `label` and `context` from the
    /// regular exporter of the established connection (RFC 8446, section 7.5), never from the
    /// early exporter. Both ends of one connection derive the same bytes, and another connection,
    /// label, or context gives other bytes.
    ///
    /// The material is a secret for as long as `output` holds it: wipe it at the end of its use.
    /// The exporter secret stays in rustls. A derivation is not authorization, and not freshness:
    /// bind a fresh context, for example an authentication instance, into each proof.
    ///
    /// A derivation goes on after the `close_notify` of the peer, until this end closes or ends
    /// its bytes: this end can still send on the connection, for example its answer to a proof
    /// that it read to its end. After an end with no `close_notify`, no byte can go, and the
    /// derivation refuses.
    ///
    /// Refuses with the [`ExportError`] of each case, and then writes zeros to `output`.
    pub fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        let derived = self.derive(label, context, output);
        if derived.is_err() {
            output.fill(0);
        }
        derived
    }

    /// The checks and the derivation of [`export`](Self::export).
    fn derive(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        checked(label, context, output)?;
        let records = match &self.phase {
            Phase::Handshake(_) => return Err(ExportError::Handshake),
            Phase::Failed => return Err(ExportError::Closed),
            Phase::Records(records) => records,
        };
        // After the `close_notify` of the peer, this end can still send, so it still derives. An
        // end that ended its own bytes sends no more.
        let cut = matches!(self.closure, Some(Closure::Unnotified | Closure::Reset));
        if self.end.is_some() || self.finished || cut {
            return Err(ExportError::Closed);
        }
        derive(&records.exporter, label, context, output);
        Ok(())
    }
}

/// Refuses a label, a context, or an output outside its limit.
pub(crate) fn checked(label: &[u8], context: &[u8], output: &[u8]) -> Result<(), ExportError> {
    if label.is_empty() || label.len() > EXPORT_LABEL_MAX || label.starts_with(RESERVED_LABEL_PREFIX) {
        return Err(ExportError::Label);
    }
    if context.len() > EXPORT_CONTEXT_MAX {
        return Err(ExportError::Context);
    }
    if output.is_empty() || output.len() > EXPORT_OUTPUT_MAX {
        return Err(ExportError::Length);
    }
    Ok(())
}

/// Derives `output` from `exporter`, the regular exporter of an established connection, after
/// [`checked`] passed its arguments.
pub(crate) fn derive(exporter: &KeyingMaterialExporter, label: &[u8], context: &[u8], output: &mut [u8]) {
    let derived = exporter.derive(label, Some(context), output);
    assert!(
        derived.is_ok(),
        "rustls derives each request within the limits of the profile"
    );
}

impl<E: Engine> Connection<Tls<E>> {
    /// Derives exporter material, as [`Tls::export`] does. A connection whose transport failed
    /// refuses with [`ExportError::Closed`] at once, also before the drive that ends its engine.
    pub(crate) fn export(&self, label: &[u8], context: &[u8], output: &mut [u8]) -> Result<(), ExportError> {
        if self.is_reset() {
            output.fill(0);
            return Err(ExportError::Closed);
        }
        self.engine().export(label, context, output)
    }
}
