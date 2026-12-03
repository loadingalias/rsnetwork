//! A DNS stub resolver (RFC 1034, RFC 1035) with HTTPS records (RFC 9460), as an engine with no
//! socket and no clock: the `dns` feature.
//!
//! [`wire`] reads and writes DNS messages in place, with no allocation and a bounded walk.

pub mod wire;
