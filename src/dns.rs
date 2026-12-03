//! A DNS stub resolver (RFC 1034, RFC 1035) with HTTPS records (RFC 9460), as an engine with no
//! socket and no clock: the `dns` feature.
//!
//! [`Resolver`] runs lookups of a name for its addresses and its HTTPS records against the
//! recursive servers of the caller, with a bounded cache. The host does each [`Action`] of
//! [`Resolver::poll`]: it opens and closes the query sockets, sends each query, and gives each
//! datagram and the time. A cut UDP answer asks again over TCP with an [`Exchange`] on a
//! [`host::Connection`](crate::host::Connection). [`wire`] reads and writes DNS messages in place.

mod cache;
mod resolver;
mod tcp;
pub mod wire;

pub use resolver::{
    Action, Config, Family, Limits, LookupId, Opened, Records, Resolution, Resolver, SERVERS_MAX, SocketId, StreamId,
};
/// The generator of the query IDs and source ports of [`Config::entropy`].
pub use rscrypto::ChaCha20Rng;
pub use tcp::{Event, Exchange};
