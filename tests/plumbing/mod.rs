//! The input regions of the engine tests. No engine reads the addresses of a region, so each test
//! uses the same ones.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use rsnetwork::buffer::Lease;
use rsnetwork::drive::{Ecn, Endpoint, Received};

pub(crate) const ENDPOINT: Endpoint = Endpoint {
    peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 50_000),
    local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80),
    ecn: Ecn::NotEct,
    segment: None,
};

/// A region that holds a copy of `bytes`.
pub(crate) fn received(bytes: &[u8]) -> Received {
    Received {
        region: Lease::from(bytes.to_vec()),
        endpoint: ENDPOINT,
        capacity: 1 << 16,
    }
}
