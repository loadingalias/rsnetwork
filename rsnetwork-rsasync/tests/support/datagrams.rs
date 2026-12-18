//! Loopback sockets, receive pools and worker keys for QUIC and HTTP/3.
use core::alloc::Layout;
use core::num::NonZeroU32;
use std::sync::Arc;

use rsasync::driver::UdpOptions;
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork_rsasync::Udp;
use rsnetwork_rsasync::quic::Socket;

use super::{LOOPBACK, budget};

/// Receive regions of 64 KiB, which hold the largest coalesced receive.
pub(crate) fn pools() -> Pools {
    Pools::new(
        &budget(),
        NonZeroU32::new(8).unwrap(),
        Layout::array::<u8>(64 * 1024).unwrap(),
    )
}

pub(crate) async fn bound<S: Udp>() -> Socket<S> {
    Socket::bind(LOOPBACK, UdpOptions::default()).await.unwrap()
}

/// The keys of the workers of one server, and a listener of `config` for each worker number.
pub(crate) fn listeners(
    config: &rsnetwork::tls::ServerConfig,
) -> impl Fn(u64) -> Result<quic::Endpoint, rsnetwork::drive::Error> + Clone + Send + 'static {
    let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let config = config.clone();
    move |worker| {
        quic::Endpoint::new(
            &config,
            Arc::clone(&keys),
            worker,
            EndpointLimits::default(),
            Limits::DEFAULT,
            &budget(),
        )
    }
}
