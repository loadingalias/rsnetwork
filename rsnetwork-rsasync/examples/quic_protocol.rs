//! A request protocol that is not HTTP over raw QUIC on the local workers of rsasync: the cases of
//! `tests/quic_protocol`, with streams and datagrams under a custom ALPN name. This file gives the
//! binding: the runtime, the endpoints on UDP sockets of loopback, their close, and a timeout.
//! The endpoints, their driver tasks, and both ends of the connection stay on one thread.
//!
//! Run it with `cargo run -p rsnetwork-rsasync --example quic_protocol`. Each case checks its
//! outcome and prints one line. The page `docs/content/quic-protocol-example.md` tells what each
//! case shows.

#![feature(future_join)]

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[path = "../../tests/quic_protocol/mod.rs"]
mod protocol;

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn main() -> protocol::Result<()> {
    example::main()
}

/// The QUIC endpoint of the binding runs only on the targets of its UDP socket.
#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
)))]
fn main() -> Result<(), &'static str> {
    Err("the QUIC endpoint of rsasync runs only on Linux, on x86_64 and aarch64, and on macOS aarch64")
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod example {
    use core::future::poll_fn;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use core::pin::{Pin, pin};
    use core::task::Poll;
    use core::time::Duration;

    use rsasync::driver::UdpOptions;
    use rsasync::local::UdpSocket;
    use rsasync::runtime::Runtime;
    use rsnetwork::drive::Error;
    use rsnetwork::host::Pools;
    use rsnetwork::quic;
    use rsnetwork::time::Instant;
    use rsnetwork_rsasync::Clock;
    use rsnetwork_rsasync::quic::{Endpoint, Socket};

    use super::protocol::{self, Binding, Result};

    const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    pub(super) fn main() -> Result<()> {
        let runtime = Runtime::builder()
            .build()
            .map_err(|error| format!("the runtime did not build: {error:?}"))?;
        runtime
            .block_on(protocol::main::<Local>())
            .map_err(|_| "the root of the runtime ended")??;
        // Each endpoint joined its driver task, so the shutdown finds no operation that still runs.
        if runtime.shutdown().expired() {
            return Err("an operation still ran at the shutdown".into());
        }
        Ok(())
    }

    /// The local mode of the rsasync binding: each endpoint and its driver task stay on the
    /// worker that made them, here the root of `Runtime::block_on`.
    struct Local;

    impl Binding for Local {
        type Socket = Socket<UdpSocket>;
        type Endpoint = Endpoint<UdpSocket>;

        async fn server(listener: quic::Endpoint, pools: Pools) -> Result<Self::Endpoint> {
            let socket = Socket::bind(LOOPBACK, UdpOptions::default()).await?;
            Ok(Endpoint::server(socket, listener, pools)?)
        }

        async fn client(pools: Pools) -> Result<Self::Endpoint> {
            let socket = Socket::bind(LOOPBACK, UdpOptions::default()).await?;
            Ok(Endpoint::client(socket, pools)?)
        }

        async fn close(endpoint: &Self::Endpoint) -> core::result::Result<(), Error> {
            endpoint.close(0).await
        }

        /// rsasync has a timer and no timeout, so this races `future` against the timer.
        async fn timeout<F: Future>(duration: Duration, future: F) -> Result<Option<F::Output>> {
            let mut future = pin!(future);
            let mut timer =
                rsasync::task::timer(Clock.deadline(duration)).map_err(|_| "the worker has no free timer")?;
            Ok(poll_fn(|cx| {
                if let Poll::Ready(output) = future.as_mut().poll(cx) {
                    return Poll::Ready(Some(output));
                }
                if Pin::new(&mut timer).poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await)
        }

        fn now() -> Instant {
            Clock.now()
        }
    }
}

#[cfg(test)]
mod tests {
    /// Each case of the example gives its expected outcome.
    #[test]
    fn each_case_gives_its_outcome() {
        super::main().unwrap();
    }
}
