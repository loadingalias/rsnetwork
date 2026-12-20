//! Protocol selection on the rsasync binding in the local mode: the cases of `tests/selection`,
//! where one automatic client selects a pooled connection, HTTP/3, HTTP/2, or HTTP/1.1 for each
//! request. This file gives the binding: the runtime, the servers, the client, a timer, and the
//! clock.
//!
//! Run it with `cargo run -p rsnetwork-rsasync --example selection`. Each case checks its outcome
//! and prints one line. The page `docs/content/selection-example.md` tells what each case shows.

// The module is outside `cfg_select!`, so that an editor finds its file.
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[path = "../../tests/selection/mod.rs"]
mod selection;

core::cfg_select! {
    any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "macos", target_arch = "aarch64")
    ) => {
        fn main() -> selection::Result<()> {
            example::main()
        }

        mod example {
            use core::net::{IpAddr, Ipv4Addr, SocketAddr};
            use core::num::NonZeroUsize;
            use core::time::Duration;

            use rsasync::driver::UdpOptions;
            use rsasync::local::{TcpStream, UdpSocket};
            use rsasync::runtime::Runtime;
            use rsnetwork::bind::auto::Config;
            use rsnetwork::buffer::Lease;
            use rsnetwork::drive::{Error, Kind};
            use rsnetwork::server::{self, Response};
            use rsnetwork::time::Deadline;
            use rsnetwork::tls::{self, ServerConfig};
            use rsnetwork::value::{Field, Status};
            use rsnetwork_rsasync::client::{Client, Dialer};
            use rsnetwork_rsasync::local::{Accept, Server};
            use rsnetwork_rsasync::quic::{Endpoint, Settings, Socket};
            use rsnetwork_rsasync::server::{AnyExchange, Http3Listener};
            use rsnetwork_rsasync::{Blocking, Clock};

            use super::selection::{self, Binding, Result, budget, listeners, pools};

            const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

            pub(super) fn main() -> Result<()> {
                let runtime = Runtime::builder()
                    .local_workers(2)
                    .build()
                    .map_err(|error| format!("the runtime did not build: {error:?}"))?;
                runtime
                    .block_on(selection::main(&Local(&runtime)))
                    .map_err(|_| "the root of the runtime ended")??;
                // Each server and each client joined its tasks, so the shutdown finds no operation
                // that still runs.
                if runtime.shutdown().expired() {
                    return Err("an operation still ran at the shutdown".into());
                }
                Ok(())
            }

            /// The local mode: the servers run on the local workers, and the client and its QUIC
            /// endpoint on the root of `Runtime::block_on`.
            struct Local<'a>(&'a Runtime);

            impl Binding for Local<'_> {
                type Dialer = Dialer<UdpSocket>;
                type Server = Server;

                async fn serve(
                    &self,
                    tcp: ServerConfig,
                    h3: ServerConfig,
                    alt_svc: Option<u16>,
                ) -> Result<(Server, u16, SocketAddr)> {
                    let mut handle = self.0.handle().map_err(|_| "the runtime has no handle")?;
                    let budget = budget()?;
                    let limits = (server::Limits::DEFAULT, tls::Limits::DEFAULT);
                    let make = move || server::Http::tls(&tcp, limits, Clock.domain(), &budget);
                    let http3 = Http3Listener::new(Settings::SERVER, pools()?, listeners(h3)?);
                    let status = Status::new(200)?;
                    let handler = move |mut exchange: AnyExchange<TcpStream>| async move {
                        let value = alt_svc.map(|port| format!("h3=\":{port}\""));
                        let field = (value.as_deref().map(|value| Field::new(b"alt-svc", value.as_bytes())))
                            .transpose()
                            .map_err(|_| Error::new(Kind::Misuse, "an invalid alt-svc value"))?;
                        let response = Response {
                            status,
                            fields: field.as_slice(),
                            length: Some(2),
                        };
                        exchange.respond(&response).await?;
                        exchange.write(&Lease::from(&b"ok"[..])).await?;
                        exchange.finish().await
                    };
                    let accept = Accept::new(NonZeroUsize::new(16).ok_or("no connections")?);
                    let server =
                        Server::serve_all(&mut handle, LOOPBACK, accept, pools()?, make, http3, handler).await?;
                    // HTTP/3 has the port of TCP, on UDP.
                    let address = server.local_addr();
                    Ok((server, address.port(), address))
                }

                async fn client(&self, config: Config) -> Result<Client<UdpSocket>> {
                    let handle = self.0.handle().map_err(|_| "the runtime has no handle")?;
                    let blocking = handle.blocking().ok_or("the runtime has no blocking service")?;
                    let socket = Socket::bind(LOOPBACK, UdpOptions::default()).await?;
                    let dialer = Dialer::new(
                        Blocking::new(blocking.clone()),
                        Some(Endpoint::client(socket, pools()?)?),
                    );
                    Ok(Client::new(dialer, config, pools()?)?)
                }

                /// rsasync has a timer, which the deadline wakes.
                async fn sleep(&self, duration: Duration) -> Result<()> {
                    let timer =
                        rsasync::task::timer(Clock.deadline(duration)).map_err(|_| "the worker has no free timer")?;
                    timer.await.map_err(|_| "the timer failed")?;
                    Ok(())
                }

                async fn close(&self, server: Server) -> Result<()> {
                    server.close(Clock.deadline(Duration::from_secs(10))).await;
                    Ok(())
                }

                fn deadline(&self, after: Duration) -> Deadline {
                    Clock.deadline(after)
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
    }
    _ => {
        /// The automatic client runs only on the targets of the QUIC endpoint.
        fn main() -> Result<(), &'static str> {
            Err("the automatic client runs only on Linux, on x86_64 and aarch64, and on macOS aarch64")
        }
    }
}
