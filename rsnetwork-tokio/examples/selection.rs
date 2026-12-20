//! Protocol selection on the Tokio binding: the cases of `tests/selection`, where one automatic
//! client selects a pooled connection, HTTP/3, HTTP/2, or HTTP/1.1 for each request. This file
//! gives the binding: the runtime, the servers, the client, a timer, and the clock.
//!
//! Run it with `cargo run -p rsnetwork-tokio --example selection`. Each case checks its outcome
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
            use std::net::UdpSocket;

            use rsnetwork::bind::auto::Config;
            use rsnetwork::buffer::Lease;
            use rsnetwork::drive::{Error, Kind};
            use rsnetwork::server::{self, Response};
            use rsnetwork::time::Deadline;
            use rsnetwork::tls::{self, ServerConfig};
            use rsnetwork::value::{Field, Status};
            use rsnetwork_tokio::client::{Client, Dialer};
            use rsnetwork_tokio::quic::{Endpoint, Settings};
            use rsnetwork_tokio::server::{Exchange, Server};
            use rsnetwork_tokio::{Blocking, Clock};

            use super::selection::{self, Binding, Result, budget, listeners, pools};

            const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

            pub(super) fn main() -> Result<()> {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()?;
                runtime.block_on(selection::main(&Tokio))
            }

            /// The Tokio binding. Each server and each QUIC endpoint run their tasks on the runtime
            /// of the caller.
            struct Tokio;

            impl Binding for Tokio {
                type Dialer = Dialer;
                type Server = Server;

                async fn serve(
                    &self,
                    tcp: ServerConfig,
                    h3: ServerConfig,
                    alt_svc: Option<u16>,
                ) -> Result<(Server, u16, SocketAddr)> {
                    let listener = tokio::net::TcpListener::bind(LOOPBACK).await?;
                    let port = listener.local_addr()?.port();
                    let quic = listeners(h3)?(0)?;
                    let endpoint =
                        Endpoint::http3_server(UdpSocket::bind(LOOPBACK)?, quic, Settings::SERVER, pools()?)?;
                    let udp = endpoint.local_addr();
                    let budget = budget()?;
                    let limits = (server::Limits::DEFAULT, tls::Limits::DEFAULT);
                    let make = move || server::Http::tls(&tcp, limits, Clock.domain(), &budget);
                    let status = Status::new(200)?;
                    let handler = move |mut exchange: Exchange| async move {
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
                    let connections = NonZeroUsize::new(16).ok_or("no connections")?;
                    let mut server = Server::serve(listener, connections, pools()?, make, handler);
                    server.serve_http3(endpoint, Duration::from_secs(60), handler);
                    Ok((server, port, udp))
                }

                async fn client(&self, config: Config) -> Result<Client> {
                    let endpoint = Endpoint::client(UdpSocket::bind(LOOPBACK)?, pools()?)?;
                    let lookups = NonZeroUsize::new(4).ok_or("no lookups")?;
                    let dialer = Dialer::new(Blocking::new(lookups), Some(endpoint));
                    Ok(Client::new(dialer, config, pools()?)?)
                }

                async fn sleep(&self, duration: Duration) -> Result<()> {
                    tokio::time::sleep(duration).await;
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
