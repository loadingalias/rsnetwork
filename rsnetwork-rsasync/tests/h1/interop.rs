//! The rsnetwork endpoint of the HTTP/1.1 interop runs with independent peers (N110) on the
//! rsasync binding, in each mode. `tests/h1/cases.rs` of the repository holds its routes and its
//! cases, and `tests/h1/run.sh` runs the peers.
//!
//! The first argument selects the mode: `local` serves with one listener on each local worker, in
//! a reuse-port group, and runs the client cases on a local stream in the root of the runtime;
//! `acceptor` serves on the local workers through one acceptor (`Placement::Acceptor`); `movable`
//! serves each connection in a movable task, and runs the client cases in a movable task. The
//! other arguments are those of `cases.rs`. `WORKERS` in the environment sets the workers, 4 by
//! default. `ALPN=h2` makes the server accept HTTP/2 in place of HTTP/1.1, for the probe of N234.

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[path = "../../../tests/h1/cases.rs"]
mod cases;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn main() -> cases::Result<()> {
    linux::main()
}

/// The endpoint runs only on Linux, on x86_64 and aarch64: `tests/h1/run.sh` runs its peers there,
/// and its `local` mode is the listener group, which is only on Linux.
#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn main() -> Result<(), &'static str> {
    Err("the interop endpoint runs only on Linux, on x86_64 and aarch64")
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod linux {
    use core::alloc::Layout;
    use core::net::SocketAddr;
    use core::num::NonZeroU32;
    use core::time::Duration;
    use std::path::Path;
    use std::sync::Arc;

    use rsasync::driver::TcpOptions;
    use rsasync::runtime::{ReceiveBuffers, Runtime};
    use rsasync::task::Outcome as TaskOutcome;
    use rsnetwork::body::{Collect, Part};
    use rsnetwork::buffer::{Lease, WriteLoan};
    use rsnetwork::client::{self, Request};
    use rsnetwork::drive::Error;
    use rsnetwork::host::Pools;
    use rsnetwork::message::{RequestHead, ResponseHead};
    use rsnetwork::server::{self, Response};
    use rsnetwork::time::{ClockDomain, Deadline};
    use rsnetwork::tls::{RECORD_BYTES_MAX, ServerConfig};
    use rsnetwork::value::Field;
    use rsnetwork_rsasync::local::{Accept, Placement};
    use rsnetwork_rsasync::{Clock, Tcp};

    use super::cases::{self, Result};

    /// The workers of each mode.
    const WORKERS: u32 = 4;

    pub(super) fn main() -> Result<()> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let [role, mode, rest @ ..] = args.as_slice() else {
            return Err("expected `server|client local|acceptor|movable` and the arguments of the role".into());
        };
        // Each worker has buffers that each hold a whole TLS record.
        let buffers = ReceiveBuffers::new(NonZeroU32::new(64).expect("not zero"), Layout::array::<u8>(17 * 1024)?);
        let mut builder = Runtime::builder().receive_buffers(Some(buffers));
        let workers = match std::env::var("WORKERS") {
            Ok(workers) => workers.parse()?,
            Err(_) => WORKERS,
        };
        let protocols: &[&[u8]] = if role == "server" && std::env::var("ALPN").as_deref() == Ok("h2") {
            // The listener, each connection and each handler need a task. A full worker
            // refuses the next connection before TLS. Movable workers share one pool.
            const STREAMS: usize = cases::server_limits().h2.settings.max_concurrent_streams as usize;
            const TASKS: usize = 1 + cases::CONNECTIONS.get() * (1 + STREAMS);
            if workers == 0 {
                return Err("the HTTP/2 server needs a worker".into());
            }
            builder = builder.task_slots(match mode.as_str() {
                "movable" => u32::try_from(TASKS)?.div_ceil(workers),
                "acceptor" => u32::try_from(TASKS + 1)?, // The first worker also runs the acceptor.
                _ => u32::try_from(TASKS)?,
            });
            &[b"h2"]
        } else {
            &[b"http/1.1"]
        };
        let runtime = match mode.as_str() {
            "local" | "acceptor" => builder.local_workers(workers),
            "movable" => builder.movable_workers(workers),
            _ => return Err("the mode is local, acceptor, or movable".into()),
        }
        .build()?;
        match (role.as_str(), mode.as_str(), rest) {
            ("server", mode, [address, directory]) => {
                let config = cases::server_config(Path::new(directory), protocols)?;
                serve(&runtime, mode, address.parse()?, config)
            }
            ("client", "local" | "acceptor", rest) => {
                let rest = rest.to_vec();
                runtime
                    .block_on(async move { cases::client::<Client<rsasync::local::TcpStream>>(&rest).await })
                    .map_err(|_| "the runtime stopped")?
            }
            ("client", _, rest) => {
                let rest = rest.to_vec();
                // The cases run in a movable task, and their errors are text, so its result is
                // `Send`.
                let joined = runtime.block_on(async move {
                    let task = rsasync::task::spawn_movable(async move {
                        cases::client::<Client<rsasync::movable::TcpStream>>(&rest)
                            .await
                            .map_err(|error| error.to_string())
                    })
                    .map_err(|_| "the client task did not spawn")?;
                    match task.join().await {
                        TaskOutcome::Completed(result) => Ok(result),
                        _ => Err("the client task did not complete"),
                    }
                });
                Ok(joined.map_err(|_| "the runtime stopped")???)
            }
            _ => Err(
                "expected `server <mode> <address> <tls-dir>` or `client <mode> <address> <ca.der> <case>...`".into(),
            ),
        }
    }

    /// The regions that TLS seals its records into: 16 slots of one record for each worker.
    fn pools() -> Pools {
        Pools::new(
            &cases::budget(),
            NonZeroU32::new(16).expect("not zero"),
            Layout::array::<u8>(RECORD_BYTES_MAX).expect("a valid layout"),
        )
    }

    fn serve(runtime: &Runtime, mode: &str, address: SocketAddr, config: ServerConfig) -> Result<()> {
        let config = Arc::new(config);
        let make = move || {
            server::Http::tls(
                &config,
                (cases::server_limits(), cases::TLS),
                Clock.domain(),
                &cases::budget(),
            )
        };
        let served = if mode != "movable" {
            let placement = if mode == "acceptor" {
                Placement::Acceptor
            } else {
                Placement::ListenerGroup
            };
            let mut handle = runtime.handle().map_err(|_| "the runtime has no handle")?;
            let handler = |exchange| cases::route(Exchange(exchange));
            runtime
                .block_on(async move {
                    let server = rsnetwork_rsasync::local::Server::serve(
                        &mut handle,
                        address,
                        Accept {
                            placement,
                            connections_max: cases::CONNECTIONS,
                        },
                        pools(),
                        make,
                        handler,
                    )
                    .await
                    .map_err(|error| error.to_string())?;
                    cases::line(&format!("LISTEN {} {:?}", server.local_addr(), server.topology()));
                    // The run stops the server with a signal.
                    core::future::pending::<()>().await;
                    Ok::<_, String>(())
                })
                .map_err(|_| "the runtime stopped")
        } else {
            let handler = |exchange| cases::route(Exchange(exchange));
            runtime
                .block_on(async move {
                    let listener = rsasync::movable::TcpListener::bind(address, TcpOptions::default())
                        .map_err(|_| "the bind did not start")?
                        .await
                        .map_err(|_| "the bind ended")?
                        .map_err(|error| error.to_string())?;
                    let server =
                        rsnetwork_rsasync::movable::Server::serve(listener, cases::CONNECTIONS, pools(), make, handler)
                            .map_err(|error| error.to_string())?;
                    cases::line(&format!("LISTEN {} Pool", server.local_addr()));
                    core::future::pending::<()>().await;
                    Ok::<_, String>(())
                })
                .map_err(|_| "the runtime stopped")
        };
        Ok(served??)
    }

    struct Exchange<S: Tcp>(rsnetwork_rsasync::server::Exchange<S>);

    impl<S: Tcp> cases::Exchange for Exchange<S> {
        fn head(&self) -> &RequestHead {
            self.0.head()
        }

        async fn respond(&mut self, response: &Response<'_>) -> core::result::Result<(), Error> {
            self.0.respond(response).await
        }

        async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error> {
            self.0.write(data).await
        }

        async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error> {
            self.0.finish_with_trailers(trailers).await
        }

        async fn finish(&mut self) -> core::result::Result<(), Error> {
            self.0.finish().await
        }

        async fn next(&mut self) -> core::result::Result<Part, Error> {
            self.0.next().await
        }

        fn negotiated(&mut self) -> String {
            self.0.negotiated(cases::tls_line)
        }
    }

    /// The connect of the stream of a mode.
    trait Connect: Tcp + Sized {
        async fn connect(address: SocketAddr) -> Result<Self>;
    }

    impl Connect for rsasync::local::TcpStream {
        async fn connect(address: SocketAddr) -> Result<Self> {
            let connect = Self::connect(address, TcpOptions::default()).map_err(|_| "the connect did not start")?;
            Ok(connect.await.map_err(|_| "the connect ended")??)
        }
    }

    impl Connect for rsasync::movable::TcpStream {
        async fn connect(address: SocketAddr) -> Result<Self> {
            let connect = Self::connect(address, TcpOptions::default()).map_err(|_| "the connect did not start")?;
            Ok(connect.await.map_err(|_| "the connect ended")??)
        }
    }

    struct Client<S: Tcp>(rsnetwork_rsasync::client::Http1<S>);

    impl<S: Connect> cases::Client for Client<S> {
        fn domain() -> ClockDomain {
            Clock.domain()
        }

        fn deadline(after: Duration) -> Deadline {
            Clock.deadline(after)
        }

        async fn connect(client: client::Http1, address: SocketAddr) -> Result<Self> {
            let stream = S::connect(address).await?;
            Ok(Self(rsnetwork_rsasync::client::Http1::new(client, stream, pools())?))
        }

        async fn send(&mut self, request: &Request<'_>, deadline: Deadline) -> core::result::Result<(), Error> {
            self.0.send(request, deadline).await
        }

        async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error> {
            self.0.write(data).await
        }

        async fn finish(&mut self) -> core::result::Result<(), Error> {
            self.0.finish().await
        }

        async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error> {
            self.0.finish_with_trailers(trailers).await
        }

        async fn response(&mut self) -> core::result::Result<ResponseHead, Error> {
            self.0.response().await
        }

        async fn collect(&mut self, region: &mut WriteLoan<Vec<u8>>) -> core::result::Result<Collect, Error> {
            self.0.collect(region).await
        }

        fn cancel(&mut self) {
            self.0.cancel();
        }

        fn delivered(&self) -> u64 {
            self.0.delivered()
        }

        fn negotiated(&mut self) -> String {
            cases::tls_line(self.0.negotiated())
        }

        async fn close(self) -> core::result::Result<(), Error> {
            self.0.close().await
        }
    }
}
