//! The axum application of `tests/axum_app`, unchanged, on the movable server of rsasync: each
//! connection runs in a task that can move between the movable workers, and the server mounts the
//! router through the Tower adapter. A client in a movable task sends each request of the
//! application, and checks each response.
//!
//! The local server cannot mount an axum router: axum serves only a request body that is `Send`,
//! and a body of the local server stays on its worker.
//!
//! Run it with `cargo run -p rsnetwork-rsasync --features tower --example axum`. The page
//! `docs/content/axum-example.md` tells what it shows.

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "../../tests/axum_app/mod.rs"]
mod axum_app;

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn main() -> axum_app::Result<()> {
    example::main()
}

/// The binding runs only where the workers of rsasync run.
#[cfg(not(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn main() -> Result<(), &'static str> {
    Err("the rsasync binding runs only on Linux and macOS, on x86_64 and aarch64")
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod example {
    use core::alloc::Layout;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
    use core::time::Duration;

    use rsasync::driver::TcpOptions;
    use rsasync::runtime::{ReceiveBuffers, Runtime};
    use rsasync::task::{Outcome, spawn_movable};
    use rsnetwork::capacity::Budget;
    use rsnetwork::host::Pools;
    use rsnetwork::http::Adapter;
    use rsnetwork::time::Deadline;
    use rsnetwork::{client, server};
    use rsnetwork_rsasync::Clock;
    use rsnetwork_rsasync::movable::Server as MovableServer;
    use rsnetwork_rsasync::server::Report;

    use super::axum_app::{self, Result};

    const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    const CONNECTIONS: NonZeroUsize = NonZeroUsize::new(16).expect("not zero");

    pub(super) fn main() -> Result<()> {
        let runtime = Runtime::builder()
            .movable_workers(2)
            .receive_buffers(Some(ReceiveBuffers::new(
                NonZeroU32::new(64).expect("not zero"),
                Layout::new::<[u8; 16 * 1024]>(),
            )))
            .build()
            .map_err(|error| format!("the runtime did not build: {error:?}"))?;
        runtime.block_on(run()).map_err(|_| "the root of the runtime ended")??;
        if runtime.shutdown().expired() {
            return Err("an operation still ran at the shutdown".into());
        }
        Ok(())
    }

    fn deadline() -> Deadline {
        Clock.deadline(Duration::from_secs(5))
    }

    fn pools(budget: &Budget) -> Pools {
        Pools::new(
            budget,
            NonZeroU32::new(16).expect("not zero"),
            Layout::new::<[u8; 16 * 1024]>(),
        )
    }

    /// Fails when a connection of a server failed.
    fn served(mode: &str, report: Report) -> Result<()> {
        if report.failed != 0 {
            return Err(format!("{mode}: a connection of the server failed").into());
        }
        report_line(mode);
        Ok(())
    }

    #[expect(clippy::print_stdout, reason = "an example prints its outcome")]
    fn report_line(mode: &str) {
        println!("{mode}: each route of the axum application answered");
    }

    /// Serves the application on a movable server, and checks it with a client of that mode.
    async fn run() -> Result<()> {
        let budget = Budget::new(NonZeroU64::new(1 << 26).expect("not zero"));
        let make = {
            let budget = budget.clone();
            move || server::Http::plain(axum_app::SERVER, Clock.domain(), &budget)
        };

        // The client of the movable server runs in a movable task, on a movable stream.
        let listener = rsasync::movable::TcpListener::bind(LOOPBACK, TcpOptions::default())
            .map_err(|_| "the driver refused the bind")?
            .await
            .map_err(|_| "the driver ended")??;
        let adapter = Adapter::new(axum_app::HEAD, &budget);
        let movable =
            MovableServer::serve_tower(listener, CONNECTIONS, pools(&budget), make, adapter, axum_app::app())?;
        let task = spawn_movable(async move {
            let stream = rsasync::movable::TcpStream::connect(movable.local_addr(), TcpOptions::default())
                .map_err(|_| "the driver refused the connect")?
                .await
                .map_err(|_| "the driver ended")??;
            let core = client::Http1::plain(axum_app::CLIENT, Clock.domain(), &budget)?;
            let mut movable_client = rsnetwork_rsasync::client::Http1::new(core, stream, pools(&budget))?;
            axum_app::check(&mut movable_client, deadline).await?;
            movable_client.close().await?;
            served("movable", movable.close(deadline()).await)
        })
        .map_err(|_| "the movable pool took no task")?;
        match task.join().await {
            Outcome::Completed(result) => result,
            _ => Err("the movable task did not complete".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    /// Each route of the application answers as the example checks.
    #[test]
    fn each_route_answers() {
        super::main().unwrap();
    }
}
