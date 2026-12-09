//! An axum application, unchanged, on the Tokio binding: the router of `tests/axum_app`, with a
//! middleware of its own that uses the Tokio timer, behind the Tower adapter of `Server`. A client
//! of the binding sends each request of the application, and checks each response.
//!
//! Run it with `cargo run -p rsnetwork-tokio --features tower --example axum`. The page
//! `docs/content/axum-example.md` tells what it shows.

#[path = "../../tests/axum_app/mod.rs"]
mod axum_app;

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use rsnetwork::capacity::Budget;
use rsnetwork::http::Adapter;
use rsnetwork::{client, server};
use rsnetwork_tokio::server::Server;
use rsnetwork_tokio::{Clock, Pools};

/// A middleware of the application that needs the Tokio timer: each request has 5 s.
async fn deadline(request: Request, next: Next) -> Response {
    tokio::time::timeout(Duration::from_secs(5), next.run(request))
        .await
        .unwrap_or_else(|_| StatusCode::GATEWAY_TIMEOUT.into_response())
}

#[expect(clippy::print_stdout, reason = "an example prints its outcome")]
fn main() -> axum_app::Result<()> {
    let budget = Budget::new(NonZeroU64::new(1 << 26).expect("not zero"));
    let pools = Pools::new(
        &budget,
        NonZeroU32::new(16).expect("not zero"),
        Layout::array::<u8>(16 * 1024)?,
    );
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let make = {
            let budget = budget.clone();
            move || server::Http::plain(axum_app::SERVER, Clock.domain(), &budget)
        };
        let adapter = Adapter::new(axum_app::HEAD, &budget);
        let app = axum_app::app().layer(from_fn(deadline));
        let connections = NonZeroUsize::new(64).expect("not zero");
        let server = Server::serve_tower(listener, connections, pools.clone(), make, adapter, app);

        let core = client::Http1::plain(axum_app::CLIENT, Clock.domain(), &budget)?;
        let stream = tokio::net::TcpStream::connect(address).await?;
        let mut client = rsnetwork_tokio::client::Http1::new(core, stream, pools)?;
        axum_app::check(&mut client, || Clock.deadline(Duration::from_secs(5))).await?;
        client.close().await?;
        let report = server.close(Clock.deadline(Duration::from_secs(5))).await;
        if report.failed != 0 {
            return Err("a connection of the server failed".into());
        }
        println!("tokio: each route of the axum application answered, behind its Tokio middleware");
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    /// Each route of the application answers as the example checks.
    #[test]
    fn each_route_answers() {
        super::main().unwrap();
    }
}
