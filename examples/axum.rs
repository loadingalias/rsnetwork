//! The axum application of `tests/axum_app`, unchanged, on the caller-driven host: this program
//! owns the loop, the clock, and two nonblocking loopback sockets (`host::Tcp`). The server mounts
//! the router on each request with `server::Http::mount_tower`, and drives the exchange in each
//! turn. A core client sends each request of the application, and checks each response.
//!
//! Run it with `cargo run --features tower,tcp --example axum`. The page
//! `docs/content/tower.md` tells what it shows.

#[expect(dead_code, reason = "the awaited check of the application needs a runtime binding")]
#[path = "../tests/axum_app/mod.rs"]
mod axum_app;

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::net::{TcpListener, TcpStream};

use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, Pool, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::host::Tcp;
use rsnetwork::http::Adapter;
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::{client, server};

use axum_app::Result;

fn main() -> Result<()> {
    // The monotonic clock of the host.
    let clock = ClockDomain::new(1, Suspend::Pauses);
    let start = std::time::Instant::now();
    let now = || Instant::new(clock, u64::try_from(start.elapsed().as_nanos()).expect("in range"));
    let budget = Budget::new(NonZeroU64::new(1 << 24).expect("not zero"));
    let mut pool = Pool::new(
        &budget,
        NonZeroU32::new(4).expect("not zero"),
        Layout::array::<u8>(16 * 1024)?,
    )?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut near = Tcp::new(TcpStream::connect(listener.local_addr()?)?)?;
    let mut far = Tcp::new(listener.accept()?.0)?;
    let mut client = client::Http1::plain(axum_app::CLIENT, clock, &budget)?;
    let mut server = server::Http::plain(axum_app::SERVER, clock, &budget)?;
    let (adapter, router) = (Adapter::new(axum_app::HEAD, &budget), axum_app::app());
    let cx = &mut Context::from_waker(Waker::noop());

    // HTTP/1.1 serves one exchange at a time, so one pinned place holds it.
    let mut exchange = pin!(None);
    let deadline = Deadline::at(Instant::new(clock, 30_000_000_000));
    for (method, target, body, status, expected) in axum_app::ROUTES {
        let request = axum_app::request(method, target, body)?;
        while !client.send(&request, deadline, now())? {
            near.pump(&mut client, &mut pool)?;
        }
        if !body.is_empty() {
            client.write(&Lease::from(body.as_bytes().to_vec()), now())?;
            client.finish(now())?;
        }
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        let (mut code, mut collect) = (None, Collect::More);
        while matches!(collect, Collect::More) {
            // The server: mount the router on the next request, and drive its exchange.
            if exchange.is_none() {
                exchange.set(server.mount_tower(&adapter, &router, now())?);
            }
            if let Some(driven) = exchange.as_mut().as_pin_mut()
                && let Poll::Ready(served) = driven.drive(&mut server, now(), cx)
            {
                served?;
                exchange.set(None);
            }
            // The client: read the response.
            if code.is_none() {
                code = client.response(now())?.map(|head| head.status().code());
            }
            if code.is_some() {
                collect = client.collect(now(), &mut region)?;
            }
            // Then pump each socket. A real loop waits in its poller as each `Next` says.
            near.pump(&mut client, &mut pool)?;
            far.pump(&mut server, &mut pool)?;
        }
        if code != Some(status) || !matches!(collect, Collect::Complete(None)) || region.filled() != expected.as_bytes()
        {
            return Err(format!("{target}: status {code:?}, {collect:?}").into());
        }
    }
    report();
    Ok(())
}

#[expect(clippy::print_stdout, reason = "an example prints its outcome")]
fn report() {
    println!("caller-driven: each route of the axum application answered");
}

#[cfg(test)]
mod tests {
    /// Each route of the application answers as the example checks.
    #[test]
    fn each_route_answers() {
        super::main().unwrap();
    }
}
