//! The rsnetwork endpoint of the HTTP/1.1 interop runs with independent peers (N110) on the
//! caller-driven host: `host::Tcp` over the nonblocking sockets of the standard library. Each
//! connection has a thread and a loop of its own: the call, a pump of its socket, and a sleep of
//! one millisecond while the socket waits, because the standard library has no poller.
//! `cases.rs`, next to this file, holds its routes and its cases, and `run.sh` runs the peers.
//!
//! The cases are `async`, because the other bindings await their calls. Here each call runs its
//! loop to its end before it returns, so its future is ready at its first poll.

use core::alloc::Layout;
use core::net::SocketAddr;
use core::num::NonZeroU32;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::thread;

use rsnetwork::body::{Collect, Part};
use rsnetwork::buffer::{Buffer as _, Lease, Pool, WriteLoan};
use rsnetwork::client::{self, Request};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::{Io, Next, Tcp, Wait};
use rsnetwork::message::{RequestHead, ResponseHead, Stream};
use rsnetwork::server::{self, Response};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::tls::{RECORD_BYTES_MAX, ServerConfig};
use rsnetwork::value::{Field, Status};

mod cases;

use cases::Result;

/// The clock of this host: the monotonic clock of the standard library.
const CLOCK: ClockDomain = ClockDomain::new(1, Suspend::Pauses);
/// The wait of a loop whose socket waits.
const POLL: Duration = Duration::from_millis(1);
/// The refusal of a call after the connection ended.
const ENDED: Error = Error::new(Kind::Misuse, "the connection ended");

fn now() -> Instant {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let nanos = START.get_or_init(std::time::Instant::now).elapsed().as_nanos();
    Instant::new(CLOCK, u64::try_from(nanos).unwrap_or(u64::MAX))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((role, rest)) if role == "client" => {
            block_on(cases::client::<Http1>(rest)).ok_or("a caller-driven call waited")?
        }
        Some((role, [address, directory])) if role == "server" => serve(address.parse()?, Path::new(directory)),
        _ => Err("expected `server <address> <tls-dir>` or `client <address> <ca.der> <case>...`".into()),
    }
}

/// Polls `future` one time. Each call of this host completes in its first poll, so `None` is a
/// defect of the endpoint.
fn block_on<F: Future>(future: F) -> Option<F::Output> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// The receive regions of one loop: 16 slots of one TLS record.
fn pool() -> Result<Pool> {
    let slot = Layout::array::<u8>(RECORD_BYTES_MAX)?;
    Ok(Pool::new(
        &cases::budget(),
        NonZeroU32::new(16).expect("not zero"),
        slot,
    )?)
}

/// The result of a call that queues output: `None` while the output queue is full, so the loop
/// sends the output and calls again.
fn queued(result: core::result::Result<(), Error>) -> core::result::Result<Option<()>, Error> {
    match result {
        Ok(()) => Ok(Some(())),
        Err(error) if error.kind() == Kind::Overload => Ok(None),
        Err(error) => Err(error),
    }
}

/// One connection of the core, its socket, and the pool of its loop.
struct Link<C> {
    tcp: Tcp,
    connection: C,
    pool: Pool,
}

impl<C: Io> Link<C> {
    /// Calls `call` with the time now, and pumps the socket, until `call` gives a value. Gives
    /// `None` when the connection released first.
    fn until<T>(
        &mut self,
        mut call: impl FnMut(&mut C, Instant) -> core::result::Result<Option<T>, Error>,
    ) -> core::result::Result<Option<T>, Error> {
        loop {
            if let Some(value) = call(&mut self.connection, now())? {
                return Ok(Some(value));
            }
            match self.tcp.pump(&mut self.connection, &mut self.pool)? {
                Next::Now => {}
                Next::Wait { .. } => thread::sleep(POLL),
                Next::Released => return Ok(None),
            }
        }
    }

    /// Drives the connection with `call` until its release, and then closes the socket. Gives the
    /// end of the connection.
    fn release(mut self, mut call: impl FnMut(&mut C, Instant) -> core::result::Result<(), Error>) -> Option<C::End> {
        let released = self.until(|connection, now| {
            call(connection, now)?;
            Ok(connection.release())
        });
        let end = released.ok().flatten().or_else(|| self.connection.release());
        // After a reset, output that can never go remains: the end of the connection reports it.
        let _unsent = self.tcp.close(&self.connection);
        end
    }
}

fn serve(address: SocketAddr, directory: &Path) -> Result<()> {
    let config = Arc::new(cases::server_config(directory, &[b"http/1.1"])?);
    let listener = TcpListener::bind(address)?;
    cases::line(&format!("LISTEN {}", listener.local_addr()?));
    let live = Arc::new(AtomicUsize::new(0));
    // The run stops the server with a signal.
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        // A connection over the limit closes at once.
        if live.fetch_add(1, Ordering::Relaxed) >= cases::CONNECTIONS.get() {
            live.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let (config, live) = (Arc::clone(&config), Arc::clone(&live));
        thread::spawn(move || {
            if let Err(error) = connection(stream, &config) {
                cases::line(&format!("CONNECTION-ERROR {error}"));
            }
            live.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}

/// Serves each request of one connection, and drives it until its release.
fn connection(stream: TcpStream, config: &ServerConfig) -> Result<()> {
    let server = server::Http::tls(config, (cases::server_limits(), cases::TLS), CLOCK, &cases::budget())?;
    let mut link = Link {
        tcp: Tcp::new(stream)?,
        connection: server,
        pool: pool()?,
    };
    loop {
        let request = link.until(|server, now| {
            Ok(match server.request(now)? {
                Some(request) => Some(Some(request)),
                None if matches!(server.wait(), Wait::Linger { .. } | Wait::Ended(_)) => Some(None),
                None => None,
            })
        });
        let Some((stream, head)) = request?.flatten() else {
            break;
        };
        let handled = block_on(cases::route(Exchange {
            link: &mut link,
            stream,
            head,
        }));
        // The route prints its error, and the connection reports its own end.
        if handled.is_none() {
            cases::line("ERROR a caller-driven call waited");
        }
        link.connection.close(stream);
    }
    link.release(|server, now| server.request(now).map(drop));
    Ok(())
}

struct Exchange<'a> {
    link: &'a mut Link<server::Http>,
    stream: Stream,
    head: RequestHead,
}

impl cases::Exchange for Exchange<'_> {
    fn head(&self) -> &RequestHead {
        &self.head
    }

    async fn respond(&mut self, response: &Response<'_>) -> core::result::Result<(), Error> {
        let stream = self.stream;
        let responded = self
            .link
            .until(|server, now| Ok(server.respond(stream, response, now)?.then_some(())));
        responded?.ok_or(ENDED)
    }

    async fn respond_with(&mut self, status: Status, data: &Lease) -> core::result::Result<(), Error> {
        let (stream, length) = (self.stream, Some(data.initialized() as u64));
        self.respond(&Response {
            status,
            fields: &[],
            length,
        })
        .await?;
        if length == Some(0) {
            return Ok(());
        }
        self.write(data).await?;
        self.link
            .until(|server, now| queued(server.finish(stream, now)))?
            .ok_or(ENDED)
    }

    async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error> {
        let stream = self.stream;
        self.link
            .until(|server, now| queued(server.write(stream, data, now)))?
            .ok_or(ENDED)
    }

    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error> {
        let stream = self.stream;
        let finished = self
            .link
            .until(|server, now| Ok(server.finish_with_trailers(stream, trailers, now)?.then_some(())));
        finished?.ok_or(ENDED)
    }

    async fn next(&mut self) -> core::result::Result<Part, Error> {
        let stream = self.stream;
        self.link.until(|server, now| server.next(stream, now))?.ok_or(ENDED)
    }

    fn negotiated(&mut self) -> String {
        cases::tls_line(self.link.connection.negotiated())
    }
}

struct Http1(Link<client::Http1>);

impl cases::Client for Http1 {
    fn domain() -> ClockDomain {
        CLOCK
    }

    fn deadline(after: Duration) -> Deadline {
        let nanos = u64::try_from(after.as_nanos()).unwrap_or(u64::MAX);
        Deadline::at(Instant::new(CLOCK, now().as_nanos().saturating_add(nanos)))
    }

    async fn connect(client: client::Http1, address: SocketAddr) -> Result<Self> {
        Ok(Self(Link {
            tcp: Tcp::new(TcpStream::connect(address)?)?,
            connection: client,
            pool: pool()?,
        }))
    }

    async fn send(&mut self, request: &Request<'_>, deadline: Deadline) -> core::result::Result<(), Error> {
        let sent = self
            .0
            .until(|client, now| Ok(client.send(request, deadline, now)?.then_some(())));
        sent?.ok_or(ENDED)
    }

    async fn write(&mut self, data: &Lease) -> core::result::Result<(), Error> {
        self.0
            .until(|client, now| queued(client.write(data, now)))?
            .ok_or(ENDED)
    }

    async fn finish(&mut self) -> core::result::Result<(), Error> {
        self.0.until(|client, now| queued(client.finish(now)))?.ok_or(ENDED)
    }

    async fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> core::result::Result<(), Error> {
        let finished = self
            .0
            .until(|client, now| Ok(client.finish_with_trailers(trailers, now)?.then_some(())));
        finished?.ok_or(ENDED)
    }

    async fn response(&mut self) -> core::result::Result<ResponseHead, Error> {
        self.0.until(client::Http1::response)?.ok_or(ENDED)
    }

    async fn collect(&mut self, region: &mut WriteLoan<Vec<u8>>) -> core::result::Result<Collect, Error> {
        let collected = self.0.until(|client, now| {
            Ok(match client.collect(now, region)? {
                Collect::More => None,
                collect => Some(collect),
            })
        });
        collected?.ok_or(ENDED)
    }

    fn cancel(&mut self) {
        self.0.connection.cancel();
    }

    fn delivered(&self) -> u64 {
        self.0.connection.delivered()
    }

    fn negotiated(&mut self) -> String {
        cases::tls_line(self.0.connection.negotiated())
    }

    async fn close(mut self) -> core::result::Result<(), Error> {
        self.0.connection.close(now())?;
        self.0.release(Io::advance).ok_or(ENDED)?
    }
}
