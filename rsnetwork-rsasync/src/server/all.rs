//! One handler for TCP and QUIC. The transport selects the exchange and owns its I/O.

use core::fmt;
use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::task::Poll;
use core::time::Duration;
use std::io;
use std::sync::Arc;

use rsasync::driver::UdpOptions;
use rsasync::runtime::Handle;
use rsasync::task::{CancelHandle, JoinHandle, spawn_local, spawn_movable, spawn_movable_spread};
use rsnetwork::bind::quic::{Forwards, Workers, http3};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::quic;
use rsnetwork::server::{Advertisement, AltSvc, Http as Core, OUTPUT_TIMEOUT};
use rsnetwork::time::Deadline;

use super::{Counts, Ending, Event, Signal, Tally, run};
use crate::local::Accept;
use crate::movable::spawn_refusal;
use crate::quic::direct::Interface;
use crate::quic::{Endpoint, Http3, Settings, Socket, group};
use crate::tcp::sealed::Stream;
use crate::{Clock, Tcp, local, movable};

/// A request and its response on any HTTP version. `S` is the TCP stream of the runtime mode.
pub type AnyExchange<S> = http3::Any<crate::Socket<S, Core>, Socket<<S as Stream>::Datagram>>;

/// The native request body of a mounted handler on any HTTP version.
#[cfg(feature = "http")]
pub type AnyIncoming<S> = http3::AnyIncoming<crate::Socket<S, Core>, Socket<<S as Stream>::Datagram>>;

/// The UDP listener for [`local::Server::serve_all`] or [`movable::Server::serve_all`].
#[derive(Clone)]
pub struct Http3Listener<M> {
    /// The UDP socket options. The binding adds the QUIC options.
    pub options: UdpOptions,
    /// How long a client can use the HTTP/3 advertisement. The default is 24 hours.
    pub max_age: Duration,
    /// The [output timeout](rsnetwork::server::Http3::output_timeout) of each HTTP/3 connection. The
    /// default is [`OUTPUT_TIMEOUT`].
    pub output_timeout: Option<Duration>,
    /// The interface whose datagrams the server takes past the network stack of Linux. The local
    /// worker `i` takes the receive queue `i`, so with fewer queues than workers, the first workers
    /// get each QUIC connection. The movable pool takes the queue 0. The server must have the address
    /// of the interface, or its wildcard address. Default: none.
    #[cfg(all(
        feature = "xdp",
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub xdp: Option<rsnetwork::host::udp::xdp::Interface>,
    settings: Settings,
    pools: Pools,
    make: M,
}

impl<M> fmt::Debug for Http3Listener<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3Listener")
            .field("settings", &self.settings)
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

impl<M: Fn(u64) -> Result<quic::Endpoint, Error>> Http3Listener<M> {
    /// Give `make` the worker number for [`quic::Endpoint::new`]. The movable pool uses number zero.
    /// Use one set of keys for the listener and offer `h3` in its TLS configuration.
    /// Give `pools` slots of at least 65,536 bytes for UDP receives.
    pub fn new(settings: Settings, pools: Pools, make: M) -> Self {
        Self {
            options: UdpOptions::default(),
            max_age: Duration::from_hours(24),
            output_timeout: Some(OUTPUT_TIMEOUT),
            #[cfg(all(
                feature = "xdp",
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            xdp: None,
            settings,
            pools,
            make,
        }
    }

    const fn interface(&self) -> Option<&Interface> {
        cfg_select! {
            all(
                feature = "xdp",
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ) => self.xdp.as_ref(),
            _ => None,
        }
    }
}

/// Each UDP worker waits until the TCP server also starts.
struct Shared {
    start: Signal<Arc<Advertisement>>,
    stop: Signal,
}

impl Shared {
    fn new(workers: u32) -> Arc<Self> {
        Arc::new(Self {
            start: Signal::new(workers),
            stop: Signal::new(workers),
        })
    }
}

/// The TCP server owns the UDP accept tasks and stops both transports at the same deadline.
pub(crate) struct Group {
    shared: Arc<Shared>,
    advert: Arc<Advertisement>,
    workers: Option<Workers>,
    tasks: Vec<JoinHandle<Counts>>,
}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Group")
            .field("workers", &self.workers)
            .finish_non_exhaustive()
    }
}

impl Group {
    /// A TCP failure stops the UDP workers before they can dispatch a request. Else the TCP server
    /// advertises `alt_svc` from here.
    async fn start<T>(mut self, tcp: Result<T, Error>, alt_svc: AltSvc) -> Result<(T, Self), Error> {
        match tcp {
            Ok(_) => self.advert.set(Some(alt_svc)),
            Err(_) => self.stop(Clock.deadline(Duration::ZERO)),
        }
        self.shared.start.send(self.advert.clone());
        match tcp {
            Ok(server) => Ok((server, self)),
            Err(error) => {
                self.join(&mut Counts::default()).await;
                Err(error)
            }
        }
    }

    pub(crate) fn stop(&self, deadline: Deadline) {
        self.advert.set(None);
        self.shared.stop.send(deadline);
    }

    pub(crate) async fn join(&mut self, counts: &mut Counts) {
        while let Some(task) = self.tasks.pop() {
            counts.join(task).await;
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.advert.set(None);
        for task in &self.tasks {
            task.cancel();
        }
    }
}

const NO_ROOM: Error = Error::new(Kind::Overload, "reduce the HTTP/3 connection limit");

/// The ports that `local::Server::serve_all` tries with port 0: each attempt that TCP holds already
/// costs the bind of one UDP group.
const PORT_ATTEMPTS: usize = 8;

/// Whether a failed attempt of `serve_all` met a TCP socket on the port of its UDP group.
enum Conflict {
    None,
    Tcp,
}

impl local::Server {
    /// Serve HTTP/1.1, HTTP/2 and HTTP/3 on one port. On Linux, each worker has a UDP socket. On
    /// macOS and Windows, which do not spread the datagrams of a port, worker 0 has the UDP socket
    /// and each QUIC connection.
    /// The connection limit applies separately to TCP and QUIC on each worker.
    /// Use [`Self::close`] to drain both transports and join their tasks.
    ///
    /// Returns the error of a listener, a worker or a refused allocation. With port 0, the kernel
    /// selects a free UDP port, which a TCP socket can hold already: then the server selects
    /// another port, at most 8 times.
    pub async fn serve_all<M, Q, H, F>(
        handle: &mut Handle,
        address: SocketAddr,
        accept: Accept,
        pools: Pools,
        make: M,
        http3: Http3Listener<Q>,
        handler: H,
    ) -> Result<Self, Error>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        Q: Fn(u64) -> Result<quic::Endpoint, Error> + Clone + Send + 'static,
        H: Fn(AnyExchange<rsasync::local::TcpStream>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + 'static,
    {
        let attempts = if address.port() == 0 { PORT_ATTEMPTS } else { 1 };
        let mut last = None;
        for _ in 0..attempts {
            let (pools, make, http3, handler) = (pools.clone(), make.clone(), http3.clone(), handler.clone());
            match Self::serve_all_once(handle, address, accept, pools, make, http3, handler).await {
                Ok(server) => return Ok(server),
                Err((Conflict::Tcp, error)) => last = Some(error),
                Err((Conflict::None, error)) => return Err(error),
            }
        }
        Err(last.unwrap_or(NO_ROOM))
    }

    /// One attempt of [`serve_all`](Self::serve_all) on the port that the UDP group gets.
    async fn serve_all_once<M, Q, H, F>(
        handle: &mut Handle,
        address: SocketAddr,
        accept: Accept,
        pools: Pools,
        make: M,
        http3: Http3Listener<Q>,
        handler: H,
    ) -> Result<Self, (Conflict, Error)>
    where
        M: Fn() -> Result<Core, Error> + Clone + Send + 'static,
        Q: Fn(u64) -> Result<quic::Endpoint, Error> + Clone + Send + 'static,
        H: Fn(AnyExchange<rsasync::local::TcpStream>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + 'static,
    {
        let shared = Shared::new(handle.workers());
        let prepare = {
            let (shared, handler) = (shared.clone(), handler.clone());
            move |index, endpoint: Endpoint<_>| {
                endpoint.output_timeout(http3.output_timeout)?;
                let tally = Tally::<rsasync::local::TcpStream>::new(accept.connections_max, None).ok_or(NO_ROOM)?;
                let handler = handler.clone();
                Ok(accept_quic(
                    endpoint,
                    tally,
                    shared.clone(),
                    index,
                    move |conn, ending| {
                        let handler = handler.clone();
                        let task = run::<rsasync::local::TcpStream, local::Handler, _, _, _>(
                            conn,
                            move |e| handler(AnyExchange::Quic(e)),
                            ending,
                        );
                        spawn_local(task).ok().map(|task| task.cancel_handle())
                    },
                ))
            }
        };
        let (address, workers, tasks) = group::bind(
            handle,
            address,
            (http3.options, http3.interface().cloned()),
            http3.pools,
            http3.make,
            Some(http3.settings),
            prepare,
        )
        .await
        .map_err(|error| (Conflict::None, error))?;
        let udp = Group {
            shared,
            advert: Arc::default(),
            workers: Some(workers),
            tasks,
        };
        let alt_svc = AltSvc {
            port: address.port(),
            max_age: http3.max_age,
        };
        let advert = udp.advert.clone();
        let make = move || make().map(|server| advertise(server, &advert));
        let tcp = Self::serve(handle, address, accept, pools, make, move |e| {
            handler(AnyExchange::Stream(e))
        })
        .await;
        let conflict = match &tcp {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => Conflict::Tcp,
            _ => Conflict::None,
        };
        let (mut server, udp) = udp
            .start(tcp.map_err(group::start_error), alt_svc)
            .await
            .map_err(|error| (conflict, error))?;
        server.http3 = Some(udp);
        Ok(server)
    }

    /// The datagrams that a local worker forwarded or dropped. TCP-only servers return `None`.
    pub fn forwards(&self, worker: usize) -> Option<Forwards> {
        self.http3.as_ref()?.workers.as_ref()?.report(worker)
    }
}

impl movable::Server {
    /// Serve HTTP/1.1, HTTP/2 and HTTP/3 on the port of `listener` in the movable pool.
    /// The connection limit applies separately to TCP and QUIC.
    /// Use [`Self::close`] to drain both transports and join their tasks.
    ///
    /// Returns the error of a listener, a worker or a refused allocation.
    pub async fn serve_all<M, Q, H, F>(
        listener: rsasync::movable::TcpListener,
        connections_max: NonZeroUsize,
        pools: Pools,
        mut make: M,
        http3: Http3Listener<Q>,
        handler: H,
    ) -> Result<Self, Error>
    where
        M: FnMut() -> Result<Core, Error> + Send + 'static,
        Q: Fn(u64) -> Result<quic::Endpoint, Error>,
        H: Fn(AnyExchange<rsasync::movable::TcpStream>) -> F + Clone + Send + 'static,
        F: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let address = listener.local_addr();
        let shared = Shared::new(1);
        let socket = Socket::bind(address, http3.options).await?;
        let socket = socket.on_queue(http3.interface(), 0, http3.pools.budget())?;
        let endpoint = Endpoint::http3_server(socket, (http3.make)(0)?, http3.settings, http3.pools)?;
        endpoint.output_timeout(http3.output_timeout)?;
        let tally = Tally::<rsasync::movable::TcpStream>::new(connections_max, None).ok_or(NO_ROOM)?;
        let serve = {
            let handler = handler.clone();
            move |conn, ending| {
                let handler = handler.clone();
                let task = run::<rsasync::movable::TcpStream, movable::Handler, _, _, _>(
                    conn,
                    move |e| handler(AnyExchange::Quic(e)),
                    ending,
                );
                spawn_movable_spread(task).ok().map(|task| task.cancel_handle())
            }
        };
        let task = spawn_movable(accept_quic(endpoint, tally, shared.clone(), 0, serve))
            .map_err(|refused| spawn_refusal(refused.reason()))?;
        let udp = Group {
            shared,
            advert: Arc::default(),
            workers: None,
            tasks: vec![task],
        };
        let alt_svc = AltSvc {
            port: address.port(),
            max_age: http3.max_age,
        };
        let advert = udp.advert.clone();
        let make = move || make().map(|server| advertise(server, &advert));
        let tcp = Self::serve(listener, connections_max, pools, make, move |e| {
            handler(AnyExchange::Stream(e))
        });
        let (mut server, udp) = udp.start(tcp, alt_svc).await?;
        server.http3 = Some(udp);
        Ok(server)
    }
}

fn advertise(mut server: Core, advert: &Arc<Advertisement>) -> Core {
    server.advertise(advert.clone());
    server
}

/// Use the same places, close signal and handler tasks as the TCP accept loop.
async fn accept_quic<S: Tcp>(
    mut endpoint: Endpoint<S::Datagram>,
    tally: Tally<S>,
    shared: Arc<Shared>,
    index: usize,
    serve: impl Fn(Http3<S::Datagram>, Ending<S>) -> Option<CancelHandle>,
) -> Counts {
    let tally = DropGuard::new(S::rc(tally), |tally| tally.cancel());
    let advert = poll_fn(|cx| shared.start.poll(index, cx).map_or(Poll::Pending, Poll::Ready)).await;
    let accepting = DropGuard::new(advert, |advert| advert.set(None));
    let next = async |endpoint: &mut Endpoint<_>| endpoint.accept_http3().await.map_or(Event::Close, Event::Accepted);
    super::accept::<S, _, _>(&*tally, (&shared.stop, index), (&mut endpoint, next), serve).await;
    drop(accepting);
    let mut counts = tally.drain(&shared.stop, index).await;
    if endpoint.close(rsnetwork::h3::Code::NoError as u64).await.is_err() {
        counts.failed = counts.failed.saturating_add(1);
    }
    counts
}
