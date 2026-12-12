//! The thread-per-core QUIC server: one UDP socket and one endpoint on each local worker, in one
//! reuse-port group and one group of [`bind::Workers`].

use core::cell::{Cell, RefCell};
use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::task::Poll;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::driver::UdpOptions;
use rsasync::event::Event;
use rsasync::local::UdpSocket;
use rsasync::runtime::{GroupError, Handle, WorkerId};
use rsasync::task::{CancelHandle, JoinHandle, spawn_local};
use rsnetwork::bind::quic::{self as bind, Forwards};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::quic;

use super::{Connection, Endpoint, Socket, Task, quic_options};
use crate::local::Start;
use crate::movable::spawn_refusal;
use crate::server::Signal;
use crate::socket::refusal;

/// The places of the forward queue of each worker. A queued region holds a slot of the pools of
/// the worker that received it, so the bound keeps a slow worker from holding each slot of
/// another one.
const FORWARD_PLACES: NonZeroUsize = NonZeroUsize::new(16).expect("16 is positive");

const NO_WORKER: Error = Error::new(Kind::Misuse, "the runtime has no local worker");
const NO_ROOM: Error = Error::new(
    Kind::Overload,
    "the runtime has no room for the sockets of the QUIC server",
);

/// A QUIC server on the local workers of a runtime, on Linux: one UDP socket on each worker in a
/// reuse-port group at one address, and on each one an endpoint with the worker number of its
/// worker. The kernel spreads the datagrams between the sockets by their addresses. Each
/// connection lives on the worker that took its first datagram, and its connection IDs name that
/// worker. When a client moves to another address and its datagrams reach another worker, that
/// worker gives them to the worker of the connection ([`bind::Workers`]), with no copy.
///
/// The handler runs one time for each connection, in a task of its own on the worker of the
/// connection, so it can hold `!Send` state. The server owns each task that it spawns: the serve
/// task and the driver of each worker, and the task of each connection. [`close`](Self::close)
/// closes each connection and joins each task. A server that drops before its close cancels each
/// task.
#[derive(Debug)]
pub struct Server {
    local_addr: SocketAddr,
    workers: bind::Workers,
    tasks: Vec<JoinHandle<()>>,
    signal: Arc<Signal<u64>>,
}

impl Server {
    /// Serves QUIC at `address` on the local workers of the runtime of `handle`. Binds one socket
    /// on each worker with `options` and the options of a QUIC socket, and makes the listener of
    /// each worker with `make`, which takes the worker number: give it to
    /// [`quic::Endpoint::new`], with one set of keys for each worker. Each endpoint receives into
    /// the regions of `pools`, and runs `handler` for each connection on its worker.
    ///
    /// The server serves only when each worker holds its listener and its endpoint: then no worker
    /// took a connection before. Refuses with the error of `make` or of the endpoint of the first
    /// worker that failed, with the error of the bind of a socket, and with [`Kind::Overload`] when
    /// the budget of `pools` refuses the forward queues.
    pub async fn serve<M, H, F>(
        handle: &mut Handle,
        address: SocketAddr,
        options: UdpOptions,
        pools: Pools,
        make: M,
        handler: H,
    ) -> Result<Self, Error>
    where
        M: Fn(u64) -> Result<quic::Endpoint, Error> + Clone + Send + 'static,
        H: Fn(Connection<UdpSocket>) -> F + Clone + Send + 'static,
        F: Future<Output = ()> + 'static,
    {
        let count = handle.workers();
        let workers = NonZeroUsize::new(count as usize).ok_or(NO_WORKER)?;
        let workers = bind::Workers::new(workers, FORWARD_PLACES, pools.budget())?;
        let start = Arc::new(Start::new(count));
        let signal = Arc::new(Signal::new(count));
        let failed = Arc::new(Mutex::new(None));
        let serve = {
            let (workers, start, signal, failed) = (workers.clone(), start.clone(), signal.clone(), failed.clone());
            move |worker: WorkerId, socket: UdpSocket| {
                let shared = Shared {
                    workers: workers.clone(),
                    start: start.clone(),
                    signal: signal.clone(),
                    failed: failed.clone(),
                };
                serve_worker(worker, socket, (pools.clone(), make.clone(), handler.clone()), shared)
            }
        };
        let group = handle
            .udp_group(address, quic_options(options), serve)
            .await
            .map_err(group_error)?;
        let local_addr = group.local_addr();
        let tasks = group.into_tasks();
        // A call that drops before the start refuses it, so each task ends.
        let starting = DropGuard::new(Arc::clone(&start), |start| start.report(false));
        let started = start.wait().await;
        drop(DropGuard::dismiss(starting));
        if !started {
            // Each task ends at the refusal, and drops its socket.
            for task in tasks {
                let _outcome = task.join().await;
            }
            let failure = *failed.lock().unwrap_or_else(PoisonError::into_inner);
            return Err(failure.unwrap_or(NO_ROOM));
        }
        Ok(Self {
            local_addr,
            workers,
            tasks,
            signal,
        })
    }

    /// The address of each socket: with port 0, the port that the bind on worker 0 got.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// What the endpoint of the worker with the index `worker` did with the datagrams of the
    /// connections of other workers, or `None` for no such worker.
    pub fn forwards(&self, worker: usize) -> Option<Forwards> {
        self.workers.report(worker)
    }

    /// Closes the server: each endpoint stops its accepts and closes each connection with the code
    /// `code` of the application, as [`Endpoint::close`] does. Then the server joins each task:
    /// the driver of each worker after the closing period of its connections, and the task of each
    /// connection after its handler returns.
    ///
    /// Refuses no code: a code above 2^62 - 1 closes each connection with no frame of the
    /// application, as the drop of its endpoint does.
    pub async fn close(mut self, code: u64) {
        self.signal.close(code);
        let tasks = core::mem::take(&mut self.tasks);
        // A close that drops before it returns cancels each task, as a drop of the server does:
        // the drop of a join handle does not cancel its task.
        let cancels: Vec<CancelHandle> = tasks.iter().map(JoinHandle::cancel_handle).collect();
        let cancel = DropGuard::new(cancels, |cancels| cancels.iter().for_each(CancelHandle::cancel));
        for task in tasks {
            let _outcome = task.join().await;
        }
        drop(DropGuard::dismiss(cancel));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.cancel_handle().cancel();
        }
    }
}

/// What the serve tasks of the workers share.
struct Shared {
    workers: bind::Workers,
    start: Arc<Start>,
    signal: Arc<Signal<u64>>,
    /// The error of the first worker that failed.
    failed: Arc<Mutex<Option<Error>>>,
}

/// The connections of one worker that run, and the wait for their end.
#[derive(Default)]
struct Live {
    count: Cell<usize>,
    ended: Event,
}

/// Makes the endpoint of `worker` on `socket`, reports it to the start, and when each worker
/// started, runs `handler` for each connection until the close.
async fn serve_worker<M, H, F>(
    worker: WorkerId,
    socket: UdpSocket,
    (pools, make, handler): (Pools, M, H),
    shared: Shared,
) where
    M: Fn(u64) -> Result<quic::Endpoint, Error>,
    H: Fn(Connection<UdpSocket>) -> F,
    F: Future<Output = ()> + 'static,
{
    let index = worker.index() as usize;
    let made = make(u64::from(worker.index())).and_then(|listener| {
        let socket = Socket::adopt(socket);
        let (inner, driver) = bind::Endpoint::server_in(socket, listener, &shared.workers, pools)?;
        // The driver receives only after the start: until then, datagrams wait in the socket.
        let gate = Arc::clone(&shared.start);
        let task = spawn_local(async move { if gate.wait().await { driver.run().await } else { Ok(()) } })
            .map_err(|refused| spawn_refusal(refused.reason()))?;
        Ok(Endpoint {
            inner,
            task: Rc::new(RefCell::new(Task(Some(task)))),
        })
    });
    if let Err(error) = &made {
        shared
            .failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(*error);
    }
    shared.start.report(made.is_ok());
    let Ok(endpoint) = made else { return };
    if !shared.start.wait().await {
        return;
    }
    let live = Rc::new(Live::default());
    let code = loop {
        match next(&endpoint, &shared.signal, index).await {
            Next::Connection(connection) => {
                live.count.update(|count| count + 1);
                let ending = DropGuard::new(Rc::clone(&live), |live: Rc<Live>| {
                    live.count.update(|count| count - 1);
                    live.ended.notify_all();
                });
                // A refused spawn drops the connection, which closes it with the code 0.
                let _task = spawn_local({
                    let connection = handler(connection);
                    async move {
                        connection.await;
                        drop(ending);
                    }
                });
            }
            Next::Ended => break 0,
            Next::Close(code) => break code,
        }
    };
    let _closed = endpoint.close(code).await;
    // The close ended each connection, so each handler call refuses, and each task ends.
    while live.count.get() > 0 {
        let ended = live.ended.wait();
        if live.count.get() == 0 {
            break;
        }
        ended.await;
    }
}

/// What a serve task does next.
enum Next {
    Connection(Connection<UdpSocket>),
    /// The endpoint ended: its driver failed.
    Ended,
    /// The server closes with this code.
    Close(u64),
}

/// The next connection of `endpoint`, or the close of `signal` for the task with the index `task`.
async fn next(endpoint: &Endpoint<UdpSocket>, signal: &Signal<u64>, task: usize) -> Next {
    let mut accept = pin!(endpoint.accept());
    poll_fn(|cx| {
        if let Some(code) = signal.poll(task, cx) {
            return Poll::Ready(Next::Close(code));
        }
        accept
            .as_mut()
            .poll(cx)
            .map(|accepted| accepted.map_or(Next::Ended, Next::Connection))
    })
    .await
}

/// The error of a group that did not start.
fn group_error(error: GroupError) -> Error {
    match error {
        GroupError::Spawn(_, reason) => spawn_refusal(reason),
        GroupError::Refused(_, reason) => refusal(reason),
        GroupError::Bind(..) => Error::new(
            Kind::Unsupported,
            "a worker could not bind the address of the QUIC server",
        ),
        GroupError::Ended(_) => Error::new(Kind::Cancelled, "a worker stopped before the start of the QUIC server"),
        _ => NO_ROOM,
    }
}
