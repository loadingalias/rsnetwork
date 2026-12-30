//! The thread-per-core QUIC server: one UDP socket and one endpoint on each local worker, in one
//! reuse-port group and one group of [`bind::Workers`].

use core::cell::Cell;
use core::future::poll_fn;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::pin::pin;
use core::task::Poll;
use std::rc::Rc;
use std::sync::Arc;

use rsasync::driver::UdpOptions;
use rsasync::event::Event;
use rsasync::local::UdpSocket;
use rsasync::runtime::Handle;
use rsasync::task::{JoinHandle, spawn_local};
use rsnetwork::bind::quic::{self as bind, Forwards};
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::quic;

use super::{Connection, Endpoint, group};
use crate::server::{Signal, join};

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
    /// worker that failed, with the error of the bind of a socket, and with [`Kind::Overload`](rsnetwork::drive::Kind::Overload) when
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
        let signal = Arc::new(Signal::new(handle.workers()));
        let stop = signal.clone();
        let prepare = move |index, endpoint| Ok(serve_worker(index, endpoint, handler.clone(), stop.clone()));
        let (local_addr, workers, tasks) =
            group::bind(handle, address, (options, None), pools, make, None, prepare).await?;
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
        self.signal.send(code);
        while let Some(task) = self.tasks.pop() {
            let _outcome = join(task).await;
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.cancel();
        }
    }
}

/// The connections of one worker that run, and the wait for their end.
#[derive(Default)]
struct Live {
    count: Cell<usize>,
    ended: Event,
}

/// Run each connection on the worker that accepted it.
async fn serve_worker<H, F>(index: usize, endpoint: Endpoint<UdpSocket>, handler: H, signal: Arc<Signal<u64>>)
where
    H: Fn(Connection<UdpSocket>) -> F,
    F: Future<Output = ()> + 'static,
{
    let live = Rc::new(Live::default());
    let code = loop {
        match next(&endpoint, &signal, index).await {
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
