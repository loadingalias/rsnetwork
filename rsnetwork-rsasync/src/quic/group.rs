//! Bind a QUIC socket on each worker, or on worker 0 where the system does not spread the datagrams
//! of a port. Start the drivers only after all workers have their resources.

use core::cell::RefCell;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::io;
use std::rc::Rc;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rsasync::driver::UdpOptions;
use rsasync::local::UdpSocket;
#[cfg(target_os = "linux")]
use rsasync::runtime::GroupError;
use rsasync::runtime::{Handle, WorkerId};
use rsasync::task::{JoinHandle, spawn_local};
use rsnetwork::bind::quic as bind;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::quic;

use super::direct::Interface;
use super::{Endpoint, Settings, Socket, Task};
use crate::local::Start;
use crate::movable::spawn_refusal;

/// The places of the forward queue of each worker. A queued region holds a slot of the pools of
/// the worker that received it, so the bound keeps a slow worker from holding each slot of
/// another one.
const FORWARD_PLACES: NonZeroUsize = NonZeroUsize::new(16).expect("16 is positive");

const NO_WORKER: Error = Error::new(Kind::Misuse, "the runtime has no local worker");
const NO_ROOM: Error = Error::new(Kind::Overload, "the runtime has no room for the sockets of the server");

/// Each worker prepares its accept loop before it reports that it can start. The socket of the worker
/// `i` takes the receive queue `i` of the interface in `sockets`.
pub(crate) async fn bind<M, H, F>(
    handle: &mut Handle,
    address: SocketAddr,
    sockets: (UdpOptions, Option<Interface>),
    pools: Pools,
    make: M,
    settings: Option<Settings>,
    prepare: H,
) -> Result<(SocketAddr, bind::Workers, Vec<JoinHandle<F::Output>>), Error>
where
    M: Fn(u64) -> Result<quic::Endpoint, Error> + Clone + Send + 'static,
    H: Fn(usize, Endpoint<UdpSocket>) -> Result<F, Error> + Clone + Send + 'static,
    F: Future + 'static,
    F::Output: Default + Send + 'static,
{
    let count = if cfg!(target_os = "linux") {
        handle.workers()
    } else {
        handle.workers().min(1)
    };
    let (options, interface) = sockets;
    let workers = NonZeroUsize::new(count as usize).ok_or(NO_WORKER)?;
    let workers = bind::Workers::new(workers, FORWARD_PLACES, pools.budget())?;
    let start = Arc::new(Start::new(count));
    let failed = Arc::new(Mutex::new(None));
    let bound = Arc::new(OnceLock::new());
    let serve = {
        let (workers, start, failed, bound) = (workers.clone(), start.clone(), failed.clone(), bound.clone());
        move |worker: WorkerId, socket: Result<Socket<UdpSocket>, Error>| {
            let (start, failed) = (start.clone(), failed.clone());
            let made = socket.and_then(|socket| {
                let socket = socket.on_queue(interface.as_ref(), worker.index(), pools.budget())?;
                let listener = make(u64::from(worker.index()))?;
                let (inner, driver) = match settings {
                    Some(http) => bind::Endpoint::http3_server_in(socket, listener, &workers, http, pools.clone())?,
                    None => bind::Endpoint::server_in(socket, listener, &workers, pools.clone())?,
                };
                let endpoint = Endpoint {
                    inner,
                    task: Rc::new(RefCell::new(Task(None))),
                };
                bound.get_or_init(|| endpoint.local_addr());
                let run = prepare(worker.index() as usize, endpoint.clone())?;
                let gate = start.clone();
                let task = spawn_local(async move { if gate.wait().await { driver.run().await } else { Ok(()) } })
                    .map_err(|refused| spawn_refusal(refused.reason()))?;
                endpoint.task.borrow_mut().0 = Some(task);
                Ok((run, endpoint))
            });
            async move {
                if let Err(error) = &made {
                    failed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get_or_insert(*error);
                }
                start.report(made.is_ok());
                if let Ok((run, endpoint)) = made {
                    if start.wait().await {
                        drop(endpoint);
                        return run.await;
                    }
                    // A failed start returns the port to the caller before it returns the error.
                    let _closed = endpoint.close(0).await;
                }
                F::Output::default()
            }
        }
    };
    #[cfg(target_os = "linux")]
    let tasks = {
        let serve = move |worker, socket| serve(worker, Ok(Socket::adopt(socket)));
        let group = handle.udp_group(address, super::quic_options(options), serve).await;
        group.map_err(|error| start_error(group_error(error)))?.into_tasks()
    };
    #[cfg(not(target_os = "linux"))]
    let tasks = {
        let first = WorkerId::new(0);
        let serve = move || async move { serve(first, Socket::bind(address, options).await).await };
        vec![
            handle
                .spawn_on(first, serve)
                .map_err(|refused| spawn_refusal(refused.reason()))?,
        ]
    };
    let starting = DropGuard::new(start, |start| start.report(false));
    if !starting.wait().await {
        for task in tasks {
            let _ended = task.await;
        }
        return Err(failed.lock().unwrap_or_else(PoisonError::into_inner).unwrap_or(NO_ROOM));
    }
    drop(DropGuard::dismiss(starting));
    Ok((bound.get().copied().unwrap_or(address), workers, tasks))
}

/// The error of the system or of the library in the error of a group that did not start.
#[cfg(target_os = "linux")]
pub(crate) fn group_error(error: GroupError) -> io::Error {
    match error {
        GroupError::Bind(_, error) => error,
        GroupError::Spawn(_, reason) => io::Error::other(spawn_refusal(reason)),
        GroupError::Refused(_, reason) => io::Error::other(crate::socket::refusal(reason)),
        GroupError::Ended(_) => io::Error::other(crate::local::ENDED),
        _ => io::ErrorKind::OutOfMemory.into(),
    }
}

/// The error of the library for `error`, with which a server on local workers did not start.
pub(crate) fn start_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::OutOfMemory {
        return NO_ROOM;
    }
    error.downcast().unwrap_or(Error::new(
        Kind::Unsupported,
        "a worker could not bind the address of the server",
    ))
}
