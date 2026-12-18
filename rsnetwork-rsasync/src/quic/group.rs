//! Bind a QUIC socket on each worker. Start the drivers only after all workers have their resources.

use core::cell::RefCell;
use core::mem::DropGuard;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

use rsasync::driver::UdpOptions;
use rsasync::local::UdpSocket;
use rsasync::runtime::{GroupError, Handle, WorkerId};
use rsasync::task::{JoinHandle, spawn_local};
use rsnetwork::bind::quic as bind;
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::quic;

use super::{Endpoint, Settings, Socket, Task, quic_options};
use crate::local::Start;
use crate::movable::spawn_refusal;
use crate::socket::refusal;

/// The places of the forward queue of each worker. A queued region holds a slot of the pools of
/// the worker that received it, so the bound keeps a slow worker from holding each slot of
/// another one.
const FORWARD_PLACES: NonZeroUsize = NonZeroUsize::new(16).expect("16 is positive");

const NO_WORKER: Error = Error::new(Kind::Misuse, "the runtime has no local worker");
const NO_ROOM: Error = Error::new(Kind::Overload, "the runtime has no room for the sockets of the server");

/// Each worker prepares its accept loop before it reports that it can start.
pub(crate) async fn bind<M, H, F>(
    handle: &mut Handle,
    address: SocketAddr,
    options: UdpOptions,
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
    let count = handle.workers();
    let workers = NonZeroUsize::new(count as usize).ok_or(NO_WORKER)?;
    let workers = bind::Workers::new(workers, FORWARD_PLACES, pools.budget())?;
    let start = Arc::new(Start::new(count));
    let failed = Arc::new(Mutex::new(None));
    let serve = {
        let (workers, start, failed) = (workers.clone(), start.clone(), failed.clone());
        move |worker: WorkerId, socket: UdpSocket| {
            let (start, failed) = (start.clone(), failed.clone());
            let made = make(u64::from(worker.index())).and_then(|listener| {
                let socket = Socket::adopt(socket);
                let (inner, driver) = match settings {
                    Some(http) => bind::Endpoint::http3_server_in(socket, listener, &workers, http, pools.clone())?,
                    None => bind::Endpoint::server_in(socket, listener, &workers, pools.clone())?,
                };
                let endpoint = Endpoint {
                    inner,
                    task: Rc::new(RefCell::new(Task(None))),
                };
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
    let group = handle
        .udp_group(address, quic_options(options), serve)
        .await
        .map_err(group_error)?;
    let address = group.local_addr();
    let tasks = group.into_tasks();
    let starting = DropGuard::new(start, |start| start.report(false));
    if !starting.wait().await {
        for task in tasks {
            let _outcome = task.join().await;
        }
        return Err(failed.lock().unwrap_or_else(PoisonError::into_inner).unwrap_or(NO_ROOM));
    }
    drop(DropGuard::dismiss(starting));
    Ok((address, workers, tasks))
}

/// The error of a group that did not start.
pub(crate) fn group_error(error: GroupError) -> Error {
    match error {
        GroupError::Spawn(_, reason) => spawn_refusal(reason),
        GroupError::Refused(_, reason) => refusal(reason),
        GroupError::Bind(..) => Error::new(Kind::Unsupported, "a worker could not bind the address of the server"),
        GroupError::Ended(_) => Error::new(Kind::Cancelled, "a worker stopped before the start of the server"),
        _ => NO_ROOM,
    }
}
