//! The request loop of a server connection: a handler for each request, and a task for each
//! handler that waits.

use core::fmt;
use core::future::poll_fn;
use core::mem::DropGuard;
use core::panic::AssertUnwindSafe;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker, ready};
use std::panic::catch_unwind;

use rstypes::capacity::{Budget, Permit};

use super::super::Share;
use crate::drive::Error;
use crate::server::Closed;
use crate::time::Deadline;

/// The first polls that a connection makes before it lets the other tasks of its thread run: the
/// operations that Tokio gives a task.
const FIRST_POLLS_MAX: u32 = 128;

/// A server connection that [`serve`] serves: an [`Http`](super::Http), or a
/// [`Server`](crate::bind::quic::http3::Server) of HTTP/3.
pub trait Serves: Clone {
    /// A request and its response.
    type Exchange;

    /// Makes the loop that calls [`request`](Self::request) the owner of the I/O.
    fn own_io(&mut self) {}

    /// Gives up the drive before a handler runs in the task of the loop, so that the calls of the
    /// handler move their own bytes.
    fn yield_drive(&self) {}

    /// Gives the next request when it arrives, or `None` when the connection takes no more.
    fn request(&mut self) -> impl Future<Output = Result<Option<Self::Exchange>, Error>>;

    /// Gives the next request that arrived already, with no turn of the connection.
    fn waiting(&mut self) -> Option<Self::Exchange> {
        None
    }

    /// Whether other requests come while the handler of `exchange` runs.
    fn concurrent(_exchange: &Self::Exchange) -> bool {
        true
    }

    /// The budget that pays for the first polls of the handlers.
    fn budget(&self) -> Budget;

    /// Drains the connection, with `deadline`. A connection that ended refuses it.
    fn shutdown(&self, deadline: Deadline) -> Result<(), Error>;

    /// Ends the connection after its last exchange, and gives its end.
    fn close(&mut self) -> impl Future<Output = Result<Closed, Error>>;
}

/// The task of a handler that waits, on the runtime of a binding: a handle that cancels it.
pub trait Task<F>: Sized {
    /// Starts a task that runs `handler`. Gives `handler` back when the runtime has no room for a task.
    fn spawn(handler: F) -> Result<Self, F>;

    /// Cancels the task. A task that ended ignores it.
    fn cancel(&self);
}

/// The pinned place of a handler, with its charge.
///
/// Each handler that completes in its first poll uses the place of the handler before it. A handler
/// that waits takes the place to its task.
struct Place<F> {
    handler: Pin<Box<Option<F>>>,
    _charge: Permit,
}

impl<F: Future<Output = Result<(), Error>>> Place<F> {
    /// A free place, which `budget` pays for, or `None` when the budget or the allocator refuses it.
    fn new(budget: &Budget) -> Option<Self> {
        let charge = budget.reserve(size_of::<Option<F>>() as u64).ok()?;
        // `Box::try_new(None)` copies the whole size of a handler.
        let place = Box::try_new_uninit().ok()?;
        Some(Self {
            handler: Box::into_pin(Box::write(place, None)),
            _charge: charge,
        })
    }

    /// Polls the handler that `make` gives one time, in its place. Gives whether it failed. A handler
    /// that panics failed, as in a task of its own. Gives `None` when `make` gives none.
    fn first(&mut self, cx: &mut Context<'_>, make: impl FnOnce() -> Option<F>) -> Option<Poll<bool>> {
        let polled = catch_unwind(AssertUnwindSafe(|| {
            self.handler.set(make());
            Some(self.handler.as_mut().as_pin_mut()?.poll(cx))
        }));
        if !matches!(polled, Ok(Some(Poll::Pending))) {
            self.handler.set(None);
        }
        polled.map_or(Some(Poll::Ready(true)), |polled| {
            Some(polled?.map(|handled| handled.is_err()))
        })
    }
}

/// The handlers of one connection that have a task.
struct Handlers<T> {
    /// The place of each handler that runs, with its task: `None` until its spawn returned.
    tasks: Vec<Option<Option<T>>>,
    /// A handler gave an error, or its task ended before its result.
    failed: bool,
    /// The task of the connection, which waits for the end of each handler.
    waiter: Option<Waker>,
}

/// The place of one handler in the record of its connection. Its drop frees the place, also when
/// the task of the handler is cancelled or panics, which counts as a failure.
struct Token<B: Share, T> {
    handlers: B::Shared<Handlers<T>>,
    /// `None` when the allocator refused a place.
    at: Option<usize>,
    failed: bool,
}

impl<B: Share, T> Drop for Token<B, T> {
    fn drop(&mut self) {
        let waiter = B::with(&self.handlers, |handlers| {
            if let Some(at) = self.at {
                handlers.tasks[at] = None;
            }
            handlers.failed |= self.failed;
            handlers.waiter.take()
        });
        if let Some(waker) = waiter {
            waker.wake();
        }
    }
}

/// A handler that waits after its first poll: the future of its task.
pub struct Handling<B: Share, F, T> {
    place: Place<F>,
    /// It drops after the handler, so a connection whose handlers ended has no open exchange.
    token: Token<B, T>,
}

impl<B: Share, F, T> fmt::Debug for Handling<B, F, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handling").finish_non_exhaustive()
    }
}

impl<B: Share, F: Future<Output = Result<(), Error>>, T> Future for Handling<B, F, T> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let handler = self.place.handler.as_mut().as_pin_mut();
        let handled = ready!(handler.expect("a handler that waits is in its place").poll(cx));
        self.token.failed = handled.is_err();
        Poll::Ready(())
    }
}

impl<B: Share, F, T: Task<Self>> Handling<B, F, T> {
    /// Starts the task of the handler in `place`, and records it in `handlers`. Gives the handler back
    /// when the allocator or the runtime has no room for it.
    fn start(place: Place<F>, handlers: &B::Shared<Handlers<T>>) -> Result<(), Self> {
        let at = B::with(handlers, |Handlers { tasks, .. }| {
            let at = tasks.iter().position(Option::is_none).unwrap_or(tasks.len());
            if at == tasks.len() {
                tasks.try_reserve(1).ok()?;
                tasks.push(None);
            }
            tasks[at] = Some(None);
            Some(at)
        });
        let handling = Self {
            place,
            token: Token {
                handlers: handlers.clone(),
                at,
                failed: true,
            },
        };
        let Some(at) = at else { return Err(handling) };
        let task = T::spawn(handling)?;
        B::with(handlers, |handlers| {
            // A task that ended already left its place.
            if let Some(held) = &mut handlers.tasks[at] {
                *held = Some(task);
            }
        });
        Ok(())
    }
}

/// Serves `connection`: it runs `handler` for each request until the connection takes no more, and
/// then drives the rest of the connection. Gives whether the connection and each handler ended with
/// no error.
///
/// `expiry` ends at the deadline of the close of the server, after a [`Serves::shutdown`] with that
/// deadline. Then the call cancels each handler that did not end, and gives `None`: drop the connection.
/// A call that drops cancels each handler too.
///
/// On HTTP/1.1, a handler runs in the task of this call, and the next request comes after it. On HTTP/2
/// and HTTP/3, the first poll of each handler runs in this task. A handler that completes in it, such as
/// that of a small response, costs no task: its calls queue its response, and the next turn of the
/// connection sends it. A handler that waits gets a task of its own. So a handler that computes for
/// long lets the other streams of its connection run when it yields first. With no memory for the
/// handler or no room for its task, the handler runs in this task, before the next request.
pub async fn serve<B, T, C, H, F>(
    connection: &mut C,
    handler: H,
    mut expiry: Pin<&mut impl Future<Output = ()>>,
) -> Option<bool>
where
    B: Share,
    T: Task<Handling<B, F, T>>,
    C: Serves,
    H: Fn(C::Exchange) -> F,
    F: Future<Output = Result<(), Error>>,
{
    connection.own_io();
    let handlers = Handlers {
        tasks: Vec::new(),
        failed: false,
        waiter: None,
    };
    let handlers = DropGuard::new(B::share(handlers), |handlers| cancel::<B, F, T>(&handlers));
    let served = {
        let mut served = pin!(requests::<B, T, C, H, F>(connection, handler, &handlers));
        poll_fn(|cx| {
            // The close goes first, so no handler gets a request in a poll that starts after it.
            let expired = expiry.as_mut().poll(cx).is_ready();
            match served.as_mut().poll(cx) {
                Poll::Pending if expired => Poll::Ready(None),
                served => served.map(Some),
            }
        })
        .await
    };
    if served.is_none() {
        cancel::<B, F, T>(&handlers);
        drain::<B, T>(&handlers).await;
    }
    served
}

/// Runs `handler` for each request of `connection`, as [`serve`] says.
async fn requests<B, T, C, H, F>(connection: &mut C, mut handler: H, handlers: &B::Shared<Handlers<T>>) -> bool
where
    B: Share,
    T: Task<Handling<B, F, T>>,
    C: Serves,
    H: Fn(C::Exchange) -> F,
    F: Future<Output = Result<(), Error>>,
{
    let budget = connection.budget();
    let (mut failed, mut polls) = (false, 0);
    loop {
        let request = {
            let mut request = pin!(connection.request());
            poll_fn(|cx| {
                let request = request.as_mut().poll(cx);
                // The other tasks run while the connection waits.
                if request.is_pending() {
                    polls = 0;
                }
                request
            })
            .await
        };
        let exchange = match request {
            Ok(Some(exchange)) => exchange,
            Ok(None) => break,
            Err(_) => {
                failed = true;
                break;
            }
        };
        if !C::concurrent(&exchange) {
            failed |= handler(exchange).await.is_err();
            continue;
        }
        // The first poll of the handler of this exchange, and of each other one that arrived. Gives an
        // exchange with no memory for its handler.
        let refused = {
            let mut next = Some(exchange);
            loop {
                let mut place = None;
                poll_fn(|cx| {
                    loop {
                        if polls == FIRST_POLLS_MAX {
                            polls = 0;
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        if place.is_none() {
                            place = Place::new(&budget);
                        }
                        let make = || next.take().or_else(|| connection.waiting()).map(&mut handler);
                        let first = place.as_mut().and_then(|place| place.first(cx, make));
                        polls += u32::from(first.is_some());
                        match first {
                            Some(Poll::Ready(ended)) => failed |= ended,
                            Some(Poll::Pending) | None => return Poll::Ready(()),
                        }
                    }
                })
                .await;
                match place {
                    Some(place) if place.handler.is_some() => {
                        if let Err(handling) = Handling::<B, F, T>::start(place, handlers) {
                            connection.yield_drive();
                            handling.await;
                        }
                    }
                    // A connection that waits holds no place.
                    Some(_) => break None,
                    None => break next.take().or_else(|| connection.waiting()),
                }
            }
        };
        if let Some(exchange) = refused {
            connection.yield_drive();
            failed |= handler(exchange).await.is_err();
        }
    }
    drain::<B, T>(handlers).await;
    failed |= B::with(handlers, |handlers| handlers.failed);
    !failed & connection.close().await.is_ok_and(|closed| closed.result.is_ok())
}

/// Cancels the task of each handler that runs.
fn cancel<B: Share, F, T: Task<Handling<B, F, T>>>(handlers: &B::Shared<Handlers<T>>) {
    B::with(handlers, |handlers| {
        handlers.tasks.iter().flatten().flatten().for_each(T::cancel)
    });
}

/// Waits until each handler ended.
async fn drain<B: Share, T>(handlers: &B::Shared<Handlers<T>>) {
    poll_fn(|cx| {
        B::with(handlers, |handlers| {
            if handlers.tasks.iter().all(Option::is_none) {
                return Poll::Ready(());
            }
            handlers.waiter = Some(cx.waker().clone());
            Poll::Pending
        })
    })
    .await;
}
