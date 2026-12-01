//! The thread-per-core binding: the connections of the core on the local workers of an rsasync
//! runtime.
//!
//! Each connection lives on the worker that made its stream, for its whole life: the stream and
//! the futures of its calls are not `Send`, so the compiler keeps them there. A handler can hold
//! `!Send` state, such as an `Rc`.
//!
//! - [`client::Http1`], [`server::Http`], and [`tls::Stream`] are the connections of the core on
//!   a TCP stream of the worker. Each call awaits the progress that it needs, so a body read moves
//!   its own bytes: no task and no second object to poll.
//! - [`server::Server`] binds one listener on each worker, in one reuse-port group, and serves
//!   each connection in a task of its worker. Its close stops the accepts, drains each
//!   connection, and joins each task.
//! - [`Socket`] is the step of each call: a connection of the core, its stream, and the
//!   [`Clock`](crate::Clock). It drives each vocabulary of the core.

pub mod client;
pub mod server;
mod shared;
mod socket;
pub mod tls;

pub use socket::Socket;
