//! Sans-I/O HTTP and QUIC networking. This crate is in development.
//!
//! [`value`] holds the checked values of HTTP: methods, request targets, statuses, field lines,
//! authorities, and schemes. Each protocol of the core uses them. [`message`] is the message model
//! that each protocol shares: the heads of a received request and response, and the stream of
//! each exchange. [`priority`] is the priority of a response (RFC 9218), which HTTP/2 and HTTP/3
//! schedule by.
//!
//! [`client`] and [`server`] are the application API: a client for each version, one server for
//! HTTP/1.1 and HTTP/2, and one for HTTP/3. Each is one connection with no I/O.
//!
//! [`h1`] is HTTP/1.1, with HTTP/1.0 peers, for servers and clients: a server engine and a client
//! engine, and the parsers and writers that they use. It does no I/O, so any runtime or event
//! loop can drive it.
//!
//! [`drive`] is the interface that each protocol engine shares: received and output regions,
//! their exact acknowledgements, the result of each drive, and the errors. [`body`] is the body
//! model that each protocol shares: terminal outcomes, trailers, a consumer that reads a body
//! into regions of the caller, bounded collection, and the bodies that a sender gives.
//!
//! [`hpack`] is the header compression of HTTP/2: an encoder and a decoder, each the one owner of
//! its dynamic table. [`h2`] is HTTP/2: the frame codec, and the engine of one connection with
//! its streams and flow control. [`qpack`] is the field compression of HTTP/3, with its encoder
//! and decoder streams.
//! [`h3`] is HTTP/3: [`h3::frame`] reads HTTP/3 frames from successive regions of one QUIC
//! stream. With the `tls` feature, `h3::Connection` exchanges requests and responses over one QUIC
//! connection.
//!
//! [`tls`] is TLS 1.3 (the default `tls` feature): the configuration of each end, and the engine
//! that runs an HTTP engine over TLS records, with the cryptography of rscrypto. [`quic`] is the
//! QUIC transport of the family, on the QUIC API of rustls, with the `tls` feature.
//! [`diagnostic`] is the TLS key log, the packet capture, and the qlog of the connections of a
//! TLS configuration, each to a bounded sink that the caller reads.
//!
//! The `http` feature adds `http`, which converts checked messages to the types of the `http`
//! crate. The `tower` feature adds `tower`, which dispatches Tower services on a host that drives
//! the native exchange.
//!
//! [`host`] is the caller-driven host: one connection that the application drives from its own
//! event loop, with no runtime. [`bind`] is the awaited calls of a runtime binding: a binding
//! implements the effects of its runtime, and each call of the clients, the server, and the TLS
//! stream comes from this crate.
//!
//! [`buffer`], [`capacity`], and [`time`] are the buffer, capacity, and time modules of the
//! runtime family, which the public API uses. They are the same modules that `rsasync` gives, so
//! a value from either path is the same type.
//!
//! The `tcp` feature adds [`host::Tcp`], which binds a connection to a nonblocking std TCP socket.
//!
//! The `grpc` feature adds `grpc`: gRPC calls on the HTTP/2 client, with the message bytes of the
//! caller's codec. The `websocket` feature adds `websocket`: WebSockets of the clients and the
//! servers on each version.

// The TCP binding reads into uninitialized memory with no zeroing, takes the outputs of one write
// from an iterator, and aborts a connection with a reset. Each feature leaves when std makes it stable.
#![cfg_attr(
    feature = "tcp",
    feature(read_buf, core_io_borrowed_buf, iter_next_chunk, tcp_linger)
)]
// The proxy configuration and QUIC listener must return an error if allocation fails.
#![feature(allocator_ext)]
// The last owner of a head writes it again with no locked operation.
#![feature(get_mut_unchecked)]
// A client keeps its TLS state when the version that ALPN selected replaces the handshake engine.
#![cfg_attr(feature = "tls", feature(type_changing_struct_update))]
// The automatic client reports a host with no free descriptor as an overload.
#![cfg_attr(all(feature = "tls", feature = "udp"), feature(io_error_too_many_open_files))]
// The HPACK and QPACK encoders zero the free bytes of a block, and then write it in place.
#![feature(maybe_uninit_fill)]
// Read unsigned decimal fields from the wire bytes.
#![feature(int_from_ascii)]
// HTTP field validation and the AVX-512 Huffman encoder use safe vector loads.
// Long HTTP values can request the next cache lines before the scan reaches them.
#![feature(portable_simd, hint_prefetch)]

pub use rstypes::{buffer, capacity, time};

pub mod bind;
pub mod body;
pub mod client;
#[cfg(feature = "coding")]
pub mod coding;
#[cfg(feature = "tls")]
pub mod diagnostic;
#[cfg(feature = "dns")]
pub mod dns;
pub mod drive;
#[cfg(feature = "grpc")]
pub mod grpc;
pub mod h1;
pub mod h2;
pub mod h3;
#[cfg(feature = "hook")]
pub mod hook;
pub mod host;
pub mod hpack;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "tower")]
pub use http::tower;
mod link;
pub mod message;
pub mod priority;
pub mod qpack;
#[cfg(feature = "tls")]
pub mod quic;
pub mod server;
mod structured;
#[cfg(feature = "tls")]
pub mod tls;
pub mod value;
mod varint;
mod watch;
#[cfg(feature = "websocket")]
pub mod websocket;
