# Serve and send HTTP/3 requests

HTTP/3 carries [requests](client.md) and [responses](server.md) over QUIC.
On [rsasync](#serve-http3-on-rsasync) and [Tokio](#serve-http3-on-tokio), one handler can serve HTTP/1.1, HTTP/2 and HTTP/3.
Both bindings advertise HTTP/3 in TCP responses while the QUIC listener accepts connections.
[Your own event loop](#serve-and-send-from-your-own-event-loop) can also serve and send HTTP/3.

See the [supported platforms](platforms.md).

## Prerequisites

- Use the [QUIC prerequisites](quic.md#prerequisites) of your runtime, including receive pools with 64 KiB slots.
- Offer the ALPN name `h3` in the client and server TLS configurations for QUIC.
- Allow at least three unidirectional streams in `quic::Limits`. `Limits::DEFAULT` permits them.
- Give the binding's `quic::Settings` the [HTTP/3 limits](#limits-and-shutdown) and the maximum received body size in `body_bytes`. `Settings::CLIENT` and `Settings::SERVER` give the [default limits](limits.md#default-limits) of each side.

## Serve HTTP/3 on rsasync

This function starts a local server for all three versions. Use a runtime with local workers and
[TCP receive buffers](rsasync.md#prerequisites). Give `make` the same TLS setup as for `local::Server::serve`.
The UDP factory shares one set of keys and gives each worker its own listener.

```rust
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::sync::Arc;

use rsasync::runtime::Handle;
use rsnetwork::buffer::Lease;
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::Http;
use rsnetwork::tls::ServerConfig;
use rsnetwork::value::Status;
use rsnetwork_rsasync::local::{Accept, Server};
use rsnetwork_rsasync::quic::Settings;
use rsnetwork_rsasync::server::Http3Listener;

async fn start(
    handle: &mut Handle,
    address: SocketAddr,
    tcp: Pools,
    make: impl Fn() -> Result<Http, Error> + Clone + Send + 'static,
    config: ServerConfig,
    udp: Pools,
    budget: Budget,
) -> Result<Server, Box<dyn std::error::Error>> {
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT)?);
    let listener = Http3Listener::new(Settings::SERVER, udp, move |worker| {
        quic::Endpoint::new(&config, keys.clone(), worker, EndpointLimits::default(), Limits::DEFAULT, &budget)
    });
    let accept = Accept::new(NonZeroUsize::MIN);
    Ok(Server::serve_all(handle, address, accept, tcp, make, listener, |mut exchange| async move {
        exchange.respond_with(Status::OK, &[], &Lease::from(&b"hello"[..])).await
    }).await?)
}
```

The example permits one TCP connection and one QUIC connection per worker. It limits each received HTTP/3 body to 1 MiB.
Set `listener.options` for UDP, and `listener.output_timeout` for the [output timeout](server.md#output-timeout).
`listener.max_age` is the time of the [advertisement](server.md#advertise-http3), 24 hours by default.
A handler can supply its own `alt-svc` field.
On Linux, `listener.xdp` takes the datagrams with no network stack: see [AF_XDP](xdp.md).

Use the [movable start call](rsasync.md#serve-all-three-http-versions) with the same listener and handler for the movable pool.
A GET on any version returns status 200 and the five bytes `hello`.
Call `server.close(deadline).await` to drain both transports and join the tasks.

For HTTP/3 alone, call `Endpoint::http3_server(socket, listener, settings, pools)?` with a core `quic::Endpoint`.
Await `endpoint.accept_http3()` for each `quic::Http3` connection. Await `connection.request()` for each exchange.
Finish or drop the exchanges before `connection.close().await`. Then call `endpoint.close(0).await`.

## Send HTTP/3 requests on rsasync

Use an [rsasync UDP socket](quic.md#run-quic-on-rsasync) of the selected mode.
Keep the endpoint until all its clients close.

```rust
use core::net::SocketAddr;
use rsnetwork::capacity::Budget;
use rsnetwork::quic::{Connection, Limits};
use rsnetwork::tls::ClientConfig;
use rsnetwork_rsasync::quic::{Endpoint, Http3Client, Settings};
use rsnetwork_rsasync::{Clock, Udp};

async fn connect<S: Udp>(
    endpoint: &Endpoint<S>,
    address: SocketAddr,
    name: &str,
    config: &ClientConfig,
    settings: Settings,
    budget: &Budget,
) -> Result<Http3Client<S>, Box<dyn std::error::Error>> {
    let path = endpoint.path(address)?;
    let core = Connection::client(config, name, path, Limits::DEFAULT, budget, Clock.now())?;
    Ok(endpoint.connect_http3(core, settings).await?)
}
```

1. Make the endpoint with `Endpoint::client(socket, pools)?`. Give `connect` the server name from its certificate.
2. Await `client.send(&request, Clock.deadline(timeout))` to get a `quic::Http3Request`.
3. Await `response()` for the head. Read the body with `next()`, `read_into()` or `collect()`.
4. Drop the request when done. Await `client.close()`, then `endpoint.close(0)`.

The deadline covers the response body. A deadline or a dropped request resets only that stream.
Dropping the last endpoint cancels its driver and wakes pending calls.

## Serve HTTP/3 on Tokio

Make the endpoint with `Endpoint::http3_server`, and give it to `server.serve_http3` of a server
that serves HTTP/1.1 and HTTP/2. The handler gets a `server::Exchange` for each version, so one
handler serves each of them:

```rust
use core::time::Duration;
use std::net::UdpSocket;
use std::sync::Arc;

use rsnetwork::buffer::Lease;
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::tls::ServerConfig;
use rsnetwork::value::Status;
use rsnetwork_tokio::Pools;
use rsnetwork_tokio::quic::{Endpoint, Settings};
use rsnetwork_tokio::server::{Exchange, Server};

/// Answers each request with `hello`, on HTTP/1.1, HTTP/2, and HTTP/3.
async fn hello(mut exchange: Exchange) -> Result<(), Error> {
    exchange.respond_with(Status::OK, &[], &Lease::from(&b"hello"[..])).await
}

/// Adds HTTP/3 on UDP port 443 to `server`. `config` offers the ALPN name `h3`.
fn add_http3(
    server: &mut Server,
    config: &ServerConfig,
    settings: Settings,
    pools: Pools,
    budget: &Budget,
) -> Result<(), Box<dyn std::error::Error>> {
    let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT)?);
    let listener = quic::Endpoint::new(config, keys, 0, EndpointLimits::default(), Limits::DEFAULT, budget)?;
    let endpoint = Endpoint::http3_server(UdpSocket::bind("0.0.0.0:443")?, listener, settings, pools)?;
    server.serve_http3(endpoint, Duration::from_secs(86_400), hello);
    Ok(())
}
```

Give the same handler to `Server::serve`. On HTTP/3, a handler that waits gets a task of its own,
as on HTTP/2. `server.close(deadline)` drains the connections of both transports, joins each task,
and closes the endpoint. Its `Report` counts the connections of both.
`endpoint.output_timeout(Some(time))?` sets the [output timeout](server.md#output-timeout) of each
connection that starts after it.

From the call of `serve_http3`, each HTTP/1.1 and HTTP/2 response carries
`alt-svc: h3=":443"; ma=86400`: the UDP port of the endpoint and the `max_age` of the call, in
seconds. A client then learns that it can use HTTP/3 (RFC 7838). A response before the call
advertises nothing, and so does each response after the endpoint stopped its accepts. A handler
that sets its own `alt-svc` field keeps it, and the server adds no second one. Without a `Server`,
give each server connection an `Advertisement`: see [advertise HTTP/3](server.md#advertise-http3).

Without a `Server`, take each connection with `endpoint.accept_http3()`, and each request with
`request()` on it: the calls of `quic::Http3` are those of a server connection on the
[Tokio page](tokio.md#a-server-and-its-tasks). An HTTP/3 endpoint refuses `accept` with
`Kind::Misuse`, and a raw QUIC endpoint refuses `accept_http3`.

## Send HTTP/3 requests on Tokio

`endpoint.connect_http3(connection, settings)` gives a `quic::Http3Client` after the handshake. Its
`send` gives a `quic::Http3Request` for each request, which a task of its own can hold. Its calls are
those of the HTTP/2 exchange on Tokio: `write`, `finish`, `finish_with_trailers`, `response`,
`next`, `read_into`, `collect`, and `delivered`.

```rust
use core::net::SocketAddr;
use core::time::Duration;

use rsnetwork::body::Collect;
use rsnetwork::buffer::WriteLoan;
use rsnetwork::capacity::Budget;
use rsnetwork::client::Request;
use rsnetwork::quic::{self, Limits};
use rsnetwork::tls::ClientConfig;
use rsnetwork::value::{Authority, Method, Target};
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::quic::{Endpoint, Settings};

/// Sends one GET request to `server` over HTTP/3, and gives its body. `config` offers `h3`.
async fn get(
    endpoint: &Endpoint,
    config: &ClientConfig,
    server: SocketAddr,
    settings: Settings,
    budget: &Budget,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let path = endpoint.path(server)?;
    let core = quic::Connection::client(config, "example.com", path, Limits::DEFAULT, budget, Clock.now())?;
    let client = endpoint.connect_http3(core, settings).await?;
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/")?,
        authority: Authority::new(b"example.com")?,
        fields: &[],
        length: Some(0),
    };
    let mut sent = client.send(&request, Clock.deadline(Duration::from_secs(10))).await?;
    sent.response().await?;
    let mut region = WriteLoan::new(Vec::with_capacity(64 * 1024));
    let Collect::Complete(_) = sent.collect(&mut region).await? else {
        return Err("the body is not complete".into());
    };
    drop(sent);
    client.close().await?;
    Ok(region.filled().to_vec())
}
```

`send` waits while the connection has no stream for the request. The deadline covers the response
head and each byte of the body: at the deadline, a call fails with `Kind::Deadline`, and only the
stream of the request resets, with `H3_REQUEST_CANCELLED`. A request that drops before its end
resets its stream in the same way, and the connection goes on. `close` sends GOAWAY, waits for the
streams to drain, and closes QUIC with `H3_NO_ERROR`. A response that arrived before the end of its
connection stays readable.

## Send a request as early data

A client that resumes a session can send a request with its ClientHello (0-RTT). The answer comes
one round trip earlier. **An attacker can replay that request at any later time** (RFC 8470), so
send only a request whose copy does no harm, for example a read.

Configure both ends as for [early data on QUIC](quic.md#send-early-data). Then:

1. On the client, call `connect_http3_early` and `send_early` in place of `connect_http3` and
   `send`. With no session, or when the server refuses the early data, the request goes after the
   handshake. A request of `send` is never early data.

```rust
let client = endpoint.connect_http3_early(core, settings)?;
let mut sent = client.send_early(&request, deadline).await?;
```

2. On the server, ask `is_early` before an action that must not run two times, and wait for the
   handshake. After `established`, the request is not a replay:

```rust
if exchange.head().is_early() && !can_run_twice(exchange.head()) {
    exchange.established().await?;
}
```

A server can also answer `425 (Too Early)`. The client then sends the request again with `send`.
A [handler with `http` types](http-conversions.md) gets the mark as the `rsnetwork::http::EarlyData`
extension of the request. The [automatic client](redirects.md#send-a-request-again) does each step
of the client for a request with `Replay::Early`.

Until the handshake completes:

- `negotiated` gives `None`, and `export` refuses. Wait before you check a client certificate.
- The address of the client is not proved. Do not use it to permit a request.
- A gateway that forwards the request adds `Early-Data: 1` (RFC 8470, section 5.1).

A server refuses the early data of a session whose `h3::Limits` were higher than its limits now.

## Serve and send from your own event loop

`server::Http3` and `client::Http3` are the server and the client with no I/O, for a
[caller-driven host](caller-driven.md). They have the calls of `server::Http` and
`client::Http2`, and each call also takes the `quic::Connection`, because the QUIC listener of a
server owns its connections. Make each one with `new(&mut quic, limits, body_bytes, clock,
&budget)` before the first datagram of its connection. `limits` is an `h3::Limits`. Then, in each
turn of your loop:

1. Give each event of `quic.receive` and `quic.drive` to `event(&mut quic, event, now)`, in the
   order of QUIC. You can give each event at once, or collect the events of a datagram first.
2. Call `drive(&mut quic, now)` after each turn of QUIC, which can grant credit with no event, and
   at `deadline()`.
3. Make the calls of the exchange, for example `request`, `respond`, `write`, and `next` at the
   server, and `send`, `response`, and `collect` at the client.
4. Send the datagrams of QUIC after these calls: the acknowledgement of a request then goes in the
   packet of its response. Then call `quic.drive` again, and wait for the earliest of the deadline
   of that turn and `deadline()`. The turn of `quic.receive` gives no deadline.

The differences from HTTP/1.1 and HTTP/2:

| Topic | HTTP/3 |
| --- | --- |
| Delivery | `Delivery::Complete` means that the peer acknowledged each body byte and the end of the stream. `accepted` counts the body bytes in the acknowledged prefix of the stream. While frames are in flight, it can be low by their frame headers, at most 9 bytes each. A client that stops the response makes the delivery `Partial` with `Kind::Partial` |
| Cancel | `cancel` resets the stream with `H3_REQUEST_CANCELLED`, and the connection goes on |
| Output timeout | A response that gets no credit resets with `H3_REQUEST_CANCELLED`, and the connection goes on. The idle timeout of QUIC ends the connection of a client that is silent |
| Stop by the client | A client can stop the response at any time. Before `request` gives the request, the server rejects it with `H3_REQUEST_REJECTED`, and the application does not see it. After that, each call of the response refuses with `Kind::Partial`, and a `100` that the request waits for does not go out. The connection goes on |
| Request body limit | A request whose length passes `body_bytes` resets with `H3_EXCESSIVE_LOAD`, and the application does not see it. A body that passes it later ends `Outcome::Malformed`, and its stream resets |
| Shutdown | `shutdown` sends GOAWAY. A request that the application did not see resets with `H3_REQUEST_REJECTED`, and the client can send it again. After the drain, the server closes QUIC with `H3_NO_ERROR` |
| End | `release()` gives the end after the server closed QUIC, or after QUIC ended. Keep driving QUIC through its closing period |
| Priority | RFC 9218, as on HTTP/2: the `priority` field, `prioritize`, and PRIORITY_UPDATE. See [multiplexing](multiplexing.md#on-http3) |
| 103 Early Hints | `informational` gives each head before the final head, as on the [client page](client.md#read-103-early-hints) |

Use `server::Http3::mount` for an [HTTP handler](http-conversions.md#mount-the-handler)
or `server::Http3::mount_tower` for a [Tower service](tower.md#use-your-own-event-loop).

## Drive the engine yourself

Use `rsnetwork::h3::Connection` with the default `tls` feature to serve or request resources over
QUIC with no client or server calls. The host supplies datagrams and time. The engine owns HTTP
message order, the control streams, and both QPACK tables.

## Start and drive the connection

1. Offer the ALPN name `h3` in the client and server TLS configurations.
2. Set `quic::Limits` before creating the QUIC connection. Allow at least three unidirectional streams and positive stream, connection, and send byte limits.
3. Create the engine with `h3::Connection::new(&mut quic, limits, &budget)` before the first datagram of the connection. Use this QUIC connection for every operation on the engine.
4. Call `drive(&mut quic, &mut input, now)` with each event from QUIC, in the order of QUIC. Drive with `None` after transport progress or an application write. A credit grant can arrive without a QUIC event.
5. On `Step::Again`, drive again. On `Step::Event`, handle the event and resume. On `Step::Wait`, resume at the next transport or application event.
6. Continue to service QUIC transmission and its deadlines. On `Event::Closed`, finish pending exchanges with the transport outcome.
7. When `deadline()` gives a time, drive with `None` at that time, also if nothing arrives. It is one of two times. QPACK feedback that no frame of a request took goes out after 20 ms. And the connection rests: when no request was open for `hpack::REST_DELAY`, 1 second, the engine frees its request table, its output, and the literal lines that the QPACK encoder keeps while the peer gives no table capacity. The charge stays. A request that opens ends the delay, and takes the memory again. See [QPACK](qpack.md#limits).

After negotiation, or with its early data, each endpoint opens a control stream and two QPACK streams. SETTINGS is the first control frame.
Reserve these streams for the engine. It can receive a request before the peer’s SETTINGS arrives. [RFC 9114, section 6](https://www.rfc-editor.org/rfc/rfc9114.html#section-6)

## Send and receive a message

A client calls `open` for a request stream, or `open_early` for a [request in early data](#send-a-request-as-early-data). A server receives its identifier in `Event::Request`.
The optional `http` feature connects this event to an ecosystem handler. [Mount an HTTP-typed handler](http-conversions.md#mount-the-handler)
Pass the pseudo-header fields first in `headers`. For example, an HTTPS GET uses `:method`, `:scheme`, `:authority`, and `:path`.
Use `data` to admit a body region. Set the last frame’s `end` flag, or call `finish` after the last frame advances.
Each stream admits one pending frame. If that slot is full, drive the connection before retrying with the same input.

The client receives each informational response with its fields, then the final response.
A `103 Early Hints` event lets the application decide whether its cache, authority policy, and byte budget permit a fetch.
The client grants no push IDs. The server continues to serve requests when a peer offers push credit. [Early Hints](https://www.rfc-editor.org/rfc/rfc8297.html)

A DATA event carries a view of the received bytes. Call `release` with the consumed byte count to restore flow credit.
A clean FIN yields `Outcome::Complete` with any trailers. A reset carries its stream code and releases that stream’s blocked QPACK section.
Call `cancel` to abandon a request. Call `retire` when both directions end. A pending send acknowledgement gives `Ok(false)`.

A peer can stop a response before the server engine gave `Event::Request` for its stream. The server did no work for that request, so the engine rejects it with `H3_REQUEST_REJECTED`.
It gives `Outcome::Cancelled` as the end of the body, and no `Event::Request`. After `Event::Request`, a stop gives `Event::Stopped`.
An event of a stream that the engine closed before changes nothing, so a host can hold events. [RFC 9114, section 4.1.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1)

## Limits and shutdown

A slow body reader can hold request bytes. HTTP/3 reserves local send storage and peer connection credit for its three critical streams.
The reserve grows to a quarter of the available window, up to `control_bytes`. A window of two or three bytes reserves one byte.
The peer must grant stream credit for the critical bytes to advance.
An encoder queues an insertion only when its complete instruction fits both stream and connection credit.
Otherwise, it can send the field as a literal. [RFC 9204, section 2.1.3](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.3)

A DATA frame can be larger than the send limit of QUIC. QUIC takes the frame in parts, as acknowledgements free its room.

| Limit | Default | What it bounds |
| --- | --- | --- |
| `h3::Limits::control_bytes` | 4 KiB | Each incoming SETTINGS, GOAWAY, MAX_PUSH_ID or CANCEL_PUSH payload. Each outgoing critical stream has a buffer of this size. The connection has one reserve of this size for its frames, for the time when [the budget is full](limits.md#http3-on-a-full-budget). |
| `h3::Limits::blocked_bytes` | 256 KiB | The combined capacity of blocked field sections and bytes held behind them. Both buffers count while a buffer grows. |
| `decoder.blocked_streams` | 16 | The advertised count also fits the request limit, the QUIC visit limit, and one two-byte section prefix per slot. |
| `quic::Limits::turn` | 1 MiB, 4096 frames, 16,384 visits | Each drive call reads a bounded input slice. It handles one control-frame part or up to `frames` QPACK instructions. A feedback scan visits at most `visits` sections. |

The connection checks the declared control frame length before it checks the width of a single identifier.
It finds a repeated SETTINGS identifier below 64, and among the first eight above 63.

When `blocked_bytes` or the budget has no room for a received message, only its request ends, with `Outcome::Cancelled`.
A server that did not give `Event::Request` for it rejects it with `H3_REQUEST_REJECTED`, so the client can send it again.
After that event, and on a client, the code is `H3_REQUEST_CANCELLED`. A field section above its limit gives `H3_EXCESSIVE_LOAD`.
Exceeding the advertised blocked-stream count closes the connection with `QPACK_DECOMPRESSION_FAILED`.
Invalid encoder or decoder instructions close it with the corresponding QPACK stream error.
On `Step::Again`, resume with the same input slot. A cancellation can need several turns after its last byte arrives. [QPACK limits](qpack.md#limits)

Call `goaway` to end admission and finish accepted requests. A server sends the first excluded request ID.
A client that receives `Event::GoAway(id)` stops opening requests. Existing requests below the cutoff can still receive responses.
After the requests retire and QUIC acknowledges the critical-stream output, `drained()` returns true.
The host can then call `quic.close(h3::Code::NoError as u64, now)` and drive QUIC through its closing period. [RFC 9114, section 5.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2)

Run the exchange from a repository checkout to check two Early Hints, the final body, its trailers, and graceful shutdown.

```sh
cargo xtask test -E 'test(early_hints_precede_the_final_response_and_goaway_drains_the_request)'
```

## Read a stream

The independent `rsnetwork::h3::frame` module also works with `default-features = false`.
Use it for wire framing when the caller owns the connection state.

1. On a unidirectional stream, pass its first bytes to `StreamType::read`. Retain an incomplete prefix until more bytes arrive.
2. On a control stream, create a `Decoder` with `Stream::ClientControl` or `Stream::ServerControl` according to the sender.
3. On a request stream, use `Stream::Request` for the request and `Stream::Response` for the response.
4. Pass a slice of the current region to `Decoder::next`. Limit the slice to the byte budget for this turn.
5. Process the returned `Part`. Call again with the remaining slice. Supply the next region after `Ok(None)`.
6. Call `finish` on a clean QUIC FIN. On a reset, discard this stream's decoder and report the reset separately.

The first part of each frame is its header. Check its length against the relevant limit before reserving any memory.
A DATA or HEADERS payload can arrive in pieces. `Part::Bytes` borrows the current region.
Its `end` flag marks the end of that frame. HTTP body completion also requires the message state and the stream FIN.
The decoder keeps up to seven bytes of an incomplete integer. An unknown frame consumes only the bytes supplied to the current call.

Use one QPACK decoder per connection. Give it complete HEADERS field sections and the bytes of the peer's QPACK encoder stream.
A `103 Early Hints` response and the final response have separate HEADERS frames on the same request stream.
The connection decides whether a decoded status is informational, final, or invalid. [QPACK field sections](qpack.md)

## Write a frame header

Use `Header::write` to write the frame type and payload length into caller storage. A 16-byte region holds any legal header.
Send the initialized prefix followed by the payload on the same QUIC stream.
`WriteError::Space` reports insufficient room. `WriteError::Value` reports a length above the 62-bit wire range.
Either refusal preserves the output buffer.

## Handle wire errors

| Event | Result |
| --- | --- |
| First frame on a control stream differs from SETTINGS | `H3_MISSING_SETTINGS` |
| A second SETTINGS arrives, or a frame appears on a forbidden stream | `H3_FRAME_UNEXPECTED` |
| A SETTINGS identifier is reserved for HTTP/2 or the connection receives the same identifier twice | `H3_SETTINGS_ERROR` |
| The connection receives a SETTINGS, GOAWAY, MAX_PUSH_ID or CANCEL_PUSH length above [`control_bytes`](#limits-and-shutdown) | `H3_EXCESSIVE_LOAD` |
| A server GOAWAY names a stream other than a client request | `H3_ID_ERROR` |
| A frame contains an incomplete integer, extra identifier bytes, or a truncated payload | `H3_FRAME_ERROR` |
| A control stream ends at a frame boundary | `H3_CLOSED_CRITICAL_STREAM` |

The frame decoder returns the first framing error on later reads. The connection owner applies it as a connection error.
If you use the frame decoder alone, check the size limits and duplicate setting identifiers in your connection code.
A push stream starts with a push ID. The connection checks authorization before it passes the response frames to a `Stream::Push` decoder.
An unknown unidirectional stream can be stopped or drained. Its contents have no HTTP/3 frame format.
The RFC gives the stream and frame rules. [RFC 9114, sections 6 and 7](https://www.rfc-editor.org/rfc/rfc9114.html#section-6)
