# Serve a Tower service or an axum router

Enable `tower` on `rsnetwork-tokio` to pass a router to `Server::serve_tower`.
The application supplies the Tokio runtime. Its existing server tasks drive each request and response.
The native connection handles protocol selection, flow control, framing, and shutdown.

## Mount a router on Tokio

Use the listener, connection limit, pools, and connection factory from the Tokio server example.
Create an `Adapter` with the same head limits and memory budget.
This example uses axum 0.8.9 with default features disabled. [Tokio server setup](tokio.md#serve-requests-and-send-one)

```rust
use core::num::NonZeroUsize;
use axum::{Router, routing::get};
use rsnetwork::drive::Error;
use rsnetwork::http::Adapter;
use rsnetwork::server::Http;
use rsnetwork_tokio::Pools;
use rsnetwork_tokio::server::Server;
use tokio::net::TcpListener;

fn routes() -> Router {
    Router::new().route("/health", get(|| async { "ready" }))
}

fn serve(
    listener: TcpListener,
    connections_max: NonZeroUsize,
    pools: Pools,
    make: impl FnMut() -> Result<Http, Error> + Send + 'static,
    adapter: Adapter,
    router: Router,
) -> Server {
    Server::serve_tower(listener, connections_max, pools, make, adapter, router)
}
```

Pass `routes()` as the last argument. A GET to `/health` returns HTTP 200 and the five bytes `ready`.
Call `server.close(deadline).await` to drain the server and join its tasks.

A mounted Tokio service must implement `Clone + Send + Sync`. Its call future and response body must implement `Send`.
On rsasync, enable `tower` on `rsnetwork-rsasync`. On the local workers, call `local::Server::serve_tower(&mut handle, address, accept, pools, make, adapter, service)`: the service must implement `Clone + Send`, and each clone, its call future, and its response body stay on the worker of their connection. On the movable pool, call `movable::Server::serve_tower(listener, connections_max, pools, make, adapter, service)`: the call future and the response body must be `Send` too. [rsasync server](rsasync.md#mount-an-http-typed-handler-or-a-tower-service)
Each exchange clones the service once. It polls that clone for readiness and calls it once when ready.
A pending service stays within the server's connection and stream limits.
The exchange owns the returned body until its final frame. A handler panic on HTTP/2 resets its stream. Other streams can finish.
Before the response head, the mount accepts a request body that the service still holds, for example in its response body. Thus a client that waits for `100 Continue` sends the body. A body that the service dropped unread stays refused. [100 Continue](server.md#100-continue)

### Mount on HTTP/3

On [rsasync](rsasync.md#serve-all-three-http-versions), enable `tower` and import `rsnetwork_rsasync::server::TowerReader`.
Pass `move |exchange| exchange.mount_tower(&adapter, &service, TowerReader::from_body)` to `serve_all`.
The service receives `RequestBody<TowerReader<S>>` on all three versions.
The local body stays on its worker. Use the movable pool if the service requires a `Send` body.

On Tokio, give the mount to `server.serve_http3` as its handler. Use `TowerReader::new` to read the request body.

```rust
use core::time::Duration;
use axum::Router;
use rsnetwork::http::Adapter;
use rsnetwork_tokio::quic::Endpoint;
use rsnetwork_tokio::server::{Server, TowerReader};

/// Serves `router` on HTTP/3 too, and advertises the endpoint for 24 hours.
fn add_http3(server: &mut Server, endpoint: Endpoint, adapter: Adapter, router: Router) {
    server.serve_http3(endpoint, Duration::from_secs(86_400), move |exchange| {
        exchange.mount_tower(&adapter, &router, TowerReader::new)
    });
}
```

[Serve HTTP/3 on Tokio](http3.md#serve-http3-on-tokio) has the endpoint. An `http`-typed handler
mounts the same way, with `exchange.mount(&adapter, &handler)`.

## Run the axum examples

Three examples serve one axum application, unchanged, from `tests/axum_app/mod.rs`: a greeting, an
echo of the request body, and a parameter of the path, with plain async handlers. A `from_fn`
middleware refuses each path under `/private` with 403 before its route. A client of the binding
sends each request, and the example checks each status and each complete body.

| Example | Command | What it shows |
| --- | --- | --- |
| Tokio | `cargo run -p rsnetwork-tokio --features tower --example axum` | The router behind a middleware of the application that uses the Tokio timer, on `Server::serve_tower` |
| rsasync | `cargo run -p rsnetwork-rsasync --features tower --example axum` | The router on the movable server, `movable::Server::serve_tower`, with no Tokio |
| Caller-driven | `cargo run --features tower,tcp --example axum` | The router on your own loop over two loopback `host::Tcp` sockets, with no runtime |

`cargo xtask test` runs each example. The local server of rsasync cannot mount an axum router:
axum serves only a request body that is `Send`, and a body of the local server stays on its
worker. A Tower service that takes a body that is not `Send` runs there.

## Use your own event loop

Enable `tower` and `tcp` on `rsnetwork`. With `default-features = false`, the adapter needs only the shared family types and five ecosystem crates.
The two Tower-specific additions are `tower-service` and `http-body`. Both features named `tower` are off by default.

Your loop owns the server, its socket, and the clock. In each turn, it does three things:

1. Call `server.mount_tower(&adapter, &service, now)`. It takes the next request, and gives a `Driven` exchange, or `None` when no request is ready.
2. Pin each exchange, and call `exchange.drive(&mut server, now, cx)` until it gives `Ready`. Each drive reads the request body, runs the service, and sends the response under the backpressure of the stream.
3. Pump the socket, for example with `Tcp::pump`, and wait as its `Next` says.

This turn from the caller-driven example serves HTTP/1.1, one exchange at a time:

```rust
use core::pin::pin;
use core::task::Poll;

let mut exchange = pin!(None);
loop {
    if exchange.is_none() {
        exchange.set(server.mount_tower(&adapter, &router, now())?);
    }
    if let Some(driven) = exchange.as_mut().as_pin_mut()
        && let Poll::Ready(served) = driven.drive(&mut server, now(), cx)
    {
        served?;
        exchange.set(None);
    }
    far.pump(&mut server, &mut pool)?;
}
```

On HTTP/2, keep one pinned exchange for each stream in flight, for example in a `Vec` of `Box::pin` exchanges, and drive each one in each turn.
On HTTP/3, call `server::Http3::mount_tower(&mut q, &adapter, &service, now)`, and drive with `exchange.drive(&mut server, &mut q, now, cx)`.
An `http`-typed handler mounts the same way, with `mount`. [Mount a handler](http-conversions.md)

Each exchange clones the service once, polls the readiness of its clone, and calls it once.
A drive lends the server to the exchange only for that call. The request body reads nothing between two drives.
A service that waits for something other than its connection, for example a timer, wakes the waker of `cx`.
After `Ready`, the exchange has closed its stream. `Ready(Err(_))` means that the response did not complete, so the client never sees it complete.
An exchange that you drop before `Ready` leaves its stream open: close `exchange.stream()` on the server.

To build a binding of your own, implement `rsnetwork::http::Respond` for its exchange, and pass the response to `Adapter::respond`. `Adapter::tower_request`, `rsnetwork::tower::dispatch`, and `Adapter::tower_body` give each step of the Tower path.

## Streaming costs and failures

| Operation | Behavior |
| --- | --- |
| Read request data | Each frame shares the received region through a `Bytes` owner. Retaining a frame retains that region and its charge. |
| Write a unique `Bytes` allocation | The adapter can reuse the allocation and charges its full capacity. If only the visible bytes fit, it copies those bytes. |
| Write a shared slice or segmented buffer | The adapter copies a shared slice into bounded storage. A segmented `Buf` can also need a copy to join its segments. |
| Read on Tokio | The first body poll allocates one pinned timer slot. Later frames reuse it. The handler drives the socket directly. |
| Finish with trailers | The adapter checks the fields and stores the trailer section in charged memory until the producer confirms completion. |
| Fail during a read | The request yields a `BodyError`. A peer reset retains its protocol code. Truncation, malformed framing, and cancellation have distinct outcomes. |
| Fail during dispatch or output | A readiness error gives `Overload`. A service or producer error gives `Partial`. Insufficient frame capacity gives `Overload`. |

On HTTP/1.1, stream trailers with an unknown body length. HTTP/2 permits trailers with a declared length.
Head conversions have their own allocation costs. [HTTP types and framing](http-conversions.md)

## Compatibility

An application runs unchanged on a binding only when a test runs it there. The tests use axum 0.8.9.

| Binding | Protocols with a tested axum router |
| --- | --- |
| Tokio | HTTP/1.1 and HTTP/2, on a current-thread and on a multi-thread runtime |
| rsasync movable server | HTTP/1.1 |
| rsasync local server | None: axum serves only a `Send` request body, and a body of the local server stays on its worker. A Tower service that takes a body that is not `Send` runs there |
| Caller-driven | HTTP/1.1 over `host::Tcp`, HTTP/2, and HTTP/3 |

The readiness, memory, and terminal-outcome tests also passed on `wasm32-wasip1` under Wasmtime.

### Qualified middleware

| Middleware | Bindings | Test |
| --- | --- | --- |
| `axum::middleware::from_fn` that answers before its route or passes the request on | Tokio, rsasync movable server, caller-driven | The three axum examples: `/private/keys` gives 403, and each other route passes |
| `from_fn` with `tokio::time::timeout` around `next.run` | Tokio only | `tower_serves_response_bytes_and_trailers_after_the_router_returns`: a route that never answers gives 504 |

### Tokio-dependent features

The rsasync and caller-driven bindings supply no Tokio timer, spawner, I/O driver, or runtime
context. A service that uses one of these fails there:

| Feature | Failure off Tokio |
| --- | --- |
| `tokio::time::sleep`, `tokio::time::timeout`, and middleware that calls them | Panics: there is no Tokio timer |
| `tower::buffer::Buffer` | Panics: it spawns its worker on the Tokio runtime |
| `tokio::spawn` in a handler | Panics: there is no Tokio runtime |

On the Tokio binding, each of them runs, because the application supplies its own Tokio runtime
with time enabled.

### Hyper-dependent features

These axum features need the connection objects of hyper, and refuse behind this server on each
binding:

| Feature | Refusal |
| --- | --- |
| `axum::extract::ws::WebSocketUpgrade` | HTTP 426 with `WebSocket request couldn't be upgraded since no upgrade state was present` (`ConnectionNotUpgradable`) |
| `axum::extract::ConnectInfo` | HTTP 500 with a body that starts `Missing request extension`. Only `axum::serve` inserts it |

`tower_refuses_the_hyper_dependent_websocket_upgrade_and_connect_info_extractors` checks both
refusals on the Tokio binding. An application can handle either rejection through the usual error
response of axum. To serve WebSockets beside a router, select their route in the handler of the server
before the mount: [WebSockets](websocket.md#serve-sockets-beside-a-router).
