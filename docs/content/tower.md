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

On a server that also serves HTTP/3, give the mount to `server.serve_http3` as its handler. The
exchange and the body are those of each version, so the same router serves the three versions.
`TowerReader::new` makes the reader of the request body:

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

Two examples serve one axum application, unchanged, from `tests/axum_app/mod.rs`: a greeting, an
echo of the request body, and a parameter of the path, with plain async handlers. A client of the
binding sends each request, and the example checks each status and each complete body.

| Example | Command | What it shows |
| --- | --- | --- |
| Tokio | `cargo run -p rsnetwork-tokio --features tower --example axum` | The router behind a middleware of the application that uses the Tokio timer, on `Server::serve_tower` |
| rsasync | `cargo run -p rsnetwork-rsasync --features tower --example axum` | The router on the movable server, `movable::Server::serve_tower`, with no Tokio |

`cargo xtask test` runs both examples. The local server of rsasync cannot mount an axum router:
axum serves only a request body that is `Send`, and a body of the local server stays on its
worker. A Tower service that takes a body that is not `Send` runs there.

## Use your own event loop

Enable `tower` on `rsnetwork`. With `default-features = false`, the adapter needs only the shared family types and five ecosystem crates.
The two Tower-specific additions are `tower-service` and `http-body`. Both features named `tower` are off by default.
Caller-driven dispatch borrows the service. It accepts single-threaded services and services that own a unique resource.

1. Pass the received head and your stream's body reader to `Adapter::tower_request`.
2. Poll `rsnetwork::tower::dispatch(&mut service, request)` in your event loop. A pending reader must arrange a wake.
3. Pin the returned body. Pass it to `Adapter::tower_body` and feed each part to the native stream under its write limit.
4. Confirm `Outcome::Complete` before sending the bytes or head that finish the response. Forward any trailers. Cancel the exchange if the producer fails.

Before the response head, call `server::Http::accept` when the service still holds the request body, so a client that waits for `100 Continue` sends it.

For HTTP/1.1 and HTTP/2, read request parts with `server::Http::next`.
When `Http::respond` sends a zero-length response, that call finishes it.
Hold the last region of a fixed-length HTTP/1.1 response until the producer confirms completion.
On an `h3::Connection` that you drive, read `Event::Body` and release QUIC credit as the consumer takes the data.
Drive each queued HTTP/3 frame before submitting another on that stream. [HTTP/3 message delivery](http3.md#send-and-receive-a-message)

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

The macOS tests exercise an axum router over caller-driven HTTP/1.1, HTTP/2, and HTTP/3 over QUIC.
The Tokio socket tests exercise HTTP/1.1 and HTTP/2 with both current-thread and multi-thread runtimes.
The rsasync movable server runs an axum router unchanged; the local server cannot, because axum needs a `Send` request body.
The readiness, memory, and terminal-outcome tests also passed on `wasm32-wasip1` under Wasmtime.
Middleware that calls Tokio timers needs a Tokio runtime with time enabled.

Axum's `WebSocketUpgrade` extractor requires a hyper connection extension.
On a valid HTTP/1.1 WebSocket handshake, the extractor returns `ConnectionNotUpgradable` and HTTP 426.
An application can handle that rejection through axum's usual error response.
