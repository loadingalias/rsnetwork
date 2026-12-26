# Serve a handler that uses Rust `http` types

Enable the `http` feature on `rsnetwork-tokio` to mount a handler that accepts `http::Request` and returns `http::Response`.
For a caller-driven host, enable `http` on `rsnetwork`. Both features are off by default.
The module `rsnetwork::http` exports the same types as the `http` 1.x crate.
For a Tower service or axum router, enable the optional `tower` feature. [Serve a Tower service](tower.md)

## Mount the handler

Give the adapter your head limits and a memory budget. Use the listener, pools, and connection factory from your existing Tokio server.
This handler returns the incoming body. The client receives its bytes and any trailers even after the handler returns. [Tokio server setup](tokio.md#serve-requests-and-send-one)

```rust
use core::num::NonZeroUsize;
use rsnetwork::drive::Error;
use rsnetwork::http::{Adapter, Response};
use rsnetwork::server::Http;
use rsnetwork_tokio::Pools;
use rsnetwork_tokio::server::Server;
use tokio::net::TcpListener;

fn serve_echo(
    listener: TcpListener,
    connections_max: NonZeroUsize,
    pools: Pools,
    make: impl FnMut() -> Result<Http, Error> + Send + 'static,
    adapter: Adapter,
) -> Server {
    Server::serve_http(listener, connections_max, pools, make, adapter, |request| async move {
        Ok(Response::new(request.into_body()))
    })
}
```

Create the adapter with `Adapter::new(limits.head, &budget)`. Call `server.close(deadline).await` to drain and join the server.
A handler that keeps its request body, as this echo does, gets the body also from a client that waits for `100 Continue`, for example a curl upload of unknown length. Before the response head, the mount accepts each body that the handler still holds, for example in its response. A handler that drops the body unread refuses it: the client gets no `100`, and sends no body. [100 Continue](server.md#100-continue)
Return `()` for an empty response, `Some(lease)` for one region, or implement `rsnetwork::http::Body` for a producer.
Its `next` method yields a native `Part`. Only `Part::End(Outcome::Complete(...))` finishes a response.
A handler can read the original reset code from its incoming body. A failed outgoing body cancels its own exchange. [Body outcomes](body.md#outcomes)

On rsasync, enable `http` on `rsnetwork-rsasync`. On the local workers, call `local::Server::serve_http(&mut handle, address, accept, pools, make, adapter, handler)`: the handler runs on the worker of its connection, so it and its body can hold `!Send` state. On the movable pool, call `movable::Server::serve_http(listener, connections_max, pools, make, adapter, handler)`: the handler, its future, and its body must be `Send`. [rsasync server](rsasync.md#mount-an-http-typed-handler-or-a-tower-service)

Each binding mounts the handler on each exchange with `rsnetwork::bind::server::Exchange::mount(&adapter, &handler)`, which sends the response with one loop of the core, `Adapter::respond(&mut exchange, response)`. The loop lets the other tasks of the thread run after each 32 regions of a body. [Write an async binding](adapters.md#write-an-async-binding)
A host with an exchange of its own implements `rsnetwork::http::Respond` for it: `head`, `respond`, `respond_streaming`, `write`, `finish`, `finish_with_trailers`, and `yield_now`. `yield_now` lets the other work of the host run between two regions. Before `Adapter::respond`, it calls `server::Http::accept` when the handler still holds the request body, so the handler gets a body that waits for `100 Continue`.
The adapter checks the body outcome before it sends a zero-length response, a response to HEAD, or status 204 or 304.
A HEAD response can declare the size of the selected representation and return `()`.
For fixed-length HTTP/1 responses, the adapter holds the last region until the producer confirms completion.
Earlier regions stream as they arrive. This keeps a source reset from appearing as a complete response on the wire.
HTTP/2 can carry trailers with any declared length, including zero. On HTTP/1.1, return an unknown length to stream a body with trailers.

On a caller-driven server, call `server::Http::mount(&adapter, &handler, now)`, or `server::Http3::mount(&mut q, &adapter, &handler, now)` on HTTP/3.
It takes the next request and gives a `Driven` exchange, or `None` when no request is ready. The handler gets a request whose body is an `Incoming` stream.
Pin the exchange, and call its `drive` in each turn of your loop until it gives `Ready`. The same response loop sends the response. [Use your own event loop](tower.md#use-your-own-event-loop)
On an `h3::Connection` engine that you drive yourself, pass the head and stream from `Event::Request` to `Adapter::handle`, and pass the response to `Connection::respond_http`.
Each DATA event keeps its QUIC flow-control credit until the consumer releases it. [HTTP/3 message delivery](http3.md#send-and-receive-a-message)

## Convert a message

| Input | Operation | Result |
| --- | --- | --- |
| Native request or response head and a body | `Adapter::request`, `Adapter::response` | An owned ecosystem message with the supplied body. The header values share the received head's backing. |
| Ecosystem request or response and an optional body length | `Adapter::native_request`, `Adapter::native_response` | A view. Pass its `head()` to the native client or server. Keep the view while the send is pending. |
| Native field slice or ecosystem header map | `Adapter::headers`, `Adapter::fields` | An owned map or a borrowed field list. Use `as_slice()` on the list. |
| Checked method or status | `try_into()` | The corresponding method or status. For conversion to a native method, borrow the ecosystem method. |
| Native target or ecosystem URI | `Uri::try_from(target)`, `Adapter::target(&uri)` | An exact URI or a view with `target()`. A standalone conversion refuses a spelling the URI would change. |

An HTTP/1 request keeps its target form. When the URI normalizes the spelling, the request stores an `OriginalTarget` extension.
For example, its `target()` returns the exact bytes of `HTTP://Example.test`. Reverse conversion restores those bytes while the presented URI has the same spelling.
Changing the URI makes the replacement authoritative. Removing the extension discards the original spelling.
A request that came as QUIC early data has an `EarlyData` extension. Answer `425` when a replay of it can do harm. [Early data](http3.md#send-a-request-as-early-data)
An extended CONNECT request (RFC 8441, RFC 9220) has a `Protocol` extension with the name of its protocol. A 2xx response opens the stream for that protocol.
HTTP/2 and HTTP/3 expose the scheme, authority, and path in the ecosystem URI. Reverse conversion uses the path and query, or the CONNECT authority.
Select a native connection that serves the URI's authority and scheme. [URI components](https://docs.rs/http/1.5.0/http/uri/struct.Uri.html)

Header values keep their bytes, including non-UTF-8 values. Repeated values keep their order within each name.
The map lowercases field names and groups their values. HTTP/1 name case and the interleaving of different names are lost.
The ecosystem message also omits the HTTP/1 reason phrase. Keep the native head when those details matter.
An ecosystem message's `Debug` output can contain the request target and header values. It shows a sensitive value as `Sensitive`.

Native conversion takes the authority from the URI or Host field. Conflicting authorities, conflicting lengths, and unsupported transfer encodings give an error.
Content-Length supplies the native length. HTTP/1.1 chunked framing gives an unknown length. With neither field, the caller supplies the length.
The Tokio server validates response framing against the negotiated protocol.
Native field validation rejects leading or trailing whitespace.
A sensitive `HeaderValue` becomes a field with the [never-indexed mark](values.md#mark-a-secret-field), and a field with the mark becomes a sensitive `HeaderValue`.
A credential is sensitive also with no mark: `authorization`, `proxy-authorization`, and a `cookie` or `set-cookie` value of fewer than 20 bytes, in any name case.
The direct HTTP/3 response writer passes the sensitive marker to QPACK.

## Allocation and copy costs

These counts come from the macOS aarch64 allocation tests with `http` 1.5.0. They count heap allocations during conversion, including array growth.
Protocol encoding and application processing have their own costs.

| Conversion | Allocations and copies |
| --- | --- |
| Method or status | Status conversion takes zero allocations. A native method borrows the name. An ecosystem method stores up to 15 extension bytes inline. Longer extension names need one allocated copy. |
| URI to native target | Origin, authority, and asterisk forms borrow the URI with zero allocations. An absolute target joins its components into one charged allocation. |
| Native target to standalone URI | The URI constructor copies the input once. Origin, authority, and asterisk examples took one allocation each. The absolute URI took two allocations for its shared components. |
| Received request or response to ecosystem message | A tested HTTP/1 request with Host and two Accept values took four allocations. An HTTP/3 response with two Set-Cookie values also took four. Each needed one shared backing owner, two map arrays, and one array for repeated values. Neither copied header values or body bytes. Custom field names and the original-target extension can add allocations. |
| Borrowed field slice to map | Two Accept values took five allocations, including a copy of each value. This operation accepts fields with unrelated backing. |
| Ecosystem message or header map to native view | One descriptor array for a nonempty map. Names and values stay borrowed. A reconstructed absolute HTTP/1 target adds its one allocation. |
| Body | Passing the body moves its handle. Streaming transfers each `Lease` without a payload copy. A trailer section can need one native field descriptor array. |

Head limits bound the number of fields, the name and value sizes, and the total bytes examined.
The budget pays for native descriptor arrays and reconstructed targets. The caller owns the ecosystem map and its allocations.
Holding a converted value can retain the original receive region. Release the message or its last shared value when finished. [Receive backing and limits](limits.md)
