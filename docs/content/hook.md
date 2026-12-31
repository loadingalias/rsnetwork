# Instrumentation hook

`rsnetwork::hook` gives the events of the clients and the servers to one consumer of the process,
such as a tracing or a telemetry library. The consumer makes its own spans and metrics from them.
rsnetwork has no dependency on a telemetry library, and it sends no telemetry.

Enable the `hook` feature, which is off by default, in `rsnetwork`, `rsnetwork-tokio`, or
`rsnetwork-rsasync`. A build without the feature has no `rsnetwork::hook` module, and each point
that gives an event is empty.

## Install a consumer

1. Implement `Hook`, which has one method, `fn event(&self, event: Event)`.
2. Give the process its consumer with `hook::install(&CONSUMER)`, before the first connection
   starts. An event before the install goes to no consumer.

`install` takes a `&'static dyn Hook`, and a process has one hook. A second call gives
`Err(Installed)` and changes nothing. The documentation of `rsnetwork::hook` runs this example:

```rust
use std::sync::atomic::{AtomicU64, Ordering};

use rsnetwork::hook::{self, Event, Hook};

/// Counts the exchanges of the process, with no allocation and no lock.
struct Exchanges(AtomicU64);

impl Hook for Exchanges {
    fn event(&self, event: Event) {
        if let Event::Opened { .. } = event {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}

static EXCHANGES: Exchanges = Exchanges(AtomicU64::new(0));
hook::install(&EXCHANGES)?;
# Ok::<(), hook::Installed>(())
```

`event` runs on the thread of the call that gives the event, on the path that it observes. Do not
block in it, and keep it short. rsnetwork does not allocate, lock, or wait for an event. An event
carries no time, so read your own clock in `event`.

## Events

The HTTP/1.1, HTTP/2, and HTTP/3 clients and servers of the core give the events. `Event` is
`#[non_exhaustive]`, so a `match` needs a `_` arm.

| Event | When |
| --- | --- |
| `Established { connection }` | The connection can carry exchanges: its TLS or QUIC handshake completed, or it has no TLS |
| `Selected { connection, version }` | The version of its exchanges: by ALPN, by the HTTP/2 preface, or by the client that you made |
| `Closed { connection }` | The connection ended: the application closed it, its transport ended, or the server ended it, for example at a deadline |
| `Opened { connection, stream }` | An exchange started: the client sent its request head, or the server gave the head to the application |
| `Head { connection, stream, head }` | A final head went or came. `Head::Request` has the method and the count of fields, and `Head::Response` has the status and the count of fields |
| `Reset { connection, stream }` | The application cancelled the exchange before its end |
| `Ended { connection, stream, end }` | The body that this end received ended: the response body at a client, and the request body at a server |
| `Blocked { connection, stream }` | A write of the body waits: the chunk before still waits for flow control or the output |
| `Unblocked { connection, stream }` | The first write that went after `Blocked` |

`ConnectionId` counts the connections of the process from 0, in the order of their start. A
`stream` is the HTTP/2 or HTTP/3 stream of the exchange. On HTTP/1.1, the exchanges of a connection
count from 1. Both identities are `Copy` and implement `Eq` and `Hash`, so a consumer can key a
table with them.

These rules hold for each connection:

- `Established` and `Selected` come at most once, before `Closed`. A connection whose handshake
  fails gives only `Closed`. `Closed` comes once.
- `Ended` comes once for each exchange: after the last byte that the application reads, or when the
  application leaves the exchange. Thus `Opened` minus `Ended` is the count of the exchanges in
  flight. A cancel gives `Reset`, and then `Ended` with `End::Cancelled` when the body did not end
  before. `Ended` can come after `Closed`, because the application can still read what arrived.
- A client can open an exchange before its connection is established: over TLS, a request waits
  for the end of the handshake. An exchange in [early data](http3.md#send-a-request-as-early-data)
  starts before `Established` at both ends.

## What an event does not show

No event holds a field value, a request target, or a byte of a body. A request head gives its
method only when RFC 9110 defines it, and `None` for an extension method, which is text of the
peer. A received head counts the fields that the other end writes itself, such as `host` and
`content-length`. A sent head counts only the fields that you gave.

These parts give no event:

- An informational (1xx) head.
- A connection that you drive through `h2::Connection`, `h3::Connection`, or `quic::Connection`
  directly, with no client or server type of the core.
- A TLS stream of `tls::Stream`.
- A QUIC stream that carries no HTTP exchange.

## Cost

Measured on an Apple M-series Mac with `cargo bench --locked --bench core_cost`, which counts the
instructions of the calls of the core HTTP/2 server for each `GET /1k` response:

- With no `hook` feature, the build ran 0.06% to 0.11% more instructions than the code before the
  hook. That is far below the 3% margin of the family rules.
- With the feature and a consumer that counts each event, a response cost 582 to 691 more
  instructions, 2.0% to 4.1%. Both ends gave 8.46 events for each response, and the server calls
  gave about 4 of them.

Run `cargo bench --locked --bench core_cost --features hook` to measure your host.
