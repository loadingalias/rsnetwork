# Serve and open WebSockets

The `websocket` feature gives one socket type over HTTP/1.1 (RFC 6455), HTTP/2 (RFC 8441), and
HTTP/3 (RFC 9220). One handler serves the sockets of each version. The socket uses no extension.

[Independent peers](#the-runs-against-independent-peers) tested the client and the server.

## Serve sockets

This handler sends each message back. Give it to `Server::serve`, and to `Server::serve_http3` for
HTTP/3: see [serve requests](server.md).

```rust
use rsnetwork::drive::Error;
use rsnetwork::websocket::Accept;
use rsnetwork_tokio::server::Exchange;

async fn echo(exchange: Exchange) -> Result<(), Error> {
    // `None`: the request got its refusal.
    let Some(socket) = exchange.websocket(&Accept::DEFAULT).await? else {
        return Ok(());
    };
    while let Some(message) = socket.next().await? {
        socket.send(&message).await?;
    }
    Ok(())
}
```

Read `exchange.head()` first to select a route or to check a credential. `Accept` has the rules of
the answer:

| Field | Rule | `Accept::DEFAULT` |
| --- | --- | --- |
| `limits` | The [limits](#limits) of each socket | `Limits::DEFAULT` |
| `protocols` | The subprotocols of the server, the most preferred first. `socket.protocol()` gives the selected one | None |
| `origins` | The origins, beside the authority of the request, whose pages can open a socket. A browser sends the cookies of the user from each page, so another origin gets 403. A request with no `origin` passes | None |

The other refusals are 426 for an HTTP/1.1 request that asks for no socket, 501 for another protocol
of extended CONNECT, and 400 for each other request.

On HTTP/2 and HTTP/3, a client can open a socket only when the settings of the server have
`enable_connect_protocol`. `server::Limits::DEFAULT` and `http3::Settings::SERVER` have it. Set it to
`false` for a handler that knows only the HTTP/1.1 upgrade.

### Serve sockets beside a router

With the `tower` feature, select the route of the sockets before the [mount](tower.md):

```rust
use axum::Router;
use rsnetwork::drive::Error;
use rsnetwork::http::Adapter;
use rsnetwork::value::TargetForm;
use rsnetwork_tokio::server::{Exchange, TowerReader};

async fn route(exchange: Exchange, adapter: Adapter, router: Router) -> Result<(), Error> {
    if let TargetForm::Origin { path: b"/chat", .. } = exchange.head().target().form() {
        return echo(exchange).await;
    }
    exchange.mount_tower(&adapter, &router, TowerReader::new).await
}
```

## Open a socket

One call of the [automatic client](selection.md#the-automatic-client) opens a socket on each version:

```rust
use core::num::NonZeroUsize;
use core::time::Duration;

use rsnetwork::client::Operation;
use rsnetwork::value::{Authority, Scheme, Target};
use rsnetwork::websocket::{ChaCha20Rng, Code, Limits, Request};
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::client::Client;

async fn greet(client: &Client) -> Result<(), Box<dyn std::error::Error>> {
    let request = Request {
        authority: Authority::new(b"chat.example")?,
        target: Target::new(b"/room/7")?,
        fields: &[],
        protocols: &[],
        limits: Limits::DEFAULT,
        entropy: ChaCha20Rng::try_generate()?,
    };
    // The deadline covers the lookup, the connection, and the answer of the server.
    let attempts = NonZeroUsize::new(8).ok_or("no attempt")?;
    let mut operation = Operation::new(Clock.deadline(Duration::from_secs(10)), attempts);
    let (head, answer) = client.websocket(Scheme::new(b"wss")?, request, None, &mut operation).await?;
    let Ok(socket) = answer else {
        return Err(format!("the server answered {}", head.status().code()).into());
    };
    socket.send_text("hello").await?;
    if let Some(message) = socket.next().await? {
        println!("{} bytes", message.bytes().len());
    }
    socket.close(Code::NORMAL, "").await?;
    Ok(())
}
```

The socket takes the first of these:

1. A stream of an HTTP/2 or HTTP/3 connection of the pool whose server enabled extended CONNECT.
2. An idle HTTP/1.1 connection of the pool.
3. A new connection that offers only HTTP/1.1. It serves no other request.

- `socket.exchange().report()` gives the version, the address, and the reason.
- When the policy of the client has no HTTP/1.1, the socket takes or makes a connection as a request
  does. It refuses with `Kind::Unsupported` when the server did not enable extended CONNECT.
- The third parameter is the [egress policy](redirects.md#the-egress-policy) of the socket.
- The client follows no redirect. An answer that opens no socket gives its head and `Err(sent)`, the
  request in flight, which gives the body.
- Through a [proxy](proxies.md), `wss` opens a tunnel, and so does `ws` through a SOCKS5 proxy. An HTTP
  proxy gets a `ws` request itself, and must carry its upgrade.
- Drop a socket after its end. Until then, it holds its stream, and `close(drain)` of the client waits
  for it. A socket on HTTP/1.1 owns its connection, and the client does not wait for it.

### Open a socket on one connection

Each client of one version also has the call `websocket(request, deadline)`. The deadline is only for
the answer of the server.

- `Http1::websocket` takes the whole connection. `Http2::websocket` and `http3::Client::websocket`
  take one stream. They refuse with `Kind::Unsupported` when the server did not enable extended
  CONNECT: then open the socket on an HTTP/1.1 connection.
- A socket on HTTP/3 ends when its `Endpoint` drops.

## Send and receive

Each call takes `&socket`, so one task can wait in `next` while others send.

- Call `next` until the socket ends, also when the application only sends. It answers each ping, and
  completes the closing handshake.
- `send` waits while the peer takes no bytes. At a server, the [output timeout](server.md#output-timeout)
  ends this wait, and the socket. A server sends one `Message` to many sockets, or a received message
  back, with no copy.
- `close` sends the Close frame, drops each message that still arrives, and waits for the Close
  frame of the peer. After it, a client waits at most 2 seconds for the end of the stream.
- A socket that drops before its end cuts its stream.

In a task, name the socket type. Each module `server` and `client` of a binding has `WebSocket`, for
example `rsnetwork_tokio::client::WebSocket` or `rsnetwork_rsasync::server::WebSocket<S>`. The compiler
cannot prove `Send` for the future of a function that is generic over `Duplex`.

## Limits

| Field of `Limits` | Default | Effect |
| --- | --- | --- |
| `message_bytes` | 1 MiB | The longest received message, also in fragments. A longer one closes the socket before its payload arrives |
| `idle` | 60 seconds | The longest silence of the peer while `next` waits. After half of it, the socket sends a ping. `Duration::MAX` turns it off |

The answer to a ping comes after the bytes that were sent before it. So set `idle` above twice the
time of the largest message on the slowest link.

The memory of a message grows with the bytes that arrive, and the budget of the connection pays for
it. A socket that waits for a message holds no buffer. After the opening, the deadline of the request
and `body_bytes` do not apply.

## The end of a socket

`next` first gives each message that arrived before the end.

| `next` gives | Cause | Code to the peer |
| --- | --- | --- |
| `None` | The closing handshake is complete. `closed()` gives the code and the reason of the peer | The code of the peer, or yours |
| `Kind::Partial` | The stream ended with no Close frame | None |
| `Kind::Deadline` | The peer was silent for `idle` | None |
| `Kind::Malformed` | The peer broke the protocol, or sent a text that is not UTF-8 | 1002 or 1007 |
| `Kind::Overload` | A message is longer than `message_bytes`, or the budget refused it | 1009 or 1011 |

## The runs against independent peers

On 2026-12-25, `rsnetwork-tokio/tests/websocket/run.sh` ran on Linux x86_64 (Ubuntu 26.04), and Chrome
on macOS aarch64. TLS protected each connection of our server, and each one to Hypercorn.

| Peer | Our end | Version | Result |
| --- | --- | --- | --- |
| The fuzzing server of Autobahn 25.10.1 | Client | HTTP/1.1 | Of the 301 cases with no compression, 298 passed. Autobahn gives no verdict for the other 3 |
| The fuzzing client of Autobahn 25.10.1 | Server | HTTP/1.1 | The same |
| Hypercorn 0.18.0 | Client | HTTP/1.1, HTTP/2, HTTP/3 | An echo and the closing handshake passed on each version |
| Chrome 159 | Server | HTTP/2 | An echo of 1 MiB and the closing handshake passed |
| aioquic 1.9.3 | Server | HTTP/3 | An echo passed |
