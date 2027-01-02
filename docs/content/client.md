# Send HTTP/1.1 and HTTP/2 requests with a deadline

`rsnetwork::client::Http1` is one HTTP/1.1 client connection over TCP or TLS, and
`rsnetwork::client::Http2` is one HTTP/2 connection. You send a request with one deadline, read
the response head, and read the body. The deadline covers the TLS handshake, the head, and each
byte of the body. Each read drives the connection, so the body is the only object that you call
while it arrives. Each client gives explicit control of one version, with the same message, body,
deadline, and trust rules. [HTTP/2](#http2) says where `Http2` differs. `client::Http` lets the
server select HTTP/1.1 or HTTP/2: see [let the server select the version](#let-the-server-select-the-version).
`client::Http3` sends the same requests over QUIC.
See the HTTP/3 examples for [rsasync](http3.md#send-http3-requests-on-rsasync) and [Tokio](http3.md#send-http3-requests-on-tokio).

The clients do no I/O. A binding, or your own event loop, moves the bytes of the socket: see [drive
a connection from your own event loop](caller-driven.md). The engine under it, `h1::Client`, is on
the [HTTP/1.1 page](http1.md#send-requests): use it when you drive the queues yourself.

## Prerequisites

To include DNS and TCP connection time, create one `client::Operation` before lookup and pass it to `send`. [Connect within one deadline](establishment.md)
To keep a connection for the next request, give it to a `client::pool::Pool`. [Reuse connections with a pool](pool.md)
To send requests through an HTTP or SOCKS5 proxy, [configure a proxy](proxies.md).
To let the origin and the network decide between HTTP/1.1, HTTP/2, and HTTP/3, use a `client::select::Selector`. [Select the connection for a request](selection.md)
To call a gRPC service over HTTP/2, use `Http2::call` of a binding. [Call a gRPC service](grpc.md)
To follow redirects and send a failed request again, use a `client::follow::Follow`. The automatic client of a binding applies it for you. [Follow redirects and send a request again](redirects.md)

- A host that moves bytes between the socket and the client, and reads a monotonic clock.
- `client::Limits`: the limits of the HTTP/1.1 response head (see [HTTP/1.1](http1.md#limits)),
  the HTTP/2 connection (see [HTTP/2](http2.md#settings)), the body, the turn limits, and the size
  of each queue. `head.head_bytes` is also the size of the region of each HTTP/1.1 request head
  and trailer section. `body.body_bytes` bounds each response body, in each version: a response
  whose `content-length` is larger refuses with `Kind::Overload`. On HTTP/2, a body that grows past
  it resets its stream and ends with `Outcome::Malformed`.
- A budget for each part of the connection: see [limits](limits.md).
- Over TLS: a `tls::ClientConfig` and `tls::Limits`, as on the [TLS page](tls.md). The server must
  select ALPN `http/1.1` or no protocol.

## Make the client

```rust
use core::num::NonZeroU64;

use rsnetwork::capacity::Budget;
use rsnetwork::client::{Http1, Limits};
use rsnetwork::time::{ClockDomain, Suspend};
use rsnetwork::tls::{self, ClientConfig};

fn client(config: &ClientConfig) -> Result<Http1, Box<dyn std::error::Error>> {
    let budget = Budget::new(NonZeroU64::new(1 << 22).expect("not zero"));
    // The clock of the host: each deadline and each `now` is on it.
    let clock = ClockDomain::new(1, Suspend::Pauses);
    Ok(Http1::tls(config, "example.com", (Limits::DEFAULT, tls::Limits::DEFAULT), clock, &budget)?)
}
```

`Limits::DEFAULT` and `tls::Limits::DEFAULT` give the [default limits](limits.md#default-limits).
To change one limit, write it and take the rest of the default:
`Limits { queue, ..Limits::DEFAULT }`.

`Http1::plain(limits, clock, &budget)` makes a client over TCP. `Http2::plain` and `Http2::tls`
take the same arguments. Each constructor refuses with `Kind::Overload` when the budget
cannot pay.

## Send a request and read its body

Each call of the exchange takes the time `now`. When a call has nothing to give yet, it gives
`false`, `None`, or `Read::Wait`. Then wait as `client.wait()` says, move the bytes, and call
again. This function sends one GET and copies the body into `region`. `host` is your loop: it
waits, moves the bytes of the socket, for example with [`host::Tcp`](caller-driven.md#bind-a-tcp-socket),
and gives the time. On Tokio, each call awaits instead: see [run the engines on Tokio](tokio.md).

```rust
use rsnetwork::body::{Outcome, Read};
use rsnetwork::buffer::WriteLoan;
use rsnetwork::client::{Http1, Request};
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Authority, Method, Status, Target};

fn get(
    client: &mut Http1,
    deadline: Deadline,
    region: &mut WriteLoan<Vec<u8>>,
    mut host: impl FnMut(&mut Http1) -> Instant,
) -> Result<Status, Box<dyn std::error::Error>> {
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/notes")?,
        authority: Authority::new(b"example.com")?,
        fields: &[],
        length: Some(0),
    };
    let mut now = host(client);
    while !client.send(&request, deadline, now)? {
        now = host(client);
    }
    let head = loop {
        if let Some(head) = client.response(now)? {
            break head;
        }
        now = host(client);
    };
    loop {
        match client.read_into(now, region)? {
            Read::Bytes(_) => {}
            Read::Wait => now = host(client),
            Read::Full => return Err("the body is larger than the region".into()),
            Read::Done(Outcome::Complete(_trailers)) => return Ok(head.status()),
            Read::Done(outcome) => return Err(format!("the body ended as {outcome:?}").into()),
        }
    }
}
```

The body is complete only at `Read::Done(Outcome::Complete(trailers))`: after its last byte and
its trailers. Each other outcome leaves a part, for example `Outcome::Truncated`. The head is a
`message::ResponseHead`: `status()`, `fields()`, `length()`, `version()`, and `h1()` for the facts
that only HTTP/1.1 has. Its fields are views of the received bytes on HTTP/1.1, and of the decoded
lines on HTTP/2. Use [field lookup](values.md#find-a-field) to read one or all values by name.
To send a secret in a field, give the field the [never-indexed mark](values.md#mark-a-secret-field).
The [instrumentation hook](hook.md) gives the events of each connection and exchange to a consumer, such as a tracing library.

## The calls

| Call | Result |
| --- | --- |
| `send(&request, deadline, now)` | `true`: the request went out. `false`: the connection cannot take it yet, for example while it drains a body before it. A request with the length `Some(0)` is complete at once |
| `write(&data, now)`, `finish(now)` | The request body, with no copy, and its end, for the length `Some(n)`, or in chunks for `None`. When the output queue is full, the call refuses with `Kind::Overload`: send the output, and call again. Over TLS, `output(&mut pool)` seals the plaintext that waits |
| `finish_with_trailers(&fields, now)` | Ends a body in chunks (the length `None`) with a trailer section. `true`: the end is in the output queue. `false`: the output queue is full, or the transport still holds the region of the request head: send the output, and call again. A request with a length refuses with `Kind::Misuse`, because only chunks carry trailers |
| `response(now)` | The response head, or `None` before it. An informational (1xx) response does not count |
| `informational(now)` | The next informational (1xx) head, for example a `103 Early Hints` (see [early hints](#read-103-early-hints)) |
| `read_into(now, &mut region)` | Copies the next body bytes into the free capacity of the region, or gives `Read::Done(outcome)` after the last byte |
| `next(now)` | `body::Part::Data(view)`: the next body bytes as a view of the received region, with no copy. `Part::End(outcome)` at the end |
| `collect(now, &mut region)` | Collects the whole body into one region, whose free capacity bounds it: `Collect::Complete(trailers)`, `Collect::TooLarge`, or `Collect::More` while bytes are still to come |
| `delivered()` | The body bytes that the client gave so far |
| `cancel()` | Leaves the rest of the body unread (see [reuse](#reuse-a-connection)) |
| `close(now)` | Ends the connection. Over TLS it sends `close_notify`. Send the rest of the output, and then `release()` |
| `wait()` | When to call again: now, when the transport gives what the connection waits for, at the deadline of the exchange, or never after the end |
| `received`, `receive`, `region`, `output`, `ack`, `end_input`, `reset`, `advance`, `release` | The transport calls, as on a [host connection](caller-driven.md). Call `reset` when the transport fails: a body that did not end then ends `Outcome::Reset(None)` |

## Read 103 Early Hints

A server can send informational (1xx) heads before the final head, for example `103 Early Hints`
with `link` fields of resources that the page needs (RFC 8297). `informational(now)` gives them in
the order of their arrival: `Informational::Head(head)` with its status and fields. A hint starts
no transfer: your code decides whether its cache, its authority policy, and its byte budget permit
a fetch. `response` still gives only the final head.

`informational` gives `None` when no head waits. After the final head, `None` means that no more
come. The client keeps at most `INFORMATIONAL_MAX` (4) heads that your code did not read. It
counts each later head, drops it, and gives the count as `Informational::Dropped(n)` after the
heads that it kept. A client that reads each head as it arrives keeps none, and a client that
receives none allocates nothing. On HTTP/2 and HTTP/3, call `informational(stream, now)`. The
awaited calls of the bindings, for example `informational().await` on Tokio, wait for the next head,
and give `None` at the final head:

```rust
use rsnetwork::client::Informational;
use rsnetwork::drive::Error;
use rsnetwork_tokio::client::Http1;

/// Gives the link fields of each early hint of the request in flight, before its final head.
async fn hints(client: &mut Http1) -> Result<Vec<Vec<u8>>, Error> {
    let mut links = Vec::new();
    while let Some(next) = client.informational().await? {
        if let Informational::Head(head) = next {
            let link = head.fields().named(b"link");
            links.extend(link.map(|field| field.value().to_vec()));
        }
    }
    Ok(links)
}
```

## The deadline

One deadline covers the TLS handshake, the response head, and the body. An operation created before lookup also includes connection time.
`wait()` includes the next deadline of each admitted exchange. A deadline gives `Kind::Deadline` with a reason.

- `the deadline came before the response head` means the final response head did not arrive in time.
- `the deadline came before the end of the response` means the body exceeded the absolute lifetime. `delivered()` gives the byte count so far.
- `the response body reached its idle limit` means the configured interval passed without body data.
- `the deadline came before the end of the request` means the upload reached its lifetime after an early response.

An expired exchange ends its HTTP/1.1 connection. Send the remaining output and use a new connection for the next request.
On HTTP/2, expiry resets only that stream. A request that expires before it goes out on a clean connection leaves the connection available.

## Reuse a connection

The connection carries the next request only when HTTP/1.1 lets it persist: after a complete body,
with no `Connection: close` and no body that the close delimits. A body that you leave unread, with
`cancel()` or with the next `send`, drains: the connection discards the rest, up to
`drain_bytes`, and then sends the next request. When the rest is longer, or ends only with the
close, the connection closes, and the next `send` refuses. An upload that you did not end also
closes it. A connection with bytes of an old response never carries a request.

A 101 to a request with an `upgrade` field, and a 2xx to CONNECT, change the protocol of an HTTP/1.1
connection. The body in each direction is then the raw bytes of the new protocol, with no deadline
and no limit, and the connection ends with them. For a WebSocket, use
[`websocket`](websocket.md#open-a-socket).

## Over TLS

- The ClientHello is ready when you make the client. The handshake runs in the calls of the first
  exchange, under its deadline.
- After the handshake, `negotiated()` gives the [negotiated facts](tls.md#negotiated-facts).
  Read the cipher suite, key exchange and server authentication separately.
- `export(label, context, &mut output)` derives keying material from the regular exporter of the
  connection: see [bind a proof to a TLS connection](exporter.md).
- A body that the close delimits is complete only after the `close_notify` of the server. When the
  transport ends without it, the body ends `Outcome::Truncated`, because its end is not proven.

## Let the server select the version

`client::Http` is one connection over TLS for HTTP/1.1 and HTTP/2. The server selects the version
with ALPN, and the connection then is the `Http1` or the `Http2` of that version, on the same TLS
connection. You need no second handshake, and you name no ALPN protocol.

1. Make it with `client::Http::tls(&config, name, versions, (limits, tls_limits), deadline, clock,
   &budget)`. `versions` is a `client::select::Versions`: it offers `h2` when it has HTTP/2, and
   `http/1.1` when it has HTTP/1.1. The protocols of `config` have no effect. `deadline` ends the
   handshake: give the deadline of the operation.
2. Move the bytes of the transport, as for each client. `version(now)` drives the handshake, and
   gives `Version::Http2` or `Version::Http11` when the server selected it, or `None` before that.
3. Make the calls of the exchange on `http1_mut()` or `http2_mut()`.

On a binding, `Http::new(client, stream, pools)` binds it, and `select().await` gives
`Selected::Http1` or `Selected::Http2`, with the calls of the binding's `Http1` or `Http2`:

```rust,ignore
use rsnetwork::client::select::Versions;
use rsnetwork_tokio::client::{Http, Selected};

let deadline = Clock.deadline(Duration::from_secs(5));
let core = rsnetwork::client::Http::tls(&config, "example.com", Versions::ALL, (limits, tls), deadline, Clock.domain(), &budget)?;
match Http::new(core, stream, pools)?.select().await? {
    Selected::Http2(client) => {
        let mut exchange = client.send(&request, deadline).await?;
        let head = exchange.response().await?;
    }
    Selected::Http1(mut client) => {
        client.send(&request, deadline).await?;
        let head = client.response().await?;
    }
}
```

- No byte of a version goes out before the answer of the server. A server that knows only HTTP/1.1
  never gets the preface of HTTP/2.
- A server that selects no protocol speaks HTTP/1.1. When `versions` has no HTTP/1.1, the
  connection refuses with `Kind::Unsupported`.
- A server with no protocol in common refuses the handshake. rustls refuses an answer outside the
  offer (RFC 7301, section 3.2).
- A failed handshake, for example `Kind::Trust`, ends the connection. Its alert goes out before the
  release, and `select` closes the transport.
- Over plain TCP, choose the version: `client::Http::from(Http1::plain(..))`, or `from(Http2::plain(..))`
  with prior knowledge.

The dedicated `Http1` and `Http2` stay: use them when you require one version.

## HTTP/2

On [Tokio](tokio.md#http2-streams-in-tasks-of-their-own) and [rsasync](rsasync.md#http2-streams-in-tasks-of-their-own),
the client owns one driver task per connection. Remove any separate task that called `client.drive()`.
These rules also apply when ALPN selects HTTP/2.

- `send` gives an exchange when the connection accepts the request head. Only the driver sends bytes.
  It answers SETTINGS and PING and reads GOAWAY even when all streams are idle.
- At the stream limit, requests wait in order for a free place until their deadlines.
  The deadline covers the TLS handshake. If it expires after `send` returns, the exchange reports
  `Kind::Deadline`. Other streams continue. `delivered()` gives the number of body bytes that arrived.
- Call `client.close().await` to end open exchanges, send GOAWAY and join the driver.
  Over TLS the driver also sends `close_notify`. A concurrent or repeated close gives `Kind::Misuse`.
  If you cancel the wait, another handle can finish the close.
  Dropping the last client or exchange before close cancels the driver and resets the socket.

### Supply your own event loop

The following calls belong to the core. If you supply the event loop, continue to call `drive(now)` while idle.

`client::Http2` has the calls of `Http1`. It carries many exchanges at a time, so `send` gives the
`Stream` of the request, and each call of the exchange names it:

```rust
use rsnetwork::body::Collect;
use rsnetwork::buffer::WriteLoan;
use rsnetwork::client::{Http2, Request};
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::value::{Authority, Method, Target};

/// Sends two GET requests at once, and collects their bodies.
fn both(
    client: &mut Http2,
    deadline: Deadline,
    mut host: impl FnMut(&mut Http2) -> Instant,
) -> Result<[Vec<u8>; 2], Box<dyn std::error::Error>> {
    let get = |target| -> Result<Request<'static>, Box<dyn std::error::Error>> {
        Ok(Request {
            method: Method::GET,
            target: Target::new(target)?,
            authority: Authority::new(b"example.com")?,
            fields: &[],
            length: Some(0),
        })
    };
    let mut now = host(client);
    let mut streams = Vec::new();
    for request in [get(b"/a")?, get(b"/b")?] {
        let stream = loop {
            if let Some(stream) = client.send(&request, deadline, now)? {
                break stream;
            }
            now = host(client);
        };
        streams.push(stream);
    }
    let mut bodies = [Vec::new(), Vec::new()];
    for (stream, body) in streams.into_iter().zip(&mut bodies) {
        while client.response(stream, now)?.is_none() {
            now = host(client);
        }
        let mut region = WriteLoan::new(Vec::with_capacity(64 * 1024));
        loop {
            match client.collect(stream, now, &mut region)? {
                Collect::More => now = host(client),
                Collect::Complete(_trailers) => break,
                collect => return Err(format!("the body did not complete: {collect:?}").into()),
            }
        }
        *body = region.into_inner();
    }
    Ok(bodies)
}
```

| Rule | `Http2` |
| --- | --- |
| Streams | The connection carries at most the smaller of its own and the server's `SETTINGS_MAX_CONCURRENT_STREAMS`. At the limit, `send` gives `None`: wait, and send again. A stream keeps its place until you `cancel` it, or until its exchange ended, you read the end, and a new request needs the place |
| Deadline | The deadline of a request ends only its stream, with `RST_STREAM` and `CANCEL`, at the first drive after it, also when you do not call that stream. The connection goes on. `delivered(stream)` gives the part that arrived. Then `cancel(stream)` frees its place |
| Cancel | `cancel(stream)` resets the stream with `CANCEL`, and the connection goes on. No body drains. The place of the stream, and the credit of its unread bytes, go back at the first drive with room in the output |
| Reuse | The connection carries new requests until the server sends GOAWAY or the connection ends. Then `send` refuses with `Kind::Misuse`: make a new client |
| Not processed | A request above the last stream of a GOAWAY, or that the server resets with `REFUSED_STREAM`, ends with `Kind::Overload`: no handler ran for it, so send it again, on a new connection after a GOAWAY |
| Write | Each stream holds one chunk of its body at a time. `write` refuses with `Kind::Overload` while the chunk before waits for the output: send the output, and write again. `finish` never waits: the end goes after the last chunk |
| Priority | Give a request a priority (RFC 9218) with the field of `Priority::field()` in its fields. `prioritize(stream, priority, now)` changes it later with a PRIORITY_UPDATE: `false` while the output queue has no room, so send the output and call again. A server whose SETTINGS did not have `SETTINGS_NO_RFC7540_PRIORITIES` 1, and a stream whose response ended, get no frame. See [multiplexing](multiplexing.md#set-the-priority-of-a-response) |
| Trailers | `finish_with_trailers(stream, &fields, now)` ends the body with a trailer section: a HEADERS frame with END_STREAM, after the last chunk. `false` while the chunk before waits for the output, or while the output has no room: send the output, and call again. The rules of the request fields apply to the trailer fields. A body shorter than the length of the request refuses with `Kind::Misuse` |
| Idle | `drive(now)` drives the connection when no call of an exchange runs: it answers the SETTINGS and PING of the server, sends the resets of `cancel`, and reads a GOAWAY. Call it each time that `wait()` says while you have no exchange to call, because a server ends a connection whose SETTINGS get no acknowledgement |
| Close | `close(now)` ends each exchange in flight, and sends GOAWAY, and over TLS `close_notify` |
| Changed streams | `changed(each)` gives `each` each stream whose exchange changed since the last call: its response head or a failure arrived, a part or the end of its body, its last chunk went to the output, its deadline came, or the connection ended. A binding that shares the connection among handles wakes only their handles |
| Fields | A connection-specific field, `te` other than `trailers`, `host`, and `content-length` refuse with `Kind::Misuse`. The client sends `:method`, `:scheme`, `:authority`, and `:path`, and each field name in lowercase. CONNECT refuses with `Kind::Unsupported`: the client opens no tunnel |
| TCP | `Http2::plain` uses prior knowledge (RFC 9113, section 3.3): the server must take HTTP/2 over TCP |
| TLS | List `h2` in the protocols of the configuration. The server must select `h2`: another protocol, also no protocol, ends the client with `Kind::Unsupported` |
| A secure transport of your own | `Http2::secured(limits, clock, &budget)` is `plain` with the scheme `https` in each request. Use it when you own the security of the transport: your own TLS session, a tunnel, or a socket of the local host. You verify the peer, and you negotiate HTTP/2 before the first byte of the client goes out, with ALPN `h2` on TLS. Carry the bytes of the client as for `plain`. `negotiated()` gives `None` and `export` refuses with `Unavailable`: take both from your transport. The test `a_client_over_a_transport_that_the_caller_secured_sends_the_https_scheme` of `tests/http2.rs` runs it in a TLS stream of its own |

The client checks each response section as RFC 9113, section 8, says. A response that breaks a
rule ends its stream with `Kind::Malformed`, and a body whose DATA does not match its
`content-length` ends `Outcome::Malformed`. The other streams go on.

## Errors

Each call of a request that failed before its response head gives that failure, also `write` and
`finish`. After the head, a `write` that cannot go gives `Kind::Partial`, and you can still read the
response.

| Cause | `Kind` | Reason |
| --- | --- | --- |
| The deadline came before the head, or before the end of the body | `Deadline` | See [the deadline](#the-deadline) |
| A request while the response before has no head yet | `Misuse` | `the response of the request before has no head yet` |
| A read before the head, or with no body in flight | `Misuse` | `read the response head first`, or `no response body waits` |
| A request after the connection ended | `Misuse` | `the connection ended: make a new client` |
| Trailers on HTTP/1.1 after a request with a length | `Misuse` | `only a chunked body has trailers` |
| A trailer section larger than `head.head_bytes`, on HTTP/1.1. A wait for the output does not help | `Overload` | `the head region has too little free capacity` |
| On HTTP/2, the budget cannot pay for the region of a head or a trailer section that can be longer than 16 KiB. A wait for the output does not help | `Overload` | `the budget cannot pay for the region of a long header section` |
| A time or a deadline on another clock | `Misuse` | `the time is not on the clock of the client`, or `the deadline is not on the clock of the client` |
| The server selected a protocol other than HTTP/1.1 over TLS | `Unsupported` | `the server selected a protocol other than HTTP/1.1` |
| The connection ended before the response head: a close, a reset, or a timeout of the connection | `Uncertain` | The cause, for example `the connection closed before the response`. The server may have processed the request |
| HTTP/2: the server reset the stream before the response head | `Uncertain` | `the server reset the stream before the response` |
| The response head is over a limit, or the budget has no room for it | `Overload` | `the response head is larger than the list limit` or `the budget refused the response head` on HTTP/2, and `a limit or the budget refused the response head` on HTTP/3 |
| HTTP/2: the server did not process the request. HTTP/1.1: the connection closed before a byte of the request went | `Overload` | `the server did not process the request: send it again`, or `... send it again on a new connection` after a GOAWAY and on HTTP/1.1. These are the constants `client::UNPROCESSED` and `client::UNPROCESSED_AFTER_GOAWAY`: [send a request again](redirects.md#send-a-request-again) |
| HTTP/2: a request after the close, after a GOAWAY, or after the end | `Misuse` | `the connection takes no more requests: make a new client` |
| HTTP/2: a malformed response section | `Malformed` | `the server sent a malformed response` |
| HTTP/2: the server did not select `h2` over TLS | `Unsupported` | `the server did not select HTTP/2` |
| `client::Http`: `versions` has neither HTTP/1.1 nor HTTP/2 | `Misuse` | `a connection over TCP needs HTTP/1.1 or HTTP/2 in its versions` |
| `client::Http`: the deadline came before the TLS handshake completed | `Deadline` | `the deadline came before the TLS handshake completed` |
| `client::Http`: the server selected no protocol, and `versions` has no HTTP/1.1 | `Unsupported` | `the server did not select HTTP/2` |

The errors of the engine and of TLS come through unchanged: see [HTTP/1.1](http1.md#errors) and
[TLS](tls.md#errors). No error shows a body or the text of the peer.
