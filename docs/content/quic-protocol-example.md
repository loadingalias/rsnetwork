# A request protocol over raw QUIC

The example `quic_protocol` runs a protocol that is not HTTP over the raw QUIC API, with streams
and datagrams under its own ALPN name. It runs the same cases on the Tokio binding and on the
local workers of rsasync, and prints the same lines on each. It uses only the public API of
`rsnetwork`, of the binding, and of its runtime. [Run a protocol over QUIC](quic.md) gives the
rules of each call.

rsnetwork is in development and has no release. The tests run the example with Tokio and with
rsasync, on macOS aarch64 and on Linux x86_64 and aarch64.

## Prerequisites

- The nightly toolchain that rsnetwork pins, as for [the Tokio binding](tokio.md#prerequisites).
- Linux on x86_64 or aarch64, or macOS on aarch64: the targets of the QUIC endpoint of each
  binding. On another target, the example stops with an error that names these targets.
- A clone of the rsnetwork repository. The example takes its certificates from `tests/tls`: the
  root `ca.der`, the certificate of `server.test` that it signs, and the root `other-ca.der`,
  which signs neither. These certificates are valid from 2026-01-01 to 2036-01-01, and the
  example checks them with the clock of the system (`DefaultTimeProvider`).

## Run it

```sh
cargo run -p rsnetwork-tokio --example quic_protocol
cargo run -p rsnetwork-rsasync --example quic_protocol
```

Each case checks its outcome and prints one line. A case that does not get its outcome stops the
program with an error, and the program stops after 60 seconds. The output of each binding is:

```text
trust failure: a client that trusts another root refused the server at its handshake: the peer certificate chain reaches no trusted root
partial I/O: the client read the 29-byte echo in 5 reads of at most 7 bytes, until the end of the stream
backpressure: the writes of the reply to large waited while the client read nothing, and then the client counted its 2097152 bytes with no collection
timeout: the read of the echo timed out after 10 bytes, and the next read went on from them to the whole 20-byte echo
early cancellation: the client stopped the reply to large with the code 10, the next write of the server refused, and the note of the server gave the code 10
datagrams: a datagram 1 byte larger than datagram_room() refused with Kind::Overload, and of the 100 datagrams that the server sent while the client read none, the client read the newest 64: 36 to 99
close: the server closed the connection with the code 20, closed() gave Ok, and peer_close() gave Some(Application(20))
shutdown: each endpoint closed and joined its driver task
```

`cargo xtask test` also runs each example, as the test `each_case_gives_its_outcome`.

## The protocol

- Both ends use the ALPN name `requests/1`.
- Each request is one bidirectional stream that the client opens. The first byte of the stream
  names the request, and the reply comes on the other direction of the same stream. The end of a
  stream ends its message, so the protocol has no length prefix.

The server knows four requests:

| Request | First byte | Reply |
| --- | --- | --- |
| `echo` | `e` | The rest of the request, part by part as it comes. Each part goes back as the view of its received region, with no copy. The reply ends after the end of the request |
| `large` | `l` | 2 MiB: 128 views of one 16 KiB region. When the client stops the reply, the server sends the code of the stop in a note: a unidirectional stream with the code as 8 big-endian bytes |
| `datagrams` | `d` | 100 unreliable datagrams, each with its number as 4 big-endian bytes, and then the end of the reply |
| `bye` | `b` | No reply: the server closes the connection with the code 20 |

- The server reads the end of each request before it replies, except for `echo`. It answers one
  request at a time.
- The codes of the protocol are 10, the stop of a reply by the client, and 20, the close of the
  server after `bye`. An end that fails closes the connection with the code 30, so the other end
  stops too.
- Each connection has the default `quic::Limits`, with `unreliable_bytes_max` set to 64 KiB at
  each end, so both ends take datagrams. The window of each stream is 1 MiB.

## The cases

| Case | What it shows |
| --- | --- |
| Trust failure | A client whose only root is `other-ca.der` refuses the certificate of the server in `connect`, with `Kind::Trust`. The server never gives this connection to `accept` |
| Partial I/O | The client reads the reply to `echo` with `read_into` into a region of 7 bytes. The 29-byte echo comes in 5 reads, and `Read::Done` with `Outcome::Complete` gives its end |
| Backpressure | The client reads nothing of the reply to `large` for 300 ms. 2 MiB is more than the window of the stream, 1 MiB, and the 4 regions that the stream keeps before a write waits. So a write of the server waits before the last chunk. Then the client reads each part with `next`, counts its bytes, and drops each view at once. It collects none of the reply |
| Timeout | The client sends `echo` with the first 10 bytes, and does not end the request. The server echoes them, and then waits for the rest. The client reads the echo with a timeout of 200 ms, which drops the read. The 10 bytes that came stay in the buffer of the client, and the stream loses none. The client then sends the rest and ends the request, and the next read goes on to the whole echo |
| Early cancellation | The client reads the first part of the reply to `large`, and then calls `stop(10)`. The peer gets a STOP_SENDING, and the next write of the server refuses with `Kind::Cancelled`. `stopped()` gives the server the code, and its note gives the code to the client |
| Datagrams | A datagram 1 byte larger than `datagram_room()` refuses with `Kind::Overload`, and queues nothing. Then the client asks for `datagrams` and reads the whole reply first. The server sends each datagram before the end of its reply, so all 100 came. The connection keeps at most 64 datagrams for the reads, and drops the oldest first. The client reads until no datagram comes for 100 ms: the numbers 36 to 99, in their order |
| Close | The client sends `bye`, and the server calls `close(20)`. At the client, `closed()` gives `Ok`, and `peer_close()` gives `Some(PeerClose::Application(20))`: a close of the application, which no cut connection and no idle timeout gives |
| Shutdown | `close(0)` of the binding endpoint closes each connection, waits for its closing period, and joins the driver task of the endpoint. Each endpoint gives `Ok`. On rsasync, the shutdown of the runtime then finds no operation that still runs |

## One protocol on two bindings

The protocol and the cases are in `tests/quic_protocol/mod.rs`. They use only the handles of
`rsnetwork::bind::quic`, which each binding gives: `Connection`, `SendStream`, and `RecvStream`.
The example of each binding implements the trait `Binding` of that module, with five calls:

| Call | Tokio (`rsnetwork-tokio/examples/quic_protocol.rs`) | rsasync (`rsnetwork-rsasync/examples/quic_protocol.rs`) |
| --- | --- | --- |
| `server`, `client` | `rsnetwork_tokio::quic::Endpoint` on a `std::net::UdpSocket` of `127.0.0.1` | `rsnetwork_rsasync::quic::Endpoint` on a `Socket::<rsasync::local::UdpSocket>` of `127.0.0.1` |
| `close` | `Endpoint::close(0).await` | `Endpoint::close(0).await` |
| `timeout` | `tokio::time::timeout` | A race of the future and `rsasync::task::timer`: rsasync has no timeout of its own |
| `now` | `rsnetwork_tokio::Clock` | `rsnetwork_rsasync::Clock` |

Tokio runs a multi-thread runtime with two workers. rsasync runs the example in the root of
`Runtime::block_on`, so each endpoint, its driver task, and both ends of the connection stay on
one thread. Both ends of the connection run in one task, with `join!`, so the cases need no
spawn and no channel. A server that takes many connections serves each one in a task of its own,
as [accept connections](quic.md#accept-connections) shows.

## Borrows, views, and release

- An immediate borrow is valid only during its call: the result of `read_into`, and the bytes of
  `region.filled()` until the next read into the region. Copy what you keep, as the client does
  with each part of the echo.
- An owned view, a `Lease`, keeps its received region alive after the call, with no copy. The
  server of `echo` sends each received view back as it is, and `Lease::view(1..)` gives the bytes
  after the first byte with no copy. A view that you keep holds a slot of the pools of its
  endpoint, so drop each view when you are done with it, as the backpressure case does.
- A send keeps a view of each written region until the peer acknowledges its bytes. Each write
  of the reply to `large` queues a view of one chunk, with no copy.
- The terminal release of a connection is `close(code)`, and of an endpoint the `close(code)` of
  its binding, which joins its driver task. A send half that drops before `finish` resets its
  stream, and a receive half that drops before the end stops it.

## Limits

- The requests have no limit of their own. A real protocol bounds the bytes of a request that it
  accepts, and the requests of a connection.
- The datagrams case needs a path with no loss, such as loopback. No loss sends a datagram again,
  so on a real path the client can read fewer of them.
- The certificates of `tests/tls` are for tests. Give your own identity and roots, as on the
  [TLS page](tls.md).
