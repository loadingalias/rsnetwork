# Stream over HTTP/1.1 on Tokio

The example `rsnetwork-tokio/examples/streaming.rs` serves HTTP/1.1 over TLS 1.3 on the Tokio
binding, on a runtime of two threads. The server runs the handler of each request in a task of
its own. A client sends one request at a time on its connection, and reads each response body as
it comes. The example uses only the public API of `rsnetwork`, `rsnetwork-tokio`, and `tokio`.
[Run the engines on Tokio](tokio.md) gives each call that it uses.

rsnetwork is in development and has no release.

## Prerequisites

- The nightly toolchain that rsnetwork pins, as for [the Tokio binding](tokio.md#prerequisites).
- A clone of the rsnetwork repository. The example takes its certificates from `tests/tls`: the
  root `ca.der`, the certificate of `server.test` that it signs, and the root `other-ca.der`,
  which signs neither. These certificates are valid from 2026-01-01 to 2036-01-01, and the
  example checks them with the clock of the system (`DefaultTimeProvider`).

## Run it

```sh
cargo run -p rsnetwork-tokio --example streaming
```

Each case checks its outcome and prints one line. A case that does not get its outcome stops the
program with an error, and the program stops after 60 seconds. The output is:

```text
trust failure: a client that trusts another root refused the server: the peer certificate chain reaches no trusted root
partial I/O: the server echoed the buffered body of /echo as views, and the client read its 25 bytes in 4 reads of at most 7 bytes
backpressure: the writes of /large waited while the client read nothing, and then the client counted its 8388608 bytes with no collection
early cancellation: the client left /cancel after its first part, its next request refused: the connection ended: make a new client; and the next write of the server refused with Kind::Partial
timeout: the deadline of /late came during a read after 10 bytes, the client kept them, and its close gave Kind::Deadline
shutdown: the close waited for /drain, the client released, and the report counts 4 accepted, 3 failed, 0 aborted
```

`cargo xtask test` also runs the example, as the test `each_case_gives_its_outcome`.

## The server and the clients

- `rsnetwork_tokio::server::Server::serve` serves HTTP/1.1 over TLS with ALPN `http/1.1`. Its
  handler is a `Send` future, which runs on either thread of the runtime.
- Each client is an `rsnetwork_tokio::client::Http1` on a `tokio::net::TcpStream`. A client
  sends its next request only after the body of the response before ended or drained.
- Each client socket has a receive buffer of 64 KiB (`TcpSocket::set_recv_buffer_size`). The
  window of the connection stays small, so the kernel holds few bytes of a body that the client
  does not read.
- The handler and the cases share a `Signals` value: `Notify` releases the bodies that wait, and
  a channel tells the client what the server saw when a write refused.

## The cases

| Case | What it shows |
| --- | --- |
| Trust failure | A client whose only root is `other-ca.der` refuses the certificate of the server with `Kind::Trust`. It sends no request. The client drops, which resets the connection during the handshake, so the server counts the connection as failed |
| Partial I/O | The client sends a buffered request body to `/echo`: `Body::Buffered`, one region that it could send again. The server sends each part of it back as the same view, with no copy. The client reads the echo with `read_into` into a region of 7 bytes, so each read gives a part of the body |
| Backpressure | `/large` is a one-shot body (`Body::OneShot`) of 512 views of one 16 KiB region: 8 MiB. The client reads nothing of it for 300 ms. 8 MiB is more than the output queue of the server, the kernel buffers, and the window of the client hold together, so a write of the server waits before the last chunk. Then the client reads each part with `next`, counts its bytes, and drops each view at once. It collects none of the body |
| Early cancellation | The client reads the first part of `/cancel`, and then calls `cancel()`. The rest of the body is longer than the drain of 64 KiB (`BodyLimits::drain_bytes`), so the connection carries no other request: the next `send` refuses with `Kind::Misuse`. The client drops the connection, which resets it, and the next write of the server refuses with `Kind::Partial` |
| Timeout | The deadline of `/late` is 200 ms. The server sends 10 bytes, and then it waits. The deadline comes during the next `read_into`, which refuses with `Kind::Deadline`. The client kept the 10 bytes in its region, and `delivered()` gives 10. `close()` gives `Kind::Deadline` too, and the next write of the server refuses with `Kind::Partial` |
| Shutdown | `server.close(deadline)` starts while `/drain` is in flight. The example polls the close one time, so it stops the accepts and the connection starts to drain. Then `/drain` completes, the client closes, and the close joins each task of the server. The report counts 4 accepted connections: the trust failure, the connection of the first three cases, `/late`, and `/drain`. 3 of them failed: the trust failure, `/cancel`, and `/late` |

## Borrows, views, and release

- An immediate borrow is valid only during its call: the outcome of `Read::Done`, and the bytes of
  `region.filled()` until the next read into the region. Copy what you keep.
- An owned view, a `Lease`, keeps its received region alive after the call, with no copy. The
  server sends the parts of the body of `/echo` back as views. A view that you keep holds a slot
  of the pool of its thread, so drop each view when you are done with it, as the backpressure case
  does.
- The terminal release comes after the close. `client.close()` ends the connection, and waits
  until the transport accepted each output. `server.close(deadline)` gives its `Report` only
  after each task of the server ended.

## Limits

- The example serves HTTP/1.1 only. Its server sends ALPN `http/1.1`, and its client asks for
  `http/1.1` only. [The multiplexed connection](multiplexed-example.md) shows HTTP/2 and HTTP/3
  on the same binding.
- The certificates of `tests/tls` are for tests. Give your own identity and roots, as on the
  [TLS page](tls.md).
- The backpressure case needs a host whose kernel buffers hold less than 8 MiB. Linux and macOS
  limit the send buffer that the kernel grows to 4 MiB by default (`net.ipv4.tcp_wmem`,
  `net.inet.tcp.autosndbufmax`).
