# Stream on both modes of rsasync

The example `rsnetwork-rsasync/examples/streaming.rs` runs HTTP/1.1 over TLS 1.3 on both modes of
the rsasync binding, in one runtime. A local server keeps each connection on one local worker. A
movable server serves each connection in a task that can move between the movable workers. One
handler function serves each request of both servers. Each case runs one time on each server,
with a client of the same mode. The example uses only the public API of `rsnetwork`,
`rsnetwork-rsasync`, and `rsasync`. [Run the engines on rsasync](rsasync.md) gives each call that
it uses.

rsnetwork is in development and has no release.

## Prerequisites

- The nightly toolchain that rsnetwork pins.
- Linux or macOS, on x86_64 or aarch64: the binding has items only there. See the
  [platforms of the binding](rsasync.md) for the run evidence of each one.
- A clone of the rsnetwork repository. The example takes its certificates from `tests/tls`: the
  root `ca.der`, the certificate of `server.test` that it signs, and the root `other-ca.der`,
  which signs neither. These certificates are valid from 2026-01-01 to 2036-01-01, and the
  example checks them with the clock of the system (`DefaultTimeProvider`).

## Run it

```sh
cargo run -p rsnetwork-rsasync --example streaming
```

Each case checks its outcome and prints one line, first for the local server and then for the
movable server. A case that does not get its outcome stops the program with an error, and the
program stops after 60 seconds. The output is:

```text
local: trust failure: a client that trusts another root refused the server: the peer certificate chain reaches no trusted root
local: partial I/O: the server echoed the buffered body of /echo as views, and the client read its 25 bytes in 4 reads of at most 7 bytes
local: backpressure: the writes of /large waited while the client read nothing, and then the client counted its 8388608 bytes with no collection
local: early cancellation: the client left /cancel after its first part, its next request refused: the connection ended: make a new client; and the next write of the server refused with Kind::Partial
local: timeout: the deadline of /late came during a read after 10 bytes, the client kept them, and its close gave Kind::Deadline
local: shutdown: the close waited for /drain, the client released, and the report counts 4 accepted, 3 failed, 0 aborted
movable: trust failure: a client that trusts another root refused the server: the peer certificate chain reaches no trusted root
movable: partial I/O: the server echoed the buffered body of /echo as views, and the client read its 25 bytes in 4 reads of at most 7 bytes
movable: backpressure: the writes of /large waited while the client read nothing, and then the client counted its 8388608 bytes with no collection
movable: early cancellation: the client left /cancel after its first part, its next request refused: the connection ended: make a new client; and the next write of the server refused with Kind::Partial
movable: timeout: the deadline of /late came during a read after 10 bytes, the client kept them, and its close gave Kind::Deadline
movable: shutdown: the close waited for /drain, the client released, and the report counts 4 accepted, 3 failed, 0 aborted
```

The test `each_case_gives_its_outcome` runs both modes from a thread with a 2 MiB stack.
Use `cargo xtask test` to run it with the other examples.

## The runtime and the servers

- `Runtime::builder().local_workers(2).movable_workers(2)` makes one runtime with both kinds of
  worker. Its receive buffers each hold a whole TLS record.
- `local::Server::serve` serves on the local workers, with `Accept::new(16)`: at most 16
  connections on each worker, with the default placement of the platform.
- `movable::Server::serve` serves the connections of one `rsasync::movable::TcpListener`, each in
  a movable task.
- Both servers take the same `make`, which makes a TLS server of the core, and the same handler
  function, `handle_request::<S>`. `S` is the stream of the mode. The movable server needs a
  `Send` handler future. `handle_request` holds only `Send` state, so its future is `Send` on a
  movable stream.
- The client of the local server runs in the root of `block_on`, on `rsasync::local::TcpStream`.
  The client of the movable server runs in a movable task, on `rsasync::movable::TcpStream`. The
  cases are generic over the stream: only the connect differs between the modes.
- Each client socket has a receive buffer of 64 KiB (`TcpOptions::receive_buffer`). The window of
  the connection stays small, so the kernel holds few bytes of a body that the client does not
  read.

## The cases

| Case | What it shows |
| --- | --- |
| Trust failure | A client whose only root is `other-ca.der` refuses the certificate of the server with `Kind::Trust`. It sends no request. The server counts the connection as failed in its report |
| Partial I/O | The client sends a buffered request body to `/echo`: `Body::Buffered`, one region that it could send again. The server sends each part of it back as the same view, with no copy. The client reads the echo with `read_into` into a region of 7 bytes, so each read gives a part of the body |
| Backpressure | `/large` is a one-shot body (`Body::OneShot`) of 512 views of one 16 KiB region: 8 MiB. The client reads nothing of it for 300 ms. 8 MiB is more than the send queue of the server, the kernel buffers, and the window of the client hold together, so a write of the server waits before the last chunk. Then the client reads each part with `next`, counts its bytes, and drops each view at once. It collects none of the body |
| Early cancellation | The client reads the first part of `/cancel`, and then calls `cancel()`. The rest of the body is longer than the drain of 64 KiB (`BodyLimits::drain_bytes`), so the connection carries no other request: the next `send` refuses with `Kind::Misuse`. The client drops the connection, which resets it, and the next write of the server refuses with `Kind::Partial` |
| Timeout | The deadline of `/late` is 200 ms. The server sends 10 bytes, and then it waits. The deadline comes during the next `read_into`, which refuses with `Kind::Deadline`. The client kept the 10 bytes in its region, and `delivered()` gives 10. `close()` gives `Kind::Deadline` too, and the next write of the server refuses with `Kind::Partial` |
| Shutdown | `server.close(deadline)` starts while `/drain` is in flight. The example polls the close one time, so it stops the accepts and the connection starts to drain. Then `/drain` completes, the client closes, and the close joins each task of the server. The report counts 4 accepted connections: the trust failure, the connection of the first three cases, `/late`, and `/drain`. 3 of them failed: the trust failure, `/cancel`, and `/late` |

## Borrows, views, and release

- An immediate borrow is valid only during its call: the outcome of `Read::Done`, and the bytes of
  `region.filled()` until the next read into the region. Copy what you keep.
- An owned view, a `Lease`, keeps its received region alive after the call, with no copy. The
  server sends the parts of the body of `/echo` back as views. A view that you keep holds a
  receive buffer of its worker, so drop each view when you are done with it, as the backpressure
  case does.
- The terminal release comes after the close. `client.close()` ends the connection, and waits
  until the transport accepted each output. `server.close(deadline)` gives its `Report` only
  after each task of the server ended. Then `runtime.shutdown()` finds no operation that still
  runs.

## Limits

- The example serves HTTP/1.1 only. Its server sends ALPN `http/1.1`, and its client asks for
  `http/1.1` only.
- The certificates of `tests/tls` are for tests. Give your own identity and roots, as on the
  [TLS page](tls.md).
- The backpressure case needs a host whose kernel buffers hold less than 8 MiB. Linux and macOS
  limit the send buffer that the kernel grows to 4 MiB by default (`net.ipv4.tcp_wmem`,
  `net.inet.tcp.autosndbufmax`).
