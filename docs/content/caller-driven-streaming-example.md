# Stream on the caller-driven host

The example `examples/streaming.rs` drives an HTTP/1.1 client and server over TLS 1.3 from one
loop of its own. Each one is a connection of the core on a nonblocking `std::net::TcpStream`,
through `rsnetwork::host::Tcp`. The program has no runtime and no other thread: it keeps the
clock, calls each connection, runs the handler of each request one step, pumps each socket, and
waits. The example uses only the public API of `rsnetwork` and the standard library.
[The caller-driven host](caller-driven.md#bind-a-tcp-socket) gives each call that it uses.

rsnetwork is in development and has no release.

## Prerequisites

- The nightly toolchain that rsnetwork pins, and the `tcp` feature, as for
  [`host::Tcp`](caller-driven.md#bind-a-tcp-socket).
- A clone of the rsnetwork repository. The example takes its certificates from `tests/tls`: the
  root `ca.der`, the certificate of `server.test` that it signs, and the root `other-ca.der`,
  which signs neither. These certificates are valid from 2026-01-01 to 2036-01-01, and the
  example checks them with the clock of the system (`DefaultTimeProvider`).

## Run it

```sh
cargo run --example streaming --features tcp
```

Each case checks its outcome and prints one line. A case that does not get its outcome stops the
program with an error, and the program stops after 60 seconds. The output is:

```text
trust failure: a client that trusts another root refused the server: the peer certificate chain reaches no trusted root
partial I/O: the server echoed the buffered body of /echo as views, and the client read its 25 bytes in 4 reads of at most 7 bytes
backpressure: the writes of /large waited while the client read nothing, and then the client counted its 16777216 bytes with no collection
early cancellation: the client left /cancel after its first part, its next request refused: the connection ended: make a new client; and the next write of the server refused with Kind::Partial
timeout: the deadline of /late came during a read after 10 bytes, the client kept them, and its close gave Kind::Deadline
shutdown: the close waited for /drain, the client released, and the server counts 4 accepted and 3 failed
```

`cargo xtask test` also runs the example, as the test `each_case_gives_its_outcome`.

## The loop

Each turn of the loop does these steps, in this order:

1. The server accepts each waiting connection from its nonblocking `TcpListener`.
2. For each connection of the server, `request(now)` gives each new request. The loop makes a
   handler for it: a value with the route and how far its response went.
3. Each handler runs one step: it responds, writes, or reads as far as the connection takes it
   now. A `write` that refuses with `Kind::Overload` means that the output queue is full: the
   handler stops, and goes on in a later turn.
4. `tcp.pump(&mut connection, &mut pool)` moves the bytes of each socket. Each socket takes its
   receive regions from one `Pool` of the loop, whose slots each hold a whole TLS record.
5. A connection that `release()` ended goes away after each of its handlers ended. A write after
   the end refuses, so a handler that waits sees the end in its next step.
6. When no pump gave `Next::Now`, the loop sleeps for 1 ms. The standard library has no readiness
   poller. A real loop waits in epoll or kqueue for each socket, as each `Next::Wait` says.

A case calls a client until the call gives a value or refuses, and runs one turn after each call
that gives none. Only these calls drive a connection: `pump` moves bytes, and a call of the
connection uses them.

## The cases

| Case | What it shows |
| --- | --- |
| Trust failure | A client whose only root is `other-ca.der` refuses the certificate of the server with `Kind::Trust`. It sends no request. `tcp.close` before the release resets the connection during the handshake, so the server counts it as failed |
| Partial I/O | The client sends a buffered request body to `/echo`: `Body::Buffered`, one region that it could send again. The server sends each part of it back as the same view, with no copy. The client reads the echo with `read_into` into a region of 7 bytes, so each read gives a part of the body |
| Backpressure | `/large` is a one-shot body (`Body::OneShot`) of 1,024 views of one 16 KiB region: 16 MiB. The client reads nothing of it for 300 ms, and the pumps go on. 16 MiB is more than the output queue, the kernel buffers, and the receive regions hold together, so a `write` of the server refuses with `Kind::Overload` before the last chunk. Then the client reads each part with `next`, counts its bytes, and drops each view at once. It collects none of the body |
| Early cancellation | The client reads the first part of `/cancel`, and then calls `cancel()`. The rest of the body is longer than the drain of 64 KiB (`BodyLimits::drain_bytes`), so the connection carries no other request: the next `send` refuses with `Kind::Misuse`. `tcp.close` resets the connection, and the next write of the server refuses with `Kind::Partial` |
| Timeout | The loop holds the client clock at the start of `/late` until `read_into` reports `Read::Wait` after 10 bytes. It advances that clock to the 200 ms deadline. The next read refuses with `Kind::Deadline`. The client kept the 10 bytes in its region, and `delivered()` gives 10. The release of the client gives `Kind::Deadline` too, and the next write of the server refuses with `Kind::Partial` |
| Shutdown | The loop drops the listener, and calls `shutdown(deadline, now)` on each connection while `/drain` is in flight. The connection drains: `/drain` completes, the client closes, and the server releases each connection. It counts 4 accepted connections: the trust failure, the connection of the first three cases, `/late`, and `/drain`. 3 of them failed: the trust failure, `/cancel`, and `/late` |

## Borrows, views, and release

- An immediate borrow is valid only during its call: the result of `read_into`, and the bytes of
  `region.filled()` until the next read into the region. Copy what you keep.
- An owned view, a `Lease`, keeps its received region alive after the call, with no copy. The
  server sends the parts of the body of `/echo` back as views. A view that you keep holds a slot
  of the pool of the loop, so drop each view when you are done with it, as the backpressure case
  does.
- The terminal release comes after the close. `client.close(now)` ends the connection, the pumps
  send each output, and `release()` then gives the end. `tcp.close(&connection)` after the
  release gives an empty `Outstanding`. Before the release, it resets the connection.

## Limits

- The example serves HTTP/1.1 only. Its server sends ALPN `http/1.1`, and its client asks for
  `http/1.1` only.
- The loop sleeps between turns, so each wait can be 1 ms late. Wait in a poller in your program.
- The certificates of `tests/tls` are for tests. Give your own identity and roots, as on the
  [TLS page](tls.md).
- The standard library cannot set the receive buffer of a socket, so the backpressure case uses
  16 MiB. It needs a host whose kernel buffers hold less. By default, Linux grows the send buffer
  to at most 4 MiB and the receive buffer to at most 6 MiB (`net.ipv4.tcp_wmem`,
  `net.ipv4.tcp_rmem`). macOS grows each one to at most 4 MiB (`net.inet.tcp.autosndbufmax`,
  `net.inet.tcp.autorcvbufmax`).
