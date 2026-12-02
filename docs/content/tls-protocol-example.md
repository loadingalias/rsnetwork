# A byte protocol over TLS on Tokio

The example `rsnetwork-tokio/examples/tls_protocol.rs` runs a protocol that is not HTTP over the
TLS stream of the Tokio binding. Each frame is a 4-byte big-endian length and its payload. A client
sends a request frame, and the server answers it with one reply frame, in a task for each
connection. The example uses only the public API of `rsnetwork`, `rsnetwork-tokio`, and `tokio`.
[Send a byte stream over TLS](tls-stream.md) gives the rules of the stream.

rsnetwork is in development and has no release.

## Prerequisites

- The nightly toolchain that rsnetwork pins, as for [the Tokio binding](tokio.md#prerequisites).
- A clone of the rsnetwork repository. The example takes its certificates from `tests/tls`: the
  root `ca.der`, the certificate of `server.test` that it signs, and the root `other-ca.der`,
  which signs neither. These certificates are valid from 2026-01-01 to 2036-01-01, and the
  example checks them with the clock of the system (`DefaultTimeProvider`).

## Run it

```sh
cargo run -p rsnetwork-tokio --example tls_protocol
```

Each case checks its outcome and prints one line. A case that does not get its outcome stops the
program with an error, and the program stops after 60 seconds. The output is:

```text
trust failure: a client that trusts another root refused the server at its handshake: the peer certificate chain reaches no trusted root
partial I/O: the client read the 4-byte length and the 18-byte payload of the echo in 4 reads of at most 7 bytes
backpressure: the writes of the reply to large waited while the client read nothing, and then the client counted its 8388608 bytes with no collection
timeout: the read of the reply to slow timed out after 14 bytes, and the next read went on from them to the whole 20-byte reply
early cancellation: the client closed its stream inside the reply to cancel, and the next write of the server refused with Kind::Partial
close: the client sent 12 bytes and close_notify, and the server read a clean end: Outcome::Complete with Closure::Notified
```

`cargo xtask test` also runs the example, as the test `each_case_gives_its_outcome`.

## The protocol

- Both ends use the ALPN name `frames/1`.
- Each end makes its stream with `tls::Stream::connect` or `tls::Stream::accept` of the core, and
  binds it to a `tokio::net::TcpStream` with `rsnetwork_tokio::tls::Stream::new`.
  `handshake()` completes the handshake, and each later call awaits its own progress.
- The server reads request frames with `next`, and joins their bytes until a whole frame came. It
  knows four requests: `echo <payload>`, `large`, `slow`, and `cancel`. It writes each reply as a
  length prefix and one or more views, with no copy.
- Each client socket has a receive buffer of 64 KiB (`TcpSocket::set_recv_buffer_size`). The
  window of the connection stays small, so the kernel holds few bytes of a reply that the client
  does not read.

## The cases

| Case | What it shows |
| --- | --- |
| Trust failure | A client whose only root is `other-ca.der` refuses the certificate of the server at `handshake()`, with `Kind::Trust` |
| Partial I/O | The client reads the reply to `echo` with `read_into` into a region of 7 bytes. The 4-byte length and the 18-byte payload each come in parts, and the client joins them: 22 bytes in 4 reads |
| Backpressure | The reply to `large` is a length prefix and 512 views of one 16 KiB region: 8 MiB. The client reads nothing of it for 300 ms. 8 MiB is more than the output queue of the server, the kernel buffers, and the window of the client hold together, so a write of the server waits before the last chunk. Then the client reads each part with `next`, counts its bytes, and drops each view at once. It collects none of the reply |
| Timeout | The server sends the length and the first 10 bytes of the reply to `slow`, and then waits. The client reads the frame in `tokio::time::timeout` with 200 ms, which drops the read at its timeout. The 14 bytes that came stay in the buffer of the client, and the stream loses none: a dropped call changes nothing. After the release of the server, the next read goes on from them to the whole reply |
| Early cancellation | The client reads the first part of the reply to `cancel`, and then calls `close()`. The close sends `close_notify`, reads no more, and closes the socket. The socket still holds bytes of the reply, so the connection resets, and the next write of the server refuses with `Kind::Partial` |
| Close | A new client sends one request, reads its reply, and calls `close()`. The server reads `Outcome::Complete` with `Closure::Notified`: the client sent `close_notify`. A connection that a peer cuts never gives this end. `sent()` gives the 12 bytes whose records the transport accepted |

## Borrows, views, and release

- An immediate borrow is valid only during its call: the result of `read_into`, and the bytes of
  `region.filled()` until the next read into the region. Copy what you keep, as the client does
  with each part of a frame.
- An owned view, a `Lease`, keeps its received region alive after the call, with no copy. A view
  that you keep holds a slot of the pool of its thread, so drop each view when you are done with
  it, as the backpressure case does.
- The terminal release is `close()`: it sends `close_notify` after each written byte, waits until
  the transport accepted them, and then closes the socket.

## Limits

- The frames have no type and no limit of their own. A real protocol bounds the length that it
  accepts before it reads the payload.
- The certificates of `tests/tls` are for tests. Give your own identity and roots, as on the
  [TLS page](tls.md).
- The backpressure case needs a host whose kernel buffers hold less than 8 MiB. Linux and macOS
  limit the send buffer that the kernel grows to 4 MiB by default (`net.ipv4.tcp_wmem`,
  `net.inet.tcp.autosndbufmax`).
