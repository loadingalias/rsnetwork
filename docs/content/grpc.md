# Call a gRPC service

`Http2::call` of a binding starts a gRPC call on the HTTP/2 client of rsnetwork. A call has the same
TLS, deadline, flow control, and outcomes as each other request on the connection. It sends
messages, reads the reply messages as they arrive, and ends with one final status or one error.

A message is bytes. Your codec, for example Protocol Buffers, encodes and decodes them. The
`protobuf` feature of [rscodec](https://docs.rs/rscodec), the codec library of the family, reads
and writes Protocol Buffers from release 0.3.0. The call takes only the `identity` encoding. The
client runs over HTTP/2 only. rsnetwork has no gRPC server, no gRPC over HTTP/3, and no gRPC-Web.

rsnetwork is in development and has no release. The gRPC client has run evidence on macOS aarch64
and on Linux x86_64 with glibc and musl, on Tokio and on both modes of rsasync. Over TCP with prior
knowledge and over TLS with ALPN `h2`, it ran against the HTTP/2 server of rsnetwork. No run against
an independent gRPC server exists yet.

## Prerequisites

- The `grpc` feature of `rsnetwork-tokio` or `rsnetwork-rsasync`. For your own event loop, the
  `grpc` feature of `rsnetwork`.
- An HTTP/2 client of the binding: see [Tokio](tokio.md) or [rsasync](rsasync.md). Over TLS, the
  server must select ALPN `h2`. Over TCP, make the client of the core with `client::Http2::plain`.
- A codec for the messages of the service.

## Make a unary call and read replies in parts

`unary` sends one message and collects one reply message. `stream` gives each part of each reply
message to `part` as it arrives, for example for a ByteStream `Read`. The documentation of
`rsnetwork_tokio::client::GrpcCall` runs both functions as a test, against a loopback server that
sends each request message back. On rsasync, the client is `rsnetwork_rsasync::client::Http2<S>`,
with the same calls.

```rust
use core::time::Duration;

use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::grpc::{self, Code, Piece, Reply, Status};
use rsnetwork::value::{Authority, Target};
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::client::Http2;

type Failure = Box<dyn std::error::Error>;

fn failed(status: &Status) -> Failure {
    // The message of a status stays bytes: decode it only where you show it.
    let message: Vec<u8> = status.message().collect();
    format!("status {}: {}", status.code().0, String::from_utf8_lossy(&message)).into()
}

// Calls `method` with the encoded message `request`, and gives the encoded reply.
async fn unary(client: &Http2, method: &[u8], request: Vec<u8>) -> Result<Vec<u8>, Failure> {
    let call = grpc::Request {
        authority: Authority::new(b"cache.example")?,
        method: Target::new(method)?,
        metadata: &[],
        message_bytes: 4 << 20,
    };
    // One deadline covers the whole call. The server gets it in `grpc-timeout`.
    let mut call = client.call(&call, Clock.deadline(Duration::from_secs(10))).await?;
    call.send_last(&Lease::from(request)).await?;
    let mut reply = WriteLoan::new(Vec::with_capacity(64 * 1024));
    let replied = matches!(call.collect(&mut reply).await?, Reply::Message);
    // After its end, a call gives the same end again.
    match call.collect(&mut reply).await? {
        Reply::End(status) if status.code() == Code::OK && replied => Ok(reply.filled().to_vec()),
        Reply::End(status) => Err(failed(&status)),
        Reply::Message => Err("a unary call gave a second message".into()),
    }
}

// Gives each part of each reply message of `method` to `part`, as it arrives.
async fn stream(
    client: &Http2,
    method: &[u8],
    request: Vec<u8>,
    mut part: impl FnMut(&[u8], u32),
) -> Result<(), Failure> {
    let call = grpc::Request {
        authority: Authority::new(b"cache.example")?,
        method: Target::new(method)?,
        metadata: &[],
        message_bytes: 4 << 20,
    };
    let mut call = client.call(&call, Clock.deadline(Duration::from_secs(60))).await?;
    call.send_last(&Lease::from(request)).await?;
    loop {
        match call.next().await? {
            // A view of a received region, with no copy. `rest` bytes of the message follow.
            Piece::Message { bytes, rest } => part(bytes.bytes(), rest),
            Piece::End(status) if status.code() == Code::OK => return Ok(()),
            Piece::End(status) => return Err(failed(&status)),
        }
    }
}
```

## The request

`grpc::Request` has four fields:

| Field | Meaning |
| --- | --- |
| `authority` | The `:authority` of the service. |
| `method` | The path of the method: `/`, the full name of the service, `/`, and the method name, for example `/google.bytestream.ByteStream/Read`. |
| `metadata` | Your custom metadata, in its order. The value of a binary field, whose name ends in `-bin`, is base64 that you encode. `content-type`, `te`, and each name that starts with `grpc-` refuse with `Kind::Misuse`, because the call writes them. |
| `message_bytes` | The longest reply message that the call takes. |

The call sends `POST` with `content-type: application/grpc`, `te: trailers`, and `grpc-timeout`,
and then your metadata. `grpc-timeout` is the time left to the deadline when the call starts. It
has at most eight digits, in the finest unit that holds them, rounded up. The client also ends the
call at the deadline with `Kind::Deadline`, and resets its stream with `CANCEL`. To include DNS and
connection time, pass the `deadline()` of one `client::Operation`. [Connect within one deadline](establishment.md)

`call` waits while each stream of the connection is in use, as `send` does. A refusal of the HTTP/2
client, for example after a GOAWAY, comes back as on the [client page](client.md#http2).

## Send messages

| Call | Effect |
| --- | --- |
| `send(&message)` | Sends the next message. More messages can follow. |
| `send_last(&message)` | Sends the last message. The request ends in the same DATA frame. |
| `finish()` | Ends the request with no more messages. |

Each message goes out with its 5-byte prefix in one DATA frame, with no copy of its bytes. A
stream window smaller than the prefix splits the frame, and keeps each byte. A call holds one
message at a time for the output, so `send` waits while the message before waits. A message has at
most 4,294,967,295 bytes.

## Read the replies

`next()` gives `Piece::Message { bytes, rest }` or `Piece::End(status)`. `bytes` is a view of a
received region. `rest` is the number of bytes of the same message that follow. A piece with
`rest` 0 ends its message, and an empty message is one piece with no byte.

`collect(&mut region)` gives `Reply::Message` when `region` holds the next whole message, after
the bytes that it held before. It gives `Reply::End(status)` after the last message. A message
longer than the free capacity of `region` ends the call with `grpc::TOO_LARGE`.

`head()` gives the response head, with the initial metadata, after the first read. A `Status`
gives `code()`, `message()` (the bytes of `grpc-message` after percent-decoding), and `fields()`
(the trailing metadata). `Debug` of a status shows only the code.

The client gives the credit of a byte back to the server only when the call gives the byte to you.
Thus the stream window bounds the bytes that wait for you, at each message length. A slow reader
slows the server, and a large output needs no buffer of its size.

## Outcomes

A call ends one time. Each later read gives the same end again. At its end, the call leaves its
stream: a stream that did not end resets with `CANCEL`. Compare an error with its constant, for
example `error == grpc::NO_STATUS`.

| End | Kind | Cause | Correction |
| --- | --- | --- | --- |
| `Piece::End(status)`, `Reply::End(status)` | none | The status of the server, also a code other than `Code::OK`. | Act on `status.code()`. |
| `grpc::NO_STATUS` | `Malformed` | The response ended with no `grpc-status`. | Read the HTTP status of `head()`: a server that is not gRPC, or a proxy, can answer. |
| `grpc::TRUNCATED` | `Partial` | The response ended inside a message. | The reply is not complete. Call again if the method is safe to call two times. |
| `grpc::RESET` | `Uncertain` | The server or the transport reset the stream. | Call again only if the method is safe to call two times. |
| `grpc::COMPRESSED` | `Unsupported` | The server compressed a message, or named a `grpc-encoding` other than `identity`. | Configure the server to send `identity`. |
| `grpc::NOT_GRPC` | `Unsupported` | The `content-type` of the response is not `application/grpc`. | Check the address and the method. |
| `grpc::TOO_LARGE` | `Overload` | A message is longer than `message_bytes`, or than the region of a `collect`. | Raise the limit, or read the message in parts with `next`. |
| An error of `Kind::Deadline` | `Deadline` | The deadline came first. | Call again with a later deadline. |

The errors of the HTTP/2 client also end a call, for example `client::UNPROCESSED` when the server
did not process the stream. [Errors](errors.md)

## Cancel a call

Drop the call. When its stream did not end, the stream resets with `CANCEL`, and the connection
goes on with its other streams.

## Drive the call from your own event loop

`rsnetwork::grpc::Call` is the same call with no I/O. `Call::start(&mut client, &request, deadline,
now)` starts it on a `client::Http2`, and each later call takes the client and `now`. A call that
gives `None` waits: drive the connection as its `wait` says, and call again. After a `collect` that
gave `None`, collect again into the same region, because it holds the first bytes of the message.
`Call::cancel(client)` leaves the call. [Drive a connection from your own event loop](caller-driven.md)
