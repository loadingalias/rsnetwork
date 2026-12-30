# Run an HTTP/2 connection with no I/O

The `rsnetwork::h2` module is HTTP/2 (RFC 9113). It has two parts:

- `h2::frame`, the frame codec: a parser and a writer for each frame type, with the checks of
  RFC 9113, sections 4 and 6.
- `h2::Connection`, the engine of one connection, for a client or a server. It sends and checks the
  connection preface, applies and acknowledges SETTINGS, answers PING, and decodes each header
  block. It keeps the state of each stream, flow control at the stream and the connection level,
  and the drain after a GOAWAY. It ends the connection with a GOAWAY of the RFC 9113 code of each
  connection error, and resets a stream with the code of each stream error.

Use the [client](client.md#http2) or the [server](server.md) for complete HTTP/2 messages.
The engine checks received pseudo-header fields and the syntax and consistency of `content-length` values.
If you use the engine directly, check the body length against the declared length when the message permits a body.
The client and server do this for you (RFC 9113, section 8.1.1).

## The model

`h2::Connection` runs on the queues of [the drive interface](drive.md), as the
[HTTP/1.1 engines](http1.md) do:

1. `Connection::new` queues the preface in your `Outbound` queue.
2. Your host pushes each received region into an `Inbound` queue.
3. Each `drive` call reads the queued frames in place and gives one `Event`, or none.
4. You answer with `open`, `headers`, `reset`, `release`, `ping`, and `shutdown`, which push
   frames into the `Outbound` queue. You give each body to `data` in chunks, and each drive sends
   the chunks in the order of the priorities of their streams: see
   [multiplexing](multiplexing.md). When the handler of a reset stream ends, you call `close`.
5. The host sends each `Output` and acknowledges the bytes that the transport accepted.
6. When the drive gives a terminal turn, the host sends the rest of the `Outbound` queue and closes
   the connection.

A header block decodes straight into the head of its message: the `Headers` event gives an
`h2::Message`, a `RequestHead` on a server or a `ResponseHead` on a client, and the `Trailers` event
gives the trailer fields. The engine checks each line one time as it writes it (RFC 9113, section
8), and the application owns the head. A section with no head gives `h2::Refusal`: `Malformed`,
`TooLarge` (past `SETTINGS_MAX_HEADER_LIST_SIZE`), or `Capacity` (the budget). The decode still kept
the HPACK state in step, so the connection continues: refuse the stream. An idle connection keeps no
decode space.

## Example

A server reads the client preface and one request, and sends its response. The code runs in a
function that returns `Result<(), Box<dyn std::error::Error>>`. The module documentation of
`rsnetwork::h2` runs the same example as a test.

```rust
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};

use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Ecn, Endpoint, Inbound, Outbound, Received};
use rsnetwork::h2::{Connection, Event, Message, Role, Settings};
use rsnetwork::hpack::FieldLine;
use rsnetwork::server;
use rsnetwork::time::{ClockDomain, Instant, Suspend};

let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
let queue = NonZeroUsize::new(16).expect("not zero");
let (mut inbound, mut outbound) = (Inbound::new(queue, &budget)?, Outbound::new(queue, &budget)?);
// The default limits of a server: 200 streams, and a header list of 16 KiB that bounds each
// head. The budget pays for each bound of the local settings.
let server::Limits { h2: limits, turn, .. } = server::Limits::DEFAULT;
// The server sends its SETTINGS frame, and a WINDOW_UPDATE that raises the connection window.
let mut server = Connection::new(Role::Server, limits, turn, &mut outbound, &budget)?;
let now = Some(Instant::new(ClockDomain::new(1, Suspend::Pauses), 0));

// The client preface, its empty SETTINGS frame, and a request on stream 1: a HEADERS frame
// whose block is RFC 7541, C.3.1 (GET http://www.example.com/).
let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
input.extend_from_slice(b"\0\0\x14\x01\x05\0\0\0\x01");
input.extend_from_slice(b"\x82\x86\x84\x41\x0fwww.example.com");
let endpoint = Endpoint {
    peer: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 50_000)),
    local: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443)),
    ecn: Ecn::NotEct,
    segment: None,
};
inbound.push(Received { region: Lease::from(input), endpoint, capacity: 64 * 1024 }).expect("room");

// The first drive applies the peer's settings and acknowledges them.
let (Some(Event::Settings(peer)), _) = server.drive(&mut inbound, &mut outbound, now) else {
    panic!("the peer's settings")
};
assert_eq!(peer, Settings::INITIAL);
// The request comes as a checked head, which the application owns.
let (Some(Event::Headers { stream: 1, end_stream: true, message: Ok(Message::Request(head)) }), _) =
    server.drive(&mut inbound, &mut outbound, now)
else {
    panic!("a request")
};
assert_eq!(head.authority().map(|authority| authority.as_bytes()), Some(&b"www.example.com"[..]));

// The response on stream 1: a header section, and its body, which ends the stream. The next
// drive sends the body in one DATA frame.
let status = FieldLine::new(b":status", b"200");
server.headers(&mut outbound, 1, [status].into_iter(), false)?;
server.data(&mut outbound, 1, Lease::from(b"hello".to_vec()), true)?;
assert!(server.drive(&mut inbound, &mut outbound, now).0.is_none());

// The output: the server's SETTINGS frame and WINDOW_UPDATE, the acknowledgement of the
// client's SETTINGS frame, the HEADERS frame, and last the DATA frame.
let mut sent = Vec::new();
while let Some(output) = outbound.submit() {
    sent.extend_from_slice(output.region.bytes());
    outbound.ack(output.id, output.region.initialized())?;
}
assert!(sent.ends_with(b"\0\0\x05\0\x01\0\0\0\x01hello"));
```

## Start a connection

`Connection::new(role, limits, turn, &mut outbound, &budget)` makes the connection and queues its
preface (RFC 9113, section 3.4):

- A client sends the 24 bytes of `frame::PREFACE` and a SETTINGS frame.
- A server sends a SETTINGS frame.

The SETTINGS frame has each setting of `limits.settings` that is not its initial value, in the
order of the identifiers. A client then adds `SETTINGS_ENABLE_PUSH` 0, so a server never pushes.
Each endpoint then adds `SETTINGS_NO_RFC7540_PRIORITIES` 1 (RFC 9218, section 2.1): it uses the
priorities of RFC 9218, and it builds no priority tree of RFC 7540.
When `limits.connection_window` is above 65,535, a WINDOW_UPDATE on stream 0 follows: see
[flow control](#flow-control). The output queue needs at least 3 entries.

The peer's first frame must be a SETTINGS frame without the flag ACK. A server first reads the 24
bytes of the client preface. A wrong preface ends the connection with `PROTOCOL_ERROR`.

### Settings

`Settings` holds the five settings of RFC 9113, section 6.5.2. `Settings::INITIAL` holds their
initial values: the settings of a peer before its SETTINGS frame. `u32::MAX` is the initial value
of `max_concurrent_streams` and `max_header_list_size`, which start with no limit.

Your local settings choose these two bounds, because your budget pays for them, as the
[HTTP/1.1 limits](http1.md#limits) do. `Connection::new` charges a stream table of
`max_concurrent_streams` entries, and each received head charges space for a header list of
`max_header_list_size` bytes while it decodes, so `u32::MAX` makes the budget refuse. The example
sets 100 streams, the smallest value that RFC 9113, section 6.5.2, recommends, and a header list of
16 KiB. A head keeps the charge of its own bytes. A larger list lets a peer send larger header
sections, such as large cookies.

| Setting | Effect on this endpoint |
| --- | --- |
| `header_table_size` | The dynamic table of the HPACK decoder. The decoder holds at least 4096 bytes, because the peer's encoder can use 4096 until the peer acknowledges the settings (RFC 9113, section 4.3.1). After the acknowledgement of a smaller size, the next block must start with a size update to it, or the connection ends with `COMPRESSION_ERROR` |
| `max_concurrent_streams` | The size of the stream table, which `Connection::new` charges to your budget. A server takes at most this many streams of the peer. A client opens at most this many streams, and also obeys the peer's value. Give a finite value: `u32::MAX` asks for a table that no budget can pay for |
| `initial_window_size` | The bytes of each stream that your consumer admits: the receive window of each stream. At most 2^31 - 1 |
| `max_frame_size` | Each received frame larger than it ends the connection with `FRAME_SIZE_ERROR`, from its 9-byte header. From 2^14 to 2^24 - 1 |
| `max_header_list_size` | The list limit of the HPACK decoder. A larger decoded block goes up with `lines: None` |

The connection applies each SETTINGS frame of the peer in its order, with each setting in its
order. It ignores a setting that it does not know. The peer's `SETTINGS_NO_RFC7540_PRIORITIES` is
0 or 1, and it cannot change after it came, as nghttp2 requires too. Then it queues the acknowledgement and gives
`Event::Settings` with the values now in effect. `peer_settings()` gives them too. The peer's
`SETTINGS_HEADER_TABLE_SIZE` limits the HPACK encoder from that acknowledgement on. The peer's
`SETTINGS_INITIAL_WINDOW_SIZE` changes the send window of each stream by the difference (RFC 9113,
section 6.9.2), so a window can become negative.

### Settings timeout

The peer must acknowledge the SETTINGS frame of the preface within the settings timeout. At its
deadline, the connection ends with `SETTINGS_TIMEOUT` and `Kind::Deadline` (RFC 9113, section
6.5.3). The timeout starts at the first drive, and the turn gives its deadline. Drive the
connection at the deadline, also with no input. The default is `h2::SETTINGS_TIMEOUT`, 10 seconds,
the default of nghttpx. Change it with `Connection::settings_timeout`, and turn it off with
`None`. The timeout needs the time of the host: with it on, a drive with `now: None` ends the
connection with `Kind::Unsupported`.

### Rest

When no stream was open for `hpack::REST_DELAY`, 1 second, the connection frees the memory that only
an open stream needs:

- The stream table, the lists of the send scheduler, the frame slot, and the heads that came back.
- The bytes of the literal lines that the HPACK encoder keeps while the limit of the peer gives it no
  room, and the room of its table that no entry uses: see [HPACK](hpack.md#limits).

The charge stays, so the next stream takes the memory again with no need for the budget. The delay
starts at the first drive that finds no open stream, and a stream that opens ends it. The turn gives
the time of the rest as its deadline: drive the connection then, also with no input. A drive with
`now: None` rests nothing. A connection that holds nothing that a rest frees gives no such deadline.

## Read frames

Each drive gives at most one event. A frame with no event, such as a PING, a PRIORITY, a
PRIORITY_UPDATE, a WINDOW_UPDATE, a frame of an unknown type, or a frame on a closed stream, gives
none, and the drive reads the next frame. A
header block that gives no event ends the turn as `Pending`: drive again with no wait.

| Event | Frame | What to do |
| --- | --- | --- |
| `Headers { stream, end_stream, lines }` | A header section: HEADERS and its CONTINUATION frames, decoded | For a server, a request on a new stream. For a client, an interim (1xx) response or the final response. `end_stream` tells that the message has no body. `lines` is `None` when the decoded lines are larger than `max_header_list_size`: refuse the stream, for example with a 431 response (RFC 9113, section 10.5.1) |
| `Trailers { stream, lines }` | The trailer section: a header block with END_STREAM after the header section | The body is complete. `lines` is `None` when the lines are too large: the message is not complete |
| `Data { stream, data, end_stream }` | A DATA frame | `data` is a view of a received region, with no padding. A frame gives one event for each region that holds its bytes. `end_stream` is on the last event of the frame that ends the body. Call `release` when the consumer is done with the bytes |
| `Reset { stream, code }` | RST_STREAM of the peer | The stream ended. End its body with `Outcome::Reset`. Call `close(stream)` when its handler ends: see [handler slots](#handler-slots) |
| `StreamError { stream, code }` | A frame that is a stream error | The connection reset the stream with RST_STREAM of `code`. The body is malformed. Call `close(stream)` when its handler ends. See [stream errors](#stream-errors) |
| `Sent { stream }` | None: the chunk that you gave to `data` is all in the output queue. Before that, [`Outbound::accepted`](drive.md#output-regions) shows the progress | Give the next chunk of the body, or the trailer section. See [multiplexing](multiplexing.md) |
| `Settings(settings)` | SETTINGS | The peer's settings now in effect |
| `PingAck(opaque)` | PING with the flag ACK | The answer to your `ping` |
| `GoAway { last_stream, code }` | GOAWAY | The peer processes no stream of yours after `last_stream`. See [shutdown](#shutdown-and-drain) |

The connection answers each PING with a PING with the flag ACK and the same data, and each SETTINGS
frame with one acknowledgement. Unused flags and the reserved bit are ignored (RFC 9113, section
4.1). A frame of a type that RFC 9113 does not define is discarded with its payload, with no copy.
Non-zero padding is accepted: RFC 9113 does not oblige a receiver to check it. The additional debug
data of a GOAWAY is discarded with no copy, because it is peer text.

### Header blocks

A header block is a HEADERS frame and the CONTINUATION frames after it, up to the flag
END_HEADERS. The connection decodes each block, also of a stream that it refuses or that is
closed, so the HPACK state stays in step (RFC 9113, section 4.3). A block that the decode cannot
do within `limits.work` ends the connection with `COMPRESSION_ERROR`.

The size of a block is the bytes of its fragments, and 9 bytes for each CONTINUATION frame. A
block larger than `limits.work` ends the connection with `COMPRESSION_ERROR` at the header of the
frame that passes it. Thus empty CONTINUATION frames cannot continue a block forever: with a
`work` of 64 KiB, the 7,282nd empty frame ends the connection.

A block in one HEADERS frame inside one received region decodes in place, with no copy. Another
block joins into one buffer, because the HPACK decoder reads one contiguous block: a block in one
frame joins its own bytes, and a block that continues reserves `limits.work` bytes. The budget pays
for the join until the decode. When the budget cannot pay, the connection
[waits for capacity](limits.md#wait-for-capacity).

## Streams

Push is off, so only a client opens streams. A client stream has an odd identifier, larger than
each stream that the client opened before (RFC 9113, section 5.1.1). A stream is idle until its
first header section, open after it, half-closed when one side sent END_STREAM, and closed when
both sides did or a side reset it (section 5.1). The connection keeps the state of open and
half-closed streams, and which side reset each of the last `max_concurrent_streams` streams that a
reset closed.

| Frame of the peer | Idle stream | Open or half-closed (local) | Half-closed (remote) | Closed |
| --- | --- | --- | --- | --- |
| HEADERS | A server opens the stream. On a client, or on an even stream: connection error `PROTOCOL_ERROR` | A header section, or the trailer section | Stream error `STREAM_CLOSED` | See [closed streams](#closed-streams) |
| DATA | Connection error `PROTOCOL_ERROR` | Goes up | Stream error `STREAM_CLOSED` | See [closed streams](#closed-streams) |
| RST_STREAM | Connection error `PROTOCOL_ERROR` | The stream closes: `Reset` | The stream closes: `Reset` | Ignored |
| WINDOW_UPDATE | Connection error `PROTOCOL_ERROR` | Applied, or ignored after your END_STREAM | Applied | Ignored |
| PRIORITY | Ignored, and the stream stays idle | Ignored | Ignored | Ignored |
| PRIORITY_UPDATE to a server, on stream 0 (RFC 9218, section 7.1) | Kept until the stream opens, and then it wins over the `priority` field. An even stream: connection error `PROTOCOL_ERROR` | Applied | Applied | Ignored |

When a client opens a stream, each idle stream below it closes.

A server takes at most `max_concurrent_streams` open streams of the peer. It refuses each new
stream past the limit with RST_STREAM and no event. The code is `REFUSED_STREAM` before the peer
acknowledges your settings, so the client can retry the request. After the acknowledgement, the
peer knows the limit, and the code is `PROTOCOL_ERROR` (RFC 9113, section 5.1.2). This is the rule
of nghttp2 and Go. The block of a refused stream still decodes.

### Closed streams

A DATA or HEADERS frame on a closed stream gets the result of how the stream closed (RFC 9113,
section 5.1). A header block always decodes first, so the HPACK state stays in step.

| The stream closed by | DATA or HEADERS of the peer after it |
| --- | --- |
| A reset of the connection, a refused stream, or a stream above the last stream of your GOAWAY | Ignored: the peer sent it before it read the reset or the GOAWAY. DATA counts toward the connection window |
| A reset of the peer | The first frame: stream error `STREAM_CLOSED`, a RST_STREAM, and no event, because the stream has no exchange. That RST_STREAM is the last frame of the connection on the stream (section 5.4.2), so it ignores each later frame there, as after a reset of the connection |
| The end of both sides, or a reset past the record | Connection error `STREAM_CLOSED` |
| A later stream of the client, which skipped this one | HEADERS: connection error `PROTOCOL_ERROR`, an unexpected stream identifier (section 5.1.1). DATA: connection error `STREAM_CLOSED` |

The connection keeps which side reset each of the last `max_concurrent_streams` streams that a reset
closed, charged to the budget with the stream table. Section 5.1 permits an endpoint to limit the time
in which it ignores the late frames of the peer. It keeps no record of the end of both sides. So after
a client skipped a stream, HEADERS on an ended stream also gives `PROTOCOL_ERROR`. WINDOW_UPDATE and
RST_STREAM on a closed stream change nothing: section 6.9 says that a WINDOW_UPDATE after END_STREAM is
not an error.

### Handler slots

A server starts a handler for each request: the `Headers` event of a new stream. A stream that a
reset ends keeps its slot in the stream table until you call `close(stream)`, when its handler
ends. The reset can come from the peer (`Reset`), or from the connection after a stream error
(`StreamError`). Thus the handlers in flight never pass `max_concurrent_streams`, however fast a
peer opens and resets streams. This stops the rapid reset attack (CVE-2023-44487) and its form
with stream errors (CVE-2025-8671). It is the rule of Go.

When the open and the held streams fill the table, the connection stops at the HEADERS frame of
the next new stream, and the turn is `Blocked(Blocked::Streams)`. Close each stream whose handler
ended, and drive again. The connection refuses nothing, because the peer closed the held streams
and is within its limit. Its input waits for your handlers, as the TCP window makes the peer
wait. The other frames of the connection wait too, so end the handler of a reset stream soon.

`server::Http` closes a stream itself when a reset ends it before `request` gave it, so no handler
starts for it. On Tokio and rsasync, a connection whose handlers share it waits until one of them
ends. When one task owns the connection through a `Socket`, only that task can close a stream. So
its call refuses with `Kind::Overload` when reset streams hold each slot.

A stream that ends with END_STREAM in both directions, or with your `reset`, frees its slot at
once. When your END_STREAM is on a chunk, the slot frees at the `Sent` event of that chunk. A client holds the slots of reset streams too: `open` refuses with `Kind::Overload` until
you close one.

### Messages

A message on a stream is a header section, DATA frames, and an optional trailer section (RFC 9113,
section 8.1). Before the final response, a server can send interim (1xx) responses. The engine
reads the first line of a response, which is its `:status`, to find an interim response.

| Received | Result |
| --- | --- |
| A header section after the header section, with END_STREAM | `Trailers` |
| A header section after the header section, with no END_STREAM | Stream error `PROTOCOL_ERROR` |
| DATA before the final response | Stream error `PROTOCOL_ERROR` |
| An interim response with END_STREAM | Stream error `PROTOCOL_ERROR` |

The send calls refuse the same messages with `Kind::Misuse`, so you cannot send a malformed
message.

## Flow control

Only DATA counts toward flow control, with its pad length and padding (RFC 9113, section 6.1). Each
level has its own window: each stream, and the connection.

### Receive credit

The peer gets receive credit only for capacity that your consumer admits:

- Each stream starts with `settings.initial_window_size`. Until the peer acknowledges your
  settings, it can use 65,535, the initial value of RFC 9113, and at the acknowledgement each
  window changes by the difference (section 6.9.2).
- The connection starts with `limits.connection_window`.
- Call `release(&mut outbound, stream, bytes)` when the consumer is done with `bytes` data bytes
  of a stream, for example after it copied them out or dropped their views. The connection gives
  their credit back at the stream level and at the connection level.
- Bytes that no consumer holds come back with no release: padding, and DATA that the connection
  discards.

A WINDOW_UPDATE goes out when the free credit reaches the credit that the peer still has. This is
the rule of nghttp2, so no small increment goes out. No WINDOW_UPDATE goes on a stream after its
END_STREAM. Thus the peer can make you hold at most the window of each stream, and
`connection_window` in all. A consumer that releases nothing holds up to one stream window of the
connection window, so choose `connection_window` with the rule in
[isolate a slow consumer](multiplexing.md#isolate-a-slow-consumer).

Release the bytes of a stream that ended too: they still count at the connection level. `release`
refuses with `Kind::Misuse`, and changes nothing, when the consumer holds fewer bytes.

DATA past a window is a `FLOW_CONTROL_ERROR`: a stream error past the stream window, and a
connection error past the connection window (the rule of nghttp2).

### Send credit

Each DATA frame that the connection sends fits in the stream window and the connection window, and
has at most 16,384 bytes. A stream with no credit waits, and the WINDOW_UPDATE frames of the peer
start it again: see [multiplexing](multiplexing.md). A window can be negative after the peer makes
its initial window smaller: then the stream sends nothing until WINDOW_UPDATE frames make it
positive. A WINDOW_UPDATE that takes a window past 2^31 - 1 is a stream error or a connection error
of type `FLOW_CONTROL_ERROR` (RFC 9113, section 6.9.1).

## Send frames

| Call | Frames | Refusal |
| --- | --- | --- |
| `open(&mut outbound, lines, end_stream)` | A client opens the next odd stream with a request, and gets its identifier | A server, no free stream in the table or under the peer's `SETTINGS_MAX_CONCURRENT_STREAMS`, or a GOAWAY that went or came (`Kind::Overload`, or `Kind::Misuse` for a server). Each refusal of `headers` |
| `headers(&mut outbound, stream, lines, end_stream)` | A header section on an open stream: HEADERS, and CONTINUATION frames when the block is larger than the peer's `SETTINGS_MAX_FRAME_SIZE` | The output queue or the frame slot is full, or the budget cannot pay for the region of a section that can be longer than 16 KiB (`Kind::Overload`). The stream is not open or sent its end, an interim response has `end_stream`, a trailer section has none, or a chunk of the body waits (`Kind::Misuse`) |
| `data(&mut outbound, stream, data, end_stream)` | None now: the chunk `data` goes to the send slot of the stream, and the drives send it in DATA frames. `end_stream` ends the body with its last byte. An empty `data` with `end_stream` goes out at once as one DATA frame | The stream is not open, sent its end, or sent no header section, a chunk of the stream waits, or `data` is empty with no `end_stream` (`Kind::Misuse`). The output queue or the frame slot is full, for the empty frame (`Kind::Overload`) |
| `reset(&mut outbound, stream, code)` | RST_STREAM, and the stream closes. Its chunk drops | The output queue or the frame slot is full (`Kind::Overload`). The stream is not open, or a server gives `REFUSED_STREAM` (`Kind::Misuse`) |
| `close(stream)` | None: the handler of a stream that a reset ended has ended, and its slot is free | No reset holds the slot of the stream: it is open, or it was closed (`Kind::Misuse`) |
| `recycle(message)` | None: the next head takes the memory of this one, so it needs no allocation | Never |
| `release(&mut outbound, stream, bytes)` | WINDOW_UPDATE frames when credit is due | The consumer holds fewer bytes (`Kind::Misuse`). The output queue or the pool has no room for the frames (`Kind::Overload`) |
| `ping(&mut outbound, opaque)` | One PING | The output queue or the frame slot is full (`Kind::Overload`) |
| `prioritize(stream, priority)` | None: a server gives the response of the stream the priority, and the send scheduler orders it by it from the next frame (see [multiplexing](multiplexing.md#set-the-priority-of-a-response)) | A client, or the stream is not open (`Kind::Misuse`) |
| `priority_update(&mut outbound, stream, priority)` | A client sends PRIORITY_UPDATE, or nothing to a server whose SETTINGS did not have `SETTINGS_NO_RFC7540_PRIORITIES` 1 | A server, or the stream is not open (`Kind::Misuse`). The output queue or the frame slot is full (`Kind::Overload`) |
| `shutdown(&mut outbound)` | GOAWAY: see [shutdown](#shutdown-and-drain) | The output queue or the frame slot is full (`Kind::Overload`) |

A refusal writes and changes nothing, so you can call again later. After the end of the
connection, each call refuses with `Kind::Misuse`.

A server cannot reset a stream with `REFUSED_STREAM`, because each stream that it knows went up to
it: a client can retry a refused request on a new connection, also a POST (RFC 9113, section 8.7).

The connection writes its frames one after the other into a slot of 16 KiB. So a batch of small
responses is one region of the output: one write, and over TLS one record. Over TCP, the server of a
binding writes the rest of a larger batch into [slots of its pool](tokio.md#receive-regions), and one
write takes them all. The frames of a header section that can be longer than the slot go into a region
of their own, which the budget pays for.
A DATA frame with at most 1 KiB of your chunk holds a copy of it in the slot. For a longer part, the
slot holds the frame header, and a view of your chunk goes out after it with no copy.

The connection keeps at most one answer that the output queue has no room for: a SETTINGS
acknowledgement, a PING answer, a RST_STREAM, a WINDOW_UPDATE, or a GOAWAY. While it keeps one, it
reads no frame, and the turn is `Blocked(Blocked::Output)`. Each send first queues that answer, so
the frames stay in their order. DATA frames leave half of the output queue and 1 KiB of the slot
free, so the other frames find room: see
[multiplexing](multiplexing.md#how-the-connection-orders-its-streams).

## Shutdown and drain

`shutdown(&mut outbound)` stops new streams and lets each open stream complete (RFC 9113, section
6.8):

1. A client sends GOAWAY with `NO_ERROR` and the last stream 0, and opens no more streams.
2. A server sends GOAWAY with `NO_ERROR` and the last stream 2^31 - 1, and a PING with the data
   `h2::SHUTDOWN_PING`. A request in flight still opens its stream.
3. At the answer to that PING, the server sends GOAWAY with the last stream that went up to it.
   Each later stream of the peer is discarded with no reset, and its header block decodes.
4. When no stream is open, the turn is `Terminal(Ok(()))`.

The connection takes the answer to `SHUTDOWN_PING` as its own, so do not give that data to `ping`.

A GOAWAY of the peer gives `Event::GoAway`. For a client, each stream above its `last_stream`
ends, with no event: the server did not process it, so you can retry it on a new connection. No
new stream opens. A later GOAWAY with a larger last stream is a connection error
`PROTOCOL_ERROR` (the rule of nghttp2). When no stream is open, the connection sends its own GOAWAY
with `NO_ERROR`, if it did not send one, and the turn is `Terminal(Ok(()))`.

The last stream of each GOAWAY of a server is the highest stream that went up to it. A stream that
it refused or discarded does not count, so the client can retry it.

## Errors

### Connection errors

A frame that breaks RFC 9113 ends the connection. The connection queues a GOAWAY with the code of
the error and the last stream of the peer that went up. The turn is terminal when the GOAWAY is in
the queue, and `Blocked(Blocked::Output)` until the queue has room for it. A wrong preface gets a
GOAWAY too.

| Code | Causes | Kind |
| --- | --- | --- |
| `PROTOCOL_ERROR` | A wrong preface. A frame with the wrong stream 0 or non-zero stream for its type. A pad length past the payload. A frame inside a header block, a CONTINUATION after no block, or a CONTINUATION of another stream. A PUSH_PROMISE, in each role. A SETTINGS acknowledgement when no SETTINGS frame waits for one. A HEADERS or PRIORITY that depends on its own stream. `SETTINGS_ENABLE_PUSH` above 1, or 1 from a server. `SETTINGS_MAX_FRAME_SIZE` outside 2^14 to 2^24 - 1. `SETTINGS_NO_RFC7540_PRIORITIES` above 1, or a change of it. A PRIORITY_UPDATE on a stream other than 0, for stream 0 or an even stream, to a client, or one that gives more idle streams a priority than `max_concurrent_streams` permits with the open streams. A WINDOW_UPDATE of 0 on the connection. DATA, RST_STREAM, or WINDOW_UPDATE on an idle stream. A HEADERS frame on an even stream, or to a client on a stream that it did not open. A GOAWAY with a larger last stream than the GOAWAY before it | `Malformed` |
| `FRAME_SIZE_ERROR` | A frame larger than `max_frame_size`. A frame too short for its fixed fields, or a PING, PRIORITY, RST_STREAM, or WINDOW_UPDATE of another length. A SETTINGS frame whose length is not a multiple of 6, or an acknowledgement with a setting | `Malformed` |
| `FLOW_CONTROL_ERROR` | `SETTINGS_INITIAL_WINDOW_SIZE` above 2^31 - 1, or a value that takes a send window past it. DATA past the connection window. A WINDOW_UPDATE that takes the connection window past 2^31 - 1 | `Malformed` |
| `COMPRESSION_ERROR` | A block that breaks RFC 7541, or a block with no size update after the acknowledgement of a smaller table | `Malformed` |
| `COMPRESSION_ERROR` | A header block larger than `limits.work`, with 9 bytes for each CONTINUATION frame, which the connection refuses at the header of the frame that passes it, before any copy. A block that needs more HPACK work than `limits.work` | `Overload` |
| `SETTINGS_TIMEOUT` | No acknowledgement of the settings before their deadline | `Deadline` |

RFC 9113 makes a PRIORITY frame of a wrong length a stream error. Its stream can be idle, where a
reset is not permitted, so the connection ends it as a connection error, which section 5.4.1
permits. RFC 9113 removed the rule against a stream that depends on itself, and the connection
keeps it from RFC 7540.

RFC 9218 permits a connection error for a PRIORITY_UPDATE whose value does not parse. The
connection ignores the frame, as nghttp2 does, because a priority is a hint. It also ignores a
value longer than 64 bytes, so it keeps no more of it: the longest value of RFC 9218, `u=7, i`, has
6 bytes.

The end of the input at a frame boundary with no open stream ends the connection with no error.
The end inside a frame or a header block, or with an open stream, ends it with `Kind::Partial`, and
no GOAWAY: an open stream cannot be retried (RFC 9113, section 5.4.3).

### Stream errors

A stream error resets one stream with RST_STREAM, and the connection goes on (RFC 9113, section
5.4.2). The stream closes, and the drive gives `Event::StreamError` with the code.

| Code | Causes |
| --- | --- |
| `STREAM_CLOSED` | DATA or a HEADERS frame on a stream whose peer sent END_STREAM |
| `PROTOCOL_ERROR` | A WINDOW_UPDATE of 0 on a stream. A trailer section with no END_STREAM, DATA before the final response, or an interim response with END_STREAM |
| `FLOW_CONTROL_ERROR` | DATA past the stream window. A WINDOW_UPDATE that takes the stream window past 2^31 - 1 |

A new stream past the stream limit gets RST_STREAM with `REFUSED_STREAM` or `PROTOCOL_ERROR`, and
no event: see [streams](#streams).

## Limits

`h2::Limits` sets the limits of a connection:

| Limit | Bounds |
| --- | --- |
| `settings` | The settings that the endpoint sends, which bound the peer: see [settings](#settings) |
| `work` | The largest header block, with 9 bytes for each CONTINUATION frame, and the HPACK work of one block: its bytes and each byte that the decoder copies |
| `encoder_table_bytes` | The dynamic table of the HPACK encoder. The encoder uses at most the smaller of it and the peer's `SETTINGS_HEADER_TABLE_SIZE` |
| `connection_window` | The DATA bytes of all streams that your consumers admit: the connection receive window, from 65,535 to 2^31 - 1 |

`Connection::new` charges these parts to your budget. The tables, the lists, and the frame slot take
their memory when streams need it, and a [rest](#rest) frees it:

- The HPACK decoder and the HPACK encoder.
- The stream table, with `max_concurrent_streams` entries, and two lists of its places: 24 bytes for
  each entry.
- Three lists of the send scheduler, each with as many 4-byte identifiers: its turns, its groups, and
  the streams whose `Sent` event waits.
- Two lists, each with as many 8-byte records: the last streams that a reset closed, and the
  priorities of idle streams.
- The frame slot of 16 KiB. Its pool also charges its entry and its shared state: see
  [admission](limits.md#admission).
- 16 KiB for the received heads.

`TurnLimits` bounds the work of each drive: `frames` counts each frame header, and `bytes` each
received byte that the drive reads. See [limits](limits.md).

### Floods

A peer can send frames that cost work and give nothing, at the rate of its link (RFC 9113,
section 10.5). Each frame counts toward `TurnLimits::frames`, an event ends the turn, and the
connection keeps at most one answer that the output queue has no room for. Thus no flood makes a
turn do more work than its limits, and no flood makes the connection keep state that `new` did
not charge.

| Flood | Bound | End |
| --- | --- | --- |
| Rapid reset: the peer opens streams and resets them, or makes the connection reset them with stream errors | At most `max_concurrent_streams` handlers in flight: see [handler slots](#handler-slots) | None. The input waits for a free slot |
| Empty CONTINUATION frames | `work` / 9 frames for each header block | `COMPRESSION_ERROR` |
| PING and SETTINGS frames, and frames that the connection answers with RST_STREAM, from a peer that does not read | One answer for each `Outbound` entry, and one that waits. The connection reads no frame while an answer waits | None |
| Frames with no answer and no event: empty DATA, PRIORITY, frames of unknown types, and DATA, RST_STREAM, and WINDOW_UPDATE on a closed stream | `frames` for each turn, with no state | None |
| PRIORITY_UPDATE | `frames` for each turn. Of an idle stream, one record that the next update of the stream replaces, within `max_concurrent_streams` with the open streams | `PROTOCOL_ERROR` past that limit |
| Header blocks on closed or refused streams | One block for each turn, because the turn ends after its decode. Each block within `work` | `COMPRESSION_ERROR` for a block past `work` |
| WINDOW_UPDATE on an open stream or the connection | `frames` for each turn, with no state. A stream that waits for credit joins the schedule of the send scheduler one time | `FLOW_CONTROL_ERROR` for a window past 2^31 - 1 |
| SETTINGS | One frame for each turn, because its event ends the turn. A change of `SETTINGS_INITIAL_WINDOW_SIZE` visits each open stream one time | None |

The connection does not end a flood with `ENHANCE_YOUR_CALM`. RFC 9113, section 10.5, permits
that, but each flood costs the work of the bytes that carry it, within the limits of each turn.
Your host divides its time between connections at the end of each turn. To bound the connections
of one source or principal together, give them one budget.

## Frame codec

`Frame::parse(bytes, max_frame_size)` reads one complete frame from one slice and gives it with its
length, or `Ok(None)` when the slice holds only a part of a valid frame. It checks the header
before the payload, so a frame that is too large refuses from its 9 bytes. A refusal is a
`FrameError`: `Connection(code)`, or `Stream(code)` for a complete frame whose stream breaks a
rule. `Frame::write(&mut out)` writes a frame into the free capacity of a `WriteLoan`, with zero
padding and no unused flag. A refusal writes nothing. `Head::parse` reads a 9-byte frame header,
and `ErrorCode` holds the codes of RFC 9113, section 7. A code that the crate does not know keeps
its value.

The connection uses the same checks, and reads frames across received regions. Use the codec when
you need only a part, for example to read frames that you captured.

## Debug output

The `Debug` output of a frame, an event, and a connection shows the length of each byte field, not
its bytes, so a log line does not show a credential or the debug data of a GOAWAY.
