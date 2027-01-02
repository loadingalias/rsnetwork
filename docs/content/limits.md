# Bound the memory and the work of a connection

The core bounds the memory of each connection with charges to a budget that you own, and the work
of each drive call with turn limits. A slow or hostile peer cannot make an engine keep uncharged
state or do unbounded work in one call.

The budget is the `Budget` of `rsnetwork::capacity`, the same type as in the rsasync runtime. Give
clones of one budget to the runtime, to networking, and to your own code, so that one total contains
each charge.

## Admission

Each part of a connection reserves its memory from the budget before it allocates. A refusal at
construction is `Kind::Overload`. Thus a connection is admitted whole, before the engine parses its
first byte.

The charge pays for each limit in full until the connection drops, but the memory follows the use. A
connection takes the memory of its tables, queues, and output regions when an exchange needs it. A
server connection, and a client connection of HTTP/2 or HTTP/3, gives the memory of its tables and
output regions back when no exchange was open for `hpack::REST_DELAY`, 1 second. So an idle
connection takes much less memory than its charge, and a larger limit does not change that. A QUIC
connection of either end gives the memory of its tables back when nothing waited for an
acknowledgement for this time.

The budget pays for the one allocation of each lease of a charged buffer, but the system allocator
can still refuse it. Then the bytes of that buffer are gone: a head or a received body part ends
its stream or its connection with `Kind::Overload`, or its body ends with `Outcome::Cancelled`. TLS
output ends the connection with no `close_notify`. Nothing aborts the process.

A pool of `rsnetwork::buffer` charges each of its allocations: each slot at its size, rounded up
to its alignment, a 16-byte entry for each slot, and the shared state of the pool.

| Part | Charge | When |
| --- | --- | --- |
| `Inbound` queue | `limit` entries of a received region | `Inbound::new(limit, &budget)` |
| `Outbound` queue | `limit` entries of an output region | `Outbound::new(limit, &budget)` |
| Chunk-size lines of an engine | Two pools, together one 16-byte slot for each `Outbound` entry | `Server::new` and `Client::new` |
| Wait for capacity | Its place in the order of the budget, which the first poll of a wait allocates | `h1::Server::new`, `h1::Client::new`, and `h2::Connection::new`. Also at the start of a TLS connection, and at the start of a QUIC handshake, until that handshake completes |
| Join of a head or a trailer section that continues in the next received region | `head_bytes` or `trailer_bytes`, and the one allocation of the lease that owns the join | When the section continues in a later region, until the last view of it drops |
| HPACK decoder | Its dynamic table and the room of one entry in progress: see [HPACK](hpack.md#limits) | `hpack::Decoder::new(limits, &budget)` |
| Received heads of an HTTP/2 or HTTP/3 connection | 16 KiB, which pays for its first heads | `h2::Connection::new` and `h3::Connection::new` |
| Received head beyond these bytes | Its room and its one allocation | Its header section, until its last owner drops it. A head that [`recycle`](server.md#message-heads) took back stays until the connection rests |
| HPACK encoder | Its dynamic table | `hpack::Encoder::new(table_bytes, &budget)` |
| QPACK decoder | Its dynamic table, the space for one inserted entry, and its list of blocked streams: see [QPACK](qpack.md#limits) | `qpack::Decoder::new(limits, &budget)` |
| QPACK encoder | Its dynamic table and its list of sections that wait for their acknowledgement | `qpack::Encoder::new(limits, &budget)` |
| HTTP/2 connection | Its HPACK decoder of at least 4096 bytes, its HPACK encoder, a stream table of `max_concurrent_streams` entries, two lists of its places (24 bytes for each entry), three lists of as many 4-byte identifiers (the send scheduler: its turns, its groups, and the streams whose `Sent` event waits), two lists of as many 8-byte records (the last streams that a reset closed, and the priorities of idle streams of RFC 9218), and a pool of one frame slot of 16 KiB | `h2::Connection::new` |
| HTTP/2 header section to send that can be longer than 16 KiB | A pool of one slot for its longest form | When you send it, until the transport takes its bytes |
| Join of an HTTP/2 header block that does not decode in place | Its bytes for a block in one frame, or `work` for a block that continues: see [HTTP/2](http2.md#header-blocks) | When the block arrives, until its decode |
| TLS input region | Nothing when it is a slot of the receive pool of the host. Else a pool of one slot of `input_bytes`: when the host pool has slots smaller than `tls::RECORD_BYTES_MAX`, for a partial record that finds no free slot, and for read-only received bytes | When a receive needs a region, until the last view of its plaintext and the writable rest of the region drop |
| TLS sealed records | One 24-byte mark for each entry of the plaintext output queue: the record layer seals no more records of data before the transport accepts these | `Tls::client` and `Tls::server` |
| HTTP/1.1 memory of the server | Two pools of one slot of `head_bytes`, for response heads and trailer sections, and the place of one request head | `server::Http` when it selects HTTP/1.1 |
| HTTP/1.1 region of the client | A pool of one slot of `head_bytes`, for request heads and trailer sections | `client::Http1` constructors |
| HTTP/2 stream table of the client and the server | One entry for each of `max_concurrent_streams` | `client::Http2` constructors, and `server::Http` when it selects HTTP/2 |
| HTTP/2 delivery marks of the server | Two marks for each entry of the plaintext output queue: one mark for each frame that carries DATA or ends a stream, until the transport accepts it | `server::Http` when it selects HTTP/2 |
| HTTP/2 body parts that wait for a read | Up to 4 views of received regions for each stream. A later part is copied into one buffer of the stream, at most its receive window | When the part arrives, until the application reads it |
| WebSocket message that arrives | Its region, which grows with the bytes that arrive: at most two times their number, and never more than [`message_bytes`](websocket.md#limits) and a header | When its bytes arrive, until the last view of the message drops |
| TLS output in a slot of the host pool | Nothing: your host charges the pool | `Io::output(&mut pool)` |
| Receive regions of `host::Tcp` and of the bindings | Nothing: you charge their pools to the budget that you give `Pool::new` or `Pools::new`. On rsasync, the budget of the runtime pays for the [receive buffers](rsasync.md#prerequisites). TLS connections take their input regions from them. A binding with no free slot charges [one region more](tokio.md#receive-regions) | The pool that you give `Tcp::pump`, and the pools that you give `new` of each type of a binding |
| TLS own ciphertext output | Its capacity, and the one allocation of the lease that owns it. Before a call of rustls, also twice the bytes that the call can write. The handshake uses it. Records use it when the pool of the host has no free slot: at most one record for each entry of the plaintext output queue | When the connection writes, until the transport releases the last view |
| Join of a TLS handshake message after the handshake that arrives in two or more records | Its bytes, at most `input_bytes` | When the message continues in a later record, until the message is complete |
| TLS handshake | The state of rustls that the configuration fixes, and a bound of what rustls keeps of the messages of the peer: see [TLS handshakes](#tls-handshakes) | `Tls::client` and `Tls::server`, until the handshake completes |
| Call of rustls during a TLS handshake | Its working memory: see [TLS handshakes](#tls-handshakes) | Before the call, until it returns |
| TLS connection after the handshake | The key schedule of rustls, a copy of the end-entity certificate of the peer, on a server the name that the client asked for, and on a client one copy of the chain of the server | When the handshake completes, until the connection drops |
| Identity of a [server name](tls.md#serve-many-server-names) | 1 KiB, its certificate chain, and 12 times the bytes of its public key, to the `budget` of the configuration. A P-256 key with a chain of 2 KiB costs about 4 KiB | `ServerConfig::for_name` and `insert_name`, until you replace or remove the name |
| TLS session store | One place for each session of `Resumption::Process(n)`, charged to the `budget` of the configuration | `ClientConfig::new` and `ServerConfig::new` |
| Stored TLS session | Its bytes, with the chain of the peer, to the `budget` of the configuration | When the store keeps it, until a handshake takes it or the store evicts it |
| TLS session that a handshake takes | The session and its copies in the handshake, to the budget of the connection | When the handshake takes it, until the handshake completes |

A join or a call of rustls that the budget cannot pay for now does not fail the connection: see
[wait for capacity](#wait-for-capacity).

The received regions and the head regions that you give are yours, so you charge them, for example
with a pool of `rsnetwork::buffer` on the same budget. A region from a pool needs nothing more.
Another region costs one more allocation when the engine freezes it into a lease:
`Backing::lease_layout()` gives its size before you give the region. Charge it with the region, and
keep that charge in the release hook of the backing, which drops after the last view of the lease.

## Wait for capacity

When the budget cannot pay now for a join or a call of rustls, the turn is
`Progress::Blocked(Blocked::Capacity(n))`, and the connection waits for the `n` units:

- The connections that wait for one budget go on in the order in which their waits started. A small
  need does not pass a large one.
- A release gives its units to the first connection, and then to the next one while they are
  enough. It wakes only these connections, also on another thread. The units then belong to them.
- A charge that the budget can pay at once does not wait, also while connections wait. So keep room
  in the budget for the largest need: many small charges can delay it.
- A connection has a place only while a call waits for it. The end or the drop of the last call
  gives the place up, also when the application keeps the connection.
- A need that is larger than the whole budget ends the connection with `Kind::Overload`, because no
  release can pay for it.

TLS output waits in the same order when no slot of the pool is free and the budget cannot pay for
the region of one record. No turn names this wait, because the connection seals when you take its
output. A slot that returns to the pool also ends it.

Each call of the Tokio and rsasync bindings waits so, also when the connection has no deadline. A
binding of your own polls the wait that `Io::capacity_wait()` lends: see
[the binding loop](adapters.md#the-binding-loop). For QUIC, `quic::Connection::capacity_wait()`
lends it: drive the connection when its poll is ready.

Do not hold the units that a connection waits for while your task awaits that connection. For
example, drop the parts of a body first. Else only a deadline of the connection ends the wait.

A QUIC connection waits so only for a call of rustls. Its packets do not wait in this order: see
[QUIC on a full budget](#quic-on-a-full-budget).

## TLS handshakes

rustls allocates its own memory, and it takes no budget. So a TLS connection charges a bound of
that memory before rustls can allocate it. The bounds come from the decoders of the rustls
release that rsnetwork pins, and a test checks them at each allocation:

| Charge | Bound |
| --- | --- |
| State of a handshake | About 20 KiB for a client, with more for each ALPN name, and 4 KiB for a server. A server that asks for a client certificate adds 8 KiB and twice the bytes of its roots |
| Working memory of one call | 16 KiB, a part for the own chain, and a factor times the bytes that rustls can read in the call: 56 for a client and 24 for a server. A server with an RSA or ML-DSA key for a server name adds 96 KiB for its signature |
| Messages of the peer that rustls keeps between calls | 17 times the most bytes that one call read, on a client and on a server that asks for a client certificate |
| Transcript for client authentication | Twice the bytes that this end sends, on a client with an identity and on a server that asks for one |

Only a connection in a call holds the working memory of the call, so it counts once for each
thread that runs a call, not once for each connection. rustls can read a whole handshake message in
one call, up to `input_bytes`. Thus one call of a client can charge 56 times `input_bytes` while it
runs, about 1.8 MiB for 32 KiB. Give the budget room for it, or a handshake waits for capacity.

No budget pays for the default identity of a server. An RSA key there also keeps a working memory for
each signature that runs at the same time: about 49 KB for RSA-2048, at most one for each CPU and 64
in total.

A client factor of 56 comes from a list that rustls decodes in EncryptedExtensions also when the
client did not ask for it. The other lists of a client have a factor of 24 or less.

## Turn limits

One drive call is one turn. `TurnLimits` bounds the work of each turn:

| Limit | Counts |
| --- | --- |
| `bytes` | The received bytes that the turn reads: framing, body bytes, and bytes that a drain discards |
| `frames` | The frames that the turn decodes, for example the chunks of an HTTP/1.1 body or the frames of an HTTP/2 connection |
| `visits` | The entries of its state that the turn visits: on a QUIC connection, the sent packets that an ACK walks or a loss scan checks, the side flows of a loss timer, and the streams whose notices it clears. HTTP/1.1, HTTP/2, and TLS engines count none |

The engine counts its work in each turn. At a limit, it stops between two steps, and the turn gives
`Progress::Pending`: work remains, so drive the engine again with no wait for input. Between the
two drives, your host can serve other connections. An event ends a turn at once. A head or a
trailer section that the engine starts to read in a turn ends in that turn, because its own limit
bounds it. Each turn makes at least one step, so a small limit slows an engine but cannot stop it.
An ACK or a scan that a QUIC connection stops at `visits` goes on in the next turn: give the same
received region again, as for each turn that gives `Progress::Pending`.

## Slow peers

| Peer | What the engine keeps | Bound |
| --- | --- | --- |
| A head that arrives slowly or never completes | At most one join, charged to the budget, and the queued regions | `head_bytes`: at the limit, the head refuses with 431, and the connection ends |
| A slow request or response body | No state of its own: the body bytes are views of the received regions, and a consumer holds one waiting part | The `Inbound` limit: when the queue is full, `push` gives the region back, so stop receiving |
| A client that takes no byte of its response | The regions of the response that wait, and the state of its stream | The [output timeout](server.md#output-timeout) of the server, 60 seconds: then the stream or the connection ends |
| An unread body after a response | The drain of the rest | `drain_bytes`: above it, the connection closes |
| A slow consumer of an HTTP/2 stream | No state of its own: the data bytes are views of the received regions | The receive window of the stream and of the connection: the peer gets more credit only for bytes that the consumer releases. The other streams go on when `connection_window` follows the rule of [isolate a slow consumer](multiplexing.md#isolate-a-slow-consumer) |
| An HTTP/2 peer whose consumer of a stream is slow | The chunk of that stream, a view of your region, in its send slot | The send window of the stream: the stream waits, and the other streams go on. See [multiplexing](multiplexing.md) |
| An HTTP/2 peer that floods resets, CONTINUATION, SETTINGS, PING, WINDOW_UPDATE, or empty frames | No state of its own, and at most one answer that waits | Handlers in flight, header blocks, and answers: see [HTTP/2 floods](http2.md#floods) |
| A QPACK encoder whose field sections arrive before their insertions | One charged entry for each blocked stream. You keep the bytes of each section that waits | `blocked_streams`: one stream more ends the connection. See [QPACK](qpack.md#decode-field-sections) |
| A QPACK encoder that floods the encoder stream | Its dynamic table, which `table_bytes` bounds | `work` bounds each read of the encoder stream: see [QPACK](qpack.md#limits) |

The head timeout of the server bounds the time of a slow head: see
[HTTP/1.1](http1.md#framing-and-connection-rules). On HTTP/2, it bounds the time with no stream.
In `server::Http` over TLS, it also bounds the TLS handshake. After the last output, the
[linger](server.md#linger) of `server::Http` discards the
bytes of a peer that goes on sending, up to `linger.bytes` and `linger.time`. Bound the time of a slow body with your own
deadline for it, and end the connection when it passes.

## QUIC

A QUIC connection charges its engine state to its own budget: on a server, the budget that the
listener makes for each connection, `EndpointLimits::connection_bytes_max`. A server endpoint
refuses a value with which no handshake completes, with `Kind::Misuse`. With the default limits and
one P-256 certificate, the smallest value is about 135 KiB for QUIC, and 400 KiB for HTTP/3. A
client certificate or an ML-DSA-65 chain adds about 60 KiB, and the data of the streams needs more.

The endpoint of a binding adds these charges:

| Part | Charge | When |
| --- | --- | --- |
| Slots and routes of a listener | About 280 bytes for each of `EndpointLimits::connections_max` with the default limits, to its budget | `quic::Endpoint::new` |
| Slots of a server endpoint | 96 bytes for each of `EndpointLimits::connections_max`, to the budget of the listener | `Endpoint::server` |
| Server connection | Its value, about 10 KB, to the budget of the listener. When it is idle, its engine state is about 18 KB more, in its own budget | When the listener takes the connection, until its end |
| Output region of the driver | 64 KiB, to the budget of the `Pools` of the endpoint | `Endpoint::server` and `Endpoint::client` |
| Receive queue with [AF_XDP](xdp.md) | With the default options, 8 MiB of frames, or 16 MiB with an MTU above 1,778, and 0.2 MiB for the ways to the peers, to the budget of the `bind` | `Interface::bind`, until the drop of the `Xdp` |
| Client connection | Its engine, its slot, and the index of its connection IDs, to its budget | `Endpoint::connect` |
| State of a connection on an endpoint | Its streams and the calls that wait, to the budget of the connection | When the endpoint takes the connection |
| Stream of an endpoint | Its state, to the budget of its connection | When either end opens it, until each half drops |
| Stream bytes that wait for a read | Up to 4 views of received regions for each stream. Later bytes are copied into one buffer of the stream, at most its receive window | When the bytes arrive, until the application reads them |
| Unreliable datagrams that wait for a read | At most 64, and at most `Limits::unreliable_bytes_max` bytes. The first 4 are views, and the later ones are copied | When a datagram arrives, until a read |
| Write through a read or write trait | The copied bytes, at most 64 KiB | Each write, until the peer acknowledges its bytes |
| Connection IDs | `Limits::connection_ids_max` IDs in each direction, in the state of the connection | `quic::Connection::client`, and each connection of a listener |
| Receive regions of an endpoint | Nothing: you charge its `Pools` to the budget that you give `Pools::new` | The pool of the thread of the driver |

### QUIC on a full budget

A full budget makes a QUIC connection slower, and does not end it. A connection takes the room for
the records of four sent packets and for four lost ranges of each packet space at its start. So it
can always send, and repeat what was lost. While the budget has no room for more:

- The connection has only as many packets in flight as it has records. The next acknowledgement
  makes room for the next packet.
- It takes stream data in order. It does not take data out of order, a new stream, or handshake
  data. The peer sends them again, and `Connection::reassembly_refused()` counts their packets.
- After the handshake, it drops the session tickets of the server. The next connection to that
  server then makes a full handshake.

A connection whose budget stays full can still reach a deadline, for example
`Limits::handshake_timeout`.

### HTTP/3 on a full budget

A full budget can refuse one request, and it does not end an HTTP/3 connection. At its start, the
connection takes the room for its control stream and its two QPACK streams. It also takes one
reserve of `h3::Limits::control_bytes`, 4 KiB by default. While the budget has no room:

- A response head, a trailer section, or a `100` that fits in the reserve goes out. The next one
  goes after the client acknowledged it. Until then, `respond` gives `false`, and the same call of
  a binding waits. A larger head refuses with `Kind::Overload`.
- A body goes out, because its bytes are your regions.
- A server rejects each new request with `H3_REQUEST_REJECTED`. The client gets
  `client::UNPROCESSED`, and it can [send the request again](redirects.md#send-a-request-again).
- A client refuses a new request, or the response head of one, with `Kind::Overload`. Its other
  requests go on.

## Default limits

Each connection type has a default, so a client or a server needs no limit of its own. Each
value comes from the source in the table, and stays provisional until a measurement qualifies it. To change
one limit, write it and take the rest of the default: `client::Limits { queue, ..client::Limits::DEFAULT }`.

| Default | Values | Source |
| --- | --- | --- |
| `client::Limits::DEFAULT` | A head of 64 KiB and 100 fields. HTTP/2: 100 streams, a window of 2 MiB for each stream and 5 MiB for the connection, 16 KiB frames, and an HPACK table of 4,096 bytes | The client of hyper 1.13, with one head limit in each version |
| `server::Limits::DEFAULT` | A head of 16 KiB and 100 fields. HTTP/2: 200 streams, and a window of 1 MiB for each stream and for the connection. A head timeout of 30 seconds, a linger of 30 seconds and 256 KiB, and HTTP/1.1 over TCP | The server of hyper 1.13, and the `lingering_time` of nginx |
| `server::OUTPUT_TIMEOUT` | 60 seconds | The `send_timeout` of nginx |
| `quic::Settings::CLIENT`, `quic::Settings::SERVER` of a binding | `h3::Limits::DEFAULT` with the head of the client (64 KiB), or with 200 requests and the head of the server (16 KiB), and no body limit | The same head limit as HTTP/1.1 and HTTP/2 |
| `h1::BodyLimits::DEFAULT` | No body limit, a drain of 256 KiB, chunk extensions and trailers of 16 KiB, and 100 trailer fields | Go `net/http` reads 256 KiB of an unread body. hyper 1.13 bounds extensions and trailers to 16 KiB |
| `tls::Limits::DEFAULT` | Input regions of 5 records (83,225 bytes), and the key limit of the suite | The largest handshake message that rustls joins: 4 + 0xffff bytes |
| `drive::TurnLimits::DEFAULT` | 256 KiB, 1,024 frames, and 4,096 visits | The examples of this repository |
| `bind::auto::Config::new(tls, budget)` | Each default above, `quic::Limits::DEFAULT`, and the defaults of the pool, the selector, and the dial | |

A body has no size limit by default, because it streams and its consumer bounds the bytes that
wait. Give `body_bytes` when your application needs a limit, for example for a request body that
the server collects.

One head limit holds in each version, so the version of a connection does not change the outcome
of a message. Over HTTP/3, a server does not send a field section over the limit of the client
(RFC 9114, section 4.2.2). It resets the stream, and the client gets `Kind::Uncertain`.

## Each limit

| Limits | Bounds | Reference |
| --- | --- | --- |
| `h1::Limits` | The bytes, field lines, names, and values of a head | [HTTP/1.1](http1.md#limits) |
| `h1::BodyLimits` | The body, the drain, the chunk extensions, and the trailers | [HTTP/1.1](http1.md#limits) |
| `hpack::Limits` | The dynamic table, the decoded lines, and the work of one HTTP/2 header block | [HPACK](hpack.md#limits) |
| `qpack::Limits`, `qpack::EncoderLimits` | The dynamic tables, the blocked streams, the decoded lines of one HTTP/3 field section, the sections that wait for an acknowledgement, and the work of one read of the encoder stream | [QPACK](qpack.md#limits) |
| `h3::Limits` | Concurrent requests, encoded field sections, bytes retained on blocked streams, critical-stream storage, and QPACK state | [HTTP/3](http3.md#limits-and-shutdown) |
| `quic::Settings` of a binding, and the `body_bytes` of `server::Http3::new` and `client::Http3::new` | The `h3::Limits` of each HTTP/3 connection of an endpoint, and the most bytes of one received body | [HTTP/3](http3.md#prerequisites) |
| `hpack::REST_DELAY` | The time with no open exchange after which a server connection, or a client connection of HTTP/2 or HTTP/3, frees its tables and output regions, and the HTTP/2 and HTTP/3 engines free what their encoder does not need. Also the time with nothing in flight after which a QUIC connection frees its tables: 1 second | [Admission](#admission), [HPACK](hpack.md#limits), [QPACK](qpack.md#limits) |
| `h2::Limits` | The settings that an HTTP/2 endpoint sends, the largest header block, the encoder table, and the connection receive window | [HTTP/2](http2.md#limits) |
| `server::Limits`, `server::Linger` | The limits of an HTTP/1.1 server connection, its head timeout, and its linger after the last output | [Serve requests](server.md) |
| `server::Http::output_timeout`, `server::Http3::output_timeout` | The time in which a client takes no byte of an output that waits for it | [Output timeout](server.md#output-timeout) |
| `tls::Limits` | The capacity of each TLS input region, which also bounds the largest handshake message, the records under one key, and the work of one drive | [TLS](tls.md#limits) |
| `quic::Limits` | The timeouts, the datagram size, the connection IDs, the receive windows, the streams of the peer, the data out of order, the send bytes, the unreliable datagrams, and the work of one call of a QUIC connection | [QUIC](quic.md), and the rustdoc of each field |
| `coding::Limits` | The decoded bytes of one coded body, its ratio to the coded bytes, and the gzip members | [Content coding](content-coding.md#limits) |
| `quic::EndpointLimits` | The connections of a listener, its concurrent handshakes, the handshakes before it asks for an address proof, and the budget and the early data of each connection | [QUIC](quic.md#accept-connections), and the rustdoc of each field |
| `drive::TurnLimits` | The work of one drive | This page |
| `Inbound::new`, `Outbound::new` | The regions that each queue holds | [Drive a protocol engine](drive.md) |
