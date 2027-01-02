# Run a protocol over QUIC

The raw QUIC API carries a protocol other than HTTP over one QUIC connection: streams in each
direction, unreliable datagrams, a close with a code of your protocol, and the evidence of the
handshake. For HTTP, see [HTTP/3](http3.md). On Tokio and on rsasync, an `Endpoint` owns its UDP
sockets and one task that drives each of its connections. Each other type is a handle that your
tasks share.

[A request protocol over raw QUIC](quic-protocol-example.md) is a complete program with streams and
datagrams, on Tokio and on rsasync.

See the [supported platforms](platforms.md).

## Prerequisites

- `rsnetwork-tokio`, and a Tokio runtime with I/O and time on, for example a runtime that
  `Builder::enable_all` made. Call each constructor in a task of that runtime. For rsasync, see
  [run QUIC on rsasync](#run-quic-on-rsasync).
- A `tls::ServerConfig` and a `tls::ClientConfig`, as on the [TLS page](tls.md#configure-each-end).
  Put the ALPN name of your protocol in their `protocols`: QUIC needs one (RFC 9001, section 8.1).
- For a server: `quic::EndpointKeys`, which the workers of one service share, and a listener,
  `quic::Endpoint`, with its `EndpointLimits` and the `quic::Limits` of each connection. To serve
  one address from several threads, see
  [serve one address on several workers](#serve-one-address-on-several-workers).
- `Pools` for the receive regions. Give slots of 64 KiB: on Linux and Windows, one coalesced receive
  fills up to 64 KiB, and the endpoint drops a receive that its slot truncates.
- A budget for each connection: see [limits](limits.md#quic).

0-RTT is off until both ends select it: see [send early data](#send-early-data).

## Accept connections

`Endpoint::server` takes a bound socket, the listener, and the pools, and starts the driver task.
`accept` gives each connection after its handshake, and `accept_bi` gives each stream that the
client opens. This server answers each request with the same bytes:

```rust
use std::net::UdpSocket;
use std::sync::Arc;

use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::tls::ServerConfig;
use rsnetwork_tokio::Pools;
use rsnetwork_tokio::quic::Endpoint;

/// Serves each connection of `socket` in a task of its own.
async fn serve(socket: UdpSocket, config: &ServerConfig, pools: Pools, budget: &Budget) -> Result<(), Error> {
    let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT)?);
    let listener = quic::Endpoint::new(config, keys, 0, EndpointLimits::default(), Limits::DEFAULT, budget)?;
    let endpoint = Endpoint::server(socket, listener, pools)?;
    loop {
        let connection = endpoint.accept().await?;
        tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let mut request = WriteLoan::new(Vec::with_capacity(4096));
                if let Ok(Collect::Complete(_)) = recv.collect(&mut request).await {
                    let reply = Lease::from(request.into_inner());
                    let _ = send.write(&reply).await;
                    let _ = send.finish().await;
                }
            }
        });
    }
}
```

`accept` refuses with `Kind::Cancelled` after the close of the endpoint, so the loop ends then.
A server endpoint on a wildcard address, for example `0.0.0.0:4433`, replies from the address at
which each datagram arrived. On Linux, a server of small answers uses less CPU
[with AF_XDP](xdp.md).

### Serve on more sockets

`endpoint.add_socket(socket)` gives a server endpoint one more bound socket, up to 8 in total. The
driver task receives on each socket. Each connection sends from the socket of the local address of
its path. `local_addr()` gives the address of the first socket. Use more sockets for two cases:

- **IPv4 and IPv6.** Give one endpoint a socket of each family, for example `127.0.0.1:4433` and
  `[::1]:4433`. A client of each family connects to the address of its family.
- **A preferred address on another port.** Call `listener.prefer(Some(address), None)` before
  `Endpoint::server`, and add a socket bound to `address`. A client validates the preferred
  address and moves there (RFC 9000, section 9.6). The server sends from that socket after it
  validates the path from it and the client moves there.

Each socket has an output region of 64 KiB, which the budget of the `Pools` pays for. So a socket
that waits to send stops no other socket. `add_socket` refuses with `Kind::Misuse` on a client
endpoint, at 8 sockets, and for the address of a socket of the endpoint. It refuses with
`Kind::Overload` when the budget has no room for the output region, and with `Kind::Cancelled`
after the close of the endpoint.

## Connect a client

`Endpoint::client` takes a bound socket. `path` gives the path to a server: on a socket of a
wildcard address, its local address is the one that the host selects for that server. Make the
client connection of the core on that path, with the clock of the binding, and give it to
`connect`, which waits until the handshake completes:

```rust
use core::net::SocketAddr;

use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::quic::{self, Limits};
use rsnetwork::tls::ClientConfig;
use rsnetwork_tokio::Clock;
use rsnetwork_tokio::quic::Endpoint;

/// Sends `request` to the server `name` at `server`, and gives its complete reply.
async fn ask(
    endpoint: &Endpoint,
    config: &ClientConfig,
    (name, server): (&str, SocketAddr),
    request: Lease,
    budget: &Budget,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let path = endpoint.path(server)?;
    let core = quic::Connection::client(config, name, path, Limits::DEFAULT, budget, Clock.now())?;
    let connection = endpoint.connect(core).await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write(&request).await?;
    send.finish().await?;
    let mut reply = WriteLoan::new(Vec::with_capacity(4096));
    match recv.collect(&mut reply).await? {
        Collect::Complete(_) => Ok(reply.into_inner()),
        other => Err(format!("the reply did not complete: {other:?}").into()),
    }
}
```

One client endpoint can hold many connections. Each of them has connection IDs of one length,
`Limits::cid_bytes`, because a short header does not carry the length. `connect` refuses with
`Kind::Misuse` for a path whose local address is not of the socket, and for another length. With a
length of 0, only the address of the server tells the connections apart. `connect` then also refuses
a second connection to one address.

## Connect again to a server

A server has no proof of the address of a new client. Until it has one, it sends at most three
times the bytes that it received (RFC 9000, section 8). The ClientHello with its X25519MLKEM768
key share fills two datagrams of 1,200 bytes, so the first flight of the server has at most 7,200
bytes. A classical chain fits. A post-quantum chain does not, and the server then waits for the
first Handshake packet of the client: one round trip more.

After each handshake, the server sends an address token in a NEW_TOKEN frame. A client endpoint
keeps the latest token of each server name. `connect` gives that token to the next connection to
the same name, before its first Initial packet. The server then has the proof of the address at
once. Your code does nothing for this.

- Each token goes to one connection only. A connection that starts while the token is in use
  gets the usual validation.
- One token proves the address for one handshake, from the IP address that the server saw. A
  token that the server does not accept causes no failure: the server asks for its usual proof.
- A connection that already has a token from `quic::Connection::use_address_token` keeps it.

`Endpoint::keep_tokens(names_max)` sets the number of server names that a client endpoint keeps:
256 at the start. When a new name passes this limit, the oldest name leaves. Each token has at
most 1,024 bytes, and the budget of the `Pools` of the endpoint pays for it. When that budget has
no room, the endpoint keeps no token, and no connection fails. `keep_tokens` refuses with
`Kind::Misuse` on a server endpoint.

A token lets the server link the new connection to the connection that got the token (RFC 9000,
section 8.1.3). For connections that a server must not link, call `keep_tokens(0)`. Also set
`Resumption::Off`, because a session ticket links connections too.

A host that drives `quic::Connection` itself, as in
[move QUIC datagrams through a UDP socket](quic-datagrams.md), keeps each token itself:

1. Call `take_address_token()` on a connection after the first reply. It gives `None` until the
   NEW_TOKEN frame arrives.
2. Call `use_address_token(token)` on the next connection to the same server name, before it
   sends its first Initial. It refuses with `Kind::Misuse` for another name, and after the first
   Initial left.

A token removes only the wait for the proof of the address. The first flight of a server is also
not larger than its initial congestion window of ten datagrams, 12,000 bytes (RFC 9002, section
7.2). An ML-DSA-65 leaf with one intermediate makes a flight of about 16,500 bytes, so the rest
waits for the first acknowledgement also with a token:

| Chain of the server | First connection | With the token |
| --- | --- | --- |
| ECDSA P-256 leaf | 1 round trip | 1 round trip |
| ML-DSA-65 leaf, with no intermediate | 2 round trips | 1 round trip |
| ML-DSA-65 leaf and one ML-DSA-65 intermediate | 2 round trips | 2 round trips |

The round trips are those of the client before its handshake is complete. The server reports its
waits under the address limit in `recovery().amplification_blocked_round_trips`: 1 for each first
connection with an ML-DSA-65 chain, and 0 with a token.

A resumed handshake sends no certificate (RFC 8446, section 2.2). So with a token and a resumed
session, a repeat connection takes one round trip with each chain of the table. Set
`Resumption::Process(n)` in the client and the server configuration, as
[Resumption](tls.md#resumption) says.

On a real path, each added round trip costs one round-trip time of that path. The processing cost
of the larger chain is small against it. The next table gives the handshake time of a client on
loopback, on one core of an Intel Xeon 6975P-C (Linux 7.0, x86_64). Each cell is the median of 400
handshakes with its 95% interval:

| Chain of the server | First connection | Added to ECDSA P-256 | With the token | Added to ECDSA P-256 |
| --- | ---: | ---: | ---: | ---: |
| ECDSA P-256 leaf | 546 µs [544, 548] | | 489 µs [488, 491] | |
| ML-DSA-65 leaf | 754 µs [745, 764] | 211 µs [203, 220] | 680 µs [672, 688] | 195 µs [183, 201] |
| ML-DSA-65 leaf and intermediate | 890 µs [882, 902] | 342 µs [335, 354] | 892 µs [884, 904] | 406 µs [394, 414] |

Both ends ran in one thread, so each time is the work of both ends. A second run on the same host
gave each median within 5 µs. The measurement is the ignored test `handshake_times_on_loopback`
of `rsnetwork-tokio/tests/quic.rs`. Other processors, and aarch64, have no measurement yet.

## Send early data

A client that resumes a session can send a request with its ClientHello (0-RTT), one round trip
before the handshake completes. **An attacker can replay that request**, so the server can get it
two times (RFC 9001, section 9.2). Send as early data only what the server can run two times with
no harm.

Set `Resumption::Process(n)` in both configurations, and give the client one ALPN name. Then:

1. On the server, set `EndpointLimits::early_bytes_max`: the bytes of 0-RTT packets that each
   connection takes. With 0, the default, the server refuses early data.
2. On the client, call `connect_early` and `open_early_bi`, or `open_early_uni`, in place of
   `connect` and `open_bi`:

```rust
let connection = endpoint.connect_early(core)?;
let (mut send, mut recv) = connection.open_early_bi().await?;
```

With no session, `open_early_bi` waits for the handshake, as `open_bi` always does. When the
server refuses the early data, the connection sends the same bytes again after the handshake. Your
code is the same for each case.

The server gets the connection from `accept` when it takes the early data, before the handshake
completes. Before an action that must not run two times, ask `is_early` and wait for `established`.
After that, no byte of the connection is a replay:

```rust
if recv.is_early() && !can_run_twice(&request) {
    connection.established().await?;
}
```

A server takes the early data of a session one time. It refuses early data when its `quic::Limits`
are below the ones of the session, and the handshake is then full. Unreliable datagrams are never
early data. HTTP/3 has [its own calls](http3.md#send-a-request-as-early-data).

## Send and receive on streams

| Call | What it does |
| --- | --- |
| `Connection::open_bi`, `open_uni` | Opens a stream. Waits while the stream limit of the peer allows no new one |
| `Connection::open_early_bi`, `open_early_uni` | Opens a stream that can carry [early data](#send-early-data) |
| `Connection::accept_bi`, `accept_uni` | Waits for the next stream that the peer opened, in the order of their IDs |
| `SendStream::write(&lease)` | Sends a region with no copy. The connection keeps a view of it until the peer acknowledges it |
| `SendStream::finish` | Ends the stream after its bytes. A second finish changes nothing |
| `SendStream::reset(code)` | Ends the stream early with a code of your protocol |
| `SendStream::set_priority` | Gives the stream its send priority (RFC 9218 urgency and incremental) |
| `SendStream::stopped` | The code of a STOP_SENDING of the peer, or `None` |
| `RecvStream::next` | Gives the next bytes as a view of their received region, or the end. The bytes of packets in a row in one receive are one view |
| `RecvStream::read_into`, `collect` | Copy the bytes into your region, as the [body calls](body.md) do |
| `RecvStream::is_early` | Whether [early data](#send-early-data) can be in the bytes that arrived |
| `RecvStream::stop(code)` | Ends the receive direction early, with a code of your protocol |

A write waits while 4 regions of its stream did not go out, and while the bytes that the
connection keeps for a resend fill `Limits::send_bytes_max`. A region larger than that limit
refuses with `Kind::Misuse`.

The flow control of QUIC is the only credit layer. The peer gets credit back only for the bytes
that your code reads, so a slow reader holds back its own stream, and at most the window of its
connection. A stream keeps at most 4 received regions as views for a reader that waits. Later
bytes are copied into one buffer of the stream, charged to the budget of the connection. So
give the pools more slots than 4 for each stream that can wait for a reader at one time.

A read gives the end of a stream with its outcome. Only a complete stream is a complete value:

| Outcome | Cause |
| --- | --- |
| `Outcome::Complete(None)` | The peer finished the stream |
| `Outcome::Reset(Some(code))` | The peer reset the stream with `code` |
| `Outcome::Reset(None)` | The connection ended before the end of the stream |
| `Outcome::Cancelled` | This end stopped the stream, or its budget refused a copy |

After a STOP_SENDING of the peer, each write refuses with `Kind::Cancelled`, and `stopped` gives
the code.

A handle that drops ends its part with the code 0. A send half that drops before `finish` or
`reset` resets its stream, so the peer reads a cut as a reset, never as an end. A receive half
that drops before the end stops its stream. When the last handle of a connection drops, also each
half of its streams, the connection closes with the code 0.

## Use the read and write traits

`SendStream` implements `tokio::io::AsyncWrite`, and `RecvStream` implements
`tokio::io::AsyncRead`. With the `futures-io` feature of `rsnetwork-tokio`, they also implement
the `AsyncWrite` and `AsyncRead` of `futures-io`, for async code that does not use Tokio.

The traits lend the bytes only for the call, so each one costs a copy:

| Trait call | Cost and rule |
| --- | --- |
| `poll_write` | Copies at most 64 KiB of the bytes into a region charged to the budget of the connection. Refuses with `OutOfMemory` when the budget cannot pay |
| `poll_read` | Copies the received bytes into your buffer |
| `poll_flush` | Gives `Ok` at once: the connection keeps each written byte until the peer acknowledges it |
| `poll_shutdown`, `poll_close` | Finishes the stream |

A read gives 0 bytes only after a complete stream. After a reset of the peer, or the end of the
connection, it refuses with `io::ErrorKind::ConnectionReset`. After this end stopped the stream,
it refuses with `ConnectionAborted`.

## Send unreliable datagrams

Unreliable datagrams (RFC 9221) go when both ends take them: set `Limits::unreliable_bytes_max`
at each end. `Connection::send_datagram(&lease)` sends one datagram, with no copy, and no loss
sends it again. It refuses with `Kind::Unsupported` when the peer takes none, and with
`Kind::Overload` when the datagram is larger than `datagram_room()` or the send queue is full.

`Connection::read_datagram` waits for the next datagram of the peer. The connection keeps at most
64 datagrams and `unreliable_bytes_max` bytes for your reads, and the oldest one drops first. At
most 4 of them are views of their received regions at one time, and the others are copies.

## Send sealed bytes on an attached channel

A connection can be the parent of attached channels: byte streams on TCP for payloads that your
application sealed before. rsnetwork does not encrypt their bytes a second time, so they have no
transport confidentiality and no transport integrity. Both ends set `Limits::attached_channels_max`.
See [send sealed bytes on an attached channel](attached-channels.md).

## Close a connection

`Connection::close(code)` ends the connection with a code of your protocol. Each stream ends, and
the close frame goes out. After the end of a connection, you can still read each stream and datagram
that arrived before it, and the other calls refuse. `Connection::closed` waits for the end, and gives
its outcome. `peer_close` tells how the peer closed it:

| End | `closed()` | `peer_close()` |
| --- | --- | --- |
| This end called `close` | `Ok(())` | `None` |
| The peer closed with a code of the application | `Ok(())` | `Some(PeerClose::Application(code))` |
| The peer closed with a transport error | `Err`, or `Ok(())` for the code `NO_ERROR` | `Some(PeerClose::Transport { code, frame_type })` |
| The idle timeout came | `Err` of kind `Deadline` | `None` |
| A stateless reset of the peer | `Err` of kind `Uncertain` | `Some(PeerClose::StatelessReset)` |

After a close, the end that closed sends copies of its close frame for three probe timeouts. Each
copy is the same datagram. A stateless reset of the peer ends the copies. The last packet that a
1-RTT key seals is kept for the close, so `Limits::key_packets_max` seals one packet less of data.

## Read the negotiated security evidence

`Connection::negotiated(|negotiated| ...)` gives the closure the [negotiated TLS facts](tls.md#negotiated-facts).
The binding keeps exclusive access to the endpoint state during the call. Do not call the endpoint or its connections from the closure.

Read `cipher_suite` for the [TLS 1.3 suite](tls.md#choose-cipher-suites) that protects application data.
Read the [key-exchange group](pq-profiles.md#read-the-result) separately from the certificate algorithm.
For example, a server with an ECDSA P-256 certificate can negotiate `Group::X25519_MLKEM768`.
A server reads `peer: None` when the client sends no certificate.

`Handshake::Retried` and `Handshake::ResumedWithRetry` indicate a TLS HelloRetryRequest.
QUIC uses a separate Retry packet to request proof of the client address.

`Connection::export` derives keying material from the exporter of the connection: see
[bind a proof to a TLS or QUIC connection](exporter.md).

Each cryptographic operation of the connection comes from rscrypto through `rscrypto-rustls`:
packet and header protection through the QUIC interface of rustls, the Retry integrity tag,
stateless reset tokens, address tokens, and the protection of connection IDs. The transport adds
no cryptography of its own, and installs no provider for the process.

## Read the statistics

| Call | Counts |
| --- | --- |
| `Connection::traffic()` | The datagrams and bytes that the connection sent and received since its start, on each path. The bytes are UDP payloads |
| `Connection::recovery()` | The delivery state of the current path: the round-trip time, the congestion window, the bytes in flight, the packets lost, the probes, whether [segmented sends](quic-datagrams.md#faulty-network-drivers) arrive, and the ECN state and the counts that the peer reported |

The counters of `recovery()` start again on each new path. After the end of a connection, both
calls give the values at its end, until the close of the endpoint.

For each packet and its frames, record a qlog and a capture of the connection: see [record the key
log, a capture, and a qlog](diagnostics.md).

## Keep an idle connection open

`Connection::keep_alive(Some(interval))` sends a PING each time the connection had no activity
for `interval`, so the idle timeout does not end a connection that waits. Give an interval below
the idle timeout of each end, with room for a round trip: the timer of the peer restarts only
when the PING arrives. `keep_alive(None)` stops the PINGs. An interval of zero refuses with
`Kind::Misuse`.

## Move to a new socket or address

`Endpoint::rebind(socket)` moves a client endpoint to a new socket, for example after a change of
network. Each connection moves to the local address of the socket, and validates the new path
before it sends more than three times the bytes that it received there. The old socket closes.

A connection moves only with a spare connection ID of its server, because one ID goes out from
one local address only (RFC 9000, section 9.5). When a connection has no spare ID, `rebind`
refuses with `Kind::Overload` and changes nothing. `Connection::spare_id().await` waits until the
connection has a spare ID again. A connection whose handshake is not confirmed cannot move yet:
then `rebind` refuses with `Kind::Misuse`, and changes nothing. Each end keeps
`Limits::connection_ids_max` IDs of the other, 4 by default and 2 to 8, so a client can move again
before the server replaces the IDs that it retired.

`Connection::migrate(local)` moves one connection to another local address of the socket of its
endpoint: on a socket of a wildcard address, another address of the host. It gives `false` when
the server gave no spare ID.

A validation lasts at least 3,072 ms with the default acknowledgement delay of the peer. A
connection whose new path gives no answer in that time returns to its last validated path, and a
connection that cannot return ends with `Kind::Deadline`. Above 1,200 bytes,
`Limits::datagram_bytes_max` starts a search for the datagram size of each path. Each step doubles
the size, so a large limit takes more probes.

## Close the endpoint

`Endpoint::close(code).await` closes each connection with `code`, stops the accepts and the
connects, waits for the closing period of each connection, and joins the driver task. It gives
the outcome of the driver: `Ok`, or the error of the socket. Clones of an endpoint share it. When
the last clone drops before `close`, the driver task stops at once, and each peer finds out at its
idle timeout.

## Run QUIC on rsasync

`rsnetwork-rsasync` gives the same endpoint on the UDP sockets of rsasync. The socket type selects
the mode, as the stream type does for TCP:

- **Local workers:** `rsasync::local::UdpSocket`. The endpoint and its driver task stay on the
  worker that made them, and its handles are not `Send`.
- **Movable pool:** `rsasync::movable::UdpSocket`. The handles are `Send`, and the driver task can
  move to each movable worker. Each operation of the socket ends at the worker that started it.

`quic::Socket::<S>::bind(address, options).await` binds the socket. It adds the options that QUIC
needs to your `UdpOptions`: the packet metadata, don't-fragment, and on Linux and Windows the
coalesced receive. Call it, and the endpoint constructors, in a task of a worker or in the root of
`Runtime::block_on`. This server answers each request with the same bytes:

```rust
use core::net::SocketAddr;
use std::sync::Arc;

use rsasync::driver::UdpOptions;
use rsasync::local::UdpSocket;
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::tls::ServerConfig;
use rsnetwork_rsasync::quic::{Connection, Endpoint, Socket};

/// Serves each connection on `address`, each in a task of the local worker of the caller.
async fn serve(address: SocketAddr, config: &ServerConfig, pools: Pools, budget: &Budget) -> Result<(), Error> {
    let keys = Arc::new(EndpointKeys::generate(config, 1, REDEEMED_BYTES_DEFAULT)?);
    let listener = quic::Endpoint::new(config, keys, 0, EndpointLimits::default(), Limits::DEFAULT, budget)?;
    let socket = Socket::<UdpSocket>::bind(address, UdpOptions::default()).await?;
    let endpoint = Endpoint::server(socket, listener, pools)?;
    loop {
        let connection = endpoint.accept().await?;
        // A spawn that the worker refuses drops the connection, which closes it.
        let _task = rsasync::task::spawn_local(echo(connection));
    }
}

/// Answers each request stream of `connection` with the same bytes.
async fn echo(connection: Connection<UdpSocket>) {
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let mut request = WriteLoan::new(Vec::with_capacity(4096));
        if let Ok(Collect::Complete(_)) = recv.collect(&mut request).await
            && send.write(&Lease::from(request.into_inner())).await.is_ok()
        {
            // A finish that fails says that the peer stopped the stream: nothing is left to do.
            let _finished = send.finish().await;
        }
    }
}
```

`Endpoint` derefs to `rsnetwork::bind::quic::Endpoint`, which has each other call of this page:
`connect`, `connect_early`, `accept`, `add_socket`, `rebind`, `keep_tokens`, `path`, and
`local_addr`. The Tokio endpoint derefs to it too. `Endpoint::client`, `Endpoint::server`, and `close` are the calls of the
binding: `close(code).await` joins the driver task, and a drop of the last clone cancels it.
`Connection<S>`, `SendStream<S>`, and `RecvStream<S>` are the handles of `bind::quic`, with no
read and write traits: send regions with `write`, and read views or copies with `next`,
`read_into`, or `collect`.

The socket receives into the regions of `pools`, which the transport opens in place, with no
copy. A receive that waits keeps its region, so give the pools one slot for each socket of the
endpoint, more than the views that your streams keep.

For [HTTP/3 on rsasync](http3.md#serve-http3-on-rsasync), use `Endpoint::http3_server` and `accept_http3`.
Use `Endpoint::client` and [`connect_http3`](http3.md#send-http3-requests-on-rsasync) for a client.
The endpoint owns its driver until `close(code).await` joins it. If you drop that wait, the driver stops.
Pending connection calls wake with an error.

## Serve one address on several workers

Each listener has a worker number, the third argument of `quic::Endpoint::new`. The connection
IDs that it issues carry that number, encrypted with its `EndpointKeys`, so two IDs of one
connection share no visible byte. Listeners of one set of keys, each with its own worker number,
can serve one address: for example one socket on each thread, in a reuse-port group. The kernel
gives each datagram to a socket by a hash of its addresses. When a client moves to a new address,
its datagrams can reach another worker. `rsnetwork::bind::quic::Workers` joins the endpoints of
these listeners. The listener checks for a stateless reset and routes the first datagram once.
If the route names another worker, the listener gives that worker the whole receive region without a copy.
The receiving worker still checks the connection ID and authenticates the packet.
Each connection stays on the worker that took its first datagram.

On rsasync, `quic::Server::serve` does all of this on the local workers of the runtime, on Linux.
It binds one socket on each worker in a reuse-port group, makes the listener of each worker with
your function, and runs your handler for each connection on its worker. This server uses the
`echo` function of [the example above](#run-quic-on-rsasync):

```rust
use core::net::SocketAddr;
use std::sync::Arc;

use rsasync::driver::UdpOptions;
use rsasync::runtime::Handle;
use rsnetwork::drive::Error;
use rsnetwork::host::Pools;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::tls::ServerConfig;
use rsnetwork_rsasync::quic::Server;

/// Serves `address` on each local worker of the runtime of `handle`.
async fn serve_on_each_worker(
    handle: &mut Handle,
    address: SocketAddr,
    config: ServerConfig,
    pools: Pools,
) -> Result<Server, Error> {
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT)?);
    let budget = pools.budget().clone();
    // Each worker makes its listener with its own worker number.
    let make = move |worker| {
        let limits = EndpointLimits::default();
        quic::Endpoint::new(&config, Arc::clone(&keys), worker, limits, Limits::DEFAULT, &budget)
    };
    Server::serve(handle, address, UdpOptions::default(), pools, make, echo).await
}
```

- The server serves only when each worker holds its listener and its endpoint, so no worker took a
  connection before. Else `serve` refuses with the error of the first worker that failed: of your
  function, of its endpoint, or of the bind.
- `server.forwards(worker)` gives the counts of one worker:
  - `forwarded`: the regions that it gave to another worker.
  - `dropped`: the regions that it dropped because the queue of their worker was full.
  - `misrouted`: the datagrams of another worker that it could not forward, for example a later
    datagram of a coalesced receive.

  The connection of a dropped datagram counts a loss and sends again. These counts show that the
  drop was local.
- The queue of each worker has 16 places. A queued region holds a slot of the pools of the worker
  that received it, until the other worker drops it.
- `server.close(code).await` closes each connection with `code`, and joins each task: the driver
  of each worker, and the task of each connection after its handler returns. A drop of the server
  cancels each task.

macOS gives each datagram of a reuse-port group to the socket that bound last, and Windows has no
such group, so the server is only on Linux. On another binding, or with your own threads, make the
group yourself: `Workers::new(workers, places, pools.budget())` with the number of workers, and for
each worker `Endpoint::server_in(socket, listener, &workers, pools)` with its listener.
`workers.report(worker)` gives its counts. `server_in` refuses with `Kind::Misuse` when the worker
number of the listener is not below the number of workers, or when another endpoint of the group has
other keys.

## Drive QUIC from your own loop

The endpoint of each binding is the driver of `rsnetwork::bind::quic` on the UDP socket of the
binding. A runtime binding implements `bind::quic::Socket` for its UDP socket, runs `Driver::run`
in one task, and gets each call of this page. `Socket::Tcp<C>` names the TCP stream of the binding,
a [`bind::Transport`](adapters.md), which carries the attached channels. The socket owns each region
for the time of its operation: a receive takes a region of the pools and gives it back with its
datagrams, and a send holds the output region, an `Outgoing`, until it ends. So a readiness socket,
which receives and sends in its call, and a completion socket, whose kernel works on the region
later, keep one contract with no copy. `receiving` tells the driver whether the socket holds a region.
The driver calls `flush` at the end of each poll, so a socket can keep the datagrams of several
connections and send them together.

Without a runtime, drive a `quic::Connection` from your own loop:
see [move QUIC datagrams through a UDP socket](quic-datagrams.md). A host that routes the datagrams
of one coalesced receive to several connections splits the walk with `Datagrams::split`. The walk then
stops before each datagram that can be of another connection: route that datagram, and give the
walk to its connection. `quic::Endpoint::route` gives `Route::Forward(worker)` for a
datagram of a connection of another worker of the same keys, and `worker_of(datagram)` tells it
before the route, with no change of the listener: give that datagram to the listener of that
worker.

## Version-specific packet protection

The raw packet API reads and writes v1 and v2 packets. `Connection` and `Endpoint` still use v1.
A v1 listener can answer a v2 Initial with Version Negotiation. It cannot establish a v2 connection.

In `rsnetwork::quic::packet`, select `ProtectionVersion::V1` or `ProtectionVersion::V2`.
Use the same version for each operation on a packet.

| Operation | Call |
| --- | --- |
| Read a header | `Header::parse(version, bytes, short_dcid_len)` |
| Read the next packet in a receive region | `datagrams.next_packet(version)` |
| Start a packet | `Builder::new(version, out, header, number, number_len)` |
| Derive the Initial keys | `initial_keys(version, dcid, side)` |
| Send a Retry | `retry(version, out, (dcid, scid, original), token, random)` |
| Check a Retry tag | `retry_is_valid(version, packet, original)` |

A long header with a different nonzero version gives `Header::Unsupported`. A short header has no
version field. Use the keys of the connection to open it.

The packet tests reproduce the Initial, Retry and short packets from
[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html#appendix-A) and
[RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html#appendix-A).
