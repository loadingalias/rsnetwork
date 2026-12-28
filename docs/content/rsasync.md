# Run the engines on rsasync

Use `rsnetwork-rsasync` for HTTP/1.1, HTTP/2, HTTP/3, QUIC and TLS in either mode of an rsasync runtime.
[Serve all three HTTP versions](#serve-all-three-http-versions) with one handler, or keep a TCP server with `Server::serve`.
Both modes support an `http` handler or a Tower service.

- **Local workers** (thread-per-core): each connection lives on the worker that accepted or
  connected it, for its whole life. Its calls and its handler futures stay on that worker, so a
  handler can hold `!Send` state, such as an `Rc`.
- **Movable pool**: each connection is `Send`. Its task can move to each movable worker, and its
  stream moves with it. Each operation of the stream ends at the worker that started it, while the
  task goes on at another worker. The binding has no logic of its own for a move.

The stream that you give a connection selects its mode: an `rsasync::local::TcpStream` or an
`rsasync::movable::TcpStream`. The sealed trait `rsnetwork_rsasync::Tcp` names these two types.
The raw QUIC API runs in both modes too, on the UDP sockets of rsasync: see
[run QUIC on rsasync](quic.md#run-quic-on-rsasync). On Linux, `quic::Server` serves one QUIC
address on each local worker: see [serve one address on several workers](quic.md#serve-one-address-on-several-workers).

rsnetwork is in development. Both modes run on the [supported platforms](platforms.md): on
[io_uring or epoll](platforms.md#io_uring-or-epoll) on Linux, on kqueue on macOS, and on I/O
completion ports on Windows.

[Stream on both modes of rsasync](rsasync-example.md) is a complete program: one handler serves a
local server and a movable server in one runtime, over TLS, with a trust failure, partial I/O,
backpressure, a cancel, a deadline, and the close of each server.

## Prerequisites

- An rsasync runtime: `Runtime::builder().local_workers(n)` for the local mode,
  `movable_workers(n)` for the movable mode, or both. Call the binding in a task of the runtime,
  or in the root of `Runtime::block_on`. The binding starts no runtime and no thread.
- Receive buffers for each worker: `Builder::receive_buffers`. Each receive takes a buffer that
  the kernel selects when the bytes come, so a receive that waits holds no buffer. An HTTP/1.1
  handler keeps the buffer of its request head. When each buffer is in use, the budget of the
  runtime pays for further ones, so a handler that waits stops no other connection. For TLS, give
  buffers of at least `tls::RECORD_BYTES_MAX` (16 645) bytes: then the connection opens each record
  in place in one or two buffers. With smaller buffers, a record that spans more buffers is copied
  into a region of the connection, and `Copies::partial` counts the copy.
- A `host::Pools` for the regions that TLS seals its records into. Each call takes the pool of the
  worker that runs it. A plain connection uses no slot of it. See
  [receive regions](tokio.md#receive-regions): the same type serves each binding.
- The limits and the budget of each connection, as for the core [client](client.md) and
  [server](server.md). Over TLS, also a configuration, as on the [TLS page](tls.md).

## The clock

`rsnetwork_rsasync::Clock` is the native monotonic clock of rsasync, which pauses while the system
is suspended. The timers of each worker run on it. Make each connection of the core with
`Clock.domain()`, and each deadline with `Clock.deadline(after)`.

## Serve requests on the local workers

`local::Server::serve(&mut handle, address, accept, pools, make, handler)` serves the connections
of `address` on the local workers of the runtime of `handle`. Each connection stays on one worker
for its life. `accept` is a `local::Accept { placement, connections_max }`;
`Accept::new(connections_max)` takes the default placement. `server.topology()` gives the
placement, and the report of the close names it too.

| `Placement` | How the workers get their connections | `Topology` |
| --- | --- | --- |
| `ListenerGroup` (only on Linux, and the default there) | One listener on each worker, in one reuse-port group. The kernel gives each connection to a worker by a hash of its addresses, with no step between threads | `ListenerGroup { workers }` |
| `Acceptor` (the default on macOS and Windows) | One listener on worker 0. Its acceptor gives each connection to the worker with the fewest live connections, which adopts its descriptor: one step between threads for each connection | `Acceptor { workers }` |

macOS gives each connection of a reuse-port group to the listener that bound last, and Windows has no
such group. Thus `Placement::ListenerGroup` and `Topology::ListenerGroup` are only on Linux, and code
that names them needs `#[cfg(target_os = "linux")]`.

On Linux, choose `Acceptor` for a few long connections, for example a service with a few
clients that each keep one connection: the hash of a reuse-port group can put two of them on one
worker while another worker idles. Keep the default for many connections and for many new
connections. On Linux, on 8 workers with HTTP/1.1 over TLS 1.3, measured with Nighthawk at a fixed
rate:

| Load | `ListenerGroup` | `Acceptor` |
| --- | --- | --- |
| 8 long connections, 13,608 requests/s | p99 0.70 to 0.74 ms | p99 0.55 to 0.68 ms |
| 256 long connections, 276,432 requests/s | p99 0.52 to 0.63 ms | p99 0.44 to 0.70 ms |
| One request on each new connection, 7,448 connections/s | p99 0.53 to 0.55 ms, 1.62 to 1.64 CPUs | p99 0.51 to 0.52 ms, 1.74 to 1.76 CPUs |

Both placements reached the same highest rate with each load: about 19,450 requests/s with 8
connections, 395,000 with 256, and 10,700 new connections/s. With 8 connections and with new
connections, the server used less than a third of its 8 workers: the 8 requests in flight bounded
the first, and the generator bounded the third. The acceptor accepts on one worker, so its rate of
new connections at a higher load is not measured.

- At most `connections_max` connections run at a time on each worker. Another connection waits in
  the backlog of the listener. The runtime has [a limit of its own](#set-the-number-of-connections).
- `serve` refuses with an `io::Error` when the server cannot start: the error of the bind, or of a
  spawn on a worker. Each listener that bound closed before the error.
- Each worker allocates the places of `connections_max` connections before any worker accepts.
  When one worker cannot, for example with `NonZeroUsize::MAX`, `serve` refuses with
  `ErrorKind::OutOfMemory`, and no connection was accepted.
- For each accepted stream, `make` gives a server of the core, made with `Clock.domain()`.
- `handler` runs once for each request, with its `server::Exchange<rsasync::local::TcpStream>`, on
  the worker of the connection. Each worker has its own copy of `make` and of `handler`. On
  HTTP/1.1, the handler runs in the task of its connection, one request at a time. On HTTP/2, a
  handler that waits gets a task of its own: see [HTTP/2](#http2-streams-in-tasks-of-their-own).
- `server.close(deadline)` stops the accepts. Each connection drains with `deadline`, and then the
  close joins each task, also each handler task. At `deadline`, each connection that did not end
  drops with its HTTP/1.1 handler, so it resets, and the close cancels each HTTP/2 handler task
  and waits for its end. It gives a `server::Report` with `topology`, `accepted`, `refused`,
  `failed`, and `aborted`.
- A server that drops before its close cancels each of its tasks, and each connection resets. A
  close whose future drops before it returns does the same. A handler that waits for another
  future drops then too, with its resources.

The test `rsnetwork-rsasync/tests/placement.rs` serves requests on two workers with each
placement. It checks that each request of a connection runs on one worker, and that the acceptor
gives 4 of 8 connections to each worker.

## Serve requests on the movable pool

`movable::Server::serve(listener, connections_max, pools, make, handler)` serves the connections
of one `rsasync::movable::TcpListener`, which `TcpListener::bind(address, options)` binds. Its
accept task, and the task of each connection, are movable tasks. The task of each connection
starts on a parked worker, and the spawn wakes that worker (`rsasync::task::spawn_movable_spread`).
So the first operations of a connection run at the driver of that worker, while the accept task
takes the next connection. When no worker is parked, the task starts on the worker of the accept
task.
`server.topology()` gives `Topology::Pool`, and the report of the close names it too.

- `serve` is not `async`: it spawns the accept task in the movable pool of the runtime of this
  thread, and returns. When the task does not spawn, the listener closes, and `serve` refuses with
  `Kind::Misuse` on a thread whose runtime has no movable worker, `Kind::Overload` when the pool
  has no room for the task, and `Kind::Cancelled` when the runtime stops.
- At most `connections_max` connections run at a time. Another connection waits in the backlog of
  the listener. The runtime has [a limit of its own](#set-the-number-of-connections).
- `serve` allocates the places of `connections_max` connections first. When the allocator
  refuses them, for example with `NonZeroUsize::MAX`, the listener closes, and `serve` refuses
  with `Kind::Overload`.
- `make` runs in the accept task: it must be `Send`. `handler` must be `Clone + Send`, and its
  future must be `Send`. Each connection has its own copy of `handler`. The handler of each
  HTTP/1.1 request runs in the task of its connection. The handler of an HTTP/2 request starts
  there, and goes to a movable task of its own at its first wait.
- `server.close(deadline)`, a drop of the server, and a drop of the close future have the rules of
  the local server.

The tests of `rsnetwork-rsasync/tests/send.rs` and `mount.rs` serve requests on two movable
workers in this way.

## Set the number of connections

`connections_max` is the limit of one server. The runtime has one more limit, for the connections of
all its listeners: `runtime.report().connections()`. At each limit, the next client waits in the
backlog until a connection closes.

| Host | The limit of the runtime, when you set none |
| --- | --- |
| No memory limit | 3,072 connections for each worker, and at most three quarters of the files that the process can open (`ulimit -H -n`) |
| A container with a memory limit | Also at most the full connections that its socket memory holds: 307 in 256 MiB, and 1,228 in 1 GiB |

To serve more connections:

1. Call `Runtime::builder().connections(n)`. Add one for each listener, because an accept that waits
   for a client counts as a connection. The start gives the workers the task slots and the timers for
   this number. It refuses with `PlanError::TooManyConnections` when the process cannot have them.
2. Set `connections_max` to the same number on the movable pool, or to the share of one worker on the
   local workers.
3. For HTTP/2, also [size the task table](#size-the-server-task-table).

In a container, do this only for connections that are idle most of the time, such as WebSockets. In
the kernel, an idle connection takes 4 KiB, and a full one takes 160 KiB. When more connections are
full than the memory holds, Linux can kill the process.

With `Placement::Acceptor`, the default on macOS and Windows, keep `connections_max` times the number
of workers below `runtime.report().connections()`. The acceptor gives each connection to another
worker, and its place in the limit of the runtime is then free again. So with a larger
`connections_max`, a client above that limit can get a reset. `Report::refused` counts it.

## Serve all three HTTP versions

`serve_all` binds TCP and UDP on the same port.
Use TLS with `h2` and `http/1.1` on TCP. Offer `h3` on QUIC.
Give UDP separate [receive pools](quic.md#prerequisites) with 64 KiB slots.

1. Keep the TCP factory, TCP pools and connection limit of `serve`.
2. Make a [UDP listener](http3.md#serve-http3-on-rsasync) with `server::Http3Listener::new(settings, udp_pools, make_endpoint)`.
3. Insert the listener before the handler. Change the handler input to `server::AnyExchange<S>`.
   Use the TCP stream type of your mode for `S`. The exchange has the same request and response calls.
4. Await the start and keep the returned server. Use `server.local_addr()` to get the port.

| Mode | Start call |
| --- | --- |
| Local | `local::Server::serve_all(&mut handle, address, accept, pools, make, udp, handler).await?` |
| Movable | `movable::Server::serve_all(listener, connections_max, pools, make, udp, handler).await?` |

With port 0, the local mode binds UDP first. When a TCP socket already holds that port, it selects
another one, at most 8 times. The movable mode takes the port of your TCP listener, so UDP must be
free on it.

On Linux, each local worker has a UDP socket and keeps the connections that it accepts. The kernel
distributes the datagrams, and `server.forwards(worker)` gives the forwarding and drop counts.
On macOS and Windows, one UDP socket on worker 0 takes each QUIC connection.
The movable pool uses one UDP socket and worker number zero for its endpoint.

The connection limit applies separately to TCP and QUIC, per local worker or across the movable pool.
For each UDP socket, add one driver and one accept task to the [task table](#size-the-server-task-table).
Allow one task per active QUIC connection and one per concurrent request.
If a handler cannot get a task, its connection runs it before taking another request.

A bind failure returns an error. Check that both ports are free. For `Kind::Overload`, check the pools, budget and task slots.
Call `server.close(Clock.deadline(grace)).await` to stop both listeners and drain their connections.
At the deadline the server cancels unfinished handlers. The report counts both transports.
The call also joins the QUIC drivers after the [closing period](quic.md#run-quic-on-rsasync).

For a client, follow [send HTTP/3 requests on rsasync](http3.md#send-http3-requests-on-rsasync).
To check both modes on loopback, run the following command from the workspace root.

```sh
cargo xtask test -p rsnetwork-rsasync -E 'binary(=http3)'
```

The cases check all three versions on one port, streaming, trailers, resets, delivery and shutdown.

## The automatic client

`rsnetwork_rsasync::client::Client<S>` is the [automatic client](selection.md#the-automatic-client)
on rsasync: one request call over HTTP/1.1, HTTP/2, and HTTP/3, with a pool and the selection
policy. The UDP socket `S`, `rsasync::local::UdpSocket` or `rsasync::movable::UdpSocket`, selects
the mode of its QUIC endpoint and of its TCP connections.

1. In a task of the mode, make a `Dialer::new(blocking, endpoint)`. `blocking` runs the host
   lookups, for example `Blocking::new(handle.blocking()?.clone())`. `endpoint` is a client
   `quic::Endpoint<S>` for HTTP/3, or `None` for TCP only.
2. With the `dns` feature, add a stub resolver with `Dialer::with_resolver(resolver)`, for the
   HTTPS records of each origin.
3. Make the client with `Client::new(dialer, config, pools)`, and send each request with
   `send(follow, &mut operation)`, as on Tokio.

A local client and its connections stay on the worker of its task. A movable client is `Send`.
The tests in `rsnetwork-rsasync/tests/auto.rs` run in each mode. They cover the reuse, HTTP/3 after
`alt-svc`, a late QUIC connection, a QUIC trust failure, and the stream limit. They also cover an idle
close, the close of the client, and a runtime with no memory for a connection.

## HTTP/2: streams in tasks of their own

A server of the core that takes HTTP/2 serves it on this binding with no other call: over TLS when
ALPN selects `h2`, and over TCP with `server::Cleartext::Http2`. `client::Http2<S>` is one HTTP/2
client connection, which many tasks share. Each clone is one more handle of the same connection,
and `send` gives a `client::Exchange<S>` for each request. On a local stream the handles stay on
the worker of the stream. On a movable stream each handle is `Send`.

This example sends two requests on one connection from two movable tasks, against a server that
serves HTTP/2 over TCP with prior knowledge:

```rust
use core::time::Duration;

use rsasync::driver::TcpOptions;
use rsasync::movable::TcpStream;
use rsasync::task::spawn_movable;
use rsnetwork::body::Collect;
use rsnetwork::buffer::WriteLoan;
use rsnetwork::client::{self, Request};
use rsnetwork::value::{Authority, Method, Target};
use rsnetwork_rsasync::Clock;

let core = client::Http2::plain(limits, Clock.domain(), &budget)?;
let stream = TcpStream::connect(address, TcpOptions::default())?.await??;
let client = rsnetwork_rsasync::client::Http2::new(core, stream, pools)?;
let mut tasks = Vec::new();
for target in [&b"/a"[..], b"/b"] {
    let client = client.clone();
    let task = spawn_movable(async move {
        let request = Request {
            method: Method::GET,
            target: Target::new(target)?,
            authority: Authority::new(b"127.0.0.1")?,
            fields: &[],
            length: Some(0),
        };
        let mut exchange = client.send(&request, Clock.deadline(Duration::from_secs(5))).await?;
        let head = exchange.response().await?;
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        let collected = exchange.collect(&mut region).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((head.status().code(), collected, region.into_inner()))
    });
    tasks.push(task.map_err(|refused| refused.reason().to_string())?);
}
for task in tasks {
    let (status, collected, body) = task.await??;
    assert_eq!(status, 200);
    assert!(matches!(collected, Collect::Complete(None)));
    assert_eq!(body, b"hello");
}
client.close().await?;
```

Here, `limits` is a `client::Limits`, `budget` a `capacity::Budget`, and `pools` a `host::Pools`,
as for each connection of the binding.

Allow one driver task per HTTP/2 client connection. A local stream uses its local worker.
A movable stream uses the movable pool. If no slot is free, `Http2::new` returns an `io::Error`
that holds a `drive::Error` of `Kind::Overload`. Free a slot before you start another connection.
Call `client.close().await` to join the driver. See the [HTTP/2 client](client.md#http2) for deadlines and cancellation.

On a server, the connection polls the handler of each HTTP/2 request one time in its own task. A
handler that completes in that poll, such as the handler of a small response, costs no task. A
handler that waits gets a task of its own in the mode of its connection: a task of the worker of a
local connection, or a movable task. So the requests of one connection that wait run at the same
time, and on the movable pool on several workers. The part of a handler before its first wait runs
in the task of its connection: a handler that computes for long yields first, and then the other
streams of its connection go on. A connection runs at most `SETTINGS_MAX_CONCURRENT_STREAMS`
handlers, because a stream keeps its place until its exchange drops. When the runtime has no free
task, the handler runs in the task of its connection, and the connection takes its next request
after it.

The tests of `rsnetwork-rsasync/tests/http2.rs` run each of these rules in both modes. One case
of `movable.rs` moves the task that drives a connection to another worker, and each stream
completes.

### Size the server task table

Connections and handlers use the same task slots. Each worker has 4,096 slots, or more when you
[set the number of connections](#set-the-number-of-connections). That is enough for HTTP/1.1, which
uses one task for each connection. If the runtime cannot start a connection task, the server drops
the accepted stream and increments `Report::refused`. The peer can see a reset before TLS starts,
even below `connections_max`.

For a dedicated HTTP/2 server, allow one slot for the listener, one per connection and one per concurrent stream.
With 256 connections and 128 streams per connection, this gives `1 + 256 * (1 + 128) = 33,025` slots.
Set `Runtime::builder().task_slots(...)` for each worker, at most 65,536.

- With `Placement::ListenerGroup`, use the connection limit of one worker.
- With `Placement::Acceptor`, also allow one slot for the acceptor on the first worker.
- With movable workers, calculate the total for the pool. Divide by the worker count and round up.

Include any other tasks that share the worker or pool. The runtime also needs budget for the task table and live tasks.

## Mount an HTTP-typed handler or a Tower service

For [all three versions](#serve-all-three-http-versions), give `serve_all` one of these handlers.

- With `http`, use `move |exchange| exchange.mount(&adapter, &handler)`. The body is `server::AnyIncoming<S>`.
- With `tower`, use `move |exchange| exchange.mount_tower(&adapter, &service, server::TowerReader::from_body)`.
  The service receives the native body. See [Tower on HTTP/3](tower.md#mount-on-http3).

For TCP alone, each mode has two shorter calls.

- With the `http` feature, `serve_http(..., make, adapter, handler)` runs `handler` for each request
  as an `http::Request<server::Incoming<S>>`. `Incoming` is the streaming request body.
- With the `tower` feature, `serve_tower(..., make, adapter, service)` calls a clone of `service`
  for each request, with a request body of `RequestBody<server::TowerReader<S>>`.

With the `websocket` feature, a handler opens a WebSocket with `exchange.websocket(&accept)`: see
[WebSockets](websocket.md).

`S` is the stream of the mode. On the local workers, the handler, the service, and their bodies
run on the worker of their connection, so they can hold `!Send` state. On the movable pool, they
must be `Send`: the handler future, the response body and the future of its `next`
(`Body<next(..): Send>`), and the future of the service (`Service::Future: Send`).

- The response loop of the core, `Adapter::respond`, sends the response. Only a complete body sends
  the end of the response, and a fixed-length HTTP/1.1 response holds its last region until the
  body proved its completion. See [HTTP conversions](http-conversions.md#mount-the-handler).
- A reset of the peer ends the request body with `Outcome::Reset`, as on each binding.
- The loop lets the other tasks of the worker run after each 32 regions of a response body.

The cases in `rsnetwork-rsasync/tests/mount.rs` and `http3.rs` stream bodies and trailers through both mounts.
A client that cancels an HTTP/3 upload gives the handler `Outcome::Reset(Some(0x10c))`. Other streams can finish.

## The calls

`client::Http1<S>`, `client::Http2<S>`, `server::Http<S>`, and `tls::Stream<S>` each bind one
connection of the core to one TCP stream `S`, with `new(connection, stream, pools)`. `new` takes
the mode from the stream, so a call site names no mode. Each type is an alias of a type of
`rsnetwork::bind` on `Socket<S, C>`, which has the reference of each call. The calls are those of
the [Tokio binding](tokio.md#the-calls). `Socket<S, C>` drives a connection of your
own engine in the same way. `new` sets `TCP_NODELAY`, reads the two addresses of the stream, and
gives the stream a send queue. It refuses with the `io::Error` of the stream, and with these:

| `io::ErrorKind` | Cause | Recovery |
| --- | --- | --- |
| `OutOfMemory` | The runtime cannot give the memory of the send queue | Free memory of the runtime budget, or give it a larger budget |
| `AlreadyExists` | The stream has a send queue already | Give the binding a stream with no send queue |
| `NotFound` | No driver of this thread can own the send queue | Make the connection in a task of the runtime, on the worker of a local stream |

Each call has the rules of its call in the core, and awaits what the core call says to wait for.
A future that you drop changes nothing: the next call goes on from the state of the connection. A
call does at most 32 turns in one poll. Then it lets the other tasks of the worker run, and goes
on in its next poll.

On a movable stream, a call keeps its receive across the polls of its task. When the task moves
while the receive runs, the receive ends at its home worker, and the call takes the result on the
worker that polls it. A call that ends while its receive runs leaves the receive with the stream,
and the next call takes its bytes, also on another worker. The tests of
`rsnetwork-rsasync/tests/movable.rs` check both rules. One moves a client task to the other worker
while its receive runs, and the request completes. One sends 1,000 pipelined requests on each of 4
connections to a server on 4 workers, and each request gets its response. A completion does not
wait for the whole long poll of its home worker: another movable worker of the pool harvests the
driver of a worker that held it for a millisecond. The two tests that move a task keep its home
blocked until the response arrives. On Linux, the harvest needs the `membarrier` call. With no such
call, a completion waits while its home worker runs a long poll: keep each poll short.

## Sends

Each stream has a send queue of 16 regions. The runtime drains it in order, even between calls.
A local worker drains its own queues. In the movable pool, the worker that starts a drain finishes it.

On HTTP/2, each stream can hold one body chunk. A write returns when the connection accepts that chunk.
The next write waits for room. The client driver or server connection task sends chunks as the peer gives credit.

A connection task that waits only for input takes no wake when the kernel accepts its output.
Its next turn reads the accepted bytes, and `Exchange::delivery` of a server reads them at each call.
The task wakes for them only while something waits for them: a handler that waits for room, the next
HTTP/1.1 request, a reset that found no room, or the close.

For a TLS stream or an HTTP/1.1 connection, the following rules apply.

- A write waits for space in the send queue. It returns when the queue accepts all the bytes or TLS records.
  Over TLS, the connection seals at most one record of 16 KiB for each entry of its `queue` before the
  kernel accepts them. So a longer write also waits for the kernel.
- A TLS write during the handshake drives it to completion. The request deadline also applies to the handshake in `client::Http1::send`.
- The connection tracks the bytes that the kernel accepts without a system call. Over TLS, it counts only
  [complete records](tls-stream.md#write-progress). The peer can still have unread data.
- A write after a transport failure returns `Kind::Partial`. A TLS close can also return `Kind::Partial`
  if a reset interrupts the send.

## Close

Call `stream.finish().await` to end your TLS output and keep reading the reply.
Call `stream.close().await` before you stop the runtime. It waits for the kernel to accept all
output, including `close_notify`, then closes the socket.

If the runtime stops with output pending, the connection resets. The peer can receive all
the expected bytes without a [clean TLS end](tls-stream.md#the-end-of-a-stream).
On macOS, the kernel can discard a reset after data that the peer did not acknowledge.
The peer can then wait until it writes or its deadline expires. On Windows, a reset discards the
bytes that the peer did not read yet.

## Blocking jobs

`rsnetwork_rsasync::Blocking::new(submitter)` runs blocking jobs, for example host lookups, on the
blocking service of the runtime. `Handle::blocking()` gives the submitter. The service bounds its
threads and its jobs, and charges each job to the budget of the runtime:

- `blocking.run(job).await` runs `job`. It refuses with `Kind::Overload`, and runs nothing, when
  each job slot is in use or the budget cannot hold the job, and with `Kind::Cancelled` when the
  service stopped or the job panicked.
- `blocking.lookup(host, port, addresses_max).await` looks up `host` with the resolver of the
  system as one job. The outer result is the admission. The inner result is the answer of the
  resolver, as an `io::Result` with at most `addresses_max` addresses, each with `port`.
- `blocking.host_trust()` gives a client the [trust service of the host](host-trust.md). Each full
  handshake is one job.
- A job keeps its slot until it returns, also when its caller drops the future. The service
  cannot stop a job, so a lookup that its caller abandoned stays occupied until the resolver
  answers. A lookup has no timeout of its own.

The cases of `rsnetwork-rsasync/tests/blocking.rs` run these rules on the local workers and in the
movable pool. [Resolve a name on the host](resolver.md)

## Errors

The calls refuse with the `rsnetwork::drive::Error` of the core call, and with these:

| Kind | Reason | Recovery |
| --- | --- | --- |
| `Overload` | `reset streams hold each stream slot: close one of them, and call again` | One task owns the HTTP/2 connection through a `Socket`. Close each stream whose handler ended: see [handler slots](http2.md#handler-slots) |
| `Overload` | `the worker has no room for the operation of the stream: call again` | Call again after other operations of the worker ended. For a new connection of a client, close other connections, or give the runtime more memory: `Builder::budget` and, on Linux, `Builder::socket_memory` |
| `Overload` | `the worker has no free timer` | Give the runtime more timers |
| `Partial` | `the transport failed: the connection sends no more bytes` | The output did not go. Make a new connection |
| `Unsupported` | ``the worker has no receive buffers: build the runtime with `Builder::receive_buffers` `` | Build the runtime with receive buffers |
| `Misuse` | `no driver of rsasync runs on this thread: call the connection in a task of the runtime` | Call the connection in a task of the runtime, or in the root of `block_on` |
| `Misuse` | `the stream has another home: call it on the worker that made it` | Call a local connection on its own worker |
| `Cancelled` | `the worker of the stream stopped` | None: the runtime stopped |

See [errors](errors.md) for each kind.
