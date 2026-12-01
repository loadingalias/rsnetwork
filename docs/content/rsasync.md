# Run the engines on rsasync local workers

The package `rsnetwork-rsasync` runs the HTTP/1.1 client, the HTTP/1.1 server, and the TLS stream
of rsnetwork on the local workers of an rsasync runtime: its thread-per-core mode. Its server also
mounts an `http`-typed handler or a Tower service. Each connection
lives on the worker that accepted or connected it, for its whole life. Its calls and its handler
futures stay on that worker, so a handler can hold `!Send` state, such as an `Rc`.

rsnetwork is in development and has no release. `rsnetwork-rsasync` is a package of the rsnetwork
repository. It has items only on Linux, on x86_64 and aarch64. It has run evidence on Linux on
aarch64 with io_uring. HTTP/2 on this binding is not built yet.

## Prerequisites

- An rsasync runtime with local workers: `Runtime::builder().local_workers(n)`. Call the binding in
  a task of a worker, or in the root of `Runtime::block_on`. The binding starts no runtime and no
  thread.
- Receive buffers for each worker: `Builder::receive_buffers`. Each receive takes a buffer that
  the kernel selects when the bytes come, so a receive that waits holds no buffer. For TLS, give
  buffers of at least `tls::RECORD_BYTES_MAX` (16 645) bytes: then the connection opens each record
  in place in one or two buffers. With smaller buffers, a record that spans more buffers is copied
  into a region of the connection, and `Copies::partial` counts the copy.
- A `host::Pools` for the regions that TLS seals its records into, one pool for each worker. A
  plain connection uses no slot of it. See [receive regions](tokio.md#receive-regions): the same
  type serves each binding.
- The limits and the budget of each connection, as for the core [client](client.md) and
  [server](server.md). Over TLS, also a configuration, as on the [TLS page](tls.md).

## The clock

`rsnetwork_rsasync::Clock` is the native monotonic clock of rsasync, which pauses while the system
is suspended. The timers of each worker run on it. Make each connection of the core with
`Clock.domain()`, and each deadline with `Clock.deadline(after)`.

## Serve requests

`local::server::Server::serve(&mut handle, address, connections_max, pools, make, handler)` binds
one listener on each local worker of the runtime of `handle`, in one reuse-port group. The kernel
spreads the connections over the listeners, and each connection stays on the worker that accepted
it. `server.topology()` gives `Topology::ListenerGroup { workers }`, and the report of the close
names it too.

- At most `connections_max` connections run at a time on each worker. Another connection waits in
  the backlog of its listener.
- For each accepted stream, `make` gives a server of the core, made with `Clock.domain()`.
- `handler` runs once for each request, with its `server::Exchange`, in the task of the
  connection on its worker. Each worker has its own copy of `make` and of `handler`.
- `server.close(deadline)` stops the accepts. Each connection drains with `deadline`, and then the
  close joins each task. At `deadline`, each connection that did not end drops with its handler,
  so it resets. It gives a `Report` with `topology`, `accepted`, `refused`, `failed`, and
  `aborted`.
- A server that drops before its close cancels each of its tasks, and each connection resets. A
  close whose future drops before it returns does the same. A handler that waits for another
  future drops then too, with its resources.

The test `rsnetwork-rsasync/tests/placement.rs` serves requests on two workers in this way, and
checks that each request of a connection runs on one worker.

## Mount an HTTP-typed handler or a Tower service

With the `http` feature, `Server::serve_http(&mut handle, address, connections_max, pools, make,
adapter, handler)` runs `handler` for each request as an `http::Request<local::server::Incoming>`.
`Incoming` is the streaming request body. With the `tower` feature, `Server::serve_tower(&mut
handle, address, connections_max, pools, make, adapter, service)` calls a clone of `service` for
each request, with a request body of `RequestBody<local::server::TowerReader>`. Each has the task
and close rules of `serve`, and the handler, the service, and their bodies run on the worker of
their connection: they can hold `!Send` state.

- The response loop of the core, `Adapter::respond`, sends the response. Only a complete body sends
  the end of the response, and a fixed-length HTTP/1.1 response holds its last region until the
  body proved its completion. See [HTTP conversions](http-conversions.md#mount-the-handler).
- A reset of the peer ends the request body with `Outcome::Reset`, as on each binding.
- The loop lets the other tasks of the worker run after each 32 regions of a response body.

The test `rsnetwork-rsasync/tests/mount.rs` echoes a request body and its trailer through each
mount, and ends a request body with a reset.

## The calls

`local::client::Http1`, `local::server::Http`, and `local::tls::Stream` each bind one connection
of the core to one `rsasync::local::TcpStream` of this worker, with `new(connection, stream,
pools)`. `new` sets `TCP_NODELAY`, reads the two addresses of the stream, and gives the stream a
send queue. It refuses with the `io::Error` of the stream, and with `OutOfMemory` when the budget
of the runtime cannot pay for the send queue.

Each call has the rules of its call in the core, and awaits what the core call says to wait for, as
on [Tokio](tokio.md#the-calls). A future that you drop changes nothing: the next call goes on from
the state of the connection.

## Sends

Each output of a connection goes into the send queue of its stream, in stream order. The driver of
the worker sends the queue, also while no call of the connection runs. So:

- A write returns when the send queue took its bytes. It waits only while the queue has no room
  for them, and the next byte that the kernel takes gives that room.
- Over TLS, a write returns when the send queue took each record of its bytes. The core seals
  records only into the free places of the output queue of the connection, so a write of more
  bytes waits while the kernel takes the records before it.
- A TLS write before the handshake completed drives the handshake, and returns after it. A
  `client::Http1` that sends its request before the handshake meets the deadline of the request in
  `send`, also when the server never answers.
- After the last write, the driver goes on to send each byte while the runtime runs, also when
  your code makes no more call on the connection.
- The connection learns the exact prefix that the kernel took, with no system call. Over TLS, it
  counts the plaintext of complete records only.
- A write after the transport failed refuses with `Kind::Partial`. A TLS close that meets a reset
  gives `Kind::Partial` too: the peer did not take each byte and `close_notify`.

The send queue of each stream holds 16 regions.

## Close

A clean close sends `close_notify` over TLS, waits until the kernel took each byte, `close_notify`
too, and then shuts down the write side, so the peer reads each byte and a clean end. A connection
that drops before its release, or whose runtime ends before its close, resets: the peer cannot read
the cut as the end of the data. Over TLS, the peer reads no `close_notify`.

## Blocking jobs

`rsnetwork_rsasync::Blocking::new(submitter)` runs blocking jobs, for example host lookups, on the
blocking service of the runtime. The service bounds its threads and its jobs, and charges each job
to the budget of the runtime:

- `blocking.run(job).await` runs `job`. It refuses with `Kind::Overload`, and runs nothing, when
  each job slot is in use or the budget cannot hold the job, and with `Kind::Cancelled` when the
  service stopped or the job panicked.
- `blocking.lookup(host, port, addresses_max).await` looks up `host` with the resolver of the
  system as one job.

## Errors

The calls refuse with the `rsnetwork::drive::Error` of the core call, and with these:

| Kind | Reason | Recovery |
| --- | --- | --- |
| `Overload` | `the connection waits for capacity: drop the views of its received bytes, and call again` | Drop the views of received bytes, and call again |
| `Overload` | `the worker has no room for the operation of the stream: call again` | Call again after other operations of the worker ended |
| `Overload` | `the worker has no free timer` | Give the runtime more timers |
| `Partial` | `the transport failed: the connection sends no more bytes` | The output did not go. Make a new connection |
| `Unsupported` | ``the worker has no receive buffers: build the runtime with `Builder::receive_buffers` `` | Build the runtime with receive buffers |
| `Misuse` | `the stream has another home: call it on the worker that made it` | Call the connection on its own worker |
| `Cancelled` | `the worker of the stream stopped` | None: the runtime stopped |

See [errors](errors.md) for each kind.
