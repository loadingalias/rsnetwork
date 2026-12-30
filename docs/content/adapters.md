# Write a binding

A binding connects the rsnetwork protocol engines to a host: a runtime, or the event loop of your
application. It moves received bytes, output, time, and wakes between the host and each
connection: a `host::Connection`, a `client::Http1`, a `client::Http2`, a `server::Http`, or a
`tls::Stream`. These connections have the same calls, which the sealed trait `host::Io` names.
Thus one binding takes any `C: Io` and moves the bytes of each. The binding calls the connection
directly, and no dispatch layer is between the two.

An async binding supplies the runtime effects. `rsnetwork::bind` supplies the awaited calls,
such as `send`, `response`, and `collect`. See [write an async binding](#write-an-async-binding).

rsnetwork has three bindings:

- `host::Tcp` [binds a caller-driven host to a nonblocking TCP socket](caller-driven.md#bind-a-tcp-socket).
- The package `rsnetwork-tokio` [runs the connections on Tokio](tokio.md).
- The package `rsnetwork-rsasync` [runs them on the local workers and the movable pool of rsasync](rsasync.md).

[Drive a connection from your own event loop](caller-driven.md) gives the connection calls and a
complete example.

## Packages

| Package | Contents | Dependencies |
| --- | --- | --- |
| `rsnetwork` | The protocol engines, the caller-driven host, `rsnetwork::host`, and the awaited calls of an async binding, `rsnetwork::bind` | `rstypes`, the shared buffer, capacity, and time types of the runtime family, with no scheduler and no driver |
| `rsnetwork` with the `tls` feature, on by default | Also [TLS 1.3](tls.md), `rsnetwork::tls` | Also rustls and the `rscrypto-rustls` provider, with their dependencies: no C, and no cryptography other than rscrypto |
| `rsnetwork` with the `os-entropy` feature, on by default | Also `tls::Entropy::System`, the generator of the operating system | The provider calls the system entropy API through rscrypto. This feature adds no crate. With only `tls`, each configuration supplies `Entropy::Seeded` |
| `rsnetwork` with the `tcp` feature, off by default | Also `host::Tcp`, the binding of a caller-driven host to a nonblocking TCP socket, and `host::Socket`, the calls of that socket | No new crate. Until `Read::read_buf` and `TcpStream::set_linger` are stable in std, it needs the nightly toolchain that rsnetwork pins |
| `rsnetwork` with the optional `os-resolver` feature | The host admits lookups and runs them on its blocking service. [Resolve a name](resolver.md). A binding with a blocking service of its own runs `host::addresses((host, port), addresses_max)` there, with no feature: it keeps the order of the resolver and refuses with `OutOfMemory` when the memory is not available | No new crate |
| `rsnetwork` with the optional `http` feature | Convert native heads and bodies to ecosystem types. [HTTP conversions](http-conversions.md) | `http`, `bytes`, and `itoa` |
| `rsnetwork` with the optional `tower` feature | Run a service in the host's existing event loop. [Tower services](tower.md) | The `http` feature plus `tower-service` and `http-body` |
| `rsnetwork-tokio` | The [Tokio binding](tokio.md): HTTP/1.1, HTTP/2, [HTTP/3](http3.md#serve-http3-on-tokio), QUIC, TLS streams and bounded blocking jobs | `rsnetwork` with `tcp` and `os-resolver`, Tokio 1.54 with `rt`, `net`, `sync`, and `time`, and socket2: no C |
| `rsnetwork-rsasync` | The [rsasync binding](rsasync.md) runs HTTP clients, TLS streams, QUIC and blocking jobs in both modes. [One server](rsasync.md#serve-all-three-http-versions) serves HTTP/1.1, HTTP/2 and HTTP/3 on one port | `rsnetwork`, and rsasync with `movable`: no C |

A binding that needs a runtime is a package of its own, which depends on `rsnetwork` and on that
runtime. `rsnetwork` never depends on a binding. Thus:

- A protocol-only build is `rsnetwork` with `default-features = false`. It has no executor, no
  socket driver, no Tokio, and no TLS.
- The public API of `rsnetwork` cannot name a type of a runtime, because `rsnetwork` does not depend
  on one.
- A new major version of a runtime changes only its binding.

Socket code that needs no new dependency goes in `rsnetwork` behind a feature that is off by
default: `tcp`. Thus a protocol-only build also has no socket code.

`cargo xtask check` checks the dependency list across all targets.
The protocol-only build contains `rsnetwork`, `rstypes`, `rscrypto`, and `rscodec`.
The [HTTP proxy client](proxies.md) uses Base64 from `rscodec`. The `coding` feature adds gzip and zlib support.
The default, HTTP, Tower, and all-feature builds each have an approved dependency list.
The default and all-feature builds of each binding package also have one.

## Host effects

Each call in this table is a call of `host::Io`, except `Connection::abandon`. Import the trait
with `use rsnetwork::host::Io as _;`.

| Effect | Interface | Contract |
| --- | --- | --- |
| Received bytes | `Io::receive(Received)`, `Io::end_input()`, `Io::reset()` | Any region: a buffer of the binding, a pool slot through `Lease::from_owner`, or a buffer that the kernel selected. The engine reads it in place, with no copy |
| Received bytes into a region of the engine | `Io::region(&mut pool)`, then `Io::received(region, endpoint, capacity)` | `region(&mut pool)` lends the input region of the engine, or gives `None` when the engine takes none. `pool` is the receive pool of the binding: a TLS engine that holds no region lends a slot of it that holds a whole record, and keeps the slot only while received bytes wait in it. It gives `None` while the pool has no free slot: wait until a slot returns. A TLS engine also gives `None` while a region of the host waits after a partial record, and while its full input region holds a record that waits for a place in the inbound queue. Receive into its capacity after its initialized bytes, and give it back. `received` also takes a writable region of the host. A TLS engine decrypts in place only in a writable region: see [receive forms](tls.md#receive-forms-and-their-copies) |
| Direct socket output | `Io::output(&mut pool)`, `Io::ack(id, accepted)` | Write the region and report the exact byte count from the socket |
| Ordered driver output | `Io::output(&mut pool)`, `Io::admit(id)`, `Io::accept_through(end)` | Give regions to the driver in order. Report the cumulative kernel-accepted byte count when it becomes available |
| Output in slots of the host | `Io::output(&mut pool)` | A TLS connection seals its waiting records into a free slot of `pool` when you take the output, for example a pool slot or a registered buffer. Each call gives one region, in which several records can share a slot. With no free slot, the records go into a region of the connection. When the budget cannot pay for that region, the output waits: take it again when the wait for capacity is ready, or when a slot returns. See [output into slots of the pool of the host](tls.md#output-into-slots-of-the-pool-of-the-host) |
| Time | The `ClockDomain` of `Connection::new`, and an `Instant` at each drive | A monotonic clock. A host with no clock gives `None` |
| Transport failure | `Io::reset()` | A reset or a failed write: no byte comes or goes after it. A body that did not end ends `Outcome::Reset(None)`, and `release()` does not wait for the output |
| Wait and wake | `Io::wait()` | `Now`, `Until { blocked, deadline }`, `Linger { deadline }`, or `Ended(result)`, from the last turn |
| Wait for capacity | `Io::capacity_wait()` | The wait of the connection for its budget, or `None` when it needs no capacity. Its first poll takes a place in the [order of the budget](limits.md#wait-for-capacity). Poll it in each wait, whatever `wait()` names: output that waits can hide `Blocked::Capacity`. When the poll is ready, drive the connection, and take its output. To keep the connection with no more polls, call `CapacityWait::stop`: a place that no task polls holds back each connection behind it |
| Drive with no call | `Io::advance(now)` | One turn with no call of your code: the connection takes the bytes that came, moves the TLS handshake and the close, and keeps each event for the next call. Use it while a call that made its effect waits for its output to go. It refuses as the calls of the connection do |
| Output that did not go | `Io::outstanding()` | The regions of the output queue, and `unqueued_bytes`: over TLS, the plaintext that waits for its seal and the records that wait for a place in the queue. `is_empty()` is `true` only when the transport accepted each byte |
| Half-close | `Wait::Linger { deadline }` | Only the [server](server.md#linger) gives it, after its last output: shut down the write side of the transport once, give each received byte, and call again at `deadline` |
| Cleanup | `Io::release()`, `Connection::abandon()` | Drive until the release. An abandon reports the output that the transport has not accepted |

A connection refuses at construction when the host does not have a capability that the engine
needs. An engine with a timer on a host with no clock gives `Kind::Unsupported`.

## The binding loop

Each turn of a binding:

1. Give the received regions to `receive`. Call `end_input` at the end of the input, and `reset`
   when the transport fails.
2. Call `drive(now)` until it gives no event, and answer each event.
3. Give each output to the transport, and acknowledge it.
4. Wait as `wait()` tells, and go to step 1.

Wait only for the cause that `Until` names:

| `blocked` | Wake the connection when |
| --- | --- |
| `Blocked::Input` | Bytes arrive, or the input ends |
| `Blocked::Output` | The transport accepts output |
| `Blocked::InputOrOutput` | The first of these two. Go on receiving: a peer can wait for that before it receives itself |
| `Blocked::Capacity(n)` | The poll of the wait that `Io::capacity_wait()` lends is ready: the budget gave `n` units to the connection |
| `Blocked::Streams` | HTTP/2 only: your code closes a stream that a reset ended |
| `Blocked::Verdict` | The verdict of the [trust service of the host](host-trust.md#drive-the-connection-yourself) on the server came: `Io::poll_verdict` is ready |
| `Blocked::Parent { reads }` | The parent of an [attached channel](attached-channels.md#drive-a-channel-yourself) told it something: `Io::poll_verdict` is ready. While `reads` is `true`, also when bytes arrive or the input ends |

Also wake it at `deadline`. A socket can almost always take output, so a binding that waits for
that while the engine waits for input wakes again and again with no work.

### Readiness hosts

A readiness host, for example epoll, kqueue, or Tokio, tells when a socket can read or write:

- Read when the engine waits for input, and only then take a region: an idle connection then holds
  none. When `region(&mut pool)` lends a region, read into it, and give it back to `received`, also
  when the read gave no byte. Otherwise read into a region of the binding, and give it to
  `receive`. When the engine cannot take a region now, `receive` and `received` give it back: drive
  first. A TLS engine lends slots of `pool`, so give it the pool from which your reads take their
  regions.
- Write the outputs when they come, all that are ready with one gather write. Wait for the socket to
  be writable only after it accepted a part of a write.

`host::Tcp` is this loop for a TCP socket: see [what a pump does](caller-driven.md#what-a-pump-does).
A host whose connections run on several threads gives each pump the pool of its thread with
`host::Pools`: `pools.pump(&mut wait, |pool| tcp.pump(&mut connection, pool))`. A connection that
finds no free slot gets `Next::Wait` with `slot`. Then `pools.poll_slot(cx, &mut wait)` gives its next
pump a region of its own, which the budget pays for. When the budget cannot pay, it wakes the task at
the next return of a slot, also from another thread.
It takes a std `TcpStream` by default, or another `host::Socket`: a socket of a runtime that must see
each read and write. A runtime such as Tokio clears its readiness only when its own read or write
finds no byte, so the socket of the binding reads and writes through the runtime, and the binding
waits for readiness between pumps. The Tokio binding does so: see [run the engines on Tokio](tokio.md).

### Completion hosts

A completion host, for example io_uring, owns each buffer until its operation completes:

- Submit a receive into the region that `region(&mut pool)` lends, into an owned buffer, or a receive that
  selects a buffer of the kernel. At its completion, give a lent region or a writable buffer, as a
  `Backing`, to `received`. A TLS engine decrypts it in place. Give a read-only buffer, as a
  `Lease`, to `receive`.
- Submit a send of the region of an output. The transport keeps its own view of the region. At the
  completion, acknowledge the count that the send gives. To send from registered buffers, give
  `output` a pool of registered buffers: a TLS connection seals its records into them.

### Give output to an ordered driver

Use this path when the driver owns admitted regions and sends their bytes in stream order across short writes.

1. Take the next regions with `output(&mut pool)`. Give them to the driver within its byte and region limits.
   When the driver takes several regions with one call, they can leave with one send.
2. On admission, call `admit(id)` with the last region that the driver took. Save the returned ending byte
   offset if you need to wait for that region. The queue then keeps only the byte counts. The driver owns the
   bytes, and frees them after their last use.
3. On refusal, call `ack(id, 0)` with the last region that you took. The regions that the driver refused come
   again from `output`. Wait for capacity or return the driver's terminal error.
4. Continue taking regions while the driver has room.
5. When the kernel accepts bytes, call `accept_through(end)` with the total since the first output on the connection.
6. On transport failure, report its final accepted prefix before calling `reset()`.

For a new plain connection, a 40-byte head and a five-byte body have ending offsets 40 and 45.
Reporting 42 counts two body bytes as delivered. Repeating 42 leaves three bytes outstanding.

For TLS, report ciphertext offsets. The connection counts plaintext through complete accepted TLS records.
A clean TLS close waits for kernel acceptance through `close_notify`. The driver retains each backing until its final use.
A write call that gave its value with output that the driver has no room for keeps the value until
the driver took that output, so a successful write means the driver owns its bytes. The output
includes `outstanding().unqueued_bytes`: over TLS, the plaintext that waits for its seal, also for
the handshake, and the records that wait for a place in the queue. The call made its effect, so do
not call it again. Drive the connection with `advance(now)` in each turn until its output is in the
driver: it takes the bytes that came, moves the handshake, and keeps each event for the next call.
The [rsasync binding](rsasync.md#sends) does so with the send queue of rsasync.

## Clients and servers

`client::Http1`, `client::Http2`, and `server::Http` are one connection over TCP or TLS each: the
server for HTTP/1.1 and HTTP/2. A binding moves their bytes with the calls of `host::Io`, as for a
`Connection`. Their calls of the exchange are the
handler interface: see [send requests](client.md) and [serve requests](server.md). `tls::Stream` is
a byte stream over TLS for other protocols: see [send a byte stream over TLS](tls-stream.md). A binding adds
its own handler form over these calls, for example an async function, and owns the progress of the
connection while the handler runs. The server tells when the transport accepted a response, so a
binding reports the end of the handler and the delivery of its response as two results.

An HTTP/2 connection carries many streams, and a binding can give each stream a handle of its own,
in a task of its own. Then only one handle at a time, the driver, waits for the socket.
`rsnetwork::host::shared::Shared` holds the connection with the transport of the binding, and a
record of each handle that waits. After each turn, it wakes only the handles that the turn
concerns: the handle of each stream that changed, the request loop of a server for a new request,
the first handle that waits for a place, and a new driver when the driver ends. A request that the
loop did not take yet costs the other handles no turn. A wake of each handle at each event costs
work for each stream at each turn. A wake of only the driver stalls the others.

`bind::server::serve` is the request loop of the Tokio and the rsasync server. It polls each HTTP/2 handler one
time, and starts a task for each handler that waits. After 128 of these polls with no wait of the connection, it
lets the other tasks of its thread run. The loop moves the bytes of all streams, so one
write can send the output of several streams. A handler that needs room waits for the loop. It does no socket I/O.

Call `own_io` if you write such a loop with `request`: it takes the next request immediately.
Call `yield_drive` before you run an HTTP/2 handler in the loop itself.
Otherwise, the handler can wait for the task that runs it.
Dropping a pending `request` releases the drive so a waiting handler can finish during shutdown.
The loop also releases the drive before an HTTP/1.1 handler and when `request` returns `None`.

The handles that wait for a place wait in two orders, and each move of the connection wakes the
first handle of each one:

- `Waits::Place(None)` is a call for a new stream. The first call that cannot take a stream holds
  back each later one, so no other call of this order wakes.
- Open streams share the second order. A response head (`Waits::Head(stream)`) needs room in the
  output. If there is none, the first call waits again without waking the rest.
  Trailers (`Waits::Place(Some(stream))`) can also wait for stream credit on the last chunk.
  Then the call passes its wake to the next stream.

The calls of `rsnetwork::bind` keep these rules for each binding. A binding that implements
`bind::Share` writes none of them.

## Write an async binding

`rsnetwork::bind` has each awaited call of the clients, the server, and the TLS stream, one time
for each runtime. The socket supplies the effects for each connection. The
calls hold futures only: rsnetwork adds no executor, socket, or thread. Thus each fix of a call
reaches each binding at once.

1. Implement `bind::Transport` for the socket type of the binding, generic over the connection
   `C: host::Io`. It holds the effects of the runtime on one connection that one task owns.
2. Implement `bind::Share` for the same type. It holds the lock and the pointer of a connection
   that many handles share.
3. For HTTP/2 clients, implement `bind::client::Spawn`. Return a task handle from `spawn(driver)`.
   Run `driver.run()` on the caller's runtime. Implement `cancel` for the last handle and `join` for close.
   Cancelling the wait must leave the task available for another join.
4. For servers, implement `bind::server::Task` for a handle that cancels a task. Return it from
   `spawn(handler)`, which runs `handler` on the caller's runtime. Give `handler` back if the runtime has no
   room. Run `bind::server::serve` in the task of each connection.
5. Name the types of the binding as aliases of the types of `rsnetwork::bind`, on the socket of
   each connection of the core.
6. Mount a handler on an exchange of the server. Use `Exchange::mount(&adapter, &handler)` for an
   `http`-typed handler, and `Exchange::mount_tower(&adapter, &service, reader)` for a Tower
   service. A caller-driven host uses `server::Http::mount` and `mount_tower` instead: see
   [use your own event loop](tower.md#use-your-own-event-loop).

Before you claim that a Tower or axum application runs on a new binding, run it there. The
[compatibility lists](tower.md#compatibility) give the qualified middleware, and the Tokio-dependent
and hyper-dependent features with their refusals.

The Tokio binding names its clients so:

```rust
pub type Http1 = rsnetwork::bind::client::Http1<Socket<rsnetwork::client::Http1>>;
pub type Http2 = rsnetwork::bind::client::Http2<Socket<rsnetwork::client::Http2>>;
pub type Exchange = rsnetwork::bind::client::Exchange<Socket<rsnetwork::client::Http2>>;
```

Each type of `rsnetwork::bind` has `new(connection, stream, pools)`, which calls
`Transport::new`. For a Tower service, `reader` makes the `ReadBody` of the binding from the
`server::Incoming` body. Its `poll_part` calls `Incoming::poll_next(cx, timer)` with a timer that
it keeps between its polls.

`bind::Transport` has these items:

| Item | What the binding gives |
| --- | --- |
| `Connection` | The connection of the core, `C` |
| `Stream`, `new(connection, stream, pools)` | What the binding makes its socket from, for example a connected TCP stream of the runtime. `new` sets up the socket, and refuses with its `io::Error` |
| `connection()`, `connection_mut()` | The connection, for the calls that do not wait |
| `turn(call, state, hold)` | One turn with no wait and no waker. Give the connection the received bytes that it does not have yet, call `call(&mut connection, now)`, and move the output on the I/O path of the binding. Give `Turn::Done(value, interest)`, `Turn::Now` when bytes moved, or `Turn::Wait(interest)`. After the close of the socket, give `Done` with what `call` gives |
| `Interest` | What the connection waits for: the events of the socket, `Io::poll_verdict` when `Blocked::polls()` tells it, the wait of `Io::capacity_wait()`, and a deadline. Its `host::shared::Interest::covers(other)` tells whether a wait for it wakes at each event of `other`, or before it. Its `Default` has no event. Give it when the connection waits for no event: the call then refuses, or waits for another handle |
| `ready(cx, interest, timer, state)` | Make `cx` wake at each event of `interest`. When one is ready now, give the connection the bytes that came, and give `true`: the call then turns with them. Only one call of a connection waits for the socket at a time. It asks after a turn that waits, and again after each wake, before its next turn. `interest` is always that of its last turn, and no event was ready since that turn |
| `Call<T>` | The state of one call between its polls, for example a wait for a slot of the pool. Its `Default` is the state of a new call |
| `settle()` | Tell the connection which bytes the socket took since the last turn, with no wait, and give whether it took one. The default gives `false`, for a socket that learns them in its turn. `Exchange::delivery` calls it first |
| `Timer`, `expired(cx, deadline, timer)` | The timer of one call, and whether `deadline` came. Each call pins its timer, so a timer of the runtime that must not move can be it |
| `proceed(cx)` | One unit of the cooperative budget of the task, for a turn that does not wait. A runtime with no budget gives `Poll::Ready(())` |
| `now()` | The time now, on the clock of the connection |
| `close()` | Close the socket now, and give the output that did not go. The future ends after the close. After a clean release, the peer reads the end of the stream. Else the close resets |

`hold` tells the turn who moves the output of its call. With `Hold::Output`, no other call of the
connection waits, so the turn moves it. A socket that sends with no call, as a send queue does, can
then keep the value in `state` until the socket took that output. With `Hold::Never`, another call
waits. When `call` gives a value and queued output, give `Turn::Done(value, None)` at once, and do
not move that output: the shared record wakes the call that waits, and its next turn moves the
output of several calls together. The HTTP/2 client driver can also combine writes across streams.
`Hold::Owner` is the call of the owner of the I/O while no other call waits. Give a value at once,
as with `Hold::Never`. No call then waits for output to go. So when `call` gives no value and the
wait of the connection names only `Blocked::Input`, a turn whose output all went can give
`Turn::Wait` with no interest in that output. The next turn learns which bytes the socket took. A
binding can also treat `Hold::Owner` as `Hold::Never`, at the cost of one more turn or wake.
A socket that drops before the release of its connection resets the connection.

`bind::Share` has these items:

| Item | What the binding gives |
| --- | --- |
| `Shared<X>`, `share(value)` | A value under its lock, which each handle holds: for example `Arc<Mutex<X>>`, or `Rc<RefCell<X>>` for handles that stay on one thread. A clone is one more handle |
| `with(shared, f)` | Calls `f` with the value under its lock. No wait holds the lock: each call takes it for one turn |
| `Weak<X>`, `downgrade(shared)`, `upgrade(weak)` | A pointer that does not keep the value. The request body of an exchange holds it, because the exchange owns the connection |

Each call does at most 32 turns in one poll. Then it lets the other tasks of its thread run, and
goes on in its next poll. The response loop of a mount lets the other tasks run after each 32
regions of a body. A runtime with a cooperative budget also takes one unit of it through
`proceed`, at each turn that does not wait and at each region.

The [Tokio binding](tokio.md) implements these traits for `rsnetwork_tokio::Socket`. It gives a
mutex, the readiness of its socket, the slots of `host::Pools`, and its timer. The
[rsasync binding](rsasync.md) implements them for `rsnetwork_rsasync::Socket`. It gives a cell or
a mutex, the selected receive and the send queue of its stream, and the timers of its worker.

## Threads

A connection stays on the thread of its host, and it does not need `Send`. A binding that moves
connections between threads can do so: `Connection<Server>` and `Connection<Client>` are `Send`.

## Cancellation

Each awaited call of `rsnetwork::bind` keeps its state in the connection, not in its future. A
future that you drop changes nothing, and the next call goes on from the state of the connection.
To cancel work, drop or cancel its owner:

| Owner | Effect |
| --- | --- |
| A client exchange of HTTP/2 that drops before its end | Its stream resets with `CANCEL`, and the connection goes on |
| `bind::client::Http1::cancel` | Leaves the rest of the response body unread, as `client::Http1::cancel` does |
| A server exchange that drops, or `Exchange::cancel` | A response that is not finished is cancelled, so the client sees it incomplete |
| A client, or the last handle of a connection, that drops before its close | The connection resets |

## Tasks and cleanup

A binding creates no executor and detaches no work. It spawns its tasks on the runtime of the
application, owns them, and joins them. It drives each connection until `release()` gives its
result. `release()` takes no time, so drive the connection with a call that takes `now`, for
example `server::Http::request(now)` or `client::Http2::drive(now)`: else a linger or a deadline
never ends, and an HTTP/2 client does not answer the SETTINGS and PING of its server. The
[Tokio server](tokio.md#a-server-and-its-tasks) does so after its last request. At a shutdown, it calls `abandon()` and keeps each output region that the transport holds
until the transport completes it. A socket that closes before the release resets the connection,
so the peer cannot read the close as the end of the data. `host::Tcp::close` does so, and reports
the output that did not go.
