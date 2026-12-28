# Drive a protocol engine

The `rsnetwork::drive` module is the interface that each protocol engine of the core shares. A
host, such as a runtime binding or your own event loop, gives the engine its received bytes and
takes its output bytes. The engine does no I/O and keeps no socket or timer.

rsnetwork is in development. This module has the vocabulary and the queues of
the interface. The protocol engines that use it come in later releases.

## The model

An engine runs in drives. A drive is one bounded synchronous call. In each drive:

1. The host lends the engine its `Inbound` queue of received regions. The engine reads the bytes in
   place, with no copy.
2. The engine acknowledges the exact prefix that it consumed. Each byte after that prefix stays in
   the queue, at its address, for the next drive.
3. The engine pushes its output regions into its `Outbound` queue. The host takes them in order, several
   for one gather write, and reports the bytes that the transport accepted.
4. The drive gives a `Turn`: what the engine needs next, and its next deadline.

A region is a `Lease` from `rsnetwork::buffer`. Each holder of a region keeps its own view of the
backing: the queue, the transport, and a consumer of a body. The backing stays alive and charged
one time while any view of it lives. The last view releases it. A cancellation, a deadline, or a
close ends interest, but it does not release a region that the transport still holds. The host
keeps each `Output` until the transport gives its terminal event.

An engine keeps a received byte after the drive only through a `Lease` view of its backing, never
through a reference. Thus a pipelined request, a body suffix, an informational response, and the
bytes after an upgrade keep their owner across drives.

## Example

The code runs in a function that returns `Result<(), Box<dyn std::error::Error>>`. The module
documentation of `rsnetwork::drive` runs the same example as a test.

```rust
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU64, NonZeroUsize};

use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{Ecn, Endpoint, Inbound, Outbound, Received};

// One budget pays for each queue of the connection.
let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
let limit = NonZeroUsize::new(8).expect("not zero");

// The host receives a region and queues it for the engine.
let mut inbound = Inbound::new(limit, &budget)?;
let endpoint = Endpoint {
    peer: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 50_000)),
    local: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 8080)),
    ecn: Ecn::NotEct,
    segment: None,
};
let region = Lease::from(b"PING\r\nPI".to_vec());
inbound.push(Received { region, endpoint, capacity: 64 * 1024 }).expect("the queue has space");

// In a drive, the engine reads the bytes in place and consumes one complete line.
inbound.consume(6)?;
// The partial line stays, at its address in the same region, for the next drive.
assert_eq!(inbound.front().map(|received| received.region.bytes()), Some(&b"PI"[..]));

// The engine queues its output. The host sends it, and the transport accepts 3 bytes.
let mut outbound = Outbound::new(limit, &budget)?;
outbound.push(Lease::from(b"PONG\r\n".to_vec())).expect("the queue has space");
let output = outbound.submit().expect("an output is ready");
outbound.ack(output.id, 3)?;
// The next output is the rest of the same region, with no copy.
let rest = outbound.submit().expect("the rest is ready");
assert_eq!(rest.region.bytes(), b"G\r\n");
assert_eq!(rest.region.as_ptr(), output.region.as_ptr().wrapping_add(3));
```

## Received regions

A `Received` is one received region with its facts:

| Field | Meaning |
| --- | --- |
| `region` | The exact initialized bytes, as a `Lease`. A view of it keeps the backing alive |
| `endpoint` | An `Endpoint`: the `peer` address, the `local` address that the bytes came to, the `ecn` codepoint, and the `segment` size when one region holds several datagrams of one size (`None` for one datagram or a byte stream) |
| `capacity` | The bytes that the host can still admit after this region. An engine that grants receive credit as input arrives grants no more than this. The [HTTP/2 engine](http2.md#receive-credit) grants credit only for bytes that no consumer holds: the bytes that the consumer releases with `Connection::release`, padding, and discarded DATA |

`Inbound` holds the received regions that no drive consumed, in their order:

| Operation | Result |
| --- | --- |
| `Inbound::new(limit, &budget)` | A queue for at most `limit` regions. It charges their memory to `budget` and reserves it now, so a push never allocates. `Err` with `Kind::Overload`, and no allocation, if the budget or the memory refuses |
| `push(received)` | Adds the region after the others. `Err(received)` gives it back when the queue is full. The queue drops an empty region |
| `front()` | The front region, with the bytes that no drive consumed |
| `consume(len)` | Acknowledges that the engine consumed the first `len` bytes of the front region. The queue keeps a view of the bytes after them and drops a region with no byte left. `Err(AckError::TooLarge)` if `len` is more than the front region has. The queue does not change |
| `take_front()` | Removes the front region and gives exactly its unconsumed bytes, for example the bytes after an upgrade or a CONNECT head, to their new owner |
| `end()`, `ended()` | Records, or tells, that the transport gives no more bytes after the queued regions: the peer closed its side. An engine reads the queued regions first, and then sees the end |
| `truncate()` | Records an end that proves nothing, as of a TLS connection with no `close_notify`. A body that the close delimits then ends `Outcome::Truncated` |

## Output regions

`Outbound` holds the output regions that the transport has not accepted, in their order:

| Operation | Result |
| --- | --- |
| `Outbound::new(limit, &budget)` | A queue for at most `limit` regions, with their memory charged to `budget` and reserved. `Err` with `Kind::Overload`, and no allocation, if the budget or the memory refuses |
| `push(region)` | Adds the region after the others. It returns the region if the queue is full or the ending byte offset exceeds `u64`. The queue drops empty regions |
| `limit()`, `free()` | The most regions that the queue holds, and the number that it can take now |
| `submit()` | Offers the next region in stream order, after each offer before it. For one gather write, take several offers. It returns `None` when no region remains to offer |
| `ack(id, accepted)` | Acknowledges that the transport accepted the first `accepted` bytes of the offers through output `id`. After a gather write, name its last output. The next output gives the bytes after them, at the same address, with no copy |
| `admit(id)` | Records that the driver took the whole regions of the offers through output `id`. Returns the ending byte offset of the last one. The queue drops its leases of the regions and counts their bytes until `accept_through` reports them |
| `accept_through(end)` | Records the kernel-accepted prefix from the start of this queue, in bytes. The prefix can cross several regions. Repeated or older offsets add no bytes |
| `outstanding()` | Gives the total pending regions and bytes, the ID of the last offer, and the admitted regions and bytes within those totals. Its `unqueued_bytes` is 0: the `outstanding()` of a connection adds the bytes that its engine holds before the queue, for example TLS plaintext that waits for its seal |
| `accepted()` | The bytes that the transport accepted since the start of this queue: all (`bytes`), and only body bytes (`payload`). Both also grow inside a region, so two calls measure a slow peer. The body bytes of a region that also holds framing, as a batch of small HTTP/2 frames, count with its last bytes. TLS records count as framing |

Give `ack(id, 0)` when the transport refused the submission or accepted no byte. The bytes stay
in the queue for the next output.

An invalid report returns an `AckError` and preserves the queue.

| `AckError` | Cause |
| --- | --- |
| `Duplicate` | The host already reported the result of this offer, or a short count of an earlier offer took it back |
| `Unknown` | This queue has never issued the identifier. Use each identifier only on its own connection |
| `TooLarge` | The count exceeds the bytes of the offers, or the reported prefix exceeds the last admitted byte |
| `OutOfOrder` | A positive `ack` names an offer after a region that still awaits kernel acceptance |

If your binding matches every `AckError` variant, add a branch for `OutOfOrder`.
Report the earlier kernel progress before you acknowledge bytes from the later offer.

## The result of a drive

Each drive gives a `Turn`:

| Field | Meaning |
| --- | --- |
| `progress` | A `Progress`, below |
| `deadline` | The earliest deadline of the engine's timers, an `rsnetwork::time::Deadline`. Drive the engine again when it is reached, also if no input arrives. A new or earlier deadline replaces your wait on the same turn. A `Pending` turn can give none, because you drive again with no wait: the next turn gives it. The turn of `quic::Connection::receive` gives none: `drive` gives it, after the last `transmit`, in [this order](quic-datagrams.md#on-your-own-event-loop) |

| `Progress` | Next action of the host |
| --- | --- |
| `Blocked(Blocked::Input)` | Receive more bytes, then drive again |
| `Blocked(Blocked::Output)` | Acknowledge the outstanding output, then drive again |
| `Blocked(Blocked::InputOrOutput)` | Go on receiving. Acknowledge the outstanding output or receive more bytes, then drive again |
| `Blocked(Blocked::Capacity(n))` | Wait until the poll of `capacity_wait()` is ready, then drive again: see [wait for capacity](limits.md#wait-for-capacity). Without that poll, release `n` bytes of capacity, then drive again |
| `Blocked(Blocked::Streams)` | Close each HTTP/2 stream that a reset ended and whose handler ended, then drive again. See [handler slots](http2.md#handler-slots) |
| `Blocked(Blocked::Verdict)` | Wait until `poll_verdict` is ready, then drive again. See [host trust](host-trust.md#drive-the-connection-yourself) |
| `Blocked(Blocked::Parent { reads })` | Wait until `poll_verdict` is ready, and go on with the output. While `reads` is `true`, also receive. Then drive again. Only an [attached channel](attached-channels.md#drive-a-channel-yourself) gives it |
| `Pending` | The engine gave an event, or it stopped at a [turn limit](limits.md) with more work. Drive it again with no wait |
| `Terminal(Ok(()))` | The engine completed |
| `Terminal(Err(error))` | The engine failed. See [errors](errors.md) |

## Debug output

The `Debug` output of a `Received`, an `Inbound`, an `Outbound`, and an `Output` shows lengths,
counts, and identifiers. It shows no byte of a region, so a log line does not show a credential
or a body.
