# Send sealed bytes on an attached channel

An attached channel is a reliable, ordered byte stream for bulk payloads that your application
sealed before: it encrypted and authenticated them under its own keys. A channel has a TCP stream of
its own, and rsnetwork does not encrypt its bytes a second time. It is attached to an authenticated
QUIC connection, its parent, which carries the final size, the reset, and the read point of the
channel.

**A channel has no transport confidentiality and no transport integrity.** Each observer of its
path can read its bytes and change them. Send only sealed payloads on it. A channel is never selected
for you, and rsnetwork never reports it as encrypted transport.

rsnetwork is in development. The channels run on Tokio, in both modes of rsasync, and on the
caller-driven host, on the targets of [raw QUIC](quic.md). The wire format on this page is
provisional.

## Prerequisites

- A [QUIC connection](quic.md) between the two ends. Both ends set
  `quic::Limits::attached_channels_max`. It is `None` by default, which turns attached channels
  off.
- A TCP listener at the end that accepts channels: see
  [send the TCP stream to its parent](#send-the-tcp-stream-to-its-parent).
- Payloads that your application seals: see [seal each frame](#seal-each-frame).
- `Pools` for the TCP stream of each channel. Their budget pays for the state of the channel: see
  [limits](limits.md).

## Send on a channel

1. Connect a TCP stream to the listener of the peer.
2. Give it to `open_channel`, which proves the stream to the peer and gives the channel.
3. Tell the peer the identifier of the channel, for example on a stream of the connection.
4. Write the sealed frames, and call `finish`.
5. Keep your data until `delivery` gives `Outcome::Complete`.

`PayloadsSealed` is your declaration that each payload is sealed. This function runs on Tokio:

```rust
use core::net::SocketAddr;
use core::num::NonZeroUsize;

use rsnetwork::buffer::Lease;
use rsnetwork::quic::attached::{ChannelId, Outcome, PayloadsSealed};
use rsnetwork_tokio::Pools;
use rsnetwork_tokio::quic::Connection;
use tokio::net::TcpStream;

/// Sends `chunks` on a new channel of `connection`. `listener` is the TCP listener of the peer, and
/// `seal` seals the chunk at a position of a channel.
async fn upload(
    connection: &Connection,
    listener: SocketAddr,
    chunks: &[&[u8]],
    seal: impl Fn(ChannelId, usize, &[u8]) -> Lease,
    pools: Pools,
) -> Result<(), Box<dyn std::error::Error>> {
    let queue = NonZeroUsize::new(16).ok_or("the queue holds no region")?;
    let tcp = TcpStream::connect(listener).await?;
    let mut channel = connection.open_channel(tcp, PayloadsSealed, queue, pools).await?;
    // The peer accepts the channel by its identifier.
    let mut control = connection.open_uni().await?;
    let id = Lease::from(channel.id().get().to_be_bytes().to_vec());
    control.write(&id).await?;
    control.finish().await?;
    for (position, chunk) in chunks.iter().enumerate() {
        channel.write(&seal(channel.id(), position, chunk)).await?;
    }
    channel.finish().await?;
    match channel.delivery().await? {
        Outcome::Complete => Ok(()),
        outcome => Err(outcome.to_string().into()),
    }
}
```

`Outcome::Complete` means that the consumer of the peer read each byte. A byte that TCP delivered
is not a byte that the peer read.

## Receive on a channel

One loop attaches each accepted TCP stream to its connection. The code of a connection accepts a
channel by its identifier:

```rust
use core::num::NonZeroUsize;
use core::time::Duration;
use std::io;
use std::sync::Arc;

use rsnetwork::buffer::Buffer as _;
use rsnetwork::drive::Error;
use rsnetwork::quic::attached::{ChannelId, Outcome, Part, PayloadsSealed};
use rsnetwork_tokio::quic::{Connection, Endpoint};
use rsnetwork_tokio::{Clock, Pools};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Attaches each TCP stream of `listener` to the connection of `endpoint` that it proves.
async fn attach_each(listener: TcpListener, endpoint: Endpoint, pools: Pools) -> io::Result<()> {
    let queue = NonZeroUsize::new(16).ok_or(io::ErrorKind::InvalidInput)?;
    // At most 64 streams wait for their proof.
    let arriving = Arc::new(Semaphore::new(64));
    loop {
        let place = Arc::clone(&arriving).acquire_owned().await.map_err(io::Error::other)?;
        let (tcp, _) = listener.accept().await?;
        let (endpoint, pools) = (endpoint.clone(), pools.clone());
        tokio::spawn(async move {
            let deadline = Clock.deadline(Duration::from_secs(5));
            // A refusal closes the stream.
            let _attached = endpoint.attach(tcp, PayloadsSealed, queue, pools, deadline).await;
            drop(place);
        });
    }
}

/// Reads channel `id` of `connection` to its end. `open` takes the next bytes, opens each frame that
/// they complete, and gives `false` when a tag does not match.
async fn download(
    connection: &Connection,
    id: ChannelId,
    mut open: impl FnMut(&[u8]) -> bool,
) -> Result<Outcome, Error> {
    let mut channel = connection.accept_channel(id).await?;
    // This end sends no byte.
    channel.finish().await?;
    loop {
        match channel.next().await? {
            Part::Data(bytes) if open(bytes.bytes()) => {}
            Part::Data(_) => {
                channel.integrity_failed()?;
                return Ok(Outcome::Integrity);
            }
            Part::End(outcome) => return Ok(outcome),
        }
    }
}
```

- `attach` compares the proof in the first bytes of the stream with the proof that it derives from
  the connection. A stream that proves nothing holds its state until `deadline`, so bound the
  number of these tasks.
- `accept_channel` waits when the TCP stream did not come yet. When the peer ends the channel
  before that, it refuses with `Kind::Partial`. A TCP path can fail while the connection lives, so
  give this wait a limit with the timeout of your runtime.
- A part is not a frame: TCP can split and join your frames.
- Keep the connection open until the sender has its outcome. Your last read point goes to the sender
  in the parent, and a close of the parent discards it. The sender then gets `Outcome::Partial`, although
  you read each byte. For example, the sender ends a stream of the connection after `delivery`, and
  you wait for that end.

On rsasync, the calls are the same: `rsnetwork_rsasync::quic::Channel<S>` runs on the TCP stream of
the mode of `S`. Accept each stream with a listener of that mode.

## The calls

| Call | Result |
| --- | --- |
| `connection.open_channel(tcp, PayloadsSealed, queue, pools).await` | A new channel on `tcp`, a connected TCP stream. Its output queue holds `queue` regions |
| `endpoint.attach(tcp, PayloadsSealed, queue, pools, deadline).await` | Attaches `tcp`, an accepted TCP stream, to the connection that its first bytes prove |
| `connection.accept_channel(id).await` | The channel `id` that the peer opened. Each channel goes to one accept |
| `connection.endpoint()` | The endpoint of the connection, for a handler that calls `attach` |
| `connection.retire()` | Ends each channel of the connection: see [the life of a channel](#the-life-of-a-channel) |
| `channel.id()`, `channel.connection()` | The identifier, and the parent. The channel has no identity of its own: read the peer, the [negotiated evidence](quic.md#read-the-negotiated-security-evidence), and the exporter from the parent |
| `channel.write(&data).await` | Queues a view of your region, with no copy. Waits while the queue is full |
| `channel.finish().await` | Ends the bytes of this end, and waits until the TCP stream took each of them. The channel still reads |
| `channel.delivery().await` | The outcome of the bytes of this end |
| `channel.next().await` | `Part::Data(view)`: the next bytes of the peer. `Part::End(outcome)` at the end. Each call accepts the part before it |
| `channel.integrity_failed()` | Reports that a tag of your application did not match. Both ends get `Outcome::Integrity`, and the part that you have is not accepted |
| `channel.reset(code)` | Ends the channel early with the error code of your application. Both ends get `Outcome::Reset(code)` |
| `channel.written()`, `channel.delivered()` | The bytes that `write` took, and the bytes that the consumer of the peer read. The peer reports them in steps of 1 MiB, and at the end |
| `channel.zero_copy()` | The bytes of this end that the kernel released from [zero-copy sends](#send-with-no-copy) |

A channel moves its bytes only in its calls, and one task uses it at a time. To send in both
directions at the same time, open one channel for each direction: two ends that only write on one
channel can wait for each other.

A channel holds its connection open. A channel that drops resets each direction that did not
complete, with the code 0.

## Send with no copy

On Linux, a channel on a stream of rsasync uses zero-copy sends: the kernel sends the bytes from your
region. You set nothing. The channel copies on Tokio, on the caller-driven host, on macOS and Windows,
and to a loopback address. A channel on a movable stream also copies on
[epoll](platforms.md#io_uring-or-epoll). On io_uring, it copies when its task moved to another worker
and the kernel still keeps an earlier region.

- Write regions of 64 KiB or more. The channel copies a smaller region, because a copy then costs less
  CPU. Small regions that wait in the queue can reach this size together.
- The kernel keeps a region until the TCP of the peer acknowledged its bytes. The pool slot and the
  budget charge of the region stay in use until then.
- The kernel can lock at most `RLIMIT_MEMLOCK` bytes for the user of the process. The kernel sets 8 MiB,
  and a distribution can set more: `ulimit -l` shows the limit in KiB. When the kernel refuses a region
  for this limit, the channel copies that region and each later one.
- When you drop the runtime, it resets a stream whose bytes wait for an acknowledgement. Wait for
  `delivery` first, or end the runtime with `shutdown`, which waits for one grace period.

`channel.zero_copy()` tells what the kernel did. Both counts stay 0 on a channel that copies.

| Field | Meaning |
| --- | --- |
| `uncopied_bytes` | The bytes that the kernel sent with no copy. The true count can be higher |
| `copied_bytes` | The bytes of a zero-copy send that the kernel released with its copy flag. It copies, for example, when both ends are on one host. On a TCP stream, the flag does not prove a copy |

We sent 4 GiB five times in each form, from one thread to one thread, between two c8i.4xlarge hosts of
EC2 with Linux 7.0, `io_uring`, and an MTU of 1,500 bytes. The kernel sent 99.7% of the bytes of the
channel with no copy.

| Measure | Ordinary stream | Channel | Ratio, 95% interval |
| --- | --- | --- | --- |
| Goodput | 7.5 Gbit/s | 9.2 Gbit/s | 1.20 to 1.24 |
| Busy CPU time of the host that sends | 4.5 s | 1.8 s | 0.31 to 0.50 |
| Busy CPU time of the host that receives | 3.9 s | 1.6 s | 0.27 to 0.59 |

An ordinary stream encrypts each packet, and a channel does not. The CPU time of your seal is not in
these numbers.

## Seal each frame

The transport does not keep the bytes of a channel secret, and it does not detect a changed byte.
Your framing does both:

1. Derive one key for each channel and each direction from the exporter of the parent: see
   [bind a proof to a TLS or QUIC connection](exporter.md). Put the identifier of the channel and
   the direction in the context. Use a label of your protocol. The exporter refuses the prefix
   `EXPERIMENTAL-rsnetwork-`, which rsnetwork keeps for its own labels.
2. Split the bytes into frames, and seal each frame with an authenticated cipher.
3. Make each tag cover the identifier of the channel and the position of its frame: the offset or
   the sequence number of the frame. Then a captured frame fails its tag at another position and
   on another channel.
4. Check each frame that a part completes before the next `next()`. On a failure, call
   `integrity_failed()`, and use no byte of that frame.

The final size comes from the parent, which authenticates it. So a path that cuts the stream, or
adds bytes after its end, cannot make a channel complete. Bytes past the final size never reach
your code. When your code has more bytes than the final size, the channel ends with
`Outcome::Integrity`.

## The end of a channel

Each direction has its own end. `next()` gives the end of the bytes of the peer, and `delivery()`
gives the end of the bytes that this end sent. An early end is one outcome for both directions,
and a direction that completed before keeps `Complete`.

| Outcome | Cause |
| --- | --- |
| `Outcome::Complete` | For `next()`: your code read each byte up to the final size of the peer. For `delivery()`: the consumer of the peer read each byte that this end sent |
| `Outcome::Reset(code)` | An application reset the channel with this code: yours, or the peer's |
| `Outcome::ParentEnd` | The parent closed, or its owner retired it |
| `Outcome::Integrity` | An application reported a tag failure, or the final size is below the bytes that the consumer has. The bytes of the channel are not valid |
| `Outcome::Refused` | An end refused the channel, for example when its budget cannot pay for the queue |
| `Outcome::Partial` | The TCP stream closed before the final size, or the parent ended before the consumer of the peer read each byte that this end sent |
| `Outcome::PathFailed` | The TCP stream failed, for example with a reset, and no application reset the channel |

The two ends can have different outcomes when their ends cross, or when the parent fails before
it can tell the peer. Each end keeps its first outcome.

A failure of the TCP path does not end the parent. To send again, open a new channel on a new TCP
stream. It starts at byte 0, and `delivered()` of the failed channel tells what the peer read before.

## The life of a channel

A channel does not outlive its parent, and it does not outlive the configuration that
authenticated its parent. A closed parent ends each of its channels. The owner of a parent calls
`retire()` at each of these events:

- It retires the connection, for example in a drain.
- It reloads its trust anchors.
- It changes an identity, for example with `tls::ServerConfig::rotate`.

`retire()` ends each channel with `Outcome::ParentEnd` at both ends, or `Outcome::Partial` for a
sender with unread bytes. The parent then takes no channel. Its streams go on. rsnetwork does not
call `retire()` for you: a new configuration does not know the connections of the old one.

## Send the TCP stream to its parent

The first bytes of a TCP stream name one connection of one endpoint. So the stream must reach the
host and the worker that have that connection:

- **Several hosts.** A load balancer can send the UDP and the TCP traffic of one client to
  different hosts. Tell the client a TCP address of the host itself, on a stream of the connection.
- **Several workers.** Give each worker of
  [one address](quic.md#serve-one-address-on-several-workers) a TCP listener with a port of its own,
  and tell the client that port. A handler of `quic::Server` attaches each stream with
  `connection.endpoint().attach`.

When a stream reaches another endpoint, `attach` refuses there with `Kind::Trust` and resets the
stream. The end that opened the channel then gets `Outcome::PathFailed`. When a proxy on the path
closes the stream in place of the reset, that end gets `Outcome::Partial` after at most 1 second and
one round trip of the parent.

An end never half-closes the TCP stream, because a half-closed stream does not live long on many
paths. nginx closes both directions at the first half-close
[by default](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html#proxy_half_close). The
connection tracking of Linux forgets a half-closed stream after
[60 seconds with no traffic](https://www.kernel.org/doc/html/latest/networking/nf_conntrack-sysctl.html).

## Drive a channel yourself

On the caller-driven host, a channel is a `host::Connection<attached::Channel>`. `host::Tcp` moves
its bytes, as for [each other connection](caller-driven.md#bind-a-tcp-socket). The documentation of
`rsnetwork::quic::attached` has an example.

1. To open a channel, call `Channel::open(&mut parent, PayloadsSealed, queue, &budget)`, and connect
   a TCP stream for it.
2. To accept one, call `Channel::accept(deadline, &budget)` for each accepted TCP stream. Drive it
   until `parent()` names a connection ID. `quic::Endpoint::holder(cid)` gives the handle of the
   connection of a listener that has that ID. `quic::Connection::is_local_id(cid)` checks one
   connection.
3. Call `attach(&mut parent, PayloadsSealed, queue, &budget)` with that connection. It gives the
   identifier of the channel.
4. After each turn of a channel, call `sync(&mut parent)`, and send the datagrams of the parent.
5. When the wait is `Blocked::Parent`, also wait for `Io::poll_verdict(cx)`: the parent received a
   frame for the channel.

An application that waits for the stream of a channel calls `parent.expects_channel(id)` first. The
parent gives `quic::Event::ChannelEnded` when the peer ends that channel before its stream comes.

## Limits

| Limit | Default | What it bounds |
| --- | --- | --- |
| `quic::Limits::attached_channels_max` | `None` | The channels that the peer has open at one time on this connection. `None` turns attached channels off, and `Some(0)` opens channels and takes none. An end opens at most as many channels as its peer offered. A channel gives its place back when each end has the final size and the last read point of the other, or the reset. This end keeps state for at most two times this number |
| `queue` | None: you set it | The regions of the output queue of the channel, charged to its budget. The input queue holds one region, and the kernel holds the bytes after it |
| `deadline` of `attach` | None: you set it | The time that a TCP stream has to prove its channel |
| The read-point step | 1 MiB | The bytes that the consumer reads between two read-point frames before the final size |
| The wait for a final size | 1 second | The time between the end of a TCP stream and the final size of the peer |

## Wire format

The format is provisional: rsnetwork can change it before it publishes a version. The code points
are random values with no registration (RFC 9000, section 22.1.2). Each integer of a frame is a QUIC
variable-length integer.

| Element | Code point | Fields |
| --- | --- | --- |
| Transport parameter | `0x17a7390f` | The most channels that the peer has open at one time |
| CHANNEL_FINAL_SIZE frame | `0x1b9ea9c8` | Channel ID, Final Size: the bytes that the sender of the frame gives to the channel |
| CHANNEL_RESET frame | `0x1b9ea9c9` | Channel ID, Outcome: 0 with an Error Code of the application, 1 for integrity, 2 for parent end, 3 for refused, 4 for partial, 5 for a failed path |
| CHANNEL_READ_POINT frame | `0x1b9ea9ca` | Channel ID, Read Point: the bytes of the channel that the consumer of the sender of the frame read |

- Both ends send the transport parameter, or no end sends a frame. A frame from a peer that did
  not negotiate it closes the connection with `PROTOCOL_VIOLATION`.
- The frames go only in 1-RTT packets, and each one is ack-eliciting. A lost frame goes out again
  from the state of the channel then. A later frame replaces a lost read point before the final
  size.
- The lowest bit of a channel ID names the end that opened the channel: 0 for the client, and 1
  for the server. A frame can name a new channel of the peer.
- A final size that changes closes the connection with `FINAL_SIZE_ERROR`.
- The sender of the bytes completes when a read point names its final size.
- An end answers a CHANNEL_RESET frame with its own CHANNEL_RESET frame. Its final size and its last
  read point go before that frame when the peer did not acknowledge them.

The TCP stream of a channel starts with 61 bytes of the end that opened the channel, the
attachment. The bytes of the channel follow it:

| Bytes | Field |
| --- | --- |
| 1 | The length of the connection ID |
| 20 | A connection ID that the accepting end issued for the parent, with zeros after it |
| 8 | The channel ID, in network byte order |
| 32 | The proof: the exporter of the parent (RFC 8446, section 7.5) with the label `EXPERIMENTAL-rsnetwork-attached-tcp` and the 29 bytes before as its context |

- The accepting end derives the proof from its own end of the parent, and refuses another value.
- A channel ID attaches one TCP stream one time.
- An end closes the TCP stream only after each direction has its outcome.

## Errors

| Cause | `Kind` | Reason |
| --- | --- | --- |
| An end did not offer attached channels | `Unsupported` | `the parent connection did not negotiate attached channels` |
| `open_channel` at the limit of the peer | `Overload` | `the peer takes no more attached channels now` |
| A new channel after `retire()` | `Cancelled` | `the owner retired the parent connection` |
| The TCP stream refuses an option | `Unsupported` | `the TCP stream of an attached channel refused its options` |
| `attach`: the first bytes name no connection of the endpoint | `Trust` | `the attachment of the TCP stream names no connection of the QUIC endpoint` |
| `attach`: the proof is not of the connection that they name | `Trust` | `the attachment of the TCP stream names no channel of the parent` |
| `attach`: the first bytes did not come in time | `Deadline` | `the attachment of the TCP stream did not come before its deadline` |
| `attach`: the stream ended first | `Partial` | `the TCP stream ended before its attachment` |
| `attach` or `accept_channel` of a channel that ended, or that has its stream | `Partial` | `no TCP stream can attach to the channel: it ended, it has its stream, or this end opened it` |
| `attach` at the limit of this end | `Overload` | `this end has its most attached channels of the peer` |
| The budget cannot pay | `Overload` | `the budget refused the state of an attached channel` |
| A write after `finish` | `Misuse` | `the channel has its final size` |
| A write or a `finish` after the channel ended | `Partial` | `the channel ended before the end of its bytes`, or `the attached channel ended before its TCP stream took each byte` |
| Caller-driven: a write when the queue is full | `Overload` | `the output queue of the channel is full` |
| Caller-driven: a call before `attach` | `Misuse` | `the TCP stream has no channel: attach it first` |
| Caller-driven: a call with another connection | `Misuse` | `the connection is not the parent of the channel` |

No error shows the bytes of a channel.
