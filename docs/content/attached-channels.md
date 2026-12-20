# Send sealed bytes on an attached channel

An attached channel is a reliable, ordered byte stream for bulk payloads that your application
sealed before: it encrypted and authenticated them under its own keys. The channel adds no second
encryption pass. It is attached to an authenticated QUIC connection, its parent, which carries the
final size, the reset, and the read point of the channel.

**A channel has no transport confidentiality.** Each observer of its path reads its bytes. Send
only sealed payloads on it. A channel is never selected for you, and rsnetwork never reports it as
encrypted transport.

rsnetwork is in development and has no release. The channel has run evidence on the caller-driven
host in memory, on macOS (aarch64). rsnetwork has no path of a form yet: your code moves the bytes
in order between `output` and `input`. The Tokio and rsasync bindings have no channel type. The
wire format on this page is provisional.

## Prerequisites

- A `quic::Connection` after its handshake, the parent: see [run QUIC](quic.md). Both ends set
  `quic::Limits::attached_channels_max`. It is `None` by default, which turns attached channels
  off.
- Payloads that your application seals: see [seal each frame](#seal-each-frame).
- A path that moves the bytes of the channel in order.
- A budget for the two queues of each channel: see [limits](limits.md).

## Open a channel and send

The end that opens the channel gets its identifier. The path of the form names that identifier to
the other end, which accepts it. `PayloadsSealed` is your declaration that each payload is sealed.

```rust
use core::num::NonZeroUsize;

use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::quic::Connection;
use rsnetwork::quic::attached::{Channel, Form, Outcome, Part, PayloadsSealed};

/// Opens a channel on `parent`, and queues `sealed`, the frames that the application sealed.
fn send(parent: &mut Connection, sealed: &Lease, budget: &Budget) -> Result<Channel, Error> {
    let queue = NonZeroUsize::new(16).expect("not zero");
    let mut channel = Channel::open(parent, PayloadsSealed, Form::Tcp, queue, budget)?;
    channel.write(sealed)?;
    channel.finish()?;
    // The parent tells the final size to the peer.
    channel.sync(parent)?;
    Ok(channel)
}

/// Reads the next frame of the peer. `verify` checks the tag of the application.
fn receive(
    channel: &mut Channel,
    parent: &mut Connection,
    verify: impl Fn(&[u8]) -> bool,
) -> Result<Option<Outcome>, Error> {
    let end = match channel.read() {
        Some(Part::Data(frame)) if verify(frame.bytes()) => None,
        Some(Part::Data(_)) => {
            channel.integrity_failed();
            Some(Outcome::Integrity)
        }
        Some(Part::End(outcome)) => Some(outcome),
        None => None,
    };
    channel.sync(parent)?;
    Ok(end)
}
```

In each turn of your loop:

1. Give each `quic::Event::Channel { channel, update }` of the parent to `update(update)` of the
   channel with that identifier.
2. Move the bytes: send each region of `output()` on the path, and give each received region to
   `input(data)` while `input_room()` is true.
3. Call `sync(&mut parent)` after each call that changes the channel, and after each event of the
   parent. Then send the datagrams of the parent.

The sender is complete only when `delivery()` gives `Outcome::Complete`: the consumer of the peer
read each byte up to the final size. A byte that the path delivered is not a byte that the peer
read.

## The calls

| Call | Result |
| --- | --- |
| `Channel::open(&mut parent, PayloadsSealed, form, queue, &budget)` | A new channel of this end. Each of its two queues holds `queue` regions |
| `Channel::accept(&mut parent, id, PayloadsSealed, form, queue, &budget)` | The channel `id` that the peer opened. The frames of the peer can come before this call. An identifier is used one time in a parent |
| `write(&data)` | Queues a view of your region, with no copy. When the queue is full, the write refuses with `Kind::Overload` and takes nothing: let the path take its output, and write again |
| `finish()` | Ends the bytes of this end. The parent tells their count to the peer as the final size. The channel still reads |
| `read()` | `Part::Data(view)`: the next bytes of the peer. `Part::End(outcome)` at the end. `None` when no part waits. Each call accepts the part before it: the read point passes that part |
| `integrity_failed()` | Reports that a tag of your application did not match. Both ends get `Outcome::Integrity`, and the part that you have is not accepted |
| `reset(code)` | Ends the channel early with the error code of your application. Both ends get `Outcome::Reset(code)` |
| `output()`, `input(data)`, `input_room()` | The calls of the path: the next region to send, the next received region, and whether the input queue has room |
| `update(update)` | Applies an update of a `quic::Event::Channel` |
| `sync(&mut parent)` | Gives the parent the final size, the read point, and an early end. Ends the channel when the parent ended |
| `written()`, `delivered()`, `delivery()` | The bytes that `write` took, the bytes that the consumer of the peer read, and the outcome of the sent bytes |
| `negotiated(&parent)` | The security evidence of the parent: see [the negotiated evidence](quic.md#read-the-negotiated-security-evidence). The channel has no identity of its own, and another connection refuses with `Kind::Misuse` |
| `protection()` | What the transport protects: see [protection](#protection) |
| `parent.retire()` | Ends each channel of the parent: see [the life of a channel](#the-life-of-a-channel) |

## Seal each frame

The transport does not keep the bytes of a channel secret, and the TCP form does not detect a
changed byte. Your framing does both:

1. Derive one key for each channel and each direction from the exporter of the parent: see
   [bind a proof to a TLS or QUIC connection](exporter.md). Put the identifier of the channel and
   the direction in the context. Use a label of your protocol. The exporter refuses the prefix
   `EXPERIMENTAL-rsnetwork-`, which rsnetwork keeps for its own channel keys.
2. Split the bytes into frames, and seal each frame with an authenticated cipher.
3. Make each tag cover the identifier of the channel and the position of its frame: the offset or
   the sequence number of the frame. Then a captured frame fails its tag at another position and
   on another channel.
4. Check the tag of each frame before the next `read()`. On a failure, call `integrity_failed()`,
   and use no byte of that frame.

The final size comes from the parent, which authenticates it. So a path that cuts the stream, or
adds bytes after its end, cannot make a channel complete. Bytes past the final size never reach
your code. When your code has more bytes than the final size, the channel ends with
`Outcome::Integrity`.

## The end of a channel

Each direction has its own end. `read()` gives the end of the bytes of the peer, and `delivery()`
gives the end of the bytes that this end sent. An early end is one outcome for both directions,
and a direction that completed before keeps `Complete`.

| Outcome | Cause |
| --- | --- |
| `Outcome::Complete` | For `read()`: your code read each byte up to the final size of the peer. For `delivery()`: the consumer of the peer read each byte that this end sent |
| `Outcome::Reset(code)` | An application reset the channel with this code: yours, or the peer's |
| `Outcome::ParentEnd` | The parent closed, or its owner retired it |
| `Outcome::Integrity` | An application reported a tag failure, or the final size is below the bytes that the consumer has. The bytes of the channel are not valid |
| `Outcome::Refused` | An end refused the channel, for example when its budget cannot pay for the queues |
| `Outcome::Partial` | The parent ended before the consumer of the peer read each byte that this end sent |

The two ends can have different outcomes when their ends cross, or when the parent fails before
it can tell the peer. Each end keeps its first outcome.

## The life of a channel

A channel does not outlive its parent, and it does not outlive the configuration that
authenticated its parent. A closed parent ends each of its channels. The owner of a parent calls
`parent.retire()` at each of these events:

- It retires the connection, for example in a drain.
- It reloads its trust anchors.
- It changes an identity, for example with `tls::ServerConfig::rotate`.

`retire()` ends each channel with `Outcome::ParentEnd` at both ends, or `Outcome::Partial` for a
sender with unread bytes. The parent then takes no channel. Its streams go on. rsnetwork does not
call `retire()` for you: a new configuration does not know the connections of the old one.

## Protection

`protection()` and `Form::protection()` state what the transport protects on the path. The parent
authenticates the final size, the reset, and the read point in each form.

| Form | Transport confidentiality | Transport integrity |
| --- | --- | --- |
| `Form::Tcp`, a TCP stream attached to the parent | None | None: only your tags detect a changed byte |
| `Form::Datagram`, side datagrams of the parent | None | A tag on each datagram. rsnetwork does not build this form yet |

## Limits

| Limit | Default | What it bounds |
| --- | --- | --- |
| `quic::Limits::attached_channels_max` | `None` | The channels that the peer has open at one time on this parent. `None` turns attached channels off, and `Some(0)` opens channels and takes none. An end opens at most as many channels as its peer offered. A channel gives its place back when each end has the final size and the last read point of the other, or the reset |
| `queue` of `open` and `accept` | None: you set it | The regions of each of the two queues of the channel, charged to its budget |
| The read-point step | 1 MiB | The bytes that the consumer reads between two read-point frames before the final size |

## Wire format

The format is provisional: rsnetwork can change it before it publishes a version. The code points
are random values with no registration (RFC 9000, section 22.1.2). Each integer is a QUIC
variable-length integer.

| Element | Code point | Fields |
| --- | --- | --- |
| Transport parameter | `0x17a7390f` | The most channels that the peer has open at one time |
| CHANNEL_FINAL_SIZE frame | `0x1b9ea9c8` | Channel ID, Final Size: the bytes that the sender of the frame gives to the channel |
| CHANNEL_RESET frame | `0x1b9ea9c9` | Channel ID, Outcome: 0 with an Error Code of the application, 1 for integrity, 2 for parent end, 3 for refused |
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

## Errors

| Cause | `Kind` | Reason |
| --- | --- | --- |
| An end did not offer attached channels | `Unsupported` | `the parent connection did not negotiate attached channels` |
| `open` at the limit of the peer | `Overload` | `the peer takes no more attached channels now` |
| `open` or `accept` after `retire()` | `Cancelled` | `the owner retired the parent connection` |
| `accept` of an identifier that the parent used before | `Misuse` | `the channel ended, or its identifier was used before` |
| `accept` at the limit of this end | `Overload` | `this end has its most attached channels of the peer` |
| The budget cannot pay | `Overload` | `the budget refused the state of an attached channel` |
| A write or a received region when the queue is full | `Overload` | `the output queue of the channel is full`, or `the input queue of the channel is full` |
| A write after `finish` | `Misuse` | `the channel has its final size` |
| A write or `finish` after the channel ended | `Partial` | `the channel ended before the end of its bytes` |
| A call with a connection that is not the parent | `Misuse` | `the connection is not the parent of the channel` |

No error shows the bytes of a channel.
