# Move QUIC datagrams through a UDP socket

A QUIC `Connection` of the core gives and takes datagrams, and owns no socket. The datagram path
moves them through a UDP socket that you own. On Linux and Windows it sends with segmentation
offload and receives with coalescing (GSO and GRO, USO and URO). It carries the ECN mark and the
local address of each datagram, reports a truncated receive, and sets the don't-fragment option for
path MTU discovery.

To run streams and datagrams of a protocol over QUIC on Tokio or rsasync, with no loop of your own,
see [run a protocol over QUIC](quic.md).

| Host | Type | Feature |
| --- | --- | --- |
| Caller-driven: your loop and your poller | `rsnetwork::host::udp::Udp` | `udp`, off by default |
| Tokio | `rsnetwork_tokio::udp::Udp` | on in `rsnetwork-tokio` |
| rsasync, local workers or movable pool | `rsnetwork_rsasync::quic::Socket<S>` | on in `rsnetwork-rsasync` |

On Linux, each of them can also take its datagrams from the network card with no network stack:
[serve QUIC and HTTP/3 with AF_XDP](xdp.md).

The QUIC calls of `host::udp`, `transmit` and `Received::packets`, also need the `tls` feature,
which is on by default. Without it, the socket sends and receives plain datagrams: build each
`Batch` from its bytes and a `drive::Endpoint`, the source, destination, mark, and segment size of
its datagrams.

The caller-driven and the Tokio socket run the same datagram code, the driver-free datagram I/O of
the runtime family (`rssocket::udp`), and neither starts a task or a thread. The rsasync socket
sends and receives through the driver of its worker, which reads and writes the same packet
metadata: see [on rsasync](#on-rsasync) and
[what each platform gives](platforms.md#what-each-platform-gives).

## Open the socket

1. Bind a `std::net::UdpSocket`. A server can bind the wildcard address, for example `0.0.0.0:443`.
2. On macOS, to send datagrams above 9,216 bytes, raise the send buffer of the socket first, for
   example with `socket2::Socket::set_send_buffer_size`. macOS refuses a datagram above the send
   buffer, which holds 9,216 bytes by default (`net.inet.udp.maxdgram`). Paths on the internet
   carry about 1,500 bytes, so most applications skip this step.
3. On Tokio, make the datagram socket with `Udp::new(socket)`, inside a runtime with I/O on. In
   your own loop, `Udp::new(&socket)` makes the state of your socket, and each later call takes the
   socket too. Both set the socket nonblocking, ask for the ECN mark and the local address of each
   received datagram, set don't-fragment, and turn on GRO or URO. They refuse with the `io::Error` of
   the first option that the socket refuses, and with `Unsupported` on a target with no datagram path.

## Send

`udp.transmit(&mut connection, &mut buffer, now)` asks the connection for its next batch: up to
the segment limit of the socket, 64 datagrams on Linux and Windows and 1 on macOS, in at most
`BATCH_BYTES_MAX` (65,507) bytes of `buffer`. It gives `None` when the connection has nothing to
send. Send each batch until `batch.remaining()` is empty, and then ask for the next one.

```rust
use rsnetwork::host::udp::BATCH_BYTES_MAX;
use rsnetwork::quic::Connection;
use rsnetwork::time::Instant;
use rsnetwork_tokio::udp::Udp;

/// Sends each datagram that `connection` has at `now`.
async fn send(udp: &mut Udp, connection: &mut Connection, now: Instant) -> std::io::Result<()> {
    let mut buffer = vec![0; BATCH_BYTES_MAX];
    while let Some(mut batch) = udp.path().transmit(connection, &mut buffer, now)? {
        while !batch.remaining().is_empty() {
            udp.send(&mut batch).await?;
        }
    }
    Ok(())
}
```

Each datagram goes from the local address of its path to the peer of its path. The source address
selects the interface, also for a link-local address with its zone. So a server on the wildcard
address replies from the address at which each datagram of the client arrived.

| Outcome of `send` | Meaning |
| --- | --- |
| `Ok(n)` | `n` datagrams went, and the batch moved past them. The rest of the batch waits for the next call |
| `Ok(0)`, the batch moved | The host refused the first datagram as larger than the path MTU, or on macOS than the send buffer. It did not go, and the report counts it as oversized. QUIC counts it as lost (RFC 8899) |
| `Err` of kind `WouldBlock` | Caller-driven only: the socket is full. Wait until it can write, and call again with the same batch |
| `Err`, other | The socket failed |

A batch borrows `buffer`. Keep the batch until it is empty, also across a wait: a datagram that the
batch drops never goes. On Tokio, dropping the future of `send` keeps the batch.

## Receive

`udp.recv(&mut region)` reads one receive into the capacity of `region`, a `WriteLoan`: one
datagram, or the datagrams of one coalesced receive. The capacity needs no initialized
byte, so nothing writes zeros first. The loan records the bytes of a complete receive only. 64 KiB
holds the largest receive.

```rust
use rsnetwork::buffer::{Backing, WriteLoan};
use rsnetwork::drive::Progress;
use rsnetwork::host::udp::Arrival;
use rsnetwork::quic::{Connection, Event};
use rsnetwork::time::Instant;
use rsnetwork_tokio::udp::Udp;

/// Gives one receive of `udp` to `connection`, and gives the events of the connection.
async fn receive(udp: &mut Udp, connection: &mut Connection, now: Instant) -> std::io::Result<Vec<Event>> {
    let mut region = WriteLoan::new(Vec::with_capacity(1 << 16));
    let Arrival::Received(received) = udp.recv(&mut region).await? else {
        // Truncated: the kernel discarded a part of the receive, and the loan recorded no byte.
        return Ok(Vec::new());
    };
    let cid_bytes = connection.local_cid().as_bytes().len();
    let (path, mut datagrams) = received.packets(Backing::from(region.into_inner()), cid_bytes)?;
    let mut events = Vec::new();
    loop {
        match connection.receive(&mut datagrams, path, now) {
            (Some(event), _) => events.push(event),
            (None, turn) if turn.progress == Progress::Pending => {}
            (None, _) => return Ok(events),
        }
    }
}
```

`received.packets` opens the bytes in place: the connection reads them from the region, with no
copy. The path of a receive is its local address, with the zone of a link-local
address, and its peer. A server gives this path to `Endpoint::route` to find the connection.

## The report

`udp.report()`, `udp.path().report()` on Tokio, or `socket.report()` on rsasync counts what the
socket did. Each count comes from the result of the kernel, so a segmented send and a coalesced
receive show that the offload ran:

| Field | Count |
| --- | --- |
| `offloaded_datagrams` | Datagrams sent in segmented sends (GSO, USO) |
| `emulated_datagrams` | Datagrams sent one at a time where a segmented send was not possible: a batch of several on macOS, and each send after the host refused segmentation |
| `plain_datagrams` | Datagrams sent alone |
| `coalesced_receives`, `coalesced_datagrams` | Receives with more than one datagram (GRO, URO), and their datagrams |
| `plain_receives` | Receives of one datagram |
| `unsized_receives` | The plain receives on Windows above 1,472 bytes: see [faulty network drivers](#faulty-network-drivers) |
| `truncated_receives` | Receives that did not fit |
| `oversized_datagrams` | Datagrams that the host refused as too large |

On macOS, each datagram goes alone and arrives alone: macOS has no segmentation offload. On Windows,
a network filter can [turn URO off](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/udp-rsc-offload),
and then each datagram arrives alone.

## Faulty network drivers

Some network drivers break an offload. rsnetwork finds two such faults while it runs:

- **A driver loses each datagram of a segmented send after the first one.** The acknowledgements of
  the peer show it, for each path of a connection. `connection.recovery().segmentation` is `Unknown`
  until the peer confirms such a datagram, and then `Capable`. After the loss of two batches it is
  `Failed`, and each datagram goes alone. Each probe and the handshake of a client go alone too, so
  the fault delays no connect.
- **A driver merges received datagrams and does not tell their size**, on Windows. The socket turns
  its coalesced receive off at the first receive above 1,472 bytes with no segment size. QUIC sends
  the lost data again. A jumbo datagram has the same effect.

## On rsasync

`rsnetwork_rsasync::quic::Socket<S>` is the socket of a QUIC endpoint on rsasync, with
`rsasync::local::UdpSocket` or `rsasync::movable::UdpSocket` as `S`. Its endpoint drives it: see
[run QUIC on rsasync](quic.md#run-quic-on-rsasync). It has no send and receive calls of its own.

- `Socket::bind(address, options).await` binds it, with the packet metadata, don't-fragment, and GRO
  or URO added to your `rsasync::driver::UdpOptions`. To send datagrams above 9,216 bytes on macOS,
  set `send_buffer` in the options.
- Each receive goes into a region of the pools of the endpoint, which the kernel writes and the
  transport opens in place, with no copy. The receive keeps its region while it waits.
- Each batch goes in one operation from the output region of the endpoint: one segmented send on
  Linux and Windows, and on macOS one datagram for each segment. The send holds the region until
  the kernel ends with it. This costs one small allocation, the count of the holders of the region,
  for each batch of up to 64 KiB, and no copy.

## On your own event loop

`host::udp::Udp` has the same calls with no `.await`: `udp.send(&socket, &mut batch)` and
`udp.recv(&socket, &mut region)`. They give `WouldBlock` when the socket cannot write or has no
datagram. Wait in your poller, and call again. For a send, call again with the same batch.

Each turn of your loop has this order:

1. Give each receive to `connection.receive`, and answer its events. The acknowledgement of the data
   then goes in the packet of your answer. With no answer, it goes after at most 20 ms.
2. Send until `transmit` gives `None`.
3. Call `connection.drive(now)` until it gives no event and no `Progress::Pending`. After a call of
   your application that writes, go back to step 2.
4. Wait for a datagram, for the deadline of the last `drive`, and for what its
   [`Progress`](drive.md#the-result-of-a-drive) names. When that deadline is `now`, output waits: go
   back to step 2 with no wait.

## Check the path

```sh
cargo xtask test -E 'binary(quic_udp) | binary(quic_udp_local) | binary(quic_udp_movable)'
```

These tests check the datagram path of each host:

- a wildcard server that replies from each destination
- the zone of a link-local destination, and a refused large datagram, on macOS
- a truncated receive, and a receive with no segment size on Windows
- a segmented batch with its marks and boundaries
- a bulk transfer that uses the offloads of the system
- each QUIC path test and [conformance cell](quic-conformance.md#use-the-suite-in-a-binding)
