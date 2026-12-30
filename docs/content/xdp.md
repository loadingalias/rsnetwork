# Serve QUIC and HTTP/3 with AF_XDP on Linux

With AF_XDP, a server takes its datagrams from the network card before the network stack of Linux, and
sends small answers past it. In the tests below, a request for 1 KiB used 8% to 56% less CPU, and a
download of 1 MiB 1% to 13% less.

One worker on one CPU served HTTP/3 with TLS on an EC2 host, and h2load ran on a second host:

| Load | c8a (AMD Zen 5): requests/s | CPU for each request | c8g (Graviton4): requests/s | CPU for each request |
| --- | --- | --- | --- | --- |
| 200 connections, 1 KiB | 82,100 → 101,000 | -25% | 36,100 → 48,500 | -26% |
| 1,000 connections, 1 KiB | 69,400 → 76,600 | -13% | 31,900 → 34,600 | -8% |
| 100 connections with 10 requests each, 1 KiB | 87,700 → 188,000 | -56% | 75,200 → 104,200 | -29% |
| 8 connections, 1 MiB | 1,591 → 1,610 | -1% | 828 → 950 | -13% |

The first number is the UDP socket on io_uring, and the second one is the same server with AF_XDP.
Each value is the mean of five runs of 2026-12-30 on Linux 7.0, and the CPU time is that of the
whole host. Measure your own load before you select it.

## Before you start

- **The interface.** Its driver must run XDP programs itself. The tests ran on `ena`, the driver of
  EC2, with Linux 7.0, and on `veth` with Linux 6.1 and 7.0. An interface has one program, so it
  serves one local address and port.
- **The capabilities** `CAP_NET_RAW`, `CAP_NET_ADMIN`, and `CAP_BPF` of the process.
- **Memory:** 8.2 MiB for each receive queue, or 16.2 MiB with an MTU above 1,778, from the budget of
  the [pools](quic.md#prerequisites). The kernel locks all but 0.2 MiB. Give the process `CAP_IPC_LOCK`,
  or raise its limit (`LimitMEMLOCK=` in systemd).

Then set up the interface, here `eth0` for a server with four workers:

```sh
sudo ethtool -L eth0 combined 4
sudo ip link set dev eth0 mtu 1500
```

1. Give the interface one receive queue for each worker, up to the limit of its driver. `ena` runs a
   program with at most half of its queues (`ethtool -l eth0`).
2. Use an MTU that the driver takes with a program: at most 3,498 on `ena`. It also applies to the TCP
   connections of the interface.
3. When the interface has VLANs, turn off `rxvlan` with `ethtool -K`. Else the driver removes the tag,
   and the program takes the datagrams of each VLAN.

## On rsasync

Turn on the feature `xdp` of `rsnetwork-rsasync`. Then give the interface to the
[listener of `serve_all`](http3.md#serve-http3-on-rsasync):

```rust
use rsnetwork::host::udp::xdp::Interface;

let mut listener = Http3Listener::new(Settings::SERVER, udp, make);
listener.xdp = Some(Interface::attach("eth0", "192.0.2.1:443".parse()?)?);
```

- The server has the same address, or the wildcard address with the same port. The network stack then
  takes the datagrams for each other address.
- The local worker `i` takes the receive queue `i`. With fewer queues than workers, the first workers
  get each QUIC connection, and the others still serve TCP.
- The movable pool takes the queue 0, and the network stack takes the datagrams of each other queue.

For a protocol of your own over QUIC, give each worker a socket with `Socket::with_xdp`, as on Tokio.

## On Tokio

Turn on the feature `xdp` of `rsnetwork-tokio`. Then add the way past the network stack to the UDP
socket of the endpoint:

```rust
use core::net::SocketAddr;
use std::io;
use std::net::UdpSocket;

use rsnetwork::capacity::Budget;
use rsnetwork::host::udp::xdp::{Interface, Options};
use rsnetwork_tokio::udp::Udp;

/// The UDP socket of a server on `address`, an address of `eth0`, which takes the queue 0.
fn bind(address: SocketAddr, budget: &Budget) -> io::Result<Udp> {
    let interface = Interface::attach("eth0", address)?;
    let xdp = interface.bind(0, budget, Options::default())?;
    Udp::new(UdpSocket::bind(address)?)?.with_xdp(xdp)
}
```

Give this socket to `Endpoint::http3_server`, or to [each other start call](quic.md) of an endpoint. An
endpoint is one task, so it takes one queue. For more queues, clone the `Interface`, and start one
endpoint for each queue in [one group](quic.md#serve-one-address-on-several-workers).

In your own event loop, use [`host::udp::xdp`](quic-datagrams.md#on-your-own-event-loop) with no
runtime. The documentation of the module gives the steps.

## What the UDP socket still does

The UDP socket keeps the port, and each datagram arrives one time, in one of the two ways. The network
stack still gets each packet with a VLAN tag, with IP options, or with a fragment. It also sends these
batches:

- a batch of more than four datagrams to one peer, which costs less as one segmented send
- the first batch to each peer in each second, so the kernel finds the next router or neighbor
- a batch to a peer behind another interface

The firewall, the reverse-path filter, the traffic control, the connection tracking, and the packet
captures of the host do not see the other datagrams. Filter them before the host.

When the process ends, the program leaves the interface, and the network stack gets each datagram. `ena`
restarts its receive queues when a program comes or leaves. The host then loses each packet that arrives
in 3 to 5 ms, also of other connections, and TCP and QUIC send it again.

## Check that it runs

`Socket::xdp()` and `Udp::xdp()` give the counts of a queue. For a running server on `ena`, the count
of the driver must grow:

```sh
ethtool -S eth0 | grep xdp_redirect
```

## Errors

| Error | Cause and correction |
| --- | --- |
| `attach`: `Unsupported` | The driver runs no program, or none at this MTU or number of queues. The kernel log (`dmesg`) names the limit |
| `attach`: `ResourceBusy` | The interface has another program. `ip link show eth0` shows it |
| `attach` or `bind`: `PermissionDenied` | A capability is missing |
| `bind`: `ResourceBusy` | Another socket has the queue. The kernel frees a queue some milliseconds after the end of a process, so a fast restart can try again |
| `bind`: `InvalidInput` | The interface has no such queue, or the options are not valid |
| `bind`: "No buffer space available" | The limit of locked memory is too low |
| `with_xdp`: `InvalidInput` | The UDP socket has another port, or another address that is not the wildcard |

`serve_all` gives the causes of `bind` and `with_xdp` as an [`Error`](errors.md) with a text for each.
