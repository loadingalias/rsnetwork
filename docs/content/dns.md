# Resolve names with HTTPS records

The stub resolver asks recursive DNS servers that you choose for the addresses of a name and for
its HTTPS records (RFC 9460). An HTTPS record names the protocols of the origin (`alpn`), its port,
address hints, and its [ECH configurations](ech.md). Each answer has a TTL, and a bounded cache keeps it until
the TTL ends. The resolver is an engine with no socket and no clock. On Tokio and on rsasync, the binding
gives it sockets and time, so one call looks up a name: see
[look up a name on Tokio or rsasync](#look-up-a-name-on-tokio-or-rsasync). On another host, your
host opens its sockets, moves its datagrams, and gives it the time.

rsnetwork is in development. The resolver does no DNSSEC validation: trust the
servers that you configure, and the path to them.

To get addresses only, from the resolver of the operating system, see
[resolve a name on the host](resolver.md). That resolver gives no TTL and no HTTPS record.

## Prerequisites

- The `dns` feature of `rsnetwork`. It needs no TLS and no runtime.
- One to eight recursive servers, as socket addresses, for example the resolver of your network.
- A `dns::ChaCha20Rng` seeded in this process: `ChaCha20Rng::from_seed(seed)` with 32 random bytes
  from the operating system. It gives the ID and the source port of each query. The resolver refuses
  to draw from a copy of the process that a fork made.
- UDP sockets, and TCP for a cut answer. The `dns` feature of `rsnetwork-tokio` or
  `rsnetwork-rsasync` gives them on that runtime. On the caller-driven host, the `udp` and `tcp`
  features give `host::udp::Udp` and `host::Tcp`.

## Make a resolver

```rust
use rsnetwork::capacity::Budget;
use rsnetwork::dns::{ChaCha20Rng, Config, Limits, Resolver};

let budget = Budget::new(core::num::NonZeroU64::new(1 << 24).unwrap());
let servers = ["192.0.2.53:53".parse()?];
let mut resolver = Resolver::new(Config {
    servers: &servers,
    limits: Limits::DEFAULT,
    budget: &budget,
    entropy: ChaCha20Rng::from_seed([7; 32]),
})?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

A fixed seed replays a run, which a test needs. Seed each process of a service from the operating
system.

`Limits::DEFAULT` gives these bounds:

| Field | Default | Bounds |
| --- | --- | --- |
| `lookups` | 64 | Lookups at once. Each holds at most one UDP socket for each address family |
| `attempts` | 4 | Attempts of one question, each to the next server with a new ID |
| `retransmit` | 1 s | The wait for the first attempt. Each later attempt waits twice as long |
| `chain` | 8 | CNAME records that one question follows |
| `addresses` | 16 | Addresses that one resolution keeps |
| `cache_entries`, `cache_bytes` | 512, 1 MiB | Answers that the cache keeps, and their bytes |
| `ttl_max`, `negative_ttl_max` | 1 day, 1 hour | The longest time that the cache keeps an answer, and a negative answer |
| `udp_payload` | 1,232 | The UDP payload that a query offers, which no path fragments |

The resolver charges its lookup slots and its cache to the budget when you make it.
Up to 16 configured cache entries use a vector. Larger caches also reserve a keyed index and an expiry heap.
On a 64-bit host, allow 40 extra bytes per entry for these structures, or 20 KiB at the default limit.
If construction returns `Kind::Overload`, increase the budget or reduce the number of slots or entries.

Each resolution and each cached answer gives back its charge when it drops.
The cache charges the original response size even when it keeps only the validated addresses.
When space runs out, the cache removes expired answers first, then the answers that expire soonest.

## Look up a name on Tokio or rsasync

The `dns` feature of each binding gives a `dns::Resolver`: the resolver of the core with its
cache, which the tasks of the runtime share. `lookup(&name, records, deadline).await` does each
action of the lookup in the task of its caller. It binds a UDP socket for the address family of the
servers, sends each query, receives each answer, and asks again over TCP after a cut answer. No
other task runs. On Tokio:

```rust
use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64};
use core::time::Duration;

use rsnetwork::capacity::Budget;
use rsnetwork::dns::wire::NameBuf;
use rsnetwork::dns::{ChaCha20Rng, Config, Limits, Records};
use rsnetwork_tokio::dns::Resolver;
use rsnetwork_tokio::{Clock, Pools};

/// Gives the addresses and the ALPN names of `example.com`.
async fn look_up() -> Result<(), Box<dyn std::error::Error>> {
    let budget = Budget::new(NonZeroU64::new(1 << 24).ok_or("zero budget")?);
    let servers = ["192.0.2.53:53".parse()?];
    let slot = Layout::new::<[u8; 64 * 1024]>();
    let pools = Pools::new(&budget, NonZeroU32::new(16).ok_or("no slot")?, slot);
    let config = Config {
        servers: &servers,
        limits: Limits::DEFAULT,
        budget: &budget,
        entropy: ChaCha20Rng::try_generate()?,
    };
    let resolver = Resolver::new(config, pools)?;
    let name = NameBuf::from_ascii(b"example.com")?;
    let deadline = Clock.deadline(Duration::from_secs(5));
    let records = Records::AddressesAndHttps { port: 443 };
    let resolution = resolver.lookup(&name, records, deadline).await?;
    for address in resolution.addresses() {
        println!("{address}");
    }
    for service in resolution.services() {
        println!("priority {}: {:?}", service.priority, service.params().collect::<Vec<_>>());
    }
    Ok(())
}
```

- **Share it.** Clones share one resolver and its cache. On Tokio and on the movable pool of
  rsasync, a lookup is `Send`, so it can run in each task. On a local worker of rsasync, the
  resolver stays on its worker.
- **Pools.** The query sockets receive into the slots of `pools`, and a TCP connection takes its
  regions there too. Give slots of 64 KiB: on Linux, a socket of Tokio can coalesce answers into
  one receive of up to 64 KiB. A lookup that waits for an answer keeps one slot for each socket.
- **Cancel.** Drop the future of a lookup to cancel it: its sockets and its TCP connections close
  in the drop, and its slot is free for the next lookup.
- **Errors.** A lookup gives the errors of [the table below](#errors). It refuses with
  `Kind::Overload` when each of the `limits.lookups` slots is in use.
- **rsasync.** Use `rsnetwork_rsasync::dns::Resolver<S>`, where `S` is `rsasync::local::UdpSocket`
  or `rsasync::movable::UdpSocket`, with `rsnetwork_rsasync::Clock`. Call `lookup` in a task of a
  worker, or in the root of `Runtime::block_on`.

`rsnetwork-tokio/tests/dns.rs` and `rsnetwork-rsasync/tests/dns.rs` test these lookups.

## Run a lookup on your own loop

1. Call `resolver.lookup(&name, records, deadline, now)`. `name` is a `dns::wire::NameBuf`, for
   example `NameBuf::from_ascii(b"example.com")?`. `records` is `Records::Addresses` or
   `Records::AddressesAndHttps { port }`, with the port of the origin: the records of port 8443 are at
   `_8443._https.example.com`, and only those of port 443 are at the name itself (RFC 9460, section
   9.1). The cache answers each question that it holds, and the others go to the servers. After the
   addresses come, the HTTPS answer has at most 50 ms, as Happy Eyeballs version 3 (section 4.2)
   recommends. Then the lookup ends with the addresses and no HTTPS record.
2. Call `resolver.poll(now)` and do the action that it gives. Repeat until it gives `Wait`.
3. Give each datagram that a query socket receives to `resolver.receive(socket, peer, bytes, now)`,
   and poll again. At the deadline of `Wait`, poll again.

| Action | What the host does |
| --- | --- |
| `Open { socket, local }` | Bind a UDP socket to `local`: the unspecified address of its family and a port that the resolver drew. Give `Opened::Bound`, `Opened::PortInUse`, or `Opened::Failed` to `resolver.opened`. For a port in use, the resolver draws another port, at most 4 times |
| `Send { socket, peer, bytes }` | Send `bytes` as one datagram from the socket to `peer`. A send that fails is a lost datagram: the timer of the query sends again |
| `Connect { stream, peer, query }` | The server cut its UDP answer. Open a TCP connection to `peer`, and run `dns::Exchange::new(query, &budget)` on a `host::Connection` over it. At `Event::Answer`, give `exchange.answer()` to `resolver.receive_stream(stream, answer, now)`. If the connection fails, call `resolver.stream_failed(stream, now)` |
| `Close { socket }` | Close the socket |
| `Done { lookup, result }` | The lookup ended. Drop its TCP connections |
| `Wait { deadline }` | Wait for a datagram, a new lookup, or `deadline` |

A send or a connect borrows its query from the resolver: do it before the next call.
`resolver.cancel(lookup)` ends a lookup early. After its sockets close, it gives `Done` with what its
questions found, or with `Kind::Cancelled` when they found nothing.

`tests/dns_udp.rs` is a complete host in one thread: each query through `host::udp`, and a cut
answer through `dns::Exchange` on `host::Tcp`.

## Read a resolution

| Call | Gives |
| --- | --- |
| `exists()` | `false` when the name does not exist (NXDOMAIN). Then it has no address |
| `addresses()` | The IPv6 addresses, then the IPv4 addresses, each in the order of the answer, at most `limits.addresses`. Give them to [the address race](establishment.md) |
| `services()` | The HTTPS records, each a `dns::wire::Service`: its priority, its target, and its parameters (`Param::Alpn`, `Param::Port`, `Param::Ipv4Hint`, `Param::Ech`, `Param::Ipv6Hint`, and the others) |
| `expires()` | The time at which the first of its records expires |

A record set of HTTPS records with one record that is not valid gives no record at all, and the
addresses still resolve (RFC 9460, section 2.2). The parameters of an AliasMode record are not
read (section 2.4.2). The resolver gives an AliasMode record as it is: to use it, look up its
target with `port: 443`, because the target has no prefix for a port. `client::select::records`
reads the records as the endpoints of an origin: see
[HTTPS records](selection.md#https-records).

## What the resolver checks

- An answer counts only from the server, to the socket, with the ID, and for the question of its
  query. Each query has an ID, and each socket a port, from the generator.
- A query with no answer goes to the next server with a new ID, after its wait. A server failure
  (SERVFAIL, REFUSED, NOTIMP, FORMERR) asks the next server at once.
- A CNAME chain longer than `limits.chain` fails the question.
- The cache keeps a negative answer for the TTL of the SOA record of its zone, at most its
  minimum field (RFC 2308). An answer is gone at its TTL. A full cache drops its expired answers
  first, then the answers that expire first.
- `dns::wire::Message::parse` checks a whole message and allocates nothing. A name has at most 255
  bytes and follows at most 32 compression pointers.

## Errors

A failed lookup gives `Done` with an error of one of these kinds:

| Kind | Cause |
| --- | --- |
| `Deadline` | No server answered before the deadline of the lookup, or after the last attempt |
| `Unsupported` | Each server refused or failed the query, the host could not open a socket, or the TCP exchange failed |
| `Malformed` | The CNAME chain is longer than its bound, or each answer was not valid |
| `Overload` | Each lookup slot is in use, or the budget refused the memory |
| `Cancelled` | `resolver.cancel` ended the lookup before a question found an answer |
| `Misuse` | The generator was seeded in another process, or the configuration has no server or more than 8 |

A lookup whose address questions found nothing gives a resolution with no address, not an error.
