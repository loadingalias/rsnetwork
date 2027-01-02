# Select the connection for a request

`rsnetwork::client::select::Selector` decides which connection carries a request. A request goes
on the connection that is expected to serve it soonest, among the candidates that your policy
allows. No protocol order is fixed. The selector has no I/O: your host makes the lookups and the
connections, and the selector tells it which candidates to start, and when.

The automatic client of a binding does each step below for you: see [the automatic
client](#the-automatic-client). To use one version only, see [choose a dedicated
client](#choose-a-dedicated-client).

## The automatic client

`rsnetwork::bind::auto::Client` is one request call over HTTP/1.1, HTTP/2, and HTTP/3. It holds a
pool and a selector, resolves the name, races QUIC and TCP with TLS, and puts the winner in the
pool. Each HTTP/2 connection owns a driver task. The client joins it at close.

On Tokio, use `rsnetwork_tokio::client::Client`. On rsasync, use
`rsnetwork_rsasync::client::Client<S>`, where the UDP socket `S` selects the mode: see
[the automatic client on rsasync](rsasync.md#the-automatic-client).
[Protocol selection](selection-example.md) is a complete program on each binding: it prints the
connection, the protocol, and the reason of each case.

1. Make a `Dialer` with a `Blocking` for the lookups and, for HTTP/3, a client QUIC endpoint.
   Give each client its own endpoint. Clones of the same client share it.
   With the `dns` feature, add a [stub resolver](dns.md) with `Dialer::with_resolver(resolver)`:
   then the HTTPS records of a name can give HTTP/3 on its first connection.
2. Make a `bind::auto::Config` with `Config::new(tls, budget)`: the TLS configuration with `h3` as
   its only protocol, and the [default limits](limits.md#default-limits). TCP offers `h2` and
   `http/1.1` with no entry in the list. To change the policy, the partition, or a limit, write it
   and take the rest with `..Config::new(tls, budget)`.
3. Make the client with `Client::new(dialer, config, pools)`. Clones share it.
4. For each request, make a [`Follow`](redirects.md) with its rules and marks, and call
   `send(follow, &mut operation)`. It gives a `Sent` with the calls of each client: `write`,
   `finish`, `response`, `next`, `read_into`, `collect`, and the others. `response` follows each
   redirect, and a failure before the head sends the request again when the rules allow it. When a
   pooled connection ends, or its server sends GOAWAY, before a byte of the request went, the
   request takes another connection, with each mark and each body. `report()` gives the report of
   the selection of the last attempt.
5. Call `close(drain)` at the end. At `drain`, the client closes the remaining HTTP/2 and HTTP/3
   connections in the pool. It then closes its QUIC endpoint and waits for the driver to stop.
   This also closes connections that left the pool after GOAWAY. An HTTP/1.1 request keeps its own deadline.

```rust,ignore
use rsnetwork::bind::auto::Config;
use rsnetwork::client::Operation;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::value::Scheme;
use rsnetwork_tokio::client::{Client, Dialer};
use rsnetwork_tokio::quic::Endpoint;
use rsnetwork_tokio::{Blocking, Clock};

let endpoint = Endpoint::client(std::net::UdpSocket::bind("0.0.0.0:0")?, pools.clone())?;
let dialer = Dialer::new(Blocking::new(jobs_max), Some(endpoint));
let client = Client::new(dialer, Config::new(tls, budget.clone()), pools)?;
let mut operation = Operation::new(Clock.deadline(Duration::from_secs(10)), work);
let follow = Follow::new(Rules::default(), Scheme::HTTPS, &request, (Body::Retained, Replay::Never), &budget)?;
let mut sent = client.send(follow, &mut operation).await?;
let head = sent.response().await?;
println!("{:?} because {:?}", sent.report().version, sent.report().reason);
```

With the `websocket` feature, `client.websocket(scheme, request, egress, &mut operation)` opens a
[WebSocket](websocket.md#open-a-socket) on a connection of the same pool, or on one of its own.

- A pooled connection that takes the request comes first. Before the client gives it, one turn
  with no wait reads what the peer sent, so a connection that the peer closed while it waited
  leaves the pool and serves no request.
- At most one race runs for an origin. A request of the same origin waits for its end, inside its
  deadline. A request waits for a stream of an HTTP/2 or HTTP/3 connection of its origin, and opens
  no second one. HTTP/1.1 opens a connection for each request in flight, up to the pool.
- With a stub resolver, each lookup of the client goes to it. On a direct `https` route, the
  HTTPS records of the name give the endpoints of the origin, as [HTTPS records](#https-records)
  says. When they have configurations for Encrypted Client Hello, the client
  [hides the name of the server](ech.md) from the network.
- The client follows at most 8 aliases in AliasMode (RFC 9460, section 10.2). The last name of the
  chain is an endpoint over TCP, after the endpoints of its records. After a longer chain, the
  client uses the addresses of the origin name. An alias to `.` gives no endpoint.
- The client learns HTTP/3 endpoints from `alt-svc` on direct HTTPS connections.
- The candidates come from the endpoints of the HTTPS records, the alternative of `alt-svc`, and
  then the addresses of the origin name over TCP, in this order of preference.
- After the lookup, an HTTP/2 or HTTP/3 connection of another name to one of the addresses serves
  the request when its certificate covers the name of the origin (`Pool::coalesce`). After a 421
  answer, that connection serves only its own name. The client gives the 421 to you.
- The client learns the path of each connection. It gives the QUIC statistics of an HTTP/3
  connection to `Selector::measured` at each release, and the time of each TCP connect one time.
  These learned times decide the order of the next plan: TCP is first while QUIC handshakes are
  slower, and the report gives `Reason::Measured`. A new network key starts with no learned state.
- When a TCP candidate wins, the QUIC attempt that started first goes on. Each later call of the
  client takes its end: a connection that completed joins the pool, and a failure keeps QUIC out.
  The handshake time that the client learns ends when the handshake completed, not at that call.
- `Config::resolve` gives fixed addresses for names, as `curl --resolve` does. A name with fixed
  addresses gets no HTTPS records. A name with no fixed addresses goes to the resolver of the host.
- The client is on the [supported platforms](platforms.md) only, as the QUIC endpoint is.

Not yet: the loss counts of TCP, which the bindings do not read, and a request that goes again
after a 421 answer. The client follows redirects and sends requests again as
[their page](redirects.md#on-the-automatic-client) says.

## Use the selector

1. Make one `Selector` and one [pool](pool.md) for each TLS configuration.
2. For each request, call `pooled` with no address. A report means that a pooled connection takes
   the request, with no handshake.
3. With `None`, resolve the endpoint. On a direct route, call `pooled` again with the addresses.
   An HTTP/2 or HTTP/3 connection of another name of the same server can then take the request.
4. With `None` again, call `plan` with the [services](#the-services) of the origin. Keep
   `plan.reason()`, and call `plan.race`.
5. Drive the race with `advance`, as in the [address race](establishment.md#drive-the-race-from-your-event-loop).
   An attempt completes after its handshake and its trust checks.
6. Call `finish` with the race and the version of the connection. It learns from the race, and
   gives the report. Put the connection in the pool.
7. Give each response head with an `alt-svc` field to `advertise`. At the release of a connection,
   give its round-trip time and its loss to `measured`.

A new origin has no learned state. QUIC starts first, and its handshake completes here:

```rust
use core::num::{NonZeroU64, NonZeroUsize};
use core::task::Poll;

use rsnetwork::capacity::{Budget, Permit};
use rsnetwork::client::Operation;
use rsnetwork::client::establish::{Candidate, ConnectError, Dial, Step, Transport};
use rsnetwork::client::pool::KeyExchange;
use rsnetwork::client::select::{Limits, Origin, Policy, Reason, Selector, Service, Versions};
use rsnetwork::message::Version;
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::value::{Authority, Scheme};

let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
let mut selector = Selector::new(Limits::default(), &budget)?;
let at = |ms: u64| Instant::new(ClockDomain::new(1, Suspend::Pauses), ms * 1_000_000);
let origin = Origin {
    scheme: Scheme::HTTPS,
    authority: Authority::new(b"example.com")?,
    partition: b"user-17",
    proxy: None,
    network: b"192.0.2.7",
};
let policy = Policy { versions: Versions::ALL, need: KeyExchange::Classical };
// The HTTPS record of the name offers each version at its address.
let addresses = ["192.0.2.1:443".parse()?];
let services = [Service { versions: Versions::ALL, addresses: &addresses }];
let plan = selector.plan(&origin, policy, &services, &Dial::default(), at(0), &budget)?;
let reason = plan.reason();

let work = NonZeroUsize::new(4).expect("not zero");
let mut operation = Operation::new(Deadline::at(at(5_000)), work);
let mut race = plan.race(&mut operation, at(0), &budget)?;
// The host starts each attempt, and gives its connection when its handshake completed.
let start = |candidate: &Candidate, place: Permit| Ok((*candidate, place));
let connected = |(candidate, _): &mut (Candidate, Permit)| Poll::Ready(Ok::<_, ConnectError>(candidate.transport));
let step = race.advance(at(0), start, connected)?;
assert!(matches!(step, Step::Connected(Transport::Quic)));
let (report, late) = selector.finish(&origin, reason, race, Version::Http3, at(30))?;
assert_eq!((report.version, report.reason), (Version::Http3, Reason::Unmeasured));
assert!(late.is_none());
```

The doctest of `client::select` runs this example. Use the clock of your binding for each time.

## The origin and the policy

The selector keeps its learned state for each `Origin`, and shares none between two of them.

| Field of `Origin` | Rule |
| --- | --- |
| `scheme` | Only direct `https` routes can use QUIC and HTTP/3 |
| `authority` | The host and the port of the origin |
| `proxy` | `None` for a direct route or `Some(id)` for the proxy in the [pool key](pool.md#the-key) |
| `partition` | The privacy partition of your application, as in the [pool key](pool.md#the-key) |
| `network` | At most 32 bytes that name the network, for example the local address and the interface. The selector compares them byte for byte. A new key starts with no learned state |

`Policy` holds the rules of your application for one request.

| Field of `Policy` | Rule |
| --- | --- |
| `versions` | The versions that the request can use. `Versions::ALL` allows each one. `Versions::only(Version::Http3)` requires one. `Versions::ALL.without(Version::Http2)` forbids one |
| `need` | The least key exchange that the request takes from a pooled connection, as in the [pool](pool.md#what-a-connection-must-have). With `KeyExchange::Hybrid`, no request goes as [early data](redirects.md#on-the-automatic-client) |

The TLS configuration sets the trust roots, client identity, key exchange and [cipher suites](tls.md#choose-cipher-suites).
Use one selector and one pool per configuration.

## The services

A `Service` gives the versions and addresses of one endpoint, including its port.
On a direct route, give the services in the order of your preference.

| Source | Service |
| --- | --- |
| The origin itself | `Versions::TCP`, with the addresses of its name. Put it last: it is the fallback |
| An HTTPS record of the name (RFC 9460) | The versions, the port, and the target that `select::records` reads, with the addresses of the target |
| The alternative from `Selector::alternative` | `Versions::only(Version::Http3)`, with the addresses of its host and its port |

When each HTTPS record has configurations for [Encrypted Client Hello](ech.md), give only the services
of the records (RFC 9848, section 5.1). `Candidate::service` is the index of the service of a
candidate, so that you can take the TLS configuration of that service.

On a direct `https` route, QUIC needs HTTP/3 in the policy and a service that offers HTTP/3.
A policy that requires HTTP/3 makes each direct `https` service a QUIC candidate.
The handshake must authenticate the origin even when a record points to a different server.

### Select a connection through a proxy

The automatic client uses a direct route by default. To change it, [set a proxy policy](proxies.md#choose-the-route-on-tokio).

If you drive the selector yourself, use the same route for lookup, connection setup and reuse.

1. Set `Origin::proxy` to `Some(proxy.id())` in the [pool key](pool.md#the-key) before the first pool lookup. Keep the origin authority.
2. Give `plan` only the addresses of the proxy. For `http`, offer `Versions::only(Version::Http11)`.
   For `https`, offer the versions that the host can use inside the tunnel, such as `Versions::TCP`.
3. After the connection succeeds, use `origin.key(report.version)` to insert it in the pool.

The selector ignores `alt-svc` on this route. It never starts QUIC.
If the policy requires HTTP/3, `plan` returns `Kind::Unsupported` before any attempt.

## The order of the candidates

| Learned state of the origin on its network | Order | Reason in the report |
| --- | --- | --- |
| Proxy route | TCP only | `Proxy` |
| The policy and the services allow one transport | That transport | `Only` |
| None | QUIC, then TCP, as in Happy Eyeballs version 3 | `Unmeasured` |
| The QUIC handshake time is not above the TCP time | QUIC, then TCP | `Measured` |
| The QUIC handshake time is above the TCP time | TCP, then QUIC | `Measured` |
| QUIC failed a short time before, and the policy allows TCP | TCP only | `Blocked` |

- In one transport, the addresses start in turns of their families, each family in its order.
  Each address counts one time.
- A candidate starts when the candidate before it has no result in its delay, or failed. Starts
  stay at least 10 ms apart.
- The delay after a candidate is the learned handshake time of its transport and four times its
  deviation, from 10 ms to 2 s. With no learned time, it is `Dial::delay`, 250 ms by default.
- The first candidate that completes its handshake and its trust checks wins. The race then
  drops each other attempt, but one [late QUIC attempt](#a-quic-attempt-that-completes-late).
- A QUIC time that is older than 5 minutes is no evidence for the order. The next new connection
  measures QUIC in first place again.

## The report

`pooled` and `finish` give a `Report`. Add `Reason::Proxy` to exhaustive matches on `reason`.

| Part | Meaning |
| --- | --- |
| `version` | The version of the connection |
| `peer` | The remote address of the connection, for example for a log. Through a SOCKS5 proxy with [local resolution](proxies.md), the automatic client gives the address of the origin. Through each other proxy, it is the address of the proxy |
| `selected` | `Selected::Pooled(id)`, or `Selected::New(address)` |
| `reason` | Why the selection gave this connection |
| `tried()` | Each candidate that started, with its `Outcome`: `Connected` with its time, `Failed` with its error, or `Unanswered` with its start |

| `Reason` | Meaning |
| --- | --- |
| `Proxy` | The proxy excludes HTTP/3. Check `selected` for a new or pooled connection |
| `Pooled` | A direct pooled connection took the request, with no handshake |
| `Only` | One transport was possible |
| `Unmeasured` | No learned state decided. QUIC was first, and it completed first |
| `Measured { quic, tcp }` | The learned handshake times put the transport of the connection first, and it completed first |
| `Raced` | The transport that was first had no result in its delay, or failed. The other transport completed first |
| `Blocked { until }` | QUIC failed on this network a short time before, for example because the network blocks UDP. No QUIC candidate started |

When a race fails, `advance` gives the error, and `race.candidates()` gives each candidate with
its outcome.

## Pooled connections

`pooled` looks for a connection of the request in each version that the route and policy allow.
With direct addresses, it then looks for an HTTP/2 or HTTP/3 connection of another name of the same server.
Your `covers` check gets each such connection: check its certificate against the name of the
request, as in [one connection for several names](pool.md#one-connection-for-several-names).

When the pool holds connections of both transports, the selector compares their learned paths. The
score of a path is its round-trip time divided by the part of its packets that arrive. A
connection on TCP comes first when the score of TCP is lower. With no such evidence, HTTP/3 comes
first, then HTTP/2, then HTTP/1.1. A connection that carries many requests thus comes before one
that carries one request.

## A QUIC attempt that completes late

When a TCP candidate wins while a QUIC attempt has no result, `finish` gives that attempt as a
`Late`. The race keeps at most one: the QUIC attempt that started first.

1. Drive the attempt to its end.
2. Call `Selector::late` with its start and its end.
3. If its connection completed, insert it in the pool, and release its exchange at once. It then
   serves a later request.

A completed attempt gives the selector the QUIC handshake time. A failed attempt keeps QUIC out,
as [blocked UDP](#blocked-udp) says. The attempt holds its place in the work of the operation
until you drop it.

## Blocked UDP

The first request on a network cannot know that the network blocks UDP. QUIC gets its delay, then
TCP starts and wins, and the report says `Raced`. When each QUIC attempt of the request failed,
the selector keeps QUIC out for 5 minutes. A new connection in that time starts TCP at once, and
its report says `Blocked`. After that time, a request tries QUIC first again. Each next failure
in a row doubles the time, at most 8 times.

A QUIC connection that completes ends the count. A policy that requires HTTP/3 always tries QUIC,
and gets the error of its last attempt.

## Trust failures

A trust failure never makes another candidate the selection. When an attempt fails with
`Kind::Trust`, the race ends with that error at once. No other candidate starts, and each pending
attempt drops. The selector learns nothing from it, so the next request tries the same order
again.

A server that rejects Encrypted Client Hello also gives `Kind::Trust`. Only this failure can have a
next attempt, [with the configuration that the server gave](ech.md#use-your-own-connections). The
automatic client makes it for you.

## Alternatives from `alt-svc`

`advertise` reads the values of the `alt-svc` field lines of one response head (RFC 7838). Call it
only for a response that has the field.

- The selector keeps the first alternative for `h3`, for the time of its `ma` parameter: 24 hours
  with no `ma`, and at most `Limits::idle`.
- A new field replaces the alternative. `clear`, or a field with no `h3` alternative, removes it.
- An alternative can name another host. Resolve that host, and connect to its addresses. The
  connection still authenticates as the origin, so check its certificate against the name of the
  origin.
- The selector ignores the field of an `http` origin.
- An alternative belongs to its origin, its partition, and its network key.

`alternative` gives the alternative until its lifetime ends: `host` is `None` for the host of the
origin.

## HTTPS records

With the `dns` feature, `select::records` reads the HTTPS records of a name, for example
[`Resolution::services`](dns.md#read-a-resolution).

| Result | Meaning |
| --- | --- |
| `Records::Alias(name)` | A record in AliasMode. Look up the HTTPS records and the addresses of `name` instead. Set a limit for the aliases that you follow |
| `Records::Endpoints(list)` | The endpoints of the records in ServiceMode that the client can use, the lowest priority first, at most 8 |

Each `Endpoint` has its `target` (`None` for the name of the record), its `port` (`None` for the
port of the origin), its `versions`, and its `ech`, the configurations for
[Encrypted Client Hello](ech.md#use-your-own-connections). A TCP protocol in the record gives
`Versions::TCP`, because TLS selects between HTTP/1.1 and HTTP/2. A record with a mandatory key that
the client does not know, or a mandatory `ech` that it cannot use, gives no endpoint. The address
hints have no effect: the addresses come from the lookup of the target.

## Limits

| Limit | Value | Meaning |
| --- | --- | --- |
| `Limits::origins` | 256 by default | The origins with learned state. One more origin replaces the one with the oldest use. The replacement looks at each origin one time |
| `Limits::idle` | 1 day by default | The time that the state of an origin stays after its last use |
| `Dial::addresses_max` | 16 by default | The candidates of one transport in one plan. The addresses of the least preferred services after them have no candidate |
| `Dial::delay` | 250 ms by default | The delay after a candidate with no learned handshake time (RFC 8305). Provisional |
| Delay floor and ceiling | 10 ms and 2 s | From Happy Eyeballs version 3 |
| Network key | 32 bytes | A longer key learns nothing |
| Retry time | 5 minutes, doubled at most 8 times | How long a QUIC failure keeps QUIC out, and how long a slower QUIC time keeps TCP first. Provisional |
| Late QUIC attempts | 1 for each race | The others drop at the win |

A provisional value has no measurement yet. `Selector::new` charges its table for
`Limits::origins` origins to the budget, and allocates it one time. Each origin charges the bytes
of its key and of its alternative. `len()` gives the origins with learned state.

## Choose a dedicated client

Use the selector when the origin and the network decide the version. Use a dedicated client when
your application decides it.

| Need | Use |
| --- | --- |
| The soonest connection among the versions that the origin offers | The automatic client, with `Versions::ALL` |
| One version, with pooled reuse and learned delays | The automatic client, with `Versions::only(version)` |
| One connection that you make and hold yourself | `client::Http1`, `client::Http2`, or `client::Http3` on your own socket: see [the clients](client.md) and [HTTP/3](http3.md#send-http3-requests-on-tokio) |

The dedicated clients make no selection. They have the same message, body, deadline, and trust
rules. Between HTTP/1.1 and HTTP/2 on one TCP candidate, `client::Http` takes the version that the
server selects with ALPN: see [let the server select the version](client.md#let-the-server-select-the-version).

## Errors

| Call | Refusal |
| --- | --- |
| `Client::send` of the automatic client | `Kind::Unsupported`: the name has no address, or no address answered. `Kind::Overload`: the budget refused, too many requests wait, or this host has no memory or no free descriptor for one more connection. Call again later, or with more capacity. `Kind::Deadline`: the deadline came. `Kind::Trust`: [a trust failure](#trust-failures), or the egress policy refused |
| `Selector::new` | `Kind::Overload`: the budget refused the table |
| `plan` | `Kind::Unsupported`: no address offers a version that the policy allows. `Kind::Overload`: the budget refused. `Kind::Misuse`: `Dial::delay` is below 10 ms |
| `Plan::race`, `Race::advance` | As the [address race](establishment.md#long-lived-responses-and-failures) refuses. A handshake failure is `ConnectError::Operation`, and a `Kind::Trust` failure ends the race |
| `finish` | `Kind::Misuse`: the race has no winner |
| `advertise`, `measured`, `late` | None. With no room in the budget, the selector learns nothing |
