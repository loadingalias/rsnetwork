# Reuse connections with a pool

`rsnetwork::client::pool::Pool` decides which connection carries a request. It has no I/O. Your host
makes and closes each connection, and the pool holds the connections as values of your type.

rsnetwork is in development. The pool is a policy of the core, with its tests in
`tests/client_pool.rs`. The automatic client of a binding holds one:
see [the automatic client](selection.md#the-automatic-client). To select between the pooled
connections of several versions and a new connection, see
[select the connection for a request](selection.md).

## Use the pool

1. Make one pool for each TLS configuration. The trust roots, client identity, key exchange and [cipher suites](tls.md#choose-cipher-suites) apply to the whole pool.
2. For each request, call `acquire` with the key of the request.
3. If it gives `None`, make a connection. Call `evict`, and close the connection that it gives: a
   full pool then has a place. Give the new connection to `insert`, which counts the exchange of
   the request on it.
4. At the end of the exchange, call `release`. If the connection cannot carry another exchange,
   call `remove`.
5. Call `expire` at the time that `deadline` gives, and close each connection that it gives.

```rust
use core::num::{NonZeroU32, NonZeroU64};
use rsnetwork::capacity::Budget;
use rsnetwork::client::pool::{Key, KeyExchange, Limits, Pool};
use rsnetwork::message::Version;
use rsnetwork::time::{ClockDomain, Instant, Suspend};
use rsnetwork::value::{Authority, Scheme};

let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
let mut pool = Pool::new(Limits::default(), &budget)?;
let now = Instant::new(ClockDomain::new(1, Suspend::Pauses), 0);
let key = Key {
    scheme: Scheme::HTTPS,
    authority: Authority::new(b"example.com")?,
    version: Version::Http11,
    proxy: None,
    partition: b"user-17",
};
// The pool has no connection of this key: make one, and insert it with its first exchange.
assert!(pool.acquire(&key, KeyExchange::Hybrid, now).is_none());
let one = NonZeroU32::new(1).expect("not zero");
let id = pool
    .insert(&key, "192.0.2.1:443".parse()?, KeyExchange::Hybrid, one, "the connection", now)
    .map_err(|(error, _connection)| error)?;
assert_eq!(pool.get(id), Some(&mut "the connection"));
// The exchange ended, and the connection stays for the next request of the same key.
assert!(pool.release(id, now).is_none());
assert_eq!(pool.acquire(&key, KeyExchange::Hybrid, now), Some(id));
```

Use the clock of your binding for `now`, for example `Clock.now()`.

## The key

A request uses a connection only when each part of its `Key` is equal.

| Part | Rule |
| --- | --- |
| `scheme` | The scheme of the origin, with no regard to case. It gives the port when the authority has none: 443 for `https`, and 80 for `http` |
| `authority` | The host and the port of the origin. The case of a name has no meaning |
| `version` | The protocol of the connection: `Version::Http11`, `Http2`, or `Http3` |
| `proxy` | `None` for a direct route or `Some(id)` for one proxy configuration |
| `partition` | At most 32 bytes that your application selects, for example the principal or the site that the request acts for. The pool compares them byte for byte and gives them no meaning |

Two requests with different partitions never share a connection. So a connection that
authenticated one principal never serves another principal, when each principal has its partition.

One pool belongs to one origin TLS configuration.

For existing direct clients, add `proxy: None` to each `Key` and `select::Origin` literal.
With the [selector](selection.md#the-origin-and-the-policy), call `origin.key(version)` to keep the route when you insert a connection.

For a [proxy route](proxies.md), use `Some(proxy.id())`. Each clone keeps this ID.
If you supply your own proxy implementation, call `rsnetwork::client::proxy::Id::new()?` once per configuration.
Make a new ID if the proxy, its credentials, its trust rules or its resolution change.
The pool stores only the ID. Never put credentials in the partition.
`Id::new` returns `Kind::Overload` if the process runs out of IDs.

## What a connection must have

`acquire` gives the newest connection of the key that has each of these properties:

- It carries fewer exchanges than its capacity. Give 1 for HTTP/1.1, and the stream limit of the
  peer for HTTP/2 and HTTP/3. `set_capacity` changes it. Set 0 after a GOAWAY.
- Its key exchange is at least the `KeyExchange` that the request needs. A request that needs
  `KeyExchange::Hybrid` never gets a classical connection. `KeyExchange::from` maps the group of
  `Negotiated::group`.
- It is younger than `Limits::lifetime`.
- It is from after the last `retire`.

`peer(id)` gives the remote address of a connection. When the request has an
[egress policy](redirects.md#the-egress-policy), check this address with it. After a refusal, call
`release`: the connection stays for other requests.

`holds(&key, need, now)` gives `true` when a connection of the key has each property but a free
place: a request can wait for its place, as the automatic client does for HTTP/2 and HTTP/3.

## One connection for several names

A direct HTTP/2 or HTTP/3 connection can serve another name of the same server (RFC 9113, section 9.1.1).
For a proxy route, `coalesce` always returns `None`. The proxy address gives no evidence about the origin address.

On a direct route, call `coalesce` after `acquire` gives `None`.

```rust,ignore
let id = pool.coalesce(&key, &addresses, KeyExchange::Hybrid, now, |connection| {
    connection.negotiated(|evidence| {
        evidence.and_then(|evidence| evidence.peer).is_some_and(|peer| peer.covers("b.example"))
    })
});
```

The pool gives a connection only with each of these items:

- Each part of the key but the host is equal.
- The peer address of the connection is one of `addresses`, the addresses that the name of the
  request resolves to.
- Your check gives `true`. Check that the certificate of the connection is valid for the name of
  the request, with `tls::Peer::covers`. With [host trust](host-trust.md), it gives `false`.

When a server answers 421 (Misdirected Request), call `alone`. The connection then serves only its
own name. Send the request again on another connection.

The ORIGIN frame (RFC 8336) is not supported.

## Idle connections and cleanup

A connection with no exchange stays for `Limits::idle`. `deadline()` gives the time of the next
close, and `expire(now)` gives one connection to close for each call, or `None` when no close is
due. Call it again while it gives a connection and your turn has time. Each call is a bounded step,
also with thousands of idle connections. The pool starts no task and no timer.

When the pool holds `Limits::connections_max` connections, `evict()` gives the connection that has no
exchange for the longest time. The [automatic client](selection.md#the-automatic-client) calls it
before each new connection goes in, so idle connections never refuse a request to a new origin.

## Change the trust roots, the client identity, or the profile

Call `retire(drain)`, and make each new connection with the new configuration.

- No connection from before the call takes a new exchange.
- `expire` gives each connection with no exchange at once.
- `release` gives each other connection at the end of its last exchange.
- At `drain`, `expire` gives the connections that are still busy. Their close cuts their
  exchanges.

At the drain deadline, `deadline()` stays due until `expire` looked at each slot of the pool, 64
slots for each call.

## Limits

| Field of `Limits` | Default | Meaning |
| --- | --- | --- |
| `connections_max` | 256 | The connections that the pool holds. `evict` makes room with the connection that has no exchange for the longest time. When each connection has an exchange, an insert refuses with `Kind::Overload`, and gives the connection back |
| `idle` | 90 s | The time that a connection with no exchange stays |
| `lifetime` | None | The age after which a connection takes no new exchange. Set it when the addresses of a name change, for example behind a load balancer |

`Pool::new` charges its tables for `connections_max` connections to the budget, and allocates them
one time. Each insert charges the bytes of its key. A lookup allocates nothing.

## A connection that the peer closes

The pool does not read your sockets. While a connection has no exchange, keep a receive on its
transport. When bytes or the end of the peer arrive, give them to the connection, call `advance`,
and read `release()`. When it gives an end, `remove` the connection, so no request gets it.

## Errors

| Call | Refusal |
| --- | --- |
| `Pool::new` | `Kind::Overload`: the budget refused the tables |
| `insert` | `Kind::Overload`: the pool is full, or the budget refused the key. `Kind::Misuse`: the key has no port, a scheme above 255 bytes, or a partition above 32 bytes. Each refusal gives the connection back |
| `acquire`, `coalesce` | `None` for a key that `insert` refuses |
| `get`, `release`, `remove` | `None` for the ID of a connection that left the pool |
