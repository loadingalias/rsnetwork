# Protocol selection

The example `selection` sends requests with the [automatic client](selection.md#the-automatic-client)
and prints the connection, the protocol, and the reason of each selection. It shows a pooled
connection, HTTP/3, HTTP/2, and HTTP/1.1, then blocked UDP, a slow QUIC path, a QUIC trust
failure, and the close of the client. It runs the same cases on the Tokio binding and on the local
workers of rsasync, and prints the same lines on each. It uses only the public API of
`rsnetwork`, of the binding, and of its runtime.

rsnetwork is in development and has no release. The tests run the example with Tokio and with
rsasync, on macOS aarch64 and on Linux x86_64 and aarch64.

## Prerequisites

- The nightly toolchain that rsnetwork pins, as for [the Tokio binding](tokio.md#prerequisites).
- Linux on x86_64 or aarch64, or macOS on aarch64: the targets of the automatic client. On another
  target, the example stops with an error that names these targets.
- A clone of the rsnetwork repository. The example takes its certificates from `tests/tls`: the
  root `ca.der`, the certificate of `server.test` that it signs, and the certificate of
  `rotated.test`. The example checks them with the clock of the system (`DefaultTimeProvider`).

## Run it

```sh
cargo run -p rsnetwork-tokio --example selection
cargo run -p rsnetwork-rsasync --example selection
```

Each case checks its outcome and prints one line. A case that does not get its outcome stops the
program with an error. The run takes about 10 seconds, because the cases wait for idle
connections to leave the pool and for QUIC attempts to end. The output of each binding is:

```text
first request: HTTP/2 on a new connection, because the policy and the origin allowed one transport only
next request: HTTP/2 on a pooled connection, because a pooled connection took the request with no handshake
after alt-svc: HTTP/3 on a new connection, because QUIC went first with no learned state, and completed first
HTTP/1.1 policy: HTTP/1.1 on a new connection, because the policy and the origin allowed one transport only
after the close: refused with Kind::Misuse
blocked UDP: HTTP/2 on a new connection, because the policy and the origin allowed one transport only
blocked UDP: HTTP/2 on a new connection, because the first transport had no result in its delay
blocked UDP: HTTP/2 on a new connection, because QUIC failed on this network a short time before
slow QUIC path: HTTP/2 on a new connection, because the policy and the origin allowed one transport only
slow QUIC path: HTTP/2 on a new connection, because the first transport had no result in its delay
slow QUIC path: HTTP/3 on a pooled connection, because a pooled connection took the request with no handshake
trust failure: HTTP/2 on a new connection, because the policy and the origin allowed one transport only
trust failure: refused with Kind::Trust
```

`cargo xtask test` also runs each example, as the test `each_case_gives_its_outcome`.

## The files

- `tests/selection/mod.rs` holds the cases, the client configuration, the request, and a relay
  that delays UDP datagrams. It is the same for each binding.
- `rsnetwork-tokio/examples/selection.rs` and `rsnetwork-rsasync/examples/selection.rs` give the
  binding: its runtime, a server, the client with its QUIC endpoint, a timer, and its clock.

The client is `Config::new(tls, budget)` with the [default limits](limits.md#default-limits). Each
case changes only the policy, the idle time of the pool, the patience of a QUIC handshake, and the
address of `server.test`:

```rust,ignore
Config {
    quic_limits: quic::Limits { handshake_timeout: patience, idle_timeout: Some(patience), ..quic::Limits::DEFAULT },
    pool: pool::Limits { idle: IDLE, ..pool::Limits::default() },
    policy: Policy { versions, need: KeyExchange::Classical },
    resolve: vec![(b"server.test".to_vec(), vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))])],
    ..Config::new(tls, budget)
}
```

Each server serves HTTP/1.1 and HTTP/2 over TLS on a TCP port, and HTTP/3 on a UDP port, with
`server::Limits::DEFAULT` and `quic::Settings::SERVER`. It advertises its HTTP/3 endpoint in
`alt-svc`, or another UDP port when a case gives one.

## What each case shows

| Case | What happens | Reason |
| --- | --- | --- |
| First request | The client knows no HTTP/3 endpoint of the origin, so TCP is the one transport. ALPN selects HTTP/2 | `Only` |
| Next request | The HTTP/2 connection of the first request takes it, with no handshake | `Pooled` |
| After `alt-svc` | The first response advertised HTTP/3. After the idle time, a new connection races QUIC first, and QUIC wins | `Unmeasured` |
| HTTP/1.1 policy | A client whose policy allows only HTTP/1.1 gets it from the same server | `Only` |
| After the close | `close` drained each connection, and the client refuses each later request | `Kind::Misuse` |
| Blocked UDP | `alt-svc` names a UDP port that never answers. TCP wins the race. After the QUIC attempt gives up (600 ms), QUIC stays out for the network, and no QUIC candidate starts | `Raced`, then `Blocked` |
| Slow QUIC path | A relay delays each QUIC datagram by 300 ms. TCP wins the race, the QUIC attempt goes on, and its connection joins the pool. The next request takes it | `Raced`, then `Pooled` on HTTP/3 |
| Trust failure | The HTTP/3 certificate names `rotated.test`. The request fails, and the client does not fall back to TCP, because a trust failure never permits a downgrade | `Kind::Trust` |

[Select the connection for a request](selection.md) gives each rule of the selection, the report,
and the learned state, including `Reason::Measured`, which a path with slower QUIC handshakes
gives after the client learns them.

## Shutdown

Each case closes its client with `close(deadline)`, which drains each connection, and then its
server. On rsasync, the shutdown of the runtime then finds no operation that still runs, and the
example checks it. The relay threads of the slow-path case end with the process.
