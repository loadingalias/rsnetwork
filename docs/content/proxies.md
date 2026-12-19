# Use an HTTP proxy

The client connects directly by default. Supply a policy to choose an HTTP proxy for each request.
The client reads no proxy environment variables. On a proxy route, the host resolves the proxy name.
The proxy resolves the origin name.

| Destination | What the proxy receives | What the origin receives |
| --- | --- | --- |
| HTTP | An HTTP/1.1 request with an absolute target, such as `GET http://example.test/a?x=1 HTTP/1.1` | The request that the proxy forwards |
| HTTPS | An HTTP/1.1 CONNECT request for the origin host and port | TLS with HTTP/1.1 or HTTP/2 inside the tunnel |
| TLS byte stream | The same CONNECT request | TLS with the application protocol |

A proxy can read a forwarded HTTP request. TLS to the proxy protects only that link.
For a tunnel, the client checks the origin certificate under the origin's own trust rules.
HTTP/3 cannot use these routes. A policy that requires HTTP/3 gets `Kind::Unsupported`.

## Choose the route on Tokio

Start with the [automatic client](selection.md#the-automatic-client), a [budget](limits.md) and the proxy endpoint.
Supply an explicit nonzero port. Use a separate [TLS client configuration](tls.md#configure-each-end) for the proxy.
Keep the origin trust rules in the automatic client's configuration.

This excerpt uses the proxy for one exact authority. Other authorities use a direct connection.
Supply the proxy's `user` and `password` as byte slices, or replace `Some(...)` with `None` for an unauthenticated proxy.

```rust,ignore
use rsnetwork::client::proxy::{Basic, Proxy, Transport};
use rsnetwork::value::Authority;
use std::sync::Arc;

let proxy = Proxy::new(
    Authority::new(b"proxy.test:8443")?,
    Transport::Tls(proxy_tls),
    Some(Basic::new(user, password)),
    &budget,
)?;
let client = client.with_proxy_policy(Arc::new(move |_, authority| {
    Ok((authority.as_bytes() == b"unresolved.invalid").then(|| proxy.clone()))
}));
```

1. Return `Ok(Some(proxy.clone()))` for a proxy route or `Ok(None)` for a direct route. Return an error to refuse the request.
2. Start one [operation](establishment.md) before lookup. Call `client.send(scheme, &request, &mut operation).await`.
3. Check `sent.report().reason`. A proxy route gives `Reason::Proxy`, including on reuse.
4. Read the response. For each [redirect](redirects.md), call `send` again with the new target and the same operation.
5. Drop the exchange after use. Call `client.close(drain).await` when the client and its clones finish.

The client asks the policy before each pool lookup for a new request. A clone of a proxy keeps its [pool identity](pool.md#the-key).
Make a new proxy when its endpoint, credentials or trust rules change. The new route cannot reuse the old connections.

## Supply credentials

Give credentials to `Proxy::new`. Remove any `proxy-authorization` field from application requests and trailers.
The HTTP clients refuse that field on every route. Only the forward request or CONNECT carries the generated field.
The client clears its temporary credential bytes after use.

`Basic::new` requires TLS to the proxy. User names cannot contain a colon. Neither input can contain ASCII control bytes.
For a plaintext TCP connection, use `Transport::Plain`. Basic on that link requires explicit consent with `Basic::new(user, password).allow_plaintext()`.
Anyone who can read that link can read the credentials, even if the origin uses HTTPS.

## Drive an HTTP connection yourself

1. Apply your policy to the scheme and authority. On a proxy route, connect to `proxy.endpoint()` within the operation deadline.
2. With the default `tls` feature, call `proxy.http((scheme, authority), &origin_tls, versions, (limits, tls_limits), deadline, &budget)`.
3. Drive [`Http::version`](client.md#let-the-server-select-the-version) with the proxy socket. Give the selected client the origin authority and an origin-form target.
4. Keep a tunnel for its original host and port only. For a new destination, select the route again.
5. Use [the normal close procedure](caller-driven.md) and release each connection.

The client adds the scheme and authority for HTTP forwarding. For `OPTIONS *`, it sends an absolute target with an empty path.
Without the `tls` feature, use `proxy.forward(limits, clock, &budget)` for an HTTP origin and a plaintext proxy.
If you own the [selector](selection.md#select-a-connection-through-an-http-proxy), set `Origin::proxy` to `Some(proxy.id())`.

## Connect a TLS stream

Use `proxy.stream(authority, &origin_tls, (http_limits, stream_limits), deadline, &budget)` with the `tls` feature.
Give the origin port in the authority. CONNECT uses port 443 if you omit it.
Use the deadline from before the proxy lookup. The shorter of that deadline and the stream handshake timeout applies.

Drive the [TLS stream](tls-stream.md) over the proxy socket.
On Tokio, bind it with `rsnetwork_tokio::tls::Stream::new(stream, tcp, pools)` and await `handshake()`.
The negotiated protocol belongs to the origin. With a TLS proxy, `sent()` counts bytes only after the transport accepts complete records at both layers.
Call `close().await` to send both TLS close messages.

## Handle a refusal

Compare the error with the constants in `rsnetwork::client::proxy`. A refusal never selects a direct route.

| Result | Action |
| --- | --- |
| `AUTHENTICATION_REQUIRED` | The proxy returned 407. Check the proxy credentials before a new attempt. |
| `PROXY_TRUST` | Check the proxy name and trust roots. Keep TLS enabled. |
| Other certificate failure with `Kind::Trust` inside the tunnel | Check the origin name and trust roots. |
| `SETUP_DEADLINE` | The proxy setup exceeded its deadline. End the operation. |
| `Kind::Misuse` | Check the endpoint, Basic settings, target, authority and application fields. |
| `Kind::Overload` | Check the head limit and the budget for the CONNECT request and each TLS layer. |

## Run the loopback examples

From the repository root on macOS (aarch64), run the caller-driven and Tokio proxy tests.
The tests start their own peers. They need no external proxy or credentials.

```sh
cargo xtask test -E 'test(proxy::) & (binary(client_alpn) | binary(=auto))'
```

The origin capture checks that the proxy credentials stay out of the tunnel and the redirected request.
The Tokio tests use both the current-thread and multi-thread runtimes.
