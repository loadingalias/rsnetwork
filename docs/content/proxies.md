# Use a proxy

The client connects directly by default. Supply a policy to choose an HTTP proxy or a SOCKS5 proxy for each request.
The client reads no proxy environment variables by itself. To use them, [build the policy from the environment](#read-the-proxy-environment-variables).
HTTP/3 cannot use a proxy route, because no route carries UDP.

| Destination | What an HTTP proxy receives | What a SOCKS5 proxy receives | What the origin receives |
| --- | --- | --- | --- |
| HTTP | An HTTP/1.1 request with an absolute target, such as `GET http://example.test/a?x=1 HTTP/1.1` | A SOCKS5 `CONNECT` for the origin host and port | The HTTP/1.1 request, with an origin-form target through SOCKS5 |
| HTTPS | An HTTP/1.1 CONNECT request for the origin host and port | A SOCKS5 `CONNECT` | TLS with HTTP/1.1 or HTTP/2 inside the tunnel |
| TLS byte stream | The same CONNECT request | A SOCKS5 `CONNECT` | TLS with the application protocol |

An HTTP proxy can read a forwarded HTTP request, and so can a SOCKS5 proxy for an `http` origin. TLS to an HTTP proxy protects only that link.
For a tunnel, the client checks the origin certificate under the origin's own trust rules.
A policy that requires HTTP/3 gets `Kind::Unsupported` on a proxy route.

## Choose where names resolve

The host always resolves the proxy name. The route decides who resolves the origin name.

| Route | Origin name |
| --- | --- |
| HTTP proxy | The proxy resolves it. |
| SOCKS5 with `Resolution::Proxy` | The proxy resolves it. The client sends the name. curl calls this `socks5h`. |
| SOCKS5 with `Resolution::Local` | The client resolves it and sends the first address in resolver order. curl calls this `socks5`. |

An origin with an IP address in its authority needs no lookup on either route.
With `Resolution::Local`, a failure reply ends the attempt. The client does not try the next address.

## Choose the route on Tokio

Start with the [automatic client](selection.md#the-automatic-client), a [budget](limits.md) and the proxy endpoint.
Supply an explicit nonzero port. Use a separate [TLS client configuration](tls.md#configure-each-end) for an HTTPS proxy.
Keep the origin trust rules in the automatic client's configuration.

This excerpt uses an HTTP proxy for one exact authority. Other authorities use a direct connection.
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

For a SOCKS5 proxy, make the route with `Proxy::socks5` and give it to the policy in the same way:

```rust,ignore
use rsnetwork::client::proxy::socks::Login;
use rsnetwork::client::proxy::{Proxy, Resolution};

let proxy = Proxy::socks5(
    Authority::new(b"proxy.test:1080")?,
    Resolution::Proxy,
    Some(Login::plaintext(user, password)),
    &budget,
)?;
```

1. Return `Ok(Some(proxy.clone()))` for a proxy route or `Ok(None)` for a direct route. Return an error to refuse the request.
2. Start one [operation](establishment.md) before lookup. Call `client.send(follow, &mut operation).await` with the [`Follow`](redirects.md) of the request.
3. Check `sent.report().reason`. A proxy route gives `Reason::Proxy`, including on reuse.
4. Read the response. The client follows each [redirect](redirects.md#on-the-automatic-client), and asks the policy again for the new origin.
5. Drop the exchange after use. Call `client.close(drain).await` when the client and its clones finish.

The client asks the policy before each pool lookup for a new request. A clone of a proxy keeps its [pool identity](pool.md#the-key).
Make a new proxy when its endpoint, credentials, trust rules or resolution change. The new route cannot reuse the old connections.
The Tokio client looks up the origin name only for `Resolution::Local`.

## Read the proxy environment variables

`from_env` builds a policy from the variables that curl reads, under curl's rules. Pass the variables of the process explicitly:

```rust,ignore
use rsnetwork::client::proxy::{Plaintext, from_env};

let policy = from_env(std::env::vars_os(), Plaintext::Refuse, Some(&proxy_tls), &budget)?;
let client = client.with_proxy_policy(policy);
```

`proxy_tls` is the [TLS client configuration](tls.md#configure-each-end) for `https://` proxies. It is separate from the origin trust. Give `None` if no variable names an `https://` proxy.
The function parses each variable one time. Each request then reuses the same proxy and its pooled connections.

| Origin | Variables, in order |
| --- | --- |
| `http` | `http_proxy`, then `all_proxy`, then `ALL_PROXY`. `HTTP_PROXY` never counts. |
| `https` | `https_proxy`, then `HTTPS_PROXY`, then `all_proxy`, then `ALL_PROXY` |

An empty variable counts as unset. Names match exactly on each operating system, so set `http_proxy` in lowercase, also on Windows.
A CGI server sets `HTTP_PROXY` from a request field, so the uppercase name could let a request choose the proxy.

Each value has the form `[scheme://][user[:password]@]host[:port]`:

| Scheme | Route | Default port |
| --- | --- | --- |
| None, or `http` | HTTP proxy | 1080 |
| `https` | HTTP proxy over TLS, checked with `proxy_tls` | 443 |
| `socks5` | SOCKS5 with `Resolution::Local` | 1080 |
| `socks5h` | SOCKS5 with `Resolution::Proxy` | 1080 |

Encode `@` in a user name or password as `%40`, and `:` as `%3a`.
An `http`, `socks5` or `socks5h` URL with credentials needs `Plaintext::Allow`, because the credentials then cross the link in plaintext.
SOCKS4 and a SOCKS Unix socket path fail with `Kind::Unsupported`. Another scheme fails with `Kind::Misuse`. Each error names the variable, never its value.

`no_proxy`, then `NO_PROXY`, lists the hosts that connect directly, separated by commas:

- `*` as the whole value sends each host directly. Inside a list, `*` matches nothing.
- A name matches itself and each name below it. `example.com` and `.example.com` both match `example.com` and `www.example.com`, but not `nonexample.com`.
- Names match in any case. A trailing dot does not count. The port of the request does not count.
- An IP address matches exactly. Write IPv6 without brackets. With `/bits`, an address matches a network, such as `192.168.0.0/16`.
- Blanks around a comma do not count. The list ends at a blank that no comma follows. An entry with a port or with brackets matches nothing.

## Supply credentials

Give credentials to the proxy constructor. Remove any `proxy-authorization` field from application requests and trailers.
The HTTP clients refuse that field on every route.

For an HTTP proxy, only the forward request or CONNECT carries the generated field.
`Basic::new` requires TLS to the proxy. User names cannot contain a colon. Neither input can contain ASCII control bytes.
For a plaintext TCP connection, use `Transport::Plain`. Basic on that link requires explicit consent with `Basic::new(user, password).allow_plaintext()`.
Anyone who can read that link can read the credentials, even if the origin uses HTTPS.

SOCKS5 has no TLS, so its user name and password ([RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)) always cross the link in plaintext.
`Login::plaintext` is the only constructor, so the call states that exposure. Each part has 1 to 255 bytes.
With a login, the client offers no authentication and the user name and password. If the proxy selects no authentication, the login never goes.
The client clears its temporary credential bytes after use.

## Drive an HTTP connection yourself

1. Apply your policy to the scheme and authority. On a proxy route, resolve `proxy.endpoint()` and connect to it within the operation deadline.
2. If `proxy.resolution()` is `Resolution::Local` and the origin host is a name, resolve the origin name. Keep the first address as `address`. Otherwise, use `None`.
3. With the default `tls` feature, call `proxy.http((scheme, authority, address), &origin_tls, versions, (limits, tls_limits), deadline, &budget)`.
4. Drive [`Http::version`](client.md#let-the-server-select-the-version) with the proxy socket. It runs the SOCKS5 handshake, then the TLS handshake of an `https` origin.
5. Give the selected client the origin authority and an origin-form target.
6. Keep a tunnel for its original host and port only. For a new destination, select the route again.
7. Use [the normal close procedure](caller-driven.md) and release each connection.

The client adds the scheme and authority for HTTP forwarding. For `OPTIONS *`, it sends an absolute target with an empty path.
Without the `tls` feature, use `proxy.http1((authority, address), limits, deadline, &budget)` for an `http` origin through a plaintext HTTP proxy or a SOCKS5 proxy.
Through SOCKS5, `send` gives `false` until the tunnel opens. Wait as `wait()` says, and send again.
If you own the [selector](selection.md#select-a-connection-through-a-proxy), set `Origin::proxy` to `Some(proxy.id())`.

## Connect a TLS stream

Use `proxy.stream((authority, address), &origin_tls, (http_limits, stream_limits), deadline, &budget)` with the `tls` feature.
Give `address` as in the steps above. Give the origin port in the authority. The tunnel uses port 443 if you omit it.
Use the deadline from before the proxy lookup. The shorter of that deadline and the stream handshake timeout applies.

Drive the [TLS stream](tls-stream.md) over the proxy socket.
On Tokio, bind it with `rsnetwork_tokio::tls::Stream::new(stream, tcp, pools)` and await `handshake()`.
The negotiated protocol belongs to the origin. With a TLS proxy, `sent()` counts bytes only after the transport accepts complete records at both layers.
Call `close().await` to send the TLS close messages.

## Handle a refusal

Compare the error with the constants in `rsnetwork::client::proxy` and `rsnetwork::client::proxy::socks`. A refusal never selects a direct route.

| Result | Action |
| --- | --- |
| `AUTHENTICATION_REQUIRED` | The HTTP proxy returned 407. Check the proxy credentials before a new attempt. |
| `socks::NO_METHOD` | The SOCKS5 proxy accepted no offered method. Supply a `Login` if it requires one. |
| `socks::LOGIN_REFUSED` | The SOCKS5 proxy refused the user name and password. Check them before a new attempt. |
| `socks::NOT_ALLOWED` | The SOCKS5 proxy rules refuse this destination (reply 2). Do not retry it through this proxy. |
| `socks::SERVER_FAILURE`, `socks::NETWORK_UNREACHABLE`, `socks::HOST_UNREACHABLE`, `socks::CONNECTION_REFUSED`, `socks::TTL_EXPIRED` | The proxy could not reach the origin (replies 1, 3, 4, 5 and 6). Retry later or through another route. |
| `socks::COMMAND_NOT_SUPPORTED`, `socks::ADDRESS_NOT_SUPPORTED` | The proxy does not support `CONNECT` or the address type (replies 7 and 8). For reply 8 with `Resolution::Proxy`, try `Resolution::Local`. |
| `socks::UNASSIGNED_REPLY` | The proxy sent a reply code from 9 to 255. Check the proxy. |
| `PROXY_TRUST` | Check the HTTP proxy name and trust roots. Keep TLS enabled. |
| Other certificate failure with `Kind::Trust` inside the tunnel | Check the origin name and trust roots. |
| `SETUP_DEADLINE` | The proxy setup exceeded its deadline. End the operation. |
| `Kind::Malformed` | The proxy broke the protocol, for example with bytes before the next client message. |
| `Kind::Partial` | The proxy closed during its handshake. |
| `Kind::Misuse` or `Kind::Unsupported` that names a proxy variable | Correct that variable, or give `Plaintext::Allow` or `proxy_tls` as the error says. |
| `Kind::Misuse` | Check the endpoint, credentials, origin address, target, authority and application fields. |
| `Kind::Overload` | Check the head limit and the budget for the proxy messages and each TLS layer. |

## Run the loopback examples

From the repository root on macOS (aarch64), run the caller-driven and Tokio proxy tests.
The tests start their own peers. They need no external proxy or credentials.

```sh
cargo xtask test -E '(test(proxy::) | test(socks::) | test(environment::)) & (binary(client_alpn) | binary(=auto))'
```

The origin capture checks that the proxy credentials stay out of the tunnel and the redirected request.
The SOCKS5 tests check the bytes of each handshake form, each reply code, and the names that the client looks up.
The environment tests check each variable, URL form and `no_proxy` rule in the tables above.
`rsnetwork-tokio/tests/proxy/run.sh` runs the same client through Squid and Dante on an ephemeral Ubuntu 26.04 host. It changes `/etc/hosts`, so never run it on a workstation.
The Tokio tests use both the current-thread and multi-thread runtimes.
