# Hide the name of the server with Encrypted Client Hello

A TLS ClientHello shows the network the name of the server. With Encrypted Client Hello (ECH, RFC
9849), the client encrypts that name with a key that the server publishes. The network then sees
the public name of the key, for example the name of a hosting provider.

rsnetwork offers ECH as a client, over TCP and over QUIC, with the `tls` feature. A server of
rsnetwork does not accept it, so do not publish an ECH configuration for such a server.

## Use the automatic client

Give the [automatic client](selection.md#the-automatic-client) a [stub resolver](dns.md). No other
step is necessary. The client reads the `ech` parameter in the HTTPS records of the origin (RFC
9848), and offers ECH to each endpoint that has one. After the response, ask whether the server
accepted the offer:

```rust,ignore
let hidden = sent.negotiated(|facts| facts.is_some_and(|facts| facts.ech_accepted));
```

| Case | What the client does |
| --- | --- |
| Each endpoint in the records has `ech` | It connects to these endpoints only: not to the addresses of the origin name, and not to an `alt-svc` alternative |
| Some endpoints have no `ech`, or the origin has no HTTPS record | A connection can show the name |
| The records arrive more than 50 ms after the addresses | It connects without them, and shows the name |
| The client can use no configuration in the list | It connects with no offer. When the record makes `ech` mandatory, the endpoint gets no connection |
| The server rejects the offer, and proves its public name | It connects again to the same addresses, inside the same deadline and work. It uses the new configuration that the server sent. When the server sent none, ECH is off there, and it connects with no offer |
| The server rejects the new configuration and sends one more, or does not prove its public name | The request fails with `Kind::Trust` |

A name with fixed addresses in `Config::resolve`, and a route through a proxy, get no HTTPS records,
so they get no offer.

## Use your own connections

1. Get the list of configurations: `Endpoint::ech` of [`select::records`](selection.md#https-records),
   or `EchConfigListBytes::from_pem_slice` for a PEM file with an `ECHCONFIG` section.
2. Make the configuration of the connection with `ClientConfig::with_ech(list)`. It shares the
   sessions of the first configuration.
3. Connect with it, and read `Negotiated::ech_accepted`.
4. After a failure, call `ech_retry()` on that configuration. It gives the configuration of the next
   attempt after a rejected offer, and `None` after each other failure.

This function does steps 2 to 4 for a `connect` of your program, which makes one connection with the
configuration that it gets. It makes at most three connections:

```rust
use rsnetwork::drive::Error;
use rsnetwork::tls::ClientConfig;

async fn connect_hidden<T>(
    tls: &ClientConfig,
    list: &[u8],
    connect: impl AsyncFn(&ClientConfig) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut tls = tls.with_ech(list)?;
    loop {
        match connect(&tls).await {
            Err(error) => tls = tls.ech_retry().ok_or(error)?,
            connected => return connected,
        }
    }
}
```

When the server turned ECH off, `ech_retry` gives a configuration with no offer, and the next
connection shows the name (RFC 9849, section 6.1.6).

## What the network still sees

- **The DNS queries.** The stub resolver sends plain DNS, which shows the name. An attacker on that
  path can also remove the record, and then the client makes no offer. Send the queries over a path
  that you trust, for example to a local forwarder that uses DNS over HTTPS.
- **The connection.** The network sees the addresses, the public name, the ALPN names, and the sizes and
  times of the packets. It also sees that the client uses ECH: a connection with no
  configuration sends no imitation of the extension (GREASE).
- **The name, after a break of X25519.** The encryption of the name uses X25519, which is classical, also
  with a [hybrid key exchange](pq-profiles.md). A future quantum computer could read the names in
  a recording. It could not read the requests of a hybrid connection.

## Errors

| Cause | `Kind` | Reason |
| --- | --- | --- |
| `with_ech` got a list with no configuration of RFC 9849, or with no configuration for the one suite of the client: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and AES-128-GCM | `Unsupported` | `the list has no ECH configuration that this client can use` |
| The server rejected the offer | `Trust` | `the server rejected Encrypted Client Hello` |
