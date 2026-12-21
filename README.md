# rsnetwork

**DO NOT USE IN PRODUCTION.** rsnetwork is in development, and each release can change the API.

rsnetwork is a networking stack for Rust: HTTP/1.1, HTTP/2, HTTP/3, QUIC, and TLS, for clients and servers. Its
protocol core does no I/O, so the same engines run on rsasync, on Tokio, or in your own event loop. It has its own
QUIC. rustls runs TLS, and all cryptography comes from rscrypto, with post-quantum key exchange by default. It has no C.

- **One client for each version.** The automatic client takes a pooled connection, or races QUIC against TCP, and
  reports why it selected each connection. It learns HTTP/3 from `alt-svc` and HTTPS records, and uses HTTP/2 when
  UDP is blocked. [Select the connection for a request](docs/content/selection.md)
- **Bounded by design.** Each connection charges its memory to a budget that you own, and each call does bounded work.
  A slow or hostile peer cannot make it keep uncharged state. Each limit has a default.
  [Bound the memory and the work of a connection](docs/content/limits.md)
- **Exact outcomes.** End of input, reset, cancellation, malformed framing, and completion are different results.
  Header values stay bytes, and an unknown method is never `GET`. [Errors](docs/content/errors.md)
- **Checked against independent peers.** It passes h2spec in full. Its QUIC interoperates with quinn, quic-go, and
  ngtcp2 in the transport cases of the QUIC interop runner. On Graviton4 and Zen 5, its HTTP/1.1 request parser won 42
  of 44 paired comparisons against `fbparse.h`, the fastest HTTP/1.1 parser in `benches/rivals`.

To serve an existing axum router, enable the optional `tower` feature on `rsnetwork-tokio`.
[Serve a Tower service](docs/content/tower.md)

To call a gRPC service over HTTP/2, enable the optional `grpc` feature. [Call a gRPC service](docs/content/grpc.md)

rsnetwork is one part of a family of Rust libraries:
[rscrypto](https://github.com/loadingalias/rscrypto) (cryptography),
[rsasync](https://github.com/loadingalias/rsasync) (runtime),
rsnetwork (networking),
[rsauthnz](https://github.com/loadingalias/rsauthnz) (auth), and
[rscodec](https://github.com/loadingalias/rscodec) (codecs).

License: Apache-2.0.
