# rsnetwork

**Do not use in production.** The API can change during development.

rsnetwork provides HTTP/1.1, HTTP/2, HTTP/3, QUIC, and TLS for Rust clients and servers.
The protocol core does no I/O. You supply the runtime or drive the connection yourself.

| Your application uses | Start with |
| --- | --- |
| Tokio | [`rsnetwork-tokio`](docs/content/tokio.md) |
| rsasync | [`rsnetwork-rsasync`](docs/content/rsasync.md) |
| Its own event loop | [`rsnetwork`](docs/content/caller-driven.md) |

- [Send a request](docs/content/selection.md#the-automatic-client) or [serve requests](docs/content/server.md).
- [Serve a Tower service or an axum router](docs/content/tower.md) with the `tower` feature.
- [Serve and open WebSockets](docs/content/websocket.md) with the `websocket` feature.
- [Call a gRPC service over HTTP/2](docs/content/grpc.md) with the `grpc` feature.
- [Use a TLS stream](docs/content/tls-stream.md) or [run a protocol over QUIC](docs/content/quic.md).

[Supported platforms](docs/content/platforms.md) · [Resource limits](docs/content/limits.md) · [Errors](docs/content/errors.md) · [Benchmarks](docs/content/benchmarks.md) · [Apache-2.0 license](LICENSE)
