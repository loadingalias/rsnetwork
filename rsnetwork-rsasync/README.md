# rsnetwork-rsasync

**DO NOT USE IN PRODUCTION.**

rsnetwork-rsasync runs HTTP clients, servers and TLS streams on the local workers and the movable pool of rsasync.
Use `Server::serve_all` in either mode to serve HTTP/1.1, HTTP/2 and HTTP/3 with one handler on one TCP and UDP port.
Use `quic::Endpoint::connect_http3` for an HTTP/3 client, and `client::Client` for one request call over HTTP/1.1,
HTTP/2, and HTTP/3.

The TCP binding builds on Linux and macOS for x86_64 and aarch64.
QUIC and HTTP/3 build on Linux for both architectures and on macOS for aarch64.

rsnetwork-rsasync is in development. Each release can change the API.

rsnetwork-rsasync is a crate of [rsnetwork](https://github.com/loadingalias/rsnetwork).

License: Apache-2.0.
