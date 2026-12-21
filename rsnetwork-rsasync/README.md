# rsnetwork-rsasync

**Do not use in production.** The API can change during development.

Run [rsnetwork](https://github.com/loadingalias/rsnetwork) on local workers or the movable pool of rsasync.
Use `client::Client` to send requests or `Server::serve_all` to serve HTTP/1.1, HTTP/2, and HTTP/3 with one handler.

TCP builds on Linux and macOS for x86_64 and aarch64.
QUIC and HTTP/3 build on Linux for both architectures and on macOS for aarch64.

[Use rsasync](https://github.com/loadingalias/rsnetwork/blob/main/docs/content/rsasync.md) · [Apache-2.0 license](https://github.com/loadingalias/rsnetwork/blob/main/LICENSE)
