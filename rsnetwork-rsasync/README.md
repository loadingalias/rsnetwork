# rsnetwork-rsasync

**Do not use in production.** The API can change during development.

Run [rsnetwork](https://github.com/loadingalias/rsnetwork) on local workers or the movable pool of rsasync.
Use `client::Client` to send requests or `Server::serve_all` to serve HTTP/1.1, HTTP/2, and HTTP/3 with one handler.

Set `channel = "nightly-2026-12-19"` in the `rust-toolchain.toml` of your project, and add the exact versions:

```sh
cargo add rsnetwork@=0.1.0-alpha.2 rsnetwork-rsasync@=0.1.0-alpha.2 rsasync@0.2.0
```

[Use rsasync](https://github.com/loadingalias/rsnetwork/blob/main/docs/content/rsasync.md) · [Supported platforms](https://github.com/loadingalias/rsnetwork/blob/main/docs/content/platforms.md) · [Apache-2.0 license](https://github.com/loadingalias/rsnetwork/blob/main/LICENSE)
