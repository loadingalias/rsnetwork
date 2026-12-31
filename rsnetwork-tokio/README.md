# rsnetwork-tokio

**Do not use in production.** The API can change during development.

Run [rsnetwork](https://github.com/loadingalias/rsnetwork) on your Tokio runtime.
Use `client::Client` to send requests over HTTP/1.1, HTTP/2, and HTTP/3.
The binding also provides HTTP servers, QUIC, and TLS streams.

Set `channel = "nightly-2026-12-19"` in the `rust-toolchain.toml` of your project, and add the packages:

```sh
cargo add rsnetwork rsnetwork-tokio
```

[Use Tokio](https://github.com/loadingalias/rsnetwork/blob/main/docs/content/tokio.md) · [Supported platforms](https://github.com/loadingalias/rsnetwork/blob/main/docs/content/platforms.md) · [Apache-2.0 license](https://github.com/loadingalias/rsnetwork/blob/main/LICENSE)
