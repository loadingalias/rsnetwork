# Fuzz targets

This directory is a cargo-fuzz package with its own workspace and lock file. No library depends on
it, so libFuzzer and its C++ build never enter the closure of rsnetwork.

Each target drives production code. Its module documentation gives its input format and its checks.
`src/lib.rs` is the shared harness: a counting allocator, the limits of the engines, and a transport
that drives an HTTP/1.1 engine over cut input and short writes.

| Target | Production code |
| --- | --- |
| `request` | `h1::Server` |
| `response` | `h1::Client` |
| `chunked` | `h1::ChunkDecoder` |
| `differential` | `RequestParser` and `ChunkDecoder`, against `httparse` |
| `values` | The constructors of `value`, `write_request`, `write_head`, `RequestParser`, and `ResponseParser` |
| `socks5` | The SOCKS5 handshake of `client::proxy` |
| `websocket` | `websocket::Socket` on an HTTP/1.1 exchange of `server::Http` |
| `hpack` | `hpack::Decoder` and `hpack::Encoder` |
| `h2` | `h2::Connection`, with its stream layer and the frame codec |
| `h2_send` | The send scheduler of `h2::Connection` |
| `priority` | `priority::Priority` and the parser of Structured Fields |
| `qpack` | `qpack::Decoder` |
| `qpack_encoder` | `qpack::Encoder` |
| `h3_frame` | `h3::frame::Decoder` |
| `quic_packet` | `quic::packet::Datagrams`, `Header::parse`, the opening in place, and `Builder` |
| `quic_frame` | `quic::frame::Frame` |
| `quic_params` | `quic::params::Parameters` |
| `dns_message` | `dns::wire::Message` and `write_query` |

## Run the seeds

CI runs each seed one time on each push, in a plain build. After you change a target, or what a
codec allocates or charges, run the same step from the repository root:

```bash
cargo build --locked --manifest-path fuzz/Cargo.toml --bins
for seeds in fuzz/seeds/*/; do
  fuzz/target/debug/"$(basename "$seeds")" -runs=0 "$seeds"
done
```

## Run a target

1. Install cargo-fuzz 0.13.2.
2. Make the working corpus, which stays out of Git: `mkdir -p fuzz/corpus/<target>`.
3. From the repository root, run the target with its seeds. This example uses 14 workers for 20
   minutes:

   ```bash
   cargo fuzz run --fuzz-dir fuzz <target> fuzz/corpus/<target> fuzz/seeds/<target> -- \
     -fork=14 -max_total_time=1200 -timeout=5 -rss_limit_mb=2048 -max_len=4096
   ```

   On an Apple silicon Mac whose cargo-fuzz is an x86_64 binary, add `--target aarch64-apple-darwin`
   after `run`.
4. A failure writes its input to `fuzz/artifacts/<target>/`. To reproduce it, give that file in
   place of the directories.

A failure is a defect of the code or of the harness. Its correction adds a regression test to
`tests/`, and its input becomes a seed.

## Seeds

A seed starts with the control bytes of its target. Its name gives its source:

- An RFC and its section, or a data set of `tests/hpack-test-case` or `tests/qifs`.
- `n010-` and `n519-`: a vector of `tests/conformance/mod.rs`, and a dialog of the SOCKS5 tests.
- `e1-` or `campaign-` and a date: an input that a campaign found.

`differential` has no seeds of its own. Make its corpus from the seeds of `request` and `chunked`:

```bash
mkdir -p fuzz/corpus/differential
for f in fuzz/seeds/request/*; do tail -c +3 "$f" >"fuzz/corpus/differential/request-${f##*/}"; done
for f in fuzz/seeds/chunked/*; do
  { printf 'POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n'; tail -c +2 "$f"; } \
    >"fuzz/corpus/differential/chunked-${f##*/}"
done
```

## Add a target

1. Add a `[[bin]]` to `Cargo.toml` and a file in `fuzz_targets/`, and add a row to the table.
2. Drive the production code through `src/lib.rs` when the code is an engine.
3. Write the input format and each check in the module documentation.
4. Add seeds.
