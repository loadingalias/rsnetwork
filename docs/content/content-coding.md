# Decode and encode coded bodies

The `coding` feature decodes and encodes HTTP bodies with the content coding gzip or `deflate`
(RFC 9110, section 8.4.1). The `brotli` feature adds Brotli (RFC 7932): its decoder and its encoder. The codecs come from rscodec. You select the coding, and you drive each
call: no body decodes or encodes by itself. A decoder writes at most the bytes that its limits
allow, so a decompression bomb stops at its bound, and a body is complete only after its checks
pass.

rsnetwork has no zstd coding, because no consumer needs it. A body coded with zstd gives
`Error::Unsupported`. A server sends zstd only when `Accept-Encoding` allows it, and the browsers
that allow zstd also allow gzip.

A build without `brotli` decodes no Brotli body: `Decoder::new` refuses `Coding::Brotli` with
`Error::Unsupported`, so keep such a body as it is.

rsnetwork is in development and has no release. Both features are off by default: turn on
`coding`, or `brotli`, which includes `coding`, in `rsnetwork` or in `rsnetwork-tokio`. A build
without `coding` has no codec. A build without `brotli` has no Brotli code and no Brotli
dictionary, which takes 122,784 bytes.

## Read the coding of a response

`Coding::of_response(&head)` gives the coding of a response body:

| Result | Meaning |
| --- | --- |
| `Ok(None)` | No coding, or only `identity`: read the body as it is |
| `Ok(Some(Coding::Gzip))` | gzip, also named `x-gzip` |
| `Ok(Some(Coding::Deflate))` | HTTP `deflate`: the zlib format. Raw DEFLATE is not HTTP `deflate`, and it refuses as malformed |
| `Ok(Some(Coding::Brotli))` | Brotli, named `br`. A build without `brotli` has no decoder for it: `Decoder::new` refuses with `Error::Unsupported`, so keep the bytes as they are |
| `Err(Error::Unsupported)` | Another coding, or more than one: keep the bytes as they are |
| `Err(Error::Range)` | A range (206) of a coded body: its bytes are a part of the coded stream, so they never decode |

For a request body, `Coding::of(head.fields())` gives the same, without the range rule.

## Decode a body

Make one `Decoder` for each body, and give it each received part. Call `decode` again while it
gives `Status::Output`, with more output, and with the input that it did not read:

```rust
use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::Buffer as _;
use rsnetwork::capacity::Budget;
use rsnetwork::coding::{Coding, Decoder, Limits, Status};

/// Decodes the body of `client`, whose head gave `coding`, and gives its bytes when it is complete.
async fn decoded(
    client: &mut rsnetwork_tokio::client::Http1,
    coding: Coding,
    budget: &Budget,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut decoder = Decoder::new(coding, Limits::DEFAULT, budget)?;
    let (mut body, mut output) = (Vec::new(), vec![0; 16 * 1024]);
    loop {
        match client.next().await? {
            Part::Data(part) => {
                let mut input = part.bytes();
                loop {
                    let progress = decoder.decode(input, &mut output)?;
                    body.extend_from_slice(&output[..progress.written]);
                    input = &input[progress.read..];
                    if progress.status != Status::Output && input.is_empty() {
                        break;
                    }
                }
            }
            Part::End(Outcome::Complete(_)) => {
                decoder.finish()?;
                return Ok(body);
            }
            Part::End(outcome) => return Err(format!("the body did not complete: {outcome:?}").into()),
        }
    }
}
```

Decoded bytes are provisional. A gzip member is checked only at its trailer, so use the bytes as a
complete value only after `finish` passes at the complete end of the body.

A Brotli stream has no checksum. Its end is its only check: a cut body never passes `finish`, and
a byte after the end of the stream refuses. Where you need integrity for a Brotli body, check it
with your own digest of the decoded bytes.

| Refusal | Cause |
| --- | --- |
| `Error::Expansion` | The body needs more than `Limits::decoded_bytes_max` decoded bytes, or more than `Limits::ratio_max` times its coded bytes. No byte past the bound is written |
| `Error::Integrity` | A CRC-32, an Adler-32, or a length in a trailer does not match |
| `Error::Malformed` | A header, the DEFLATE stream, a preset dictionary in a zlib header, or a byte after the end of the stream, also a zero byte |
| `Error::Members` | A gzip member starts after `Limits::members_max` |
| `Error::Truncated` | `finish`: the body ended before the end of its coded stream |
| `Error::Budget` | The budget refused the state of the decoder. For Brotli, also at the first byte of the body: the budget refused its window and its arena |
| `Error::Window` | The first byte of a Brotli body declares a window above `Limits::brotli_window_bytes_max`. The decoder refuses before it allocates |
| `Error::Tables` | The prefix codes of a Brotli body need more table entries than `Limits::brotli_tables_max` |
| `Error::Work` | One call on a Brotli body passed its work bound: see [limits](#limits) |

After a refusal, each call gives it again. A refused call gives no count of what it wrote.

## Limits

`Limits::DEFAULT` allows 64 MiB of decoded bytes, at most 100 decoded bytes for each coded byte,
and 16 gzip members. DEFLATE expands one byte to at most 1,032 bytes, so the ratio stops a bomb
long before the absolute bound. A body that compresses better than the ratio, such as a run of
zeros, needs a larger `ratio_max`.

A Brotli body declares its window in its first byte, from 1 KiB to 16 MiB. Its decoder takes no
window before that byte. Then it checks the window against `Limits::brotli_window_bytes_max`, and
charges and allocates exactly that window, with an arena of `Limits::brotli_tables_max` table
entries of 4 bytes each. The defaults admit each window, and give the arena of 667,136 entries
(2.6 MiB) that serves each body. With a smaller arena, a body whose codes do not fit it refuses.
A Brotli body can expand far more than DEFLATE: the test vector holds 8 MiB of zeros in 14 bytes.

A decoder holds about 44 KiB of state, which it charges to the budget that you give `Decoder::new`.
A Brotli decoder holds about 85 KiB more, with its window and its arena.
The work of one call is bounded by its input and its output: give each call one received part and
an output of a fixed size.

A Brotli meta-block of a few bytes can make many tables, so the output alone does not bound a
call. One call on a Brotli body writes at most the room of its output, one arena with its context
maps, and 4 KiB of tables for each coded byte of the call. A body that needs more refuses with
`Error::Work`. A body that ended a meta-block each 16 bytes needed 188 bytes of tables for each
coded byte.

## Select a coding for a response

`Coding::select(request.fields(), &[Coding::Gzip, Coding::Deflate])` gives the coding that the
`Accept-Encoding` fields of a request allow with the highest weight, the first one of your list on
a tie. It gives `None` when the request has no such field, or allows none of them: then send no
coding. A weight that breaks its syntax, for example `q=0.a`, is 0.

## Encode a body

Choose a `Profile`: the coding and its effort. Make one `Encoder` for each worker with
`Encoder::new(profile, &budget)`, and call `reset` before each body. The encoder charges its state
to the budget, and makes it on the heap, so a thread of 2 MiB, such as a Tokio worker, can make it
in a debug build.

| Profile | Coding | State |
| --- | --- | --- |
| `Profile::Gzip(level)` | gzip | About 650 KiB |
| `Profile::Deflate(level)` | `deflate` | About 650 KiB |
| `Profile::Brotli { quality, window_bits }` | Brotli, with the `brotli` feature | Quality 4 or 5: 10.6 MiB with 20 window bits or less, 13.6 MiB with 22, and 25.6 MiB with 24. Quality 6: 16.9, 19.9, and 31.9 MiB |

`Level::L1` is the fastest level, `Level::L6` is the default of zlib, and `Level::L9` searches the
deepest. The Brotli qualities are `Quality::Q4`, `Quality::Q5`, and `Quality::Q6`. Quality 4
writes the stream of quality 5. The window bits are 10 to 24: a larger window finds matches
farther back, and holds more memory. The system maps a page of the Brotli state only at its first
write. rscodec measured 4.7 MiB resident on macOS for an encoder of 4 KiB bodies at quality 5
with 22 window bits.

Call `encode` with the input, an output of a fixed size, and a `Flush`. Call again while it gives
`Status::Output`, with more output and the input that it did not read. `Status::Done` tells that
the output so far holds the whole coded body. The documentation of `coding::Encoder` runs this
example:

```rust
use rsnetwork::coding::{Coding, Encoder, Flush, Level, Profile, Status};
use rsnetwork::value::Field;

/// Encodes the whole `body` with `encoder`, and gives the coded bytes.
fn encoded(encoder: &mut Encoder, mut body: &[u8]) -> Vec<u8> {
    let (mut coded, mut output) = (Vec::new(), vec![0; 16 * 1024]);
    loop {
        let progress = encoder.encode(body, &mut output, Flush::Finish);
        coded.extend_from_slice(&output[..progress.written]);
        body = &body[progress.read..];
        if progress.status == Status::Done {
            return coded;
        }
    }
}

// One encoder for each worker: a reset starts it again for each body.
let mut encoder = Encoder::new(Profile::Gzip(Level::L1), &budget)?;
let coded = encoded(&mut encoder, b"hello, hello, hello");
encoder.reset();
// The response names its coding, and tells caches that the coding follows `Accept-Encoding`.
let fields = [
    Field::new(b"content-encoding", Coding::Gzip.token())?,
    Field::new(b"vary", b"accept-encoding")?,
];
```

For Brotli, offer it to the selection, for example
`Coding::select(request.fields(), &[Coding::Brotli, Coding::Gzip])`, and make the encoder with
`Profile::Brotli { quality: Quality::Q5, window_bits: 22 }`. Its token is `br`.

Give the response the length of the coded bytes. For a body that you encode while you send it, give
no length, and encode each part as it comes:

| `Flush` | Use it for |
| --- | --- |
| `Flush::None` | A part that more parts follow. The encoder can keep the end of the input for the next call |
| `Flush::Sync` | A part that the peer must decode at once, such as one event of a stream of events. It costs a few bytes |
| `Flush::Finish` | The last part of the body |

A gzip body is one member with a 10-byte header: no optional field, a time of 0, and the system
255. A `deflate` body is one zlib stream with no preset dictionary. Equal input, profile, and flush
points give equal bytes, however your calls split the input and the output. Encoding has no
refusal. `Encoder::new` gives `Error::Budget` when the budget or the allocator refuses its state,
and `Error::Window` for Brotli window bits outside 10 to 24.

## Cost

On an Apple M-series Mac, a text body of 20,000 bytes took these median times for each byte of
the body, with outputs of 16 KiB. The load average was 3 to 7, and no other build ran. Each encoder
used `reset` for each body, and each Brotli encoder a window of 22 bits. The Brotli body to decode
came from the `brotli` 1.2.1 encoder of Google at quality 11, with a window of 22 bits. These
numbers give a direction only.

| Operation | Time for each byte | Rate | Coded bytes |
| --- | --- | --- | --- |
| Decode gzip, with a new decoder for each body | 1.02 ns | About 0.98 GB/s | 5,958 |
| Decode Brotli, with a new decoder for each body | 5.62 ns | About 178 MB/s | 2,588 |
| Encode gzip at `Level::L1` | 2.05 ns | About 490 MB/s | 6,042 |
| Encode gzip at `Level::L6` | 5.24 ns | About 190 MB/s | 4,999 |
| Encode gzip at `Level::L9` | 9.97 ns | About 100 MB/s | 5,025 |
| Encode Brotli at `Quality::Q4` or `Quality::Q5` | 19.5 ns | About 51 MB/s | 3,334 |
| Encode Brotli at `Quality::Q6` | 19.0 ns | About 53 MB/s | 3,326 |
| Copy the identity bytes | 0.013 ns | About 80 GB/s | 20,000 |

Brotli wrote a third fewer bytes than gzip at `Level::L6`, for about 3.7 times its time. A new
gzip encoder for each body added about 1.6 µs. The Brotli decode took about 5.5 times the time of
the gzip decode. Its decoder charges and allocates the window of 4 MiB and the arena for each
body. Run
`python3 benches/kernels/run.py measure '^coding/'` to measure your host.
