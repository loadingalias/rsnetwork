# Decode gzip and deflate bodies

The `coding` feature decodes HTTP bodies with the content coding gzip or `deflate` (RFC 9110,
section 8.4.1). The codecs come from rscodec. You select the coding, and you drive each call: no
body decodes by itself. A decoder writes at most the bytes that its limits allow, so a
decompression bomb stops at its bound, and a body is complete only after its checks pass.

rsnetwork has no zstd coding, because no consumer needs it. A body coded with zstd gives
`Error::Unsupported`. A server sends zstd only when `Accept-Encoding` allows it, and the browsers
that allow zstd also allow gzip.

rsnetwork is in development and has no release. The feature is off by default: turn on `coding`
in `rsnetwork`, or in `rsnetwork-tokio`. A build without it has no codec. The encoder waits for a
change of rscodec: on a thread of 2 MiB, a debug build of its 650 KiB state overflows the stack.

## Read the coding of a response

`Coding::of_response(&head)` gives the coding of a response body:

| Result | Meaning |
| --- | --- |
| `Ok(None)` | No coding, or only `identity`: read the body as it is |
| `Ok(Some(Coding::Gzip))` | gzip, also named `x-gzip` |
| `Ok(Some(Coding::Deflate))` | HTTP `deflate`: the zlib format. Raw DEFLATE is not HTTP `deflate`, and it refuses as malformed |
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

| Refusal | Cause |
| --- | --- |
| `Error::Expansion` | The body needs more than `Limits::decoded_bytes_max` decoded bytes, or more than `Limits::ratio_max` times its coded bytes. No byte past the bound is written |
| `Error::Integrity` | A CRC-32, an Adler-32, or a length in a trailer does not match |
| `Error::Malformed` | A header, the DEFLATE stream, a preset dictionary in a zlib header, or a byte after the end of the stream, also a zero byte |
| `Error::Members` | A gzip member starts after `Limits::members_max` |
| `Error::Truncated` | `finish`: the body ended before the end of its coded stream |
| `Error::Budget` | The budget refused the state of the decoder |

After a refusal, each call gives it again. A refused call gives no count of what it wrote.

## Limits

`Limits::DEFAULT` allows 64 MiB of decoded bytes, at most 100 decoded bytes for each coded byte,
and 16 gzip members. DEFLATE expands one byte to at most 1,032 bytes, so the ratio stops a bomb
long before the absolute bound. A body that compresses better than the ratio, such as a run of
zeros, needs a larger `ratio_max`.

A decoder holds about 44 KiB of state, which it charges to the budget that you give `Decoder::new`.
The work of one call is bounded by its input and its output: give each call one received part and
an output of a fixed size.

## Select a coding for a response

`Coding::select(request.fields(), &[Coding::Gzip, Coding::Deflate])` gives the coding that the
`Accept-Encoding` fields of a request allow with the highest weight, the first one of your list on
a tie. It gives `None` when the request has no such field, or allows none of them: then send no
coding. A weight that breaks its syntax, for example `q=0.a`, is 0.

## Cost

On an Apple M-series Mac under a load average of about 15 from other processes, a gzip body of
20,000 bytes decoded at about 1.08 ns for each decoded byte (about 0.93 GB/s), with a new decoder
for each body. A copy of the same identity bytes took 0.013 ns for each byte. Run
`python3 benches/kernels/run.py measure '^coding/'` to measure your host. These numbers give a
direction only.
