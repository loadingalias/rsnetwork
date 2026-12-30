# Compress HTTP/2 field lines with HPACK

The `rsnetwork::hpack` module is HPACK (RFC 7541), the header compression of HTTP/2. An
`Encoder` writes the field lines of a request or a response as one header block. A `Decoder`
reads a header block and gives its field lines. Each is the one owner of its dynamic table: the
table of recent field lines that a block can name with one small index.

The [HTTP/2 engine](http2.md) owns one encoder and one decoder for each connection and calls them
for you. Call them yourself when you need HPACK alone.

## Example

The code runs in a function that returns `Result<(), Box<dyn std::error::Error>>`. The module
documentation of `rsnetwork::hpack` runs the same example as a test. The sink `Collect` copies
each line for the example. The HTTP/2 engine has a sink of its own: the head of the message.

```rust
use core::num::NonZeroU64;

use rsnetwork::buffer::{Backing, Buffer as _, WriteLoan};
use rsnetwork::capacity::Budget;
use rsnetwork::hpack::{Class, Decoder, Encoder, FieldLine, Flow, Limits, Sink, Text};

/// The lines of a block, each name and value copied into one `Vec`.
#[derive(Default)]
struct Collect {
    bytes: Vec<u8>,
    room: Vec<u8>,
    name: Vec<u8>,
    lines: Vec<(Vec<u8>, Vec<u8>, bool)>,
}

impl Collect {
    fn take(&mut self, text: Text<'_>) -> Vec<u8> {
        match text {
            Text::Bytes(bytes) => bytes.to_vec(),
            Text::Room(len) => self.room[..len].to_vec(),
        }
    }
}

impl Sink for Collect {
    fn room(&mut self, len: usize) -> Option<&mut [u8]> {
        self.room.resize(len, 0);
        Some(&mut self.room)
    }

    fn name(&mut self, _class: Class, name: Text<'_>) -> Flow {
        self.name = self.take(name);
        Flow::Next
    }

    fn value(&mut self, _class: Class, value: Text<'_>, never_indexed: bool) -> Flow {
        let value = self.take(value);
        self.lines.push((core::mem::take(&mut self.name), value, never_indexed));
        Flow::Next
    }
}

let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
let mut encoder = Encoder::new(4096, &budget)?;
let limits = Limits { table_bytes: 4096, list_bytes: 16 * 1024, work: 64 * 1024 };
let mut decoder = Decoder::new(limits, &budget)?;

let request = [
    FieldLine::new(b":method", b"GET"),
    FieldLine::new(b":path", b"/notes"),
    FieldLine::new(b"authorization", b"Bearer mF_9.B5f-4.1JqM"),
];
let mut out = WriteLoan::new(Backing::from(Vec::with_capacity(256)));
encoder.encode(request.iter().copied(), &mut out)?;

let mut lines = Collect::default();
decoder.decode(out.filled(), &mut lines)?;
assert_eq!(lines.lines[1], (b":path".to_vec(), b"/notes".to_vec(), false));
// The rule sent the credential as never indexed, and the decoder keeps the mark.
assert_eq!(lines.lines[2], (b"authorization".to_vec(), b"Bearer mF_9.B5f-4.1JqM".to_vec(), true));
```

## Encode a header block

1. Make one encoder for each connection with `Encoder::new(table_bytes, &budget)`. Its dynamic
   table holds at most `table_bytes`.
2. When the peer sends `SETTINGS_HEADER_TABLE_SIZE`, give the value to
   `encoder.set_peer_limit(limit)`. The table uses the smaller of the two limits. The peer's limit
   starts at 4096, the initial value of HTTP/2.
3. Encode the lines of each block, in their order, with `encoder.encode(lines, &mut out)`. `lines`
   is an iterator of `FieldLine` that the encoder can clone, because it reads the lines two times.
   `out` is a `WriteLoan` over your region, and the block goes after its filled bytes.

The encoder writes each line in its shortest form, and each name in lowercase, as HTTP/2 needs
(RFC 9113, section 8.2.1). Thus `Content-Type` and `content-type` are one name, and one table
entry:

- A line that a table entry has, with its name and value, is one index.
- Another line is a literal. It names the entry of its name when an entry has the name, and it
  goes into the dynamic table when it fits there.
- A line stays out of the dynamic table when each of the last 3 lines of its name found no entry.
  Such a name has a new value in each block, for example `:path` or a request ID, and its entries
  would evict entries that come again. The line still goes in when the same name and value came
  in one of the recent lines with no entry.
- A string is Huffman coded only when that makes it shorter.
- While the dynamic table has no room, for example while the peer's limit is 0, the encoder keeps
  the bytes of each literal of the first 32 lines of a block. When the next block has a line with
  the same name and value at the same place, the encoder copies those bytes. `encoder.rest()`
  frees the kept lines, and the next block keeps lines again: see [Limits](#limits).
- When the size of the table changed, the next block starts with the size updates of RFC 7541,
  section 4.2.

`encode` first calculates the longest block that the lines can give. If your region has fewer
free bytes, it refuses with `EncodeError::Full { needed, available }`, and it writes and changes
nothing. Encode again into a region with at least `needed` free bytes. HPACK carries any bytes, so
the encoder does not check names or values. The decoder keeps the bytes that it receives: the
HTTP/2 client and server refuse an uppercase name in a received section.

## Decode a header block

1. Make one decoder for each connection with `Decoder::new(limits, &budget)`.
2. Implement `Sink` on the place where the lines go, for example the head of a message. The decoder
   calls `name` and then `value` for each line, in order, and `room` before each string that it writes.
3. Join the payloads of a HEADERS frame and its CONTINUATION frames into one block.
4. Call `decoder.decode(&block, &mut sink)`.
5. When the peer acknowledges a new `SETTINGS_HEADER_TABLE_SIZE`, give it to
   `Decoder::set_limit(limit)`, at most `table_bytes`. The HTTP/2 engine calls it for
   you. A later size update above it is malformed.
   When the table is larger than the new limit, the next block must start with a size update to at
   most the limit (RFC 9113, section 4.3.1), or it is malformed.

The decoder keeps no decoded line. Each name and value is a `Text`:

- `Text::Bytes(bytes)` is a view of a static table, of the block, or of the dynamic table. A view of
  the dynamic table is valid only for its call, because a later line of the block can change the
  table: copy what you keep in the call.
- `Text::Room(len)` is a string of `len` bytes, which the decoder wrote at the start of the last room
  of the sink: a Huffman string, or a string of an entry that wraps around the end of the table. So a
  sink that gives the free end of its own buffer as the room gets each string in its place, with no copy.

Set `Sink::CLASSES` to get the `Class` of each name and each line: what it is to the head of an HTTP/2 or
HTTP/3 message, or `Class::Malformed`. The dynamic table keeps the class of a line, so a line that comes
again needs no check. Without it, a class can be `Class::Unknown`.

`line` gives a line whose name and value are both views in one call. The default calls `name` and
`value`. Implement it when your sink writes a whole line faster than its parts.

`value` gets the `never_indexed` mark when the peer sent the line as a literal that is never
indexed. A sink that gives `Flow::Stop` takes no more lines, and `room` that gives `None` does the
same: the decoder still decodes the block to its end, so the table stays in step. HPACK carries any
bytes, so refuse the lines of the class `Malformed` for HTTP/2. The HTTP/2 engine does: its event gives
the checked head.

## Limits

`hpack::Limits` sets the limits of a decoder. `Decoder::new` charges its largest memory to your
budget when you make it. So no charge can fail later, also after a peer changed
the table. The dynamic table allocates only as it fills, from that charge: its bytes and its entry
positions grow in quarter steps, at most to the room of the maximum size. Each growth takes the
least size of 1, 1.25, 1.5, or 1.75 times a power of two that holds the need, so at most a quarter
of that memory is free. Only a valid insertion grows the table. An insertion writes its entry into
the free room of the table before it evicts the oldest entries, so the bytes of each live entry stay
until the entry is complete: the room can grow to twice `table_bytes`. A connection keeps no
decoded line, so an idle connection holds only the entries of its dynamic table.

| Limit | Bounds | Memory that it sets |
| --- | --- | --- |
| `table_bytes` | The dynamic table. Send it as your `SETTINGS_HEADER_TABLE_SIZE`. A size update above it, or above the limit of `set_limit`, is malformed. A value of 256 MiB or more refuses with `Kind::Overload` | `Decoder::new` charges two times `table_bytes`, the table and the room of one entry in progress, and 12 bytes for the position of each of at most `table_bytes / 32` entries |
| `list_bytes` | The decoded lines of one block, in the size of RFC 7541, section 4.1: each name and value, and 32 for each line. Send it as your `SETTINGS_MAX_HEADER_LIST_SIZE` | None in the decoder. A Huffman string decodes into at most the rest of the list in the room of the sink. A received head of HTTP/2 charges `list_bytes` only when the [regions of its connection](limits.md#admission) are full |
| `work` | The work of one block: its bytes, each byte that the decoder gives to the sink, and each byte that it writes into the dynamic table | None. The decoder checks the work before each write |

A block of lines that fit in `list_bytes` costs at most its own bytes and two times `list_bytes`.
Set `work` to at least that sum for your largest block. The work limit stops a block that copies a
large table entry again and again, for example one literal after another that each names a long
entry. A block decodes in one call, so `work` also bounds that call.

`Encoder::new(table_bytes, &budget)` charges:

- `table_bytes`, and the positions of at most `table_bytes / 32` entries.
- The index that finds them: 4 bytes for each of those entries, 128 bytes for the entries that the
  first 32 lines of the last block found, and 192 bytes more for a table of 32 bytes or more.
- The literals that it keeps while the table has no room: 352 bytes, and 2,048 bytes more when
  `table_bytes` is below 2,048.

The table and its index grow in quarter steps as the encoder inserts entries. A table with no room
holds no bytes. A `table_bytes` of 2,097,120 or more refuses with `Kind::Overload`. A budget that
cannot pay refuses `Encoder::new` or `Decoder::new` with `Kind::Overload`, and nothing is allocated.

To find a line in the dynamic table, the encoder compares 4 bytes of each live entry. So the time
of a line that its last block did not predict grows with the table. A table of 4,096 bytes holds at
most 128 entries.

The kept literals take their memory, 2,400 bytes, at the first line that the encoder keeps while
its table has no room. A table with room can hold room that its entries do not use, because it
grows in quarter steps. The encoder holds both only while the connection is in use:

- `encoder.rest()` frees both, and the up to 128 bytes of the entries that the last block found.
  The compression state stays, so each later block has the same bytes. The next block keeps lines again, and an insertion grows
  the table again.
- `encoder.rests()` tells whether a rest frees memory now.
- The HTTP/2 engine calls `rest` when no stream was open for `hpack::REST_DELAY`, 1 second: see
  [HTTP/2](http2.md#rest). An encoder of your own engine needs the call from you.
- A table that gets room frees the kept lines too.

## Refusals

`decode` refuses a block with a `DecodeError`. Only a valid insertion can grow the table, so the
line that breaks a block allocates nothing. A string or an integer that goes past the end of the
block refuses before the decoder writes it.

| `DecodeError` | Cause | What to do |
| --- | --- | --- |
| `TooLarge` | The decoded lines are larger than `list_bytes` | Refuse the stream, for example with a 431 response (RFC 9113, section 10.5.1). The block still changed the dynamic table as the encoder expects, so the connection continues, and the next block decodes |
| `Malformed` | The block breaks RFC 7541: a bad index, a string or an integer past the end of the block, an EOS symbol or bad padding in a Huffman string, a size update after a line or above the limit, or no size update at the start of the block after `set_limit` lowered the limit below the table | End the connection with `COMPRESSION_ERROR` |
| `Overload` | The block needs more work than `work` | End the connection: the table cannot stay in step with the encoder |
| `Memory` | The allocator did not give the memory that the charge of the decoder reserved for its table | End the connection: the table cannot stay in step with the encoder. HTTP/2 ends it with `INTERNAL_ERROR` |

After `Malformed`, `Overload`, or `Memory`, the state of the table is not known. The decoder then
gives the same error for each later block.

A block that names one large entry many times with one byte each costs only its own bytes after
its lines pass `list_bytes`. The decoder copies no more of them, and it gives `TooLarge`.

## Sensitive field lines

A sensitive line is sent as a literal that is never indexed (RFC 7541, section 6.2.3). It never goes
into a dynamic table, and the encoder keeps no copy of it. Thus a peer that can add lines to the
same connection cannot find the value by the size of the blocks (RFC 7541, section 7.1.3).

The encoder sends a line as never indexed when one of these is true:

- You set `FieldLine::never_indexed`. Set it on each line that holds a secret, for example an API
  key. The HTTP/2 client and server set it for each field that has the
  [never-indexed mark](values.md#mark-a-secret-field).
- The name is `authorization` or `proxy-authorization`, in any case.
- The name is `cookie` or `set-cookie`, and the value is shorter than 20 bytes. A short value has
  little entropy, so a peer can guess it. A longer value is indexed.

The encoder never sends a never-indexed line as an index, also when a table entry has the same
name and value. The rule applies to each line separately. HTTP/2 permits a `cookie` field to go as
one line for each crumb (RFC 9113, section 8.2.3), and the encoder does not split it, so give
each crumb as its own line.

The decoder keeps the `never_indexed` mark of each line that it receives. If you forward the line,
give it to the encoder with the mark, so it goes in the same form, as RFC 7541 requires. A field of
a received HTTP/2 head keeps the mark, so the client and server send it on in the same form.

## Compression contexts

Each encoder and decoder belongs to one connection, and no connection shares its dynamic table.
A line can name only an entry that the same connection sent before. Do not send the requests of
two principals, or of two privacy partitions, on one connection.
