# Record the key log, a capture, and a qlog

rsnetwork can write three diagnostic streams of the connections of one TLS configuration:

- the TLS key log, with which Wireshark decrypts the connections,
- a pcap capture of each QUIC datagram,
- a qlog trace of each QUIC connection, and of HTTP/3 over it.

None is on by default, and none writes a file. Each stream goes to a bounded sink that you make.
You read the sink, and you write its bytes where you want.

rsnetwork is in development and has no release. The sinks have run evidence on the caller-driven
host in memory and on the Tokio binding over loopback, on macOS (aarch64). On Linux (x86_64,
Ubuntu 26.04), tshark 4.6.4 decrypted the QUIC capture of the Tokio example, and a tcpdump capture
of its TLS stream over TCP, with its key log, and found good IP and UDP checksums in the capture.
The JSON parser of Python read each record of its qlog.

## Prerequisites

- The `tls` feature, which is on by default.
- A directory for the files. Only trusted users must read the key log: it decrypts each
  connection that it holds.

## Give the sinks to a configuration

Make each sink with the most bytes that it holds, and give the sinks to `diagnostics` of
`tls::ClientOptions` or `tls::ServerOptions`. Each connection of that configuration then writes to
them, on each binding: TLS over TCP writes the key log, and QUIC writes all three.

```rust
use core::num::NonZeroUsize;

use rsnetwork::capacity::Budget;
use rsnetwork::diagnostic::{Capture, KeyLog, Qlog, Sink, Sinks};
use rsnetwork::drive::Error;

const KEY_LOG_BYTES: NonZeroUsize = NonZeroUsize::new(16 * 1024).expect("not zero");
const STREAM_BYTES: NonZeroUsize = NonZeroUsize::new(4 * 1024 * 1024).expect("not zero");

fn sinks(budget: &Budget) -> Result<(Sinks, Sink<KeyLog>, Sink<Capture>, Sink<Qlog>), Error> {
    let keys = Sink::<KeyLog>::new(KEY_LOG_BYTES, budget)?;
    let capture = Sink::<Capture>::new(STREAM_BYTES, budget)?;
    let qlog = Sink::<Qlog>::new(STREAM_BYTES, budget)?;
    let sinks = Sinks {
        key_log: Some(keys.clone()),
        capture: Some(capture.clone()),
        qlog: Some(qlog.clone()),
    };
    // Give `sinks` to `diagnostics` of the options, and keep the other clones to read them.
    Ok((sinks, keys, capture, qlog))
}
```

The clones of a sink share one queue. A configuration can share a sink with another
configuration, for example one key log for a QUIC client and a TLS client. A qlog sink serves
the clients or the servers, not both, because its trace names one end.

## Write each sink to a file

`Sink::poll_read` moves the oldest bytes of the stream into your buffer. It waits while the sink
is empty, and gives `Ready(0)` at the end of the stream: the sink is empty, and no configuration or
connection holds a clone of it. This task of the [Tokio example](#run-the-example) writes one sink
to a new file, and it ends after the last connection and configuration drop:

```rust
use core::future::poll_fn;
use std::io::Write as _;
use std::path::PathBuf;

use rsnetwork::diagnostic::{Format, Sink};

async fn write<F: Format>(sink: Sink<F>, path: PathBuf) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Only the owner reads the files: the key log holds the secrets of each connection.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let mut chunk = vec![0; 64 * 1024];
    loop {
        let n = poll_fn(|cx| sink.poll_read(cx, &mut chunk)).await;
        if n == 0 {
            return Ok(());
        }
        // A file write can block: it runs on the blocking pool of the runtime.
        (file, chunk) = tokio::task::spawn_blocking(move || file.write_all(&chunk[..n]).map(|()| (file, chunk)))
            .await??;
    }
}
```

`Sink::read` gives the same bytes with no wait: 0 when the sink is empty. A host with its own
event loop calls it at each turn, or before it exits.

## Run the example

`rsnetwork-tokio/examples/diagnostics.rs` sends one HTTP/3 request, and one HTTP/1.1 request on a
TLS stream over TCP, each to a server in the same process. Its client configurations give the
connections the three sinks, and it writes `keys.log`, `capture.pcap`, and `client.sqlog`:

```sh
mkdir diagnostics
cargo run -p rsnetwork-tokio --example diagnostics -- diagnostics
```

It prints the port of each server, and the records that each sink dropped:

```text
QUIC 63118
TCP 51974
DROPPED key log 0, capture 0, qlog 0
```

The ports change at each run. The QUIC part runs only on the targets of the QUIC binding: Linux on
x86_64 and aarch64, and macOS on aarch64.

## Read the files with Wireshark

Give the key log to the TLS preference of Wireshark (Preferences, Protocols, TLS, "(Pre)-Master-
Secret log filename"), or to `tshark`. QUIC on a port other than 443 needs "Decode As". With the
port of the example:

```sh
tshark -r diagnostics/capture.pcap -o tls.keylog_file:diagnostics/keys.log \
    -d udp.port==63118,quic -Y http3
```

The capture holds only QUIC datagrams. For TLS over TCP, capture the TCP packets with the tools of
the operating system, and give Wireshark the same key log, with `-d tcp.port==<port>,tls` for a
port other than 443. When tcpdump runs as root, let your shell write the file, so that tshark can
read it as your user:

```sh
sudo tcpdump -i lo -U -w - tcp > tcp.pcap
```

The key log holds the handshake and traffic secrets of each connection. Wireshark follows each key
update from the traffic secrets.

## What each stream holds

| Format | Each record | It never holds |
| --- | --- | --- |
| `KeyLog` | One line in the NSS key log format (`SSLKEYLOGFILE`): the label, the client random, and the secret, in hexadecimal | — The whole stream is secret |
| `Capture` | One pcap record (nanosecond times, raw IP packets): each UDP datagram that a connection sent or received, in an IPv4 or IPv6 packet that rsnetwork makes from the path, with its ECN codepoint and its checksums. The stream starts with the 24-byte file header | Plaintext: each datagram is as it was on the wire |
| `Qlog` | One record of a JSON text sequence (`.sqlog`). The first record is the header of the trace. Each event names its connection in `group_id`: the original destination connection ID, in hexadecimal | An address token, a stateless reset token, stream data, a field line of HTTP/3 |

The qlog follows the drafts of its day: draft-ietf-quic-qlog-main-schema-15, with the events of
draft-ietf-quic-qlog-quic-events-14 (`urn:ietf:params:qlog:events:quic-14`) and
draft-ietf-quic-qlog-h3-events-14 (`urn:ietf:params:qlog:events:http3-14`). These events go to it:

| Events | When |
| --- | --- |
| `quic:connection_started`, `quic:parameters_set` (`local`) | The connection starts |
| `quic:parameters_set` (`remote`) | The transport parameters of the peer arrive |
| `quic:packet_sent`, `quic:packet_received` | Each packet that this end seals or opens, with its frames |
| `quic:packet_lost` | Each packet that the loss detection declares lost |
| `quic:recovery_metrics_updated` | After each ACK frame, with each metric that changed |
| `quic:connection_closed` | A close of either end, a stateless reset, or the idle timeout |
| `http3:parameters_set`, `http3:stream_type_set` | The settings and the unidirectional streams of each end |
| `http3:frame_created`, `http3:frame_parsed` | Each HTTP/3 frame. A SETTINGS frame of the peer shows the settings that this end reads. A PRIORITY_UPDATE of the peer shows when its value parses |

## Bounds and drops

A sink holds at most the bytes of its capacity. Its budget pays for them when you make it, and it
takes no other memory later. A connection adds only whole records. A record that does not fit
drops, `Sink::dropped` counts it, and the connection goes on: no record waits for room. So the
streams stay valid files after a drop, with a gap.

With no sink, a connection writes no diagnostic output.

## Times

Each time is the monotonic clock of the core, from the origin of its clock domain: the pcap
records start near 1970, and the qlog header names the clock `monotonic`, with the epoch
`unknown`. The times of one run compare with each other. An HTTP/3 event has the time of the last
drive of its connection.

## Secrets

The key log holds the secrets of each connection. A sink zeroes each byte of a key log when the
byte leaves the sink, and when the sink drops. Your buffer and your file then hold the secrets:
keep them as secret as the private key of the server, and delete them after the diagnosis. The
`Debug` output of a sink and of a configuration shows no byte of a stream.

## Errors

| Call | Error | Cause |
| --- | --- | --- |
| `Sink::new` | `Kind::Misuse` | A capture sink with fewer than 24 bytes, its file header |
| `Sink::new` | `Kind::Overload` | The budget or the memory refused the capacity |
| `ClientConfig::new`, `ServerConfig::new` | `Kind::Misuse` | The qlog sink serves the other end, or it has no room for the header of its trace (about 400 bytes) |

## Limits

- The capture holds the datagrams of QUIC connections. A QUIC endpoint also captures each
  datagram that no connection takes, and each stateless reply. It does not know their ECN
  codepoint, so they show Not-ECT.
- The qlog has no `quic:packet_dropped` event, and no event of the side flows of a connection.
