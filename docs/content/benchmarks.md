# Benchmarks

`benches/load/run.py` compares rsnetwork with the servers and the client that lead each job, on your
hosts. In a cell, each server has one CPU, the same load, the same responses, and TLS 1.3 with
X25519MLKEM768 and AES-128-GCM.

A closed loop gives the CPU time of the server for each response:

| Cell | Load | Rivals | Fixed rates |
| --- | --- | --- | --- |
| `http1-small` | Cleartext HTTP/1.1: a GET, a POST, and a chunked POST, with answers of 2 bytes | hyper, h2o, nginx | |
| `http1-rate` | Cleartext HTTP/1.1, responses of 2 bytes | hyper, h2o, nginx | Yes |
| `http1-json` | HTTP/1.1, responses of 203 to 8,397 bytes | hyper, h2o, nginx | |
| `http1-files`, `http2-files`, `http3-files` | 20 responses of 3 to 300 KiB | hyper, h2o, nginx. For HTTP/3, nginx | |
| `http1-echo` | HTTP/1.1, a POST of 10 KiB that comes back | hyper, h2o | Yes |
| `http1-mixed`, `http2-mixed`, `http3-mixed` | Responses of 1, 8, and 64 KiB. At the fixed rates, also a POST of 1 KiB | hyper, h2o, nginx. For HTTP/3, nginx | Yes |
| `http2-small` | HTTP/2, responses of 1 KiB, 100 streams for each connection | hyper, h2o, nginx, and the Tokio binding | Yes |
| `http3-small` | HTTP/3, responses of 1 byte, 64 streams for each connection | nginx | |

A cell with fixed rates also gives the latency at 10,000 requests/s and at 70% of the maximum of the
slowest server. `http2-small` has 70% of the maximum of each server in place of 10,000 requests/s.
`http3-mixed` has 30,000 requests/s in place of the 70%.

The other cells:

| Cell | Load | Rivals | Result |
| --- | --- | --- | --- |
| `handshakes` | Connections of one request, with full and with resumed handshakes, with X25519MLKEM768 and with X25519 | hyper, h2o (full only), nginx | CPU time for each handshake |
| `http3-bulk` | One download of 4 GiB on one HTTP/3 connection | nginx | CPU time for each byte at each end, and the duration |
| `client-bulk` | 512 downloads and 512 uploads of 8 MiB with the rsnetwork client, on HTTP/1.1 and on HTTP/2 | h2load | CPU time of the client for each byte, and the duration |
| `idle-memory` | 5,000 connections of each HTTP version that are idle between two requests | hyper, h2o, nginx. For HTTP/3, nginx | Memory for each connection |
| `isolation` | 10,000 requests/s, while one stream of the connection has no reader | The same load with a reader | Latency |
| `cancellation` | 10,000 requests/s, while the client cancels 1,000 other requests/s | The same load with no cancellation | Latency |
| `migration` | A download of 32 MiB over a round trip of 20 ms, whose client changes its address | The same download with no change | The time with no data, and the time to the rate before |
| `establishment` | First requests with a round trip of 20 ms, when UDP is open, slow, or blocked | The best transport from the start | Latency |

The last four cells run the rsnetwork client against rsnetwork and against nginx, on one host.

## Run a cell

1. Take one or two short-lived hosts with Ubuntu 26.04 on x86_64, the toolchain of
   `rust-toolchain.toml`, and `sudo` with no password. The run installs packages, stops nginx, and
   changes the settings of the network and of the login there.
2. Put this repository in `~/rsnetwork` on each host. With two hosts, let the load generator reach TCP
   and UDP ports 8443 to 8447 and TCP ports 8543 to 8547 of the server.
3. Give the SSH destinations of the server and of the load generator. The same destination two times
   uses one host, on loopback with the MTU of Ethernet:

   ```sh
   python3 -I benches/load/run.py http2-small SERVER GENERATOR
   ```

The report goes to standard output. The revision, the hosts, each command, and each window go to a
file in `target/load/`. `--rounds 1` is a dry run. `--group X25519` selects the key exchange of each cell
other than `handshakes`, which has both.

## Read the result

- **R** is the cost of the rival divided by the cost of rsnetwork: above 1, rsnetwork is better. Six
  rounds in a rotating order give its 95% interval.
- rsnetwork leads when the whole interval is above 1.10 for CPU time, or above 1.25 for p99 and for
  memory. It does not lose when the whole interval is above 0.97, or above 0.95 for p99 and p99.9.
- CPU time is the time in which the CPU of the server was not idle, with the interrupts of its sockets.
  On two hosts, it is the time of each CPU of the server host.
- The report gives the load of the busiest generator. Near 100%, the generator limited the result, except
  in a cell that measures the client.
- At a fixed rate, the latency of a request starts when the generator had to send it, so a slow
  server cannot hide its delay. A server with a failed response, or with less than 99% of the rate,
  gets no latency result.
- Memory is the growth of the proportional set size (PSS) after a first load of 100 connections. The
  record gives the kernel memory of the sockets apart.
- Each load then runs one more time under probes. The record gives the system calls, the copies and their
  bytes, and the allocations for each response, or for each byte of a bulk transfer.
