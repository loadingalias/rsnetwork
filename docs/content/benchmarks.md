# Benchmarks

`benches/load/run.py` compares an rsnetwork server with the servers that lead each job, on your
hosts. In a cell, each server has one CPU, the same load, the same responses, and TLS 1.3 with
X25519MLKEM768 and AES-128-GCM.

| Cell | Load | Rivals | Result |
| --- | --- | --- | --- |
| `http2-small` | HTTP/2, responses of 1 KiB, 100 streams for each connection | hyper, h2o, nginx | CPU time for each response, and latency at a fixed rate |
| `http3-bulk` | HTTP/3, one download of 4 GiB on one connection | nginx | CPU time for each byte at each end, and the duration |
| `idle-memory` | HTTP/1.1, HTTP/2, and HTTP/3, 5,000 connections that are idle between two requests | hyper, h2o, nginx | Memory for each connection |

## Run a cell

1. Take one or two short-lived hosts with Ubuntu 26.04 on x86_64, the toolchain of
   `rust-toolchain.toml`, and `sudo` with no password. The run installs packages, stops nginx, and
   changes network settings there.
2. Put this repository in `~/rsnetwork` on each host. With two hosts, let the load generator reach TCP
   and UDP ports 8443 to 8447 of the server.
3. Give the SSH destinations of the server and of the load generator. The same destination two times
   uses one host, on loopback with the MTU of Ethernet:

   ```sh
   python3 -I benches/load/run.py http2-small SERVER GENERATOR
   ```

The report goes to standard output. The revision, the hosts, each command, and each window go to a
file in `target/load/`. `--rounds 1` is a dry run.

## Read the result

- **R** is the cost of the rival divided by the cost of rsnetwork: above 1, rsnetwork is better. Six
  rounds in a rotating order give its 95% interval.
- rsnetwork leads when the whole interval is above 1.10 for CPU time, or above 1.25 for p99 and for
  memory.
- CPU time is the busy time of the CPU of the server, with the interrupts of its sockets. On two
  hosts, it is the busy time of the server host.
- At a fixed rate, the latency of a request starts when the generator had to send it, so a slow
  server cannot hide its delay. A server with a failed response, or with less than 99% of the rate,
  gets no latency result.
- Memory is the growth of the proportional set size (PSS) after a first load of 100 connections. The
  record gives the kernel memory of the sockets apart.
