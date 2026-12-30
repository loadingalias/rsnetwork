# Supported platforms

rsnetwork supports a platform only after its tests ran and passed there. This page names these
platforms, what each one gives, and the last runs.

| Platform | [Tokio](tokio.md) | [rsasync](rsasync.md), both modes | [Your own event loop](caller-driven.md) |
| --- | --- | --- | --- |
| Linux on x86_64 and aarch64, with glibc or musl | Yes | Yes, on io_uring or epoll | Yes |
| macOS on aarch64 | Yes | Yes, on kqueue | Yes |
| Windows on x86_64 and aarch64 | Yes | Yes, on I/O completion ports | Yes |

"Yes" means each protocol: HTTP/1.1, HTTP/2, HTTP/3, QUIC, and TLS streams.

**Other targets:**

- **WebAssembly.** The protocol core builds, and
  [its QUIC tests run in Wasmtime](quic-conformance.md#run-the-quic-tests-on-webassembly).
- **macOS on x86_64, iOS, Android, and the BSDs.** No test has run there.

## What each platform gives

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| QUIC sends | Up to 64 datagrams in one segmented send (GSO) | Each datagram is a send of its own | Up to 64 datagrams in one segmented send (USO) |
| QUIC receives | Many datagrams in one receive (GRO) | Each datagram is a receive of its own | Many datagrams in one receive (URO) |
| ECN marks, the local address of a datagram, and path MTU discovery | Yes | Yes | Yes |
| The TCP connections of a server on several local workers of rsasync | One listener for each worker, and the kernel selects the worker | One listener, which gives each connection to the worker with the fewest | As on macOS |
| The QUIC connections of a server on several local workers of rsasync | One socket for each worker, and the kernel selects the worker | One worker gets each connection | As on macOS |
| [QUIC datagrams with no network stack](xdp.md) | Yes, with AF_XDP | No | No |
| [Host trust](host-trust.md) | No | Yes | Yes |

[The report of a UDP socket](quic-datagrams.md#the-report) counts what its datagram path did.
[Faulty network drivers](quic-datagrams.md#faulty-network-drivers) lose no connection.

## io_uring or epoll

On Linux, rsasync runs on io_uring, and on epoll when the kernel refuses io_uring. You change no code.
Two causes are usual:

- The [default seccomp profile of Docker](https://docs.docker.com/engine/security/seccomp/) blocks
  io_uring in a container.
- An administrator sets
  [`kernel.io_uring_disabled`](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html#io-uring-disabled).

The report of your runtime names the backend of each worker. When the kernel refused io_uring, it also
gives the error number, for example 1 (`EPERM`):

```rust
use rsasync::runtime::Runtime;

fn print_backends(runtime: &Runtime) {
    for worker in runtime.report().workers() {
        let driver = worker.driver();
        println!("{:?}", driver.backend());
        if let Some(error) = driver.fallback() {
            println!("the kernel refused io_uring with error {error}");
        }
    }
}
```

## The last runs

These runs are of 2026-12-28. The run on Windows aarch64 is on commit `1ca3a2e`, and each other run
is on the library code of commit `ee3e0d0`. Each one is `cargo xtask test`: the tests and the examples
of the three packages, and the doctests except on musl. On epoll, only the tests of
`rsnetwork-rsasync` ran, the package that runs on rsasync.

| Host | Kernel | C library | Backend of rsasync | Passed |
| --- | --- | --- | --- | --- |
| Linux x86_64, Ubuntu 26.04.1 | `7.0.0-1021-aws` | glibc 2.43 | io_uring | 1,308 tests, 25 doctests |
| Linux x86_64, Ubuntu 26.04.1 | `7.0.0-1021-aws` | glibc 2.43 | epoll | 301 tests |
| Linux x86_64, Ubuntu 26.04.1 | `7.0.0-1021-aws` | musl | io_uring | 1,308 tests |
| Linux x86_64, Debian 12 | `6.1.0-59-cloud-amd64` | glibc 2.36 | io_uring | 1,308 tests, 25 doctests |
| Linux aarch64, Ubuntu 26.04.1 | `7.0.0-1021-aws` | glibc 2.43 | io_uring | 1,308 tests, 25 doctests |
| Linux aarch64, Ubuntu 26.04.1 | `7.0.0-1021-aws` | glibc 2.43 | epoll | 301 tests |
| Linux aarch64, Ubuntu 26.04.1 | `7.0.0-1021-aws` | musl | io_uring | 1,308 tests |
| Linux aarch64, Debian 12 | `6.1.0-59-cloud-arm64` | glibc 2.36 | io_uring | 1,308 tests, 25 doctests |
| macOS aarch64, 27.2.1 (`26B131`) | Darwin 27.2.0 | libSystem | kqueue | 1,322 tests, 25 doctests |
| Windows x86_64, Server 2025 | `10.0.26100.34034` | UCRT | I/O completion ports | 1,304 tests, 25 doctests |
| Windows aarch64, Windows 11 Enterprise | `10.0.26200.10251` | UCRT | I/O completion ports | 1,314 tests, 25 doctests |

The Linux hosts and the Windows x86_64 host were EC2 instances: c8i (Intel Xeon 6975P-C) and c8g
(Neoverse V2). The Windows aarch64 host was a `windows-11-arm` runner of GitHub. The Mac has an Apple
M1 Pro. On each push to `main`, CI runs the suite on Linux x86_64 with glibc and with musl.

To check a host of your own, run `cargo xtask test` in a clone of the repository. The run includes the
[HTTP/1.1](conformance.md) and [QUIC](quic-conformance.md) conformance suites. The
[design models](design-models.md) have a command of their own.
