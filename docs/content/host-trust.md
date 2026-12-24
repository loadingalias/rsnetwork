# Verify servers with the trust service of the host

With `Trust::Host`, the trust service of the operating system verifies the certificate chain of a
server. With [`Trust::System` and `Trust::Roots`](tls.md#trust-the-anchors-of-the-system), rscrypto
verifies it. Select host trust for a policy that only the service applies, for example certificate
transparency or a distrust after a date.

Only your configuration selects host trust. No failure of another profile leads to it.

| | `Trust::System` and `Trust::Roots` | `Trust::Host` |
| --- | --- | --- |
| Verifies the chain | rscrypto | The operating system |
| Verifies the signature of the handshake | rscrypto | rscrypto |
| Server certificates | ECDSA, Ed25519, RSA, and ML-DSA | ECDSA with P-256 or P-384, and RSA |
| Network requests | None | None, or [requests with a deadline](#permit-network-requests) |
| Revocation | The lists of `ClientConfig::with_crls` | The status that the service has. It takes no list |
| [One connection for several names](pool.md#one-connection-for-several-names) | Yes | No |
| `Peer::trust` | `Verifier::System(source)` or `Verifier::Roots` | `Verifier::Host(service)` |

| Supported target | `HostService` |
| --- | --- |
| macOS on aarch64 | `SecurityFramework` |
| Windows Server 2025 on x86_64 | `CryptoApi` |
| Windows 11 on aarch64 | `CryptoApi` |

## Select host trust

The service can block, so each evaluation is a job of a bounded blocking service. Make the profile
from the `Blocking` of your binding. This example uses Tokio, and `rsnetwork_rsasync::Blocking` has
the same call:

```rust
use std::sync::Arc;

use rsnetwork::capacity::Budget;
use rsnetwork::drive::Error;
use rsnetwork::tls::{ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Resumption, Trust};
use rsnetwork_tokio::Blocking;

fn client_config(blocking: &Blocking, budget: &Budget) -> Result<ClientConfig, Error> {
    let host = blocking.host_trust()?;
    ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Host(&host),
        identity: None,
        protocols: &[b"h2", b"http/1.1"],
        resumption: Resumption::Off,
        budget,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
}
```

The configuration works over TCP and QUIC. A full handshake takes one place of the blocking service.
With no free place, it ends with `Kind::Overload`.

## Drive the connection yourself

1. Give `HostTrust::new` a closure that moves each `Evaluation` to a thread that can block. The
   closure returns at once, and it bounds the evaluations that wait.
2. Call `Evaluation::run` on that thread.
3. When the connection waits for `Blocked::Verdict`, call `Io::poll_verdict(cx)`, or
   `quic::Connection::poll_verdict(cx)`. It wakes your task when the verdict comes.
4. Drive the connection again.

```rust
use std::sync::mpsc::sync_channel;
use std::thread;

use rsnetwork::drive::{Error, Kind};
use rsnetwork::tls::{Evaluation, HostTrust};

const FULL: Error = Error::new(Kind::Overload, "the trust thread has no free place");

fn host_trust() -> Result<HostTrust, Error> {
    let (queue, evaluations) = sync_channel::<Evaluation>(16);
    thread::spawn(move || evaluations.into_iter().for_each(Evaluation::run));
    HostTrust::new(move |evaluation| queue.try_send(evaluation).map_err(|_| FULL))
}
```

## Permit network requests

By default, the service uses only what the server sent and what the host has. A server that does not
send its intermediate certificates then gives `Kind::Trust`, unless the host has them.

`HostTrust::with_retrieval(timeout)` permits the requests of the service for intermediate
certificates, revocation status, and new roots. Such a request can tell the certificate authority
which server you use.

After `timeout`, the handshake ends with `Kind::Deadline`. The evaluation keeps its place until the
operating system returns.

## Know the limits

- The subject alternative names of the certificate must contain the name of the server.
- A resumed session keeps the decision of its first connection.
- Windows checks the revocation of the server certificate only. A status that it cannot get refuses
  no chain.
- Both services report a certificate that is not valid yet as expired.

## Errors

A chain that the service refuses gives `Kind::Trust`, with a reason of the
[TLS page](tls.md#errors). These errors are of host trust only:

| Cause | `Kind` | Reason |
| --- | --- | --- |
| The target has no trust service | `Unsupported` | `this target has no host trust service: use the anchors of the system or your roots` |
| `ClientConfig::with_crls` got a list | `Misuse` | `the host trust service takes no revocation list of the caller` |
| The blocking service has no free place | `Overload` | The reason of the blocking service |
| The budget or the memory has no room for the chain | `Overload` | `the budget or the memory refused an evaluation of the host trust service` |
| The verdict did not come in `timeout` | `Deadline` | `the host trust service gave no verdict before the deadline of its retrieval` |
| Retrieval is on, and the host has no clock | `Unsupported` | `the retrieval of host trust has a deadline, and the host has no clock` |
| The host dropped the `Evaluation` before it ran | `Cancelled` | `the host dropped an evaluation of its trust service before it ran` |
