# Choose a TLS key-exchange profile

Use the default profile for hybrid post-quantum key exchange with support for X25519 and P-256 peers.
Choose the strict profile when every connection must use hybrid key exchange.
TLS over TCP and QUIC use the same client and server configurations. [Configure TLS](tls.md#configure-each-end)

| `KeyExchangeProfile` | Client offer | Server choice |
| --- | --- | --- |
| `Default` | X25519MLKEM768, X25519, then P-256. Send key shares for the first two groups. | Use the same order. Request the hybrid share if the client lists the hybrid group without its share. |
| `Strict` | X25519MLKEM768 only. | Require X25519MLKEM768. A classical-only peer cannot complete the handshake. |
| `Classical` | X25519 only. | Require X25519. |

For a server that accepts only P-256 (`secp256r1` or `prime256v1`), keep `Default`.
The client generates the P-256 share only when the server requests it in a HelloRetryRequest.
This adds one round trip on the same connection, even when the session resumes.
[TLS 1.3 key shares](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8)

## Require hybrid key exchange

`ClientConfig::new` and `ServerConfig::new` use `Default`. Pass the profile when you create a configuration for another policy.
Keep the same trust roots, identity, and certificate clock that you use for the endpoint.

```rust
use rsnetwork::drive::Error;
use rsnetwork::tls::{ClientConfig, ClientOptions, KeyExchangeProfile};

fn strict_client(options: ClientOptions<'_>) -> Result<ClientConfig, Error> {
    ClientConfig::with_key_exchange(options, KeyExchangeProfile::Strict)
}
```

For a server, use `ServerConfig::with_key_exchange(options, KeyExchangeProfile::Strict)`.
Give the configuration to the TLS stream, HTTP client or server, or QUIC connection.
If the peer offers no common group, the handshake fails with `Kind::Unsupported`. Use a peer that supports the required group.

## Read the result

Read `negotiated()` after the handshake. On a Tokio TLS stream, await `handshake()` to get the same report.
`group` displays `X25519MLKEM768`, `X25519`, or `P-256` (`Group::SECP256R1`).
For either classical group, `classical_selection` explains the choice.

| `classical_selection` | What this end observed |
| --- | --- |
| `Some(ClassicalSelection::PeerSelected)` | The client offered hybrid. The server selected X25519 or P-256. The server can still support hybrid. |
| `Some(ClassicalSelection::NoHybridOffer)` | This default server received an offer without X25519MLKEM768. |
| `Some(ClassicalSelection::ExplicitProfile)` | This end's caller required X25519. |
| `None` | The connection negotiated X25519MLKEM768. |

If you match every `Handshake` variant, add an arm for `Handshake::ResumedWithRetry`.
Count it as a resumed session with one extra round trip. A full handshake with a HelloRetryRequest gives `Handshake::Retried`.

Read `peer.authentication` separately. For example, a strict client can negotiate X25519MLKEM768 with a server authenticated by an ECDSA P-256 certificate.
Its report contains `Group::X25519_MLKEM768` and `Authentication::EcdsaP256`. [Negotiated TLS facts](tls.md#negotiated-facts)
