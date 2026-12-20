# rsnetwork-tokio

**DO NOT USE IN PRODUCTION.**

rsnetwork-tokio is the Tokio binding of rsnetwork. It runs the HTTP clients and servers, QUIC and HTTP/3, and the
TLS streams of rsnetwork on the Tokio runtime of the application. `client::Client` is one request call over HTTP/1.1,
HTTP/2, and HTTP/3.

rsnetwork-tokio is in development. Each release can change the API.

rsnetwork-tokio is a crate of [rsnetwork](https://github.com/loadingalias/rsnetwork).

License: Apache-2.0.
