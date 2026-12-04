//! The TLS stream on Tokio, for a protocol other than HTTP over TLS: the calls of
//! [`rsnetwork::tls::Stream`], each of which awaits the progress that it needs. The calls are
//! those of [`rsnetwork::bind::tls`] on the Tokio [`Socket`].

use crate::Socket;

/// One TLS stream on a Tokio TCP socket: an encrypted, authenticated byte stream.
///
/// It has the calls of [`rsnetwork::tls::Stream`], with its rules. Make it with
/// `Stream::new(stream, tcp, pools)`: `stream` is a TLS stream of the core made with
/// [`Clock::domain`](crate::Clock::domain), and `tcp` is a connected Tokio TCP socket. Each call
/// awaits its own progress. A future that you drop changes nothing: the next call goes on from
/// the state of the stream. A stream that drops before its close resets the connection.
pub type Stream = rsnetwork::bind::tls::Stream<Socket<rsnetwork::tls::Stream>>;
