//! The TLS stream: the calls of [`rsnetwork::tls::Stream`], each of which awaits the progress that
//! it needs, for a protocol other than HTTP over TLS. The calls are those of
//! [`rsnetwork::bind::tls`] on the rsasync [`Socket`].

use crate::Socket;

/// One TLS stream on a TCP stream `S` of rsasync: an encrypted, authenticated byte stream. With a
/// movable stream, it is `Send` ([`Tcp`](crate::Tcp)).
///
/// It has the calls of [`rsnetwork::tls::Stream`], with its rules. Make it with
/// `Stream::new(stream, tcp, pools)`: `stream` is a TLS stream of the core made with
/// [`Clock::domain`](crate::Clock::domain). `tcp` is a connected TCP stream: of the local worker
/// of this thread, or movable. Each call awaits its own progress. A future that you drop
/// changes nothing: the next call goes on from the state of the stream. A stream that drops
/// before its close resets the connection.
pub type Stream<S> = rsnetwork::bind::tls::Stream<Socket<S, rsnetwork::tls::Stream>>;
