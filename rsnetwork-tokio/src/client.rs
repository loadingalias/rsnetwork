//! The clients on Tokio: the calls of [`rsnetwork::client::Http1`] and
//! [`rsnetwork::client::Http2`], each of which awaits the progress that it needs. The calls are
//! those of [`rsnetwork::bind::client`] on the Tokio [`Socket`].

mod establish;
pub use establish::{connect, connect_addresses, connect_with};

use crate::Socket;

/// One HTTP/1.1 client connection on a Tokio TCP socket.
///
/// It has the calls of [`rsnetwork::client::Http1`], with its rules. One deadline covers the TLS
/// handshake, the response head, and each byte of the body. An unread body drains before the
/// next request, or the connection closes. Make it with `Http1::new(client, stream, pools)`:
/// `client` is a client of the core made with [`Clock::domain`](crate::Clock::domain), and
/// `stream` is a Tokio TCP socket connected to the server. Each call awaits its own progress, so
/// a body read moves its own bytes. A future that you drop changes nothing: the next call goes on
/// from the state of the connection. A client that drops before its close resets the connection.
pub type Http1 = rsnetwork::bind::client::Http1<Socket<rsnetwork::client::Http1>>;

/// One HTTP/2 client connection on a Tokio TCP socket, which many tasks share.
///
/// It has the calls of [`rsnetwork::client::Http2`], with its rules. Make it with
/// `Http2::new(client, stream, pools)`, as [`Http1`]. A clone is one more handle of the same
/// connection. `send` gives an [`Exchange`], the handle of one stream, which can go to a task of
/// its own. The handle that awaits drives the connection for each stream, under a short lock. It
/// wakes only the handles whose streams changed: no task, no channel, and no copy. Thus a stalled
/// body holds back only its own stream.
///
/// Only an awaited call drives the connection. While no exchange awaits, await `drive`, so the
/// client answers the control frames of the server. A connection whose last handle drops before
/// its close resets.
pub type Http2 = rsnetwork::bind::client::Http2<Socket<rsnetwork::client::Http2>>;

/// One exchange of an [`Http2`] connection: a request and its response on one stream.
///
/// An exchange that drops leaves its stream: when its exchange did not end, the stream resets
/// with `CANCEL`, and the connection goes on.
pub type Exchange = rsnetwork::bind::client::Exchange<Socket<rsnetwork::client::Http2>>;

/// One HTTP/1.1 and HTTP/2 client connection over TLS on a Tokio TCP socket, before the server
/// selected its version with ALPN.
///
/// Make it with `Http::new(client, stream, pools)`, where `client` is a
/// [`rsnetwork::client::Http`]. `select` awaits the TLS handshake, and gives the
/// [`Selected::Http1`] or the [`Selected::Http2`] client of that version, with the calls of
/// [`Http1`] or [`Http2`].
pub type Http = rsnetwork::bind::client::Http<Socket<rsnetwork::client::Http>>;

/// The client of the version that the server selected on an [`Http`].
pub type Selected = rsnetwork::bind::client::Selected<Socket<rsnetwork::client::Http>>;
