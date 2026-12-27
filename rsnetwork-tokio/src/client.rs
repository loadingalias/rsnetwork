//! The clients on Tokio: the calls of [`rsnetwork::client::Http1`] and
//! [`rsnetwork::client::Http2`], each of which awaits the progress that it needs. The calls are
//! those of [`rsnetwork::bind::client`] on the Tokio [`Socket`].

mod establish;
pub use establish::{connect, connect_addresses, connect_with};

use rsnetwork::bind::client::{Carry, Driver, Spawn};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::shared::Streams;

use crate::Socket;

impl<C> Spawn for Socket<C>
where
    C: Carry<rsnetwork::client::Http2> + Streams + Send + 'static,
{
    type Task = tokio::task::JoinHandle<Result<(), Error>>;

    fn spawn(driver: Driver<Self>) -> Result<Self::Task, Error> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::new(Kind::Misuse, "start the HTTP/2 client in a Tokio runtime"))?;
        Ok(runtime.spawn(driver.run()))
    }

    fn cancel(task: &Self::Task) {
        task.abort();
    }

    async fn join(task: &mut Self::Task) -> Result<(), Error> {
        task.await
            .map_err(|_| Error::new(Kind::Cancelled, "the HTTP/2 driver stopped"))?
    }
}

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
/// its own. One driver on the caller's runtime moves the bytes of every stream, even while
/// the client is idle. Call `close` to join the driver. If the last client or exchange drops
/// first, it cancels the driver and resets the socket.
pub type Http2 = rsnetwork::bind::client::Http2<Socket<rsnetwork::client::Http2>>;

/// One exchange of an [`Http2`] connection: a request and its response on one stream.
///
/// An exchange that drops leaves its stream: when its exchange did not end, the stream resets
/// with `CANCEL`, and the connection goes on.
pub type Exchange = rsnetwork::bind::client::Exchange<Socket<rsnetwork::client::Http2>>;

/// One gRPC call of an [`Http2`] connection, which `Http2::call` gives.
///
/// A call that drops leaves its stream: when the stream did not end, it resets with `CANCEL`, and
/// the connection goes on.
///
/// A unary call, and a ByteStream read whose blob comes in parts. The example runs them against a
/// loopback server that answers each call with one message:
///
/// ```
/// use core::time::Duration;
///
/// use rscodec::protobuf::{self, Session};
/// use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
/// use rsnetwork::grpc::{self, Code, Piece, Reply, Status};
/// use rsnetwork::value::{Authority, Target};
/// use rsnetwork_tokio::Clock;
/// use rsnetwork_tokio::client::Http2;
///
/// type Failure = Box<dyn std::error::Error>;
///
/// fn failed(status: &Status) -> Failure {
///     // The message of a status stays bytes: decode it only where you show it.
///     let message: Vec<u8> = status.message().collect();
///     format!("status {}: {}", status.code().0, String::from_utf8_lossy(&message)).into()
/// }
///
/// // Calls `method` with the encoded message `request`, and gives the encoded reply.
/// async fn unary(client: &Http2, method: &[u8], request: Vec<u8>) -> Result<Vec<u8>, Failure> {
///     let call = grpc::Request {
///         authority: Authority::new(b"cache.example")?,
///         method: Target::new(method)?,
///         metadata: &[],
///         message_bytes: 4 << 20,
///     };
///     // One deadline covers the whole call. The server gets it in `grpc-timeout`.
///     let mut call = client.call(&call, Clock.deadline(Duration::from_secs(10))).await?;
///     call.send_last(&Lease::from(request)).await?;
///     let mut reply = WriteLoan::new(Vec::with_capacity(64 * 1024));
///     let replied = matches!(call.collect(&mut reply).await?, Reply::Message);
///     // After its end, a call gives the same end again.
///     match call.collect(&mut reply).await? {
///         Reply::End(status) if status.code() == Code::OK && replied => Ok(reply.filled().to_vec()),
///         Reply::End(status) => Err(failed(&status)),
///         Reply::Message => Err("a unary call gave a second message".into()),
///     }
/// }
///
/// // Reads the resource `name` of a ByteStream service, and gives each part of it to `take`, as it arrives.
/// async fn read(client: &Http2, name: &str, mut take: impl FnMut(&[u8])) -> Result<(), Failure> {
///     let call = grpc::Request {
///         authority: Authority::new(b"cache.example")?,
///         method: Target::new(b"/google.bytestream.ByteStream/Read")?,
///         metadata: &[],
///         message_bytes: 4 << 20,
///     };
///     let mut call = client.call(&call, Clock.deadline(Duration::from_secs(60))).await?;
///     // `ReadRequest { string resource_name = 1; }`
///     let mut request = vec![0; 1024];
///     let length = protobuf::write(&mut request, |out| out.string(1, name))?;
///     request.truncate(length);
///     call.send_last(&Lease::from(request)).await?;
///     // Each reply is a `ReadResponse { bytes data = 10; }`. The session reads it piece by piece.
///     let mut session = None;
///     loop {
///         match call.next().await? {
///             Piece::Message { bytes, rest } => {
///                 // A view of a received region, with no copy. `rest` bytes of the message follow.
///                 let mut piece = bytes.bytes();
///                 let message = session.get_or_insert_with(|| Session::new(piece.len() + rest as usize));
///                 while let Some(part) = message.next(&mut piece)? {
///                     if part.number() == 10 {
///                         take(part.bytes()?);
///                     }
///                 }
///                 if rest == 0 {
///                     session = None;
///                 }
///             }
///             Piece::End(status) if status.code() == Code::OK => return Ok(()),
///             Piece::End(status) => return Err(failed(&status)),
///         }
///     }
/// }
/// # use core::alloc::Layout;
/// # use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
/// # use rsnetwork::body::Part;
/// # use rsnetwork::capacity::Budget;
/// # use rsnetwork::client;
/// # use rsnetwork::server::{self, Response};
/// # use rsnetwork::value::{self, Field};
/// # use rsnetwork_tokio::Pools;
/// # use rsnetwork_tokio::server::Server;
/// # let budget = Budget::new(NonZeroU64::new(1 << 24).expect("not zero"));
/// # let slot = Layout::array::<u8>(16 * 1024)?;
/// # let pools = Pools::new(&budget, NonZeroU32::new(16).expect("not zero"), slot);
/// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// # runtime.block_on(async {
/// # let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
/// # let address = listener.local_addr()?;
/// # let limits = server::Limits { cleartext: server::Cleartext::Http2, ..server::Limits::DEFAULT };
/// # let make = { let budget = budget.clone(); move || server::Http::plain(limits, Clock.domain(), &budget) };
/// # let connections = NonZeroUsize::new(16).expect("not zero");
/// # // The server answers each call with the message `ReadResponse { data: "blob" }`.
/// # let server = Server::serve(listener, connections, pools.clone(), make, |mut exchange| async move {
/// #     let typed = [Field::new(b"content-type", b"application/grpc").expect("valid")];
/// #     let status = value::Status::new(200).expect("valid");
/// #     exchange.respond_streaming(&Response { status, fields: &typed, length: None }).await?;
/// #     while let Part::Data(_) = exchange.next().await? {}
/// #     exchange.write(&Lease::from(&b"\0\0\0\0\x06\x52\x04blob"[..])).await?;
/// #     exchange.finish_with_trailers(&[Field::new(b"grpc-status", b"0").expect("valid")]).await
/// # });
/// # let core = client::Http2::plain(client::Limits::DEFAULT, Clock.domain(), &budget)?;
/// # let client = Http2::new(core, tokio::net::TcpStream::connect(address).await?, pools)?;
/// # assert_eq!(unary(&client, b"/pkg.Blobs/Get", b"name".to_vec()).await?, b"\x52\x04blob");
/// # let mut blob = Vec::new();
/// # read(&client, "blobs/1/4", |part| blob.extend_from_slice(part)).await?;
/// # assert_eq!(blob, b"blob");
/// # client.close().await?;
/// # let report = server.close(Clock.deadline(Duration::from_secs(5))).await;
/// # assert_eq!((report.accepted, report.failed, report.aborted), (1, 0, 0));
/// # Ok::<(), Failure>(())
/// # })?;
/// # Ok::<(), Failure>(())
/// ```
#[cfg(feature = "grpc")]
pub type GrpcCall = rsnetwork::bind::grpc::Call<Socket<rsnetwork::client::Http2>>;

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

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub use auto::*;

/// The automatic client on Tokio.
#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod auto {
    use core::net::SocketAddr;
    use std::io;

    use rsnetwork::bind;
    use rsnetwork::client::establish::{ConnectError, Dial, Operation};
    use tokio::net::TcpStream;

    use crate::udp::Udp;
    use crate::{Blocking, Clock, Socket};

    /// The effects of Tokio for the automatic [`Client`]: TCP connects, host lookups on the
    /// admitted blocking service or on a stub resolver, the network key, and the QUIC endpoint of
    /// the client.
    #[derive(Clone, Debug)]
    pub struct Dialer {
        blocking: Blocking,
        endpoint: Option<crate::quic::Endpoint>,
        #[cfg(feature = "dns")]
        resolver: Option<crate::dns::Resolver>,
    }

    impl Dialer {
        /// Makes the effects of a client: `blocking` runs its lookups, and `endpoint`, a client
        /// endpoint of [`quic::Endpoint::client`](crate::quic::Endpoint::client), carries its
        /// HTTP/3 connections. With no endpoint, the client uses TCP only.
        pub fn new(blocking: Blocking, endpoint: Option<crate::quic::Endpoint>) -> Self {
            Self {
                blocking,
                endpoint,
                #[cfg(feature = "dns")]
                resolver: None,
            }
        }

        /// Sends each lookup of the client to `resolver`, which also gives the HTTPS records of
        /// each origin: its first connection can then use HTTP/3.
        #[cfg(feature = "dns")]
        #[must_use]
        pub fn with_resolver(mut self, resolver: crate::dns::Resolver) -> Self {
            self.resolver = Some(resolver);
            self
        }
    }

    impl bind::auto::Dialer for Dialer {
        type Udp = Udp;
        type Tcp = Socket<rsnetwork::client::Http>;

        async fn connect(&self, peer: SocketAddr) -> io::Result<TcpStream> {
            TcpStream::connect(peer).await
        }

        async fn lookup(
            &self,
            host: &str,
            port: u16,
            dial: &Dial,
            operation: &mut Operation,
        ) -> Result<Vec<SocketAddr>, ConnectError> {
            let lookup = self
                .blocking
                .lookup_with(host, port, dial.addresses_max, || operation.attempt(Clock.now()));
            let (addresses, _place) = lookup.await?.map_err(|error| ConnectError::Io(error.kind()))?;
            Ok(addresses)
        }

        fn endpoint(&self) -> Option<&bind::quic::Endpoint<Udp>> {
            self.endpoint.as_deref()
        }

        #[cfg(feature = "dns")]
        fn resolve(
            &self,
            name: &rsnetwork::dns::wire::NameBuf,
            records: rsnetwork::dns::Records,
            deadline: rsnetwork::time::Deadline,
        ) -> Option<impl Future<Output = Result<rsnetwork::dns::Resolution, rsnetwork::drive::Error>>> {
            Some(self.resolver.as_ref()?.lookup(name, records, deadline))
        }
    }

    /// The automatic client on Tokio: one request call over HTTP/1.1, HTTP/2, and HTTP/3, with
    /// its pool and its selection policy, as [`rsnetwork::bind::auto`] says. Make it with
    /// `Client::new(dialer, config, pools)`. Clones share the pool and its HTTP/2 drivers.
    pub type Client = bind::auto::Client<Dialer>;

    /// One request of a [`Client`] in flight, across its redirects and its attempts, with the
    /// calls of each version.
    pub type Sent<'a> = bind::auto::Sent<'a, Dialer>;

    /// A WebSocket that [`Client::websocket`](bind::auto::Client::websocket) opened, on a connection
    /// of each version.
    #[cfg(feature = "websocket")]
    pub type WebSocket = bind::websocket::Socket<bind::auto::Upgraded<Dialer>>;
}
