//! WebSockets on the exchanges of a binding: the calls of [`websocket::Socket`], each of which
//! awaits the progress that it needs.

use core::fmt;
use core::future::poll_fn;
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rstypes::buffer::Lease;
use rstypes::capacity::Budget;

use super::client::{Carry, ENDED, Exchange, Http1, Http2, Spawn};
#[cfg(all(feature = "tls", feature = "udp"))]
use super::quic::{self, http3};
use super::{Handle, Share, server};
use crate::client::{self, ResponseDeadline};
use crate::drive::{Error, queued};
use crate::host::shared::{Streams, Waits};
use crate::message::ResponseHead;
use crate::time::{Deadline, Instant};
use crate::websocket::{self, Accept, BINARY, Carrier, Close, Code, Message, Opening, Received, Request, TEXT, encode};

/// An exchange that can carry a [`Socket`]: each exchange of the servers and of the clients, and
/// the [`Upgraded`] connection of an HTTP/1.1 client.
pub trait Duplex {
    /// The timer of one call.
    type Timer: Default;

    /// Calls `call` with the stream of the exchange and the time now until it gives a value. After the end of
    /// the connection, it refuses when `call` gives none.
    fn until<T>(
        &self,
        call: impl FnMut(&mut dyn Carrier, Instant) -> Result<Option<T>, Error>,
    ) -> impl Future<Output = Result<T, Error>>;

    /// Whether `deadline` came: else `cx` wakes at it, through `timer`.
    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Self::Timer>) -> Result<bool, Error>;

    /// The time now, on the clock of the connection.
    fn now() -> Instant;

    /// Moves the head of an HTTP/1.1 request out of its receive region, which `budget` pays for.
    fn detach(&mut self, _budget: &Budget) {}
}

/// One WebSocket on the exchange `X` of a binding.
///
/// Its calls take a shared reference, so one task can wait in [`next`](Self::next) while others
/// send. Call `next` until the socket ends, also when the application only sends: it answers each
/// ping, and completes the closing handshake. A future that you drop changes nothing. A socket that
/// drops before its end cuts its stream, and the peer gets no Close frame.
pub struct Socket<X> {
    exchange: X,
    state: Mutex<websocket::Socket>,
    budget: Budget,
    protocol: Option<Box<str>>,
}

impl<X> fmt::Debug for Socket<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socket")
            .field("state", &*self.state())
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl<X> Socket<X> {
    /// The subprotocol that the server selected.
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// The Close frame of the peer, after it came.
    pub fn closed(&self) -> Option<Close> {
        self.state().closed().cloned()
    }

    /// The exchange, for example for the head of its request.
    pub fn exchange(&self) -> &X {
        &self.exchange
    }

    fn state(&self) -> MutexGuard<'_, websocket::Socket> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<X: Duplex> Socket<X> {
    async fn new(mut exchange: X, mut state: websocket::Socket) -> Result<Self, Error> {
        let budget = exchange.until(|carrier, _| Ok(Some(carrier.budget().clone()))).await?;
        exchange.detach(&budget);
        Ok(Self {
            exchange,
            protocol: state.protocol.take(),
            state: Mutex::new(state),
            budget,
        })
    }

    /// Gives the next message when it arrives, or `None` after the closing handshake. Then
    /// [`closed`](Self::closed) gives the code of the peer. Refuses as [`websocket::Socket::next`]
    /// does, for example with [`Kind::Partial`](crate::drive::Kind::Partial) when the stream ended
    /// with no Close frame, and with [`Kind::Deadline`](crate::drive::Kind::Deadline) when the peer
    /// is silent.
    pub async fn next(&self) -> Result<Option<Message>, Error> {
        let mut timer = pin!(X::Timer::default());
        self.state().resume(X::now());
        loop {
            let mut next = pin!(self.exchange.until(|carrier, now| self.state().next(carrier, now)));
            let received = poll_fn(|cx| {
                if let Poll::Ready(received) = next.as_mut().poll(cx) {
                    return Poll::Ready(received.map(Some));
                }
                let deadline = self.state().deadline();
                match deadline {
                    Some(deadline) if X::expired(cx, deadline, timer.as_mut())? => Poll::Ready(Ok(None)),
                    _ => Poll::Pending,
                }
            });
            match received.await? {
                Some(Received::Message(message)) => return Ok(Some(message)),
                Some(Received::Closed) => return Ok(None),
                None => {
                    let expire = |carrier: &mut dyn Carrier, now| {
                        self.state().expire(carrier, now);
                        Ok(Some(()))
                    };
                    self.exchange.until(expire).await?;
                }
            }
        }
    }

    /// Sends `message`. It waits while the output has no room. A server sends the region of the
    /// message with no copy. Refuses with [`Kind::Cancelled`](crate::drive::Kind::Cancelled) after a
    /// Close frame of either end.
    pub async fn send(&self, message: &Message) -> Result<(), Error> {
        let key = self.state().key()?;
        self.write(&message.encode(key, &self.budget)?).await
    }

    /// Copies `text` into a text message and sends it, as [`send`](Self::send) does.
    pub async fn send_text(&self, text: impl AsRef<str>) -> Result<(), Error> {
        self.send_copy(TEXT, text.as_ref().as_bytes()).await
    }

    /// Copies `bytes` into a binary message and sends it, as [`send`](Self::send) does.
    pub async fn send_binary(&self, bytes: impl AsRef<[u8]>) -> Result<(), Error> {
        self.send_copy(BINARY, bytes.as_ref()).await
    }

    async fn send_copy(&self, opcode: u8, payload: &[u8]) -> Result<(), Error> {
        let key = self.state().key()?;
        self.write(&encode(opcode, payload, key, &self.budget)?).await
    }

    async fn write(&self, frame: &Lease) -> Result<(), Error> {
        let write = |carrier: &mut dyn Carrier, now| queued(self.state().write(carrier, frame, now));
        self.exchange.until(write).await
    }

    /// Closes the socket with `code` and `reason`: it sends the Close frame, drops each message that
    /// still arrives, and waits for the one of the peer. Refuses as [`websocket::Socket::close`] and
    /// [`next`](Self::next) do.
    pub async fn close(&self, code: Code, reason: &str) -> Result<(), Error> {
        self.state().close(code, reason)?;
        while self.next().await?.is_some() {}
        Ok(())
    }
}

/// Adds the call that opens a socket to `$exchange`, an exchange of a server.
macro_rules! accept {
    ([$($generics:tt)*] $exchange:ty) => {
        impl<$($generics)*> $exchange {
            /// Answers a request that opens a WebSocket, as [`Accept::answer`] does, and gives the
            /// socket. Gives `None` when the answer is a refusal, for example of a request that
            /// asks for no socket: its response is then complete.
            pub async fn websocket(mut self, accept: &Accept<'_>) -> Result<Option<Socket<Self>>, Error> {
                let answer = accept.answer(self.head());
                self.respond(&answer.response(&answer.fields())).await?;
                match answer.socket(Self::now()) {
                    Some(state) => Socket::new(self, state).await.map(Some),
                    None => Ok(None),
                }
            }
        }
    };
}

accept!([B: Share<Connection = crate::server::Http>] server::Exchange<B>);

impl<B: Share<Connection = crate::server::Http>> Duplex for server::Exchange<B> {
    type Timer = B::Timer;

    async fn until<T>(
        &self,
        mut call: impl FnMut(&mut dyn Carrier, Instant) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        self.handle
            .until(self.sending(), |server, now| call(&mut (server, self.stream), now))
            .await
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut B::Timer>) -> Result<bool, Error> {
        B::expired(cx, deadline, timer)
    }

    fn now() -> Instant {
        B::now()
    }

    fn detach(&mut self, budget: &Budget) {
        if let Some(head) = &mut self.head {
            head.detach(budget);
        }
    }
}

/// What the server answered to the request of a client: its head, and the socket, or the exchange `R`
/// of an ordinary response that refused the socket.
pub type Answered<X, R = X> = (ResponseHead, Result<Socket<X>, R>);

/// The answer `head` of the server to `opening`, on `exchange`, which `share` makes the carrier.
pub(super) async fn answered<X: Duplex, R>(
    opening: Opening<'_>,
    head: ResponseHead,
    exchange: R,
    share: impl FnOnce(R) -> X,
) -> Result<Answered<X, R>, Error> {
    let socket = match opening.socket(&head, X::now())? {
        Some(state) => Ok(Socket::new(share(exchange), state).await?),
        None => Err(exchange),
    };
    Ok((head, socket))
}

/// The connection of an HTTP/1.1 client that carries a [`Socket`]. It ends with the socket.
pub struct Upgraded<B: Share<Connection: Carry<client::Http1> + Streams>>(Handle<B>);

impl<B: Share<Connection: Carry<client::Http1> + Streams>> Upgraded<B> {
    pub(super) fn new(client: Http1<B>) -> Self {
        Self(Handle::of(*client.transport))
    }
}

impl<B: Share<Connection: Carry<client::Http1> + Streams>> fmt::Debug for Upgraded<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upgraded").finish_non_exhaustive()
    }
}

impl<B: Share<Connection: Carry<client::Http1> + Streams>> Duplex for Upgraded<B> {
    type Timer = B::Timer;

    async fn until<T>(
        &self,
        mut call: impl FnMut(&mut dyn Carrier, Instant) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        self.0
            .until(Waits::Connection, |client, now| call(client.carried(), now))
            .await
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut B::Timer>) -> Result<bool, Error> {
        B::expired(cx, deadline, timer)
    }

    fn now() -> Instant {
        B::now()
    }
}

impl<B: Share<Connection: Carry<client::Http1> + Streams>> Http1<B> {
    /// Opens a WebSocket with `request`, with `deadline` for the answer of the server. The socket
    /// takes the whole connection. A server that refuses the socket gives the client back, for the
    /// body of its response and for the next request.
    pub async fn websocket(
        mut self,
        request: Request<'_>,
        deadline: impl Into<ResponseDeadline>,
    ) -> Result<Answered<Upgraded<B>, Self>, Error> {
        let opening = Opening::new(request)?;
        self.send_opening(&opening, deadline.into()).await?;
        let head = self.response().await?;
        answered(opening, head, self, Upgraded::new).await
    }

    /// Sends `opening`, as [`send`](Self::send) sends a request.
    pub(super) async fn send_opening(
        &mut self,
        opening: &Opening<'_>,
        deadline: ResponseDeadline,
    ) -> Result<(), Error> {
        let sent = super::until(&mut *self.transport, |client, now| {
            Ok(opening.send_http1(client.carried(), deadline, now)?.then_some(()))
        });
        sent.await?.ok_or(ENDED)
    }
}

impl<B: Spawn> Duplex for Exchange<B> {
    type Timer = B::Timer;

    async fn until<T>(
        &self,
        mut call: impl FnMut(&mut dyn Carrier, Instant) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        self.handle
            .until(Waits::Stream(self.stream), |client, now| {
                call(&mut (client.carried(), self.stream), now)
            })
            .await
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut B::Timer>) -> Result<bool, Error> {
        B::expired(cx, deadline, timer)
    }

    fn now() -> Instant {
        B::now()
    }
}

impl<B: Spawn> Http2<B> {
    /// Opens a WebSocket on a new stream with `request`, with `deadline` for the answer of the
    /// server, as [`Opening::send_http2`] does. It also waits for the SETTINGS of the server, and
    /// refuses with [`Kind::Unsupported`](crate::drive::Kind::Unsupported) when they do not allow
    /// it.
    pub async fn websocket(
        &self,
        request: Request<'_>,
        deadline: impl Into<ResponseDeadline>,
    ) -> Result<Answered<Exchange<B>>, Error> {
        let opening = Opening::new(request)?;
        let mut exchange = self.send_opening(&opening, deadline.into()).await?;
        let head = exchange.response().await?;
        answered(opening, head, exchange, core::convert::identity).await
    }

    /// Sends `opening` on a new stream, as [`send`](Self::send) sends a request.
    pub(super) async fn send_opening(
        &self,
        opening: &Opening<'_>,
        deadline: ResponseDeadline,
    ) -> Result<Exchange<B>, Error> {
        let sent = self.open(deadline.lifetime(), |client, now| {
            opening.send_http2(client, deadline, now)
        });
        Ok(self.exchange(sent.await?))
    }
}

/// The exchanges of HTTP/3, and the one of a server for each version.
#[cfg(all(feature = "tls", feature = "udp"))]
mod multiplexed {
    use super::*;
    use crate::body::{Inflow, Part};
    use crate::drive::Kind;
    use crate::websocket::sealed::Sealed;

    const LEFT: Error = Error::new(Kind::Cancelled, "the QUIC connection left");

    /// A stream whose QUIC connection left, with the budget of its messages: it gives what arrived, and takes
    /// no output.
    type Left<'a> = (&'a mut Inflow, Budget);

    impl Sealed for Left<'_> {}
    impl Carrier for Left<'_> {
        fn budget(&self) -> &Budget {
            &self.1
        }

        fn next(&mut self, _now: Instant) -> Result<Option<Part>, Error> {
            self.0.feed();
            Ok(self.0.consumer().next())
        }

        fn write(&mut self, _data: &Lease, _now: Instant) -> Result<(), Error> {
            Err(LEFT)
        }

        fn finish(&mut self, _now: Instant) -> Result<(), Error> {
            Err(LEFT)
        }

        fn cancel(&mut self) {}
    }

    accept!([S: quic::Socket] http3::Exchange<S>);
    accept!([B: Share<Connection = crate::server::Http>, S: quic::Socket] http3::Any<B, S>);

    /// Implements [`Duplex`] for `$exchange`, whose core `$core` gives.
    macro_rules! duplex {
        ($exchange:ident, $core:ident) => {
            impl<S: quic::Socket> Duplex for http3::$exchange<S> {
                type Timer = S::Timer;

                async fn until<T>(
                    &self,
                    mut call: impl FnMut(&mut dyn Carrier, Instant) -> Result<Option<T>, Error>,
                ) -> Result<T, Error> {
                    let stream = self.stream;
                    let mut call = |core: &mut http3::Core, transport: Option<&mut crate::quic::Connection>, now| {
                        let core = core.$core()?;
                        let Some(transport) = transport else {
                            let budget = core.budget().clone();
                            let called = call(&mut (core.fill(None, stream, now)?, budget), now);
                            // A call that needs the output gets the error of the end.
                            return called.or_else(|error| if error == LEFT { Ok(None) } else { Err(error) });
                        };
                        call(&mut (core, transport, stream), now)
                    };
                    poll_fn(|cx| self.connection.poll_http(cx, Some(stream), &mut call)).await
                }

                fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut S::Timer>) -> Result<bool, Error> {
                    S::expired(cx, deadline, timer)
                }

                fn now() -> Instant {
                    S::now()
                }
            }
        };
    }
    duplex!(Exchange, server);
    duplex!(Sent, client);

    impl<B: Share<Connection = crate::server::Http>, S: quic::Socket> Duplex for http3::Any<B, S> {
        // The two transports of one binding have one clock.
        type Timer = B::Timer;

        async fn until<T>(
            &self,
            call: impl FnMut(&mut dyn Carrier, Instant) -> Result<Option<T>, Error>,
        ) -> Result<T, Error> {
            match self {
                Self::Stream(exchange) => exchange.until(call).await,
                Self::Quic(exchange) => exchange.until(call).await,
            }
        }

        fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut B::Timer>) -> Result<bool, Error> {
            B::expired(cx, deadline, timer)
        }

        fn now() -> Instant {
            B::now()
        }

        fn detach(&mut self, budget: &Budget) {
            if let Self::Stream(exchange) = self {
                exchange.detach(budget);
            }
        }
    }

    impl<S: quic::Socket> http3::Client<S> {
        /// Opens a WebSocket on a new stream with `request`, with `deadline` for the answer of the
        /// server, as [`Opening::send_http3`] does. It also waits for the SETTINGS of the server, and
        /// refuses with [`Kind::Unsupported`] when they do not allow it.
        pub async fn websocket(
            &self,
            request: Request<'_>,
            deadline: impl Into<ResponseDeadline>,
        ) -> Result<Answered<http3::Sent<S>>, Error> {
            let opening = Opening::new(request)?;
            let mut exchange = self.send_opening(&opening, deadline.into()).await?;
            let head = exchange.response().await?;
            answered(opening, head, exchange, core::convert::identity).await
        }

        /// Sends `opening` on a new stream, as [`send`](Self::send) sends a request.
        pub(in crate::bind) async fn send_opening(
            &self,
            opening: &Opening<'_>,
            deadline: ResponseDeadline,
        ) -> Result<http3::Sent<S>, Error> {
            let sent = self.connection.http(None, |core, transport, now| {
                opening.send_http3(core.client()?, transport, deadline, now)
            });
            Ok(self.sent(sent.await?))
        }
    }
}
