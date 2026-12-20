//! The code points of the instrumentation hook in the clients and the servers, one for each event.
//! Without the feature `hook`, each type is empty and each call does nothing, so no code remains.

#[cfg(feature = "hook")]
pub(crate) use on::{Ends, Waits, Watch};

#[cfg(not(feature = "hook"))]
pub(crate) use off::{Ends, Waits, Watch};

#[cfg(feature = "hook")]
mod on {
    use crate::body::Outcome;
    use crate::hook::{ConnectionId, Direction, End, Event, Head, emit};
    use crate::host::{Engine, Wait};
    use crate::link::Link;
    use crate::message::{RequestHead, ResponseHead, Stream, Version};
    use crate::server::Protocol;
    use crate::value::{Field, Method, Status};

    /// Where a connection is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Stage {
        New,
        Ready,
        Closed,
    }

    /// The hook state of one connection: its identity, and the connection events that it gave.
    #[derive(Debug)]
    pub(crate) struct Watch {
        connection: ConnectionId,
        stage: Stage,
        /// The exchanges that an HTTP/1.1 client started, which has no stream numbers of its own.
        exchanges: u64,
    }

    impl Watch {
        pub(crate) fn new() -> Self {
            Self {
                connection: ConnectionId::next(),
                stage: Stage::New,
                exchanges: 0,
            }
        }

        /// The connection can carry exchanges of `version`: one `Established` and one `Selected`.
        pub(crate) fn ready(&mut self, version: Version) {
            if self.stage == Stage::New {
                self.stage = Stage::Ready;
                let connection = self.connection;
                emit(Event::Established { connection });
                emit(Event::Selected { connection, version });
            }
        }

        /// The connection ended: one `Closed`.
        pub(crate) fn closed(&mut self) {
            if self.stage != Stage::Closed {
                self.stage = Stage::Closed;
                emit(Event::Closed {
                    connection: self.connection,
                });
            }
        }

        /// Reads the state of `link` after a drive: TCP, or TLS after its handshake, is ready, and
        /// a transport that ended closes the connection.
        pub(crate) fn link<E: Engine>(&mut self, link: &mut Link<E>, version: Version) {
            let ready = match link {
                Link::Plain(_) => true,
                #[cfg(feature = "tls")]
                Link::Tls(_) => link.negotiated().is_some(),
            };
            if ready {
                self.ready(version);
            }
            if let Wait::Ended(_) = link.wait() {
                self.closed();
            }
        }

        /// Starts the next exchange of an HTTP/1.1 client.
        pub(crate) fn next_exchange(&mut self) {
            self.exchanges += 1;
        }

        /// Reads the state of a server connection after a change: the version that it selected,
        /// after the TLS handshake when it has TLS, and its end.
        pub(crate) fn server(&mut self, link: &Link<Protocol>, secure: bool, closed: bool) {
            let version = match link.engine_ref() {
                Protocol::H1(..) => Some(Version::Http11),
                Protocol::H2(..) => Some(Version::Http2),
                Protocol::Pending => None,
            };
            if let Some(version) = version.filter(|_| secure) {
                self.ready(version);
            }
            if closed || matches!(link.wait(), Wait::Ended(_)) {
                self.closed();
            }
        }

        /// The stream of the last exchange of an HTTP/1.1 client: they count from 1.
        pub(crate) fn exchange(&self) -> Stream {
            Stream(self.exchanges)
        }

        pub(crate) fn opened(&self, stream: Stream) {
            emit(Event::Opened {
                connection: self.connection,
                stream,
            });
        }

        pub(crate) fn request_sent(&self, stream: Stream, method: Method<'_>, fields: &[Field<'_>]) {
            self.head(
                stream,
                Head::Request {
                    direction: Direction::Sent,
                    method: known(method),
                    fields: fields.len(),
                },
            );
        }

        pub(crate) fn request_received(&self, stream: Stream, head: &RequestHead) {
            self.head(
                stream,
                Head::Request {
                    direction: Direction::Received,
                    method: known(head.method()),
                    fields: head.fields().count(),
                },
            );
        }

        pub(crate) fn response_sent(&self, stream: Stream, status: Status, fields: &[Field<'_>]) {
            self.head(
                stream,
                Head::Response {
                    direction: Direction::Sent,
                    status,
                    fields: fields.len(),
                },
            );
        }

        pub(crate) fn response_received(&self, stream: Stream, head: &ResponseHead) {
            self.head(
                stream,
                Head::Response {
                    direction: Direction::Received,
                    status: head.status(),
                    fields: head.fields().count(),
                },
            );
        }

        fn head(&self, stream: Stream, head: Head) {
            emit(Event::Head {
                connection: self.connection,
                stream,
                head,
            });
        }

        pub(crate) fn reset(&self, stream: Stream) {
            emit(Event::Reset {
                connection: self.connection,
                stream,
            });
        }

        pub(crate) fn ended(&self, stream: Stream, outcome: &Outcome) {
            ended(self.connection, stream, outcome);
        }

        /// The end of the received body of `stream`, which its `Inflow` gives.
        pub(crate) fn ends(&self, stream: Stream) -> Ends {
            Ends(Some((self.connection, stream)))
        }
    }

    fn ended(connection: ConnectionId, stream: Stream, outcome: &Outcome) {
        let end = match outcome {
            Outcome::Complete(_) => End::Complete,
            Outcome::Truncated => End::Truncated,
            Outcome::Reset(code) => End::Reset(*code),
            Outcome::Cancelled => End::Cancelled,
            Outcome::Malformed => End::Malformed,
        };
        emit(Event::Ended {
            connection,
            stream,
            end,
        });
    }

    /// The exchange of a received body of a multiplexed connection, or `None` for a QUIC stream
    /// of no exchange.
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct Ends(Option<(ConnectionId, Stream)>);

    impl Ends {
        /// The body ended with `outcome`.
        pub(crate) fn ended(&self, outcome: &Outcome) {
            if let Some((connection, stream)) = self.0 {
                ended(connection, stream, outcome);
            }
        }

        /// Watches the body with `ends` from now: its end comes now, when the reader of the body
        /// has its `outcome`, or later.
        pub(crate) fn arm(&mut self, ends: Self, outcome: Option<&Outcome>) {
            match outcome {
                Some(outcome) => ends.ended(outcome),
                None => *self = ends,
            }
        }
    }

    /// The method when RFC 9110 defines it. An extension method is text of the peer.
    fn known(method: Method<'_>) -> Option<Method<'static>> {
        [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::CONNECT,
            Method::OPTIONS,
            Method::TRACE,
        ]
        .into_iter()
        .find(|known| *known == method)
    }

    /// Whether a write of the body of one stream waits, so that `Blocked` and `Unblocked` come
    /// once for each wait.
    #[derive(Debug)]
    pub(crate) struct Waits(bool);

    impl Waits {
        pub(crate) const fn new() -> Self {
            Self(false)
        }

        /// A write waits.
        pub(crate) fn refused(&mut self, watch: &Watch, stream: Stream) {
            if !self.0 {
                self.0 = true;
                emit(Event::Blocked {
                    connection: watch.connection,
                    stream,
                });
            }
        }

        /// A write went.
        pub(crate) fn went(&mut self, watch: &Watch, stream: Stream) {
            if self.0 {
                self.0 = false;
                emit(Event::Unblocked {
                    connection: watch.connection,
                    stream,
                });
            }
        }
    }
}

#[cfg(not(feature = "hook"))]
mod off {
    use crate::body::Outcome;
    use crate::host::Engine;
    use crate::link::Link;
    use crate::message::{RequestHead, ResponseHead, Stream, Version};
    use crate::server::Protocol;
    use crate::value::{Field, Method, Status};

    /// The hook state of a connection in a build with no hook: nothing.
    #[derive(Debug)]
    pub(crate) struct Watch;

    impl Watch {
        #[inline(always)]
        pub(crate) const fn new() -> Self {
            Self
        }

        #[inline(always)]
        #[cfg_attr(
            not(feature = "tls"),
            expect(dead_code, reason = "only the HTTP/3 types call it, and they need TLS")
        )]
        pub(crate) fn ready(&mut self, _version: Version) {}

        #[inline(always)]
        pub(crate) fn closed(&mut self) {}

        #[inline(always)]
        pub(crate) fn link<E: Engine>(&mut self, _link: &mut Link<E>, _version: Version) {}

        #[inline(always)]
        pub(crate) fn server(&mut self, _link: &Link<Protocol>, _secure: bool, _closed: bool) {}

        #[inline(always)]
        pub(crate) fn next_exchange(&mut self) {}

        #[inline(always)]
        pub(crate) const fn exchange(&self) -> Stream {
            Stream(0)
        }

        #[inline(always)]
        pub(crate) fn opened(&self, _stream: Stream) {}

        #[inline(always)]
        pub(crate) fn request_sent(&self, _stream: Stream, _method: Method<'_>, _fields: &[Field<'_>]) {}

        #[inline(always)]
        pub(crate) fn request_received(&self, _stream: Stream, _head: &RequestHead) {}

        #[inline(always)]
        pub(crate) fn response_sent(&self, _stream: Stream, _status: Status, _fields: &[Field<'_>]) {}

        #[inline(always)]
        pub(crate) fn response_received(&self, _stream: Stream, _head: &ResponseHead) {}

        #[inline(always)]
        pub(crate) fn reset(&self, _stream: Stream) {}

        #[inline(always)]
        pub(crate) fn ended(&self, _stream: Stream, _outcome: &Outcome) {}

        #[inline(always)]
        pub(crate) const fn ends(&self, _stream: Stream) -> Ends {
            Ends
        }
    }

    /// The exchange of a received body in a build with no hook: nothing.
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct Ends;

    impl Ends {
        #[inline(always)]
        pub(crate) fn ended(&self, _outcome: &Outcome) {}

        #[inline(always)]
        pub(crate) fn arm(&mut self, _ends: Self, _outcome: Option<&Outcome>) {}
    }

    /// The wait state of a stream in a build with no hook: nothing.
    #[derive(Debug)]
    pub(crate) struct Waits;

    impl Waits {
        #[inline(always)]
        pub(crate) const fn new() -> Self {
            Self
        }

        #[inline(always)]
        pub(crate) fn refused(&mut self, _watch: &Watch, _stream: Stream) {}

        #[inline(always)]
        pub(crate) fn went(&mut self, _watch: &Watch, _stream: Stream) {}
    }
}
