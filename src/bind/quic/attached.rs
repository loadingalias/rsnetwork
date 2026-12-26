//! The attached channels of a connection of the endpoint: each one is a TCP stream of the binding
//! that carries [`attached::Channel`] of the core.

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::task::Poll;

use rstypes::buffer::Lease;
use rstypes::time::Deadline;

use super::{Connection, DROP_CODE, Endpoint, NO_ROOM, Socket, charge, ended, locked};
use crate::bind::{Transport, ZeroCopy, until};
use crate::drive::{Error, Kind, queued};
use crate::host::{self, Io as _, Pools, Wait};
use crate::quic::attached::{self, ChannelId, Outcome, Part, PayloadsSealed};

/// A channel of the core on its TCP stream.
type Path = host::Connection<attached::Channel>;
/// The TCP stream of a channel in the binding of `S`.
pub(super) type Stream<S> = <S as Socket>::Tcp<Path>;
/// A connected TCP stream of the binding of `S`.
type Tcp<S> = <Stream<S> as Transport>::Stream;

const ENDED: Error = Error::new(
    Kind::Partial,
    "the attached channel ended before its TCP stream took each byte",
);
const STREAM: Error = Error::new(
    Kind::Unsupported,
    "the TCP stream of an attached channel refused its options",
);
const PARENT: Error = Error::new(
    Kind::Trust,
    "the attachment of the TCP stream names no connection of the QUIC endpoint",
);

/// One end of an attached channel ([`quic::attached`](crate::quic::attached)): a reliable, ordered
/// byte stream on a TCP stream, for payloads that the application sealed before. The transport gives
/// it **no confidentiality and no integrity**.
///
/// [`Connection::open_channel`] opens one, and [`Connection::accept_channel`] gives the one that the
/// peer opened. The channel holds its connection, and ends with it. Each direction completes only
/// when the consumer of its receiver read each byte up to the final size, so the application calls
/// [`next`](Self::next) up to the end, and waits for [`delivery`](Self::delivery) before it drops the
/// bytes that it sent.
///
/// The channel moves its bytes only in its calls. To send in both directions at one time, open one
/// channel for each direction. A channel that drops resets each direction that did not complete with
/// the code 0.
pub struct Channel<S: Socket> {
    id: ChannelId,
    tcp: Stream<S>,
    connection: Connection<S>,
}

impl<S: Socket> core::fmt::Debug for Channel<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel").field("id", &self.id).finish_non_exhaustive()
    }
}

impl<S: Socket> Drop for Channel<S> {
    fn drop(&mut self) {
        let _known = self.reset(DROP_CODE);
    }
}

impl<S: Socket> Channel<S> {
    /// The identifier of the channel in its connection. The end that opened the channel names it to
    /// the peer, for example on a stream of the connection.
    pub const fn id(&self) -> ChannelId {
        self.id
    }

    /// The connection of the channel, which has the identity of the peer and the exporter for the
    /// keys of the channel.
    pub const fn connection(&self) -> &Connection<S> {
        &self.connection
    }

    /// Calls `call` until it gives a value, and moves the bytes of the TCP stream while it waits.
    async fn until<T>(&mut self, mut call: impl FnMut(&mut Path) -> Result<Option<T>, Error>) -> Result<T, Error> {
        let connection = &self.connection;
        let called = until(&mut self.tcp, |path, now| {
            path.advance(now)?;
            let called = call(path);
            connection.tell(path);
            called
        });
        called.await?.ok_or(ENDED)
    }

    /// Calls `call`, which does not wait.
    fn call<R>(&mut self, call: impl FnOnce(&mut Path) -> Result<R, Error>) -> Result<R, Error> {
        let path = self.tcp.connection_mut();
        let called = call(path);
        self.connection.tell(path);
        // The TCP stream learns the end of the channel here, so its drop is not a cut.
        path.advance(Stream::<S>::now())?;
        called
    }

    /// Waits until the TCP stream took each byte that this end gave.
    async fn sent(&mut self) -> Result<(), Error> {
        self.until(|path| Ok(path.outstanding().is_empty().then_some(()))).await
    }

    /// Queues `data` as the next bytes, with no copy. It waits while the queue is full. When you drop
    /// the future, [`written`](Self::written) tells whether the channel took the bytes.
    ///
    /// Refuses with [`Kind::Partial`] after the channel ended, and with [`Kind::Misuse`] after
    /// [`finish`](Self::finish).
    pub async fn write(&mut self, data: &Lease) -> Result<(), Error> {
        self.until(|path| queued(path.write(data))).await
    }

    /// The bytes that [`write`](Self::write) took.
    pub fn written(&self) -> u64 {
        self.tcp.connection().written()
    }

    /// Ends the bytes of this end, and waits until the TCP stream took each of them. The peer learns
    /// their count, and this end still reads. [`delivery`](Self::delivery) tells when the peer read
    /// them. Refuses with [`Kind::Partial`] after the channel ended.
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.call(Path::finish)?;
        self.sent().await
    }

    /// Waits for the outcome of the bytes of this end: [`Outcome::Complete`] when the consumer of the
    /// peer read each byte up to the end that [`finish`](Self::finish) gave, or the early end of the
    /// channel.
    ///
    /// This call gives no byte of the peer: read them with [`next`](Self::next) first.
    pub async fn delivery(&mut self) -> Result<Outcome, Error> {
        self.until(|path| Ok(path.delivery())).await
    }

    /// The bytes of this end that the consumer of the peer read, as far as this end knows.
    pub fn delivered(&self) -> u64 {
        self.tcp.connection().delivered()
    }

    /// The bytes of this end that the kernel sent with zero-copy sends, and released. Each other byte
    /// of [`written`](Self::written) went with a copy, or waits for the acknowledgement of the peer.
    pub fn zero_copy(&self) -> ZeroCopy {
        self.tcp.zero_copy()
    }

    /// Waits for the next bytes of the peer, as a view of the region that received them, or for the
    /// end of its bytes. TCP can split and join the frames of the application. This call accepts the
    /// part that the call before gave, so check each frame that a part completes before the next call.
    pub async fn next(&mut self) -> Result<Part, Error> {
        self.until(|path| Ok(path.read())).await
    }

    /// Ends the channel early with the error code `code` of the application, which the peer gets as
    /// [`Outcome::Reset`]. A direction that completed keeps its outcome. Refuses with
    /// [`Kind::Misuse`] for a code above 2^62 - 1.
    pub fn reset(&mut self, code: u64) -> Result<(), Error> {
        self.call(|path| path.reset(code))
    }

    /// Reports that a tag of the application did not match the bytes of the channel: each end gets
    /// [`Outcome::Integrity`].
    pub fn integrity_failed(&mut self) -> Result<(), Error> {
        self.call(|path| {
            path.integrity_failed();
            Ok(())
        })
    }
}

impl<S: Socket> Connection<S> {
    /// Gives the connection what changed at this end of its channel `path`.
    fn tell(&self, path: &mut Path) {
        if path.due() {
            // A connection that ended told its channels before.
            let _ended = self.call(|conn, connection| {
                conn.dirty = true;
                path.sync(connection)
            });
        }
    }

    /// The endpoint of the connection.
    pub fn endpoint(&self) -> Endpoint<S> {
        Endpoint {
            shared: self.shared.clone(),
        }
    }

    /// Opens an attached channel on `tcp`, a TCP stream that is connected to the peer, as
    /// [`attached::Channel::open`] does. The peer gives the stream to [`Endpoint::attach`], and
    /// accepts the channel by its [`id`](Channel::id), so tell it the identifier, for example on a
    /// stream of the connection. The output queue of the channel holds `queue` regions, and the
    /// budget of `pools` pays for the channel.
    ///
    /// Refuses as `open` does, and with [`Kind::Unsupported`] when the TCP stream refuses its options.
    pub async fn open_channel(
        &self,
        tcp: Tcp<S>,
        sealed: PayloadsSealed,
        queue: NonZeroUsize,
        pools: Pools,
    ) -> Result<Channel<S>, Error> {
        let budget = pools.budget().clone();
        // A TCP stream that refuses its options takes no identifier: it carries an idle connection
        // first.
        let idle = attached::Channel::accept(Deadline::at(S::now()), &budget)?;
        let mut tcp = Stream::<S>::new(idle, tcp, pools).map_err(|_| STREAM)?;
        let path = self.call(|_, connection| attached::Channel::open(connection, sealed, queue, &budget))?;
        let mut channel = Channel {
            id: path.id().expect("an open channel has its identifier"),
            connection: self.clone(),
            tcp: {
                *tcp.connection_mut() = path;
                tcp
            },
        };
        // The peer waits for the attachment, also when the next call of the application waits for the
        // peer.
        channel.sent().await?;
        Ok(channel)
    }

    /// Waits until the TCP stream of channel `id`, which the peer opened, came to
    /// [`Endpoint::attach`], and gives the channel. A TCP path can fail while the connection lives,
    /// so give this wait a limit with the timeout of your runtime.
    ///
    /// Refuses with [`Kind::Partial`] when the channel ended before its stream came, or when the
    /// application has it already, and with the error of a connection that ended.
    pub async fn accept_channel(&self, id: ChannelId) -> Result<Channel<S>, Error> {
        let tcp = poll_fn(|cx| {
            self.locked(|state, wakes| {
                state.poll(self.key, wakes, |conn, connection, _| {
                    if let Some(at) = conn
                        .attached
                        .iter()
                        .position(|(tcp, _)| tcp.connection().id() == Some(id))
                    {
                        return Poll::Ready(Ok(conn.attached.swap_remove(at).0));
                    }
                    if let Some(end) = conn.end {
                        return Poll::Ready(Err(ended(end)));
                    }
                    connection.expects_channel(id)?;
                    conn.watchers.add(cx.waker());
                    Poll::Pending
                })
            })
        });
        Ok(Channel {
            id,
            tcp: tcp.await?,
            connection: self.clone(),
        })
    }

    /// Ends each attached channel of the connection at both ends, as
    /// [`quic::Connection::retire`](crate::quic::Connection::retire) does: call it when you reload
    /// your trust or change your identity. The streams of the connection go on.
    pub fn retire(&self) -> Result<(), Error> {
        self.locked(|state, wakes| {
            state.call(self.key, wakes, |conn, connection, wakes| {
                connection.retire()?;
                conn.dirty = true;
                conn.watchers.wake(wakes);
                Ok(())
            })
        })
    }
}

impl<S: Socket> Endpoint<S> {
    /// Attaches `tcp`, a TCP stream that this host accepted, to the channel that its first bytes
    /// name: they prove the peer of a connection of this endpoint.
    /// [`Connection::accept_channel`] then gives the channel. The channel has an output queue of
    /// `queue` regions, and the budget of `pools` pays for it.
    ///
    /// Call it in a task of its own for each stream, and bound the number of these tasks: a stream
    /// that proves nothing holds its state until `deadline`. In a group of [`Workers`](super::Workers),
    /// call it on the endpoint that has the connection, for example with a TCP port for each worker.
    ///
    /// Refuses with [`Kind::Trust`] when the first bytes prove no peer of this endpoint, with
    /// [`Kind::Deadline`] when they did not come before `deadline`, and with [`Kind::Partial`] when the
    /// stream or its channel ended before. A refusal closes the stream, so the end that opened the
    /// channel learns it.
    pub async fn attach(
        &self,
        tcp: Tcp<S>,
        sealed: PayloadsSealed,
        queue: NonZeroUsize,
        pools: Pools,
        deadline: Deadline,
    ) -> Result<(), Error> {
        let budget = pools.budget().clone();
        let path = attached::Channel::accept(deadline, &budget)?;
        let mut tcp = Stream::<S>::new(path, tcp, pools).map_err(|_| STREAM)?;
        let parent = until(&mut tcp, |path, now| {
            path.advance(now)?;
            match path.wait() {
                Wait::Ended(Err(error)) => Err(error),
                _ => Ok(path.parent()),
            }
        });
        let parent = parent.await?.ok_or(PARENT)?;
        locked::<S, _>(&self.shared, |state, wakes| {
            let key = state.holder(parent).ok_or(PARENT)?;
            state.call(key, wakes, |conn, connection, wakes| {
                // A peer that ends the channels that wait gets no place for more of them.
                conn.attached.retain(|(tcp, _)| !tcp.connection().is_over());
                conn.attached.try_reserve(1).map_err(|_| NO_ROOM)?;
                let charge = charge::<Stream<S>>(&conn.budget)?;
                let attached = tcp.connection_mut().attach(connection, sealed, queue, &budget);
                // An accept that waits also learns a refusal, and the peer learns it from the driver.
                conn.dirty = true;
                conn.watchers.wake(wakes);
                attached?;
                conn.attached.push((tcp, charge));
                Ok(())
            })
        })
    }
}
