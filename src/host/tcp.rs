//! The binding of a caller-driven host to a nonblocking TCP socket.

use core::iter;
use core::mem::MaybeUninit;
use core::net::SocketAddr;
use core::time::Duration;
use std::io::{self, BorrowedBuf, ErrorKind, IoSlice, Read as _, Write as _};
use std::net::{Shutdown, TcpStream};

use rstypes::buffer::{Backing, Buffer as _, BufferMut as _, Pool, WriteLoan};
use rstypes::time::Deadline;

use super::{Io, Wait};
use crate::drive::{Ecn, Endpoint, Error, Outstanding, Received};

/// The most output regions of one write.
const GATHER_MAX: usize = 16;
/// The most bytes of one write. Windows accepts a whole write when its send buffer has room for one
/// byte, so a larger write would leave more bytes in the kernel for a slow peer, which no budget counts.
const WRITE_BYTES_MAX: usize = 1 << 20;

/// The calls of a nonblocking TCP socket that [`Tcp`] makes. A std [`TcpStream`] has them. A
/// binding implements them for the socket of its runtime, for example a runtime that must see
/// each read and write to know when the socket is ready again.
///
/// Each call returns at once. A socket that cannot move a byte now refuses with
/// [`ErrorKind::WouldBlock`].
pub trait Socket {
    /// Makes the socket ready for [`Tcp`]: nonblocking, with `TCP_NODELAY`, because each write has all
    /// the output that is ready. Gives the address of the peer and the address of this end.
    fn open(&mut self) -> io::Result<(SocketAddr, SocketAddr)>;

    /// Reads into `spare` with no zeroing, and gives the bytes that it read: the start of
    /// `spare`. No byte means the end of input.
    fn read<'a>(&mut self, spare: &'a mut [MaybeUninit<u8>]) -> io::Result<&'a mut [u8]>;

    /// Writes the first bytes of `parts`, which follow each other, with one system call, and gives how
    /// many.
    fn write(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize>;

    /// Shuts down the write side: the peer reads the end of the stream after the last byte.
    fn shutdown_write(&mut self) -> io::Result<()>;

    /// Makes the close of the socket a reset (`SO_LINGER` 0).
    fn reset_at_close(&mut self) -> io::Result<()>;
}

impl Socket for TcpStream {
    fn open(&mut self) -> io::Result<(SocketAddr, SocketAddr)> {
        self.set_nonblocking(true)?;
        self.set_nodelay(true)?;
        Ok((self.peer_addr()?, self.local_addr()?))
    }

    fn read<'a>(&mut self, spare: &'a mut [MaybeUninit<u8>]) -> io::Result<&'a mut [u8]> {
        let mut buffer = BorrowedBuf::from(spare);
        self.read_buf(buffer.unfilled())?;
        Ok(buffer.into_filled_mut())
    }

    fn write(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        match parts {
            // A plain send costs the kernel less than a gather of one part.
            [part] => io::Write::write(self, part),
            parts => self.write_vectored(parts),
        }
    }

    fn shutdown_write(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    fn reset_at_close(&mut self) -> io::Result<()> {
        self.set_linger(Some(Duration::ZERO))
    }
}

/// One nonblocking TCP socket, which moves the bytes of one connection of a caller-driven host: a
/// [`Connection`](super::Connection), a `client::Http1`, a `client::Http2`, a `server::Http`, or a
/// `tls::Stream`.
/// The socket is a std [`TcpStream`] by default, or another [`Socket`].
///
/// The application owns the event loop, its poller, and its clock. In each turn, it calls the
/// connection, for example `client.response(now)`, then [`pump`](Self::pump), and does what
/// [`Next`] says. The socket spawns no task, starts no thread, and needs no runtime.
///
/// - **Receive.** A pump reads one time when the connection waits for input or lingers. Each pump
///   takes the receive pool of the loop, which all its connections share. A TLS connection lends
///   a slot of the pool, which it decrypts in place, and it keeps the slot only while received
///   bytes wait in it. Another connection lends none, and the socket reads into a slot of the
///   pool: its reads fill the slot one after the other, so a short read keeps no slot for itself.
///   A read that gives no byte gives back the rest of its slot, and so does a pump that does not
///   read, so an idle connection holds no slot. The end of input goes to [`Io::end_input`], and a
///   failure of the socket goes to [`Io::reset`].
/// - **Send.** A pump writes the output, at most 16 regions with each system call, until the socket
///   takes only part of a write, and acknowledges the exact bytes. So a head, its body, and the frames
///   between them go out in one write. A TLS connection seals its waiting records into a slot of the
///   pool when the pump takes the output. [`new`](Self::new) sets `TCP_NODELAY`, because no later
///   write can join the output that is ready.
/// - **Linger.** At [`Wait::Linger`], after the last output, a pump shuts down the write side of
///   the socket one time.
/// - **Close.** At the release of the connection, a pump shuts down the write side after the
///   last output. [`close`](Self::close) closes the socket. Before the release, or with output
///   that did not go, it resets the connection, so the peer cannot read the close as the end of
///   the data.
///
/// A client and a server exchange one request over loopback. This loop does not wait: a real loop
/// waits in its poller as each [`Next::Wait`] says.
///
/// ```
/// use core::alloc::Layout;
/// use core::num::{NonZeroU32, NonZeroU64};
/// use std::net::{TcpListener, TcpStream};
///
/// use rsnetwork::body::Part;
/// use rsnetwork::buffer::{Buffer as _, Lease, Pool};
/// use rsnetwork::capacity::Budget;
/// use rsnetwork::client::{self, Request};
/// use rsnetwork::host::{Io as _, Next, Tcp};
/// use rsnetwork::server::{self, Response};
/// use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
/// use rsnetwork::value::{Authority, Method, Status, Target};
///
/// let budget = Budget::new(NonZeroU64::new(1 << 22).expect("not zero"));
///
/// // The monotonic clock of the host.
/// let clock = ClockDomain::new(1, Suspend::Pauses);
/// let start = std::time::Instant::now();
/// let now = || Instant::new(clock, u64::try_from(start.elapsed().as_nanos()).expect("in range"));
///
/// // The loop has 4 receive regions of 16 KiB for all its sockets, charged to the budget.
/// let slot = Layout::array::<u8>(16 * 1024)?;
/// let mut pool = Pool::new(&budget, NonZeroU32::new(4).expect("not zero"), slot)?;
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let mut near = Tcp::new(TcpStream::connect(listener.local_addr()?)?)?;
/// let mut far = Tcp::new(listener.accept()?.0)?;
///
/// let mut client = client::Http1::plain(client::Limits::DEFAULT, clock, &budget)?;
/// let mut server = server::Http::plain(server::Limits::DEFAULT, clock, &budget)?;
///
/// let request = Request {
///     method: Method::GET,
///     target: Target::new(b"/hello")?,
///     authority: Authority::new(b"127.0.0.1")?,
///     fields: &[],
///     length: Some(0),
/// };
/// let deadline = Deadline::at(Instant::new(clock, 30_000_000_000));
/// client.send(&request, deadline, now())?;
/// let (mut answered, mut response, mut received, mut closed) = (false, None, Vec::new(), false);
/// loop {
///     // Call each connection: only its calls drive it.
///     if let Some((stream, _head)) = server.request(now())? {
///         let hello = Response { status: Status::new(200)?, fields: &[], length: Some(5) };
///         answered = server.respond(stream, &hello, now())?;
///         server.write(stream, &Lease::from(b"hello".to_vec()), now())?;
///         server.finish(stream, now())?;
///         server.close(stream);
///     }
///     if response.is_none() {
///         response = client.response(now())?;
///     }
///     while response.is_some() && !closed && let Some(part) = client.next(now())? {
///         match part {
///             Part::Data(data) => received.extend_from_slice(data.bytes()),
///             Part::End(_) => {
///                 client.close(now())?;
///                 closed = true;
///             }
///         }
///     }
///     // Then pump each socket.
///     let next = (near.pump(&mut client, &mut pool)?, far.pump(&mut server, &mut pool)?);
///     if next == (Next::Released, Next::Released) {
///         break;
///     }
/// }
/// assert!(answered);
/// assert_eq!(received, b"hello");
/// assert_eq!(client.release(), Some(Ok(())));
/// assert_eq!(server.release().map(|closed| closed.result), Some(Ok(())));
/// assert!(near.close(&client).is_empty() && far.close(&server).is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Tcp<S = TcpStream> {
    socket: S,
    endpoint: Endpoint,
    /// The rest of the current slot of the pool, for a read of the next pump.
    rest: Option<Backing>,
    /// A received region that the connection gave back. The next pump gives it first.
    held: Option<Held>,
    /// The socket can give more bytes: it gave no end of input and did not fail.
    reading: bool,
    /// The socket failed: no byte comes or goes.
    failed: bool,
    /// The write side of the socket is shut down.
    shut: bool,
    /// The socket took only part of the last write.
    short: bool,
}

/// What the loop does after a [`Tcp::pump`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Call the connection now, and then pump: bytes moved, or the connection has more work.
    Now,
    /// Call the connection, and then pump, when the socket can read (`read`) or write (`write`),
    /// when a slot returns to the pool (`slot`), when a verdict comes (`verdict`), when the budget
    /// gives capacity (`capacity`), or at `deadline`. With none of these, the connection waits for
    /// your code to close an HTTP/2 stream that a reset ended. Call again after that.
    Wait {
        /// Wait until the socket can read.
        read: bool,
        /// Wait until the socket can write.
        write: bool,
        /// Wait until a slot returns to the pool: the connection waits for input or for capacity,
        /// and each slot is in use. [`Pool::arm`] wakes the loop at the next return. The connection
        /// holds no slot while it waits.
        slot: bool,
        /// Wait until [`Io::poll_verdict`] is ready: the host trust service decided on the server
        /// of a TLS client with `tls::Trust::Host`, or the parent of an attached channel told it
        /// something.
        verdict: bool,
        /// Wait until the budget gives the capacity that the connection needs: the wait of
        /// [`Io::capacity_wait`] is ready then.
        capacity: bool,
        /// The next deadline of the connection, or `None` when it has none.
        deadline: Option<Deadline>,
    },
    /// The connection can drop: give it to [`Tcp::close`].
    Released,
}

/// A received region that the connection could not take yet.
#[derive(Debug)]
enum Held {
    /// The bytes of a slot of the pool.
    Pool(Received),
    /// The region that the connection lent, with the bytes that the read added, and the room after
    /// them.
    Lent(Backing, u64),
}

/// The result of one read.
enum Read {
    /// The read gave bytes, the end of input, or a failure, so the connection has work.
    Moved,
    /// The socket has no bytes now.
    Blocked,
    /// The read did not run: a signal interrupted it, or the lent region has no room. Pump again.
    Again,
    /// Each slot of the pool is in use.
    Starved,
}

impl<S: Socket> Tcp<S> {
    /// Takes a connected socket, and opens it with [`Socket::open`]: nonblocking, with
    /// `TCP_NODELAY`. Refuses with the error of the socket when it cannot set the mode or read the
    /// two addresses.
    pub fn new(mut socket: S) -> io::Result<Self> {
        let (peer, local) = socket.open()?;
        let endpoint = Endpoint {
            peer,
            local,
            ecn: Ecn::NotEct,
            segment: None,
        };
        Ok(Self {
            socket,
            endpoint,
            rest: None,
            held: None,
            reading: true,
            failed: false,
            shut: false,
            short: false,
        })
    }

    /// The socket, for example to register it with the poller of the application. Do not read or
    /// write it.
    pub fn socket(&self) -> &S {
        &self.socket
    }

    /// Moves the bytes between the socket and `connection`, and tells what to do next.
    ///
    /// A pump returns a held region and writes each output. Then it reads once if the connection
    /// waits for input. It shuts down the write side at the linger. A
    /// failure of the socket resets the connection, so the connection reports it. Call the
    /// connection after each pump: only its calls drive it.
    ///
    /// `pool` is the pool of the loop. Its slots are the receive regions of each connection that
    /// pumps with it, and the regions that a TLS connection seals its records into. For TLS, give
    /// slots of at least
    /// [`tls::RECORD_BYTES_MAX`](crate::tls::RECORD_BYTES_MAX) bytes: a TLS connection does not
    /// use a smaller slot, and it allocates a region of its own instead. Charge the pool to the
    /// budget of the loop.
    ///
    /// Refuses with [`Kind::Overload`](crate::drive::Kind::Overload) when the connection cannot
    /// pay for its input region, after it wrote the output: release capacity, and pump again.
    pub fn pump<C: Io>(&mut self, connection: &mut C, pool: &mut Pool) -> Result<Next, Error> {
        // Only a read of this pump can fill the rest of the last slot: another connection can need
        // the slot.
        let rest = self.rest.take();
        if let Some(released) = self.released(connection) {
            return Ok(released);
        }
        let mut moved = false;
        if let Some(held) = self.held.take() {
            self.give(connection, held);
            moved = self.held.is_none();
        }
        // A write can free a receive slot. A TLS seal can change the wait.
        let (wrote, mut again) = if self.failed {
            (false, false)
        } else {
            self.write(connection, pool)
        };
        moved |= wrote;
        let wait = connection.wait();
        let (input, verdict, deadline) = match wait {
            Wait::Now => return Ok(Next::Now),
            Wait::Until { blocked, deadline } => (blocked.reads(), blocked.polls(), deadline),
            Wait::Linger { deadline } => (true, false, Some(deadline)),
            Wait::Ended(_) => (false, false, None),
        };
        let input = input && self.reading && self.held.is_none();
        let mut starved = false;
        if input {
            match self.read(connection, pool, rest)? {
                Read::Moved => moved = true,
                Read::Again => again = true,
                Read::Starved => starved = true,
                Read::Blocked => {}
            }
        }
        if let Some(released) = self.released(connection) {
            return Ok(released);
        }
        if !self.failed && !self.shut && matches!(wait, Wait::Linger { .. }) {
            moved |= self.half_close(connection);
        }
        if moved || again || self.held.is_some() {
            return Ok(Next::Now);
        }
        let capacity = connection.capacity_wait().is_some();
        Ok(Next::Wait {
            read: input && !starved,
            write: self.short,
            // TLS output that waits for capacity can also go into a slot.
            slot: starved || capacity && pool.acquire().is_err(),
            verdict,
            capacity,
            deadline,
        })
    }

    /// Closes the socket, and gives the output of `connection` that the socket did not accept.
    ///
    /// After the release of a connection with no such output, the peer reads the end of the
    /// stream. Else the close resets the connection: the peer cannot read the bytes that did not
    /// go as a complete message, for example a body that the close delimits.
    pub fn close<C: Io>(mut self, connection: &C) -> Outstanding {
        let outstanding = connection.outstanding();
        if connection.release().is_none() || !outstanding.is_empty() {
            // A socket that refuses the option failed already, so its close sends no end either.
            drop(self.socket.reset_at_close());
        }
        outstanding
    }

    /// Gives [`Next::Released`] when the connection can drop. Then the output ended, so the socket
    /// shuts down its write side after the last output: the peer reads each byte and the end of
    /// the stream, also when a later close resets the connection.
    fn released<C: Io>(&mut self, connection: &C) -> Option<Next> {
        connection.release()?;
        if !self.failed && !self.shut && connection.outstanding().is_empty() {
            // The connection ended, so a failure of the socket now changes no outcome.
            self.shut = self.socket.shutdown_write().is_ok();
        }
        Some(Next::Released)
    }

    /// Reads one time into the region that the connection lends, or else into the `rest` of the
    /// last slot, or into a free slot of `pool`. A rest with no room drops first, so that its slot
    /// can come back.
    fn read<C: Io>(&mut self, connection: &mut C, pool: &mut Pool, rest: Option<Backing>) -> Result<Read, Error> {
        let rest = rest.filter(|rest| rest.capacity() > rest.initialized());
        let (region, lent) = match connection.region(pool)? {
            Some(region) => (region, true),
            None => match rest.or_else(|| pool.acquire().ok()) {
                Some(region) => (region, false),
                None => return Ok(Read::Starved),
            },
        };
        let mut loan = WriteLoan::new(region);
        let room = loan.capacity();
        let mut result = Ok(());
        // A loan with no room reads no byte, which would look like the end of input: drive first.
        let count = if room == 0 {
            result = Err(ErrorKind::Interrupted.into());
            0
        } else {
            loan.fill_with(|spare| match self.socket.read(spare) {
                Ok(read) => read,
                Err(error) => {
                    result = Err(error);
                    &mut []
                }
            })
        };
        let region = loan.into_inner();
        let (read, end, failed) = match result {
            Ok(()) => (Read::Moved, count == 0, false),
            Err(error) if error.kind() == ErrorKind::WouldBlock => (Read::Blocked, false, false),
            Err(error) if error.kind() == ErrorKind::Interrupted => (Read::Again, false, false),
            Err(_) => (Read::Moved, false, true),
        };
        let capacity = u64::try_from(room - count).unwrap_or(u64::MAX);
        if lent {
            // The connection waits for its region also when the read gave no byte.
            self.give(connection, Held::Lent(region, capacity));
        } else if count > 0 {
            let (lease, rest) = region
                .freeze_prefix(count)
                .expect("a read initialized the bytes that it counts");
            self.rest = Some(rest);
            let received = Received {
                region: lease,
                endpoint: self.endpoint,
                capacity,
            };
            self.give(connection, Held::Pool(received));
        }
        // A read that gave no byte drops the rest of its slot, so an idle connection holds no
        // slot of the pool.
        if end {
            self.reading = false;
            connection.end_input();
        }
        if failed {
            self.fail(connection);
        }
        Ok(read)
    }

    /// Gives `held` to the connection, or keeps it when the connection cannot take it now.
    fn give<C: Io>(&mut self, connection: &mut C, held: Held) {
        self.held = match held {
            Held::Pool(received) => connection.receive(received).err().map(Held::Pool),
            Held::Lent(region, capacity) => connection
                .received(region, self.endpoint, capacity)
                .err()
                .map(|region| Held::Lent(region, capacity)),
        };
    }

    /// Writes the output until the socket takes only part of a write. The output queue bounds the
    /// writes. Gives whether the socket took a byte or failed, and whether a signal interrupted a
    /// write.
    fn write<C: Io>(&mut self, connection: &mut C, pool: &mut Pool) -> (bool, bool) {
        self.short = false;
        let (mut moved, mut interrupted) = (false, false);
        loop {
            let ready = iter::from_fn(|| connection.output(pool)).next_chunk::<GATHER_MAX>();
            let outputs = ready.map_or_else(|fewer| fewer, IntoIterator::into_iter);
            let outputs = outputs.as_slice();
            let Some(last) = outputs.last() else {
                break;
            };
            let (mut parts, mut len) = ([IoSlice::new(&[]); GATHER_MAX], 0);
            for (part, output) in parts.iter_mut().zip(outputs) {
                let bytes = output.region.bytes();
                *part = IoSlice::new(&bytes[..bytes.len().min(WRITE_BYTES_MAX - len)]);
                len += part.len();
            }
            let (accepted, failed) = match self.socket.write(&parts[..outputs.len()]) {
                Ok(0) => (0, true),
                Ok(accepted) => (accepted, false),
                Err(error) if error.kind() == ErrorKind::WouldBlock => (0, false),
                Err(error) if error.kind() == ErrorKind::Interrupted => {
                    interrupted = true;
                    (0, false)
                }
                Err(_) => (0, true),
            };
            connection
                .ack(last.id, accepted)
                .expect("the socket accepts at most the bytes of the outputs that it took");
            moved |= accepted > 0 || failed;
            if failed {
                self.fail(connection);
                break;
            }
            if accepted < len {
                self.short = !interrupted;
                break;
            }
        }
        (moved, interrupted)
    }

    /// Shuts down the write side after the last output. Gives whether the socket failed.
    fn half_close<C: Io>(&mut self, connection: &mut C) -> bool {
        if !connection.outstanding().is_empty() {
            return false;
        }
        match self.socket.shutdown_write() {
            Ok(()) => {
                self.shut = true;
                false
            }
            Err(_) => {
                self.fail(connection);
                true
            }
        }
    }

    /// Records that the socket failed: the connection resets, and no byte comes or goes after it.
    fn fail<C: Io>(&mut self, connection: &mut C) {
        self.failed = true;
        self.reading = false;
        connection.reset();
    }
}
