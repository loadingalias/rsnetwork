//! Diagnostics: the TLS key log, the packet capture of QUIC datagrams, and the qlog of QUIC and
//! HTTP/3. Each goes to a [`Sink`] that the caller makes and reads. None is on by default, and
//! none writes a file: the caller decides where the bytes go.
//!
//! - **Selection.** Give the sinks to a TLS configuration in [`Sinks`]
//!   ([`tls::ClientOptions`](crate::tls::ClientOptions),
//!   [`tls::ServerOptions`](crate::tls::ServerOptions)). Each connection of that configuration
//!   writes to them, on each binding: TLS over TCP writes the key log, and QUIC writes all three.
//! - **Bound.** A sink holds at most the bytes of its capacity, which its [`Budget`] pays for when
//!   the sink is made. The core adds only whole records. A record that does not fit is dropped
//!   and counted ([`Sink::dropped`]), and the connection goes on. No record waits for room.
//! - **Reading.** [`Sink::read`] and [`Sink::poll_read`] give the bytes in order, as one stream in
//!   the file format of the sink. Write them where the application wants, from its own task.
//! - **Time.** The capture and the qlog give the time of the monotonic clock of the core, from
//!   the origin of its domain. They need no wall clock.
//!
//! The key log holds the secrets of each connection: a reader of it can decrypt the traffic of
//! the connection. The sink zeroes each byte of a key log when the byte leaves the sink, and
//! when the sink drops. Keep the bytes that [`Sink::read`] gives as secret as the private key of
//! the server. The capture holds each datagram as it was on the wire, so it holds no plaintext.
//! The qlog holds the packet numbers, the frame types, the lengths, and the connection IDs, but no
//! address token, stateless reset token, stream data, or field value.

pub(crate) mod capture;
pub(crate) mod qlog;

use core::fmt;
use core::marker::PhantomData;
use core::num::NonZeroUsize;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rscrypto::ct::zeroize;
use rstypes::capacity::{Budget, Permit};

use crate::drive::{Error, Kind, reserve};

/// The sinks of one TLS configuration. [`Sinks::default`] has none.
#[derive(Clone, Debug, Default)]
pub struct Sinks {
    /// The TLS key log of each connection, TLS over TCP and QUIC.
    pub key_log: Option<Sink<KeyLog>>,
    /// The capture of each datagram of each QUIC connection.
    pub capture: Option<Sink<Capture>>,
    /// The qlog of each QUIC connection, and of each HTTP/3 connection over it. A qlog sink
    /// serves the clients or the servers, not both: its trace names one end.
    pub qlog: Option<Sink<Qlog>>,
}

/// The file format of a sink.
pub trait Format: sealed::Format {}

mod sealed {
    pub trait Format: 'static {
        /// The bytes are secret: the sink zeroes each byte that leaves it.
        const SECRET: bool;
        /// The bytes at the start of the stream, which the sink keeps from its start.
        const START: &'static [u8];
    }
}

/// The TLS key log format of NSS (`SSLKEYLOGFILE`): one line for each secret, with its label, the
/// client random, and the secret, in hexadecimal. Wireshark reads it with a capture of the same
/// connections. Its bytes are secret.
#[derive(Debug)]
pub struct KeyLog;

/// The pcap format, with nanosecond times and raw IP packets (link type 101). Each record is one
/// UDP datagram in an IPv4 or IPv6 packet that the core makes from the path of the datagram,
/// with its ECN codepoint and checksums.
#[derive(Debug)]
pub struct Capture;

/// qlog in JSON text sequences (`.sqlog`): the main schema of draft-ietf-quic-qlog-main-schema-15,
/// with the events of draft-ietf-quic-qlog-quic-events-14 and draft-ietf-quic-qlog-h3-events-14.
/// The `group_id` of each event is the original destination connection ID of its connection, in
/// hexadecimal.
#[derive(Debug)]
pub struct Qlog;

impl Format for KeyLog {}
impl sealed::Format for KeyLog {
    const SECRET: bool = true;
    const START: &'static [u8] = b"";
}

impl Format for Capture {}
impl sealed::Format for Capture {
    const SECRET: bool = false;
    const START: &'static [u8] = &capture::FILE_HEADER;
}

impl Format for Qlog {}
impl sealed::Format for Qlog {
    const SECRET: bool = false;
    const START: &'static [u8] = b"";
}

/// A bounded queue of diagnostic records in the format `F`. Clones share the queue. The
/// configurations and connections that write to it hold clones, so the reader sees the end of
/// the stream when only its own clone is left.
pub struct Sink<F: Format> {
    queue: Arc<Queue>,
    format: PhantomData<F>,
}

struct Queue {
    state: Mutex<State>,
    /// The most bytes that the queue holds: the capacity that the budget paid for.
    limit: usize,
    secret: bool,
}

struct State {
    bytes: VecDeque<u8>,
    dropped: u64,
    /// The reader that waits for bytes, or for the end.
    waker: Option<Waker>,
    /// The clones of the sink. The stream ends when the reader holds the last one.
    holders: usize,
    /// The end that a qlog sink serves, after its first configuration.
    side: Option<Side>,
    _charge: Permit,
}

/// The end of the connections that a qlog sink serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Client,
    Server,
}

impl Drop for State {
    fn drop(&mut self) {
        let len = self.bytes.len();
        if len != 0 {
            wipe(&mut self.bytes, 0, len);
        }
    }
}

/// Zeroes the bytes `from..to` of `bytes`.
fn wipe(bytes: &mut VecDeque<u8>, from: usize, to: usize) {
    let (front, back) = bytes.as_mut_slices();
    let split = front.len();
    zeroize(&mut front[from.min(split)..to.min(split)]);
    zeroize(&mut back[from.saturating_sub(split)..to.saturating_sub(split)]);
}

impl<F: Format> Clone for Sink<F> {
    fn clone(&self) -> Self {
        self.queue.lock().holders += 1;
        Self {
            queue: Arc::clone(&self.queue),
            format: PhantomData,
        }
    }
}

impl<F: Format> Drop for Sink<F> {
    fn drop(&mut self) {
        // The reader may now hold the last clone: it then reads the end of the stream. The count
        // changes before the wake, so the reader sees it.
        let mut state = self.queue.lock();
        state.holders -= 1;
        let waker = state.waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<F: Format> fmt::Debug for Sink<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.queue.lock();
        f.debug_struct("Sink")
            .field("bytes", &state.bytes.len())
            .field("limit", &self.queue.limit)
            .field("dropped", &state.dropped)
            .finish()
    }
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A record never panics while it holds the lock, so a poisoned state is whole.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<F: Format> Sink<F> {
    /// Makes a sink that holds at most `capacity` bytes, and charges them to `budget`. The stream
    /// of a capture starts with its 24-byte file header, and the stream of a qlog with the header
    /// of its trace, about 400 bytes: the capacity holds them too.
    ///
    /// Refuses with [`Kind::Misuse`] when `capacity` has no room for the file header of a
    /// capture, and with [`Kind::Overload`] when `budget` or the memory refuses. A configuration
    /// refuses a qlog sink with no room for the header of its trace.
    pub fn new(capacity: NonZeroUsize, budget: &Budget) -> Result<Self, Error> {
        let start = <F as sealed::Format>::START;
        if capacity.get() < start.len() {
            return Err(Error::new(
                Kind::Misuse,
                "a diagnostic sink has no room for its file header",
            ));
        }
        let (mut bytes, charge) = reserve::<u8>(capacity, budget)?;
        bytes.extend(start);
        Ok(Self {
            queue: Arc::new(Queue {
                state: Mutex::new(State {
                    bytes,
                    dropped: 0,
                    waker: None,
                    holders: 1,
                    side: None,
                    _charge: charge,
                }),
                limit: capacity.get(),
                secret: <F as sealed::Format>::SECRET,
            }),
            format: PhantomData,
        })
    }

    /// Moves the oldest bytes of the stream into `out`, at most its length. Gives their count: 0
    /// when the sink holds no byte.
    pub fn read(&self, out: &mut [u8]) -> usize {
        let mut state = self.queue.lock();
        self.take(&mut state, out)
    }

    /// Moves the oldest bytes of the stream into `out`, as [`read`](Self::read) does. When the
    /// sink holds no byte, waits for the next record, and wakes `cx` then. Gives `Ready(0)` at the
    /// end of the stream: the sink is empty, and no configuration or connection holds a clone of
    /// it. An empty `out` also gives `Ready(0)`.
    pub fn poll_read(&self, cx: &Context<'_>, out: &mut [u8]) -> Poll<usize> {
        let mut state = self.queue.lock();
        if out.is_empty() {
            return Poll::Ready(0);
        }
        let n = self.take(&mut state, out);
        if n != 0 || state.holders == 1 {
            return Poll::Ready(n);
        }
        match &mut state.waker {
            Some(waker) => waker.clone_from(cx.waker()),
            None => state.waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }

    /// The records that the sink dropped because it had no room for them.
    pub fn dropped(&self) -> u64 {
        self.queue.lock().dropped
    }

    fn take(&self, state: &mut State, out: &mut [u8]) -> usize {
        let n = out.len().min(state.bytes.len());
        let (front, back) = state.bytes.as_slices();
        let first = n.min(front.len());
        out[..first].copy_from_slice(&front[..first]);
        out[first..n].copy_from_slice(&back[..n - first]);
        if self.queue.secret {
            wipe(&mut state.bytes, 0, n);
        }
        state.bytes.drain(..n);
        n
    }

    /// Counts a record that the sink drops before it writes it.
    pub(crate) fn skip(&self) {
        let mut state = self.queue.lock();
        state.dropped = state.dropped.saturating_add(1);
    }

    /// Adds the record that `write` gives, or drops it and counts it when the sink has no room.
    pub(crate) fn record(&self, write: impl FnOnce(&mut Record<'_>)) {
        let mut state = self.queue.lock();
        let start = state.bytes.len();
        let mut record = Record {
            bytes: &mut state.bytes,
            limit: self.queue.limit,
            full: false,
        };
        write(&mut record);
        let waker = if record.full {
            if self.queue.secret {
                let end = state.bytes.len();
                wipe(&mut state.bytes, start, end);
            }
            state.bytes.truncate(start);
            state.dropped = state.dropped.saturating_add(1);
            None
        } else if start == 0 {
            state.waker.take()
        } else {
            None
        };
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Sink<Qlog> {
    /// Gives the sink to the connections of one end. The first end writes the header of the
    /// trace. Refuses with [`Kind::Misuse`] when the sink serves the other end, and when the sink
    /// has no room for the header.
    pub(crate) fn serve(&self, side: Side) -> Result<(), Error> {
        let mut state = self.queue.lock();
        match state.side {
            Some(served) if served == side => return Ok(()),
            Some(_) => {
                return Err(Error::new(
                    Kind::Misuse,
                    "a qlog sink serves the clients or the servers, not both",
                ));
            }
            None => {}
        }
        let start = state.bytes.len();
        let mut record = Record {
            bytes: &mut state.bytes,
            limit: self.queue.limit,
            full: false,
        };
        qlog::header(&mut record, side);
        if record.full {
            state.bytes.truncate(start);
            return Err(Error::new(
                Kind::Misuse,
                "a qlog sink has no room for the header of its trace",
            ));
        }
        state.side = Some(side);
        Ok(())
    }
}

/// The bytes of one record. A part that does not fit marks the record full, and the sink then
/// drops the whole record.
pub(crate) struct Record<'a> {
    bytes: &'a mut VecDeque<u8>,
    limit: usize,
    full: bool,
}

impl Record<'_> {
    /// Adds `part`.
    pub(crate) fn put(&mut self, part: &[u8]) {
        if self.full || self.limit - self.bytes.len() < part.len() {
            self.full = true;
            return;
        }
        self.bytes.extend(part);
    }

    /// Adds `bytes` in lowercase hexadecimal.
    pub(crate) fn hex(&mut self, bytes: &[u8]) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut chunk = [0; 64];
        for part in bytes.chunks(chunk.len() / 2) {
            for (pair, byte) in chunk.as_chunks_mut::<2>().0.iter_mut().zip(part) {
                *pair = [DIGITS[usize::from(byte >> 4)], DIGITS[usize::from(byte & 15)]];
            }
            self.put(&chunk[..2 * part.len()]);
        }
        // The chunk can hold a secret of the key log.
        zeroize(&mut chunk);
    }

    /// Adds `n` in decimal.
    pub(crate) fn decimal(&mut self, n: u64) {
        let mut digits = [0; 20];
        let mut at = digits.len();
        let mut rest = n;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        self.put(&digits[at..]);
    }
}

/// The key log of rustls for one configuration: each secret goes to the sink as one line.
#[derive(Debug)]
pub(crate) struct Keys(pub(crate) Sink<KeyLog>);

impl rustls::KeyLog for Keys {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        self.0.record(|record| {
            record.put(label.as_bytes());
            record.put(b" ");
            record.hex(client_random);
            record.put(b" ");
            record.hex(secret);
            record.put(b"\n");
        });
    }
}
