//! HTTP/3 messages and wire framing (RFC 9114).
//!
//! With the default `tls` feature, `h3::Connection` exchanges requests and responses over one QUIC connection.
//! Drive the engine with each QUIC event. It reports informational heads, the final head, body regions, and the terminal outcome.
//! The host supplies time and drives QUIC datagrams. The frame decoder also works without TLS.
//! A request goes as early data only with `h3::Connection::open_early`, because an attacker can replay it.
//!
//! Each request, push, and control stream has its own [frame decoder](frame::Decoder).
//! A unidirectional stream starts with a [stream type](frame::StreamType).
//! The QPACK streams carry instructions for the connection's [QPACK codec](crate::qpack).
//!
//! A DATA frame can span two input regions. The decoder borrows each part from its region.
//!
//! ```
//! use rsnetwork::h3::frame::{Decoder, Header, Kind, Part, Stream};
//!
//! let mut frames = Decoder::new(Stream::Response);
//! // The application already processed the response HEADERS on this stream.
//! let mut first = &[0x00, 0x03, b'a'][..];
//! assert_eq!(frames.next(&mut first)?, Some(Part::Header(Header { kind: Kind::DATA, len: 3 })));
//! assert_eq!(frames.next(&mut first)?, Some(Part::Bytes { kind: Kind::DATA, bytes: b"a", end: false }));
//! let mut rest = &b"bc"[..];
//! assert_eq!(frames.next(&mut rest)?, Some(Part::Bytes { kind: Kind::DATA, bytes: b"bc", end: true }));
//! frames.finish()?;
//! # Ok::<(), rsnetwork::h3::frame::Error>(())
//! ```

pub mod frame;

#[cfg(feature = "tls")]
mod connection;
#[cfg(feature = "tls")]
mod send;
#[cfg(feature = "tls")]
pub use connection::{Code, Connection, Error, Event, Limits, Settings, Step};
#[cfg(feature = "tls")]
pub(crate) use connection::{TURNS_MAX, waits_for};

/// The calls that the client and the server of HTTP/3 share. `$refuses` says when a read refuses.
#[cfg(feature = "tls")]
macro_rules! each_end {
    ($refuses:literal) => {
        /// Drives the exchanges at `now` with no event: after each turn of QUIC, which can grant
        /// credit, and at [`deadline`](Self::deadline). Refuses as [`event`](Self::event) does.
        pub fn drive(&mut self, q: &mut quic::Connection, now: Instant) -> Result<(), Error> {
            self.check(now)?;
            self.pump(q, now)
        }

        /// Copies the next bytes of the received body of `stream` into the free capacity of
        /// `region`, as many as fit, or gives its outcome after its last byte. [`Read::Wait`]
        /// means that no byte arrived: read again after the next event of QUIC.
        #[doc = $refuses]
        pub fn read_into<B: BufferMut>(
            &mut self,
            q: &mut quic::Connection,
            stream: Stream,
            now: Instant,
            region: &mut WriteLoan<B>,
        ) -> Result<Read<'_>, Error> {
            let index = self.fill(q, stream, now)?;
            Ok(self.exchanges[index].inflow.consumer().read_into(region))
        }

        /// Gives the next part of the received body of `stream` as a view of its received region,
        /// with no copy, or its end with its outcome, or `None` when no byte arrived. Refuses as
        /// [`read_into`](Self::read_into) does.
        pub fn next(&mut self, q: &mut quic::Connection, stream: Stream, now: Instant) -> Result<Option<Part>, Error> {
            let index = self.fill(q, stream, now)?;
            Ok(self.exchanges[index].inflow.consumer().next())
        }

        /// Collects the received body of `stream` into `region`, whose free capacity bounds it.
        /// Gives [`Collect::More`] while bytes are still to come: collect again after the next
        /// event of QUIC. Only [`Collect::Complete`] holds a complete body. Refuses as
        /// [`read_into`](Self::read_into) does.
        pub fn collect<B: BufferMut>(
            &mut self,
            q: &mut quic::Connection,
            stream: Stream,
            now: Instant,
            region: &mut WriteLoan<B>,
        ) -> Result<Collect, Error> {
            loop {
                let index = self.fill(q, stream, now)?;
                let inflow = &mut self.exchanges[index].inflow;
                if inflow.waits() {
                    return Ok(Collect::More);
                }
                match inflow.consumer().collect(region) {
                    Collect::More => {}
                    collect => return Ok(collect),
                }
            }
        }

        fn find(&self, stream: Stream) -> Option<usize> {
            self.exchanges
                .iter()
                .position(|exchange| exchange.id.get() == stream.0)
        }
    };
}
#[cfg(feature = "tls")]
pub(crate) use each_end;

#[cfg(feature = "tls")]
pub(crate) fn check_transport(limits: &crate::quic::Limits) -> Result<(), crate::drive::Error> {
    if limits.streams_uni_max < 3
        || limits.stream_bytes_max == 0
        || limits.data_bytes_max == 0
        || limits.send_bytes_max == 0
    {
        return Err(crate::drive::Error::new(
            crate::drive::Kind::Misuse,
            "HTTP/3 needs three unidirectional streams and nonzero byte windows",
        ));
    }
    Ok(())
}
