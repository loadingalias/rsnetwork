//! The qlog events of QUIC and HTTP/3, in JSON text sequences (draft-ietf-quic-qlog-main-schema-15,
//! draft-ietf-quic-qlog-quic-events-14, and draft-ietf-quic-qlog-h3-events-14).
//!
//! Each string that an event writes is a fixed name, a number, an IP address, or hexadecimal, so
//! no byte needs an escape.

use core::fmt::{self, Write as _};
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use super::{Qlog, Record, Side, Sink};
use crate::quic::frame::{self, Direction, Frame};
use crate::quic::{ConnectionId, Path};
use crate::time::Instant;

/// The first record of a trace: the schemas, the clock, and the end that the trace observes.
pub(crate) fn header(record: &mut Record<'_>, side: Side) {
    record.put(b"\x1e{\"file_schema\":\"urn:ietf:params:qlog:file:sequential\",");
    record.put(b"\"serialization_format\":\"application/qlog+json-seq\",\"trace\":{");
    record.put(b"\"common_fields\":{\"time_format\":\"relative_to_epoch\",");
    record.put(b"\"reference_time\":{\"clock_type\":\"monotonic\",\"epoch\":\"unknown\"}},");
    record.put(match side {
        Side::Client => b"\"vantage_point\":{\"type\":\"client\"},".as_slice(),
        Side::Server => b"\"vantage_point\":{\"type\":\"server\"},".as_slice(),
    });
    record.put(b"\"event_schemas\":[\"urn:ietf:params:qlog:events:quic-14\",");
    record.put(b"\"urn:ietf:params:qlog:events:http3-14\"]}}\n");
}

impl fmt::Write for Record<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put(s.as_bytes());
        Ok(())
    }
}

/// The members of one JSON object, with the comma before each one after the first.
pub(crate) struct Object<'r, 'a> {
    record: &'r mut Record<'a>,
    first: bool,
}

impl<'a> Object<'_, 'a> {
    /// Starts the member `name`, and gives the record for its value.
    fn key(&mut self, name: &str) -> &mut Record<'a> {
        if !core::mem::take(&mut self.first) {
            self.record.put(b",");
        }
        self.record.put(b"\"");
        self.record.put(name.as_bytes());
        self.record.put(b"\":");
        self.record
    }

    pub(crate) fn number(&mut self, name: &str, n: u64) {
        self.key(name).decimal(n);
    }

    pub(crate) fn text(&mut self, name: &str, text: &str) {
        let record = self.key(name);
        record.put(b"\"");
        record.put(text.as_bytes());
        record.put(b"\"");
    }

    pub(crate) fn hex(&mut self, name: &str, bytes: &[u8]) {
        let record = self.key(name);
        record.put(b"\"");
        record.hex(bytes);
        record.put(b"\"");
    }

    pub(crate) fn flag(&mut self, name: &str, value: bool) {
        self.key(name).put(if value { b"true" } else { b"false" });
    }

    /// A time or a duration, in milliseconds with a fraction to the nanosecond.
    fn milliseconds(&mut self, name: &str, time: Duration) {
        milliseconds(self.key(name), time);
    }

    pub(crate) fn object(&mut self, name: &str, members: impl FnOnce(&mut Object<'_, 'a>)) {
        object(self.key(name), members);
    }

    fn array(&mut self, name: &str, items: impl FnOnce(&mut Record<'a>)) {
        let record = self.key(name);
        record.put(b"[");
        items(record);
        record.put(b"]");
    }

    /// The lengths of an entity, with no data.
    fn raw(&mut self, length: usize, payload: Option<usize>) {
        self.object("raw", |raw| {
            raw.number("length", length as u64);
            if let Some(payload) = payload {
                raw.number("payload_length", payload as u64);
            }
        });
    }
}

fn object<'a>(record: &mut Record<'a>, members: impl FnOnce(&mut Object<'_, 'a>)) {
    record.put(b"{");
    members(&mut Object { record, first: true });
    record.put(b"}");
}

fn milliseconds(record: &mut Record<'_>, time: Duration) {
    let nanos = time.as_nanos();
    record.decimal(u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX));
    let fraction = (nanos % 1_000_000) as u32;
    if fraction != 0 {
        let mut digits = *b".000000";
        let mut rest = fraction;
        for digit in digits[1..].iter_mut().rev() {
            *digit = b'0' + (rest % 10) as u8;
            rest /= 10;
        }
        record.put(&digits);
    }
}

/// The qlog of one connection: its sink, the ID of its group, and the recovery metrics that it
/// logged last.
#[derive(Clone)]
pub(crate) struct Trace {
    sink: Sink<Qlog>,
    group: ConnectionId,
    last: Metrics,
}

/// The recovery metrics of the active path.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Metrics {
    pub(crate) min_rtt: Option<Duration>,
    pub(crate) smoothed_rtt: Duration,
    pub(crate) latest_rtt: Duration,
    pub(crate) rtt_variance: Duration,
    pub(crate) pto_count: u32,
    pub(crate) congestion_window: u64,
    pub(crate) bytes_in_flight: u64,
}

/// Whether this end or its peer caused an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Initiator {
    Local,
    Remote,
}

impl Initiator {
    const fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

/// The type of a QUIC packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketType {
    Initial,
    Handshake,
    OneRtt,
}

impl PacketType {
    const fn name(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Handshake => "handshake",
            Self::OneRtt => "1RTT",
        }
    }
}

/// The header of a packet that the qlog shows.
pub(crate) struct Header {
    pub(crate) kind: PacketType,
    pub(crate) number: u64,
    pub(crate) dcid: ConnectionId,
    /// The source connection ID of a long header.
    pub(crate) scid: Option<ConnectionId>,
}

/// One packet that this end sent or received, with its plaintext frames.
pub(crate) struct Packet<'p> {
    pub(crate) header: Header,
    /// The bytes of the packet on the wire.
    pub(crate) length: usize,
    pub(crate) payload: &'p [u8],
    /// The `ack_delay_exponent` of the end that sent the packet.
    pub(crate) ack_delay_exponent: u8,
}

/// Why a connection closed.
pub(crate) enum Close {
    /// A CONNECTION_CLOSE of the transport, with its error code.
    Transport(u64),
    /// A CONNECTION_CLOSE of the application, with its error code.
    Application(u64),
    IdleTimeout,
    StatelessReset,
}

impl Trace {
    /// The trace of a connection whose original destination connection ID is `group`.
    pub(crate) fn new(sink: Sink<Qlog>, group: ConnectionId) -> Self {
        Self {
            sink,
            group,
            last: Metrics::default(),
        }
    }

    fn event(&self, now: Instant, name: &str, data: impl FnOnce(&mut Object<'_, '_>)) {
        self.sink.record(|record| {
            record.put(b"\x1e");
            object(record, |event| {
                event.milliseconds("time", Duration::from_nanos(now.as_nanos()));
                event.text("name", name);
                event.hex("group_id", self.group.as_bytes());
                event.object("data", data);
            });
            record.put(b"\n");
        });
    }

    /// `quic:connection_started`, with the addresses of `path` and the first connection ID of
    /// each end.
    pub(crate) fn started(&self, now: Instant, path: Path, local: ConnectionId, remote: ConnectionId) {
        self.event(now, "quic:connection_started", |data| {
            for (name, address, id) in [("local", path.local, local), ("remote", path.peer, remote)] {
                data.object(name, |end| {
                    address_of(end, address);
                    end.array("connection_ids", |ids| {
                        ids.put(b"\"");
                        ids.hex(id.as_bytes());
                        ids.put(b"\"");
                    });
                });
            }
        });
    }

    /// `quic:parameters_set`, with the transport parameters of one end. No stateless reset token.
    pub(crate) fn parameters(&self, now: Instant, initiator: Initiator, p: &crate::quic::params::Parameters) {
        self.event(now, "quic:parameters_set", |data| {
            data.text("initiator", initiator.name());
            for (name, id) in [
                ("original_destination_connection_id", p.original_destination_cid),
                ("initial_source_connection_id", p.initial_source_cid),
                ("retry_source_connection_id", p.retry_source_cid),
            ] {
                if let Some(id) = id {
                    data.hex(name, id.as_bytes());
                }
            }
            data.flag(
                "disable_active_migration",
                p.migration == crate::quic::params::Migration::Disabled,
            );
            if let Some(idle) = p.idle_timeout {
                data.number("max_idle_timeout", u64::try_from(idle.as_millis()).unwrap_or(u64::MAX));
            }
            data.number("max_udp_payload_size", p.udp_payload_bytes_max);
            data.number("ack_delay_exponent", u64::from(p.ack_delay_exponent));
            data.number(
                "max_ack_delay",
                u64::try_from(p.ack_delay_max.as_millis()).unwrap_or(u64::MAX),
            );
            data.number("active_connection_id_limit", p.connection_ids_active_max);
            data.number("initial_max_data", p.data_bytes_initial);
            data.number("initial_max_stream_data_bidi_local", p.stream_bytes_bidi_local_initial);
            data.number(
                "initial_max_stream_data_bidi_remote",
                p.stream_bytes_bidi_remote_initial,
            );
            data.number("initial_max_stream_data_uni", p.stream_bytes_uni_initial);
            data.number("initial_max_streams_bidi", p.streams_bidi_initial);
            data.number("initial_max_streams_uni", p.streams_uni_initial);
            if let Some(max) = p.datagram_bytes_max {
                data.number("max_datagram_frame_size", max);
            }
        });
    }

    /// `quic:packet_sent` or `quic:packet_received`, with the frames of the packet.
    pub(crate) fn packet(&self, now: Instant, sent: bool, packet: &Packet<'_>) {
        let name = if sent {
            "quic:packet_sent"
        } else {
            "quic:packet_received"
        };
        self.event(now, name, |data| {
            let header = &packet.header;
            data.object("header", |h| {
                h.text("packet_type", header.kind.name());
                h.number("packet_number", header.number);
                if let Some(scid) = header.scid {
                    h.hex("scid", scid.as_bytes());
                }
                h.hex("dcid", header.dcid.as_bytes());
            });
            data.raw(packet.length, Some(packet.payload.len()));
            data.array("frames", |frames| {
                let mut rest = packet.payload;
                let mut first = true;
                // Each frame takes at least one byte, so the walk ends with the payload.
                while let Ok((frame, len)) = Frame::parse(rest) {
                    if !core::mem::take(&mut first) {
                        frames.put(b",");
                    }
                    object(frames, |f| quic_frame(f, &frame, len, packet.ack_delay_exponent));
                    rest = &rest[len..];
                }
            });
        });
    }

    /// `quic:packet_lost`, for the packet `number` of `kind`.
    pub(crate) fn lost(&self, now: Instant, kind: PacketType, number: u64, reordered: bool) {
        self.event(now, "quic:packet_lost", |data| {
            data.object("header", |h| {
                h.text("packet_type", kind.name());
                h.number("packet_number", number);
            });
            data.text(
                "trigger",
                if reordered {
                    "reordering_threshold"
                } else {
                    "time_threshold"
                },
            );
        });
    }

    /// `quic:recovery_metrics_updated`, with each metric that changed since the last one.
    pub(crate) fn metrics(&mut self, now: Instant, metrics: Metrics) {
        let last = core::mem::replace(&mut self.last, metrics);
        if last == metrics {
            return;
        }
        self.event(now, "quic:recovery_metrics_updated", |data| {
            if let Some(min) = metrics.min_rtt.filter(|&min| last.min_rtt != Some(min)) {
                data.milliseconds("min_rtt", min);
            }
            for (name, value, old) in [
                ("smoothed_rtt", metrics.smoothed_rtt, last.smoothed_rtt),
                ("latest_rtt", metrics.latest_rtt, last.latest_rtt),
                ("rtt_variance", metrics.rtt_variance, last.rtt_variance),
            ] {
                if value != old {
                    data.milliseconds(name, value);
                }
            }
            for (name, value, old) in [
                ("pto_count", u64::from(metrics.pto_count), u64::from(last.pto_count)),
                ("congestion_window", metrics.congestion_window, last.congestion_window),
                ("bytes_in_flight", metrics.bytes_in_flight, last.bytes_in_flight),
            ] {
                if value != old {
                    data.number(name, value);
                }
            }
        });
    }

    /// `quic:connection_closed`.
    pub(crate) fn closed(&self, now: Instant, initiator: Initiator, close: &Close) {
        self.event(now, "quic:connection_closed", |data| {
            data.text("initiator", initiator.name());
            match *close {
                Close::Transport(code) => transport_error(data, "connection_error", code),
                Close::Application(code) => {
                    data.text("application_error", "unknown");
                    data.number("error_code", code);
                }
                Close::IdleTimeout => data.text("trigger", "idle_timeout"),
                Close::StatelessReset => data.text("trigger", "stateless_reset"),
            }
        });
    }

    /// `http3:parameters_set`, with the settings of one end: the payload of a SETTINGS frame.
    pub(crate) fn h3_parameters(&self, now: Instant, initiator: Initiator, settings: &[u8]) {
        self.event(now, "http3:parameters_set", |data| {
            data.text("initiator", initiator.name());
            for (id, value) in Settings(settings) {
                if let Some((_, field)) = setting_name(id) {
                    data.number(field, value);
                }
            }
        });
    }

    /// `http3:stream_type_set`, for a unidirectional stream of `type_id`.
    pub(crate) fn h3_stream(&self, now: Instant, initiator: Initiator, stream: u64, type_id: u64) {
        self.event(now, "http3:stream_type_set", |data| {
            data.text("initiator", initiator.name());
            data.number("stream_id", stream);
            let name = match type_id {
                0 => "control",
                1 => "push",
                2 => "qpack_encode",
                3 => "qpack_decode",
                id if id >= 0x21 && (id - 0x21) % 0x1f == 0 => "reserved",
                _ => "unknown",
            };
            data.text("stream_type", name);
            if matches!(name, "reserved" | "unknown") {
                data.number("stream_type_bytes", type_id);
            }
        });
    }

    /// `http3:frame_created` or `http3:frame_parsed`, for `frame` on `stream`. A HEADERS frame
    /// shows no field line.
    pub(crate) fn h3_frame(&self, now: Instant, created: bool, stream: u64, frame: &H3Frame<'_>) {
        let name = if created {
            "http3:frame_created"
        } else {
            "http3:frame_parsed"
        };
        self.event(now, name, |data| {
            data.number("stream_id", stream);
            data.object("frame", |f| h3_frame(f, frame));
        });
    }
}

/// An HTTP/3 frame that the qlog shows.
pub(crate) struct H3Frame<'s> {
    pub(crate) type_id: u64,
    /// The bytes of its payload, or `None` when the reader no longer knows them.
    pub(crate) len: Option<u64>,
    pub(crate) fields: H3Fields<'s>,
}

/// The fields of an HTTP/3 frame that the qlog shows.
pub(crate) enum H3Fields<'s> {
    None,
    /// The payload of a SETTINGS frame: pairs of QUIC integers.
    Settings(&'s [u8]),
    /// The identifier of a GOAWAY, CANCEL_PUSH, or MAX_PUSH_ID frame.
    Id(u64),
    /// The request of a PRIORITY_UPDATE frame, and the field value of its priority. Only the
    /// static values of [`Priority::field`](crate::priority::Priority::field) go here, never bytes
    /// of the peer, so the value needs no escape.
    Priority(u64, &'static [u8]),
}

/// The settings of a SETTINGS payload, up to its first pair that does not parse.
struct Settings<'s>(&'s [u8]);

impl Iterator for Settings<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        let (id, a) = crate::varint::read(self.0)?;
        let (value, b) = crate::varint::read(&self.0[a..])?;
        self.0 = &self.0[a + b..];
        Some((id, value))
    }
}

fn h3_frame(f: &mut Object<'_, '_>, frame: &H3Frame<'_>) {
    let (name, id_field) = match frame.type_id {
        0x0 => ("data", None),
        0x1 => ("headers", None),
        0x3 => ("cancel_push", Some("push_id")),
        0x4 => ("settings", None),
        0x5 => ("push_promise", Some("push_id")),
        0x7 => ("goaway", Some("id")),
        0xd => ("max_push_id", Some("push_id")),
        0xf0700 => ("priority_update", Some("stream_id")),
        0xf0701 => ("priority_update", Some("push_id")),
        id if id >= 0x21 && (id - 0x21) % 0x1f == 0 => ("reserved", None),
        _ => ("unknown", None),
    };
    f.text("frame_type", name);
    if matches!(name, "reserved" | "unknown") {
        f.number("frame_type_bytes", frame.type_id);
    }
    if name == "headers" {
        // Field lines can hold credentials: the qlog shows none of them.
        f.array("headers", |_| {});
    }
    match frame.fields {
        H3Fields::Settings(settings) => f.array("settings", |list| {
            for (i, (id, value)) in Settings(settings).enumerate() {
                if i != 0 {
                    list.put(b",");
                }
                object(list, |setting| {
                    match setting_name(id) {
                        Some((name, _)) => setting.text("name", name),
                        None => {
                            setting.text("name", "unknown");
                            setting.number("name_bytes", id);
                        }
                    }
                    setting.number("value", value);
                });
            }
        }),
        H3Fields::Id(id) => {
            if let Some(field) = id_field {
                f.number(field, id);
            }
        }
        H3Fields::Priority(id, value) => {
            f.number("stream_id", id);
            let record = f.key("priority_field_value");
            record.put(b"\"");
            record.put(value);
            record.put(b"\"");
        }
        H3Fields::None => {}
    }
    if let Some(len) = frame.len {
        f.object("raw", |raw| raw.number("payload_length", len));
    }
}

/// The qlog name of the setting `id`, and the field of `http3:parameters_set` that holds it.
const fn setting_name(id: u64) -> Option<(&'static str, &'static str)> {
    Some(match id {
        0x1 => ("settings_qpack_max_table_capacity", "max_table_capacity"),
        0x6 => ("settings_max_field_section_size", "max_field_section_size"),
        0x7 => ("settings_qpack_blocked_streams", "blocked_streams_count"),
        0x8 => ("settings_enable_connect_protocol", "extended_connect"),
        0x33 => ("settings_h3_datagram", "h3_datagram"),
        _ => return None,
    })
}

/// The address of one end of a path, under the member of its family.
fn address_of(end: &mut Object<'_, '_>, address: SocketAddr) {
    let ip = address.ip().to_canonical();
    let name = match ip {
        IpAddr::V4(_) => "address_v4",
        IpAddr::V6(_) => "address_v6",
    };
    end.object(name, |a| {
        // An IP address in text needs no escape.
        write!(a.key("ip"), "\"{ip}\"").expect("a record takes each part, or marks itself full");
        a.number("port", u64::from(address.port()));
    });
}

/// The members of one QUIC frame of `len` bytes. No address token, stateless reset token, or data.
fn quic_frame(f: &mut Object<'_, '_>, frame: &Frame<'_>, len: usize, exponent: u8) {
    let stream_type = |direction: Direction| match direction {
        Direction::Bidirectional => "bidirectional",
        Direction::Unidirectional => "unidirectional",
    };
    match *frame {
        Frame::Padding { len } => {
            f.text("frame_type", "padding");
            f.raw(len, Some(len));
            return;
        }
        Frame::Ping => f.text("frame_type", "ping"),
        Frame::Ack(ack) => {
            f.text("frame_type", "ack");
            let micros = ack.delay.checked_shl(u32::from(exponent)).unwrap_or(u64::MAX);
            f.milliseconds("ack_delay", Duration::from_micros(micros));
            f.array("acked_ranges", |ranges| {
                for (i, range) in ack.ranges().enumerate() {
                    if i != 0 {
                        ranges.put(b",");
                    }
                    ranges.put(b"[");
                    ranges.decimal(*range.start());
                    ranges.put(b",");
                    ranges.decimal(*range.end());
                    ranges.put(b"]");
                }
            });
            if let Some(ecn) = ack.ecn {
                f.number("ect1", ecn.ect1);
                f.number("ect0", ecn.ect0);
                f.number("ce", ecn.ce);
            }
        }
        Frame::ResetStream {
            stream,
            code,
            final_size,
        } => {
            f.text("frame_type", "reset_stream");
            f.number("stream_id", stream);
            f.number("error_code", code);
            f.number("final_size", final_size);
        }
        Frame::StopSending { stream, code } => {
            f.text("frame_type", "stop_sending");
            f.number("stream_id", stream);
            f.number("error_code", code);
        }
        Frame::Crypto { offset, data } => {
            f.text("frame_type", "crypto");
            f.number("offset", offset);
            f.raw(len, Some(data.len()));
            return;
        }
        Frame::NewToken { token } => {
            f.text("frame_type", "new_token");
            f.object("token", |t| t.raw(token.len(), None));
        }
        Frame::Stream {
            stream,
            offset,
            data,
            fin,
        } => {
            f.text("frame_type", "stream");
            f.number("stream_id", stream);
            f.number("offset", offset);
            f.flag("fin", fin);
            f.raw(len, Some(data.len()));
            return;
        }
        Frame::MaxData { max } => {
            f.text("frame_type", "max_data");
            f.number("maximum", max);
        }
        Frame::MaxStreamData { stream, max } => {
            f.text("frame_type", "max_stream_data");
            f.number("stream_id", stream);
            f.number("maximum", max);
        }
        Frame::MaxStreams { direction, max } => {
            f.text("frame_type", "max_streams");
            f.text("stream_type", stream_type(direction));
            f.number("maximum", max);
        }
        Frame::DataBlocked { limit } => {
            f.text("frame_type", "data_blocked");
            f.number("limit", limit);
        }
        Frame::StreamDataBlocked { stream, limit } => {
            f.text("frame_type", "stream_data_blocked");
            f.number("stream_id", stream);
            f.number("limit", limit);
        }
        Frame::StreamsBlocked { direction, limit } => {
            f.text("frame_type", "streams_blocked");
            f.text("stream_type", stream_type(direction));
            f.number("limit", limit);
        }
        Frame::NewConnectionId {
            sequence,
            retire_prior_to,
            id,
            ..
        } => {
            f.text("frame_type", "new_connection_id");
            f.number("sequence_number", sequence);
            f.number("retire_prior_to", retire_prior_to);
            f.number("connection_id_length", id.as_bytes().len() as u64);
            f.hex("connection_id", id.as_bytes());
        }
        Frame::RetireConnectionId { sequence } => {
            f.text("frame_type", "retire_connection_id");
            f.number("sequence_number", sequence);
        }
        Frame::PathChallenge { data } => {
            f.text("frame_type", "path_challenge");
            f.hex("data", &data);
        }
        Frame::PathResponse { data } => {
            f.text("frame_type", "path_response");
            f.hex("data", &data);
        }
        Frame::ConnectionClose {
            code,
            frame_type,
            reason,
        } => {
            f.text("frame_type", "connection_close");
            match frame_type {
                Some(frame_type) => {
                    f.text("error_space", "transport");
                    transport_error(f, "error", code);
                    f.number("trigger_frame_type", frame_type);
                }
                None => {
                    f.text("error_space", "application");
                    f.text("error", "unknown");
                    f.number("error_code", code);
                }
            }
            if !reason.is_empty() {
                f.hex("reason_bytes", reason);
            }
        }
        Frame::HandshakeDone => f.text("frame_type", "handshake_done"),
        Frame::Datagram { data } => {
            f.text("frame_type", "datagram");
            f.raw(len, Some(data.len()));
            return;
        }
        // qlog has no name for a frame of the attached-channel extension: it gets its type.
        Frame::ChannelFinalSize { .. } => unknown_frame(f, frame::CHANNEL_FINAL_SIZE),
        Frame::ChannelReset { .. } => unknown_frame(f, frame::CHANNEL_RESET),
        Frame::ChannelReadPoint { .. } => unknown_frame(f, frame::CHANNEL_READ_POINT),
    }
    f.raw(len, None);
}

fn unknown_frame(f: &mut Object<'_, '_>, kind: u64) {
    f.text("frame_type", "unknown");
    f.number("frame_type_bytes", kind);
}

/// A transport error code under the member `name`: its qlog name, or `unknown` and the code.
fn transport_error(f: &mut Object<'_, '_>, name: &str, code: u64) {
    const NAMES: [&str; 17] = [
        "no_error",
        "internal_error",
        "connection_refused",
        "flow_control_error",
        "stream_limit_error",
        "stream_state_error",
        "final_size_error",
        "frame_encoding_error",
        "transport_parameter_error",
        "connection_id_limit_error",
        "protocol_violation",
        "invalid_token",
        "application_error",
        "crypto_buffer_exceeded",
        "key_update_error",
        "aead_limit_reached",
        "no_viable_path",
    ];
    match code {
        0x100..=0x1ff => {
            let record = f.key(name);
            record.put(b"\"crypto_error_0x1");
            record.hex(&[(code & 0xff) as u8]);
            record.put(b"\"");
        }
        code => match usize::try_from(code).ok().and_then(|code| NAMES.get(code)) {
            Some(known) => f.text(name, known),
            None => {
                f.text(name, "unknown");
                f.number("error_code", code);
            }
        },
    }
}
