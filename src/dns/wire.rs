//! DNS messages on the wire (RFC 1035, section 4): the header, the questions, and the resource
//! records, with compressed names (section 4.1.4), the EDNS(0) record (RFC 6891), and the SVCB
//! and HTTPS records (RFC 9460, section 2.2).
//!
//! [`Message::parse`] checks the structure of a whole message in one walk, and reads in place: it
//! allocates nothing. A name is at most [`NAME_BYTES_MAX`] bytes, and it follows at most
//! [`POINTERS_MAX`] compression pointers, each to an offset before the run of labels that it ends.
//! So each walk ends. The data of each record parses apart from the message: data that does not
//! have the format of its type gives [`Data::Malformed`], so that the caller rejects only that
//! record set (RFC 9460, section 2.2).

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

mod service;

pub use service::{Alpn, Ipv4Hints, Ipv6Hints, Key, Keys, Param, Params, Service};

/// The most bytes of a name on the wire, with its length octets and its root label (RFC 1035,
/// section 2.3.4).
pub const NAME_BYTES_MAX: usize = 255;

/// The most bytes of one label (RFC 1035, section 2.3.4).
pub const LABEL_BYTES_MAX: usize = 63;

/// The most compression pointers that one name follows.
pub const POINTERS_MAX: usize = 32;

/// The bytes of the header of a message.
const HEADER_BYTES: usize = 12;

/// The bytes of a record after its name: type, class, TTL, and data length.
const RECORD_FIELDS_BYTES: usize = 10;

/// The largest TTL: a TTL with its top bit set reads as 0 (RFC 2181, section 8).
const TTL_MAX: u32 = (1 << 31) - 1;

/// The type of a record or of a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Type(pub u16);

impl Type {
    /// An IPv4 address.
    pub const A: Self = Self(1);
    /// The canonical name of an alias.
    pub const CNAME: Self = Self(5);
    /// The start of a zone of authority, which holds the TTL of a negative answer (RFC 2308).
    pub const SOA: Self = Self(6);
    /// An IPv6 address (RFC 3596).
    pub const AAAA: Self = Self(28);
    /// The EDNS(0) pseudo-record (RFC 6891).
    pub const OPT: Self = Self(41);
    /// A service binding (RFC 9460).
    pub const SVCB: Self = Self(64);
    /// A service binding for the `https` and `http` schemes (RFC 9460, section 9).
    pub const HTTPS: Self = Self(65);
}

/// The class of a record or of a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Class(pub u16);

impl Class {
    /// The Internet.
    pub const IN: Self = Self(1);
}

/// The response code of the header (RFC 1035, section 4.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rcode(pub u8);

impl Rcode {
    /// No error.
    pub const NO_ERROR: Self = Self(0);
    /// The server could not read the query.
    pub const FORMAT_ERROR: Self = Self(1);
    /// The server failed.
    pub const SERVER_FAILURE: Self = Self(2);
    /// The name does not exist.
    pub const NAME_ERROR: Self = Self(3);
    /// The server does not support the query.
    pub const NOT_IMPLEMENTED: Self = Self(4);
    /// The server refused the query.
    pub const REFUSED: Self = Self(5);
}

/// The flags of the header (RFC 1035, section 4.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags(pub u16);

impl Flags {
    /// The flags of a query: a standard query that asks for recursion.
    pub const QUERY: Self = Self(0x0100);

    /// Whether the message is a response.
    #[must_use]
    pub const fn response(self) -> bool {
        self.0 & 0x8000 != 0
    }

    /// The kind of query: 0 is a standard query.
    #[must_use]
    pub const fn opcode(self) -> u8 {
        ((self.0 >> 11) & 0xf) as u8
    }

    /// Whether the server cut the message to fit the transport: ask again over TCP.
    #[must_use]
    pub const fn truncated(self) -> bool {
        self.0 & 0x0200 != 0
    }

    /// The response code.
    #[must_use]
    pub const fn rcode(self) -> Rcode {
        Rcode((self.0 & 0xf) as u8)
    }
}

/// The header of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The ID that a response copies from its query.
    pub id: u16,
    /// The flags.
    pub flags: Flags,
    /// The count of questions.
    pub questions: u16,
    /// The count of answer records.
    pub answers: u16,
    /// The count of authority records.
    pub authorities: u16,
    /// The count of additional records.
    pub additionals: u16,
}

/// A message whose structure is not valid: discard it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the DNS message is not valid")
    }
}

impl core::error::Error for Malformed {}

/// A message, read in place.
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    bytes: &'a [u8],
    header: Header,
    answers_at: usize,
    authorities_at: usize,
    additionals_at: usize,
}

impl<'a> Message<'a> {
    /// Checks the structure of `bytes`, a whole message: its header, each name, and the bounds of
    /// each record. It refuses bytes after the last record.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Malformed> {
        Self::read(bytes).ok_or(Malformed)
    }

    fn read(bytes: &'a [u8]) -> Option<Self> {
        let header = Header {
            id: u16_at(bytes, 0)?,
            flags: Flags(u16_at(bytes, 2)?),
            questions: u16_at(bytes, 4)?,
            answers: u16_at(bytes, 6)?,
            authorities: u16_at(bytes, 8)?,
            additionals: u16_at(bytes, 10)?,
        };
        let mut at = HEADER_BYTES;
        for _ in 0..header.questions {
            at = skip_name(bytes, at, Compression::Allowed)?.checked_add(4)?;
            bytes.get(..at)?;
        }
        let answers_at = at;
        for _ in 0..header.answers {
            at = skip_record(bytes, at)?;
        }
        let authorities_at = at;
        for _ in 0..header.authorities {
            at = skip_record(bytes, at)?;
        }
        let additionals_at = at;
        for _ in 0..header.additionals {
            at = skip_record(bytes, at)?;
        }
        (at == bytes.len()).then_some(Self {
            bytes,
            header,
            answers_at,
            authorities_at,
            additionals_at,
        })
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> Header {
        self.header
    }

    /// The questions.
    #[must_use]
    pub const fn questions(&self) -> Questions<'a> {
        Questions {
            message: self.bytes,
            at: HEADER_BYTES,
            left: self.header.questions,
        }
    }

    /// The records of the answer section.
    #[must_use]
    pub const fn answers(&self) -> Records<'a> {
        Records {
            message: self.bytes,
            at: self.answers_at,
            left: self.header.answers,
        }
    }

    /// The records of the authority section.
    #[must_use]
    pub const fn authorities(&self) -> Records<'a> {
        Records {
            message: self.bytes,
            at: self.authorities_at,
            left: self.header.authorities,
        }
    }

    /// The records of the additional section.
    #[must_use]
    pub const fn additionals(&self) -> Records<'a> {
        Records {
            message: self.bytes,
            at: self.additionals_at,
            left: self.header.additionals,
        }
    }
}

/// A question of a message.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    /// The name that the question asks about.
    pub name: Name<'a>,
    /// The type of record that it asks for.
    pub kind: Type,
    /// The class.
    pub class: Class,
}

/// The questions of a message, in order.
#[derive(Clone, Debug)]
pub struct Questions<'a> {
    message: &'a [u8],
    at: usize,
    left: u16,
}

impl<'a> Iterator for Questions<'a> {
    type Item = Question<'a>;

    fn next(&mut self) -> Option<Question<'a>> {
        self.left = self.left.checked_sub(1)?;
        let name = Name {
            message: self.message,
            at: self.at,
        };
        let fields = skip_name(self.message, self.at, Compression::Allowed)?;
        self.at = fields.checked_add(4)?;
        Some(Question {
            name,
            kind: Type(u16_at(self.message, fields)?),
            class: Class(u16_at(self.message, fields.checked_add(2)?)?),
        })
    }
}

/// A resource record of a message.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    /// The name that owns the record.
    pub name: Name<'a>,
    /// The type.
    pub kind: Type,
    /// The class. The EDNS(0) record holds its UDP payload size here.
    pub class: Class,
    /// The seconds for which a cache can keep the record. A value above 2^31 - 1 reads as 0
    /// (RFC 2181, section 8).
    pub ttl: u32,
    /// The data, read by its type in class IN.
    pub data: Data<'a>,
}

/// The data of a record.
#[derive(Clone, Copy, Debug)]
pub enum Data<'a> {
    /// An IPv4 address.
    A(Ipv4Addr),
    /// An IPv6 address.
    Aaaa(Ipv6Addr),
    /// The canonical name of the owner of the record.
    Cname(Name<'a>),
    /// The start of a zone of authority.
    Soa(Soa<'a>),
    /// A service binding: SVCB or HTTPS by the type of the record.
    Service(Service<'a>),
    /// The data of another type, or of another class.
    Other(&'a [u8]),
    /// The data of a type above that does not have the format of the type. Reject the record set.
    Malformed(&'a [u8]),
}

/// The data of an SOA record (RFC 1035, section 3.3.13).
#[derive(Clone, Copy, Debug)]
pub struct Soa<'a> {
    /// The primary name server of the zone.
    pub primary: Name<'a>,
    /// The mailbox of the person in charge of the zone.
    pub mailbox: Name<'a>,
    /// The version of the zone.
    pub serial: u32,
    /// The seconds before a secondary server refreshes the zone.
    pub refresh: u32,
    /// The seconds before a failed refresh tries again.
    pub retry: u32,
    /// The seconds after which a secondary server stops answering for the zone.
    pub expire: u32,
    /// The bound of the TTL of a negative answer from the zone (RFC 2308, section 5).
    pub minimum: u32,
}

/// The records of one section of a message, in order.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    message: &'a [u8],
    at: usize,
    left: u16,
}

impl<'a> Iterator for Records<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Record<'a>> {
        self.left = self.left.checked_sub(1)?;
        let name = Name {
            message: self.message,
            at: self.at,
        };
        let fields = skip_name(self.message, self.at, Compression::Allowed)?;
        let kind = Type(u16_at(self.message, fields)?);
        let class = Class(u16_at(self.message, fields.checked_add(2)?)?);
        let ttl = u32_at(self.message, fields.checked_add(4)?)?;
        let len = usize::from(u16_at(self.message, fields.checked_add(8)?)?);
        let start = fields.checked_add(RECORD_FIELDS_BYTES)?;
        let end = start.checked_add(len)?;
        self.at = end;
        Some(Record {
            name,
            kind,
            class,
            ttl: if ttl > TTL_MAX { 0 } else { ttl },
            data: data(self.message, kind, class, start, end),
        })
    }
}

/// The data of a record of `kind` and `class` at `start..end` of `message`.
fn data(message: &[u8], kind: Type, class: Class, start: usize, end: usize) -> Data<'_> {
    let Some(bytes) = message.get(start..end) else {
        return Data::Malformed(&[]);
    };
    if class != Class::IN {
        return Data::Other(bytes);
    }
    let read = match kind {
        Type::A => <[u8; 4]>::try_from(bytes).ok().map(|octets| Data::A(octets.into())),
        Type::AAAA => <[u8; 16]>::try_from(bytes).ok().map(|octets| Data::Aaaa(octets.into())),
        Type::CNAME => name_filling(message, start, end).map(Data::Cname),
        Type::SOA => soa(message, start, end).map(Data::Soa),
        Type::SVCB | Type::HTTPS => Service::read(message, start, end).map(Data::Service),
        _ => return Data::Other(bytes),
    };
    read.unwrap_or(Data::Malformed(bytes))
}

/// The name at `start` that ends at `end`, compressed or not.
fn name_filling(message: &[u8], start: usize, end: usize) -> Option<Name<'_>> {
    let after = skip_name(message.get(..end)?, start, Compression::Allowed)?;
    (after == end).then_some(Name { message, at: start })
}

fn soa(message: &[u8], start: usize, end: usize) -> Option<Soa<'_>> {
    let bounded = message.get(..end)?;
    let mailbox_at = skip_name(bounded, start, Compression::Allowed)?;
    let fields = skip_name(bounded, mailbox_at, Compression::Allowed)?;
    // The five counters fill the rest of the data, with no byte after them.
    let ([serial, refresh, retry, expire, minimum], []) = bounded.get(fields..)?.as_chunks::<4>() else {
        return None;
    };
    Some(Soa {
        primary: Name { message, at: start },
        mailbox: Name {
            message,
            at: mailbox_at,
        },
        serial: u32::from_be_bytes(*serial),
        refresh: u32::from_be_bytes(*refresh),
        retry: u32::from_be_bytes(*retry),
        expire: u32::from_be_bytes(*expire),
        minimum: u32::from_be_bytes(*minimum),
    })
}

/// Whether a name can follow compression pointers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Compression {
    Allowed,
    /// The target name of a service binding is not compressed (RFC 9460, section 2.2).
    Forbidden,
}

/// Checks the name at `at` of `message`, and gives the offset after its bytes there: after its
/// first pointer, or after its root label.
fn skip_name(message: &[u8], at: usize, compression: Compression) -> Option<usize> {
    let mut position = at;
    // Each pointer goes before the start of the run of labels that it ends, so each walk ends.
    let mut floor = at;
    let mut after = None;
    let mut wire_bytes = 0;
    let mut pointers = 0;
    loop {
        let len = *message.get(position)?;
        match len >> 6 {
            0 => {
                wire_bytes += 1 + usize::from(len);
                if wire_bytes > NAME_BYTES_MAX {
                    return None;
                }
                let next = position.checked_add(1 + usize::from(len))?;
                if len == 0 {
                    return Some(after.unwrap_or(next));
                }
                message.get(..next)?;
                position = next;
            }
            0b11 if compression == Compression::Allowed => {
                let target = usize::from(u16_at(message, position)? & 0x3fff);
                pointers += 1;
                if pointers > POINTERS_MAX || target >= floor {
                    return None;
                }
                after.get_or_insert(position.checked_add(2)?);
                floor = target;
                position = target;
            }
            _ => return None,
        }
    }
}

/// Checks the record at `at` of `message`, and gives the offset after it.
fn skip_record(message: &[u8], at: usize) -> Option<usize> {
    let fields = skip_name(message, at, Compression::Allowed)?;
    let len = usize::from(u16_at(message, fields.checked_add(8)?)?);
    let end = fields.checked_add(RECORD_FIELDS_BYTES)?.checked_add(len)?;
    message.get(..end)?;
    Some(end)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// A name in a message, which the parse checked.
#[derive(Clone, Copy)]
pub struct Name<'a> {
    message: &'a [u8],
    at: usize,
}

impl<'a> Name<'a> {
    /// The labels, from the first to the last. The root label is not one of them.
    #[must_use]
    pub const fn labels(self) -> Labels<'a> {
        Labels {
            message: self.message,
            position: self.at,
            pointers: 0,
        }
    }

    /// Whether the name is `other`, with an ASCII letter equal to the same letter in the other
    /// case (RFC 4343).
    #[must_use]
    pub fn eq_ignore_case(self, other: &NameBuf) -> bool {
        let (mut ours, mut theirs) = (self.labels(), other.labels());
        loop {
            match (ours.next(), theirs.next()) {
                (None, None) => return true,
                (Some(ours), Some(theirs)) if ours.eq_ignore_ascii_case(theirs) => {}
                _ => return false,
            }
        }
    }

    /// The name in its canonical form: uncompressed, with each ASCII letter in lower case.
    #[must_use]
    pub fn to_buf(self) -> NameBuf {
        let mut buf = NameBuf::ROOT;
        for label in self.labels() {
            // The parse bounded the name to NAME_BYTES_MAX bytes, so each label fits.
            buf.push(label);
        }
        buf
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_dotted(f, self.labels())
    }
}

/// The labels of a name in a message.
#[derive(Clone, Debug)]
pub struct Labels<'a> {
    message: &'a [u8],
    position: usize,
    pointers: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        // The parse checked the walk; the bound keeps a walk of other bytes finite too.
        while self.pointers <= POINTERS_MAX {
            let len = *self.message.get(self.position)?;
            if len >> 6 == 0b11 {
                self.position = usize::from(u16_at(self.message, self.position)? & 0x3fff);
                self.pointers += 1;
                continue;
            }
            if len == 0 {
                return None;
            }
            let start = self.position.checked_add(1)?;
            let end = start.checked_add(usize::from(len))?;
            self.position = end;
            return self.message.get(start..end);
        }
        None
    }
}

/// A name in its canonical wire form: uncompressed, with each ASCII letter in lower case, of at
/// most [`NAME_BYTES_MAX`] bytes. It is the key of a cache and the name of a query.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct NameBuf {
    bytes: [u8; NAME_BYTES_MAX],
    len: u8,
}

/// Why a text is not a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    /// A label is empty: two dots, or a dot first.
    EmptyLabel,
    /// A label is longer than [`LABEL_BYTES_MAX`] bytes.
    LongLabel,
    /// The name is longer than [`NAME_BYTES_MAX`] bytes on the wire.
    LongName,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyLabel => "the name has an empty label",
            Self::LongLabel => "a label of the name is longer than 63 bytes",
            Self::LongName => "the name is longer than 255 bytes on the wire",
        })
    }
}

impl core::error::Error for NameError {}

impl NameBuf {
    /// The root name.
    pub const ROOT: Self = Self {
        bytes: [0; NAME_BYTES_MAX],
        len: 1,
    };

    /// The name of `text`: labels between dots, as in `example.com`, with an optional dot at the
    /// end. An empty text or a single dot is the root. Each byte of a label is literal: the text
    /// has no escapes.
    pub fn from_ascii(text: &[u8]) -> Result<Self, NameError> {
        let text = text.strip_suffix(b".").unwrap_or(text);
        let mut buf = Self::ROOT;
        if text.is_empty() {
            return Ok(buf);
        }
        for label in text.split(|byte| *byte == b'.') {
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            if label.len() > LABEL_BYTES_MAX {
                return Err(NameError::LongLabel);
            }
            if usize::from(buf.len) + 1 + label.len() > NAME_BYTES_MAX {
                return Err(NameError::LongName);
            }
            buf.push(label);
        }
        Ok(buf)
    }

    /// The owner of the HTTPS records of the `https` origin with this host and `port` (RFC 9460, section
    /// 9.1), or `None` when that name is too long.
    pub(super) fn https_owner(&self, port: u16) -> Option<Self> {
        if port == 443 {
            return Some(self.clone());
        }
        let port = format!("_{port}");
        // The two labels, each with its length octet.
        if usize::from(self.len) + 1 + port.len() + 1 + "_https".len() > NAME_BYTES_MAX {
            return None;
        }
        let mut owner = Self::ROOT;
        for label in [port.as_bytes(), b"_https"].into_iter().chain(self.labels()) {
            owner.push(label);
        }
        Some(owner)
    }

    /// Appends `label` in lower case before the root label. The caller checks that it fits.
    fn push(&mut self, label: &[u8]) {
        let end = usize::from(self.len) - 1;
        let room = &mut self.bytes[end..end + 1 + label.len() + 1];
        let (len, rest) = room.split_first_mut().expect("the room holds the length octet");
        *len = u8::try_from(label.len()).expect("a label has at most 63 bytes");
        let (copy, root) = rest.split_at_mut(label.len());
        copy.copy_from_slice(label);
        copy.make_ascii_lowercase();
        root[0] = 0;
        self.len = u8::try_from(end + 1 + label.len() + 1).expect("a name has at most 255 bytes");
    }

    /// The name on the wire: each label after its length octet, then the root label.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The labels, from the first to the last. The root label is not one of them.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> + '_ {
        let mut rest = self.as_wire();
        core::iter::from_fn(move || {
            let (len, after) = rest.split_first()?;
            let (label, next) = after.split_at_checked(usize::from(*len))?;
            rest = next;
            (!label.is_empty()).then_some(label)
        })
    }
}

impl fmt::Debug for NameBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_dotted(f, self.labels())
    }
}

/// Writes the labels with a dot after each one, each byte other than a printable ASCII letter,
/// digit, hyphen, or underscore as `\DDD` (RFC 1035, section 5.1).
fn write_dotted<'a>(f: &mut fmt::Formatter<'_>, labels: impl Iterator<Item = &'a [u8]>) -> fmt::Result {
    let mut empty = true;
    for label in labels {
        empty = false;
        for byte in label {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                write!(f, "{}", char::from(*byte))?;
            } else {
                write!(f, "\\{byte:03}")?;
            }
        }
        f.write_str(".")?;
    }
    if empty {
        f.write_str(".")?;
    }
    Ok(())
}

/// The output has no room for the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the output has no room for the DNS message")
    }
}

impl core::error::Error for Full {}

/// Writes a query to the start of `out`, and gives its bytes: a header with `id` that asks for
/// recursion (RFC 1035, section 4.1.1), one question for `name` and `kind` in class IN, and an
/// EDNS(0) record that offers `udp_payload` bytes for the response (RFC 6891, section 6.2.3).
pub fn write_query(out: &mut [u8], id: u16, name: &NameBuf, kind: Type, udp_payload: u16) -> Result<usize, Full> {
    let name = name.as_wire();
    let header = [id, Flags::QUERY.0, 1, 0, 0, 1].map(u16::to_be_bytes);
    let question = [kind.0, Class::IN.0].map(u16::to_be_bytes);
    // The root owner, type OPT, the payload size as its class, a TTL of 0 (no extended code,
    // version 0, no flags), and no data.
    let opt = [0, 0, 41, 0, 0, 0, 0, 0, 0, 0, 0];
    let len = HEADER_BYTES + name.len() + 4 + opt.len();
    let out = out.get_mut(..len).ok_or(Full)?;
    let (head, rest) = out.split_at_mut(HEADER_BYTES);
    head.copy_from_slice(header.as_flattened());
    let (qname, rest) = rest.split_at_mut(name.len());
    qname.copy_from_slice(name);
    let (fields, record) = rest.split_at_mut(4);
    fields.copy_from_slice(question.as_flattened());
    record.copy_from_slice(&opt);
    record[3..5].copy_from_slice(&udp_payload.to_be_bytes());
    Ok(len)
}
