//! What a decoded line is to an HTTP message.

use crate::value::{Authority, Scheme, Status, Target, TargetParts, decimal, is_field_value, is_tchar, is_token};

/// What a line is to the head of an HTTP/2 or HTTP/3 message, after each check of its name and its value that
/// needs no other line (RFC 9113, sections 8.2 and 8.3).
///
/// For a [`Sink`](super::Sink) with [`CLASSES`](super::Sink::CLASSES), the decoder gives each line its class. Its
/// table keeps the class of a line, so a line that comes again needs no check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// No check ran.
    Unknown,
    /// No message can have the line.
    Malformed,
    /// A field that the connection does not read.
    Field,
    /// `te`, whose one value is `trailers`.
    Te,
    /// `priority`.
    Priority,
    /// `content-length`.
    Length,
    /// `host`.
    Host,
    /// `:method`.
    Method,
    /// `:scheme`.
    Scheme,
    /// `:authority`.
    Authority,
    /// `:path`.
    Path,
    /// `:protocol`.
    Protocol,
    /// `:status`.
    Status,
}

impl Class {
    /// The class of each number of 4 bits: each class at its number, and then `Unknown`.
    pub(crate) const ALL: [Self; 16] = [
        Self::Unknown,
        Self::Malformed,
        Self::Field,
        Self::Te,
        Self::Priority,
        Self::Length,
        Self::Host,
        Self::Method,
        Self::Scheme,
        Self::Authority,
        Self::Path,
        Self::Protocol,
        Self::Status,
        Self::Unknown,
        Self::Unknown,
        Self::Unknown,
    ];

    /// This class, or the class of `name` when no check ran.
    #[inline(always)]
    pub(crate) fn or_of_name(self, name: &[u8]) -> Self {
        match self {
            Self::Unknown => Self::of_name(name),
            class => class,
        }
    }

    /// The classes of the name and of the line of an entry of a static table. Each name and each value is valid, but
    /// an entry with no value is only a name: of the names with a meaning, only `host` and `priority` can have an
    /// empty value.
    pub(crate) const fn of_static(name: &[u8], value: &[u8]) -> (Self, Self) {
        match Self::reserved(name) {
            None => (Self::Field, Self::Field),
            Some(class @ (Self::Host | Self::Priority)) => (class, class),
            Some(class) if value.is_empty() => (class, Self::Malformed),
            Some(class) => (class, class),
        }
    }

    /// The class of a name that has a meaning, or that no message can have: a connection-specific field (RFC
    /// 9113, section 8.2.2), or an unknown pseudo-header field.
    const fn reserved(name: &[u8]) -> Option<Self> {
        Some(match name {
            b":path" => Self::Path,
            b":method" => Self::Method,
            b":scheme" => Self::Scheme,
            b":authority" => Self::Authority,
            b":protocol" => Self::Protocol,
            b":status" => Self::Status,
            b"content-length" => Self::Length,
            b"host" => Self::Host,
            b"priority" => Self::Priority,
            b"te" => Self::Te,
            [b':', ..] | b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => {
                Self::Malformed
            }
            _ => return None,
        })
    }

    /// The class of the name `name`, before the check of its value.
    pub(crate) fn of_name(name: &[u8]) -> Self {
        let lowercase = |&byte: &u8| is_tchar(byte) && !byte.is_ascii_uppercase();
        match Self::reserved(name) {
            Some(class) => class,
            None if !name.is_empty() && name.iter().all(lowercase) => Self::Field,
            None => Self::Malformed,
        }
    }

    /// The class of the line of this name with `value`.
    pub(crate) fn with(self, value: &[u8]) -> Self {
        let valid = match self {
            Self::Unknown | Self::Malformed => false,
            Self::Field | Self::Priority | Self::Host => is_field_value(value),
            Self::Te => value == b"trailers",
            Self::Length => decimal(value).is_some(),
            Self::Method | Self::Protocol => is_token(value),
            Self::Scheme => Scheme::new(value).is_ok(),
            Self::Authority => Authority::new(value).is_ok(),
            Self::Path => matches!(
                Target::checked_form(value),
                Ok(TargetParts::Origin | TargetParts::Asterisk)
            ),
            Self::Status => Status::parse(value).is_some(),
        };
        if valid { self } else { Self::Malformed }
    }

    /// Whether the line is a pseudo-header field.
    pub(crate) const fn is_pseudo(self) -> bool {
        self as u8 >= Self::Method as u8
    }
}
