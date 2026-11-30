//! h2 0.4.21's HPACK and Huffman codecs from its release files. Outside `hpack`, they name
//! `crate::ext::Protocol`, which the release file `ext.rs` gives, and `crate::frame::Error`.
#![allow(warnings, clippy::all)]

use std::io::Cursor;
use std::ops::ControlFlow;

use bytes::{Bytes, BytesMut};

#[path = "../../target/src/h2-0.4.21/ext.rs"]
mod ext;
#[path = "../../target/src/h2-0.4.21/hpack/mod.rs"]
mod hpack;

/// The one item of h2's `frame` module that `hpack` names.
mod frame {
    pub enum Error {
        Hpack(crate::hpack::DecoderError),
    }
}

/// A request in the form that h2's encoder takes.
pub type Request = Vec<hpack::Header<Option<http::HeaderName>>>;

/// The request of `fields` in h2's form, or `None` for a field that h2 refuses.
pub fn request<'a>(fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Option<Request> {
    let header = |(name, value)| hpack::Header::new(Bytes::copy_from_slice(name), Bytes::copy_from_slice(value));
    fields
        .into_iter()
        .map(|field| header(field).ok().map(Into::into))
        .collect()
}

/// h2's Huffman decode of `src`: the decoded bytes, or `None` for a malformed string.
pub fn huffman_decode(src: &[u8], buf: &mut BytesMut) -> Option<BytesMut> {
    hpack::huffman::decode(src, buf).ok()
}

/// h2's Huffman encode of `src` after the bytes of `dst`.
pub fn huffman_encode(src: &[u8], dst: &mut BytesMut) {
    hpack::huffman::encode(src, dst);
}

/// h2's HPACK decoder, with the 4,096-byte table of h2's connections.
pub struct Decoder(hpack::Decoder);

impl Default for Decoder {
    fn default() -> Self {
        Self(hpack::Decoder::new(4096))
    }
}

impl Decoder {
    /// Decodes `block` and gives each field. `false` for a refused block.
    pub fn decode(&mut self, block: &mut BytesMut, mut field: impl FnMut(&[u8], &[u8])) -> bool {
        let fields = |header: hpack::Header| {
            field(header.name().as_slice(), header.value_slice());
            ControlFlow::Continue(())
        };
        self.0.decode(&mut Cursor::new(block), fields).is_ok()
    }
}

/// h2's HPACK encoder, with the table of h2's connections.
#[derive(Default)]
pub struct Encoder(hpack::Encoder);

impl Encoder {
    /// Encodes `request` after the bytes of `dst`.
    pub fn encode(&mut self, request: Request, dst: &mut BytesMut) {
        self.0.encode(request, dst);
    }
}
