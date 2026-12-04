//! A sink that keeps the lines of each block that an HPACK or QPACK test decodes.

use rsnetwork::hpack::{FieldLine, Flow, Sink, Text};

/// The lines of the blocks since the last [`clear`](Collect::clear), in one buffer.
#[derive(Debug)]
pub(crate) struct Collect {
    bytes: Vec<u8>,
    room: Vec<u8>,
    /// Where the name of each line starts, where its value starts, where it ends, and its mark.
    lines: Vec<(usize, usize, usize, bool)>,
    name: usize,
}

impl Collect {
    /// A sink with room for a list of `list_bytes`, so that a decode into it allocates nothing.
    pub(crate) fn new(list_bytes: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(list_bytes),
            room: Vec::with_capacity(list_bytes),
            lines: Vec::with_capacity(list_bytes / 32),
            name: 0,
        }
    }

    /// Forgets each line, for the next block.
    pub(crate) fn clear(&mut self) -> &mut Self {
        self.bytes.clear();
        self.lines.clear();
        self
    }

    /// The lines, in their order.
    pub(crate) fn lines(&self) -> impl Iterator<Item = FieldLine<'_>> {
        self.lines.iter().map(|&(name, value, end, never_indexed)| FieldLine {
            name: &self.bytes[name..value],
            value: &self.bytes[value..end],
            never_indexed,
        })
    }

    fn take(&mut self, text: Text<'_>) {
        match text {
            Text::Bytes(first, second) => {
                self.bytes.extend_from_slice(first);
                self.bytes.extend_from_slice(second);
            }
            Text::Room(len) => self.bytes.extend_from_slice(&self.room[..len]),
        }
    }
}

impl Sink for Collect {
    fn room(&mut self, len: usize) -> Option<&mut [u8]> {
        self.room.resize(len, 0);
        Some(&mut self.room)
    }

    fn name(&mut self, name: Text<'_>) -> Flow {
        self.name = self.bytes.len();
        self.take(name);
        Flow::Next
    }

    fn value(&mut self, value: Text<'_>, never_indexed: bool) -> Flow {
        let start = self.bytes.len();
        self.take(value);
        self.lines.push((self.name, start, self.bytes.len(), never_indexed));
        Flow::Next
    }
}
