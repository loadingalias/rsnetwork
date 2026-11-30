//! The same-host comparison of rsnetwork's Huffman, HPACK, and QPACK codecs with their fastest
//! rivals (N217). `run.py` fetches the rivals and the corpus, builds this program, and runs it in
//! alternating pairs. `rivals <first> <rival>...` times rsnetwork and each named rival on each case
//! that the rival has. `<first>` is `rsnetwork` or `rivals`: the side that each case times first.
//! Before the times, each decoder gives the fields of the corpus, and the output of each encoder
//! decodes to them with nghttp2 or nghttp3. The program prints `SKIP <case> <rival>: <cause>` for
//! a rival with no time, `HELD <case> <name> <bytes>` for the bytes that a codec holds after its
//! pass (only in a build with the `count` feature), and `OUTPUT <case> <name> <bytes>` for the
//! bytes that an encoder writes in its pass.

use core::hint::black_box;
use core::mem::{self, size_of_val};
use core::num::NonZeroU64;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use bytes::BytesMut;
use criterion::{BatchSize, Bencher, Criterion, Throughput};
use rsnetwork::hpack::{self, Block, FieldLine};
use rsnetwork::qpack;
use rstypes::buffer::WriteLoan;
use rstypes::capacity::Budget;

/// rsnetwork's Huffman codec, compiled from its production source: the crate keeps it private.
#[path = "../../../src/hpack/huffman.rs"]
#[expect(dead_code, reason = "the QPACK piece decoder has no case here")]
mod huffman;

const REQUESTS: usize = 256;
const TABLE: usize = 4096;
const LIST: usize = 8192;
const HPACK: hpack::Limits = hpack::Limits {
    table_bytes: TABLE,
    list_bytes: LIST,
    work: 4 * LIST,
};
const H2O_ENCODER: &str =
    "h2o has no encoder of a field list: its encoders write a request in its own order of pseudo-header fields";

/// A decoded field: its request, name, and value.
type Field = (usize, Vec<u8>, Vec<u8>);

/// The C rivals of `src/shim.c`.
#[expect(
    unsafe_code,
    reason = "each call passes slices and requests that live for the call, and each callback copies what C lends it for the call"
)]
mod c {
    use core::ffi::{c_int, c_long, c_void};
    use core::marker::PhantomData;
    use core::ptr::{self, NonNull};

    use super::Field;

    /// A slice for C.
    #[repr(C)]
    pub struct Blob<'a> {
        p: *const u8,
        n: usize,
        bytes: PhantomData<&'a [u8]>,
    }

    impl<'a> Blob<'a> {
        pub fn new(bytes: &'a [u8]) -> Self {
            Self {
                p: bytes.as_ptr(),
                n: bytes.len(),
                bytes: PhantomData,
            }
        }
    }

    /// A field for C, with the layout of `nghttp2_nv`.
    #[repr(C)]
    struct Line {
        name: *const u8,
        value: *const u8,
        nl: usize,
        vl: usize,
        flags: u8,
    }

    #[repr(C)]
    struct Request {
        f: *const Line,
        n: usize,
    }

    /// The requests of a corpus set in the form of the C rivals. Each value follows its name in
    /// memory. Each pointer points into a heap buffer of `Requests`, which does not move.
    pub struct Requests {
        _bytes: Vec<Vec<u8>>,
        _lines: Vec<Vec<Line>>,
        requests: Vec<Request>,
    }

    impl Requests {
        pub fn new(fields: &[Field]) -> Self {
            let bytes: Vec<Vec<u8>> = fields
                .iter()
                .map(|(_, name, value)| [name.as_slice(), value].concat())
                .collect();
            let mut lines: Vec<Vec<Line>> = Vec::new();
            for ((request, name, value), field) in fields.iter().zip(&bytes) {
                if lines.len() == *request {
                    lines.push(Vec::new());
                }
                lines[*request].push(Line {
                    name: field.as_ptr(),
                    value: field[name.len()..].as_ptr(),
                    nl: name.len(),
                    vl: value.len(),
                    flags: 0,
                });
            }
            let requests = lines
                .iter()
                .map(|lines| Request {
                    f: lines.as_ptr(),
                    n: lines.len(),
                })
                .collect();
            Self {
                _bytes: bytes,
                _lines: lines,
                requests,
            }
        }
    }

    /// What a call reports: fields, the blocks of an HPACK encoder, and the decoder-stream bytes
    /// that the nghttp3 decoder of `checking` gives a QPACK encoder.
    #[derive(Default)]
    pub struct Sink {
        pub fields: Vec<Field>,
        pub blocks: Vec<Vec<u8>>,
        pub feedback: Vec<Vec<u8>>,
        refused: bool,
        check: Option<NonNull<c_void>>,
    }

    impl Sink {
        /// A sink whose nghttp3 decoder advertises `table` bytes and no blocked stream.
        pub fn checking(table: usize) -> Self {
            // SAFETY: the shim keeps one check decoder, and this sink is its only user.
            let check = NonNull::new(unsafe { rv_check_new(table) });
            assert!(check.is_some(), "nghttp3 makes no decoder");
            Self {
                check,
                ..Self::default()
            }
        }

        /// Decodes the section of `request` after the encoder-stream bytes `ins`, and keeps its
        /// fields and the decoder-stream bytes that it returns. `None` for a refused section.
        pub fn section(&mut self, request: usize, ins: &[u8], section: &[u8]) -> Option<&[u8]> {
            let check = self.check?.as_ptr();
            let mut fb = ptr::null();
            // SAFETY: the slices live for the call, and `keep_field` copies each field into `self`.
            let n = unsafe {
                let ctx = (&raw mut *self).cast();
                rv_check_section(
                    check,
                    request,
                    ins.as_ptr(),
                    ins.len(),
                    section.as_ptr(),
                    section.len(),
                    keep_field,
                    ctx,
                    &mut fb,
                )
            };
            let Ok(n) = usize::try_from(n) else {
                self.refused = true;
                return None;
            };
            // SAFETY: the check decoder lends its decoder-stream bytes until its next call.
            self.feedback.push(unsafe { lent(fb, n) }.to_vec());
            self.feedback.last().map(Vec::as_slice)
        }

        /// Whether nghttp3 refused a section of the call.
        pub fn refused(&self) -> bool {
            self.refused
        }
    }

    type FieldCb = unsafe extern "C" fn(*mut c_void, usize, *const u8, usize, *const u8, usize);
    type BlockCb = unsafe extern "C" fn(*mut c_void, usize, *const u8, usize);
    type SectionCb = unsafe extern "C" fn(
        *mut c_void,
        usize,
        *const u8,
        usize,
        *const u8,
        usize,
        *const u8,
        usize,
        *mut *const u8,
    ) -> usize;

    unsafe extern "C" {
        #[cfg(feature = "count")]
        static rv_counting: c_int;
        fn rv_count_start();
        fn rv_count_stop() -> usize;
        #[cfg(feature = "count")]
        fn rv_note(p: *mut u8, sign: c_int);
        fn rv_huffman_decode(rival: c_int, src: *const u8, n: usize, dst: *mut u8, cap: usize) -> c_long;
        fn rv_huffman_encode(rival: c_int, src: *const u8, n: usize, dst: *mut u8, cap: usize) -> c_long;
        fn rv_hpack_decode(
            rival: c_int,
            blocks: *const Blob<'_>,
            n: usize,
            field: Option<FieldCb>,
            ctx: *mut c_void,
            held: *mut usize,
        ) -> c_long;
        fn rv_hpack_encode(
            rival: c_int,
            requests: *const Request,
            n: usize,
            block: Option<BlockCb>,
            ctx: *mut c_void,
            held: *mut usize,
        ) -> c_long;
        fn rv_qpack_decode(
            rival: c_int,
            encoder: *const Blob<'_>,
            sections: *const Blob<'_>,
            n: usize,
            field: Option<FieldCb>,
            ctx: *mut c_void,
            held: *mut usize,
        ) -> c_long;
        fn rv_qpack_encode(
            rival: c_int,
            table: usize,
            requests: *const Request,
            n: usize,
            feedback: *const Blob<'_>,
            section: Option<SectionCb>,
            ctx: *mut c_void,
            held: *mut usize,
        ) -> c_long;
        fn rv_check_new(table: usize) -> *mut c_void;
        fn rv_check_section(
            check: *mut c_void,
            request: usize,
            ins: *const u8,
            insn: usize,
            sec: *const u8,
            secn: usize,
            field: FieldCb,
            ctx: *mut c_void,
            fb: *mut *const u8,
        ) -> c_long;
    }

    /// The `n` bytes at `p`, which C lends for the call. An empty string can be null.
    ///
    /// # Safety
    ///
    /// `p` points to `n` bytes that live for `'a`, unless `n` is zero.
    unsafe fn lent<'a>(p: *const u8, n: usize) -> &'a [u8] {
        if n == 0 {
            &[]
        } else {
            // SAFETY: the contract of the function.
            unsafe { core::slice::from_raw_parts(p, n) }
        }
    }

    /// # Safety
    ///
    /// `ctx` is the `Sink` of the call, and C lends each pointer and its length for the call.
    unsafe extern "C" fn keep_field(
        ctx: *mut c_void,
        request: usize,
        name: *const u8,
        nl: usize,
        value: *const u8,
        vl: usize,
    ) {
        // SAFETY: `ctx` is the `Sink` of the call, and C lends both strings for this call.
        let (sink, name, value) = unsafe { (&mut *ctx.cast::<Sink>(), lent(name, nl), lent(value, vl)) };
        sink.fields.push((request, name.to_vec(), value.to_vec()));
    }

    /// # Safety
    ///
    /// `ctx` is the `Sink` of the call, and C lends each pointer and its length for the call.
    unsafe extern "C" fn keep_block(ctx: *mut c_void, _: usize, p: *const u8, n: usize) {
        // SAFETY: `ctx` is the `Sink` of the call, and C lends the block for this call.
        let (sink, block) = unsafe { (&mut *ctx.cast::<Sink>(), lent(p, n)) };
        sink.blocks.push(block.to_vec());
    }

    /// # Safety
    ///
    /// `ctx` is the `Sink` of the call, and C lends each pointer and its length for the call.
    unsafe extern "C" fn check_section(
        ctx: *mut c_void,
        request: usize,
        ins: *const u8,
        insn: usize,
        pre: *const u8,
        pn: usize,
        lines: *const u8,
        ln: usize,
        fb: *mut *const u8,
    ) -> usize {
        // SAFETY: `ctx` is the `Sink` of the call, and C lends the bytes for this call.
        let (sink, ins, section) = unsafe {
            (
                &mut *ctx.cast::<Sink>(),
                lent(ins, insn),
                [lent(pre, pn), lent(lines, ln)].concat(),
            )
        };
        let feedback = sink.section(request, ins, &section).unwrap_or_default();
        // SAFETY: `fb` is the pointer of the call. The bytes live in the sink until it drops.
        unsafe { *fb = feedback.as_ptr() };
        feedback.len()
    }

    fn parts(sink: Option<&mut Sink>, held: Option<&mut usize>) -> (*mut c_void, *mut usize) {
        let ctx = sink.map_or(ptr::null_mut(), |sink| (&raw mut *sink).cast());
        (ctx, held.map_or(ptr::null_mut(), ptr::from_mut))
    }

    /// Starts the count of `count.c` from zero.
    pub fn count_start() {
        // SAFETY: the program has one thread outside Criterion's timed routines.
        unsafe { rv_count_start() }
    }

    /// Stops the count, and returns the bytes of the blocks that the window left allocated.
    pub fn count_stop() -> usize {
        // SAFETY: as `count_start`.
        unsafe { rv_count_stop() }
    }

    /// Counts the block `p` of the system allocator as allocated (`sign` 1) or freed (-1).
    ///
    /// # Safety
    ///
    /// `p` is null, or a live block of the system allocator.
    #[cfg(feature = "count")]
    pub unsafe fn note(p: *mut u8, sign: c_int) {
        // SAFETY: `rv_counting` changes only in `count_start` and `count_stop`, on this thread,
        // and the caller passes a live block.
        unsafe {
            if ptr::read_volatile(&raw const rv_counting) != 0 {
                rv_note(p, sign);
            }
        }
    }

    pub fn huffman_decode(rival: c_int, code: &[u8], out: &mut [u8]) -> c_long {
        // SAFETY: both slices live for the call, and `out` has the room of `rv_huffman_decode`.
        unsafe { rv_huffman_decode(rival, code.as_ptr(), code.len(), out.as_mut_ptr(), out.len()) }
    }

    pub fn huffman_encode(rival: c_int, input: &[u8], out: &mut [u8]) -> c_long {
        // SAFETY: both slices live for the call, and `out` has the room of `rv_huffman_encode`.
        unsafe { rv_huffman_encode(rival, input.as_ptr(), input.len(), out.as_mut_ptr(), out.len()) }
    }

    pub fn hpack_decode(
        rival: c_int,
        blocks: &[Blob<'_>],
        sink: Option<&mut Sink>,
        held: Option<&mut usize>,
    ) -> c_long {
        let field = sink.is_some().then_some(keep_field as FieldCb);
        let (ctx, held) = parts(sink, held);
        // SAFETY: the blobs live for the call, and `keep_field` copies each field into the sink.
        unsafe { rv_hpack_decode(rival, blocks.as_ptr(), blocks.len(), field, ctx, held) }
    }

    pub fn hpack_encode(
        rival: c_int,
        requests: &Requests,
        sink: Option<&mut Sink>,
        held: Option<&mut usize>,
    ) -> c_long {
        let block = sink.is_some().then_some(keep_block as BlockCb);
        let (ctx, held) = parts(sink, held);
        let requests = &requests.requests;
        // SAFETY: the requests live for the call, and `keep_block` copies each block into the sink.
        unsafe { rv_hpack_encode(rival, requests.as_ptr(), requests.len(), block, ctx, held) }
    }

    pub fn qpack_decode(
        rival: c_int,
        encoder: &[Blob<'_>],
        sections: &[Blob<'_>],
        sink: Option<&mut Sink>,
        held: Option<&mut usize>,
    ) -> c_long {
        assert_eq!(encoder.len(), sections.len());
        let field = sink.is_some().then_some(keep_field as FieldCb);
        let (ctx, held) = parts(sink, held);
        // SAFETY: as `hpack_decode`; both lists have one blob for each request.
        unsafe {
            rv_qpack_decode(
                rival,
                encoder.as_ptr(),
                sections.as_ptr(),
                sections.len(),
                field,
                ctx,
                held,
            )
        }
    }

    /// With a sink, the encoder reads the decoder-stream bytes of the sink's check decoder;
    /// without one, it reads `feedback`.
    pub fn qpack_encode(
        rival: c_int,
        table: usize,
        requests: &Requests,
        feedback: &[Blob<'_>],
        sink: Option<&mut Sink>,
        held: Option<&mut usize>,
    ) -> c_long {
        let requests = &requests.requests;
        assert!(sink.as_ref().is_some_and(|sink| sink.check.is_some()) || feedback.len() == requests.len());
        let section = sink.is_some().then_some(check_section as SectionCb);
        let (ctx, held) = parts(sink, held);
        // SAFETY: as `hpack_encode`; `check_section` gives C the decoder-stream bytes in the sink.
        unsafe {
            rv_qpack_encode(
                rival,
                table,
                requests.as_ptr(),
                requests.len(),
                feedback.as_ptr(),
                section,
                ctx,
                held,
            )
        }
    }
}

/// A rival: a family of C codecs (the shim's `RV_*`), or h2.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rival {
    Cursed,
    Ls,
    Nghttp,
    H2o,
    H2,
}

const NGHTTP: i32 = 2;

impl Rival {
    const ALL: [Self; 5] = [Self::Cursed, Self::Ls, Self::Nghttp, Self::H2o, Self::H2];

    fn name(self) -> &'static str {
        match self {
            Self::Cursed => "hpack.h",
            Self::Ls => "ls",
            Self::Nghttp => "nghttp",
            Self::H2o => "h2o",
            Self::H2 => "h2",
        }
    }

    /// The `RV_*` of the shim for a C rival.
    fn c(self) -> Option<i32> {
        match self {
            Self::Cursed => Some(0),
            Self::Ls => Some(1),
            Self::Nghttp => Some(NGHTTP),
            Self::H2o => Some(3),
            Self::H2 => None,
        }
    }
}

/// A timed routine of one implementation.
type Timed<'a> = Box<dyn FnMut(&mut Bencher<'_>) + 'a>;
/// The routine of a rival, or the cause that the rival has no time.
type Routine<'a> = Result<Timed<'a>, String>;

fn checked<'a>(check: Result<(), String>, routine: impl FnMut(&mut Bencher<'_>) + 'a) -> Routine<'a> {
    check.map(|()| Box::new(routine) as Timed<'a>)
}

/// Prints a byte count of `name` in `case` for `run.py`.
fn metric(kind: &str, case: &str, name: &str, bytes: usize) {
    println!("{kind} {case} {name} {bytes}");
}

/// The system allocator, which `count.c` counts in a build with the `count` feature, as it counts
/// the allocation calls of the C rivals.
#[cfg(feature = "count")]
struct Counted;

#[cfg(feature = "count")]
#[expect(
    unsafe_code,
    reason = "each call passes the contract of `GlobalAlloc` to `System`, and counts only its live blocks"
)]
// SAFETY: `System` keeps the contract of `GlobalAlloc`, and the count reads only live blocks.
unsafe impl core::alloc::GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        // SAFETY: the caller keeps the contract of `alloc`, and `p` is null or live.
        unsafe {
            let p = std::alloc::System.alloc(layout);
            c::note(p, 1);
            p
        }
    }

    unsafe fn alloc_zeroed(&self, layout: core::alloc::Layout) -> *mut u8 {
        // SAFETY: as `alloc`.
        unsafe {
            let p = std::alloc::System.alloc_zeroed(layout);
            c::note(p, 1);
            p
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: core::alloc::Layout) {
        // SAFETY: the caller passes a live block of this allocator.
        unsafe {
            c::note(p, -1);
            std::alloc::System.dealloc(p, layout);
        }
    }

    unsafe fn realloc(&self, p: *mut u8, layout: core::alloc::Layout, size: usize) -> *mut u8 {
        // SAFETY: as `dealloc`; when `realloc` fails, `p` stays live.
        unsafe {
            c::note(p, -1);
            let q = std::alloc::System.realloc(p, layout, size);
            c::note(if q.is_null() { p } else { q }, 1);
            q
        }
    }
}

#[cfg(feature = "count")]
#[global_allocator]
static COUNTED: Counted = Counted;

/// In a `count` build, prints the bytes that the codec of `pass` holds after the pass: the heap
/// bytes that the pass leaves allocated, and the size of the codec.
fn held<T>(case: &str, name: &str, pass: impl FnOnce() -> T) {
    if cfg!(feature = "count") {
        c::count_start();
        let codec = pass();
        let bytes = c::count_stop() + size_of_val(&codec);
        drop(codec);
        metric("HELD", case, name, bytes);
    }
}

/// In a `count` build, prints the bytes that the shim gives to `call` for a C rival.
fn held_c(case: &str, name: &str, call: impl FnOnce(&mut usize) -> core::ffi::c_long) {
    if cfg!(feature = "count") {
        let mut bytes = 0;
        call(&mut bytes);
        metric("HELD", case, name, bytes);
    }
}

/// Times rsnetwork and each rival of `case`, with rsnetwork first if `ours_first`, and names each
/// rival with no time.
fn group<'a>(
    c: &mut Criterion,
    case: &str,
    unit: u64,
    ours_first: bool,
    mut ours: Timed<'a>,
    rivals: Vec<(Rival, Routine<'a>)>,
) {
    let mut timed = Vec::new();
    for (rival, routine) in rivals {
        match routine {
            Ok(routine) => timed.push((rival.name(), routine)),
            Err(cause) => println!("SKIP {case} {}: {cause}", rival.name()),
        }
    }
    let mut group = c.benchmark_group(case);
    group.throughput(Throughput::Elements(unit));
    if ours_first {
        group.bench_function("rsnetwork", &mut ours);
    }
    for (name, routine) in &mut timed {
        group.bench_function(*name, routine);
    }
    if !ours_first {
        group.bench_function("rsnetwork", &mut ours);
    }
}

/// `Ok` if `fields` are the fields of the corpus, else the cause.
fn same(fields: &[Field], expected: &[Field]) -> Result<(), String> {
    match fields.iter().zip(expected).position(|(a, b)| a != b) {
        Some(i) => Err(format!("its field {i} differs from the corpus")),
        None if fields.len() != expected.len() => Err(format!(
            "it gives {} fields, and the corpus has {}",
            fields.len(),
            expected.len()
        )),
        None => Ok(()),
    }
}

/// The fields in the order of h2o's request parser: the pseudo-header fields of each request in
/// its fixed order, then the other fields in the order of the corpus.
fn h2o_order(fields: &[Field]) -> Vec<Field> {
    const PSEUDO: [&[u8]; 5] = [b":method", b":scheme", b":authority", b":path", b":protocol"];
    let mut fields = fields.to_vec();
    fields.sort_by_key(|(request, name, _)| {
        (
            *request,
            PSEUDO
                .iter()
                .position(|pseudo| *pseudo == name.as_slice())
                .unwrap_or(PSEUDO.len()),
        )
    });
    fields
}

fn budget() -> Budget {
    Budget::new(NonZeroU64::new(32 << 20).unwrap())
}

/// The records of the corpus file `name`: a little-endian u32 length before each.
fn records(name: &str) -> Vec<Vec<u8>> {
    let root = PathBuf::from(env::var_os("RIVALS_CORPUS").expect("run.py supplies the corpus"));
    let file = fs::read(root.join(format!("{name}.bin"))).unwrap();
    let mut bytes = file.as_slice();
    let mut records = Vec::new();
    while let Some((size, tail)) = bytes.split_first_chunk::<4>() {
        let (record, tail) = tail.split_at(u32::from_le_bytes(*size) as usize);
        records.push(record.to_vec());
        bytes = tail;
    }
    records
}

/// A corpus set: the fields of its requests, and the requests in the form of the C rivals.
struct Set {
    name: &'static str,
    fields: Vec<Field>,
    c: c::Requests,
}

impl Set {
    fn new(name: &'static str) -> Self {
        let records = records(&format!("fields_{name}"));
        let mut records = records.iter();
        let mut fields = Vec::new();
        let mut request = 0;
        while let Some(count) = records.next() {
            let count: usize = core::str::from_utf8(count).unwrap().parse().unwrap();
            for _ in 0..count {
                fields.push((
                    request,
                    records.next().unwrap().clone(),
                    records.next().unwrap().clone(),
                ));
            }
            request += 1;
        }
        assert_eq!(request, REQUESTS);
        let c = c::Requests::new(&fields);
        Self { name, fields, c }
    }

    /// The requests in the form of our encoders.
    fn lines(&self) -> Vec<Vec<FieldLine<'_>>> {
        let mut requests = vec![Vec::new(); REQUESTS];
        for (request, name, value) in &self.fields {
            requests[*request].push(FieldLine {
                name,
                value,
                never_indexed: false,
            });
        }
        requests
    }
}

/// The fields of the block `block` of `request`, after `fields`.
fn keep(fields: &mut Vec<Field>, request: usize, block: Block<'_>) {
    fields.extend(
        block
            .lines()
            .map(|line| (request, line.name.to_vec(), line.value.to_vec())),
    );
}

fn output() -> WriteLoan<Vec<u8>> {
    WriteLoan::new(Vec::with_capacity(LIST))
}

fn clear(loan: &mut WriteLoan<Vec<u8>>) {
    let mut bytes = mem::replace(loan, WriteLoan::new(Vec::new())).into_inner();
    bytes.clear();
    *loan = WriteLoan::new(bytes);
}

/// `Ok` if nghttp2 decodes `blocks` to the fields of `set`.
fn nghttp2_decodes(blocks: &[Vec<u8>], set: &Set) -> Result<(), String> {
    let blobs: Vec<_> = blocks.iter().map(|block| c::Blob::new(block)).collect();
    let mut sink = c::Sink::default();
    if c::hpack_decode(NGHTTP, &blobs, Some(&mut sink), None) < 0 {
        return Err("nghttp2 refuses its blocks".into());
    }
    same(&sink.fields, &set.fields).map_err(|cause| format!("after nghttp2 decodes them, {cause}"))
}

fn huffman_cases(c: &mut Criterion, rivals: &[Rival], ours_first: bool) {
    let octets: Vec<u8> = (0..=255).collect();
    for (name, input) in [
        ("short", b"www.example.com".as_slice()),
        ("header", b"text/html,application/xhtml+xml,application/xml;q=0.9;q=0.8"),
        (
            "long",
            b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.8; rv:16.0) Gecko/20100101 Firefox/16.0",
        ),
        ("octets", octets.as_slice()),
    ] {
        let decodes = |code: &[u8]| {
            let mut out = vec![0; code.len() * 8 / 5 + 8];
            let n = c::huffman_decode(NGHTTP, code, &mut out);
            if usize::try_from(n).ok().and_then(|n| out.get(..n)) == Some(input) {
                Ok(())
            } else {
                Err(String::from("nghttp2 does not decode its output to the input"))
            }
        };
        let mut code = Vec::new();
        huffman::encode(input.iter().copied(), |part| code.extend_from_slice(part));
        decodes(&code).unwrap_or_else(|cause| panic!("rsnetwork's Huffman code of {name}: {cause}"));
        huffman_decode(c, name, input, &code, rivals, ours_first);
        huffman_encode(c, name, input, rivals, ours_first, decodes);
    }
}

fn huffman_decode(c: &mut Criterion, name: &str, input: &[u8], code: &[u8], rivals: &[Rival], ours_first: bool) {
    let mut out = Vec::with_capacity(input.len().max(code.len()));
    assert_eq!(huffman::decode(code, &mut out, input.len()), Ok(input.len()));
    assert_eq!(out, input);
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            out.clear();
            huffman::decode(black_box(code), &mut out, input.len()).unwrap();
            black_box(&out);
        })
    });
    let wrong = || {
        Err(String::from(
            "its output differs from the input, or it refuses the code",
        ))
    };
    let theirs = rivals.iter().map(|&rival| {
        let routine = if let Some(id) = rival.c() {
            let mut space = vec![0; code.len() * 8 / 5 + 8];
            let n = c::huffman_decode(id, code, &mut space);
            let check = if usize::try_from(n).ok().and_then(|n| space.get(..n)) == Some(input) {
                Ok(())
            } else {
                wrong()
            };
            checked(check, move |b| {
                b.iter(|| black_box(c::huffman_decode(id, black_box(code), &mut space)))
            })
        } else {
            let mut buf = BytesMut::with_capacity(input.len() * 2);
            let check = if rivals_h2::huffman_decode(code, &mut buf).as_deref() == Some(input) {
                Ok(())
            } else {
                wrong()
            };
            checked(check, move |b| {
                b.iter(|| {
                    buf.clear();
                    black_box(rivals_h2::huffman_decode(black_box(code), &mut buf).unwrap());
                })
            })
        };
        (rival, routine)
    });
    group(
        c,
        &format!("huffman/decode_{name}"),
        1,
        ours_first,
        ours,
        theirs.collect(),
    );
}

fn huffman_encode(
    c: &mut Criterion,
    name: &str,
    input: &[u8],
    rivals: &[Rival],
    ours_first: bool,
    decodes: impl Fn(&[u8]) -> Result<(), String>,
) {
    let room = 4 * input.len() + 8;
    let mut out = Vec::with_capacity(room);
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            out.clear();
            huffman::encode(black_box(input).iter().copied(), |part| out.extend_from_slice(part));
            black_box(&out);
        })
    });
    let theirs = rivals.iter().map(|&rival| {
        let routine = if let Some(id) = rival.c() {
            let mut space = vec![0; room];
            let n = c::huffman_encode(id, input, &mut space);
            let check = usize::try_from(n)
                .map_err(|_| String::from("it gives no Huffman string for this input"))
                .and_then(|n| decodes(&space[..n]));
            checked(check, move |b| {
                b.iter(|| black_box(c::huffman_encode(id, black_box(input), &mut space)))
            })
        } else {
            let mut dst = BytesMut::with_capacity(room);
            rivals_h2::huffman_encode(input, &mut dst);
            checked(decodes(&dst), move |b| {
                b.iter(|| {
                    dst.clear();
                    rivals_h2::huffman_encode(black_box(input), &mut dst);
                    black_box(&dst);
                })
            })
        };
        (rival, routine)
    });
    group(
        c,
        &format!("huffman/encode_{name}"),
        1,
        ours_first,
        ours,
        theirs.collect(),
    );
}

/// One pass of a new HPACK decoder of ours over `blocks`. It gives each block with its index.
fn hpack_pass(
    budget: &Budget,
    blocks: &[Vec<u8>],
    lines: &mut hpack::Lines,
    mut keep: impl FnMut(usize, Block<'_>),
) -> hpack::Decoder {
    let mut decoder = hpack::Decoder::new(HPACK, budget).unwrap();
    for (i, block) in blocks.iter().enumerate() {
        keep(i, decoder.decode(block, lines).unwrap());
    }
    decoder
}

fn hpack_decode(c: &mut Criterion, set: &Set, rivals: &[Rival], ours_first: bool, budget: &Budget) {
    let case = format!("hpack/decode_{}", set.name);
    let blocks = &records(&format!("hpack_{}", set.name));
    let mut lines = hpack::Lines::new(HPACK, budget).unwrap();
    let mut fields = Vec::new();
    drop(hpack_pass(budget, blocks, &mut lines, |i, block| {
        keep(&mut fields, i, block)
    }));
    same(&fields, &set.fields).unwrap_or_else(|cause| panic!("rsnetwork's {case}: {cause}"));
    held(&case, "rsnetwork", || hpack_pass(budget, blocks, &mut lines, |_, _| {}));
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            black_box(hpack_pass(budget, black_box(blocks), &mut lines, |_, block| {
                black_box(block);
            }))
        });
    });
    let theirs = rivals.iter().map(|&rival| {
        let routine = if let Some(id) = rival.c() {
            let blobs: Vec<_> = blocks.iter().map(|block| c::Blob::new(block)).collect();
            let mut sink = c::Sink::default();
            let check = if c::hpack_decode(id, &blobs, Some(&mut sink), None) < 0 {
                Err("it refuses a block".into())
            } else {
                same(&sink.fields, &set.fields)
            };
            if check.is_ok() {
                held_c(&case, rival.name(), |bytes| {
                    c::hpack_decode(id, &blobs, None, Some(bytes))
                });
            }
            checked(check, move |b| {
                b.iter(|| black_box(c::hpack_decode(id, black_box(&blobs), None, None)))
            })
        } else {
            // h2 decodes a block that its codec split from its read buffer, so each block is a
            // `BytesMut` of its own. The routine does not time their copy from the corpus.
            let split = || {
                blocks
                    .iter()
                    .map(|block| BytesMut::from(block.as_slice()))
                    .collect::<Vec<_>>()
            };
            let mut decoder = rivals_h2::Decoder::default();
            let mut fields = Vec::new();
            let decoded = split()
                .iter_mut()
                .enumerate()
                .all(|(i, block)| decoder.decode(block, |name, value| fields.push((i, name.to_vec(), value.to_vec()))));
            drop(decoder);
            let check = if decoded {
                same(&fields, &set.fields)
            } else {
                Err("it refuses a block".into())
            };
            if check.is_ok() {
                held(&case, rival.name(), || {
                    let mut decoder = rivals_h2::Decoder::default();
                    for mut block in split() {
                        decoder.decode(&mut block, |_, _| {});
                    }
                    decoder
                });
            }
            checked(check, move |b| {
                b.iter_batched(
                    split,
                    |input| {
                        let mut decoder = rivals_h2::Decoder::default();
                        for mut block in input {
                            black_box(decoder.decode(&mut block, |_, value| {
                                black_box(value);
                            }));
                        }
                    },
                    BatchSize::SmallInput,
                )
            })
        };
        (rival, routine)
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.collect());
}

/// One pass of an HPACK encoder of ours over `requests`. It gives each block.
fn hpack_send(
    encoder: &mut hpack::Encoder,
    requests: &[Vec<FieldLine<'_>>],
    out: &mut WriteLoan<Vec<u8>>,
    mut block: impl FnMut(&[u8]),
) {
    for request in requests {
        encoder.encode(request.iter().copied(), out).unwrap();
        block(out.filled());
        clear(out);
    }
}

fn hpack_encode(c: &mut Criterion, set: &Set, rivals: &[Rival], ours_first: bool, budget: &Budget) {
    let case = format!("hpack/encode_{}", set.name);
    let requests = &set.lines();
    let encoder = || hpack::Encoder::new(TABLE, budget).unwrap();
    let mut out = output();
    let mut blocks = Vec::new();
    hpack_send(&mut encoder(), requests, &mut out, |block| blocks.push(block.to_vec()));
    nghttp2_decodes(&blocks, set).unwrap_or_else(|cause| panic!("rsnetwork's {case}: {cause}"));
    metric("OUTPUT", &case, "rsnetwork", blocks.iter().map(Vec::len).sum());
    held(&case, "rsnetwork", || {
        let mut send = encoder();
        hpack_send(&mut send, requests, &mut out, |_| {});
        send
    });
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            hpack_send(&mut encoder(), black_box(requests), &mut out, |block| {
                black_box(block);
            })
        })
    });
    let theirs = rivals.iter().map(|&rival| {
        let routine = match rival.c() {
            Some(_) if rival == Rival::H2o => Err(H2O_ENCODER.into()),
            Some(id) => {
                let mut sink = c::Sink::default();
                let total = c::hpack_encode(id, &set.c, Some(&mut sink), None);
                let check = if total < 0 {
                    Err("it refuses a field".into())
                } else {
                    nghttp2_decodes(&sink.blocks, set)
                };
                if check.is_ok() {
                    metric("OUTPUT", &case, rival.name(), total as usize);
                    held_c(&case, rival.name(), |bytes| {
                        c::hpack_encode(id, &set.c, None, Some(bytes))
                    });
                }
                checked(check, move |b| {
                    b.iter(|| black_box(c::hpack_encode(id, black_box(&set.c), None, None)))
                })
            }
            None => {
                let build = || {
                    requests
                        .iter()
                        .map(|lines| rivals_h2::request(lines.iter().map(|line| (line.name, line.value))))
                        .collect()
                };
                let built: Option<Vec<_>> = build();
                let mut dst = BytesMut::with_capacity(LIST);
                let mut blocks = Vec::new();
                let check = built
                    .clone()
                    .ok_or_else(|| String::from("it refuses a field of the corpus"))
                    .and_then(|built| {
                        let mut encoder = rivals_h2::Encoder::default();
                        for request in built {
                            dst.clear();
                            encoder.encode(request, &mut dst);
                            blocks.push(dst.to_vec());
                        }
                        nghttp2_decodes(&blocks, set)
                    });
                if check.is_ok() {
                    metric("OUTPUT", &case, rival.name(), blocks.iter().map(Vec::len).sum());
                    // h2's table keeps the bytes of the fields that it indexes, so the count starts
                    // before they exist.
                    held(&case, rival.name(), || {
                        let mut encoder = rivals_h2::Encoder::default();
                        for request in build().unwrap() {
                            dst.clear();
                            encoder.encode(request, &mut dst);
                        }
                        encoder
                    });
                }
                let built = built.unwrap_or_default();
                checked(check, move |b| {
                    // h2 takes each request by value. The routine does not time their copy.
                    b.iter_batched(
                        || built.clone(),
                        |requests| {
                            let mut encoder = rivals_h2::Encoder::default();
                            for request in requests {
                                dst.clear();
                                encoder.encode(request, &mut dst);
                                black_box(&dst);
                            }
                        },
                        BatchSize::SmallInput,
                    )
                })
            }
        };
        (rival, routine)
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.collect());
}

fn qpack_limits(table: usize) -> qpack::Limits {
    qpack::Limits {
        table_bytes: table,
        blocked_streams: 0,
        list_bytes: LIST,
        work: 4 * LIST,
    }
}

/// One pass of a new QPACK decoder of ours over `pairs`, the encoder-stream bytes and the section
/// of each request. It gives each block with its index.
fn qpack_pass(
    table: usize,
    budget: &Budget,
    pairs: &[[Vec<u8>; 2]],
    lines: &mut qpack::Lines,
    response: &mut WriteLoan<Vec<u8>>,
    mut keep: impl FnMut(usize, Block<'_>),
) -> qpack::Decoder {
    let mut decoder = qpack::Decoder::new(qpack_limits(table), budget).unwrap();
    for (i, [instructions, section]) in pairs.iter().enumerate() {
        if !instructions.is_empty() {
            decoder.receive(instructions, response).unwrap();
        }
        keep(i, decoder.decode(i as u64 * 4, section, lines, response).unwrap());
        clear(response);
    }
    decoder
}

fn qpack_mode(table: usize) -> &'static str {
    if table == 0 { "static" } else { "dynamic" }
}

fn qpack_decode(c: &mut Criterion, set: &Set, table: usize, rivals: &[Rival], ours_first: bool, budget: &Budget) {
    let mode = qpack_mode(table);
    let case = format!("qpack/decode_{mode}_{}", set.name);
    let wire = records(&format!("qpack_{mode}_{}", set.name));
    let (pairs, tail) = wire.as_chunks::<2>();
    assert!(tail.is_empty() && pairs.len() == REQUESTS);
    let mut lines = qpack::Lines::new(qpack_limits(table), budget).unwrap();
    let mut response = output();
    let mut fields = Vec::new();
    drop(qpack_pass(
        table,
        budget,
        pairs,
        &mut lines,
        &mut response,
        |i, block| keep(&mut fields, i, block),
    ));
    same(&fields, &set.fields).unwrap_or_else(|cause| panic!("rsnetwork's {case}: {cause}"));
    held(&case, "rsnetwork", || {
        qpack_pass(table, budget, pairs, &mut lines, &mut response, |_, _| {})
    });
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            black_box(qpack_pass(
                table,
                budget,
                black_box(pairs),
                &mut lines,
                &mut response,
                |_, block| {
                    black_box(block);
                },
            ))
        })
    });
    let encoder: Vec<_> = pairs
        .iter()
        .map(|[instructions, _]| c::Blob::new(instructions))
        .collect();
    let sections: Vec<_> = pairs.iter().map(|[_, section]| c::Blob::new(section)).collect();
    let (encoder, sections) = (&encoder, &sections);
    let h2o_fields = h2o_order(&set.fields);
    let theirs = rivals.iter().filter_map(|&rival| {
        let id = rival.c()?;
        let mut sink = c::Sink::default();
        let check = if c::qpack_decode(id, encoder, sections, Some(&mut sink), None) < 0 {
            Err("it refuses a section".into())
        } else {
            same(
                &sink.fields,
                if rival == Rival::H2o { &h2o_fields } else { &set.fields },
            )
        };
        if check.is_ok() {
            held_c(&case, rival.name(), |bytes| {
                c::qpack_decode(id, encoder, sections, None, Some(bytes))
            });
        }
        let routine = move |b: &mut Bencher<'_>| {
            b.iter(|| black_box(c::qpack_decode(id, black_box(encoder), black_box(sections), None, None)))
        };
        Some((rival, checked(check, routine)))
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.collect());
}

/// One pass of a QPACK encoder of ours over `requests`. After request i, it reads `feedback[i]`.
fn qpack_send(
    encoder: &mut qpack::Encoder,
    requests: &[Vec<FieldLine<'_>>],
    feedback: &[Vec<u8>],
    section: &mut WriteLoan<Vec<u8>>,
    instructions: &mut WriteLoan<Vec<u8>>,
) {
    for (i, (request, ack)) in requests.iter().zip(feedback).enumerate() {
        let prefix = encoder
            .encode(i as u64 * 4, request.iter().copied(), section, instructions)
            .unwrap();
        black_box((prefix.bytes(), section.filled(), instructions.filled()));
        if !ack.is_empty() {
            encoder.receive(ack).unwrap();
        }
        clear(section);
        clear(instructions);
    }
}

fn qpack_encode(c: &mut Criterion, set: &Set, table: usize, rivals: &[Rival], ours_first: bool, budget: &Budget) {
    let case = format!("qpack/encode_{}_{}", qpack_mode(table), set.name);
    let requests = &set.lines();
    let encoder = || {
        let limits = qpack::EncoderLimits {
            table_bytes: table,
            sections: REQUESTS,
        };
        let mut encoder = qpack::Encoder::new(limits, budget).unwrap();
        let peer = qpack::Settings {
            table_bytes: table as u64,
            blocked_streams: 0,
        };
        encoder.set_peer(peer).unwrap();
        encoder
    };
    // nghttp3 decodes each request, and its decoder-stream bytes go back to the encoder. The
    // timed passes read the same bytes.
    let mut sink = c::Sink::checking(table);
    let (mut section, mut instructions) = (output(), output());
    let mut send = encoder();
    let mut total = 0;
    for (i, request) in requests.iter().enumerate() {
        let prefix = send
            .encode(i as u64 * 4, request.iter().copied(), &mut section, &mut instructions)
            .unwrap();
        let bytes = [prefix.bytes(), section.filled()].concat();
        total += instructions.filled().len() + bytes.len();
        let feedback = sink.section(i, instructions.filled(), &bytes);
        send.receive(feedback.unwrap_or_else(|| panic!("rsnetwork's {case}: nghttp3 refuses section {i}")))
            .unwrap();
        clear(&mut section);
        clear(&mut instructions);
    }
    drop(send);
    same(&sink.fields, &set.fields)
        .unwrap_or_else(|cause| panic!("rsnetwork's {case}: after nghttp3 decodes it, {cause}"));
    metric("OUTPUT", &case, "rsnetwork", total);
    let feedback = &mem::take(&mut sink.feedback);
    held(&case, "rsnetwork", || {
        let mut send = encoder();
        qpack_send(&mut send, requests, feedback, &mut section, &mut instructions);
        send
    });
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            qpack_send(
                &mut encoder(),
                black_box(requests),
                feedback,
                &mut section,
                &mut instructions,
            )
        })
    });
    let theirs = rivals.iter().filter_map(|&rival| {
        let id = rival.c()?;
        if rival == Rival::H2o {
            return Some((rival, Err(H2O_ENCODER.into())));
        }
        let mut sink = c::Sink::checking(table);
        let total = c::qpack_encode(id, table, &set.c, &[], Some(&mut sink), None);
        let recorded = mem::take(&mut sink.feedback);
        let check = if total < 0 || sink.refused() {
            Err(String::from("it refuses a field, or nghttp3 refuses its section"))
        } else {
            same(&sink.fields, &set.fields).map_err(|cause| format!("after nghttp3 decodes it, {cause}"))
        };
        let check = check.and_then(|()| {
            let feedback: Vec<_> = recorded.iter().map(|bytes| c::Blob::new(bytes)).collect();
            if c::qpack_encode(id, table, &set.c, &feedback, None, None) != total {
                return Err("it writes other bytes when it reads the recorded decoder-stream bytes".into());
            }
            metric("OUTPUT", &case, rival.name(), total as usize);
            held_c(&case, rival.name(), |bytes| {
                c::qpack_encode(id, table, &set.c, &feedback, None, Some(bytes))
            });
            Ok(())
        });
        let routine = move |b: &mut Bencher<'_>| {
            let feedback: Vec<_> = recorded.iter().map(|bytes| c::Blob::new(bytes)).collect();
            b.iter(|| black_box(c::qpack_encode(id, table, black_box(&set.c), &feedback, None, None)))
        };
        Some((rival, checked(check, routine)))
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.collect());
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((first, names)) = args.split_first() else {
        panic!("usage: rivals <rsnetwork|rivals> <hpack.h|ls|nghttp|h2o|h2>...");
    };
    let ours_first = match first.as_str() {
        "rsnetwork" => true,
        "rivals" => false,
        other => panic!("unknown order {other}"),
    };
    let rivals: Vec<Rival> = names
        .iter()
        .map(|name| {
            Rival::ALL
                .into_iter()
                .find(|rival| rival.name() == name)
                .unwrap_or_else(|| panic!("unknown rival {name}"))
        })
        .collect();
    let mut c = Criterion::default()
        .without_plots()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .sample_size(100)
        .with_filter(env::var("RIVALS_FILTER").unwrap_or_default());
    let budget = &budget();
    huffman_cases(&mut c, &rivals, ours_first);
    for name in ["browser", "gRPC", "h2load"] {
        let set = &Set::new(name);
        hpack_decode(&mut c, set, &rivals, ours_first, budget);
        hpack_encode(&mut c, set, &rivals, ours_first, budget);
        for table in [0, TABLE] {
            qpack_decode(&mut c, set, table, &rivals, ours_first, budget);
            qpack_encode(&mut c, set, table, &rivals, ours_first, budget);
        }
    }
}
