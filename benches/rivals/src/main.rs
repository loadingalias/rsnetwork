//! The same-host comparison of rsnetwork's Huffman, HPACK, and QPACK codecs with the two fastest
//! rivals of each kernel (N217, N224), and of its HTTP/1.1 request parser with each named rival
//! (N816, `http1.rs`). `run.py` fetches the rivals, unpacks the corpus, builds this
//! program, and runs it. `rivals <first>` times rsnetwork and the rivals of each case. `<first>` is
//! `rsnetwork` or `rivals`: the side that each case times first. With `RIVALS_QUICK` set, each case
//! has a short warm-up and measurement, for a direction only (N223). A build with the `cycles`
//! feature gives each case in CPU cycles of the process, not in nanoseconds.
//!
//! Before the times, each decoder gives the fields of the corpus, and nghttp2 or nghttp3 decodes the
//! output of each encoder to them. The program prints `SKIP <case> <rival>: <cause>` for a rival
//! with no time, `HELD <case> <name> <bytes>` for the bytes that a codec holds after its pass (only
//! in a build with the `count` feature, in the unit of `count.c`), and `OUTPUT <case> <name> <bytes>` for the bytes that an
//! encoder writes in its pass. An encoder of ours is at rest for `HELD`, as its engine rests it
//! when no stream was open for the rest delay, and `INUSE <case> rsnetwork <bytes>` gives its bytes
//! before the rest.

// The AVX-512 Huffman encoder of `huffman` uses portable SIMD.
#![cfg_attr(target_arch = "x86_64", feature(portable_simd))]

use core::hint::black_box;
use core::mem::{self, size_of_val};
use core::num::NonZeroU64;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(feature = "cycles")]
use criterion::measurement::{Measurement, ValueFormatter};
use criterion::{Bencher, Criterion, Throughput};
use rsnetwork::hpack::{self, FieldLine, Flow, Sink, Text};
use rsnetwork::qpack;
use rstypes::buffer::WriteLoan;
use rstypes::capacity::Budget;

mod http1;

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
        #[cfg(feature = "cycles")]
        fn rv_cycles() -> u64;
        #[cfg(feature = "count")]
        fn rv_note(p: *mut u8, n: usize, sign: c_int);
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

    /// The CPU cycles of this process so far, or zero where the system gives no count.
    #[cfg(feature = "cycles")]
    pub fn cycles() -> u64 {
        // SAFETY: `rv_cycles` reads the usage of this process and takes no argument.
        unsafe { rv_cycles() }
    }

    /// Counts the block `p` of `n` bytes of the system allocator as allocated (`sign` 1) or freed
    /// (-1).
    ///
    /// # Safety
    ///
    /// `p` is null, or a live block of the system allocator.
    #[cfg(feature = "count")]
    pub unsafe fn note(p: *mut u8, n: usize, sign: c_int) {
        // SAFETY: `rv_counting` changes only in `count_start` and `count_stop`, on this thread,
        // and the caller passes a live block.
        unsafe {
            if ptr::read_volatile(&raw const rv_counting) != 0 {
                rv_note(p, n, sign);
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

/// A rival: a family of C codecs, with its `RV_*` of the shim, or Bun's codec in Rust.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rival {
    Cursed,
    Ls,
    Nghttp,
    Bun,
}

impl Rival {
    fn name(self) -> &'static str {
        match self {
            Self::Cursed => "hpack.h",
            Self::Ls => "ls",
            Self::Nghttp => "nghttp",
            Self::Bun => "bun",
        }
    }

    /// The `RV_*` of the shim for a C rival.
    fn id(self) -> i32 {
        match self {
            Self::Cursed => 0,
            Self::Ls => 1,
            Self::Nghttp => 2,
            Self::Bun => unreachable!("Bun's codec is Rust"),
        }
    }
}

// The two fastest rivals of each kernel in the N217 tables of Graviton4 and Zen 5 (N224).
const HUFFMAN: [Rival; 2] = [Rival::Cursed, Rival::Ls];
// Bun's codec led ls-hpack in each HPACK case of `quick` on the M1 Pro (N224).
const HPACK_DECODE: [Rival; 2] = [Rival::Bun, Rival::Cursed];
const HPACK_ENCODE: [Rival; 2] = [Rival::Bun, Rival::Nghttp];
const QPACK: [Rival; 2] = [Rival::Cursed, Rival::Ls];

/// What each case measures: nanoseconds, or the CPU cycles of the process.
#[cfg(not(feature = "cycles"))]
type Measured = criterion::measurement::WallTime;
#[cfg(feature = "cycles")]
type Measured = Cycles;

/// The CPU cycles of the process, from `c::cycles`.
#[cfg(feature = "cycles")]
struct Cycles;

#[cfg(feature = "cycles")]
impl Measurement for Cycles {
    type Intermediate = u64;
    type Value = u64;

    fn start(&self) -> u64 {
        c::cycles()
    }

    fn end(&self, start: u64) -> u64 {
        c::cycles() - start
    }

    fn add(&self, a: &u64, b: &u64) -> u64 {
        a + b
    }

    fn zero(&self) -> u64 {
        0
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of cycles of one sample is below 2^52"
    )]
    fn to_f64(&self, value: &u64) -> f64 {
        *value as f64
    }

    fn formatter(&self) -> &dyn ValueFormatter {
        self
    }
}

#[cfg(feature = "cycles")]
impl ValueFormatter for Cycles {
    fn scale_values(&self, _typical: f64, _values: &mut [f64]) -> &'static str {
        "cycles"
    }

    fn scale_throughputs(&self, _typical: f64, throughput: &Throughput, values: &mut [f64]) -> &'static str {
        if let Throughput::Elements(n) | Throughput::Bytes(n) | Throughput::BytesDecimal(n) = *throughput {
            #[expect(clippy::cast_precision_loss, reason = "a count of elements is below 2^52")]
            values.iter_mut().for_each(|value| *value = n as f64 / *value);
        }
        "elements/cycle"
    }

    fn scale_for_machines(&self, _values: &mut [f64]) -> &'static str {
        "cycles"
    }
}

/// A timed routine of one implementation.
type Timed<'a> = Box<dyn FnMut(&mut Bencher<'_, Measured>) + 'a>;
/// The routine of a rival, or the cause that the rival has no time.
type Routine<'a> = Result<Timed<'a>, String>;

fn checked<'a>(check: Result<(), String>, routine: impl FnMut(&mut Bencher<'_, Measured>) + 'a) -> Routine<'a> {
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
            c::note(p, layout.size(), 1);
            p
        }
    }

    unsafe fn alloc_zeroed(&self, layout: core::alloc::Layout) -> *mut u8 {
        // SAFETY: as `alloc`.
        unsafe {
            let p = std::alloc::System.alloc_zeroed(layout);
            c::note(p, layout.size(), 1);
            p
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: core::alloc::Layout) {
        // SAFETY: the caller passes a live block of this allocator.
        unsafe {
            c::note(p, layout.size(), -1);
            std::alloc::System.dealloc(p, layout);
        }
    }

    unsafe fn realloc(&self, p: *mut u8, layout: core::alloc::Layout, size: usize) -> *mut u8 {
        // SAFETY: as `dealloc`; when `realloc` fails, `p` stays live.
        unsafe {
            c::note(p, layout.size(), -1);
            let q = std::alloc::System.realloc(p, layout, size);
            if q.is_null() {
                c::note(p, layout.size(), 1);
            } else {
                c::note(q, size, 1);
            }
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
    counted("HELD", case, name, pass);
}

/// Prints the bytes of [`held`] as the metric `kind`.
fn counted<T>(kind: &str, case: &str, name: &str, pass: impl FnOnce() -> T) {
    if cfg!(feature = "count") {
        c::count_start();
        let codec = pass();
        let bytes = c::count_stop() + size_of_val(&codec);
        drop(codec);
        metric(kind, case, name, bytes);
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
    c: &mut Criterion<Measured>,
    case: &str,
    unit: u64,
    ours_first: bool,
    mut ours: Timed<'a>,
    rivals: Vec<(&'static str, Routine<'a>)>,
) {
    let mut timed = Vec::new();
    for (rival, routine) in rivals {
        match routine {
            Ok(routine) => timed.push((rival, routine)),
            Err(cause) => println!("SKIP {case} {rival}: {cause}"),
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

/// The sink of the field check: each line of our decoder, with the index of its request, after
/// `fields`.
struct Keep<'f> {
    fields: &'f mut Vec<Field>,
    request: usize,
    name: Vec<u8>,
    room: Vec<u8>,
}

impl Keep<'_> {
    fn text(&self, text: Text<'_>) -> Vec<u8> {
        match text {
            Text::Bytes(first, second) => [first, second].concat(),
            Text::Room(len) => self.room[..len].to_vec(),
        }
    }
}

impl Sink for Keep<'_> {
    fn room(&mut self, len: usize) -> Option<&mut [u8]> {
        self.room.resize(len, 0);
        Some(&mut self.room)
    }

    fn name(&mut self, name: Text<'_>) -> Flow {
        self.name = self.text(name);
        Flow::Next
    }

    fn value(&mut self, value: Text<'_>, _never_indexed: bool) -> Flow {
        let value = self.text(value);
        self.fields.push((self.request, mem::take(&mut self.name), value));
        Flow::Next
    }
}

/// The timed sink: it takes the view of each name and value and copies no byte, the work of one
/// pass of each rival, whose decoders give their lines as views.
struct Views {
    room: Vec<u8>,
}

impl Views {
    fn new() -> Self {
        Self { room: vec![0; LIST] }
    }
}

impl Sink for Views {
    fn room(&mut self, len: usize) -> Option<&mut [u8]> {
        (len <= self.room.len()).then_some(&mut self.room[..])
    }

    fn name(&mut self, name: Text<'_>) -> Flow {
        black_box(name);
        Flow::Next
    }

    fn value(&mut self, value: Text<'_>, _never_indexed: bool) -> Flow {
        black_box(value);
        Flow::Next
    }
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
    if c::hpack_decode(Rival::Nghttp.id(), &blobs, Some(&mut sink), None) < 0 {
        return Err("nghttp2 refuses its blocks".into());
    }
    same(&sink.fields, &set.fields).map_err(|cause| format!("after nghttp2 decodes them, {cause}"))
}

fn huffman_cases(c: &mut Criterion<Measured>, ours_first: bool) {
    let octets: Vec<u8> = (0..=255).collect();
    // A binary value: 4,096 bytes of a fixed xorshift, whose codes of each length come in an order
    // that a branch predictor cannot learn as the bench repeats them (N215).
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let random: Vec<u8> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect();
    for (name, input) in [
        ("short", b"www.example.com".as_slice()),
        ("header", b"text/html,application/xhtml+xml,application/xml;q=0.9;q=0.8"),
        (
            "long",
            b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.8; rv:16.0) Gecko/20100101 Firefox/16.0",
        ),
        ("octets", octets.as_slice()),
        ("random", random.as_slice()),
    ] {
        let decodes = |code: &[u8]| {
            let mut out = vec![0; code.len() * 8 / 5 + 8];
            let n = c::huffman_decode(Rival::Nghttp.id(), code, &mut out);
            if usize::try_from(n).ok().and_then(|n| out.get(..n)) == Some(input) {
                Ok(())
            } else {
                Err(String::from("nghttp2 does not decode its output to the input"))
            }
        };
        let mut space = vec![0; 4 * input.len() + 1];
        let limit = space.len();
        let len = huffman::encode(input, huffman::Case::Same, &mut space, limit).unwrap();
        let code = &space[..len];
        decodes(code).unwrap_or_else(|cause| panic!("rsnetwork's Huffman code of {name}: {cause}"));
        huffman_decode(c, name, input, code, ours_first);
        huffman_encode(c, name, input, ours_first, decodes);
    }
}

fn huffman_decode(c: &mut Criterion<Measured>, name: &str, input: &[u8], code: &[u8], ours_first: bool) {
    // The room of each rival.
    let mut out = vec![0; code.len() * 8 / 5 + 8];
    assert_eq!(huffman::decode(code, &mut out), Ok(input.len()));
    assert_eq!(&out[..input.len()], input);
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            huffman::decode(black_box(code), &mut out).unwrap();
            black_box(&out);
        })
    });
    let theirs = HUFFMAN.map(|rival| {
        let id = rival.id();
        let mut space = vec![0; code.len() * 8 / 5 + 8];
        let n = c::huffman_decode(id, code, &mut space);
        let check = if usize::try_from(n).ok().and_then(|n| space.get(..n)) == Some(input) {
            Ok(())
        } else {
            Err(String::from(
                "its output differs from the input, or it refuses the code",
            ))
        };
        (
            rival.name(),
            checked(check, move |b| {
                b.iter(|| black_box(c::huffman_decode(id, black_box(code), &mut space)))
            }),
        )
    });
    group(c, &format!("huffman/decode_{name}"), 1, ours_first, ours, theirs.into());
}

fn huffman_encode(
    c: &mut Criterion<Measured>,
    name: &str,
    input: &[u8],
    ours_first: bool,
    decodes: impl Fn(&[u8]) -> Result<(), String>,
) {
    let room = 4 * input.len() + 8;
    let mut out = vec![0; room];
    let ours: Timed<'_> =
        Box::new(move |b| b.iter(|| black_box(huffman::encode(black_box(input), huffman::Case::Same, &mut out, room))));
    let theirs = HUFFMAN.map(|rival| {
        let id = rival.id();
        let mut space = vec![0; room];
        let n = c::huffman_encode(id, input, &mut space);
        let check = usize::try_from(n)
            .map_err(|_| String::from("it gives no Huffman string for this input"))
            .and_then(|n| decodes(&space[..n]));
        (
            rival.name(),
            checked(check, move |b| {
                b.iter(|| black_box(c::huffman_encode(id, black_box(input), &mut space)))
            }),
        )
    });
    group(c, &format!("huffman/encode_{name}"), 1, ours_first, ours, theirs.into());
}

/// One pass of a new HPACK decoder of ours over `blocks`, into `sink`. `next` gives the sink the
/// index of each block before its decode.
fn hpack_pass<S: Sink>(
    budget: &Budget,
    blocks: &[Vec<u8>],
    sink: &mut S,
    mut next: impl FnMut(&mut S, usize),
) -> hpack::Decoder {
    let mut decoder = hpack::Decoder::new(HPACK, budget).unwrap();
    for (i, block) in blocks.iter().enumerate() {
        next(sink, i);
        decoder.decode(block, sink).unwrap();
    }
    decoder
}

/// The fields of each block of a pass, with the index of its request.
fn kept(pass: impl FnOnce(&mut Keep<'_>, fn(&mut Keep<'_>, usize))) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut keep = Keep {
        fields: &mut fields,
        request: 0,
        name: Vec::new(),
        room: Vec::new(),
    };
    pass(&mut keep, |keep, i| keep.request = i);
    fields
}

fn hpack_decode(c: &mut Criterion<Measured>, set: &Set, ours_first: bool, budget: &Budget) {
    let case = format!("hpack/decode_{}", set.name);
    let blocks = &records(&format!("hpack_{}", set.name));
    let fields = kept(|keep, next| drop(hpack_pass(budget, blocks, keep, next)));
    same(&fields, &set.fields).unwrap_or_else(|cause| panic!("rsnetwork's {case}: {cause}"));
    let mut views = Views::new();
    held(&case, "rsnetwork", || hpack_pass(budget, blocks, &mut views, |_, _| {}));
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| black_box(hpack_pass(budget, black_box(blocks), &mut views, |_, _| {})));
    });
    let blobs: Vec<_> = blocks.iter().map(|block| c::Blob::new(block)).collect();
    let blobs = &blobs;
    let theirs = HPACK_DECODE.map(|rival| {
        if rival == Rival::Bun {
            return (rival.name(), bun_decode(&case, blocks, set));
        }
        let id = rival.id();
        let mut sink = c::Sink::default();
        let check = if c::hpack_decode(id, blobs, Some(&mut sink), None) < 0 {
            Err("it refuses a block".into())
        } else {
            same(&sink.fields, &set.fields)
        };
        if check.is_ok() {
            held_c(&case, rival.name(), |bytes| {
                c::hpack_decode(id, blobs, None, Some(bytes))
            });
        }
        (
            rival.name(),
            checked(check, move |b| {
                b.iter(|| black_box(c::hpack_decode(id, black_box(blobs), None, None)))
            }),
        )
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.into());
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

fn hpack_encode(c: &mut Criterion<Measured>, set: &Set, ours_first: bool, budget: &Budget) {
    let case = format!("hpack/encode_{}", set.name);
    let requests = &set.lines();
    let encoder = || hpack::Encoder::new(TABLE, budget).unwrap();
    let mut out = output();
    let mut blocks = Vec::new();
    hpack_send(&mut encoder(), requests, &mut out, |block| blocks.push(block.to_vec()));
    nghttp2_decodes(&blocks, set).unwrap_or_else(|cause| panic!("rsnetwork's {case}: {cause}"));
    metric("OUTPUT", &case, "rsnetwork", blocks.iter().map(Vec::len).sum());
    let mut pass = || {
        let mut send = encoder();
        hpack_send(&mut send, requests, &mut out, |_| {});
        send
    };
    counted("INUSE", &case, "rsnetwork", &mut pass);
    held(&case, "rsnetwork", || {
        let mut send = pass();
        send.rest();
        send
    });
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            hpack_send(&mut encoder(), black_box(requests), &mut out, |block| {
                black_box(block);
            })
        })
    });
    let theirs = HPACK_ENCODE.map(|rival| {
        if rival == Rival::Bun {
            return (rival.name(), bun_encode(&case, requests, set));
        }
        let id = rival.id();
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
        (
            rival.name(),
            checked(check, move |b| {
                b.iter(|| black_box(c::hpack_encode(id, black_box(&set.c), None, None)))
            }),
        )
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.into());
}

/// One pass of a new Bun decoder, with Bun's 4,096-byte table, over `blocks`. It gives each field
/// with the index of its block, or `None` for a refused block.
fn bun_pass(blocks: &[Vec<u8>], mut field: impl FnMut(usize, &[u8], &[u8])) -> Option<bun_hpack::Decoder> {
    let mut decoder = bun_hpack::Decoder::new();
    for (i, block) in blocks.iter().enumerate() {
        let mut pos = 0;
        while let Some(next) = decoder.next(block, &mut pos) {
            let line = next.ok()?;
            field(i, line.name, line.value);
        }
    }
    Some(decoder)
}

fn bun_decode<'a>(case: &str, blocks: &'a [Vec<u8>], set: &Set) -> Routine<'a> {
    let mut fields = Vec::new();
    let decoded = bun_pass(blocks, |i, name, value| fields.push((i, name.to_vec(), value.to_vec()))).is_some();
    let check = if decoded {
        same(&fields, &set.fields)
    } else {
        Err("it refuses a block".into())
    };
    if check.is_ok() {
        held(case, "bun", || bun_pass(blocks, |_, _, _| {}));
    }
    checked(check, move |b| {
        b.iter(|| {
            black_box(bun_pass(black_box(blocks), |_, _, value| {
                black_box(value);
            }))
        })
    })
}

/// One pass of Bun's encoder with its history, its fastest form, over `requests`. It gives each
/// block, or `false` for a refused field.
fn bun_send(
    encoder: &mut bun_hpack::Encoder,
    requests: &[Vec<FieldLine<'_>>],
    out: &mut Vec<u8>,
    mut block: impl FnMut(&[u8]),
) -> bool {
    for request in requests {
        out.clear();
        for line in request {
            if encoder
                .encode(out, line.name, line.value, bun_hpack::Indexing::Add)
                .is_err()
            {
                return false;
            }
        }
        block(out);
    }
    true
}

fn bun_encode<'a>(case: &str, requests: &'a [Vec<FieldLine<'a>>], set: &Set) -> Routine<'a> {
    let mut out = Vec::with_capacity(LIST);
    let mut blocks = Vec::new();
    let check = if bun_send(&mut bun_hpack::Encoder::with_history(), requests, &mut out, |block| {
        blocks.push(block.to_vec())
    }) {
        nghttp2_decodes(&blocks, set)
    } else {
        Err("it refuses a field".into())
    };
    if check.is_ok() {
        metric("OUTPUT", case, "bun", blocks.iter().map(Vec::len).sum());
        held(case, "bun", || {
            let mut encoder = bun_hpack::Encoder::with_history();
            bun_send(&mut encoder, requests, &mut out, |_| {});
            encoder
        });
    }
    checked(check, move |b| {
        b.iter(|| {
            black_box(bun_send(
                &mut bun_hpack::Encoder::with_history(),
                black_box(requests),
                &mut out,
                |block| {
                    black_box(block);
                },
            ))
        })
    })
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
/// of each request, into `sink`. `next` gives the sink the index of each section before its decode.
fn qpack_pass<S: Sink>(
    table: usize,
    budget: &Budget,
    pairs: &[[Vec<u8>; 2]],
    sink: &mut S,
    response: &mut WriteLoan<Vec<u8>>,
    mut next: impl FnMut(&mut S, usize),
) -> qpack::Decoder {
    let mut decoder = qpack::Decoder::new(qpack_limits(table), budget).unwrap();
    for (i, [instructions, section]) in pairs.iter().enumerate() {
        if !instructions.is_empty() {
            decoder.receive(instructions, response).unwrap();
        }
        next(sink, i);
        decoder.decode(i as u64 * 4, section, sink, response).unwrap();
        clear(response);
    }
    decoder
}

fn qpack_mode(table: usize) -> &'static str {
    if table == 0 { "static" } else { "dynamic" }
}

fn qpack_decode(c: &mut Criterion<Measured>, set: &Set, table: usize, ours_first: bool, budget: &Budget) {
    let mode = qpack_mode(table);
    let case = format!("qpack/decode_{mode}_{}", set.name);
    let wire = records(&format!("qpack_{mode}_{}", set.name));
    let (pairs, tail) = wire.as_chunks::<2>();
    assert!(tail.is_empty() && pairs.len() == REQUESTS);
    let mut response = output();
    let fields = kept(|keep, next| drop(qpack_pass(table, budget, pairs, keep, &mut response, next)));
    same(&fields, &set.fields).unwrap_or_else(|cause| panic!("rsnetwork's {case}: {cause}"));
    let mut views = Views::new();
    held(&case, "rsnetwork", || {
        qpack_pass(table, budget, pairs, &mut views, &mut response, |_, _| {})
    });
    let ours: Timed<'_> = Box::new(move |b| {
        b.iter(|| {
            black_box(qpack_pass(
                table,
                budget,
                black_box(pairs),
                &mut views,
                &mut response,
                |_, _| {},
            ))
        })
    });
    let encoder: Vec<_> = pairs
        .iter()
        .map(|[instructions, _]| c::Blob::new(instructions))
        .collect();
    let sections: Vec<_> = pairs.iter().map(|[_, section]| c::Blob::new(section)).collect();
    let (encoder, sections) = (&encoder, &sections);
    let theirs = QPACK.map(|rival| {
        let id = rival.id();
        let mut sink = c::Sink::default();
        let check = if c::qpack_decode(id, encoder, sections, Some(&mut sink), None) < 0 {
            Err("it refuses a section".into())
        } else {
            same(&sink.fields, &set.fields)
        };
        if check.is_ok() {
            held_c(&case, rival.name(), |bytes| {
                c::qpack_decode(id, encoder, sections, None, Some(bytes))
            });
        }
        let routine = move |b: &mut Bencher<'_, Measured>| {
            b.iter(|| black_box(c::qpack_decode(id, black_box(encoder), black_box(sections), None, None)))
        };
        (rival.name(), checked(check, routine))
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.into());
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

fn qpack_encode(c: &mut Criterion<Measured>, set: &Set, table: usize, ours_first: bool, budget: &Budget) {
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
    let mut pass = || {
        let mut send = encoder();
        qpack_send(&mut send, requests, feedback, &mut section, &mut instructions);
        send
    };
    counted("INUSE", &case, "rsnetwork", &mut pass);
    held(&case, "rsnetwork", || {
        let mut send = pass();
        send.rest();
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
    let theirs = QPACK.map(|rival| {
        let id = rival.id();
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
        let routine = move |b: &mut Bencher<'_, Measured>| {
            let feedback: Vec<_> = recorded.iter().map(|bytes| c::Blob::new(bytes)).collect();
            b.iter(|| black_box(c::qpack_encode(id, table, black_box(&set.c), &feedback, None, None)))
        };
        (rival.name(), checked(check, routine))
    });
    group(c, &case, REQUESTS as u64, ours_first, ours, theirs.into());
}

fn main() {
    let ours_first = match env::args().nth(1).as_deref() {
        Some("rsnetwork") => true,
        Some("rivals") => false,
        _ => panic!("usage: rivals <rsnetwork|rivals>"),
    };
    // The quick settings give a direction. The full settings take 100 samples in 1 s: the six
    // pairs, not the samples of one process, bound the interval of a ratio. A median needs no
    // bootstrap, so the resamples are few.
    let (warm_up, measurement, samples) = if env::var_os("RIVALS_QUICK").is_some() {
        (Duration::from_millis(200), Duration::from_millis(500), 10)
    } else {
        (Duration::from_millis(500), Duration::from_secs(1), 100)
    };
    let c = Criterion::default();
    #[cfg(feature = "cycles")]
    let c = {
        assert!(c::cycles() > 0, "this system gives no count of the cycles of a process");
        c.with_measurement(Cycles)
    };
    let mut c = c
        .without_plots()
        .warm_up_time(warm_up)
        .measurement_time(measurement)
        .sample_size(samples)
        .nresamples(1_000)
        .with_filter(env::var("RIVALS_FILTER").unwrap_or_default());
    let budget = &budget();
    http1::cases(&mut c, ours_first);
    huffman_cases(&mut c, ours_first);
    for name in ["browser", "gRPC", "h2load"] {
        let set = &Set::new(name);
        hpack_decode(&mut c, set, ours_first, budget);
        hpack_encode(&mut c, set, ours_first, budget);
        for table in [0, TABLE] {
            qpack_decode(&mut c, set, table, ours_first, budget);
            qpack_encode(&mut c, set, table, ours_first, budget);
        }
    }
}
