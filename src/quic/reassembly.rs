//! The stream data that arrived out of order (RFC 9000, section 2.2): the store of one
//! connection, and the place of each stream in it.
//!
//! Data in order never comes here: it goes up as a view of its received region. Data after a gap
//! is copied one time into pages of [`PAGE`] bytes, so the engine keeps no received region while a
//! peer holds back the bytes before it. Each page covers a fixed range of its stream, and has a
//! map of its filled bytes. Thus a gap costs no state, an insert takes the same time for each
//! arrival order, and no count of gaps or pieces limits a path that loses packets.
//!
//! The pages come from pools that the budget pays for before they allocate. Data goes into the
//! uninitialized room of a page with no zero fill, and only bytes that the map shows filled go up,
//! as views of the slot, with no second copy. The slot returns to its pool after the last view
//! drops. The store holds no memory while no stream has data out of order.

use core::alloc::Layout;
use core::num::NonZeroU32;
use core::ops::Range;
use std::collections::VecDeque;

use rstypes::buffer::{Backing, Lease, Pool};
use rstypes::capacity::{Budget, Credit, Exhausted};

use crate::drive::{List, rest};

/// The bytes of one page. A page holds the data of about three full packets, so a stream with one
/// small piece out of order keeps little memory, and a filled page goes up in one event.
const PAGE: usize = 4096;
/// [`PAGE`] as a stream offset.
const PAGE_OFFSET: u64 = PAGE as u64;
/// The words of the map of one page: one bit for each byte.
const WORDS: usize = PAGE / 64;
/// The slots of the first pool of a store: 16 KiB. Each later pool doubles the slots of the store.
const POOL_PAGES_MIN: u32 = 4;
/// No page, and the end of the list of free entries.
const NONE: u32 = u32::MAX;
/// The zeros that fill the bytes of a page that went up in order before they came here.
static ZEROS: [u8; PAGE] = [0; PAGE];

/// Why a store did not take data. A packet with a refused STREAM frame is not received: it gets no
/// acknowledgement, and the peer sends its frames again. CRYPTO data past its bound closes the
/// connection with `CRYPTO_BUFFER_EXCEEDED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// The data passed a bound of the store: its pages, its bytes, or its ranges.
    Bound,
    /// The budget refused the memory.
    Budget,
}

/// Makes room in `table` for `count` more entries. A table with too little memory gets at least as
/// much again, and `credit` pays for it first. Gives the bytes that it charged.
pub(super) fn grow<T>(table: &mut impl List<T>, count: usize, credit: &mut Credit) -> Result<u64, Refused> {
    grow_with(table, count, credit, &mut 0)
}

/// [`grow`], with `spare` bytes that `credit` charged before: the table takes them first.
fn grow_with<T>(table: &mut impl List<T>, count: usize, credit: &mut Credit, spare: &mut u64) -> Result<u64, Refused> {
    let (len, capacity) = table.size();
    let free = capacity - len;
    if count <= free {
        return Ok(0);
    }
    let more = capacity.max(4).max(count - free);
    let bytes = (more * size_of::<T>()) as u64;
    let paid = bytes.min(*spare);
    credit.charge(bytes - paid).map_err(|_| Refused::Budget)?;
    if !table.take(free + more) {
        let refunded = credit.refund(bytes - paid);
        assert!(refunded.is_ok(), "a credit refunds what it charged");
        return Err(Refused::Budget);
    }
    *spare -= paid;
    Ok(bytes - paid)
}

/// The bytes of the free space of `table`.
pub(super) fn free<T>(table: &impl List<T>) -> usize {
    let (len, capacity) = table.size();
    (capacity - len) * size_of::<T>()
}

/// The charge of tables that rest: they give their memory back, and keep its charge. So a table
/// that had a size before never waits for the budget to get it again.
#[derive(Debug)]
pub(super) struct Charge {
    pub(super) credit: Credit,
    /// The charged bytes that no table holds.
    spare: u64,
}

impl Charge {
    pub(super) fn new(budget: &Budget) -> Self {
        Self {
            credit: budget.credit(0),
            spare: 0,
        }
    }

    /// Charges `bytes` for the next growth.
    pub(super) fn prepay(&mut self, bytes: u64) -> Result<(), Exhausted> {
        self.credit.charge(bytes)?;
        self.spare += bytes;
        Ok(())
    }

    /// [`grow`], from the charge of the memory that went back first.
    pub(super) fn grow<T>(&mut self, table: &mut impl List<T>, count: usize) -> Result<u64, Refused> {
        grow_with(table, count, &mut self.credit, &mut self.spare)
    }

    /// Gives the free memory of `table` back.
    pub(super) fn rest<T>(&mut self, table: &mut impl List<T>) {
        let before = free(table);
        rest(table);
        self.spare += (before - free(table)) as u64;
    }
}

/// The offset of `offset` inside its page.
const fn within(offset: u64) -> usize {
    (offset % PAGE_OFFSET) as usize
}

/// One page: the writable rest of its slot, and the map of its filled bytes.
#[derive(Debug)]
struct Page {
    /// The bytes of the page from `at`, or `None` in a free entry. None of them is initialized
    /// until [`freeze`](Self::freeze) takes them.
    backing: Option<Backing>,
    /// The offset in the page of the first byte of `backing`. The bytes before it went up, or
    /// arrived in order and never came here.
    at: usize,
    /// One bit for each byte of the page that holds data.
    fill: [u64; WORDS],
    /// The next free entry.
    next: u32,
}

impl Page {
    /// Marks the bytes of `range` as filled.
    fn mark(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        let (low, high) = (u64::MAX << (range.start % 64), u64::MAX >> (63 - (range.end - 1) % 64));
        match &mut self.fill[range.start / 64..=(range.end - 1) / 64] {
            [only] => *only |= low & high,
            [first, middle @ .., last] => {
                *first |= low;
                middle.fill(u64::MAX);
                *last |= high;
            }
            [] => {}
        }
    }

    /// The end of the filled bytes that start at `from`: `from` when its byte is not filled.
    fn run_end(&self, from: usize) -> usize {
        let mut word = from / 64;
        if word >= WORDS {
            return PAGE;
        }
        let mut gaps = !self.fill[word] & (u64::MAX << (from % 64));
        loop {
            if gaps != 0 {
                return word * 64 + gaps.trailing_zeros() as usize;
            }
            word += 1;
            if word == WORDS {
                return PAGE;
            }
            gaps = !self.fill[word];
        }
    }
}

/// The writes into the uninitialized room of a page, which its map of filled bytes makes sound.
mod room {
    #![expect(
        unsafe_code,
        reason = "a page writes into its uninitialized room, and its map shows which bytes it wrote"
    )]

    use rstypes::buffer::{BufferMut as _, Lease, WriteLoan};

    use super::Page;

    impl Page {
        /// Copies `data` to the byte `start` of the page, and marks it filled. `start` is at least
        /// `at`, and `data` ends in the page.
        pub(super) fn write(&mut self, start: usize, data: &[u8]) {
            if let Some(backing) = &mut self.backing {
                let from = start - self.at;
                assert!(from + data.len() <= backing.capacity(), "a write ends in its page");
                // SAFETY: the backing owns the room from `from` to its capacity, and no view
                // reaches it: each view is of a prefix that `freeze` split off.
                unsafe {
                    backing
                        .as_mut_ptr()
                        .add(from)
                        .copy_from_nonoverlapping(data.as_ptr(), data.len())
                };
            }
            self.mark(start..start + data.len());
        }

        /// Takes the first `len` bytes of the page from `at` as a view. Each of them must be filled.
        pub(super) fn freeze(&mut self, len: usize) -> Option<Lease> {
            assert!(self.run_end(self.at) >= self.at + len, "only filled bytes go up");
            let mut loan = WriteLoan::new(self.backing.take()?);
            // SAFETY: `write` initialized each filled byte, and the map shows the first `len`
            // bytes filled. The backing holds no initialized byte before them: each freeze takes
            // all of them.
            unsafe { loan.set_filled(len) };
            let (lease, rest) = loan.into_inner().freeze_prefix(len).ok()?;
            self.backing = Some(rest);
            self.at += len;
            Some(lease)
        }
    }
}

/// The pages of one stream, in the order of their offsets: the number of each page in the
/// stream, and the index of its entry in the store. A gap between two pages has no entry, so its
/// size costs no memory and no work.
#[derive(Debug, Default)]
pub(super) struct Reorder {
    pages: VecDeque<(u64, u32)>,
    /// The bytes that the store charged for `pages`: its largest size.
    charged: u64,
}

/// The store of the data that arrived out of order on each stream of one connection.
#[derive(Debug)]
pub(super) struct Reassembly {
    /// The pools of the page slots, each with as many slots as the pools before it together.
    pools: Vec<Pool>,
    pages: Vec<Page>,
    /// The first free entry of `pages`.
    free: u32,
    /// The pages that hold data.
    used: u32,
    /// The slots of the pools.
    slots: u32,
    /// The most pages that hold data at one time.
    bound: u32,
    budget: Budget,
    /// The charge of `pools`, of `pages`, and of the page list of each stream.
    charge: Charge,
}

impl Reassembly {
    /// A store that holds at most `bytes_max` bytes in pages.
    pub(super) fn new(bytes_max: u64, budget: &Budget) -> Self {
        Self {
            pools: Vec::new(),
            pages: Vec::new(),
            free: NONE,
            used: 0,
            slots: 0,
            bound: u32::try_from(bytes_max / PAGE_OFFSET).unwrap_or(NONE - 1).min(NONE - 1),
            budget: budget.clone(),
            charge: Charge::new(budget),
        }
    }

    /// Copies `data`, the bytes of a stream at `offset`, into the pages of `reorder`. Each byte is
    /// after the last byte that went up. A refusal keeps the bytes that it copied before: they are
    /// valid data of the stream, and the peer sends the frame again.
    pub(super) fn insert(&mut self, reorder: &mut Reorder, mut offset: u64, mut data: &[u8]) -> Result<(), Refused> {
        while !data.is_empty() {
            let start = within(offset);
            let len = data.len().min(PAGE - start);
            let entry = self.entry(reorder, offset / PAGE_OFFSET)?;
            let page = &mut self.pages[entry];
            // The bytes before `at` went up before, so a frame that repeats them changes nothing.
            let skip = page.at.saturating_sub(start).min(len);
            page.write(start + skip, &data[skip..len]);
            offset += len as u64;
            data = &data[len..];
        }
        Ok(())
    }

    /// The index of the page `number` of `reorder`, which it makes when the stream has none.
    fn entry(&mut self, reorder: &mut Reorder, number: u64) -> Result<usize, Refused> {
        let pages = &mut reorder.pages;
        // Data after a loss goes to the last page, and data in reverse order to the first one.
        if let Some(&(_, index)) = [pages.back(), pages.front()]
            .into_iter()
            .flatten()
            .find(|&&(page, _)| page == number)
        {
            return Ok(index as usize);
        }
        let at = match pages.binary_search_by_key(&number, |&(page, _)| page) {
            Ok(at) => return Ok(pages[at].1 as usize),
            Err(at) => at,
        };
        let mut spare = reorder.charged - (pages.len() * size_of::<(u64, u32)>() + free(pages)) as u64;
        reorder.charged += grow_with(pages, 1, &mut self.charge.credit, &mut spare)?;
        let index = self.page()?;
        reorder.pages.insert(at, (number, index));
        Ok(index as usize)
    }

    /// Makes an empty page, and gives the index of its entry.
    fn page(&mut self) -> Result<u32, Refused> {
        if self.used >= self.bound {
            return Err(Refused::Bound);
        }
        let page = Page {
            backing: Some(self.slot()?),
            at: 0,
            fill: [0; WORDS],
            next: NONE,
        };
        let index = if let Some(free) = self.pages.get_mut(self.free as usize) {
            let index = self.free;
            self.free = free.next;
            *free = page;
            index
        } else {
            self.charge.grow(&mut self.pages, 1)?;
            self.pages.push(page);
            u32::try_from(self.pages.len() - 1).map_err(|_| Refused::Bound)?
        };
        self.used += 1;
        Ok(index)
    }

    /// Takes a free slot of the pools. When each slot is in use, it adds a pool with as many
    /// slots as the store has, so the pools hold at most two times the pages in use.
    fn slot(&mut self) -> Result<Backing, Refused> {
        for pool in self.pools.iter_mut().rev() {
            if let Ok(backing) = pool.acquire() {
                return Ok(backing);
            }
        }
        self.charge.grow(&mut self.pools, 1)?;
        let layout = Layout::new::<[u8; PAGE]>();
        // A budget with little room gives a smaller pool.
        let mut slots = self.slots.clamp(POOL_PAGES_MIN, self.bound.max(POOL_PAGES_MIN));
        let mut pool = loop {
            match NonZeroU32::new(slots).map(|slots| Pool::new(&self.budget, slots, layout)) {
                Some(Ok(pool)) => break pool,
                Some(Err(_)) if slots > 1 => slots /= 2,
                _ => return Err(Refused::Budget),
            }
        };
        let backing = pool.acquire().map_err(|_| Refused::Budget)?;
        self.pools.push(pool);
        self.slots = self.slots.saturating_add(slots);
        Ok(backing)
    }

    /// Frees the page of entry `index`. Its slot returns to its pool after the last view of it
    /// drops. The pools and the entries go when no page holds data.
    fn release(&mut self, index: u32) {
        if let Some(page) = self.pages.get_mut(index as usize) {
            page.backing = None;
            page.next = self.free;
            self.free = index;
            self.used -= 1;
        }
        if self.used == 0 {
            self.pools.clear();
            self.pages.clear();
            (self.slots, self.free) = (0, NONE);
            self.charge.rest(&mut self.pools);
            self.charge.rest(&mut self.pages);
        }
    }

    /// Frees the first page of `reorder`, and the memory of its list after the last one.
    fn pop(&mut self, reorder: &mut Reorder) {
        if let Some((_, index)) = reorder.pages.pop_front() {
            self.release(index);
        }
        if reorder.pages.is_empty() {
            rest(&mut reorder.pages);
        }
    }

    /// Drops the bytes of `reorder` before `next`, which arrived in order after their copy came
    /// here, and gives the entry of the page of `next` when the stream has it.
    fn front(&mut self, reorder: &mut Reorder, next: u64) -> Option<u32> {
        let number = next / PAGE_OFFSET;
        while reorder.pages.front().is_some_and(|&(page, _)| page < number) {
            self.pop(reorder);
        }
        let (_, index) = reorder.pages.front().copied().filter(|&(page, _)| page == number)?;
        let page = self.pages.get_mut(index as usize)?;
        let start = within(next);
        if start > page.at {
            // The passed bytes went up in order, and the page holds only some of them: make each
            // of them readable, and drop them.
            page.write(page.at, &ZEROS[..start - page.at]);
            drop(page.freeze(start - page.at));
        }
        Some(index)
    }

    /// Whether `reorder` holds the byte at `next`, the next byte of its stream in order.
    pub(super) fn ready(&mut self, reorder: &mut Reorder, next: u64) -> bool {
        self.front(reorder, next)
            .and_then(|index| self.pages.get(index as usize))
            .is_some_and(|page| page.run_end(within(next)) > within(next))
    }

    /// Takes the bytes of `reorder` from `next`, the next byte of its stream in order, up to the
    /// first gap or the end of their page: a view of the slot of the page, with no copy.
    pub(super) fn take(&mut self, reorder: &mut Reorder, next: u64) -> Option<Lease> {
        let index = self.front(reorder, next)?;
        let page = self.pages.get_mut(index as usize)?;
        let start = within(next);
        let end = page.run_end(start);
        if end == start {
            return None;
        }
        let lease = page.freeze(end - start)?;
        if end == PAGE {
            self.pop(reorder);
        }
        Some(lease)
    }

    /// Frees each page of `reorder`, and its list.
    pub(super) fn clear(&mut self, reorder: &mut Reorder) {
        for (_, index) in core::mem::take(&mut reorder.pages) {
            self.release(index);
        }
        let refunded = self.charge.credit.refund(core::mem::take(&mut reorder.charged));
        assert!(refunded.is_ok(), "a credit refunds what it charged");
    }
}
