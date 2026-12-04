//! The check of the charges of the memory tests. The test allocator of `counting` names the owner
//! of each allocation: the client end or the server end. After each allocation of an end, the
//! check compares the live heap of that end with the charges of its budgets, and keeps the largest
//! excess. A test binary that includes this module also includes `counting`.

use core::cell::{Cell, RefCell};
use core::num::NonZeroU64;

use rsnetwork::capacity::Budget;

use crate::counting;

/// The owners of the test allocator.
pub(crate) const CLIENT_END: usize = 1;
pub(crate) const SERVER_END: usize = 2;

thread_local! {
    /// The budgets of each end.
    pub(crate) static BUDGETS: RefCell<[Vec<Budget>; 2]> = const { RefCell::new([Vec::new(), Vec::new()]) };
    /// The most bytes by which the live heap of each end passed its charges.
    pub(crate) static EXCESS: Cell<[u64; 2]> = const { Cell::new([0; 2]) };
}

/// The check of the allocator: the live heap of `owner` against the charges of its budgets.
pub(crate) fn check(owner: usize, live: u64) {
    // The registration of a budget borrows the list, and the allocator then skips the check.
    let Ok(charged) = BUDGETS.with(|budgets| {
        budgets.try_borrow().map(|budgets| {
            budgets[owner - 1]
                .iter()
                .map(|budget| budget.bound() - budget.available())
                .sum::<u64>()
        })
    }) else {
        return;
    };
    let mut excess = EXCESS.get();
    excess[owner - 1] = excess[owner - 1].max(live.saturating_sub(charged));
    EXCESS.set(excess);
}

/// Runs `f` with each allocation in it owned by `owner`.
pub(crate) fn owned<T>(owner: usize, f: impl FnOnce() -> T) -> T {
    let before = counting::OWNER.replace(owner);
    let result = f();
    counting::OWNER.set(before);
    result
}

/// A budget of `bound` units for `owner`, whose charges the check counts.
pub(crate) fn budget(owner: usize, bound: u64) -> Budget {
    let budget = Budget::new(NonZeroU64::new(bound).unwrap());
    BUDGETS.with_borrow_mut(|budgets| budgets[owner - 1].push(budget.clone()));
    budget
}
