use core::cell::Cell;
use core::hash::Hasher;
use core::num::NonZeroU64;

use super::*;

/// A key that counts its comparisons, which are the work of a call.
struct Key<'a>(usize, &'a Cell<usize>);

impl Hash for Key<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialEq for Key<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.1.update(|count| count + 1);
        self.0 == other.0
    }
}

impl Eq for Key<'_> {}

fn store<K: Hash + Eq, T>(count: usize) -> Store<K, T> {
    Store::new(count, &Budget::new(NonZeroU64::new(1 << 24).unwrap())).unwrap()
}

#[test]
fn a_full_store_finds_its_recent_sessions_and_its_size_adds_no_work() {
    const COUNT: usize = 16 * 1024;
    let compared = Cell::new(0);
    let mut store = store(COUNT);
    for n in 0..4 * COUNT {
        store.insert(Key(n, &compared), n);
    }
    let mut found = 0;
    for n in 3 * COUNT..4 * COUNT {
        if let Some(place) = store.newest(&Key(n, &compared)) {
            assert_eq!(place.take().unwrap().session, n);
            found += 1;
        }
    }
    // With keys at random, a set of 16 places keeps 90% of as many sessions as the store has places.
    assert!(found >= COUNT * 85 / 100, "{found} of {COUNT} sessions");
    let work = compared.get() / COUNT;
    assert!(work <= 32, "{work} comparisons for each session");
}

#[test]
fn the_tickets_of_one_server_leave_those_of_another_one_and_the_newest_goes_first() {
    let mut store = store(1024);
    store.insert("one.test", 0);
    for n in 1..=5000 {
        store.insert("two.test", n);
    }
    let mut take = |name| Some(store.newest(&name)?.take()?.session);
    assert_eq!([take("two.test"), take("two.test")], [Some(5000), Some(4999)]);
    assert_eq!([take("one.test"), take("one.test")], [Some(0), None]);
}
