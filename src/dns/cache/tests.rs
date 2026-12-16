use core::num::NonZeroU64;
use std::assert_matches;

use super::*;
use crate::time::{ClockDomain, Suspend};

#[test]
fn replacement_and_byte_pressure_keep_the_answers_that_expire_last() {
    let budget = Budget::new(NonZeroU64::new(1 << 20).unwrap());
    let mut cache = Cache::new(
        NonZeroUsize::new(64).unwrap(),
        NonZeroUsize::new(64).unwrap(),
        &budget,
        &ChaCha20Rng::from_seed([7; 32]),
    )
    .unwrap();
    let at = |n| Instant::new(ClockDomain::new(1, Suspend::Pauses), n);
    let key = |i: u8| {
        let name = NameBuf::from_ascii(format!("host{}.example", i / 2).as_bytes()).unwrap();
        (name, if i.is_multiple_of(2) { Type::A } else { Type::AAAA })
    };
    // Insert one byte per answer, in a different order from the expiry times.
    for slot in 0..64 {
        let i = u8::try_from(slot * 37 % 64).unwrap();
        let (name, kind) = key(i);
        cache.insert(&name, kind, Stored::Records(&[i]), at(u64::from(i) + 1), at(0));
    }
    let (name, kind) = key(2);
    cache.insert(&name, kind, Stored::NoData, at(100), at(0));
    // Eight answers expire by tick 9. Free another seven bytes for the new answer.
    cache.insert(&NameBuf::ROOT, Type::A, Stored::Records(&[0; 16]), at(80), at(9));
    for i in 0..64 {
        let (name, kind) = key(i);
        let answer = cache.get(&name, kind, at(9));
        match i {
            2 => assert_matches!(answer, Some((Answer::NoData, expires)) if expires == at(100)),
            0..16 => assert!(answer.is_none()),
            _ => assert_matches!(answer, Some((Answer::Records(bytes), expires))
                if **bytes == [i] && expires == at(u64::from(i) + 1)),
        }
    }
    assert_matches!(cache.get(&NameBuf::ROOT, Type::A, at(79)), Some((Answer::Records(bytes), _)) if **bytes == [0; 16]);
    drop(cache);
    assert_eq!(budget.available(), budget.bound());
}
