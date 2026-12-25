use core::hash::BuildHasher as _;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroU64;

use rstypes::capacity::Budget;

use super::Table;
use crate::quic::endpoint::Key;
use crate::quic::{ConnectionId, Path};

#[test]
fn chosen_initial_ids_keep_lookup_work_bounded_and_change_placement_with_the_endpoint_key() {
    const COUNT: usize = 1024;
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    let path = Path { local: peer, peer };
    let mut chosen = Vec::with_capacity(COUNT);
    let mut random = Vec::with_capacity(COUNT);
    for i in 0..COUNT {
        let mut id = [0x42; 16];
        id[8..].copy_from_slice(&(i as u64).to_be_bytes());
        chosen.push(Key::Initial(path, ConnectionId::new(&id).unwrap()));
        let digest = rscrypto::Sha256::digest(&(i as u64).to_be_bytes());
        random.push(Key::Initial(path, ConnectionId::new(&digest[..16]).unwrap()));
    }
    let budget = Budget::new(NonZeroU64::new(1 << 21).unwrap());
    let build = |ids: &[Key], seed: u8| {
        let mut table = Table::new(
            COUNT,
            |b| {
                b.fill(seed);
                Ok(())
            },
            &budget,
        )
        .unwrap();
        for (i, key) in ids.iter().enumerate() {
            assert!(table.insert(*key, i));
        }
        table
    };
    let mut structured = build(&chosen, 1);
    let baseline = build(&random, 1);
    let independent = build(&chosen, 2);
    let position = |table: &Table<Key, usize>, key: &Key| {
        let hash = table.key.hash_one(key);
        let slot = table.position(hash, |found| found == key).unwrap();
        (
            slot,
            1 + (slot.wrapping_sub(table.home(hash)) & (table.slots.len() - 1)),
        )
    };
    let equal = chosen
        .iter()
        .filter(|k| position(&structured, k).0 == position(&independent, k).0)
        .count();
    assert!(
        equal < COUNT / 4,
        "{equal} of {COUNT} chosen IDs retained their slot across independent endpoint keys"
    );
    let visits = |table: &Table<Key, usize>, ids: &[Key]| ids.iter().map(|k| position(table, k).1).sum::<usize>();
    let (a, b) = (visits(&structured, &chosen), visits(&baseline, &random));
    assert!(
        a <= 2 * b,
        "{a} chosen-ID slot visits exceed twice {b} random-ID visits"
    );
    for k in chosen.iter().step_by(2) {
        structured.remove(k);
    }
    for (i, k) in chosen.iter().enumerate() {
        assert_eq!(structured.get(k), (i % 2 == 1).then_some(i));
    }
}
