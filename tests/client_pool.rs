//! The connection pool of a client (N506): which connection a request can use, with no I/O. Each
//! connection here is a number, because the pool gives no meaning to the value that it holds.

use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::assert_matches;

use rsnetwork::capacity::Budget;
use rsnetwork::client::pool::{Key, KeyExchange, Limits, Pool};
use rsnetwork::drive::Kind;
use rsnetwork::message::Version;
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::value::{Authority, Scheme};

const ONE: NonZeroU32 = NonZeroU32::new(1).unwrap();
const MANY: NonZeroU32 = NonZeroU32::new(100).unwrap();
const PEER: SocketAddr = SocketAddr::new(core::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
const OTHER_PEER: SocketAddr = SocketAddr::new(core::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 443);
const IDLE: Duration = Duration::from_secs(90);

fn at(ms: u64) -> Instant {
    Instant::new(ClockDomain::new(1, Suspend::Pauses), ms * 1_000_000)
}

fn pool(connections_max: usize, lifetime: Option<Duration>) -> Pool<u32> {
    let limits = Limits {
        connections_max: NonZeroUsize::new(connections_max).unwrap(),
        idle: IDLE,
        lifetime,
    };
    Pool::new(limits, &Budget::new(NonZeroU64::new(1 << 26).unwrap())).unwrap()
}

/// The key of an HTTP/2 request to `https://<authority>` in `partition`.
fn key<'a>(authority: &'a str, partition: &'a [u8]) -> Key<'a> {
    Key {
        scheme: Scheme::HTTPS,
        authority: Authority::new(authority.as_bytes()).unwrap(),
        version: Version::Http2,
        proxy: None,
        partition,
    }
}

#[test]
fn two_requests_share_a_connection_only_with_the_same_origin_protocol_and_partition() {
    let mut pool = pool(8, None);
    let alice = key("server.test", b"alice");
    let id = pool.insert(&alice, PEER, KeyExchange::Hybrid, MANY, 7, at(0)).unwrap();
    // The same key, with another case of the name and with the default port.
    let again = pool
        .acquire(&key("SERVER.test:443", b"alice"), KeyExchange::Classical, at(1))
        .unwrap();
    assert_eq!((again, pool.get(again).copied()), (id, Some(7)));
    // Another partition never gets the connection, also with the evidence for a second name.
    for partition in [&b"bob"[..], b"carol", b"alic", b"alice1", b""] {
        let other = key("server.test", partition);
        assert_eq!(pool.acquire(&other, KeyExchange::Classical, at(1)), None, "{other:?}");
    }
    let coalesced = pool.coalesce(
        &key("other.test", b"bob"),
        &[PEER],
        KeyExchange::Classical,
        at(1),
        |_| true,
    );
    assert_eq!(coalesced, None);
    let proxy = Key {
        proxy: Some(rsnetwork::client::proxy::Id::new().unwrap()),
        ..alice
    };
    // Each other part of the key separates too: the port, the scheme, the protocol, and the host.
    let others = [
        proxy,
        key("server.test:8443", b"alice"),
        Key {
            scheme: Scheme::HTTP,
            ..key("server.test:443", b"alice")
        },
        Key {
            version: Version::Http3,
            ..alice
        },
        key("server.test.example", b"alice"),
        key("192.0.2.1", b"alice"),
    ];
    for other in others {
        assert_eq!(pool.acquire(&other, KeyExchange::Classical, at(1)), None, "{other:?}");
    }
}

#[test]
fn a_request_that_needs_a_hybrid_key_exchange_never_reuses_a_classical_connection() {
    let mut pool = pool(8, None);
    let key = key("server.test", b"");
    let classical = pool.insert(&key, PEER, KeyExchange::Classical, MANY, 1, at(0)).unwrap();
    assert_eq!(pool.acquire(&key, KeyExchange::Hybrid, at(1)), None);
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(1)), Some(classical));
    let hybrid = pool.insert(&key, PEER, KeyExchange::Hybrid, MANY, 2, at(2)).unwrap();
    assert_eq!(pool.acquire(&key, KeyExchange::Hybrid, at(3)), Some(hybrid));
}

#[test]
fn a_connection_carries_its_capacity_of_exchanges_and_the_newest_connection_goes_first() {
    let mut pool = pool(8, None);
    let key = Key {
        version: Version::Http11,
        ..key("server.test", b"")
    };
    // HTTP/1.1: one exchange at a time.
    let first = pool.insert(&key, PEER, KeyExchange::Hybrid, ONE, 1, at(0)).unwrap();
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(1)), None);
    let second = pool.insert(&key, PEER, KeyExchange::Hybrid, ONE, 2, at(1)).unwrap();
    assert_eq!(pool.release(first, at(2)), None);
    assert_eq!(pool.release(second, at(3)), None);
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(4)), Some(second));
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(4)), Some(first));
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(4)), None);
    // No capacity, as after a GOAWAY: no new exchange, and the last release gives the connection.
    pool.set_capacity(first, 0);
    assert_eq!(pool.release(second, at(5)), None);
    assert_eq!(pool.release(first, at(5)), Some(1));
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(6)), Some(second));
    // The ID of a connection that left gives nothing.
    assert_eq!(
        (pool.get(first).copied(), pool.remove(first), pool.len()),
        (None, None, 1)
    );
}

#[test]
fn a_shared_proxy_address_and_certificate_do_not_authorize_another_origin_on_a_tunnel() {
    let mut pool = pool(8, None);
    let tunnel = Key {
        proxy: Some(rsnetwork::client::proxy::Id::new().unwrap()),
        ..key("a.test", b"p")
    };
    pool.insert(&tunnel, PEER, KeyExchange::Hybrid, MANY, 1, at(0)).unwrap();
    for proxy in [tunnel.proxy, None] {
        let other = Key {
            proxy,
            ..key("b.test", b"p")
        };
        assert_eq!(
            pool.coalesce(&other, &[PEER], KeyExchange::Classical, at(1), |_| true),
            None
        );
    }
}

#[test]
fn a_connection_serves_another_name_only_with_its_address_and_its_certificate() {
    let mut pool = pool(8, None);
    let id = pool
        .insert(&key("a.test", b"p"), PEER, KeyExchange::Hybrid, MANY, 1, at(0))
        .unwrap();
    let other = key("b.test", b"p");
    let coalesce = |pool: &mut Pool<u32>, addresses: &[SocketAddr], covers: bool| {
        pool.coalesce(&other, addresses, KeyExchange::Classical, at(1), |_| covers)
    };
    // The name resolves to another address, or the certificate does not cover the name.
    assert_eq!(coalesce(&mut pool, &[OTHER_PEER], true), None);
    assert_eq!(coalesce(&mut pool, &[OTHER_PEER, PEER], false), None);
    assert_eq!(coalesce(&mut pool, &[OTHER_PEER, PEER], true), Some(id));
    // The server answered 421 for a name: the connection serves only its own name.
    pool.alone(id);
    assert_eq!(coalesce(&mut pool, &[PEER], true), None);
    assert_eq!(
        pool.acquire(&key("a.test", b"p"), KeyExchange::Classical, at(2)),
        Some(id)
    );
}

#[test]
fn a_retire_ends_each_connection_at_once_at_its_release_or_at_the_drain_deadline() {
    let mut pool = pool(200, None);
    let key = key("server.test", b"");
    let busy = pool.insert(&key, PEER, KeyExchange::Hybrid, MANY, 1, at(0)).unwrap();
    let idle = pool.insert(&key, PEER, KeyExchange::Hybrid, MANY, 2, at(0)).unwrap();
    assert_eq!(pool.release(idle, at(1)), None);
    // 150 connections whose exchanges do not end before the drain deadline.
    for stuck in 100..250 {
        pool.insert(&key, PEER, KeyExchange::Hybrid, MANY, stuck, at(1))
            .unwrap();
    }
    pool.retire(Deadline::at(at(5_000)));
    // No connection from before takes a request. The one with no exchange closes at once.
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(2)), None);
    assert_eq!((pool.expire(at(2)), pool.expire(at(2))), (Some(2), None));
    // A connection of the new configuration serves, and the old one closes at its last release.
    let new = pool.insert(&key, PEER, KeyExchange::Hybrid, MANY, 3, at(3)).unwrap();
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(3)), Some(new));
    assert_eq!(pool.release(busy, at(4)), Some(1));
    assert_eq!((pool.expire(at(4_999)), pool.len()), (None, 151));
    // At the drain deadline, each call gives one connection or goes on with its sweep of 64
    // slots, and the deadline stays due until the sweep ends.
    let mut closed = Vec::new();
    for _ in 0..160 {
        if pool.deadline().is_none() {
            break;
        }
        assert_eq!(pool.deadline(), Some(Deadline::at(at(5_000))));
        closed.extend(pool.expire(at(5_000)));
    }
    assert_eq!(pool.deadline(), None);
    closed.sort_unstable();
    assert_eq!(closed, (100..250).collect::<Vec<_>>());
    assert_eq!((pool.len(), pool.get(new).copied()), (1, Some(3)));
}

#[test]
fn the_cleanup_of_10_000_idle_connections_closes_one_connection_for_each_call() {
    const COUNT: u32 = 10_000;
    let mut pool = pool(COUNT as usize, None);
    for number in 0..COUNT {
        let name = format!("host-{}.test", number % 5_000);
        let key = key(&name, if number % 2 == 0 { b"even" } else { b"odd" });
        let id = pool
            .insert(&key, PEER, KeyExchange::Hybrid, ONE, number, at(0))
            .unwrap();
        // Each idle time starts 1 ms after the one before it.
        assert_eq!(pool.release(id, at(u64::from(number))), None);
    }
    let first = at(0).checked_add(IDLE).unwrap();
    assert_eq!(pool.deadline(), Some(Deadline::at(first)));
    assert_eq!(pool.expire(at(89_999)), None);
    // Each call gives the connection that waited longest, and no other one leaves.
    let all = first.checked_add(Duration::from_secs(60)).unwrap();
    for number in 0..COUNT {
        assert_eq!(pool.expire(all), Some(number));
        assert_eq!(pool.len(), (COUNT - number - 1) as usize);
    }
    assert_eq!((pool.expire(all), pool.deadline()), (None, None));
}

#[test]
fn an_idle_connection_stays_for_its_idle_time_and_an_old_one_takes_no_new_exchange() {
    let mut pool = pool(8, Some(Duration::from_secs(600)));
    let key = key("server.test", b"");
    let id = pool.insert(&key, PEER, KeyExchange::Hybrid, ONE, 1, at(0)).unwrap();
    assert_eq!(pool.release(id, at(1_000)), None);
    // A use starts the idle time again.
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(80_000)), Some(id));
    assert_eq!(pool.release(id, at(100_000)), None);
    assert_eq!(pool.expire(at(189_999)), None);
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(189_999)), Some(id));
    // At its lifetime, the connection takes no exchange, and its release gives it for the close.
    assert_eq!(pool.release(id, at(599_999)), None);
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(600_000)), None);
    assert_eq!(pool.acquire(&key, KeyExchange::Classical, at(599_999)), Some(id));
    assert_eq!((pool.release(id, at(600_000)), pool.len()), (Some(1), 0));
}

#[test]
fn a_full_pool_makes_room_only_with_its_oldest_idle_connection_and_refuses_a_key_that_it_cannot_hold() {
    let mut pool = pool(2, None);
    let origin = key("server.test", b"");
    let ids = [0, 1].map(|number| {
        pool.insert(&origin, PEER, KeyExchange::Hybrid, ONE, number, at(0))
            .unwrap()
    });
    // Each connection has an exchange: the refusal gives the new one back.
    assert_eq!(pool.evict(), None);
    assert_matches!(
        pool.insert(&origin, PEER, KeyExchange::Hybrid, ONE, 2, at(0)),
        Err((error, 2)) if error.kind() == Kind::Overload
    );
    // The connection that was idle first leaves, and with a free place, none leaves.
    for id in [ids[1], ids[0]] {
        assert_eq!(pool.release(id, at(1)), None);
    }
    assert_eq!((pool.evict(), pool.evict()), (Some(1), None));
    // A partition above 32 bytes, and a scheme with no port of its own and none in the authority.
    let long = [0; 33];
    let refused = [
        key("server.test", &long),
        Key {
            scheme: Scheme::new(b"gopher").unwrap(),
            ..origin
        },
    ];
    for refused in refused {
        assert_eq!(pool.acquire(&refused, KeyExchange::Classical, at(0)), None);
        assert_matches!(
            pool.insert(&refused, PEER, KeyExchange::Hybrid, ONE, 3, at(0)),
            Err((error, 3)) if error.kind() == Kind::Misuse
        );
    }
}
