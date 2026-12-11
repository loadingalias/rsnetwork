//! The host lookups of the rsasync binding on the blocking service of the runtime (N517): a
//! lookup gives at most the addresses that its caller admits, a full service refuses with a typed
//! overload and runs nothing, and a job keeps its slot until it returns, also when its caller
//! stopped waiting. Each case runs in each mode, on a runtime of its own.
// Clippy applies `allow-unwrap-in-tests` and `allow-panic-in-tests` to the helpers of a test
// outside `tests/` of the workspace root only under `cfg(test)`.
#![cfg(test)]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
// The support resets a connection with `SO_LINGER` 0.
#![feature(tcp_linger)]

#[expect(dead_code, reason = "these cases need only the runtime and the waits of the support")]
#[macro_use]
mod support;

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;
use core::time::Duration;
use std::sync::Arc;
use std::sync::mpsc;

use rsasync::blocking::Config;
use rsasync::runtime::Runtime;
use rsnetwork::drive::Kind;
use rsnetwork_rsasync::{Blocking, Clock};
use support::{PATIENCE, within};

/// The refusal of a full service.
const FULL: (Kind, &str) = (Kind::Overload, "each job slot of the blocking service is in use");

/// The blocking jobs of `runtime`.
fn blocking(runtime: &Runtime) -> Blocking {
    let handle = runtime.handle().unwrap();
    Blocking::new(handle.blocking().expect("the runtime has a blocking service").clone())
}

/// Gives the turn to the service for one millisecond.
async fn pause() {
    rsasync::task::timer(Clock.deadline(Duration::from_millis(1)))
        .unwrap()
        .await
        .unwrap();
}

each_mode! {
    #[test]
    fn a_lookup_gives_at_most_the_admitted_addresses_of_the_host_with_the_port() {
        let runtime = mode::runtime();
        let blocking = blocking(&runtime);
        mode::on(&runtime, async move {
            let four = NonZeroUsize::new(4).unwrap();
            let addresses = within(blocking.lookup("localhost", 8080, four)).await.unwrap().unwrap();
            assert!(!addresses.is_empty() && addresses.len() <= 4, "{addresses:?}");
            assert!(
                addresses.iter().all(|address| address.ip().is_loopback() && address.port() == 8080),
                "{addresses:?}"
            );
            let one = within(blocking.lookup("localhost", 8080, NonZeroUsize::MIN)).await.unwrap().unwrap();
            assert!(
                matches!(one[..], [address] if address.ip().is_loopback() && address.port() == 8080),
                "{one:?}"
            );
        });
        assert!(!runtime.shutdown().expired(), "each operation ended in the grace period");
    }

    #[test]
    fn a_full_service_refuses_with_overload_and_an_abandoned_job_keeps_its_slot_until_it_returns() {
        let limits = Config::new().threads(1).jobs(1);
        let runtime = mode::builder().blocking(Some(limits)).build().unwrap();
        let blocking = blocking(&runtime);
        mode::on(&runtime, async move {
            let (release, released) = mpsc::channel::<()>();
            {
                // The caller stops waiting after the service admitted the job.
                let mut held = pin!(blocking.run(move || released.recv_timeout(PATIENCE).unwrap()));
                poll_fn(|cx| {
                    assert!(held.as_mut().poll(cx).is_pending(), "the job waits for the test");
                    Poll::Ready(())
                })
                .await;
            }
            let ran = Arc::new(AtomicBool::new(false));
            let refused = {
                let ran = ran.clone();
                blocking.run(move || ran.store(true, Ordering::SeqCst)).await.unwrap_err()
            };
            assert_eq!((refused.kind(), refused.reason()), FULL);
            let refused = blocking.lookup("127.0.0.1", 443, NonZeroUsize::MIN).await.unwrap_err();
            assert_eq!((refused.kind(), refused.reason()), FULL);
            release.send(()).unwrap();
            // The slot comes back when the job returns.
            let answer = within(async {
                loop {
                    match blocking.run(|| 7).await {
                        Ok(seven) => break seven,
                        Err(error) => assert_eq!((error.kind(), error.reason()), FULL),
                    }
                    pause().await;
                }
            })
            .await;
            assert_eq!(answer, 7);
            assert!(!ran.load(Ordering::SeqCst), "a refused job does not run");
        });
        assert!(!runtime.shutdown().expired(), "each operation ended in the grace period");
    }

    #[test]
    fn a_lookup_whose_caller_stopped_waiting_keeps_its_slot_in_the_queue() {
        // One thread and two slots: the first job holds the thread, so the lookup waits in the
        // queue with the second slot.
        let limits = Config::new().threads(1).jobs(2);
        let runtime = mode::builder().blocking(Some(limits)).build().unwrap();
        let blocking = blocking(&runtime);
        mode::on(&runtime, async move {
            let (release, released) = mpsc::channel::<()>();
            let mut first = pin!(blocking.run(move || released.recv_timeout(PATIENCE).is_ok()));
            {
                let mut lookup = pin!(blocking.lookup("localhost", 443, NonZeroUsize::MIN));
                poll_fn(|cx| {
                    assert!(first.as_mut().poll(cx).is_pending(), "the first job waits for the test");
                    assert!(lookup.as_mut().poll(cx).is_pending(), "the lookup waits for the thread");
                    Poll::Ready(())
                })
                .await;
            }
            let refused = blocking.lookup("127.0.0.1", 443, NonZeroUsize::MIN).await.unwrap_err();
            assert_eq!((refused.kind(), refused.reason()), FULL);
            release.send(()).unwrap();
            assert_eq!(within(first).await, Ok(true));
            // The abandoned lookup runs after the first job, and then a lookup has a slot again.
            let addresses = within(async {
                loop {
                    match blocking.lookup("127.0.0.1", 443, NonZeroUsize::MIN).await {
                        Ok(addresses) => break addresses.unwrap(),
                        Err(error) => assert_eq!((error.kind(), error.reason()), FULL),
                    }
                    pause().await;
                }
            })
            .await;
            assert_eq!(addresses, ["127.0.0.1:443".parse().unwrap()]);
        });
        assert!(!runtime.shutdown().expired(), "each operation ended in the grace period");
    }
}
