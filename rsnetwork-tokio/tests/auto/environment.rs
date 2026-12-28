//! The environment proxy policy on the automatic client, and its interop with independent proxies.

use core::num::NonZeroUsize;
use std::ffi::OsString;

use rsnetwork::client::Request;
use rsnetwork::client::establish::Operation;
use rsnetwork::client::proxy::{Plaintext, from_env};
use rsnetwork::client::select::{Reason, Versions};
use rsnetwork::message::Version;
use rsnetwork::value::{Authority, Scheme};
use rsnetwork_tokio::Clock;

use super::{
    LONG, PATIENCE, SERVER, accepted, budget, client, endpoint, follow, get, on_each_runtime, serve, serve_plain,
    support,
};

/// Sets each proxy variable that curl reads, and `HTTP_PROXY`, for this test process.
#[expect(
    unsafe_code,
    reason = "nextest runs each test in a process of its own, and no other thread runs before the runtime starts"
)]
fn set_proxy_variables(proxy: &str) {
    for name in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        // SAFETY: the reason of the `expect` above.
        unsafe { std::env::set_var(name, proxy) };
    }
}

#[test]
fn a_client_without_the_constructor_ignores_the_proxy_variables() {
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    set_proxy_variables(&format!("http://{}", trap.local_addr().unwrap()));
    on_each_runtime(|| async {
        let origin = serve(None, None).await;
        let client = client(Versions::ALL, false, LONG, PATIENCE);
        assert_eq!(
            get(&client, origin.port, b"/").await,
            Ok((Version::Http2, Reason::Only, false))
        );
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
        accepted(origin).await;
    });
    trap.set_nonblocking(true).unwrap();
    assert!(
        trap.accept().is_err(),
        "the client connected to the proxy of a variable"
    );
}

/// The login of both proxies of `tests/proxy/run.sh`: Squid on port 3128 and Dante on port 1080.
const SQUID: &str = "http://n520:secret@127.0.0.1:3128";
const DANTE: &str = "n520:secret@127.0.0.1:1080";

#[test]
#[ignore = "run separately on the Ubuntu 26.04 proxy interop host: rsnetwork-tokio/tests/proxy/run.sh"]
fn independent_proxies_carry_each_origin_with_no_credentials_or_http3_at_the_origin() {
    on_each_runtime(|| async {
        let h3 = endpoint(SERVER);
        let quic = h3.local_addr().port();
        let origin = serve(Some(h3), Some(quic)).await;
        let (listener, address) = support::listener().await;
        let plain = serve_plain(listener);
        let routes = [
            vec![("http_proxy", SQUID.to_owned()), ("https_proxy", SQUID.to_owned())],
            vec![("all_proxy", format!("socks5h://{DANTE}"))],
            vec![("all_proxy", format!("socks5://{DANTE}"))],
        ];
        for vars in routes {
            println!("ROUTE {}", vars[0].0);
            let vars = vars
                .into_iter()
                .map(|(name, value)| (OsString::from(name), OsString::from(value)));
            let policy = from_env(vars, Plaintext::Allow, None, &budget()).unwrap();
            let client = client(Versions::ALL, true, LONG, PATIENCE).with_proxy_policy(policy);
            // The origin advertises HTTP/3, and the second request comes after that advertisement.
            for pooled in [false, true] {
                assert_eq!(
                    get(&client, origin.port, b"/").await,
                    Ok((Version::Http2, Reason::Proxy, pooled))
                );
            }
            let authority = format!("server.test:{}", address.port());
            let request = Request {
                authority: Authority::new(authority.as_bytes()).unwrap(),
                ..support::get(b"/")
            };
            let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(4).unwrap());
            let mut sent = client
                .send(follow(Scheme::HTTP, &request), &mut operation)
                .await
                .unwrap();
            assert_eq!(
                (sent.report().version, sent.report().reason),
                (Version::Http11, Reason::Proxy)
            );
            assert_eq!(sent.response().await.unwrap().status().code(), 200);
            drop(sent);
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
        }
        assert_eq!(accepted(origin).await.accepted, 3);
        assert_eq!(plain.close(Clock.deadline(PATIENCE)).await.accepted, 3);
    });
}
