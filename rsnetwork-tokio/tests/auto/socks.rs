//! A loopback SOCKS5 proxy and a resolver that records each name for the automatic client.

use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use core::time::Duration;
use std::io;
use std::sync::{Arc, Mutex};

use rsnetwork::bind::auto;
use rsnetwork::bind::quic::Endpoint;
use rsnetwork::client::establish::{ConnectError, Dial, Operation};
use rsnetwork::client::proxy::socks::Login;
use rsnetwork::client::proxy::{Proxy, Resolution, SETUP_DEADLINE};
use rsnetwork::client::select::{Reason, Versions};
use rsnetwork::message::Version;
use rsnetwork::value::{Authority, Scheme};
use rsnetwork_tokio::client::Dialer;
use rsnetwork_tokio::udp::Udp;
use rsnetwork_tokio::{Blocking, Clock, Socket};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::{
    LONG, PATIENCE, accepted, budget, config, follow, get, on_each_runtime, pools, send_under, serve, serve_plain,
    support,
};

/// Answers each lookup with loopback, from no resolver, and records the name.
#[derive(Clone)]
struct Recorded {
    tokio: Dialer,
    names: Arc<Mutex<Vec<String>>>,
}

impl auto::Dialer for Recorded {
    type Udp = Udp;
    type Tcp = Socket<rsnetwork::client::Http>;

    async fn connect(&self, peer: SocketAddr) -> Result<TcpStream, ConnectError> {
        self.tokio.connect(peer).await
    }

    async fn lookup(
        &self,
        host: &str,
        port: u16,
        _: &Dial,
        _: &mut Operation,
    ) -> Result<Vec<SocketAddr>, ConnectError> {
        self.names.lock().unwrap().push(host.to_owned());
        Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))])
    }

    fn network(&self, peer: SocketAddr) -> io::Result<SocketAddr> {
        self.tokio.network(peer)
    }

    fn endpoint(&self) -> Option<&Endpoint<Udp>> {
        None
    }
}

/// A client whose proxy policy gives `proxy` for each origin, and whose lookups go to `names`.
fn routed(proxy: Proxy, names: &Arc<Mutex<Vec<String>>>) -> auto::Client<Recorded> {
    let mut config = config(Versions::ALL, LONG, PATIENCE);
    config.resolve.clear();
    let dialer = Recorded {
        tokio: Dialer::new(Blocking::new(NonZeroUsize::new(4).unwrap()), None),
        names: Arc::clone(names),
    };
    auto::Client::new(dialer, config, pools())
        .unwrap()
        .with_proxy_policy(Arc::new(move |_, _| Ok(Some(proxy.clone()))))
}

fn socks5(listener: &TcpListener, resolution: Resolution) -> Proxy {
    let endpoint = format!("proxy.test:{}", listener.local_addr().unwrap().port());
    let login = Login::plaintext(b"u", b"pq");
    Proxy::socks5(
        Authority::new(endpoint.as_bytes()).unwrap(),
        resolution,
        Some(login),
        &budget(),
    )
    .unwrap()
}

/// Serves one SOCKS5 connection with the login of [`socks5`]. It connects to the port of the
/// request on loopback, relays until one end closes, and gives the request.
async fn proxy(listener: TcpListener) -> Vec<u8> {
    let (mut wire, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 4];
    wire.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 2, 0, 2]);
    wire.write_all(&[5, 2]).await.unwrap();
    let mut login = [0; 6];
    wire.read_exact(&mut login).await.unwrap();
    assert_eq!(login, [1, 1, b'u', 2, b'p', b'q']);
    wire.write_all(&[1, 0]).await.unwrap();
    let mut request = vec![0; 5];
    wire.read_exact(&mut request).await.unwrap();
    let rest = match request[3] {
        1 => 3 + 2,
        3 => usize::from(request[4]) + 2,
        atyp => panic!("the client sent address type {atyp}"),
    };
    request.resize(5 + rest, 0);
    wire.read_exact(&mut request[5..]).await.unwrap();
    let port = u16::from_be_bytes([request[request.len() - 2], request[request.len() - 1]]);
    let mut origin = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    wire.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
    let (mut client_read, mut client_write) = wire.split();
    let (mut server_read, mut server_write) = origin.split();
    // A client that drops a response before its end closes with a reset, so an error is an end too.
    let _end = tokio::select! {
        result = tokio::io::copy(&mut client_read, &mut server_write) => result,
        result = tokio::io::copy(&mut server_read, &mut client_write) => result,
    };
    request
}

#[test]
fn the_resolution_mode_decides_which_names_the_client_looks_up() {
    on_each_runtime(|| async {
        for (resolution, looked_up) in [
            (Resolution::Proxy, &["proxy.test"][..]),
            (Resolution::Local, &["proxy.test", "server.test"]),
        ] {
            let origin = serve(None, Some(443)).await;
            let (listener, _) = support::listener().await;
            let names = Arc::new(Mutex::new(Vec::new()));
            let client = routed(socks5(&listener, resolution), &names);
            let peer = tokio::spawn(proxy(listener));
            for pooled in [false, true] {
                assert_eq!(
                    get(&client, origin.port, b"/").await,
                    Ok((Version::Http2, Reason::Proxy, pooled))
                );
            }
            // The egress policy of a pooled tunnel sees the address that the client resolved, and
            // never the address of the proxy.
            let own = SocketAddr::from((Ipv4Addr::LOCALHOST, origin.port));
            let known = if resolution == Resolution::Local {
                &[own][..]
            } else {
                &[]
            };
            assert_eq!(
                send_under(&client, origin.port, &|_, _, addresses| addresses == known).await,
                Ok(())
            );
            client.close(Clock.deadline(PATIENCE)).await.unwrap();
            let request = tokio::time::timeout(PATIENCE, peer).await.unwrap().unwrap();
            let port = origin.port.to_be_bytes();
            let expected = match resolution {
                Resolution::Proxy => [&[5, 1, 0, 3, 11][..], b"server.test", &port].concat(),
                Resolution::Local => [&[5, 1, 0, 1, 127, 0, 0, 1][..], &port].concat(),
            };
            assert_eq!(request, expected);
            assert_eq!(*names.lock().unwrap(), looked_up);
            assert_eq!(accepted(origin).await.accepted, 1);
        }
    });
}

#[test]
fn plain_http_crosses_the_tunnel_and_a_silent_proxy_ends_at_the_operation_deadline() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        let origin = serve_plain(listener);
        let (gateway, _) = support::listener().await;
        let names = Arc::new(Mutex::new(Vec::new()));
        let client = routed(socks5(&gateway, Resolution::Proxy), &names);
        let peer = tokio::spawn(proxy(gateway));
        let authority = format!("server.test:{}", address.port());
        let request = rsnetwork::client::Request {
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
        let connect = tokio::time::timeout(PATIENCE, peer).await.unwrap().unwrap();
        assert_eq!(connect[..5], [5, 1, 0, 3, 11]);
        assert_eq!(origin.close(Clock.deadline(PATIENCE)).await.accepted, 1);

        // The proxy takes the greeting and never answers.
        let (silent, _) = support::listener().await;
        let client = routed(socks5(&silent, Resolution::Proxy), &names);
        let peer = tokio::spawn(async move {
            let (mut wire, _) = silent.accept().await.unwrap();
            let mut greeting = [0; 4];
            wire.read_exact(&mut greeting).await.unwrap();
            let mut byte = [0; 1];
            assert_eq!(wire.read(&mut byte).await.unwrap_or(0), 0, "the client sent more");
        });
        let mut operation = Operation::new(
            Clock.deadline(Duration::from_millis(500)),
            NonZeroUsize::new(2).unwrap(),
        );
        let error = client
            .send(follow(Scheme::HTTP, &request), &mut operation)
            .await
            .unwrap_err();
        assert_eq!(error, SETUP_DEADLINE);
        assert_eq!(operation.occupied(), 0);
        tokio::time::timeout(PATIENCE, peer).await.unwrap().unwrap();
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
    });
}
