//! What the tests of the Tokio binding share: limits, TLS configurations from the certificates of
//! `tests/tls`, the two kinds of runtime, and a proxy that forwards whole TLS records.

use core::alloc::Layout;
use core::net::SocketAddr;
use core::num::NonZeroU32;
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::thread::{self};

use rsnetwork::body::Collect;
use rsnetwork::capacity::Budget;
use rsnetwork::client::{self};
use rsnetwork::tls::{
    self, CertificateDer, ClientConfig, ClientOptions, Entropy, Identity, PrivateKeyDer, Resumption, ServerConfig,
    ServerOptions, Trust,
};
use rsnetwork_tokio::{Clock, Pools};
use tokio::runtime::{Builder, Handle, Runtime, RuntimeFlavor};

#[path = "../../../tests/binding/mod.rs"]
mod common;
pub(crate) use common::*;

/// The pools of the receive regions: 16 regions of 16 KiB for each thread.
pub(crate) fn pools(budget: &Budget) -> Pools {
    Pools::new(
        budget,
        NonZeroU32::new(16).unwrap(),
        Layout::array::<u8>(16 * 1024).unwrap(),
    )
}

pub(crate) fn server_config() -> ServerConfig {
    server_profile(tls::KeyExchangeProfile::Default)
}

pub(crate) fn server_profile(profile: tls::KeyExchangeProfile) -> ServerConfig {
    server_with(&[b"h2", b"http/1.1"], profile)
}

pub(crate) fn server_with(protocols: &[&[u8]], profile: tls::KeyExchangeProfile) -> ServerConfig {
    let (chain, key) = SERVER;
    ServerConfig::new(ServerOptions {
        profile: tls::Profile {
            key_exchange: profile,
            ..Default::default()
        },
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap()
}

/// A client configuration with ALPN `http/1.1`, which the server selects.
pub(crate) fn client_config() -> ClientConfig {
    client_with(&[b"http/1.1"], tls::KeyExchangeProfile::Default)
}

pub(crate) fn client_with(protocols: &[&[u8]], profile: tls::KeyExchangeProfile) -> ClientConfig {
    client_trust(Trust::Roots(&[CertificateDer::from(CA.to_vec())]), protocols, profile)
}

pub(crate) fn client_trust(trust: Trust<'_>, protocols: &[&[u8]], profile: tls::KeyExchangeProfile) -> ClientConfig {
    ClientConfig::new(ClientOptions {
        profile: tls::Profile {
            key_exchange: profile,
            ..Default::default()
        },
        trust,
        identity: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })
    .unwrap()
}

/// An HTTP/2 client of the core over `transport`, on the clock of the binding: with prior
/// knowledge over TCP, and with ALPN `h2` over TLS.
pub(crate) fn core_h2_client(transport: Transport) -> client::Http2 {
    match transport {
        Transport::Plain => client::Http2::plain(CLIENT, Clock.domain(), &budget()).unwrap(),
        Transport::Tls => client::Http2::tls(
            &client_with(&[b"h2"], tls::KeyExchangeProfile::Default),
            "server.test",
            (CLIENT, TLS),
            Clock.domain(),
            &budget(),
        )
        .unwrap(),
    }
}

/// An HTTP/2 client of the binding over `transport`, connected to `address`.
pub(crate) async fn h2_client(transport: Transport, address: SocketAddr) -> rsnetwork_tokio::client::Http2 {
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    rsnetwork_tokio::client::Http2::new(core_h2_client(transport), stream, pools(&budget())).unwrap()
}

/// A client of the binding over `transport`, connected to `address`.
pub(crate) async fn client(transport: Transport, address: SocketAddr) -> rsnetwork_tokio::client::Http1 {
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    rsnetwork_tokio::client::Http1::new(core_client(transport), stream, pools(&budget())).unwrap()
}

/// A server of the binding over `transport` on the next connection of `listener`.
pub(crate) async fn server(transport: Transport, listener: &tokio::net::TcpListener) -> rsnetwork_tokio::server::Http {
    let (stream, _) = listener.accept().await.unwrap();
    rsnetwork_tokio::server::Http::new(core_server(transport), stream, pools(&budget())).unwrap()
}

/// An HTTP/2 server of the binding over `transport` on the next connection of `listener`.
pub(crate) async fn h2_server(
    transport: Transport,
    listener: &tokio::net::TcpListener,
) -> rsnetwork_tokio::server::Http {
    let (stream, _) = listener.accept().await.unwrap();
    rsnetwork_tokio::server::Http::new(core_h2_server(transport), stream, pools(&budget())).unwrap()
}

/// A listener on a free loopback port.
pub(crate) async fn listener() -> (tokio::net::TcpListener, SocketAddr) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// The trailer fields of a complete body, as owned pairs.
pub(crate) fn trailer_fields(collected: &Collect) -> Vec<(Vec<u8>, Vec<u8>)> {
    let Collect::Complete(Some(trailers)) = collected else {
        panic!("the body is not complete with trailers: {collected:?}");
    };
    trailers
        .fields()
        .map(|field| (field.name().to_vec(), field.value().to_vec()))
        .collect()
}

/// Runs `test` on a current-thread runtime and on a multi-thread runtime, each with I/O and time.
pub(crate) fn on_each_runtime<F: Future<Output = ()>>(test: impl Fn() -> F) {
    let runtimes: [Runtime; 2] = [
        Builder::new_current_thread().enable_all().build().unwrap(),
        Builder::new_multi_thread().enable_all().build().unwrap(),
    ];
    for runtime in runtimes {
        runtime.block_on(test());
    }
}

/// A copy of an `Arc` that a handler holds until its future drops. Its drop takes 20 ms, as the
/// release of a resource of a handler can. So a close that does not join the handler returns
/// before the copy is gone.
pub(crate) struct Held(pub(crate) Arc<()>);

impl Drop for Held {
    fn drop(&mut self) {
        thread::sleep(Duration::from_millis(20));
    }
}

/// Checks that the runtime has `tasks` alive tasks again: it released each task that the close of
/// a server joined. This does not prove the join. A guard that each handler holds proves it at
/// the return of the close. A current-thread runtime releases a task before the task that joined
/// it runs, so its count is exact. A multi-thread runtime wakes the join handle of a task before
/// it releases the task, as the `rt_metrics` test of Tokio states, so the check waits for the
/// count, at most [`PATIENCE`].
pub(crate) async fn joined(tasks: usize) {
    let runtime = Handle::current();
    let metrics = runtime.metrics();
    if runtime.runtime_flavor() == RuntimeFlavor::CurrentThread {
        assert_eq!(metrics.num_alive_tasks(), tasks);
        return;
    }
    let released = async {
        while metrics.num_alive_tasks() != tasks {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(PATIENCE, released)
        .await
        .expect("the runtime releases each joined task");
}

/// Forwards each whole record of `from` to `to` at once, until the end of `from`. In a cut and
/// in a reset, an alert record waits until the next record, so the last record, `close_notify`,
/// does not go. Gives the size of the last record.
fn forward(mut from: TcpStream, mut to: TcpStream, last: Last, resets: Option<&Receiver<()>>) -> Option<usize> {
    let (mut pending, mut held, mut size): (Vec<u8>, Option<Vec<u8>>, _) = (Vec::new(), None, None);
    let mut bytes = [0; 64 * 1024];
    loop {
        match from.read(&mut bytes) {
            Ok(0) | Err(_) => break,
            Ok(count) => pending.extend_from_slice(&bytes[..count]),
        }
        while let [_, _, _, high, low, ..] = pending[..] {
            let end = 5 + usize::from(u16::from_be_bytes([high, low]));
            if pending.len() < end {
                break;
            }
            let record: Vec<u8> = pending.drain(..end).collect();
            size = Some(record.len());
            let before = held.take();
            let wait = last != Last::Forward && record.len() == ALERT_RECORD;
            let sent = before
                .iter()
                .chain((!wait).then_some(&record))
                .try_for_each(|bytes| to.write_all(bytes));
            if sent.is_err() {
                return size;
            }
            if wait {
                held = Some(record);
            }
        }
    }
    match last {
        Last::Forward | Last::Cut => drop(to.shutdown(Shutdown::Write)),
        Last::Reset => {
            let resets = resets.expect("the server side can reset");
            resets.recv_timeout(PATIENCE).expect("the test resets the client");
            socket2::SockRef::from(&to).set_linger(Some(Duration::ZERO)).unwrap();
            // The other direction holds a second handle of the socket: its read ends, so it drops
            // the handle, and the close of the last handle resets the connection.
            drop(to.shutdown(Shutdown::Read));
        }
    }
    size
}
