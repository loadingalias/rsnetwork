//! The early requests of the automatic client, for both runtime bindings (N522).

use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use rsnetwork::bind::Share;
use rsnetwork::bind::auto::{Client, Config, Dialer};
use rsnetwork::bind::quic::{Socket, http3::Any};
use rsnetwork::body::Part;
use rsnetwork::client::Request;
use rsnetwork::client::establish::Operation;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::pool::KeyExchange;
use rsnetwork::client::select::{Policy, Versions};
use rsnetwork::drive::Error;
use rsnetwork::message::Version;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::server::{self, Response};
use rsnetwork::tls::{
    CertificateDer, ClientConfig, ClientOptions, Entropy, Identity, PrivateKeyDer, Resumption, ServerConfig,
    ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Method, Scheme, Status, Target};

use super::Clock;
use super::support::{At, CA, PATIENCE, SERVER, budget};

/// The target of each request that the server got, and whether it came as early data.
pub(super) type Taken = Arc<Mutex<Vec<(&'static str, bool)>>>;

/// The configurations of a client and a server for HTTP/3, which keep sessions.
pub(super) fn configs() -> (ClientConfig, ServerConfig) {
    let resumption = Resumption::Process(NonZeroUsize::new(8).unwrap());
    let client = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[CertificateDer::from(CA.to_vec())]),
        identity: None,
        protocols: &[b"h3"],
        resumption,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    });
    let server = ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(SERVER.0.to_vec())],
            key: PrivateKeyDer::try_from(SERVER.1.to_vec()).unwrap(),
        },
        client_roots: None,
        protocols: &[b"h3"],
        resumption,
        budget: &budget(),
        clock: Arc::new(At),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    });
    (client.unwrap(), server.unwrap())
}

/// A listener of `config` for each worker number, which takes early data.
pub(super) fn listeners(
    config: ServerConfig,
) -> impl Fn(u64) -> Result<quic::Endpoint, Error> + Clone + Send + 'static {
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT).unwrap());
    let admission = EndpointLimits {
        early_bytes_max: 1 << 16,
        ..EndpointLimits::default()
    };
    move |worker| {
        let (keys, limits) = (Arc::clone(&keys), quic::Limits::DEFAULT);
        quic::Endpoint::new(&config, keys, worker, admission, limits, &budget())
    }
}

/// The handler of the server. It answers 425 to an early request for `/unsafe`, and 200 to each
/// other request after the end of the handshake.
pub(super) async fn answer<B: Share<Connection = server::Http>, S: Socket>(
    mut exchange: Any<B, S>,
    taken: Taken,
) -> Result<(), Error> {
    let early = exchange.head().is_early();
    let target = match exchange.head().target().as_bytes() {
        b"/unsafe" => "/unsafe",
        _ => "/",
    };
    taken.lock().unwrap().push((target, early));
    // An answer before the end of the body stops the client.
    while !matches!(exchange.next().await?, Part::End(_)) {}
    let refused = early && target == "/unsafe";
    if !refused {
        exchange.established().await?;
    }
    let response = Response {
        status: Status::new(if refused { 425 } else { 200 }).unwrap(),
        fields: &[],
        length: Some(0),
    };
    exchange.respond(&response).await
}

/// Sends each request with a client of its own, which `start` makes. The clients share `tls`, so
/// each connection after the first one resumes a session of the server at `port`.
///
/// The wrong implementation that this case catches: a client that sends a request with no mark, or
/// with a body that comes later, as early data, or that gives a `425` answer to its caller.
pub(super) async fn a_marked_request_goes_as_early_data_and_after_a_425_again<D: Dialer, F>(
    start: impl Fn(Config) -> F,
    tls: ClientConfig,
    port: u16,
    taken: &Taken,
) where
    F: Future<Output = Client<D>>,
{
    let config = Config {
        policy: Policy {
            versions: Versions::only(Version::Http3),
            need: KeyExchange::Classical,
        },
        resolve: vec![(
            b"server.test".to_vec(),
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        )],
        ..Config::new(tls, budget())
    };
    let authority = format!("server.test:{port}");
    let empty = (Method::GET, 0);
    for ((method, length), target, replay, marks) in [
        // With no session, the marked request waits for the handshake.
        (empty, "/", Replay::Early, &[false][..]),
        (empty, "/", Replay::Early, &[true]),
        (empty, "/", Replay::Safe, &[false]),
        (empty, "/unsafe", Replay::Early, &[true, false]),
        ((Method::POST, 2), "/", Replay::Early, &[false]),
    ] {
        let client = start(config.clone()).await;
        let request = Request {
            method,
            target: Target::new(target.as_bytes()).unwrap(),
            authority: Authority::new(authority.as_bytes()).unwrap(),
            fields: &[],
            length: Some(length),
        };
        let marked = (Body::Retained, replay);
        let follow = Follow::new(Rules::default(), Scheme::HTTPS, &request, marked, &budget()).unwrap();
        let mut operation = Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::new(8).unwrap());
        let mut sent = client.send(follow, &mut operation).await.unwrap();
        if length > 0 {
            sent.write(&rsnetwork::buffer::Lease::from(&b"ok"[..])).await.unwrap();
            sent.finish().await.unwrap();
        }
        assert_eq!(sent.response().await.unwrap().status().code(), 200);
        let expected: Vec<_> = marks.iter().map(|&early| (target, early)).collect();
        assert_eq!(core::mem::take(&mut *taken.lock().unwrap()), expected, "{replay:?}");
        drop(sent);
        client.close(Clock.deadline(PATIENCE)).await.unwrap();
    }
}
