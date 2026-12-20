//! The protocol selection example (N512): one automatic client selects a pooled connection,
//! HTTP/3, HTTP/2, or HTTP/1.1 for each request, and reports the reason. The cases also show
//! blocked UDP, a slow QUIC path, a QUIC trust failure, and the close of the client.
//!
//! The example `selection` of each binding implements [`Binding`] and runs [`main`], so each
//! binding runs the same cases and prints the same lines. The page
//! `docs/content/selection-example.md` tells what each case shows.

use core::alloc::Layout;
use core::error::Error as StdError;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;
use std::net::UdpSocket;
use std::sync::{Arc, OnceLock};
use std::thread;

use rsnetwork::bind::auto::{Client, Config, Dialer};
use rsnetwork::body::Collect;
use rsnetwork::buffer::WriteLoan;
use rsnetwork::capacity::Budget;
use rsnetwork::client::Request;
use rsnetwork::client::establish::Operation;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::pool::{self, KeyExchange};
use rsnetwork::client::select::{Policy, Reason, Selected, Versions};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Pools;
use rsnetwork::message::Version;
use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
use rsnetwork::time::Deadline;
use rsnetwork::tls::{
    CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer, Resumption,
    ServerConfig, ServerOptions, Trust,
};
use rsnetwork::value::{Authority, Method, Scheme, Target};

pub(crate) type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

/// What the example needs of a binding: its servers, its automatic client, a timer, and its clock.
pub(crate) trait Binding {
    type Dialer: Dialer;
    type Server;

    /// A server on loopback: HTTP/1.1 and HTTP/2 with `tcp` on a TCP port, and HTTP/3 with `h3`
    /// on a UDP port. Each response has the body `ok`. It advertises the UDP port `alt_svc` in
    /// `alt-svc`, or else the HTTP/3 port of the server. Gives the server, its TCP port, and the
    /// address of its HTTP/3 endpoint.
    async fn serve(
        &self,
        tcp: ServerConfig,
        h3: ServerConfig,
        alt_svc: Option<u16>,
    ) -> Result<(Self::Server, u16, SocketAddr)>;
    /// The automatic client of `config`, with a QUIC endpoint on loopback.
    async fn client(&self, config: Config) -> Result<Client<Self::Dialer>>;
    /// Waits for `duration`.
    async fn sleep(&self, duration: Duration) -> Result<()>;
    /// Closes `server`: it drains its connections and joins its tasks.
    async fn close(&self, server: Self::Server) -> Result<()>;
    /// The deadline `after` from now, on the clock of the binding.
    fn deadline(&self, after: Duration) -> Deadline;
}

/// The certificates of the tests of the repository: the root `ca`, the certificate of
/// `server.test` that `ca` signs, and a certificate of `rotated.test`.
const CA: &[u8] = include_bytes!("../tls/ca.der");
const SERVER: (&[u8], &[u8]) = (
    include_bytes!("../tls/server.der"),
    include_bytes!("../tls/server.key.der"),
);
const ROTATED: (&[u8], &[u8]) = (
    include_bytes!("../tls/rotated.der"),
    include_bytes!("../tls/rotated.key.der"),
);
const NAME: &str = "server.test";

/// The time that a pooled connection stays idle, so that a later request makes a new one.
const IDLE: Duration = Duration::from_millis(100);
/// The deadline of each request, and the patience of each QUIC handshake unless a case sets one.
const PATIENCE: Duration = Duration::from_secs(10);

/// What a request gave: its version, the reason of its selection, and whether a pooled connection
/// took it, or the kind of its failure.
type Outcome = core::result::Result<(Version, Reason, bool), Kind>;

/// Runs each case, and closes each client and server.
pub(crate) async fn main<B: Binding>(binding: &B) -> Result<()> {
    let tcp = || server_config(SERVER, &[b"h2", b"http/1.1"]);

    // An origin with HTTP/3, HTTP/2, and HTTP/1.1, which advertises its HTTP/3 endpoint.
    let (server, port, _) = binding.serve(tcp()?, server_config(SERVER, &[b"h3"])?, None).await?;
    let client = binding.client(config(Versions::ALL, PATIENCE)?).await?;
    step(binding, "first request", &client, port, |o| {
        o == &Ok((Version::Http2, Reason::Only, false))
    })
    .await?;
    step(binding, "next request", &client, port, |o| {
        o == &Ok((Version::Http2, Reason::Pooled, true))
    })
    .await?;
    binding.sleep(2 * IDLE).await?;
    step(binding, "after alt-svc", &client, port, |o| {
        o == &Ok((Version::Http3, Reason::Unmeasured, false))
    })
    .await?;
    let http11 = binding
        .client(config(Versions::only(Version::Http11), PATIENCE)?)
        .await?;
    step(binding, "HTTP/1.1 policy", &http11, port, |o| {
        o == &Ok((Version::Http11, Reason::Only, false))
    })
    .await?;
    http11.close(binding.deadline(PATIENCE)).await?;
    // The close drains each connection, and the client refuses each later request.
    client.close(binding.deadline(PATIENCE)).await?;
    step(binding, "after the close", &client, port, |o| o == &Err(Kind::Misuse)).await?;
    binding.close(server).await?;

    // `alt-svc` names a UDP port that never answers: TCP wins the race, and after the QUIC
    // attempt fails, QUIC stays out.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let h3 = server_config(SERVER, &[b"h3"])?;
    let (server, port, _) = binding.serve(tcp()?, h3, Some(silent.local_addr()?.port())).await?;
    let patience = Duration::from_millis(600);
    let client = binding.client(config(Versions::ALL, patience)?).await?;
    step(binding, "blocked UDP", &client, port, |o| {
        o == &Ok((Version::Http2, Reason::Only, false))
    })
    .await?;
    binding.sleep(2 * IDLE).await?;
    step(binding, "blocked UDP", &client, port, |o| {
        o == &Ok((Version::Http2, Reason::Raced, false))
    })
    .await?;
    binding.sleep(patience + 2 * IDLE).await?;
    step(binding, "blocked UDP", &client, port, |o| {
        matches!(o, Ok((Version::Http2, Reason::Blocked { .. }, false)))
    })
    .await?;
    client.close(binding.deadline(PATIENCE)).await?;
    binding.close(server).await?;

    // A relay delays each QUIC datagram by 300 ms: TCP wins, and the QUIC connection that
    // completes later serves the next request from the pool.
    let (slow, target) = relay(Duration::from_millis(300))?;
    let h3 = server_config(SERVER, &[b"h3"])?;
    let (server, port, udp) = binding.serve(tcp()?, h3, Some(slow)).await?;
    target.set(udp).map_err(|_| "the relay has a server")?;
    let client = binding.client(config(Versions::ALL, Duration::from_secs(8))?).await?;
    step(binding, "slow QUIC path", &client, port, |o| {
        o == &Ok((Version::Http2, Reason::Only, false))
    })
    .await?;
    binding.sleep(2 * IDLE).await?;
    step(binding, "slow QUIC path", &client, port, |o| {
        o == &Ok((Version::Http2, Reason::Raced, false))
    })
    .await?;
    binding.sleep(Duration::from_millis(2500)).await?;
    step(binding, "slow QUIC path", &client, port, |o| {
        o == &Ok((Version::Http3, Reason::Pooled, true))
    })
    .await?;
    client.close(binding.deadline(PATIENCE)).await?;
    binding.close(server).await?;

    // The HTTP/3 certificate names another host: the request fails, and does not fall back to TCP.
    let h3 = server_config(ROTATED, &[b"h3"])?;
    let (server, port, _) = binding.serve(tcp()?, h3, None).await?;
    let client = binding.client(config(Versions::ALL, PATIENCE)?).await?;
    step(binding, "trust failure", &client, port, |o| {
        o == &Ok((Version::Http2, Reason::Only, false))
    })
    .await?;
    binding.sleep(2 * IDLE).await?;
    step(binding, "trust failure", &client, port, |o| o == &Err(Kind::Trust)).await?;
    client.close(binding.deadline(PATIENCE)).await?;
    binding.close(server).await
}

/// Sends a GET of `/` to `server.test` at `port`, prints what it gave, and checks it with
/// `expected`.
async fn step<B: Binding>(
    binding: &B,
    case: &str,
    client: &Client<B::Dialer>,
    port: u16,
    expected: impl Fn(&Outcome) -> bool,
) -> Result<()> {
    let authority = format!("{NAME}:{port}");
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/")?,
        authority: Authority::new(authority.as_bytes())?,
        fields: &[],
        length: Some(0),
    };
    let outcome = get(binding, client, &request).await.map_err(|error| error.kind());
    match outcome {
        Ok((version, reason, pooled)) => {
            let connection = if pooled { "a pooled" } else { "a new" };
            report(&format!(
                "{case}: {} on {connection} connection, because {}",
                name(version),
                why(reason)
            ));
        }
        Err(kind) => report(&format!("{case}: refused with Kind::{kind:?}")),
    }
    if expected(&outcome) {
        Ok(())
    } else {
        Err(format!("{case}: unexpected {outcome:?}").into())
    }
}

/// Sends `request` with no body, and reads its response, whose body is `ok`.
async fn get<B: Binding>(
    binding: &B,
    client: &Client<B::Dialer>,
    request: &Request<'_>,
) -> core::result::Result<(Version, Reason, bool), Error> {
    let budget = budget().map_err(|_| Error::new(Kind::Overload, "no budget"))?;
    let rules = (Body::Retained, Replay::Never);
    let follow = Follow::new(Rules::default(), Scheme::HTTPS, request, rules, &budget)?;
    let work = NonZeroUsize::new(16).expect("not zero");
    let mut operation = Operation::new(binding.deadline(PATIENCE), work);
    let mut sent = client.send(follow, &mut operation).await?;
    let report = sent.report();
    let selected = (
        report.version,
        report.reason,
        matches!(report.selected, Selected::Pooled(_)),
    );
    sent.response().await?;
    let mut body = WriteLoan::new(Vec::with_capacity(16));
    match sent.collect(&mut body).await? {
        Collect::Complete(None) if body.filled() == b"ok" => {}
        _ => return Err(Error::new(Kind::Malformed, "the body is not `ok`")),
    }
    Ok(selected)
}

#[expect(clippy::print_stdout, reason = "an example prints the outcome of each case")]
fn report(line: &str) {
    println!("{line}");
}

fn name(version: Version) -> &'static str {
    match version {
        Version::Http10 => "HTTP/1.0",
        Version::Http11 => "HTTP/1.1",
        Version::Http2 => "HTTP/2",
        Version::Http3 => "HTTP/3",
    }
}

/// The reason of a selection, in words.
fn why(reason: Reason) -> &'static str {
    match reason {
        Reason::Proxy => "a proxy route carries TCP only",
        Reason::Pooled => "a pooled connection took the request with no handshake",
        Reason::Only => "the policy and the origin allowed one transport only",
        Reason::Unmeasured => "QUIC went first with no learned state, and completed first",
        Reason::Measured { .. } => "the learned handshake times put this transport first",
        Reason::Raced => "the first transport had no result in its delay",
        Reason::Blocked { .. } => "QUIC failed on this network a short time before",
    }
}

/// The client: the default limits, with idle connections that stay for [`IDLE`], and QUIC
/// handshakes that give up after `patience`. `server.test` resolves to loopback.
fn config(versions: Versions, patience: Duration) -> Result<Config> {
    let tls = ClientConfig::new(ClientOptions {
        profile: Default::default(),
        trust: Trust::Roots(&[CertificateDer::from(CA.to_vec())]),
        identity: None,
        // TCP offers `h2` and `http/1.1` as the policy allows.
        protocols: &[b"h3"],
        resumption: Resumption::Off,
        budget: &budget()?,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?;
    Ok(Config {
        quic_limits: quic::Limits {
            handshake_timeout: patience,
            idle_timeout: Some(patience),
            ..quic::Limits::DEFAULT
        },
        pool: pool::Limits {
            idle: IDLE,
            ..pool::Limits::default()
        },
        policy: Policy {
            versions,
            need: KeyExchange::Classical,
        },
        resolve: vec![(
            NAME.as_bytes().to_vec(),
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        )],
        ..Config::new(tls, budget()?)
    })
}

/// A server configuration with the certificate and key of `identity`, for `protocols`.
fn server_config((chain, key): (&[u8], &[u8]), protocols: &[&[u8]]) -> Result<ServerConfig> {
    Ok(ServerConfig::new(ServerOptions {
        profile: Default::default(),
        identity: Identity {
            chain: vec![CertificateDer::from(chain.to_vec())],
            key: PrivateKeyDer::try_from(key.to_vec())?,
        },
        client_roots: None,
        protocols,
        resumption: Resumption::Off,
        budget: &budget()?,
        clock: Arc::new(DefaultTimeProvider),
        entropy: Entropy::System,
        diagnostics: Default::default(),
    })?)
}

/// The QUIC listener of each worker number, for the HTTP/3 endpoint of a server with `config`.
pub(crate) fn listeners(
    config: ServerConfig,
) -> Result<impl Fn(u64) -> core::result::Result<quic::Endpoint, Error> + Clone + Send + 'static> {
    let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT)?);
    let budget = budget()?;
    Ok(move |worker| {
        let limits = EndpointLimits::default();
        quic::Endpoint::new(
            &config,
            Arc::clone(&keys),
            worker,
            limits,
            quic::Limits::DEFAULT,
            &budget,
        )
    })
}

/// The receive regions of a binding. A slot of 64 KiB holds the largest coalesced receive.
pub(crate) fn pools() -> Result<Pools> {
    let slots = NonZeroU32::new(16).ok_or("no slots")?;
    Ok(Pools::new(&budget()?, slots, Layout::new::<[u8; 64 * 1024]>()))
}

/// The budget of one part of the example.
pub(crate) fn budget() -> Result<Budget> {
    Ok(Budget::new(NonZeroU64::new(1 << 26).ok_or("zero budget")?))
}

/// A relay on loopback that forwards each datagram between one client and a server after
/// `delay`, on threads of its own: a slow path. It gives its port, and the cell of the server
/// address, which the case sets when the server runs. The threads end with the process.
fn relay(delay: Duration) -> Result<(u16, Arc<OnceLock<SocketAddr>>)> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let (port, server) = (socket.local_addr()?.port(), Arc::new(OnceLock::new()));
    let target = Arc::clone(&server);
    thread::Builder::new().spawn(move || {
        let (mut client, mut bytes) = (None, vec![0; 65_536]);
        while let Ok((len, from)) = socket.recv_from(&mut bytes) {
            let to = if Some(&from) == target.get() {
                client
            } else {
                client = Some(from);
                target.get().copied()
            };
            let (Some(to), Ok(socket)) = (to, socket.try_clone()) else {
                continue;
            };
            let datagram = bytes[..len].to_vec();
            let _late = thread::Builder::new().spawn(move || {
                thread::sleep(delay);
                let _sent = socket.send_to(&datagram, to);
            });
        }
    })?;
    Ok((port, server))
}
