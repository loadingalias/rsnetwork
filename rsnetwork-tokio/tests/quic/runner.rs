//! The rsnetwork endpoint of the QUIC interop runner (N315 and N405).
//! `run.sh`, next to this file, builds its image and runs the runner with it.
//!
//! The runner gives the role in `ROLE` (`client` or `server`), the case in `TESTCASE`, and for a
//! client the URLs in `REQUESTS`. The `http3` case uses HTTP/3 with the ALPN `h3`.
//! The transport cases use HTTP/0.9 over QUIC with the ALPN `hq-interop`.
//!
//! - The server serves the files of `/www` on port 443 of each address family from one endpoint,
//!   with the chain `cert.pem` and the key `priv.key` of `/certs`. In the case `retry` it asks each
//!   client for an address proof. In the case `zerortt` it takes early data: each request only
//!   reads a file. In the case `connectionmigration` it gives the preferred
//!   addresses `SERVER_V4` and `SERVER_V6` on `PREFERRED_PORT`, 4433, with a socket of the
//!   endpoint for each: the runner counts a server packet only from the two addresses of its
//!   server container, so a preferred address is another port of them.
//! - The client verifies the server with `/certs/ca.pem`, and writes each file into `/downloads`.
//!   It uses one connection, and one stream for each file, with small receive windows. In the
//!   case `multiconnect` it uses one connection for each file. In the case `resumption` it gets
//!   the first file, closes, and gets the other files on a resumed connection. In the case
//!   `zerortt` the requests of that connection are early data. In the case
//!   `keyupdate` it updates its keys each 400 packets. A client moves to the preferred address
//!   of a server that gives one of its address family.
//! - In the case `chacha20` each end permits only that cipher suite.
//! - A case that this endpoint does not run exits with 127, as the runner asks: `v2` (N309).
//!
//! `SSLKEYLOGFILE` names the key log file, and `QLOGDIR` the directory of the qlog. `WWW`,
//! `DOWNLOADS`, `CERTS`, and `PORT` replace the paths and the port of the runner for a local run.
//! The exit code is 0 after each transfer, and 1 after a failure.

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod run {
    use core::alloc::Layout;
    use core::error::Error as StdError;
    use core::future::poll_fn;
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
    use core::time::Duration;
    use std::env;
    use std::fs::{self, File};
    use std::io::{Read as _, Write as _};
    use std::net::{ToSocketAddrs as _, UdpSocket};
    use std::path::{Component, Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Arc;

    use rsnetwork::bind::quic::http3::Exchange;
    use rsnetwork::body::{Collect, Outcome, Part};
    use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
    use rsnetwork::capacity::Budget;
    use rsnetwork::client::Request;
    use rsnetwork::diagnostic::{Format, KeyLog, Qlog, Sink, Sinks};
    use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
    use rsnetwork::server::Response;
    use rsnetwork::tls::{
        CertificateDer, CipherSuite, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Handshake, Identity,
        PemObject as _, PrivateKeyDer, Profile, Resumption, ServerConfig, ServerOptions, Trust,
    };
    use rsnetwork::value::{Authority, Method, Status, Target};
    use rsnetwork_tokio::quic::{Connection, Endpoint, RecvStream, SendStream, Settings};
    use rsnetwork_tokio::udp::Udp;
    use rsnetwork_tokio::{Clock, Pools};
    use tokio::task::JoinSet;

    type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

    fn protocols(case: &str) -> &'static [&'static [u8]] {
        if case == "http3" { &[b"h3"] } else { &[b"hq-interop"] }
    }

    fn profile(case: &str) -> Profile<'static> {
        Profile {
            cipher_suites: (case == "chacha20").then_some(&[CipherSuite::CHACHA20_POLY1305_SHA256]),
            ..Profile::default()
        }
    }

    fn http3() -> Settings {
        Settings {
            limits: rsnetwork::h3::Limits::default(),
            body_bytes: 1 << 20,
        }
    }

    /// The exit code of a case that this endpoint does not run.
    const UNSUPPORTED: u8 = 127;
    /// The sessions that an end keeps for resumption.
    const SESSIONS: NonZeroUsize = NonZeroUsize::new(8).expect("not zero");
    /// The longest request line of a client.
    const REQUEST_BYTES_MAX: usize = 4096;
    /// The bytes of each region that the server sends.
    const CHUNK_BYTES: usize = 32 * 1024;
    /// The bytes of 0-RTT packets that a server connection takes: more than one initial window.
    const EARLY_BYTES_MAX: u64 = 64 * 1024;
    /// The most bytes that each sink holds before the task of its file takes them.
    const KEY_LOG_BYTES: NonZeroUsize = NonZeroUsize::new(64 * 1024).expect("not zero");
    const QLOG_BYTES: NonZeroUsize = NonZeroUsize::new(8 * 1024 * 1024).expect("not zero");

    /// The limits of each connection: a handshake has 120 s. The loss cases drop 30% of the
    /// datagrams in each direction, and a ClientHello takes two, so 1 of 800 handshakes gets no
    /// answer in 30 s.
    const LIMITS: Limits = Limits {
        handshake_timeout: Duration::from_secs(120),
        idle_timeout: Some(Duration::from_secs(120)),
        ..Limits::DEFAULT
    };

    #[expect(
        clippy::print_stderr,
        reason = "the runner keeps the output of each endpoint as its log"
    )]
    fn log(line: &str) {
        eprintln!("{line}");
    }

    /// The value of the variable `name`, or `default`.
    fn setting(name: &str, default: &str) -> String {
        env::var(name).unwrap_or_else(|_| default.into())
    }

    pub(super) fn main() -> ExitCode {
        let (role, case) = (setting("ROLE", ""), setting("TESTCASE", ""));
        let supported = match role.as_str() {
            "server" => matches!(
                case.as_str(),
                "handshake"
                    | "transfer"
                    | "chacha20"
                    | "retry"
                    | "resumption"
                    | "zerortt"
                    | "multiconnect"
                    | "ecn"
                    | "connectionmigration"
                    | "http3"
            ),
            "client" => matches!(
                case.as_str(),
                "handshake"
                    | "transfer"
                    | "chacha20"
                    | "retry"
                    | "resumption"
                    | "zerortt"
                    | "multiconnect"
                    | "ecn"
                    | "keyupdate"
                    | "http3"
            ),
            _ => {
                log("set ROLE to client or server");
                return ExitCode::FAILURE;
            }
        };
        if !supported {
            log(&format!("unsupported test case: {case}"));
            return ExitCode::from(UNSUPPORTED);
        }
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                log(&format!("no runtime: {error}"));
                return ExitCode::FAILURE;
            }
        };
        let outcome = runtime.block_on(async {
            if role == "server" {
                server(&case).await
            } else {
                client(&case).await
            }
        });
        match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                log(&format!("{role} {case} failed: {error}"));
                ExitCode::FAILURE
            }
        }
    }

    fn budget() -> Result<Budget> {
        Ok(Budget::new(NonZeroU64::new(1 << 30).ok_or("zero budget")?))
    }

    /// The receive regions: one coalesced UDP receive fills up to 64 KiB.
    fn pools(budget: &Budget) -> Pools {
        Pools::new(
            budget,
            NonZeroU32::new(64).expect("not zero"),
            Layout::new::<[u8; 64 * 1024]>(),
        )
    }

    /// Writes the stream of `sink` to a new file at `path`, until no configuration or connection
    /// holds the sink.
    async fn write<F: Format>(sink: Sink<F>, path: PathBuf) -> Result<()> {
        if let Some(directory) = path.parent() {
            fs::create_dir_all(directory)?;
        }
        let mut file = File::create(path)?;
        let mut chunk = vec![0; 64 * 1024];
        loop {
            let n = poll_fn(|cx| sink.poll_read(cx, &mut chunk)).await;
            if n == 0 {
                return Ok(());
            }
            file.write_all(&chunk[..n])?;
        }
    }

    /// The sinks that the runner asks for: the key log at `SSLKEYLOGFILE`, and the qlog of this
    /// role in `QLOGDIR`. Each file has a task that writes it.
    fn sinks(role: &str, budget: &Budget, files: &mut JoinSet<Result<()>>) -> Result<Sinks> {
        let mut sinks = Sinks::default();
        if let Some(path) = env::var_os("SSLKEYLOGFILE").filter(|path| !path.is_empty()) {
            let sink = Sink::<KeyLog>::new(KEY_LOG_BYTES, budget)?;
            files.spawn(write(sink.clone(), PathBuf::from(path)));
            sinks.key_log = Some(sink);
        }
        if let Some(directory) = env::var_os("QLOGDIR").filter(|path| !path.is_empty()) {
            let sink = Sink::<Qlog>::new(QLOG_BYTES, budget)?;
            files.spawn(write(
                sink.clone(),
                PathBuf::from(directory).join(format!("{role}.sqlog")),
            ));
            sinks.qlog = Some(sink);
        }
        Ok(sinks)
    }

    /// A UDP socket at the wildcard address of one family and `port`. An IPv6 socket takes only
    /// IPv6, so each family has a socket of its own on the same port.
    fn socket(ipv6: bool, port: u16) -> Result<UdpSocket> {
        if !ipv6 {
            return Ok(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?);
        }
        let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?;
        socket.set_only_v6(true)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
        Ok(socket.into())
    }

    /// The runner gives one file name per request.
    fn file_name(name: &str) -> bool {
        let mut parts = Path::new(name).components();
        matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none()
    }

    /// Answers the request of one stream with the bytes of its file.
    async fn serve(root: Arc<PathBuf>, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
        let mut request = WriteLoan::new(Vec::with_capacity(REQUEST_BYTES_MAX));
        let Collect::Complete(_) = recv.collect(&mut request).await? else {
            return Err("a request did not complete inside its limit".into());
        };
        let name = request
            .filled()
            .strip_prefix(b"GET /")
            .and_then(|line| str::from_utf8(line.trim_ascii_end()).ok());
        let Some(name) = name.filter(|name| file_name(name)) else {
            send.reset(1)?;
            return Err("invalid file request".into());
        };
        let bytes = fs::read(root.join(name))?;
        for chunk in bytes.chunks(CHUNK_BYTES) {
            send.write(&Lease::from(chunk.to_vec())).await?;
        }
        send.finish().await?;
        Ok(())
    }

    /// Serves each connection of `endpoint`, and each stream of each connection, in a task of
    /// its own.
    async fn accept(endpoint: Endpoint, root: Arc<PathBuf>) -> Result<()> {
        loop {
            let connection = endpoint.accept().await?;
            let root = root.clone();
            tokio::spawn(async move {
                while let Ok((send, recv)) = connection.accept_bi().await {
                    let root = root.clone();
                    tokio::spawn(async move {
                        if let Err(error) = serve(root, send, recv).await {
                            log(&format!("stream failed: {error}"));
                        }
                    });
                }
                log(&format!(
                    "connection ended: {:?}, path {:?}, {:?}",
                    connection.peer_close(),
                    connection.path(),
                    connection.traffic()
                ));
            });
        }
    }

    /// Read the GET through FIN. Stream the file in bounded regions.
    async fn serve_http3(root: &Path, mut exchange: Exchange<Udp>) -> Result<()> {
        if exchange.head().method() != Method::GET || !matches!(exchange.next().await?, Part::End(Outcome::Complete(_)))
        {
            return Err("expected a complete GET without a body".into());
        }
        let target = exchange.head().target();
        let name = str::from_utf8(target.as_bytes().strip_prefix(b"/").ok_or("invalid target")?)?;
        let name = if name.is_empty() { "index.html" } else { name };
        if !file_name(name) {
            return Err("invalid file name".into());
        }
        let mut file = File::open(root.join(name))?;
        let length = file.metadata()?.len();
        exchange
            .respond_streaming(&Response {
                status: Status::new(200)?,
                fields: &[],
                length: Some(length),
            })
            .await?;
        let mut left = usize::try_from(length)?;
        while left != 0 {
            let mut chunk = vec![0; left.min(CHUNK_BYTES)];
            file.read_exact(&mut chunk)?;
            left -= chunk.len();
            exchange.write(&Lease::from(chunk)).await?;
        }
        exchange.finish().await?;
        Ok(())
    }

    async fn accept_http3(endpoint: Endpoint, root: Arc<PathBuf>) -> Result<()> {
        let mut connections = JoinSet::new();
        loop {
            let mut connection = endpoint.accept_http3().await?;
            while let Some(done) = connections.try_join_next() {
                done?;
            }
            let root = root.clone();
            connections.spawn(async move {
                let mut requests = JoinSet::new();
                while let Ok(Some(exchange)) = connection.request().await {
                    while let Some(done) = requests.try_join_next() {
                        if let Err(error) = done {
                            log(&format!("request task failed: {error}"));
                        }
                    }
                    let root = root.clone();
                    requests.spawn(async move {
                        if let Err(error) = serve_http3(&root, exchange).await {
                            log(&format!("HTTP/3 request failed: {error}"));
                        }
                    });
                }
            });
        }
    }

    async fn server(case: &str) -> Result<()> {
        let budget = budget()?;
        let certs = PathBuf::from(setting("CERTS", "/certs"));
        let root = Arc::new(PathBuf::from(setting("WWW", "/www")));
        let port: u16 = setting("PORT", "443").parse()?;
        let mut files = JoinSet::new();
        let chain =
            CertificateDer::pem_file_iter(certs.join("cert.pem"))?.collect::<core::result::Result<Vec<_>, _>>()?;
        let config = ServerConfig::new(ServerOptions {
            profile: profile(case),
            identity: Identity {
                chain,
                key: PrivateKeyDer::from_pem_file(certs.join("priv.key"))?,
            },
            client_roots: None,
            protocols: protocols(case),
            resumption: Resumption::Process(SESSIONS),
            budget: &budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: sinks("server", &budget, &mut files)?,
        })?;
        let limits = EndpointLimits {
            // Zero asks each client for an address proof with a Retry packet.
            retry_at: if case == "retry" {
                0
            } else {
                EndpointLimits::default().retry_at
            },
            early_bytes_max: if case == "zerortt" { EARLY_BYTES_MAX } else { 0 },
            ..EndpointLimits::default()
        };
        let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT)?);
        let mut listener = quic::Endpoint::new(&config, keys, 0, limits, LIMITS, &budget)?;
        let preferred = (case == "connectionmigration")
            .then(|| -> Result<_> {
                let port: u16 = setting("PREFERRED_PORT", "4433").parse()?;
                let ipv4: Ipv4Addr = setting("SERVER_V4", "193.167.100.100").parse()?;
                let ipv6: Ipv6Addr = setting("SERVER_V6", "fd00:cafe:cafe:100::100").parse()?;
                listener.prefer(
                    Some(SocketAddrV4::new(ipv4, port)),
                    Some(SocketAddrV6::new(ipv6, port, 0, 0)),
                )?;
                Ok(port)
            })
            .transpose()?;
        let socket4 = socket(false, port)?;
        let endpoint = if case == "http3" {
            Endpoint::http3_server(socket4, listener, http3(), pools(&budget))?
        } else {
            Endpoint::server(socket4, listener, pools(&budget))?
        };
        let port = endpoint.local_addr().port();
        endpoint.add_socket(socket(true, port)?)?;
        if let Some(port) = preferred {
            endpoint.add_socket(socket(false, port)?)?;
            endpoint.add_socket(socket(true, port)?)?;
        }
        log(&format!("LISTEN port {port}, preferred port {preferred:?}"));
        // The runner stops the container. An endpoint that ends before that is a failure.
        if case == "http3" {
            accept_http3(endpoint, root).await
        } else {
            accept(endpoint, root).await
        }
    }

    /// The host, the port, and the path of an `https` URL of the runner.
    fn parts(url: &str) -> Result<(&str, u16, &str)> {
        let rest = url.strip_prefix("https://").ok_or("a request is not an https URL")?;
        let (authority, path) = rest.split_once('/').ok_or("a request has no path")?;
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse()?),
            None => (authority, 443),
        };
        if !file_name(path) {
            return Err("invalid download name".into());
        }
        Ok((host, port, path))
    }

    /// Gets the file `name` of the server on a new stream, and writes it into `directory`.
    async fn download(connection: Connection, name: String, directory: Arc<PathBuf>) -> Result<()> {
        // Early data on a connection that did not complete its handshake. A GET can run two times.
        let (mut send, mut recv) = connection.open_early_bi().await?;
        // The stream of each file, for the qlog records of a file that `run.sh` prints.
        log(&format!("GET {name} stream {}", send.id().get()));
        send.write(&Lease::from(format!("GET /{name}\r\n").into_bytes()))
            .await?;
        send.finish().await?;
        let mut file = File::create(directory.join(&name))?;
        loop {
            match recv.next().await? {
                Part::Data(data) => file.write_all(data.bytes())?,
                Part::End(Outcome::Complete(_)) => return Ok(()),
                Part::End(other) => return Err(format!("the stream of {name} ended with {other:?}").into()),
            }
        }
    }

    /// One client and the server of its requests.
    struct Client<'a> {
        case: &'a str,
        endpoint: Endpoint,
        config: ClientConfig,
        name: String,
        server: SocketAddr,
        limits: Limits,
        budget: Budget,
        directory: Arc<PathBuf>,
    }

    impl Client<'_> {
        fn connection(&self) -> Result<quic::Connection> {
            let path = self.endpoint.path(self.server)?;
            Ok(quic::Connection::client(
                &self.config,
                &self.name,
                path,
                self.limits,
                &self.budget,
                Clock.now(),
            )?)
        }

        /// Send all GETs on one HTTP/3 connection. Read each stream to its own end.
        async fn fetch_http3(&self, names: &[&str]) -> Result<()> {
            let connection = self.endpoint.connect_http3(self.connection()?, http3()).await?;
            let authority = format!("{}:{}", self.name, self.server.port());
            let authority = Authority::new(authority.as_bytes())?;
            let mut transfers = JoinSet::<Result<()>>::new();
            for name in names {
                let path = format!("/{name}");
                let request = Request {
                    method: Method::GET,
                    target: Target::new(path.as_bytes())?,
                    authority,
                    fields: &[],
                    length: Some(0),
                };
                let mut stream = connection
                    .send(&request, Clock.deadline(Duration::from_secs(30)))
                    .await?;
                let output = self.directory.join(name);
                transfers.spawn(async move {
                    if stream.response().await?.status().code() != 200 {
                        return Err("HTTP/3 GET did not return 200".into());
                    }
                    let mut file = File::create(output)?;
                    loop {
                        match stream.next().await? {
                            Part::Data(data) => file.write_all(data.bytes())?,
                            Part::End(Outcome::Complete(_)) => return Ok(()),
                            Part::End(_) => return Err("incomplete HTTP/3 response".into()),
                        }
                    }
                });
            }
            while let Some(transfer) = transfers.join_next().await {
                transfer??;
            }
            connection.close().await?;
            Ok(())
        }

        /// Gets each file of `names` on one new connection, each on a stream of its own, and
        /// closes the connection. Gives the handshake of the connection.
        async fn fetch(&self, names: &[&str]) -> Result<Handshake> {
            let connection = self.endpoint.connect_early(self.connection()?)?;
            if self.case != "zerortt" {
                connection.established().await?;
            }
            let mut transfers = JoinSet::new();
            for name in names {
                transfers.spawn(download(connection.clone(), (*name).into(), self.directory.clone()));
            }
            while let Some(transfer) = transfers.join_next().await {
                transfer??;
            }
            let handshake = connection
                .negotiated(|negotiated| negotiated.map(|negotiated| negotiated.handshake))?
                .ok_or("the connection has no negotiated evidence")?;
            // The path at the end shows a move to the preferred address of the server.
            log(&format!(
                "{} files, {handshake:?}, path {:?}, {:?}",
                names.len(),
                connection.path()?,
                connection.traffic()?
            ));
            connection.close(0)?;
            connection.closed().await?;
            Ok(handshake)
        }
    }

    async fn client(case: &str) -> Result<()> {
        let budget = budget()?;
        let certs = PathBuf::from(setting("CERTS", "/certs"));
        let requests = setting("REQUESTS", "");
        let urls: Vec<_> = requests.split_ascii_whitespace().map(parts).collect::<Result<_>>()?;
        let &(host, port, _) = urls.first().ok_or("REQUESTS names no URL")?;
        if urls.iter().any(|&(h, p, _)| (h, p) != (host, port)) {
            return Err("REQUESTS names more than one origin".into());
        }
        let names: Vec<_> = urls.iter().map(|&(_, _, path)| path).collect();
        let server = (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or("the name of the server has no address")?;
        let mut files = JoinSet::new();
        let roots =
            CertificateDer::pem_file_iter(certs.join("ca.pem"))?.collect::<core::result::Result<Vec<_>, _>>()?;
        let config = ClientConfig::new(ClientOptions {
            profile: profile(case),
            trust: Trust::Roots(&roots),
            identity: None,
            protocols: protocols(case),
            resumption: Resumption::Process(SESSIONS),
            budget: &budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: sinks("client", &budget, &mut files)?,
        })?;
        let client = Client {
            case,
            endpoint: Endpoint::client(socket(server.is_ipv6(), 0)?, pools(&budget))?,
            config,
            name: host.into(),
            server,
            limits: Limits {
                // Small windows, so the transfer of 1 MB needs more credit on the stream and on
                // the connection, as the case `transfer` asks.
                data_bytes_max: 512 * 1024,
                stream_bytes_max: 128 * 1024,
                reassembly_bytes_max: 1024 * 1024,
                // One packet before this limit, the client updates its keys: in the first MB of
                // the case, and with time for the acknowledgement that each later update needs.
                key_packets_max: if case == "keyupdate" { 400 } else { u64::MAX },
                ..LIMITS
            },
            budget,
            directory: Arc::new(PathBuf::from(setting("DOWNLOADS", "/downloads"))),
        };
        match case {
            "http3" => client.fetch_http3(&names).await?,
            "multiconnect" => {
                for name in &names {
                    client.fetch(&[name]).await?;
                }
            }
            "resumption" | "zerortt" => {
                let (first, rest) = names.split_first().ok_or("REQUESTS names no URL")?;
                client.fetch(&[first]).await?;
                let handshake = client.fetch(rest).await?;
                if !matches!(handshake, Handshake::Resumed | Handshake::ResumedWithRetry) {
                    return Err(format!("the second connection did not resume: {handshake:?}").into());
                }
            }
            _ => {
                client.fetch(&names).await?;
            }
        }
        let Client { endpoint, config, .. } = client;
        endpoint.close(0).await?;
        // Each sink ends when the configuration and each connection dropped it.
        drop(config);
        while let Some(file) = files.join_next().await {
            file??;
        }
        Ok(())
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn main() -> std::process::ExitCode {
    run::main()
}

/// QUIC has a binding only on the targets above.
#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
)))]
fn main() {}
