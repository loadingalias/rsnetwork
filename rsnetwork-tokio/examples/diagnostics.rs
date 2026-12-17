//! The diagnostic sinks on the Tokio binding: the TLS key log, the packet capture of QUIC, and the
//! qlog of QUIC and HTTP/3. A client sends one HTTP/3 request, and then sends one HTTP/1.1 request
//! on a TLS stream over TCP, each to a server in this process. The configurations of the client
//! give each connection the sinks, and a task for each sink writes its bytes to a file.
//!
//! Run it with `cargo run -p rsnetwork-tokio --example diagnostics -- <directory>`. It writes
//! `keys.log`, `capture.pcap`, and `client.sqlog` in the directory, and prints the port of each
//! server. The key log is secret: it decrypts each connection of the run. The page
//! `docs/content/diagnostics.md` tells how to read each file with Wireshark and qvis.

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod run {
    use core::alloc::Layout;
    use core::error::Error as StdError;
    use core::future::poll_fn;
    use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
    use core::time::Duration;
    use std::io::Write as _;
    use std::net::UdpSocket;
    use std::path::PathBuf;
    use std::sync::Arc;

    use rsnetwork::body::{Collect, Part};
    use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
    use rsnetwork::capacity::Budget;
    use rsnetwork::client::Request;
    use rsnetwork::diagnostic::{Capture, Format, KeyLog, Qlog, Sink, Sinks};
    use rsnetwork::drive::TurnLimits;
    use rsnetwork::h3;
    use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, REDEEMED_BYTES_DEFAULT};
    use rsnetwork::server::Response;
    use rsnetwork::tls::{
        self, CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer,
        Resumption, ServerConfig, ServerOptions, StreamLimits, Trust,
    };
    use rsnetwork::value::{Authority, Method, Status, Target};
    use rsnetwork_tokio::quic::{Endpoint, Settings};
    use rsnetwork_tokio::{Clock, Pools};
    use tokio::net::{TcpListener, TcpStream};

    type Result<T> = core::result::Result<T, Box<dyn StdError + Send + Sync>>;

    /// The certificates of the tests of the repository: the root `ca`, and the certificate of
    /// `server.test` that `ca` signs, with its key.
    const CA: &[u8] = include_bytes!("../../tests/tls/ca.der");
    const SERVER: (&[u8], &[u8]) = (
        include_bytes!("../../tests/tls/server.der"),
        include_bytes!("../../tests/tls/server.key.der"),
    );
    const NAME: &str = "server.test";

    /// The most bytes that each sink holds before the task of its file takes them. A record that
    /// finds a full sink drops, and the sink counts it.
    const KEY_LOG_BYTES: NonZeroUsize = NonZeroUsize::new(16 * 1024).expect("not zero");
    const CAPTURE_BYTES: NonZeroUsize = NonZeroUsize::new(4 * 1024 * 1024).expect("not zero");
    const QLOG_BYTES: NonZeroUsize = NonZeroUsize::new(4 * 1024 * 1024).expect("not zero");

    const PATIENCE: Duration = Duration::from_secs(10);

    /// Each HTTP/3 connection.
    const H3: Settings = Settings {
        limits: h3::Limits {
            requests: 16,
            field_section_bytes: 16 * 1024,
            blocked_bytes: 64 * 1024,
            control_bytes: 4096,
            decoder: rsnetwork::qpack::Limits {
                table_bytes: 4096,
                blocked_streams: 16,
                list_bytes: 16 * 1024,
                work: 64 * 1024,
            },
            encoder: rsnetwork::qpack::EncoderLimits {
                table_bytes: 4096,
                sections: 16,
            },
        },
        body_bytes: 64 * 1024,
    };

    /// Each end of the TLS stream.
    const STREAM: StreamLimits = StreamLimits {
        tls: tls::Limits {
            input_bytes: 32 * 1024,
            key_records_max: u64::MAX,
            turn: TurnLimits {
                bytes: 256 * 1024,
                frames: 1024,
                visits: 4096,
            },
        },
        queue: NonZeroUsize::new(16).expect("not zero"),
        handshake_timeout: Some(PATIENCE),
    };

    /// The HTTP/1.1 request and response on the TLS stream.
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: server.test\r\n\r\n";
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";

    pub(super) fn main() -> Result<()> {
        let directory = std::env::args_os().nth(1).ok_or(
            "give the directory of the files: cargo run -p rsnetwork-tokio --example diagnostics -- <directory>",
        )?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run(PathBuf::from(directory)))
    }

    async fn run(directory: PathBuf) -> Result<()> {
        let budget = budget()?;
        let keys = Sink::<KeyLog>::new(KEY_LOG_BYTES, &budget)?;
        let capture = Sink::<Capture>::new(CAPTURE_BYTES, &budget)?;
        let qlog = Sink::<Qlog>::new(QLOG_BYTES, &budget)?;
        let files = [
            tokio::spawn(write(keys.clone(), directory.join("keys.log"))),
            tokio::spawn(write(capture.clone(), directory.join("capture.pcap"))),
            tokio::spawn(write(qlog.clone(), directory.join("client.sqlog"))),
        ];
        // The QUIC configuration gives each connection all three sinks. The TCP configuration
        // shares the key log.
        let quic_sinks = Sinks {
            key_log: Some(keys.clone()),
            capture: Some(capture.clone()),
            qlog: Some(qlog.clone()),
        };
        let quic_port = http3(quic_sinks).await?;
        let tcp_port = tls_over_tcp(Sinks {
            key_log: Some(keys.clone()),
            ..Sinks::default()
        })
        .await?;
        report(&format!("QUIC {quic_port}"));
        report(&format!("TCP {tcp_port}"));
        let dropped = [keys.dropped(), capture.dropped(), qlog.dropped()];
        // Each file ends when the last connection and configuration that hold its sink drop.
        drop((keys, capture, qlog));
        for file in files {
            file.await??;
        }
        report(&format!(
            "DROPPED key log {}, capture {}, qlog {}",
            dropped[0], dropped[1], dropped[2]
        ));
        Ok(())
    }

    #[expect(clippy::print_stdout, reason = "an example prints the port of each server")]
    fn report(line: &str) {
        println!("{line}");
    }

    /// Writes the stream of `sink` to a new file at `path`, until no configuration or connection
    /// holds the sink. Each write of the file runs on the blocking pool of the runtime.
    async fn write<F: Format>(sink: Sink<F>, path: PathBuf) -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Only the owner reads the files: the key log holds the secrets of each connection.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path)?;
        let mut chunk = vec![0; 64 * 1024];
        loop {
            let n = poll_fn(|cx| sink.poll_read(cx, &mut chunk)).await;
            if n == 0 {
                return Ok(());
            }
            (file, chunk) =
                tokio::task::spawn_blocking(move || file.write_all(&chunk[..n]).map(|()| (file, chunk))).await??;
        }
    }

    /// Serves one HTTP/3 request on loopback, and sends it from a client whose configuration gives
    /// each connection `sinks`. Gives the port of the server.
    async fn http3(sinks: Sinks) -> Result<u16> {
        let budget = budget()?;
        let server_config = server_config(b"h3")?;
        let endpoint_keys = Arc::new(EndpointKeys::generate(&server_config, 1, REDEEMED_BYTES_DEFAULT)?);
        let listener = quic::Endpoint::new(
            &server_config,
            endpoint_keys,
            0,
            EndpointLimits::default(),
            quic::Limits::DEFAULT,
            &budget,
        )?;
        let server = Endpoint::http3_server(UdpSocket::bind("127.0.0.1:0")?, listener, H3, pools(&budget))?;
        let address = server.local_addr();
        let serving = tokio::spawn(async move {
            let mut connection = server.accept_http3().await?;
            let mut exchange = connection.request().await?.ok_or("the client sent no request")?;
            exchange.respond(&ok()).await?;
            exchange.write(&Lease::from(&b"hello"[..])).await?;
            exchange.finish().await?;
            // The connection ends when the client closes it.
            while connection.request().await?.is_some() {}
            Result::Ok(())
        });
        let client = Endpoint::client(UdpSocket::bind("127.0.0.1:0")?, pools(&budget))?;
        let config = client_config(b"h3", sinks)?;
        let core = quic::Connection::client(
            &config,
            NAME,
            client.path(address)?,
            quic::Limits::DEFAULT,
            &budget,
            Clock.now(),
        )?;
        let connection = client.connect_http3(core, H3).await?;
        let mut sent = connection.send(&get()?, Clock.deadline(PATIENCE)).await?;
        sent.response().await?;
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        check(
            matches!(sent.collect(&mut region).await?, Collect::Complete(None)) && region.filled() == b"hello",
            "the HTTP/3 response",
        )?;
        drop(sent);
        connection.close().await?;
        serving.await??;
        Ok(address.port())
    }

    /// Answers one HTTP/1.1 request on a TLS stream over TCP on loopback, and sends it from a
    /// client whose configuration gives the connection `sinks`. Gives the port of the server.
    async fn tls_over_tcp(sinks: Sinks) -> Result<u16> {
        let budget = budget()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_config = server_config(b"http/1.1")?;
        let serving = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let budget = self::budget()?;
            let core = tls::Stream::accept(&server_config, STREAM, Clock.domain(), &budget)?;
            let mut stream = rsnetwork_tokio::tls::Stream::new(core, tcp, pools(&budget))?;
            let request = read_until(&mut stream, b"\r\n\r\n").await?;
            check(request == REQUEST, "the HTTP/1.1 request")?;
            stream.write(&Lease::from(RESPONSE)).await?;
            stream.close().await?;
            Result::Ok(())
        });
        let config = client_config(b"http/1.1", sinks)?;
        let core = tls::Stream::connect(&config, NAME, STREAM, Clock.domain(), &budget)?;
        let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
        let mut stream = rsnetwork_tokio::tls::Stream::new(core, tcp, pools(&budget))?;
        stream.write(&Lease::from(REQUEST)).await?;
        let response = read_until(&mut stream, b"hello").await?;
        check(response == RESPONSE, "the HTTP/1.1 response")?;
        stream.close().await?;
        serving.await??;
        Ok(port)
    }

    /// Reads `stream` until its bytes end with `end`.
    async fn read_until(stream: &mut rsnetwork_tokio::tls::Stream, end: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while !bytes.ends_with(end) {
            match stream.next().await? {
                Part::Data(view) => bytes.extend_from_slice(view.bytes()),
                Part::End(outcome) => return Err(format!("the stream ended early: {outcome:?}").into()),
            }
        }
        Ok(bytes)
    }

    fn client_config(protocol: &[u8], diagnostics: Sinks) -> Result<ClientConfig> {
        Ok(ClientConfig::new(ClientOptions {
            profile: Default::default(),
            trust: Trust::Roots(&[CertificateDer::from(CA)]),
            identity: None,
            protocols: &[protocol],
            resumption: Resumption::Off,
            budget: &budget()?,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics,
        })?)
    }

    fn server_config(protocol: &[u8]) -> Result<ServerConfig> {
        let (chain, key) = SERVER;
        Ok(ServerConfig::new(ServerOptions {
            profile: Default::default(),
            identity: Identity {
                chain: vec![CertificateDer::from(chain.to_vec())],
                key: PrivateKeyDer::try_from(key.to_vec())?,
            },
            client_roots: None,
            protocols: &[protocol],
            resumption: Resumption::Off,
            budget: &budget()?,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Sinks::default(),
        })?)
    }

    fn get() -> Result<Request<'static>> {
        Ok(Request {
            method: Method::GET,
            target: Target::new(b"/")?,
            authority: Authority::new(NAME.as_bytes())?,
            fields: &[],
            length: Some(0),
        })
    }

    fn ok() -> Response<'static> {
        Response {
            status: Status::new(200).expect("200 is a status code"),
            fields: &[],
            length: Some(5),
        }
    }

    fn budget() -> Result<Budget> {
        Ok(Budget::new(NonZeroU64::new(1 << 26).ok_or("zero budget")?))
    }

    /// The receive regions: one coalesced UDP receive fills up to 64 KiB.
    fn pools(budget: &Budget) -> Pools {
        Pools::new(
            budget,
            NonZeroU32::new(8).expect("not zero"),
            Layout::new::<[u8; 64 * 1024]>(),
        )
    }

    fn check(holds: bool, what: &str) -> Result<()> {
        if holds {
            Ok(())
        } else {
            Err(format!("expected: {what}").into())
        }
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn main() -> Result<(), Box<dyn core::error::Error + Send + Sync>> {
    run::main()
}

/// The QUIC binding of Tokio has no claim on this target.
#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
)))]
fn main() {}
