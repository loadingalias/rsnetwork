//! The bulk probe of N322: one large download over one raw QUIC stream on a local worker of
//! rsasync, with the segmentation offload of Linux. `probe.sh` runs it on a pair of hosts.
//!
//! - `quic_bulk server <address> <tls directory>` serves one connection at a time. The client asks
//!   for a number of bytes on one stream, and the server sends them as views of one region.
//! - `quic_bulk client <server address> <tls directory> <bytes>` makes one connection, asks for
//!   `bytes`, counts each part as it comes and keeps none, and closes.
//!
//! Each end runs in the root of a runtime, on one thread. For each transfer it prints one line:
//! its CPU time, the counts of its socket (the datagrams of segmented sends and of coalesced
//! receives), and the recovery state of its connection. The socket of the binding is wrapped in
//! one more `bind::quic::Socket`, which keeps a copy of the counts after each call: an endpoint
//! owns its socket, and the binding gives no count after that.

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn main() -> Result<(), Box<dyn core::error::Error>> {
    probe::main()
}

/// The QUIC endpoint of the binding runs only on the targets of its UDP socket.
#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
)))]
fn main() -> Result<(), &'static str> {
    Err("the probe runs only on Linux, on x86_64 and aarch64, and on macOS aarch64")
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod probe {
    use core::alloc::Layout;
    use core::cell::Cell;
    use core::error::Error as StdError;
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use std::io;
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::Instant as Wall;

    use rsasync::driver::UdpOptions;
    use rsasync::local::UdpSocket;
    use rsasync::runtime::Runtime;
    use rsasync::task::spawn_local;
    use rsnetwork::bind::quic::{self as bind, Connection, Endpoint, Outgoing};
    use rsnetwork::body::{Collect, Outcome, Part};
    use rsnetwork::buffer::{Backing, Buffer as _, Lease, WriteLoan};
    use rsnetwork::capacity::Budget;
    use rsnetwork::drive::Error;
    use rsnetwork::host::udp::{Arrival, Report};
    use rsnetwork::host::{Io, Pools};
    use rsnetwork::quic::{self, EndpointKeys, EndpointLimits, Limits, REDEEMED_BYTES_DEFAULT};
    use rsnetwork::time::{Deadline, Instant};
    use rsnetwork::tls::{
        CertificateDer, ClientConfig, ClientOptions, DefaultTimeProvider, Entropy, Identity, PrivateKeyDer, Resumption,
        ServerConfig, ServerOptions, Trust,
    };
    use rsnetwork_rsasync::Clock;
    use rsnetwork_rsasync::quic::Socket;

    type Result<T> = core::result::Result<T, Box<dyn StdError>>;

    const NAME: &str = "server.test";
    const ALPN: &[u8] = b"bulk";

    /// The limits of each connection: the defaults, with datagrams of a path MTU of 1,500 bytes over
    /// IPv4, as the baseline records have, and duplicate detection sized for 2,000,000 packets/s.
    const LIMITS: Limits = Limits {
        datagram_bytes_max: 1472,
        packets_per_second: 2_000_000,
        ..Limits::DEFAULT
    };

    /// The region whose views the server sends.
    const CHUNK: u64 = 1 << 20;

    /// The receive regions of each end: 64 KiB each, which holds the largest coalesced receive.
    const SLOTS: NonZeroU32 = NonZeroU32::new(64).expect("not zero");
    const SLOT: Layout = Layout::new::<[u8; 64 * 1024]>();

    /// The send and the receive buffer of each socket, which the kernel caps at `wmem_max` and
    /// `rmem_max`.
    const BUFFER: u32 = 8 << 20;

    pub(super) fn main() -> Result<()> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let runtime = Runtime::builder()
            .build()
            .map_err(|error| format!("the runtime did not build: {error:?}"))?;
        let run = async {
            match args.as_slice() {
                [role, address, tls] if role == "server" => server(address.parse()?, Path::new(tls)).await,
                [role, address, tls, bytes] if role == "client" => {
                    client(address.parse()?, Path::new(tls), bytes.parse()?).await
                }
                _ => Err(
                    "usage: quic_bulk server <address> <tls directory>, or quic_bulk client <server address> \
                          <tls directory> <bytes>"
                        .into(),
                ),
            }
        };
        runtime.block_on(run).map_err(|_| "the root of the runtime ended")?
    }

    #[expect(clippy::print_stdout, reason = "the probe prints one line for each transfer")]
    fn report(line: &str) {
        println!("{line}");
    }

    /// Serves one connection at a time, until the process ends.
    async fn server(address: SocketAddr, tls: &Path) -> Result<()> {
        let budget = budget()?;
        let config = ServerConfig::new(ServerOptions {
            profile: Default::default(),
            identity: Identity {
                chain: vec![CertificateDer::from(std::fs::read(tls.join("server.der"))?)],
                key: PrivateKeyDer::try_from(std::fs::read(tls.join("server.key.der"))?)?,
            },
            client_roots: None,
            protocols: &[ALPN],
            resumption: Resumption::Off,
            budget: &budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Default::default(),
        })?;
        let keys = Arc::new(EndpointKeys::generate(&config, 1, REDEEMED_BYTES_DEFAULT)?);
        let listener = quic::Endpoint::new(&config, keys, 0, EndpointLimits::default(), LIMITS, &budget)?;
        let (socket, counts) = Counted::bind(address).await?;
        let (endpoint, driver) = Endpoint::server(socket, listener, pools(&budget))?;
        let _driver = spawn_local(driver.run()).map_err(|_| "the worker refused the driver")?;
        let region = Lease::from(vec![0x5a; usize::try_from(CHUNK)?]);
        report(&format!("SERVER listening={}", endpoint.local_addr()));
        loop {
            let connection = endpoint.accept().await?;
            let (before, cpu) = (counts.get(), cpu_seconds());
            let sent = send(&connection, &region).await;
            // The client closes the connection after the last byte.
            let closed = connection.closed().await;
            let (cpu, after) = (cpu_seconds() - cpu, counts.get());
            let recovery = connection.recovery()?;
            report(&format!(
                "SERVER sent={sent:?} closed={closed:?} cpu_seconds={cpu:.2} {} lost={} probes={} srtt={:?} \
                 cwnd={}",
                counted(before, after),
                recovery.packets_lost,
                recovery.probes_sent,
                recovery.smoothed_rtt,
                recovery.congestion_window,
            ));
        }
    }

    /// Answers the request of the first stream of `connection`: its 8 bytes give the bytes to send.
    async fn send(connection: &Connection<Counted>, region: &Lease) -> Result<u64> {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let mut asked = WriteLoan::new(Vec::with_capacity(8));
        if !matches!(recv.collect(&mut asked).await?, Collect::Complete(_)) {
            return Err("a request of more than 8 bytes".into());
        }
        let bytes = u64::from_be_bytes(asked.filled().try_into()?);
        let mut left = bytes;
        while left > 0 {
            let len = left.min(CHUNK);
            let view = region.view(..usize::try_from(len)?).ok_or("a view of the region")?;
            send.write(&view).await?;
            left -= len;
        }
        send.finish().await?;
        Ok(bytes)
    }

    /// Downloads `bytes` from the server at `server` over one connection, and prints its line.
    async fn client(server: SocketAddr, tls: &Path, bytes: u64) -> Result<()> {
        let budget = budget()?;
        let config = ClientConfig::new(ClientOptions {
            profile: Default::default(),
            trust: Trust::Roots(&[CertificateDer::from(std::fs::read(tls.join("ca.der"))?)]),
            identity: None,
            protocols: &[ALPN],
            resumption: Resumption::Off,
            budget: &budget,
            clock: Arc::new(DefaultTimeProvider),
            entropy: Entropy::System,
            diagnostics: Default::default(),
        })?;
        let any = match server.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let (socket, counts) = Counted::bind(SocketAddr::new(any, 0)).await?;
        let (endpoint, driver) = Endpoint::client(socket, pools(&budget))?;
        let driver = spawn_local(driver.run()).map_err(|_| "the worker refused the driver")?;
        let core = quic::Connection::client(&config, NAME, endpoint.path(server)?, LIMITS, &budget, Clock.now())?;
        let connection = endpoint.connect(core).await?;
        let group = connection.negotiated(|negotiated| negotiated.map(|negotiated| negotiated.group))?;

        let (before, cpu, start) = (counts.get(), cpu_seconds(), Wall::now());
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write(&Lease::from(bytes.to_be_bytes().to_vec())).await?;
        send.finish().await?;
        let mut received = 0_u64;
        loop {
            match recv.next().await? {
                // The view drops here, and its region goes back to the pool.
                Part::Data(view) => received += u64::try_from(view.bytes().len())?,
                Part::End(Outcome::Complete(_)) => break,
                Part::End(outcome) => return Err(format!("the download did not complete: {outcome:?}").into()),
            }
        }
        let (seconds, cpu, after) = (start.elapsed().as_secs_f64(), cpu_seconds() - cpu, counts.get());
        let recovery = connection.recovery()?;
        let traffic = connection.traffic()?;
        connection.close(0)?;
        endpoint.close(0)?;
        let _ended = driver.join().await;
        #[expect(
            clippy::cast_precision_loss,
            reason = "a rate of a transfer needs no exact bit count"
        )]
        let gbits = received as f64 * 8.0 / seconds / 1e9;
        report(&format!(
            "CLIENT received={received} seconds={seconds:.3} gbits={gbits:.3} cpu_seconds={cpu:.2} group={group:?} \
             {} datagrams_received={} lost={} srtt={:?}",
            counted(before, after),
            traffic.received_datagrams,
            recovery.packets_lost,
            recovery.smoothed_rtt,
        ));
        Ok(())
    }

    /// The counts of a socket that changed from `before` to `after`.
    fn counted(before: Report, after: Report) -> String {
        format!(
            "offloaded={} emulated={} plain_sent={} coalesced_receives={} coalesced_datagrams={} plain_receives={} \
             truncated={} oversized={}",
            after.offloaded_datagrams - before.offloaded_datagrams,
            after.emulated_datagrams - before.emulated_datagrams,
            after.plain_datagrams - before.plain_datagrams,
            after.coalesced_receives - before.coalesced_receives,
            after.coalesced_datagrams - before.coalesced_datagrams,
            after.plain_receives - before.plain_receives,
            after.truncated_receives - before.truncated_receives,
            after.oversized_datagrams - before.oversized_datagrams,
        )
    }

    /// The CPU time of this process, in seconds, from `/proc/self/stat` on Linux: the user time and
    /// the system time, in ticks of 1/100 s. Elsewhere `NaN`.
    fn cpu_seconds() -> f64 {
        let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
            return f64::NAN;
        };
        // The fields after the name of the command: the state is the first, the user time the
        // twelfth, and the system time the thirteenth.
        let fields: Vec<&str> = stat
            .rsplit_once(") ")
            .map_or(Vec::new(), |(_, rest)| rest.split(' ').collect());
        let ticks = |at: usize| fields.get(at).and_then(|field| field.parse::<u32>().ok());
        match (ticks(11), ticks(12)) {
            (Some(user), Some(system)) => (f64::from(user) + f64::from(system)) / 100.0,
            _ => f64::NAN,
        }
    }

    fn budget() -> Result<Budget> {
        Ok(Budget::new(NonZeroU64::new(1 << 30).ok_or("zero budget")?))
    }

    fn pools(budget: &Budget) -> Pools {
        Pools::new(budget, SLOTS, SLOT)
    }

    /// The UDP socket of the binding on a local worker, with a copy of its counts after each call.
    struct Counted {
        socket: Socket<UdpSocket>,
        counts: Rc<Cell<Report>>,
    }

    impl Counted {
        /// A socket bound to `address`, as a QUIC endpoint of the binding binds it, and its counts.
        async fn bind(address: SocketAddr) -> Result<(Self, Rc<Cell<Report>>)> {
            let options = UdpOptions {
                send_buffer: Some(BUFFER),
                receive_buffer: Some(BUFFER),
                ..UdpOptions::default()
            };
            let socket = Socket::bind(address, options).await?;
            let counts = Rc::new(Cell::new(socket.report()));
            Ok((
                Self {
                    socket,
                    counts: Rc::clone(&counts),
                },
                counts,
            ))
        }
    }

    impl bind::Socket for Counted {
        type Shared<X> = <Socket<UdpSocket> as bind::Socket>::Shared<X>;
        type Timer = <Socket<UdpSocket> as bind::Socket>::Timer;
        type Tcp<C: Io> = <Socket<UdpSocket> as bind::Socket>::Tcp<C>;

        fn share<X>(value: X) -> Self::Shared<X> {
            Socket::<UdpSocket>::share(value)
        }

        fn with<X, R>(shared: &Self::Shared<X>, f: impl FnOnce(&mut X) -> R) -> R {
            Socket::<UdpSocket>::with(shared, f)
        }

        fn local_addr(&self) -> SocketAddr {
            self.socket.local_addr()
        }

        fn segments(&self) -> NonZeroUsize {
            self.socket.segments()
        }

        fn poll_recv(&mut self, cx: &mut Context<'_>, region: &mut Option<Backing>) -> Poll<io::Result<Arrival>> {
            let received = self.socket.poll_recv(cx, region);
            self.counts.set(self.socket.report());
            received
        }

        fn poll_send(&mut self, cx: &mut Context<'_>, out: &mut Outgoing) -> Poll<io::Result<usize>> {
            let sent = self.socket.poll_send(cx, out);
            self.counts.set(self.socket.report());
            sent
        }

        fn expired(
            cx: &mut Context<'_>,
            deadline: Deadline,
            timer: Pin<&mut Self::Timer>,
        ) -> core::result::Result<bool, Error> {
            Socket::<UdpSocket>::expired(cx, deadline, timer)
        }

        fn proceed(cx: &mut Context<'_>) -> Poll<()> {
            Socket::<UdpSocket>::proceed(cx)
        }

        fn now() -> Instant {
            Socket::<UdpSocket>::now()
        }
    }
}
