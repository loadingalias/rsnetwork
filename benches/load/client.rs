//! The client of the load suite: the automatic client of the rsasync binding, on one thread.
//!
//! `client <address> <tls-dir> <path> [<name>=<value>]...` sends requests for `<path>` to `server.test`
//! at `<address>`. It keeps no byte of a response body, and prints one line of JSON. Its options:
//!
//! - `version`: 1, 2, or 3 is the only version. By default, the client selects one for each request.
//! - `requests` and `streams`: the requests in all, and in flight at most. Each default is 1.
//! - `rate` and `seconds`: the requests that start in each second, and for how long. They replace
//!   `requests`. The time of a request starts when it is due, so it counts each delay.
//! - `put`: the bytes of each request body. Then each request is a PUT from a buffer of the caller.
//! - `into`: the bytes of a buffer of the caller, which receives each response body.
//! - `stalled`: streams that open first, for 1 GiB each, and whose bodies nobody reads.
//! - `cancelled`: more requests in each second, for 1 MiB each. Each one resets after its response head.
//! - `moved`: after this many bytes of a body, the client moves to the address 127.0.0.2.
//! - `fresh`: with 1, a new client sends each request, after one request that taught it of HTTP/3.

use core::cell::Cell;
use core::net::{Ipv4Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroUsize};
use core::time::Duration;
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

use rsasync::local::UdpSocket;
use rsasync::runtime::Runtime;
use rsasync::task::{spawn_local, timer};
use rsnetwork::bind::auto::Config;
use rsnetwork::body::{Collect, Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::client::Request;
use rsnetwork::client::establish::Operation;
use rsnetwork::client::follow::{Body, Follow, Replay, Rules};
use rsnetwork::client::pool::{self, KeyExchange};
use rsnetwork::client::select::{Policy, Versions};
use rsnetwork::message::Version;
use rsnetwork::time::{Deadline, Instant};
use rsnetwork::tls::{CertificateDer, ClientConfig, ClientOptions, Trust};
use rsnetwork::value::{Authority, Method, Scheme, Status, Target};
use rsnetwork_rsasync::client::{Client, Dialer, Sent};
use rsnetwork_rsasync::quic::{Endpoint, Socket};
use rsnetwork_rsasync::{Blocking, Clock};

use super::{BLOCK, QUIC, Result, budget, line, pools, receive_buffers, udp_options};

/// The deadline of each request.
const PATIENCE: Duration = Duration::from_mins(2);
/// The time that an idle connection of a fresh client stays: its next request makes a new one.
const FRESH: Duration = Duration::from_millis(1);
/// The round trip of the paths that the suite makes. The recovery after a move counts in these steps.
const ROUND_TRIP: Duration = Duration::from_millis(20);

/// The options of the command, by name.
struct Options<'a>(HashMap<&'a str, u64>);

impl Options<'_> {
    fn take(&mut self, name: &str, default: u64) -> u64 {
        self.0.remove(name).unwrap_or(default)
    }
}

/// What each series of requests shares.
struct Load {
    endpoint: Endpoint<UdpSocket>,
    dialer: Dialer<UdpSocket>,
    config: Config,
    client: Client<UdpSocket>,
    authority: String,
    put: usize,
    into: usize,
    moved: u64,
    fresh: bool,
    /// The bytes of the response bodies, and the responses of each version.
    bytes: Cell<u64>,
    versions: Cell<[u64; 3]>,
    tls: Cell<Option<String>>,
}

/// The requests of one path: how many, in how many streams, and how many are due in each second.
#[derive(Clone, Copy)]
struct Series {
    path: &'static str,
    requests: u64,
    streams: u64,
    rate: u64,
    cancel: bool,
}

pub(crate) fn run(address: SocketAddr, directory: &Path, path: &str, options: &[String]) -> Result<()> {
    let mut names = Options(HashMap::new());
    for option in options {
        let (name, value) = option.split_once('=').ok_or("an option is `<name>=<value>`")?;
        names.0.insert(name, value.parse()?);
    }
    let versions = match names.take("version", 0) {
        1 => Versions::only(Version::Http11),
        2 => Versions::only(Version::Http2),
        3 => Versions::only(Version::Http3),
        _ => Versions::ALL,
    };
    let (requests, rate, seconds) = (
        names.take("requests", 1),
        names.take("rate", 0),
        names.take("seconds", 0),
    );
    let main = Series {
        path: String::from(path).leak(),
        requests: if rate == 0 { requests } else { rate * seconds },
        streams: names.take("streams", 1),
        rate,
        cancel: false,
    };
    let (stalled, cancelled) = (names.take("stalled", 0), names.take("cancelled", 0));
    let (put, into) = (names.take("put", 0).try_into()?, names.take("into", 0).try_into()?);
    let (moved, fresh) = (names.take("moved", 0), names.take("fresh", 0) == 1);
    if let Some(name) = names.0.keys().next() {
        return Err(format!("no option has the name `{name}`").into());
    }

    let timers = NonZeroU32::new(4096).ok_or("no timers")?;
    let runtime = Runtime::builder()
        .timers(timers, Duration::from_micros(50))
        .receive_buffers(receive_buffers()?)
        .build()?;
    let handle = runtime.handle()?;
    runtime.block_on(async {
        let budget = budget();
        let root = CertificateDer::from(std::fs::read(directory.join("ca.der"))?);
        let tls = ClientConfig::new(ClientOptions::new(Trust::Roots(&[root]), &[b"h3"], &budget))?;
        let defaults = pool::Limits::default();
        let config = Config {
            quic_limits: QUIC,
            policy: Policy {
                versions,
                need: KeyExchange::Classical,
            },
            pool: pool::Limits {
                idle: if fresh { FRESH } else { defaults.idle },
                ..defaults
            },
            resolve: vec![(b"server.test".to_vec(), vec![address])],
            ..Config::new(tls, budget)
        };
        let endpoint = Endpoint::client(bound(Ipv4Addr::UNSPECIFIED).await?, pools(&config.budget, 64 * 1024)?)?;
        let blocking = handle.blocking().ok_or("the runtime has no blocking service")?;
        let dialer = Dialer::new(Blocking::new(blocking.clone()), Some(endpoint.clone()));
        let load = Rc::new(Load {
            client: client(&dialer, &config)?,
            endpoint,
            dialer,
            config,
            authority: format!("server.test:{}", address.port()),
            put,
            into,
            moved,
            fresh,
            bytes: Cell::new(0),
            versions: Cell::new([0; 3]),
            tls: Cell::new(None),
        });
        let mut operations: Vec<_> = (0..stalled).map(|_| operation()).collect();
        let mut held = Vec::new();
        for operation in &mut operations {
            held.push(load.open(&load.client, "/1073741824", operation).await?);
        }

        let start = Clock.now();
        let storm = Series {
            path: "/1048576",
            requests: cancelled * seconds,
            rate: cancelled,
            cancel: true,
            ..main
        };
        let mut tasks = Vec::new();
        for series in [main, storm] {
            for first in 0..series.streams {
                let task = Rc::clone(&load).run(series, first, start);
                let task = spawn_local(task).map_err(|_| "the worker refused a stream")?;
                tasks.push((series.cancel, task));
            }
        }
        let (mut times, mut pauses) = (Vec::new(), String::new());
        for (cancel, task) in tasks {
            let done = task.await.map_err(|_| "a stream ended early")??;
            if !cancel {
                times.extend(done.times);
                pauses += &done.pauses;
            }
        }
        let seconds = Clock.now().duration_since(start)?.as_secs_f64();
        drop(held);
        times.sort_unstable();
        let at = |permille: usize| times[times.len() * permille / 1000].as_secs_f64() * 1e3;
        let [http1, http2, http3] = load.versions.get();
        line(&format!(
            "{{\"responses\": {}, \"cancelled\": {}, \"bytes\": {}, \"seconds\": {seconds}, \"p50\": {}, \"p99\": {}, \
             \"p99.9\": {}, {pauses}\"versions\": [{http1}, {http2}, {http3}], \"tls\": \"{}\"}}",
            times.len(),
            storm.requests,
            load.bytes.get(),
            at(500),
            at(990),
            at(999),
            load.tls.take().unwrap_or_default(),
        ));
        Ok(())
    })?
}

async fn bound(address: Ipv4Addr) -> Result<Socket<UdpSocket>> {
    Ok(Socket::bind((address, 0).into(), udp_options()).await?)
}

fn client(dialer: &Dialer<UdpSocket>, config: &Config) -> Result<Client<UdpSocket>> {
    let pools = pools(&config.budget, 64 * 1024)?;
    Ok(Client::new(dialer.clone(), config.clone(), pools)?)
}

fn operation() -> Operation {
    Operation::new(Clock.deadline(PATIENCE), NonZeroUsize::MAX)
}

/// The time of each response of a stream, and the JSON fields of its move.
struct Done {
    times: Vec<Duration>,
    pauses: String,
}

impl Load {
    /// Sends each request of `series` that is `first` or a multiple of its streams later, one after
    /// the other.
    async fn run(self: Rc<Self>, series: Series, first: u64, start: Instant) -> Result<Done> {
        let mut done = Done {
            times: Vec::new(),
            pauses: String::new(),
        };
        let mut region = Vec::with_capacity(self.into);
        for number in (first..series.requests).step_by(series.streams.try_into()?) {
            let mut due = Clock.now();
            if let Some(nanos) = (number * 1_000_000_000).checked_div(series.rate) {
                due = start.checked_add(Duration::from_nanos(nanos))?;
                timer(Deadline::at(due))
                    .map_err(|_| "the worker has no free timer")?
                    .await
                    .map_err(|_| "a timer failed")?;
            }
            let mut own = self.client.clone();
            if self.fresh {
                own = client(&self.dialer, &self.config)?;
                self.read(self.open(&own, series.path, &mut operation()).await?, &mut done)
                    .await?;
                let idle = timer(Clock.deadline(2 * FRESH)).map_err(|_| "the worker has no free timer")?;
                idle.await.map_err(|_| "a timer failed")?;
                due = Clock.now();
            }
            let mut operation = operation();
            let mut sent = self.open(&own, series.path, &mut operation).await?;
            if series.cancel {
                continue;
            }
            let mut versions = self.versions.get();
            versions[sent.report().version as usize - Version::Http11 as usize] += 1;
            self.versions.set(versions);
            if first == 0 && number == 0 {
                self.tls.set(
                    sent.negotiated(|negotiated| {
                        negotiated.map(|tls| format!("{:?} {:?}", tls.cipher_suite, tls.group))
                    }),
                );
            }
            if self.into == 0 {
                self.read(sent, &mut done).await?;
            } else {
                region.clear();
                let mut loan = WriteLoan::new(region);
                let Collect::Complete(_) = sent.collect(&mut loan).await? else {
                    return Err("the body does not fit the buffer".into());
                };
                region = loan.into_inner();
                self.bytes.set(self.bytes.get() + region.len() as u64);
            }
            done.times.push(Clock.now().duration_since(due)?);
        }
        Ok(done)
    }

    /// Sends one request for `path`, and waits for the head of its response.
    async fn open<'a>(
        &'a self,
        client: &'a Client<UdpSocket>,
        path: &'a str,
        operation: &'a mut Operation,
    ) -> Result<Sent<'a, UdpSocket>> {
        let request = Request {
            method: if self.put == 0 { Method::GET } else { Method::PUT },
            target: Target::new(path.as_bytes())?,
            authority: Authority::new(self.authority.as_bytes())?,
            fields: &[],
            length: Some(self.put as u64),
        };
        let rules = (Body::Retained, Replay::Never);
        let follow = Follow::new(Rules::default(), Scheme::HTTPS, &request, rules, &self.config.budget)?;
        let mut sent = client.send(follow, operation).await?;
        let mut left = self.put;
        while left > 0 {
            let part = BLOCK.get(..left).unwrap_or(&BLOCK);
            sent.write(&Lease::from(part)).await?;
            left -= part.len();
        }
        if self.put > 0 {
            sent.finish().await?;
        }
        match sent.response().await?.status() {
            Status::OK => Ok(sent),
            status => Err(format!("the status is {status:?}").into()),
        }
    }

    /// Reads a body to its end, and moves the client in it when the command says so.
    async fn read(&self, mut sent: Sent<'_, UdpSocket>, done: &mut Done) -> Result<()> {
        let (start, mut bytes, mut seen, mut at) = (Clock.now(), 0, Vec::new(), None);
        loop {
            match sent.next().await? {
                Part::Data(view) => bytes += view.bytes().len() as u64,
                Part::End(Outcome::Complete(_)) => break,
                Part::End(outcome) => return Err(format!("the body did not complete: {outcome:?}").into()),
            }
            if self.moved > 0 {
                seen.push((Clock.now().duration_since(start)?, bytes));
                if at.is_none() && bytes >= self.moved {
                    self.endpoint.rebind(bound(Ipv4Addr::new(127, 0, 0, 2)).await?)?;
                    at = Some(seen.len() - 1);
                }
            }
        }
        self.bytes.set(self.bytes.get() + bytes);
        if let Some(at) = at {
            done.pauses = pauses(&seen, at)?;
        }
        Ok(())
    }
}

/// The JSON fields of a move after the delivery `at` of `seen`: the longest time with no delivery
/// after it, and the time until one round trip delivers 90% of the mean of the ten before it.
fn pauses(seen: &[(Duration, u64)], at: usize) -> Result<String> {
    let since = |from: Duration| seen.partition_point(|(time, _)| *time < from).min(seen.len() - 1);
    let (moved, before) = seen[at];
    let usual = (before - seen[since(moved.saturating_sub(10 * ROUND_TRIP))].1) / 10;
    let gap = seen[at..]
        .array_windows()
        .map(|[(a, _), (b, _)]| b.saturating_sub(*a))
        .max();
    let recovered = |(time, bytes): &&(Duration, u64)| seen[since(*time + ROUND_TRIP)].1 - bytes >= usual * 9 / 10;
    let again = seen[at + 1..]
        .iter()
        .find(recovered)
        .map(|(time, _)| time.saturating_sub(moved));
    let (Some(gap), Some(again)) = (gap, again) else {
        return Err("the body ended too soon after the move".into());
    };
    let [gap, again] = [gap, again].map(|time| time.as_secs_f64() * 1e3);
    Ok(format!("\"gap_ms\": {gap}, \"recovery_ms\": {again}, "))
}
